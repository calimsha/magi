"""The resolver: what one simple command runs of its own words, read once from the slots of the rows.

- The command word names the first invocation. The words from an `argv` slot of its row on are the next one, and so on:
  `sudo -u root proxychains4 -f pc.conf hydra h ssh` is three. An `argv` option (`find -exec`) runs one at each use.
- An invocation may be given command lines too (`Given`): a `line` slot or a setting's key of that kind (`su -c`,
  `ssh -o ProxyCommand=c`), the rest of the words where the slot repeats (`eval`, `watch`).
- The first slot that runs is its program (`program`), else its stdin where the row says so: the words after it are the
  program's (`bash x.sh -c y`). A program file named as a tool is an invocation of that tool (`_tool`).

A subcommand or an option that names a variant of the row changes the grammar the words after it are read by."""
from __future__ import annotations

import itertools
import re
from collections.abc import Callable, Iterator, Sequence
from dataclasses import replace
from functools import cache, lru_cache
from typing import Literal, NamedTuple

from magi.exec.extract.arguments import Arg, Exact, arguments, spelled
from magi.exec.extract.shell import command_name, command_start
from magi.exec.extract.specs import Class, Regex, Row, Shell, Slot, Stdin, Variant, When, Where, by_name
from magi.exec.extract.tables import SCRIPT_RUNNERS, SETTING, SILENT_COMMANDS
from magi.exec.extract.trace import Env, word_values

_FAMILIES = tuple((r.pattern.compiled(), r) for r in by_name().values() if r.pattern is not None)
# How a client names its server by a path: a socket of the machine it runs on.
_SOCKET = Regex(re="/(?!/).*", dotall=True)


@lru_cache(maxsize=4096)
def row(name: str) -> Row | None:
    """The row of command `name`: the one that names it, else the one that names it without a version after it
    (`python3.12`: python's), else the one whose family's pattern it matches (`kerbrute_linux_amd64`)."""
    named = by_name()
    return named.get(name) or named.get(name.rstrip("0123456789.")) or next(
        (r for pattern, r in _FAMILIES if pattern.fullmatch(name)), None)


# What bash reads otherwise than as one word where it stands unquoted, expansions aside (`Given.texts`).
_SPLIT = re.compile(r"[\s;&|<>()'\"\\*?\[#~]")

# The commands whose row reads an `argv` slot: given none, they run no command of their own words.
RUNNERS = frozenset(n for r in by_name().values() if any(s.kind == "argv" for s in r.slots()) for n in r.names)


class Given(NamedTuple):
    """A command line an invocation is given: its words from `start` to `end` joined, from `offset` in the first (past
    the option or key it is attached to) to `stop`, where one word holds more after it (socat's `EXEC:sh,pty`)."""
    start: int
    end: int
    offset: int
    where: Where
    shell: Shell | None    # what reads it; None: the shell the invocation is, or the user's
    stop: int | None = None

    def text(self, words: Sequence[str]) -> str:
        return " ".join(words[self.start:self.end])[self.offset:self.stop]

    def texts(self, words: Sequence[str]) -> tuple[str, ...]:
        """The line with its words joined, as `eval` and ssh join them, and, where that reads otherwise, with each
        quoted: a runner may run them as one command's words, no shell between (`tmux new-window bash -c 'nc h 80'`)."""
        line, typed = self.text(words), [words[self.start][self.offset:], *words[self.start + 1:self.end]]
        quoted = " ".join('"' + w.replace("\\", "\\\\").replace('"', '\\"') + '"' if _SPLIT.search(w) else w
                          for w in typed)
        if len(typed) < 2 or quoted == line or not (found := resolve(typed)) \
                or any(g.end - g.start > 1 for g in found[-1].lines):
            return (line,)       # a command given a line of several words itself is read in the joined line
        return line, quoted


type Runs = Literal["shell", "code", "binary"]
_RUN_ROLES: dict[str, Runs] = {"run-shell": "shell", "run-program": "code", "run-binary": "binary"}


def _runs(s: Slot) -> Runs | None:
    """How what slot `s` holds runs here, where it holds a program or a file that runs: a shell script, a program of
    the tool's language, compiled code."""
    if s.kind == "program":
        return "code" if s.where in (None, "here") else None
    return _RUN_ROLES.get(s.role or "") if s.kind == "file" else None


@cache
def language(name: str) -> Literal["shell", "code"] | None:
    """What reads the programs command `name` runs (`Program.runs`): "shell" where its row runs a shell script, "code"
    where it runs a program of its own language, None for any other command."""
    r = row(name)
    found = {_runs(s) for s in r.slots()} if r is not None else set()
    return "shell" if "shell" in found else "code" if "code" in found else None


class Program(NamedTuple):
    """The program an invocation runs (`program`): how it is given, what reads it, and which of the invocation's
    arguments holds it (`at`, past the last for a stdin no word names), from which offset."""
    how: Literal["line", "program", "file", "stdin"]
    runs: Runs
    at: int
    offset: int


class Invocation(NamedTuple):
    """One command a simple command runs."""
    word: int              # which word names it
    end: int               # one past its last word
    name: str              # its program as the rows name it
    parent: int | None     # the invocation that runs it, by its place among the command's; None for the first
    where: Where
    lines: tuple[Given, ...]


class _Read(NamedTuple):
    """What `_read` reads of an invocation's words: the command lines it is given, the commands it runs of them (where
    each starts and ends, and where it runs), and the program it runs."""
    lines: tuple[Given, ...]
    children: tuple[tuple[int, int, Where], ...]
    program: Program | None


def operand_slot(operands: tuple[Slot, ...], at: int, word: str) -> tuple[Slot | None, int]:
    """(the operand slot of `operands` from place `at` that takes `word`, the place the next word starts from): a slot
    that `matches` no word is passed over, and one that repeats stays."""
    while at < len(operands):
        s = operands[at]
        if s.matches is None or s.matches.compiled().fullmatch(word):
            return s, at if s.repeat else at + 1
        at += 1
    return None, at


def slots(name: str, args: Sequence[str], k: int = 0, variant: Variant | None = None) -> list[Arg]:
    """Each argument tool `name` is given in `args` from `k`, in order, with the slot of its row (or of `variant`) it
    fills. None at all without a row; of a command it runs (a slot of the kind `argv`) the first word alone."""
    tool = row(name)
    if tool is None:
        return []
    grammar = variant or tool
    out: list[Arg] = []
    found: list[Arg] = []
    at, operands = 0, grammar.operands
    source = Exact(args, k)
    for arg in arguments(tool.names[0], tool, source, grammar, ends=True):    # the row's syntax, for a build too
        if arg.index < 0:
            out.append(arg)
            if arg.slot is not None and arg.slot.kind == "argv":
                source.command(arg.words[0] + 1)
            operands = next((v.operands for v in tool.variants if arg.option in v.names), operands)
        elif variant is None and arg.index == 0 and (var := next((v for v in tool.variants
                                                                  if arg.value in v.names), None)):
            return [*out, arg, *slots(name, args, arg.words[0] + 1, var)]
        else:
            found.append(arg)
            s, at = operand_slot(operands, at, arg.value or "")
            if s is not None and s.kind == "argv":
                break
    return sorted([*out, *_fill(operands, found)], key=lambda arg: arg.words[0])


def _matches(matches: Regex, value: str, env: Callable[[], Env] | None) -> bool:
    """Whether `value` is one `matches`, as written or as the line proves it: every value `env` traces it to."""
    pattern = matches.compiled()
    if pattern.fullmatch(value):
        return True
    got = word_values(value, env()) if env is not None and "$" in value else None
    return bool(got and all(pattern.fullmatch(v) for v in got))


def _under(tool: Row, when: When, args: list[Arg], env: Callable[[], Env] | None) -> bool:
    """Whether condition `when` holds of `args` (`slots`), given to the tool of row `tool`. An option whose slot `matches`
    counts as given only with such a value (kill's `-s 0`, patator's `password=FILE0`)."""
    given = [a.option for a in args if a.index < 0 and (
        a.slot is None or a.slot.matches is None or _matches(a.slot.matches, a.value or "", env))]
    said = [a.value or "" for a in args if a.index >= 0]
    return ((not when.given or any(o in when.given for o in given)) and not any(o in when.none for o in given)
            and (not when.several or sum(o in when.several for o in given) > 1)
            and (not when.valued or any(_matches(when.valued[a.option], a.value or "", env) for a in args if a.option in when.valued))
            and all(rx.compiled().fullmatch(v) for rx, vs in ((when.first, said[:1] or [""]), (when.every, said)) if rx for v in vs)
            and (when.opens is None or any(map(when.opens.compiled().fullmatch, _words(tool, args)))))


def _words(tool: Row, args: list[Arg]) -> Iterator[str]:
    """The words of the command `args` give the tool of row `tool` (`When.opens`), one more each time."""
    path = itertools.takewhile(lambda a: a.index >= 0 or a.slot is not None or a.option in tool.flags, args)
    return itertools.accumulate((a.value or "" for a in path if a.index >= 0), "{} {}".format)


def classed(name: str, args: Sequence[str], of: Class, env: Callable[[], Env] | None = None) -> bool:
    """Whether command `name` given its arguments `args` is in class `of`, by its row or by a variant `args` select.
    `env`: the variables the command sees, for a value that names one (`sig=0; kill -s "$sig"`)."""
    if (tool := row(name)) is None:
        return False
    own, held = tool.under(of), [(v.names, whens) for v in tool.variants if (whens := v.under(of))]
    if When() in own or not own and not held:
        return bool(own)
    read = slots(name, args)
    first = next((a.value for a in read if a.index == 0), None)
    return any(_under(tool, w, read, env) for w in own) or any(_under(tool, w, read, env) for names, whens in held
        if first in names or any(a.option in names for a in read) for w in whens)


def reached(name: str, args: Sequence[str]) -> list[str]:
    """The hosts command `name` given its arguments `args` contacts by its row though its line need not name them
    (`specs.Reach`)."""
    tool = row(name)
    if tool is None or not tool.reaches:
        return []
    read = slots(name, args)
    return [h for r in tool.reaches if _under(tool, r.when, read, None) for h in r.hosts]


def by_list(name: str, args: Sequence[str], env: Callable[[], Env] | None = None) -> bool:
    """Whether every guess of cracker `name`, given `args`, is a word of a list it names, as its rules change it
    (`specs.Attack`). An option its row does not list may say otherwise."""
    if (tool := row(name)) is None or tool.attack is None:
        return False
    read = slots(name, args)
    return all(a.index >= 0 or a.option in tool.options for a in read) and _under(tool, tool.attack.by_list, read, env)


def stays(name: str, args: Sequence[str]) -> bool:
    """Whether what command `name`, given `args`, runs is run on the machine, in the root and in the directory of `name`
    itself. An option its row does not list, before the line that ends its arguments, may say otherwise."""
    if (tool := row(name)) is None:
        return True
    own = args[:next((g.start + (g.offset > 0) for g in given(name, args) if g.end == len(args)), len(args))]
    known = {*tool.options, *(o for v in tool.variants for o in (*v.names, *v.options))}
    return not classed(name, own, "elsewhere") and all(a.index >= 0 or a.option in known for a in slots(name, own))


def _fill(operands: tuple[Slot, ...], found: list[Arg]) -> list[Arg]:
    """Each operand of `found` with the slot of `operands` that takes it; the slots after a repeating one take the last
    (`cp a b dir`). Too few to leave the repeating slot one fill none (`cp only`: the command fails)."""
    rep = next((k for k, s in enumerate(operands) if s.repeat), len(operands))
    tail = operands[rep + 1:]
    if tail and len(found) <= rep + len(tail):
        return found
    cut = len(found) - len(tail)
    out: list[Arg] = []
    at = 0
    for arg in found[:cut]:
        s, at = operand_slot(operands[:rep + 1], at, arg.value or "")
        out.append(replace(arg, slot=s))
    return out + [replace(arg, slot=s) for arg, s in zip(found[cut:], tail, strict=False)]


def _dos(grammar: Row, words: Sequence[str], k: int) -> _Read:
    """`_read` for a row of the `dos` syntax: its switches in any case; one that names a variant (`cmd /c`), or starts
    with its name (`/cid`), gives the rest of the words as the line of the variant's operand."""
    at = 0
    while k < len(words):
        w = words[k]
        if w[:1] == "/" and len(w) > 1:
            if hit := next(((n, v.operands[0]) for v in grammar.variants for n in v.names if w.lower().startswith(n)),
                           None):
                start, off = (k, len(hit[0])) if len(w) > len(hit[0]) else (k + 1, 0)
                s = hit[1]
                return _Read((Given(start, len(words), off, s.where or "here", s.shell),)
                             if start < len(words) else (), (), None)
            s = grammar.options.get(w.lower())
            k += 2 if s is not None and s.value else 1
            continue
        s, at = operand_slot(grammar.operands, at, w)
        if s is not None and s.kind == "argv":
            return _Read((), ((k, len(words), "here"),), None)
        k += 1
    return _Read((), (), None)


def _first(lines: list[Given], ran: Program | None) -> Program | None:
    """The program an invocation given `lines` before `ran` runs: the first of those lines a shell reads here."""
    line = next((g for g in lines if g.where == "here" and g.shell != "none"), None)
    return ran if line is None else Program("line", "shell", line.start, line.offset)


def _read(name: str, words: Sequence[str], k: int, variant: Variant | None = None) -> _Read:
    """What tool `name` reads in `words` from `k`, by `variant` of its row where one is named; nothing when no row names
    it. A program slot whose value is `-` is its stdin."""
    tool = row(name)
    if tool is None:
        return _Read((), (), None)
    if tool.syntax == "dos":
        return _dos(tool, words, k)
    grammar = variant or tool
    lines: list[Given] = []
    children: list[tuple[int, int, Where]] = []
    source = Exact(words, k)
    at, operands, stdin = 0, grammar.operands, grammar.stdin
    # else an option after `--` is still read: su hands the words after its user to its shell (`su -- root -c id`)
    ends = any(s.kind in ("argv", "line") or _runs(s) for s in operands)
    for arg in arguments(tool.names[0], tool, source, grammar, ends=ends):
        w = arg.words[0]
        if arg.index < 0:
            if var := next((v for v in tool.variants if arg.option in v.names), None):
                operands, stdin = var.operands, var.stdin
            s = arg.slot
            if s is not None and s.kind == "argv":
                children.append((w + 1, source.command(w + 1), s.where or "here"))
                continue
            if s is None or arg.value is None:
                continue
            v, off = arg.words[-1], len(words[arg.words[-1]]) - len(arg.value)
            if runs := _runs(s):
                how = "stdin" if arg.value == "-" else "program" if s.kind == "program" else "file"
                return _Read(tuple(lines), (), _first(lines, Program(how, runs, v, off)))
            m = SETTING.match(arg.value) if s.keys else None
            if s.kind == "line" or m is not None and s.keys.get(m.group(1).lower()) == "line":
                lines.append(Given(v, v + 1, off + (m.start(2) if m else 0), s.where or "here", s.shell))
            continue
        if variant is None and arg.index == 0 and (var := next((v for v in tool.variants if words[w] in v.names), None)):
            more = _read(name, words, w + 1, var)
            return _Read((*lines, *more.lines), more.children, _first(lines, more.program))
        s, at = operand_slot(operands, at, words[w])
        if s is not None and s.kind == "argv":
            return _Read(tuple(lines), ((w, len(words), s.where or "here"),), None)
        if s is not None and (runs := _runs(s)):
            return _Read(tuple(lines), (), _first(lines, Program("stdin" if words[w] == "-" else "file", runs, w, 0)))
        if s is not None and s.kind == "line":
            m = s.matches.compiled().fullmatch(words[w]) if s.matches else None
            off, stop = m.span(1) if m is not None and m.re.groups else (0, None)
            lines.append(Given(w, len(words) if s.repeat else w + 1, off, s.where or "here", s.shell, stop))
            if s.repeat:
                break
    reads = language(name) if stdin == "program" else None
    return _Read(tuple(lines), tuple(children),
                 _first(lines, Program("stdin", reads, len(words), 0) if reads else None))


def _tool(file: str) -> str:
    """The tool program file `file` is by its name, as a row names it (`psexec.py`) or without its program's suffix
    (`jwt_tool.py`); "" where no row does whose slots place a word, or the row is of a command that is the shell's own or itself
    runs programs."""
    stem, _, suffix = (name := command_name(file)).rpartition(".")
    named = next((n for n in (name, stem if suffix in SCRIPT_RUNNERS else "") if (r := row(n)) is not None and r.slots()), "")
    return "" if named in SILENT_COMMANDS or classed(named, (), "in-shell") or language(named) else named


@lru_cache(maxsize=4096)
def _resolve(words: tuple[str, ...], tools: bool) -> tuple[Invocation, ...]:
    out: list[Invocation] = []
    todo: list[tuple[int, int, Where, int | None, str]] = [(0, len(words), "here", None, "")]
    while todo:
        k, end, where, parent, tool = todo.pop()
        k += 0 if tool else command_start(words[k:end])
        if k < end:
            lines, children, ran = _read(name := tool or command_name(words[k]), words[:end], k + 1)
            todo += [(*child, len(out), "") for child in children]
            if tools and ran is not None and ran.how == "file" and (ran.runs != "shell" or words[ran.at].endswith(".sh")) \
                    and (tool := _tool(words[ran.at][ran.offset:])):
                todo.append((ran.at, end, "here", len(out), tool))
            out.append(Invocation(k, end, name, parent, where, lines))
    return tuple(out)


def resolve(words: Sequence[str], *, tools: bool = True) -> tuple[Invocation, ...]:
    """The invocations of the simple command of bash words `words`, each before those it runs, the chain of the first
    one it runs last; empty without a command word. `tools` False: no program file is read as the tool of its name."""
    return _resolve(tuple(map(str, words)), tools)


def likely(words: Sequence[str], word: int) -> bool:
    """Whether word `word` of the command of bash words `words` is a program file read as the tool of its name
    (`_tool`). The pod may hold another program there, so a row read past it lowers nothing."""
    return all(i.word != word for i in resolve(words, tools=False))


def given(name: str, args: Sequence[str], *, here: bool = False) -> tuple[Given, ...]:
    """The command lines command `name` is given in its arguments `args` (`Given`, by their places in `args`); `here`:
    only those a shell runs here (`su -c`, `eval`, `bash -c`, `cmd /c`), not on a remote, a target or as a program."""
    lines = _read(name, args, 0).lines
    return tuple(g for g in lines if g.where == "here" and g.shell != "none") if here else lines


def program(name: str, args: Sequence[str]) -> Program | None:
    """The program command `name` runs given its arguments `args`, by its place in them; None when it runs none, or one
    its row reads as text: a module or a class (`python3 -m x`, `java Main`)."""
    return _program(name, tuple(map(str, args)))


@lru_cache(maxsize=4096)
def _program(name: str, args: tuple[str, ...]) -> Program | None:
    return _read(name, args, 0).program


def stdin_of(name: str, args: Sequence[str]) -> Stdin | None:
    """What command `name` given its arguments `args` makes of its standard input: its program, or, where it runs none,
    what its row says, unless a file it is given takes the input's place (`crontab jobs`, `xargs -a x`)."""
    if (ran := program(name, args)) is not None:
        return "program" if ran.how == "stdin" else None
    out = r.stdin if (r := row(name)) is not None else None
    for arg in slots(name, args):
        if (s := arg.slot) is None or s.kind not in ("file", "wordlist") or arg.value is None:
            continue
        if arg.value in ("-", "/dev/stdin"):
            if s.role in ("list", "config") or s.kind == "wordlist":
                return "list"     # whatever other file it is given (`parallel -a - -a x`)
        elif s.role == out:
            out = None
    return out


def socket_of(name: str, args: Sequence[str], env: Callable[[], Env] | None = None) -> str | None:
    """The path of the socket by which client `name`, given `args`, reaches its server, then one of the machine the client
    runs on; None where a host is named, or neither. `env`: as `classed` takes it."""
    named = [(text, "socket" in a.slot.forms) for a in slots(name, args) if a.slot is not None and a.value
             for text in spelled(a.slot, a.value) or [a.value] * (a.slot.kind == "host" or "socket" in a.slot.forms)]
    return named[0][0] if named and all(own or _matches(_SOCKET, text, env) for text, own in named) else None


def own(words: Sequence[str]) -> tuple[tuple[str, int, int], ...]:
    """(name, first word, one past the last) of each invocation of the command of bash words `words`, to its program:
    the first that runs its command once per item (`fan-out`), which reads what that is given, else the last."""
    found = resolve(words)
    end = next((k for k, i in enumerate(found[:-1]) if (r := row(i.name)) is not None and "fan-out" in r.classes),
               len(found) - 1)
    return tuple((i.name, i.word, len(words) if k == end else found[k + 1].word + (
        program(i.name, words[i.word + 1:i.end]) is not None)) for k, i in enumerate(found[:end + 1]))


def tool_word(words: Sequence[str]) -> int:
    """Where the program of the command of bash words `words` stands (`own`): the word of its last part; `len(words)`
    when it has none."""
    parts = own(words)
    return parts[-1][1] if parts else len(words)
