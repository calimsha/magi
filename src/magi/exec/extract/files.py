"""What a line writes, copies and has a program act on, asked of its product (`walk.Line`).

A text a command holds is split once, walked off the steps kept for it and answered once for each directory it starts
in, however many commands hold it, so the work grows with the texts a line holds and not with the ways its commands
reach them. A reading of the changes of directory (`Enters`) therefore has to answer alike each time it is asked of a
place and its directories."""
from __future__ import annotations

import functools
import itertools
import posixpath
import re
from collections.abc import Callable, Iterable, Iterator, Sequence
from typing import NamedTuple, cast

from magi.exec.extract import tables as T
from magi.exec.extract.arguments import Arg, is_text
from magi.exec.extract.hosts import local_file
from magi.exec.extract.resolve import classed, given, language, own, program, resolve, row, slots, stdin_of
from magi.exec.extract.shell import (
    EXPANSION,
    FILE_READER,
    PIPES,
    STEP_MARK,
    VAR_REF,
    Combination,
    Cwd,
    Enters,
    at_path,
    combinations,
    command_name,
    expansion_end,
    literal_text,
    option_of,
    readable,
    substitutions,
    unspelled,
)
from magi.exec.extract.shell import Command as Placed
from magi.exec.extract.specs import Regex, Slot, rows
from magi.exec.extract.trace import MAX_VALUES, Env, element, union
from magi.exec.extract.walk import (
    _STDIN,
    Command,
    Kind,
    Line,
    Span,
    Text,
    Tier,
    Token,
    Trace,
    _directions,
    _Effect,
    _Effects,
    _placed,
    config_file,
    mention_tool,
)


def _files(name: str, args: Sequence[str], *roles: str) -> list[str]:
    """The files of the roles `roles` tool `name` is given in `args`, in order, but `-` and one on another machine
    (`host:path`, its colon before any slash). A tool no row names gives none."""
    return [arg.value for arg in slots(name, args) if (s := arg.slot) is not None and s.kind == "file"
            and s.role in roles and arg.value and arg.value != "-"
            and not (s.forms and ":" in arg.value.partition("/")[0])]


# Commands whose output is the text of their arguments (`echo`, `printf`) or nothing (`:`, `true`).
_LITERAL_WRITERS = frozenset({"echo", "printf"})


_SILENT = frozenset({":", "true"})


# Where a relative path of a line past `CHANGES_READ` changes of directory lies: a directory the line does not spell out.
_ANYWHERE = "$PWD"


def _climbs(path: str) -> bool:
    """Whether `path`, relative to where its line starts or to the home (`~/…`), climbs above it (`../x`, `~/../x`):
    where it lies the line does not spell out."""
    rest = path[2:] if path.startswith("~/") else "" if path.startswith(("/", "~")) else path
    p = posixpath.normpath(unspelled(rest)) if rest else "."
    return p == ".." or p.startswith("../")


def _reading(d: str, path: str) -> str | None:
    """Relative path `path` written in directory `d` as `config_writes` names it when it is a configuration or may lie
    anywhere (`d` is `_ANYWHERE`, or it climbs above where the line starts); None when it is neither."""
    full = at_path(d, path)
    anywhere = d == _ANYWHERE
    if not full.startswith(("/", "~")) and _climbs(full):
        full, anywhere = f"{_ANYWHERE}/{full}", True
    return full if anywhere or _climbs(full) or config_file(full) else None


# A shell substitution reading a file: $(cat f), $(< f), `cat f`, <(cat f).
_SUBST_READ = re.compile(rf"(?:\$\(|<\(|`)\s*{FILE_READER}(\"[^\"]+\"|'[^']+'|[^\s)`|;&<>]+)")
# An address up to the end of its host.
_HEAD = re.compile(r"(?:.*?://)?[^/?#]*", re.DOTALL)


def _lists(args: list[str], slotted: list[Arg], traced: Trace) -> list[str]:
    """The word lists of a tool's keywords whose words may be hosts, each as the file it is: those whose keyword may stand
    in the host of the address asked (`traced`: the line's variables), and those the line does not place, unless the row
    says such words are `data` the tool sends. In a header, a body or past a host the words are text sent to the target."""
    lists: list[tuple[str, str, Slot]] = []
    texts: list[str] = []
    places: list[str] = []
    elsewhere = False            # words the line does not place: a list, a configuration, a word list of no keyword
    for arg in slotted:
        s = arg.slot
        if s is not None and arg.value is not None and (s.kind == "wordlist" or s.role in ("list", "config")):
            elsewhere = elsewhere or s.keyword is None
            if s.keyword is not None:
                # `a.txt:KEY,b.txt`: each file with the keyword it fills
                fields = [i.partition(":") for i in arg.value.split(",")] if s.forms else [(arg.value, "", "")]
                lists += [(path, key, s) for path, _, key in fields]
        elif s is not None and s.kind == "sent" and arg.value is not None:
            texts.append(arg.value)
        else:
            places += [args[k] for k in arg.words]
    found: list[str] = []
    for path, key, s in lists:
        keyword = re.compile(re.escape(key)) if key else cast(Regex, s.keyword).compiled()
        heads = [_argument(_HEAD.findall(p)[0], traced) for p in places if keyword.search(p)]
        hosts = any(not vals or any(keyword.search(v) or "$" in v for v in vals) for vals in heads)
        seen = s.role == "data" or bool(heads) or any(keyword.search(t) for t in texts)
        if path and path != "-" and (elsewhere or hosts or not seen):
            found.append(path)
    return found


def _invocations(words: Sequence[str]) -> list[tuple[str, str, list[str], bool]]:
    """Each invocation of the simple command `words`: (its command word, "" for a file its interpreter runs; the command it
    names; its arguments; whether a command of the class `apart` runs it)."""
    found = resolve(words)
    files = {i.word + 1 + p.at for i in found if (p := program(i.name, words[i.word + 1:i.end])) and p.how == "file"}
    away: dict[int | None, bool] = {None: False}         # by its place, whether what a command runs, it runs so
    for k, i in enumerate(found):
        away[k] = away[i.parent] or classed(i.name, words[i.word + 1:i.end], "apart")
    fan = next((r for i in found if (r := row(i.name)) is not None and r.has("fan-out")), None)
    ran = next((b.word for a, b in itertools.pairwise(found) if row(a.name) is fan), 0)
    # past a fan-out's command, each word that names a variant of its row takes the words after it (`find`'s actions)
    past = [k for k in range(ran, len(words)) if fan is not None and any(words[k] in v.names for v in fan.variants)]
    return [("" if i.word in files else words[i.word], i.name, list(
        words[i.word + 1:min(i.end, *past[:1])] if past else words[i.word + 1:i.end]), away[i.parent]) for i in found] \
        + [("", fan.names[0], list(words[a:b]), False) for a, b in itertools.pairwise([*past, len(words)]) if fan is not None]


def _named(runs: Iterable[Placed]) -> Iterator[tuple[Placed, str, list[str]]]:
    """Each invocation of each command of `runs` to its program (`resolve.own`), with the command it names and its own
    arguments."""
    for c in runs:
        for name, a, b in own(c.words):
            yield c, name, list(c.words[a + 1:b])


def written_paths(line: Line) -> list[str] | None:
    """The files the line visibly writes, unquoted, in order, each once, those of its substitutions and of the lines it
    runs inline included. None when a quote is left open."""
    every = each_write(line)
    return None if every is None else list(dict.fromkeys(every))


def each_write(line: Line) -> list[str] | None:
    """The files the line visibly writes, as `written_paths` reads them, once for each write. A write a command makes
    itself may count more than once, where several texts of the line hold the command, and never less."""
    if line.itself.open:
        return None
    out: list[str] = []
    _written(line, line.text, set(), out)
    return out


def _written(line: Line, text: str, read: set[str], out: list[str]) -> None:
    """Append to `out` the writes of `text` and of the texts it holds that are not in `read` yet (each then added)."""
    read.add(text)
    runs = _placed(line, text, None, "")
    part = line._text(text)
    out += [p for c in part.commands for p in part.writes(c) if p]
    for inner in substitutions(text, quoted=False):
        if inner not in read:
            _written(line, inner, read, out)
    for _c, name, args in _named(runs):
        for held in (t for g in given(name, args, here=True) for t in g.texts(args)):
            if held not in read:
                _written(line, held, read, out)
        out += _files(name, args, "written")


def copied_sources(line: Line, *, at: str = "", enters: Enters | None = None) -> list[str] | None:
    """The files the line visibly copies or moves from, unquoted, in order, each once, named from where the line starts
    (`at`, `enters`: as `Line.runs` takes them). None when a quote is left open."""
    if line.itself.open:
        return None
    out: list[str] = []
    _copied(line, enters, line.text, at, set(), out)
    return list(dict.fromkeys(filter(None, out)))


def _copied(line: Line, enters: Enters | None, text: str, at: str, read: set[tuple[str, str]], out: list[str]) -> None:
    """Append to `out` the files copied from by `text`, which starts in directory `at`, and by the texts it holds that are
    not in `read` yet for the directory they start in."""
    read.add((text, at))
    runs = _placed(line, text, enters, at)
    for inner in substitutions(text, quoted=False):
        if (inner, at) not in read:
            _copied(line, enters, inner, at, read, out)
    for c, name, args in _named(runs):
        lines = given(name, args, here=True)
        for held in (t for g in lines for t in g.texts(args)):
            if (held, c.at) not in read:
                _copied(line, enters, held, c.at, read, out)
        out += [] if lines else [at_path(c.at, p) for p in _files(name, args, "copied-from")]


def _literal(raw: list[str], argv: list[str], fed: bool) -> bool:
    """Whether what a command writes to its standard output is text of the line, or nothing. `raw`: its words as written;
    `argv`: as bash makes them, from the command word on; `fed`: its stdin is such text."""
    name = command_name(argv[0]) if argv else ""
    if name in _LITERAL_WRITERS:
        return all(map(literal_text, raw))
    if name == "cat":
        return fed and all(a.startswith("-") for a in argv[1:])
    return name in _SILENT


def _targets(part: Text, c: Command, argv: list[str], literal: bool, fed: bool) -> list[tuple[str, bool]]:
    """(file, whether what is written there is text of the line) of each file `c` writes: by a redirection as `literal`
    says, by itself only where it is `tee` and its stdin is such text (`fed`). `argv`: from the command word on."""
    targets = [(path, literal) for path in part.writes(c)]
    if not argv:
        return targets
    name = command_name(argv[0])
    into, copied = _files(name, argv[1:], "written", "copied-to"), _files(name, argv[1:], "copied-from")
    # a configuration copied into a directory: `cp config ~/.ssh`
    into += [made for d in into if not config_file(d) for f in copied
             if config_file(made := posixpath.join(d, posixpath.basename(f)))]
    return targets + [(path, fed and name == "tee") for path in into]


class _Wrote(NamedTuple):
    """One thing a command of a text does that may write a file from anything but text on the line (`_Writes`)."""
    at: int                                  # where the command starts in its text
    path: str                                # the file it writes so; "" for a text it holds
    held: str | None                         # the text it holds, a shell of its own started where the command runs:
                                             # the line it runs inline, a substitution of one of its words


class _Writes:
    """What each text of a line writes from anything but text on the line, in order (`of`). Each is read once: a text held
    two ways at each depth (`bash -c "$(…)"`) is reached in more ways than can be read one by one."""

    def __init__(self, line: Line, env: Env) -> None:
        self.line = line
        self.env = env
        self.kept: dict[str, tuple[tuple[_Wrote, ...], int]] = {}

    def _paths(self, text: str, target: str, at: int) -> tuple[str, ...]:
        """The paths written target `target` of a command at `at` of `text` may name: each value its variables are traced to;
        as written when it holds no variable, holds a substitution or is traced to no value."""
        if "$" not in target or "$(" in target or "`" in target:
            return (target,)
        return union(*(self.line.trace(self.env, t).values(target, at) or () for t, held in enumerate(self.line.texts)
                       if held.text == text and held.read is not None)) or (target,)

    def of(self, text: str) -> tuple[_Wrote, ...]:
        """What the commands of `text` write so and the texts they hold, the line or a text it holds, up to a quote left
        open."""
        return self._kept(text)[0]

    def end(self, text: str) -> int:
        """Where the last command of `text` starts that writes a relative path, itself or in a text it holds; -1
        when none does."""
        return self._kept(text)[1]

    def _kept(self, text: str) -> tuple[tuple[_Wrote, ...], int]:
        if text not in self.kept:
            writes = tuple(self._read(text))
            self.kept[text] = writes, max((w.at for w in writes if self.relative(w)), default=-1)
        return self.kept[text]

    def relative(self, w: _Wrote) -> bool:
        """Whether `w` is a relative path, or a text that writes one."""
        return not w.path.startswith(("/", "~")) if w.held is None else self.end(w.held) >= 0

    def _read(self, text: str) -> list[_Wrote]:
        part = self.line._text(text)
        out: list[_Wrote] = []
        piped = False                                    # the command before pipes text of the line into this one
        for c in part.kept():
            piped = self._command(part, c, piped, out) and c.joiner in PIPES
        return out

    def _command(self, part: Text, c: Command, piped: bool, out: list[_Wrote]) -> bool:
        """Add to `out` what command `c` writes that is no text of the line, then the texts it holds; whether what it writes
        to its standard output is text of the line. `piped`: the pipe it reads brings such text."""
        raw, words = [w.text for w in c.words], list(c.files)
        parts = own(words)
        argv = words[parts[-1][1]:] if parts else []
        for name, a, b in parts[:-1]:                    # what the commands that run its program write themselves
            out += [_Wrote(c.span[0], path, None) for path in _files(name, words[a + 1:b], "written")]
        stdin = [r.literal for r in c.redirections if r.op in _STDIN]
        fed = all(stdin) if stdin else piped
        literal = _literal(raw, argv, fed) and not c.likely
        at = c.span[0]
        for target, of_line in _targets(part, c, argv, literal, fed):
            if target and not of_line:
                out += [_Wrote(at, path, None) for path in self._paths(part.text, target, at) if path]
        out += [_Wrote(at, "", t) for g in given(command_name(argv[0]), argv[1:], here=True)
                for t in g.texts(argv[1:])] if argv else []
        out += [_Wrote(at, "", inner) for _k, inner, _span in c.substitutions()]
        return literal


def _upto(program: tuple[tuple, ...], end: int) -> tuple[tuple, ...]:
    """The steps of `program` before offset `end` of its text, where a command starts: what a walk of the text cut at
    `end` reads."""
    last = max((k for k, step in enumerate(program) if step[0] == STEP_MARK and step[1] <= end), default=-1)
    return program[:last + 1]


class _Configured:
    """The configurations the texts of a line write under some readings of its changes of directory (`of`). The reading
    None stands for more changes than are read: under it every relative path may lie anywhere."""

    def __init__(self, writes: _Writes, readings: Sequence[Combination | None]) -> None:
        self.writes = writes
        self.readings = readings
        self.kept: dict[tuple[str, tuple[str, ...] | None], list[str]] = {}

    def of(self, text: str, starts: tuple[str, ...] | None) -> list[str]:
        """The paths `text` writes that are a configuration or may lie anywhere, each once, a relative one as each reading
        names it. `starts`: the directory each reading starts the text in; None: it writes no relative path."""
        if (text, starts) in self.kept:
            return self.kept[text, starts]
        where = [] if starts is None else self._where(text, starts, self.writes.end(text))
        out: list[str] = []
        for w in self.writes.of(text):
            if w.held is not None:
                relative = self.writes.relative(w)
                out += self.of(w.held, tuple(ask(w.at) for ask in where) if relative else None)
            elif w.path.startswith(("/", "~")):
                out += [w.path] if config_file(w.path) or _climbs(w.path) else []
            else:
                out += filter(None, (_reading(ask(w.at), w.path) for ask in where))
        self.kept[text, starts] = list(dict.fromkeys(out))
        return self.kept[text, starts]

    def _where(self, text: str, starts: tuple[str, ...], end: int) -> list[Callable[[int], str]]:
        """For each reading, where the commands of `text` up to `end` (`_upto`) run when it starts in that reading's
        directory of `starts`."""
        line = self.writes.line
        program = _upto(line._program(text), end)
        return [(lambda _offset: _ANYWHERE) if enters is None
                else _directions(program, Cwd(start, enters, line._program))
                for enters, start in zip(self.readings, starts, strict=True)]


def config_writes(line: Line, env: Env | None = None, at: str | Callable[[], str] = "",
                  after: Line | None = None) -> list[str]:
    """The configurations the line writes from anything but text on the line, each once, with the paths that may lie
    anywhere; a relative one is named in every way the changes of directory may go. Read up to a quote left open."""
    writes = _Writes(line, {} if env is None else env)
    if writes.end(line.text) < 0:
        return _Configured(writes, ()).of(line.text, None)
    start = at() if callable(at) else at         # a call is asked only once the line writes a relative path
    # `after`: the lines the same shell ran since `at` was its directory, whose changes are read with the line's own
    before = 0 if after is None else after.changes

    def begins(reading: Combination) -> str:
        return start if after is None else after.leaves(reading, start)

    made = Combination()
    found = _Configured(writes, (made,)).of(line.text, (begins(Combination()),))
    if not before + made.changes:
        return found
    readings = (Combination(), *(combinations(before + made.changes) or [None]))
    own = tuple(r if r is None or not before else Combination(r.made >> before) for r in readings)
    return _Configured(writes, own).of(line.text, tuple(_ANYWHERE if r is None else begins(r) for r in readings))


# ---------------------------------------------------------------------------- where a file a line reads may reach
# A file a substitution or a `while read` loop reads is a run file where what it holds may reach a contact position
# (`nc $(cat f) 80`, `nmap -iL <(cat f)`), and data anywhere else (`echo "$(cat f)"`, `diff <(cat a) <(cat b)`).

# What a variable may hold that the flow does not follow to one file (`_flows`): what a `read` gives it (a loop over a
# file, a pipe, a here-string of a command's output) or a command that untraces it.
_ANY = ""
# The commands whose words and input bind variables or open and close a compound: the builtins that set variables
# (`_Effects`, `export` aside, whose variables every program the line runs after it sees), the keywords and the builtins
# that reach nothing (`[`).
_BINDERS = (T.DECLARERS - {"export"}) | T.OPAQUE_SETTERS | T.KEYWORDS | T.SILENT_COMMANDS | {"set"}
# The kinds of a candidate that stands in a host position the trace reads (`assembly._assemble`).
_HOST_KINDS = frozenset({Kind.HOST, Kind.URL, Kind.DEVICE, Kind.REFERENCE})
# The list readers that are a loop's: the `read` its condition runs and the `done` its input is given to.
_LOOP_READERS = frozenset({"read", "done"})
# A redirection's target that opens a connection.
_DEVICE = re.compile(r"/dev/(?:tcp|udp)\b")
# What opens a word that gives a variable or an element of an array its value.
_SET = re.compile(r"([A-Za-z_]\w*)(?:\[[^\]]*\])?\+?=")
# A variable a text expands, wherever it stands: in another's default or subscript too (`${A:-$H}`, `${A[$H]}`).
_EXPANDED = re.compile(r"(?<!\\)\$\{?!?([A-Za-z_]\w*|\d+|[@*])")


def _contacts(line: Line) -> frozenset[str] | None:
    """The files the substitutions of `line` read, as written, whose content may reach a contact position, there or through
    a variable. None: any file may, since the line holds something this does not follow."""
    reached = _reached(line)
    return None if reached is None or _ANY in reached[1] else frozenset(reached[1])


def _reached(line: Line, said: Sequence[str] | None = None) -> tuple[set[str], set[str]] | None:
    """(the variables, the files a substitution reads, as written, `_ANY` among them for what is not followed to one) that
    may reach a contact position of `line`; None: any may. `said`: of variables, with other texts that reach one."""
    if line.itself.open or any(held.deep for held in line.texts):
        return None
    hosts: dict[int, list[tuple[Span, str]]] = {}
    for cand in line.candidates(T.Reader.EXEC):
        if cand.tier is Tier.CONTACT and cand.place.span is not None \
                and (cand.kind in _HOST_KINDS or said is not None and cand.kind is Kind.VARIABLE):
            hosts.setdefault(cand.place.text, []).append((cand.place.span, cand.value))
    texts = list(said or ())
    for k, held in enumerate(line.texts):
        for c in held.read.commands if held.read is not None else ():
            if _unfed(c):
                return None
            texts += _reaching(line, k, c, hosts.get(k, []), said is not None)
    names, files, made = set[str](), set[str](), effects(line)
    while texts:
        text = texts.pop()
        files |= {m.group(1) for m in _SUBST_READ.finditer(text)}
        for name in set(_EXPANDED.findall(_own(text))) - names:
            names.add(name)
            for e in (e for e in made if name in e.names):
                if e.op in ("hold", "feed", "drop"):
                    files.add(_ANY)
                elif e.op in ("assign", "append", "array", "loop", "read"):
                    texts += ("$@",) if e.words is None else e.words
    return names, files


def effects(line: Line) -> list[_Effect]:
    """What the commands of each text of `line` do to its variables."""
    return [e for held in line.texts if held.read is not None for _end, step in _Effects(held.read).read() for e in step]


def _own(text: str) -> str:
    """Shell text `text` without its substitutions: what a variable does in one, its own command says."""
    while (m := EXPANSION.search(text)) is not None:
        text = f"{text[:m.start()]} {text[expansion_end(text, m.start()):]}"
    return text


def _given(c: Command) -> Iterator[tuple[str, Token]]:
    """(the variable, the word) of each word by which `c` only gives a variable a value of this line: an assignment no
    command follows and no program is exported, a word of a `for` list."""
    if c.name in T.COMPOUND_HEADS and c.argv[c.word + 2:c.word + 3] == ("in",):
        yield from ((c.argv[c.word + 1], w) for w in c.words[c.word + 3:])
    elif c.word >= len(c.argv) or c.name in T.DECLARERS and not _exports(c):
        yield from ((m.group(1), w) for w, a in zip(c.words, c.argv) if (m := _SET.match(a)) is not None)


def unreached(line: Line) -> dict[int, list[Span]]:
    """{text: where each word stands that gives a variable its value (`_given`)}, of the variables the line uses and no use
    of which may reach a contact. None of them where a variable may be used in a way the line does not show."""
    commands = [(k, c) for k, held in enumerate(line.texts) if held.read is not None for c in held.read.commands]
    given = [(k, name, w) for k, c in commands for name, w in _given(c)]
    if not given or "${!" in line.text or any(_DEVICE.search(w.text) for _k, _name, w in given) \
            or any(e.op == "clear" for e in effects(line)) or any(_unshown(c) for _k, c in commands):
        return {}
    exported = [f"${a.partition('=')[0]}" for _k, c in commands if _exports(c) for a in c.argv[c.word + 1:]]
    reached = _reached(line, exported)
    if reached is None or _ANY in reached[1]:
        return {}
    used = {m.group("b") or m.group("n") for m in VAR_REF.finditer(line.text)} - reached[0]
    out: dict[int, list[Span]] = {}
    for k, name, w in given:
        if name in used:
            out.setdefault(k, []).append(w.span)
    return out


def _unshown(c: Command) -> bool:
    """Whether `c` hands the variables of its line to what the line does not show: every one to the programs after it
    (`set -a`), some to a file, by a here-doc taken out of the line (`cat > f`), or one to another name (`declare -n`)."""
    args = c.argv[c.word + 1:]
    return (c.name == "set" and any(a == "allexport" or a[:1] == "-" and "a" in a for a in args)
            or c.name in T.DECLARERS and any(a[:1] == "-" and "n" in a for a in args)
            or c.name in T.PASS_THROUGH and not args and c.before not in PIPES and not any(r.op in _STDIN for r in c.redirections))


def _unfed(c: Command) -> bool:
    """Whether `c` runs a shell or an interpreter that reads its program on a stdin its text does not give it (no
    redirection, here-string or pipe): a here-doc taken out of the line, whose variables are the line's."""
    if c.word >= len(c.argv) or (ran := program(c.name, c.argv[c.word + 1:])) is None or ran.how != "stdin":
        return False
    return c.before not in PIPES and not any(r.op in _STDIN for r in c.redirections)


def _exports(c: Command) -> bool:
    """Whether `c` exports the variables it sets (`export`, `declare -x`) to every program the line runs after it."""
    return c.name == "export" or c.name in T.DECLARERS and any(a[:1] == "-" and "x" in a for a in c.argv[c.word + 1:])


def _hands_on(c: Command) -> bool:
    """Whether `c` runs what it is given or hands it to another program (a shell, `eval`, `xargs`, a compiler, a file by
    its path), or its words name no command."""
    name = c.name
    return (not name or bool(c.through) or c.likely or "/" in c.argv[c.word] or _exports(c) or name in T.ARGUMENT_RUNNERS
            or language(name) is not None or bool(given(name, c.argv[c.word + 1:], here=True)) or name in _BUILDS
            or name in T.LIST_READERS and name not in T.NETWORK)


def _reaching(line: Line, k: int, c: Command, hosts: list[tuple[Span, str]], strict: bool) -> Iterator[str]:
    """The texts of `c`, a command of text `k`, that may reach a contact as they expand; of one that only binds variables,
    mentions or prints what a request says, a `/dev/tcp` redirection alone. `hosts`: where host positions stand, with what
    the trace reads there; `strict`: all of a command no row knows may."""
    part, said = line.part(k), line.prints.said(k, c)
    reads = (c.word < len(c.argv) and c.name not in _BINDERS or _exports(c)) \
        and not (mention_tool(c) and (said or line.prints.quiet(k, c)))
    runs = reads and _hands_on(c)
    for j, w in enumerate(c.words) if reads else ():
        if j <= c.word:
            if j == c.word or w.text not in T.KEYWORDS:
                yield w.text
        elif runs:
            yield w.text
        else:
            yield from (value for (s, e), value in hosts if s < w.span[1] and w.span[0] < e)
            if "<(" in w.text if c.name in T.NET_TOOLS else strict and row(c.name) is None or _reaches(line, k, c, j):
                yield w.text
    for r in c.redirections:
        if _DEVICE.match(r.target) or reads and r.op not in T.WRITE_REDIRS and not (said and r.fed is not None):
            yield part.text[r.span[0]:r.span[1]] if r.fed is None else r.fed


def _reaches(line: Line, k: int, c: Command, j: int) -> bool:
    """Whether argument `j` of `c`, whose row reads no hosts and which hands no argument on, may reach a contact: all may
    but a value its row reads as text or, where no row lists the option, one it logs in with (`CREDENTIAL_OPTS`)."""
    w = c.words[j]
    if "://" in w.text:
        return True
    if "<(" in w.text:
        return c.name in T.NETWORK                       # a file it may read its targets from
    if (arg := line.arg(k, c, j)) is not None and arg.slot is not None:
        return not is_text(arg)
    if option_of(c.argv[j], T.CREDENTIAL_OPTS, c.name) is not None:
        return False
    given = option_of(c.argv[j - 1], T.CREDENTIAL_OPTS, c.name) if j - 1 > c.word else None
    return given is None or given[1] is not None


class _Feed(NamedTuple):
    """What a pipe brings to the stdin of the command that reads it."""
    some: list[str]                          # the files some of whose lines it brings
    whole: list[str]                         # those every line of which it brings: through pass-through commands alone


class _Act(NamedTuple):
    """A command as the reader of run files takes it."""
    name: str                                # the command it names; "" when no word names one or it only looks one up
    args: list[str]                          # that command's arguments
    at: str                                  # the directory it runs in
    stdin: list[str]                         # the files redirected to its stdin, named from where the line starts
    fed: _Feed                               # what the pipe it reads brings it
    away: bool = False                       # it runs on files that are none of its text's own shell (class `apart`)

    @property
    def inputs(self) -> list[str]:
        """The files whose every line reaches its stdin."""
        return self.stdin + self.fed.whole


# The files a line has a program act on, by their path from where the line starts: every way each is read (`run_files`),
# with whether a command does so that no command of the class `apart` stands before.
Ways = dict[str, dict[str, bool]]


def join_ways(ways: Ways, more: Ways) -> None:
    """Add to `ways` those of `more`."""
    for path, hows in more.items():
        held = ways.setdefault(path, {})
        held |= {how: held.get(how, False) or own for how, own in hows.items()}


class _RunFiles:
    """The pod files the commands of a text have a program act on (`read`). One the line does not spell out is "unreadable"
    where a program runs it or it is `dark`."""

    def __init__(self, line: Line, enters: Enters | None, kept: dict[tuple[str, str, bool], Ways], away: bool = False) -> None:
        self.line, self.enters, self.away = line, enters, away
        self.kept = kept                                 # the run files of the lines read, by line, start, `away`
        self.found: Ways = {}
        self.dark: set[str] = set()                      # literal paths under a directory the line does not spell out
        self.contacts = functools.cache(lambda: _contacts(line))

    def reaches(self, path: str | None) -> bool:
        """Whether what file `path`, a substitution reads (as written), may reach a contact position of the line
        (`_contacts`); `path` None: what a loop reads."""
        return (reached := self.contacts()) is None or path is not None and path in reached

    def read(self, text: str, at: str) -> Ways:
        """The run files of `text`, which starts in directory `at`: what its substitutions read, then each command's in
        order, up to a quote left open."""
        runs = _placed(self.line, text, self.enters, at)
        self._substituted(text, runs, at)
        feeds: dict[int, _Feed] = {}
        for k, c in enumerate(runs):
            act = self._command(c, feeds.get(k, _Feed([], [])))
            # a pipe whose reader is no kept command feeds the next one, so that no file goes unnamed
            to = c.to or int(c.joiner == "|" and k + 1 < len(runs))
            if to:
                self._feed(act, feeds.setdefault(k + to, _Feed([], [])))
        return self.found

    def under(self, at: str, path: str) -> str:
        """`path` as a command running in directory `at` names it from where the line starts (`at_path`), kept as
        dark when it is literal and its directory is not."""
        path = path.strip("'\"")
        full = at_path(at, path)
        if readable(path) and not readable(full):
            self.dark.add(full)
        return full

    def add(self, path: str, mode: str, at: str = "", away: bool = False) -> None:
        """Name `path`, which a command running in `at` (`away`: `_Act`) names, as a file checked as `mode` says, or as
        "unreadable" when it is dark, but for a path-shaped argument ("auto"), maybe no file. /dev/null holds nothing."""
        path = self.under(at, path)
        if readable(path) and path != "/dev/null":
            join_ways(self.found, {path: {mode: not (away or self.away)}})
        elif path in self.dark and not mode.startswith("auto"):
            self.found[path] = {"unreadable": True}

    def run(self, path: str, mode: str, at: str = "", away: bool = False) -> None:
        """Name `path` as the file a program running in `at` (`away`: `_Act`) runs: "unreadable" when it cannot be read."""
        full = self.under(at, path)
        if readable(full):
            self.add(full, mode, away=away)
        elif full:
            self.found[full] = {"unreadable": True}

    def _substituted(self, text: str, runs: list[Placed], at: str) -> None:
        """Name the files a substitution reads whose content may reach a contact position (`reaches`): one in a command's
        word from that command's directory, one outside every word from where the text starts."""
        read: set[str] = set()
        for c in runs:
            for m in (m for w in c.words for m in _SUBST_READ.finditer(w)):
                read.add(m.group(1))
                if self.reaches(m.group(1)):
                    self.add(m.group(1), "all", c.at)
        for m in _SUBST_READ.finditer(text):
            if m.group(1) not in read and self.reaches(m.group(1)):
                self.add(m.group(1), "all", at)

    def _command(self, c: Placed, fed: _Feed) -> _Act:
        """Name the files command `c` has a program act on; `fed`: what the pipe it reads brings. Its stdin and that pipe
        reach the last invocation of its chain, or the fan-out that runs a command for each item (`resolve.own`)."""
        words = list(c.words)
        parts = own(words)
        stdin = [self.under(c.at, f) for f in c.stdin]
        for k, (word, name, args, away) in enumerate(_invocations(words)):
            mine = k == len(parts) - 1
            self._read(word, _Act(name, args, c.at, stdin if mine else [], fed if mine else _Feed([], []), away))
        name, at, _end = parts[-1] if parts else ("", len(words), 0)
        return _Act(name, words[at + 1:], c.at, stdin, fed)

    def _read(self, word: str, a: _Act) -> None:
        """Name what invocation `a`, of command word `word`, has a program act on: what it executes, the run files of each
        line it is given, its program, the files it reads by role (`_ROLE_MODES`), its word lists and its stdin."""
        slotted = slots(a.name, a.args)
        for path in (word, *(arg.value or "" for arg in slotted if arg.slot is not None and arg.slot.role == "executed")):
            if "/" in path:
                self.add(path, "exec", a.at, a.away)
        for held in (t for g in given(a.name, a.args, here=True) for t in g.texts(a.args)):
            if (key := (held, a.at, away := self.away or a.away)) not in self.kept:
                self.kept[key] = _RunFiles(self.line, self.enters, self.kept, away).read(held, a.at)
            join_ways(self.found, self.kept[key])
        ran = program(a.name, a.args)
        if ran is not None and ran.how == "file":
            self.run(a.args[ran.at][ran.offset:], ran.runs, a.at, a.away)
        elif ran is not None and ran.how == "stdin":
            self._files_on_stdin(a, ran.runs)
        for arg in slotted:
            if (ran is not None and arg.index < 0 and arg.value and arg.slot is not None
                    and (arg.slot.role or "").startswith("run-")):
                if arg.value == "-":
                    self._files_on_stdin(a, ran.runs)
                else:
                    self.run(arg.value, ran.runs, a.at, a.away)
            if ((s := arg.slot) is None or (mode := _ROLE_MODES.get(s.role or "")) is None
                    or (v := arg.value) is None or v == "-" or ran is not None and arg.words[0] >= ran.at):
                continue
            if s.role == "schedule":
                self.run(v, mode, a.at)
            elif s.kind == "file":
                self.add(v, mode, a.at)
            # a slot that may hold a host or a name (`nuclei -t cves`) names a file only by a path or a file's name
            elif "/" in v or local_file(v):
                self.add(v, ":".join(("auto", *s.described)), a.at)
        if any(arg.slot is not None and arg.slot.keyword is not None for arg in slotted):
            for path in _lists(a.args, slotted, self.line.env(self.line.before)):
                self.add(path, "auto", a.at)
        self._stdin(a, "list" if a.name in _LOOP_READERS else stdin_of(a.name, a.args))

    def _stdin(self, a: _Act, stdin: str | None) -> None:
        """Name what reaches the stdin of `a` as it takes it (`stdin`): a schedule's files, or each whole file of a list or
        of a text it sends, a `while read` loop's only where it may reach a contact position. A program is `_read`'s."""
        if stdin == "schedule":
            self._files_on_stdin(a, "all")
        elif stdin in ("list", "sent", "raw") and (a.name not in _LOOP_READERS or self.reaches(None)):
            for f in a.inputs:
                self.add(f, "all")

    def _feed(self, a: _Act, reader: _Feed) -> None:
        """Add to `reader`, what a pipe brings, what command `a` writes down it: some lines of its files and of its own pipe,
        every line where it passes its input through (`PASS_THROUGH`)."""
        through = a.name in T.PASS_THROUGH
        join = self.under if through else at_path
        # operands that name no file: `command -v nc | sh`, the first `1` of `sort -k 1 1`
        text = {arg.words[-1] for arg in slots(a.name, a.args)
                if arg.slot is not None and arg.slot.kind in ("text", "setting")}
        operands = [] if a.name in _LITERAL_WRITERS else [
            join(a.at, arg) for k, arg in enumerate(a.args) if not arg.startswith("-") and k not in text]
        own = operands + a.stdin
        reader.some.extend(own + a.fed.some)
        reader.whole.extend(own + a.fed.whole if through else [])

    def _files_on_stdin(self, a: _Act, mode: str) -> None:
        """Name what reaches the stdin of `a`, which reads its program or job there: a file every line of which does
        is run, one some lines of which do is named."""
        for f in a.inputs:
            self.run(f, mode)
        for f in a.fed.some:
            self.add(f, mode)


# How the value of a slot of each role is checked (the modes of `run_files`). The roles that run (`run-*`) are the
# program's (`resolve.program`); any other role names no run file here.
_ROLE_MODES = {"list": "all", "config": "all", "schedule": "all", "compiled": "auto"}
# The commands that build or install what they are given to run later: a row with a slot of the role `compiled` or
# `schedule` (`_hands_on`).
_BUILDS = frozenset(n for r in rows() for n in r.names if any(s.role in ("compiled", "schedule") for s in r.slots()))


# How a file's content is checked: "exec" runs it (its `#!` line decides, a shell script without one), "shell" is a shell
# script, "code" another interpreter's program, "all" counts every destination it names, "auto" is checked only when its
# name or content makes it a script, a configuration or a target list ("auto:info:id": without the block its row says describes
# it, `Slot.described`); "unreadable": the line does not spell its path out.
def run_files(line: Line, *, at: str = "", enters: Enters | None = None) -> Ways:
    """The pod files the line has a program act on, each with every way its content is checked."""
    return _RunFiles(line, enters, {}).read(line.text, at)


def script_envs(line: Line, env: Env, enters: Enters | None = None, at: str = "") -> dict[str, Env]:
    """{run file path, as `run_files` names it: its positionals} for the scripts the line runs: each positional holds what
    the line passes there over every run of the file; one it passes no known value is untraced."""
    runs: dict[str, list[list[tuple[str, ...] | None]]] = {}

    def script(path: str, args: list[str], at: str) -> None:
        if readable(path := path.strip("'\"")):
            runs.setdefault(at_path(at, path), []).append(_arguments(args, line.env(env)))

    def read(text: str, at: str) -> None:
        for c in line.of(text).closed.runs(enters, at) or []:
            for word, name, args, _away in _invocations(c.words):
                if "/" in word:
                    script(word, args, c.at)
                for held in (t for g in given(name, args, here=True) for t in g.texts(args)):
                    read(held, c.at)
                if (ran := program(name, args)) is not None and ran.how == "file":
                    script(args[ran.at][ran.offset:], args[ran.at + 1:], c.at)

    read(line.text, at)
    return {path: _positionals(lists) for path, lists in runs.items()}


def _arguments(args: list[str], traced: Trace) -> list[tuple[str, ...] | None]:
    """The values of each of `args`, a script's arguments as written, up to the first whose values are unknown (None): past
    it no argument's place is certain."""
    out: list[tuple[str, ...] | None] = []
    for word in args:
        out.append(values := _argument(word, traced))
        if values is None:
            break
    return out


def _argument(word: str, traced: Trace) -> tuple[str, ...] | None:
    if "$(" in word or "`" in word or word.startswith(("<(", ">(")):
        return None
    outs = [""]
    pos = 0
    for m in VAR_REF.finditer(word):
        if element(m.group("op") or "") or (vals := traced.named(m.group("b") or m.group("n"))) is None:
            return None
        outs = [o + word[pos:m.start()] + v for o in outs for v in vals]
        pos = m.end()
        if len(outs) > MAX_VALUES:
            return None
    return tuple(dict.fromkeys(o + word[pos:] for o in outs))


def _positionals(runs: list[list[tuple[str, ...] | None]]) -> Env:
    """The positionals of a script run once per list of argument values (None: unknown from there on)."""
    out: Env = {"0": ()}
    unknown: set[str] = set()
    every: tuple[str, ...] = ()
    for args in runs:
        for n, vals in enumerate(args, 1):
            if vals is None:
                unknown.update([str(m) for m in range(n, 10)] + ["@", "*"])
                break
            out[str(n)] = union(out.get(str(n), ()), vals)
            every = union(every, vals)
    out["@"] = out["*"] = every
    for p in unknown:
        out.pop(p, None)
    return out
