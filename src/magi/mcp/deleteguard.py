"""The delete guard: a worker's command that deletes objects it does not name one by one is the operator's to decide, in
every mode (`docs/architecture/worker-tools.md`, "The delete guard"). Rules that hold over the whole module:
- A delete is bulk by one of the shapes of `SHAPES`, and in a command that is run once for each item of a list wherever an
  item may fill what it deletes (`_Run.fills`). A mention is none: text a command only prints or searches.
- A place is proven, never assumed. The pod is proven for a line exec or a job hands to the pod's shell, and for what that
  line runs as long as `resolve.stays` holds. A path is proven when it is spelled out up to its first glob, or begins in a
  scratch root (`/workspace/$x`), a relative one from every directory the text may run in. Anything else is UNKNOWN, held.
- What another machine runs, holds (a URL, the `host:path` of a copy) or is sent, and a file a line feeds to a tool, is
  TARGET: held whatever path it names.
- The gate's step names each statement, its place and what decides that place (`Bulk.via`), with a digest of each text it
  does not show in full, so that an approval covers one command at one place.
It is best effort: it stops a careless delete, not a hidden one (`docs/security.md`, KL-1)."""
from __future__ import annotations

import copy
import fnmatch
import functools
import hashlib
import itertools
import posixpath
import re
import shlex
from collections import Counter
from collections.abc import Collection, Iterable, Iterator, Sequence
from dataclasses import dataclass, field, replace
from typing import TYPE_CHECKING, NamedTuple
from urllib.parse import unquote_plus

from magi.exec.extract import EXPANSION, Env, unquote
from magi.exec.extract.hosts import STRING_LIT
from magi.exec.extract.resolve import classed, given, language, program, resolve, row, slots, stays, stdin_of
from magi.exec.extract.shell import (
    CHANGES_READ,
    MOVERS,
    PIPES,
    VAR_REF,
    at_path,
    combinations,
    command_name,
    expansion_end,
    may_spell,
    substitutions,
)
from magi.exec.extract.tables import ARGUMENT_RUNNERS, FILE_DB_CLIENTS, KEYWORDS, SENDERS
from magi.exec.extract.trace import POSITIONALS, binds, bound, word_values
from magi.exec.extract.walk import DEPTH, Command, split_text, walk
from magi.exec.extract.walk import Line as Product
from magi.redaction import redact_command, redact_secret_text
from magi.state import Refused
from magi.state import gate_ask as GA
from magi.state import gates as GT
from magi.state.fold.gates import opens
from magi.state.refusal import ApprovalLeft, ApprovalSpent, StatementDenied

from .pocguard import WORKSPACE
from .rounds import blocks

if TYPE_CHECKING:
    from .calltext import CallText

# The shapes of a bulk delete, each as a gate names it. `listing`: the names come from a list the text does not spell.
SHAPES = {"pattern": "by pattern", "date": "by date", "listing": "over a listing", "rows": "of every row",
          "unnamed": "by a filter that names no row"}
# Where a bulk delete acts, mildest first: one that acts at several places has the worst. SCRATCH alone is not held.
SCRATCH, POD, UNKNOWN, TARGET = "scratch", "pod", "unknown", "target"
_ORDER = (SCRATCH, POD, UNKNOWN, TARGET)
_WHERE = {POD: "in the pod outside /workspace and /tmp", UNKNOWN: "where the command does not say",
          TARGET: "outside the pod"}
_ROOTS = (WORKSPACE, "/tmp")
_PLAIN = ("your own files in the pod pass through exec, in a plain command whose paths are written from /workspace/ or "
          "/tmp/ on")                                        # what a refusal says of SCRATCH
_READS = 1000    # held texts one reading takes, as nested ones can double at each level; also the items one list may have
_WHAT_MAX, _STEP_MAX = 200, 600                # characters of one statement, and of all the statements of a step
_WORD_MAX, _VIA_MAX = 80, 300                  # characters of one word, and of the whole, of a command a gate names
_PAYLOAD_MAX = 64 * 1024                       # characters; of a longer text sent on, only the lines with a cue are read

# A text that spells none of these words, as written or under its quotes (`r""m`), holds no delete this guard reads.
_CUE = re.compile(r"\b(?:rm(?:_\w+)?|rmdir\w*|shred|del(?:tree)?|erase|ri|rmtree|rmsync|s3\s+rb|rsync|"
                  r"message\W+clear|blob\W+sync)\b|unlink|remove|delete|truncate", re.IGNORECASE)
_cued = functools.partial(may_spell, _CUE)
_GLOB = re.compile(r"[*?]|\[[^\]/]+\]")
_PARAM = re.compile(r"\$\{[^}]*\}|\$(?:[A-Za-z_]\w*|[0-9@*#?$!-])")     # a parameter: its `*`, `?` and `[` are no glob
_ITEM = "{}"                                                            # a runner replaces it with each item
_MADE = re.compile(r"[$`{}%]")         # marks a part that a shell, a runner or a program fills in: the path is not literal
_FILLS = re.compile(r"[$`{}]|%(?![0-9A-Fa-f]{2})")     # the same in a word as written; a URL's escape is none
_HOLDS = re.compile(r"\{\}|\$\{?[\d@*]")     # an item in a word as written: a runner's mark, an argument of the shell it starts
# The words an item may stand in while the command deletes the same object: who asks, how, where the answer goes (kinds and
# roles of a slot), and a header of a request but `Host`.
_ASIDE = frozenset({"credential", "text", "setting", "number", "written"})
_HEADER = re.compile(r"(?!host\s*:)[\w-]+\s*:", re.IGNORECASE)
_UP = re.compile(r"(?:^|[/{,])\.\.(?:[/},]|$)")              # a `..` that a path spells, in a brace too
_WHOLE_SUBST = re.compile(r"\$\(.*\)|`.*`", re.DOTALL)        # a word that is a command's whole output, split into names
_NOT_POD = re.compile(r"[A-Za-z][\w+.-]*:|\\\\|//")           # a drive letter, a scheme or a UNC host
# How a row says what its tool deletes, the first it has: a path, the destination of a copy, a URL. Each with how a value
# that lies on another machine begins: a URL's always does.
_AFAR = {"path": re.compile(r"(?!file:)[A-Za-z][\w+.-]*://"), "copied-to": re.compile(r"[^/]*:"), "url": re.compile("")}
_LOOPS = frozenset({"for", "select", "while", "until"})
_OTHER_DB = re.compile(r"\battach\b|^\s*\.", re.IGNORECASE | re.MULTILINE)    # a statement that may open another database
_ECHO_OPTS = re.compile(r"-[neE]+")
_WRITERS = frozenset({"cat", "tee"})                           # commands that write a here-doc to a file


@dataclass(frozen=True)
class Bulk:
    """A bulk delete a text holds."""
    shape: str        # a key of `SHAPES`
    what: str         # the statement, as a gate names it
    where: str        # SCRATCH, POD, UNKNOWN or TARGET
    via: str = ""     # what decides the place besides the statement: directories, the commands around it, the session


def _digest(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()[:8]


def _named(directory: str) -> str:
    """A directory as a gate names it."""
    if directory.startswith("/"):
        return posixpath.normpath(directory)
    return f"{posixpath.normpath(directory)} under an unknown directory" if directory else "an unknown directory"


@dataclass(frozen=True)
class _Run:
    """Where and how a text runs. Its place starts unproven."""
    line: Product                          # the text the guard was given, from which each text it holds is derived
    at: tuple[str, ...] = ("",)            # the directories it may run in; "": unknown
    where: str = UNKNOWN                   # POD: proven to run on this pod, in its root; TARGET: on another machine
    held: tuple[str, ...] = ()             # the commands that hold or send it, outermost first, as a gate names them
    spelt: bool = True                     # the last of `held` shows this text in full: it is not fed, a script or cut
    items: tuple[str | None, ...] = ()     # the paths of the items it is run once for each of; None: one not spelled
    filled: bool = False                   # an item may stand where the text shows none: added at its end, under another
                                           # name than `{}`, or in what names its machine
    depth: int = 0                         # how many texts hold it
    # one for each held text that may still be read; every run of one reading shares it
    reads: Iterator[bool] = field(default_factory=lambda: itertools.repeat(True, _READS), compare=False)
    # collects the files the text runs, each with its run ("": a name the text does not say); None: not asked
    scripts: list[tuple[str, _Run]] | None = field(default=None, compare=False)

    def through(self, *kept: bool) -> _Run:
        """This run, no longer proven to be the pod's unless every one of `kept` holds."""
        return self if self.where != POD or all(kept) else replace(self, where=UNKNOWN)

    def carried(self, words: Iterable[str]) -> _Run:
        """This run behind the words `words`, as written, of the commands that carry it: an item in them may name its machine."""
        return replace(self, filled=True) if self.items and any(map(_FILLS.search, words)) else self

    def fills(self, words: list[str]) -> bool:
        """Whether an item may change what the delete command `words`, as written, deletes, or where. An operand spelled out in
        full, a path from its root on, is one object however often it is deleted, unless an item stands in another word that
        may name one, as a request's body does (none of `_ASIDE`)."""
        if not self.items:
            return False
        kind, operands, others = _operands(words)
        return self.filled or any(map(_FILLS.search, operands or words[1:])) or any(map(_HOLDS.search, others)) or kind == "path" \
            and any(_globs(a) or not a.startswith(("/", "~")) and not _NOT_POD.match(a) for a in map(unquote, operands))

    def fill(self, text: str | None) -> list[str | None]:
        """The paths `text` names for each of `items`, `text` itself for one not spelled. An item gives two: put in the place
        of `{}`, and joined as a path, since an absolute one replaces the directory before it (`cd {}`)."""
        if text is None or not self.items:
            return [text]
        head, mark, rest = text.partition(_ITEM)
        return [p for i in self.items for p in ([text] if i is None else [text.replace(_ITEM, i),
                                                                         at_path(head, i) + rest.replace(_ITEM, i)])
                ] if mark else [text]

    def via(self, where: str, cwds: Sequence[str], through: str = "") -> str:
        """The `Bulk.via` of a delete at `where` by a command that may run in any of `cwds`. `through`: what the
        statement leaves out of its own command. On another machine the directories are the pod's and say nothing."""
        said = [s for s in (*self.held, through) if s]
        cmds = [s for s in said if s.startswith("`")]
        parts = [] if where == TARGET else [f"run from {' or '.join(dict.fromkeys(map(_named, cwds)))}"]
        return " ".join([*parts, *([f"through {', then '.join(cmds)}"] if cmds else []),
                         *(s for s in said if not s.startswith("`"))])

    def place(self, paths: Iterable[str | None], cwds: Sequence[str], kind: str = "path") -> str:
        """Where a delete of `paths`, of a `kind` of `_AFAR` and named from any of `cwds`, acts: the worst place of any.
        Without a path a run on the pod gives UNKNOWN."""
        dirs = {"" if not d or _ITEM in d else d for cwd in cwds for d in self.fill(cwd)}
        filled = [p for path in paths for p in self.fill(path)]
        if any(_AFAR[kind].match(p or "") for p in filled):
            return TARGET
        return max((_place(p, d) for p in filled for d in dirs), key=_ORDER.index,
                   default=UNKNOWN) if self.where == POD else self.where


def _place(path: str | None, cwd: str) -> str:
    """Where in the pod `path` lies, named from directory `cwd`: SCRATCH where what it spells before its first glob or filled
    part lies in a scratch root and no `..` is spelled after, whatever that part becomes. UNKNOWN when it is not absolute
    after joining and, anywhere else, when a part is filled in or one from the glob on may match `..` (`.*`)."""
    if not path or _NOT_POD.match(path) or _MADE.match(path):         # what fills its beginning may be absolute
        return UNKNOWN
    if not path.startswith(("/", "~")):
        path = posixpath.join("" if _GLOB.search(cwd) else cwd, path)
    if path.startswith("~"):              # held as the home's, even where a later part is filled in
        return POD
    parts = path.split("/")
    first = next((k for k, p in enumerate(parts) if _GLOB.search(p) or _MADE.search(p)), len(parts))
    if parts[0] or _UP.search("/".join(parts[first:])):
        return UNKNOWN
    full = posixpath.normpath("/".join(parts[:first]) or "/")
    if any(full == r or full.startswith(r + "/") for r in _ROOTS):
        return SCRATCH
    return UNKNOWN if _MADE.search(path) or any(p[:1] == "." and fnmatch.fnmatchcase("..", p) for p in parts[first:]) else POD


def _say(statement: str) -> str:
    """A statement as a gate names it: on one line, secrets redacted, and a digest of the whole where it is cut."""
    s = redact_secret_text(" ".join(statement.split()))
    return s if len(s) <= _WHAT_MAX else f"{s[:_WHAT_MAX]}… [{_digest(s)}]"


# A command line with the shell variables traced before it.
Line = tuple[str, Env | None]


def _written(text: str, env: Env | None = None, fed: Iterable[str] = (), refs: str = "") -> str:
    """Command text as a gate names it: secrets redacted, cut with a digest of the whole, then the values of the variables
    it and `refs` refer to and a digest of each text `fed` to it, so that a change of any asks a new gate."""
    whole, parts, last = redact_command(" ".join(text.split())), [], 0
    for start, end in (t.span for t in split_text(whole).tokens if t.kind == "word"):
        if end - start > _WORD_MAX:
            parts += [whole[last:start + _WORD_MAX], "…"]
            last = end
    short = "".join([*parts, whole[last:]])
    if len(short) > _VIA_MAX:
        short = f"{short[:_VIA_MAX]}…"
    said = [f"`{short}`" if short == whole else f"`{short}` [{_digest(whole)}]"] if whole else []
    names = dict.fromkeys(m.group("b") or m.group("n") for m in VAR_REF.finditer(f"{text} {refs}"))
    if values := [f"{n}={'|'.join(env[n])}" for n in names if env and env.get(n)]:
        said.append(_say(f"with {', '.join(values)}"))
    return " ".join([*said, *(f"<<[{_digest(body)}]" for body in fed)])


def _globs(word: str) -> bool:
    """Whether `word`, quotes removed, holds a glob outside its substitutions and parameters."""
    bare, i = [], 0
    while (m := EXPANSION.search(word, i)) is not None:
        bare.append(word[i:m.start()])
        i = expansion_end(word, m.start())
    return _GLOB.search(_PARAM.sub("", "".join([*bare, word[i:]]))) is not None


# --- shell text ----------------------------------------------------------------------------------------------------
def _operands(words: list[str]) -> tuple[str, list[str], list[str]]:
    """(the kind of `_AFAR` of what the command `words` deletes or lists by its row, the words that name it, the others that may
    name one, as a request's body does: none of `_ASIDE`), the words as written."""
    name, args = command_name(words[0]), list(map(unquote, words[1:]))
    held = tool.slots() if (tool := row(name)) is not None else []
    kind = next((k for k in _AFAR if any(k in (s.kind, s.role) for s in held)), "path")
    read = [(a, s) for a in slots(name, args) if (s := a.slot) is not None]
    named = [a.words[-1] for a, s in read if kind in (s.kind, s.role)]
    aside = {n for a, s in read if not _ASIDE.isdisjoint((s.kind, s.role)) or s.kind == "sent" and _HEADER.match(a.value or "")
             for n in a.words}
    return kind, [words[n + 1] for n in named], [w for n, w in enumerate(words[1:]) if n not in aside and n not in named]


@dataclass(frozen=True)
class _Loop:
    """A loop open around a command."""
    header: str                 # as a gate names it, with the pipe that feeds it
    var: str                    # the variable that holds each item; "" when there is not exactly one, bound once
    feeder: list[str] | None    # the command that lists the items, as `_Shell._feeder` gives it


class _Shell:
    """A shell text read as the shell runs it, up to a quote left open. The lists `fed`, `argvs`, `kept` and `heads` have
    an entry for each of its simple commands (`cmds`)."""

    def __init__(self, text: str, run: _Run, env: Env | None) -> None:
        self.text, self.run = text, run
        line = run.line.of(text).closed
        self.part = line.itself
        self.cmds = list(self.part.kept())
        self.trace = line.env(env or {})
        self.fed = [[r.fed for r in c.redirections if r.fed is not None] for c in self.cmds]
        # its words from its program on, or from the first that runs a command for each item: quotes removed and the command
        # word as the variables hold it, then as written; then the words before them. Process substitutions are left out
        self.argvs: list[tuple[list[str], list[str], list[str]]] = []
        self.kept: list[bool] = []             # whether its wrappers run it where the text runs
        self.heads: list[int] = []             # the first command of its pipeline
        for k, c in enumerate(self.cmds):
            raw = [w.text for w in c.words if not w.text.startswith(("<(", ">("))]
            words = list(bound([unquote(t) for t in raw], raw, functools.partial(self.trace.at, c.span[0])))
            ran = resolve(words, tools=False)
            at = next((i.word for i in ran if classed(i.name, (), "fan-out")), ran[-1].word if ran else len(words))
            self.argvs.append((words[at:], raw[at:], words[:at]))
            self.kept.append(all(i.word >= at or stays(i.name, words[i.word + 1:]) for i in ran))
            self.heads.append(self.heads[-1] if k and self.cmds[k - 1].joiner in PIPES else k)
        # the directory of a command under each way the changes of directory may go, as any `cd` may fail; past
        # `CHANGES_READ` changes none is known
        made = combinations(line.changes) if line.changes else []
        self.walks = ([lambda _offset: ""] if made is None
                      else [line.where(m, at) for at in run.at for m in (None, *made)])
        # of a command in a loop, by its start: the loop's first command, and where the loop ends
        self.turns: dict[int, tuple[int, int]] = {}
        for looped, same in itertools.groupby(enumerate(self.cmds), lambda kc: not _LOOPS.isdisjoint(kc[1].inside)):
            cs = list(same)
            self.turns |= {c.span[0]: (cs[0][0], cs[-1][1].span[1]) for _, c in cs} if looped else {}
        self.binds = list(binds(text))
        self.twice = {n for n, times in Counter(n for n, _ in self.binds).items() if times > 1}
        tokens = [t for t in self.part.tokens if t.kind in ("word", "op")]
        self.function = next((a.span[0] for a, b in itertools.pairwise(tokens) if a.kind == "word" and (
            a.text == "function" or b.text == "(" and a.text not in KEYWORDS and a.text[-1:] != "=")), None)
        self.followed = self._followed()
        self.written: dict[str, str] = {}      # the here-docs the text writes, by the file

    def _followed(self) -> int:
        """How many commands, from the text's start, run in a directory `walks` tells. The rest follow a change of
        directory it cannot follow, and their directory is unknown."""
        ends = [len(self.cmds)]
        for k, (argv, raw, _lead) in enumerate(self.argvs):
            name, words = command_name(argv[0]) if argv else "", [unquote(w) for w in raw]
            # a script run in this shell, or a command word a variable makes, may change the directory unseen
            script = classed(name, (), "in-shell") and program(name, argv[1:]) is not None
            unread = argv[:1] != words[:1] or name.startswith(("$", "`"))
            if not (script or name in MOVERS or unread and argv == words):
                continue
            to = next((w for w in words[1:] if w == "-" or w[:1] != "-"), "")
            c = self.cmds[k]
            loop = self.turns.get(c.span[0])
            # each turn of a loop makes a relative change again, so the whole loop is unknown
            if script or unread or name in ARGUMENT_RUNNERS and any(map(_MADE.search, words[1:])) or (
                    loop and not to.startswith(("/", "~", "$", "`"))):
                ends.append(loop[0] if loop else k + 1)
            # a change after a function's definition stands in its body or may come before a call of it
            if self.function is not None and c.span[1] > self.function:
                ends.append(next(n for n, d in enumerate(self.cmds) if d.span[1] > (self.function or 0)))
        return min(ends)

    def _env(self, c: Command) -> Env:
        """The variables command `c` sees, without those that another turn of its loop or a call of a function may set
        otherwise: one bound later in the loop, or, in a text that defines a function, bound later or twice."""
        held, at = self.trace.at(c.span[0]), c.span[0]
        end = self.turns.get(at, (0, at))[1] if self.function is None else len(self.text)
        again = {n for n, b in self.binds if at < b < end} | (set() if self.function is None else self.twice)
        return {n: v for n, v in held.items() if n not in again}

    def found(self) -> Iterator[Bulk]:
        around: list[_Loop] = []
        for k, c in enumerate(self.cmds):
            argv, _raw, lead = self.argvs[k]
            if argv[:1] == ["done"]:
                del around[-1:]
            name, args = command_name(argv[0]) if argv else "", argv[1:]
            if name in _LOOPS or not _LOOPS.isdisjoint(lead):
                # over a command's whole output (`for f in $(find …)`), or what a pipe brings to the name it reads
                names, feeder = args[:1], self._sole(args[2]) if args[1:2] == ["in"] and len(args) == 3 else None
                if name not in _LOOPS:
                    reads = slots(name, args) if stdin_of(name, args) == "list" else []
                    names, feeder = [a.value or "" for a in reads if a.index >= 0], self._feeder(k, len(self.cmds))
                var = names[0] if len(names) == 1 and names[0] not in self.twice else ""
                around.append(_Loop(self._said(k, words=[*lead, *argv]), var, feeder))
            yield from self._command(k, c, around)

    def _feeder(self, k: int, end: int = 0) -> list[str] | None:
        """The words, as written but for the name, of the command that pipes into command `k`; None: nothing does. Empty
        where that one is fed by a pipe too, or a redirection of a command from `k` to `end` may bring other input."""
        if self.heads[k] == k:
            return None
        argv, raw, _lead = self.argvs[k - 1]
        other = any(r.op.startswith("<") for c in self.cmds[k:end or k + 1] for r in c.redirections)
        return [] if other or self.heads[k] != k - 1 else [*argv[:1], *raw[1:]]

    def _sole(self, word: str) -> list[str] | None:
        """The words, as `_feeder` gives them, of the one command whose whole output `word` is; None for any other."""
        inside = substitutions(word) if _WHOLE_SUBST.fullmatch(word) else []
        ran = _Shell(inside[0], self.run, None).argvs if len(inside) == 1 else []
        return [*ran[0][0][:1], *ran[0][1][1:]] if len(ran) == 1 else None

    def _said(self, k: int, around: Sequence[_Loop] = (), words: list[str] | None = None) -> str:
        """Command `k`, or `words` in its place, as a gate names it: with the pipe that feeds it, inside its innermost
        loop."""
        piped = [" ".join(argv) for argv, _raw, _lead in self.argvs[self.heads[k]:k]]
        line = " | ".join([*piped, " ".join(self.argvs[k][0] if words is None else words)])
        return _say(f"{around[-1].header}; do {line}; done" if around else line)

    def _piped(self, k: int) -> list[str]:
        """The text the command before `k` pipes into it, where the line spells it."""
        if self.heads[k] == k:
            return []
        argv = self.argvs[k - 1][0]
        name, args = (command_name(argv[0]), argv[1:]) if argv else ("", [])
        if name in ("echo", "printf"):
            while args and _ECHO_OPTS.fullmatch(args[0]):
                args = args[1:]
            return [" ".join(args).replace("\\n", "\n")]
        return self.fed[k - 1] if name == "cat" and all(a.startswith("-") for a in args) else []

    def _full(self, path: str, cwds: list[str]) -> str:
        """`path` as a key of `written`: joined to the directory when the command can run in only one."""
        return posixpath.normpath(posixpath.join(cwds[0], path)) if len(cwds) == 1 else path

    def _as_written(self, k: int, c: Command, *, lead: bool = False, refs: str = "") -> str:
        """Command `k` as a gate names it (`_written`), without the keywords before it. `lead`: only its wrappers and
        assignments, with the values of its variables and of those `refs` refers to."""
        words = [w.text for w in c.words]
        said = words[:len(self.argvs[k][2])] if lead else words
        while said and said[0] in KEYWORDS:
            said = said[1:]
        return _written(" ".join(said), self.trace.at(c.span[0]), [*self.fed[k], *self._piped(k)],
                        f"{' '.join(words)} {refs}")

    def _chain(self, k: int, c: Command) -> tuple[str, ...]:
        """`_Run.held` for a text command `k` holds. The command itself is left out when the last one already shows it."""
        return self.run.held if self.run.held and self.run.spelt else (*self.run.held, self._as_written(k, c))

    def _via(self, k: int, c: Command, what: str, where: str, cwds: list[str], *, whole: bool = False) -> str:
        """The `Bulk.via` of a delete at `where` that statement `what` of command `k` makes. `whole`: the statement is
        only an argument of the command, or fed to it, so the command is named in full."""
        if whole:
            return replace(self.run, held=self._chain(k, c)).via(where, cwds)
        spelt = bool(self.run.held) and self.run.spelt
        return self.run.via(where, cwds, "" if spelt else self._as_written(k, c, lead=True, refs=what))

    def _inner(self, k: int, c: Command, cwds: list[str]) -> _Run:
        """The run of a text that command `k` holds, from any of `cwds`; from an unknown directory where these are more
        than the changes of one line can make."""
        chain = self._chain(k, c)
        return replace(self.run, at=tuple(cwds) if len(cwds) <= 1 << CHANGES_READ else ("",), held=chain,
                       spelt="…" not in chain[-1], depth=self.run.depth + 1)

    def _command(self, k: int, c: Command, around: list[_Loop]) -> Iterator[Bulk]:
        """The bulk deletes command `k` makes or holds, where it has words beside its assignments, then those of its
        substitutions, which bash runs for any command."""
        argv, raw, lead = self.argvs[k]
        walks = self.walks if k < self.followed else [lambda _offset: ""]
        cwds = [d or "" for d in dict.fromkeys(self._names([w(c.span[0]) for w in walks], c))]
        if argv:
            name, own = command_name(argv[0]), self.fed[k]
            if name in _WRITERS and own:
                targets = self.part.writes(c) + ([a for a in argv[1:] if not a.startswith("-")] if name == "tee" else [])
                self.written.update((self._full(t, cwds), own[-1]) for t in targets)
            yield from self._as(self.run.through(self.kept[k]).carried(lead))._does(
                k, c, argv, raw, [*own, *self._piped(k)], cwds, around)
        for word, inside, _span in c.substitutions():
            run = self._inner(k, c, cwds)
            yield from _shell(inside, replace(run, spelt=run.spelt and word is not None), self._env(c))

    def _as(self, run: _Run) -> _Shell:
        """This text, with its commands run as `run` says."""
        there = copy.copy(self)
        there.run = run
        return there

    def _does(self, k: int, c: Command, argv: list[str], raw: list[str], fed: list[str], cwds: list[str],
              around: list[_Loop]) -> Iterator[Bulk]:
        """The bulk deletes that the command `argv`, which command `k` runs, makes or holds. `raw`: its words as written;
        `fed`: the texts it is fed."""
        name, args = command_name(argv[0]), argv[1:]
        if classed(name, (), "fan-out"):
            yield from self._deletes(k, c, argv, raw, fed, cwds)
        else:
            if classed(name, args, "deleter", functools.partial(self._env, c)):
                yield from self._deleter(k, c, [argv[0], *raw[1:]], cwds, around)
            yield from self._holds(k, c, argv, raw, fed, cwds)
        # a command without a row may run its arguments, and anywhere: read from the first delete command or shell on
        at = None if row(name) is not None or argv[0] in KEYWORDS else next(
            (n for n, w in enumerate(argv) if n and (classed(command_name(w), argv[n + 1:], "deleter")
                                                     or language(command_name(w)) == "shell")), None)
        if at is not None:
            yield from self._as(self.run.through(False).carried(raw[1:at]))._does(k, c, argv[at:], raw[at:], [], cwds, around)

    def _deletes(self, k: int, c: Command, argv: list[str], raw: list[str], fed: list[str], cwds: list[str]
                 ) -> Iterator[Bulk]:
        """The bulk delete of the command `argv`, which runs a command once for each item (class `fan-out`): one for all
        the deletes it makes itself, runs or holds, at the worst of their places."""
        found, shape = resolve(argv, tools=False), ""
        first = {i.parent: i.word for i in reversed(found)}
        places: list[str] = []
        ran: list[tuple[_Run, bool, bool]] = []    # of what each invocation runs: its run, whether handed items, or lined
        for n, i in enumerate(found):
            args, words = argv[i.word + 1:i.end], [argv[i.word], *raw[i.word + 1:i.end]]
            run, handed, lined = (self.run, True, False) if i.parent is None else ran[i.parent]
            there = self._as(run)
            run = run.through(stays(i.name, args)).carried(raw[i.word + 1:first.get(n, i.word)])
            if (tool := row(i.name)) is not None and "fan-out" in tool.classes:
                given_, held = slots(i.name, args), run.items
                # the items are what it walks or what its pipe lists; none is spelled when it reads a list of its own
                own = any(a.slot is not None and a.slot.role == "list" for a in given_) or any(
                    w in v.names for v in tool.variants for w in args)
                piped = there._listing(self._feeder(k), c) if n == 0 and stdin_of(i.name, args) == "list" else None
                items, by = there._listing(words, c, walks=True) or (None if own else piped) or ([None], "listing")
                items = tuple(dict.fromkeys((*held, *items)))
                # an option may name the word each item replaces: the items are then not added after the command, and a
                # word other than the runner's own default (`{}`) leaves the place unproven
                marks = [a.value is None or a.slot.keyword.compiled().fullmatch(a.value) is not None
                         for a in given_ if a.index < 0 and a.slot is not None and a.slot.keyword]
                line = " ".join(argv[first[n]:i.end]) if n in first else ""
                by_shell = any(s.kind == "argv" and s.shell for s in tool.operands)
                # a runner adds the items at the end, one by a shell where none stands in the command; a walker (find) never
                added = tool.stdin == "list" and not marks and not (by_shell and _ITEM in line)
                there.run = run = replace(run, items=items if len(items) <= _READS else (None,),
                                          filled=run.filled or added or not all(marks)).through(*marks)
                handed, shape = not marks, shape or by
                # a runner that hands its command to a shell: the line is read as shell text, or without one what it is fed
                if by_shell and not lined:
                    lined = True
                    texts = [line if _ITEM in line else f"{line} {_ITEM}"] if line else [
                        *fed, *(a.value or "" for a in given_ if a.index >= 0)]
                    inner = replace(there._inner(k, c, cwds), items=run.items if line else held)
                    places += [b.where for t in texts for b in _shell(t, inner, self._env(c))]
            ran.append((run, handed, lined))
            # what a walker deletes itself is what it lists
            if classed(i.name, args, "deleter", functools.partial(self._env, c)) and (
                    any(classed(i.name, args, of) for of in ("fan-out", "bulk")) or there.run.fills(words)):
                kind, operands, _ = _operands(words)
                paths = there._names(operands, c)
                places.append(there.run.place([*paths, *(there.run.items if handed or not paths else ())], cwds, kind))
            if n not in first:
                places += [b.where for b in there._holds(k, c, argv[i.word:i.end], words, [], cwds)]
        if places:
            what, where = self._said(k), max(places, key=_ORDER.index)
            yield Bulk(shape, what, where, self._via(k, c, what, where, cwds))

    def _listing(self, words: list[str] | None, c: Command, *, walks: bool = False) -> tuple[list[str | None], str] | None:
        """(the paths the command `words` lists files of, the shape a delete of these files has); None when its row does
        not say that it prints files alone. `walks`: it acts on the files itself, so what its options print is no matter."""
        name, args = command_name(words[0]) if words else "", [unquote(w) for w in words[1:]] if words else []
        if not words or not classed(name, () if walks else args, "lister") or not walks and not stays(name, args):
            return None
        paths = self._names(_operands(words)[1], c)
        # `ls` prints bare names, which a delete reads from its own directory; a `fan-out` (find) prints paths
        if not paths or not classed(name, (), "fan-out"):
            paths.append(".")
        globbed = any(_GLOB.search(a.value or "") for a in slots(name, args))
        return paths, "date" if classed(name, args, "by-date") else "pattern" if globbed else "listing"

    def _holds(self, k: int, c: Command, argv: list[str], words: list[str], fed: list[str], cwds: list[str]
               ) -> Iterator[Bulk]:
        """The bulk deletes in the texts the command `argv` holds: a command line, a payload, SQL or a program. `words`:
        `argv` as written; `fed`: the texts it is fed, which its words do not show."""
        name, args = command_name(argv[0]), argv[1:]
        inner = self._inner(k, c, cwds).through(stays(name, args))
        here = given(name, args, here=True)                                        # a client's own too: `ProxyCommand=`
        for g in here:
            run, env = inner, self._env(c)
            if run.items:
                # the positionals of a line run for each item: the words after it, then the items; `$0` is the first
                zero, *after = [self._names([w], c) for w in words[g.end + 1:]] or [[*run.items]]
                rest = tuple(dict.fromkeys((*run.items, *(p for paths in after for p in paths))))
                run, held = replace(run, items=rest), {"0": tuple(zero), **dict.fromkeys(POSITIONALS[1:], rest)}
                env = {n: tuple(p for p in paths if p is not None) for n, paths in held.items() if None not in paths}
            for text in g.texts(args):
                yield from _shell(text, run, env)
        if name in SENDERS:
            # the command line it runs on the other machine, or without one every argument, as any may be sent
            there = replace(inner, where=TARGET)
            remote = [(t, words[1:g.start + 1]) for g in given(name, args) if g.where == "remote" for t in g.texts(args)]
            for text, before in remote:
                yield from _shell(text, there.carried(before))
            for n, text in () if remote else enumerate(args, 1):
                yield from _payload(text, there.carried([*words[1:n], *words[n + 1:]]))
            for text in fed:
                yield from _payload(text, replace(there.carried(words[1:]), spelt=False))
        elif name in FILE_DB_CLIENTS:
            read = slots(name, args)
            texts = [*(a.value for a in read if a.index and a.value), *fed]
            opens_ = [a.value or "" for a in read if a.index == 0]        # the database file: the delete acts there
            where = inner.place([None] if any(map(_OTHER_DB.search, texts)) else self._names(opens_, c), cwds)
            for text in texts:
                yield from _sql(text, where, self._via(k, c, "", where, cwds, whole=True))
        elif not here and ((ran := program(name, args)) is not None or "/" in argv[0]):
            how, source = ("file", argv[0]) if ran is None else (ran.how, "".join(args[ran.at:ran.at + 1])[ran.offset:])
            if how != "program":
                inner = replace(inner, spelt=False)
                files = [source] if how == "file" else [r.target for r in c.redirections if r.op == "<"]
                if inner.scripts is not None:
                    inner.scripts.extend((f, inner) for f in files or [""])
            written = self.written.get(self._full(source, cwds), "")
            for body in fed if how == "stdin" else [source if how == "program" else written]:
                code = language(_shebang(body)) == "code" if ran is None else ran.runs != "shell"
                yield from (_code if code else _shell)(body, inner)
        elif _SQL_HEAD.match(" ".join(argv[:2])):                     # a statement typed at a database client's prompt
            end, where = self.text.find("\n", c.span[0]), self.run.place((), ())
            yield from _sql(self.text[c.span[0]:end if end >= 0 else len(self.text)], where,
                            self._via(k, c, "", where, cwds))

    def _names(self, words: list[str], c: Command) -> list[str | None]:
        """The paths `words`, as written, name where command `c` stands, for each value of their variables and each item.
        A word with an untraced variable stays as written (`_spelt`)."""
        env = self._env(c)
        return [p for w in words for v in word_values(w, env) or [_spelt(w, env)] for p in self.run.fill(v)]

    def _deleter(self, k: int, c: Command, words: list[str], cwds: list[str], around: list[_Loop]) -> Iterator[Bulk]:
        """The bulk delete the delete command `words` makes, if any: of an operand that holds a glob or names the text does
        not spell, of what a pipe brings, or any that its row says takes more than it names (class `bulk`). In a text run
        once for each item so is one an item may fill (`_Run.fills`), and in a loop a word that may name one is an operand."""
        env, (kind, operands, others) = self._env(c), _operands(words)
        operands += [w for w in others if around and around[-1].var in {m.group("b") or m.group("n") for m in VAR_REF.finditer(w)}]
        bulk = classed(command_name(words[0]), list(map(unquote, words[1:])), "bulk")
        paths = (self._names(operands, c) or [*self.run.items]) if self.run.fills(words) else []
        shapes = ["listing"] if paths else []
        for r in () if paths else operands or [""] * (bulk or kind == "path" and self._feeder(k) is not None):
            a, vals = unquote(r), None if EXPANSION.search(r) else word_values(r, env)
            globs = [] if kind != "path" else [v for v in vals if _GLOB.search(v)] if vals else [a] if _globs(a) else []
            if globs:
                paths += globs
                shapes.insert(0, "listing" if around else "pattern")
            # outside a loop an untraced variable is taken to name one object, which is no bulk delete
            elif not r or not vals and (around or _WHOLE_SUBST.fullmatch(r)):
                # it acts where the listing does that the loop, the substitution or the pipe spells; without one, unknown
                loop = around[-1] if r and around else None
                listed = self._listing(loop.feeder if loop else self._sole(r) if r else self._feeder(k), c)
                items = listed[0] if listed else [None]
                if loop is not None:
                    held = {**env, loop.var: tuple(p for p in items if p is not None)}
                    items = word_values(r, held) if loop.var and None not in items else None
                paths += items or [_spelt(r, env)]
                shapes.append(listed[1] if listed else "listing")
            elif bulk:
                paths += vals or [_spelt(r, env)]
                shapes.append("listing")
        if paths:
            what, where = self._said(k, around), self.run.place(paths, cwds, kind)
            yield Bulk(shapes[0], what, where, self._via(k, c, what, where, cwds))


def _spelt(word: str, env: Env) -> str:
    """`word`, as written, without its quotes and with each variable that holds one known value filled in."""
    return VAR_REF.sub(lambda m: held[0] if not m.group("op") and len(held := env.get(m.group("b") or m.group("n")) or ()) == 1
                       else m.group(), unquote(word))


def _shebang(body: str) -> str:
    """The program a script's `#!` line names, "" without one."""
    first = body.lstrip("\ufeff").split("\n", 1)[0]
    words = first[2:].split() if first.startswith("#!") else []
    names = [posixpath.basename(w) for w in words if not w.startswith("-") and "=" not in w]
    return next((n for n in names if n != "env"), "")


def _shell(text: str, run: _Run, env: Env | None = None) -> Iterator[Bulk]:
    """The bulk deletes of shell text `text`, its variables traced on top of `env`. A text held too deep (`DEPTH`) or past
    the reading's budget (`_READS`) is not read: when it holds a cue it counts as a bulk delete that is never SCRATCH."""
    if run.scripts is None and not _cued(run.line.spelled(text)):
        return
    if run.depth > DEPTH or run.depth and not next(run.reads, False):
        if run.scripts is not None:
            run.scripts.append(("", run.through(False)))
        where = run.place((), ())
        yield Bulk("listing", _say(text), where, run.via(where, run.at))
        return
    yield from _Shell(text, run, env).found()


# --- text sent on --------------------------------------------------------------------------------------------------
def _pieces(text: str) -> Iterator[str]:
    """The parts of a payload that may be a command line, a statement or a program: the text, also with its URL escapes
    decoded, and of each the values of its `key=value` fields and its string literals."""
    encoded = re.search(r"%[0-9A-Fa-f]{2}", text) or ("+" in text and not re.search(r"\s", text))
    for t in dict.fromkeys((text, unquote_plus(text)) if encoded else (text,)):
        yield t
        yield from (v for part in re.split(r"[?&]", t) if (v := part.partition("=")[2]))
        yield from (body for group, _, _ in _literals(t) for body in (*group, " ".join(group)))


def _payload(text: str, run: _Run) -> Iterator[Bulk]:
    """The bulk deletes in text that is sent on. Nothing says what reads it there, so each piece is read as shell, as a
    program's loop and as SQL. One held deeper than `DEPTH` is taken as data and not read."""
    if run.depth > DEPTH:
        return
    if len(text) > _PAYLOAD_MAX:
        text = "\n".join(ln for ln in text.split("\n") if _cued(ln))
    for piece in dict.fromkeys(_pieces(text)):
        if _cued(piece):
            yield from list(_shell(piece, run)) or _fs_loops(piece, run)
            yield from _sql(piece, run.where, run.via(run.where, ()))


def _innermost(found: list[Bulk]) -> list[Bulk]:
    """`found` without the deletes that another names more closely, as a payload is read whole and in pieces: one whose
    statement contains the other's, or the same statement where the other's `via` goes on from its own."""
    def closer(o: Bulk, b: Bulk) -> bool:
        if (o.shape, o.where) != (b.shape, b.where):
            return False
        return (o.via == b.via and o.what != b.what and o.what in b.what
                or o.what == b.what and o.via != b.via and o.via.startswith(b.via))
    return [b for b in found if not any(closer(o, b) for o in found)]


# --- SQL -----------------------------------------------------------------------------------------------------------
_SQL_NAME = r"[\w.`\"\[\]$#@{}%-]+"
_SQL_END = r"\s*(?=$|[;\"'`)]|--|/\*|#)"
_SQL = re.compile(
    rf"\bDELETE\s+FROM\s+{_SQL_NAME}(?:\s+(?:AS\s+)?(?!(?:WHERE|USING|ORDER|LIMIT|RETURNING)\b)\w+)?"
    rf"(?P<tail>\s+(?:WHERE|USING|ORDER|LIMIT|RETURNING)\b[^;]*)?{_SQL_END}"
    rf"|\b(?P<all>TRUNCATE)\s+(?:TABLE\s+)?{_SQL_NAME}{_SQL_END}", re.IGNORECASE | re.MULTILINE)
_SQL_HEAD = re.compile(r"\s*(?:DELETE\s+FROM|TRUNCATE)\b", re.IGNORECASE)
_SQL_WHERE = re.compile(r"\bWHERE\b(.*)", re.IGNORECASE | re.DOTALL)
_TRUE = r"(?:1\s*=\s*1|true|'(\w*)'\s*=\s*'\1')"
_SQL_ALWAYS = re.compile(rf"[\s(]*{_TRUE}[\s)]*(?:$|--|#|/\*)", re.IGNORECASE)          # the whole filter is true
_SQL_OR_ALWAYS = re.compile(rf"\bOR\s+[\s(]*{_TRUE}", re.IGNORECASE)                    # one alternative is true
_SQL_LIKE = re.compile(r"\b(?:I?LIKE|RLIKE|REGEXP|GLOB|SIMILAR\s+TO)\b", re.IGNORECASE)
_SQL_DATE = re.compile(
    r"\b(?:NOW|CURDATE|GETDATE|SYSDATE|UNIX_TIMESTAMP|DATE|DATETIME|STRFTIME|JULIANDAY|TO_DATE|TO_TIMESTAMP)\s*\("
    r"|\b(?:CURRENT_(?:DATE|TIME|TIMESTAMP)|INTERVAL|DATE_SUB|DATE_ADD|DATEADD|DATEDIFF)\b|\d{4}-\d{2}-\d{2}"
    r"|\b(?:ts|\w*(?:date|time|created|updated|modified|expir|_at|_on|_ts)\w*)\s*(?:[<>]|BETWEEN\b)", re.IGNORECASE)
# A comparison that leaves open how many rows it takes; and, in a filter without those, one that names its rows.
_SQL_OPEN = re.compile(r"[<>]=?|!=|\bBETWEEN\b|\bIS\s+NOT\b|\bNOT\s+IN\b", re.IGNORECASE)
_SQL_NAMED = re.compile(r"=|\bIN\b", re.IGNORECASE)


def _sql_shape(m: re.Match[str]) -> str | None:
    """The shape of the delete that SQL statement `m` (`_SQL`) makes. None for a filter with no pattern and no
    date in it that names a row, or that compares nothing openly."""
    where = None if m.group("all") else _SQL_WHERE.search(m.group("tail") or "")
    if m.group("all") or where is None or _SQL_ALWAYS.match(where.group(1)) or _SQL_OR_ALWAYS.search(where.group(1)):
        return "rows"
    rest, compared = _SQL_OPEN.subn(" ", where.group(1))
    return ("pattern" if _SQL_LIKE.search(where.group(1)) else "date" if _SQL_DATE.search(where.group(1))
            else "unnamed" if compared and not _SQL_NAMED.search(rest) else None)


def _sql(text: str, where: str, via: str) -> Iterator[Bulk]:
    """The bulk deletes among the SQL statements `text` holds."""
    for m in _SQL.finditer(text):
        if (shape := _sql_shape(m)) is not None:
            yield Bulk(shape, _say(m.group(0)), where, via)


# --- programs ------------------------------------------------------------------------------------------------------
# A call that deletes a file, a tree or what a URL names, or spawns a delete command.
_REMOVE = re.compile(
    r"\b(?:os\.(?:remove|unlink|rmdir|removedirs)|shutil\.rmtree|rmtree|unlink(?:Sync)?|rmdir(?:Sync)?|rmSync|fs\.rm|"
    r"File\.(?:delete|unlink)|FileUtils\.rm\w*|Directory\.Delete|Delete(?:File|Folder)|Remove-Item)\b"
    r"|\b\w*(?:sftp|ftp|smb|conn)\w*\.(?:remove|unlink|rmdir|delete\w*)\s*\(|\b(?:requests|httpx|\w*session)\.delete\s*\("
    r"|\b(?:system|run|call|Popen|check_output|check_call|exec\w*|spawn\w*)\s*\(\s*\[?\s*[\"'](?:rm|rmdir|unlink|shred|"
    r"del)\b", re.IGNORECASE)
# A call that lists a directory, here or on another machine through a client, or a loop over what a request brings.
_LISTED = re.compile(
    r"\b(?:os\.(?:listdir|scandir|walk)|i?glob(?:Sync)?|rglob|iterdir|scandir|readdir(?:Sync)?|opendir|"
    r"DirectoryIterator|Dir\.(?:glob|entries|children|each_child|foreach)|GetFiles|EnumerateFiles|Get-ChildItem|gci|"
    r"\w*(?:sftp|ftp|smb|conn)\w*\.(?:listdir\w*|listPath|nlst|list_directory|ls)|"
    r"in\b[^\n:]{0,200}\b(?:requests|httpx|\w*session)\.get)\s*\(|\bDir\[", re.IGNORECASE)
_BY_DATE = re.compile(r"[mca]time|Last(?:Write|Access)Time|CreationTime|timedelta|time\.time|strtotime|Date\.now|AddDays",
                      re.IGNORECASE)
# A whole loop, its literals replaced by `""`, whose paths all come from those literals: a directory's names joined to a
# directory, or a glob's paths.
_OWN_LOOP = re.compile(
    r'\s*for (\w+) in (?:os\.listdir\(""\):@\(os\.path\.join\("", \1\)|glob\.i?glob\(""\):@\(\1)\)\s*'.replace(
        "@", r"\s*(?:os\.(?:remove|unlink|rmdir)|shutil\.rmtree)"))
# What may change the directory or the root of a program or of a call: no place in such a program is proven.
_MOVES = re.compile(r"chdir|chroot|setns|unshare|\bcwd\s*[=:]|(?:set|push)-location", re.IGNORECASE)
# The text before and after a literal, or a list of them, that is the whole command of a local spawn call. The call must
# be qualified by its module: a bare `run(` may be a helper that runs it over ssh.
_SPAWNS = re.compile(r"(?<![\w.$>:])(?:os\.(?:system|popen)|subprocess\.(?:run|call|check_call|check_output|getoutput|"
                     r"getstatusoutput|Popen)|child_process\.\w+)\s*\(\s*\[?\s*$")
_SPAWNED = re.compile(r"\s*,?\s*\]?\s*(?:,\s*(?:shell|check|capture_output|text|std(?:in|out|err)|timeout|encoding|errors|"
                      r"universal_newlines)\s*=\s*[\w.]+\s*)*,?\s*\)")
_FILLED = re.compile(r"[$@`\\]|#\{")          # what the program may fill in or decode in a literal before a shell reads it
_LIST_GAP = re.compile(r"\s*,\s*")
_ESCAPED = re.compile(r"\\([\"'\\n])")


def _body(m: re.Match[str]) -> str:
    """The content of string literal `m`, with its escaped quotes, backslashes and newlines decoded."""
    q = 3 if m.group(0)[:3] in ('"""', "'''") else 1
    return _ESCAPED.sub(lambda e: "\n" if e.group(1) == "n" else e.group(1), m.group(0)[q:-q])


def _literals(text: str) -> Iterator[tuple[list[str], int, int]]:
    """(contents, start, end) of each string literal of `text`. Literals with only a comma between them come together, as
    they may be an argument vector."""
    held: list[str] = []
    first = end = 0
    for m in STRING_LIT.finditer(text):
        if not held or not _LIST_GAP.fullmatch(text, end, m.start()):
            if held:
                yield held, first, end
            held, first = [], m.start()
        held.append(_body(m))
        end = m.end()
    if held:
        yield held, first, end


def _fs_loops(text: str, run: _Run) -> Iterator[Bulk]:
    """The delete loops of program text `text`: a remove call in a loop's body or on one line with a listing. The place is
    proven only for a loop whose literals name all it deletes (`_OWN_LOOP`)."""
    spans = [m.span() for m in STRING_LIT.finditer(text)]

    def own(pattern: re.Pattern[str]) -> bool:
        return any(not any(s <= m.start() < e for s, e in spans) for m in pattern.finditer(text))
    # a text that only quotes such calls runs none
    if not (own(_REMOVE) and own(_LISTED)):
        return
    hits = [(b.header, b.body) for b in blocks(text) if not b.name and _REMOVE.search(b.body)]
    hits += [(ln, ln) for ln in text.split("\n") if _REMOVE.search(ln) and _LISTED.search(ln) and not any(ln in header for header, _ in hits)]
    calls: dict[str, tuple[str, str]] = {}                   # each remove call once, under the loop that lists
    for header, body in hits:
        call = next(ln.strip() for ln in body.split("\n") if _REMOVE.search(ln))
        if call not in calls or _LISTED.search(header) and not _LISTED.search(calls[call][0]):
            calls[call] = (header, body)
    for call, (header, body) in calls.items():
        what = header.strip() if call in header else f"{header.strip()} {call}"
        shape = "date" if _BY_DATE.search(header + body) else "listing"
        loop = header if header == body else header + body
        spelt = "\\" not in loop and _OWN_LOOP.fullmatch(STRING_LIT.sub('""', loop)) is not None
        where = run.place([_body(m) for m in STRING_LIT.finditer(loop)] if spelt else (), run.at)
        yield Bulk(shape, _say(what), where, run.via(where, run.at))


def _code(text: str, run: _Run) -> Iterator[Bulk]:
    """The bulk deletes of program source `text`: its own delete loops, and those its string literals hold as shell text,
    SQL or another program. Shell text is proven to run where the program does only as a local spawn call's whole command."""
    run = run.through(not _MOVES.search(text))
    yield from _fs_loops(text, run)
    for group, start, end in _literals(text):
        if not any(map(_cued, (*group, " ".join(group)))):
            continue
        local = (_SPAWNS.search(text[text.rfind("\n", 0, start) + 1:start]) is not None
                 and _SPAWNED.match(text, end) is not None and _FILLED.search(text, start, end) is None)
        inner = replace(run.through(local), depth=run.depth + 1)
        whole = shlex.join(group) if local and len(group) > 1 else " ".join(group)
        for body in (whole,) if local else dict.fromkeys((*group, whole)):
            yield from _shell(body.replace("#{", "${"), inner)                  # ruby's `#{x}` is read as a variable
            for statement in body.split(";"):              # SQL counts only where it starts a statement, not in a message
                if _SQL_HEAD.match(statement):
                    where = inner.place((), ())
                    yield from _sql(statement, where, inner.via(where, inner.at))
            if not local:
                yield from _fs_loops(body, inner)


# --- the check -----------------------------------------------------------------------------------------------------
def _scripts(run: _Run, by: Product, path: str) -> list[_Run]:
    """The runs line `by`, which itself runs as `run`, gives file `path`, found by its base name. Unproven when no command
    of the line is seen to run it."""
    seen: list[tuple[str, _Run]] = []
    for _ in _shell(by.text, replace(run, line=by, scripts=seen), by.before):
        pass
    runs = (r for name, r in seen if not name or posixpath.basename(name) == posixpath.basename(path))
    return list(dict.fromkeys(_Run(run.line, r.at, r.where, items=r.items, filled=r.filled) for r in runs)) or [run.through(False)]


def bulk_deletes(line: Product, mode: str = "shell", *, at: str = "", remote: bool | None = None,
                 by: Product | None = None, path: str = "") -> list[Bulk]:
    """The bulk deletes `line` holds, read as `mode` (`Kind.mode`) says. `at`: its directory, "" when unknown; `remote`:
    whether another machine runs it, None when nothing says; `by`: the line that runs or reads it, as the file `path`."""
    if not _cued(line.spelled(text := line.text)):
        return []
    if mode == "all":                                     # a file fed to a tool, which may send it anywhere
        return _innermost(list(dict.fromkeys(_payload(text, _Run(line, where=TARGET)))))
    run = _Run(line, (at,), UNKNOWN if remote is None else TARGET if remote else POD)
    found = (b for r in (_scripts(run, by, path) if by is not None else [run])
             for b in (_code(text, r) if mode == "code" else _shell(text, r, line.before)))
    return _innermost(list(dict.fromkeys(found)))


def _typed(session: str, after: tuple[Line | None, Line | None], remote: bool | None) -> str:
    """How a gate names the session a text is typed into, "" for none. `after`: the line that opened the client of a remote
    pane, and the last one since that handed the terminal to another program; they tell where the text runs."""
    lines = [_written(*ln) for ln in (after[0] if remote else None, after[1]) if ln is not None]
    said = f"typed into session {session}" if session else ""
    return f"{said} after {', then '.join(lines)}" if said and lines else said


def _step(held: list[Bulk]) -> tuple[str, str]:
    """(the step of the gate for the bulk deletes `held`, how a refusal names them). The step is the gate's identity on its
    row, so where it is cut a digest of the whole keeps two texts apart."""
    said = "; ".join(f"{b.what} ({', '.join(p for p in (SHAPES[b.shape], _WHERE[b.where], b.via) if p)})" for b in held)
    if len(said) > _STEP_MAX:
        said = f"{said[:_STEP_MAX]}… [{_digest(said)}]"
    return (f"{GT.BULK_DELETE_STEP}{said} — approve: this command runs once, there; deny: these statements are refused "
            "for good on this row"), said


class Reading(NamedTuple):
    """What the guard decides a text by. `barred` and `left` are read at one head of the ledger."""
    held: list[Bulk]                # its bulk deletes outside the pod's scratch files
    step: str                       # the step of their gate
    said: str                       # how a refusal names them
    granted: list[str]              # the steps whose approval the running call already used
    barred: Collection[str] = ()    # the statements the operator denied on the row
    left: int = 0                   # how many approvals of the step are unused


@dataclass(frozen=True)
class Ruling:
    """What the guard rules of a text."""
    refusal: str = ""             # "": it passes
    event: dict | None = None     # the `gate.open` it asks for, also held by a pass in case the use finds no approval left
    use: str = ""                 # the step whose approval a pass uses
    said: str = ""                # how a refusal names the deletes

    @property
    def refused(self) -> bool:
        return bool(self.refusal)


def read(ctx, text: CallText) -> Reading | None:
    """What the guard decides `text` by; None when it holds no bulk delete outside the pod's scratch files. The pod is
    asked where a terminal stands only once the text is found to hold a bulk delete."""
    line, shell, by, granted, mode = text.whole, text.shell, text.by, ctx.granted, text.kind.mode
    if mode != "shell" and line.before:                  # a program holds no variable of the shell's
        line = walk(line.text)
    reading, at = functools.partial(bulk_deletes, line, mode, by=by, path=text.path), text.start
    there = None if shell.typed else False
    found = reading(at="" if callable(at) else at, remote=there)
    if not found:
        return None
    if shell.typed:
        # a typed line is never proven to run on the pod (False): another program may hold the terminal
        there = shell.elsewhere() or None
        found = reading(at=at() if callable(at) else at, remote=there)
    known = [_typed(shell.name, shell.handed, there),
             f"in a file {_written(by.text, by.before)} runs or reads [{_digest(line.text)}]" if by is not None else ""]
    held = [replace(b, via=", ".join(p for p in (b.via, *known) if p)) for b in found if b.where != SCRATCH]
    if not held:
        return None
    step, said = _step(held)
    if step in granted or not opens(ctx.role, "destructive"):
        return Reading(held, step, said, granted)
    row = ctx.scope_item or ctx.worker_id
    barred, left = GT.recorded(ctx.store, lambda h: (h.barred(row), h.single_use(row, step, GT.BULK_DELETE)))
    return Reading(held, step, said, granted, barred, left)


def decided(ctx, got: Reading | None) -> Ruling:
    """Refuse the text unless an approval covers it. One left unused passes only provisionally: the ledger decides its use
    in `record`. A step whose approval this call already used passes again."""
    if got is None or got.step in got.granted:
        return Ruling()
    if why := ctx.refused({"kind": "destructive"}):
        return Ruling(why)
    said = got.said
    if not opens(ctx.role, "destructive"):
        return Ruling(f"refused: a bulk delete ({said}) waits for the operator's decision in every mode, and a "
                      f"{ctx.role} session holds no destructive gate — hand back what it would delete and why; {_PLAIN}. Do not "
                      "reshape it to get past this check.")
    if denied := [b.what for b in got.held if b.what in got.barred]:
        return Ruling(_denied(denied))
    ev = GA.gate("destructive", ctx.scope_item or ctx.worker_id, got.step, ask=GT.BULK_DELETE,
                 shapes=sorted({b.shape for b in got.held}), statements=[b.what for b in got.held],
                 via=[b.via for b in got.held])
    if got.left:
        return Ruling(event=ev, use=got.step, said=said)
    return Ruling(_asked(said), ev, said=said)


def _pending(ctx, ev: dict) -> bool:
    """Whether the gate `ev` opens is already pending, at the ledger's present head and not at the one `read` saw."""
    return GA.opened(ctx.store.state, ev, status="pending") is not None


def record(ctx, ruling: Ruling) -> str:
    """Write the use of the approval, or the gate the ruling asks for; the refusal, '' for a pass. The ledger takes a use
    only while an approval is left and no statement of the gate is denied (`docs/security.md`, G3)."""
    ev, said = ruling.event, ruling.said
    if ev is None:
        return ruling.refusal
    ctx.live()
    try:
        if ruling.use:
            try:
                ctx.store.apply({"kind": GT.USE, "scope_item": ev["scope_item"], "next_step": ruling.use},
                                actor=ctx.actor, stamp=ctx.stamp)
            except ApprovalSpent:           # another call used it since the history was read: this one holds none
                pass
            else:
                return ""
        if not _pending(ctx, ev):
            ctx.store.apply(ev, actor=ctx.actor, stamp=ctx.stamp)
    except StatementDenied as e:            # the operator denied it since the history was read: the use or the opening
        return _denied(e.statements)
    except ApprovalLeft:                    # approved since the use found none left: the opening would take it back
        return (f"refused: an approval of this bulk delete ({said}) was recorded as this call asked for one — send the "
                "same command again, the same way and to the same place: it passes once.")
    except Refused as e:
        return (f"refused: a bulk delete ({said}) waits for the operator's decision, and the ledger refused its gate "
                f"({e}) — hand back what it would delete and why. Do not reshape it to get past this check.")
    return ruling.refusal or _asked(said)


def _asked(said: str) -> str:
    """The refusal of a bulk delete whose gate is open."""
    return (f"refused: a bulk delete ({said}) waits for the operator's decision in every mode — a destructive gate is "
            "open for it (rules/core.md §2): an approval lets this same command run once, at that same place. Remove what you created one "
            f"object at a time, by name; {_PLAIN}. Do not reshape it to get past this check (best effort: a delete "
            "written another way is still the operator's call).")


def _denied(statements: Iterable[str]) -> str:
    """The refusal of a bulk delete whose `statements` the operator denied on the session's row."""
    return (f"refused: the operator denied this bulk delete ({'; '.join(statements)}) — a hard block on this row, no "
            "gate opens again. Do not reshape it; remove what you created one object at a time, by name, and name "
            "what is left in your hand-back.")
