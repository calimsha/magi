"""The processes a line signals (`signalled`): each invocation of class `signaller` the line runs is read into the
processes it may signal (`Selection`). What its operands name is the form its row's `process` slot holds:
- ids (kill): a number is a process, a dash and a number after the signal a process group, `-1` every process, any other
  word a process's name. The shell's own jobs (`%1`, `$!`, `jobs -p`) and `0`, its own group, select none of another.
- pattern (pkill): searched in a process's name and in its command line.
- names (killall): searched as a pattern is, a path by its last part too, cut to the 15 characters the kernel keeps.
A row with no such slot (killall5) signals every process, as does a pkill or a killall given options alone.

A selection is a superset of the command's own: an option that narrows it (`pkill -u root`) is not followed, and a word the
line does not spell, one bash may split and every word of a command run per item (`xargs kill`) select every process.

Not read: what a pipe brings a shell, a program's own kill call, other signallers (`fuser -k`), a command name the line's
variables do not hold as one word. A command ssh runs is read as if the pod ran it."""
from __future__ import annotations

import posixpath
import re
from dataclasses import dataclass
from typing import NamedTuple

from magi.exec.extract.resolve import row, slots
from magi.exec.extract.shell import may_spell
from magi.exec.extract.trace import word_values
from magi.exec.extract.walk import Invoked, Line

# Every signaller's name holds it: a text without it, as written or under its quotes, signals nothing this reads.
_CUE = re.compile(r"kill", re.IGNORECASE)
# What the shell's own jobs are named by: a job spec, the last background process, the ids `jobs -p` prints.
_OWN = re.compile(r"%.*|\$!|\$\{!\}|\$\(\s*jobs\s+-p\s*\)|`\s*jobs\s+-p\s*`", re.DOTALL)
_ID = re.compile(r"[-+]?\d+")
_BLANK = re.compile(r"[ \t\n]")                # where bash splits an unquoted expansion's value into words
_COMMAND_MAX = 120                       # characters of a command as a selection names it
_NAME_MAX = 15                           # characters of a process's name the kernel keeps


class Process(NamedTuple):
    """A process as the pod lists it: its id, its parent's, its process group's and its session's, its name (at most
    15 characters, as the kernel keeps it) and its command line, the arguments joined by blanks."""
    pid: int
    ppid: int
    pgid: int
    sid: int
    name: str
    line: str


@dataclass(frozen=True, slots=True)
class Selection:
    """The processes one command of a line may signal, `every` one or those any other field names. `command`: the command
    as the line spells it, quotes removed, cut to `_COMMAND_MAX`."""
    command: str
    every: bool = False
    ids: frozenset[int] = frozenset()
    groups: frozenset[int] = frozenset()
    patterns: tuple[str, ...] = ()

    def selects(self, p: Process) -> bool:
        """Whether process `p` is one of the selection."""
        return (self.every or p.pid in self.ids or p.pgid in self.groups
                or any(_search(x, p.name) or _search(x, p.line) for x in self.patterns))


def _search(pattern: str, text: str) -> bool:
    """Whether `pattern` is found in `text`, case aside; True for a pattern `re` cannot compile."""
    try:
        return re.search(pattern, text, re.IGNORECASE) is not None
    except re.error:
        return True


def signalled(line: Line) -> tuple[Selection, ...]:
    """The processes the commands of `line` may signal (module docstring), one selection for each command that signals
    another's, in the order they are read."""
    if not may_spell(_CUE, line.spelled(line.text)):
        return ()
    found = (_selection(line, i) for i in line.invocations() if i.classed("signaller"))
    return tuple(s for s in found if s.every or s.ids or s.groups or s.patterns)


def _selection(line: Line, i: Invoked) -> Selection:
    """What signaller `i` of `line` selects (module docstring)."""
    said = " ".join(i.words[i.invocation.word:i.invocation.end])
    said = said if len(said) <= _COMMAND_MAX else said[:_COMMAND_MAX - 1] + "…"
    tool = row(i.invocation.name)
    form = next((s.holds for s in tool.operands if s.kind == "process"), None) if tool is not None else None
    raws = i.command.words[len(i.command.words) - len(i.words) + i.invocation.word + 1:]
    # kill reads a dash and a number as a process group once it has its signal
    words = [(raws[a.words[0]].text, a.value or a.option) for a in slots(i.invocation.name, i.args)
             if a.slot is not None and a.slot.kind == "process"
             or form == "ids" and a.words[0] and a.value is None and _ID.fullmatch(a.option)]
    read = [_values(raw, text, i) for raw, text in words]
    values = [v for held in read if held is not None for v in held if form == "pattern" or not _OWN.fullmatch(v)]
    ids = [int(v) for v in values if form == "ids" and _ID.fullmatch(v)]
    if (form is None or line.per_item(i.text, i.command) is not None or None in read or -1 in ids or form != "ids" and not read):
        return Selection(said, every=True)
    names = [v for v in values if form != "ids" or not _ID.fullmatch(v)]
    if form != "pattern":
        names += [posixpath.basename(v)[:_NAME_MAX] for v in names]
    return Selection(said, False, frozenset(n for n in ids if n > 0), frozenset(-n for n in ids if n < 0), tuple(names))


def _values(raw: str, text: str, i: Invoked) -> tuple[str, ...] | None:
    """The values of argument `raw` of `i` (`text`: its quotes removed), its variables traced, a word naming the shell's own
    jobs as it is; None where the line does not spell them or bash may split a value at a blank."""
    if _OWN.fullmatch(text):
        return (text,)
    got = word_values(raw, i.env())
    if not got or any("$" in v or "`" in v for v in got if not _OWN.fullmatch(v)):
        return None
    return None if ("$" in raw or "`" in raw) and any(_BLANK.search(v) for v in got) else got
