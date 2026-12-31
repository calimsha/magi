"""A text of a call as every check reads it (`CallText`), the shell it runs in as far as the call knows it (`Shell`), and
what says which checks it passes (`Kind`, `Use`). `Login` stands for the text of a tool that logs in by its parameters."""
from __future__ import annotations

import posixpath
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from functools import cached_property
from types import MappingProxyType, ModuleType
from typing import Any, Literal, NamedTuple

from magi.exec.extract import KNOWN_TLDS, Env
from magi.exec.extract.acts import Act, acts, names
from magi.exec.extract.assembly import Found, found
from magi.exec.extract.files import config_writes, written_paths
from magi.exec.extract.resolve import row
from magi.exec.extract.tables import Reader
from magi.exec.extract.trace import word_values
from magi.exec.extract.walk import Line, walk
from magi.exec.scope import Assessment, ScopeCheck, assess
from magi.exec.service import ExecService

from . import credguard, deleteguard, once
from . import logins as LG
from .accountguard import Reach
from .pocguard import WORKSPACE

# The lines that handed a session's pane over, each with the variables traced before it: the one that opened its remote
# client, and the last one since that gave the terminal to another program (None: there is none).
Handed = tuple[tuple[str, Env] | None, tuple[str, Env] | None]


class Shell(NamedTuple):
    """The shell a line runs in, as far as its caller knows."""
    ex: ExecService                         # the pod that holds it
    cwd: str                                # the directory the line starts in, as a shell expression of the pod
    start: str | Callable[[], str]          # its path, or a call that asks the pod for it; "" where nothing says
    # whether it is on another machine than the pod; None: nothing says, so a file the pod holds is the pod's and one it
    # lacks may be another's
    elsewhere: Callable[[], bool | None]
    name: str = ""                          # the session's; "" for the display and an exec line
    typed: bool = True                      # False: exec hands the line to the pod's own shell
    handed: Handed = (None, None)           # the lines that handed the session's pane over
    # whether it is the pod's own and waits at its prompt, so that the line is its; False where nothing says
    own: Callable[[], bool] = lambda: False


def on_display(ex: ExecService) -> Shell:
    """A terminal on the display of `ex`: nothing says where it stands nor on which machine."""
    return Shell(ex, WORKSPACE, "", lambda: None)


# One check of a text: a guard (`guard.Guard`), or a function that returns the `NOTE:` it leaves.
Check = ModuleType | Callable[[Any, "CallText"], str | None]


class Kind(NamedTuple):
    """A kind of text and the checks it passes, in order (`linecheck`'s table)."""
    reader: Reader
    mode: Literal["shell", "code", "all"]   # what reads it as it runs: a shell, another interpreter, a tool it is fed to
    checks: tuple[Check, ...]
    then: tuple[Check, ...]                 # those it passes in the shell it is typed into, once every line of its call passed `checks`
    leaves: Mapping[Check, str]             # those it does not pass, each with the reason
    told: bool = True                       # the session is told what the text only mentions
    apart: bool = False                     # the here-docs it writes or runs are texts of their own


class Use(NamedTuple):
    """What a call does with a text."""
    leaves: Mapping[Check, str]             # the checks of the text's kind it does not pass, each with the reason
    runs: bool = True                       # False: it is only written to a file
    held: bool = True                       # it is refused a target the scope order holds back


RUN = Use({})


@dataclass(frozen=True, eq=False)
class CallText:
    """A text of a call."""
    kind: Kind
    whole: Line                             # the text as written
    scope: ScopeCheck | None                # the scope it is decided against (None: there is none)
    shell: Shell                            # the shell that runs it, or the line that runs or reads it
    use: Use = RUN
    at: str = ""                            # the directory it starts in, where the call gives it
    by: Line | None = None                  # the line that runs or reads it, a file of the pod at `path`
    path: str = ""
    within: tuple[Line, int] | None = None  # of a here-doc: the line it stands in, and where
    outer: CallText | None = None           # the text whose here-doc or file it is, or the line typed before it in its call
    docs: list[CallText] = field(default_factory=list)       # the here-docs it runs, once their checks passed (`linecheck.here_docs`)

    @cached_property
    def line(self) -> Line:
        """What the guards read of it: without the here-docs that are texts of their own, but with their substitutions, which
        run as it does."""
        if not self.kind.apart:
            return self.whole
        rest, docs = self.whole.rest()
        return self.whole.of("\n".join([rest.text] + [d.commands for d in docs if d.commands]))

    @property
    def start(self) -> str | Callable[[], str]:
        """`Shell.start` where the text itself starts there."""
        return self.shell.start

    @property
    def configs(self) -> list[str]:
        """The resolver and tool configurations it writes on the pod from anything but its own literal text."""
        return config_writes(self.whole.closed, self.whole.before, self.at)

    @cached_property
    def named(self) -> Found:
        """What it names; text nothing runs traces no variable."""
        reader = self.kind.reader
        return found(self.line, reader, None if reader is Reader.CONTENT else self.line.before,
                     KNOWN_TLDS if self.scope is None else self.scope.tlds)

    @cached_property
    def assessed(self) -> Assessment:
        return assess(self.named, self.scope)

    @property
    def around(self) -> Iterator[CallText]:
        """It, then each text that `outer` leads to."""
        text: CallText | None = self
        while text is not None:
            yield text
            text = text.outer

    @cached_property
    def _writes(self) -> frozenset[str]:
        line = self.line.closed
        held = line.env(line.before).end()
        return frozenset(posixpath.basename(v) for p in written_paths(line) or () for v in word_values(p, held) or (p,))

    @cached_property
    def wrote(self) -> Mapping[str, str]:
        """The files that it, or a text `around` it, visibly writes, by their last names, each with the text that does: before the call
        runs nothing else tells what they will hold."""
        return {name: text.whole.text for text in reversed([*self.around]) for name in text._writes}

    @cached_property
    def reach(self) -> Reach:
        return credguard.reached(self.line, self.named)

    @cached_property
    def logins(self) -> Sequence[LG.Login]:
        """What it logs in as, and how often (`logins.read`)."""
        return LG.read(self)

    @cached_property
    def _did(self) -> tuple[Act, ...]:
        """What its commands do, each where the text itself says (`acts.acts`)."""
        return acts(self.line, lambda: self.named.contacts, self.kind.mode, typed=self.kind.reader in (Reader.TYPED, Reader.CONTENT),
                    by=self.by, path=self.path)

    @cached_property
    def acts(self) -> tuple[Act, ...]:
        """What its commands do at a target. What one does in the shell that is given the text counts too, unless exec hands it
        to the pod's: another program may hold the terminal that a line is typed into (`Shell.own` says where none does). The
        machine is the one that the line which opened the pane reaches, while no other took the pane over since."""
        if not self.shell.typed or all(a.where != "here" for a in self._did):    # the pane is asked for no other act
            return tuple(a for a in self._did if a.where != "here")
        away, (opened, taken) = self.shell.elsewhere(), self.shell.handed
        line = walk(*opened) if away and opened is not None and taken is None else None
        to = names(found(line, Reader.EXEC, line.before, KNOWN_TLDS).contacts) if line is not None else ()
        # where nothing says that a shell reads the line, a `>` after a word that no row names may be a comparison
        return tuple(a if a.where != "here" else a._replace(where="remote" if away else None, to=to) for a in self._did
                     if away or a.where != "here" or row(a.tool) is not None)

    @cached_property
    def razed(self) -> list[once.Placed]:
        """What it destroys in the pod outside the pod's scratch files, where exec hands it to the pod's shell."""
        here = not self.shell.typed and any(a.kind == "destroyer" and a.where == "here" for a in self._did)
        return deleteguard.razed(self) if here else []

    @cached_property
    def bulk(self) -> list[deleteguard.Bulk]:
        """The bulk deletes it holds outside the pod's scratch files."""
        return deleteguard.outside(self)

    @property
    def ends(self) -> str:
        """The directory its last command runs in."""
        return self.line.leaves(at=self.at)


class Login(NamedTuple):
    """What the account, credential and login guards read of a tool that logs in by its parameters."""
    reach: Reach
    logins: Sequence[LG.Login] = ()
    ends: str = ""
    wrote: Mapping[str, str] = MappingProxyType({})
