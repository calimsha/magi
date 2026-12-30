"""The admission of a session start: whether the run starts a session now (`refusal`), asked by whoever starts one. The
run's holds answer first, by who asks (`holds.REFUSES`), then the row a run is bound to, then the state of the row.
docs/architecture/run.md (What holds a start) tells the whole.

Two starts do not ask: close-out's reporter, for which close-out reads the stop and the window itself, and the heal
probe of a failed binding, which a stop alone holds back. `magi run --max-spawns` is no part of it: which starts it
counts is known only once a start has its binding, so `stages.start` reads it.

A refused start runs nothing, and what asked for it stays owed. A gate's decision stays with its row until a later start
tells it (`gates.unsettled`). The stop is read again as each session launches, and for a scout or a helper the run's
phase too (`launching`)."""
from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

from magi.state import goals as GL
from magi.state import holds as HD
from magi.state import lifecycle as LC
from magi.state import models as M
from magi.state import tracks as TR
from magi.state.holds import Asker

from . import driver as DV
from . import tracking as TK

if TYPE_CHECKING:
    from .loop import Coordinator


@dataclass(frozen=True)
class Start:
    """A session start: who asks for it (`asker`) and the row it works when it works one (`row`)."""
    asker: Asker
    row: str | None = None


@dataclass(frozen=True)
class Refusal:
    """A start refused: the run's hold that refuses it (`why`; None: the row does), and the reason of the row or of the
    window (`hold`)."""
    why: M.Hold | None
    hold: str = ""

    def __str__(self) -> str:
        if self.why is None:
            return self.hold
        return f"{HD.WORDS[self.why]} ({self.hold})" if self.hold else HD.WORDS[self.why]


# who asks for the work of a row, which a run bound to one starts for that row alone (`bound`) and which waits for the
# harness's own runs of the row's recon (`driver.holds`)
ROW_WORK = frozenset({Asker.STAGE, Asker.SETTLING, Asker.HELPER, Asker.SCOUT, Asker.RESCOUT})


def bound(c: Coordinator, si: str) -> bool:
    """Whether the run works row `si`: every row, or, of a run bound to one, that row and its tracks."""
    return c.row is None or c.row in (si, TR.host_of(si))


def refusal(c: Coordinator, start: Start) -> Refusal | None:
    """Why the run starts no session for `start` now, None when it admits one. A hold of the run is told before the
    row's own reason."""
    held = HD.held(c.store, c.now())
    if (hold := HD.refuses(held, start.asker)) is not None:
        return Refusal(hold, held[hold])
    if c.row is not None and (start.asker not in ROW_WORK or (start.row is not None and not bound(c, start.row))):
        return Refusal(None, f"the run is bound to {c.row}")
    if (start.asker in (Asker.STAGE, Asker.SETTLING) and start.row is not None
            and TK.rescout_owed(c.store.state, start.row)):
        return Refusal(None, "the row waits for its scout")
    if start.asker in ROW_WORK and start.row is not None and DV.holds(c, start.row):
        return Refusal(None, "the harness runs the row's first look")
    if start.asker in (Asker.HELPER, Asker.RESEARCH) and start.row is not None:
        row = TR.coverage_row(st := c.store.state, start.row)
        if row is not None and (LC.row_held(st, row) is not None or LC.set_aside(row)):
            return Refusal(None, "the row is held or set aside")
    return None


def in_phase(phase: GL.Phase, asker: Asker) -> bool:
    """Whether the run's `phase` starts what `asker` asks for. The run does not wait for a gate whose session it would
    not start."""
    hold = HD.OF_PHASE.get(phase)
    return hold is None or asker not in HD.REFUSES[hold]


def launching(c: Coordinator, asker: Asker | None) -> Refusal | None:
    """Why a session that was admitted does not launch after all, None when it does: a stop read since or, where `asker`
    is named, the hold of the run's phase or depth."""
    st = c.store.state
    if GL.stop(st) is not None:
        return Refusal(HD.STOP)
    no = None if asker is None else HD.refuses(HD.lasting(st), asker)
    return None if no is None else Refusal(no)
