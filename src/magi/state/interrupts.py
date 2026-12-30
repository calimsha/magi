"""When a running handler session may be interrupted (`refusal`): by a steer that stops its turn (`steer` with
`interrupt`), or by the word that it end, retired or asked to hand back now (`handler.end`).

A record names the coverage row whose handler session runs, no container. The planner interrupts no session in
`supervised` mode. In the other modes it interrupts a session once, and the session after that one runs to its own end;
the next may be interrupted again. The handler row keeps this bound (`planner_cut`), so a restart does not lift it. A
resume continues its session and leaves the bound as it is. The coordinator bounds the interruptions of one turn of the
planner's (`coordinator/turns.py`)."""
from __future__ import annotations

from typing import Final

from . import tracks as TR
from .rows import find

PLANNER: Final = "planner"  # the actor of the records, and the author of the interrupt (`runtime/control.py`)
FIELD = "planner_cut"       # the handler row's field: CUT, AFTER or absent
CUT = "cut"                 # the planner interrupted the row's running session
AFTER = "after"             # the row's running session follows one the planner interrupted
SUPERVISED = "supervised"   # the mode in which the operator alone interrupts a running session

_BOUND = {CUT: "you interrupted its running session already: the planner interrupts a session once",
          AFTER: "its running session follows one you interrupted: that session runs to its own end"}


def refusal(st: dict, si: str, *, mode: bool = True, planner: bool = True, cancel: bool = False) -> str | None:
    """Why the running session of row `si` may not be interrupted, retired or wrapped up, None when it may. `mode` False
    leaves `supervised` mode out. A `cancel` takes a container too, for a session of its own such as a consolidation."""
    if planner and mode and st["engagement"]["mode"] == SUPERVISED:
        return ("in supervised mode a running session is the operator's to interrupt, retire or wrap up (/steer!, "
                "/retire, /handback)")
    if TR.coverage_row(st, si) is None:
        return f"{si} is no coverage row: name the row whose handler session runs"
    if not cancel and TR.is_container(st, si):
        return f"{si} is worked by its audit surfaces: name the one whose session runs"
    h = find(st["handlers"], "scope_item", si)
    if h is None or h.get("status") != "active":
        return f"no session of {si} runs: a steer reaches its next one, and the coordinator decides its next start"
    if planner and (bound := h.get(FIELD)) is not None:
        return f"{si}: {_BOUND[bound]}"
    return None


def interrupted(st: dict, si: str) -> None:
    """Fold the planner's interruption of row `si`'s running session."""
    if (h := find(st["handlers"], "scope_item", si)) is not None:
        h[FIELD] = CUT


def started(h: dict) -> None:
    """Fold the start of a fresh session, no resume, into its handler row `h`."""
    if h.pop(FIELD, None) == CUT:
        h[FIELD] = AFTER
