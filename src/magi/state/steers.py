"""How long a steer lives, and how far the sessions of a coverage row were told the steers that apply to it.

The store stamps a steer with the row's stage in course (`for_stage`, the position of the start that began it). One
stamped 0 was written while none was in course, or for every row, and belongs to the stage that first reads it. The
planner's and the harness's lapse unread when their stage ends; the others are carried to the row's next stage.
docs/architecture/sessions.md (Steers) tells how a steer reaches a session.

Each session has a cursor, the highest ledger position among the texts that reached it, and the row's mark is the
highest of them. A read passes over nothing that it could read later, so a steer at or before the mark was told.

What the planner asked of a session or of a pass takes effect only while a planner directs, and has directed since
before it was asked (`undirected`). A planner that directs again brings none of it back."""
from __future__ import annotations

import json
import sqlite3
from collections.abc import Callable, Iterable, Mapping
from typing import Any, NamedTuple

from .frozen import rows_by
from .models import SetAside
from .rows import find

# the authors whose steer lapses undelivered when the stage it was written for ends
LAPSING = frozenset({"planner", "harness"})

PLANNER_SESSION = "coordinator.planner_session"     # the setting's key: a planner directs while its value is `direct`
DIRECT = "direct"

WAITING, DELIVERED, CARRIED, LAPSED = "waiting", "delivered", "carried", "lapsed"
STANDINGS = (WAITING, CARRIED, DELIVERED, LAPSED)


class Told(NamedTuple):
    """How far a row's sessions were told: its mark, 0 when none has read."""
    mark: int = 0

    def reached(self, s: Mapping) -> bool:
        return s["at"] <= self.mark


def cursor(st: Mapping, si: str, worker: str | None) -> int:
    """The cursor of session `worker` on row `si`, 0 when it has read nothing."""
    if worker is None:
        return 0
    return max((r["upto"] for r in rows_by(st.get("session_reads") or (), "scope_item", si)
                if r["worker_id"] == worker), default=0)


def mark(st: Mapping, si: str) -> int:
    """The highest cursor of row `si`'s sessions, 0 when none has read."""
    return max((r["upto"] for r in rows_by(st.get("session_reads") or (), "scope_item", si)), default=0)


def told(st: Mapping, si: str) -> Told:
    return Told(mark(st, si))


def marks(st: Mapping) -> dict[str, Told]:
    """How far each row was told, of those whose sessions read anything."""
    out: dict[str, int] = {}
    for r in st.get("session_reads") or ():
        out[r["scope_item"]] = max(out.get(r["scope_item"], 0), r["upto"])
    return {si: Told(m) for si, m in out.items()}


def handler(st: Mapping, si: str) -> Mapping:
    return find(st.get("handlers") or [], "scope_item", si) or {}


def marker(st: Mapping, si: str) -> int | None:
    """The position of the start that began row `si`'s newest stage of its own, ended or not; 0 when none did. None
    before the row's first session: there is no stage to go on with."""
    h = find(st.get("handlers") or [], "scope_item", si)
    return None if h is None else int(h.get("marker") or 0)


def floor(st: Mapping, si: str) -> int:
    """Row `si`'s mark as it was when its stage began. A fresh session of the stage reads again from there, so it hears
    what was told within the stage."""
    return int(handler(st, si).get("floor") or 0)


def in_course(st: Mapping, si: str) -> int:
    """What a steer recorded on row `si` at this point is stamped with: the marker of its stage in course, 0 when a
    hand-back ended it or none was begun."""
    return course(handler(st, si))


def course(h: Mapping) -> int:
    """`in_course` of handler row `h`."""
    m = int(h.get("marker") or 0)
    return 0 if m and h.get("ended") == m else m


def aside(h: Mapping) -> SetAside | None:
    """The kind of the stage aside in course on handler row `h`: a hand-back ends it, a park or a cut does not. None
    also for one whose spawns name no kind."""
    return ran_aside(h) if h.get("aside_at") else None


def ran_aside(h: Mapping) -> SetAside | None:
    """The kind of the stage aside that the last session of handler row `h` ran, ended or not. None also when its spawns
    name no kind."""
    kind = h.get("aside")
    return None if kind == "aside" else kind


def directing(value: object, at: int) -> int:
    """Since when a planner directs once `PLANNER_SESSION` was set to `value` at position `at`; 0: none does."""
    return at if value == DIRECT else 0


def since(st: Mapping) -> int | None:
    """Since when a planner directs, 0 when none does. None while the ledger records no `PLANNER_SESSION`, which counts
    as directing from its start."""
    return st["engagement"].get("directs")


def undirected(directs: int | None, actor: str, at: int) -> bool:
    """Whether what `actor` recorded at `at` is the planner's and takes no effect: no planner directs, or one does only
    since a later position. `directs` is `since`'s."""
    return actor == "planner" and directs is not None and not 0 < directs < at


def lapses(st: Mapping, s: Mapping, stage: int | None) -> bool:
    """Whether the undelivered steer `s` reaches no session of stage `stage`; None stands for a stage that has not
    begun."""
    if s.get("lapsed") or undirected(since(st), s["actor"], s["at"]):
        return True
    if s["actor"] not in LAPSING:
        return False
    return s["for_stage"] > 0 and s["for_stage"] != stage


def standing(st: Mapping, s: Mapping, told_: Told, stage: int | None) -> str:
    """Where steer `s` stands with its row's sessions, `stage` being the one in course: `waiting` for a session of its
    own stage, `carried` when it waits for a later one."""
    if told_.reached(s):
        return DELIVERED
    if lapses(st, s, stage):
        return LAPSED
    for_stage = s.get("for_stage")
    return WAITING if not for_stage or for_stage == stage else CARRIED


def due(st: Mapping, steers: Iterable[Mapping], told_: Told, stage: int | None) -> list[dict]:
    """The steers that a session of stage `stage` has still to read; None stands for one that begins a stage."""
    return [dict(s) for s in steers if not told_.reached(s) and not lapses(st, s, stage)]


def ending(st: Mapping, si: str, stage: int) -> list[dict]:
    """The receipts of the steers that lapse as stage `stage` of row `si` ends."""
    if not stage:
        return []
    t = told(st, si)
    return [{"kind": "receipt", "act": s["at"], "of": "steer", "outcome": "lapsed", "reason": "stage-ended"}
            for s in st.get("steers") or () if s["scope_item"] == si and s["actor"] in LAPSING
            and s["for_stage"] == stage and not s.get("lapsed") and not t.reached(s)]


class Steers:
    """The steers of one ledger, asked of their tables at one head: cheap enough to poll at every tool call."""
    __slots__ = ("_reading",)

    def __init__(self, reading: Callable[[Callable[[sqlite3.Connection], Any]], Any]) -> None:
        self._reading = reading

    def told(self, si: str) -> tuple[list[dict], Told]:
        """The steers of row `si`, of its parent row and of `*`, oldest first, and how far its own sessions were told: a
        parent's steer from before the row was made reaches its first session."""
        def read(conn: sqlite3.Connection) -> tuple[list[dict], int]:
            rows = [{k: json.loads(v) if k in ("refs", "limits") else v for k, v in dict(r).items() if v is not None}
                    for r in conn.execute(
                        "SELECT * FROM steers WHERE scope_item IN (?, '*', "
                        "(SELECT parent FROM coverage WHERE scope_item = ?)) ORDER BY n", (si, si))]
            m = conn.execute("SELECT max(upto) FROM session_reads WHERE scope_item=?", (si,)).fetchone()[0]
            return rows, int(m or 0)

        rows, m = self._reading(read)
        return rows, Told(m)
