"""The planner's queue (`coverage.queue`): the coverage rows it names take the next free handler slots in its
order, inside the classes `allocation.rank` gives. A row that is no candidate now, a held one among them, is
admitted: allocation passes over it at each pass and it keeps its place.

One queue is in force, the newest. It lapses at the first of:
- the record of a planner's turn that started after the queue was recorded. The turn that wrote it started
  before, so its own record leaves the queue standing;
- `spawns` stages begun since, in a fresh session or a resumed one (`control.spawns_used`);
- the start of the last row it names."""
from __future__ import annotations

from .. import lifecycle as LC
from .. import models as M
from .. import tracks as TR
from ..refusal import Refused
from .registry import WHOLE, admit, fold

QUEUE = "queue"             # the snapshot section of the queue in force


def _in_force(st: dict) -> dict | None:
    """The queue in force, its section's one row; None when there is none."""
    return next(iter(st.get(QUEUE) or ()), None)


def stamp(st: dict, si: str) -> int | None:
    """What the `handler.spawn` of row `si` is stamped with (`from_queue`): the position the queue in force was
    recorded after when it names `si`, else None."""
    q = _in_force(st)
    return q["after_seq"] if q is not None and si in q["rows"] else None


def started(st: dict, ev: M.HandlerSpawn) -> str:
    """Take the started row out of the queue, and drop a queue that is empty or used up. `control.spawns_used`
    counts this start already. Returns the words the spawn's delta gains."""
    q = _in_force(st)
    if q is None:
        return ""
    words = ""
    if ev.from_queue is not None and ev.scope_item in q["rows"]:
        q["rows"].remove(ev.scope_item)
        words = f"; taken from the planner's queue ({len(q['rows'])} row(s) left)"
    if not q["rows"]:
        del st[QUEUE]
        return words + "; the planner's queue lapses: every row it named has started"
    if st["control"]["spawns_used"] - q["at_spawn"] >= q["spawns"]:
        del st[QUEUE]
        return words + f"; the planner's queue lapses after {q['spawns']} spawn(s)"
    return words


def turned(st: dict, started_at: int) -> str:
    """Drop the queue when the turn, begun at ledger position `started_at`, started after it was recorded.
    Returns the words the turn's delta gains."""
    q = _in_force(st)
    if q is None or started_at <= q["after_seq"]:
        return ""
    del st[QUEUE]
    return "; the planner's queue lapses"


def _refusal(st: dict, si: str, seen: set[str]) -> str | None:
    """Why a queue may not name row `si` (`seen`: the rows it names before `si`), None when it may."""
    r = TR.coverage_row(st, si)
    if si in seen:
        return "is named twice: name each row once"
    if r is None:
        return "is no coverage row"
    if TR.is_container(st, si):
        return "is worked by its audit surfaces, never a candidate: name them"
    if LC.decomposed(r):
        return "is decomposed, never a candidate: its hosts are the rows"
    if LC.done(r):
        return f"is {LC.state(r)}: a done row is never a candidate"
    return None


@admit("coverage.queue")
def _queue_admit(st, mp, ev: M.CoverageQueue) -> None:
    if ev.spawns is None:
        raise Refused("coverage.queue: its `spawns` is the coordinator's to stamp, and it has none")
    seen = set[str]()
    for si in ev.rows:
        if (why := _refusal(st, si, seen)) is not None:
            raise Refused(f"queue: {si} {why}")
        seen.add(si)


@fold("coverage.queue", queue=WHOLE)
def _queue(st, mp, ev: M.CoverageQueue, ts: str) -> str:
    st[QUEUE] = [{"rows": list(ev.rows), "reason": ev.reason, "spawns": ev.spawns, "after_seq": st["last_seq"],
                  "at_spawn": st["control"]["spawns_used"], "ts": ts}]
    return (f"planner queue: {', '.join(ev.rows)}; it lapses at the planner's next turn or after {ev.spawns} "
            "spawn(s)")
