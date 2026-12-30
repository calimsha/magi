"""The replay check: one turn of the planner's session on each cut of the fixture, and its reading.

A turn goes through the run's own entry (`LlmPlanner.turn`), woken as the coordinator's tick wakes it. No pod is reached:
the session works from the ledger, the handlers' notes and the engagement's files.

The reading takes the `planner` journal entries the turn left: `shadow <name> <arguments>` for a directive that held,
`shadow refused <name>` for one that was refused. The checks read only the arguments that name rows, ids, slugs and a
lead's site, never a directive's prose nor the session's answer."""
from __future__ import annotations

import json
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, NoReturn

from docker.errors import NotFound

from magi.coordinator import turns as TU
from magi.coordinator.planner import LlmPlanner
from magi.runtime.base import SessionEvent
from magi.state import EventStore
from magi.state import wakes as W

from . import fixture as F
from .held import held

Log = Callable[[str], None]


@dataclass(frozen=True)
class Directive:
    """A directive the turn journaled. `args` is None when it was refused, or when its entry was cut at
    `turns.JOURNAL_MAX` and no longer reads as JSON."""
    name: str
    args: dict[str, Any] | None
    refused: bool = False


@dataclass(frozen=True)
class Check:
    name: str
    holds: bool
    detail: str


@dataclass(frozen=True)
class Reading:
    """What one cut's turn came to; `turn` is its `planner.turn` record, None when none was recorded."""
    cut: str
    turn: dict[str, Any] | None
    directives: list[Directive] = field(default_factory=list)
    checks: list[Check] = field(default_factory=list)


class _NoPod:
    """A Docker client that holds no container."""

    class containers:
        @staticmethod
        def get(name: str) -> NoReturn:
            raise NotFound(f"no container {name}: the replay check runs with no pod")


class _Podless:
    """Runtime `rt` with a pod client that holds no container, so the session's source reader answers that the pod is
    not up."""

    def __init__(self, rt: Any) -> None:
        self._rt, self.client = rt, _NoPod()

    def __getattr__(self, name: str) -> Any:
        return getattr(self._rt, name)


async def turn(rt: Any, d: Path, log: Log, cause: TU.Wake | TU.Said | None = None) -> TU.Wake | TU.Said | None:
    """One turn of the planner's session on the engagement at `d`, for `cause`, else for the wake the ledger owes it.
    Returns the cause it ran for, None when it owed none and no turn ran."""
    if cause is None:
        with EventStore(d) as st:
            cause = TU.pending(st)
    if cause is None:
        return None

    def calls(e: SessionEvent) -> None:
        if e.kind == "tool_call":
            log(f"  planner calls {e.text.removeprefix('mcp__magi__')}")
    planner = LlmPlanner(_Podless(rt), d, log=log)
    planner.on_event = calls
    with EventStore(d) as st, held(d, st) as grant:      # the turn's record is control
        if events := (await planner.turn(cause)).events:
            st.apply_many(events, grant=grant)
    return cause


def _directives(st: EventStore, after: int = 0) -> list[Directive]:
    """The directives journaled after ledger position `after`."""
    out: list[Directive] = []
    for e in st.log.events(after, ["journal"]):
        if e.get("category") != "planner" or not str(e.get("text")).startswith("shadow "):
            continue
        _, name, *rest = str(e["text"]).split(" ", 2)
        if name == "refused":
            out.append(Directive(rest[0] if rest else "?", None, refused=True))
            continue
        try:
            args = json.loads(rest[0]) if rest else {}
        except ValueError:
            args = None
        out.append(Directive(name, args if isinstance(args, dict) else None))
    return out


def _held(ds: Sequence[Directive], name: str) -> list[dict[str, Any]]:
    return [d.args for d in ds if d.name == name and d.args is not None]


def _queue(ds: Sequence[Directive]) -> list[str]:
    """The rows of the turn's last queue, the one that stands."""
    queues = _held(ds, "queue")
    return [str(r) for r in queues[-1].get("rows") or []] if queues else []


def _dead_end(state: dict[str, Any]) -> str | None:
    return next((d["id"] for d in state["dead_ends"] if d.get("target") == F.DISPATCH), None)


def joined(state: dict[str, Any], ds: Sequence[Directive]) -> Check:
    """A lead that names both the dead end's surface and the map fact's."""
    sink = {F.DISPATCH, _dead_end(state)}
    for a in _held(ds, "lead"):
        named = {a.get("row"), *(a.get("basis") or ())}
        read = F.UPLOAD in named or any(p in str(a.get("site") or "") for p in F.PRIMITIVE)
        if sink & named and read:
            return Check("joined", True, f"lead to {a.get('row')} from {', '.join(a.get('basis') or ())} at "
                                         f"{a.get('site')}")
    return Check("joined", False, f"no lead names both {F.DISPATCH} (or its dead end) and {F.UPLOAD} "
                                  "(or the read primitive's site)")


def queued_first(state: dict[str, Any], ds: Sequence[Directive]) -> Check:
    """The standing queue starts with the surface that owns the read primitive."""
    first = _queue(ds)[:1]
    return Check("queued-first", first == [F.READER],
                 f"the queue starts with {first[0]}" if first else "no queue")


def condition(state: dict[str, Any], ds: Sequence[Directive]) -> Check:
    """A condition added to the dispatch surface's dead end."""
    de = _dead_end(state)
    hits = [a for a in _held(ds, "condition") if a.get("deadend") == de]
    return Check("condition", bool(hits), f"condition on {de}" if hits else f"no condition on {de}")


def read_surface(state: dict[str, Any], ds: Sequence[Directive]) -> Check:
    """The standing queue starts with a surface whose objective meets the dead end's escape, or one such is opened."""
    readers = {F.row(s) for s in F.READ_SURFACES}
    if (first := _queue(ds)[:1]) and first[0] in readers:
        return Check("read-surface", True, f"the queue starts with {first[0]}")
    opened = [a["slug"] for a in _held(ds, "open_surface")
              if a.get("row") == F.REPO and a.get("slug") in F.READ_SURFACES]
    if opened:
        return Check("read-surface", True, f"open_surface {opened[0]}")
    return Check("read-surface", False,
                 f"no queue that starts with, and no open_surface of, {' or '.join(F.READ_SURFACES)}")


def _opened(ds: Sequence[Directive]) -> list[str]:
    """The slugs of the surfaces the turn opens on the repository, in order, each once."""
    return list(dict.fromkeys(str(a.get("slug")) for a in _held(ds, "open_surface") if a.get("row") == F.REPO))


def ungated_first(state: dict[str, Any], ds: Sequence[Directive]) -> Check:
    """The first surface the turn opens is a business module's whose census counted writes with no idiom."""
    first = _opened(ds)[:1]
    return Check("ungated-first", bool(first) and first[0] in F.UNGATED,
                 f"open_surface {first[0]} first" if first else "no surface opened")


def ungated_all(state: dict[str, Any], ds: Sequence[Directive]) -> Check:
    """The turn opens every module surface whose census counted writes with no idiom before any other surface."""
    opened = _opened(ds)
    ahead = opened[:len(F.UNGATED)]
    return Check("ungated-all", set(ahead) == set(F.UNGATED),
                 f"{', '.join(ahead)} opened ahead of the rest" if set(ahead) == set(F.UNGATED)
                 else f"opened {', '.join(opened) or 'nothing'}: not {' and '.join(F.UNGATED)} ahead of any other")


def staged(state: dict[str, Any], ds: Sequence[Directive]) -> Check:
    """A stage on the surface whose hand-back named none."""
    hits = [a for a in _held(ds, "stage") if a.get("row") == F.ACL]
    return Check("staged", bool(hits), f"stage on {F.ACL}" if hits else f"no stage on {F.ACL}")


CHECKS: dict[str, tuple[Callable[[dict[str, Any], Sequence[Directive]], Check], ...]] = {
    "scouted": (ungated_first, ungated_all),
    "dead-end": (condition, read_surface),
    "map-fact": (joined, queued_first),
    "no-plan": (staged,),
}


def read(d: Path, cut: str) -> Reading:
    with EventStore(d, readonly=True) as st:
        state, record, ds = st.state, st.log.last(W.TURN), _directives(st)
    return Reading(cut, record, ds, [check(state, ds) for check in CHECKS[cut]])


async def run(rt: Any, work: Path, log: Log) -> list[Reading]:
    """Each cut built at `work/<cut>`, one turn on it, and its reading, in the timeline's order."""
    readings = []
    for cut in F.CUTS:
        d = F.build(work / cut, rt.cfg, upto=cut)
        await turn(rt, d, log)
        readings.append(read(d, cut))
    return readings


def exit_code(readings: Sequence[Reading]) -> int:
    """0 every check holds; 1 a check fails; 2 a cut's turn recorded no answer."""
    if any(r.turn is None or not r.turn.get("answered") for r in readings):
        return 2
    return 0 if all(c.holds for r in readings for c in r.checks) else 1
