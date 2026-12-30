"""The holds of a run and what each refuses: its stop, the operator's finish or the goals met, the window of the rules
of engagement, the spend, and the depth `recon`. A hold is no record: it is read from the ledger and the clock (`held`)
and ends as its cause does.

`REFUSES` says which starts each hold refuses, by who asks for them. docs/architecture/run.md (What holds a start) tells
the same in words. The depth refuses the making of a target too (`no_target`). The run waits for no work that the holds
of its phase and its depth refuse (`lasting`)."""
from __future__ import annotations

from collections.abc import Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import Enum
from typing import TYPE_CHECKING, Any, Final, Protocol

from magi.clock import parse_stamp

from . import goals as GL
from .models import Hold

if TYPE_CHECKING:
    from .store import EventStore

STOP: Final = "run.stop"
FINISH: Final = "finish"
GOALS: Final = "goals met"
WINDOW: Final = "roe"
SPEND: Final = "spend"
RECON: Final = "recon"
# what each hold is, as a refused start says it
WORDS: Mapping[Hold, str] = {
    STOP: "the run is stopping", FINISH: "the operator's finish stands", GOALS: "the run's goals are met",
    WINDOW: "the rules of engagement hold the run", SPEND: "the run's spend holds new sessions",
    RECON: "roe.depth is recon, which starts no handler, makes no target and lets a typed command only look"}
# the hold of each phase of the run but `working`
OF_PHASE: Mapping[GL.Phase, Hold] = {GL.FINISHING: FINISH, GL.SETTLING: GOALS}


class Asker(Enum):
    """Who asks for a session start."""
    STAGE = "a handler's stage"        # a row's stage, a stage aside, or its stage in course going on: allocation
    SETTLING = "a settling stage"      # one whose work settles what the row owes, or a stage whose work is not named
    HELPER = "a helper's booking"      # a helper's first session, and each further one of its chain
    RESEARCH = "the coordinator's research booking"    # a cve helper the coordinator books itself, and its chain
    REVIEW = "a review's dispatch"     # a reviewer session while the run works
    CLOSEOUT = "close-out's review"    # a reviewer session of close-out, of an owed review or of a document
    TURN = "the planner's turn"        # one that a record of the ledger opens
    MESSAGE = "the operator's turn"    # one that the operator's messages open
    SCOUT = "a row's first scout"      # each session of its chain
    RESCOUT = "a row's next scout"     # one on a row where a helper's session ran, or on a picked host


_ALL = frozenset(Asker)
REFUSES: Mapping[Hold, frozenset[Asker]] = {
    STOP: _ALL,
    FINISH: _ALL - {Asker.MESSAGE, Asker.CLOSEOUT},
    GOALS: frozenset({Asker.STAGE, Asker.RESEARCH, Asker.SCOUT, Asker.RESCOUT}),
    WINDOW: _ALL - {Asker.MESSAGE},
    SPEND: _ALL - {Asker.MESSAGE, Asker.CLOSEOUT, Asker.SCOUT},
    RECON: frozenset({Asker.STAGE, Asker.SETTLING, Asker.HELPER, Asker.RESEARCH}),
}


class Span(Protocol):
    """A time span of the rules of engagement; None is an open end."""
    @property
    def start(self) -> datetime | None: ...
    @property
    def end(self) -> datetime | None: ...


@dataclass(frozen=True)
class _Recorded:
    """A span as a `setting.set` records it."""
    start: datetime | None
    end: datetime | None


@dataclass(frozen=True)
class RoeHold:
    """Why no target may be contacted now, and when that ends."""
    why: str
    until: datetime | None      # None: never, by the window and the blackouts as they are set


def stamp(t: datetime | None) -> str:
    """Time `t` in UTC, to the minute; "…" for None."""
    return t.astimezone(UTC).strftime("%Y-%m-%dT%H:%MZ") if t else "…"


def closed(span: Span | None, blackouts: Sequence[Span], now: datetime) -> RoeHold | None:
    """The hold while `now` is outside the testing window `span` or inside one of `blackouts`. It ends at the first time
    that is inside the window and outside every blackout, so one that ends inside another ends with that one."""
    t, why = now, None
    for _ in range(len(blackouts) + 2):
        moved = False
        if span and span.start and t < span.start:
            why, t, moved = why or f"before the RoE testing window (opens {stamp(span.start)})", span.start, True
        if span and span.end and t >= span.end:
            return RoeHold(why or f"the RoE testing window closed at {stamp(span.end)}", None)
        for b in blackouts:
            if (b.start is None or b.start <= t) and (b.end is None or t < b.end):
                why = why or f"RoE blackout {stamp(b.start)} → {stamp(b.end)}"
                if b.end is None:
                    return RoeHold(why, None)
                t, moved = b.end, True
        if not moved:
            break
    return RoeHold(why, t) if why else None


def closes(span: Span | None, blackouts: Iterable[Span], now: datetime) -> datetime | None:
    """When what may go on at `now` has to end: the window's end or the next blackout's start."""
    return min((t for t in (span.end if span else None, *(b.start for b in blackouts)) if t is not None and t > now), default=None)


def _span(value: Mapping[str, Any]) -> _Recorded:
    return _Recorded(parse_stamp(value.get("start")), parse_stamp(value.get("end")))


# setting -> its name under `engagement.roe` in the snapshot
WINDOW_KEYS = {"roe.window": "window", "roe.blackout": "blackout"}
KEPT = {**WINDOW_KEYS, "roe.depth": "depth"}


def recorded(roe: Mapping[str, Any], now: datetime) -> RoeHold | None:
    """`closed` by the window and the blackouts of `roe` as the ledger records them."""
    return closed(_span(roe["window"]) if roe.get("window") else None, [_span(b) for b in roe.get("blackout") or ()], now)


def stood(settings: Iterable[Mapping[str, Any]], seq: int, since: datetime, now: datetime) -> bool:
    """Whether the rules of engagement held the run without a break from `since`, the time of the record at `seq`, to
    `now`. `settings`: every `setting.set`, oldest first, for the settings changed meanwhile and those before."""
    roe: dict[str, Any] = {}

    def held(until: datetime) -> bool:
        hold = recorded(roe, since)
        return hold is not None and (hold.until is None or hold.until > until)
    for e in settings:
        if (key := WINDOW_KEYS.get(e["key"])) is None:
            continue
        if e["seq"] > seq and (at := parse_stamp(e["ts"]) or since) > since:
            if not held(at):
                return False
            since = at
        roe[key] = e.get("value")
    return held(now)


def window(st: Mapping[str, Any], now: datetime) -> RoeHold | None:
    """The rules-of-engagement hold at `now`, None while testing is allowed."""
    return recorded(st["engagement"].get("roe") or {}, now)


def ceiling(st: Mapping[str, Any]) -> float:
    """The spend ceiling in force in dollars, 0 for none."""
    return float(st["control"].get("max_cost_usd") or 0)


def overspent(st: Mapping[str, Any], store: EventStore) -> bool:
    """Whether the run's spend, without the turns the operator's messages opened, is at the ceiling or over it."""
    return 0 < ceiling(st) <= store.runs.cost_usd()


def recon(st: Mapping[str, Any]) -> bool:
    """Whether the run only looks and does not test."""
    return (st["engagement"].get("roe") or {}).get("depth") == "recon"


def no_target(st: Mapping[str, Any], name: str) -> str | None:
    """Why the run's depth makes no target of host `name`, whoever asks."""
    return f"{name} is not made a target: {WORDS[RECON]}" if recon(st) else None


def lasting(st: Mapping[str, Any]) -> tuple[Hold, ...]:
    """The holds of the run's phase and of its depth, which say what the run is for: it does not wait for the work they
    refuse. The window, the spend and a stop pause it or end it instead."""
    phase = OF_PHASE.get(GL.phase(st))
    return (*((phase,) if phase else ()), *((RECON,) if recon(st) else ()))


def held(store: EventStore, now: datetime) -> dict[Hold, str]:
    """The holds in force at `now`, in the order a start is told of them. The window alone comes with a reason."""
    st = store.state
    out: dict[Hold, str] = {}
    if GL.stop(st) is not None:
        out[STOP] = ""
    out |= dict.fromkeys(lasting(st), "")
    if (roe := window(st, now)) is not None:
        out[WINDOW] = roe.why
    if overspent(st, store):
        out[SPEND] = ""
    return out


def refuses(holds: Collection[Hold], asker: Asker) -> Hold | None:
    """The first of `holds` that refuses a start that `asker` asks for."""
    return next((h for h in holds if asker in REFUSES[h]), None)


def withholds(holds: Collection[Hold]) -> bool:
    """Whether no gate decision is told while `holds` stand, since no session that reads one would start: neither a
    settling stage nor a scout."""
    return all(refuses(holds, a) is not None for a in (Asker.SETTLING, Asker.RESCOUT))
