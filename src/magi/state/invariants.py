"""The run's invariants: what a recorded ledger must show of how its run went, each checked by a pure reader of it.

`docs/run-properties.md` states each run property under its number (`Invariant.prop`), with the limit of its check and
the terms the readers share. Who prints the readings: `docs/architecture/run.md`, "Run invariants and the run account".

A reader compares recorded values and judges no text's meaning. What the ledger does not record is counted apart, as
`unknown`, `ambiguous` or `unrecorded`, and is never a breach. Stamps resolve whole seconds: a session's start has no
ledger position, so nothing orders it against a record of the same second. An invariant that measures a figure of the
run (`Invariant.measures`) gives no breach."""
from __future__ import annotations

import re
import statistics
from bisect import bisect_left, bisect_right
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from functools import cached_property
from itertools import accumulate, pairwise
from typing import TYPE_CHECKING, Any

from magi.clock import parse_stamp, utc_stamp

from . import facets as FC
from . import gates as GT
from . import goals as GL
from . import holds as HD
from . import kinds as K
from . import lifecycle as LC
from . import models as M
from . import rows as RW
from .fold.coverage import close_hold
from .fold.handlers import keeps_state
from .metrics import answered_messages, counts
from .runs import opened, tool_results
from .steers import LAPSING
from .text import cut
from .tracks import is_lead_slug
from .wakes import ENDINGS, MADE, MEMORY, OPERATOR, SAID, TURN, ends_stage, lands, rows_made, usage_worker

if TYPE_CHECKING:
    from .store import EventStore

SPAWN, RETURN, READ, CLOSE = "handler.spawn", "handler.return", "session.read", "gate.close"
COORDINATOR = "coordinator"       # the actor of the coordinator's records
JOURNALED = "operator"            # the journal category of the coordinator's lines for the operator
WORKER = "worker:"                # how the actor of a worker's record opens
REPORTER = "reporter"             # the role whose session's start begins a close-out
REVIEW_ROLES = ("reviewer", "reporter")
HANDBACK_TOOL = "handback"        # the worker tool a session hands back with, as its refused results name it
ADVANCING = ("achieved", "advanced")    # the attempt outcomes that advance the run
EVERY_ROW = "*"                   # the row a steer to every row names
PROMPT_S = 10                     # the seconds after a policy decision within which it is settled
WORK_CALLS_MIN = 2                # the work calls a session part makes at least to do work
SHOWN = 5                         # the breaches of one invariant the debrief names before it counts the rest
WHAT_MAX = 80                     # the characters of a recorded text a breach quotes
STAMP_STEP = timedelta(seconds=1)  # what a stamp resolves
ROOM = ("binding", "mark")        # why a fresh session that a stage's own session could not hold is fresh
EXPLOITED = ("achieved", "structural")   # the attempt outcomes that settle a CVE: exploited, found not vulnerable
# a CVE that a CVE stage's objective lists (`coordinator/stages.py::cve_stage_objective`)
_STAGED_CVE = re.compile(r"^- (CVE-\d{4}-\d{4,7}) \[", re.MULTILINE)


def recorded_calls(ret: Mapping[str, Any]) -> int | None:
    """The work calls that `ret`, a `handler.return`, records of its part; None where the part may never have been
    counted."""
    ending = ret.get("ending")
    calls = int(ret.get("work_calls") or 0)
    # a restart returns the part it found open as cancelled and uncounted, so a cancelled part's zero proves nothing
    return None if ending is None or (ending == M.ENDED_CANCELLED and not calls) else calls


Piece = tuple[str, str | None]       # a piece of skill material: (skill, reference; None for the skill's spine)
_NEVER, _ALWAYS = float("-inf"), float("inf")


@dataclass
class Uptake:
    """What the sessions of one row, or of every row, record of the material they opened, in epoch seconds. A session
    still open ends at _ALWAYS."""
    opened: dict[Piece, tuple[float, float]]    # the latest start and the latest end of a session that opened the piece
    unknown_until: float = _NEVER               # the latest end of a session with no record of what it opened
    alive_until: float = _NEVER                 # the latest end of any session

    def add(self, started: float, ended: float, seen: Iterable[Piece] | None) -> None:
        self.alive_until = max(self.alive_until, ended)
        if seen is None:
            self.unknown_until = max(self.unknown_until, ended)
            return
        for piece in seen:
            s0, e0 = self.opened.get(piece, (_NEVER, _NEVER))
            self.opened[piece] = (max(s0, started), max(e0, ended))


@dataclass(frozen=True)
class Part:
    """One session part of handler row `row`. Its return is None where the ledger holds none before the row's next
    start."""
    row: str
    spawn: Mapping[str, Any]
    ret: Mapping[str, Any] | None

    @property
    def worker(self) -> str:
        """The worker the part ran as, as the usage rows name it."""
        return str(self.spawn.get("worker_id") or "").removeprefix(WORKER)

    @property
    def calls(self) -> int | None:
        """Its work calls (`recorded_calls`); None with no return."""
        return None if self.ret is None else recorded_calls(self.ret)


@dataclass(frozen=True)
class Held:
    """What a row held at a coordinator's close as covered: the facets and leads that keep a row from closing (`ids`),
    whether every facet of it that counts was ruled out (`CloseHold.alone`), and its census seeds open or waiting."""
    ids: tuple[str, ...]
    alone: bool
    census: int


@dataclass(frozen=True)
class Run:
    """One ledger at one head, as the invariants read it (`recorded`)."""
    st: Mapping[str, Any]
    mp: Mapping[str, Any]
    hosts: Sequence[Mapping[str, Any]]
    events: Sequence[dict[str, Any]]            # every event but the observations, oldest first
    sessions: Sequence[dict[str, Any]]
    usage: Sequence[dict[str, Any]]
    span: tuple[str | None, str | None]         # the times of the log's first and last event
    held: Mapping[int, Held]                    # by the position of the coordinator's close as covered

    @cached_property
    def kinds(self) -> dict[str, list[dict[str, Any]]]:
        """The events by kind, oldest first."""
        out: dict[str, list[dict[str, Any]]] = {}
        for e in self.events:
            out.setdefault(e["kind"], []).append(e)
        return out

    @cached_property
    def parts(self) -> list[Part]:
        """Every session part, in the order of their spawns."""
        out: list[Part] = []
        running: dict[str, int] = {}
        for e in self.events:
            if e["kind"] == SPAWN:
                running[str(e["scope_item"])] = len(out)
                out.append(Part(str(e["scope_item"]), e, None))
            elif e["kind"] == RETURN and (i := running.pop(str(e["scope_item"]), None)) is not None:
                out[i] = Part(out[i].row, out[i].spawn, e)
        return out

    @cached_property
    def row_parts(self) -> dict[str, tuple[list[int], list[Part]]]:
        """Per row, its parts in spawn order with their spawns' positions beside them (for `bisect`)."""
        out: dict[str, tuple[list[int], list[Part]]] = {}
        for p in self.parts:
            seqs, parts = out.setdefault(p.row, ([], []))
            seqs.append(p.spawn["seq"])
            parts.append(p)
        return out

    def part_at(self, row: str, seq: int) -> Part | None:
        """The part of `row` running at ledger position `seq`: begun before it, with no return at it or before."""
        seqs, parts = self.row_parts.get(row, ([], []))
        i = bisect_left(seqs, seq) - 1
        if i < 0 or ((ret := parts[i].ret) is not None and ret["seq"] <= seq):
            return None
        return parts[i]

    def spawns_between(self, row: str, after: int, before: int) -> int:
        """How many parts of `row` began after ledger position `after` and before `before`."""
        seqs = self.row_parts.get(row, ([], []))[0]
        return max(0, bisect_left(seqs, before) - bisect_right(seqs, after))

    @cached_property
    def told(self) -> dict[tuple[str, str], list[tuple[int, Mapping[str, Any]]]]:
        """The reads that told a decision, by the row and the step of its gate, oldest first, each with the position of
        the decision it told."""
        out: dict[tuple[str, str], list[tuple[int, Mapping[str, Any]]]] = {}
        for e in self.kinds.get(READ, ()):
            for step, at in (e.get("told") or {}).items():
                out.setdefault((str(e["scope_item"]), step), []).append((at, e))
        return out

    @cached_property
    def decisions(self) -> list[dict[str, Any]]:
        """Every decision of a gate that awaited one (`gates.settlements`), with its `state` at the last ledger event
        and, for a `told` one, the `read` that told it."""
        out = []
        for w in GT.settlements(self.events):
            settled, read = w["settled_seq"], None
            if settled is not None:
                # a read names the newest record of a decision that was recorded again, so its position may be later
                read = next((e for at, e in self.told.get((w["handler"], w["step"]), ())
                             if w["decided_seq"] <= at < settled), None)
                state = "ended" if read is None else "told"
            elif w["asked_again_seq"] is not None:
                state = "asked_again"
            else:
                age = seconds(w["decided"], self.span[1])
                state = "pending" if age is not None and age <= PROMPT_S else "overdue"
            out.append({**w, "state": state, "read": read})
        return out

    @cached_property
    def spend(self) -> tuple[list[datetime], list[float], float]:
        """The usage rows' stamps in time order, what the run had spent up to and including each, and the whole spend,
        which alone counts the rows without a stamp."""
        stamped = sorted((at, float(u.get("cost_usd") or 0.0)) for u in self.usage
                         if (at := parse_stamp(u.get("ts"))) is not None)
        return ([at for at, _ in stamped], list(accumulate(c for _, c in stamped)),
                sum(float(u.get("cost_usd") or 0.0) for u in self.usage))

    @cached_property
    def material(self) -> dict[str | None, Uptake]:
        """What the sessions record of the material they opened, per row, and for all rows together under EVERY_ROW."""
        out: dict[str | None, Uptake] = {EVERY_ROW: Uptake({})}
        for s in self.sessions:
            started, ended = parse_stamp(s.get("started_ts")), parse_stamp(s.get("ended_ts"))
            span = (_NEVER if started is None else started.timestamp(), _ALWAYS if ended is None else ended.timestamp())
            seen = opened(s)
            for key in {s.get("scope_item"), EVERY_ROW}:
                out.setdefault(key, Uptake({})).add(*span, seen)
        return out


@dataclass(frozen=True)
class Breach:
    """One breach of an invariant: what breached, in the ledger's own terms (`what`), the ledger positions that locate
    it (`at`), the row, host or worker it is on (`on`) and the figure it measured (`value`: seconds, calls, a count)."""
    what: str
    at: tuple[int, ...] = ()
    on: str | None = None
    value: float | None = None


Figures = dict[str, Any]
Reader = Callable[[Run], tuple[list[Breach], Figures]]


@dataclass(frozen=True)
class Invariant:
    """One invariant: `prop` numbers the run property it checks (docs/run-properties.md), and one that `measures` gives
    figures and no breach."""
    id: str
    prop: str
    read: Reader
    measures: bool = False
    candidates: str | None = None       # the figure that locates what may be a breach and the ledger cannot settle


@dataclass(frozen=True)
class Reading:
    """What one invariant read of a run."""
    invariant: Invariant
    breaches: tuple[Breach, ...]
    figures: Figures


def recorded(store: EventStore) -> Run:
    """`store`'s ledger as the invariants and the run account read it, all of it at one head."""
    with store.pinned():
        st, mp = store.snapshot()
        events = store.log.events(exclude=K.tagged(K.OBSERVATION))
        return Run(st, mp, RW.hosts(mp), events, store.runs.sessions(), store.runs.usage_rows(), store.log.span(),
                   _held(store))


def coordinators_close(e: Mapping[str, Any]) -> bool:
    """Whether event `e` is a close as covered that is not the operator's."""
    return (e["kind"] == "coverage.close" and e.get("state", LC.COVERED) == LC.COVERED
            and not e.get("by_operator"))


def _held(store: EventStore) -> dict[int, Held]:
    """What the row of each coordinator's close as covered held just before it, the log folded up to there."""
    out: dict[int, Held] = {}

    def before(e: dict, st: dict, mp: dict) -> None:
        if coordinators_close(e):
            si = e["scope_item"]
            k = FC.keeps(st, si, mp)
            census = sum(1 for f, s in FC.states(st, si, mp) if s in FC.OWES and f.get("origin") == "census")
            out[e["seq"]] = Held(tuple(k.ids), close_hold(st, mp, si).alone, census)
    store.replay(before)
    return out


def of_kind(run: Run, kind: str) -> list[dict[str, Any]]:
    """`run`'s events of `kind`, oldest first."""
    return run.kinds.get(kind, [])


def seconds(start: object, end: object) -> int | None:
    """The whole seconds from stamp `start` to stamp `end`; None when either is no stamp."""
    a, b = parse_stamp(start), parse_stamp(end)
    return None if a is None or b is None else int((b - a).total_seconds())


def spread(values: Sequence[float]) -> Figures:
    """How many `values` there are, their median, their largest and their sum (median and largest None for none)."""
    return {"n": len(values), "median": statistics.median(values) if values else None,
            "max": max(values, default=None), "sum": sum(values)}


def spent(run: Run, since: datetime | None = None, until: datetime | None = None) -> float:
    """What the usage rows written from `since` and before `until` cost; with neither, every row's."""
    stamps, total, whole = run.spend
    if since is None and until is None:
        return round(whole, 4)

    def by(at: datetime | None) -> float:
        i = len(stamps) if at is None else bisect_left(stamps, at)
        return total[i - 1] if i else 0.0
    return round(by(until) - (by(since) if since is not None else 0.0), 4)


def idle_parts(run: Run) -> list[Part]:
    """The parts known to have done no work: a recorded count under WORK_CALLS_MIN, the part not ended on an error."""
    return [p for p in run.parts if p.ret is not None and p.ret.get("ending") != M.ENDED_ERROR
            and (calls := p.calls) is not None and calls < WORK_CALLS_MIN]


def _same_second(a: datetime, b: datetime) -> bool:
    return int(a.timestamp()) == int(b.timestamp())


# ---------------------------------------------------------------- close-out

def close_out_starts(run: Run) -> list[datetime]:
    """When each reporter session started, oldest first: a close-out begins with the start of its first one."""
    return sorted(at for s in run.sessions if s["role"] == REPORTER and (at := parse_stamp(s.get("started_ts"))))


def _close_out_terminal(run: Run) -> tuple[list[Breach], Figures]:
    """A handler session, fresh or resumed, started after the second in which the first close-out began. One started in
    that second is ambiguous (`same_second`)."""
    starts = close_out_starts(run)
    began = starts[0] if starts else None
    out, tied = [], []
    for e in of_kind(run, SPAWN):
        if began is None or (at := parse_stamp(e["ts"])) is None or at < began:
            continue
        if _same_second(at, began):
            tied.append(e["seq"])
        else:
            out.append(Breach("resumed session" if e.get("resume") else "fresh session", (e["seq"],), e["scope_item"]))
    return out, {"close_out_began": None if began is None else utc_stamp(began), "spawns": len(of_kind(run, SPAWN)),
                 "same_second": tied}


def _failed_set_asides(events: Iterable[Mapping[str, Any]]) -> list[tuple[Mapping[str, Any], list[Mapping[str, Any]]]]:
    """Each `coverage.set` by which the coordinator, not on the operator's word, deferred a row after failed sessions,
    with their returns: all since the row's last hand-back, park or such set-aside, one at least."""
    failing: dict[str, list[Mapping[str, Any]]] = {}
    out = []
    for e in events:
        si = str(e.get("scope_item"))
        if e["kind"] == RETURN:
            if e.get("ending") in (M.ENDED_HANDBACK, M.ENDED_PARKED):
                failing.pop(si, None)
            else:
                failing.setdefault(si, []).append(e)
        elif (e["kind"] == "coverage.set" and e.get("state") == LC.DEFERRED and e.get("actor") == COORDINATOR
              and not e.get(LC.BY_OPERATOR) and si in failing):
            out.append((e, failing.pop(si)))
    return out


def _moved(e: Mapping[str, Any]) -> tuple[str, ...]:
    """The rows whose lifecycle state event `e` moves. A stage that keeps its row's state moves none (`keeps_state`),
    and a host stays as it is when its leads get rows of their own."""
    if e["kind"] == SPAWN:
        return () if keeps_state(bool(e.get("revise")), e.get("reason")) else (str(e.get("scope_item")),)
    if e["kind"] == "coverage.tracks":
        return () if all(map(is_lead_slug, e["tracks"])) else (str(e.get("scope_item")),)
    if (e["kind"] in ("coverage.close", "coverage.decompose", "coverage.revisit", "lead.pick")
            or (e["kind"] == "coverage.set" and e.get("state"))):
        return (str(e.get("scope_item")),)
    return ()


def _standing(standing: dict[str, Mapping[str, Any]], e: Mapping[str, Any], failed: Mapping[int, Any]) -> None:
    """`standing`, the set-asides after failed sessions that stand per row, once event `e` is recorded."""
    for si in _moved(e):
        standing.pop(si, None)
    if e["seq"] in failed:
        standing[str(e["scope_item"])] = e


def _close_out_over_failed_row(run: Run) -> tuple[list[Breach], Figures]:
    """A row whose set-aside after failed sessions stood when a reporter started. One that stood for a part of that
    second only is ambiguous (`same_second`)."""
    failed = {e["seq"]: returns for e, returns in _failed_set_asides(run.events)}
    starts = close_out_starts(run)
    before: dict[str, Mapping[str, Any]] = {}
    found: dict[int, Breach] = {}
    tied: set[int] = set()
    i = 0
    for began in starts:
        while i < len(run.events) and ((at := parse_stamp(run.events[i]["ts"])) is None or at < began):
            _standing(before, run.events[i], failed)
            i += 1
        through, j = dict(before), i
        always = ever = {e["seq"]: e for e in before.values()}
        while j < len(run.events) and (at := parse_stamp(run.events[j]["ts"])) is not None and _same_second(at, began):
            _standing(through, run.events[j], failed)
            j += 1
            now = {e["seq"]: e for e in through.values()}
            always, ever = {k: v for k, v in always.items() if k in now}, {**ever, **now}
        tied |= ever.keys() - always.keys()
        for seq, e in always.items():
            found.setdefault(seq, Breach(f"close-out began {utc_stamp(began)} over the row set aside after "
                                         f"{len(failed[seq])} failed session(s)",
                                         (*(r["seq"] for r in failed[seq]), seq), e["scope_item"]))
    return ([found[seq] for seq in sorted(found)],
            {"reporter_starts": len(starts), "failed_set_asides": len(failed), "same_second": sorted(tied - found.keys())})


def _failure_not_charged(run: Run) -> tuple[list[Breach], Figures]:
    """A row set aside after failed sessions of which one failed for a cause that is not the work's, as the coordinator
    charges them. A return that names no cause is counted apart."""
    found = _failed_set_asides(run.events)
    out, unrecorded = [], 0
    for e, returns in found:
        causes = [r.get("cause") for r in returns]
        unrecorded += causes.count(None)
        if others := [c for c in causes if c not in ("work", None)]:
            out.append(Breach(f"set aside after {len(returns)} failed session(s), {len(others)} of them not the work's "
                              f"({', '.join(dict.fromkeys(others))})",
                              (*(r["seq"] for r in returns), e["seq"]), e["scope_item"], len(others)))
    return out, {"failed_set_asides": len(found), "unrecorded_returns": unrecorded}


# ---------------------------------------------------------------- sessions and stages

StageKey = tuple[str, object]       # how a stage is known: ("marker", position), ("written", position), ("text", text)


def stage_key(spawn: Mapping[str, Any], marker: int | None) -> StageKey:
    """The stage fresh spawn `spawn` is a session of: the one its row's start at `marker` began, else the written stage
    it names, else its objective's text, a proxy that makes one stage of two with the same text."""
    if marker is not None:
        return ("marker", marker)
    a = spawn.get("authored")
    return ("written", a) if a is not None else ("text", spawn["objective"])


def _stages(run: Run) -> dict[tuple[str, StageKey], list[Mapping[str, Any]]]:
    """Per row and stage of the row's own, its fresh spawns, oldest first. A start that begins a stage, fresh or
    resumed, marks it, and the row's fresh sessions after it are of that stage."""
    # a start given back with no backend session was never told its stage: it marks the stage and is no session of it
    untold = {p.spawn["seq"] for p in run.parts if p.ret is not None and not p.ret.get("session_id")}
    out: dict[tuple[str, StageKey], list[Mapping[str, Any]]] = {}
    marks: dict[str, int] = {}
    written: dict[tuple[str, int], int] = {}      # a written stage of a row -> the marker of its first start
    for e in of_kind(run, SPAWN):
        if aside(e):
            continue
        si = str(e["scope_item"])
        if e.get("begins"):
            # a stage begun again after a hand-back had ended it keeps the marker of its first start
            if (a := e.get("authored")) is not None:
                marks[si] = written.setdefault((si, a), e["seq"])
            elif e.get("producer") != "again" or si not in marks:
                marks[si] = e["seq"]
            out.setdefault((si, ("marker", marks[si])), [])
        if not e.get("resume") and e["seq"] not in untold:
            out.setdefault((si, stage_key(e, marks.get(si))), []).append(e)
    return out


def aside(spawn: Mapping[str, Any]) -> bool:
    """Whether `spawn` runs a stage aside: one stamped so, a revise or a consolidation stage."""
    return spawn.get("stage") == "aside" or bool(spawn.get("revise")) or spawn.get("reason") == "consolidation"


_TOLD = {"marker": "the stage", "written": "the written stage", "text": "the stage by its objective (a proxy)"}


def _stage_started_once(run: Run) -> tuple[list[Breach], Figures]:
    """A stage that more than one fresh session began or went on with."""
    stages = _stages(run)
    out = []
    for (si, (by, _)), spawns in stages.items():
        if len(spawns) > 1:
            out.append(Breach(f"{len(spawns)} fresh sessions of {_TOLD[by]} "
                              f"{cut(spawns[0]['objective'], WHAT_MAX)!r}", tuple(e["seq"] for e in spawns), si,
                              len(spawns)))
    return out, {**_stage_counts(stages), "fresh_sessions": sum(map(len, stages.values()))}


def _stage_counts(stages: Mapping[tuple[str, StageKey], Sequence[Mapping[str, Any]]]) -> Figures:
    return {"stages": len(stages), "stages_by_marker": sum(1 for (_, (by, _)) in stages if by == "marker"),
            "stages_by_text": sum(1 for (_, (by, _)) in stages if by == "text")}


def _fresh_sessions_per_stage(run: Run) -> tuple[list[Breach], Figures]:
    """The fresh sessions per stage of the rows' own and why each was fresh, with the resumed parts. The fresh sessions
    of stages aside are counted apart (`fresh_aside`)."""
    stages = _stages(run)
    fresh = sum(map(len, stages.values()))
    spawns = of_kind(run, SPAWN)
    return [], {"fresh_sessions": fresh, "resumed_parts": sum(1 for e in spawns if e.get("resume")),
                "fresh_aside": sum(1 for e in spawns if aside(e) and not e.get("resume")),
                **_stage_counts(stages), "per_stage": round(fresh / len(stages), 2) if stages else None,
                "fresh_by_why": counts(e.get("why") or "unrecorded" for v in stages.values() for e in v)}


def _parts_do_work(run: Run) -> tuple[list[Breach], Figures]:
    """A session part known to have done no work (`idle_parts`). A part with no count of its own and one with no return
    are counted apart."""
    parts = run.parts
    return ([Breach(f"part ended {p.ret['ending']} after {p.calls} work call(s)", (p.ret["seq"],), p.row, p.calls)
             for p in idle_parts(run) if p.ret is not None],
            {"parts": len(parts), "unrecorded": sum(1 for p in parts if p.ret is not None and p.calls is None),
             "no_return": sum(1 for p in parts if p.ret is None)})


def _hand_back_accepted(run: Run) -> tuple[list[Breach], Figures]:
    """A session whose hand-back the harness refused, by the refused results its sessions row counts."""
    out, refused, refusing = [], dict[str, int](), dict[str, int]()
    for s in run.sessions:
        if n := ((tool_results(s) or {}).get("refused") or {}).get(HANDBACK_TOOL, 0):
            out.append(Breach(f"{s['role']} session's hand-back refused {n} time(s)", (), s["worker_id"], n))
            refused[s["role"]] = refused.get(s["role"], 0) + n
            refusing[s["role"]] = refusing.get(s["role"], 0) + 1
    return out, {"refused": sum(refused.values()), "refused_by_role": dict(sorted(refused.items())),
                 "refusing_sessions_by_role": dict(sorted(refusing.items())),
                 "sessions_by_role": counts(s["role"] for s in run.sessions)}


def _no_mid_turn_cut(run: Run) -> tuple[list[Breach], Figures]:
    """A session cut in the middle of a turn, by the context ceiling or the turn timeout."""
    cut_off = [s for s in run.sessions if s.get("limiter") in ("context_ceiling", "turn_timeout")]
    return ([Breach(f"{s['role']} session cut mid-turn", (), s["worker_id"]) for s in cut_off],
            {"sessions": len(run.sessions), "cut_by_role": counts(s["role"] for s in cut_off)})


# ---------------------------------------------------------------- gates

def _policy_decision_prompt(run: Run) -> tuple[list[Breach], Figures]:
    """A policy decision settled more than PROMPT_S after it was made, asked again before it was settled, or unsettled
    for longer than that at the last ledger event. A younger unsettled one is pending."""
    decided = [w for w in run.decisions if w["by_policy"]]
    out, settle = [], []
    for w in decided:
        at, s = (w["decided_seq"],), seconds(w["decided"], w["settled"])
        if w["state"] == "asked_again":
            out.append(Breach("asked again before it was settled", (*at, w["asked_again_seq"]), w["handler"]))
        elif w["state"] == "overdue":
            age = seconds(w["decided"], run.span[1])
            out.append(Breach(f"unsettled {age}s after the decision at the last ledger event", at, w["handler"], age))
        elif s is not None:
            settle.append(s)
            if s > PROMPT_S:
                out.append(Breach(f"{w['state']} {s}s after the decision", (*at, w["settled_seq"]), w["handler"], s))
    return out, {"decisions": len(decided), **counts(w["state"] for w in decided), "settle_s": spread(settle)}


def _delivery_not_stale(run: Run) -> tuple[list[Breach], Figures]:
    """A decision told to a part that did no work, after another part of the row had begun since the decision. One told
    so late to a part whose work is unknown is counted and not reported."""
    out, told, unknown = [], 0, 0
    for w in run.decisions:
        if w["read"] is None or (part := run.part_at(w["handler"], w["read"]["seq"])) is None:
            continue
        told += 1
        if not run.spawns_between(w["handler"], w["decided_seq"], part.spawn["seq"]):
            continue
        if (calls := part.calls) is None or part.ret is None:
            unknown += 1
        elif calls < WORK_CALLS_MIN:
            out.append(Breach("a decision told after another part began, to a part that did no work",
                              (w["decided_seq"], w["read"]["seq"], part.ret["seq"]), w["handler"], calls))
    return out, {"told": told, "unknown_work": unknown}


def _stood(run: Run, first: int, last: int) -> list[M.Hold]:
    """The holds that withhold a decision (`holds.withholds`) and stood without a break from ledger position `first` to
    `last`."""
    def newest(upto: int, *kinds: str) -> int:
        return max((e["seq"] for k in kinds for e in of_kind(run, k) if e["seq"] <= upto), default=0)

    def at(seq: int) -> datetime | None:
        # `run` holds no observation: the time is that of the newest event it holds up to `seq`
        return parse_stamp(run.events[bisect_right(run.events, seq, key=lambda e: e["seq"]) - 1]["ts"])

    def spent_over(ceiling: float, by: datetime | None) -> bool:
        return by is not None and 0 < ceiling <= round(sum(
            float(u.get("cost_usd") or 0.0) for u in run.usage if u["worker_id"] != usage_worker(SAID)
            and (ts := parse_stamp(u.get("ts"))) is not None and ts < by), 4)
    settings = [e for e in of_kind(run, "setting.set") if e["seq"] <= last]
    caps = [(e["seq"], float(e.get("value") or 0)) for e in settings if e["key"] == "budgets.max_cost_usd"]
    began, now = at(first), at(last)
    out: list[M.Hold] = []
    if newest(first, "run.stop") > newest(last, "run.end"):
        out.append(HD.STOP)
    if newest(first, "finish") > newest(last, "finish.withdraw"):
        out.append(HD.FINISH)
    if began is not None and now is not None and HD.stood(settings, first, began, now):
        out.append(HD.WINDOW)
    if all(spent_over(cap, at(seq)) for seq, cap in
           [(first, next((cap for seq, cap in reversed(caps) if seq <= first), 0.0)),
            *((seq, cap) for seq, cap in caps if seq > first)]):
        out.append(HD.SPEND)
    return out


def _no_decision_under_a_hold(run: Run) -> tuple[list[Breach], Figures]:
    """A decision told while a hold withheld it. A read is recorded once its text reached the session, so one recorded
    under a hold that began after all the read held may precede that hold: it is `unplaced`, and no breach."""
    out, unplaced, told = [], [], 0
    for e in of_kind(run, READ):
        for decision in (e.get("told") or {}).values():
            told += 1
            # from the newest record the read is known to have held to the read's own
            if under := _stood(run, max(decision, e["upto"]), e["seq"]):
                out.append(Breach(f"a decision told while {HD.WORDS[under[0]]}", (decision, e["seq"]), e["scope_item"]))
            elif _stood(run, e["seq"], e["seq"]):
                unplaced.append(f"#{decision}/#{e['seq']}")
    return out, {"told": told, "unplaced": unplaced}


def _one_hold_a_row(run: Run) -> tuple[list[Breach], Figures]:
    """Two pending gates that hold one row at once, or a session started on a row that a pending gate holds."""
    out: list[Breach] = []
    held: dict[str, dict[str, int]] = {}         # row -> the step of each pending gate that holds it -> its opening
    holds = 0
    for e in run.events:
        si, step = str(e.get("scope_item")), e.get("next_step")
        now = held.get(si) or {}
        if e["kind"] == "gate.open" and GT.holds(e):
            holds += 1
            if now:
                out.append(Breach("a second hold", (min(now.values()), e["seq"]), si))
            held.setdefault(si, {})[str(step)] = e["seq"]
        elif e["kind"] in ("gate.decide", CLOSE) and now:
            held[si] = {s: at for s, at in now.items() if step and s != step}
        elif e["kind"] == SPAWN and now:
            out.append(Breach("a session started on a held row", (min(now.values()), e["seq"]), si))
    return out, {"holds": holds, "held_at_end": sorted(si for si, gates in held.items() if gates)}


# ---------------------------------------------------------------- spend, the planner, knowledge, the operator

def _review_share(run: Run) -> tuple[list[Breach], Figures]:
    """What the reviewer and reporter sessions cost, what the run cost, and their share of it."""
    review = sum(float(u.get("cost_usd") or 0.0) for u in run.usage if u["role"] in REVIEW_ROLES)
    total = spent(run)
    return [], {"review_usd": round(review, 2), "run_usd": round(total, 2),
                "share": round(review / total, 3) if total else None}


def _planner_turn_yields(run: Run) -> tuple[list[Breach], Figures]:
    """A turn of the planner's session (`planner.turn`) that gave no directive."""
    turns = of_kind(run, TURN)
    return ([Breach(f"{e.get('cause')} turn with no directive", (e["seq"],)) for e in turns if not e.get("directives")],
            {"turns": len(turns), "directives": sum(int(e.get("directives") or 0) for e in turns),
             "applied": sum(int(e.get("applied") or 0) for e in turns)})


def _pieces(steer: Mapping[str, Any]) -> tuple[dict[Piece, str], dict[Piece, str]]:
    """The material `steer` attaches as `SkillsService.select` resolves it, each piece with the name the steer gave it:
    the pieces the ledger alone tells, then those whose name needs the skills catalogue."""
    skill = steer["skill"]
    resolved: dict[Piece, str] = {}
    unresolved: dict[Piece, str] = {}
    for ref in steer.get("refs") or ():
        stem = str(ref).removesuffix(".md")
        owner, slash, name = stem.partition("/")
        if slash:
            resolved.setdefault((owner, name), stem)
        elif stem == skill:
            resolved.setdefault((skill, None), stem)
        else:       # a reference of the steer's skill, or the spine of the skill of that name
            unresolved.setdefault((skill, stem), stem)
    if not steer.get("refs"):
        resolved[(skill, None)] = skill
    return resolved, {p: n for p, n in unresolved.items() if p not in resolved}


def _uptake(run: Run, steer: Mapping[str, Any], piece: Piece) -> str:
    """Whether a session of `steer`'s row opened `piece` after the steer, as far as its record tells."""
    up = run.material.get(steer["scope_item"])
    if up is None:
        return "no_session"
    at_ = parse_stamp(steer["ts"])
    at = _NEVER if at_ is None else at_.timestamp()
    started, ended = up.opened.get(piece, (_NEVER, _NEVER))
    if at_ is not None and started > at:
        return "opened"             # by a session begun after the steer's second
    if ended != _NEVER and ended >= at:
        return "ambiguous"          # only by a session already open at the steer, whose open may precede it
    if up.unknown_until != _NEVER and up.unknown_until >= at:
        return "unknown"            # a session alive at the steer or after it has no record of what it opened
    return "unopened" if up.alive_until != _NEVER and up.alive_until >= at else "no_session"


def _material_opened(run: Run) -> tuple[list[Breach], Figures]:
    """A piece of material a steer attached that a session of its row could have opened and none did (`_uptake`). A name
    the ledger alone does not resolve is counted as `unresolved`."""
    out, found = [], []
    for e in of_kind(run, "steer"):
        if not e.get("skill"):
            continue
        resolved, unresolved = _pieces(e)
        found += ["unresolved"] * len(unresolved)
        for piece, name in resolved.items():
            found.append(state := _uptake(run, e, piece))
            if state == "unopened":
                out.append(Breach(f"{name} attached and not opened", (e["seq"],), e["scope_item"]))
    return out, {"attached": len(found), **counts(found)}


_SEPARATORS = re.compile(r"[\s_-]+")


def _key(what: str) -> str:
    """Fact name `what` in lower case, without its spaces, dashes and underscores."""
    return _SEPARATORS.sub("", what.lower())


def _one_key_per_fact(run: Run) -> tuple[list[Breach], Figures]:
    """A host holding facts under two or more names that differ only in case, spaces, dashes or underscores."""
    out, facts = [], 0
    for h in run.hosts:
        names: dict[str, set[str]] = {}
        for f in h.get("facts") or ():
            facts += 1
            names.setdefault(_key(f["what"]), set()).add(f["what"])
        out += [Breach(" | ".join(sorted(v)), (), h["host"], len(v)) for v in names.values() if len(v) > 1]
    return out, {"facts": facts}


_CHANNELS = ("steer", "gate.decide", "setting.set", "message")    # the operator's records a channel of its own counts


def _operator_actions(run: Run) -> tuple[list[Breach], Figures]:
    """The operator's records by channel. `commands` is what the other channels leave over, not the commands issued."""
    began = next((e["seq"] for e in run.events if e["kind"] == SPAWN), None)

    def reopens(e: Mapping[str, Any]) -> bool:
        return e["kind"] == "coverage.set" and bool(e.get("reopen_facets"))
    tests: dict[str, Callable[[Mapping[str, Any]], bool]] = {
        "said": lambda e: e["kind"] == "message",
        "steers": lambda e: e["kind"] == "steer" and e.get("actor") == OPERATOR,
        "decisions": lambda e: e["kind"] == "gate.decide" and e.get("actor") == OPERATOR,
        # a setting changed before the first handler start counts in no channel
        "settings": lambda e: (e["kind"] == "setting.set" and e.get("actor") == OPERATOR and began is not None
                               and e["seq"] > began),
        "reopened": reopens,
        "commands": lambda e: e.get("actor") == OPERATOR and e["kind"] not in _CHANNELS and not reopens(e),
    }
    by_channel = {name: sum(1 for e in run.events if test(e)) for name, test in tests.items()}
    # the coordinator's lines for the operator mix his live commands with its own notices: they stay out of the total
    journaled = sum(1 for e in of_kind(run, "journal") if e.get("category") == JOURNALED and e.get("actor") != OPERATOR)
    kinds = answered_messages(run.events)
    messages = counts(kinds.get(e["seq"], "unanswered") for e in of_kind(run, "message"))
    return [], {**by_channel, "total": sum(by_channel.values()), "journaled": journaled, "messages": messages}


def advances(run: Run) -> list[Mapping[str, Any]]:
    """The records that advance the run, oldest first: an attempt that achieved or advanced its facet, a worker's
    finding or credential."""
    return [e for e in run.events
            if (e["kind"] == "attempt" and e.get("outcome") in ADVANCING)
            or (e["kind"] in ("finding.add", "cred.set") and str(e.get("actor") or "").startswith(WORKER))]


def _advance_stretch(run: Run) -> tuple[list[Breach], Figures]:
    """The longest stretch between two consecutive advancing records (`advances`), and what was spent in it."""
    adv = advances(run)
    longest = max(pairwise(adv), key=lambda p: seconds(p[0]["ts"], p[1]["ts"]) or 0, default=None)
    if longest is None:
        return [], {"advances": len(adv), "longest_s": None}
    a, b = longest
    return [], {"advances": len(adv), "longest_s": seconds(a["ts"], b["ts"]), "from": a["ts"], "from_seq": a["seq"],
                "to": b["ts"], "to_seq": b["seq"], "spent_usd": spent(run, parse_stamp(a["ts"]), parse_stamp(b["ts"]))}


# ---------------------------------------------------------------- the planner's work: starts, stages, facets, helpers

def ended(run: Run) -> int | None:
    """The position of the run's end: its last `run.end` when no handler start follows it; None while it runs."""
    ends, spawns = of_kind(run, "run.end"), of_kind(run, SPAWN)
    if not ends or (spawns and spawns[-1]["seq"] > ends[-1]["seq"]):
        return None
    return ends[-1]["seq"]


def _begun(run: Run) -> list[dict[str, Any]]:
    """The starts that begin a stage of their row's own, fresh or resumed (`HandlerSpawn.begins`)."""
    return [e for e in of_kind(run, SPAWN) if e.get("begins")]


def _start_follows_reading(run: Run) -> tuple[list[Breach], Figures]:
    """A start that began a stage because the wait for the planner's reading of the record before it ran out. A start
    that records no reading is `unrecorded`, as a stage its hand-back named that started first."""
    begun = _begun(run)
    out = [Breach("a stage began when the wait for the planner's reading ran out", (e["seq"],), e["scope_item"])
           for e in begun if e.get("read") == "timeout"]
    return out, {"begun": len(begun), "read": counts(e.get("read") or "unrecorded" for e in begun)}


def _fresh_for_a_reason(run: Run) -> tuple[list[Breach], Figures]:
    """A fresh start that records no reason for being fresh."""
    fresh = [e for e in of_kind(run, SPAWN) if not e.get("resume")]
    return ([Breach("a fresh session with no reason recorded", (e["seq"],), e["scope_item"])
             for e in fresh if not e.get("why")],
            {"fresh": len(fresh), "by_why": counts(e.get("why") or "none" for e in fresh)})


def _stage_keeps_session(run: Run) -> tuple[list[Breach], Figures]:
    """The starts that were fresh because the stage's binding changed or its session was too full (ROOM), and their
    share of the starts that began a stage."""
    begun = _begun(run)
    roomless = [e for e in of_kind(run, SPAWN) if not e.get("resume") and e.get("why") in ROOM]
    return [], {"begun": len(begun), "fresh_for_room": counts(e["why"] for e in roomless),
                "share": round(len(roomless) / len(begun), 3) if begun else None}


def _answered(run: Run) -> dict[str, list[int]]:
    """Per row, the positions of the starts that began a stage of it and of the stages recorded for it, in order."""
    out: dict[str, list[int]] = {}
    for e in run.events:
        if (e["kind"] == SPAWN and e.get("begins")) or e["kind"] == "coverage.stage":
            out.setdefault(str(e["scope_item"]), []).append(e["seq"])
    return out


def _turn_reads_a_batch(run: Run) -> tuple[list[Breach], Figures]:
    """A turn of the planner's that read hand-backs alone, each already answered on its row by a stage begun or recorded
    when the turn started. A turn whose record holds no batch is counted as `no_batch`."""
    answered, endings = _answered(run), [e for e in run.events if e["kind"] in ENDINGS and ends_stage(e)]

    def decided(e: Mapping[str, Any], start: int) -> bool:
        seqs = answered.get(str(e["scope_item"]), [])
        return bisect_right(seqs, e["seq"]) < bisect_right(seqs, start)
    out, sizes, read_to = [], [], 0
    for t in of_kind(run, TURN):
        batch = t.get("batch") or {}
        sizes.append(sum(batch.values()))
        # a turn that gave no answer leaves `read_to` where it was: the next one reads its records again
        held = [e for e in endings if read_to < e["seq"] <= t["seen_to"]]
        if set(batch) == {"handback"} and held and all(decided(e, t["started_at"]) for e in held):
            out.append(Breach(f"{t['cause']} turn read only hand-backs already answered", (t["seq"],)))
        read_to = t.get("read_to", read_to)
    return out, {"turns": len(sizes), "by_cause": counts(t.get("cause") for t in of_kind(run, TURN)),
                 "batch": spread(sizes), "no_batch": sizes.count(0)}


def _waits_to_ruling(run: Run) -> tuple[list[float], int]:
    """The seconds from each "does not apply" (`facet.waive`) to the first ruling that names its facet, and how many no
    ruling followed."""
    rulings = of_kind(run, "facet.rule")
    waits, unruled = [], 0
    for w in of_kind(run, "facet.waive"):
        rule = next((r for r in rulings if r["seq"] > w["seq"] and r["scope_item"] == w["scope_item"]
                     and w["facet"] in _ruled_ids(r)), None)
        if rule is None:
            unruled += 1
        elif (s := seconds(w["ts"], rule["ts"])) is not None:
            waits.append(s)
    return waits, unruled


def _ruled_ids(rule: Mapping[str, Any]) -> set[str]:
    """The facets ruling `rule` names: accepted, refused, ruled out or reopened."""
    return {*(rule.get("accept") or ()), *(x["id"] for k in ("refuse", "rule_out", "reopen") for x in rule.get(k) or ())}


def _facets_disposed(run: Run) -> tuple[list[Breach], Figures]:
    """A facet open or waiting once the run has ended. Measured beside it: the stages that ended with no record on a
    facet they named, and the seconds from a "does not apply" to its ruling."""
    st, leads = dict(run.st), FC.leads_by_row(run.st)
    owing = [(r["scope_item"], f, s) for r in st.get("coverage") or ()
             for f, s in FC.states(st, r["scope_item"], run.mp, leads=leads) if s in FC.OWES]
    end = ended(run)
    out = [] if end is None else [Breach(f"{f['id']} ({f['origin']}) {s} at the run's end", (end,), si)
                                  for si, f, s in owing]
    ranked = set(FC.ranked(dict(run.st), planner=True))
    unmet = {si for g in GL.unmet(run.st) for si in g.get("rows") or ()}
    by_row: dict[str, list[Mapping[str, Any]]] = {}
    for e in run.events:
        if e["kind"] in FC.STAGE_KINDS and e.get("scope_item"):
            by_row.setdefault(str(e["scope_item"]), []).append(e)
    stages = [n for evs in by_row.values() for n in FC.stages_on(evs)[0].values()]
    waits, unruled = _waits_to_ruling(run)
    return out, {"running": end is None, "owing": len(owing), "by_origin": counts(f["origin"] for _, f, _ in owing),
                 "ranked": sum(1 for _, f, _ in owing if f.get("id") in ranked),
                 "on_unmet_goal_rows": sum(1 for si, _, _ in owing if si in unmet),
                 "stages_with_no_record": spread(stages), "waive_to_ruling_s": spread(waits), "unruled": unruled}


def _no_close_over_owed_facets(run: Run) -> tuple[list[Breach], Figures]:
    """A coordinator's close as covered while its row held a facet or a lead that keeps a row from closing. The census
    seeds open at those closes and the operator's closes are counted apart."""
    closes = [e for e in of_kind(run, "coverage.close") if e["seq"] in run.held]
    held = [(e, run.held[e["seq"]]) for e in closes]
    return ([Breach(f"closed covered with {', '.join(h.ids)} open or waiting", (e["seq"],), e["scope_item"],
                    len(h.ids)) for e, h in held if h.ids],
            {"closes": len(closes), "census_open": sum(h.census for _, h in held),
             "operators": sum(1 for e in of_kind(run, "coverage.close") if e.get("by_operator"))})


def _replaced_stage_names_facets(run: Run) -> tuple[list[Breach], Figures]:
    """A stage that the planner wrote in place of another, and whose start names no facet."""
    replaced = [e for e in _begun(run) if e.get("read") == "replaced"]
    return ([Breach("a replaced stage began naming no facet", (e["seq"],), e["scope_item"])
             for e in replaced if not e.get("facets")], {"replaced": len(replaced)})


def _superseded(run: Run, endings: Mapping[str, list[int]], e: Mapping[str, Any]) -> int | None:
    """The position of the first record that ended a stage of the row between the record the planner's stage `e` answers
    (`of`) and `e` itself; None for none."""
    of = e.get("of")
    if of is None:
        return None
    seqs = endings.get(str(e["scope_item"]), [])
    i = bisect_right(seqs, of)
    return seqs[i] if i < len(seqs) and seqs[i] < e["seq"] else None


def _planners_read_undirected(run: Run) -> list[Breach]:
    """A start that began a stage from the planner's queue, or a stage the planner recorded, while no planner directed
    (`read` `none`)."""
    stages: dict[str, list[Mapping[str, Any]]] = {}
    for e in of_kind(run, "coverage.stage"):
        stages.setdefault(str(e["scope_item"]), []).append(e)
    out = []
    for e in _begun(run):
        if e.get("read") != "none":
            continue
        # the stage that ran is the row's first recorded after the position `staged` holds
        ran = (next((x for x in stages.get(str(e["scope_item"]), []) if x["seq"] > e["staged"]), None)
               if e.get("staged") is not None else None)
        if e.get("from_queue") is not None:
            out.append(Breach("the planner's queue was read while no planner directed", (e["seq"],), e["scope_item"]))
        if ran is not None and ran.get("actor") == "planner":
            out.append(Breach("the planner's stage ran while no planner directed", (ran["seq"], e["seq"]),
                              e["scope_item"]))
    return out


def _directive_bounds(run: Run) -> tuple[list[Breach], Figures]:
    """The coordinator's close as covered of a row whose facets were all ruled out, which is the operator's to close; a
    planner's stage that answers a superseded record; and a planner's record followed while no planner directed."""
    out = [Breach("closed covered by the coordinator with every facet ruled out", (e["seq"],), e["scope_item"])
           for e in of_kind(run, "coverage.close") if (h := run.held.get(e["seq"])) is not None and h.alone]
    endings: dict[str, list[int]] = {}
    for e in run.events:
        if e["kind"] in ENDINGS and ends_stage(e):
            endings.setdefault(str(e["scope_item"]), []).append(e["seq"])
    planned = [e for e in of_kind(run, "coverage.stage") if e.get("actor") == "planner"]
    for e in planned:
        if (newer := _superseded(run, endings, e)) is not None:
            out.append(Breach(f"the planner's {e.get('how') or 'stage'} answered #{e['of']}, which #{newer} superseded",
                              (e["of"], newer, e["seq"]), e["scope_item"]))
    out += _planners_read_undirected(run)
    out.sort(key=lambda b: b.at[-1])
    return out, {"planner_stages": len(planned), "closes_read": len(run.held)}


def _steer_lives_with_stage(run: Run) -> tuple[list[Breach], Figures]:
    """A steer of the planner's or the harness's that outlived the stage it was written for: a hand-back ended that
    stage before any session read the steer, and no lapse receipt names it."""
    steers: list[Mapping[str, Any]] = []
    marks: dict[str, int] = {}
    ended: list[tuple[Mapping[str, Any], int]] = []
    for e in run.events:
        if e["kind"] == "steer":
            steers.append(e)
        elif e["kind"] == READ:
            marks[e["scope_item"]] = max(marks.get(e["scope_item"], 0), int(e["upto"]))
        elif e["kind"] == "handler.return" and (stage := e.get("ends")):
            si = e["scope_item"]
            ended += [(s, e["seq"]) for s in steers if s["scope_item"] == si and s.get("actor") in LAPSING
                      and s.get("for_stage") == stage and s["seq"] > marks.get(si, 0)]
    at = {s["seq"]: s for s in steers}
    lapsed = [at[r["act"]] for r in of_kind(run, "receipt")
              if r.get("of") == "steer" and r.get("outcome") == "lapsed" and r["act"] in at]
    receipted = {s["seq"] for s in lapsed}
    out = [Breach(f"the {s['actor']}'s steer outlived its stage with no lapse receipt", (s["seq"], seq),
                  s["scope_item"]) for s, seq in ended if s["seq"] not in receipted]
    return out, {"steers": len(steers), "lapsed_by_author": counts(s.get("actor") for s in lapsed)}


_SOURCES = (("O-", "order"), ("§", "rules"), ("roe.", "roe"), ("scope", "scope"), ("gate:", "gate"))


def _limits_by_source(run: Run) -> tuple[list[Breach], Figures]:
    """The standing orders by author, the planner's orders the operator lifted, and the limits of steers and stages by
    the kind of their source."""
    orders = of_kind(run, "order.add")
    author = {o["id"]: o["by"] for o in orders}
    sources = [x["source"] for kind in ("steer", "coverage.stage") for e in of_kind(run, kind)
               for x in e.get("limits") or ()]
    return [], {"orders_by_author": counts(author.values()),
                "planner_orders_lifted": sum(1 for w in of_kind(run, "order.withdraw")
                                             if w.get("actor") == OPERATOR and author.get(w["id"]) == "planner"),
                "limits_by_source": counts(next(k for p, k in _SOURCES if src.startswith(p)) for src in sources)}


def _wrap_up_hands_back(run: Run) -> tuple[list[Breach], Figures]:
    """A wrap-up turn that a bound ended before a hand-back: its calls, its time or the context ceiling. One that an
    interrupt or another ending ended counts as `none`."""
    wrapped = [e for e in of_kind(run, RETURN) if e.get("wrapup")]
    return ([Breach(f"a wrap-up turn ended by its {e['wrapup']['bound']} bound before a hand-back", (e["seq"],),
                    e["scope_item"]) for e in wrapped if e["wrapup"].get("bound") not in (None, "handback")],
            {"wrapups": len(wrapped), "by_bound": counts(e["wrapup"].get("bound") or "none" for e in wrapped)})


def _eligible_rows_served(run: Run) -> tuple[list[Breach], Figures]:
    """The longest time a row had nothing in course before its next stage began. A wait during which a gate of the row
    stood open is counted apart (`gated`), and so is a row still waiting at the last event (`waiting_at_end`)."""
    waiting: dict[str, tuple[Mapping[str, Any], bool]] = {}
    gates: dict[str, int] = {}
    waits, gated, marked, held = [], 0, set[str](), set[str]()

    def waits_from(si: str, e: Mapping[str, Any]) -> None:
        if si not in held:
            waiting[si] = (e, gates.get(si, 0) > 0)
    for e in run.events:
        for si in rows_made(e) if e["kind"] in MADE else ():
            if si not in waiting:
                waits_from(si, e)
        si = str(e.get("scope_item") or "")
        his = e["kind"] in GT.EVENTS and e.get("next_step") == GT.hold_gate(si)["next_step"]
        if e["kind"] == MEMORY:
            if lands(e, si in marked):
                waits_from(si, e)
            (marked.add if e.get("rescout") else marked.discard)(si)
        elif e["kind"] in ENDINGS and ends_stage(e):
            waits_from(si, e)
        elif his:       # a row the operator holds waits for nothing until his `go on`, which begins its next wait
            if e["kind"] == "gate.open":
                held.add(si)
                waiting.pop(si, None)
            elif e["kind"] == "gate.decide" and GT.released(e):
                held.discard(si)
                waits_from(si, e)
        elif e["kind"] == "gate.open":
            gates[si] = gates.get(si, 0) + 1
            if si in waiting:
                waiting[si] = (waiting[si][0], True)
        elif e["kind"] == "gate.close":
            gates[si] = max(0, gates.get(si, 0) - 1)
        # a stage aside ends no wait
        elif e["kind"] == SPAWN and not aside(e) and (w := waiting.pop(si, None)) is not None:
            gated += w[1]
            if not w[1] and (s := seconds(w[0]["ts"], e["ts"])) is not None:
                waits.append((s, si, w[0]["seq"], e["seq"]))
        # a close or a deferral ends a wait unmeasured
        elif e["kind"] == "coverage.close" or (e["kind"] == "coverage.set" and e.get("state") == LC.DEFERRED):
            waiting.pop(si, None)
            held.discard(si)
    longest, last = max(waits, default=None), run.span[1]
    return [], {"waits": len(waits), "gated": gated,
                "waiting_at_end": {si: {"from_seq": w["seq"], "age_s": seconds(w["ts"], last), "gated": g}
                                   for si, (w, g) in waiting.items()},
                **({"longest_s": longest[0], "row": longest[1], "from_seq": longest[2], "to_seq": longest[3]}
                   if longest else {"longest_s": None})}


def _products_researched(run: Run) -> tuple[list[Breach], Figures]:
    """A facet about a product that no helper had looked up by the first close of its row after the facet opened, or
    else by the run's end. A lookup on any row counts, before the facet opened or after."""
    # each facet's openings, an opening from the first record that opens it to its withdrawal (None: it stands)
    opened: dict[tuple[str, str], list[tuple[Mapping[str, Any], int | None]]] = {}
    for e in run.events:
        if e["kind"] == "facet.open" and (e.get("subject") or {}).get("per") == "product" and e.get("id"):
            spans = opened.setdefault((e["scope_item"], e["id"]), [])
            if not spans or spans[-1][1] is not None:
                spans.append((e, None))
        elif e["kind"] == "facet.withdraw":
            for fid in e["ids"]:
                if (spans := opened.get((e["scope_item"], fid))) and spans[-1][1] is None:
                    spans[-1] = (spans[-1][0], e["seq"])
    about = {at: str(spans[0][0]["subject"].get("key")) for at, spans in opened.items()}
    first: dict[str, Mapping[str, Any]] = {}                # each product's first opening on any row
    for at, spans in opened.items():
        first.setdefault(about[at], spans[0][0])
    labels = {e["id"]: {x["label"]: x["id"] for x in (e.get("asked") or {}).get("facets") or ()}
              for e in of_kind(run, "helper.spawn")}
    lookups: dict[str, list[Mapping[str, Any]]] = {}
    asked, repeated = set[str](), 0                         # the products a reopen asks a lookup of
    for e in run.events:
        if e["kind"] == "facet.rule":
            asked |= {about[at] for n in e.get("reopen") or () if (at := (e["scope_item"], n["id"])) in about}
        elif e["kind"] == "helper.return":
            for label in e.get("researched") or ():
                if (key := about.get((e["scope_item"], labels.get(e["id"], {}).get(label, "")))) is not None:
                    # a second lookup that a reopened facet asked for is no repeat
                    repeated += key in lookups and key not in asked
                    lookups.setdefault(key, []).append(e)
                    asked.discard(key)
    took = [s for key, rs in lookups.items() if (s := seconds(first[key]["ts"], rs[0]["ts"])) is not None]
    out, pending, end = [], set[str](), ended(run)
    for at, e, gone in ((at, e, gone) for at, spans in opened.items() for e, gone in spans):
        si, key = at[0], about[at]
        close = next((c["seq"] for c in of_kind(run, "coverage.close") if c["scope_item"] == si and c["seq"] > e["seq"]),
                     end if end is not None and end > e["seq"] else None)
        if gone is not None and (close is None or gone < close):
            continue            # withdrawn before it was due: it is owed anew from its next opening
        if close is None:
            pending |= {key} - lookups.keys()
        elif key not in lookups or lookups[key][0]["seq"] > close:
            out.append(Breach(f"{at[1]} about {key} not researched", (e["seq"], close), si))
    return out, {"products": len(first), "researched": len(lookups), "pending": len(pending),
                 "lookups_per_product": spread([len(rs) for rs in lookups.values()]), "repeated": repeated,
                 "open_to_research_s": spread(took)}


def _bookings_end(run: Run) -> tuple[list[Breach], Figures]:
    """A helper booking with no end recorded at a run's end, reported at the first such end alone."""
    booked: dict[str, Mapping[str, Any]] = {}
    out = []
    for e in run.events:
        if e["kind"] == "helper.spawn":
            booked[e["id"]] = e
        elif e["kind"] == "helper.return":
            booked.pop(e["id"], None)
        elif e["kind"] == "run.end":
            out += [Breach(f"helper {b['id']} ({b['role']}) booked and not ended", (b["seq"], e["seq"]), b["scope_item"])
                    for b in booked.values()]
            booked.clear()
    return out, {"bookings": len(of_kind(run, "helper.spawn")), "returns": len(of_kind(run, "helper.return")),
                 "open": len(booked)}


def _starts_returned(run: Run) -> tuple[list[Breach], Figures]:
    """A handler start that had not returned when its row's next one began or once the run had ended, and a return with
    no start before it."""
    standing: dict[str, Mapping[str, Any]] = {}
    out = []
    for e in run.events:
        if e["kind"] not in (SPAWN, RETURN):
            continue
        was = standing.pop(str(e["scope_item"]), None)
        if e["kind"] == SPAWN:
            standing[str(e["scope_item"])] = e
            if was is not None:
                out.append(Breach("a start with no return before the row's next", (was["seq"], e["seq"]), e["scope_item"]))
        elif was is None:
            out.append(Breach("a return of no start", (e["seq"],), e["scope_item"]))
    if (end := ended(run)) is not None:
        out += [Breach("a start with no return at the run's end", (e["seq"], end), si) for si, e in standing.items()]
    return out, {"starts": len(of_kind(run, SPAWN)), "returns": len(of_kind(run, RETURN)), "open": len(standing)}


def _ended_rows_hold_nothing(run: Run) -> tuple[list[Breach], Figures]:
    """A row closed with a verdict or cancelled by the operator that, once the run has ended, still holds a listener
    booking or a handler session no reap marked."""
    end = ended(run)
    over = ({r["scope_item"] for r in run.st["coverage"] if LC.ended(r)} | GT.cancelled(run.st)
            if end is not None else set[str]())
    ports = [(int(x["port"]), x["handler"]) for x in run.st.get("listeners") or [] if x["handler"] in over]
    left = [s for s in run.sessions if s["role"] == "handler" and s["scope_item"] in over and not s.get("reaped")]
    return ([*(Breach(f"port {p} booked by a row that ended", (end or 0,), si) for p, si in ports),
             *(Breach(f"the pod work of {s['worker_id']} not reaped", (end or 0,), s["scope_item"]) for s in left)],
            {"ended_rows": len(over)})


def _accounts_typed(run: Run) -> tuple[list[Breach], Figures]:
    """An achieved attempt with an `access` and no typed `account`, and a credential with a `username` and no typed
    `identity`."""
    accesses = [e for e in of_kind(run, "attempt") if e.get("outcome") == "achieved" and e.get("access")]
    users = [e for e in of_kind(run, "cred.set") if e.get("username")]
    out = [Breach("an access with no account" if e["kind"] == "attempt" else "a credential's user with no account",
                  (e["seq"],), e.get("scope_item") or e.get("found_on")) for e in (*accesses, *users)
           if not e.get("account" if e["kind"] == "attempt" else "identity")]
    out.sort(key=lambda b: b.at)
    return out, {"accesses": len(accesses), "users": len(users)}


def _cve_not_staged_again(run: Run) -> tuple[list[Breach], Figures]:
    """A CVE stage whose objective lists a CVE that an attempt of its row had settled before, exploited or found not
    vulnerable (EXPLOITED)."""
    settled: dict[str, dict[str, int]] = {}
    out, staged = [], 0
    for e in run.events:
        si = str(e.get("scope_item"))
        if e["kind"] == "attempt" and e.get("cve") and e.get("outcome") in EXPLOITED:
            settled.setdefault(si, {}).setdefault(e["cve"], e["seq"])
        elif e["kind"] == SPAWN and e.get("producer") == "cve":
            staged += 1
            out += [Breach(f"a CVE stage listed {cve}, settled before", (settled[si][cve], e["seq"]), si)
                    for cve in _STAGED_CVE.findall(e["objective"]) if cve in settled.get(si, {})]
    return out, {"cve_starts": staged}


def _method_cost(run: Run) -> tuple[list[Breach], Figures]:
    """What the method costs beside the work: the facets answered per `record_answer` call, refused calls included, and
    the spend of the stages begun for open facets while they ran."""
    answers, waives = len(of_kind(run, "facet.answer")), len(of_kind(run, "facet.waive"))
    refused = sum(((tool_results(s) or {}).get("refused") or {}).get("record_answer", 0) for s in run.sessions)
    calls = answers + waives + refused
    parts = [p for p in run.parts if p.spawn.get("begins") and p.spawn.get("producer") == "facets"]
    cost = sum(float(u.get("cost_usd") or 0.0) for p in parts for u in run.usage if u["worker_id"] == p.worker
               and _within(u.get("ts"), p.spawn["ts"], p.ret["ts"] if p.ret is not None else None))
    total = spent(run)
    return [], {"record_answer_calls": calls, "closed_per_call": round(answers / calls, 3) if calls else None,
                "facet_stages": len(parts), "facet_stages_usd": round(cost, 4),
                "share": round(cost / total, 3) if total else None}


def _within(at: object, start: object, end: object) -> bool:
    """Whether stamp `at` falls between `start` and `end`, the whole second each names included (None: no end)."""
    a, s, e = parse_stamp(at), parse_stamp(start), parse_stamp(end)
    return a is not None and s is not None and a >= s and (e is None or a < e + STAMP_STEP)


INVARIANTS: tuple[Invariant, ...] = (
    Invariant("close-out-terminal", "RP-1", _close_out_terminal),
    Invariant("close-out-over-failed-row", "RP-2", _close_out_over_failed_row),
    Invariant("failure-not-charged", "RP-3", _failure_not_charged),
    Invariant("stage-started-once", "RP-4", _stage_started_once),
    Invariant("fresh-sessions-per-stage", "RP-5", _fresh_sessions_per_stage, measures=True),
    Invariant("parts-do-work", "RP-6", _parts_do_work),
    Invariant("hand-back-accepted", "RP-7", _hand_back_accepted),
    Invariant("no-mid-turn-cut", "RP-8", _no_mid_turn_cut),
    Invariant("policy-decision-prompt", "RP-9", _policy_decision_prompt),
    Invariant("delivery-not-stale", "RP-10", _delivery_not_stale),
    Invariant("no-decision-under-a-hold", "RP-35", _no_decision_under_a_hold, candidates="unplaced"),
    Invariant("one-hold-a-row", "RP-36", _one_hold_a_row),
    Invariant("planner-turn-yields", "RP-11", _planner_turn_yields),
    Invariant("operator-actions", "RP-12", _operator_actions, measures=True),
    Invariant("review-share", "RP-13", _review_share, measures=True),
    Invariant("advance-stretch", "RP-14", _advance_stretch, measures=True),
    Invariant("material-opened", "RP-15", _material_opened),
    Invariant("one-key-per-fact", "RP-16", _one_key_per_fact),
    Invariant("start-follows-reading", "RP-17", _start_follows_reading),
    Invariant("fresh-for-a-reason", "RP-18", _fresh_for_a_reason),
    Invariant("stage-keeps-session", "RP-19", _stage_keeps_session, measures=True),
    Invariant("turn-reads-a-batch", "RP-20", _turn_reads_a_batch),
    Invariant("facets-disposed", "RP-21", _facets_disposed),
    Invariant("no-close-over-owed-facets", "RP-22", _no_close_over_owed_facets),
    Invariant("replaced-stage-names-facets", "RP-23", _replaced_stage_names_facets),
    Invariant("directive-bounds", "RP-24", _directive_bounds),
    Invariant("steer-lives-with-stage", "RP-25", _steer_lives_with_stage),
    Invariant("limits-by-source", "RP-26", _limits_by_source, measures=True),
    Invariant("wrap-up-hands-back", "RP-27", _wrap_up_hands_back),
    Invariant("eligible-rows-served", "RP-28", _eligible_rows_served, measures=True),
    Invariant("products-researched", "RP-30", _products_researched),
    Invariant("bookings-end", "RP-31", _bookings_end),
    Invariant("starts-returned", "RP-37", _starts_returned),
    Invariant("ended-rows-hold-nothing", "RP-38", _ended_rows_hold_nothing),
    Invariant("accounts-typed", "RP-32", _accounts_typed),
    Invariant("cve-not-staged-again", "RP-33", _cve_not_staged_again),
    Invariant("method-cost", "RP-34", _method_cost, measures=True),
)


def read(run: Run) -> list[Reading]:
    """Every invariant's reading of `run`, in the order of INVARIANTS."""
    out = []
    for inv in INVARIANTS:
        breaches, figures = inv.read(run)
        out.append(Reading(inv, tuple(breaches), figures))
    return out


def _flat(figures: Mapping[str, Any], prefix: str = "") -> list[str]:
    """`figures` as `name=value` words, a nested table's as `name.key=value`."""
    out = []
    for k, v in figures.items():
        out += _flat(v, f"{prefix}{k}.") if isinstance(v, Mapping) else [f"{prefix}{k}={v}"]
    return out


def _breach_line(b: Breach) -> str:
    where = " ".join([*(f"#{s}" for s in b.at), *([b.on] if b.on else [])])
    return f"  {where}: {b.what}" if where else f"  {b.what}"


def render(readings: Iterable[Reading], *, breached_only: bool = False, shown: int | None = None) -> str:
    """The readings as text, one block per invariant, with the first `shown` of its breaches when given.
    `breached_only` keeps the invariants with a breach or a candidate and locates the candidates."""
    out = []
    for r in readings:
        candidates = r.figures.get(r.invariant.candidates) if r.invariant.candidates else None
        if breached_only and not r.breaches and not candidates:
            continue
        count = "measured" if r.invariant.measures else f"{len(r.breaches)} breach(es)"
        out.append(f"{r.invariant.id} ({r.invariant.prop}): {count} | {' '.join(_flat(r.figures))}")
        listed = r.breaches if shown is None else r.breaches[:shown]
        out += [_breach_line(b) for b in listed]
        if len(r.breaches) > len(listed):
            out.append(f"  (+{len(r.breaches) - len(listed)} more)")
        if breached_only and candidates:
            out.append(f"  {len(candidates)} candidate(s), no breach: {' '.join(candidates)}")
    return "\n".join(out) if out else "no invariant breached and no candidate"


def as_data(readings: Iterable[Reading]) -> list[dict[str, Any]]:
    """The readings as JSON-ready data."""
    return [{"id": r.invariant.id, "prop": r.invariant.prop, "measures": r.invariant.measures,
             "breaches": [{"what": b.what, "at": list(b.at), "on": b.on, "value": b.value} for b in r.breaches],
             "figures": dict(r.figures)} for r in readings]
