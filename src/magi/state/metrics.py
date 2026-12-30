"""The run metrics: what a run cost and where its time went. docs/architecture/run.md (Run metrics) lists the figures.

`metrics` reads the whole log. The Activity tab shows a few of the figures (`stated`) and reads them without the log
(`tallied`), from totals that equal what the events give.

Some figures need records that a ledger may not hold, and are None without them: a role whose usage rows are not all
single model calls has no figure per call, and a ledger with no record of tool calls has no tool results."""
from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from datetime import datetime
from itertools import pairwise
from typing import TYPE_CHECKING, Any, get_args

from magi.clock import parse_stamp

from . import gates as GT
from . import goals as GL
from . import kinds as K
from . import lifecycle as LC
from . import rows as RW
from . import rules as RU
from . import staged as SG
from .findings import accepted, findings
from .fold.handlers import SESSIONS, spawn_tally
from .models import HOP_LABEL, WakeCause
from .runs import MODEL_CALL, review_kinds, tool_results
from .wakes import TURN, usage_worker

if TYPE_CHECKING:
    from .store import EventStore

# Whether a model call reached its session's retire line, by role, tokens sent, context window (None: unknown), tokens
# of the fixed prompt among those sent (0: not measured) and the kinds of assignment (`runs.review_kinds`).
OverLine = Callable[[str, int, int | None, int, frozenset[str] | None], bool]


def _hops(st: dict) -> dict[str, int]:
    out = dict.fromkeys(HOP_LABEL.values(), 0)
    for h in st.get("hops") or []:
        out[HOP_LABEL[h["hop"]]] += 1
    return out


# (the token total, the usage field it sums)
_TOKEN_FIELDS = (("tokens_in", "input_tokens"), ("tokens_out", "output_tokens"), ("tokens_fresh", "fresh_input_tokens"),
                 ("tokens_cache_read", "cache_read_tokens"), ("tokens_cache_write", "cache_write_tokens"),
                 ("tokens_thought", "thought_tokens"))


def _spawns_used(control: dict) -> int:
    """The fresh sessions started, with the stages begun in a resumed one."""
    return int(control.get("spawns_used") or 0)


def _identity(st: dict, source: str) -> dict[str, Any]:
    e = st.get("engagement") or {}
    return {"source": source, "engagement": e.get("slug"), "work": e.get("work"), "owner": e.get("owner"),
            "mode": e.get("mode")}


def _outcome(st: dict, cov: list[dict]) -> dict[str, Any]:
    fs = findings(st)
    return {
        "targets": len(cov),
        "covered": sum(1 for r in cov if LC.state(r) == LC.COVERED),
        "deferred": sum(1 for r in cov if LC.state(r) == LC.DEFERRED),
        "verdicts": counts(r.get("verdict", "not_reached") for r in cov),
        "findings_total": len(fs),
        "findings_accepted": sum(map(accepted, fs)),
    }


def _per_target(n: int, targets: int) -> float | None:
    return round(n / targets, 2) if targets else None


def _session_counts(cov: list[dict], control: dict, spawns_by_target: dict[str, int] | None,
                    resumes_by_target: dict[str, int] | None, stages_by_target: dict[str, int] | None,
                    helpers_total: int) -> dict[str, Any]:
    targets = len(cov)
    spawns = _spawns_used(control)
    resumes_by_target = dict(resumes_by_target or {})
    stages_by_target = dict(stages_by_target or {})
    stages = sum(stages_by_target.values())
    return {
        "spawns_total": spawns,
        "spawns_per_target": _per_target(spawns, targets),
        "spawns_by_target": {} if spawns_by_target is None else spawns_by_target,
        "resumes_total": sum(resumes_by_target.values()),
        "resumes_by_target": resumes_by_target,
        "stages_total": stages,
        "stages_per_target": _per_target(stages, targets) if stages_by_target else None,
        "helpers_total": int(helpers_total or 0),
    }


def _recorded_handbacks(st: dict) -> int:
    """The handler rows that handed back, each counted once however often it did."""
    return sum(1 for h in st.get("handlers") or [] if h.get("last_handback_ts") or h.get("last_summary"))


def _effort(st: dict, control: dict, handbacks: int | None) -> dict[str, Any]:
    period = RU.CHECKPOINT_EVERY
    return {
        "attempts_total": sum(int(a.get("attempts") or 0) for a in st.get("attempts") or ()),
        "checkpoint_period": period,
        "checkpoints": _spawns_used(control) // period,
        "handbacks": _recorded_handbacks(st) if handbacks is None else handbacks,
    }


def _ledger_counts(st: dict) -> dict[str, Any]:
    return {
        "dead_ends": len(st.get("dead_ends") or []),
        "guardrail_blocks": len(st.get("guardrail_blocks") or []),
        "gates_open": len(GT.of(st)),
        "hops": _hops(st),
    }


def _session_statuses(sessions_by_status: dict[str, int] | None) -> dict[str, Any]:
    return {"sessions_by_status": dict(sessions_by_status or {}),
            "sessions_retired": int((sessions_by_status or {}).get("retired", 0))}


def _mapped(mp: Mapping | None) -> dict[str, Any]:
    hosts, components = RW.map_counts(mp) if mp is not None else (0, 0)     # a lent map holds no section, and counts
    return {"hosts_mapped": hosts, "components_mapped": components}


def _seconds(start: str | None, end: str | None) -> int | None:
    """The seconds from `start` to `end`, None when either is missing or unreadable."""
    a, b = parse_stamp(start), parse_stamp(end)
    return None if a is None or b is None else int((b - a).total_seconds())


def _timing(first_ts: str | None, last_ts: str | None) -> dict[str, Any]:
    return {"first_event": first_ts, "last_event": last_ts, "wall_clock_s": _seconds(first_ts, last_ts)}


# A role's figures that need one usage row per model call.
_PER_CALL = ("calls", "opening_tokens", "opening_share", "calls_over_line", "tokens_over_line")


def _sessions(rows: Iterable[dict]) -> dict[str, list[dict]]:
    """The usage rows per session, in the order given. A row without a session id counts by its worker."""
    out: dict[str, list[dict]] = {}
    for u in rows:
        out.setdefault(u["session_id"] or u["worker_id"], []).append(u)
    return out


def _role_usage(rows: list[dict], over_line: OverLine | None) -> dict[str, Any]:
    """The figures of one role's usage rows, oldest first. Those of `_PER_CALL` are None unless every row is one model
    call, and the two over the retire line also without `over_line`."""
    sessions = _sessions(rows)
    sent, cached = sum(u["input_tokens"] for u in rows), sum(u["cache_read_tokens"] for u in rows)
    out = {"sessions": len(sessions), "per_call": all(u["tokens_scope"] == MODEL_CALL for u in rows),
           "tokens_in": sent, "tokens_cache_read": cached, "tokens_uncached": sent - cached,
           "tokens_out": sum(u["output_tokens"] for u in rows), **dict.fromkeys(_PER_CALL)}
    if not out["per_call"]:
        return out
    # each call sends its session's opening again, so a session's first input counts once for each of its calls
    opening = sum(calls[0]["input_tokens"] * len(calls) for calls in sessions.values())
    out.update(calls=len(rows), opening_tokens=opening, opening_share=round(opening / sent, 4) if sent else None)
    if over_line is not None:
        over = [u for u in rows if over_line(u["role"], u["input_tokens"], u["context_size"], u["fixed_prompt"] or 0,
                                             review_kinds(u))]
        out.update(calls_over_line=len(over), tokens_over_line=sum(u["input_tokens"] for u in over))
    return out


def _roles(usage_rows: Iterable[dict], over_line: OverLine | None) -> dict[str, dict[str, Any]]:
    """Per role, the figures of its usage rows. A row with no tokens that is no model call is left out: it stands for a
    session that never opened or a turn that made no call."""
    by_role: dict[str, list[dict]] = {}
    for u in usage_rows:
        if u["tokens_scope"] == MODEL_CALL or u["input_tokens"] or u["output_tokens"]:
            by_role.setdefault(u["role"], []).append(u)
    return {role: _role_usage(rows, over_line) for role, rows in sorted(by_role.items())}


_CACHE_MISS_FIELDS = ("calls", "calls_resent", "calls_cache_missed", "tokens_cache_missed")


def _cache_misses(usage_rows: Iterable[dict]) -> dict[str, dict[str, int]]:
    """Per binding, the cache misses of its model calls: the calls that read from the cache less than half of what they
    sent again. A call's session may have made its previous call on another binding; the miss is this call's."""
    out: dict[str, dict[str, int]] = {}
    for calls in _sessions(u for u in usage_rows if u["tokens_scope"] == MODEL_CALL).values():
        for u in calls:
            out.setdefault(u["binding"], dict.fromkeys(_CACHE_MISS_FIELDS, 0))["calls"] += 1
        for prev, u in pairwise(calls):
            b = out[u["binding"]]
            b["calls_resent"] += 1
            resent = min(prev["input_tokens"], u["input_tokens"])       # what it sent again, at most
            if 2 * u["cache_read_tokens"] < resent:
                b["calls_cache_missed"] += 1
                b["tokens_cache_missed"] += resent - u["cache_read_tokens"]
    return dict(sorted(out.items()))


_TOOL_FIELDS = ("sessions", "calls", "refused", "errored")


def _tool_results(sessions: Iterable[dict] | None) -> dict[str, Any]:
    """The results of the tool calls per role, and the refused ones per tool, most refused first. Only sessions with a
    record of their calls count, and both figures are None when no session has one."""
    roles: dict[str, dict[str, int]] = {}
    tools: dict[str, int] = {}
    for s in sessions or []:
        if (r := tool_results(s)) is None:
            continue
        role = roles.setdefault(s["role"], dict.fromkeys(_TOOL_FIELDS, 0))
        role["sessions"] += 1
        role["calls"] += r["calls"]
        role["errored"] += r["errored"]
        for tool, n in r["refused"].items():
            role["refused"] += n
            tools[tool] = tools.get(tool, 0) + n
    if not roles:
        return {"tool_results": None, "refused_by_tool": None}
    return {"tool_results": dict(sorted(roles.items())),
            "refused_by_tool": [{"tool": t, "refused": n} for t, n in sorted(tools.items(), key=lambda x: (-x[1], x[0]))]}


def _waits_between_parts(events: Iterable[dict]) -> dict[str, list[tuple[datetime, datetime]]]:
    """Per worker, the waits between a hand-back of its session and its resume. The sessions row does not show them: a
    resume keeps the first start."""
    running: dict[str, str] = {}                        # row -> the worker its open spawn names
    returned: dict[str, tuple[str, datetime]] = {}      # row -> the worker that returned it last, and when
    out: dict[str, list[tuple[datetime, datetime]]] = {}
    for e in events:
        si, at = str(e.get("scope_item") or ""), parse_stamp(e.get("ts"))
        if e["kind"] == "handler.spawn" and (worker := e.get("worker_id")) and at is not None:
            last = returned.pop(si, None)
            if last is not None and last[0] == worker:
                out.setdefault(worker.removeprefix("worker:"), []).append((last[1], at))
            running[si] = worker
        elif e["kind"] == "handler.return" and (worker := running.pop(si, None)) and at is not None:
            returned[si] = (worker, at)
    return out


def _busy(sessions: Iterable[dict], events: Iterable[dict], last: datetime) -> list[tuple[datetime, datetime]]:
    """The spans in which a session ran, the waits before a resume left out. A session still open runs until `last`. A
    planner's turn has no sessions row and so no span."""
    waits = _waits_between_parts(events)
    out = []
    for s in sessions:
        start, end = parse_stamp(s.get("started_ts")), parse_stamp(s.get("ended_ts")) or last
        if start is None:
            continue
        for a, b in waits.get(s["worker_id"], ()):
            out.append((start, a))
            start = b
        out.append((start, end))
    return out


def _no_session(sessions: Iterable[dict] | None, events: Iterable[dict], first_ts: str | None,
                last_ts: str | None) -> dict[str, Any]:
    """The seconds between the first and last event during which no session ran, and the longest such stretch. None
    without the sessions rows or without two readable times."""
    first, last = parse_stamp(first_ts), parse_stamp(last_ts)
    if sessions is None or first is None or last is None:
        return {"no_session_s": None, "no_session_longest_s": None}
    gaps, at = [], first
    for a, b in sorted(_busy(sessions, events, last)):
        a, b = min(max(a, first), last), min(b, last)
        if b <= a:
            continue
        if a > at:
            gaps.append(int((a - at).total_seconds()))
        at = max(at, b)
    if last > at:
        gaps.append(int((last - at).total_seconds()))
    return {"no_session_s": sum(gaps), "no_session_longest_s": max(gaps, default=0)}


def answered_messages(events: Iterable[Mapping[str, Any]]) -> dict[int, str]:
    """The operator's messages that the planner's turns answered: the position of the `message` record and the kind the
    turn gave it. A turn recorded unanswered answers none, even when its record lists some."""
    return {m["at"]: m.get("kind") or "unclassified" for e in events if e["kind"] == TURN and e.get("answered")
            for m in e.get("messages") or ()}


def _operator_messages(events: list[dict]) -> dict[str, Any]:
    return {"taken": sum(1 for e in events if e["kind"] == "message"),
            "by_kind": counts(answered_messages(events).values())}


def _planner_turns(events: Iterable[dict], usage_rows: Iterable[dict]) -> dict[str, dict[str, Any]]:
    """Per wake cause, the planner's turns and their cost. A turn cut before its record was written still has its cost
    here, and is not counted."""
    out: dict[str, dict[str, Any]] = {}

    def of(cause: str) -> dict[str, Any]:
        return out.setdefault(cause, {"turns": 0, "answered": 0, "seconds": 0.0, "tool_calls": 0, "tool_refusals": 0,
                                      "directives": 0, "applied": 0, "refusals": 0, "cost_usd": 0.0})
    for e in events:
        if e["kind"] != TURN:
            continue
        m = of(e["cause"])
        m["turns"] += 1
        m["answered"] += bool(e.get("answered"))
        m["seconds"] = round(m["seconds"] + e.get("ms", 0) / 1000, 3)
        m["refusals"] += len(e.get("refused_on") or ())
        for k in ("tool_calls", "tool_refusals", "directives", "applied"):
            m[k] += e.get(k, 0)
    workers = {usage_worker(c): c for c in get_args(WakeCause)}
    for u in usage_rows:
        if u["role"] == "planner" and u["worker_id"] in workers:
            m = of(workers[u["worker_id"]])
            m["cost_usd"] = round(m["cost_usd"] + (u.get("cost_usd") or 0.0), 6)
    return dict(sorted(out.items()))


def _planner_queue(events: Iterable[dict]) -> dict[str, int]:
    """The planner's queues, the fresh sessions that took a queued row (`fills`), and those whose queue was written
    after the newest hand-back (`fresh_fills`). `from_queue` is the position the queue was recorded after."""
    out = {"queues": 0, "fills": 0, "fresh_fills": 0}
    returned = 0
    for e in events:
        if e["kind"] == "coverage.queue":
            out["queues"] += 1
        elif e["kind"] == "handler.return":
            returned = e["seq"]
        elif e["kind"] == "handler.spawn" and e.get("from_queue") is not None and not e.get("resume"):
            out["fills"] += 1
            out["fresh_fills"] += e["from_queue"] >= returned
    return out


def _planner_stage(events: Iterable[dict]) -> dict[str, int]:
    """The stages the planner wrote whole (`stages`). Of the stages rows held, whoever wrote them: those a spawn `ran`, and
    those a newer one replaced before (`overtaken`). A stage dropped, or put back by a clear, is in neither."""
    out = {"stages": 0, "ran": 0, "overtaken": 0}
    pending: dict[str, dict[str, Any]] = {}      # row -> the author and the position (`at`) of the stage it holds
    for e in events:
        kind = e["kind"]
        si = str(e.get("scope_item") or "")
        if not si:
            continue
        if kind == "coverage.stage" and e["how"] == "replace":
            out["stages"] += e.get("actor") == SG.PLANNER
            if si in pending:
                out["overtaken"] += 1
            # the fold's position is the event before it in the whole ledger, which `events` may leave out
            pending[si] = {"by": e.get("actor"), "at": e["seq"] - 1}
        elif kind == "handler.return":
            if e.get("writes_stage"):
                if si in pending:
                    out["overtaken"] += 1
                pending[si] = {"by": SG.HANDBACK, "at": e.get("next_after")}
            elif e.get("clears_stage"):
                # a hand-back clears no stage that the planner wrote
                cur = pending.get(si)
                if cur is not None and cur["by"] == SG.HANDBACK:
                    del pending[si]
        elif kind == "stage.set":
            entry = e.get("entry")
            if entry is None:
                pending.pop(si, None)
            else:
                if si in pending:
                    out["overtaken"] += 1
                pending[si] = {"by": SG.COORDINATOR, "at": entry.get("at")}
        elif kind == "coverage.close" or (kind == "coverage.stage" and e["how"] == "clear"):
            pending.pop(si, None)
        elif kind == "handler.spawn" and si in pending:
            cur = pending[si]
            if SG.runs(cur["at"], authored=e.get("authored"), stage=e.get("stage"), resume=bool(e.get("resume")),
                       begins=bool(e.get("begins"))):
                out["ran"] += 1
                del pending[si]
    return out


def _gate_waits(events: Iterable[dict]) -> list[dict[str, Any]]:
    """Per gate kind and ask, how many gates the operator decided and the seconds they waited for him, summed. The gate
    policy's decisions are left out."""
    rows: dict[tuple[str, str], dict[str, Any]] = {}
    for w in GT.waits(events):
        if w["by_policy"]:
            continue
        row = rows.setdefault((w["kind"], w["ask"] or ""), {"kind": w["kind"], "ask": w["ask"], "decided": 0,
                                                            "waited_s": 0})
        row["decided"] += 1
        row["waited_s"] += _seconds(w["opened"], w["decided"]) or 0
    return [rows[k] for k in sorted(rows)]


def _cost_ceiling(control: dict) -> float | None:
    """The cost ceiling in force. Zero means that there is none."""
    return float(control.get("max_cost_usd") or 0) or None


def _cost(usage: list[dict], control: dict) -> dict[str, Any]:
    """The cost reported against the ceiling. It leaves out the calls that reported none, which are counted apart."""
    return {
        "usage_by_binding": usage,
        "cost_usd": round(sum(float(u.get("cost_usd") or 0.0) for u in usage), 4) if usage else None,
        "cost_ceiling_usd": _cost_ceiling(control),
        "calls_without_cost": sum(int(u.get("calls") or 0) for u in usage if u.get("cost_usd") is None),
    }


def _goals(st: dict) -> dict[str, int]:
    force = GL.in_force(st)
    return {"goals_in_force": len(force), "goals_met": len(force) - len(GL.unmet(st))}


def _token_totals(usage: list[dict]) -> dict[str, int]:
    return {key: sum(int(u.get(field) or 0) for u in usage) for key, field in _TOKEN_FIELDS}


def metrics_from_snapshot(st: dict, mp: Mapping | None = None, *, usage_by_binding: list[dict] | None = None,
                          sessions_by_status: dict[str, int] | None = None, spawns_by_target: dict[str, int] | None = None,
                          resumes_by_target: dict[str, int] | None = None, stages_by_target: dict[str, int] | None = None,
                          helpers_total: int = 0, handbacks: int | None = None, first_ts: str | None = None,
                          last_ts: str | None = None, source: str = "magi", usage_rows: list[dict] | None = None,
                          over_line: OverLine | None = None, sessions: list[dict] | None = None,
                          events: list[dict] | None = None) -> dict[str, Any]:
    """The run metrics from what the caller read, all of it at the same head of the ledger. `events` and `usage_rows`
    come oldest first."""
    cov = st.get("coverage") or []
    control = st.get("control") or {}
    usage = list(usage_by_binding or [])
    events = events or []
    return {
        **_identity(st, source),
        **_outcome(st, cov),
        **_session_counts(cov, control, spawns_by_target, resumes_by_target, stages_by_target, helpers_total),
        **_effort(st, control, handbacks),
        **_ledger_counts(st),
        **_session_statuses(sessions_by_status),
        **_mapped(mp),
        **_timing(first_ts, last_ts),
        **_cost(usage, control),
        **_token_totals(usage),
        **_goals(st),
        "roles": _roles(usage_rows or [], over_line),
        "cache_misses": _cache_misses(usage_rows or []),
        **_tool_results(sessions),
        **_no_session(sessions, events, first_ts, last_ts),
        "gate_waits": _gate_waits(events),
        "planner_turns": _planner_turns(events, usage_rows or []),
        "operator_messages": _operator_messages(events),
        "planner_queue": _planner_queue(events),
        "planner_stage": _planner_stage(events),
    }


def metrics(store: EventStore, over_line: OverLine | None = None) -> dict[str, Any]:
    """The run metrics of `store`'s ledger, all read at one head. Without `over_line`, the test of a model call against
    the retire line, the calls over that line are not counted."""
    with store.pinned():
        st, mp = store.snapshot()
        ev = store.log.events(exclude=K.tagged(K.OBSERVATION))      # no figure but the span reads an observation
        first_ts, last_ts = store.log.span()
        t = spawn_tally(ev)
        return metrics_from_snapshot(st, mp, usage_by_binding=store.runs.usage_by_binding(),
                                     sessions_by_status=store.runs.status_counts(),
                                     spawns_by_target=t.fresh, resumes_by_target=t.resumes,
                                     stages_by_target={k: len(v) for k, v in t.stages.items()},
                                     helpers_total=store.runs.helper_count(),
                                     handbacks=sum(t.returns.values()),
                                     first_ts=first_ts, last_ts=last_ts,
                                     source=f"magi:{store.dir.name}", usage_rows=store.runs.usage_rows(),
                                     over_line=over_line, sessions=store.runs.sessions(), events=ev)


def stated(m: Mapping[str, Any]) -> dict[str, Any]:
    """The figures of run metrics `m` that the Activity tab shows."""
    keys = ("spawns_total", "spawns_per_target", "resumes_total", "stages_per_target", "handbacks", "sessions_retired",
            "tokens_fresh", "tokens_cache_read", "tokens_cache_write", "tokens_out", "tokens_thought",
            "calls_without_cost")
    hops = m.get("hops") or {}
    return {**{k: m.get(k) for k in keys}, "fallbacks": hops.get("fallback", 0),
            "escalations": hops.get("stuck-escalation", 0)}


def tallied(store: EventStore) -> dict[str, Any]:
    """`stated` of `store`'s run metrics, equal to what `metrics` gives but read without the events."""
    with store.pinned():
        st, t = store.state, store.projected(SESSIONS).totals()
        usage, statuses = store.runs.usage_by_binding(), store.runs.status_counts()
    targets, control = len(st.get("coverage") or []), st.get("control") or {}
    spawns = _spawns_used(control)
    return stated({"spawns_total": spawns, "spawns_per_target": _per_target(spawns, targets),
                   "resumes_total": t.resumes, "handbacks": t.returns,
                   "stages_per_target": _per_target(t.stages, targets) if t.stages else None,
                   **_session_statuses(statuses), **_cost(usage, control), **_token_totals(usage), "hops": _hops(st)})


def counts(values: Iterable[object]) -> dict[str, int]:
    """How many times each distinct value occurs, as text and in value order."""
    out: dict[str, int] = {}
    for v in values:
        out[str(v)] = out.get(str(v), 0) + 1
    return dict(sorted(out.items()))


def fmt_secs(s: float | None) -> str:
    """`s` seconds as `1h05m`, `4m09s` or `7s`, and `-` for None."""
    if s is None:
        return "-"
    h, rem = divmod(int(s), 3600)
    m, sec = divmod(rem, 60)
    return f"{h}h{m:02d}m" if h else (f"{m}m{sec:02d}s" if m else f"{sec}s")
