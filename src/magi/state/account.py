"""The run account: where a run's time, its spend and the operator's attention went (`account`, `render`),
read from its ledger alone; `docs/architecture/run.md` tells what it is for (Run invariants and the run
account). It states the figures of the invariants (`invariants.read`) beside its own, unknown and ambiguous
counts included.

A usage row is billed to the part of its worker whose span holds it, from spawn to return, both seconds
included. One that two parts' spans hold is billed to neither: that spend is shown apart, beside the parts
that did no work, when one of the parts that could own it did none."""
from __future__ import annotations

from bisect import bisect_right
from collections.abc import Mapping, Sequence
from datetime import datetime
from typing import Any

from magi.clock import parse_stamp

from . import goals as GL
from . import inbox as IB
from . import invariants as INV
from .findings import accepted
from .metrics import counts, fmt_secs
from .runs import MODEL_CALL
from .text import cut
from .wakes import TURN

NAME_MAX = 90         # the characters of a goal's, a facet's or a finding's name a milestone line shows


def _part_of_run(run: INV.Run) -> dict[str, Any]:
    """The run: its engagement, its first and last event, the wall clock between them and what it spent."""
    first, last = run.span
    e = run.st.get("engagement") or {}
    return {"engagement": e.get("slug"), "work": e.get("work"), "owner": e.get("owner"), "mode": e.get("mode"), "first_event": first,
            "last_event": last, "wall_clock_s": INV.seconds(first, last), "spent_usd": INV.spent(run)}


def live_s(run: INV.Run, until: str | None = None) -> int:
    """The seconds up to stamp `until` (None: the last event) in which a run was live. A run that recorded no
    start is taken to follow the end before it, the first of them the ledger's first event."""
    (since, last), spans = run.span, []
    marks = [e for e in run.events if e["kind"] in ("run.start", "run.end")]
    for e in marks:
        if e["kind"] == "run.end":      # a killed run's is the one the next run records for it
            spans.append((since, e["ts"]))
        since = e["ts"]
    if not INV.of_kind(run, "run.start") or marks[-1]["kind"] == "run.start":
        spans.append((since, last))
    return sum(max(0, INV.seconds(a, min(b or "", until or b or "")) or 0) for a, b in spans)


def milestones(run: INV.Run) -> dict[str, Any]:
    """Each facet's first achievement and each accepted finding's first accepting review, in ledger order. The
    first facet that names a goal, on that achievement or on a later one, is that goal's milestone."""
    titles = {f["id"]: f"{f['id']} {f.get('title') or ''}".strip() for f in run.st.get("findings") or [] if accepted(f)}
    goals = {g["id"]: f"{g['id']} {g['text']}" for g in GL.goals(run.st)}
    shows = {(e["scope_item"], e["facet"]): e["goal"] for e in reversed(INV.of_kind(run, "attempt"))
             if e.get("outcome") == "achieved" and e.get("goal") in goals}
    seen: set[tuple[str, str]] = set()
    marks = []
    for e in run.events:
        if e["kind"] == "attempt" and e.get("outcome") == "achieved":
            key, name = ("facet", f"{e['scope_item']}: {e['facet']}"), e["facet"]
            gid = shows.get((e["scope_item"], e["facet"]))
            if key not in seen and gid is not None and ("goal", gid) not in seen:
                seen.add(key)
                key, name = ("goal", gid), goals[gid]
        elif e["kind"] == "finding.review" and e.get("verdict") == "accept" and e.get("id") in titles:
            key, name = ("finding", e["id"]), titles[e["id"]]
        else:
            continue
        if key not in seen:
            seen.add(key)
            marks.append({"kind": key[0], "id": key[1], "on": e.get("scope_item"), "name": cut(name, NAME_MAX),
                          "at": e["ts"], "seq": e["seq"], "since_start_s": live_s(run, e["ts"]),
                          "spent_usd": INV.spent(run, until=_after(e["ts"]))})
    last = marks[-1] if marks else None
    after = None if last is None else {"s": live_s(run) - last["since_start_s"],
                                       "spent_usd": INV.spent(run, since=_after(last["at"]))}
    return {"marks": marks, "after_last": after}


def _after(stamp: str) -> datetime | None:
    """The instant the second stamp `stamp` names ends (`invariants.STAMP_STEP`)."""
    at = parse_stamp(stamp)
    return None if at is None else at + INV.STAMP_STEP


def _model_use(run: INV.Run) -> list[dict[str, Any]]:
    """The usage by role and binding, the largest spend first. `model_calls` counts the rows that are one
    model call each: a turn's total and the row of a session that failed are not."""
    rows: dict[tuple[str, str], dict[str, Any]] = {}
    for u in run.usage:
        r = rows.setdefault((u["role"], u["binding"]), {"role": u["role"], "binding": u["binding"], "rows": 0,
                                                        "model_calls": 0, "tokens_in": 0, "tokens_out": 0,
                                                        "spent_usd": 0.0})
        r["rows"] += 1
        r["model_calls"] += u.get("tokens_scope") == MODEL_CALL
        r["tokens_in"] += int(u.get("input_tokens") or 0)
        r["tokens_out"] += int(u.get("output_tokens") or 0)
        r["spent_usd"] += float(u.get("cost_usd") or 0.0)
    total = INV.spent(run)
    for r in rows.values():
        r["spent_usd"] = round(r["spent_usd"], 4)
        r["share"] = round(r["spent_usd"] / total, 3) if total else None
    return sorted(rows.values(), key=lambda r: (-r["spent_usd"], r["role"], r["binding"]))


def _sessions(run: INV.Run, figures: Mapping[str, Mapping[str, Any]]) -> dict[str, Any]:
    """Per role the sessions, by status and by the limit that ended them; for the handler also its fresh
    sessions, resumed parts and stages, and its parts by ending."""
    roles: dict[str, list[Mapping[str, Any]]] = {}
    for s in run.sessions:
        roles.setdefault(s["role"], []).append(s)
    return {"by_role": {role: {"sessions": len(rows), "statuses": counts(s.get("status") for s in rows),
                               "limiters": counts(s["limiter"] for s in rows if s.get("limiter"))}
                        for role, rows in sorted(roles.items())},
            "handler": {**figures["fresh-sessions-per-stage"],
                        "endings": counts(e.get("ending") for e in INV.of_kind(run, INV.RETURN)),
                        "course": _course_causes(run)}}


def _course_causes(run: INV.Run) -> dict[str, int]:
    """The handler starts that went on with their stage in course, by what their session's first read held
    (`inbox.cause`): nothing, where another session's read or another spawn of the row came first."""
    causes: list[str] = []
    waiting: dict[str, Mapping[str, Any]] = {}
    for e in run.events:
        if e["kind"] == INV.SPAWN:
            if waiting.pop(e["scope_item"], None) is not None:
                causes.append(IB.cause(None))
            if e.get("producer") == "course":
                waiting[e["scope_item"]] = e
        # a read of the terms carried no text
        elif e["kind"] == "session.read" and not e.get("terms") and (s := waiting.pop(e["scope_item"], None)):
            causes.append(IB.cause(e if e["worker_id"] == s.get("worker_id") else None))
    causes += [IB.cause(None)] * len(waiting)
    return counts(causes)


# what became of a decision (`Run.decisions`)
_STATES = ("told", "ended", "pending", "overdue", "asked_again")


def _gates(run: INV.Run) -> dict[str, Any]:
    """Per decider, `policy` (the gate policy) or `operator`: the decisions of gates that awaited one, the
    seconds to the decision and from it to its settlement, and how many came to each end (`_STATES`)."""
    by: dict[str, dict[str, Any]] = {}
    for w in run.decisions:
        d = by.setdefault("policy" if w["by_policy"] else "operator",
                          {"decisions": 0, "to_decision": [], "to_settlement": [], **dict.fromkeys(_STATES, 0)})
        d["decisions"] += 1
        d[w["state"]] += 1
        for key, end in (("to_decision", (w["opened"], w["decided"])), ("to_settlement", (w["decided"], w["settled"]))):
            if (s := INV.seconds(*end)) is not None:
                d[key].append(s)
    return {who: {"decisions": d["decisions"], "opening_to_decision_s": INV.spread(d["to_decision"]),
                  "decision_to_settlement_s": INV.spread(d["to_settlement"]), **{k: d[k] for k in _STATES}}
            for who, d in sorted(by.items())}


def _billing(run: INV.Run) -> tuple[dict[int, list[Mapping[str, Any]]], list[tuple[Mapping[str, Any], list[int]]]]:
    """The usage rows billed to each part (by its spawn's position), and those several parts' spans hold, each
    with those parts. The span of a part with no return runs to the end of the last ledger event's second."""
    spans: dict[str, list[tuple[datetime, datetime, int]]] = {}
    head = parse_stamp(run.span[1])
    for p in run.parts:
        lo = parse_stamp(p.spawn["ts"])
        hi = parse_stamp(p.ret["ts"]) if p.ret is not None else head
        if lo is not None and hi is not None:
            spans.setdefault(p.worker, []).append((lo, hi + INV.STAMP_STEP, p.spawn["seq"]))
    billed: dict[int, list[Mapping[str, Any]]] = {}
    shared: list[tuple[Mapping[str, Any], list[int]]] = []
    starts = {w: [lo for lo, _, _ in s] for w, s in spans.items()}
    for u in run.usage:
        at, own = parse_stamp(u.get("ts")), spans.get(u["worker_id"])
        if at is None or own is None:
            continue
        holding, i = [], bisect_right(starts[u["worker_id"]], at) - 1
        while i >= 0 and own[i][1] > at:
            holding.append(own[i][2])
            i -= 1
        if len(holding) == 1:
            billed.setdefault(holding[0], []).append(u)
        elif holding:
            shared.append((u, holding))
    return billed, shared


def _taken(rows: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    return {"rows": len(rows), "tokens_in": sum(int(u.get("input_tokens") or 0) for u in rows),
            "spent_usd": round(sum(float(u.get("cost_usd") or 0.0) for u in rows), 4)}


def _parts_without_work(run: INV.Run, figures: Mapping[str, Any]) -> dict[str, Any]:
    """The parts known to have done no work, with the usage rows billed to them; the rows one of them shares
    with another part, and the parts whose work is unknown, are counted apart."""
    billed, shared = _billing(run)
    idle = {p.spawn["seq"] for p in INV.idle_parts(run)}
    return {"parts": len(idle), "of": figures["parts"], "unknown": figures["unrecorded"] + figures["no_return"],
            **_taken([u for seq in idle for u in billed.get(seq, ())]),
            "shared": _taken([u for u, parts in shared if idle.intersection(parts)])}


def _yield(run: INV.Run, readings: Mapping[str, INV.Reading]) -> dict[str, Any]:
    """What the work yielded: the planner's turns by cause, the decisions told stale, the hand-backs refused
    by role, what became of the material steers attached, and the facts held under two names."""
    turns: dict[str, dict[str, int]] = {}
    for e in INV.of_kind(run, TURN):
        t = turns.setdefault(str(e.get("cause")), {"turns": 0, "without_directive": 0, "directives": 0, "applied": 0})
        t["turns"] += 1
        t["without_directive"] += not e.get("directives")
        t["directives"] += int(e.get("directives") or 0)
        t["applied"] += int(e.get("applied") or 0)
    stale, hand_back = readings["delivery-not-stale"], readings["hand-back-accepted"].figures
    return {"planner_by_cause": dict(sorted(turns.items(), key=lambda kv: -kv[1]["turns"])),
            "stale": {**stale.figures, "stale": len(stale.breaches)},
            "hand_backs_refused": {role: {"refused": hand_back["refused_by_role"].get(role, 0),
                                          "sessions_refused": hand_back["refusing_sessions_by_role"].get(role, 0),
                                          "sessions": n}
                                   for role, n in hand_back["sessions_by_role"].items()},
            "material": {**readings["material-opened"].figures},
            "key_collisions": {"collisions": len(readings["one-key-per-fact"].breaches),
                               **readings["one-key-per-fact"].figures}}


def _overhead(run: INV.Run, readings: Mapping[str, INV.Reading]) -> dict[str, Any]:
    """The overhead the ledger shows, from the invariants' readings and the usage rows."""
    planner = round(sum(float(u.get("cost_usd") or 0.0) for u in run.usage if u["role"] == "planner"), 4)
    applied = readings["planner-turn-yields"].figures["applied"]
    return {"review_share": readings["review-share"].figures,
            "parts_without_work": _parts_without_work(run, readings["parts-do-work"].figures),
            "longest_without_advance": readings["advance-stretch"].figures,
            "cut_mid_turn": len(readings["no-mid-turn-cut"].breaches),
            "planner": {"turns": readings["planner-turn-yields"].figures["turns"], "spent_usd": planner,
                        "applied": applied, "usd_per_applied": round(planner / applied, 2) if applied else None}}


def account(run: INV.Run, readings: Sequence[INV.Reading] | None = None) -> dict[str, Any]:
    """The run account of `run`, built on the invariants' `readings` of it (read when None)."""
    by = {r.invariant.id: r for r in (INV.read(run) if readings is None else readings)}
    return {"run": _part_of_run(run), "milestones": milestones(run), "model_use": _model_use(run),
            "sessions": _sessions(run, {k: r.figures for k, r in by.items()}), "gates": _gates(run),
            "operator": by["operator-actions"].figures, "yield": _yield(run, by), "overhead": _overhead(run, by)}


def _usd(v: float | None) -> str:
    return "-" if v is None else f"${v:.2f}"


def _pct(v: float | None) -> str:
    return "-" if v is None else f"{v:.1%}"


def _spread_words(s: Mapping[str, Any]) -> str:
    return (f"median {fmt_secs(s['median'])}, max {fmt_secs(s['max'])}, sum {fmt_secs(s['sum'])} over {s['n']}"
            if s["n"] else "none")


def _render_head(a: Mapping[str, Any]) -> list[str]:
    r = a["run"]
    return [(f"RUN {r['engagement'] or '?'} ({r['work']}/{r['owner']}/{r['mode']}) {r['first_event']} to {r['last_event']} "
             f"({fmt_secs(r['wall_clock_s'])}), spent {_usd(r['spent_usd'])}")]


def _render_milestones(a: Mapping[str, Any]) -> list[str]:
    m = a["milestones"]
    out = ["MILESTONES (time the run was live, spent by then)",
           *[f"  +{fmt_secs(x['since_start_s'])} {_usd(x['spent_usd'])} #{x['seq']} {x['kind']} {x['name']}"
             for x in m["marks"]]]
    if m["after_last"]:
        out.append(f"  after the last: {fmt_secs(m['after_last']['s'])}, {_usd(m['after_last']['spent_usd'])}")
    return out if m["marks"] else ["MILESTONES none"]


def _render_use(a: Mapping[str, Any]) -> list[str]:
    return ["USAGE (role / binding: usage rows, of them model calls, tokens in, tokens out, spent, share)",
            *[f"  {u['role']} / {u['binding']}: {u['rows']}, {u['model_calls']}, {u['tokens_in']}, {u['tokens_out']}, "
              f"{_usd(u['spent_usd'])}, {_pct(u['share'])}" for u in a["model_use"]]]


def _render_sessions(a: Mapping[str, Any]) -> list[str]:
    s, h = a["sessions"], a["sessions"]["handler"]
    return ["SESSIONS (statuses; limiters)",
            *[f"  {role} {r['sessions']}: {_tally(r['statuses'])}; {_tally(r['limiters'])}"
              for role, r in s["by_role"].items()],
            (f"  handler parts: {h['fresh_sessions']} fresh, {h['resumed_parts']} resumed, {h['stages']} stages "
             f"({h['stages_by_text']} told by their objective's text; "
             f"{'-' if h['per_stage'] is None else h['per_stage']} fresh per stage); endings {_tally(h['endings'])}"),
            (f"  handler starts that went on with their stage in course, by what their first read held: "
             f"{_tally(h['course'])}")]


def _tally(t: Mapping[str, Any]) -> str:
    return " ".join(f"{k}={v}" for k, v in t.items()) or "-"


def _render_gates(a: Mapping[str, Any]) -> list[str]:
    lines = [f"  {who} {g['decisions']}: to decision {_spread_words(g['opening_to_decision_s'])}; to settlement "
             f"{_spread_words(g['decision_to_settlement_s'])}; {_tally({k: g[k] for k in _STATES})}"
             for who, g in a["gates"].items()]
    return ["GATE DECISIONS (opening to decision; decision to settlement; ends)",
            *(lines or ["  none"])]


def _render_yield(a: Mapping[str, Any]) -> list[str]:
    y = a["yield"]
    return ["YIELD",
            "  planner turns by cause (turns, without a directive, directives, applied): "
            + " · ".join(f"{c} {t['turns']} {t['without_directive']} {t['directives']} {t['applied']}"
                         for c, t in y["planner_by_cause"].items()),
            f"  decisions told, stale ones counted: {_tally(y['stale'])}",
            "  hand-backs refused by role (refused, sessions refused, sessions): "
            + " · ".join(f"{role} {r['refused']} {r['sessions_refused']} {r['sessions']}"
                         for role, r in y["hand_backs_refused"].items()),
            f"  material steers attached: {_tally(y['material'])}",
            f"  facts held under two names: {_tally(y['key_collisions'])}"]


def _render_overhead(a: Mapping[str, Any]) -> list[str]:
    o = a["overhead"]
    share, parts, gap, planner = o["review_share"], o["parts_without_work"], o["longest_without_advance"], o["planner"]
    stretch = ("none" if gap["longest_s"] is None
               else (f"{fmt_secs(gap['longest_s'])}, {gap['from']} (#{gap['from_seq']}) to {gap['to']} "
                     f"(#{gap['to_seq']}), {_usd(gap['spent_usd'])}"))
    shared = parts["shared"]
    return ["OVERHEAD",
            (f"  reviewers and reporters: {_usd(share['review_usd'])} of {_usd(share['run_usd'])} "
             f"({_pct(share['share'])})"),
            (f"  parts known to do no work: {parts['parts']} of {parts['of']} ({parts['unknown']} unknown), "
             f"{parts['rows']} usage rows, {parts['tokens_in']} tokens in, {_usd(parts['spent_usd'])}; shared with "
             f"another part: {shared['rows']} rows, {shared['tokens_in']} tokens in, {_usd(shared['spent_usd'])}"),
            f"  longest stretch without an advance: {stretch}",
            f"  sessions cut mid-turn: {o['cut_mid_turn']}",
            (f"  planner: {planner['turns']} turns, {_usd(planner['spent_usd'])}, {planner['applied']} directives "
             f"applied, {_usd(planner['usd_per_applied'])} each")]


def render(a: Mapping[str, Any]) -> str:
    """Run account `a` (`account`) as text, one block per part."""
    return "\n".join([*_render_head(a), *_render_milestones(a), *_render_use(a), *_render_sessions(a),
                      *_render_gates(a), f"OPERATOR {_tally(a['operator'])}", *_render_yield(a),
                      *_render_overhead(a)])
