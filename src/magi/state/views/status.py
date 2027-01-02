"""The ledger at a glance (`brief`), the allocation order (`fmt_next`), both with the notes (`rehydrate`), and the lines of
the planner's lens that every turn of its session reads (`run_now`).

`brief` serves the operator and, with `planner=True`, the planner, whose lens carries no text a worker wrote (I5). It
names a facet by its id, never by its name, and leaves out the reason of a ruling, a gate's step, a cleanup item's text,
a listener's purpose, the note of a document's review and the text of a steer. The step of a gate on the run itself
stays (`RUN_HANDLER`). The planner's lens adds the rows whose handler named an unmet goal."""
from __future__ import annotations

from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Any, get_args

from magi.clock import seconds_since

from .. import access as AC
from .. import dead_ends as DE
from .. import facets as FC
from .. import gates as GT
from .. import goals as GL
from .. import inventory as IV
from .. import leases as LS
from .. import lifecycle as LC
from .. import rank as RK
from .. import rules as RU
from .. import staged as SG
from .. import standing as SD
from .. import steers as STR
from .. import supports as SU
from .. import tracks as TR
from ..allocation import rank, skipped_words
from ..attempts import attempt_ceiling
from ..findings import by_origin, deliverable_reviews, findings, fmt_deliverable_review, numbered
from ..fold.gates import owed_cleanup
from ..models import CLEANUP_OWED, RegisterBucket
from ..queries import NoteLine, map_host
from ..receipts import age_text
from ..text import fitted, on_lines
from . import plan as PL
from .common import (
    counted,
    engagement_words,
    goal_lines,
    notes_lines,
    phase_line,
    refused_slice_lines,
    status_line,
    tally_line,
)

# The handler of the gates opened on the run itself. The planner's lens keeps the step of these alone, since the
# coordinator or the planner wrote it and never a worker.
RUN_HANDLER = "coordinator"
FACET_LINES = 6              # the facets of a state, the ranked facets and the active orders the brief names
REASON_MAX = 80              # characters of a facet's reason the operator's brief shows
STEER_LINES = 4              # steers not yet delivered the brief lists
GATE_LINES = 5               # pending gates the brief lists
NEXT_LINES = 5               # rows of the allocation order `run_now` lists
RUN_NOW_MAX = 1_500          # characters of `run_now`


def _eng_line(e: dict) -> str:
    return f"ENG {e['slug'] or '?'} {engagement_words(e)} container={e['container'] or '?'}"


def _control_line(c: dict, handlers: list[dict]) -> str:
    since = c["spawns_used"] - c["last_checkpoint_at"]
    hs = Counter(h.get("status", "idle") for h in handlers)
    return (f"CONTROL fresh_sessions={c['spawns_used']} since_checkpoint={since}/{RU.CHECKPOINT_EVERY}"
            f"{'  ** CHECKPOINT DUE **' if since >= RU.CHECKPOINT_EVERY else ''}"
            f"{'  cost_ceiling=$%g' % c['max_cost_usd'] if c['max_cost_usd'] else ''}"
            f"  handlers active={hs['active']}/{c['max_concurrent_handlers']} idle={hs['idle']} retired={hs['retired']}")


def _coverage_line(cov: list[dict]) -> str:
    """The rows of `cov`, which carry their rollups, counted by state. Child rows are left out."""
    tally = TR.tally(cov)
    return f"COVERAGE {sum(tally.values())}: {counted(tally, LC.WORDS['operator'])}"


def _row_line(st: dict, r: dict, active: set[str]) -> str:
    si = r["scope_item"]
    flag = "RUN " if si in active else "idle"
    nts = f" note@{r['note_ts']}" if r.get("note_ts") else ""
    k = attempt_ceiling(st, r)
    return "  %-4s %-26s %-12s att=%s/%s review=%s%s" % (flag, si, LC.WORDS["operator"][LC.state(r)], k.used, k.cap,
                                                         r.get("review", "none"), nts)


def _owes_words(by_state: Mapping[str, int] | None) -> str:
    """How many facets a row still owes, by state; `by_state` counts all its facets."""
    owes = {s: n for s, n in (by_state or {}).items() if s in FC.OWES}
    return f" facets: {counted(owes, FC.WORDS)}" if owes else ""


def _brief_rows(st: dict, cov: list[dict], facets: Mapping[str, Mapping[str, int]], kept_back: Mapping[str, str]) -> list[str]:
    """The coverage rows not done, each with what it waits for and the facets it owes, then the rows whose review is
    outstanding. `cov` carries the rollups; `facets` counts each row's facets by state."""
    active = set(TR.active(st))
    waiting = LS.standing_waits(st, kept_back)
    owed = [r["scope_item"] for r in cov if LC.review_outstanding(r)]
    return [*(_row_line(st, r, active) + (f" {LS.waiting_text(n)}" if (n := waiting.get(r["scope_item"])) else "")
              + _owes_words(facets.get(r["scope_item"])) for r in cov if not LC.done(r)),
            *(["  review outstanding: " + ", ".join(owed)] if owed else [])]


@dataclass(frozen=True)
class Digest:
    """What a lens states of the inventory, which the snapshot does not hold."""
    tally: IV.Tally
    waiting: Sequence[RK.Waiting]                       # what awaits a promotion, in the order of the list
    spent: int                                          # the targets that promotions made in this run
    parts: Sequence[RK.PartRead] = ()                   # what each scout said of its part
    readings: Sequence[tuple[RK.Host, str]] = ()        # the hosts that have a reading, with its text


def budget_line(st: dict, digest: Digest) -> str:
    """The targets promoted in this run against its target budget."""
    return f"targets promoted this run {digest.spent}/{st['control']['target_budget']}"


def _inventory_summary(st: dict, digest: Digest | None) -> list[str]:
    """The inventory counted: its entries, what awaits a promotion by band, the register's buckets and the budget."""
    if digest is None or not (t := digest.tally).total:
        return []
    bands = Counter(w.first.band.says for w in digest.waiting)
    return [f"INVENTORY {t.total}: promoted={t.promoted}",
            "  await a promotion (their seed closed, a cluster counted once): "
            + ("; ".join(f"{n} [{says}]" for says, n in bands.items()) or "none"),
            "  register: " + " ".join(f"{b}={t.buckets.get(b, 0)}" for b in (*get_args(RegisterBucket), "unset")),
            "  " + budget_line(st, digest)]


def _finding_summary(st: dict, planner: bool) -> list[str]:
    """The findings by review state, the leads that still owe an answer by origin, and the last review of each
    deliverable document."""
    f, (imported, handed) = findings(st), by_origin(FC.unanswered(st))
    out = ["FINDINGS %d: %s  promoted=%d" %
           (len(f), tally_line(x.get("review", "pending") for x in f) or "-", sum(1 for x in f if x.get("promoted")))]
    if imported:
        out.append("LEADS %d: imported from another engagement, each owing a proof here" % len(imported))
    if handed:
        out.append("LEADS %d: recorded in this run, each owing a proof" % len(handed))
    last = {d.get("artifact"): (n, d) for n, d in numbered(deliverable_reviews(st))}
    return out + ["DELIVERABLE " + fmt_deliverable_review(n, d, note=not planner) for n, d in last.values()]


def _dead_end_summary(st: dict) -> str:
    de, lapsed = st["dead_ends"], DE.unconfirmed(st)
    by = Counter(DE.listed(d, lapsed) for d in de)
    lists = [s for s in DE.LISTS if by[s] or s not in (DE.MET, DE.CONDITIONAL)]
    return "DEADENDS %d: %s generalizing=%d" % (
        len(de), " ".join(f"{s}={by[s]}" for s in lists), sum(1 for d in de if d.get("generalizes")))


def _cred_summary(st: dict, mp: Mapping | None) -> str:
    cr = st["cred_approvals"]
    seen, proven = LS.statuses(st), {ref for r in AC.held(st, {} if mp is None else mp) for ref in r.creds}
    by = Counter(seen[x["cred"]] for x in cr)
    approved, pending, denied = (by[s] for s in ("approved", "pending", "denied"))
    return "CREDS %d: approved=%d pending=%d denied=%d unproven=%d" % (
        len(cr), approved, pending, denied, sum(x["cred"] not in proven for x in cr))


def await_line(x: dict, planner: bool) -> str:
    """A pending gate. The planner's view shows the step of a gate on the run only."""
    head = "  await %s [%s]" % (x.get("handler"), x.get("kind"))
    if planner and x.get("handler") != RUN_HANDLER:
        return head
    return f"{head} {(x.get('next_step') or '')[:60]}"


def _pending_gate_lines(pend: list[dict], planner: bool) -> list[str]:
    return [*(await_line(x, planner) for x in pend[:GATE_LINES]),
            *([f"  ... +{len(pend) - GATE_LINES} more pending"] if len(pend) > GATE_LINES else [])]


def _gate_summary(st: dict, planner: bool) -> list[str]:
    """The open gates by status, those already decided among them, then the pending ones."""
    g = GT.of(st)
    if not g:
        return []
    return ["GATES %d: %s" % (len(g), tally_line(x.get("status", "?") for x in g)),
            *_pending_gate_lines(GT.pending(st), planner)]


def _cleanup_line(x: dict) -> str:
    return "  [%s] %s %s @ %s (owner=%s) -> %s" % (x.get("status"), x.get("id"), (x.get("what") or "")[:48],
                                                    x.get("where") or "-", x.get("owner") or "-",
                                                    (x.get("removal") or "")[:40])


def _cleanup_counts(cl: list[dict]) -> str:
    by = Counter(x.get("status") for x in cl)
    return "CLEANUP %d: %s" % (len(cl), " ".join(f"{s}={by[s]}" for s in (*CLEANUP_OWED, "resolved", "waived")))


def _owed_per_target(owed: list[dict]) -> list[str]:
    left = Counter(x.get("scope_item") or "-" for x in owed)
    return [f"  owed on {si}: {n}" for si, n in list(left.items())[:6]]


def _cleanup_summary(st: dict, planner: bool) -> list[str]:
    """The cleanup items by status and those still owed: a line each, in the planner's view a count per target."""
    cl = st.get("cleanup", [])
    if not cl:
        return []
    owed = owed_cleanup(st)
    return [_cleanup_counts(cl), *(_owed_per_target(owed) if planner else [_cleanup_line(x) for x in owed[:6]])]


def _listener_summary(st: dict, planner: bool) -> list[str]:
    ls = st.get("listeners", [])
    if not ls:
        return []
    return ["LISTENERS: " + ", ".join(
        "%s=%s%s" % (x.get("port"), x.get("handler"), f"({x['purpose']})" if x.get("purpose") and not planner else "")
        for x in ls)]


def _support_summary(st: dict, mp: Mapping) -> list[str]:
    """What of the pod carries several targets, a line each."""
    return [f"TUNNEL {SU.line(st, mp, s)}" for s in SU.standing(st)]


def _state_lines(rows: list[PL.HeldRow], state: str, why: Callable[[str, dict], str]) -> list[str]:
    """The facets in `state`, each by its id and what `why` says of it: a facet's name is never shown."""
    held = [(si, f) for si, ps in rows for f, s in ps if s == state]
    if not held:
        return []
    more = f" and {len(held) - FACET_LINES} more" if len(held) > FACET_LINES else ""
    shown = "; ".join(f"{f['id']} {why(si, f)}" for si, f in held[:FACET_LINES])
    return [f"  {FC.WORDS[state]} {len(held)}: {shown}{more}"]


def _rank_lines(st: dict) -> list[str]:
    """The rank as recorded."""
    r = PL.rank_data(st)
    if r is None:
        return []
    ids = " ".join(r["ids"][:FACET_LINES]) + (f" +{len(r['ids']) - FACET_LINES}" if len(r["ids"]) > FACET_LINES else "")
    return [f"  rank by the {r['by']} ({r['ts']}): {ids}" + (f" — {r['reason'][:120]}" if r["reason"] else "")]


def _facet_summary(rows: list[PL.HeldRow], st: dict, planner: bool) -> list[str]:
    """The run's facets counted, those that wait for a ruling, those ruled out, and the rank."""
    t = PL.tally(rows)
    if not t["facets"]:
        return []
    reader: FC.Audience = "planner" if planner else "operator"

    def said(si: str, f: dict) -> str:
        return f"on {si}, {FC.why_words(FC.WAITING, FC.held(st, si, f)['said'], reader, REASON_MAX)}"

    def ruled(_si: str, f: dict) -> str:
        ruling = FC.ruling(st, f, FC.RULED_OUT)
        return FC.why_words(ruling["how"], ruling, reader, REASON_MAX)
    return [f"FACETS {t['facets']} on {t['rows']} row{'s' if t['rows'] != 1 else ''}: {PL.tally_words(t)}",
            *_state_lines(rows, FC.WAITING, said), *_state_lines(rows, FC.RULED_OUT, ruled), *_rank_lines(st)]


def _order_summary(st: dict) -> list[str]:
    """The standing orders counted, then the first `FACET_LINES` active ones; the count alone tells of the others."""
    every, active = st.get("orders") or [], SD.active(st)
    if not every:
        return []
    return [f"ORDERS {len(active)} active, {len(every) - len(active)} lifted",
            *(f"  {SD.order_line(o)[:200]}" for o in active[:FACET_LINES])]


def _steer_lines(st: dict, planner: bool) -> list[str]:
    """The steers counted by standing, then the first `STEER_LINES` still to reach a session."""
    s = PL.steers(st)
    if not s["counts"]:
        return []
    waiting = [x for x in s["shown"] if x["standing"] in (STR.WAITING, STR.CARRIED)][:STEER_LINES]
    return [f"STEERS {sum(s['counts'].values())}: " + " ".join(f"{k}={n}" for k, n in s["counts"].items()),
            *(f"  steer {x['n']} ({x['by']}, {x['row']}, {x['standing']})" + ("" if planner else f": {x['text'][:80]}")
              for x in waiting)]


def _citable_lines(st: dict, mp: Mapping | None) -> list[str]:
    """The rows whose handler named an unmet goal on an achieved facet, with the evidence facets `goal_met` still waits
    for there; any other achieved result may be named to show the goal too.
    The facet's name is a worker's text, which the planner's lens never carries (I5): it points at the spawn-brief."""
    unmet = {g["id"]: g for g in GL.unmet(st)}
    named = dict.fromkeys((r["scope_item"], a["goal"]) for r in st["coverage"] for _, a in FC.recorded(st, r["scope_item"])
                          if a.get("goal") in unmet and GL.citable(unmet[a["goal"]], a))
    out = []
    for si, gid in named:
        owed = GL.evidence(st, gid, si, mp)
        out.append(f"  {si}: an achieved facet names {gid}, unmet: " + (
            f"its evidence facet {', '.join(x['id'] for _, x in owed)} is open or waiting, goal_met waits for it"
            if owed else f"goal_met may name it, alone or with other rows' achieved results (its name: spawn-brief {si})"))
    return out


def brief(st: dict, *, planner: bool = False, inventory: Digest | None, mp: Mapping | None = None) -> str:
    """The ledger at a glance; the module docstring says what `planner` changes. Without the map `mp`, a facet that a
    map fact closes reads open, and a target known by its name is behind no tunnel."""
    c, e = st["control"], st["engagement"]
    cov = TR.with_rollup(st)            # the rollups once for the line and the rows
    facets, at = PL.held(st, mp), {} if mp is None else mp
    return on_lines([
        _eng_line(e),
        phase_line(st),
        *goal_lines(st, planner=planner, waiting=True),
        *(_citable_lines(st, mp) if planner else ()),
        _control_line(c, st["handlers"]),
        _coverage_line(cov),
        *_brief_rows(st, cov, {si: PL.counts(ps) for si, ps in facets}, SU.kept_back(st, at)),
        *_facet_summary(facets, st, planner),
        *_order_summary(st),
        *_steer_lines(st, planner),
        *refused_slice_lines(st),
        *_inventory_summary(st, inventory),
        *_finding_summary(st, planner),
        _dead_end_summary(st),
        _cred_summary(st, mp),
        *_gate_summary(st, planner),
        *_cleanup_summary(st, planner),
        *_listener_summary(st, planner),
        *_support_summary(st, at),
    ])


def _next_head(i: int, c: Mapping[str, Any]) -> str:
    return "%d [%-14s] %-24s" % (i, c["why"], c["scope_item"])


def fmt_next(st: dict, mp: Mapping, rights: Sequence[AC.Right], places: Sequence[FC.FacetPlace],
             stage: Callable[[Mapping[str, Any]], str] = SG.words, *, now: datetime | None = None) -> str:
    """The allocation order, each candidate with the stage saved for its next session as `stage` words it, and its age
    at `now` when given. `rights` are those the run holds, `places` is the `order.facets` of the kind of work."""
    cands, skipped = rank(st, AC.by_name(st, mp, rights), SU.kept_back(st, mp), places=places)
    out = []
    for i, c in enumerate(cands, 1):
        cr = ", ".join(f"{x['cred']}({x.get('username') or '-'},{x.get('status')})" for x in c["creds"][:3]) or "-"
        h = map_host(mp, c["scope_item"])
        ports = ",".join(str(p["port"]) for p in (h or {}).get("ports", [])[:8]) or "?"
        out.append(f"{_next_head(i, c)} creds:{cr} ports:{ports} deadends:{len(c['dead_ends'])}")
        if (e := SG.entry(st, c["scope_item"])) is not None:
            age = f", {age_text(seconds_since(e['ts'], now))} ago" if now is not None else ""
            out.append(f"    next, {SG.WHOSE[e['by']]} (recorded after #{e['after_seq']}{age}): {stage(e)}")
    if not out:
        out.append("(no eligible targets — every row covered/deferred/blocked)")
    if skipped:
        out.append("skip: " + "  ".join(map(skipped_words, skipped)))
    return on_lines(out)


def run_now(st: dict, mp: Mapping, places: Sequence[FC.FacetPlace], began: Mapping[str, str], *, fresh: bool,
            now: datetime) -> str:
    """Where the run stands, in the lines of the planner's lens: the slots, the rows by state, the gates that wait, the first
    rows of the allocation order and the rows a handler works, each with the age of its stage, which began at `began`.
    `fresh`: a prompt that lists the gates and the handlers elsewhere takes neither from here."""
    cands, _ = rank(st, AC.by_name(st, mp, AC.held(st, mp)), SU.kept_back(st, mp), places=places)
    active, cov = set(TR.active(st)), TR.with_rollup(st)
    return "\n".join(fitted([
        _control_line(st["control"], st["handlers"]),
        _coverage_line(cov),
        *(() if fresh else _gate_summary(st, True)),
        f"NEXT {len(cands)} rows could start" + (", in this order:" if cands else ""),
        *(f"  {_next_head(i, c)}".rstrip() for i, c in enumerate(cands[:NEXT_LINES], 1)),
        *(() if fresh else (f"{_row_line(st, r, active)} stage {age_text(seconds_since(began.get(r['scope_item']), now))}"
                            for r in cov if r["scope_item"] in active)),
    ], RUN_NOW_MAX, lambda n: f'(+{n} more lines: ledger_view(lens="planner-brief") reads them)'))


def rehydrate(st: dict, mp: Mapping, notes: Sequence[NoteLine] = (), *, inventory: Digest | None,
              places: Sequence[FC.FacetPlace], now: datetime | None = None) -> str:
    parts = [*brief(st, inventory=inventory, mp=mp).split("\n"), "", "-- next --",
             *fmt_next(st, mp, AC.held(st, mp), places, now=now).split("\n"), *notes_lines(notes)]
    gen = [d for d in st["dead_ends"] if d.get("generalizes")]
    if gen:
        parts += ["", "-- generalizing dead ends (a standing one blocks everywhere) --"]
        lapsed = DE.unconfirmed(st, gen)
        parts += [f"  {status_line(d, lapsed)}" for d in gen]
    return on_lines(parts)
