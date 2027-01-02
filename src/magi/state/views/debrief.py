"""The ledger's close-out report, the `debrief` lens.

Each row lists its facets that are not closed, at most `DEBRIEF_FACETS_SHOWN` of them, with who opened and who ruled
them; closed ones are only counted. A row that was closed or set aside with facets still owing is named apart. What the
run did not test is a section of its own and is never cut (`not_tested.not_tested`)."""
from __future__ import annotations

from collections import Counter
from collections.abc import Mapping, Sequence
from typing import Any

from .. import access as AC
from .. import cve_tries as CT
from .. import dead_ends as DE
from .. import facets as FC
from .. import families as FAM
from .. import gates as GT
from .. import goals as GL
from .. import holds as HD
from .. import lifecycle as LC
from .. import not_tested as NT
from .. import paths as P
from .. import picks as PK
from .. import rank as RK
from .. import rank_check as RC
from .. import rows as RW
from .. import rules as RU
from .. import staged as SG
from .. import tracks as TR
from ..attempts import attempt_ceiling
from ..findings import (
    accepted,
    by_origin,
    deliverable_reviews,
    fmt_deliverable_review,
    fmt_finding,
    fmt_lead,
    lead_name,
    numbered,
    ranked_findings,
    review_rounds,
    tally,
)
from ..fold.gates import owed_cleanup
from ..metrics import counts
from ..models import FACETS_MAX
from ..queries import NoteLine
from ..secret_gate import shown_cred
from ..text import cut, on_lines
from . import plan as PL
from .common import (
    bounded,
    built_with,
    capability_words,
    counted,
    engagement_words,
    goal_line,
    identity,
    notes_lines,
    refused_slice_lines,
    removal_words,
    status_line,
    tally_line,
)


def _debrief_title(e: dict) -> list[str]:
    return [f"== DEBRIEF {e['slug'] or '?'} ({engagement_words(e)}) ==", ""]


DEBRIEF_PARKED_SHOWN = 8      # held / set-aside rows each debrief line names, then "+N more"
DEBRIEF_FACETS_SHOWN = 12     # a row's facets not closed the debrief lists, then "+N more"
DEBRIEF_HOSTS_SHOWN = 8       # hosts each counterexample line of the check of the signals names, then "+N more"
DEBRIEF_ORDERS_SHOWN = 40     # standing orders the debrief lists, then "+N more"
_WORDS = LC.WORDS["operator"]


def _parked_note(st: dict, r: dict) -> str:
    """Why row `r` is parked: the step of the gate that holds it, else its own note."""
    hold = LC.row_held(st, r)
    return " ".join(str(hold["next_step"] if hold else r.get("note") or "").split())


def _parked_entry(st: dict, r: dict) -> str:
    return f"{r['scope_item']} — {_parked_note(st, r)[:120] or 'no note'}"


def _parked_line(st: dict, label: str, rows: list[dict]) -> list[str]:
    if not rows:
        return []
    shown = "; ".join(_parked_entry(st, r) for r in rows[:DEBRIEF_PARKED_SHOWN])
    more = f" (+{len(rows) - DEBRIEF_PARKED_SHOWN} more)" if len(rows) > DEBRIEF_PARKED_SHOWN else ""
    return [f"  {label}: {shown}{more}"]


def _parked(st: dict) -> list[dict]:
    """The rows held or set aside. A container is `deferred` in storage alone, and its children speak for it."""
    boxes = TR.containers(st)
    return [r for r in st["coverage"] if LC.row_held(st, r)
            or (LC.state(r) == LC.DEFERRED and r["scope_item"] not in boxes)]


def closed_as(end: Mapping[str, Any] | None) -> str | None:
    """How the last run closed out by its recorded end, None when it did not. Whether the ledger lets a run close out is
    another question, which `goals.phase` answers."""
    if end is None or end.get("status") != "done" or end.get("why") not in ("finish", "goals met"):
        return None
    return str(end["why"])


def goal_data(st: dict, g: dict) -> dict:
    """Goal `g` as data; `record` is the one it rests on, and `met` the declaration that it is met with the `results` it
    names, each absent where there is none."""
    return {"id": g["id"], "kind": g["kind"], "text": g["text"], "rows": list(g.get("rows") or ()), "by": g["by"],
            "standing": GL.standing(st, g), **({"record": r} if (r := GL.record(g)) else {}),
            **({"met": {**d, "results": GL.results(d)}} if (d := GL.declared(st, g)) else {})}


def _debrief_goals(st: dict, end: Mapping[str, Any] | None) -> list[str]:
    """The goals in force with their standing, then how the last run closed out, or that it did not."""
    force = GL.in_force(st)
    how = closed_as(end)
    if not force and how is None:
        return ["GOALS none in force", ""]
    lines = [f"GOALS {len(force)} in force, {len(force) - len(GL.unmet(st))} met", *(goal_line(st, g) for g in force)]
    left = ", ".join(g["id"] for g in GL.unmet(st))
    if how == "finish":
        note = (GL.finish(st) or {}).get("note")
        closed = "CLOSED finished by the operator" + (f" ({note})" if note else "") + (f"; goals left unmet: {left}" if left else "")
    elif how:
        closed = "CLOSED goals met" + (f"; not reached: {left}" if left else "")
    else:
        closed = "NOT CLOSED" + (f" goals unmet: {left}" if left else "")
    return [*lines, closed, ""]


def _unclosed_entry(st: dict, si: str) -> str:
    """An open row, with the next stage it holds, which no session has started."""
    e = SG.entry(st, si)
    return f"{si} (next stage: {SG.words(e)})" if e is not None else si


def _debrief_coverage(st: dict) -> list[str]:
    """The reported rows by verdict, those not closed, and those held or set aside. The count takes a row set aside as
    closed, so the ones no work call ran on are named as never tested."""
    units = TR.reported(st)
    verdicts = counts(r.get("verdict", "not_reached") for r in units)
    out = ["COVERAGE %d items: %s" % (len(units), counted(verdicts, LC.VERDICTS["operator"]))]
    if unclosed := [r["scope_item"] for r in units if not LC.done(r)]:
        out.append("  NOT CLOSED: " + "; ".join(_unclosed_entry(st, si) for si in unclosed))
    deferred = _parked(st)
    aside = [r for r in deferred if not LC.row_held(st, r)]
    aside_words = _WORDS[LC.DEFERRED].upper()
    out += _parked_line(st, _WORDS["held"].upper(), [r for r in deferred if LC.row_held(st, r)])
    out += _parked_line(st, aside_words, [r for r in aside if r.get("work_calls")])
    out += _parked_line(st, f"{aside_words} (closed, never tested)", [r for r in aside if not r.get("work_calls")])
    return out


def _untested_line(u: CT.Untested) -> str:
    """The hosts that run a product and were not tested for some of its CVEs, then how far the others came with them."""
    came = "; ".join(f"{CT.WORDS[at]} {', '.join(hosts)}" for at, hosts in {**u.hosts, CT.UNTRIED: ()}.items() if hosts)
    return (f"{CT.WORDS[CT.UNTRIED].upper()} for {', '.join(u.cves)} of {u.product}: "
            f"{', '.join(u.hosts[CT.UNTRIED])} — {came or 'tried on no host'}")


def _debrief_host(h: NT.HostGaps) -> list[str]:
    out = [h.host]
    for part, gaps in h.parts.items():
        out += [f"  {NT.PARTS[part]}:", *(f"    {g.line()}" for g in gaps)] if gaps else []
    out.append("  Worked as " + ("; ".join(a.line() for a in h.accounts) or "nobody: no account was held"))
    out += [f"  {h.unshared.line()}"] if h.unshared is not None else []
    out.append(f"  Checklists applied: {', '.join(h.checklists) or 'none'}")
    return out + ([f"  Answered steps rest on: {'; '.join(g.line() for g in h.rests)}"] if h.rests else [])


def not_tested_lines(nt: NT.NotTested) -> list[str]:
    """What the run did not test. Nothing in it is cut, or counted in place of being named, but the assets that never
    became a target."""
    left = [line for h in (*nt.left, *nt.looked) for line in _debrief_host(h)]
    if nt.questions:
        left += ["Questions only the client can answer",
                 *(f"  {q.host}: {q.asks} — seen: {q.seen} [{'; '.join(q.refs)}]" for q in nt.questions)]
    if nt.census or nt.seeds:
        left += ["Networks and wildcards", *(x for s in nt.seeds for x in (
            f"  {s.seed}: {s.said}", *(f"    {g.line()}" for g in s.left)))]
        left += [f"  {nt.census}"] if nt.census else []
        left += [f"  {g.said} [{'; '.join(g.refs)}]" for g in nt.groups]
    left += map(_untested_line, nt.cves)
    note = ["What stands in [brackets] is an internal name: a document a third party reads leaves it out and keeps the rest."]
    return ["", "-- Not tested --", *(note if left else []), *left, *([nt.clear] if nt.clear else [])]


def _debrief_effort(st: dict) -> list[str]:
    c = st["control"]
    over = [(r["scope_item"], k) for r in st["coverage"] if (k := attempt_ceiling(st, r)).reached]
    out = ["EFFORT fresh_sessions=%d checkpoints=%d cap=%d" %
           (c["spawns_used"], c["spawns_used"] // RU.CHECKPOINT_EVERY, c["per_target_attempt_cap"])]
    if over:
        out.append("  AT/OVER CAP (budget pressure — where the run rabbit-holed):")
        out += [f"    {si}: {k.used}/{k.cap}" for si, k in sorted(over, key=lambda x: -x[1].used)]
    return out


def _burnt_facets(st: dict) -> list[tuple[str, str, dict]]:
    """The exhausted subjects none of whose tries achieved, as (row, name, what stands of its tries). A dormant one is
    left out: it waits for its condition."""
    return [(r["scope_item"], f["name"], a) for r in st["coverage"] for f, a in FC.recorded(st, r["scope_item"])
            if not a.get("achieved") and a.get("exhausted") and f["name"] not in DE.dormant(st, r["scope_item"])]


def _burnt_line(si: str, name: str, a: Mapping, fcap: int) -> str:
    return "    %s: %s %d/%d%s" % (si, name, a.get("attempts") or 0, fcap, f" [{a['kind']}]" if a.get("kind") else "")


def _origin_words(d: Mapping) -> str:
    """Who opened a facet, in a few words."""
    o, by = d["origin"], d.get("by")
    if o == "content":
        return f"declared {(d.get('declared') or {}).get('id', by)}"
    if o == "census":
        return f"census seed of {by}"
    kind = "lead" if d.get("claim") else "name"
    return f"{o}'s {kind}" + (f" by {by}" if o == "session" and by else "")


def facet_entry(d: Mapping) -> str:
    """One facet (`plan.facet_data`) as the debrief lists it."""
    why = [FC.why_words(FC.WAITING, d["said"], "operator")] if d["state"] == FC.WAITING else []
    why += [FC.why_words(r["how"], r, "operator")] if (r := d.get("ruling")) else []
    rank = f", rank {d['rank']}" if d.get("rank") else ""
    name = " ".join(str(d["name"]).split())[:100]
    return " — ".join([f"    {FC.WORDS[d['state']]} {d['id']} [{_origin_words(d)}{rank}] {name}", *why])


def _facet_row(st: dict, mp: Mapping | None, si: str, ps: list) -> list[str]:
    row = TR.coverage_row(st, si) or {}
    listed = [d for d in PL.row_facets(st, mp, si) if d["state"] != FC.CLOSED]
    more = len(listed) - DEBRIEF_FACETS_SHOWN
    return [f"  {si} ({_WORDS[LC.state(row)]}): {counted(PL.counts(ps), FC.WORDS)}",
            *map(facet_entry, listed[:DEBRIEF_FACETS_SHOWN]), *([f"    (+{more} more)"] if more > 0 else [])]


def facets_lines(st: dict, mp: Mapping | None, row: str | None = None) -> list[str]:
    """The facets of the run, or of row `row` alone: their counts, the rows closed with facets owing, each row's list;
    then the rank in force and the rows that hold as many facets as a row may."""
    rows = [(si, ps) for si, ps in PL.held(st, mp) if row is None or si == row]
    t = PL.tally(rows)
    if not t["facets"]:
        return []
    left = [si for si, ps in rows if any(s in FC.OWES for _, s in ps) and LC.done(TR.coverage_row(st, si) or {})]
    full = [si for si, _ in rows if FC.live(TR.coverage_row(st, si)) >= FACETS_MAX]
    out = [f"FACETS {t['facets']} on {t['rows']} rows: {PL.tally_words(t)}"]
    out += [f"  LEFT OWING on rows closed or set aside: {', '.join(left)}"] if left else []
    out += [line for si, ps in rows if any(s != FC.CLOSED for _, s in ps) for line in _facet_row(st, mp, si, ps)]
    out += _debrief_rank(st)
    return out + ([f"  AT THE CEILING of {FACETS_MAX}: {', '.join(full)} — a row there takes no further facet"]
                  if full else [])


def _debrief_rank(st: dict) -> list[str]:
    r = PL.rank_data(st)
    return [f"  RANK by the {r['by']} ({r['ts']}): {' '.join(r['ids'])}" + (f" — {cut(r['reason'], FC.WHY_SHOWN)}" if r["reason"] else "")] if r else []


def _order_line(o: Mapping) -> str:
    on = ", ".join(o["rows"]) or "the engagement"
    lifted = f", lifted {o['lifted']}" if o["status"] == "withdrawn" else ", still active"
    return (f"    {o['id']} the {o['by']}'s on {on}" + (f" (from {o['source']})" if o["source"] else "")
            + f", {o['ts']}{lifted}: {' '.join(o['text'].split())[:160]}")


def orders_lines(st: dict) -> list[str]:
    """The standing orders of the run, the lifted ones too."""
    every = PL.orders(st)
    if not every:
        return []
    return [f"ORDERS {len(every)} recorded, {sum(1 for o in every if o['status'] == 'withdrawn')} lifted",
            *map(_order_line, every[:DEBRIEF_ORDERS_SHOWN]),
            *([f"    (+{len(every) - DEBRIEF_ORDERS_SHOWN} more)"] if len(every) > DEBRIEF_ORDERS_SHOWN else [])]


def steers_lines(st: dict) -> list[str]:
    """How many steers are in each standing."""
    counts = PL.steers(st)["counts"]
    return [f"STEERS {sum(counts.values())}: " + " ".join(f"{k}={n}" for k, n in counts.items())] if counts else []


def _debrief_burnt_facets(st: dict) -> list[str]:
    fcap = st["control"]["per_facet_attempt_cap"]
    if not (burnt := _burnt_facets(st)):
        return []
    return ["  EXHAUSTED FACETS (which success conditions the run actually burnt):",
            *[_burnt_line(si, n, a, fcap) for si, n, a in sorted(burnt, key=lambda x: -(x[2].get("attempts") or 0))]]


def _debrief_achieved_facets(st: dict) -> list[str]:
    achieved = [f"{r['scope_item']}: {f['name']}" for r in st["coverage"] for f, a in FC.recorded(st, r["scope_item"])
                if a.get("achieved")]
    return ["  ACHIEVED FACETS: " + "; ".join(achieved)] if achieved else []


def _debrief_dead_ends(st: dict) -> list[str]:
    """The dead ends counted by kind, the first eight that generalize, and apart from them every conditional one."""
    de = st["dead_ends"]
    by = Counter((d.get("kind", "?"), bool(d.get("generalizes"))) for d in de)
    kinds = " ".join(f"{k[0]}{'+generalizes' if k[1] else ''}={v}" for k, v in sorted(by.items())) or "-"
    waiting = [d for d in de if DE.conditional(d)]
    everywhere = [d for d in de if d.get("generalizes") and d not in waiting][:8]
    lapsed = DE.unconfirmed(st, [*everywhere, *waiting])
    return ["DEAD ENDS %d: %s" % (len(de), kinds), *[f"    [everywhere] {status_line(d, lapsed)}" for d in everywhere],
            *[f"    [not settled] {status_line(d, lapsed)}" for d in waiting]]


def _debrief_gates(st: dict) -> list[str]:
    """The open gates by status. A decided one is still open while a session has to read it (`inbox.gates`)."""
    g = GT.of(st)
    if not g:
        return []
    return ["GATES still open %d: %s" % (len(g), tally_line(x.get("status", "?") for x in g))]


def _debrief_credentials(st: dict, mp: Mapping) -> list[str]:
    """The credential count and how many a right stands by, then each credential a session used. A use is an attempt the credential guard allowed, not
    a login that worked."""
    cr = st["cred_approvals"]
    if not cr:
        return []
    proven = len({ref for r in AC.held(st, mp) for ref in r.creds})
    used = [x for x in cr if x.get("used_by")]
    return ["CREDENTIALS %d: proven_on_a_host=%d unproven=%d" % (len(cr), proven, len(cr) - proven),
            *["    %s used_by=%s last_used=%s" % (shown_cred(x)[0], ",".join(x["used_by"]), x.get("last_used") or "-")
              for x in used]]


def _debrief_chain(st: dict, mp: Mapping) -> list[str]:
    """The ends the run reached with the ways there, then the links on none of them."""
    p = P.paths(st, mp)
    ch = P.apart(st, p)
    return [*(["WAYS to %d ends:" % len(p.ends), *(f"  {x}" for x in P.told(st, p))] if p.ends else []),
            *(["CHAIN %d hops%s: %s" % (len(ch), " on no way to an end" if p.ends else "", " -> ".join(
                f"{h['from']}>{h['to']}({h['via']})" + (f"[{h['status']}]" if h.get("status") else "") for _, h in ch[:8]))] if ch else [])]


def _debrief_findings(st: dict, picked: Sequence[PK.Host], others: Sequence[PK.Pick]) -> list[str]:
    """The findings in report order, the picked hosts, the leads left and the deliverable reviews. A lead the operator
    may still pick, while the run only looks, is counted as not picked and not among those that owe a proof."""
    fs, dr = ranked_findings(st), deliverable_reviews(st)
    free = {p.id for p in others if p.free} if HD.recon(st) else set()
    owing = {p.id for p in others if p.state == PK.OPEN} - free
    said = [line for h in picked for line in (f"  {h.host}: {', '.join(p.id for p in h.leads)}", *(f"    {p.said}" for p in h.ends))]
    imported, handed = by_origin([f for f in st["findings"] if f["id"] in owing])
    proves = FC.proves(st)
    rounds = review_rounds(dr)
    tl = tally(st)
    return ["FINDINGS %d: accepted=%d" % (len(fs), sum(map(accepted, fs))),
            "  accepted: " + _sev_counts(tl, "accepted"),
            "  of these, demonstrated: " + _sev_counts(tl, "demonstrated"),
            *["    " + fmt_finding(f) + identity(f) + capability_words(st, f)
              + (f"; proves lead {', '.join(proves[f['id']])}" if f["id"] in proves else "") for f in fs],
            *bounded("HOSTS PICKED %d: each worked whole by one scout, and no target" % len(picked), said, len(said)),
            *([f"LEADS NOT PICKED {len(free)}: nobody settled them; the Findings page lists each with what was seen"] if free else []),
            *bounded("LEADS %d: imported from another engagement, each owing a proof here" % len(imported),
                      ["    " + fmt_lead(f) for f in imported], len(imported)),
            *bounded("LEADS %d: recorded in this run, each owing a proof" % len(handed),
                      ["    " + fmt_lead({**f, "title": lead_name(f)}) for f in handed], len(handed)),
            "DELIVERABLE REVIEW " + ("%d round(s)" % rounds if dr else "none recorded"),
            *["    " + fmt_deliverable_review(n, d) for n, d in numbered(dr)]]


def _sev_counts(tl: dict[str, dict[str, int]], key: str) -> str:
    """Count `key` of a `findings.tally` by severity, in report order; '-' for none."""
    return " ".join(f"{s}={n[key]}" for s, n in tl.items() if n[key]) or "-"


def _debrief_guardrails(st: dict) -> list[str]:
    gb = st.get("guardrail_blocks") or []
    out = ["GUARDRAIL BLOCKS %d" % len(gb),
           *["    [%s] %s on %s (%s) — %s" % (x.get("operator_verdict"), x.get("agent"), x.get("scope_item") or "-",
                                               x.get("model"), x.get("task_class")) for x in gb]]
    if unrev := sum(1 for x in gb if x.get("operator_verdict") == "unreviewed"):
        out.append(f"    ^ {unrev} still unreviewed — triage before using this as a drift baseline")
    return out + refused_slice_lines(st)


def _debrief_map(mp: Mapping) -> list[str]:
    hosts, components = RW.map_counts(mp)
    return ["HOSTS MAPPED %d" % hosts, *(["COMPONENTS MAPPED %d" % components] if components else [])]


def unclassed_lines(found: Sequence[FAM.Unclassed]) -> list[str]:
    """The detections no family holds, by the tool's own class: each is a row `content/families.yaml` lacks."""
    head = "DETECTIONS UNCLASSED %d: of the tool's own classes below, which no family of content/families.yaml holds" % len(found)
    return [head, *(f"    {u.line()}" for u in found)] if found else []


def unplaced_lines(found: Sequence[RK.Unplaced]) -> list[str]:
    """The families the order of the hosts places nowhere: each raises no host until the operator places it."""
    head = "FAMILIES UNPLACED %d: a scan saw them, and content/rank.yaml places them nowhere, so they raise no host" % len(found)
    return [head, *(f"    {u.family} ({u.says}): {u.hosts} host(s)" for u in found)] if found else []


def _hosts_named(label: str, hosts: Sequence[str]) -> str:
    more = f" (+{len(hosts) - DEBRIEF_HOSTS_SHOWN} more)" if len(hosts) > DEBRIEF_HOSTS_SHOWN else ""
    return f"    {label}: {', '.join(hosts[:DEBRIEF_HOSTS_SHOWN])}{more}"


def _debrief_signals(check: RC.Check) -> list[str]:
    """What came of the hosts that show each signal, then the counterexamples by name."""
    def row(s: RC.Shown) -> str:
        return (f"    {s.signal.id}: {s.hosts} hosts, {s.promoted} promoted, {s.worked} worked, {s.found} medium+, "
                f"{s.lesser} low/info: {s.signal.says}")
    without = [_hosts_named(s.signal.id, s.without) for s in check.signals if s.without]
    return ["", "-- SIGNALS OF THE HOSTS (what came of the hosts that show each, in the order of content/rank.yaml) --",
            "  The signals are read as the ledger stands now, not as they stood when a host was promoted.",
            "  The counts describe this run and prove nothing. They move no host: moving a row of the file is the operator's.",
            "  A finding counts by its accepted severity alone, whatever it is of. medium+: hosts with one of medium or more.",
            "  low/info: hosts with a low, an info or an unrated one and none higher. By signal:",
            *(row(s) for s in check.signals if s.promotes),
            f"    {check.floor}",
            *(row(s) for s in check.signals if not s.promotes),
            *(["  Worked, with no accepted finding of medium or more, by signal:", *without] if without else []),
            *([_hosts_named("With one of medium or more and no signal above the floor", check.unshown)[2:]]
              if check.unshown else [])]


def _debrief_cleanup_line(x: dict) -> str:
    return "  [%s] %s (%s, owner=%s) %s @ %s -> %s%s%s%s" % (
        x.get("status"), x.get("id"), x.get("kind"), x.get("owner") or "-", x.get("what"), x.get("where") or "-",
        x.get("removal") or "-", removal_words(x), built_with(x), f"  # {x['note']}" if x.get("note") else "")


def _debrief_cleanup(st: dict) -> list[str]:
    cl = st.get("cleanup", [])
    if not cl:
        return []
    out = ["", "-- CLEANUP (what is still on target / owed) --", *[_debrief_cleanup_line(x) for x in cl]]
    if still := owed_cleanup(st):
        out.append(f"  ^ {len(still)} still open/unresolved — loose ends to action or hand to the operator")
    if waived := [x for x in cl if x.get("status") == "waived"]:
        out.append(f"  ^ {len(waived)} waived by the operator — left on the target as they are, owed no more "
                   "(the waiver's note is under notes)")
    return out


def _debrief_listeners(st: dict) -> list[str]:
    ls = st.get("listeners", [])
    if not ls:
        return []
    return ["LISTENERS %d: %s" % (len(ls), ", ".join(f"{x.get('port')}={x.get('handler')}" for x in ls))]


def debrief(st: dict, mp: Mapping, notes: Sequence[NoteLine] = (), end: Mapping[str, Any] | None = None,
            left: NT.NotTested = NT.NOTHING, unclassed: Sequence[FAM.Unclassed] = (),
            check: RC.Check | None = None) -> str:
    """The ledger's close-out report. `end` is the run end it says the run closed out by; `check` is None for a run with
    no list of hosts."""
    return on_lines([
        *_debrief_title(st["engagement"]),
        *_debrief_goals(st, end),
        *_debrief_coverage(st),
        *_debrief_effort(st),
        *facets_lines(st, mp),
        *_debrief_burnt_facets(st),
        *_debrief_achieved_facets(st),
        *orders_lines(st),
        *steers_lines(st),
        *_debrief_dead_ends(st),
        *_debrief_gates(st),
        *_debrief_credentials(st, mp),
        *_debrief_chain(st, mp),
        *_debrief_findings(st, *left.leads),
        *_debrief_guardrails(st),
        *_debrief_map(mp),
        *unclassed_lines(unclassed),
        *(() if check is None else (*unplaced_lines(check.unplaced), *_debrief_signals(check))),
        *not_tested_lines(left),
        *_debrief_cleanup(st),
        *_debrief_listeners(st),
        *notes_lines(notes),
    ])
