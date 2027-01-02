"""The client's documents of a report: the executive summary and the technical report. They name a finding only by its
rendered id.

A finding's title, observed sentences, assets and fix site and the scope are printed as recorded, and one that holds an
internal name refuses the document. A command, its marker, a precondition, a rule of engagement and a cell of the attack
chain, of the loose ends or of what was not tested go through `scrub.Facts`: one that holds an internal name is left out, and the document
says so. The harness's note on a proof is addressed to the worker and is never printed."""
from __future__ import annotations

from collections.abc import Iterable

from magi.state import chain_links as CL
from magi.state import cve_tries as CT
from magi.state import footholds as FH
from magi.state import lifecycle as LC
from magi.state import paths as P
from magi.state import report as RP
from magi.state.findings import severity_rank
from magi.state.models import CLEANUP_OWED
from magi.state.tracks import reported

from . import markdown as MD
from .model import Entry, Rendered, Report, sequence
from .scrub import NOT_PRINTED, Facts

SUMMARY, REPORT = "executive-summary", "report"
NOT_RECORDED = "_Not recorded._"
PRIORITIES = 5                       # the remediation priorities the executive summary lists, at most


def _title(e: Entry) -> str:
    return " ".join(str(e.finding.get("title") or "").split()) or MD.NONE


def _owed(r: Report) -> tuple[str, ...]:
    return tuple(f"{fid} has no report text" for fid in r.owed)


def _coverage(r: Report) -> list[str]:
    rows = [x for x in reported(r.state) if LC.state(x) == LC.COVERED]
    return [f"Targets covered: {len(rows)} ({MD.coverage_counts(rows)}).", ""]


def _left(r: Report) -> list[str]:
    """How much the run did not test, in the executive summary's few sentences; none when it left nothing."""
    untested = {h for u in r.left.cves for h in u.hosts[CT.UNTRIED]}
    said = [f"Something was left untested on {len(r.left.left)} of {len(r.left.hosts)} targets." if r.left.left else "",
            (f"{len(r.left.looked)} host(s) that are no target stand there for single claims about them, and nothing else of "
             "them was tested.") if r.left.looked else "",
            f"{len(r.left.questions)} question(s) about what was seen are for you to answer." if r.left.questions else "",
            r.left.census,
            (f"{len(untested)} of the hosts run a product that has a published vulnerability they were not tested for "
             "themselves: such a vulnerability is tried on one host of the product first.") if untested else ""]
    return [" ".join(x for x in (*said, "The technical report lists all of it under \"Not tested\".") if x), ""] if any(said) else []


def _summary(r: Report) -> Rendered:
    """The executive summary: the reporter's text, then figures counted from the report."""
    text, tally, apart = RP.summary(r.state).strip(), MD.tally(r.entries), r.apart
    lines = ["# Executive summary", "", text or NOT_RECORDED, "", "## Severity tally", "",
             *MD.table([s.capitalize() for s in tally], [list(tally.values())]),
             f"The tally counts every finding reported: {len(r.entries)}, of which {len(r.shown)} demonstrated.", ""]
    if apart:
        lines += [(f"Present, with their effect not shown here: {len(apart)} ({MD.tally_words(apart)}). The technical "
                   "report says of each what was shown and what was not."), ""]
    top = min((e.severity for e in r.entries), key=severity_rank, default=None)
    lines += ["## Overall risk", "",
              (f"**{str(top).capitalize()}**: the highest rating among the findings."
               + ("" if r.shown else " None of them was demonstrated.") if r.entries
               else "No finding is reported: no overall rating is given."), ""]
    every: dict[str, Entry] = {}        # one entry a finding: its most severe, the demonstrated first among equals
    for e in sorted(r.entries, key=lambda e: severity_rank(e.severity)):
        every.setdefault(e.lead, e)
    leads = list(every.values())[:PRIORITIES]
    lines += ["## Remediation priorities", ""]
    lines += [f"{n}. **{e.id}** ({e.severity}): {' '.join(e.text.get('remediation_high', NOT_RECORDED).split())}"
              for n, e in enumerate(leads, 1)] or ["No finding is reported."]
    if len(every) > len(leads):
        lines += ["", (f"These are the first {len(leads)} of {len(every)} findings, the highest severity first. The "
                       "technical report gives the remediation of each.")]
    lines += ["", "## Coverage", "", *_coverage(r), *_left(r), "## Detail", "",
              ("The technical report describes each finding under the same identifier, with its reproduction and its "
               "remediation."), ""]
    owed = (*(("no executive summary is recorded",) if not text else ()),
            *(f"{e.finding['id']} has no report text" for e in leads if not e.text))
    return Rendered(SUMMARY, "\n".join(lines), r.numbering, owed)


def _facts(e: Entry, facts: Facts) -> list[str]:
    f = e.finding
    out = MD.table(["Severity", "Proof", "Affected", "Status"],
                   [[e.severity, MD.grade_word(e.grade), e.rows[0].where, f.get("status")]])
    if f.get("fix_site"):
        out += [f"Fix site: {MD.code(str(f['fix_site']))}", ""]
    if pre := f.get("preconditions"):
        out += ["Preconditions: " + "; ".join(str(facts.cell(p, e.id, "preconditions")) for p in pre) + ".", ""]
    return out


def _tables(e: Entry) -> list[str]:
    """The tables of entry `e`'s occurrences, where it has several or an entry point names one, and of its entry
    points."""
    occs, ways = e.occurrences, e.ways
    out: list[str] = []
    if len(occs) > 1 or (ways and occs[0].id != e.id):
        out += ["#### Instances", "",
                *MD.table(["#", "Where", "Severity", "Proof", "Observed"],
                          [[o.id, o.where, o.severity, MD.grade_word(o.grade) if o.holds else None,
                            o.observed if o.holds else "listed for its entry points"] for o in occs])]
    if ways:
        out += ["#### Entry points", "",
                *MD.table(["#", "Enters", "Through", "Severity", "Proof", "Observed"],
                          [[w.id, w.enters, w.where, w.severity, MD.grade_word(w.grade), w.observed] for w in ways])]
    return out


def _prose(e: Entry, field: str) -> list[str]:
    return [e.text.get(field, "").strip() or NOT_RECORDED, ""]


# What the best proof of a finding that is not demonstrated showed and did not, as a client reads it, by its grade.
_SHORTFALL = {"accepted": "Shown: the request was accepted. Not shown here: its effect.",
              "reached": "Shown: the endpoint answered. Not shown here: that the request was accepted, or its effect.",
              None: "Its effect was not shown here: no proof of this finding was checked."}


def _section(e: Entry, facts: Facts) -> list[str]:
    """One entry of the technical report. The report text is the finding's and printed once: any entry but the finding's
    first refers to that one."""
    out = [MD.anchor(e.id), f"### {e.id}: {_title(e)}", "", *_facts(e, facts)]
    lead = e.lead == e.id
    if lead:
        out += ["#### Description", "", *_prose(e, "description"), "#### Business risk", "", *_prose(e, "business_risk")]
        if e.siblings:
            out += [f"Other occurrences of this root cause: {sequence([MD.link(x) for x in e.siblings])}.", ""]
    else:
        out += [(f"This is another occurrence of the root cause of {MD.link(e.lead)}, where its description, its "
                 "business risk and its remediation are."), ""]
    out += ["#### Observed", "", e.observed or "No account of what the proof showed is recorded.", ""]
    if not e.demonstrated:
        out += [_SHORTFALL[e.grade], ""]
    out += [*_tables(e), "#### Reproduction", "", *MD.reproduction(e, lambda row: row.id, facts=facts)]
    if lead:
        out += ["#### Remediation", "", *_prose(e, "remediation_high"), *_prose(e, "remediation_technical")]
    return out


def _scope(r: Report) -> list[str]:
    entries = r.state.get("scope") or []
    inside = [f"{x['value']} ({x['kind']})" for x in entries if x["section"] == "in"]
    outside = [f"{x['value']} ({x['kind']})" for x in entries if x["section"] == "out"]
    return ["## Scope", "", f"In scope: {', '.join(inside) or 'none recorded'}.",
            *([f"Out of scope: {', '.join(outside)}."] if outside else []), ""]


def _rules(r: Report, facts: Facts) -> list[str]:
    """What the ledger shows of each rule of engagement (`state/engagement_rules.py`)."""
    if (told := r.rules) is None:
        return []
    out = ["## Rules of engagement", "",
           ("This section is written by the testing system from its records, and by no model. It says of each rule what was enforced, what "
            "was counted or that the rule was given in words alone."), ""]
    if told.before:
        out += [(f"Until {told.before} the work ran under an earlier version of the testing system, which recorded less. What follows "
                 "holds for the time since: of the time before, the numbers can be too low and a rule may have been given in words alone."), ""]
    for head, rules in (("Enforced by the testing system", told.enforced), ("Counted by the testing system", told.counted)):
        out += [f"### {head}", "", *(x for rule in rules for x in (
            f"**{rule.name}.** " + "".join(f"The rule: {'; '.join(_printed(facts, rule.items)).rstrip('.')}. " if rule.items else "") + rule.said, ""))] if rules else []
    return out + ([] if not told.words else [
        "### Given in words alone", "",
        "These rules were given to the working sessions as instructions, as they are written here. No record shows what became of them.",
        "", *(f"- {x}" for x in _printed(facts, told.words)), ""])


def _printed(facts: Facts, texts: Iterable[str]) -> list[str]:
    """Each of the operator's `texts` as he wrote it, on one line."""
    return [MD.plain(t) if facts.clean(t, "", "rules of engagement") else NOT_PRINTED for t in texts]


def _chain(r: Report, facts: Facts) -> list[str]:
    """The ways to each end the run reached, a table a way. A secret is told without its reference, and a step that no review confirms
    by that alone. The links of an older ledger, which join nothing, follow in the ledger's order."""
    def finding(fid: object, none: str = MD.NONE) -> str:
        return none if not fid else MD.link(rid) if (rid := r.rendered(str(fid))) else "outside this selection"

    def row(n: int, x: P.Line) -> list[object]:
        what = "an effect outside this selection" if isinstance(x.gain, FH.Effect) and x.finding and not r.rendered(x.finding) else x.what
        what, place, how = (facts.cell(v, "", "attack chain") for v in (what, x.place, x.how))
        return [n, what, place, f"{how or ''}{f' ({x.start})' if x.start else ''}", finding(x.finding)]
    loose, out, single = CL.loose(r.state), list[str](), list[str]()
    ends = [e for e in r.paths.ends if e.kind == "goal" or r.rendered(e.id)]
    for end in ends:
        if P.alone(r.paths, end):
            single.append(finding(end.id))
            continue
        words, of = facts.cell(P.end_words(r.state, end), "", "attack chain"), P.ways(r.state, r.paths, end, refs=False)
        out += [f"### {'Goal met' if end.kind == 'goal' else 'Effect'}: {MD.plain(str(words))}", ""]
        if met := P.graves_met(r.state, end):
            out += [f"Effect shown where it was met: {'; '.join(f'{sev}, {finding(fid)}' if r.rendered(fid) else finding(fid) for sev, fid in met)}.", ""]
        for n, way in enumerate(of, 1):
            out += [f"Way {n} of {len(of)}:", ""] if len(of) > 1 else []
            out += MD.table(["#", "Step", "Place", "Technique", "Finding"], [row(i, x) for i, x in enumerate(way.lines, 1)])
            out += [way.says, ""] if way.says else []
        out += [] if of else ["How it was reached is not recorded.", ""]
        out += [*more, ""] if (more := P.more_ways(end)) else []
    if single and not loose:
        out += [f"No step before these effects is recorded: {', '.join(single)}.", ""]
    if left := r.paths.more_ends + len(r.paths.ends) - len(ends):
        out += [f"Ends that are not listed here, since they lie outside this selection or beyond the {P.ENDS_MAX} told: {left}.", ""]
    links = MD.table(["#", "From", "To", "Technique", "Finding", "Status"], [
        [n, *(facts.cell(x[k], "", f"attack chain link {n}") for k in ("from", "to", "via")), finding(x.get("finding")), x.get("status")] for n, x in P.shown_links(r.state, loose)])
    return ["## Attack chain", "", *(out + links or [
        "No goal was declared met and no finding of critical or high severity was demonstrated, so no chain leads to one.", ""])]


def _loose_ends(r: Report, facts: Facts) -> list[str]:
    """What the assessment left on the targets: the cleanup items still owed and those the operator waived."""
    left = [x for x in r.state.get("cleanup") or [] if x.get("status") in (*CLEANUP_OWED, "waived")]
    rows = [[*(facts.cell(x.get(k), "", f"loose end {n}") for k in ("what", "where")), x.get("kind"), x.get("status")]
            for n, x in enumerate(left, 1)]
    return ["## Loose ends", "", *(MD.table(["What", "Where", "Kind", "Status"], rows, once=True)
                                   or ["Nothing the assessment created or changed is recorded as left on a target.", ""])]


def _report(r: Report) -> Rendered:
    shown, apart = r.shown, r.apart
    facts = Facts(r.slug)
    listed = [[MD.link(e.id), _title(e), e.severity, MD.grade_word(e.grade), e.rows[0].where, e.finding.get("status")]
              for e in r.entries]
    lines = ["# Technical report", "", f"This report is rendered from the engagement ledger and holds {r.selection.words}.",
             "", "## Summary", "",
             (f"Findings reported: {len(r.entries)} ({MD.tally_words(r.entries)}). Demonstrated: {len(shown)}. Present, "
              f"with their effect not shown here: {len(apart)}."), "",
             *MD.table(["ID", "Title", "Severity", "Proof", "Affected", "Status"], listed), *_scope(r), *_rules(r, facts),
             "## Findings", "",
             *([x for e in shown for x in _section(e, facts)] or ["No finding of this selection was demonstrated.", ""])]
    if apart:
        lines += ["## Present, effect not shown here", "",
                  "Each of these findings is accepted and counts in the tally and the overall rating at its severity.", "",
                  *(x for e in apart for x in _section(e, facts))]
    lines += [*_chain(r, facts), "## Coverage", "", *_coverage(r),
              *MD.table(["Target", "State", "Result"],
                        [[x["scope_item"], LC.WORDS["client"][x["state"]], LC.VERDICTS["client"][x["verdict"]]]
                         for x in reported(r.state)]),
              *MD.not_tested(r.left, facts), *_loose_ends(r, facts)]
    return Rendered(REPORT, "\n".join(lines), r.numbering, _owed(r), tuple(facts.withheld))


def documents(r: Report) -> list[Rendered]:
    """The client's documents of report `r`: the executive summary, then the technical report."""
    return [_summary(r), _report(r)]
