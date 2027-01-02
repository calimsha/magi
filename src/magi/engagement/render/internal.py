"""The internal ledger document of a report: the key from each rendered id to the ledger record it stands for, with what
the client's documents leave out: the drafts, rows, proofs, jobs and reviews, the accepted findings outside the
selection, and the chain, coverage, dead ends and cleanup as recorded.

The inventory part is there only while the inventory holds an entry. It lists the hosts in the order of `state/rank.py`,
the families of detection that `content/rank.yaml` places nowhere, which raise no host until the operator places them,
and the entries by their bucket of the client's asset register."""
from __future__ import annotations

from typing import get_args

from magi.state import dead_ends as DE
from magi.state import inventory as IV
from magi.state import paths as P
from magi.state import rank as RK
from magi.state import rows as RW
from magi.state.findings import claim_reviewed, confirmation_word, findings
from magi.state.models import RegisterBucket
from magi.state.tracks import reported

from . import markdown as MD
from .model import Entry, Rendered, Report, Row

LEDGER = "ledger"


def _title(f: dict) -> str:
    return " ".join(str(f.get("title") or "").split()) or MD.NONE


def _review(f: dict) -> str:
    said = str(f.get("review")) + (f" by {f['reviewer']}" if f.get("reviewer") else "")
    return said + (f", {c}" if (c := confirmation_word(f)) else "")


def _proof(row: Row) -> list[object]:
    """The state of a row's proof, its pointer, its marker and what a claim review said."""
    proof = row.rec.get("proof") or {}
    pointer = f"{proof.get('kind')} {proof.get('ref')}" if proof else None
    marker = f"{proof.get('marker')} (issued)" if row.issued else proof.get("marker")
    return [row.rec.get("proof_state") or "none", pointer, marker, claim_reviewed(row.rec)]


def _records(e: Entry) -> list[str]:
    """Every record entry `e` counts or lists. The finding's own draft has no status of its own: its review is the
    finding's."""
    rows = [[r.id, r.rec["id"], f"entry point of {r.enters}" if r.enters else "occurrence", r.rec.get("scope_item"),
             r.where, None if r.rec is e.finding else r.rec["status"], r.severity, MD.grade_word(r.grade),
             *_proof(r), r.rec.get("draft")] for r in e.rows]
    return ["#### Records", "",
            *MD.table(["#", "Ledger id", "Kind", "Row", "Where", "Status", "Severity", "Grade", "Proof", "Pointer",
                       "Marker", "Claim review", "Draft"], rows)]


def _section(e: Entry) -> list[str]:
    f = e.finding
    facts = [("Ledger id", e.ledger), ("Row", f.get("scope_item")), ("Affected", f.get("affected")),
             ("Root cause", f.get("root_cause")), ("Fix site", f.get("fix_site")),
             ("Preconditions", "; ".join(f.get("preconditions") or ())), ("Review", _review(f)),
             ("Evidence", f.get("container_artifact")), ("Observed", e.observed),
             ("Report text", "recorded" if e.text else "not recorded")]
    out = [MD.anchor(e.id), f"### {e.id}: {e.ledger}: {_title(f)}", "",
           *(f"- {name}: {value}" for name, value in facts if value), ""]
    if not e.demonstrated:
        out += [f"Not demonstrated: {e.shortfall}.", ""]
    if e.siblings:
        out += [f"Other entries of {f['id']}: {', '.join(MD.link(x) for x in e.siblings)}.", ""]

    def label(row: Row) -> str:
        return f"{row.id} ({row.rec['id']}), job{'s' if len(row.steps) > 1 else ''} {', '.join(s.job for s in row.steps)}"
    return [*out, *_records(e), "#### Reproduction", "", *MD.reproduction(e, label, always=True)]


def _left_out(r: Report) -> list[str]:
    rows = [[lid, sev, MD.grade_word(grade), why] for lid, sev, grade, why in r.left_out]
    return ["## Accepted and outside this selection", "",
            *(MD.table(["Ledger id", "Severity", "Grade", "Why"], rows) or ["None.", ""])]


def _not_accepted(r: Report) -> list[str]:
    rows = [[f["id"], f.get("review"), f.get("severity"), _title(f)] for f in findings(r.state)
            if f.get("review") != "accept"]
    return ["## Not accepted", "", *(MD.table(["Ledger id", "Review", "Severity", "Title"], rows) or ["None.", ""])]


def _chain(r: Report) -> list[str]:
    def finding(fid: object) -> str | None:
        return None if not fid else f"{fid} ({MD.link(rid) if (rid := r.rendered(str(fid))) else 'outside this selection'})"
    out: list[str] = []
    for end in r.paths.ends:
        of = P.ways(r.state, r.paths, end, refs=True)
        out += [f"### {'Goal met' if end.kind == 'goal' else 'Effect'} {end.id}: {MD.plain(P.end_words(r.state, end))}", "",
                *([f"Declared with the words: {MD.plain(end.note)}", ""] if end.note else []),
                *([f"Effect shown where it was met: {'; '.join(f'{sev}, {finding(fid)}' for sev, fid in met)}.", ""] if (met := P.graves_met(r.state, end)) else [])]
        for n, way in enumerate(of, 1):
            out += [f"Way {n} of {len(of)}:", ""] if len(of) > 1 else []
            out += MD.table(["#", "Step", "Place", "Technique", "Start", "Finding"],
                            [[i, x.what, x.place, x.how, x.start, finding(x.finding)] for i, x in enumerate(way.lines, 1)])
            out += [way.says, ""] if way.says else []
        out += [] if of else ["How it was reached is not recorded.", ""]
        out += [*more, ""] if (more := P.more_ways(end)) else []
    if r.paths.more_ends:
        out += [f"More ends, not listed here: {r.paths.more_ends}.", ""]
    rows = [[n, x["from"], x["to"], x["via"], x.get("credential"), finding(x.get("finding")), x.get("status")] for n, x in P.apart(r.state, r.paths)]
    return ["## Attack chain", "", *out, *(["### Links on no way above", ""] if rows and out else []),
            *(MD.table(["#", "From", "To", "Via", "Credential", "Finding", "Status"], rows) or ([] if out else ["No end was reached and no link is recorded.", ""]))]


def _dead_ends(r: Report) -> list[str]:
    lapsed = DE.unconfirmed(r.state)
    rows = [[d.get("id"), d["target"], d["objective"], d["failure_signature"], d["kind"], DE.status_of(d, lapsed)]
            for d in r.state.get("dead_ends") or []]
    return ["## Dead ends", "",
            *(MD.table(["ID", "Target", "Objective", "Failure", "Kind", "Status"], rows) or ["None is recorded.", ""])]


def _cleanup(r: Report) -> list[str]:
    rows = [[x.get("id"), x.get("scope_item"), x.get("what"), x.get("where"), x.get("kind"), x.get("status")]
            for x in r.state.get("cleanup") or []]
    return ["## Cleanup", "",
            *(MD.table(["ID", "Row", "What", "Where", "Kind", "Status"], rows) or ["No item is recorded.", ""])]


_LIVE = {True: "yes", False: "no", None: "not probed"}


def _promoted(st: dict, named: frozenset[str], asset: str) -> str:
    """The coverage row that goes by `asset`'s host, with its state; `no` while none does. `named`: `rows.own_names`."""
    h = IV.host(asset)
    si = RW.row_named(st, h) if h in named else None
    if si is None:
        return "no"
    row = RW.find(st["coverage"], "scope_item", si) or {}
    return f"{si} ({row.get('state')})"


def _inventory(st: dict, found: tuple[dict, ...], ranked: RK.Ranking | None) -> list[str]:
    """The inventory part, nothing while the inventory holds no entry (`found`)."""
    if not found or ranked is None:
        return []
    named, of = RW.own_names(st), dict[str, list[dict]]()
    for e in found:
        of.setdefault(IV.host(e["asset"]), []).append(e)
    rows = [[h.place, asset, h.told, ", ".join(h.missed), ", ".join(x.says for x in h.labels), *records, _promoted(st, named, asset)]
            for h in ranked.hosts for asset, *records in (
                [[e["asset"], e["cls"], e.get("evidence"), _LIVE[e.get("live")], ", ".join(e["services"]), e.get("bucket")]
                 for e in of.get(h.host, ())] or [[h.host, *[None] * 5]])]
    out = ["## Inventory", "",
           *MD.table(["Place", "Asset", "Why it stands there", "Not reached by", "Labels", "Class", "Evidence", "Live", "Services",
                      "Bucket", "Promoted"], rows),
           "### Families the order places nowhere", "",
           *(MD.table(["Family", "What", "Hosts"], ranked.unplaced) or ["None was recorded.", ""])]
    held = [[b, len(xs), ", ".join(xs)] for b in get_args(RegisterBucket)
            if (xs := [e["asset"] for e in found if e.get("bucket") == b])]
    return [*out, "### Register diff", "",
            *(MD.table(["Bucket", "Entries", "Assets"], held) or ["No entry is placed against the register.", ""])]


def documents(r: Report) -> list[Rendered]:
    """The internal ledger document of report `r`."""
    eng = r.state["engagement"]
    key = [[MD.link(e.id), e.ledger, e.severity, MD.grade_word(e.grade), _review(e.finding), e.finding.get("root_cause"),
            e.finding.get("draft"), _title(e.finding)] for e in r.entries]
    lines = [f"# Ledger document: {eng.get('slug')} ({eng.get('work')}/{eng.get('owner')}/{eng.get('mode')})", "",
             (f"The selection holds {r.selection.words}: {len(r.entries)} entries, {len(r.shown)} demonstrated. The "
              "client's documents of the same selection number their findings the same way."), "",
             "## Numbering", "",
             *(MD.table(["ID", "Ledger id", "Severity", "Grade", "Review", "Root cause", "Draft", "Title"], key)
               or ["No finding is in this selection.", ""]),
             "## Findings", "", *(x for e in r.entries for x in _section(e)),
             *_left_out(r), *_not_accepted(r), *_chain(r), "## Coverage", "",
             *(MD.table(["Row", "State", "Verdict"], [[x["scope_item"], x["state"], x["verdict"]] for x in reported(r.state)])
               or ["No row is recorded.", ""]),
             *MD.not_tested(r.left),
             *_inventory(r.state, r.inventory, r.ranking), *_dead_ends(r), *_cleanup(r)]
    return [Rendered(LEDGER, "\n".join(lines), r.numbering)]
