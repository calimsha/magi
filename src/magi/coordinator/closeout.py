"""Close-out: the last reviews, the rounds of the deliverable documents, their promotion and `debrief.md`.
docs/architecture/run.md (Close-out) and reviews.md (Deliverable review) tell what is written and how it ships.

Each written document has a track of its own, and the views share one, since one session records their report text. A
round is a reporter session and a review of each document. The index of a per-finding set follows its reports.

No document is read from the pod at promotion: a written one ships as the text read as its round ended, a view as the
ledger's render. A client's view that renders otherwise than its review read ships as the accepted text while both
number the findings alike. A client's document that holds an internal name, its banner included, is not promoted.

The operator may rate a finding or send it back meanwhile: each promoted document is held to what the ledger said when
it was written, and is marked not current when that moved (`_overtake`)."""
from __future__ import annotations

import asyncio
import re
from collections.abc import Awaitable, Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from enum import Enum, StrEnum
from typing import TYPE_CHECKING, Self

from magi.clock import utc_stamp
from magi.engagement import render as RD
from magi.engagement.deliverables import (
    EVIDENCE_MAX_BYTES,
    DeliverableSet,
    Doc,
    deliverable_set,
    held,
    naming,
    overtaken,
    rewrite,
)
from magi.engagement.layout import ATTACHMENTS_DIR, DEBRIEF_FILE, RestStatus
from magi.engagement.models import PROVIDED_EVIDENCE_DIR, has_gateway
from magi.engagement.profile import Audience
from magi.exec import gateway_report as GR
from magi.exec.service import POD_FAILURES
from magi.runtime.ending import Ending, limiter_tag
from magi.runtime.prompt import DELIVERABLE
from magi.runtime.request import ReportPart, SessionRequest
from magi.state import account as ACC
from magi.state import dead_ends as DE
from magi.state import engagement_rules as ER
from magi.state import gates as GT
from magi.state import goals as GL
from magi.state import holds as HD
from magi.state import invariants as INV
from magi.state import lifecycle as LC
from magi.state import models as M
from magi.state import paths as P
from magi.state import report as RP
from magi.state.chain_links import fmt_link
from magi.state.findings import (
    deliverable_reviews,
    fmt_finding,
    not_demonstrated_reason,
    numbered,
    observed_of,
    own_severity,
    proof_tiers,
    review_rounds,
)
from magi.state.models import RunEndWhy
from magi.state.queries import note_lines
from magi.state.rows import pod_key, pod_path
from magi.state.text import on_lines, one_line
from magi.state.tracks import host_of, reported
from magi.state.views import viewed

from . import admission as AD
from . import cracks as CK
from . import gate_kinds as GK
from . import stages as ST
from .chain import ChainWalk, Failed
from .reconcile import Work
from .review_dispatch import (
    FAMILY_DENIED,
    Assignment,
    Result,
    Say,
    Subject,
    closed,
    review,
    shown,
    stopping,
)
from .reviews import recorded_by

if TYPE_CHECKING:
    from .loop import Coordinator


def _finding_line(c: Coordinator, f: dict) -> str:
    """A finding of the digest. It is read as the version its review accepted, never as the draft, which may hold a
    later text no review judged; the line says so when the pod cannot give that version."""
    file = f["container_artifact"]
    if f.get("draft"):
        try:
            file = c.reviews.reviewed(f) or (f"{f['draft']} (no version of it that a review accepted is in the pod: "
                                             "it may hold text no review judged)")
        except POD_FAILURES as e:
            c.log(f"  {f['id']}: its reviewed copy could not be read or written in the pod ({type(e).__name__}: {e})")
            file = "its reviewed copy is unavailable: the pod could not be read or written"
    line = f"- {fmt_finding(f)} | {file}"
    return line + (f" | observed: {o}" if (o := observed_of(f)) else "")


def _ledger_digest(c: Coordinator) -> str:
    """What the reporter reads of the ledger: the accepted findings, those not demonstrated listed apart with the
    reason, then coverage, dead ends, the chain links on no way to an end and the debrief view, which tells those ways."""
    st = c.store.state
    shown, apart = proof_tiers(st)
    lines = [("Demonstrated findings, highest severity first "
              "(id [severity/status, proof] affected asset review: title | file | observed):")]
    lines += [_finding_line(c, f) for f in shown] or ["- none"]
    lines.append("Present, effect not shown here, highest severity first (same form, then why not):")
    lines += [f"{_finding_line(c, f)} | not demonstrated: {not_demonstrated_reason(f)}" for f in apart] or ["- none"]
    lines.append("Coverage verdicts:")
    lines += [f"- {r['scope_item']}: {r['state']}/{r['verdict']}" for r in reported(st)]
    if st["dead_ends"]:
        lines.append("Dead ends:")
        lapsed = DE.unconfirmed(st)
        lines += [f"- {host_of(d['target'])}: {d['objective']} -> {d['failure_signature']} "
                  f"[{d['kind']}, {DE.status_of(d, lapsed)}]" for d in st["dead_ends"]]
    with c.store.borrowed() as (held, mp):
        chain = P.apart(held, P.paths(held, mp))
    if chain:
        lines.append("Attack chain, the ledger's chain links on no way that the debrief below tells, in order "
                     "(n. from > to via technique (credential) (finding) [status]):")
        lines += [f"- {fmt_link(n, x)}" for n, x in chain]
    return f"{on_lines(lines)}\n\n{viewed(c.store, 'debrief')}"


UNREVIEWED_BANNER = ("> **UNREVIEWED DRAFT** — the deliverable review produced no verdict ({why}); nothing in this "
                     "document has been checked by a reviewer.\n\n")
STOPPED = "close-out stopped by the operator"
CHANGED = "its text changed after its review"
NOT_STAGED = "its render could not be staged for its latest review"
# The UNREVIEWED banner of an accepted view whose changed text its review sent back with no round left (`_track`).
NOT_ACCEPTED_BANNER = ("> **UNREVIEWED DRAFT** — a reviewer accepted an earlier text of this document; its text "
                       "changed since, and the review of the changed text did not accept it.\n\n")
# The UNREVIEWED banner of a view never accepted whose render the pod did not take for its latest review (`_judge`).
NOT_STAGED_BANNER = ("> **UNREVIEWED DRAFT** — the text of this document could not be staged for its latest review, "
                     "and no review accepted it in this close-out.\n\n")
# The banner of a document its last round sent back (`_sent_back_banner`): its reviewer did, or it is a view the ledger
# lacks report text for, which no reviewer read.
SENT_BACK_BANNER = "> **NOT ACCEPTED** — a reviewer sent this document back, and it was not accepted.\n\n"
INCOMPLETE_BANNER = ("> **NOT ACCEPTED** — this document lacks text its reporter did not write, and no review accepted "
                     "it.\n\n")
# The banner of a document that ships as the text an earlier review accepted (`_stale`), and what it states happened
# since: the render of a view changed (REPORTED_CHANGED), a document that came back was left unwritten (LISTED_CHANGED).
STALE_BANNER = ("> **ACCEPTED, NOT CURRENT** — a reviewer accepted this text, then {why}: this is the text that "
                "review read, and nothing that changed since is in it.\n\n")
REPORTED_CHANGED = "what it reports changed"
LISTED_CHANGED = "the documents it lists changed"
REPORT_TEXT = "report-text"          # what the worker key of the views' reporter session names in a document's place
DOCUMENTS_MAX = 4                    # the documents with a reporter or a reviewer at work at once
ROUNDS = 2                           # a document's reviews in one close-out: as written, then as revised
NOT_WRITTEN = "not written"
STALE = "accepted, stale"
EMPTY = "not written, the ledger holds nothing for it"
REFUSED = "refused"
NOT_GIVEN = "the pod did not give its text"
MOVES_SAID = 3                       # the numbers one account of a renumbering names; the rest are counted
SELECTION = RD.Selection()           # what a close-out's views hold: every accepted finding, one entry per root cause


class Kind(Enum):
    """Where a document stands in close-out, by the word the debrief has for it."""
    NOT_ACCEPTED = "not accepted"
    ACCEPTED = "accepted"
    RENDERED = "rendered from the ledger"        # a view no review judges
    UNREVIEWED = "UNREVIEWED"
    UNWRITTEN = NOT_WRITTEN                      # its finishing reporter never wrote it
    NO_REPORT = "no report: listed in the index appendix"
    SHIPS_EARLIER = STALE                        # as the text an earlier review accepted
    HOLDS_NAME = REFUSED                         # a client's document, an internal name
    RENUMBERED = "renumbered"                    # the ledger numbers its findings otherwise now
    NOT_PROMOTED = "not promoted"                # the pod did not give its text, or that text holds a secret
    NO_RENDER = EMPTY


class Unjudged(StrEnum):
    """Why no review accepted the text a document has or sent it back, as an UNREVIEWED banner states it."""
    STOP = STOPPED
    CANCELLED = "deliverable review cancelled by the operator — the next run reviews it"
    OWED = ("no reviewer outside the author's family is available — the operator's gate decides, the next run "
            "reviews it")
    WINDOW = "the rules-of-engagement window closed — the next run closes out"
    DENIED = FAMILY_DENIED
    UNFINISHED = "the reporter did not finish"
    INCONCLUSIVE = "the review did not conclude"
    MOVED = CHANGED                                    # an accepted view renders another text at promotion
    NOT_RETAKEN = "its changed text was not accepted"  # an accepted view's, sent back with no round left
    UNSTAGED = NOT_STAGED                              # a view never accepted


# (author binding, why-not-written, the names written, the internal names that refused the last write of the others)
_Written = tuple[str | None, str | None, frozenset[str], Mapping[str, tuple[RD.Hit, ...]]]


@dataclass(frozen=True)
class _Read:
    """A document as the review that accepted it read it: its text and, for a view, the numbering of that render
    (`Rendered.ids`)."""
    text: str
    ids: Mapping[str, str] | None = None


@dataclass(frozen=True)
class Standing:
    """Where a document stands and why; `hits`: the internal names promotion refused it for."""
    kind: Kind
    why: Unjudged | str = ""
    hits: tuple[RD.Hit, ...] = ()


@dataclass
class _Document:
    """What close-out holds of one document of the set, from its first round to the debrief."""
    standing: Standing
    unreviewed: Unjudged | None = None     # stays when promotion gives it another standing
    unwritten: bool = False                # by the last judgment of its round
    stopped: bool = False                  # the run's stop kept it from its next round
    text: str | None = None                # a written one's, as its last round's reporter left it
    read: _Read | None = None              # as the review that accepted it read it
    beside: list[str] = field(default_factory=list)      # what the debrief says after the standing


@dataclass
class _Shared:
    """What the documents' tracks of one close-out share; `slots` bounds the sessions at work (`DOCUMENTS_MAX`)."""
    dset: DeliverableSet
    digest: str
    slots: asyncio.Semaphore
    docs: dict[str, _Document]
    network: ER.Network | None = None      # what the gateway had recorded as close-out began, so that no contact since changes a view


class End(str):
    """The end a pass gives the run: its status as the string, `why` it ends, and in `closes` whether close-out follows
    once the drain is over."""
    why: RunEndWhy
    closes: bool

    def __new__(cls, status: M.RunStatus | RestStatus, why: RunEndWhy, *, closes: bool = False) -> Self:
        self = super().__new__(cls, status)
        self.why, self.closes = why, closes
        return self


def _named(c: Coordinator, hits: Sequence[RD.Hit]) -> str:
    """`hits` in one line as the log, the journal and the debrief name them, bounded, and redacted on an engagement that
    gates secrets."""
    return shown(c, RD.said(hits))


def _banner(c: Coordinator, d: Doc, doc: _Document) -> str:
    """The banner document `d` is promoted under, '' for none: never a session's or a dispatch's own account."""
    if doc.standing.kind is Kind.SHIPS_EARLIER:
        return STALE_BANNER.format(why=LISTED_CHANGED if d.view is None else REPORTED_CHANGED)
    match doc.unreviewed:
        case None:
            return _sent_back_banner(c, d)
        case Unjudged.NOT_RETAKEN:
            return NOT_ACCEPTED_BANNER
        case Unjudged.UNSTAGED:
            return NOT_STAGED_BANNER
        case reason:
            return UNREVIEWED_BANNER.format(why=reason)


def _sent_back_banner(c: Coordinator, d: Doc) -> str:
    """The banner of document `d` when its last recorded review sent it back, '' otherwise. A `revise` that names no
    reviewer means that its text was incomplete."""
    last = next((x for x in reversed(deliverable_reviews(c.store.state)) if x.get("artifact") == d.pod_path), {})
    if last.get("verdict") != "revise":
        return ""
    return SENT_BACK_BANNER if last.get("reviewer") else INCOMPLETE_BANNER


def _template(c: Coordinator, name: str) -> str:
    p = c.rt.content_dir / "work" / c.eng.work / name
    return p.read_text() if p.is_file() else ""


def _render(c: Coordinator, sh: _Shared, docs: Sequence[Doc]) -> dict[str, RD.Rendered]:
    """The views among `docs` rendered from the ledger as it stands (`SELECTION`), by document name. A refused one
    has no text."""
    views = {d.view: d.name for d in docs if d.view is not None}
    return {views[doc.view]: doc for doc in RD.documents(c.store, SELECTION, views, sh.network)}


def _stage(c: Coordinator, docs: Sequence[Doc], rendered: Mapping[str, RD.Rendered]) -> set[str]:
    """Write each render that was not refused to the pod, where its review reads it; the names the pod took. A write the
    pod does not take is logged."""
    staged: set[str] = set()
    for d in docs:
        if (doc := rendered.get(d.name)) is None or doc.refused:
            continue
        try:
            c.exec().write_file(d.pod_path, doc.text, worker_id="coordinator")
        except Exception as e:  # noqa: BLE001
            c.log(f"  {d.name} rendered, not written to the pod: {e}")
            continue
        staged.add(d.name)
    return staged


def _report_text(c: Coordinator, views: Sequence[Doc]) -> list[str]:
    """What a round tells the reporter about the views `views`: that it writes none of them, how it records their
    prose, and what of it the ledger still lacks."""
    st = c.store.state
    return [("Documents rendered from the ledger, which you never write: " + ", ".join(d.name for d in views) + ". "
             "Their only prose is the report text you record: record_report for each accepted finding of the digest "
             "(its description, business risk and remediation) and record_summary for the executive summary. A text "
             "recorded again replaces the earlier one."),
            "Accepted findings without report text: " + (", ".join(RP.owed(st)) or "none"),
            "Executive summary: " + ("recorded" if RP.summary(st) else "not recorded")]


def _third_party(docs: Sequence[Doc]) -> list[str]:
    """The line that names the written documents of `docs` a third party reads, as a round's reporter and review are
    given it; none when `docs` holds no such document."""
    names = ", ".join(d.name for d in docs if d.written_for_client)
    said = f"Read by a third party, so refused when it holds an internal name (rules/core.md §3): {names}"
    return [said] if names else []


def _key(dset: DeliverableSet) -> Doc | None:
    """The internal ledger document of `dset` when a written document for a client is numbered by it: None for a set
    without both."""
    written = any(d.written_for_client for d in dset.docs)
    return next((d for d in dset.docs if written and d.view is not None and d.audience == "internal"), None)


def _numbers(c: Coordinator, dset: DeliverableSet) -> dict[str, str] | None:
    """The numbering a written document for a client uses: every rendered id with the ledger id it stands for, as the
    ledger numbers them now. None on a set without its key (`_key`)."""
    if _key(dset) is None:
        return None
    return RD.render(c.store, replace(SELECTION, audience="internal"))[0].ids


def _numbering(dset: DeliverableSet, ids: Mapping[str, str] | None) -> str:
    """What the reporter and the review are told of the numbering `ids`: every entry with its ledger id, and the
    occurrences and entry points of an entry that has several records. '' when the set has none."""
    key = _key(dset)
    if key is None or ids is None:
        return ""
    numbered = [d.name for d in dset.docs if d.written_for_client]
    lines = []
    for entry in (rid for rid in ids if "." not in rid):
        rows = [f"{rid} is {lid}" for rid, lid in ids.items() if rid.startswith(f"{entry}.")]
        lines.append(f"- {entry} is {ids[entry]}" + (": " + ", ".join(rows) if len(rows) > 1 else ""))
    return (f"Report numbering. {', '.join(numbered)} names a finding, an occurrence and an entry point by the number "
            f"below, copied as it is written here, and holds no ledger id; {key.name}, rendered from the ledger, is "
            "the operator's key from each number to its ledger record. A finding with no number here is not "
            "accepted: a document names it by what it is.\n" + "\n".join(lines or ["- no accepted finding"]) + "\n\n")


def _moved(given: Mapping[str, str], now: Mapping[str, str], none: str = "no entry") -> str:
    """How the numbering or the ratings `now` differ from those `given`, in one bounded line; '' when they are the same.
    A missing id reads as `none`."""
    said = [f"{rid} was {given.get(rid) or none} and is {now.get(rid) or none}"
            for rid in dict.fromkeys([*given, *now]) if given.get(rid) != now.get(rid)]
    return "; ".join(said[:MOVES_SAID]) + (f"; and {len(said) - MOVES_SAID} more" if len(said) > MOVES_SAID else "")


def _ratings(c: Coordinator) -> dict[str, str]:
    """What a document written now says of the findings: the rating of each record whose accept stands, by its id."""
    return {rec["id"]: str(own_severity(rec)) for rec in c.reviews.standing()}


def _overtake(c: Coordinator, written: Mapping[str, Mapping[str, str]]) -> dict[str, str]:
    """Mark not current each document of `written` that may report a finding that moved since; what moved, by name."""
    # read after the files are on the host: a later word of the operator's finds them, and his command marks them
    now, moved = _ratings(c), dict[str, str]()
    for name, then in written.items():
        ids = {rid.partition(".")[0] for rid in {*then, *now} if then.get(rid) != now.get(rid)}
        if ids and naming(c.work, [name], ids):
            moved[name] = _moved(then, now, "not accepted")
    _, failed = rewrite(c.eng_dir, dict.fromkeys(moved, overtaken))
    for name, said in moved.items():
        c.log(f"  {name} is not current: {said} since it was written")
    if failed:
        c.log(f"  NOT marked, and out of date: {', '.join(failed)}")
    return moved


def _listed(sh: _Shared) -> str:
    """What the index's reporter session is told to list: the per-finding reports, and in its appendix the accepted
    findings without one, those whose report was left unwritten included."""
    reports = [d for d in sh.dset.docs if d.finding]
    left = [d for d in reports if sh.docs[d.name].standing.kind is Kind.NO_REPORT]
    return on_lines(["The reports the index lists: " + (", ".join(d.name for d in reports if d not in left) or "none"),
                     "The accepted findings without a report of their own, for the index appendix:",
                     *([*(f"- {fmt_finding(f)}" for f in sh.dset.appendix),
                        *(f"- {d.finding}: its report was left unwritten" for d in left)] or ["- none"])])


def _assignment(c: Coordinator, sh: _Shared, docs: Sequence[Doc], defects: Mapping[str, str], revise: bool) -> str:
    """A reporter session's assignment beyond the RoE and the ledger digest. `revise`: the documents were sent back with
    the reviewer's `defects`, or are the index, which came back with a report."""
    head = ("Documents to revise (the others are accepted: leave them as they are)" if revise
            else "Documents to write")
    written, views = [d for d in docs if d.view is None], [d for d in docs if d.view is not None]
    lines = []
    if written:
        lines = [f"{head}, each with write_deliverable (its name is its path under /workspace):"]
        lines += [f"- {d.name}" + (f": the report of {d.finding}" if d.finding else "")
                  + (f" (template {d.template})" if d.template else "") for d in written]
        lines += _third_party(written)
    if views:
        lines += _report_text(c, views)
    if any(d.finding for d in written):
        s = c.eng.deliverable
        lines += [(f"Per-finding reports: each accepted finding rated {s.min_severity} or higher "
                   f"(deliverable.min_severity) has a report of its own, written for the {s.platform} platform "
                   "(deliverable.platform). A report you leave unwritten leaves the set: the index lists its finding "
                   "in its appendix.")]
    if sh.dset.index in written:
        lines.append(_listed(sh))
    if defects:
        lines += ["", "Reviewer defects to fix (quote → fix):", *(one_line(f"- {n}: {why}") for n, why in defects.items())]
    for t in dict.fromkeys(d.template for d in written if d.template):
        lines += ["", f"Template {t}:", _template(c, t)]
    return "\n".join(lines)


async def _write(c: Coordinator, sh: _Shared, docs: Sequence[Doc], defects: Mapping[str, str], say: Say, *,
                 revise: bool) -> _Written:
    """One reporter session for `docs`, tried once more on another binding when it does not finish. It can write only
    these names, and only with views among them does it get the tools that record report text."""
    walk = ChainWalk(c.capacity, "reporter", say)
    written, views = [d for d in docs if d.view is None], [d for d in docs if d.view is not None]
    names = [d.name for d in written]
    key = f"reporter:{names[0] if names else REPORT_TEXT}"
    verb = "Revise" if revise else "Write"
    tasks = [*([f"{verb} {', '.join(d.pod_path for d in written)}"] if written else []),
             *([f"{'Revise' if revise else 'Record'} the report text of {', '.join(d.pod_path for d in views)}"]
               if views else [])]
    objective = tasks[0] + "".join(f"; {t[0].lower()}{t[1:]}" for t in tasks[1:])
    done = ["every listed document written with write_deliverable"] if written else []
    done += ["the report text of every accepted finding and the executive summary recorded"] if views else []
    ran: list[str] = []

    async def session(b: str, _held: bool) -> _Written | Failed[_Written]:
        c.log(f"→ {key} on {b}")
        # the assignment below is built as the session starts: a second one is told what report text the first left
        wrote: set[str] = set()
        refused: dict[str, tuple[RD.Hit, ...]] = {}

        def heard(_worker: str, name: str, hits: Sequence[RD.Hit]) -> None:
            refused.pop(name, None)
            if hits:
                refused[name] = tuple(hits)
            else:
                wrote.add(name)
        r = await c.effects.run(Work(key, lambda: c.run_worker(
            SessionRequest(
                part=ReportPart(deliverables=names, report_text=bool(views), on_deliverable=heard),
                objective=f"{objective} for engagement {c.eng.slug} ({c.eng.work}, target owner {c.eng.owner}).",
                stop_condition=", ".join(done), on_event=c.telemetry.sink(key),
                assignment_extra=f"{_assignment(c, sh, docs, defects, revise)}\n\n{sh.digest}"),
            b, reserved=True, note=walk.note(b, "the report")), slot=b), wall=c.wall_cap("reporter"))
        c.log(f"← {key} [{r.status}]{limiter_tag(r.limiter)}")
        c.unavailable(r)
        if r.status is Ending.NOT_STARTED:
            return ran[-1] if ran else None, Unjudged.STOP, frozenset(), {}
        ran.append(b)
        if not r.unfinished:
            return b, None, frozenset(wrote), {n: hits for n, hits in refused.items() if n not in wrote}
        why = shown(c, f"reporter {b} {r.status}: {(r.error or '')[:120]}")
        say(M.Journal(category="session", text=f"{key} did not finish: {why}"))
        return Failed(r.status, (b, why, frozenset(), {}))

    async with sh.slots:                # the reporter asks no admission: the stop alone keeps it from starting
        came = await walk.run(session, label=key, log=c.log, sessions=2,
                              refusal=lambda: AD.Refusal(HD.STOP) if stopping(c) else None)
    if came.refused is not None:
        return came.result[0] if came.result else None, Unjudged.STOP, frozenset(), {}
    return came.result or (None, "no reporter binding available", frozenset(), {})


def _round(c: Coordinator, d: Doc) -> int:
    """The round document `d` is in: one past those the ledger records of it, so that a close-out goes on counting from
    the one before."""
    return review_rounds([x for x in deliverable_reviews(c.store.state) if x.get("artifact") == d.pod_path]) + 1


def _earlier_defects(c: Coordinator, d: Doc) -> str:
    """The defects each earlier round of document `d` recorded, across close-outs, as its review is given them; '' when
    none sent it back."""
    lines = [f"- round {n}: {x.get('note') or 'sent back'}"
             for n, x in numbered([x for x in deliverable_reviews(c.store.state) if x.get("artifact") == d.pod_path])
             if x["verdict"] == "revise"]
    if not lines:
        return ""
    return ("Earlier rounds sent this document back. Check each defect against the document as it stands before you "
            "accept it:\n" + on_lines(lines) + "\n")


def _authors(c: Coordinator, d: Doc, author: str | None) -> list[str | None]:
    """The bindings whose families a review of document `d` excludes: `author`, the reporter of each round on record,
    earlier close-outs' included, and for a view those that recorded report text."""
    rounds = [x.get("author") for x in deliverable_reviews(c.store.state) if x.get("artifact") == d.pod_path]
    return list(dict.fromkeys([author, *rounds, *(_text_writers(c) if d.view is not None else ())]))


def _text_writers(c: Coordinator) -> list[str | None]:
    """The binding behind each report text the ledger holds, whether or not its session finished. Every view counts them
    all, whatever its render selects."""
    last = {(e["kind"], e.get("id")): e for e in c.store.log.events(kinds=("finding.report", "report.summary"))}
    return [recorded_by(c.store, e) for e in last.values()]


def _record(c: Coordinator, d: Doc, verdict: str, author: str | None, reviewer: str | None = None,
            note: str | None = None, gate: dict | None = None) -> None:
    """Record one `deliverable.review` of document `d` in its round. The author-family `gate` the review answers closes
    in the same write."""
    c.apply_many([*([closed(gate)] if gate else ()),
                  {"kind": "deliverable.review", "round": _round(c, d), **({"author": author} if author else {}),
                   **({"reviewer": reviewer} if reviewer else {}), "artifact": d.pod_path, "verdict": verdict,
                   **({} if note is None else {"note": note[:300]})}])


def _unreviewed(c: Coordinator, sh: _Shared, d: Doc, reason: Unjudged, author: str | None,
                reviewer: str | None = None, gate: dict | None = None, *, said: str = "") -> None:
    """Document `d` ends its rounds UNREVIEWED for `reason`; the ledger and the debrief give `said` in its place."""
    _record(c, d, "unreviewed", author, reviewer, said or reason, gate)
    doc = sh.docs[d.name]
    doc.standing, doc.unreviewed = Standing(Kind.UNREVIEWED, said or reason), reason


def _sent_back(d: Doc, verdicts: Sequence[dict]) -> str | None:
    """The reasoning of the verdicts that send document `d` back, None when none does."""
    why = [str(v.get("reasoning") or "") for v in verdicts
           if pod_key(str(v.get("file") or "")) == d.name and v["verdict"] != "accept"]
    return "; ".join(why) if why else None


async def _review(c: Coordinator, sh: _Shared, d: Doc, author: str | None) -> str | None:
    """The review of document `d` in its round, recorded; the defects it sends the document back with, else None: its
    standing then says whether it was accepted."""
    rnd = _round(c, d)
    said = (f"Rendered from the ledger: {d.name}. Its prose is the reporter's report text; its counts, tables, "
            "numbering and reproduction steps are the ledger's.\n" if d.view is not None else "")
    said += "".join(f"{line}\n" for line in _third_party([d]))
    label = f"deliverable review of {d.name}"
    subject = Subject(
        key=f"reviewer:deliverable:{d.name}", label=label, worker=label, name=d.name, scope_item=None,
        second_opinion=True, own_role="deliverable", asker=HD.Asker.CLOSEOUT,
        denied="deliver it UNREVIEWED (promoted with the UNREVIEWED banner, never accepted)")
    assignment = Assignment(objective=f"Deliverable review: {d.pod_path}",
                            stop_condition="a verdict on the document",
                            extra=(f"This batch is the DELIVERABLE (deliverable mode). Review round {rnd}.\n"
                                   + said + _earlier_defects(c, d) + sh.digest),
                            expected=frozenset({d.name}), kinds=frozenset({DELIVERABLE}), detail=f" (round {rnd})")
    walked: list[dict | M.Journal] = []
    async with sh.slots:
        out = await review(c, subject, assignment, _authors(c, d, author), walked.append)
    for ev in walked:
        c.apply(ev)
    if out.result is not Result.REVIEWED:
        reason = {Result.CANCELLED: Unjudged.CANCELLED, Result.OWED: Unjudged.OWED, Result.STOPPED: Unjudged.STOP,
                  Result.HELD: Unjudged.WINDOW, Result.DENIED: Unjudged.DENIED}.get(out.result)
        said = shown(c, out.why) if reason is None else ""
        _unreviewed(c, sh, d, reason or Unjudged.INCONCLUSIVE, author, out.reviewer, out.gate, said=said)
        return None
    defects = _sent_back(d, out.verdicts)
    _record(c, d, "accept" if defects is None else "revise", author, out.reviewer, defects, out.gate)
    sh.docs[d.name].standing = Standing(Kind.ACCEPTED if defects is None else Kind.NOT_ACCEPTED)
    return defects


def _unwritten(c: Coordinator, hits: Sequence[RD.Hit]) -> tuple[str, str]:
    """Why a document has no text although its reporter finished, and what the next round is asked. `hits`: what its
    last write was refused for."""
    if hits:
        return f"every write of it was refused for what it held ({_named(c, hits)})", "write it without them"
    return "the reporter finished without writing it", "write it"


def _appendix(c: Coordinator, sh: _Shared, todo: list[Doc], tried: Collection[str]) -> None:
    """Drop from `todo` the per-finding reports their finishing reporter never tried to write, and close the gate of the
    review that will not come. `tried`: the names it wrote or was refused."""
    for d in [d for d in todo if d.finding and d.name not in tried]:
        c.journal("session", f"deliverable: no report for {d.finding} (round {_round(c, d)}) — its reporter left it "
                             "unwritten, the index lists its finding in its appendix")
        sh.docs[d.name].standing, sh.docs[d.name].unwritten = Standing(Kind.NO_REPORT), True
        GK.close_family_gates(c, GK.family_gates(c.store.state, "coordinator", d.name))
        todo.remove(d)


def _drop_refused(c: Coordinator, sh: _Shared, todo: list[Doc], rendered: Mapping[str, RD.Rendered],
                  lacking: Collection[str]) -> None:
    """Drop from `todo` the views the render refused that lack no report text: nothing left to record would change what
    they hold. Promotion keeps each of them back, even if its render is no longer refused then."""
    for d in [d for d in todo if d.name in rendered and rendered[d.name].refused and d.name not in lacking]:
        c.log(f"  {d.name} refused (round {_round(c, d)}), not reviewed: {rendered[d.name].why}")
        doc = sh.docs[d.name]
        doc.standing, doc.read = Standing(Kind.HOLDS_NAME, rendered[d.name].why), None
        todo.remove(d)


async def _together[T](aws: Iterable[Awaitable[T]]) -> list[T]:
    """The results of `aws`, run at once, in their order. The first to raise cancels the others and is raised once every
    one has ended, so no session of close-out outlives it."""
    try:
        async with asyncio.TaskGroup() as tg:
            tasks = [tg.create_task(_awaited(a)) for a in aws]
    except BaseExceptionGroup as e:
        raise e.exceptions[0] from None
    return [t.result() for t in tasks]


async def _awaited[T](a: Awaitable[T]) -> T:
    return await a


def _left(doc: _Document) -> Kind:
    """Where `doc` stands once a judgment found it unwritten: the text an earlier review accepted ships, or nothing."""
    return Kind.UNWRITTEN if doc.read is None else Kind.SHIPS_EARLIER


def _keep(c: Coordinator, sh: _Shared, docs: Sequence[Doc]) -> None:
    """Read the text of each written document of `docs` from the pod, once a round: it is what ships. A document the pod
    does not give has no text, not even an earlier round's."""
    for d in docs:
        doc = sh.docs[d.name]
        doc.text = None
        try:
            doc.text = str(c.exec().read_file(d.pod_path, offset=1, limit=DOCUMENT_LIMIT))
        except POD_FAILURES as e:
            c.log(f"  {d.name}: {NOT_GIVEN} ({type(e).__name__}: {e})")


async def _judge(c: Coordinator, sh: _Shared, todo: list[Doc], written: _Written,
                 reopened: Collection[str] = ()) -> dict[str, str]:
    """Judge the documents `todo` once their reporter session ran; the defects of those sent back, by name. `reopened`:
    the views accepted before whose render changed."""
    author, why, wrote, refused = written
    _keep(c, sh, [d for d in todo if d.view is None and (why is not None or d.name in wrote)])
    if why is not None:
        reason = Unjudged.STOP if why is Unjudged.STOP else Unjudged.UNFINISHED
        said = why if why is Unjudged.STOP else f"{reason} — {why}"
        for d in todo:
            _unreviewed(c, sh, d, reason, author, said=said)
            if (doc := sh.docs[d.name]).unwritten:
                doc.standing = Standing(_left(doc), said)
        return {}
    rendered = _render(c, sh, todo)
    staged = _stage(c, todo, rendered)
    lacking = {name: "; ".join(doc.owed) for name, doc in rendered.items() if doc.owed}
    _drop_refused(c, sh, todo, rendered, lacking)
    for d in todo:
        sh.docs[d.name].unwritten = False
    unstaged = {d.name: d for d in todo if (not rendered[d.name].refused and d.name not in staged if d.view is not None
                                            else d.name in wrote and sh.docs[d.name].text is None)}
    for name, d in unstaged.items():
        if d.view is None:
            _unreviewed(c, sh, d, Unjudged.INCONCLUSIVE, author, said=NOT_GIVEN)
        elif name in reopened:
            c.log(f"  {name} not judged again: its changed render did not reach the pod, it keeps the text its review "
                  "accepted")
            sh.docs[name].standing = Standing(Kind.ACCEPTED)
        else:
            c.log(f"  {name} not reviewed: its render did not reach the pod, where its review reads it")
            _unreviewed(c, sh, d, Unjudged.UNSTAGED, author)
    defects: dict[str, str] = {}
    for d in todo:
        if d.name in unstaged:
            continue
        if d.view is None and d.name not in wrote:
            why_not, asked = _unwritten(c, refused.get(d.name, ()))
            defects[d.name], doc = f"{why_not}: {asked}", sh.docs[d.name]
            doc.standing, doc.unwritten = Standing(_left(doc), why_not), True
        elif d.name in lacking:
            defects[d.name] = f"the ledger lacks report text this document prints ({lacking[d.name]}): record it"
        else:
            continue
        _record(c, d, "revise", author, note=defects[d.name])
    ready = [d for d in todo if d.name not in defects and d.name not in unstaged]
    reads = {d.name: _Read(sh.docs[d.name].text or "") if d.view is None
             else _Read(rendered[d.name].text, rendered[d.name].ids) for d in ready}
    for name in reads:
        sh.docs[name].read = None
    sent = await _together(_review(c, sh, d, author) for d in ready)
    for name, read in reads.items():
        if sh.docs[name].standing.kind is Kind.ACCEPTED:
            sh.docs[name].read = read
    return defects | {d.name: back for d, back in zip(ready, sent) if back is not None}


def _come_back(sh: _Shared, docs: Sequence[Doc]) -> list[Doc]:
    """The accepted documents of `docs`, which come back, not accepted, into a round in which a track theirs follows
    wrote again. What the review of each read stays kept."""
    back = [d for d in docs if sh.docs[d.name].standing.kind is Kind.ACCEPTED]
    for d in back:
        sh.docs[d.name].standing = Standing(Kind.NOT_ACCEPTED)
    return back


def _reopened(c: Coordinator, sh: _Shared, docs: Sequence[Doc], todo: list[Doc]) -> list[Doc]:
    """The accepted views of `docs` whose render now is not the text their review accepted: each joins the round's
    `todo`, not accepted. The accepted text stays kept until a review of the new render, or its refusal."""
    accepted = {d.name: (d, read) for d in docs if d.view is not None
                and (doc := sh.docs[d.name]).standing.kind is Kind.ACCEPTED and (read := doc.read) is not None}
    rendered = _render(c, sh, [d for d, _ in accepted.values()]) if accepted else {}
    back = [d for name, (d, read) in accepted.items()
            if rendered[name].refused or rendered[name].text != read.text]
    for d in back:
        sh.docs[d.name].standing = Standing(Kind.NOT_ACCEPTED)
        todo.append(d)
    return back


async def _track(c: Coordinator, sh: _Shared, docs: Sequence[Doc], wrote: Sequence[asyncio.Future[bool]],
                 follows: Sequence[Sequence[asyncio.Future[bool]]] = ()) -> None:
    """The rounds of the documents `docs` one reporter session writes, each started once those it `follows` have
    written. `wrote[n]`: whether round n's reporter finished, False for a round the track never ran."""
    todo, defects = list(docs), dict[str, str]()
    try:
        for n in range(ROUNDS):
            again = any(await asyncio.gather(*(f[n] for f in follows)))
            if n and again and not todo:
                todo = _come_back(sh, docs)
            if n and stopping(c):
                for doc in (sh.docs[d.name] for d in todo):
                    doc.standing = Standing(_left(doc) if doc.unwritten else Kind.NOT_ACCEPTED, Unjudged.STOP)
                    doc.stopped = True
                break
            if not todo:
                break
            walked: list[dict | M.Journal] = []
            written = await _write(c, sh, list(todo), dict(defects), walked.append, revise=n > 0)
            for ev in walked:
                c.apply(ev)
            back: list[Doc] = []
            if written[1] is None:
                _appendix(c, sh, todo, {*written[2], *written[3]})
                back = _reopened(c, sh, docs, todo)
            wrote[n].set_result(written[1] is None)
            defects = await _judge(c, sh, todo, written, {d.name for d in back})
            for d in back if n == ROUNDS - 1 else ():
                if d.name in defects and (doc := sh.docs[d.name]).read is None:
                    doc.standing, doc.unreviewed = Standing(Kind.UNREVIEWED, CHANGED), Unjudged.NOT_RETAKEN
            todo = [d for d in todo if d.name in defects]
    finally:
        for f in wrote:
            if not f.done():
                f.set_result(False)


async def _deliver(c: Coordinator, dset: DeliverableSet, digest: str) -> _Shared:
    """The rounds of the documents a review judges, every track at once: a written document is a track of its own, the
    views are one (their report text is one session's), and the index of a per-finding set follows its reports."""
    docs = [d for d in dset.docs if d.reviewed]
    sh = _Shared(dset, digest, asyncio.Semaphore(DOCUMENTS_MAX),
                 {d.name: _Document(Standing(Kind.NOT_ACCEPTED if d in docs else Kind.RENDERED)) for d in dset.docs},
                 GR.network(c.eng_dir))
    GK.close_left_gates(c)
    views = [d for d in docs if d.view is not None]
    units = [*([d] for d in docs if d.view is None), *([views] if views else [])]
    loop = asyncio.get_running_loop()
    wrote = [[loop.create_future() for _ in range(ROUNDS)] for _ in units]
    reports = [w for unit, w in zip(units, wrote) if unit[0].finding]
    await _together(_track(c, sh, unit, w, reports if unit[0] == dset.index else ()) for unit, w in zip(units, wrote))
    return sh


_EVIDENCE_REF = re.compile(rf"(?<![\w/.-])(evidence|{ATTACHMENTS_DIR})/([\w./-]*[\w-])")
DOCUMENT_LIMIT = 200000              # lines of one document promoted


def _cited_evidence(text: str, audience: Audience) -> dict[str, str]:
    """The evidence files `text` cites, where each ships → its pod key. An internal document names them `evidence/`, a
    client's `attachments/`. Never a path that leaves `evidence/`, nor one of a provided credential's file."""
    spelled = ATTACHMENTS_DIR if audience == "client" else "evidence"
    out: dict[str, str] = {}
    for root, path in _EVIDENCE_REF.findall(text):
        key = pod_key(f"evidence/{path}")
        if (root == spelled and key is not None and key.startswith("evidence/")
                and not key.startswith(PROVIDED_EVIDENCE_DIR + "/")):
            out.setdefault(f"{root}/{key.removeprefix('evidence/')}", key)
    return out


NO_FILE, BLOCKED = "no file", "blocked"     # why a cited file is not shipped (`_ship`)


def _ship(c: Coordinator, dest: str, key: str) -> str | None:
    """Ship evidence file `key` at `dest` under the engagement directory; None once shipped, else why not. Its whole
    text is audited as one a client reads, whichever document cites it."""
    try:
        # one pod call judges the path and reads it; a hard link to a provided credential's file is excluded too
        data = c.exec().evidence_bytes(key, max_bytes=EVIDENCE_MAX_BYTES,
                                       exclude=[pc.ref for pc in c.eng.roe.provided_credentials])
        text = None if data is None else data.decode()
    except Exception as e:  # noqa: BLE001
        c.log(f"  {dest} not shipped: the pod gave no text of {key}: {e}")
        return NO_FILE
    if text is None:
        c.log(f"  {dest} not shipped: {key} is no regular file of the pod's evidence directory (reached with no "
              f"symbolic link, at most {EVIDENCE_MAX_BYTES >> 20} MiB)")
        return NO_FILE
    return None if c.reviews.promote(pod_path(key), dest, what="evidence", content=text, audience="client") else BLOCKED


def _unread_said(c: Coordinator, cited: Mapping[str, Mapping[str, str]], unread: Sequence[str]) -> dict[str, str]:
    """Say that no cited file ships, since without the provided credential files `unread` none can be judged free of
    their values: once in the log, and in the words returned for each document that cites a file."""
    why = f"the provided credential file(s) {shown(c, RD.some(unread))} could not be read"
    count = len({dest for per in cited.values() for dest in per})
    c.log(f"  evidence shipped: 0 of {count} cited file(s): {why}, so no file is judged free of their values")
    return {name: f"{len(dests)} cited file(s) not shipped: {why}" for name, dests in cited.items() if dests}


def _ship_evidence(c: Coordinator, docs: Sequence[Doc]) -> dict[str, str]:
    """Ship the evidence files the promoted `docs` cite, where the kind of work ships evidence; what to say of those not
    shipped, by document. A file missing from the operator's own document is only logged."""
    if not c.work.ship_evidence:
        return {}
    cited = {d.name: _cited_evidence((c.eng_dir / d.name).read_text(), d.audience) for d in docs}
    values = c.reviews.values()
    if values.unread:
        return _unread_said(c, cited, values.unread)
    if values.opaque:
        c.log(f"  provided credential file(s) {shown(c, RD.some(values.opaque))} are not text: not text-checkable, "
              "so no cited file is compared with them")
    fate = {dest: _ship(c, dest, key) for dest, key in {k: v for per in cited.values() for k, v in per.items()}.items()}
    c.log(f"  evidence shipped: {list(fate.values()).count(None)} of {len(fate)} cited file(s)")
    clients = {d.name for d in docs if d.audience == "client"}
    left = {name: [dest for dest in cited[name] if fate[dest] is not None] for name in cited if name in clients}
    told = [f"{name} cites {len(gone)} file(s) not shipped with it ({shown(c, RD.some(gone))})"
            for name, dests in left.items() if (gone := [dest for dest in dests if fate[dest] == NO_FILE])]
    if told:
        c.journal("operator", ("; ".join(told) + ": the pod gives no regular file of its evidence directory at those "
                               f"names that is UTF-8 text of at most {EVIDENCE_MAX_BYTES >> 20} MiB, and the client's copy "
                               "of the document names a file it does not get")[:600])
    return {name: f"{len(dests)} cited file(s) not shipped ({shown(c, RD.some(dests))})"
            for name, dests in left.items() if dests}


def _earlier(c: Coordinator, d: Doc) -> str:
    """What is said of the copy of document `d` an earlier close-out promoted, '' when the host holds none."""
    return "; the copy on the host is an earlier close-out's" if (c.eng_dir / d.name).is_file() else ""


def _keep_back(c: Coordinator, d: Doc, word: str, why: str, said: str) -> None:
    """Say in the log and in the operator's journal that document `d` is not promoted. A copy an earlier close-out
    promoted is the operator's and stays, and both say so."""
    earlier = _earlier(c, d)
    c.log(f"  {d.name} {word}, not promoted: {why}")
    if earlier:
        c.log(f"  {d.name}: the copy on the host is an earlier close-out's and does not follow the ledger")
    c.journal("operator", f"{d.name} is not promoted: {said}{earlier}"[:600])


def _refuse(c: Coordinator, d: Doc, hits: Sequence[RD.Hit]) -> None:
    """Keep document `d` back: it holds the internal names `hits` or, without any, it is a view the render refused in
    its round, which no review judged since."""
    why = _named(c, hits) or "refused in its round, so no review judged it"
    _keep_back(c, d, REFUSED, why,
               f"a client's document holds no internal name, and it would hold {why}" if hits else why)


def _promotable(c: Coordinator, d: Doc, view: RD.Rendered | None, banner: str,
                body: str | None) -> tuple[str, tuple[RD.Hit, ...]] | None:
    """The whole text document `d` is promoted with, `banner` first, and the internal names that refuse it. None when
    there is neither a `body` nor a render."""
    if view is not None and view.refused:
        return "", view.refused
    if body is None and view is not None:
        body = view.text
    if body is None:
        return None
    text = banner + body
    return text, held(d.audience, text, c.store.state["engagement"]["slug"])


def _promote_one(c: Coordinator, d: Doc, doc: _Document, view: RD.Rendered | None, moved: str,
                 body: str | None) -> bool:
    """Whether document `d` was promoted; the standing of one kept back says why. `moved`: how the ledger's numbering
    differs from the one its round was given."""
    if d.view is not None and view is None:
        doc.standing = Standing(Kind.NO_RENDER)
        return False
    if (promotable := _promotable(c, d, view, _banner(c, d, doc), body)) is None:
        doc.standing = Standing(Kind.NOT_PROMOTED, NOT_GIVEN + _earlier(c, d))
        _keep_back(c, d, "unread", NOT_GIVEN, f"{NOT_GIVEN}: the next close-out writes the document again")
        return False
    text, hits = promotable
    if hits or doc.standing.kind is Kind.HOLDS_NAME:
        _refuse(c, d, hits)
        if hits:
            doc.standing = Standing(Kind.HOLDS_NAME, _named(c, hits), hits)
        return False
    if moved and d.written_for_client:
        _keep_back(c, d, Kind.RENUMBERED.value, moved,
                   f"the ledger numbers its findings otherwise than the round it was written in ({moved}), and the "
                   "ledger document promoted is the key of the numbering as it is now: the next close-out writes the "
                   "document again")
        doc.standing = Standing(Kind.RENUMBERED, moved)
        return False
    if c.reviews.promote(d.pod_path, d.name, what="deliverable", content=text, audience=d.audience):
        return True
    c.log(f"  {d.name} not promoted")
    doc.standing = Standing(Kind.NOT_PROMOTED, f"its text holds a secret{_earlier(c, d)}")
    return False


def _stale(doc: _Document, view: RD.Rendered | None) -> str | None:
    """The accepted text `doc` ships in place of its last round's or its render's, None for none: a view numbered
    otherwise now has none, since it would name what the documents promoted beside it number otherwise."""
    if (read := doc.read) is None:
        return None
    if view is None:
        return read.text if doc.unwritten else None
    return read.text if not view.refused and view.ids == read.ids and view.text != read.text else None


def _marked(doc: _Document, view: RD.Rendered | None) -> str | None:
    """The accepted text `doc` ships instead (`_stale`). The standing of a view whose render moved since its review says
    so, while the ledger keeps the accept."""
    kept = _stale(doc, view)
    if view is not None and kept is not None:
        doc.standing = Standing(Kind.SHIPS_EARLIER, CHANGED)
    elif view is not None and doc.read is not None and not view.refused and view.text != doc.read.text:
        doc.standing, doc.unreviewed = Standing(Kind.UNREVIEWED, CHANGED), Unjudged.MOVED
    return kept


def _promote(c: Coordinator, sh: _Shared, numbers: Mapping[str, str] | None, ratings: Mapping[str, str]) -> None:
    """Every document of the set that has a text promoted at its name. `numbers` and `ratings`: those the rounds were
    given, which a written document is held to; a view is held to the ratings of its render."""
    promoted: list[Doc] = []
    at_render = _ratings(c)
    rendered = _render(c, sh, sh.dset.docs)
    _stage(c, sh.dset.docs, rendered)
    key = _key(sh.dset)
    moved = _moved(numbers or {}, rendered[key.name].ids) if key is not None and key.name in rendered else ""
    for d in sh.dset.docs:
        doc, view = sh.docs[d.name], rendered.get(d.name)
        text = _marked(doc, view)
        if doc.unwritten and text is None:
            continue
        if _promote_one(c, d, doc, view, moved, doc.text if text is None else text):
            promoted.append(d)
    for name, said in _ship_evidence(c, promoted).items():
        sh.docs[name].beside.append(said)
    for name, moved in _overtake(c, {d.name: ratings if d.view is None else at_render for d in promoted}).items():
        sh.docs[name].beside.append(f"NOT CURRENT ({moved})")
    marked, stale = ([d.name for d in promoted if sh.docs[d.name].standing.kind is kind]
                     for kind in (Kind.UNREVIEWED, Kind.SHIPS_EARLIER))
    c.log(f"  promoted: {', '.join(d.name for d in promoted) or 'nothing'}"
          + (f" (UNREVIEWED: {', '.join(marked)})" if marked else "")
          + (f" (as accepted earlier, stale: {', '.join(stale)})" if stale else ""))


def _unsearched_said(c: Coordinator) -> None:
    """Journal the credentials no promoted text was searched for. The possible reasons are given for all of them
    together, since the one that holds for a credential would tell of its value."""
    if c.reviews.unsearched:
        c.journal("operator", f"not searched for in what is promoted: {shown(c, '; '.join(c.reviews.unsearched))}. The value of "
                              "each, or a line of it, is shorter than six characters, an ordinary word or the account's own "
                              "name, or no file gives it: read the documents for it before you hand them on")


def _refusals(c: Coordinator, docs: Mapping[str, _Document]) -> str:
    """What the debrief says under its headline of the internal names promotion refused a document for, as a gated
    ledger would take them; '' when none was refused."""
    lines = [f"- {name}: {shown(c, line)}" for name, doc in docs.items() for line in RD.listed(doc.standing.hits)]
    if not lines:
        return ""
    head = ("Refused for the client (each holds an internal name; the internal ledger document gives every entry's "
            "ledger record):")
    return "\n".join(["", "", head, *lines])


def _consolidations_owed(c: Coordinator) -> str:
    """What the debrief says of the repositories whose consolidation stage is left to the next run; '' for none."""
    owed = ST.consolidations_owed(c)
    return f"\n\nConsolidation stage still owed (the next run starts it): {', '.join(owed)}" if owed else ""


def _words(doc: _Document) -> str:
    """What the debrief says of `doc`."""
    kind, why = doc.standing.kind.value, doc.standing.why
    return "; ".join([f"{kind} ({why})" if why else kind, *doc.beside])


def _outcome_line(docs: Mapping[str, _Document]) -> str:
    """The debrief's line: one outcome when every document has it, else each document's."""
    outcome = {name: _words(doc) for name, doc in docs.items()}
    if len(set(outcome.values())) == 1:
        return f"Deliverable review: {next(iter(outcome.values()))}"
    return "Deliverable review: " + "; ".join(f"{name} {o}" for name, o in outcome.items())


async def _await_target_gates(c: Coordinator) -> tuple[list[str], bool]:
    """Wait for the targets' author-family gates, so that the documents are written from reviewed findings: the targets
    still waiting, and whether a decision was waited for. An unattended run does not wait."""
    waited = False
    while pending := c.reviews.pending_gates():
        if not c.wait_for_operator:
            return pending, waited
        if stopping(c):
            break
        if not waited:
            waited = True
            c.log(f"close-out: waiting for the author-family gate of {', '.join(pending)} — their review decides "
                  "before the reporter runs")
        await asyncio.sleep(c.poll)
        await c.reviews.dispatch()
    return [], waited


def write_debrief(c: Coordinator, headline: str, end: End) -> None:
    """Write `debrief.md` from the ledger as it stands, under `headline`. `end` is given because this run's `run.end` is
    recorded after the file."""
    ratings = _ratings(c)
    sess = c.store.runs.sessions()
    usage = c.store.runs.usage_summary()
    lines = [f"# Debrief — {c.eng.slug} ({c.eng.work}/{c.eng.owner}/{c.eng.mode})", f"Generated {utc_stamp()}", "",
             headline, "",
             "## Ledger", "```", viewed(c.store, "debrief", end={"status": end, "why": end.why}), "```", "",
             "## Sessions", "| worker | role | binding | status | limiter | scope |", "|---|---|---|---|---|---|"]
    lines += [f"| {s['worker_id']} | {s['role']} | {s['binding']} | {s['status']} | {s.get('limiter') or '-'} "
              f"| {s.get('scope_item') or '-'} |" for s in sess]
    lines += ["", "## Usage", "| binding | role | calls | input | cache read | cache write | output | thought | cost USD |",
              "|---|---|---|---|---|---|---|---|---|"]
    lines += [f"| {u['binding']} | {u['role']} | {u['calls']} | {u['fresh_input_tokens']} | {u['cache_read_tokens']} | {u['cache_write_tokens']} | {u['output_tokens']} | {u['thought_tokens']} | {u['cost_usd'] if u['cost_usd'] is not None else '-'} |" for u in usage]
    acted = [str(n) for n in note_lines(c.store) if n.category == "operator" or n.kind in GT.EVENTS]
    steers = [f"[{s.get('ts', '')}] steer {s.get('scope_item') or '*'}: {s.get('text', '')}" for s in c.store.state.get("steers", [])]
    lines += ["", "## Operator interventions and gates", *([f"- {n}" for n in acted + steers] or ["- none recorded"])]
    run = INV.recorded(c.store)
    readings = INV.read(run)
    lines += ["", "## Run invariants breached or with candidates", "```",
              INV.render(readings, breached_only=True, shown=INV.SHOWN), "```",
              "", "## Run account", "```", ACC.render(ACC.account(run, readings)), "```"]
    (c.eng_dir / DEBRIEF_FILE).write_text("\n".join(lines) + "\n")
    c.log(f"close-out: debrief written to {c.eng_dir / DEBRIEF_FILE}")
    _overtake(c, {DEBRIEF_FILE: ratings})


def debrief_parked(c: Coordinator) -> None:
    """A run that pauses at a standstill with only held targets left has nothing more to work: its debrief is written
    on that pause."""
    st = c.store.state
    held = [r["scope_item"] for r in st["coverage"] if LC.row_held(st, r)]
    write_debrief(c, f"Close-out did not run: the run paused with only operator-held targets left ({', '.join(held)}).",
                  End("paused", "standstill"))


def journal_gateway(c: Coordinator, since: int) -> None:
    """The journal's one line on what the pod's gateway listed since the run's start `since`. The record itself stays in
    the gateway's files."""
    if not has_gateway(c.eng.pod.gateway):
        return
    listed, refused = GR.counted(c.eng_dir, since)
    c.journal("run", f"the gateway listed {listed} contacts it would refuse ({refused} refused): "
                     f"`magi gateway report --since {utc_stamp(since)}`")


def stop_before_closeout(c: Coordinator, why: str, end: RunEndWhy) -> End:
    """The run stops before close-out starts (the next run closes out): one `run` journal entry names `why`, and the
    run ends for `end`."""
    c.journal("run", f"stopped before close-out: {why}")
    return End("stopped", end)


async def closeout(c: Coordinator) -> End | None:
    """The close-out flow: the run's end, or None to hand the run back to the tick when a review decided at its gate
    left work. After an operator's stop no further worker starts, and what exists is promoted."""
    c.log("close-out: starting")
    await c.reap_pod("close-out")                                 # nothing a handler left running outlives the stages
    await CK.follow(c, over=True)                                  # the documents say which cracks did not finish
    gated = c.reviews.gated()                                      # pending or decided: this pass's sweep takes it
    c.reviews.hold_proofs()                                        # a proof whose file changed owes its draft a review
    await c.reviews.dispatch()                                     # sweep anything still owed
    waiting, waited = await _await_target_gates(c)
    if waiting:
        why = (f"the review of {', '.join(waiting)} waits for its author-family gate — decide it (magi approve|deny); "
               "the next run closes out")
        c.log(f"close-out: not started — {why}")
        return stop_before_closeout(c, why, "review held")
    if (hold := c.roe_hold()) is not None:
        c.log(f"close-out: not started — RoE hold: {hold.why}")
        return stop_before_closeout(c, f"the rules-of-engagement window is closed ({hold.why}); the next run closes out",
                                    "roe window")
    # after the operator's finish the run does not go on: the drafts and the evidence are taken as they stand
    finishing = GL.phase(c.store.state) == GL.FINISHING
    if ((gated or waited) and not c.operator_stopped() and not finishing
            and (ST.reviews_settling(c) or ST.owing(c))):
        c.log("close-out: not started — the review decided at its gate left work of its row: the run goes on")
        return None
    c.reviews.promote_accepted()                                   # what a verdict's secret audit left in the pod
    ratings = _ratings(c)                                          # before anything the rounds are given is read
    dset = deliverable_set(c.work, c.eng.deliverable, c.store.state)
    numbers = _numbers(c, dset)
    digest = _numbering(dset, numbers) + _ledger_digest(c)
    sh = await _deliver(c, dset, digest)
    _promote(c, sh, numbers, ratings)
    _unsearched_said(c)
    end = _close_end(c, sh.docs, finishing)
    write_debrief(c, _outcome_line(sh.docs) + _refusals(c, sh.docs) + _consolidations_owed(c), end)
    return end


def _close_end(c: Coordinator, docs: Mapping[str, _Document], finishing: bool) -> End:
    """How a close-out that ran its documents ends the run, said in the log: `done` only when it leaves the next one
    nothing to do."""
    whys = {doc.unreviewed for doc in docs.values()} - {None}
    kinds = {name: doc.standing.kind for name, doc in docs.items()}
    if Unjudged.CANCELLED in whys:
        c.log("close-out: the operator cancelled the deliverable review — the next run closes out again")
        return End("stopped", "review held")
    if Unjudged.OWED in whys:
        c.log("close-out: the deliverable review waits for the operator's author-family gate — the next run closes out again")
        return End("stopped", "review held")
    if Unjudged.WINDOW in whys:
        c.log("close-out: the deliverable review was held by the rules of engagement — the next run closes out again")
        return End("stopped", "roe window")
    if c.operator_stopped() and (whys or Kind.SHIPS_EARLIER in kinds.values()
                                 or any(doc.stopped for doc in docs.values())):
        c.log("close-out: cut short by the run's stop — the next run closes out again")
        return End("stopped", "stop")
    if lost := [name for name, kind in kinds.items() if kind is Kind.NOT_PROMOTED]:
        c.log(f"close-out: {', '.join(lost)} not promoted — the next run closes out again")
        return End("stopped", "work left")
    if Kind.RENUMBERED in kinds.values():
        c.log("close-out: the ledger numbers the findings of a written document otherwise than its round did — the "
              "next run closes out again")
        return End("stopped", "work left")
    return End("done", "finish" if finishing else "goals met")
