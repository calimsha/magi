"""The reviews a row owes: which one is next, who may judge it, what a verdict records and which text is promoted.
docs/architecture/reviews.md tells the kinds of review, the families and the operator's part.

The pass starts a row's review as a work of its own, which writes nothing to the ledger, and records what the
reviewers said once that work has ended. What a row owes is read from the ledger, so a restart loses no review.

A verdict counts for the version of the draft its session was assigned, which it read from a copy under `reviews/`
in the pod. An accept is also bound to the proof that session was shown. An accepted draft is promoted from the
copy, never from the draft's own file, which may hold a later text.

A pod that cannot be read (`POD_FAILURES`) is never taken for one that lacks the file: a file is absent only once
the pod confirmed it (`_in_pod`)."""
from __future__ import annotations

import contextlib
import hashlib
import posixpath
from collections.abc import Callable, Collection, Iterable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from functools import cache, partial
from typing import TYPE_CHECKING, Any, Literal

from magi.config import defaults as D
from magi.engagement import render as RD
from magi.engagement.deliverables import (
    EVIDENCE_MAX_BYTES,
    LINES_MAX,
    Values,
    audited,
    credential_values,
    leak,
)
from magi.engagement.profile import Audience
from magi.exec.service import POD_FAILURES, ExecError, ExecRefused, PathAbsent, files_given
from magi.mcp import codecheck as CC
from magi.mcp import proofcheck as PC
from magi.runtime.prompt import CONFIRMATION, DRAFTS, VERDICT
from magi.runtime.provider_errors import model_matches
from magi.state import facets as FC
from magi.state import gates as GT
from magi.state import holds as HD
from magi.state import lifecycle as LC
from magi.state import models as M
from magi.state import standing as SDG
from magi.state import tracks as TR
from magi.state.findings import (
    accepted,
    claim_reviewed,
    confirmation_word,
    findings,
    held_counts,
    holding,
    linked,
    observed,
    own_severity,
    proof_grade,
    ranked_findings,
    rated_by,
    review_pending,
    unconfirmed,
)
from magi.state.fold import findings as FD
from magi.state.fold.coverage import row_key
from magi.state.fold.findings import (
    REVIEW_HEAD,
    REVIEW_NOTE_MAX,
    by_draft,
    draft_record,
    draft_row,
    finding_key,
    is_draft,
    is_entry,
    proof_binding,
    proof_pointer,
    review_block,
    root_cause,
)
from magi.state.fold.handlers import SESSIONS
from magi.state.rows import find, pod_key, pod_path
from magi.state.text import on_lines
from magi.state.tracks import coverage_row
from magi.state.views import viewed

from . import admission as AD
from . import gate_kinds as GK
from . import owed as OW
from . import policy as P
from . import stages as ST
from .memory import TargetMemory, rows_with
from .reconcile import REVIEW, Work
from .review_dispatch import (
    FAMILY_DENIED,
    Assignment,
    Outcome,
    Result,
    Subject,
    asked,
    closed,
    family_ask,
    no_reviewer,
    shown,
    walk,
)

if TYPE_CHECKING:
    from magi.state import EventStore

CLAIM_CHECK = (" A claim check is your comparison of a checked proof with what the draft says it shows (its `observed` "
               "sentence and `shows` grade): read the outputs its proof line names, the control's among them, and pass "
               "`claim` to `verdict`. A control has to be the same request without the flaw, or the same read before the "
               "change; one that asks another thing shows no effect. `supported`: the outputs show the claim. "
               "`overstated`: they show less, so also pass `shown`, the lower grade, and `observed`, the corrected "
               "sentence. An accept of a draft with a checked proof needs the claim; one with none is no claim check.")
CONFIRM_EACH = ("\nEach of these findings is confirmed on its own: give every draft its own verdict, on its own "
                "evidence. Your verdict on one decides nothing for another, and a draft you leave without a verdict is "
                "not confirmed.")
REVIEWS_MAX = 4         # the rows' reviews in flight at once, beside the handlers; a row's own run one after another
CONFIRM_GROUP = 5       # the findings one confirmer session is assigned at most: what fits its wall cap
# what `Reviews.promote` promotes: a finding's draft (to findings/), or at its own name a document of the deliverable
# set or an evidence file a promoted document cites
Promoted = Literal["draft", "deliverable", "evidence"]


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def _blocked(what: Promoted, name: str, hit: str) -> str:
    """The operator's journal line of a promotion the secret audit blocked for `hit`: what stays in the pod, and what
    would let it through."""
    if what == "evidence":
        return (f"{name} is not shipped ({hit}): the evidence file stays in the pod, and the documents that cite it are "
                "promoted without it")
    kept = "the deliverable" if what == "deliverable" else "the draft of an accepted finding"
    return (f"{name} is not promoted ({hit}): {kept} stays in the pod. A version that cites an evidence file "
            "instead of carrying the value can be promoted; where the value is an ordinary word the text needs, take the file from the pod by hand")


def _reviewed(f: dict) -> str:
    """Who reviewed and who confirmed accepted finding `f`, as the reviewer's brief words it; '' for neither."""
    words = [w for w in (f"reviewed by {f['reviewer']}" if f.get("reviewer") else "", confirmation_word(f)) if w]
    return f" ({', '.join(words)})" if words else ""


def _held(f: dict) -> str:
    """How many instances and entry points of accepted finding `f` a review holds, as its line in the reviewer's brief
    counts them."""
    instances, entries = held_counts(f)
    return f"{instances} instance(s)" + (f", {entries} entry point(s)" if entries else "")


def reviewer_key(si: str) -> str:
    """The worker key of the reviewer sessions of row `si`'s review: what the operator's cancel names."""
    return f"reviewer:{si}"


REVIEWS_DIR = "reviews"      # the workspace directory of the review copies, one directory per version


def copy_key(key: str, sha: str) -> str:
    """The pod key of the review copy of draft `key` at the version `sha`: `reviews/<sha's first 16>/<file>`."""
    return f"{REVIEWS_DIR}/{sha[:16]}/{posixpath.basename(key)}"


def reviewed_key(key: str, sha: str) -> str:
    """The pod key at which close-out's sessions read draft `key` at the version `sha` its review accepted, with that
    review after it: `reviews/<sha's first 16>/reviewed-<file>`."""
    return f"{REVIEWS_DIR}/{sha[:16]}/reviewed-{posixpath.basename(key)}"


def recorded_by(store: EventStore, ev: Mapping) -> str | None:
    """The binding of the worker session that recorded ledger event `ev`; None when no worker recorded it."""
    actor = str(ev.get("actor") or "")
    row = store.runs.session_for_worker(actor.removeprefix("worker:")) if actor.startswith("worker:") else None
    return (row or {}).get("binding")


def _event_at(store: EventStore, seq: int | None) -> dict | None:
    """The event at ledger position `seq`, None for none (`Log.recorded_at`)."""
    return None if seq is None else next(iter(store.log.recorded_at([seq])), None)


@dataclass(frozen=True)
class Given:
    """A draft version as a review session was assigned it. `authors` are the bindings that wrote it, a confirmation's
    also those that rated it; `proof` and `judged` (a position) are the proof and the last verdict its brief showed."""
    sha: str
    authors: tuple[str, ...]
    proof: str
    judged: int | None


@dataclass(frozen=True)
class Assigned:
    """One review of a row as the pass started it: what its walk needs, and what the verdicts are read against."""
    subject: Subject
    assignment: Assignment
    exclude: frozenset[str]                # the author families no reviewer of it is of; none once `approved`
    given: Mapping[str, Given]             # draft pod key → the version assigned
    returned: int = 0                      # the hand-back whose carried verdict it judges, 0 for none
    covered: Mapping[str, str] = field(default_factory=dict)   # draft key → each version that owed its review then
    confirms: tuple[dict, ...] = ()        # the accepted findings it confirms; none: it is of the row's drafts
    approved: dict | None = None           # the author-family gate whose approval it started by
    said: list[dict[str, Any] | M.Journal] = field(default_factory=list)       # its walk's journal entries and hops


@dataclass(frozen=True)
class Carried:
    """A row's carried coverage verdict, read at one head. `returned` is the position of its last hand-back that
    carried one (0 for none), `owed` the verdict while it owes its review."""
    verdict: str | None = None
    returned: int = 0
    owed: str | None = None


def _copies(given: Mapping[str, Given]) -> dict[str, str]:
    """The pod path of the copy each draft of `given` is read from, by the draft's pod key."""
    return {k: pod_path(copy_key(k, g.sha)) for k, g in given.items()}


def _accept_block(f: dict) -> str:
    """The review block of the accept the record `f` (a finding, an instance) holds: its rating and its note."""
    return review_block({"verdict": "accept", "severity": f.get("severity"), "reasoning": f.get("note") or ""})


class CopySwapped(RuntimeError):
    """A verdict was not recorded because the review copy no longer held the version its session was assigned."""


_UNTRIED = datetime.min.replace(tzinfo=UTC)      # before any time a review may start again at


def _owed(si: str) -> dict[str, Any]:
    """The record that owes the review of `si`."""
    return {"kind": "coverage.set", "scope_item": si, "review": "owed"}


def _said(si: str, why: str, ran: bool) -> str:
    """The journal's words for a review of `si` that failed: its record did (`ran`), or it could not run."""
    return f"review of {si}: the review's record failed: {why}" if ran else f"review of {si} could not run: {why}"


class Reviews:
    """Starts the reviews the rows owe, records what their reviewers said and promotes what was accepted."""

    MAX_DISPATCH_ERRORS = 2          # failures in a row of a target's review before what it is of is settled without one
    # seconds before the tick tries a failed review again while its row owes its verdict review, after the first and
    # the second failure in a row; the next failure holds it for the operator
    BACKOFF = (15.0, 30.0)
    ACCEPTED_LINES = 60              # accepted findings the reviewer's brief lists; the rest are counted
    ACCEPTED_TITLE = 80              # characters of a listed finding's title

    def __init__(self, coord):
        self.c = coord
        self._errors: dict[str, int] = {}    # target → the failures of its review in a row
        self._retry: dict[str, datetime] = {}    # target → when the tick may start again a review that came to nothing
        self._told: set[str] = set()         # targets whose failures in a row have their `session` journal line
        self.held: set[str] = set()          # targets whose review this run starts no more, their verdict unjudged
        self.unversioned: set[str] = set()   # pending findings with no version of their draft, looked for this run
        self.unshipped: set[str] = set()     # accepted findings left unpromoted, journaled this run
        self.surfaced: set[tuple[str, str]] = set()        # (pod path, sha256) of a file whose promotion block was told
        self.unsearched: dict[str, None] = {}               # the credentials, by reference, an audited text was not searched for
        self.unconfirmable: set[str] = set()   # finding ids this run's confirmation settled without one: not tried again
        self.unbound: set[str] = set()         # evidence files nothing of the engagement left, journaled this run

    def _owing(self) -> tuple[list[str], list[str]]:
        """The targets whose review is owed, in coverage order: those this run starts, and those it starts no more,
        held or cancelled."""
        owed = [r["scope_item"] for r in self.c.store.state["coverage"] if LC.review_owed(r)]
        parked = {*self.held, *self.cancelled()} if owed else set[str]()
        return [si for si in owed if si not in parked], [si for si in owed if si in parked]

    def owed(self) -> list[str]:
        """The targets whose owed review this run starts, in coverage order."""
        return self._owing()[0]

    def cancelled(self) -> set[str]:
        """The targets whose reviewer the operator cancelled since the run began: this run starts their review no
        more."""
        log = self.c.store.log
        return {e["worker"].removeprefix(reviewer_key("")) for e in log.tail(log.last_position(("run.end",)),
                                                                             ("handler.end",)) if e.get("worker")}

    def held_owed(self) -> list[str]:
        """The targets whose owed review this run starts no more."""
        return sorted(self._owing()[1])

    def held_why(self) -> str | None:
        """Why the run stops before close-out: the owed reviews it starts no more, cancelled or held. None for none."""
        owed = self.held_owed()
        said = [f"review of {', '.join(sis)} {how} and still owed"
                for how, sis in (("cancelled by the operator", [si for si in owed if si not in self.held]),
                                 ("held for the operator", [si for si in owed if si in self.held])) if sis]
        return f"{'; '.join(said)} — the next run reviews it" if said else None

    def pending_gates(self) -> list[str]:
        """The targets whose review waits for the operator's decision on its author-family gate. A document's gate is
        not among them: close-out waits for that itself."""
        return sorted({g["handler"] for g in GK.target_family_gates(self.c.store.state, "pending")})

    def gated(self) -> bool:
        """Whether a target's review has its author-family gate open. A decided gate stays open until that review's
        next start takes it."""
        return bool(GK.target_family_gates(self.c.store.state))

    def recall_unreviewed(self) -> None:
        """Owe again the review of each finding left `pending` on a finished row. A draft this run settled UNREVIEWED
        waits for the next run, and one the ledger holds no version of is looked for in the pod once a run."""
        c = self.c
        st = c.store.state
        for f in findings(st):
            si, draft = f.get("scope_item"), f.get("draft")
            if not review_pending(f) or not draft or f["id"] in self.unversioned:
                continue
            row, version = (coverage_row(st, si) if si else None), draft_row(st, finding_key(f))
            if (not si or row is None or not LC.done(row) or row.get("review") == "in_review"
                    or self._works(si) or self._busy(si)
                    or (version is not None and (version.get("owed") or version.get("verdict") in ("accept", "reject")))):
                continue
            if version is not None:
                if not self._settled(version):
                    owed = [] if LC.review_owed(row) else [{"kind": "coverage.set", "scope_item": si, "review": "owed"}]
                    c.decide([self._versioned(si, version["draft"], version["sha"], owed=True), *owed], c.store.head())
                continue
            self.unversioned.add(f["id"])
            path = pod_path(finding_key(f))
            try:
                held = self._in_pod(path)
            except POD_FAILURES as e:
                held = True                  # unknown, so owed: its review's dispatch journals the pod's error
                c.log(f"  review for {si}: whether the pod holds {f['id']}'s draft {draft} could not be read "
                      f"({type(e).__name__}: {e}) — its review is owed")
            if not held:
                c.log(f"  review for {si}: {f['id']} is still pending but its draft {draft} is gone from the pod — "
                      "it stays pending")
                continue
            with c.memory.changing(si) as mem:
                if path not in mem.kept.drafts:
                    mem.kept.drafts.append(path)
                mem.review.written_by(self._author(f["id"]))
            self.owe_review(si)

    def _run_start(self) -> int:
        """The position this run started after: the newest `run.end`. The next run records the one of a killed run."""
        return self.c.store.log.last_position(("run.end",))

    def _settled(self, version: Mapping) -> bool:
        """Whether this run settled the draft's `version` without a verdict: a `draft.version` recorded in this run says
        that it owes no review."""
        store = self.c.store
        with store.pinned():
            seqs = store.projected(FD.DRAFTS).versions(version["draft"], version["sha"])
            since = self._run_start()
            return any(e.get("owed") is False for e in store.log.events_at(s for s in seqs if s > since))

    def recall_unconfirmed(self) -> None:
        """Owe the review of each finished row that holds a finding to confirm and has no review or session under
        way."""
        c = self.c
        st = c.store.state
        for f in findings(st):
            si = f.get("scope_item")
            if not si or not self._confirmable(f) or self._works(si) or self._busy(si):
                continue
            row = coverage_row(st, si)
            if row is not None and LC.done(row) and not LC.review_outstanding(row):
                self.owe_review(si)

    def owe_review(self, si: str) -> None:
        """Owe the review of row `si`, unless it is owed already. The row itself stays as it is, covered included."""
        if not LC.review_owed(coverage_row(self.c.store.state, si) or {}):
            self.c.apply(_owed(si))

    def _settle(self, si: str, gate: dict | None = None, **fields) -> None:
        """One review of `si` is over: the row owes its next one if anything is left (`_left`), else its review is done.
        The `gate` whose approval started the review closes in the same write."""
        self._record(lambda: [*self._closes(gate), _owed(si) if self._left(si) else self._done(si, **fields)])

    def _closes(self, gate: dict | None) -> list[dict]:
        """The record that closes author-family `gate`; none without a gate or once it is closed."""
        return [closed(gate)] if gate and GT.of(self.c.store.state, gate["handler"], step=gate["next_step"]) else []

    def _done(self, si: str, **fields) -> dict:
        """The record that settles the review of `si`."""
        return {"kind": "coverage.set", "scope_item": si, "review": "done", **self._found(si), **fields}

    def _record(self, make: Callable[[], list[dict]]) -> None:
        """Record the events `make` reads the ledger for as one decision at the head it read. They are made again when a
        record since touched one of their rows."""
        while True:
            with self.c.store.pinned() as at:
                evs = make()
            if (done := self.c.decide(evs, at)) is None or not done.returned:
                return

    def _found(self, si: str) -> dict[str, str]:
        """What the settling review changes of a row that closed before it: the verdict, `finding` or the carried one,
        is derived again from the findings. A close with a verdict of its own holds no `carried` and keeps it."""
        c = self.c
        with c.store.pinned():
            st = c.store.state
            close = c.store.log.scoped(si, ("coverage.close",))
        row = coverage_row(st, si) or {}
        if not LC.done(row) or row.get(LC.BY_OPERATOR) or close is None or not close.get("carried"):
            return {}
        verdict = "finding" if any(accepted(f) and linked(f, si) for f in findings(st)) else close["carried"]
        return {"verdict": verdict} if row.get("verdict") in ({"finding", close["carried"]} - {verdict}) else {}

    def _rows(self, si: str, *, owed: bool = False) -> list[dict]:
        """The ledger's row of each draft of `si`, in the order they were first recorded. With `owed`, only those whose
        latest version owes a review."""
        return [r for r in self.c.store.state.get("drafts") or []
                if r["scope_item"] == si and (r.get("owed") or not owed)]

    def sweep(self, si: str, *, fallback: bool = False, strict: bool = False) -> None:
        """Record `si`'s drafts as the pod holds them, each version with its review copy. No session of the row may be
        running. A pod error leaves the named drafts for a later sweep; with `strict` it is raised."""
        c = self.c
        mem = c.memory.m(si)
        try:
            named = self._named(si)
            keys = list(dict.fromkeys([*named, *self.find_drafts(si)]))
            wrote = cache(lambda: self._wrote(si))
            seen = {k: self._see(si, k, k in named, fallback, wrote) for k in keys}
        except Exception as e:
            if strict:
                raise
            c.telemetry.log_once(f"  review for {si}: its drafts could not be read ({type(e).__name__}: {e}) — copied "
                                 "once the pod answers")
            return
        st = c.store.state
        mem.review.copied(int(st.get("last_seq") or 0))
        versions = {k: e for k, e in seen.items() if e}
        owes = ((self._rows(si, owed=True) or any(e.get("owed") for e in versions.values()))
                and not LC.review_outstanding(coverage_row(st, si) or {}))
        owed = [{"kind": "coverage.set", "scope_item": si, "review": "owed"}] if owes else []
        # one decision: no restart finds the names gone from the row's memory and their drafts not recorded
        if not c.memory.write(si, [*versions.values(), *owed]):
            seen |= {k: None for k, e in versions.items() if c.apply(e) is None}
            if self._rows(si, owed=True):
                self.owe_review(si)
        if left := [k for k in named if seen[k] is None]:
            c.journal("session", f"review of {si}: {', '.join(map(pod_path, left))[:300]} named as its drafts, not in "
                                 "the pod or refused by the ledger — left out of its review", scope_item=si)

    def _versioned(self, si: str, key: str, sha: str, **more) -> dict:
        """The `draft.version` of draft `key` of `si` at content `sha`, with `more`. The draft is named as its record
        spells it, by its pod path when no record holds it."""
        spelt = (draft_record(self.c.store.state, key, self.c.store.instances) or {}).get("draft") or pod_path(key)
        return {"kind": "draft.version", "scope_item": si, "draft": spelt, "draft_sha": sha, **more}

    def _see(self, si: str, key: str, named: bool, fallback: bool, wrote) -> dict | None:
        """The `draft.version` that records draft `key` as the pod holds it, {} when the ledger needs none, None when
        the pod has no such draft. It owes a review when `named`, on a `fallback` sweep also when nothing judged it."""
        c = self.c
        content = self._read(pod_path(key))
        if content is None:
            return None
        sha = _sha(content)
        with c.store.pinned():
            row = draft_row(c.store.state, key)
            known = row if row is not None and row["sha"] == sha else None
            # a draft handed back unchanged with its note unanswered is left to its revise stage
            revising = (known or {}).get("verdict") == "revise" and self._revising(si, key)
            owe = not revising and (named or (fallback and (known is None or known.get("verdict") is None)))
            writers, served = wrote() if known is None or named else ([], [])
        more: dict = {}
        if known is None:
            c.exec().write_file(pod_path(copy_key(key, sha)), content)
            more |= {"writers": writers, "served": served}
        # a session answers for the draft it hands back, changed or not: it counts among the version's writers
        elif set(writers) - set(known["writers"]) or set(served) - set(known.get("served", ())):
            more |= {"writers": writers, "served": served}
        elif not owe or known.get("owed") or known.get("verdict") in ("accept", "reject"):
            return {}
        if owe:
            more["owed"] = True
        return self._versioned(si, key, sha, **more)

    def _revising(self, si: str, key: str) -> bool:
        """Whether draft `key` of `si` has a revise note pending; notes are kept by file name."""
        file = posixpath.basename(key)
        return any(n.file == file for n in self.c.memory.m(si).kept.revise_notes)

    def _named(self, si: str) -> list[str]:
        """The pod keys of `si`'s own drafts that a hand-back named and no sweep has recorded. Any other name leaves the
        row's memory with a journal entry and never enters its review."""
        c = self.c
        kept, st = c.memory.m(si).kept, c.store.state
        own = {d: k for d in kept.drafts if (k := FD.own_draft(st, si, d, c.store.instances)) is not None}
        if foreign := [d for d in kept.drafts if d not in own]:
            kept.drafts = list(own)
            c.journal("session", f"review of {si}: {', '.join(foreign)[:300]} named as its drafts, not drafts of {si} — "
                                 "left out of its review", scope_item=si)
        return list(dict.fromkeys(own.values()))

    def _wrote(self, si: str) -> tuple[list[str], list[str]]:
        """The bindings that wrote `si`'s drafts since its last sweep, and the other models that served them: its
        handler sessions, a picked host's scouts and the authors its memory keeps, else the row's last session."""
        c = self.c
        mem = c.memory.m(si)
        with c.store.pinned():
            # the sweep's position is not kept over a restart: the row's last version with `writers` stands in for it
            since = mem.review.swept or self._written(si)
            wrote = [(str(e["worker_id"]).removeprefix("worker:"), e.get("binding"))
                     for e in c.store.log.tail(since, ("handler.spawn",), scope_item=si)]
            if FC.picked(c.store.state, si) is not None:
                wrote += [(s["worker_id"], s["binding"]) for s in c.store.runs.sessions()
                          if s["role"] == "scout" and s["scope_item"] == si]
            served = c.store.runs.served_by([w for w, _ in wrote])
        writers = list(dict.fromkeys([*(b for _, b in wrote if b), *mem.kept.draft_authors]))
        if not writers and (last := c.memory.last_binding(si)):
            writers = [last]
        own = [m for b in writers if (m := c.cfg["bindings"].get(b, {}).get("model"))]
        return writers, [s for s in served if not any(model_matches(m, s) for m in own)]

    def _written(self, si: str) -> int:
        """The position of the last `draft.version` of `si` recorded with its `writers`, 0 when none was."""
        return next((e["seq"] for e in self.c.store.log.backward(("draft.version",), scope_item=si) if e.get("writers")), 0)

    def _writers(self, rows: Iterable[dict]) -> list[str]:
        """The bindings whose families a review of the versions `rows` hold excludes: their `writers`, and a binding of
        each model those sessions were served by beside their own (`served`)."""
        rows = list(rows)
        served = {m for r in rows for m in r.get("served", ())}
        return list(dict.fromkeys([*(b for r in rows for b in r["writers"]),
                                   *(name for name, b in self.c.cfg["bindings"].items()
                                     if any(model_matches(str(b.get("model") or ""), m) for m in served))]))

    def _joined(self, key: str, sha: str) -> list[str]:
        """The bindings whose families a review of draft `key` at version `sha` excludes as the ledger stands. A session
        that handed that content back since the assignment is among them, the writer of a later version is not."""
        store = self.c.store
        with store.pinned():
            versions = store.log.events_at(store.projected(FD.DRAFTS).versions(key, sha))
        return self._writers({"writers": e.get("writers") or [], "served": e.get("served") or []} for e in versions)

    def _read(self, path: str) -> str | None:
        """The text of pod file `path`, None when the pod confirms it holds no regular file there. A pod that cannot be
        read raises (`POD_FAILURES`)."""
        try:
            return str(self.c.exec().read_file(path, offset=1, limit=100000))
        except ExecError:
            if not self._in_pod(path):
                return None
            raise

    def _version(self, key: str, sha: str, *, restore: bool = True) -> str | None:
        """The content of draft `key` at version `sha`, read from its review copy; None when the copy does not hold it.
        With `restore` a lost or changed copy is written again from the draft, while the draft still is that version."""
        copy = pod_path(copy_key(key, sha))
        content = self._read(copy)
        if content is not None and _sha(content) == sha:
            return content
        content = self._read(pod_path(key)) if restore else None
        if content is None or _sha(content) != sha:
            return None
        self.c.exec().write_file(copy, content)
        return content

    def verdict_owed(self, si: str) -> str | None:
        """The carried coverage verdict that owes its review before row `si` closes with it, None when none does."""
        return self.carried(si).owed

    def carried(self, si: str) -> Carried:
        """Row `si`'s carried verdict, the hand-back behind it and whether it owes its review, read in one pin, so that
        a hand-back committed meanwhile is read whole or not at all."""
        c = self.c
        with c.store.borrowed() as (st, mp):
            verdict = (coverage_row(st, si) or {}).get("carried_verdict")
            returned = c.store.projected(SESSIONS).last_carrying(si)
            owes = verdict is not None and OW.verdict_owed(ST.read_of(c, st, mp), si, c.work.order)
        return Carried(verdict, returned, verdict if owes else None)

    def _author(self, fid: str) -> str | None:
        """The binding of the session that first recorded finding `fid`, None when no worker did."""
        store = self.c.store
        with store.pinned():
            return recorded_by(store, _event_at(store, store.projected(FD.DRAFTS).author(fid)) or {})

    def promote_accepted(self) -> None:
        """Promote each accepted draft its verdict left unpromoted, as the version its review accepted. One that is gone
        from the pod or unreadable stays unpromoted, journaled once a run: a rewrite ships only once reviewed."""
        c = self.c
        for f in self.standing():
            if f.get("promoted") or not f.get("draft"):
                continue
            key = finding_key(f)
            try:
                sha = self._accepted_version(f)
                content = self._version(key, sha) if sha else None
            except POD_FAILURES as e:
                if f["id"] not in self.unshipped:
                    self.unshipped.add(f["id"])
                    c.journal("operator", f"{f['id']} stays unpromoted: the pod could not be read for the version of "
                                          f"{pod_path(key)} its review accepted ({type(e).__name__}: {str(e)[:200]}) — "
                                          "it is tried again at the next close-out")
                continue
            if content is None:
                if f["id"] not in self.unshipped:
                    self.unshipped.add(f["id"])
                    c.journal("operator", f"{f['id']} stays unpromoted: the version of {pod_path(key)} its review "
                                          "accepted is no longer in the pod, and a rewrite ships only once reviewed")
                continue
            if self.promote(pod_path(key), content=content, review=_accept_block(f)):
                c.apply({"kind": "finding.promote", "id": f["id"]})

    def _works(self, si: str) -> bool:
        """Whether a session that may write drafts of `si` runs: its handler's, or a picked host's scout."""
        return si in self.c.running or si in self.c.effects.scouting

    def _busy(self, si: str) -> bool:
        """Whether no review of `si` starts now: one runs, or a session of the row does while no draft or finding of it
        owes a review. The end of that session records its drafts."""
        c = self.c
        return (si in c.reviewing
                or (self._works(si) and not self._rows(si, owed=True) and not self._confirmations(si)))

    def start(self) -> None:
        """The tick's entry: owe again what the ledger holds unreviewed, then start each owed review whose wait is over.
        The reviews run on beside the tick."""
        self._recall()
        now = self.c.now()
        self._start([si for si in self._queue() if self._retry.get(si, now) <= now])

    async def dispatch(self) -> None:
        """Close-out's entry: start the owed reviews until none is in flight. One that comes to nothing meanwhile is
        left for a later call, so nothing here waits for the tick's backoff."""
        self._recall()
        self._retry.clear()
        while True:
            self._start([si for si in self._queue() if si not in self._retry], HD.Asker.CLOSEOUT)
            if not self.c.reviewing:
                return
            await self.c.effects.drain(None)

    def _recall(self) -> None:
        """Owe each review the ledger shows missing, record the drafts a failed sweep left, and close the gates that
        have nothing left to decide."""
        c = self.c
        self.recall_unreviewed()
        self.recall_unconfirmed()
        st = c.store.state
        for si in sorted(rows_with(st, "drafts")):
            if not self._works(si):
                with c.memory.changing(si):
                    self.sweep(si)
                st = c.store.state                       # with the versions the sweep recorded
        for si in dict.fromkeys(r["scope_item"] for r in st.get("drafts") or [] if r.get("owed")):
            if not LC.review_outstanding(coverage_row(c.store.state, si) or {"review": "owed"}):
                self.owe_review(si)
        self._close_moot_gates()

    def _queue(self) -> list[str]:
        """The owed targets in the order their reviews start. One whose last review came to nothing goes behind the
        others, so a review that keeps coming back never keeps the bound from them."""
        return sorted(self.owed(), key=lambda si: self._retry.get(si, _UNTRIED))

    def _start(self, targets: list[str], asker: HD.Asker = HD.Asker.REVIEW) -> None:
        """Start the next review of each of `targets` as `asker`, up to `REVIEWS_MAX` in flight. A target starts none
        behind its pending author-family gate, and a refused admission leaves the reviews owed."""
        c = self.c
        for si in targets:
            if self._busy(si) or ((gate := self._gate(si)[0]) is not None and GT.is_pending(gate)):
                continue
            if (no := AD.refusal(c, AD.Start(asker, si))) is not None:
                c.telemetry.log_once(f"  reviews: none starts — {no}")
                return
            if len(c.reviewing) >= REVIEWS_MAX:
                return
            self._retry.pop(si, None)
            try:
                review = self._assign(si, asker)
            except Exception as e:  # noqa: BLE001 - whatever starting its review raises leaves the review owed
                self._failed(si, e)
                continue
            if review is None:
                self._went(si)
                continue
            c.effects.start(Work(REVIEW + si, partial(walk, c, review.subject, review.assignment, review.exclude,
                                                      review.said.append), settle=partial(self.ended, si, review)))

    def _gate(self, si: str) -> tuple[dict | None, list[dict]]:
        """The author-family gate that asks about a review of `si`'s drafts as they stand, and the others open on it."""
        return asked(self.c.store.state, si, si, self._families(si))

    def _failed(self, si: str, e: Exception, review: Assigned | None = None) -> None:
        """A review of `si` raised as it was started or settled, and stays owed. The last of MAX_DISPATCH_ERRORS in a
        row settles it without a verdict, but on a row that owes its verdict review nothing is settled (`_not_run`)."""
        c = self.c
        ran = isinstance(e, CopySwapped)
        why = str(e) if ran else f"{type(e).__name__}: {e}"
        if self._at_stake(si):
            self._not_run(si, why, ran=ran)
            return
        if (n := self._count(si)) < self.MAX_DISPATCH_ERRORS:
            c.log(f"  review dispatch for {si} failed: {why} — review stays owed")
            c.journal("session", f"{_said(si, why[:200], ran)} — it stays owed, retried next tick", scope_item=si)
            self._came_back(si)
            return
        c.log(f"  review dispatch for {si} failed {n} times in a row: {why} — left UNREVIEWED")
        why = f"review dispatch failed: {why[:200]}"
        # a review that failed before it was assigned settles every confirmation the row owes
        mine = None if review is None else {f["id"] for f in review.confirms}
        for f in [f for _, group in self._confirmations(si) for f in group if mine is None or f["id"] in mine]:
            self._unconfirmed(f, why)
        if mine:
            self._settle(si)
        else:
            self._unreviewed(si, why, None if review is None else review.covered)

    def _came_back(self, si: str) -> None:
        """The review of `si` came to nothing: owed again, and started after the owed ones not tried since."""
        self.owe_review(si)
        self._retry[si] = self.c.now()

    def _went(self, si: str) -> None:
        """A review of `si` was started or settled without failing: its failures in a row end."""
        self._errors.pop(si, None)
        self._told.discard(si)

    def _count(self, si: str) -> int:
        """One more failure in a row of `si`'s review: how many that makes."""
        n = self._errors[si] = self._errors.get(si, 0) + 1
        return n

    def _at_stake(self, si: str) -> bool:
        """Whether an error of `si`'s review may settle nothing: its row owes its verdict review, or the ledger could
        not be read for whether it does."""
        try:
            return self.verdict_owed(si) is not None
        except Exception:  # noqa: BLE001 - a ledger that does not answer has not said that no verdict review is owed
            return True

    def _not_run(self, si: str, why: str, *, ran: bool = False) -> None:
        """The review of `si` failed while its row owes its verdict review: it stays owed and starts again after a
        BACKOFF wait, and the failure after the last wait holds it. `ran`: its record failed, not its run."""
        c = self.c
        n = self._count(si)
        wait = self.BACKOFF[min(n, len(self.BACKOFF)) - 1]
        self._retry[si] = c.now() + timedelta(seconds=wait)
        c.log(f"  review dispatch for {si} failed ({n} in a row): {why} — its verdict review stays owed")
        said = shown(c, why)[:200]
        self.owe_review(si)
        if n > len(self.BACKOFF):
            last = f"the last time because the review's record failed: {said}" if ran else f"the last time for {said}"
            self._hold(si, f"it failed {n} times in a row, {last}")
        elif si not in self._told:
            c.journal("session", f"{_said(si, said, ran)} — it stays owed, started again in {wait:.0f}s", scope_item=si)
            self._told.add(si)

    def _hold(self, si: str, why: str) -> None:
        """Hold the review of `si` for the operator: this run starts it no more. It stays owed and the row open, so the
        carried verdict does not stand unreviewed."""
        c = self.c
        c.log(f"  review of {si} held for the operator: {why}")
        c.journal("run", f"review of {si} is held for you: {shown(c, why)[:300]}. Its row's carried verdict stays "
                         f"unreviewed and the row open; this run starts the review no more and the next run reviews "
                         f"it (/defer {si} sets the row aside, a steer has it worked again)", scope_item=si)
        self.held.add(si)            # only once the journal has the line

    def ended(self, si: str, review: Assigned, work: Work) -> None:
        """The `review` of `si` ended: record what its walk said of its failed sessions, then what it came to. A
        cancelled work leaves it owed, and an error of its walk or its settlement fails the review, not the run."""
        for ev in review.said:
            self.c.apply(ev)
        if work.task.cancelled():
            self._came_back(si)
            return
        try:
            self._take(si, review, work.task.result())
        except Exception as e:  # noqa: BLE001 - whatever its review raises leaves the review owed
            self._failed(si, e, review)
        else:
            self._went(si)

    def _take(self, si: str, review: Assigned, out: Outcome) -> None:
        """Record what the `review` of `si` came to: the verdicts that stand, then where the row's review stands. A copy
        that changed under a verdict fails the review once the rest is recorded."""
        c = self.c
        if out.lost is not None:
            c.unavailable(out.lost)
        if out.result.comes_back:
            self._came_back(si)
            return
        if out.result is Result.ASK:
            self._record(lambda: [_owed(si), family_ask(review.subject, review.exclude)])
            c.log(no_reviewer(review.subject, review.exclude) + "it stays owed, operator gate opened")
            return
        swapped: dict[str, str] = {}
        refused: list[str] = []
        if review.confirms:
            self._confirmed(si, review, out, swapped)
        else:
            refused = [why for v in out.verdicts
                       if (why := self.record_verdict(si, v, review, out.reviewer, swapped)) is not None]
        if out.result is Result.CANCELLED:           # the operator's call: not started again by this run (`cancelled`)
            self.owe_review(si)
            c.journal("session", f"review of {si} cancelled by the operator — it stays owed; the next run reviews it",
                      scope_item=si)
            return
        if not review.confirms and (refused or out.result is Result.UNREVIEWED):
            unjudged = self._unreviewed(si, "; ".join(refused) or out.why, review.covered, review.approved)
            if unjudged is not None:
                self._hold(si, f"it left the row's carried verdict unjudged ({unjudged})")
                return
        else:
            self._settle(si, review.approved)
        still = swapped.items()
        if not review.confirms:
            still &= {(r["draft"], r["sha"]) for r in self._rows(si, owed=True)}
        if still:
            copies = ", ".join(pod_path(copy_key(k, sha)) for k, sha in sorted(still))
            raise CopySwapped(f"the review copy of {copies} changed between its session's assignment and its verdict")

    def _confirmed(self, si: str, review: Assigned, out: Outcome, swapped: dict[str, str]) -> None:
        """Record the confirmer's last verdict on each finding of `review`. One it cannot confirm stays single-reviewed;
        one left without a verdict by a session that judged others still owes its confirmation."""
        given = {pod_key(str(v.get("file") or "")): v for v in out.verdicts}
        for f in review.confirms:
            if not unconfirmed(find(self.c.store.state["findings"], "id", f["id"]) or {}):
                continue                         # the operator rated it or sent it back meanwhile
            why: str | None = out.why
            if out.result is not Result.UNREVIEWED:
                if (v := given.get(finding_key(f))) is None:
                    continue
                why = self.record_verdict(si, v, review, out.reviewer, swapped)
            if why is not None:
                self._unconfirmed(f, why)

    def _unconfirmed(self, f: dict, why: str) -> None:
        """Finding `f` stays single-reviewed, its confirmation not tried again by this run: one `session` journal line
        says `why`."""
        self.unconfirmable.add(f["id"])
        self.c.journal("session", f"{f['id']} stays single-reviewed, an unconfirmed {own_severity(f)}: {why[:200]}",
                       scope_item=f.get("scope_item"))

    def _close_moot_gates(self) -> None:
        """An author-family gate on a target that owes no review anymore (reopened, settled) has nothing to decide."""
        st = self.c.store.state
        owing = {r["scope_item"] for r in st["coverage"] if LC.review_outstanding(r)}
        for g in GK.target_family_gates(st):
            if g["handler"] not in owing:
                self.c.apply(closed(g))

    def _flag_unbound(self) -> None:
        """Journal, once a run, each evidence file that no command and no `write_file` of this engagement left. It
        proves nothing, and where it came from is the operator's to settle while the run is live."""
        c = self.c
        for path in c.exec().evidence_files():
            if path not in self.unbound and not c.store.runs.writes_of(path):
                self.unbound.add(path)
                name = f"evidence/{path.split('/evidence/', 1)[-1]}"
                c.journal("run", f"evidence file {name} was left by nothing this engagement ran: it proves no "
                                 "finding, and its origin is yours to settle")

    def _assign(self, si: str, asker: HD.Asker) -> Assigned | None:
        """The next review of `si`, its row recorded `in_review`; None when none starts. The gate, the review and that
        record are one decision, read again when a record since touched the row."""
        c = self.c
        self._flag_unbound()
        if not self._works(si):
            with c.memory.changing(si):
                self.sweep(si, fallback=not self._rows(si, owed=True) and not self._confirmations(si), strict=True)
        while True:
            held = self._ready(si)
            with c.store.pinned() as at:
                gate, others = self._gate(si)
                decided = None if gate is None else gate["status"]
                review = self._next(si, asker, held, gate) if decided in (None, "approved") else None
            if review is None:
                if decided == "denied":
                    self._unreviewed(si, FAMILY_DENIED, None, gate)
                return None
            if isinstance(review, str):
                if self._left(si):
                    c.telemetry.log_once(f"  review for {si}: {review} — it stays owed")
                    self._retry[si] = c.now() + timedelta(seconds=self.BACKOFF[0])
                else:
                    self._settle(si, note=review)
                return None
            if not self._confirms(review):
                continue
            done = c.decide([*map(closed, others), {"kind": "coverage.set", "scope_item": si, "review": "in_review"}], at)
            if done is None or not done.returned:
                break
        if review.approved is not None:
            c.log(f"  {review.subject.label}: the operator approved a review in the author's family")
        return review

    def _bound(self) -> int:
        """The drafts one review session is assigned at most; 0 or unset in `harness.yaml` means the default."""
        return int(D.limit(self.c.cfg, "reviewer", "max_drafts_per_session")
                   or D.ROLE["max_drafts_per_session"])

    def _ready(self, si: str) -> dict[str, str]:
        """The versions the next review of `si`'s drafts can read, by draft pod key, each proof held to its digest.
        A draft whose copy is gone waits while a session of the row runs, and is left out otherwise."""
        c = self.c
        held: dict[str, str] = {}
        for r in self._rows(si, owed=True)[:self._bound()]:
            key, sha = r["draft"], r["sha"]
            if self._version(key, sha) is not None:
                if (rec := draft_record(c.store.state, key, c.store.instances)) is not None:
                    self.proof_held(rec, key)
                held[key] = sha
            elif not self._works(si):
                c.apply(self._versioned(si, key, sha, owed=False))
                c.journal("session", f"review of {si}: {pod_path(key)} is gone from the pod — left out of its review",
                          scope_item=si)
        return held

    def _confirms(self, review: Assigned) -> bool:
        """Whether what `review` confirms still stands in the pod. A finding whose proof changed is accepted no more and
        owes its review; one whose accepted version is gone stays single-reviewed."""
        try:
            for f in review.confirms:
                if not self.proof_held(f, key := finding_key(f)):
                    return False
                if self._accepted_version(f) is None:
                    self._unconfirmed(f, f"the version of {pod_path(key)} its first review accepted is gone from the pod")
                    return False
        except POD_FAILURES as e:
            if self._errors.get(review.subject.scope_item or "", 0) + 1 < self.MAX_DISPATCH_ERRORS:
                raise
            # the last failure in a row settles this group alone, not every confirmation the row owes
            for f in review.confirms:
                self._unconfirmed(f, f"review dispatch failed: {type(e).__name__}: {e}")
            return False
        return True

    def _next(self, si: str, asker: HD.Asker, held: Mapping[str, str], gate: dict | None) -> Assigned | str:
        """The next review `si` owes, or why there is none: its drafts first, its carried verdict beside the last of
        them, then its confirmations. `held`: the versions the pod holds. Called in the caller's pin."""
        rows = self._rows(si, owed=True)
        ready = [r for r in rows if held.get(r["draft"]) == r["sha"]]
        carried = self.carried(si)
        verdict = carried.owed if len(ready) == len(rows) else None
        if ready or verdict:
            return self._of_drafts(si, asker, ready, rows, verdict, carried.returned, gate)
        if groups := self._confirmations(si):
            return self._confirmation(si, asker, *groups[0])
        if rows:
            return "the copies of its drafts are gone while its session rewrites them"
        return ("no new draft content since the last review (same file(s), same content)" if self._rows(si)
                else "review owed but no draft files found")

    def _of_drafts(self, si: str, asker: HD.Asker, ready: list[dict], rows: list[dict], verdict: str | None,
                   carried_at: int, gate: dict | None) -> Assigned:
        """The review of the drafts `ready`, of the `rows` that owe one, and of the carried `verdict` when it owes its
        own. An accept is bound to the proof read here, the one the brief names."""
        c = self.c
        st = c.store.state
        shown = {r["draft"]: draft_record(st, r["draft"], c.store.instances) for r in ready}
        drafts = c.store.projected(FD.DRAFTS)
        given = {r["draft"]: Given(r["sha"], tuple(self._writers([r])), proof_binding(shown[r["draft"]] or {}),
                                   drafts.review(r["draft"])) for r in ready}
        returned = carried_at if verdict else 0
        keys = list(given)
        files = [pod_path(k) for k in keys]
        subjects, stops = [], []
        extra = self._in_scope() + ("" if verdict else self._orders(si))        # a verdict's brief of the row holds them
        if files:
            subjects.append(f"the batch of finding drafts for {si}: " + ", ".join(files))
            stops.append("one verdict recorded per file")
            extra += self._copies_brief(given) + self._earlier(keys) + self._drafts_brief(si, keys, shown)
        if verdict:
            subjects.append(f"the coverage verdict {verdict!r} of {si}")
            stops.append(f"one verdict recorded for the row (verdict row={si})")
            extra += self._verdict_brief(si, verdict)
        subject = Subject(
            key=reviewer_key(si), label=f"review of {si}", worker=f"reviewer for {si}", name=si, scope_item=si,
            denied="leave the drafts UNREVIEWED (not promoted, never accepted)"
                   + (f" and the {verdict} verdict standing UNREVIEWED" if verdict else ""),
            returned=returned, asker=asker)
        assignment = Assignment(
            objective="Review " + " and ".join(subjects), stop_condition=" and ".join(stops), extra=extra,
            expected=frozenset(keys) | ({row_key(si)} if verdict else frozenset()),
            kinds=frozenset(kind for kind, named in ((DRAFTS, files), (VERDICT, verdict)) if named),
            detail=f": {len(files)} file(s)" + (f" and the {verdict} verdict" if verdict else ""),
            separable=True, copies=_copies(given))
        return Assigned(subject, assignment, frozenset() if gate is not None else self._families(si), given,
                        returned=returned, covered={r["draft"]: r["sha"] for r in rows}, approved=gate)

    def _left(self, si: str) -> bool:
        """Whether row `si` still owes a review: of a draft, of its carried verdict or of an accepted finding."""
        with self.c.store.pinned():
            return bool(self._rows(si, owed=True) or self.verdict_owed(si) or self._confirmations(si))

    def _copies_brief(self, given: Mapping[str, Given]) -> str:
        """What a reviewer's assignment says of the copies: it reads each draft of `given` from its copy, and its
        verdict names the draft."""
        return ("\n\n**Review copies.** Each draft is judged as the version copied for this review: read it from its "
                "copy, never from the draft's own path, which its author may be rewriting, and give its verdict under "
                "the draft's path (`file`).\n"
                + "\n".join(f"- {pod_path(k)}: read {p}" for k, p in _copies(given).items()))

    def _earlier(self, keys: Iterable[str]) -> str:
        """The earlier verdict on each draft of `keys` whose finding a review judged before, for the reviewer's
        assignment; '' when none was."""
        st = self.c.store.state
        lines = [f"- {posixpath.basename(k)}: {f['id']} was given {f['review']}" + (f": {f['note']}" if f.get("note") else "")
                 for k in keys if (f := by_draft(st, k)) is not None and f.get("review") in ("accept", "revise", "reject")]
        return ("\n\n**Earlier verdicts.** These drafts are newer versions of drafts already judged. Judge each as it "
                "is now, with the earlier verdict and its gaps in hand; your verdict settles the same finding.\n"
                + on_lines(lines)) if lines else ""

    def _in_scope(self) -> str:
        """The in-scope list a reviewer's assignment opens with, and the login-only hosts when there are any."""
        scope = self.c.eng.scope
        return "In-scope list: " + ", ".join(e.value for e in scope.in_) + (
            "; login-only hosts (a finding on one is out of scope): " + ", ".join(scope.login_only)
            if scope.login_only else "")

    def _orders(self, si: str) -> str:
        """The standing orders of row `si`, which bind whoever checks a draft of it against the target."""
        return "".join(f"\n{line}" for line in SDG.brief_lines(self.c.store.state, si, planner=self.c.planner_on))

    def _drafts_brief(self, si: str, keys: list[str], shown: Mapping[str, dict | None]) -> str:
        """What a review of the drafts `keys` is briefed with; `shown` holds the record of each."""
        files = [pod_path(k) for k in keys]
        return (self._proofs(keys, shown) + self._instances(files) + self._siblings(si, keys)
                + self._accepted(set(keys)))

    def _authors(self, si: str) -> tuple[str | None, ...]:
        """The bindings whose families a review of `si`'s drafts excludes: the writers of the versions that owe it, else
        the target's last session."""
        return tuple(self._writers(self._rows(si, owed=True))) or (self.c.memory.last_binding(si),)

    def _families(self, si: str) -> frozenset[str]:
        """The model families a review of `si`'s drafts excludes."""
        return frozenset(P.author_families(self.c.cfg, self._authors(si)))

    def _confirmable(self, f: dict) -> bool:
        """Whether finding `f` owes a confirmation this run can still give: it has a draft, and no confirmation of it
        came to nothing in this run."""
        return unconfirmed(f) and bool(f.get("draft")) and f["id"] not in self.unconfirmable

    def _rated(self, key: str, sha: str) -> str | None:
        """The severity the operator last gave draft `key` at version `sha`, None for none. It rates every later accept
        of that version, a confirmation's included, and no other version."""
        store = self.c.store
        with store.pinned():
            return (_event_at(store, store.projected(FD.DRAFTS).rated(key, sha)) or {}).get("severity")

    def _sent_back(self, key: str, given: Given) -> bool:
        """Whether the operator sent draft `key` back since its version `given` was assigned: that review's session
        never read his note."""
        store = self.c.store
        with store.pinned():
            at = store.projected(FD.DRAFTS).review(key)
            last = None if at == given.judged else _event_at(store, at)
        return last is not None and last["actor"] == "operator" and last["verdict"] == "revise"

    def _in_pod(self, path: str) -> bool:
        """Whether the pod holds a regular file at `path`. False only once the pod confirmed it: the directory lists or
        is absent, or the path resolves outside the workspace. Any other failure raises (`POD_FAILURES`)."""
        ex = self.c.exec()
        if ex.digests([path])[0] is not None:
            return True
        with contextlib.suppress(ExecRefused, PathAbsent):
            ex.list_dir(posixpath.dirname(path))
        return False

    def _confirmations(self, si: str) -> list[tuple[tuple[str, ...], list[dict]]]:
        """`si`'s findings that owe a confirmation, grouped by the families theirs excludes, with the bindings of those
        families. One session confirms a group, so each finding is confirmed under its own exclusion."""
        c = self.c
        groups: dict[frozenset[str], tuple[list[str], list[dict]]] = {}
        with c.store.pinned():
            st = c.store.state
            for f in c.store.instances.attached(
                    [f for f in findings(st) if f.get("scope_item") == si and self._confirmable(f)]):
                row = draft_row(st, finding_key(f))
                wrote = self._writers([row]) if row is not None else [c.memory.last_binding(si)]
                authors = [b for b in (*wrote, self._author(f["id"]), *rated_by(f)) if b]
                bindings, group = groups.setdefault(frozenset(P.author_families(c.cfg, authors)), ([], []))
                bindings.extend(authors)
                group.append(f)
        return [(tuple(dict.fromkeys(bindings)), group[i:i + CONFIRM_GROUP])
                for bindings, group in groups.values() for i in range(0, len(group), CONFIRM_GROUP)]

    def _accepted_version(self, f: dict) -> str | None:
        """The version of finding `f`'s draft its first review accepted, None when the pod no longer holds it. Its
        confirmation judges that version and its promotion ships it, not what the draft holds since."""
        key = finding_key(f)
        sha = (draft_row(self.c.store.state, key) or {}).get("accepted")
        return sha if sha and self._version(key, sha) is not None else None

    def _confirmation(self, si: str, asker: HD.Asker, authors: tuple[str, ...], group: list[dict]) -> Assigned:
        """The confirmation of the findings `group`, each at the version its first review accepted, outside the families
        of `authors`. It takes no author-family gate, and each verdict settles its own finding."""
        st, drafts = self.c.store.state, self.c.store.projected(FD.DRAFTS)
        shown: dict[str, dict | None] = {finding_key(f): f for f in group}
        # '' stands for a version the ledger does not hold: `_confirms` finds no copy of it
        given = {k: Given((draft_row(st, k) or {}).get("accepted") or "", authors, proof_binding(f), drafts.review(k))
                 for k, f in shown.items() if f is not None}
        keys = list(given)
        rated = [(f["id"], own_severity(f)) for f in group]
        ids = ", ".join(fid for fid, _ in rated)
        subject = Subject(key=reviewer_key(si), label=f"confirmation of {ids}", worker=f"confirmer of {ids}", name=ids,
                          scope_item=si, denied=None, second_opinion=True, asker=asker)
        assignment = Assignment(
            objective="Confirm " + "; ".join(f"the accepted {rating} finding {fid}: its draft {pod_path(key)}"
                                             for (fid, rating), key in zip(rated, keys, strict=True)),
            stop_condition="one verdict recorded per file",
            extra=self._in_scope() + self._orders(si) + self._copies_brief(given) + self._drafts_brief(si, keys, shown) + "\n\n"
            + "\n".join(f"**Confirmation** of {fid}: the first review accepted it as {rating}." for fid, rating in rated)
            + (CONFIRM_EACH if len(group) > 1 else ""),
            expected=frozenset(keys), kinds=frozenset({CONFIRMATION}), separable=True, copies=_copies(given),
            detail=": " + ", ".join(f"{fid} ({rating})" for fid, rating in rated))
        return Assigned(subject, assignment, frozenset(P.author_families(self.c.cfg, authors)), given,
                        confirms=tuple(group))

    def _verdict_brief(self, si: str, verdict: str) -> str:
        """The carried `verdict` and the row's spawn brief, for the reviewer's assignment. A brief that cannot be read
        raises: no reviewer judges a verdict against the text of a failed read."""
        brief = viewed(self.c.store, "spawn-brief", si, now=self.c.now())
        return (f"\n\n**Coverage verdict** of {si}: {verdict}, carried by its last hand-back; the row closes with it. "
                f"Give it verdict(row=\"{si}\", verdict=accept|reject) against the work the row's brief shows:\n{brief}")

    def _proofs(self, keys: list[str], shown: Mapping[str, dict | None]) -> str:
        """The proof state of each recorded draft of `keys`, for the reviewer's assignment ('' for none): what the
        harness found at the cited output or file, which is no verdict on the claim."""
        lines = []
        for key in keys:
            row = shown.get(key)
            if row is None:
                continue
            p = row.get("proof") or {}
            parts = [f"{p['kind']} {p['ref']}", f"marker {p['marker']!r}"] if p else []
            if (held := PC.held_in(p)) is not None:
                parts.append(f"marker found in {held}")
            if (grade := proof_grade(row)) is not None:
                parts.append(f"grade {grade}")
            if p.get("shows"):
                parts.append(f"worker says it shows {p['shows']}")
            if (control := PC.control_in(p)) is not None:
                parts.append(f"control's output in {control}")
            if said := observed(row):
                parts.append(f"observed: {said!r}")
            if (claim := claim_reviewed(row)) is not None:
                parts.append(f"claim check: {claim}")
            if p.get("note"):
                parts.append(f"harness note: {p['note']}")
            lines.append(f"{posixpath.basename(key)}: {row.get('proof_state', 'none')}"
                         + (f" ({'; '.join(parts)})" if parts else ""))
        return ("\nProof state per draft (the harness found the marker in the cited output or file; that never shows "
                "the claim holds): " + on_lines(["; ".join(lines)]) + CLAIM_CHECK) if lines else ""

    def _instances(self, files: list[str]) -> str:
        """The drafts of `files` that are an instance or an entry point of a finding, as the reviewer's assignment names
        them; '' when none is."""
        st = self.c.store.state
        lines = []
        for name in files:
            hit = self.c.store.instances.of_draft(st, pod_key(name) or name)
            if hit is None:
                continue
            finding, rec = hit
            occ = rec["id"].rpartition(".")[0]
            if not is_entry(rec):
                what = f"instance {rec['id']} of {finding['id']}"
            else:
                what = f"entry point {rec['id']} of {occ}" + ("" if occ == finding["id"] else f", an instance of {finding['id']}")
            lines.append(f"{posixpath.basename(name)}: {what}")
        return ("\nInstances and entry points (an instance is one occurrence of a finding's root cause, an entry point "
                "another way in to one occurrence, on its host at its fix site: each holds or is detached): "
                + "; ".join(lines)) if lines else ""

    def _accepted(self, batch: Collection[str]) -> str:
        """The engagement's accepted findings but the batch's own, for the reviewer's assignment: the first
        `ACCEPTED_LINES` by severity, the rest counted."""
        rows = [f for f in ranked_findings(self.c.store.state)
                if accepted(f) and finding_key(f) not in batch]
        lines = [f"- {f['id']} {f.get('title', '')[:self.ACCEPTED_TITLE]!r}: root cause {root_cause(f)}, "
                 f"{'fix site ' + f['fix_site'] + ', ' if f.get('fix_site') else ''}artifact {f.get('container_artifact') or '-'}, {f.get('severity')}{_reviewed(f)}, {_held(f)}"
                 for f in rows[:self.ACCEPTED_LINES]]
        if not lines:
            return ""
        if len(rows) > self.ACCEPTED_LINES:
            lines.append(f"- … and {len(rows) - self.ACCEPTED_LINES} more accepted finding(s), lower rated")
        return "\n\n**Accepted findings** on this engagement (a draft that repeats one is its instance):\n" + on_lines(lines)

    def _siblings(self, si: str, batch: Collection[str]) -> str:
        """The findings on the target's host that are not accepted, but the batch's own: the reviewer sees the chain a
        pending, revised or rejected sibling is part of."""
        st = self.c.store.state
        host = TR.handler_host(st, si)

        def on_host(f: dict) -> bool:
            if f.get("scope_item"):
                return TR.handler_host(st, f["scope_item"]) == host
            return bool(f.get("affected")) and TR.hostkey(f["affected"]) == host
        rows = [f for f in ranked_findings(st) if not accepted(f) and finding_key(f) not in batch and on_host(f)]
        lines = [f"- {f['id']} [{f.get('review')}] {f.get('title', '')[:self.ACCEPTED_TITLE]!r}: root cause {root_cause(f)}"
                 for f in rows[:self.ACCEPTED_LINES]]
        if not lines:
            return ""
        if len(rows) > self.ACCEPTED_LINES:
            lines.append(f"- … and {len(rows) - self.ACCEPTED_LINES} more finding(s) on this host")
        return "\n\n**Other findings on this host** (not accepted; weigh a draft against the chain they form):\n" + on_lines(lines)

    def _unreviewed(self, si: str, why: str, covered: Mapping[str, str] | None, gate: dict | None = None) -> str | None:
        """Settle UNREVIEWED the drafts that owed the review as it was assigned (`covered`; None: all that owe one now).
        Returns `why` when it leaves a carried verdict unjudged, for the review to be held."""
        c = self.c
        denied = gate if gate is not None and gate["status"] == "denied" else None
        carried = self.carried(si)
        verdict = carried.owed
        # a verdict stands unreviewed only on a denial that names the row's last hand-back to carry one; after any other
        # denial it stays owed, and its review's next start asks a gate that names it
        stands = verdict is not None and denied is not None and GK.named_return(denied) == carried.returned
        if stands:
            c.journal("session", f"the {verdict} verdict of {si} stands UNREVIEWED: {why[:200]}", scope_item=si)
        elif verdict and denied:
            c.journal("session", f"the operator's denial on {si} named no {verdict} verdict of its last hand-back: its "
                                 "drafts are UNREVIEWED, and that verdict owes its review, asked of you again",
                      scope_item=si)
        note = f"drafts UNREVIEWED: {shown(c, why)}"
        owed = bool(verdict) and not stands
        self._record(lambda: [
            *self._closes(gate),
            *(self._versioned(si, r["draft"], r["sha"], owed=False) for r in self._rows(si, owed=True)
              if covered is None or covered.get(r["draft"]) == r["sha"]),
            _owed(si) | {"note": note} if owed or (denied is None and self._confirmations(si))
            else self._done(si, note=note)])
        return why if owed and not denied else None

    def find_drafts(self, si: str) -> list[str]:
        """The pod keys of the target's own drafts in the pod's findings directory. No directory yet means no drafts;
        any other failure to list it is raised."""
        try:
            listing = self.c.exec().list_dir("/workspace/findings")
        except PathAbsent:
            return []
        names = [ln.split()[-1] for ln in listing.splitlines()[1:] if ln and not ln.endswith((".", ".."))]
        st = self.c.store.state
        return [k for n in names if (k := FD.own_draft(st, si, f"findings/{n}", self.c.store.instances)) is not None]

    def proof_held(self, rec: Mapping, key: str) -> bool:
        """Whether the checked proof of `rec` still has the digest of its check; True for an unchecked one and for a
        file no longer in the pod. A changed one is recorded `claimed`, which withdraws an accept of the draft `key`."""
        c = self.c
        proof = rec.get("proof") or {}
        if rec.get("proof_state") != "checked" or not proof.get("digest"):
            return True
        if (why := PC.changed(proof, c.exec(), c.store.dir)) is None:
            return True
        # `proof_sha` names the proof compared: the ledger refuses the event once the record cites another
        if c.apply({"kind": "finding.proof", "draft": rec.get("draft") or key, "proof": proof_pointer(proof),
                    "state": "claimed", "note": why, "proof_sha": proof_binding(rec)}) is not None:
            c.journal("run", f"{rec['id']}: {why} — its proof is only claimed now, and its draft is reviewed on that",
                      scope_item=rec.get("scope_item"))
        return False

    def _shown(self, rec: dict | None, key: str) -> dict | None:
        """The record of draft `key` an accept is bound to: `rec`, its proof held to its digest first, and read again
        when that proof did not hold."""
        if rec is not None and not self.proof_held(rec, key):
            return draft_record(self.c.store.state, key, self.c.store.instances)
        return rec

    def hold_proofs(self) -> None:
        """Close-out's check of the proofs its documents print, before the reviews it may make owed. A proof the pod
        could not read stands as recorded, and a journal line says so."""
        c = self.c
        for rec in self.standing():
            try:
                self.proof_held(rec, finding_key(rec))
            except POD_FAILURES as e:
                c.journal("run", f"{rec['id']}: its proof could not be held to its digest, the pod not reading its "
                                 f"file ({type(e).__name__}: {str(e)[:200]}) — unread, neither unchanged nor "
                                 "changed, it stands as recorded", scope_item=rec.get("scope_item"))

    def standing(self) -> list[dict]:
        """The records whose accept stands: each accepted finding, and each instance and entry point a review holds."""
        store = self.c.store
        found = store.instances.attached([f for f in findings(store.state) if accepted(f) or held_counts(f) != (0, 0)])
        return [rec for f in found for rec in (*((f,) if accepted(f) else ()), *holding(f))]

    def _judged(self, key: str) -> tuple[dict | None, dict | None]:
        """What a verdict on draft `key` lands on: its finding, None for an unrecorded draft, and the instance or entry
        point when the draft is one."""
        st = self.c.store.state
        if (hit := self.c.store.instances.of_draft(st, key)) is not None:
            return hit
        return by_draft(st, key), None

    def _register(self, si: str, key: str) -> None:
        """Record the file nobody recorded as a finding of `si`: unrated, titled by its file name, the file as its draft
        when it is a finding draft; the store allocates the id."""
        path = pod_path(key)
        self.c.apply({"kind": "finding.add", "title": posixpath.basename(key).rsplit(".", 1)[0], "artifact": path,
                      "scope_item": si, **({"draft": path} if is_draft(path) else {})})

    def _shipped(self, key: str, content: str, first: str) -> str:
        """The text an accept of draft `key` promotes ahead of its own review block: the version `content`, for a
        confirmation with its `first` review's block after it, as already promoted when the file holds this version."""
        if not first:
            return content
        was = self.c.eng_dir / "findings" / posixpath.basename(key)
        if was.is_file() and (text := was.read_text()).startswith(content.rstrip("\n") + REVIEW_HEAD):
            return text
        return content.rstrip("\n") + first

    def reviewed(self, f: dict) -> str | None:
        """The pod file from which close-out's sessions read accepted finding `f`: the accepted version, its review
        after it. None when the pod holds no such version, since the draft itself may hold a text no review judged."""
        key = finding_key(f)
        sha = self._accepted_version(f) if f.get("draft") else None
        content = self._version(key, sha, restore=False) if sha else None
        if sha is None or content is None:
            return None
        path = pod_path(reviewed_key(key, sha))
        self.c.exec().write_file(path, self._shipped(key, content, _accept_block(f)))
        return path

    def record_verdict(self, si: str, v: dict, review: Assigned, reviewer: str | None, swapped: dict[str, str]) -> str | None:
        """Record verdict `v` of `review` on the row or the draft it names, for the version its session was assigned.
        Returns why the subject is unreviewed; None once it is judged, or while the version stays owed (`swapped`)."""
        if v.get("row") is not None:
            return self._verdict_on_row(si, v, review, reviewer)
        c = self.c
        again = partial(self.record_verdict, si, v, review, reviewer, swapped)
        confirms = bool(review.confirms)
        at = c.store.head()
        key = pod_key(str(v["file"])) or ""
        given = review.given[key]
        f, inst = self._judged(key)
        owner = inst or f or {}
        if owner.get("scope_item") and owner["scope_item"] != si:
            return f"{owner['id']} ({key}) is a finding of {owner['scope_item']}, not of {si}"
        if self._sent_back(key, given):
            c.journal("session", f"review of {si}: the operator sent {owner.get('id', key)} back while its review ran — the "
                                 f"{v['verdict']} on {pod_path(key)} is not recorded and the draft is reviewed again with "
                                 "his note", scope_item=si)
            return None
        if (content := self._version(key, given.sha, restore=False)) is None:
            swapped[key] = given.sha
            c.journal("session", f"review of {si}: the copy of {pod_path(key)} no longer holds the version reviewed — "
                                 f"the {v['verdict']} on it is not recorded and the draft is reviewed again",
                      scope_item=si)
            return None
        if reviewer and review.exclude:
            family = P.family_of(c.cfg, reviewer)
            if family in P.author_families(c.cfg, given.authors):
                return f"{reviewer} is of a family that wrote {pod_path(key)}: its {v['verdict']} is not recorded"
            if family in P.author_families(c.cfg, self._joined(key, given.sha)):
                c.journal("session", f"review of {si}: a session of {reviewer}'s family handed {pod_path(key)} back "
                                     f"while its review ran — the {v['verdict']} on it is not recorded and the draft "
                                     "is reviewed again outside that family", scope_item=si)
                return None
        shown = proof_binding(self._shown(inst or f, key) or {}) if v["verdict"] == "accept" else None
        if shown is not None and given.proof != shown:
            c.journal("session", f"review of {si}: {pod_path(key)} no longer cites the proof its review was shown — "
                                 "the accept on it is not recorded and the draft is reviewed again", scope_item=si)
            return None
        if f is None:
            self._register(si, key)
            return f"the ledger refused to register {key}" if self._judged(key)[0] is None else again()
        subject = inst or f
        # no session recorded the finding, so nothing has held it yet to what `record_finding` checks of the code
        if (v["verdict"] == "accept" and not f.get("root_cause")
                and (repo := TR.repository(c.store.state, si)) is not None
                and (why := CC.unborne(c.exec(), repo, subject.get("fix_site"), content)) is not None):
            v = {"file": v["file"], "verdict": "revise", "reasoning": f"the reviewer accepted it, but {why}"}
        if v["verdict"] == "accept" and (rated := self._rated(key, given.sha)) is not None:
            v = {**v, "severity": rated}
        verdict = v["verdict"]
        if confirms and verdict == "reject":
            verdict = "revise"                   # a confirmer sends the draft back, it never rejects it
        note = (v.get("reasoning") or "")[:REVIEW_NOTE_MAX]
        first = _accept_block(subject) if confirms else ""
        judging = {"kind": "finding.review", "id": subject["id"], "draft": subject.get("draft") or key,
                   "verdict": verdict, "note": note,
                   **({k: v[k] for k in ("claim", "shown", "observed") if v.get(k)} if verdict == "accept" else {}),
                   "severity": v.get("severity"), **({"reviewer": reviewer} if reviewer else {}),
                   **({"duplicate_of": v["duplicate_of"]} if v.get("duplicate_of") else {}),
                   "draft_sha": given.sha, **({"proof_sha": shown} if shown else {}),
                   **({"confirms": True} if confirms else {}),
                   **(self._for_session(si) if verdict in ("revise", "reject") else {})}
        file = posixpath.basename(key)          # what a note names a draft by (`models.ReviseNote`)

        row = TR.coverage_row(c.store.state, si) or {}
        # no handler works a picked host's row: a revise opens it again for a scout
        scouts = verdict == "revise" and TR.hostless(c.store.state, si) and not row.get(LC.BY_OPERATOR)

        def noted(mem: TargetMemory) -> None:
            if verdict == "revise":
                mem.review.note_revise(file, note)
            else:
                mem.review.drop_revise(file)

        record = [judging, *self._closes(review.approved)]
        again_open = [LC.reopen_event(si, f"the reviewer sent {file} back: its scout looks again", facets=False)] if scouts else []
        # one decision at the head the checks above read: a record since that touched its rows has them read again
        done = c.decide([*record, *again_open, *(memory := c.memory.changes(si, noted))], at)
        if done is None and memory:              # the secret gate may have refused the memory's text, not the verdict
            done = c.decide(record, at)
        if done is not None and done.returned:
            return again()
        applied = done is not None
        now = self._judged(key)
        judged = now[1] or now[0]
        if (applied and verdict == "accept" and judged is not None
                and self.promote(pod_path(key), content=self._shipped(key, content, first), review=review_block(v))):
            c.apply({"kind": "finding.promote", "id": judged["id"]})
        if not applied:                          # a revise the ledger refused has no revise stage
            with c.memory.changing(si) as mem:
                mem.review.drop_revise(file)
        if applied and verdict == "detach":
            self._register(si, key)
            return None
        if not applied or judged is None or judged.get("review", judged.get("status", "pending")) == "pending":
            what = "confirmation" if confirms else "verdict"
            return f"the ledger refused the {verdict} {what} on {subject['id']} ({subject.get('draft') or key}): {note}"
        return None

    def _for_session(self, si: str) -> dict[str, str]:
        """The row and the running handler session that a verdict on one of its drafts is recorded for; none while none
        runs."""
        worker = (find(self.c.store.state.get("handlers") or [], "scope_item", si) or {}).get("worker_id")
        return {"scope_item": si, "worker_id": worker} if worker and si in self.c.running else {}

    def _verdict_on_row(self, si: str, v: dict, review: Assigned, reviewer: str | None) -> str | None:
        """Record a verdict on row `si`'s carried coverage verdict, for the hand-back its session was assigned. Returns
        why it is unreviewed, None once recorded or when a later hand-back carried a verdict, which owes its own."""
        c = self.c
        if v["row"] != si:
            return f"row {v['row']!r} is not {si}"
        at, carried = c.store.head(), self.carried(si)
        verdict, note = v["verdict"], (v.get("reasoning") or "")[:REVIEW_NOTE_MAX]
        if carried.returned != review.returned:
            c.journal("session", f"review of {si}: a later hand-back carried a verdict since the one reviewed — the "
                                 f"{verdict} on it is not recorded and the {carried.verdict} verdict is reviewed",
                      scope_item=si)
            return None
        judging = {"kind": "coverage.review", "scope_item": si, "verdict": verdict, "note": note or None,
                   "returned": review.returned, **({"reviewer": reviewer} if reviewer else {})}
        if (done := c.decide([judging, *self._closes(review.approved)], at)) is None:
            return f"the ledger refused the {verdict} verdict on the {carried.verdict} verdict of {si}"
        return self._verdict_on_row(si, v, review, reviewer) if done.returned else None

    def _compared(self) -> Values:
        """`values` for one audit: what it does not search for is kept in `unsearched`, and the credentials it could not
        read or compares as one value are logged once."""
        values = self.values()
        self.unsearched |= dict.fromkeys(values.unsearched)
        if values.whole:
            self.c.telemetry.log_once(f"  promotion: {shown(self.c, RD.some(values.whole))} hold(s) more than {LINES_MAX} "
                                      "lines and is compared whole: a text that quotes a part of it passes")
        for which, names in (("provided credential file(s)", values.unread),
                             ("file(s) of the recorded credential(s)", values.lost)):
            if names:
                self.c.telemetry.log_once(f"  promotion: the {which} {shown(self.c, RD.some(names))} could not be read, so "
                                          "no text is compared with their values")
        return values

    def values(self) -> Values:
        """The credential values a text that leaves is compared with, as the engagement in force and the pod give
        them."""
        c = self.c
        return credential_values(c.eng.roe.provided_credentials, c.eng_dir, c.store.state,
                                 partial(files_given, c.exec, limit=EVIDENCE_MAX_BYTES))

    def promote(self, pod_path: str, dest: str | None = None, *, what: Promoted = "draft", content: str,
                review: str = "", audience: Audience = "internal") -> bool:
        """Write `content` and `review` at `dest` in the engagement directory, else in findings/, audited where the
        `audience` or the engagement asks for it. A block is journaled once a run per file and content."""
        c = self.c
        text = content.rstrip("\n") + review if review else content
        found = leak(text, c.store, self._compared()) if audited(audience, c.store) else None
        if found is not None:
            hit, ref = found.what, found.ref and f": {shown(c, found.ref)}"
            seen = (pod_path, _sha(content))
            if seen not in self.surfaced:
                self.surfaced.add(seen)
                c.log(f"  promote blocked for {pod_path}: {hit} in content{ref} — secret hygiene")
                c.journal("operator", _blocked(what, dest or posixpath.basename(pod_path), f"{hit} in its content{ref}"))
            return False
        target = c.eng_dir / (dest or posixpath.join("findings", posixpath.basename(pod_path)))
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text)
        c.log(f"  promoted {pod_path} → {target}")
        return True
