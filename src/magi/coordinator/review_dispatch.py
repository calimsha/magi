"""The walk of a review's sessions down the reviewer chain: which sessions count, which of their verdicts stand and what
the review comes to (`Outcome`). Every review runs through it, a row's (`reviews.py`) and a document's (`closeout.py`).
docs/architecture/reviews.md tells the rules (Sessions, No family left, Operator cancel).

A walk writes nothing to the ledger: its caller records what it came to. It has ATTEMPTS sessions, and a failed one
moves it to the next binding. An operator's cancel is not tried again on another binding, and a review that ends
without a verdict is UNREVIEWED, never accepted.

When no binding outside the author families is left, a `family` gate asks the operator. His decision answers only a
review that excludes exactly the families the gate named. A confirmation takes no gate and ends UNREVIEWED."""
from __future__ import annotations

import asyncio
from collections.abc import Callable, Mapping, Sequence
from collections.abc import Set as AbstractSet
from dataclasses import dataclass, field, replace
from enum import Enum
from typing import TYPE_CHECKING, Any

from magi.redaction import redact_secret_text
from magi.runtime.ending import Limiter, WorkResult, limiter_tag
from magi.runtime.prompt import DRAFTS
from magi.runtime.request import ReviewPart, SessionRequest
from magi.state import gates as GT
from magi.state import holds as HD
from magi.state import models as M
from magi.state.fold.coverage import is_row_key, row_key
from magi.state.rows import pod_key

from . import admission as AD
from . import gate_kinds as GK
from . import policy as P
from .chain import ChainWalk, Failed
from .reconcile import Work

if TYPE_CHECKING:
    from .loop import Coordinator

ATTEMPTS = 2                 # reviewer sessions per walk
FAMILY_DENIED = "the operator denied a review in the author's family"

type Say = Callable[[dict[str, Any] | M.Journal], object]      # what records a walk's journal entries and hops


class Result(Enum):
    REVIEWED = "reviewed"        # a conclusive review, or the answered part of a separable one: `verdicts`, `reviewer`
    UNREVIEWED = "unreviewed"    # sessions or chain spent: `why`
    DENIED = "denied"            # a document's: the operator denied its review in the author's family: `why`
    CANCELLED = "cancelled"      # the operator cancelled the reviewer: a separable one's `verdicts` given, `reviewer`
    ASK = "ask"                  # no binding outside the author families is left: the operator is to be asked
    OWED = "owed"                # a row's: its runner ended the session; a document's: its gate is undecided
    STOPPED = "stopped"          # the operator is stopping the run
    HELD = "held"                # the admission refuses a reviewer for a cause other than the run's stop: it stays owed

    @property
    def comes_back(self) -> bool:
        """The review came to nothing and stays owed."""
        return self in (Result.OWED, Result.STOPPED, Result.HELD)


@dataclass(frozen=True)
class Outcome:
    result: Result
    verdicts: list[dict] = field(default_factory=list)       # REVIEWED, CANCELLED: those on the assignment's documents only
    reviewer: str | None = None
    why: str = ""
    gate: dict | None = None     # a document's: the decided gate it answers, closed as what it came to is recorded
    lost: WorkResult | None = None               # OWED, a row's: the session its infrastructure ended


@dataclass(frozen=True)
class Assignment:
    """A reviewer session's assignment."""
    objective: str
    stop_condition: str
    extra: str
    expected: AbstractSet[str]   # what a conclusive review gives a verdict on: documents by pod key, a row's coverage
    #                              verdict by `row_key`
    kinds: AbstractSet[str]      # what it is a review of (`prompt.REVIEW_KINDS`): the parts of the prompt it reads
    detail: str = ""             # the end of the pick's log line
    separable: bool = False      # each verdict settles its own document: a session's verdicts on some of `expected`
    #                              are a review of those (`_kept`), and only one with none is a failed attempt
    copies: Mapping[str, str] = field(default_factory=dict)  # a draft's pod key → the pod path of the copy to read

    @property
    def of_drafts(self) -> bool:
        """Whether it reviews a row's drafts: their verdicts stand even from an unfinished session (`_kept`), and an
        operator's cancel holds the review although its session judged them all."""
        return DRAFTS in self.kinds


@dataclass(frozen=True)
class Subject:
    """What one review is of."""
    key: str                     # its inline worker, the operator's cancel target: `reviewer:<si>`,
    #                              `reviewer:deliverable:<document>`
    label: str                   # what its journal entries and log lines call the review: `review of <si>`,
    #                              `deliverable review of <document>`
    worker: str                  # what its session's log lines call the reviewer: `reviewer for <si>`, a document's as `label`
    name: str                    # what its gate step names: the scope item, or the document of the deliverable set
    scope_item: str | None       # the target it belongs to (its gate's handler, its hops' scope); None: the run's
    denied: str | None           # what a denied gate does with it (the step's deny wording); None: it takes no gate
    returned: int | None = None                  # a row's review: the position of the hand-back whose carried verdict
    #                                              `denied` names, 0 for none
    second_opinion: bool = False                 # it walks `policy.second_opinion_chain`, not the reviewer chain
    own_role: str | None = None                  # the role of its own it walks and runs under when harness.yaml sets it
    asker: HD.Asker = HD.Asker.REVIEW            # who asks the admission for its sessions: the tick's review, or close-out


def stopping(c: Coordinator) -> bool:
    """Poll the operator channel between inline workers: True once the operator asked the run to end (`stop` ends
    close-out after the current worker; `stop now` has already cancelled it)."""
    c.poll_commands()
    return c.operator_stopped()


def shown(c: Coordinator, text: str | None) -> str:
    """`text` as the coordinator records what a session, a review or a document said: redacted on an engagement that
    gates secrets, so that the ledger takes the event that carries it."""
    return redact_secret_text(text) if text and c.owner.secret_gate else text or ""


def _asks(gate: dict, families: AbstractSet[str]) -> bool:
    """Whether author-family `gate` asks about exactly the `families` a review excludes; False when it excludes none."""
    return bool(families) and GK.asked_families(gate) == families


def _excluded(families: AbstractSet[str]) -> str:
    """The suffix a reviewer pick's log line carries naming the excluded author families."""
    return f" (author family {', '.join(sorted(families))} excluded)" if families else ""


def _none_left(families: AbstractSet[str]) -> str:
    """Why a review's walk ran no session: no reviewer binding was left, outside `families` when it excluded some."""
    return "no reviewer binding available" + (f" outside the families {', '.join(sorted(families))}" if families else "")


def _collect(into: list) -> Callable[[str, dict], None]:
    """Verdict callback that appends to `into`."""
    def cb(_worker: str, verdict: dict) -> None:
        into.append(verdict)
    return cb


def closed(g: Mapping[str, Any]) -> dict[str, Any]:
    """The record that closes author-family gate `g`."""
    return {"kind": "gate.close", "scope_item": g["handler"], "next_step": g["next_step"]}


def asked(st: dict, handler: str, name: str, families: AbstractSet[str]) -> tuple[dict | None, list[dict]]:
    """The open author-family gate of the review of `name` on `handler` that asks about exactly `families`, None for
    none, and the others open there."""
    gates = GK.family_gates(st, handler, name)
    mine = next((g for g in gates if _asks(g, families)), None)
    return mine, [g for g in gates if g is not mine]


def family_ask(s: Subject, families: AbstractSet[str]) -> dict[str, Any]:
    """The gate that asks the operator for a review of `s` in its author `families`."""
    assert s.denied is not None
    return GK.family_gate(s.scope_item or "coordinator", s.name, families, s.denied, s.returned)


def no_reviewer(s: Subject, families: AbstractSet[str]) -> str:
    """The head of the log line that says a review of `s` asks the operator."""
    return f"  {s.label}: no reviewer outside the author's family ({', '.join(sorted(families))}) is available — "


def _key(v: dict) -> str | None:
    """What verdict `v` is on: the row it names, else its file by pod key; None for a path that has no pod key."""
    if v.get("row"):
        return row_key(str(v["row"]))
    k = pod_key(str(v.get("file") or ""))
    return None if k is None or is_row_key(k) else k


def _covered(verdicts: Sequence[dict]) -> set[str]:
    """What `verdicts` are on (`_key`)."""
    return {k for v in verdicts if (k := _key(v)) is not None}


def _assigned(a: Assignment, verdicts: Sequence[dict]) -> list[dict]:
    """The verdicts on what the assignment names."""
    return [v for v in verdicts if _key(v) in a.expected]


def _kept(a: Assignment, verdicts: Sequence[dict], r: WorkResult) -> list[dict]:
    """The verdicts on separable assignment `a` that stand, complete or not: none unless the binding's model served
    every call, and only on a row's drafts from a session that did not finish."""
    if not a.separable or not r.served_verified:
        return []
    given = _assigned(a, verdicts)
    if not a.of_drafts:
        return [] if r.unfinished else given
    if r.status.stopped:                         # the binding stopped the session, not the work
        return []
    files = [v for v in given if not v.get("row")]
    drafts = {k for k in a.expected if not is_row_key(k)}
    # the row's carried verdict counts only from a session that finished and judged every draft
    return given if not r.unfinished and drafts <= _covered(files) else files


def _conclusive(a: Assignment, verdicts: Sequence[dict], r: WorkResult) -> bool:
    """Whether every key of `a` has a verdict that stands: by the rule of `_kept` for a row's drafts, for any other
    assignment only from a finished session whose every call the binding's model served."""
    if a.of_drafts:
        return a.expected <= _covered(_kept(a, verdicts, r))
    return r.served_verified and not r.unfinished and a.expected <= _covered(verdicts)


def _missing(expected: AbstractSet[str], verdicts: Sequence[dict]) -> str:
    return ", ".join(sorted(set(expected) - _covered(verdicts)))


def _unanswered(a: Assignment, binding: str, verdicts: Sequence[dict]) -> str:
    """What a journal entry says of a session on `binding` that left documents of `a` without a verdict."""
    return f"reviewer {binding} gave no verdict on {_missing(a.expected, verdicts)}"


def _refused(c: Coordinator, s: Subject) -> AD.Refusal | None:
    """Why the admission starts no reviewer of `s`; None while it admits one. No beat reads the operator's words beside
    close-out's own reviews, so a document's reads them first."""
    if s.scope_item is None:
        c.poll_commands()
    no = AD.refusal(c, AD.Start(s.asker, s.scope_item))
    if no is not None and no.why != HD.STOP:
        c.telemetry.log_once(f"  {s.label}: not started — {no}")
    return no


def _unstarted(no: AD.Refusal) -> Outcome:
    """What a review comes to whose reviewer the admission refused with `no`."""
    return Outcome(Result.STOPPED) if no.why == HD.STOP else Outcome(Result.HELD, why=str(no))


async def walk(c: Coordinator, s: Subject, a: Assignment, exclude: AbstractSet[str], say: Say) -> Outcome:
    """The review of `s` by assignment `a` outside the families `exclude`: its reviewer sessions run down the chain, and
    what they came to. `say` takes the journal entry of each failed session and the hop of each move."""
    def entry(text: str) -> None:
        say(M.Journal(category="session", scope_item=s.scope_item, text=text))

    async def session(b: str, _held: bool) -> Outcome | Failed[Outcome]:
        c.log(f"→ {s.worker} on {b}{_excluded(exclude)}{a.detail}")
        verdicts: list[dict] = []
        part = ReviewPart(reviews=a.expected, copies=a.copies, kinds=a.kinds, held_for=s.scope_item,
                          limits_of=s.own_role, on_verdict=_collect(verdicts))
        request = SessionRequest(part=part, objective=a.objective, stop_condition=a.stop_condition,
                                 assignment_extra=a.extra, on_event=c.telemetry.sink(s.key))
        work = Work(s.key, lambda: c.run_worker(request, b, reserved=True, note=down.note(b, "this review")), slot=b)
        r = await c.effects.run(work, wall=c.wall_cap("reviewer"))
        # the operator's cancel of this session, no stop of the run
        cancelled = work.cut is not None and work.cut.limiter is Limiter.OPERATOR and not c.operator_stopped()
        c.log(f"← {s.worker} [{r.status}]{limiter_tag(r.limiter)} verdicts={len(verdicts)}"
              + (" (cancelled by the operator)" if cancelled else ""))
        holds = cancelled and a.of_drafts                  # the operator's cancel holds a draft review, whatever it judged
        if not holds and _conclusive(a, verdicts, r):
            return Outcome(Result.REVIEWED, verdicts=_assigned(a, verdicts), reviewer=b)
        given = _kept(a, verdicts, r)
        if cancelled:                                      # the operator's call, not the binding's failure
            return Outcome(Result.CANCELLED, verdicts=given, reviewer=b)
        if given:
            entry(f"{s.label} incomplete: {_unanswered(a, b, verdicts)}")
            return Outcome(Result.REVIEWED, verdicts=given, reviewer=b)
        if s.scope_item is None:                           # close-out's own walk: no pass runs beside it
            c.unavailable(r)
        if c.operator_stopped():                           # the stop cut the session, or kept it from starting
            return Outcome(Result.STOPPED)
        if s.scope_item is not None and r.status.infrastructure:
            return Outcome(Result.OWED, lost=r)            # retried once the runner is back
        failure, why = _failure(c, a, b, r, verdicts)
        entry(f"{s.label} inconclusive: {why}")
        return Failed(r.status, Outcome(Result.UNREVIEWED, why=why),
                      why=failure if s.scope_item else f"{s.label} {failure}")

    down = ChainWalk(c.capacity, P.second_opinion_chain(c.cfg, s.own_role) if s.second_opinion else "reviewer",
                     say, scope_item=s.scope_item, exclude_families=exclude)
    came = await down.run(session, label=s.label, log=c.log, sessions=ATTEMPTS,
                          refusal=lambda: _refused(c, s))
    if came.refused is not None:
        return _unstarted(came.refused)
    if came.no_binding and exclude and s.denied is not None:
        return Outcome(Result.ASK)
    return came.result or Outcome(Result.UNREVIEWED, why=_none_left(exclude))


def _failure(c: Coordinator, a: Assignment, binding: str, r: WorkResult, verdicts: Sequence[dict]) -> tuple[str, str]:
    """How a session that did not conclude the review failed, for the hop, and why, for its journal entry."""
    if r.unfinished:
        return r.status.value, shown(c, f"reviewer {binding} {r.status}: {(r.error or '')[:120]}")
    if not r.served_verified:
        return "served model unverified", f"reviewer {binding}: not every model call was served by its model"
    return "no verdict", _unanswered(a, binding, verdicts)


async def review(c: Coordinator, s: Subject, a: Assignment, authors: Sequence[str | None], say: Say) -> Outcome:
    """Close-out's review of document `s`, awaited with its author-family gate; an approval walks the chain with the
    `authors`' families allowed. While the admission refuses a reviewer the gate is left as it is."""
    if (no := _refused(c, s)) is not None:
        return _unstarted(no)
    families = frozenset(P.author_families(c.cfg, authors))
    gate, others = asked(c.store.state, "coordinator", s.name, families)
    if gate is not None and GT.is_pending(gate):           # an earlier run's: asked again once the chain is walked
        gate, others = None, [*others, gate]
    for g in others:
        c.apply(closed(g))
    if gate is None:
        out = await walk(c, s, a, families, say)
        if out.result is not Result.ASK:
            return out
        c.apply(family_ask(s, families))
        c.log(no_reviewer(s, families) + "operator gate opened"
              + (", waiting for the decision" if c.wait_for_operator else ""))
        decided = await _decided(c, s, families)
        if isinstance(decided, Outcome):
            return decided
        gate = decided
    if gate["status"] != "approved":
        return Outcome(Result.DENIED, why=FAMILY_DENIED, gate=gate)
    c.log(f"  {s.label}: the operator approved a review in the author's family")
    out = await walk(c, s, a, frozenset(), say)
    return replace(out, gate=gate) if out.result in (Result.REVIEWED, Result.UNREVIEWED) else out


async def _decided(c: Coordinator, s: Subject, families: AbstractSet[str]) -> dict | Outcome:
    """The gate about `families` for document `s` once the operator decided it. Without him the review ends OWED, on his
    stop STOPPED, and HELD when the admission refuses a reviewer by then, the decision left for the next run."""
    while c.wait_for_operator and not stopping(c):
        gate, _ = asked(c.store.state, "coordinator", s.name, families)
        if gate is None:
            break
        if not GT.is_pending(gate):
            return gate if (no := _refused(c, s)) is None else _unstarted(no)
        await asyncio.sleep(c.poll)
    return Outcome(Result.STOPPED if c.operator_stopped() else Result.OWED)
