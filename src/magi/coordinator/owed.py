"""What a row does next: the steps it owes, in the order of its kind of work, and the first one that can be taken.

`KINDS` is the table of the step kinds: when a row owes each, what the step waits for, who asks for its start and what
that start is. A step starts one handler session of the row (`step`), or ends the row's work by a review or a close
(`ending`), which take no handler slot. docs/architecture/stages.md tells what each step runs ("Where a stage comes
from").

A step is read from the ledger at one head and a few settings, never from the coordinator, and nothing here writes. The
caller holds the read transaction (`EventStore.borrowed`) for as long as it reads the steps."""
from __future__ import annotations

from collections.abc import Callable, Collection, Iterator, Mapping
from dataclasses import dataclass
from datetime import datetime
from functools import cached_property
from posixpath import basename
from typing import TYPE_CHECKING, Any, Literal

from magi.clock import seconds_since
from magi.engagement.profile import StepKind, StepOrder
from magi.state import EventStore
from magi.state import access as AC
from magi.state import cve_tries as CT
from magi.state import facets as FC
from magi.state import findings as F
from magi.state import gates as GT
from magi.state import goals as GL
from magi.state import holds as HD
from magi.state import inbox as IB
from magi.state import leases as LS
from magi.state import lifecycle as LC
from magi.state import obligations as OB
from magi.state import refused_slices as RS
from magi.state import rows as RW
from magi.state import staged as SG
from magi.state import steers as SR
from magi.state import supports as SU
from magi.state import tracks as TR
from magi.state import wakes as W
from magi.state.fold import findings as FD
from magi.state.fold.coverage import close_hold
from magi.state.fold.findings import finding_key
from magi.state.fold.gates import owed_cleanup
from magi.state.fold.handlers import SESSIONS, aside_kind
from magi.state.fold.map import CVES
from magi.state.holds import Asker
from magi.state.models import ENDED_CANCELLED, Hold, Producer, SetAside, StageRead
from magi.state.queries import cve_facts

from . import directives as DR
from . import gate_kinds as GK
from . import launch as LN
from . import policy as P
from . import repairs as RE
from . import stages as ST
from .memory import Launch, Memory, TargetMemory, kept_in

if TYPE_CHECKING:
    from .loop import Coordinator

# what a step waits for: the planner's reading of the last record, a ruling on the blocking facets, the end of the
# harness's own run, or the operator's answer to a blocked hand-back
type Wait = Literal["reading", "ruling", "run", "answer"]

@dataclass(frozen=True)
class Step:
    """A step a row owes. `asker` is None for one that starts no session, and `read` says what the planner's reading
    came to, for one that starts a handler at once."""
    kind: StepKind
    waits: Wait | None = None
    asker: Asker | None = Asker.STAGE
    read: StageRead | None = None


@dataclass(frozen=True)
class Terms:
    """The settings in force the conditions read."""
    directed: bool                  # a planner directs `stage` in this run
    by_card: bool                   # its stage is a card the operator approves
    removes_cleanup: bool           # the owner's `cleanup_at_end` is `remove`
    by_inventory: bool = False      # a container row's work is its inventory


def read_first(by_card: bool, rec: Mapping[str, Any]) -> bool:
    """Whether the row starts only once the planner read `rec`, the record that left it with nothing in course. A
    hand-back that named the next stage needs no reading, except where the planner's answer is a card."""
    return by_card or not rec.get("writes_stage")


CVE_LEVEL = {"weaponized": 0, "poc": 1}      # a ready exploit goes before a demonstration


class GatedRows:
    """The rows with a pending gate that a session parks on. The gates are scanned once, at the first test."""

    def __init__(self, st: dict) -> None:
        self.st = st

    @cached_property
    def rows(self) -> frozenset[str]:
        return frozenset(g["handler"] for g in GT.holding(self.st))

    def __contains__(self, si: object) -> bool:
        return si in self.rows


def plan_owed(queued: Launch | None, h: Mapping[str, Any]) -> bool:
    """Whether nothing is queued and the row's last own stage has ended. A row that ran only stages aside records no
    objective, and still owes its first stage."""
    return queued is None and bool(h.get("objective")) and not SR.course(h)


def runs_again(h: Mapping[str, Any], row: Mapping[str, Any]) -> bool:
    """Whether the row's own stage runs again before anything is derived for the row: its last hand-back waits for
    something, or a model refused the work."""
    return LS.waiting(h) is not None or SR.ran_aside(h) is None and RS.pending(row)


def untried_cves(st: dict, mp: Mapping, si: str) -> list[dict[str, str]]:
    """The host's CVEs with exploit code whose step is still open, weaponized ones first. A repository has none: on a
    code audit a known CVE is a finding of the surface that found it."""
    host = TR.host_of(si)
    if TR.is_repo(st, host):
        return []
    found = [f for f in cve_facts(st, mp, si) if f["exploit"] in CVE_LEVEL
             and FC.settled(st, host, FC.cve_step(st, host, f["id"])).state == FC.OPEN]
    return sorted(found, key=lambda f: CVE_LEVEL[f["exploit"]])


def revising_findings(st: dict) -> dict[str, dict]:
    """The findings held `revise`, by draft file name."""
    return {basename(finding_key(f)): f for f in st["findings"] if F.needs_revision(f)}


def cleanup_by_row(st: Mapping[str, Any]) -> dict[str, tuple[dict, ...]]:
    """The cleanup items still owed, by row, without those whose owner is somebody else."""
    out: dict[str, list[dict]] = {}
    for x in owed_cleanup(dict(st)):
        if x.get("owner", "us") == "us" and (si := x.get("scope_item")):
            out.setdefault(si, []).append(x)
    return {si: tuple(xs) for si, xs in out.items()}


@dataclass(frozen=True)
class Read:
    """One head of the ledger as the conditions read it, with the facts of the run no record states."""
    store: EventStore
    st: dict
    mp: RW.MapView
    terms: Terms
    now: datetime
    began: str                                      # when this run started, a UTC stamp
    cards: Callable[[], Collection[str]]            # the rows whose stage's card waits for the operator in the thread
    closes_out: bool = False                        # the run closes out: a repository's consolidation may start
    looked: int = 0                                 # the ledger's position the last look at the pod began at

    @cached_property
    def rows(self) -> dict[str, dict]:
        return {r["scope_item"]: r for r in self.st["coverage"]}

    @cached_property
    def carded(self) -> frozenset[str]:
        return frozenset(self.cards())

    @cached_property
    def handlers(self) -> dict[str, dict]:
        return {h["scope_item"]: h for h in self.st["handlers"]}

    @cached_property
    def phase(self) -> GL.Phase:
        return GL.phase(self.st)

    @cached_property
    def lasting(self) -> tuple[Hold, ...]:
        return HD.lasting(self.st)

    @cached_property
    def running(self) -> frozenset[str]:
        return frozenset(TR.active(self.st))

    @cached_property
    def run_start(self) -> int:
        return self.store.log.last_position(("run.end",))

    @cached_property
    def memory(self) -> Memory:
        """The rows' memory, for its readers alone: it refuses every write."""
        def refuse(*_: object) -> None:
            raise RuntimeError("what a row owes is read, never written")
        return Memory(self.store, refuse, refuse)

    @cached_property
    def waits(self) -> dict[str, LS.Wait]:
        return LS.waits(self.st)

    @cached_property
    def answering(self) -> frozenset[str]:
        """The rows that answer for a support that open rows wait for."""
        waited = SU.waited(self.st, self.mp)
        return frozenset(s["by"] for s in SU.standing(self.st) if s["id"] in waited and s.get("by"))

    @cached_property
    def revising(self) -> dict[str, dict]:
        return revising_findings(self.st)

    @cached_property
    def cleanup(self) -> dict[str, tuple[dict, ...]]:
        return cleanup_by_row(self.st)

    @cached_property
    def held(self) -> AC.Held:
        return AC.Held(self.st, self.mp)

    @cached_property
    def tries(self) -> CT.Tries:
        return CT.tries(self.st, self.mp, self.store.projected(CVES))

    def cves(self, si: str) -> list[dict[str, str]]:
        """The CVEs untried on the host whose try is row `si`'s."""
        return [f for f in untried_cves(self.st, self.mp, si) if self.tries.owes(si, f["id"])]

    @cached_property
    def left_on(self) -> dict[str, list[dict]]:
        """The cleanup items recorded on each row, those no longer owed included."""
        out: dict[str, list[dict]] = {}
        for x in self.st.get("cleanup") or ():
            out.setdefault(x.get("scope_item") or "", []).append(x)
        return out

    @cached_property
    def gated(self) -> GatedRows:
        return GatedRows(self.st)


class _Row:
    """Row `si` in `read`: the facts the conditions of `KINDS` share, most of them read once and when first asked
    for."""

    def __init__(self, read: Read, si: str, order: StepOrder) -> None:
        self.read, self.si, self.order = read, si, order
        self.row: Mapping[str, Any] = read.rows.get(si) or {}
        self.h: dict = read.handlers.get(si) or {}
        self.done = LC.done(self.row)

    # ---- what is queued and in course

    @cached_property
    def _memory(self) -> TargetMemory:
        return TargetMemory(draft=None, _reader=lambda: SG.entry(self.read.st, self.si),
                            _recorded=lambda: kept_in(self.read.st, self.si))

    @cached_property
    def queued(self) -> Launch | None:
        return self._memory.queued

    @cached_property
    def waited(self) -> bool:
        """The last hand-back waited for an account, a session, a port or another row's decision."""
        return self.si in self.read.waits

    @cached_property
    def unplanned(self) -> bool:
        """Nothing is queued, and the last stage of the row's own has ended."""
        return plan_owed(self.queued, self.h)

    @cached_property
    def unbegun(self) -> bool:
        """No stage of the row's own began, and none is queued."""
        return self.queued is None and not self.h.get("objective") and not SR.course(self.h)

    @cached_property
    def again(self) -> bool:
        return self.unplanned and runs_again(self.h, self.row)

    @cached_property
    def told(self) -> bool:
        """The stage in course has a decided gate or an item its next session has not read."""
        read, aside = self.read, SR.aside(self.h) is not None
        return (aside or bool(SR.course(self.h))) and IB.due(read.st, read.store, self.si, read.lasting, aside)

    def asker(self, stage: Launch | None = None) -> Asker:
        """Who asks for a start of `stage`, or of the stage in course when None. A stage that settles the row's work
        asks as `SETTLING`, which is still admitted once the run settles."""
        aside = SR.aside(self.h) if stage is None else None
        names = stage.cleanup if stage is not None else self.read.memory.stage_start(self.h).get("cleanup") or ()
        settles = (aside in ("repair", "revise", "consolidation") or aside == "owed" and bool(self.left)
                   or self.read.terms.removes_cleanup and (
                       aside == "cleanup" or bool(names) and not set(names).isdisjoint(self.cleanup_ids())))
        return Asker.SETTLING if settles else Asker.STAGE

    # ---- what it owes to other rows

    @cached_property
    def repairs(self) -> bool:
        """Rows wait for a support that this one answers for, as a look since the row's last session showed: what that
        session did is known."""
        return self.si in self.read.answering and (
            self.read.store.log.scoped(self.si, ("handler.return",)) or {"seq": 0})["seq"] <= self.read.looked

    # ---- what it owes to the records

    @cached_property
    def left(self) -> list[OB.Owed]:
        return OB.owed(self.read.st, self.read.mp, self.si, self.read.held)

    @cached_property
    def revisions(self) -> bool:
        """A finding held `revise` waits for the row's revise stage."""
        noted = {n.file for n in kept_in(self.read.st, self.si).revise_notes}
        return bool(noted & self.read.revising.keys() or self.lost)

    @cached_property
    def lost(self) -> dict[str, dict]:
        """The findings held `revise` whose note the row does not hold and no revise stage of this run took, by file.
        The operator's send-back leaves one, and so does a stage that never handed the draft back."""
        read = self.read
        mine = {file: f for file, f in read.revising.items() if f.get("scope_item") == self.si}
        if not mine or LC.review_outstanding(self.row):
            return {}
        kept = kept_in(read.st, self.si)
        noted = {n.file for n in kept.revise_notes} | {basename(d) for d in kept.drafts}
        noted |= {basename(d["draft"]) for d in read.st.get("drafts") or () if d.get("owed")}
        return {file: f for file, f in mine.items() if file not in noted and not self._revised(finding_key(f))}

    def _revised(self, key: str) -> bool:
        since = max(self.read.store.projected(FD.DRAFTS).review(key) or 0, self.read.run_start)
        return self._ran(since, lambda e: bool(e.get("revise")), lambda e: e.get("ending") != ENDED_CANCELLED)

    def _ran(self, since: int, start: Callable[[dict], bool], end: Callable[[dict], bool]) -> bool:
        """Whether a session the row started after `since`, whose spawn passes `start`, came to a return that passes
        `end`."""
        taken = False
        for e in self.read.store.log.tail(since, ("handler.spawn", "handler.return"), scope_item=self.si):
            if e["kind"] == "handler.spawn":
                taken = start(e)
            elif taken and end(e):
                return True
        return False

    # ---- the end of its work

    @cached_property
    def ended(self) -> str | None:
        """What ended the row's work, None while nothing did or while something gives it a stage of its own again."""
        read, st, si = self.read, self.read.st, self.si
        if self.again or SG.entry(st, si) is not None:
            return None
        if self.unbegun and not self.begins:
            why = f"lead {TR.lead_id(self.row['track'])} was settled or ruled out before a stage of this row's own began"
        elif not self.unplanned or LC.state(self.row) == LC.UNTOUCHED:
            return None
        elif self.row.get("carried_verdict"):
            why = "its hand-back's verdict was carried and no stage is due — its work is done"
        elif (left := read.left_on.get(si)) and LN.removed(left, self._last_cleanup):    # a stage names its row's items
            why = "no item its cleanup stage removes is owed any more and no stage is due — its work is done"
        elif LC.state(self.row) != LC.REVISIT and FC.spent(st, si, read.mp):     # a revisit is owed its stage
            why = ("none of its facets is left to try, each closed or waiting for a dead end's condition, and no stage is "
                   "due — its work is done")
        elif (n := self.row.get("unplanned", 0)) > P.RETRIES:
            why = f"{n} endings in a row left it no plan and the planner staged none — its work is exhausted"
        else:
            return None
        if self.asked or any(k in self.order.taken and KINDS[k].owes(self) for k in ("cve", "facets")):
            return None
        return None if IB.gates(st, read.store.projected(GT.HISTORY), si, None, aside=False) else why

    @cached_property
    def _last_cleanup(self) -> Collection[str]:
        """The items to remove that the last hand-back named for its next stage, else those of the row's last stage."""
        return ((self.left_by or {}).get("next_cleanup")
                or self.read.memory.stage_start(self.h, own=True).get("cleanup") or ())

    @cached_property
    def asked(self) -> bool:
        """What a hand-back of the row is blocked on is unanswered."""
        return bool(GT.unanswered_asks(self.read.st, self.si))

    @cached_property
    def steered(self) -> bool:
        """A steer waits unread since the row's own stage ended. The planner's does not count: it reopens no ended
        work."""
        st, si = self.read.st, self.si
        return self.unplanned and any(st["steers"][it.ref - 1]["actor"] != "planner"
                   for it in IB.untold(st, self.read.store, si, SR.marker(st, si)) if it.kind == IB.STEER)

    @cached_property
    def reviewable(self) -> bool:
        """The ended row owes no record and no revision, and no steer is unread."""
        return self.ended is not None and not self.steered and not self.left and not self.revisions

    @cached_property
    def unjudged(self) -> bool:
        """The row carries a verdict that owes its review, where the kind of work takes one."""
        return "review" in self.order.taken and bool(self.row.get("carried_verdict")) and not self.judged

    @property
    def settled(self) -> bool:
        """The ended row owes no record, no revision and no review: what is left of it is its close."""
        return self.reviewable and not self.unjudged

    @cached_property
    def judged(self) -> bool:
        """The verdict the row carries owes no review: a reviewer judged the hand-back that carried it, or the operator
        denied the family gate that named that hand-back and the review settled without a reviewer since."""
        store, si = self.read.store, self.si
        returned = store.projected(SESSIONS).last_carrying(si)
        last = store.log.scoped(si, ("coverage.review",))
        if not returned or last is not None and last.get("returned") == returned:
            return True
        steps = {g["next_step"] for g in store.projected(GT.HISTORY).denied(handler=si)
                 if GK.FAMILY.of(g) and GK.named_return(g) == returned}
        denied = False
        for e in store.log.tail(returned, ("gate.decide", "coverage.set"), scope_item=si) if steps else ():
            if e["kind"] == "gate.decide":
                denied = denied or (e["status"] == "denied" and e.get("next_step") in (None, *steps))
            elif e.get("review") == "done" and denied:
                return True
            elif e.get("review") == "in_review":
                denied = False
        return False

    @cached_property
    def closable(self) -> bool:
        hold = close_hold(self.read.st, self.read.mp, self.si)
        return not (hold.left or hold.alone)

    # ---- facets, cleanup

    @property
    def working(self) -> bool:
        return self.read.phase == GL.WORKING

    @cached_property
    def open_facets(self) -> bool:
        return bool(FC.to_work(self.read.st, self.si, self.read.mp))

    @cached_property
    def begins(self) -> bool:
        """The row's first stage has work. A lead's row owes none once its lead was settled or ruled out elsewhere."""
        return TR.works_host(self.row) or self.open_facets

    def cleanup_ids(self) -> list[str]:
        return [str(x.get("id")) for x in self.read.cleanup.get(self.si, ())]

    @cached_property
    def owes_cleanup(self) -> bool:
        """The row holds items to remove while the run settles. The stage the coordinator derives for them comes to its
        end at most once a run. A stage queued on an open row that names one of them runs all the same."""
        read = self.read
        if read.phase != GL.SETTLING or not read.terms.removes_cleanup or not (owed := self.cleanup_ids()):
            return False
        return (not self.done and self.queued is not None and not set(owed).isdisjoint(self.queued.cleanup)
                or not self._ran(read.run_start, lambda e: aside_kind(e) == "cleanup",
                                 lambda e: e.get("cause") == "work"))

    # ---- the waits

    @cached_property
    def left_by(self) -> dict | None:
        """The record that left the row with nothing in course, else the one that opened the row."""
        return W.left_by(self.read.store, self.si)

    @cached_property
    def staged(self) -> dict | None:
        """The newest `coverage.stage` of the row, the planner's or the operator's, recorded after `left_by`."""
        rec, answer = self.left_by, self.read.store.log.scoped(self.si, ("coverage.stage",))
        return answer if rec is not None and answer is not None and answer["seq"] > rec["seq"] else None

    @cached_property
    def awaited(self) -> dict | None:
        """The record whose reading by the planner the row awaits. The wait ends with a stage written or begun, a turn
        that read the record, or the bound, but an open stage card of the planner's holds the row past the last two."""
        read, rec = self.read, self.left_by
        if not read.terms.directed or rec is None or int(self.h.get("marker") or 0) > rec["seq"]:
            return None
        if self.staged is not None:
            return None
        since = rec["ts"]
        if rec["kind"] in (*W.MADE, W.MEMORY):
            if TR.is_track(self.row):
                return None                          # a child row's first stage is its own: no reading changes it
            since = max(since, read.began)
        waited = seconds_since(since, read.now)
        bound = waited is not None and waited < DR.READING_WAIT_S
        return rec if bound and W.position(read.store).seen_to < rec["seq"] or self.si in read.carded else None

    @property
    def came_to(self) -> StageRead | None:
        """What the planner's reading of `left_by` came to, for the start that begins the row's next stage: the stage
        written since, `none` while no planner directs, `turn` for a turn that said nothing of the row, or `timeout`."""
        read, rec, answer = self.read, self.left_by, self.staged
        if rec is None:
            return None
        if (answer is not None and answer["how"] != "clear"
                and not SR.undirected(SR.since(read.st), answer["actor"], answer["seq"])):
            return _READ[answer["how"]]
        if not read.terms.directed:
            return "none"
        if W.position(read.store).seen_to >= rec["seq"]:
            return "turn"
        return "timeout" if read_first(read.terms.by_card, rec) else None

    def reading(self) -> Wait | None:
        return "reading" if self.awaited is not None else None

    def saved(self) -> Wait | None:
        """The wait of the row's saved stage. One a hand-back named waits only where the planner's answer is a card, or
        while such a card is open."""
        by_card = self.read.terms.by_card or self.si in self.read.carded
        return "reading" if self.awaited is not None and read_first(by_card, self.awaited) else None

    def ruling(self) -> Wait | None:
        return "ruling" if self.ended is None and FC.waits_for_ruling(self.read.st, self.si, self.read.mp) else None

    def running(self) -> Wait | None:
        return "run" if self.ended is None and FC.waits_for_run(self.read.st, self.si, self.read.mp) else None

    def answer(self) -> Wait | None:
        return "answer" if self.asked else None


_READ: Mapping[str, StageRead] = {"keep": "kept", "amend": "amended", "replace": "replaced"}


@dataclass(frozen=True)
class Kind:
    """One kind of step. `launch` is None for one the close pass takes. A start that `goes_on` begins no stage, and one
    of kind `aside` leaves the row's own stage alone. `producer` names who produced a stage no record wrote."""
    owes: Callable[[_Row], bool]
    launch: Callable[[Coordinator, str], Launch | None] | None
    waits: tuple[Callable[[_Row], Wait | None], ...] = ()
    asker: Asker | None | Callable[[_Row], Asker] = Asker.STAGE
    aside: SetAside | None = None
    goes_on: bool = False
    producer: Producer | None = None


_READING, _SAVED = (_Row.reading,), (_Row.saved,)
SETTLING = Asker.SETTLING

KINDS: Mapping[StepKind, Kind] = {
    "repair": Kind(lambda r: r.repairs, lambda c, si: RE.stage(c, si), asker=SETTLING, aside="repair"),
    # an owed-records stage in course that has something to read goes on in their place
    "records": Kind(lambda r: bool(r.left) and not r.revisions and not (SR.aside(r.h) == "owed" and r.told),
                    lambda c, si: ST.owed_launch(si, OB.owed_by(c.store, si)), asker=SETTLING, aside="owed"),
    "waited": Kind(lambda r: r.waited and r.queued is not None, lambda c, si: c.memory.m(si).queued, _SAVED),
    "told": Kind(lambda r: r.told, lambda c, si: ST.COURSE, asker=_Row.asker, goes_on=True),
    "revise": Kind(lambda r: r.revisions and (not r.done or not LC.review_outstanding(r.row) and (
        not TR.is_container(r.read.st, r.si) or "consolidated" in r.row)),
        lambda c, si: ST.revise_stage(c, si), asker=SETTLING, aside="revise", goes_on=True),
    "directed": Kind(lambda r: r.queued is not None and not r.waited, lambda c, si: c.memory.m(si).queued, _SAVED),
    "course": Kind(lambda r: r.queued is None and bool(SR.course(r.h)), lambda c, si: ST.COURSE, _READING, goes_on=True),
    "again": Kind(lambda r: r.again, lambda c, si: ST.own_stage(c, si), _READING, producer="replacement"),
    "first": Kind(lambda r: r.unbegun and r.begins, lambda c, si: ST.first_stage(c, si), _READING, producer="first"),
    "cve": Kind(lambda r: r.unplanned and r.working and bool(r.read.cves(r.si)),
                lambda c, si: ST.cve_stage(c, si), _READING, producer="cve"),
    "facets": Kind(lambda r: r.unplanned and r.working and r.open_facets,
                   lambda c, si: ST.facets_stage(c, si), _READING, producer="facets"),
    "review": Kind(lambda r: r.reviewable and r.unjudged, None, _READING, Asker.REVIEW),
    "close": Kind(lambda r: r.settled and r.closable, None, _READING, None),
    "retry": Kind(lambda r: r.unplanned and not r.again and (r.ended is None or r.steered),
                  lambda c, si: ST.own_stage(c, si), (*_READING, _Row.ruling, _Row.running, _Row.answer),
                  producer="replacement"),
    "consolidation": Kind(
        lambda r: r.done and r.read.closes_out and P.consolidation_owed(r.read.st, r.si, r.read.store.instances),
        lambda c, si: ST.consolidation_stage(c, si), asker=SETTLING, aside="consolidation"),
    "cleanup": Kind(lambda r: r.owes_cleanup, lambda c, si: ST.cleanup_stage(c, si), asker=SETTLING, aside="cleanup"),
}


def _step(r: _Row, kind: StepKind) -> Step | None:
    k = KINDS[kind]
    if not k.owes(r):
        return None
    waits: Wait | None = next((w for wait in k.waits if (w := wait(r)) is not None), None)
    return Step(kind, waits, k.asker(r) if callable(k.asker) else k.asker,
                r.came_to if waits is None and k.launch is not None else None)


def waived(store: EventStore, si: str) -> bool:
    """Whether the operator set aside what finished row `si` owes, by cancelling its last session or denying its
    hold."""
    history = store.projected(GT.HISTORY)
    since = (store.log.scoped(si, ("handler.spawn",)) or {"seq": 0})["seq"]
    end, g = store.log.scoped(si, ("handler.end",)), history.latest(si).get(si)
    return (end is not None and end["how"] == "cancel" and end["seq"] > since
            or g is not None and GT.holds(g) and g["status"] == "denied"
            and since < (history.decided_at(si, g["next_step"]) or 0))


def _stands_still(r: _Row) -> bool:
    """Finished row `r` starts nothing: a gate holds it or a step of it, no handler works it (`tracking.no_handler`), or
    the operator waived what it owes."""
    st, si = r.read.st, r.si
    if LC.row_held(st, r.row) or si in r.read.gated:
        return True
    host = TR.host_of(si)
    if RW.container(host) == "cidr" or r.read.terms.by_inventory and (RW.container(host) or RW.container_kind(st, host)) is not None:
        return True
    return waived(r.read.store, si)


ENDINGS: frozenset[StepKind] = frozenset(kind for kind, k in KINDS.items() if k.launch is None)     # the close pass's


def _owes(read: Read, row: str, order: StepOrder, kinds: Collection[StepKind]) -> Iterator[Step]:
    r = _Row(read, row, order)
    if row in read.running or TR.hostless(read.st, row):
        return
    steps = (s for k in order.taken if k in kinds and (not r.done or KINDS[k].aside in LN.KEEPS)
             and (s := _step(r, k)) is not None)
    if not r.done:
        yield from steps
    elif (first := next(steps, None)) is not None and not _stands_still(r):
        yield first
        yield from steps


def owed(read: Read, row: str, order: StepOrder) -> Iterator[Step]:
    """The steps coverage row `row` owes, in `order`, each read as it is asked for. A row whose session runs owes none,
    nor does a picked host's row, which only a scout works."""
    return _owes(read, row, order, KINDS)


def starts(read: Read, row: str, order: StepOrder) -> Iterator[Step]:
    """The steps of row `row` that run a handler and that the run's phase and depth allow, those that wait included."""
    return (s for s in _owes(read, row, order, KINDS.keys() - ENDINGS)
            if s.asker is not None and HD.refuses(read.lasting, s.asker) is None)


def step(read: Read, row: str, order: StepOrder) -> Step | None:
    """The step allocation starts on row `row`: the first of `starts` that does not wait."""
    return next((s for s in starts(read, row, order) if s.waits is None), None)


def asker(read: Read, row: str, order: StepOrder, stage: Launch | None = None) -> Asker:
    """Who asks for a start of row `row` that runs the queued `stage`, or goes on with the stage in course when None."""
    return _Row(read, row, order).asker(stage)


def ending(read: Read, row: str, order: StepOrder) -> Step | None:
    """The step the close pass takes on row `row`: its review or its close, whichever it owes first, once that waits for
    nothing. While the run's phase starts no review, a row that owes one stays open."""
    s = next(_owes(read, row, order, ENDINGS), None)
    return s if s and s.waits is None and (s.asker is None or HD.refuses(read.lasting, s.asker) is None) else None


def awaited(read: Read, row: str, order: StepOrder) -> dict | None:
    """The record whose reading by the planner row `row` awaits, None when some step of it can start without."""
    rec = _Row(read, row, order).awaited
    return rec if rec is not None and step(read, row, order) is None else None


def lost_revisions(read: Read, row: str, order: StepOrder) -> dict[str, dict]:
    """The findings of row `row` held `revise` that it still owes and holds no note of, by draft file."""
    return _Row(read, row, order).lost


def ended(read: Read, row: str, order: StepOrder) -> str | None:
    """What ended the work of open row `row`, in words, None while nothing did."""
    r = _Row(read, row, order)
    return None if r.done or row in read.running else r.ended


def verdict_owed(read: Read, row: str, order: StepOrder) -> bool:
    """Whether ended row `row` carries a verdict that owes its review, also when something else holds its close."""
    r = _Row(read, row, order)
    return not r.done and row not in read.running and r.unjudged and r.ended is not None and r.awaited is None
