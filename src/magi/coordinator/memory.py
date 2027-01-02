"""What the coordinator remembers of each row between ticks, the session a row's next start would resume, and the one
write of a row's next stage (`Memory.queue`).

A row's `target.memory` record holds the counters and marks that nothing else in the ledger tells, and is read from the
ledger each time. A transition changes a draft of it and records the draft with its own events in one decision, so a
coordinator restarted at any record reads what the live one does.

What a session charges its row is counted when it ends. A start that no session ran, and a session that ended for a
cause other than the work's, therefore leave nothing to give back."""
from __future__ import annotations

import contextlib
from collections.abc import Callable, Collection, Iterator, Mapping, Sequence
from dataclasses import dataclass, field, replace
from typing import Any, Literal

from pydantic import ConfigDict

from magi.clock import utc_stamp
from magi.engagement.profile import StepKind
from magi.mcp import results as R
from magi.runtime.ending import Ending, WorkResult
from magi.state import EventStore
from magi.state import changes as CH
from magi.state import staged as SG
from magi.state import steers as SR
from magi.state.fold.handlers import aside_over, session_spent
from magi.state.listeners import ListenerPurpose
from magi.state.models import (
    KEPT_LIVE_MAX,
    MEMORY_FREE_TEXT,
    MEMORY_LIST_MAX,
    MEMORY_TEXT_MAX,
    KeptStage,
    Limit,
    ReviseNote,
    SetAside,
    StageEntry,
    StageRead,
    TargetMemoryKept,
)
from magi.state.rows import find
from magi.state.standing import PLANNER, limit_lines
from magi.state.store import Written
from magi.state.text import cut
from magi.state.triggers import HARNESS as HARNESS_ACTOR

STALL_KEPT = 5                               # the stalled stages' objectives a row's memory keeps

STAGE_STOP = "objective met or exhausted"     # the stop condition of a queued stage that names none

# a stage in course: its objective, its stop condition and the position that identifies it (`Launch.authored`)
type Course = tuple[str | None, str | None, int | None]


@dataclass(frozen=True)
class Launch:
    """One handler start. It carries no decision of a gate and no steer: the session's own read of its inbox tells
    those."""
    objective: str
    stop: str
    skill: str | None = None                            # None: the stage in course's
    refs: tuple[str, ...] = ()
    cleanup: tuple[str, ...] = ()                       # the loose ends a stage names that does nothing but remove them
    authored: int | None = None                         # the position its record came after; None: no record wrote it
    facets: tuple[str, ...] = ()                        # those of the row the stage works
    limits: tuple[Mapping[str, str], ...] = ()          # each a `models.Limit`; every fresh session of it reads them
    revises: tuple[ReviseNote, ...] = ()                # the notes a revise stage answers
    needs_gui: bool | None = None                       # None: as the stage in course (`Memory.needs`)
    needs_port: ListenerPurpose | None = None
    kind: StepKind | None = None                        # the row of `owed.KINDS` it starts by
    read: StageRead | None = None                       # what the planner's reading came to

    def to_entry(self, needs_gui: bool, needs_port: ListenerPurpose | None, *,
                 by: Literal["planner", "coordinator", "operator"]) -> StageEntry:
        """This launch as the entry of its row's next stage, asked for `by`, its texts cut to the entry's bounds."""
        return StageEntry(
            by=by, objective=self.objective[:MEMORY_TEXT_MAX],
            stop_condition="" if self.stop == STAGE_STOP else self.stop[:MEMORY_TEXT_MAX],
            skill=self.skill[:MEMORY_TEXT_MAX] if self.skill else None,
            refs=[x[:MEMORY_TEXT_MAX] for x in self.refs[:MEMORY_LIST_MAX]],
            cleanup=[x[:MEMORY_TEXT_MAX] for x in self.cleanup[:MEMORY_LIST_MAX]],
            needs_gui=needs_gui, needs_port=needs_port, at=self.authored,
            facets=list(self.facets), limits=[Limit(**x) for x in self.limits])

    @classmethod
    def from_entry(cls, e: Mapping[str, Any]) -> Launch:
        """The launch that entry `e` holds."""
        return cls(e["objective"], e.get("stop_condition") or STAGE_STOP, skill=e.get("skill"),
                   refs=tuple(e.get("refs") or ()), cleanup=tuple(e.get("cleanup") or ()),
                   authored=e.get("at"), facets=tuple(e.get("facets") or ()), limits=tuple(e.get("limits") or ()),
                   needs_gui=bool(e.get("needs_gui")), needs_port=e.get("needs_port"), kind="directed")


def class_reason(aside: SetAside | None) -> str:
    """The wake reason that a pick's stage class reads. It is `revise` for every start of a revision, so that the
    revision keeps its class, its binding and its parked session."""
    return "revise" if aside == "revise" else "stage"


def same_text(a: str | None, b: str | None) -> bool:
    """Whether two texts are the same within the length a record keeps, so that a launch read back is still its
    stage."""
    return (a or "")[:MEMORY_TEXT_MAX] == (b or "")[:MEMORY_TEXT_MAX]


def starts_again(objective: str, authored: int | None, course: Course) -> bool:
    """Whether a start is one of the stage `course`. A stage that a record wrote is known by its position (`authored`),
    any other by its text."""
    if authored is not None or course[2] is not None:
        return authored == course[2]
    return course[0] is not None and same_text(objective, course[0])


def _same_entry(e: Mapping[str, Any], entry: StageEntry) -> bool:
    """Whether snapshot entry `e` holds the stage `entry` already, what the planner's answer made of it left aside."""
    asked = {k: v for k, v in e.items() if k not in ("read", "amended", SG.DEFAULT)}
    return asked == SG.build(e["scope_item"], entry, e["after_seq"], e["ts"])


@dataclass(frozen=True)
class SessionRef:
    """The backend session a row's next start would resume, as the ledger holds it."""
    id: str | None = None           # None: there is none to resume
    binding: str | None = None
    retired: bool = False
    context_used: int | None = None
    context_size: int | None = None
    ended: str | None = None        # what ended it for good, of a session no start resumes
    fixed_prompt: int = 0           # in tokens, 0 when not measured


def stored_session(store: EventStore, si: str) -> SessionRef:
    """The session that row `si`'s next start would resume. One whose stage is over, or whose ending keeps no session,
    is resumed no more; one that was cut is, whoever cut it."""
    with store.pinned():
        h = SR.handler(store.state, si)
        if not (sid := h.get("session_id")):
            return SessionRef()
        back = store.log.scoped(si, ("handler.return",)) or {}
        row = store.runs.session_for(sid) or {}
    retired, ended = bool(row.get("retired")), None
    if session_spent(h):
        ended = "its stage is spent: no session of it is resumed"
    elif aside_over(h):
        ended = "its stage aside is done and the row's own stage goes on"
    elif back.get("session_id") == sid and (ending := back.get("ending")) is not None and (
            back.get("guardrail_blocked") or not Ending(ending).retain_session_reference(retired=retired)):
        ended = f"{'refusal' if back.get('guardrail_blocked') else ending} ends the stored session for good"
    if ended is not None:
        return SessionRef(retired=retired, ended=ended)
    return SessionRef(sid, h.get("binding"), retired, row.get("context_used"), row.get("context_size"),
                      fixed_prompt=row.get("fixed_prompt") or 0)


def kept_stage(objective: str, stop: str | None, needs: str | None = None) -> KeptStage:
    """A stage kept for a live target. Its objective and stop condition, on one line, identify it; `needs` is what its
    hand-back was blocked on."""
    need = cut(needs or "", MEMORY_TEXT_MAX)
    return KeptStage(stage=cut(objective + (f" — stop: {stop}" if stop else ""), MEMORY_TEXT_MAX), needs=[need] if need else [])


class Draft(TargetMemoryKept):
    """The kept memory of a row while a transition changes it."""
    model_config = ConfigDict(frozen=False)


@dataclass
class Review:
    """The part of a row's memory about its drafts: those not copied for review yet, the bindings that wrote them, and
    the pending revise notes, at most one per draft file."""
    mem: TargetMemory
    swept: int = 0          # the ledger position of the row's last sweep, in memory only

    @property
    def kept(self) -> TargetMemoryKept:
        return self.mem.kept

    def copied(self, seq: int) -> None:
        """A sweep at ledger position `seq` recorded the versions of the row's drafts. What the next one finds new was
        written by the sessions started after it."""
        self.kept.drafts, self.kept.draft_authors, self.swept = [], [], seq

    def written_by(self, binding: str | None) -> None:
        """A session on `binding` wrote the version that the next sweep records."""
        if binding and binding not in self.kept.draft_authors:
            self.kept.draft_authors.append(binding)

    def note_revise(self, file: str, gap: str) -> None:
        """Keep the note of the newest verdict on `file`, a `revise`, in place of the file's pending one."""
        self.drop_revise(file)
        self.kept.revise_notes = [*self.kept.revise_notes, ReviseNote(file=file, gap=gap)]

    def drop_revise(self, file: str) -> None:
        self.kept.revise_notes = [n for n in self.kept.revise_notes if n.file != file]

    def keep_revise(self, files: Collection[str]) -> None:
        self.kept.revise_notes = [n for n in self.kept.revise_notes if n.file in files]

    def answered(self, notes: Collection[ReviseNote]) -> None:
        """Drop the `notes` a revise stage was given. A newer note on the same file stays pending."""
        self.kept.revise_notes = [n for n in self.kept.revise_notes if n not in notes]


@dataclass
class TargetMemory:
    """What the coordinator keeps of one row between ticks, and what the end of its session changes in it. The row's
    next stage is its entry in the ledger; `queued` reads it."""
    draft: Draft | None = field(default_factory=Draft)      # None between two transitions of a row of the ledger
    review: Review = field(init=False)
    _reader: Callable[[], Mapping[str, Any] | None] | None = None       # reads the row's entry
    _recorded: Callable[[], TargetMemoryKept] = TargetMemoryKept        # reads the row's record

    def __post_init__(self) -> None:
        self.review = Review(self)

    @property
    def kept(self) -> TargetMemoryKept:
        """The draft of the transition in course, else a frozen view of the record as it stands: a change made outside a
        transition raises."""
        return self.draft if self.draft is not None else self._recorded()

    @property
    def queued(self) -> Launch | None:
        """The next stage queued for the row, whoever asked for it."""
        e = self._reader() if self._reader is not None else None
        return Launch.from_entry(e) if e is not None and e.get("objective") else None

    @staticmethod
    def own_again(handler_row: dict, start: Mapping[str, Any]) -> Launch | None:
        """The row's own stage, to begin again: the text of its handler row with what its first `start` names. None for
        a row that has had no stage of its own."""
        objective = handler_row.get("stage_objective") or handler_row.get("objective")
        if not objective:
            return None
        return Launch(objective, handler_row.get("stage_stop_condition") or handler_row.get("stop_condition")
                      or STAGE_STOP, skill=start.get("skill"), refs=tuple(start.get("refs") or ()),
                      cleanup=tuple(start.get("cleanup") or ()), authored=handler_row.get("authored"),
                      facets=tuple(handler_row.get("facets") or ()), limits=tuple(start.get("limits") or ()),
                      needs_gui=bool(start.get("needs_gui")), needs_port=start.get("needs_port"))

    @staticmethod
    def course(handler_row: Mapping[str, Any]) -> Course:
        """The row's own stage as its handler row records it: the text it began with, else that of its last session, for
        a stage whose spawn did not say what it `begins`."""
        if "stage_objective" in handler_row:
            return handler_row["stage_objective"], handler_row.get("stage_stop_condition"), handler_row.get("authored")
        return (handler_row.get("objective") or None, handler_row.get("stop_condition") or None,
                handler_row.get("authored"))

    def keep_live(self, kept: KeptStage) -> bool:
        """Keep a stage for the live target of the row's code instead of planning it here; whether the list changed. A
        stage kept again adds the prerequisites it does not hold yet."""
        same = next((k for k in self.kept.kept_live if k.stage == kept.stage), None)
        if same is not None:
            needs = [*same.needs, *(n for n in kept.needs if n not in same.needs)][-MEMORY_LIST_MAX:]
            if needs == same.needs:
                return False
            kept = KeptStage(stage=kept.stage, needs=needs)
        self.kept.kept_live = [*(k for k in self.kept.kept_live if k.stage != kept.stage), kept][-KEPT_LIVE_MAX:]
        return True

    @staticmethod
    def carry(launch: Launch, course: Course) -> Launch:
        """`launch`, which goes on with the stage `course`, as a fresh session runs it: with that stage's own text."""
        objective, stop, authored = course
        if not objective or objective == launch.objective:
            return launch
        return replace(launch, objective=objective, stop=stop or launch.stop, authored=authored)

    def escalated(self) -> None:
        """A start's pick took the escalation the row was owed, or none was owed."""
        self.kept.stuck = None

    def took_over(self) -> None:
        """A fresh session was told the calls of the stopped one. No later session is told them."""
        self.kept.stopped_work = None

    def charged(self) -> None:
        """A session of the row ended for the work's cause, which ends the harness's failures in a row."""
        self.kept.harness_streak = 0

    def reopened(self) -> None:
        """The row is released from a fault: every count of what stopped it starts again."""
        self.kept.errors = self.kept.fresh_no_progress = 0
        self.charged()
        self.pivoted()

    def pivoted(self) -> None:
        """The row's count of stages without progress starts again."""
        self.kept.stall_stages, self.kept.stall_objectives = 0, []

    def progressed(self, r: WorkResult, handler_row: dict, *, revision: bool) -> bool:
        """Count the end `r` of the row's session on its progress; whether it counted, which the stuck rule asks. The
        stage of a `revision` says nothing of the row's coverage, so it adds no hand-back without progress."""
        # A refusal, a cause other than the work's or a wait for a test account is no stall of the work: it leaves the
        # count of hand-backs as it was. A budget the hand-back calls spent adds none where a limit of the harness cut
        # the session.
        hb = r.handback or {}
        if r.cause == "work" and r.status is not Ending.PARKED:
            self.kept.fresh_no_progress += 1
        if r.gained:
            self.kept.fresh_no_progress = 0
            self.pivoted()
        counted = (r.status in (Ending.HANDBACK, Ending.RETIRED) and not r.refused and r.cause == "work"
                   and not (hb.get("waiting_for") and not revision))
        if counted:
            if r.gained:
                self.kept.no_progress = 0
            elif not (revision or (hb.get("coverage_verdict") == "exhausted_budget" and r.limiter is not None)):
                self.kept.no_progress += 1
                if r.status is Ending.HANDBACK:
                    self._stalled(handler_row)
        return counted

    def _stalled(self, handler_row: dict) -> None:
        """A hand-back ended the row's own stage with no progress. Its objective is kept for the `stall` gate's text."""
        k = self.kept
        k.stall_stages += 1
        k.stall_objectives = [*k.stall_objectives, cut(self.course(handler_row)[0] or "", MEMORY_TEXT_MAX)][-STALL_KEPT:]

    def handed_back(self, hb: Mapping[str, Any], binding: str) -> None:
        """Take the hand-back `hb` of the row's session on `binding`: its drafts join those not copied for review
        yet."""
        self.kept.errors = 0
        self.charged()
        if drafts := hb.get("drafts_pending"):
            self.review.written_by(binding)
            self.kept.drafts = list(dict.fromkeys([*self.kept.drafts, *drafts]))


def _row(st: Mapping[str, Any], si: str) -> dict:
    """The set fields of `si`'s `target_memory` row in snapshot `st`."""
    row = find(st.get("target_memory") or (), "scope_item", si) or {}
    return {k: v for k, v in row.items() if k != "scope_item"}


def kept_in(st: Mapping[str, Any], si: str) -> TargetMemoryKept:
    """What `si`'s memory record holds in snapshot `st`, for a reader that has the snapshot."""
    return TargetMemoryKept.model_validate(_row(st, si))


def rows_with(st: Mapping[str, Any], name: str) -> set[str]:
    """The rows whose memory has the field `name` of `TargetMemoryKept` set in snapshot `st`."""
    return {m["scope_item"] for m in st.get("target_memory") or () if name in m}


def _bounded(name: str, value: Any) -> Any:
    """The `value` of the kept field `name`, cut to the bound that `target.memory` takes."""
    if name == "kept_live":
        return value[-KEPT_LIVE_MAX:]
    if isinstance(value, list):
        value = value[:MEMORY_LIST_MAX]
        return [x[:MEMORY_TEXT_MAX] if isinstance(x, str) else x for x in value] if name in MEMORY_FREE_TEXT else value
    return value[:MEMORY_TEXT_MAX] if name in MEMORY_FREE_TEXT else value


def _when(ts: str, today: str) -> str:
    """The time of a ledger stamp `ts` in UTC, after its date when that is not `today` (`YYYY-MM-DD`)."""
    day, clock = ts[:10], f"{ts[11:16]} UTC"
    return clock if day == today else f"{day} {clock}"


PLANNER_HEAD = "Planner steer (authoritative; an operator steer outranks it):"
REPEATED = "repeated"     # a steer's mark in a read that shows it again, since no record says it was read
# the authors of a steer that is not the operator's
NOT_OPERATOR = ("coordinator", HARNESS_ACTOR, PLANNER)


def render_steers(steers: list[dict]) -> str:
    """The steers under one header per author, each with the time it was given. A block marker inside a text is defused,
    since nothing around it in a brief would say whose it is."""
    today = utc_stamp()[:10]
    groups = (("Operator steer (authoritative):", [s for s in steers if s["actor"] not in NOT_OPERATOR]),
              ("Coordinator steer (authoritative, from the planner):", [s for s in steers if s["actor"] == "coordinator"]),
              ("Harness attachment (from a ledger fact):", [s for s in steers if s["actor"] == HARNESS_ACTOR]),
              (PLANNER_HEAD, [s for s in steers if s["actor"] == PLANNER]))
    return R.unmarked("\n".join(f"{head}\n" + "\n".join(f"steer {s['scope_item']} ({_when(s['ts'], today)}"
                                                         f"{', ' + REPEATED if s.get(REPEATED) else ''}): {s['text']}"
                                                         + "".join(f"\n{x}" for x in limit_lines(s.get("limits") or ()))
                                                         for s in rows)
                                for head, rows in groups if rows))


def steer_blocks(steers: list[dict]) -> str:
    """`steers` as a running or resumed session reads them: the planner's in a block of its own, ahead of the others."""
    planner = [s for s in steers if s["actor"] == PLANNER]
    block = R.planner_block(render_steers(planner)) if planner else ""
    return "\n".join(x for x in (block, render_steers([s for s in steers if s["actor"] != PLANNER])) if x)


def stage_start(store: EventStore, handler_row: Mapping[str, Any], *, own: bool = False) -> Mapping[str, Any]:
    """The `handler.spawn` that began the stage aside in course, else (always with `own`) the row's last own stage, in
    course or ended. {} when no start of the row began one."""
    at = (not own and handler_row.get("aside_at")) or handler_row.get("marker")
    return next(iter(store.log.recorded_at([at])), {}) if at else {}


class Memory:
    def __init__(self, store, decide, log):
        self.mem: dict[str, TargetMemory] = {}
        self._store = store
        self._before = store.state["control"]["spawns_used"]     # the starts the ledger counted before this process's
        self.resumes = 0                   # this process's starts that `spawns` does not count, for the heartbeat
        self._decide = decide              # `Coordinator.decide`
        self._log = log

    def m(self, si: str) -> TargetMemory:
        """The memory of row `si`, made on its first read."""
        if (mem := self.mem.get(si)) is None:
            mem = self.mem[si] = TargetMemory(draft=None, _reader=lambda: SG.entry(self._store.state, si),
                                              _recorded=lambda: kept_in(self._store.state, si))
        return mem

    @property
    def spawns(self) -> int:
        """The starts of this process that count against --max-spawns: those that open a fresh session or begin a stage
        of their row's own. One withdrawn before its session opened stays counted."""
        return self._store.state["control"]["spawns_used"] - self._before

    def stage_start(self, handler_row: Mapping[str, Any], *, own: bool = False) -> Mapping[str, Any]:
        return stage_start(self._store, handler_row, own=own)

    def needs(self, si: str, launch: Launch, *, goes_on: bool = False) -> tuple[bool, ListenerPurpose | None]:
        """Whether a session of `launch` on row `si` needs a screen, and the purpose of the callback listener it needs.
        The listener of the stage in course goes on, because the row keeps its booking."""
        was = self.stage_start(SR.handler(self._store.state, si))
        gui = launch.needs_gui if launch.needs_gui is not None else goes_on and bool(was.get("needs_gui"))
        return gui, launch.needs_port or was.get("needs_port")

    def course(self, si: str, handler_row: Mapping[str, Any]) -> Course:
        """The stage in course on row `si`: the stage aside, whose text only its spawn records, else the row's own."""
        if SR.aside(handler_row) is not None and (e := self.aside_spawn(si)) is not None:
            return e["objective"], e["stop_condition"], None
        return TargetMemory.course(handler_row)

    def aside_spawn(self, si: str) -> dict | None:
        """The spawn that holds the text of the stage aside row `si`'s last session ran. A start that went on with a
        stage in course was sent a continuation instead of its text."""
        before = None
        while page := self._store.log.newest(("handler.spawn",), limit=1, before=before, scope_item=si):
            if page[0].get("why") != "course":
                return page[0]
            before = page[0]["seq"]
        return None

    def last_binding(self, si: str) -> str | None:
        return SR.handler(self._store.state, si).get("binding")

    def session(self, si: str) -> SessionRef:
        return stored_session(self._store, si)

    # ---- the record of a row's memory

    @contextlib.contextmanager
    def drafting(self, si: str) -> Iterator[TargetMemory]:
        """`si`'s memory with a draft of its record, which is dropped as the block ends, written or not."""
        mem = self.m(si)
        mem.draft = Draft.model_validate(_row(self._store.state, si))
        try:
            yield mem
        finally:
            mem.draft = None

    @contextlib.contextmanager
    def changing(self, si: str) -> Iterator[TargetMemory]:
        """A transition of `si`'s memory: the block changes `kept`, and its exit records what changed. A transition
        inside another of the same row is part of it, and a block that raises records nothing."""
        if (mem := self.m(si)).draft is not None:
            yield mem
            return
        with self.drafting(si):
            yield mem
            self.write(si)

    def changes(self, si: str, change: Callable[[TargetMemory], None]) -> list[dict]:
        """The events that record what `change` makes of `si`'s memory. Nothing changes until the caller writes them."""
        with self.drafting(si) as mem:
            change(mem)
            return self._events(si)

    def _events(self, si: str, *, text: bool = True) -> list[dict]:
        """The `target.memory` event of `si`'s draft, none when the record holds it already. `text=False` leaves out the
        free text; the stages kept for a live target stay, as each passed the secret gate before it was kept."""
        kept = self.m(si).kept.model_dump(exclude=None if text else MEMORY_FREE_TEXT)
        blob = {k: _bounded(k, v) for k, v in kept.items() if v or v == ""}
        return [] if blob == _row(self._store.state, si) else [{"kind": "target.memory", "scope_item": si, **blob}]

    def write(self, si: str, evs: Sequence[dict] = ()) -> bool:
        """`record` at the ledger's head; whether it was written, or there was nothing to write."""
        if not evs and not self._events(si):
            return True
        done = self.record(si, evs, self._store.head())
        return done is not None and not done.returned

    def record(self, si: str, evs: Sequence[dict], at: CH.Cursor) -> Written | None:
        """Write `evs` with the changed memory of row `si` in one decision at head `at`; None when the ledger refused
        it. A refused one is tried again without the memory's free text, which the secret gate may have refused."""
        changed = self._events(si)
        done = self._decide([*evs, *changed], at)
        if done is None and changed and (bare := self._events(si, text=False)) != changed:
            self._log(f"  {si}: target memory refused (reason on the REFUSED line above) — retrying with counters and flags only")
            if (done := self._decide([*evs, *bare], at)) is not None:
                for name in MEMORY_FREE_TEXT:
                    setattr(self.m(si).kept, name, getattr(TargetMemoryKept(), name))
        return done

    def queue(self, si: str, launch: Launch | None,
              by: Literal["planner", "coordinator", "operator"] = "coordinator") -> None:
        """Write `launch`, asked for `by`, as row `si`'s next stage, with the row's memory in one decision; None takes
        the entry out. An entry that the ledger refuses leaves the one before it."""
        snap = SG.entry(self._store.state, si)
        if launch is None:
            evs = [] if snap is None else [{"kind": "stage.set", "scope_item": si, "entry": None}]
        else:
            needs = self.needs(si, launch) if launch.needs_gui is None else (launch.needs_gui, launch.needs_port)
            entry = launch.to_entry(*needs, by=by)
            evs = ([] if snap is not None and _same_entry(snap, entry) else
                   [{"kind": "stage.set", "scope_item": si, "entry": entry.model_dump(exclude_defaults=True)}])
        with self.changing(si):
            self.write(si, evs)

