"""The life of a worker session, from its preflight to its closed sessions row, and that of a one-shot turn.

`Runtime` is the entry the coordinator, the CLI, the web and the tests program against. docs/architecture/sessions.md
follows a session through it. On every exit path, a cancelled task included:

- the session is closed, so that no agent process is left in the runner, and its transcript is copied;
- a sessions row that was opened is closed with what the session came to;
- the session's pod work is ended, unless a handler's row or the session's ending keeps it (`Ending.keep_pod_jobs`).

A handler's start and its return are recorded by the caller, never here.
"""
from __future__ import annotations

import asyncio
import contextlib
import hashlib
import secrets
from collections.abc import AsyncIterator, Callable, Collection, Sequence
from dataclasses import asdict, dataclass, field, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from magi.config import defaults as D
from magi.engagement.intake import unread_brief
from magi.engagement.models import Engagement
from magi.engagement.profile import OwnerProfile, WorkProfile
from magi.engagement.settings import effective_in
from magi.exec import side as SD
from magi.exec.scope import ScopeCheck
from magi.exec.service import POD_FAILURES, ExecService
from magi.mcp import registry
from magi.mcp.handback import summary_limit
from magi.mcp.hub import WorkerHub, running
from magi.mcp.results import UNAVAILABLE, skill_attachment
from magi.mcp.worker import WorkerContext, worker_context
from magi.pods.manager import PodManager
from magi.pods.provisioning import manifest, toolchains_text
from magi.skills.service import Open, SkillError
from magi.state import EventStore
from magi.state import capability as CP
from magi.state import facets as FC
from magi.state import gates as GT
from magi.state import progress as PG
from magi.state import standing as SDG
from magi.state import tracks as TR
from magi.state.rows import notes_files
from magi.state.runs import INTERRUPTED, WORKING
from magi.state.runs import opened as last_opened
from magi.state.views.spawn import cluster_brief, left_words, spawn_brief, stage_brief

from . import context_budget
from .base import (
    Driver,
    DriverError,
    NotStarted,
    PromptResult,
    ResumeFailed,
    RunnerUnavailable,
    SessionEvent,
    SessionSpec,
    TurnRefused,
    Usage,
    WorkerSession,
)
from .control import WorkerControl
from .ending import Ending, TurnOutcome, WorkResult, close, kept_text, non_answer, opening, raised, write_back
from .pi import CLOSE_TIMEOUT
from .plumbing import RuntimeBase, keep_served, keep_transcript
from .prompt import (
    DELIVERABLE,
    SCOUT_LEAD,
    STAGE_KINDS,
    bounded,
    build_continuation,
    build_first_message,
    build_system_prompt,
    roe_block,
    stage_continuation,
)
from .request import HandlerPart, HelperPart, Part, ReportPart, ReviewPart, ScoutPart, SessionRequest
from .runner_access import running_container
from .turnloop import (
    GUARD_POLL_S,
    TurnLimits,
    TurnLoop,
    _no_sink,
    _record_open_turn,
    _record_turn,
    prompt_turn,
)

REFUSAL_STREAK = 6           # REFUSED results in a row that end a session's turn: one wrap-up turn, then it retires
TOOL_ERROR_STREAK = 6        # magi-tool transport errors in a row that end the turn as an error
POLL_TIMEOUT_S = 600.0       # how long a turn that only polled or slept goes on
PLANNER_TURN_S = 600.0       # the deadline of a planner's turn over all its sessions, and of its one-shot call
REAP_TIMEOUT_S = 30.0        # one step on the pod around a session: the reap, the take-over, the notes file
# The longest pi's close runs, so that the session file is complete when it is copied.
CLOSE_WAIT_S = CLOSE_TIMEOUT
_CLOSING: set[asyncio.Task[None]] = set()       # closes and copies a cancelled caller left running
# The line of a handler session's first message that names the pod work it took over (`_take_over`).
TAKEN_OVER = ("Left running by this target's earlier sessions and yours now: {items}. Read them ({readers}) before "
              "you start that work again.")
_READERS = ("session_read", "job_tail")           # what reads that work: the line names those the session is served


def new_worker_id(store: EventStore, role: str) -> str:
    """A fresh worker id of `role`. The sessions table keys its rows by worker, so an id it holds is drawn again."""
    while True:
        wid = f"{role}-{secrets.token_hex(3)}"
        if store.runs.session_for_worker(wid) is None:
            return wid


def _not_stopped(stopping: Callable[[], bool] | None) -> None:
    """Raise `NotStarted` while the caller's stop holds. The driver reads it again right before its process starts."""
    if stopping is not None and stopping():
        raise NotStarted("the run is stopping: no session starts")


@dataclass(frozen=True)
class _Prep:
    """What `run_worker` resolves and checks before anything reaches the ledger."""
    eng: Engagement
    work: WorkProfile
    owner: OwnerProfile
    binding: dict
    store: EventStore
    wid: str
    driver: Driver
    runner: dict
    pod: str                  # the engagement's pod container
    brief: str                # brief.md itself while nobody read it (`intake.unread_brief`)
    cfg: dict                 # harness.yaml with the engagement's roles (`settings.Effective.cfg`): the role limits


@dataclass
class _Worker:
    """One `run_worker` call past its preflight, and how far its session got."""
    prep: _Prep
    eng_dir: Path
    request: SessionRequest
    binding: str
    limits: TurnLimits
    control: WorkerControl | None
    pass_due: Callable[[], None] | None
    stopping: Callable[[], bool] | None
    events: list[SessionEvent] = field(default_factory=list)
    ctx: WorkerContext | None = None
    session: WorkerSession | None = None
    row_open: bool = False                          # this call wrote the session's `working` row
    resumable: bool = False                         # the ending keeps the pod work up (`Ending.keep_pod_jobs`)
    notes: list[str | None] | None = None           # a handler's row's notes file before the first prompt (`_notes_state`)
    notes_untouched: bool = False                   # the session ended with that file as it found it, nothing appended
    before: PG.Evidence | None = None               # a handler's row's evidence as its session opened (`ending.close`)
    out: TurnOutcome = field(init=False)

    def __post_init__(self) -> None:
        resume = self.request.resume
        self.out = TurnOutcome(turns=0, status=Ending.NO_HANDBACK, err=None, last_text="",
                               session_id=resume.session_id if resume is not None else "", retire_why=None,
                               usage=Usage())

    def emit(self, e: SessionEvent) -> None:
        self.events.append(e)
        if self.request.on_event:
            self.request.on_event(e)

    async def end(self) -> None:
        """End the session on every exit path. A handler's pod work is left to its row's next session or a reap."""
        if self.control is not None:
            self.control.detach()
        if self.session is not None:
            reap = None if self.resumable or self.request.handler is not None else self.ctx
            await _end_session(self.eng_dir, self.prep.wid, self.session, self.emit, reap)

    def failed(self, e: BaseException) -> None:
        """Close the row of an interrupted or failed session with what it came to: no session leaves its row open."""
        err = _failure_note(e) if self.out.status is Ending.NO_HANDBACK else self.out.err
        control = self.control
        if control is not None:
            control.detach(err)
        if not self.row_open:
            return
        cut = isinstance(e, asyncio.CancelledError | KeyboardInterrupt)
        # a cancel is the harness's doing, unless the coordinator named its cut (`WorkerControl.cut`)
        ending, cause = (Ending.CANCELLED, "harness") if cut else raised(e)
        by = control if cut else None
        note = err or _failure_note(e)
        close(self.prep.store, WorkResult(
            self.prep.wid, self.request.role, self.binding, self.out.session_id, ending, None, Usage(), 0,
            f"interrupted: {note}", str(e) or note, limiter=by.cut_by if by is not None else None,
            cause=(by.cut_cause if by is not None else None) or cause,
            work_calls=self.ctx.budget.work_calls if self.ctx else 0), self.request.scope_item,
            INTERRUPTED if cut else ending.stored_status(retired=False), note=note[:200], before=self.before)

    def keep_tally(self) -> None:
        """Keep the session's tool calls and skill material in its sessions row. Call it once: the row adds the calls up
        over the parts of a resumed session."""
        if self.row_open and self.ctx is not None:
            tally = self.ctx.tally
            self.prep.store.runs.add_tool_results(self.prep.wid, calls=tally.calls, errored=tally.errored,
                                                  refused=tally.refused)
            self.keep_opened()

    def keep_opened(self) -> None:
        """Keep the skill material the session holds in its sessions row, where a resume reads it."""
        if self.ctx is not None:
            self.prep.store.runs.set_opened(self.prep.wid, sorted(((o.skill, o.ref) for o in self.ctx.opened),
                                                                  key=lambda p: (p[0], p[1] or "")))

    def not_started(self, e: NotStarted) -> WorkResult:
        """The result of a call the caller's stop ended before the backend started: nothing of it was recorded."""
        return WorkResult(self.prep.wid, self.request.role, self.binding, "", Ending.NOT_STARTED, None, Usage(), 0,
                          error=str(e))

    def write_back(self) -> WorkResult:
        """Close the session's row with its ending and its last hand-back."""
        ctx = self.ctx
        assert ctx is not None                          # the turn loop ran: the context exists
        retire = self.limits.retire
        if self.out.fixed_prompt is not None and retire.fixed != self.out.fixed_prompt:
            retire = replace(retire, fixed=self.out.fixed_prompt)
        return write_back(self.prep.store, self.out, worker_id=ctx.worker_id, role=ctx.role,
                          binding=self.binding,
                          scope_item=ctx.scope_item, handback=ctx.handbacks[-1] if ctx.handbacks else None,
                          retire=retire, events=self.events, journal=ctx.journal,
                          notes_untouched=self.notes_untouched, before=self.before)


async def _close_session(eng_dir: Path, worker: str, session: WorkerSession,
                         emit: Callable[[SessionEvent], None], *, wait: float) -> None:
    """Close the session within `wait` seconds, then copy its transcript. A failure of either is a status event."""
    task = asyncio.ensure_future(_close_and_keep(eng_dir, worker, session, emit, wait))
    _CLOSING.add(task)
    task.add_done_callback(_CLOSING.discard)
    await asyncio.shield(task)                  # a cancel of the caller leaves the copy to finish


async def _close_and_keep(eng_dir: Path, worker: str, session: WorkerSession,
                          emit: Callable[[SessionEvent], None], wait: float) -> None:
    try:
        await asyncio.wait_for(session.close(), timeout=wait)
    except TimeoutError:                        # the record may not be complete yet: never read before the close ends
        emit(SessionEvent("status", f"session close took over {wait:g}s: transcript not kept"))
        return
    except Exception as e:  # noqa: BLE001 - a close that failed has ended what it could; its record is still read
        emit(SessionEvent("status", f"session close failed: {e}"))
    try:                                        # every ending, a pause at a gate included
        await keep_transcript(eng_dir, worker, session)
    except Exception as e:  # noqa: BLE001 - a lost copy never fails the session
        emit(SessionEvent("status", f"session transcript not kept: {e}"))


def _keep_served(eng_dir: Path, spec: SessionSpec, session: WorkerSession, ctx: WorkerContext | None,
                 emit: Callable[[SessionEvent], None], limits: TurnLimits | None = None) -> None:
    """Keep what the session was started with beside its transcript. A write that fails is a status event."""
    read = ctx.in_force if ctx else None
    try:
        keep_served(eng_dir, spec, session.session_id, ctx.tools if ctx else (), ctx.reviews if ctx else (),
                    scope_at=read.scope_at if read else None, settings_at=read.settings_at if read else None,
                    limits=asdict(limits) if limits is not None else None)
    except Exception as e:  # noqa: BLE001 - a lost record never fails the session
        emit(SessionEvent("status", f"served record not kept: {e}"))


def _failure_note(e: BaseException) -> str:
    """The note an exception leaves on the session's row. A cancel has no message, so it is named here."""
    if isinstance(e, asyncio.CancelledError | KeyboardInterrupt):
        return "cancelled"
    return f"{type(e).__name__}: {e}".strip().rstrip(":")


async def _end_session(eng_dir: Path, wid: str, session: WorkerSession, emit: Callable[[SessionEvent], None],
                       reap: WorkerContext | None) -> None:
    """Close the session and, when `reap` gives the worker's context, end its pod work. Neither fails the worker."""
    await _close_session(eng_dir, wid, session, emit, wait=CLOSE_WAIT_S)
    if reap is not None:
        with contextlib.suppress(Exception):
            reaped = await asyncio.wait_for(asyncio.to_thread(SD.in_both, reap.exec, reap.aside, lambda ex: ex.reap_owner(wid)),
                                            timeout=REAP_TIMEOUT_S)
            if reaped:
                emit(SessionEvent("status", "reaped at session end: " + ", ".join(reaped)))


async def _take_over(ctx: WorkerContext, part: HandlerPart, emit: Callable[[SessionEvent], None]) -> str:
    """Give the session the pod work its row's earlier sessions left, and the jobs its stage is about; the line that tells
    it so, '' for none. When this fails the session runs on, and the work stays with its holders for the row's next
    session."""
    def taken(ex: ExecService) -> list[tuple[str, str]]:
        return [*(ex.take_over(froms, ctx.worker_id) if froms else ()),
                *(ex.take_over(owners, ctx.worker_id, jobs=jobs) if jobs else ())]
    try:
        froms, (owners, jobs) = list(part.takes_over(ctx.worker_id)), part.takes_jobs
        moved = (await asyncio.wait_for(asyncio.to_thread(SD.in_both, ctx.exec, ctx.aside, taken),
                                        timeout=REAP_TIMEOUT_S)) if froms or jobs else []
    except Exception as e:  # noqa: BLE001 - a failed take-over never fails the session
        emit(SessionEvent("status", f"pod work of this row's earlier sessions not taken over: {type(e).__name__}: "
                                    f"{e}"))
        return ""
    if not moved:
        return ""
    emit(SessionEvent("status", "took over from this row's earlier sessions: "
                      + ", ".join(f"{item} (from {who})" for item, who in moved)))
    return TAKEN_OVER.format(items=", ".join(item for item, _ in moved),
                             readers=", ".join(t for t in _READERS if t in ctx.tools))


async def _notes_state(ctx: WorkerContext, emit: Callable[[SessionEvent], None]) -> list[str | None] | None:
    """The sha256 of each spelling of a handler's notes file, None for a spelling that names no file. None in all for
    another role or when the pod could not be read: the session's return then says nothing of the file."""
    if ctx.role != "handler" or not ctx.scope_item:
        return None
    try:
        return await asyncio.wait_for(asyncio.to_thread(ctx.exec.digests, notes_files(ctx.scope_item)),
                                      timeout=REAP_TIMEOUT_S)
    except (*POD_FAILURES, TimeoutError) as e:
        emit(SessionEvent("status", f"notes file of {ctx.scope_item} not read: {type(e).__name__}: {e}"[:600]))
        return None


_NOTES_MARK = "<!-- magi-handback-notes "         # opens a section of the notes file the harness appended
_NOTES_END = "<!-- /magi-handback-notes -->"      # closes it


def _notes_section(ctx: WorkerContext, rec: dict) -> str | None:
    """A hand-back's `notes` and `summary` as a section of the notes file, None when it has neither. The opening marker
    holds a digest of the text, so that a resumed session appends each distinct hand-back once."""
    parts = [(k, str(rec.get(k)).strip()) for k in ("notes", "summary") if str(rec.get(k) or "").strip()]
    if not parts:
        return None
    body = "\n\n".join(f"**{k}**: {v}" for k, v in parts)
    digest = hashlib.sha256(body.encode()).hexdigest()[:16]
    return f"{_NOTES_MARK}{ctx.worker_id} {digest} -->\n## Hand-back {ctx.worker_id}\n\n{body}\n{_NOTES_END}\n"


def _holds(text: str, section: str) -> bool:
    """Whether notes file `text` holds `section` whole: a marker without its section's text does not count."""
    lines, want = text.splitlines(), section.splitlines()
    return any(lines[i:i + len(want)] == want for i, ln in enumerate(lines) if ln == want[0])


async def _sync_notes(w: _Worker, ctx: WorkerContext) -> bool:
    """Append a handler's hand-back, or the last text of a wrap-up turn without one, to a notes file it left untouched.
    True when the file then holds that text: the session's return must not say that the file was left behind."""
    if not (w.notes_untouched and w.notes is not None):
        return False
    if w.out.wrapup is not None and w.out.wrapup.kept_text:     # none beside a hand-back the session wrote
        # a hand-back passed the secret gate at its tool, this text passed none yet
        kept = kept_text(ctx.store, w.out.wrapup.kept_text, summary_limit(ctx.role))
        rec = {"notes": kept or ""}
    elif ctx.handbacks:
        rec = ctx.handbacks[-1]
    else:
        return False
    section = _notes_section(ctx, rec)
    if section is None:
        return False
    names = notes_files(ctx.scope_item or "")
    path = next((n for n, d in zip(names, w.notes) if d is not None), names[-1])

    def append() -> None:
        old = ""
        if any(d is not None for d in w.notes or ()):
            old = str(ctx.exec.read_file(path, limit=10**7))
        if _holds(old, section):
            return
        sep = "" if not old or old.endswith("\n\n") else ("\n" if old.endswith("\n") else "\n\n")
        ctx.exec.write_file(path, old + sep + section, worker_id=ctx.worker_id)

    try:
        await asyncio.wait_for(asyncio.to_thread(append), timeout=REAP_TIMEOUT_S)
    except Exception as e:  # noqa: BLE001 - the session's return stands
        w.emit(SessionEvent("status", f"notes file {path} not updated from the hand-back: {e}"[:600]))
        return False
    return True


def _of_role(part: Part) -> dict[str, Any]:
    """What `worker_context` is given of a request's role part."""
    match part:
        case HandlerPart():
            return {"no_helper": part.no_helper, "steer_poll": part.steer_claim, "planner_reads": part.planner_reads,
                    "gate_answer": part.gate_answer}
        case ReviewPart():
            return {"on_verdict": part.on_verdict, "reviews": part.reviews, "review_copies": part.copies,
                    "held_for": part.held_for}
        case ReportPart():
            return {"deliverables": part.deliverables, "report_text": part.report_text,
                    "on_deliverable": part.on_deliverable}
        case ScoutPart():
            return {"steer_poll": part.steer_claim, "reads": frozenset(part.hosts), "settles": part.assignment == SCOUT_LEAD}
        case HelperPart():
            return {}


def served(rt: RuntimeBase, runner: dict, ctx: WorkerContext) -> contextlib.AbstractAsyncContextManager[WorkerHub]:
    """A hub on a free port that serves `ctx`'s tools to a session on `runner` for the block."""
    bind, adv = rt.hub_endpoint(runner)
    return running(WorkerHub(ctx, bind, 0, advertise=adv))


class Runtime(RuntimeBase):
    """The two kinds of session the harness runs, a worker's (`run_worker`) and a one-shot turn's (`one_shot`)."""

    prompt_turn = staticmethod(prompt_turn)

    def turn_limits(self, role: str, *, cfg: dict | None = None) -> TurnLimits:
        """The turn limits of a `role` session under `cfg`, harness.yaml by default."""
        cfg = self.cfg if cfg is None else cfg
        return TurnLimits(turn_timeout=self.turn_timeout_for(role, cfg),
                          wrapup_timeout=self.wrapup_timeout,
                          max_turns=D.WORKER_MAX_TURNS, retire=context_budget.line(cfg, role),
                          refusal_streak=REFUSAL_STREAK,
                          idle_s=float(D.coordinator(cfg, "magi_idle_cancel_seconds")),
                          tool_error_streak=TOOL_ERROR_STREAK,
                          poll_timeout=POLL_TIMEOUT_S, poll_s=GUARD_POLL_S)

    def _preflight(self, eng_dir: Path, request: SessionRequest, binding_name: str) -> _Prep:
        """Resolve and check what the session needs. Both containers must be up before anything reaches the ledger."""
        part, handler = request.part, request.handler
        store = EventStore(eng_dir)
        eff = effective_in(store, self.cfg)
        if why := eff.refusal():
            raise DriverError(why)
        eng = eff.eng
        cfg = D.with_limits_of(eff.cfg, request.role, part.limits_of if isinstance(part, ReviewPart) else None)
        binding = self.binding(binding_name)
        wid = new_worker_id(store, request.role) if handler is None else handler.worker_id
        driver, runner = self.driver_for(binding, wid)
        pod = PodManager.container_for(eng)
        try:
            running_container(self.client, pod)
        except RunnerUnavailable as e:
            raise RunnerUnavailable(f"pod: {e} — `magi pod up` first") from None
        running_container(self.client, runner["container"])
        if handler is not None and not request.scope_item:
            raise DriverError("a handler needs --scope-item")
        return _Prep(eng, eff.work, eff.owner, binding, store, wid, driver, runner, pod, unread_brief(eng_dir), cfg)

    def _first_message(self, prep: _Prep, eng_dir: Path, emit: Callable[[SessionEvent], None],
                       request: SessionRequest, *, taken: str = "", tools: Collection[str] | None = None,
                       opened: set[Open] | None = None, planner: bool = False) -> str:
        """The session's first prompt: its assignment, or a continuation when it is resumed. The skill material in it is
        added to `opened`; material that does not load is a status line, never a failed start."""
        role, scope_item, handler, resume = request.role, request.scope_item, request.handler, request.resume
        objective, stop_condition = request.objective, request.stop_condition
        skill, skill_refs = request.skill, request.skill_refs
        extra = "\n\n".join(x for x in (request.assignment_extra, taken) if x)
        producer = handler.producer if handler is not None else None
        tools = registry.served(role) if tools is None else tools
        digest, tail = self._row_brief(prep, role, scope_item, facets=handler.facets if handler is not None else (),
                                       producer=producer, planner=planner)
        orders = "\n".join(prep.store.read(lambda st, _mp: SDG.resumed_lines(st, scope_item, planner=planner))
                           if resume is not None and scope_item else ())
        if resume is not None and resume.kind not in STAGE_KINDS:
            return build_continuation(resume.kind, objective, extra=extra, tail=tail, orders=orders)
        opened = set() if opened is None else opened
        has_spine = skill is not None and Open(skill) in opened
        spine = self._spine(skill, emit, opened) if skill and not has_spine else ""
        material = self._material(skill, skill_refs, emit, opened)
        if resume is not None:
            return stage_continuation(resume.kind, objective, stop_condition, producer=producer,
                                      extra=extra, orders=orders, skill=None if has_spine else skill,
                                      spine=spine, material=material, tail=tail)
        denials = (GT.recorded(prep.store, lambda h: h.denial_brief(prep.store.state, scope_item))
                   if role == "handler" and scope_item else "")
        tooling = ""
        if role in ("handler", "scout", "generator"):
            from magi.exec.inventory import tooling as _tooling
            tooling = _tooling(eng_dir, ExecService(prep.pod, client=self.client, soft_limit=60), container=prep.pod)
            if role == "handler" and scope_item and TR.row_kind(prep.store.state, scope_item) == TR.REPOSITORY:
                try:
                    chains = toolchains_text(manifest())
                except (OSError, ValueError) as e:
                    chains = ""
                    emit(SessionEvent("status", f"installable toolchains not listed: {type(e).__name__}: {e}"))
                tooling = "\n".join(t for t in (tooling, chains) if t)
        judged = isinstance(request.part, ReviewPart) and DELIVERABLE in request.part.kinds
        return build_first_message(role, scope_item, objective, stop_condition, skill=skill,
                                   port=handler.port if handler is not None else None, extra=extra,
                                   roe=roe_block(prep.eng, role, document=judged, tools=tools),
                                   brief=prep.brief, digest=digest, denials=denials, spine=spine, material=material,
                                   tooling=tooling, tools=tools, tail=tail)

    @staticmethod
    def _row_brief(prep: _Prep, role: str, scope_item: str | None, *, facets: Sequence[str],
                   producer: str | None, planner: bool) -> tuple[str, str]:
        """The ledger digest of a session on row `scope_item`, and the tail that names what the digest leaves out. Only
        a handler has a tail: its digest is its stage's brief, any other role's is the whole brief of the row."""
        if not scope_item:
            return "", ""
        if role != "handler":
            return prep.store.read(lambda st, mp: spawn_brief(
                FC.with_proofs(prep.store, CP.with_decisions(prep.store, st)), mp, scope_item, role, planner=planner,
                now=datetime.now(UTC))), ""
        cluster = cluster_brief(prep.store, scope_item, ScopeCheck.from_engagement(prep.eng, rules=prep.store).holds)
        counted = FC.stages_on(prep.store.log.tail(0, FC.STAGE_KINDS, scope_item=scope_item))[0]
        # the last hand-back's notes go whole to the stage it named, and to one whose producer is unknown
        digest, left = prep.store.read(lambda st, mp: stage_brief(
            FC.with_proofs(prep.store, CP.with_decisions(prep.store, st)), mp, scope_item, role, cluster, facets=facets,
            first=producer == "first",
            notes=producer in (None, "handback"), counted=counted, origins=prep.work.order.facets, planner=planner,
            now=datetime.now(UTC)))
        return digest, left_words(left)

    def _material(self, skill: str | None, refs: Sequence[str], emit: Callable[[SessionEvent], None],
                  opened: set[Open]) -> list[str]:
        """The stage's skill material the session does not hold yet, one block a file, each added to `opened`. A file
        that does not read has a line in its place."""
        opens, unknown = self.skills.opens(skill, refs)
        for name in unknown:
            emit(SessionEvent("status", f"skill reference {skill!r} {name!r} not inlined: no such reference "
                                        "and no such skill"))
        blocks = []
        for o in opens:
            if o in opened:
                continue
            try:
                blocks.append(skill_attachment(o.call, bounded(self.skills.read(o), o.call)))
                opened.add(o)
            except (SkillError, OSError, UnicodeDecodeError) as e:
                blocks.append(f"{UNAVAILABLE}{o.call}: {e}")
                emit(SessionEvent("status", f"skill material {o.call} not inlined: {e}"))
        return blocks

    def _spine(self, skill: str, emit: Callable[[SessionEvent], None], opened: set[Open]) -> str:
        """`skill`'s spine, added to `opened`; '' with a status line when it does not load."""
        try:
            spine = self.skills.load(skill)
        except Exception as e:  # noqa: BLE001
            emit(SessionEvent("status", f"skill spine {skill!r} not inlined: {e}"))
            return ""
        opened.add(Open(skill))
        return spine

    async def run_worker(self, eng_dir: Path, request: SessionRequest, binding: str, *,
                         control: WorkerControl | None = None, pass_due: Callable[[], None] | None = None,
                         stopping: Callable[[], bool] | None = None) -> WorkResult:
        """Run the session `request` names on `binding` to its end, or not at all if `stopping` holds before it starts.
        A call that ends or raises before the session opened leaves no sessions row to its caller."""
        try:
            prep = self._preflight(eng_dir, request, binding)
        except BaseException as e:
            if control is not None:
                control.detach(f"{type(e).__name__}: {e}")
            raise
        w = _Worker(prep, eng_dir, request, binding, self.turn_limits(request.role, cfg=prep.cfg), control,
                    pass_due, stopping)
        try:
            await self._serve(w)
        except NotStarted as e:
            return w.not_started(e)
        except BaseException as e:  # interrupted or failed: never leave the session row open
            w.failed(e)
            raise
        finally:
            w.keep_tally()
        return w.write_back()

    async def _serve(self, w: _Worker) -> None:
        """Run the session on a hub of its own: its start, its first prompt, its turns and its end."""
        ctx = self._context(w)
        part = w.request.part
        holds = set(ctx.opened)                         # and what its first prompt carries, once that is sent

        def first_sent(sent: bool) -> None:
            if sent:
                ctx.opened |= holds
            if isinstance(part, HandlerPart | ScoutPart):
                part.first_sent(w.prep.wid, sent)

        async with served(self, w.prep.runner, ctx) as hub:
            try:
                session = await self._start(w, hub.url, getattr(hub, "tool_chars", 0))
                text = await self._first_prompt(w, ctx, holds)
                w.out = await TurnLoop(session, w.prep.store, ctx, w.prep.binding, w.limits, emit=w.emit,
                                       control=w.control,
                                       steer_claim=(part.steer_claim if isinstance(part, HandlerPart | ScoutPart)
                                                    else None),
                                       first_sent=first_sent).run(text)
                if w.control is not None:
                    w.control.loop_ended()              # no turn follows to take an interrupt: refuse them from here on
                if w.out.fixed_prompt is not None:
                    w.limits = replace(w.limits, retire=replace(w.limits.retire, fixed=w.out.fixed_prompt))
                w.resumable = w.out.status.keep_pod_jobs(retire_why=w.out.retire_why)
                w.notes_untouched = w.notes is not None and await _notes_state(ctx, w.emit) == w.notes
                if await _sync_notes(w, ctx):
                    w.notes_untouched = False
            finally:
                await w.end()

    def _context(self, w: _Worker) -> WorkerContext:
        """The worker's context, the control attached. A resumed session holds the skill material it held before."""
        prep, req, resume = w.prep, w.request, w.request.resume
        last = prep.store.runs.session_for(resume.session_id) if resume is not None else None
        w.ctx = ctx = worker_context(prep.eng, prep.work, prep.owner, prep.cfg, prep.store, w.eng_dir, worker_id=prep.wid,
                                     role=req.role, scope_item=req.scope_item, container=prep.pod, skills=self.skills,
                                     client=self.client, pass_due=w.pass_due,
                                     opened=[Open(s, r) for s, r in last_opened(last or {}) or ()],
                                     pods_now=lambda: self.cfg.get("pods"),
                                     on_refusal=lambda reason: w.emit(SessionEvent("status", f"refused: {reason[:600]}")),
                                     on_notice=lambda note: w.emit(SessionEvent("status", note)),
                                     on_extension=lambda note: w.emit(SessionEvent("status", note)),
                                     **_of_role(req.part))
        if w.control is not None:
            w.control.attach(ctx)
        return ctx

    async def _start(self, w: _Worker, mcp_url: str, tool_chars: int = 0) -> WorkerSession:
        """Open the session on its hub (`mcp_url`), then write its `WORKING` row."""
        prep, req, part, resume = w.prep, w.request, w.request.part, w.request.resume
        _not_stopped(w.stopping)
        row = w.ctx.row if w.ctx else None
        started = prep.store.runs.session_for(resume.session_id) if resume is not None else None
        kinds = part.kinds if isinstance(part, ReviewPart) else None
        system = build_system_prompt(self.content_dir, req.role, prep.eng, prep.work, prep.owner, self.skills, row=row,
                                     review=kinds,
                                     scout=part.assignment if isinstance(part, ScoutPart | HelperPart) else None)
        fixed = int((started or {}).get("fixed_prompt") or 0)
        if fixed:
            w.limits = replace(w.limits, retire=replace(w.limits.retire, fixed=fixed))
        spec = self.make_spec(prep.binding, prep.runner, worker_id=prep.wid, role=req.role, system_prompt=system,
                              mcp_url=mcp_url, resume_session_id=resume.session_id if resume is not None else None,
                              cfg=prep.cfg, row=row,
                              stopping=w.stopping, fixed_chars=len(system) + max(0, int(tool_chars)), fixed=fixed,
                              measure=resume is None)
        w.session = session = await prep.driver.open(spec)
        w.out.session_id = session.session_id
        _keep_served(w.eng_dir, spec, session, w.ctx, w.emit, w.limits)
        prep.store.runs.upsert_session(worker_id=prep.wid, role=req.role, binding=w.binding,
                                       session_id=session.session_id, status=WORKING, scope_item=req.scope_item,
                                       review_kinds=kinds,
                                       booking=part.booking if isinstance(part, HelperPart) else None,
                                       outcome=opening(prep.store, req.role, req.scope_item,
                                                       part.hosts if isinstance(part, ScoutPart) else ()))
        w.row_open = True
        if req.handler is not None and req.scope_item:
            w.before = prep.store.evidence(req.scope_item)
        w.keep_opened()
        return session

    async def _first_prompt(self, w: _Worker, ctx: WorkerContext, holds: set[Open]) -> str:
        """The first message. The notes file is read and the pod work taken over before the session gets any prompt."""
        handler = w.request.handler
        w.notes = await _notes_state(ctx, w.emit)
        taken = await _take_over(ctx, handler, w.emit) if handler is not None else ""
        # `planner`: one directs, so the brief holds its standing orders and its rank
        return self._first_message(w.prep, w.eng_dir, w.emit, w.request, taken=taken, tools=ctx.tools,
                                   opened=holds,
                                   planner=handler is not None and handler.planner_reads() is None)

    @contextlib.asynccontextmanager
    async def _tools(self, runner: dict, ctx: WorkerContext | None) -> AsyncIterator[tuple[str | None, int]]:
        """The MCP URL of a hub that serves `ctx`'s tools for the block, and the characters of their definitions; (None, 0)
        for a turn without tools."""
        if ctx is None:
            yield None, 0
            return
        async with served(self, runner, ctx) as hub:
            yield hub.url, hub.tool_chars

    async def one_shot(self, eng_dir: Path, *, binding_name: str, system_prompt: str, text: str, role: str,
                       ctx: WorkerContext | None = None, resume_session_id: str | None = None,
                       on_event: Callable[[SessionEvent], None] | None = None,
                       usage_worker: str | None = None,
                       stopping: Callable[[], bool] | None = None,
                       on_start: Callable[[], None] | None = None) -> tuple[str, PromptResult]:
        """Run a one-shot turn (GLOSSARY): its session id and its result, whatever the ending. What it billed is kept
        however it ends. A failure raises `DriverError`; the caller answers a `ResumeFailed` with a fresh session."""
        binding = self.binding(binding_name)
        driver, runner = self.driver_for(binding, role)
        worker = usage_worker or role
        with EventStore(eng_dir) as store:
            async with self._tools(runner, ctx) as (mcp_url, tool_chars):
                _not_stopped(stopping)
                spec = self.make_spec(binding, runner, worker_id=role, role=role, system_prompt=system_prompt,
                                      mcp_url=mcp_url, resume_session_id=resume_session_id, stopping=stopping,
                                      context_stop=False)
                session = None
                came: list[PromptResult] = []           # the turn's result, when it came back as the call was given up
                try:
                    session = await driver.open(spec)
                    if on_start is not None:
                        on_start()
                    sid = session.session_id
                    _keep_served(eng_dir, spec, session, ctx, on_event or _no_sink)
                    r = await self.prompt_turn(session, text, on_event, timeout=PLANNER_TURN_S,
                                               unreturned=came.append)
                except asyncio.CancelledError:
                    if session is not None:
                        with contextlib.suppress(Exception):    # never in place of the cancel
                            _record_open_turn(store, binding, session, worker_id=worker, role=role,
                                              came=next(iter(came), None))
                    raise
                except NotStarted:                      # the caller's stop held: nothing opened, nothing is charged
                    raise
                except Exception as e:                  # every failure reaches the caller as a DriverError
                    billed = False
                    if session is not None:
                        with contextlib.suppress(Exception):    # never in place of the failure
                            billed = _record_open_turn(store, binding, session, worker_id=worker, role=role,
                                                       came=next(iter(came), None))
                    if not billed:                      # a failed call has its usage row all the same
                        store.runs.record_usage(worker_id=worker, role=role, binding=binding_name, input_tokens=0,
                                                output_tokens=0)
                    if isinstance(e, ResumeFailed):
                        raise
                    raise DriverError(f"{role} session on {binding_name} failed: {e}") from None
                else:                                   # before the close: a cancel during it loses nothing
                    if resume_session_id is None and r.model_calls:
                        r.fixed_prompt = context_budget.fixed_prompt_tokens(
                            {"fixed_chars": len(system_prompt) + tool_chars}, r.model_calls[0].usage.context_used, len(text)) or 0
                    _record_turn(store, binding, r, worker_id=worker, role=role, session_id=sid)
                finally:
                    if session is not None:             # every exit path, cancellation included, ends the agent
                        await _close_session(eng_dir, role, session, on_event or _no_sink, wait=CLOSE_WAIT_S)
        return sid, r

    async def run_planner(self, eng_dir: Path, *, binding_name: str, system_prompt: str, text: str,
                          role: str = "planner") -> str:
        """The answer of a one-shot turn without tools. A turn that gave none raises, so that the caller can try its
        next binding: `TurnRefused` when the backend's safeguard refused it, else a plain `DriverError`."""
        _, r = await self.one_shot(eng_dir, binding_name=binding_name, system_prompt=system_prompt, text=text, role=role)
        if (unanswered := non_answer(role, binding_name, r)) is not None:
            ending, why = unanswered
            raise (TurnRefused if ending is Ending.REFUSAL else DriverError)(why)
        return r.text


def default_runtime() -> Runtime:
    """The `Runtime` of the harness.yaml in force."""
    from magi.config.paths import harness_path
    return Runtime(harness_path())
