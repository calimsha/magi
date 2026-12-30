"""A worker session's turns: `TurnLoop` sends one prompt at a time until the session ends, and `_TurnGuard` stops a turn
the model does not end itself. docs/architecture/sessions.md tells the limits, the wrap-up turn and the endings.

A working turn is limited by silence, the time since the session's last event. A wrap-up turn and a one-shot turn are
limited by the wall clock. `prompt_turn` cancels a turn at most once, for a trip of the guard or for the wall clock. A
turn that ended by itself before the cancel took effect keeps its ending.

The usage of a turn is recorded as it ends. A turn that is cancelled from outside or raises has it recorded before the
cancel or the error goes on.
"""
from __future__ import annotations

import asyncio
import contextlib
import math
import time
from collections.abc import Callable
from dataclasses import dataclass, field, replace

from magi.mcp.worker import WorkerContext, steer_unsettled
from magi.state import EventStore
from magi.state import gate_ask as GA
from magi.state import gates as GT
from magi.state.models import Cause, WrapupBound

from . import context_budget
from .base import ModelCall, PromptResult, SessionEvent, Usage, WorkerSession, priced
from .control import OPERATOR, PLANNER, Interrupt, WorkerControl
from .ending import Ending, Limiter, TurnOutcome, Wrapup, cause_of, declines
from .plumbing import cancel_and_wait
from .prompt import WRAPUP_MARKER, build_continuation, wrap_up
from .provider_errors import model_matches

MAX_NUDGES = 2
WRAPUP_CALLS = 4               # model calls of a wrap-up turn; docker/runner-pi/stop.ts stops it at the same number
HANDBACK_NUDGE = ("You ended your turn without calling handback. Continue the assignment; when done, call handback and "
                  "end your turn.")
# From this many turns in a row with no tool call on, a turn whose text declines ends the session as a refusal
DECLINE_TURNS = 2
# The empty turn (`PromptResult.empty`) that ends the session; one before it gets a nudge
MAX_EMPTY_TURNS = 2
EMPTY_TURN_NUDGE = ("Your last turn ended with no text and no tool call. Continue the assignment with your tools; "
                    "when done, call handback and end your turn.")
CANCEL_GRACE_S = 30.0        # how long a cancelled turn gets to come back with its partial usage
# The wrap-up prompts are templates: `prompt.wrap_up` fills `{ask}` with the hand-back the role's `handback` takes, and
# `{why}` with the trip's reason.
WRAPUP_ASK = "Do not start new work and do not wait on jobs or helpers: {ask} End your turn."
TIMEOUT_WRAPUP_PROMPT = ("Your turn was silent past its time limit and was stopped; this session will be retired after "
                         "this turn. " + WRAPUP_ASK)
# at the context line, between model calls or between turns
GAUGE_WRAPUP_PROMPT = ("Your session's context reached its line, so this session will be retired after this turn. "
                       "This is not a time limit and says nothing about the target. " + WRAPUP_ASK)

# seconds between two looks of the turn guard
GUARD_POLL_S = 1.0
GUARD_WRAPUP_PROMPT = "{why}: the harness stopped your turn; this session will be retired after this turn. " + WRAPUP_ASK
STALL_WRAPUP_PROMPT = ("{why}: the harness stopped your turn because you are not making progress; this session will be "
                       "retired after this turn. Do not poll, sleep or repeat calls and do not wait on jobs or helpers: "
                       "{ask} If you were waiting on a job, name it in your hand-back with how long it has run and how "
                       "long its output has been silent: the next session must not simply wait again. End your turn.")
# by `_Trip.kind`: the harness's trips, each of which retires the session, also one that has handed back
_WRAPUPS = {"guard": GUARD_WRAPUP_PROMPT, "stall": STALL_WRAPUP_PROMPT, "timeout": TIMEOUT_WRAPUP_PROMPT}
OPERATOR_HANDBACK_PROMPT = "The operator stopped your turn and asks you to hand back now. " + WRAPUP_ASK
PLANNER_HANDBACK_PROMPT = "The planner stopped your turn and asks you to hand back now. " + WRAPUP_ASK
# by an interrupt's author: the wrap-up prompt, and the head of the author's note after it
_HANDBACKS = {OPERATOR: (OPERATOR_HANDBACK_PROMPT, "Operator note"), PLANNER: (PLANNER_HANDBACK_PROMPT, "Planner note")}
# by an interrupt's author: the kind of `prompt.build_continuation` that carries the steer
_STEERS = {OPERATOR: "steer", PLANNER: "interrupt"}
# by an interrupt's author: whose doing the ending is. What the planner directs counts as the harness's
_AUTHOR_CAUSE: dict[str, Cause] = {OPERATOR: "operator", PLANNER: "harness"}
# the status line of a steer the loop took and no prompt sent
STEER_UNDELIVERED = "{by} steer not delivered: {why}"


class _ToolErrorStreak:
    """Counts the failed tool results in a row that do not open with the harness's own `REFUSED:` or `ERROR:`: they are
    taken for a broken transport. A `cap` of 0 never trips."""

    def __init__(self, cap: int):
        self.cap, self._fails = cap, 0

    def see(self, e: SessionEvent) -> str | None:
        if e.kind != "tool_result":
            return None
        if e.data.get("status") != "failed" or (e.text or "").lstrip().startswith(("REFUSED:", "ERROR:")):
            self._fails = 0
            return None
        self._fails += 1
        if self.cap and self._fails >= self.cap:
            return f"magi tools failed {self._fails} times in a row (broken transport)"
        return None


def _gauge(e: SessionEvent) -> Usage | None:
    """The context gauge a `usage` event reports, a gauge of 0 included; None when the event reports none."""
    if e.kind != "usage" or e.data.get("used") is None:
        return None
    size = e.data.get("size")
    return Usage(context_used=int(e.data["used"]), context_size=int(size) if size else None)


@dataclass(frozen=True)
class TurnLimits:
    """One session's turn limits. Times are in seconds."""
    turn_timeout: float             # silence that ends a working turn
    wrapup_timeout: float           # the wall clock of the wrap-up turn
    max_turns: int
    retire: context_budget.Line
    # the turn guard's thresholds; 0 turns one off
    refusal_streak: int             # REFUSED results in a row
    idle_s: float                   # without a magi tool call
    tool_error_streak: int          # failed tool results in a row (`_ToolErrorStreak`)
    poll_timeout: float             # of only polling or sleeping
    poll_s: float                   # between two looks of the guard, no threshold


@dataclass(frozen=True)
class _Trip:
    kind: str                 # guard | stall | timeout | streak | ceiling | steer | handback | retire
    text: str                 # an interrupt's text
    why: str                  # what the status line and the retire reason say
    limiter: Limiter | None = None   # the harness limit that tripped; None: an interrupt
    by: str = OPERATOR        # an interrupt's author


# the trips that are dropped when the turn ended by itself first
_RUNNING_ONLY = frozenset({"streak", "timeout"})


def _noted(text: str, trip: _Trip) -> str:
    """`text`, followed by the note of a hand-back interrupt when it carries one."""
    return text + (f"\n\n{_HANDBACKS[trip.by][1]}: {trip.text}" if trip.text else "")


class _TurnGuard:
    """Ends a turn the model does not end itself, and carries the control's interrupts into it. A wrap-up turn's guard
    is not armed: only an interrupt, the context ceiling or a tool-error streak trips it."""

    def __init__(self, ctx: WorkerContext, control: WorkerControl | None, limits: TurnLimits, *, armed: bool,
                 taken: list[Interrupt] | None = None):
        self.ctx, self.control, self.limits, self.armed = ctx, control, limits, armed
        self.taken: list[Interrupt] = [] if taken is None else taken   # the caller's list: it settles what is taken
        self.started = self.last_event = time.monotonic()
        self.trip: _Trip | None = None
        self._streak = _ToolErrorStreak(limits.tool_error_streak)
        self._tripped = asyncio.Event()

    def check(self) -> _Trip | None:
        i = self.control.take() if self.control is not None else None
        if i is not None:
            self.taken.append(i)
            return _Trip(i.kind, i.text, f"{i.by} {i.kind}" + (f": {i.text[:200]}" if i.kind == "retire" and i.text else ""),
                         by=i.by)
        lim, ctx = self.limits, self.ctx
        if not self.armed:
            return None
        if ctx.budget.exhausted:
            return _Trip("guard", "", ctx.budget.exhaustion, Limiter.TOOL_BUDGET)
        if lim.refusal_streak and ctx.turn.refusal_streak >= lim.refusal_streak:
            return _Trip("guard", "", f"{ctx.turn.refusal_streak} tool calls in a row were refused",
                         Limiter.REFUSAL_STREAK)
        stall = ctx.budget.stall
        waiting = f" (last seen: {ctx.waiting_on})" if ctx.waiting_on else ""
        if stall.stalled:
            return _Trip("stall", "", stall.stalled + waiting, Limiter.STALL)
        if lim.poll_timeout and stall.polling_only(self.started, lim.poll_timeout):
            return _Trip("stall", "", f"only polling or sleeping for {lim.poll_timeout:.0f}s{waiting}", Limiter.POLL_TIMEOUT)
        if lim.idle_s and not ctx.turn.calls_inflight:
            since = max(self.started, ctx.turn.last_call_at or 0.0)
            if time.monotonic() - since >= lim.idle_s:
                return _Trip("guard", "", f"no magi tool call for {lim.idle_s:.0f}s", Limiter.MAGI_IDLE)
        if time.monotonic() - self.last_event >= lim.turn_timeout:
            return _Trip("timeout", "", f"turn timeout after {lim.turn_timeout:.0f}s with no event",
                         Limiter.TURN_TIMEOUT)
        return None

    def watch(self, e: SessionEvent) -> None:
        if self.trip is not None:
            return
        self.last_event = time.monotonic()
        if self.armed:                                  # the tools' waits stop short of the deadline
            self.ctx.turn_deadline = self.last_event + self.limits.turn_timeout
        if (why := self._streak.see(e)) is not None:
            self._set(_Trip("streak", "", why, Limiter.TOOL_ERROR_STREAK))
        elif (gauge := _gauge(e)) is not None and (why := self.limits.retire.over_ceiling(gauge)):
            self._set(_Trip("ceiling", "", f"retiring session mid-turn (turn cancelled): {why}", Limiter.CONTEXT_CEILING))

    def _set(self, trip: _Trip) -> None:
        self.trip = trip
        self._tripped.set()

    async def hit(self) -> _Trip:
        while self.trip is None:
            if (t := self.check()) is not None:
                self._set(t)
                break
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(self._tripped.wait(), self.limits.poll_s)
        assert self.trip is not None
        return self.trip


async def prompt_turn(session: WorkerSession, text: str, emit: Callable[[SessionEvent], None] | None = None,
                      *, timeout: float, guard: _TurnGuard | None = None,
                      unreturned: Callable[[PromptResult], None] | None = None) -> PromptResult:
    """One turn of the driver's. An armed `guard` counts `timeout` itself, as silence; any other turn has it as its wall
    clock. The caller reads `guard.trip` after the turn."""
    loop = asyncio.get_running_loop()
    turn = asyncio.ensure_future(session.prompt(text, emit))
    hit = asyncio.ensure_future(guard.hit()) if guard is not None else None
    grace = min(CANCEL_GRACE_S, timeout)
    wall = math.inf if guard is not None and guard.armed else timeout
    given_up = loop.time() + wall + grace               # a trip's cancel waits no longer than the wall clock's would
    try:
        done, _ = await asyncio.wait([turn] if hit is None else [turn, hit], timeout=wall,
                                     return_when=asyncio.FIRST_COMPLETED)
        if hit is not None and hit in done and turn not in done:   # a trip came first: its cancel is the turn's one
            r = await _cancel_turn(session, turn, hit.result().why, until=min(loop.time() + grace, given_up),
                                   timed_out=False)
            if r.lost or r.stop_reason == "cancelled":                # else the turn ended by itself before the cancel
                return r
        else:
            if hit is not None:
                await cancel_and_wait(hit)                            # the guard takes no interrupt from here on
            r = turn.result() if turn in done else await _cancel_turn(
                session, turn, f"turn timeout after {wall:.0f}s", until=given_up, timed_out=True)
        if guard is not None and guard.trip is not None and guard.trip.kind in _RUNNING_ONLY:
            guard.trip = None                           # it ended no running turn
        return r
    except BaseException:
        # the turn came back but its result never reaches the caller, and the session no longer holds its usage
        if unreturned is not None and (came := _came_back(turn)) is not None:
            unreturned(came)
        raise
    finally:
        if hit is not None:
            hit.cancel()
        if not turn.done():                             # the caller was cancelled: the prompt never outlives it
            turn.cancel()


async def _cancel_turn(session: WorkerSession, turn: asyncio.Future[PromptResult], why: str, *, until: float,
                       timed_out: bool) -> PromptResult:
    """Cancel a running turn and wait for it until `until`, on the event loop's clock. A stop of its own that came
    before the cancel stands. A turn that raises or does not come back is `lost`."""
    loop = asyncio.get_running_loop()
    with contextlib.suppress(Exception):                # a dead transport cannot take the cancel: the grace decides
        await asyncio.wait_for(session.cancel(), timeout=max(0.0, until - loop.time()))
    try:
        got = await asyncio.wait_for(asyncio.shield(turn), timeout=max(0.0, until - loop.time()))
    except Exception:  # noqa: BLE001 - no answer to the cancel (or the prompt died): the session is gone
        # read before the turn is waited for: it may still deliver then, and nothing is to be counted twice
        cut = _came_back(turn) or session.partial_turn()
        with contextlib.suppress(Exception):
            await cancel_and_wait(turn)
        return PromptResult("error", "", cut.usage if cut else Usage(), [], f"{why}: the turn did not end on cancel",
                            lost=True, timed_out=timed_out, served_model=cut.served_model if cut else None,
                            model_calls=cut.model_calls if cut else [])
    if got.lost:
        return replace(got, timed_out=True) if timed_out else got
    return replace(got, error=why, timed_out=timed_out) if got.stop_reason == "cancelled" else got


def _came_back(turn: asyncio.Future[PromptResult]) -> PromptResult | None:
    """The result of `turn`; None while it runs, or when it was cancelled or raised."""
    return turn.result() if turn.done() and not turn.cancelled() and turn.exception() is None else None


def _no_sink(e: SessionEvent) -> None:
    pass


@dataclass
class _Turns:
    """The state of a `TurnLoop.run` between two turns."""
    text: str                       # the next prompt
    timeout: float                  # its ceiling: a working turn's silence, a wrap-up turn's wall clock
    session_id: str
    fixed_prompt: int | None = None # the measured fixed prompt, in tokens
    usage: Usage = field(default_factory=Usage)
    turns: int = 0
    status: Ending = Ending.NO_HANDBACK
    err: str | None = None
    last_text: str = ""
    retire_why: str | None = None
    retire_asked: bool = False      # the next turn is the wrap-up turn, and there is no second one
    wrapup_why: str | None = None   # the trip that asked for the wrap-up turn
    wrapup_started: bool = False
    wrapup_calls: int = 0           # the wrap-up turn's model calls
    wrapup_bound: WrapupBound | None = None   # the bound that ended the wrap-up turn; None: something else did
    over_line: str | None = None    # why the last model call's gauge was at or over the context line
    nudges: int = 0
    empties: int = 0                # empty turns so far
    toolless: int = 0               # consecutive turns with no tool call
    limiter: Limiter | None = None  # the first harness limit that cut the session
    # for `ending.cause_of`: whose failure the last turn was, and who asked for the session's end before a limit cut it
    fault: Cause | None = None
    by: Cause | None = None
    served: bool = True             # every turn so far was served by the binding's model
    sends: list[Interrupt] = field(default_factory=list)   # the interrupts taken and not settled yet
    # the claims of the steers `text` carries without an interrupt: the first prompt's and a nudge's
    claims: list[Callable[[bool], None]] = field(default_factory=list)

    def cut(self, limiter: Limiter | None) -> None:
        """Keep the first harness limit that cut the session."""
        if self.limiter is None:
            self.limiter = limiter

    def asked(self, author: str) -> None:
        """An interrupt of `author`'s asked for the session's end: that is its cause, unless a limit or another
        interrupt came first."""
        if self.limiter is None and self.by is None:
            self.by = _AUTHOR_CAUSE[author]

    @property
    def retired(self) -> bool:
        """Whether the session is never to be resumed. That includes one asked to wrap up that gave no hand-back, even
        when it ended parked at a gate."""
        return self.retire_why is not None or (self.retire_asked and self.status is not Ending.HANDBACK)


@dataclass
class TurnLoop:
    """One worker session's turns, from its first prompt to its `TurnOutcome`. Every interrupt and claim the loop takes
    is settled once: as sent when the backend took the prompt that carries it, else as not sent."""

    session: WorkerSession
    store: EventStore
    ctx: WorkerContext
    binding: dict                                   # the session's resolved binding (name, price, billing)
    limits: TurnLimits
    emit: Callable[[SessionEvent], None] = _no_sink
    control: WorkerControl | None = None
    # the steers pending for the session, read for each nudge, with their claim
    steer_claim: Callable[[], tuple[str, Callable[[bool], None] | None] | None] | None = None
    first_sent: Callable[[bool], None] | None = None    # the claim of what the first prompt carries

    async def run(self, first_text: str) -> TurnOutcome:
        t = _Turns(first_text, self.limits.turn_timeout, self.session.session_id,
                   fixed_prompt=self.limits.retire.fixed or None)
        if self.first_sent is not None:
            t.claims.append(self.first_sent)
        try:
            return await self._run(t)
        finally:
            self._settle(t.sends, False)                # an error or a cancel ended the session first
            self._told(t.claims, False)

    async def _run(self, t: _Turns) -> TurnOutcome:
        while True:
            if t.turns >= self.limits.max_turns:
                t.cut(Limiter.TURN_CAP)                 # the session was still going
            elif await self._pass(t):
                continue
            if not self._late_steer(t):
                break
        if t.retired and t.retire_why is None:
            t.retire_why = t.wrapup_why                 # the wrap-up turn an interrupt asked for gave no hand-back
        why = t.retire_why or t.err
        self._undelivered(t.sends, f"the session reached its turn count ({self.limits.max_turns})"
                          if t.turns >= self.limits.max_turns
                          else f"the session ended as {t.status}" + (f" ({why})" if why else ""))
        self._told(t.claims, False)                     # the prompt built last was never sent
        wrapup = None
        if t.wrapup_started:
            bound = t.wrapup_bound
            if bound is None and t.status is Ending.HANDBACK:
                bound = "handback"
            elif bound is None and t.wrapup_calls >= WRAPUP_CALLS:
                bound = "calls"
            # the words of a refusal or another stopped ending never reach the next session
            kept = None if t.status is Ending.HANDBACK or t.status.stopped else (t.last_text or None)
            wrapup = Wrapup(bound=bound, calls=t.wrapup_calls, cut=tuple(sorted(self.ctx.wrapup_cut)),
                            kept_text=kept)
        # told to wait for another row's gate, it ends on a hand-back the harness writes, which waits for the decision
        unstated = t.status is Ending.NO_HANDBACK or (t.status is Ending.RETIRED and t.wrapup_started)
        if unstated and not self.ctx.handbacks and (on := self.ctx.waits_on()):
            self.ctx.handbacks.append({"waiting_for": "decision", "waiting_on": on})
            t.status = Ending.HANDBACK
        refused = bool(self.ctx.handbacks and self.ctx.handbacks[-1].get("guardrail_blocked"))
        return TurnOutcome(turns=t.turns, status=t.status, err=t.err, last_text=t.last_text, session_id=t.session_id,
                           retire_why=t.retire_why, usage=t.usage, limiter=t.limiter,
                           work_calls=self.ctx.budget.work_calls, served_verified=t.served,
                           fixed_prompt=t.fixed_prompt, wrapup=wrapup,
                           cause=cause_of(t.status, t.limiter, refused=refused, fault=t.fault, by=t.by))

    async def _pass(self, t: _Turns) -> bool:
        """One turn, unless the guard trips before its prompt. True while the session goes on, with `t.text` its next
        prompt."""
        if t.retire_asked:
            # the pi extension knows a wrap-up turn by its opening, also when a steer took the place of the text
            if not t.text.startswith(WRAPUP_MARKER):
                t.text = WRAPUP_MARKER + t.text
            if not t.wrapup_started:
                t.wrapup_started, t.wrapup_calls = True, 0
            self.ctx.wrapping_up = True
            self.ctx.budget.stop_extensions()
            if self.control is not None:
                self.control.wrap_up_turn()
        guard = _TurnGuard(self.ctx, self.control, self.limits, armed=not t.retire_asked, taken=t.sends)
        if (trip := guard.check()) is not None:
            t.cut(trip.limiter)
            return self._tripped(t, trip, mid_turn=False)
        r = await self._turn(t, guard)
        if guard.trip is not None:
            t.cut(guard.trip.limiter)
        return self._read_turn(t, r, guard.trip)

    def _late_steer(self, t: _Turns) -> bool:
        """Take the interrupt that came after the guard's last look at the ending turn. True when it is a steer and the
        session has a turn left for it: it is then the next prompt."""
        i = self.control.take() if self.control is not None else None
        if i is None:
            return False
        t.sends.append(i)
        if i.kind != "steer" or t.turns >= self.limits.max_turns or not t.status.can_resume(retired=t.retired):
            return False
        self.emit(SessionEvent("status", f"{i.by} steer: the turn had ended, the steer is the next prompt"))
        self._told(t.claims, False)                     # the steer takes the place of a prompt not sent
        t.text, t.status = build_continuation(_STEERS[i.by], i.text), Ending.NO_HANDBACK
        return True

    def _undelivered(self, sends: list[Interrupt], why: str) -> None:
        """Settle the steers among `sends` as not sent, each with a status line saying `why`. The other interrupts stay
        in the list: a hand-back's note goes with its wrap-up prompt."""
        steers = [i for i in sends if i.kind == "steer"]
        sends[:] = [i for i in sends if i.kind != "steer"]
        for i in steers:
            self.emit(SessionEvent("status", STEER_UNDELIVERED.format(by=i.by, why=why)))
        self._settle(steers, False)

    def _settle(self, sends: list[Interrupt], sent: bool) -> None:
        """Settle each of `sends` once, emptying the list. One that raises is not settled again and never ends the
        session."""
        while sends:
            i = sends.pop(0)
            try:
                i.settle(sent)
            except Exception as e:  # noqa: BLE001 - the claim is the coordinator's: the session goes on
                self.emit(SessionEvent("status", f"{i.by} {i.kind} not settled: {type(e).__name__}: {e}"))

    def _told(self, claims: list[Callable[[bool], None]], sent: bool) -> None:
        """Tell each of `claims` once whether a prompt sent its steers, under the rules of `_settle`."""
        while claims:
            claim = claims.pop(0)
            try:
                claim(sent)
            except Exception as e:  # noqa: BLE001 - the claim is the coordinator's: the session goes on
                self.emit(SessionEvent("status", steer_unsettled(e)))

    async def _turn(self, t: _Turns, guard: _TurnGuard) -> PromptResult:
        """Send the prompt under `guard` and record the turn's usage, once, also when the turn is cancelled from outside
        or raises."""
        self.ctx.turn_deadline = time.monotonic() + t.timeout
        carried = t.sends[:]                            # what the prompt carries: sent once the backend takes it
        t.sends.clear()                                 # in place: the turn's guard takes into this list
        claims, t.claims = t.claims, []
        if self.control is not None:
            self.control.turn_started()
        came: list[PromptResult] = []
        try:
            r = await self._guarded_turn(t, t.text, timeout=t.timeout, guard=guard, carried=carried, claims=claims,
                                         unreturned=came.append)
        except BaseException:
            self._record_open(came[0] if came else None)
            raise
        finally:
            self._undelivered(carried, "the backend never took the prompt carrying it")
            self._settle(carried, False)                # the rest it carried (a hand-back's note) is not sent either
            self._told(claims, False)
            if self.control is not None:
                self.control.turn_ended()
        t.turns += 1
        t.toolless = 0 if r.tool_calls else t.toolless + 1
        t.usage.add(_record_turn(self.store, self.binding, r, worker_id=self.ctx.worker_id, role=self.ctx.role,
                                 session_id=self.session.session_id))
        model = self.binding.get("model")
        t.served = t.served and model is not None and _served_by(model, r)
        return r

    def _record_open(self, came: PromptResult | None) -> None:
        """`_record_open_turn` for this session. A failure here never takes the place of the cancel or the error."""
        try:
            _record_open_turn(self.store, self.binding, self.session, worker_id=self.ctx.worker_id, role=self.ctx.role,
                              came=came)
        except Exception as e:  # noqa: BLE001 - never in place of the cancel or the error
            with contextlib.suppress(Exception):
                self.emit(SessionEvent("status", f"usage of the cut turn not recorded: {type(e).__name__}: {e}"))

    def _read_turn(self, t: _Turns, r: PromptResult, trip: _Trip | None) -> bool:
        """What follows a prompt that ran, given the guard's trip. True while the session goes on."""
        if trip is not None and trip.kind == "streak":
            t.status, t.err, t.retire_why = Ending.ERROR, trip.why, trip.why
            self.emit(SessionEvent("status", f"turn ended by the tool-error streak guard: {trip.why}"))
            return False
        t.last_text, t.session_id = r.text, self.session.session_id
        if trip is not None and trip.kind == "ceiling":
            return self._ceiling(t, r, trip)
        if trip is None:
            if r.stop_reason == "cancelled" and not r.timed_out and not r.lost:
                return self._cancelled(t, r)
            return self._ended(t, r)
        if r.lost:                                      # the session did not answer the cancel: it is gone
            t.status, t.err, t.retire_why = Ending.ERROR, r.error, (r.error or "session lost")[:120]
            t.fault = "runner"
            return False
        return self._tripped(t, trip, mid_turn=True)

    def _cancelled(self, t: _Turns, r: PromptResult) -> bool:
        """What follows a turn cancelled without a trip. This is how the pi extension stops a turn at the context line,
        and a wrap-up turn at its count of model calls."""
        why = t.over_line or self.limits.retire.reached(r.usage)
        if self.ctx.handbacks:
            t.status = Ending.HANDBACK
            if t.retire_asked:
                t.wrapup_bound = t.wrapup_bound or "handback"
            elif why is not None:
                t.cut(Limiter.RETIRE_LINE)
                t.retire_why = t.retire_why or why[:200]
            return False
        if t.retire_asked:
            if t.wrapup_calls >= WRAPUP_CALLS:
                t.status, t.err = Ending.RETIRED, None
                t.wrapup_bound = t.wrapup_bound or "calls"
                self.emit(SessionEvent("status", f"wrap-up turn reached its {WRAPUP_CALLS} model calls: the session "
                                                 "retires"))
                return False
            self._stopped(t, r)
            return False
        if why is not None:
            t.cut(Limiter.RETIRE_LINE)
            t.status, t.retire_asked, t.retire_why = Ending.RETIRED, True, why[:200]
            self.emit(SessionEvent("status", f"{why}: turn cancelled, one wrap-up turn before the session retires"))
            t.text, t.timeout = wrap_up(GAUGE_WRAPUP_PROMPT, self.ctx.role), self.limits.wrapup_timeout
            return True
        self._stopped(t, r)
        return False

    def _ceiling(self, t: _Turns, r: PromptResult, trip: _Trip) -> bool:
        """End the session at its context ceiling, with no wrap-up turn. A hand-back already recorded stands."""
        t.cut(Limiter.CONTEXT_CEILING)
        t.retire_why = t.retire_why or trip.why[:200]
        t.status = Ending.HANDBACK if self.ctx.handbacks else Ending.RETIRED
        t.err = r.error if r.lost and t.status is not Ending.HANDBACK else None
        if t.wrapup_started:
            t.wrapup_bound = "ceiling"
        self.emit(SessionEvent("status", f"{trip.why}: session cut at its context ceiling"))
        return False

    def _tripped(self, t: _Turns, trip: _Trip, *, mid_turn: bool) -> bool:
        """What follows a trip that came before the prompt, or during the turn (`mid_turn`). True while the session goes
        on."""
        cancelled = "turn cancelled, " if mid_turn else ""
        if trip.kind == "retire":
            t.status, t.retire_why = Ending.RETIRED, trip.why
            t.asked(trip.by)
            self.emit(SessionEvent("status", f"{trip.why}: session retired"))
            return False
        if trip.kind == "steer":
            self.emit(SessionEvent("status", f"{trip.by} steer: {cancelled}the steer is the next prompt"))
            steer = build_continuation(_STEERS[trip.by], trip.text)
            t.text = steer if mid_turn else t.text + "\n\n" + steer
            return True
        if trip.kind == "handback" and t.retire_asked and not mid_turn:
            t.text = _noted(t.text, trip)
            self.emit(SessionEvent("status", f"{trip.by} handback: the wrap-up turn about to start takes it"))
            return True
        if self._trip_ends(t, trip):
            return False
        self._trip_wrap_up(t, trip)
        self.emit(SessionEvent("status", f"{trip.why}: {cancelled}one wrap-up turn before the session retires"))
        return True

    def _trip_ends(self, t: _Turns, trip: _Trip) -> bool:
        """Whether a trip ends the session, which it does when no wrap-up turn is left to give."""
        if self.ctx.handbacks:                          # handed back before the trip took effect
            t.status = Ending.HANDBACK
            if trip.kind in _WRAPUPS:
                t.retire_why = t.retire_why or trip.why
            return True
        if t.retire_asked:                              # already wrapping up: no second wrap-up turn
            t.status, t.retire_why = Ending.RETIRED, t.retire_why or t.wrapup_why or trip.why
            return True
        return False

    def _trip_wrap_up(self, t: _Turns, trip: _Trip) -> None:
        """Make the trip's wrap-up prompt the next one. It takes the place of a prompt not sent yet, whose steers are
        settled as not sent."""
        self._undelivered(t.sends, f"the next turn is a wrap-up turn ({trip.why})")
        self._told(t.claims, False)
        t.status, t.retire_asked, t.wrapup_why = Ending.RETIRED, True, trip.why
        if trip.kind in _WRAPUPS:
            t.retire_why = trip.why
            t.text = wrap_up(_WRAPUPS[trip.kind], self.ctx.role, why=trip.why)
            if trip.limiter is Limiter.TOOL_BUDGET:
                self.ctx.budget.allow_wrap_up()
        else:
            t.text = _noted(wrap_up(_HANDBACKS[trip.by][0], self.ctx.role), trip)
            t.asked(trip.by)
        t.timeout = self.limits.wrapup_timeout

    def _ended(self, t: _Turns, r: PromptResult) -> bool:
        """What follows a turn that no trip cut. True while the session goes on."""
        if r.timed_out:
            self._wrap_up_timed_out(t, r)
            return False
        if r.stop_reason != "end_turn":
            self._stopped(t, r)
            return False
        if (ending := self._settled(t)) is not None:
            t.status = ending
            if ending is Ending.HANDBACK:
                if t.retire_asked:
                    t.wrapup_bound = t.wrapup_bound or "handback"
                elif t.over_line is not None:
                    t.cut(Limiter.RETIRE_LINE)
                    t.retire_why = t.retire_why or t.over_line[:200]
            return False
        if t.toolless >= DECLINE_TURNS and declines(r.text):
            self.emit(SessionEvent("status", f"declined on {t.toolless} turns with no tool call: the session ends as "
                                             "refusal"))
            self._stopped(t, replace(r, stop_reason="refusal", error=r.text[:300]))
            return False
        return self._follow_up(t, r)

    def _wrap_up_timed_out(self, t: _Turns, r: PromptResult) -> None:
        """End a session whose wrap-up turn, the one turn of the loop with a wall clock, ran past it."""
        t.cut(Limiter.TURN_TIMEOUT)
        t.retire_why = t.retire_why or (r.error or "turn timeout")[:200]
        if not self.ctx.handbacks:
            t.wrapup_bound = t.wrapup_bound or "time"
        t.status = Ending.ERROR if r.lost else Ending.HANDBACK if self.ctx.handbacks else Ending.RETIRED
        t.err = r.error
        if r.lost:
            t.fault = "runner"

    def _stopped(self, t: _Turns, r: PromptResult) -> None:
        """End the session on a stop other than `end_turn`. A wrap-up turn ends it retired as asked, unless the turn was
        refused or the backend failed it."""
        if r.stop_reason == "refusal":                  # retired: its context holds a refused turn or another model's
            t.status, t.err, t.retire_why = Ending.REFUSAL, r.error, (r.error or "refusal")[:120]
        elif t.retire_asked and not Ending(r.stop_reason).facts.backend_failed:
            t.status = Ending.RETIRED
        elif r.lost:                                    # its agent process or transport went away by itself
            t.status, t.err = Ending.UNAVAILABLE, r.error
            t.retire_why = t.retire_why or (r.error or "session lost")[:120]
        else:
            t.status, t.err, t.fault = Ending(r.stop_reason), r.error, r.fault

    def _settled(self, t: _Turns) -> Ending | None:
        """The ending a session has reached when its turn ended normally: its hand-back, a pending gate it waits for, or
        the end of its wrap-up turn. None: it goes on."""
        if self.ctx.handbacks:
            return Ending.HANDBACK
        owner = self.ctx.scope_item or self.ctx.worker_id
        if GT.holding(self.store.state, owner):
            return Ending.PARKED
        return Ending.RETIRED if t.retire_asked else None  # asked to wrap up and still no hand-back: stop here

    def _follow_up(self, t: _Turns, r: PromptResult) -> bool:
        """Make the prompt after a turn without a hand-back: the wrap-up prompt at the context line, else a nudge with
        the pending steers. False when no nudge is left."""
        if not r.empty and (why := t.over_line or self.limits.retire.reached(t.usage)):
            t.retire_asked, t.retire_why = True, why
            t.cut(Limiter.RETIRE_LINE)
            self.emit(SessionEvent("status", f"retiring session: {why}"))
            t.text, t.timeout = wrap_up(GAUGE_WRAPUP_PROMPT, self.ctx.role), self.limits.wrapup_timeout
            return True
        nudge = self._nudge(t, r)
        if nudge is None:
            return False
        steer, claim = (self.steer_claim() if self.steer_claim else None) or ("", None)
        if claim is not None:
            t.claims.append(claim)
        t.text = "\n\n".join((nudge, *(GA.asked_first(g) for g, _ in self.ctx.waits()),
                              *((build_continuation("steer", steer),) if steer.strip() else ())))
        return True

    def _nudge(self, t: _Turns, r: PromptResult) -> str | None:
        """The nudge the turn gets; None when none is left. Empty turns are counted apart from the others."""
        if not r.empty:
            if t.nudges >= MAX_NUDGES:
                return None
            t.nudges += 1
            return HANDBACK_NUDGE
        t.empties += 1
        binding = self.binding["name"]
        why = (f"empty turn on {binding} ({r.usage.output_tokens + r.usage.thought_tokens} output tokens, no text, "
               "no tool call)")
        if t.empties >= MAX_EMPTY_TURNS:
            t.status, t.err = Ending.EMPTY_TURN, f"{t.empties} empty turns on {binding}"
            self.emit(SessionEvent("status", f"{why}: the session ends as empty_turn"))
            return None
        self.emit(SessionEvent("status", f"{why}: one nudge"))
        return EMPTY_TURN_NUDGE

    def _see_usage(self, t: _Turns, e: SessionEvent, guard: _TurnGuard) -> None:
        """Read a model call's gauge against the mark and the line. An event may also bring the fixed prompt the driver
        measured, in tokens."""
        fixed = e.data.get("fixed")
        if isinstance(fixed, int):
            if fixed != self.limits.retire.fixed:
                self.limits = replace(self.limits, retire=replace(self.limits.retire, fixed=fixed))
                guard.limits = self.limits
            t.fixed_prompt = fixed
            with contextlib.suppress(Exception):
                self.store.runs.set_fixed_prompt(self.ctx.worker_id, fixed)
        if t.wrapup_started:
            t.wrapup_calls += 1
        gauge = _gauge(e)
        if gauge is not None:
            self.ctx.context_late = self.limits.retire.past(gauge)
            t.over_line = self.limits.retire.reached(gauge)

    async def _guarded_turn(self, t: _Turns, text: str, *, timeout: float, guard: _TurnGuard,
                            carried: list[Interrupt], claims: list[Callable[[bool], None]],
                            unreturned: Callable[[PromptResult], None]) -> PromptResult:
        """`prompt_turn` with its events read. The backend's `sent` event settles what the prompt carries: `carried` and
        `claims`."""
        def on_event(e: SessionEvent) -> None:
            if e.kind == "sent":
                self._settle(carried, True)
                self._told(claims, True)
            else:
                self.emit(e)
            if e.kind == "usage":
                self._see_usage(t, e, guard)
            guard.watch(e)

        return await prompt_turn(self.session, text, on_event, timeout=timeout, guard=guard, unreturned=unreturned)


def _served_by(model: str, r: PromptResult) -> bool:
    """Whether every model call of the turn was answered by the binding's `model`; a call that named no model counts as
    not. It holds for a cancelled turn too, whose model the driver does not check."""
    calls = r.model_calls or ([ModelCall(r.usage, r.served_model)] if r.served_model or r.tool_calls else [])
    return all(c.served_model is not None and model_matches(model, c.served_model) for c in calls)


def _record_turn(store: EventStore, binding: dict, r: PromptResult, *, worker_id: str, role: str,
                 session_id: str) -> Usage:
    """Write the turn's usage rows, one for each model call the driver reported, else one for its total. Returns the
    priced sum, with the turn's own context gauge."""
    total = Usage()
    for call in r.model_calls or [ModelCall(r.usage, r.served_model)]:
        u = priced(binding, call.usage)
        store.runs.record_usage(worker_id=worker_id, role=role, binding=binding["name"], input_tokens=u.input_tokens,
                                output_tokens=u.output_tokens, cache_read_tokens=u.cache_read_tokens,
                                cache_write_tokens=u.cache_write_tokens, thought_tokens=u.thought_tokens,
                                cost_usd=u.cost_usd, context_used=u.context_used,
                                context_size=u.context_size, tokens_scope=u.tokens_scope, cost_source=u.cost_source,
                                session_id=session_id, served_model=call.served_model)
        total.add(u)
    if r.usage.context_used is not None:
        total.context_used, total.context_size = r.usage.context_used, r.usage.context_size
    return total


def _record_open_turn(store: EventStore, binding: dict, session: WorkerSession, *, worker_id: str, role: str,
                      came: PromptResult | None = None) -> bool:
    """Record a turn that never returned its result: `came`, else what the session still has of it. False when it billed
    nothing. Call it before the session closes."""
    # it never awaits, so that a second cancel cannot cut it short, and it lets its own errors out to the caller
    if (cut := came or session.partial_turn()) is None:
        return False
    u = cut.usage
    if not (cut.model_calls or u.input_tokens or u.output_tokens or u.thought_tokens or u.cost_usd):
        return False
    _record_turn(store, binding, cut, worker_id=worker_id, role=role, session_id=session.session_id)
    return True
