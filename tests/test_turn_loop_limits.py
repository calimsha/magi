"""The turn loop's limits (`runtime/turnloop.py`): a turn silent past its ceiling or run past its wall clock, the
tool-error streak and the context gauge, the turn guard over a worker's tool calls (refusal streak, no magi call, a
hand-back in the wrap-up turn)."""
import asyncio
import re
from dataclasses import replace
from typing import Any, cast

import pytest
from fixtures.coordinator import open_gate
from fixtures.handback_prompt import _asks_for_handback
from fixtures.runtime import (
    ScriptedSession,
    bare_runtime,
    drive_turns,
    end,
    fake_hub,  # noqa: F401  (autouse: run_worker serves its MCP from an in-memory hub)
    fast_guard,
    never,
    one_shot,
    run_worker,
    runtime_over,
    serve,
    serve_probe_tools,
    stuck,
)
from fixtures.tuned import tuned
from fixtures.worker import async_caller, async_text_caller, worker_ctx

from magi.mcp import registry
from magi.mcp import worker as W
from magi.mcp.budget import ToolBudget
from magi.mcp.handback import HANDLER_SUMMARY_MAX, SHAPES, STAGE_MAX
from magi.mcp.refusal import ToolRefused
from magi.runtime import turnloop
from magi.runtime.base import PromptResult, SessionEvent, Usage
from magi.runtime.context_budget import Line
from magi.runtime.control import OPERATOR, PLANNER, WorkerControl
from magi.runtime.ending import Limiter
from magi.runtime.prompt import build_continuation, wrap_up
from magi.runtime.turnloop import (
    GAUGE_WRAPUP_PROMPT,
    GUARD_WRAPUP_PROMPT,
    HANDBACK_NUDGE,
    STEER_UNDELIVERED,
    TIMEOUT_WRAPUP_PROMPT,
    _ToolErrorStreak,
)
from magi.state import EventStore
from magi.state import gates as GT
from magi.state.models import NOTES_MAX


# ---------------------------------------------------------------- a turn past its ceiling
def test_a_roles_turn_ceiling_reaches_its_sessions_limits():
    rt = bare_runtime()
    assert rt.turn_timeout_for(None) == rt.turn_timeout_for("scout") == 1800
    rt.cfg["roles"]["scout"] = {**rt.cfg["roles"]["scout"], "turn_timeout_seconds": 900}         # a live-config change applies at once
    assert (rt.turn_limits("scout").turn_timeout, rt.turn_limits("handler").turn_timeout) == (900, 1800)


class _Clock:
    """The turn loop's `time.monotonic`, moved only by the test."""

    def __init__(self) -> None:
        self.now = 1000.0

    def monotonic(self) -> float:
        return self.now


@pytest.fixture
def clock(monkeypatch) -> _Clock:
    """The turn loop's clock, a `_Clock` the test moves."""
    c = _Clock()
    monkeypatch.setattr(turnloop, "time", c)
    return c


EVENTS = (SessionEvent("text", "looking"), SessionEvent("thought", "maybe ssh"),
          SessionEvent("tool_call", "mcp__magi__exec", {"tool_call_id": "c1"}),
          SessionEvent("tool_result", "ok", {"tool_call_id": "c1"}),
          SessionEvent("usage", "", {"used": 200, "size": 100_000}), SessionEvent("status", "retry 1/3: overloaded"))


def test_a_turn_that_keeps_emitting_events_is_never_cut_however_long_it_runs(tmp_path, clock):
    """Any event of the session's starts the silence again: a turn whose events come just short of its ceiling apart
    runs to many times it uncut, and its hand-back ends the session with no limiter."""
    d, rt = runtime_over(tmp_path)
    ctx = worker_ctx(tmp_path, "handler")
    began = clock.now

    async def works(session, text):
        for e in EVENTS * 2:
            clock.now += 999
            await asyncio.sleep(0.03)                              # the guard looks, just short of the ceiling
            session.emit(e)
        ctx.handbacks.append({"summary": "the shell is up"})
        return end("done")

    s = ScriptedSession(works)
    out, _, _ = drive_turns(rt, d, s, ctx=ctx, turn_timeout=1000)
    assert clock.now - began > 10 * 1000 and s.cancels == 0
    assert (out.status, out.turns, out.limiter, out.retire_why) == ("handback", 1, None, None)


@pytest.mark.parametrize("hands_back", [True, False])
def test_a_turn_silent_for_its_ceiling_is_cancelled_once_and_gets_one_wrap_up_turn(tmp_path, clock, hands_back):
    """The silence counts from the last event and does not cut the wrap-up turn. The session is retired whether that
    turn hands back or not."""
    d, rt = runtime_over(tmp_path)
    ctx = worker_ctx(tmp_path, "handler")

    async def goes_silent(session, text):
        clock.now += 999
        session.emit(EVENTS[0])
        clock.now += 999
        await asyncio.sleep(0.05)                                  # five polls a second short of it: the turn goes on
        assert session.cancels == 0
        clock.now += 1
        return await session.until_cancel()

    async def wrap(session, text):
        clock.now += 10_000
        await asyncio.sleep(0.05)
        if hands_back:
            ctx.handbacks.append({"summary": "stopped at the ceiling"})
        return end("wrapped")

    s = ScriptedSession(goes_silent, wrap)
    out, _, _ = drive_turns(rt, d, s, ctx=ctx, turn_timeout=1000)
    assert s.cancels == 1 and s.prompts[1:] == [wrap_up(TIMEOUT_WRAPUP_PROMPT, "handler")]
    assert out.status == ("handback" if hands_back else "retired")
    assert out.turns == 2 and out.limiter is Limiter.TURN_TIMEOUT
    assert (out.retire_why or "").startswith("turn timeout")


@pytest.mark.parametrize("by", [OPERATOR, PLANNER])
def test_an_interrupt_pending_as_a_turn_reaches_its_ceiling_is_taken_first(tmp_path, clock, by):
    """A steer of the operator's or the planner's that waits when the silence reaches the ceiling cancels the turn in
    its place: it is the next prompt, and no limit cut the session."""
    d, rt = runtime_over(tmp_path)
    ctx = worker_ctx(tmp_path, "handler")
    control = WorkerControl()
    control.attach(ctx)

    async def silent_and_steered(session, text):
        assert control.interrupt("look at /admin first", "steer", by=by)
        clock.now += 1000
        return await session.until_cancel()

    def hands_back(session, text):
        ctx.handbacks.append({"summary": "admin mapped"})
        return end("done")

    s = ScriptedSession(silent_and_steered, hands_back)
    out, _, _ = drive_turns(rt, d, s, ctx=ctx, control=control, turn_timeout=1000)
    kind = "steer" if by == OPERATOR else "interrupt"
    assert s.cancels == 1 and s.prompts[1:] == [build_continuation(kind, "look at /admin first")]
    assert (out.status, out.limiter, out.retire_why) == ("handback", None, None)


def test_a_silent_turn_that_ignores_its_cancel_gets_one_grace_and_is_lost_on_the_timeouts_reason(
        tmp_path, monkeypatch, clock):
    """The grace runs from the cancel and includes the wait for the transport to take it."""
    d, rt = runtime_over(tmp_path)
    at: dict[str, float] = {}

    async def deaf(session, text):
        clock.now += 1                                             # silent for its ceiling at once
        try:
            await asyncio.sleep(3600)
        finally:
            at["given up"] = asyncio.get_running_loop().time()

    s = ScriptedSession(deaf)

    async def unanswered():                                        # the transport takes the cancel and never acks it
        s.cancels += 1
        at["cancelled"] = asyncio.get_running_loop().time()
        await asyncio.sleep(3600)

    monkeypatch.setattr(s, "cancel", unanswered)
    out, _, _ = drive_turns(rt, d, s, turn_timeout=1.0)            # a grace of 1 s
    assert s.cancels == 1 and out.status == "error" and out.turns == 1
    assert out.limiter is Limiter.TURN_TIMEOUT and (out.retire_why or "").startswith("turn timeout")
    assert (out.err or "").startswith("turn timeout") and "did not end on cancel" in (out.err or "")
    assert at["given up"] - at["cancelled"] < 1.5                  # one grace, not two


def test_a_tools_wait_is_cut_only_where_its_silence_would_reach_the_turns_ceiling(tmp_path, monkeypatch, clock):
    """A wait is clamped to the last event plus the ceiling, less a margin; in a wrap-up turn, to that
    turn's own end."""
    d, rt = runtime_over(tmp_path)
    ctx = worker_ctx(tmp_path, "handler")
    monkeypatch.setattr(W, "time", clock)

    async def works_long(session, text):
        for _ in range(5):
            clock.now += 900
            session.emit(EVENTS[2])
        assert ctx.clamp_wait(600) == (600, "")                    # 4500 s into a turn whose ceiling is 1000
        clock.now += 500                                           # a wait begun 500 s after the last event
        room, note = ctx.clamp_wait(600)
        assert room == 500 - W.WAIT_MARGIN_S and "of the 600s asked" in note
        clock.now += 500
        return await session.until_cancel()

    def wraps_up(session, text):
        clock.now += 100
        session.emit(EVENTS[2])
        assert ctx.clamp_wait(100) == (100, "")
        assert ctx.clamp_wait(600)[0] == 200 - W.WAIT_MARGIN_S
        return end("wrapped")

    s = ScriptedSession(works_long, wraps_up)
    out, _, _ = drive_turns(rt, d, s, ctx=ctx, turn_timeout=1000, wrapup_timeout=300)
    assert out.turns == 2 and out.limiter is Limiter.TURN_TIMEOUT


async def _emits_until_cancelled(session, text):
    """A scripted step: a turn that emits an event every 10 ms until it is cancelled."""
    while not session.cancels:
        session.emit(EVENTS[0])
        await asyncio.sleep(0.01)
    return await session.until_cancel()


def test_a_wrap_up_turn_that_keeps_emitting_events_ends_at_its_wall_clock(tmp_path):
    d, rt = runtime_over(tmp_path)
    over_the_line = PromptResult("cancelled", "partial", Usage(context_used=200, context_size=100_000), [])
    s = ScriptedSession(over_the_line, _emits_until_cancelled)
    out, _, _ = drive_turns(rt, d, s, retire=Line(tokens=150), wrapup_timeout=0.2)
    assert s.cancels == 1 and out.status == "retired" and out.turns == 2
    assert out.wrapup is not None and out.wrapup.bound == "time"


def test_a_one_shot_turn_that_keeps_emitting_events_ends_at_its_wall_clock(tmp_path):
    d, rt = runtime_over(tmp_path)
    tuned("runtime.worker_run.PLANNER_TURN_S", 0.2)
    s = ScriptedSession(_emits_until_cancelled)
    serve(rt, lambda spec: s)
    _, r = one_shot(rt, d, on_event=lambda e: None)
    assert s.cancels == 1 and r.timed_out and r.stop_reason == "cancelled"
    assert (r.error or "").startswith("turn timeout")


def test_a_lost_turns_billed_call_is_one_usage_row_though_its_own_result_comes_after_it_was_given_up(tmp_path):
    d, rt = runtime_over(tmp_path)
    late: list = []

    async def billed_then_deaf(session, text):
        session.bill(input_tokens=160, output_tokens=20, cost_usd=2.5, served_model="mistral/zai-glm-5-3")
        try:
            await asyncio.sleep(3600)
        except asyncio.CancelledError:                             # given up: the turn's own result comes anyway
            late.append(replace(session.running))
            return late[-1]

    out, _, store = drive_turns(rt, d, ScriptedSession(billed_then_deaf), turn_timeout=0.3)
    assert late and out.status == "error" and "did not end on cancel" in (out.err or "")
    assert [(r["input_tokens"], r["cost_usd"]) for r in store.runs.usage_rows()] == [(160, 2.5)]
    assert store.runs.cost_usd() == 2.5 and out.usage.cost_usd == 2.5


@pytest.mark.parametrize("stop", ["rate_limited", "billing"])
def test_a_turn_that_ended_before_its_ceilings_cancel_took_effect_keeps_its_stop(tmp_path, clock, stop):
    """The ceiling trips while the driver's turn settles on its own stop, which stands: the session ends on it, for
    the provider's cool-down, with no wrap-up turn."""
    d, rt = runtime_over(tmp_path)

    async def settling(session, text):
        clock.now += 1000                                          # the ceiling passes as the turn settles
        await session.until_cancel()                               # the cancel comes, too late to abort anything
        return PromptResult(stop, "", Usage(), [], f"{stop}: the provider said no")

    s = ScriptedSession(settling, end("wrapped"))
    out, _, _ = drive_turns(rt, d, s, turn_timeout=1000)
    assert s.cancels == 1 and len(s.prompts) == 1
    assert (out.status, out.err, out.retire_why, out.limiter) == (stop, f"{stop}: the provider said no", None, None)


def test_a_turn_that_ends_as_its_ceiling_passes_keeps_its_ending(tmp_path, clock):
    """A turn that ended by itself is not stopped by the trip: its session gets a nudge, not a cancel or a
    wrap-up turn."""
    d, rt = runtime_over(tmp_path)
    ctx = worker_ctx(tmp_path, "handler")

    def ends_late(session, text):
        clock.now += 1000
        return end("not yet")

    def hands_back(session, text):
        clock.now += 1000
        ctx.handbacks.append({"summary": "done in time"})
        return end("done")

    s = ScriptedSession(ends_late, hands_back)
    out, _, _ = drive_turns(rt, d, s, ctx=ctx, turn_timeout=1000)
    assert s.cancels == 0 and s.prompts[1] == HANDBACK_NUDGE
    assert out.status == "handback" and out.limiter is None and out.turns == 2


@pytest.mark.parametrize(("stop", "ending"), [("rate_limited", "rate_limited"), ("billing", "billing"),
                                              ("error", "error"), ("max_turns", "retired")])
def test_a_wrap_up_turn_the_backend_fails_ends_on_that_failure_and_the_session_stays_retired(tmp_path, clock, stop,
                                                                                             ending):
    """The coordinator cools or counts the backend's failure; any other stop ends the session retired."""
    d, rt = runtime_over(tmp_path)

    async def goes_silent(session, text):
        clock.now += 1000
        return await session.until_cancel()

    s = ScriptedSession(goes_silent, PromptResult(stop, "", Usage(), [], f"the backend stopped the turn: {stop}"))
    out, _, _ = drive_turns(rt, d, s, turn_timeout=1000)
    assert s.prompts[1:] == [wrap_up(TIMEOUT_WRAPUP_PROMPT, "handler")]
    assert out.status == ending and (out.retire_why or "").startswith("turn timeout")
    assert out.err == (None if ending == "retired" else f"the backend stopped the turn: {stop}")


def test_a_wrap_up_turn_that_parks_at_a_gate_without_a_hand_back_retires_the_session(tmp_path, clock):
    """The gate's decision wakes a fresh session, and a steer queued as that turn ends does not resume this one."""
    d, rt = runtime_over(tmp_path)
    store = EventStore(d)
    control = WorkerControl()

    async def asks_a_gate_and_goes_silent(session, text):
        open_gate(store, "10.0.0.5", "state-change", "write marker")
        clock.now += 1000
        return await session.until_cancel()

    async def wraps_up_without_a_hand_back(session, text):
        await asyncio.sleep(0.05)                                  # the guard has looked
        assert control.interrupt("try the backup on port 8080", "steer")
        return end("waiting on the gate")

    s = ScriptedSession(asks_a_gate_and_goes_silent, wraps_up_without_a_hand_back, end("8080 tried"))
    out, lines, _ = drive_turns(rt, d, s, store=store, control=control, poll_s=60.0, turn_timeout=1000)
    assert s.prompts[1:] == [wrap_up(TIMEOUT_WRAPUP_PROMPT, "handler")]
    assert out.status == "parked" and (out.retire_why or "").startswith("turn timeout")
    assert GT.of(store.state, "10.0.0.5")
    assert len([x for x in lines if x.startswith(STEER_UNDELIVERED.format(by=OPERATOR, why=""))]) == 1


def test_an_operator_hand_back_queued_before_a_wrap_up_turn_starts_rides_on_that_turn(tmp_path, clock):
    d, rt = runtime_over(tmp_path)
    ctx = worker_ctx(tmp_path, "handler")
    control, settled = WorkerControl(), []
    control.attach(ctx)

    async def stopped(session, text):
        clock.now += 1000
        cut = await session.until_cancel()
        assert control.interrupt("name the admin panel first", "handback", settle=settled.append)
        return cut

    def hands_back(session, text):
        ctx.handbacks.append({"summary": "stopped as asked"})
        return end("handed back")

    s = ScriptedSession(stopped, hands_back)
    out, _, _ = drive_turns(rt, d, s, ctx=ctx, control=control, turn_timeout=1000)
    assert s.cancels == 1 and s.prompts[1:] == [wrap_up(TIMEOUT_WRAPUP_PROMPT, "handler")
                                                + "\n\nOperator note: name the admin panel first"]
    assert settled == [True] and out.status == "handback" and (out.retire_why or "").startswith("turn timeout")


def test_a_timed_out_turn_marks_the_session_lost_so_it_is_never_resumed(tmp_path):
    """A turn that never answers ends as a timeout error and the session is lost (WorkResult.retired): the
    coordinator must start fresh from the ledger instead of resuming a session that may still be wedged."""
    rt = bare_runtime()   # prompt_turn never reaches Docker
    r = asyncio.run(rt.prompt_turn(cast(Any, ScriptedSession(never)), "hello", timeout=0.05))
    assert r.lost and r.stop_reason == "error"
    d, _ = runtime_over(tmp_path)
    for cap in (0, 6):                                    # with and without the tool-error streak guard
        out, _, _ = drive_turns(rt, d, ScriptedSession(never), turn_timeout=0.05, max_turns=3,
                                tool_error_streak=cap)
        assert out.status == "error" and out.turns == 1
        assert (out.retire_why or "").startswith("turn timeout")        # → WorkResult.retired: never resumed


def test_a_timed_out_turn_is_cancelled_keeps_its_usage_and_gets_one_wrap_up_turn(tmp_path, monkeypatch):
    """At its silence ceiling the turn is cancelled (session/cancel), its partial usage is recorded, the worker gets
    exactly one wrap-up turn, and the result is retired so the coordinator never resumes the session."""
    d, rt = runtime_over(tmp_path, seed=False)
    fast_guard(rt, monkeypatch)
    rt.turn_timeout_for = lambda role, cfg=None: 0.3

    def slow(session, text):                                    # a turn that only ends when cancelled
        return session.until_cancel(Usage(input_tokens=900, output_tokens=40))

    s = ScriptedSession(slow, end("notes written", input_tokens=50, output_tokens=5))
    serve(rt, lambda spec: s)
    r = run_worker(rt, d, worker_id="reviewer-t1")
    assert s.cancels == 1
    assert s.prompts[1:] == [wrap_up(TIMEOUT_WRAPUP_PROMPT, "reviewer")]      # exactly one wrap-up turn, a reviewer's
    assert r.status == "retired" and r.retired and (r.retire_reason or "").startswith("turn timeout")
    assert r.turns == 2 and r.usage.input_tokens == 950           # the cancelled turn's partial usage is kept
    st = EventStore(d)
    assert sum(u["input_tokens"] for u in st.runs.usage_summary()) == 950
    row = st.runs.session_for_worker("reviewer-t1")
    assert row is not None and row["status"] == "retired" and row["ended_ts"]


# ---------------------------------------------------------------- the tool-error streak and the context gauge
def test_tool_error_streak_trips_on_failed_magi_results_but_not_readable_text():
    """A failed result with no readable text is the hidden isError shape. Any result that answers, a refusal too,
    shows the transport alive and resets the streak; a cap of 0 is off."""
    def call(cid, status="failed", text=""):
        return SessionEvent("tool_result", text, {"tool_call_id": cid, **({"status": status} if status else {})})

    hidden, seen = _ToolErrorStreak(3), []
    for n in range(3):
        hidden.see(SessionEvent("tool_call", "mcp__magi__read_file", {"tool_call_id": f"c{n}"}))
        seen.append(hidden.see(call(f"c{n}")))                         # no readable text: one failure each
    assert seen[:2] == [None, None] and seen[2] and "3" in seen[2]

    long_run = _ToolErrorStreak(6)
    sentences = [long_run.see(call(f"c{n}")) for n in range(50)]
    assert next(i for i, s in enumerate(sentences) if s) == 5

    # a harness-shaped refusal text answers the call: the transport is alive, the streak resets
    readable = _ToolErrorStreak(3)
    for n in range(10):
        readable.see(SessionEvent("tool_call", "mcp__magi__record_attempt", {"tool_call_id": f"c{n}"}))
        assert readable.see(call(f"c{n}", text="REFUSED: worker:w1 owns 'h1' but the event names 'h2'")) is None

    reset = _ToolErrorStreak(2)
    assert reset.see(call("c1")) is None
    assert reset.see(call("c2", status="", text="ok")) is None
    assert reset.see(call("c3")) is None                                # one failure since the reset: not two
    assert _ToolErrorStreak(0).see(call("c4")) is None                  # cap 0: the guard is off


def test_a_turn_the_tool_error_streak_ends_is_cancelled_and_keeps_its_partial_usage(tmp_path):
    """The streak guard cancels the turn through session/cancel; the session ends as an error whose cancelled turn's
    partial usage is recorded in the ledger."""
    d, rt = runtime_over(tmp_path)

    async def failing_tools(session, text):
        for n in range(3):
            session.emit(SessionEvent("tool_call", "mcp__magi__read_file", {"tool_call_id": f"c{n}"}),
                         SessionEvent("tool_result", "", {"tool_call_id": f"c{n}", "status": "failed"}))
        return await session.until_cancel()

    s = ScriptedSession(failing_tools)
    out, _, _ = drive_turns(rt, d, s, tool_error_streak=3)
    assert s.cancels == 1 and len(s.prompts) == 1
    assert out.status == "error" and out.retire_why                    # the session is retired, never resumed
    assert out.usage.input_tokens == 7
    assert [u["input_tokens"] for u in EventStore(d).runs.usage_summary()] == [7]


def test_a_batch_that_crosses_the_line_runs_to_its_results_and_gets_the_wrap_up_turn(tmp_path):
    """The harness cancels nothing between the model call that reaches the line and the wrap-up turn."""
    d, rt = runtime_over(tmp_path)
    seen: list = []
    handbacks: list[dict] = []

    def batch(session, text):
        session.emit(SessionEvent("usage", "", {"used": 200, "size": 100_000}),
                     SessionEvent("tool_call", "mcp__magi__exec", {"tool_call_id": "c1"}),
                     SessionEvent("tool_result", "ok", {"tool_call_id": "c1"}))
        return end("batch done")

    def wrap(session, text):
        handbacks.append({"summary": "handed back at the line"})
        return end()

    s = ScriptedSession(batch, wrap)
    out, _, _ = drive_turns(rt, d, s, handbacks=handbacks, retire=Line(tokens=150), events=seen)
    assert s.cancels == 0                                    # no batch in flight is cut
    assert any(e.kind == "tool_result" and e.text == "ok" for e in seen)   # the batch's result is kept
    assert s.prompts[1:] == [wrap_up(GAUGE_WRAPUP_PROMPT, "handler")]
    assert out.status == "handback" and out.limiter is Limiter.RETIRE_LINE and out.turns == 2
    assert out.retire_why and "200" in out.retire_why
    assert out.wrapup is not None and (out.wrapup.bound, out.wrapup.calls) == ("handback", 0)


def test_a_usage_event_reporting_the_fixed_prompt_redraws_the_line(tmp_path):
    """The line is drawn over working tokens: 85,000 on a 200,000 window is under it only with the 10,000-token fixed
    prompt taken out."""
    d, rt = runtime_over(tmp_path)

    def first(fixed):
        def step(session, text):
            data = {"used": 85_000, "size": 200_000}
            if fixed:
                data["fixed"] = 10_000
            session.emit(SessionEvent("usage", "", data))
            return end("done")
        return step

    for fixed, limiter in ((True, None), (False, Limiter.RETIRE_LINE)):
        handbacks: list[dict] = []
        def hands_back(session, text, handbacks=handbacks):
            handbacks.append({"summary": "done"})
            return end()
        out, _, _ = drive_turns(rt, d, ScriptedSession(first(fixed), hands_back), handbacks=handbacks,
                                retire=Line(None, 0.4))
        assert out.status == "handback" and out.limiter is limiter
        assert out.fixed_prompt == (10_000 if fixed else None)
        assert (out.wrapup is None) is fixed


def test_the_stop_between_model_calls_wraps_up_as_a_line_stop_not_a_timeout(tmp_path):
    """The pi extension stops a turn at the line, and it comes back `cancelled`."""
    d, rt = runtime_over(tmp_path)

    def over_the_line(session, text):
        session.emit(SessionEvent("usage", "", {"used": 200, "size": 100_000}))
        return PromptResult("cancelled", "partial", Usage(input_tokens=40, context_used=200, context_size=100_000), [])

    def slow(session, text):
        return session.until_cancel(Usage(input_tokens=40))

    for first, turn_timeout, prompt, limiter, words in (
            (over_the_line, 60.0, GAUGE_WRAPUP_PROMPT, Limiter.RETIRE_LINE, ("200", "150")),
            (slow, 0.2, TIMEOUT_WRAPUP_PROMPT, Limiter.TURN_TIMEOUT, ("turn timeout",))):
        s = ScriptedSession(first, end())                   # the wrap-up turn ends with no hand-back
        out, _, _ = drive_turns(rt, d, s, turn_timeout=turn_timeout, retire=Line(tokens=150), tool_error_streak=0)
        assert s.cancels == (0 if first is over_the_line else 1)
        assert s.prompts[1:] == [wrap_up(prompt, "handler")]
        assert out.status == "retired" and out.limiter is limiter
        assert all(w in (out.retire_why or "") for w in words)


def test_a_wrap_up_turn_past_the_line_keeps_its_hand_back(tmp_path):
    """The wrap-up turn starts past the line, so its own gauge cancels nothing."""
    d, rt = runtime_over(tmp_path)
    past = SessionEvent("usage", "", {"used": 200, "size": 100_000})

    def stopped(session, text):
        session.emit(past)
        return PromptResult("cancelled", "partial", Usage(input_tokens=40, output_tokens=5, context_used=200,
                                                          context_size=100_000), [])

    for first in (stopped, end(context_used=200, context_size=100_000)):
        handbacks: list[dict] = []

        def hands_back(session, text, handbacks=handbacks):
            session.emit(past)                              # the model call that carries the hand-back
            handbacks.append({"summary": "ESC8 refuted"})
            return end()

        s = ScriptedSession(first, hands_back)
        out, _, _ = drive_turns(rt, d, s, handbacks=handbacks, retire=Line(tokens=150))
        assert out.status == "handback" and out.turns == 2 and s.cancels == 0
        assert out.retire_why and "200" in out.retire_why


def test_the_wrap_up_turn_ends_at_its_first_bound_and_keeps_what_the_return_would_lose(tmp_path):
    """The bounds are wrapup_timeout_seconds, four model calls and the context ceiling. Without a hand-back the last
    text is kept on the wrapup."""
    d, rt = runtime_over(tmp_path)

    def stopped(session, text):
        return PromptResult("cancelled", "partial", Usage(context_used=200, context_size=100_000), [])

    # handback bound, with the session's last text not kept because the hand-back is
    handbacks: list[dict] = []

    def hands_back(session, text):
        handbacks.append({"summary": "done"})
        return end("wrapped up")

    out, _, _ = drive_turns(rt, d, ScriptedSession(stopped, hands_back), handbacks=handbacks,
                            retire=Line(tokens=150), wrapup_timeout=5.0)
    assert out.status == "handback" and out.wrapup and out.wrapup.bound == "handback"
    assert out.wrapup.kept_text is None

    # the call bound: four model calls in the wrap-up turn stop it before a fifth
    def four_calls(session, text):
        for n in range(4):
            session.emit(SessionEvent("usage", "", {"used": 0, "size": 100_000}))
        return PromptResult("cancelled", "partial", Usage(context_used=0, context_size=100_000), [])

    out, _, _ = drive_turns(rt, d, ScriptedSession(stopped, four_calls), retire=Line(tokens=150), wrapup_timeout=5.0)
    assert out.status == "retired" and out.wrapup and (out.wrapup.bound, out.wrapup.calls) == ("calls", 4)
    assert out.wrapup.kept_text == "partial"

    # the time bound: a wrap-up turn that runs past wrapup_timeout_seconds and ends without a hand-back
    out, _, _ = drive_turns(rt, d, ScriptedSession(stopped, stuck), retire=Line(tokens=150),
                            wrapup_timeout=0.05, turn_timeout=60.0)
    assert out.status == "retired" and out.wrapup and out.wrapup.bound == "time"

    # the ceiling bound: a wrap-up turn's model call reaches the gross ceiling
    async def ceiling_wrap(session, text):
        session.emit(SessionEvent("usage", "", {"used": 950_000, "size": 1_000_000}))
        return await session.until_cancel()

    out, _, _ = drive_turns(rt, d, ScriptedSession(stopped, ceiling_wrap), retire=Line(tokens=150),
                            wrapup_timeout=5.0)
    assert out.status == "retired" and out.limiter is Limiter.RETIRE_LINE   # the first limit that cut the session
    assert out.wrapup and out.wrapup.bound == "ceiling"


def test_a_steer_during_a_wrap_up_turn_keeps_the_wrap_up_marker(tmp_path):
    """An operator steer taken mid-wrap-up replaces the prompt with its continuation and keeps `WRAPUP_MARKER` at
    its start, so the runner extension still recognizes the wrap-up turn and enforces its four model calls."""
    from magi.runtime.prompt import WRAPUP_MARKER
    d, rt = runtime_over(tmp_path)
    control = WorkerControl()
    handbacks: list[dict] = []

    async def wraps_and_steers(session, text):
        assert control.interrupt("pivot to ssh", "steer")
        return await session.until_cancel()

    def hands_back(session, text):
        handbacks.append({"summary": "done"})
        return end()

    s = ScriptedSession(end(context_used=200, context_size=100_000), wraps_and_steers, hands_back)
    out, _, _ = drive_turns(rt, d, s, control=control, handbacks=handbacks, retire=Line(tokens=150), poll_s=0.01)
    assert len(s.prompts) == 3 and all(p.startswith(WRAPUP_MARKER) for p in s.prompts[1:])
    assert "pivot to ssh" in s.prompts[2] and out.status == "handback"
    assert out.wrapup is not None and out.wrapup.bound == "handback"


def test_a_wrap_up_turn_ended_by_an_operator_retire_records_no_bound(tmp_path):
    """A wrap-up turn ended by an operator's retire interrupt (no hand-back, no call/time/ceiling bound reached)
    records no bound, not a fallback bound that never fired."""
    d, rt = runtime_over(tmp_path)
    control = WorkerControl()

    async def wraps_and_retires(session, text):
        assert control.retire("stop now")
        return await session.until_cancel()

    s = ScriptedSession(end(context_used=200, context_size=100_000), wraps_and_retires)
    out, _, _ = drive_turns(rt, d, s, control=control, retire=Line(tokens=150), poll_s=0.01)
    assert out.status == "retired" and out.wrapup is not None
    assert out.wrapup.bound is None and out.wrapup.calls == 0


@pytest.mark.parametrize("stop", ["refusal", "billing"])
def test_a_wrap_up_turn_ended_by_a_stopped_ending_keeps_no_last_text(tmp_path, stop):
    """A wrap-up turn ended by a safety block or a refused spend records that ending and keeps no last text: a
    stopped session's words reach no next session; its wrap-up record has no bound and no kept text."""
    d, rt = runtime_over(tmp_path)
    frozen = {"context_used": 200, "context_size": 100_000}

    def stopped(session, text):
        return PromptResult(stop, "SECRET-PARTIAL", Usage(context_used=200, context_size=100_000), [], "stopped")

    out, _, _ = drive_turns(rt, d, ScriptedSession(end(**frozen), stopped), retire=Line(tokens=150))
    assert out.status == stop and out.wrapup is not None
    assert out.wrapup.bound is None and out.wrapup.kept_text is None


def test_a_session_cut_at_the_ceiling_gets_no_wrap_up_turn(tmp_path):
    """A model call at gross 90% of the window cuts the session at once, mid-batch if it must, with no wrap-up turn:
    the ending is retired, its limiter context_ceiling, and no wrapup is recorded."""
    d, rt = runtime_over(tmp_path)

    async def over(session, text):
        session.emit(SessionEvent("usage", "", {"used": 950_000, "size": 1_000_000}))
        return await session.until_cancel()

    s = ScriptedSession(over, end("never"))
    out, _, _ = drive_turns(rt, d, s, retire=Line(tokens=150))
    assert s.cancels == 1 and len(s.prompts) == 1
    assert out.status == "retired" and out.limiter is Limiter.CONTEXT_CEILING and out.wrapup is None
    assert "950000" in (out.retire_why or "") or "context" in (out.retire_why or "")


# ---------------------------------------------------------------- the turn guard over a worker's tool calls
def test_turn_guard_refusal_streak_and_no_magi_call_trip(tmp_path, monkeypatch):
    """K consecutive REFUSED results trip the guard (an ERROR or a normal result resets the streak); a turn
    with no magi call for idle_s trips it too, but not while a magi call is running."""
    class Probes(registry.Bodies):
        def policy(self) -> str:
            raise ToolRefused("not for this role")

        def fine(self) -> str:
            return "ok"

        async def slow(self) -> str:
            await asyncio.sleep(0.1)
            return "done"
    serve_probe_tools(monkeypatch, Probes)

    d, rt = runtime_over(tmp_path)
    ctx = worker_ctx(tmp_path, "probe")
    call = async_caller(W.build_worker_mcp(ctx))

    async def refused_forever(session, text):
        for name in ("policy", "policy", "fine", "policy", "policy", "policy"):
            await call(name)
        return await session.until_cancel()

    s = ScriptedSession(refused_forever, end("ok"))
    out, _, _ = drive_turns(rt, d, s, ctx=ctx, refusal_streak=3)
    assert ctx.turn.refusal_streak == 3 and s.cancels == 1
    assert out.status == "retired" and out.retire_why
    assert s.prompts[1] == wrap_up(GUARD_WRAPUP_PROMPT, ctx.role, why=out.retire_why)

    ctx2 = worker_ctx(tmp_path / "idle", "probe")
    call2 = async_caller(W.build_worker_mcp(ctx2))

    async def one_slow_call_then_idle(session, text):
        await call2("slow")                                   # 0.1 s in flight: longer than idle_s, not idle
        assert session.cancels == 0
        return await session.until_cancel()                       # then nothing: CLI built-ins only, or idle

    s2 = ScriptedSession(one_slow_call_then_idle, end("ok"))
    out2, _, _ = drive_turns(rt, d, s2, ctx=ctx2, idle_s=0.05)
    assert s2.cancels == 1 and out2.status == "retired"


def test_turn_guard_a_hand_back_in_the_wrap_up_turn_stands_and_the_session_still_retires(tmp_path):
    d, rt = runtime_over(tmp_path)
    ctx = worker_ctx(tmp_path, "handler")
    ctx.budget = ToolBudget(1)
    call = async_caller(W.build_worker_mcp(ctx))

    async def over(session, text):
        await call("skill_load", name="web-recon")
        await call("skill_load", name="web-recon")
        return await session.until_cancel()

    async def hands_back(session, text):
        ctx.handbacks.append({"summary": "state written", "next_objective": "continue"})
        return end("handed back")

    out, _, _ = drive_turns(rt, d, ScriptedSession(over, hands_back), ctx=ctx)
    assert out.status == "handback" and out.retire_why                 # the hand-back stands; the session is retired
    assert out.limiter is Limiter.TOOL_BUDGET                          # and names the limit that cut it


@pytest.mark.parametrize("role", ["handler", "screen", "reviewer"])
def test_a_guard_wrap_up_turn_asks_a_role_for_the_hand_back_fields_its_schema_has(tmp_path, role):
    """The turn loop fills the wrap-up prompt from the session's role: whatever field names the turn asks for are
    parameters of that role's `handback`, and `notes` is asked of exactly the roles whose hand-back has them."""
    d, rt = runtime_over(tmp_path)
    ctx = worker_ctx(tmp_path, role)
    ctx.budget = ToolBudget(1)
    call = async_caller(W.build_worker_mcp(ctx))

    async def over(session, text):
        await call("skill_load", name="web-recon")
        await call("skill_load", name="web-recon")
        return await session.until_cancel()

    s = ScriptedSession(over, end("ok"))
    out, _, _ = drive_turns(rt, d, s, ctx=ctx)
    fields = {f.name for f in SHAPES[role]}
    named = set(re.findall(r"`(\w+)`", s.prompts[1]))
    assert out.status == "retired" and named <= fields and ("notes" in named) is ("notes" in fields)


def test_an_over_limit_hand_back_ends_nothing_and_the_corrected_one_ends_the_session(tmp_path):
    """The refusal of a too long hand-back is an ordinary refused call: the turn ends without a hand-back (a nudge
    follows), nothing was recorded, and the hand-back made within the limits in the next turn ends the session."""
    d, rt = runtime_over(tmp_path)
    ctx = worker_ctx(tmp_path, "handler")
    call = async_text_caller(W.build_worker_mcp(ctx))
    seen: list[str] = []

    async def too_long(session, text):
        seen.append(await call("handback", summary="ok", next_objective="o" * (STAGE_MAX + 1)))
        assert ctx.handbacks == []                                     # the refusal recorded nothing
        return end("handed back")

    async def corrected(session, text):
        seen.append(await call("handback", summary="s" * HANDLER_SUMMARY_MAX, notes="n" * NOTES_MAX))
        return end("handed back")

    s = ScriptedSession(too_long, corrected)
    out, _, _ = drive_turns(rt, d, s, ctx=ctx)
    assert seen[0].startswith("REFUSED:")
    assert len(s.prompts) == 2 and _asks_for_handback(s.prompts[1])
    assert out.status == "handback" and out.turns == 2 and [h["notes"] for h in ctx.handbacks] == ["n" * NOTES_MAX]
