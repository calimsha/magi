"""The operator's and the planner's control of a running turn (`WorkerControl`): steer, hand-back and retire
interrupts, a steer queued as a session's last turn ends, and every steer the loop takes settled once."""
import asyncio
from typing import Any, cast

import pytest
from fixtures.coordinator import open_gate
from fixtures.runtime import (
    UNSENT,
    ScriptedSession,
    drive_turns,
    end,
    fake_hub,  # noqa: F401  (autouse: run_worker serves its MCP from an in-memory hub)
    run_worker,
    runtime_over,
    serve,
    stuck,
)
from fixtures.worker import worker_ctx

from magi.runtime import worker_run as WR
from magi.runtime.base import ModelCall, PromptResult, Usage
from magi.runtime.control import (
    OPERATOR,
    PLANNER,
    Interrupt,
    WorkerControl,
)
from magi.runtime.ending import Ending
from magi.runtime.prompt import build_continuation, wrap_up
from magi.runtime.turnloop import (
    GUARD_WRAPUP_PROMPT,
    OPERATOR_HANDBACK_PROMPT,
    PLANNER_HANDBACK_PROMPT,
    STEER_UNDELIVERED,
)
from magi.state import EventStore


# ---------------------------------------------------------------- the operator's control of a running turn
def test_worker_control_steer_interrupt_cancels_the_turn_and_is_the_next_prompt(tmp_path):
    d, rt = runtime_over(tmp_path)
    ctx = worker_ctx(tmp_path, "handler")
    control = WorkerControl()
    control.attach(ctx)

    async def steer_now(session):
        await session.started.wait()
        assert control.status()["turn_no"] == 1 and control.status()["turn_age_s"] is not None
        assert control.interrupt("try the backup on port 8080", "steer")

    async def follows(session, text):
        ctx.handbacks.append({"summary": "found it"})
        return end("done")

    s = ScriptedSession(stuck, follows)
    out, _, _ = drive_turns(rt, d, s, ctx=ctx, control=control, during=steer_now)
    assert s.cancels == 1
    assert s.prompts[1] == build_continuation("steer", "try the backup on port 8080")
    assert out.status == "handback" and out.retire_why is None   # same session, not retired
    assert control.status()["turn_age_s"] is None and control.status()["turn_no"] == 2


def test_worker_control_handback_interrupt_ends_in_a_hand_back_or_retires(tmp_path):
    for hands_back in (True, False):
        d, rt = runtime_over(tmp_path / str(hands_back))
        ctx = worker_ctx(tmp_path / str(hands_back), "handler")
        control = WorkerControl()
        control.attach(ctx)

        async def ask(session, control=control):
            await session.started.wait()
            assert control.interrupt("wrap it up", "handback")

        async def wrap(session, text, ctx=ctx, hands_back=hands_back):
            if hands_back:
                ctx.handbacks.append({"summary": "stopped as asked"})
            return end("wrapped")

        s = ScriptedSession(stuck, wrap)
        out, _, _ = drive_turns(rt, d, s, ctx=ctx, control=control, during=ask)
        assert s.cancels == 1 and s.prompts[1].startswith(wrap_up(OPERATOR_HANDBACK_PROMPT, "handler"))
        assert "wrap it up" in s.prompts[1]                                    # the operator's note rides on it
        if hands_back:
            assert out.status == "handback" and out.retire_why is None
        else:
            assert out.status == "retired" and out.retire_why


def test_worker_control_retire_and_interrupts_queued_between_turns(tmp_path):
    d, rt = runtime_over(tmp_path)
    ctx = worker_ctx(tmp_path, "handler")

    control = WorkerControl()
    control.attach(ctx)

    async def retire(session):
        await session.started.wait()
        assert control.retire("operator: wrong approach")

    s = ScriptedSession(stuck, end("ok"))
    out, _, _ = drive_turns(rt, d, s, ctx=ctx, control=control, during=retire)
    assert s.cancels == 1 and len(s.prompts) == 1                    # no wrap-up turn
    assert out.status == "retired" and "wrong approach" in (out.retire_why or "")     # the operator's reason is kept
    assert out.limiter is None                                        # an operator's cut is no harness limit

    # queued before the first prompt: a steer joins the prompt, nothing is cancelled
    control = WorkerControl()
    assert control.interrupt("look at /admin first", "steer")
    control.attach(ctx)

    async def hand_back(session, text):
        ctx.handbacks.append({"summary": "ok"})
        return end("ok")

    s = ScriptedSession(hand_back)
    out, _, _ = drive_turns(rt, d, s, ctx=ctx, control=control)
    assert s.cancels == 0 and s.prompts == ["go\n\n" + build_continuation("steer", "look at /admin first")]
    control.detach()
    assert control.done and not control.interrupt("late", "steer") and control.extend_budget(5) is None


def test_once_the_turn_loop_returns_its_control_takes_no_interrupt_while_the_notes_file_is_read(tmp_path, monkeypatch):
    """No turn follows the loop's return, so the control refuses an interrupt before it is detached, and drops a
    pending one."""
    d, rt = runtime_over(tmp_path)
    control = WorkerControl()
    seen: list[tuple] = []

    async def notes(ctx, emit):
        if control.status()["turn_no"]:                               # the read after the last turn, not the first
            seen.append((control.done, control.interrupt("late", "steer"), control.retire("late", by=PLANNER), control.take()))
        return []

    monkeypatch.setattr(WR, "_notes_state", notes)
    s = ScriptedSession(end("ok"))
    serve(rt, lambda spec: s)
    r = run_worker(rt, d, worker_id="reviewer-notes", control=control, max_turns=1)
    assert r.turns == len(s.prompts) == 1
    assert seen == [(False, False, False, None)]
    assert control.done

    pending = WorkerControl()
    assert pending.interrupt("look at /admin first", "steer")
    pending.loop_ended()
    assert pending.take() is None and not pending.done and not pending.interrupt("late", "steer")


@pytest.mark.parametrize("ending", ["handback", "parked"])
def test_a_steer_queued_as_the_sessions_last_turn_ends_is_that_sessions_next_prompt(tmp_path, ending):
    """The steer arrives after the turn guard's last look (the next is a minute away), as the turn hands
    back or parks."""
    d, rt = runtime_over(tmp_path)
    store = EventStore(d)
    handbacks: list[dict] = []
    control = WorkerControl()

    async def ends_steered(session, text):
        await asyncio.sleep(0.05)                                     # the guard has looked
        if ending == "handback":
            handbacks.append({"summary": "the login form is mapped"})
        else:
            open_gate(store, "10.0.0.5", "state-change", "write marker")
        assert control.interrupt("try the backup on port 8080", "steer")
        return end("done")

    s = ScriptedSession(ends_steered, end("8080 tried"))
    out, _, _ = drive_turns(rt, d, s, store=store, handbacks=handbacks, control=control, poll_s=60.0)
    assert s.prompts[1:] == [build_continuation("steer", "try the backup on port 8080")] and s.cancels == 0
    assert (out.status, out.turns) == (ending, 2) and control.take() is None


@pytest.mark.parametrize("ending", ["turns_spent", "refusal"])
def test_a_steer_queued_as_the_sessions_last_turn_ends_with_no_turn_left_is_said_undelivered(tmp_path, ending):
    """The last allowed turn and a safety refusal leave no turn: a status line says the steer was not delivered."""
    d, rt = runtime_over(tmp_path)
    handbacks: list[dict] = []
    control = WorkerControl()

    async def ends_steered(session, text):
        await asyncio.sleep(0.05)                                     # the guard has looked
        assert control.interrupt("try the backup on port 8080", "steer")
        if ending == "refusal":
            return PromptResult("refusal", "", Usage(), [], "safeguards flagged this session")
        handbacks.append({"summary": "the login form is mapped"})
        return end("done")

    s = ScriptedSession(ends_steered, end("8080 tried"))
    out, lines, _ = drive_turns(rt, d, s, handbacks=handbacks, control=control, poll_s=60.0,
                                max_turns=1 if ending == "turns_spent" else 6)
    assert len(s.prompts) == 1 and out.status == ("handback" if ending == "turns_spent" else "refusal")
    assert len([x for x in lines if x.startswith(STEER_UNDELIVERED.format(by=OPERATOR, why=""))]) == 1
    assert control.take() is None


def test_a_steer_a_guard_trips_wrap_up_turn_displaces_is_said_undelivered(tmp_path):
    d, rt = runtime_over(tmp_path)
    ctx = worker_ctx(tmp_path, "handler")
    control = WorkerControl()

    async def stuck_steered(session, text):
        for _ in range(3):                                            # three refused results in a row
            ctx.turn.result("refused")
        assert control.interrupt("try the backup on port 8080", "steer")
        return await session.until_cancel()

    s = ScriptedSession(stuck_steered, end("wrapped"))
    out, lines, _ = drive_turns(rt, d, s, ctx=ctx, control=control, refusal_streak=3)
    assert out.status == "retired" and out.retire_why
    assert s.cancels == 1 and s.prompts[1] == wrap_up(GUARD_WRAPUP_PROMPT, ctx.role, why=out.retire_why)
    assert len([x for x in lines if x.startswith(STEER_UNDELIVERED.format(by=OPERATOR, why=""))]) == 1


@pytest.mark.parametrize("path", ["sent", "unsent", "lost", "turns_spent", "wrap_up"])
def test_every_steer_the_loop_takes_is_settled_once_sent_with_its_prompt_or_said_undelivered(tmp_path, path):
    """`settle` is told sent only when the backend takes the prompt that carries the steer; otherwise a status line
    says why."""
    d, rt = runtime_over(tmp_path)
    ctx = worker_ctx(tmp_path, "handler")
    control, settled = WorkerControl(), []

    async def steered(session, text):
        if path == "wrap_up":
            for _ in range(3):                                        # three refused results in a row
                ctx.turn.result("refused")
        if path == "turns_spent":
            await asyncio.sleep(0.05)                                 # the guard has looked
            ctx.handbacks.append({"summary": "the login form is mapped"})
        assert control.interrupt("try the backup on port 8080", "steer", settle=settled.append)
        if path == "turns_spent":
            return end("done")
        cut = await session.until_cancel()
        return PromptResult("error", "", Usage(), [], "transport closed", lost=True) if path == "lost" else cut

    async def hands_back(session, text):
        ctx.handbacks.append({"summary": "8080 tried"})
        return end("done")

    s = ScriptedSession(steered, UNSENT if path == "unsent" else hands_back)
    out, lines, _ = drive_turns(rt, d, s, ctx=ctx, control=control, refusal_streak=3 if path == "wrap_up" else 0,
                                max_turns=1 if path == "turns_spent" else 6,
                                poll_s=60.0 if path == "turns_spent" else 0.01)
    undelivered = [x for x in lines if x.startswith(STEER_UNDELIVERED.format(by=OPERATOR, why=""))]
    assert settled == [path == "sent"] and len(undelivered) == (path != "sent"), (out.status, lines)
    if path == "sent":
        assert s.prompts[1] == build_continuation("steer", "try the backup on port 8080") and out.status == "handback"


def test_a_steer_settlement_that_raises_is_said_once_and_the_session_goes_on(tmp_path):
    """The raise stands for a failed ledger write. A second steer merged into the same interrupt is still told it was
    sent."""
    d, rt = runtime_over(tmp_path)
    ctx = worker_ctx(tmp_path, "handler")
    control, calls, told = WorkerControl(), [], []

    def settle(sent: bool) -> None:
        calls.append(sent)
        raise RuntimeError("database is locked")

    async def steered(session, text):
        assert control.interrupt("try the backup on port 8080", "steer", settle=settle)
        assert control.interrupt("and the admin panel", "steer", settle=told.append)
        return await session.until_cancel()

    async def hands_back(session, text):
        ctx.handbacks.append({"summary": "8080 tried"})
        return end("done")

    out, lines, _ = drive_turns(rt, d, ScriptedSession(steered, hands_back), ctx=ctx, control=control)
    assert calls == [True] and told == [True] and out.status == "handback"
    assert any("RuntimeError: database is locked" in x for x in lines)


def test_a_planners_interrupt_speaks_as_the_planner_never_joins_the_operators_and_spares_the_wrap_up_turn(tmp_path):
    """A pending operator interrupt refuses the planner's, the operator's replaces a pending one of the planner's, and
    a wrap-up turn drops the planner's."""
    control = WorkerControl()
    assert control.interrupt("look at /admin first", "steer")
    assert not control.interrupt("read the scan", "steer", by=PLANNER)
    assert control.take() == Interrupt("steer", "look at /admin first")
    assert control.retire("it loops", by=PLANNER) and control.interrupt("wrap it up", "handback")
    assert control.take() == Interrupt("handback", "wrap it up")              # the operator's replaced the planner's
    assert control.interrupt("read the scan", "steer", by=PLANNER)
    control.wrap_up_turn()
    assert control.take() is None and not control.interrupt("read the scan", "steer", by=PLANNER)
    assert control.interrupt("look at /admin first", "steer")

    for kind, words in (("steer", "read the scan output"), ("handback", "F-001 meets the stop condition")):
        d, rt = runtime_over(tmp_path / kind)
        ctx = worker_ctx(tmp_path / kind, "handler")
        control = WorkerControl()
        control.attach(ctx)

        async def stop_turn(session, control=control, kind=kind, words=words):
            await session.started.wait()
            assert control.interrupt(words, cast(Any, kind), by=PLANNER)

        async def hands_back(session, text, ctx=ctx):
            ctx.handbacks.append({"summary": "stopped as asked"})
            return end("done")

        s = ScriptedSession(stuck, hands_back)
        out, lines, _ = drive_turns(rt, d, s, ctx=ctx, control=control, during=stop_turn)
        assert s.cancels == 1 and out.status == "handback" and "Operator" not in s.prompts[1]
        if kind == "steer":
            assert s.prompts[1] == build_continuation("interrupt", words)
            assert any(x.startswith(PLANNER) and "steer" in x for x in lines)
        else:
            assert s.prompts[1].startswith(wrap_up(PLANNER_HANDBACK_PROMPT, "handler")) and words in s.prompts[1]


@pytest.mark.parametrize(("served", "verified"), [("own", True), ("openai/gpt-sol", False), (None, False)])
def test_a_session_is_served_verified_only_when_every_model_call_its_cancelled_turn_included_named_its_model(
        tmp_path, served, verified):
    """The driver does not check the stop of a cancelled turn, yet its calls count here."""
    d, rt = runtime_over(tmp_path)
    model = rt.binding("glm")["model"]
    verdict_call = ["mcp__magi__verdict"]
    first = PromptResult("end_turn", "", Usage(), verdict_call, served_model=model,
                         model_calls=[ModelCall(Usage(input_tokens=5), model)])
    cut = PromptResult("cancelled", "", Usage(), verdict_call,
                       model_calls=[ModelCall(Usage(input_tokens=5), model if served == "own" else served)])
    out, _, _ = drive_turns(rt, d, ScriptedSession(first, cut), binding="glm")
    assert out.status is Ending.CANCELLED and out.served_verified is verified
