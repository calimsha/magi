"""What a session that ends, crashes or is cancelled leaves in the ledger and the runner: the session row, the usage of
a cancelled turn, the harness limit that ended it, and a one-shot turn's ending."""
import asyncio
import sqlite3
from collections.abc import Callable, Coroutine
from dataclasses import dataclass, field
from functools import partial
from typing import Any

import pytest
from fixtures.pi_driver import PiRig, amsg
from fixtures.runtime import (
    ScriptedSession,
    cancelled_worker,
    capture_contexts,
    crashing,
    end,
    fake_hub,  # noqa: F401  (autouse: run_worker serves its MCP from an in-memory hub)
    fast_guard,
    never,
    one_shot,
    one_shot_call,
    run_worker,
    runtime_over,
    serve,
    worker_call,
)
from fixtures.tuned import tuned

from magi.mcp import registry
from magi.mcp.hub import WorkerHub
from magi.mcp.worker import WorkerContext
from magi.runtime import turnloop, worker_run
from magi.runtime.base import DriverError, PromptResult, SessionEvent, Usage
from magi.runtime.control import WorkerControl
from magi.runtime.ending import Limiter
from magi.state import EventStore
from magi.state.runs import INTERRUPTED


# ---------------------------------------------------------------- how a session ends
def test_a_crashed_or_cancelled_worker_closes_its_session_and_its_session_row(tmp_path, monkeypatch):
    """The session is closed on every exit path, or the runner's agent process leaks, and its row never stays `working`:
    `failed` after a crash, `interrupted` after a cancel or a dead process."""
    d, rt = runtime_over(tmp_path)
    sessions: list[ScriptedSession] = []

    def open_session(spec):
        sessions.append(ScriptedSession())
        return sessions[-1]

    serve(rt, open_session)
    monkeypatch.setattr(turnloop.TurnLoop, "run", crashing())
    with pytest.raises(RuntimeError):
        run_worker(rt, d, worker_id="reviewer-crash")
    asyncio.run(cancelled_worker(rt, d, monkeypatch, "handler", scope_item="10.0.0.5", worker_id="handler-cx"))
    assert [s.closes for s in sessions] == [1, 1]                # each closed exactly once
    st = EventStore(d)
    crashed, cut = st.runs.session_for_worker("reviewer-crash"), st.runs.session_for_worker("handler-cx")
    assert crashed and crashed["status"] == "failed" and crashed["ended_ts"] and "driver blew up" in crashed["note"]
    assert cut and cut["status"] == "interrupted" and cut["ended_ts"]
    assert st.state["handlers"][0]["status"] == "idle"
    st.runs.upsert_session(worker_id="scout-old", role="scout", binding="glm", session_id="x", status="working", scope_item=None)
    assert st.runs.close_open_sessions(INTERRUPTED, "coordinator restarted", Limiter.RESTART, "harness") == 1
    old = st.runs.session_for_worker("scout-old")
    assert old and old["status"] == "interrupted" and old["ended_ts"] and old["note"] == "coordinator restarted"
    assert (crashed["cause"], cut["cause"], old["cause"]) == ("harness", "harness", "harness")


async def _cancel_mid_turn(rt, session: ScriptedSession, call: Coroutine[Any, Any, Any]) -> None:
    """Run `call` over `session` and cancel its task once the first turn runs; the cancel must reach the caller."""
    serve(rt, lambda spec: session)
    task = asyncio.ensure_future(call)
    await asyncio.wait_for(session.started.wait(), 10)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task


def test_a_cancelled_turns_usage_the_ledger_refuses_never_takes_the_place_of_the_cancel(tmp_path, monkeypatch):
    """The usage write of a turn cancelled from outside failing is a status line: the cancel still reaches the caller
    and the sessions row still closes `interrupted`."""
    d, rt = runtime_over(tmp_path, seed=False)
    fast_guard(rt, monkeypatch)

    def locked(*a, **kw):
        raise sqlite3.OperationalError("database is locked")
    monkeypatch.setattr(turnloop, "_record_turn", locked)

    async def billed_then_hangs(session, text):
        session.bill(input_tokens=10, output_tokens=1)
        await asyncio.sleep(3600)

    events: list = []
    asyncio.run(_cancel_mid_turn(rt, ScriptedSession(billed_then_hangs),
                                 worker_call(rt, d, worker_id="reviewer-locked", on_event=events.append)))
    statuses = [e.text for e in events if e.kind == "status" and "usage" in e.text]
    assert len(statuses) == 1 and "OperationalError" in statuses[0]
    row = EventStore(d).runs.session_for_worker("reviewer-locked")
    assert row and row["status"] == "interrupted"


def _ends_late(fn: Callable[..., Any], cancelled: asyncio.Event) -> Callable[..., Any]:
    """Async `fn` that on cancel sets `cancelled` and takes 0.5 s more to end,
    so that a test can cancel the task that waits."""
    async def run(*a: Any, **kw: Any) -> Any:
        try:
            return await fn(*a, **kw)
        except asyncio.CancelledError:
            cancelled.set()
            await asyncio.sleep(0.5)
            raise
    return run


@pytest.mark.parametrize("wait_point", ["guard", "deaf_turn"])
def test_an_outside_cancel_landing_while_a_turn_is_put_away_ends_the_worker(tmp_path, monkeypatch, wait_point):
    """A cancel landing while the harness waits for a turn's guard, or for a turn deaf to its cancel, still ends
    the worker: it reaches the caller, the row closes `interrupted` and no further turn runs."""
    d, rt = runtime_over(tmp_path, seed=False)
    putting_away = asyncio.Event()
    if wait_point == "guard":
        monkeypatch.setattr(turnloop._TurnGuard, "hit", _ends_late(lambda guard: asyncio.Event().wait(), putting_away))
        s = ScriptedSession(end("one"), end("two"), end("three"))
    else:
        fast_guard(rt, monkeypatch)
        rt.cfg["coordinator"]["magi_idle_cancel_seconds"] = 0.05
        monkeypatch.setattr(turnloop, "CANCEL_GRACE_S", 0.05)
        lost = ScriptedSession(never)                           # deaf to session/cancel
        serve(rt, lambda spec: lost)
        r = run_worker(rt, d, worker_id="reviewer-lost")
        assert lost.cancels == 1 and r.status == "error" and r.retired and "did not end on cancel" in (r.error or "")
        s = ScriptedSession(_ends_late(never, putting_away))   # deaf to session/cancel, and slow to end once cancelled

    async def go():
        serve(rt, lambda spec: s)
        task = asyncio.ensure_future(worker_call(rt, d, worker_id="reviewer-cut"))
        await asyncio.wait_for(putting_away.wait(), 10)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    asyncio.run(go())
    assert len(s.prompts) == 1
    if wait_point == "deaf_turn":
        assert s.cancels == 1
    row = EventStore(d).runs.session_for_worker("reviewer-cut")
    assert row and row["status"] == "interrupted"


# ---------------------------------------------------------------- the limit that ended a session, in its row
# `first(ctx, session)` is a path's first turn; a turn the harness cuts gets a wrap-up turn with no hand-back.
async def _held(ctx: WorkerContext, session: ScriptedSession) -> PromptResult:
    return await session.until_cancel()


async def _past_the_cap(ctx: WorkerContext, session: ScriptedSession) -> PromptResult:
    while ctx.budget.charge(registry.TOOLS["exec"]):
        pass
    return await session.until_cancel()


async def _refused_twice(ctx: WorkerContext, session: ScriptedSession) -> PromptResult:
    ctx.turn.result("refused")
    ctx.turn.result("refused")
    return await session.until_cancel()


async def _polls(ctx: WorkerContext, session: ScriptedSession, *, n: int) -> PromptResult:
    for _ in range(n):
        ctx.budget.stall.end("job_wait", {}, ctx.budget.stall.begin("job_wait", {}))
    return await session.until_cancel()


async def _transport_errors(ctx: WorkerContext, session: ScriptedSession) -> PromptResult:
    session.emit(*(SessionEvent("tool_result", "", {"tool_call_id": f"c{n}", "status": "failed"}) for n in range(2)))
    return await session.until_cancel()


async def _gauge_past_the_line(ctx: WorkerContext, session: ScriptedSession) -> PromptResult:
    # the pi extension stops the turn before the next model call at the context line; the harness cancels no batch
    session.emit(SessionEvent("usage", "", {"used": 800_000, "size": 1_000_000}))
    return PromptResult("cancelled", "partial", Usage(context_used=800_000, context_size=1_000_000), [])


async def _ends_past_the_line(ctx: WorkerContext, session: ScriptedSession) -> PromptResult:
    return end("read the diff", context_used=800_000, context_size=1_000_000)


async def _past_the_ceiling(ctx: WorkerContext, session: ScriptedSession) -> PromptResult:
    session.emit(SessionEvent("usage", "", {"used": 950_000, "size": 1_000_000}))
    return await session.until_cancel()


async def _deaf(ctx: WorkerContext, session: ScriptedSession) -> None:
    await never(session, "")                            # deaf to the harness's cancel


async def _no_hand_back(ctx: WorkerContext, session: ScriptedSession) -> PromptResult:
    return end("not yet")


async def _hands_back(ctx: WorkerContext, session: ScriptedSession) -> PromptResult:
    ctx.handbacks.append({"summary": "reviewed"})
    return end("reviewed")


@dataclass(frozen=True)
class _Path:
    """One way a reviewer session ends: its first turn, the row's status and limit, the tuned constants,
    the harness keys (`coordinator`; `reviewer` is `roles.reviewer`) and `max_turns`."""
    first: Callable[..., Any]
    status: str
    limiter: Limiter | None
    constants: dict[str, Any] = field(default_factory=dict)
    coordinator: dict[str, Any] = field(default_factory=dict)
    reviewer: dict[str, Any] = field(default_factory=dict)
    max_turns: int = 40


_IDLE = {"magi_idle_cancel_seconds": 0.05}
_ENDINGS = {
    "the context line between turns": _Path(_ends_past_the_line, "retired", Limiter.RETIRE_LINE),
    "the context line between model calls": _Path(_gauge_past_the_line, "retired", Limiter.RETIRE_LINE),
    "the context ceiling mid-turn": _Path(_past_the_ceiling, "retired", Limiter.CONTEXT_CEILING),
    "a call past the tool-call cap": _Path(_past_the_cap, "retired", Limiter.TOOL_BUDGET),
    "a refusal streak": _Path(_refused_twice, "retired", Limiter.REFUSAL_STREAK, {"runtime.worker_run.REFUSAL_STREAK": 2}),
    "no magi call": _Path(_held, "retired", Limiter.MAGI_IDLE, coordinator=_IDLE),
    "no magi call, the session lost past the cancel grace": _Path(_deaf, "failed", Limiter.MAGI_IDLE, coordinator=_IDLE),
    "a stall window": _Path(partial(_polls, n=2), "retired", Limiter.STALL, {"mcp.budget.STALL_WINDOW": 2}),
    "a turn that only polled": _Path(partial(_polls, n=1), "retired", Limiter.POLL_TIMEOUT,
                                     {"runtime.worker_run.POLL_TIMEOUT_S": 0.05, "mcp.budget.STALL_WINDOW": 0}),
    "a tool-error streak": _Path(_transport_errors, "failed", Limiter.TOOL_ERROR_STREAK,
                                 {"runtime.worker_run.TOOL_ERROR_STREAK": 2}),
    "a turn silent for its ceiling": _Path(_held, "retired", Limiter.TURN_TIMEOUT,
                                           reviewer={"turn_timeout_seconds": 0.05}),
    "the turn count": _Path(_no_hand_back, "no_handback", Limiter.TURN_CAP, max_turns=1),
    "the model's hand-back": _Path(_hands_back, "done", None),
}


_COORDINATOR_CUTS = (Limiter.WALL_TIME, Limiter.DRAIN, Limiter.ROE_GRACE, Limiter.OPERATOR)


def test_every_limit_has_a_path_that_ends_a_session():
    """The coordinator's cuts have their own test, and `Limiter.RESTART` is covered by `test_coordinator_startup`."""
    assert {p.limiter for p in _ENDINGS.values()} == {*Limiter, None} - {*_COORDINATOR_CUTS, Limiter.RESTART}


@pytest.mark.parametrize("path", list(_ENDINGS))
def test_the_sessions_row_names_the_harness_limit_that_ended_the_session(tmp_path, monkeypatch, path):
    """A session a harness limit ended stores that limit in its sessions row and on its result (a cut turn's wrap-up
    turn changes nothing, nor does a session lost past the cancel grace); a session the model ended names none."""
    p = _ENDINGS[path]
    d, rt = runtime_over(tmp_path, seed=False)
    fast_guard(rt, monkeypatch)
    monkeypatch.setattr(turnloop, "CANCEL_GRACE_S", 0.05)
    for name, value in p.constants.items():
        tuned(name, value)
    rt.cfg["coordinator"].update(p.coordinator)
    rt.cfg["roles"]["reviewer"].update(p.reviewer)
    made = capture_contexts(monkeypatch)
    serve(rt, lambda spec: ScriptedSession(lambda session, text: p.first(made[-1], session), end("state written")))
    r = run_worker(rt, d, worker_id="reviewer-cut", max_turns=p.max_turns)
    row = EventStore(d).runs.session_for_worker("reviewer-cut")
    assert row is not None and (row["status"], row["limiter"], r.limiter) == (p.status, p.limiter, p.limiter), (row, r)


def test_a_worker_session_keeps_the_fixed_prompt_its_first_model_call_reported_on_its_row(tmp_path):
    """A usage event carrying the fixed prompt the driver measured has the turn loop keep it on the sessions row, from
    the worker id's row, beside the session's other figures."""
    d, rt = runtime_over(tmp_path, seed=False)

    def step(session, text):
        session.emit(SessionEvent("usage", "", {"used": 50_000, "size": 200_000, "fixed": 10_000}))
        return end("done")

    serve(rt, lambda spec: ScriptedSession(step, end("done")))
    run_worker(rt, d, worker_id="reviewer-fixed", max_turns=1)
    row = EventStore(d).runs.session_for_worker("reviewer-fixed")
    assert row is not None and row["fixed_prompt"] == 10_000


@pytest.mark.parametrize("cut", [*_COORDINATOR_CUTS, None])
def test_the_sessions_row_of_a_worker_the_coordinator_cut_names_the_cut(tmp_path, monkeypatch, cut):
    """A cancelled worker task ends its tool context, so a running call writes nothing, and closes its row `interrupted`
    naming the cut, if the coordinator made one (`WorkerControl.cut`)."""
    d, rt = runtime_over(tmp_path, seed=False)
    monkeypatch.setattr(worker_run, "WorkerHub", WorkerHub)              # the real hub ends its session's context
    made = capture_contexts(monkeypatch)
    fast_guard(rt, monkeypatch)
    control, session = WorkerControl(), ScriptedSession(never)

    async def go():
        serve(rt, lambda spec: session)
        task = asyncio.ensure_future(worker_call(rt, d, worker_id="reviewer-cut", control=control))
        await asyncio.wait_for(session.started.wait(), 10)
        if cut is not None:
            control.cut(cut)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
    asyncio.run(go())
    row = EventStore(d).runs.session_for_worker("reviewer-cut")
    assert row is not None and (row["status"], row["limiter"]) == (INTERRUPTED, cut), row
    assert row["note"] == "cancelled"                                    # a cancel has no message: the note says what it was
    assert made[-1].stopped.is_set()


def test_a_one_shot_planner_turn_is_launched_without_context_stop_and_answers_across_the_line(tmp_path):
    """A planner one-shot turn is launched without `MAGI_CONTEXT`: a turn whose model call crosses the context line
    between model calls still answers, and its session closes at the turn's end."""
    d, rt = runtime_over(tmp_path, seed=False)
    opened: list[tuple[Any, ScriptedSession]] = []

    def step(session, text):
        session.emit(SessionEvent("usage", "", {"used": 190_000, "size": 200_000, "fixed": 1000}))
        return PromptResult("end_turn", "the plan", Usage(context_used=190_000, context_size=200_000), [])

    def make(spec):
        session = ScriptedSession(step)
        opened.append((spec, session))
        return session

    serve(rt, make)
    sid, r = asyncio.run(rt.one_shot(d, binding_name="glm", system_prompt="s", text="t", role="planner",
                                      on_event=lambda e: None))
    spec, session = opened[0]
    assert "MAGI_CONTEXT" not in spec.env and sid == session.session_id
    assert (r.stop_reason, r.text) == ("end_turn", "the plan") and session.closes == 1


def test_a_one_shot_turn_whose_prompt_raised_records_the_model_call_it_billed(tmp_path):
    """A one-shot pi turn completes one billed model call, then its prompt dies on a record it cannot read: the call
    is the turn's usage row, with its tokens and cost, and the failure reaches the caller as a DriverError."""
    d, rt = runtime_over(tmp_path, seed=False)
    broken = amsg("")
    broken["message"]["usage"]["input"] = "many"                   # unreadable: the prompt raises on it
    rig = PiRig(tmp_path / "pi", turns=[[amsg("Looking. ", stop="toolUse", usage=(100, 20, 50, 10), cost=2.5), broken]])
    serve(rt, lambda spec: rig.open())
    with pytest.raises(DriverError):
        one_shot(rt, d)
    store = EventStore(d)
    assert [(r["input_tokens"], r["cost_usd"]) for r in store.runs.usage_rows()] == [(160, 2.5)]
    assert store.runs.cost_usd() == 2.5


def test_a_one_shot_turns_usage_is_recorded_though_its_caller_is_cancelled_while_the_session_closes(tmp_path):
    """A one-shot turn answers, and its caller is cancelled while the session's close is still running: the cancel
    reaches the caller and the turn's billed usage is a row all the same."""
    d, rt = runtime_over(tmp_path, seed=False)
    s = ScriptedSession(end("the plan", input_tokens=160, cost_usd=2.5, cost_source="reported"))
    closing = asyncio.Event()

    async def slow_close():
        closing.set()
        await asyncio.sleep(3600)

    s.close = slow_close  # type: ignore[method-assign]
    serve(rt, lambda spec: s)

    async def go():
        task = asyncio.ensure_future(one_shot_call(rt, d))
        await asyncio.wait_for(closing.wait(), 10)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
    asyncio.run(go())
    store = EventStore(d)
    assert [(r["input_tokens"], r["cost_usd"]) for r in store.runs.usage_rows()] == [(160, 2.5)]


def test_a_one_shot_turns_usage_is_recorded_when_its_caller_is_cancelled_in_the_step_its_turn_comes_back(tmp_path):
    """The caller's cancel lands as the billed turn ends, so the call never returns it: the usage is still one row."""
    d, rt = runtime_over(tmp_path, seed=False)
    caller: list[asyncio.Task] = []

    def answers_as_cut(session, text):                                 # the caller's cancel lands as the turn ends
        caller[0].cancel()
        return end("the plan", input_tokens=160, cost_usd=2.5, cost_source="reported")

    serve(rt, lambda spec: ScriptedSession(answers_as_cut))

    async def go():
        caller.append(asyncio.ensure_future(one_shot_call(rt, d)))
        with pytest.raises(asyncio.CancelledError):
            await caller[0]
    asyncio.run(go())
    store = EventStore(d)
    assert [(r["input_tokens"], r["cost_usd"]) for r in store.runs.usage_rows()] == [(160, 2.5)]
