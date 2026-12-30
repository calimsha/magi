"""The cause of a session's ending (GLOSSARY: Cause): the one table that names it (`ending.cause_of`), the turn loop and
the coordinator naming it where they make an ending, the ledger refusing a return that names none or a pair the table
does not hold, the handler row and the sessions row keeping it, and the run's own end (`run.end`)."""
import asyncio
import contextlib

import pytest
from fixtures.coordinator import (
    FakeRuntime,
    _clean_handler,
    coordinator,
    lab,
)
from fixtures.runtime import (
    ScriptedSession,
    drive_turns,
    end,
    fake_hub,  # noqa: F401  (autouse: run_worker serves its MCP from an in-memory hub)
    hanging,
    runtime_over,
    serve,
    stuck,
    worker_call,
)
from fixtures.worker import worker_ctx

from magi.runtime.base import PromptResult, SessionEvent, Usage
from magi.runtime.context_budget import Line
from magi.runtime.control import OPERATOR, PLANNER, Author, WorkerControl
from magi.runtime.ending import Ending, Limiter, cause_of
from magi.runtime.turnloop import TurnLoop
from magi.state import EventStore

# The causes, one row per ending and limit (`facts`: what the producer knows beyond them)
TABLE = [
    ("handback", None, {}, "work"),
    ("handback", "context_ceiling", {}, "work"),                         # each case of a hand-back
    ("handback", None, {"refused": True}, "provider"),                  # one that reports a refusal
    ("parked", None, {}, "work"),
    ("refusal", None, {}, "provider"),                                  # a safety stop, a decline, a model mismatch
    ("no_handback", None, {}, "work"),
    ("max_turns", None, {}, "work"),
    *[(e, lim, {}, "work") for e in ("retired", "no_handback", "error")
      for lim in ("tool_budget", "stall", "magi_idle", "poll_timeout", "refusal_streak")],
    *[(e, lim, {}, "harness") for e in ("retired", "no_handback", "error")
      for lim in ("retire_line", "context_ceiling", "turn_timeout", "turn_cap", "wall_time", "tool_error_streak")],
    ("retired", None, {"by": "harness"}, "harness"),                    # the planner's retire or wrap-up
    ("retired", None, {"by": "operator"}, "operator"),                  # the operator's retire or hand-back
    ("cancelled", "operator", {}, "operator"),                          # cancel, hold, stop --now
    ("cancelled", "drain", {"by": "operator"}, "operator"),             # the drain of a stop or a finish
    ("cancelled", "roe_grace", {}, "operator"),
    ("cancelled", "drain", {}, "harness"),                              # the drain of a pause
    ("cancelled", "restart", {}, "harness"),                            # a session a restart closed
    ("error", None, {}, "provider"),                                    # a provider's text, recognised or not
    ("rate_limited", None, {}, "provider"),
    ("billing", None, {}, "provider"),
    ("error", None, {"fault": "runner"}, "runner"),                     # no assistant message, an unknown stop
    ("cancelled", None, {}, "runner"),                                  # a cancel nobody asked for
    ("empty_turn", None, {}, "runner"),
    ("error", "tool_budget", {"fault": "runner"}, "runner"),            # an abort never acknowledged
    ("unavailable", None, {}, "runner"),
    ("resume_failed", None, {}, "runner"),
    ("error", None, {"fault": "harness"}, "harness"),                   # a context line the session cannot hold
    ("unavailable", None, {"fault": "harness"}, "harness"),             # a content fault
    ("not_started", None, {}, "operator"),                              # under a stop
]


def test_the_table_of_causes_classes_every_ending_and_every_limit():
    assert {Ending(e) for e, *_ in TABLE} == set(Ending)
    assert {Limiter(lim) for _, lim, *_ in TABLE if lim} == set(Limiter)


@pytest.mark.parametrize(("ending", "limiter", "facts", "cause"), TABLE)
def test_an_ending_has_the_cause_the_table_gives_it(ending, limiter, facts, cause):
    assert cause_of(ending, limiter, **facts) == cause


def _retire(by: Author):
    control = WorkerControl()

    async def retire(session):
        await session.started.wait()
        assert control.retire("wrong approach", by=by)
    return control, retire


@pytest.mark.parametrize(("by", "cause"), [(OPERATOR, "operator"), (PLANNER, "harness")])
def test_a_retire_interrupt_ends_the_session_as_its_authors_and_the_planners_is_the_harnesss(tmp_path, by: Author,
                                                                                              cause):
    d, rt = runtime_over(tmp_path)
    control, retire = _retire(by)
    ctx = worker_ctx(tmp_path, "handler")
    control.attach(ctx)
    out, _, _ = drive_turns(rt, d, ScriptedSession(stuck, end("ok")), ctx=ctx, control=control, during=retire)
    assert (out.status, out.limiter, out.cause) == ("retired", None, cause)


@pytest.mark.parametrize(("result", "status", "cause"), [
    (PromptResult("error", "", Usage(), [], "pi settled the turn without an assistant message", fault="runner"),
     "error", "runner"),
    (PromptResult("error", "", Usage(), [], "the model call failed: kaboom"), "error", "provider"),
    (PromptResult("error", "", Usage(), [], "context line refused on glm", fault="harness"), "error", "harness"),
    (PromptResult("error", "", Usage(), [], "pi connection lost: gone", lost=True, fault="runner"), "unavailable",
     "runner"),
    (PromptResult("rate_limited", "", Usage(), [], "429"), "rate_limited", "provider"),
    (PromptResult("cancelled", "", Usage(), []), "cancelled", "runner"),
])
def test_the_turn_loop_names_the_cause_of_a_turn_the_backend_ended(tmp_path, result, status, cause):
    """The driver's own failure is the runner's, a model call's error text the provider's whether or not it is
    recognised, a context line the session cannot hold the harness's, and a cancel nobody asked for the runner's."""
    d, rt = runtime_over(tmp_path)
    out, _, _ = drive_turns(rt, d, ScriptedSession(result))
    assert (out.status, out.cause) == (status, cause)


def test_a_wrap_up_turn_that_uses_up_its_calls_leaves_the_cause_to_the_limit_that_asked_for_it(tmp_path):
    """A session cut for calling no harness tool is the work's, one cut at the context line the harness's."""
    d, rt = runtime_over(tmp_path)

    def four_calls(session, text):
        for _ in range(4):
            session.emit(SessionEvent("usage", "", {"used": 0, "size": 100_000}))
        return PromptResult("cancelled", "partial", Usage(), [])

    def at_the_line(session, text):
        return PromptResult("cancelled", "partial", Usage(context_used=200, context_size=100_000), [])
    idle, _, _ = drive_turns(rt, d, ScriptedSession(stuck, four_calls), idle_s=0.05)
    full, _, _ = drive_turns(rt, d, ScriptedSession(at_the_line, four_calls), retire=Line(tokens=150))
    for out, limiter, cause in ((idle, "magi_idle", "work"), (full, "retire_line", "harness")):
        assert out.wrapup and out.wrapup.bound == "calls"
        assert (out.status, out.limiter, out.cause) == ("retired", limiter, cause)


def test_a_session_still_going_at_its_turn_count_ends_as_the_harnesss(tmp_path):
    d, rt = runtime_over(tmp_path)
    out, _, _ = drive_turns(rt, d, ScriptedSession(end("thinking"), end("still thinking")), max_turns=2)
    assert (out.status, out.limiter, out.cause) == ("no_handback", "turn_cap", "harness")


def test_a_turn_whose_abort_is_never_acknowledged_is_the_runners_whatever_tripped_it(tmp_path):
    d, rt = runtime_over(tmp_path)
    ctx = worker_ctx(tmp_path, "handler")
    control = WorkerControl()
    control.attach(ctx)

    async def wedged(session, text):
        await asyncio.sleep(3600)

    async def hand_back(session):
        await session.started.wait()
        assert control.interrupt("wrap it up", "handback")

    out, _, _ = drive_turns(rt, d, ScriptedSession(wedged), ctx=ctx, control=control, during=hand_back,
                            turn_timeout=1.0)                    # the cancel's grace: no more than the ceiling
    assert (out.status, out.cause) == ("error", "runner")


# ---------------------------------------------------------------- the run's end, and the coordinator's own cuts

def _ends(d) -> list[tuple]:
    with EventStore(d) as s:
        return [(e["status"], e["why"], e["cause"]) for e in s.log.events(kinds=["run.end"])]


def test_a_run_records_its_end_once_with_why_and_cause(tmp_path):
    d = lab(tmp_path)
    c = coordinator(d, FakeRuntime(_clean_handler))
    assert asyncio.run(c.run()) == "done"
    assert _ends(d) == [("done", "goals met", "work")]


def test_a_once_run_that_ends_on_its_one_pass_records_a_pause_for_once(tmp_path):
    d = lab(tmp_path)
    assert asyncio.run(coordinator(d, FakeRuntime(_clean_handler), max_spawns=1).run(once=True)) == "continue"
    assert _ends(d) == [("paused", "once", "operator")]


def test_a_cut_session_names_the_cut_and_its_cause_on_its_row_and_its_return(tmp_path, monkeypatch):
    """A worker task the coordinator cancels writes its sessions row `interrupted` naming the cut and whose doing it
    is, and its handler returns `cancelled` with that cause; a task cancelled with no cut is the harness's."""
    d, rt = runtime_over(tmp_path)
    serve(rt, lambda spec: ScriptedSession())

    async def cut(worker_id, *how):
        entered = asyncio.Event()
        monkeypatch.setattr(TurnLoop, "run", hanging(entered))
        control = WorkerControl()
        task = asyncio.ensure_future(worker_call(rt, d, "handler", scope_item="10.0.0.5", worker_id=worker_id,
                                                 control=control))
        await asyncio.wait_for(entered.wait(), 10)
        if how:
            control.cut(*how)
        task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await task

    asyncio.run(cut("handler-drain", Limiter.DRAIN, "operator"))
    asyncio.run(cut("handler-abort"))
    with EventStore(d) as s:
        rows = {w: s.runs.session_for_worker(w) or {} for w in ("handler-drain", "handler-abort")}
        assert {w: (r["status"], r["limiter"], r["cause"]) for w, r in rows.items()} == {
            "handler-drain": ("interrupted", "drain", "operator"), "handler-abort": ("interrupted", None, "harness")}
        assert [(e["ending"], e["cause"]) for e in s.log.events(kinds=["handler.return"])] == [
            ("cancelled", "operator"), ("cancelled", "harness")]
