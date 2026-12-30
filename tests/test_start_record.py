"""A handler's start is the pass's record (`stages._record`), and its session is opened from that record alone
(`stages.compare`): made now, waited for while its runner is down, or left by a kill. Driven through the
coordinator as a run uses it."""
from __future__ import annotations

import asyncio
from pathlib import Path
from unittest.mock import patch

from fixtures.coordinator import (
    CLEAN,
    DELIV,
    SI,
    FakeRuntime,
    calls_of,
    coordinator,
    decide,
    handback,
    handler_script,
    hold_handlers,
    lab,
    on_row,
    open_gates,
    run_to_end,
    run_until,
)
from fixtures.kill import kills
from fixtures.ledger_seed import private, rows_of, seed
from fixtures.tuned import tuned
from fixtures.wait import eventually

from magi.coordinator import gate_kinds as GK
from magi.coordinator import stages as ST
from magi.runtime.base import RunnerUnavailable, Usage
from magi.state import EventStore, Refused
from magi.state import gates as GT
from magi.state.holds import Asker

NEXT = "Test the mail configuration"
LOW = Usage(input_tokens=10, output_tokens=1, context_used=1_000, context_size=200_000)
MAPPED = {**handback("mapped", next_objective=NEXT), "usage": LOW}
PARK = {"status": "parked", "gate": ("state-change", "write a marker file on the target")}


def _events(d: Path, *kinds: str) -> list[dict]:
    with private(d) as s:
        return s.log.events(kinds=list(kinds))


def _sessions(d: Path) -> list[tuple[str, str]]:
    with private(d) as s:
        return [(s_["worker_id"], s_["status"]) for s_ in s.runs.sessions() if s_["role"] == "handler"]


def _down(rt: FakeRuntime, *, cooldown: float = 0.05, pause: float = 60.0) -> None:
    """The runner of `rt`'s handlers refuses every session before it opens."""
    rt.starting["handler"] = RunnerUnavailable("the runner is down")
    tuned("coordinator.capacity.RUNNER_COOLDOWN_S", cooldown)
    tuned("coordinator.loop.RUNNER_DOWN_PAUSE_S", pause)


def _by_ledger(d: Path, *answers: dict):
    """Handlers answer by the endings the row's sessions made, so a session a kill lost answers again."""
    def script(role, call):
        done = [e for e in _events(d, "handler.return") if e["ending"] != "cancelled"]
        return answers[min(len(done), len(answers) - 1)]
    return lambda role, call: script(role, call) if role == "handler" else handler_script()[0](role, call)


def test_a_start_a_kill_left_opens_its_recorded_worker_once_and_a_session_it_cut_goes_on(tmp_path):
    """RP-4: killed before its session opened, the recorded worker runs and no second start is made; killed after,
    that start is returned `cancelled` and the stage goes on."""
    d = lab(tmp_path / "live")
    live = kills(d, tmp_path, lambda: run_to_end(d, FakeRuntime(_by_ledger(d, MAPPED, CLEAN))))
    whole = len(_events(d, "handler.spawn"))
    points = {"recorded": 0, "opened": 0}
    for k in live:
        before = _events(k.dir, "handler.spawn")
        opened = {w for w, _ in _sessions(k.dir)}
        assert run_to_end(k.dir, FakeRuntime(_by_ledger(k.dir, MAPPED, CLEAN))) == "done", k.after
        spawns, returns = _events(k.dir, "handler.spawn"), _events(k.dir, "handler.return")
        assert rows_of(k.dir)[SI]["state"] == "covered" and len(spawns) == len(returns), k.after
        assert {w for w, _ in _sessions(k.dir)} == {s["worker_id"].removeprefix("worker:") for s in spawns}, k.after
        cut = [r for r in returns if r["ending"] == "cancelled"]
        if "handler.spawn" in k.after:
            points["recorded"] += 1
            assert not cut and len(spawns) == whole, k.after
            assert before[-1]["resume"] or before[-1]["worker_id"].removeprefix("worker:") not in opened
        elif k.after == "handler working":
            points["opened"] += 1
            assert len(cut) == 1 and len(spawns) == whole + 1, k.after
    assert points == {"recorded": whole, "opened": whole}


def test_a_resumed_session_a_kill_cut_before_its_first_prompt_is_not_told_to_go_on_with_a_stage_it_never_read(tmp_path):
    """The next session is given the stage's objective, not told to pick up where it left off."""
    d = lab(tmp_path / "live")
    live = kills(d, tmp_path, lambda: run_to_end(d, FakeRuntime(_by_ledger(d, MAPPED, CLEAN))))
    begun = _events(d, "handler.spawn")[1]
    assert begun["resume"] and begun["why"] == "begins" and begun["objective"] == NEXT
    [first, second] = [k for k in live if k.after == "handler working"]
    for k, objective in ((first, _events(d, "handler.spawn")[0]["objective"]), (second, NEXT)):
        rt = FakeRuntime(_by_ledger(k.dir, MAPPED, CLEAN))
        assert run_to_end(k.dir, rt) == "done"
        again = calls_of(rt, "handler")[0]
        assert (again["resume"], again["objective"]) == (None, objective)


def test_a_row_held_after_its_start_was_decided_returns_the_start_whole_and_opens_nothing(tmp_path):
    """The hold lands between the decision's reads and its write: no spawn, listener or hop is written."""
    d = lab(tmp_path)
    seed(d, SI).close()
    c = coordinator(d, rt := FakeRuntime(handler_script(CLEAN)[0]), DELIV)
    decided = ST.start

    def then_held(c_, si, launch, asker):
        s = decided(c_, si, launch, asker)
        GK.hold(c_, GK.fault_gate(si, "harness", "held meanwhile"))
        return s
    try:
        with patch.object(ST, "start", then_held):
            ST.start_launch(c, SI, ST.Launch("map it", "mapped", needs_gui=False, needs_port="shell", kind="first"),
                            Asker.STAGE)
        assert _events(d, "handler.spawn", "listener.alloc", "hop") == [] and not c.running and rt.calls == []
        assert [g["ask"] for g in open_gates(d)] == [GT.FAULT]
    finally:
        c.close()


def test_a_start_whose_runner_is_down_stands_with_its_slot_and_opens_once_the_runner_is_back(tmp_path):
    """Recorded once, it keeps its slot under a limit of one handler."""
    other = "10.0.0.6"
    d = lab(tmp_path, hosts=(SI, other), budgets={"max_concurrent_handlers": 1})
    rt = FakeRuntime(handler_script(CLEAN)[0])
    _down(rt)

    async def go() -> str:
        c = coordinator(d, rt, DELIV)
        run = await run_until(c, lambda: _events(d, "handler.spawn"))
        await asyncio.sleep(0.4)                      # several cool-downs of the runner and several passes
        assert len(_events(d, "handler.spawn")) == 1 and _events(d, "handler.return") == [] and _sessions(d) == []
        assert ST.started(c, c.store.state) == {_events(d, "handler.spawn")[0]["scope_item"]}
        rt.starting.clear()
        return await run
    assert asyncio.run(go()) == "done"
    spawns = _events(d, "handler.spawn")
    assert sorted(s["scope_item"] for s in spawns) == [SI, other]
    assert {w for w, _ in _sessions(d)} == {s["worker_id"].removeprefix("worker:") for s in spawns}


def test_a_run_that_pauses_for_its_runner_gives_the_start_back_and_the_next_run_tells_the_stage_whole(tmp_path):
    """The return must not name the stored session as told of the stage."""
    d = lab(tmp_path)

    def falls(role, call):
        rt.starting["handler"] = RunnerUnavailable("the runner is down")
        return MAPPED
    rt = FakeRuntime(falls)
    _down(rt, pause=0.1)
    rt.starting.clear()
    assert run_to_end(d, rt) == "paused"
    [_, begun] = _events(d, "handler.spawn")
    assert begun["resume"] and begun["objective"] == NEXT
    assert [r["ending"] for r in _events(d, "handler.return")] == ["handback", "cancelled"]
    with private(d) as s:
        assert [h["status"] for h in s.state["handlers"]] == ["idle"]
    again = FakeRuntime(handler_script(CLEAN)[0])
    assert run_to_end(d, again) == "done"
    [call] = calls_of(again, "handler")
    assert (call["resume"], call["objective"]) == (None, NEXT)


def test_a_running_sessions_control_names_the_start_it_was_opened_from(tmp_path):
    """A command bound to a session (an interruption's card) finds it by the position of its start."""
    d = lab(tmp_path)
    rt = FakeRuntime(handler_script(CLEAN)[0])
    held = hold_handlers(rt)

    async def go() -> str:
        c = coordinator(d, rt, DELIV)
        run = await run_until(c, lambda: c.controls)
        [ctl] = c.controls.values()
        assert ctl.spawn == _events(d, "handler.spawn")[0]["seq"]
        held.set()
        return await run
    assert asyncio.run(go()) == "done"


def test_a_wake_that_waited_for_its_runner_keeps_its_session_for_the_next_run(tmp_path):
    """A parked session's wake is recorded as its runner falls, and the run pauses. The next run resumes that session,
    which reads the decision."""
    d = lab(tmp_path, mode="supervised")
    assert run_to_end(d, FakeRuntime(handler_script(PARK)[0]), wait_for_operator=False) == "paused"
    decide(d, SI, "approved")
    rt = FakeRuntime(handler_script(CLEAN)[0])
    _down(rt, pause=0.1)
    assert run_to_end(d, rt, wait_for_operator=False) == "paused"
    assert [s["why"] for s in _events(d, "handler.spawn")] == ["first", "course"]
    again = FakeRuntime(handler_script(CLEAN)[0])
    assert run_to_end(d, again, wait_for_operator=False) == "done"
    [call] = calls_of(again, "handler")
    assert call["resume"] and "APPROVED" in call["objective"] + call["extra"]


def test_a_row_held_while_its_start_waits_for_its_runner_opens_no_session(tmp_path):
    d = lab(tmp_path)
    rt = FakeRuntime(handler_script(CLEAN)[0])
    _down(rt)

    async def go() -> None:
        c = coordinator(d, rt, DELIV)
        run = await run_until(c, lambda: _events(d, "handler.spawn"))
        on_row(d, "hold")
        await eventually(lambda: _events(d, "handler.return"))
        rt.starting.clear()
        await asyncio.sleep(0.3)
        assert _sessions(d) == [] and len(_events(d, "handler.spawn")) == 1
        run.cancel()
        await asyncio.gather(run, return_exceptions=True)
    asyncio.run(go())
    assert [r["ending"] for r in _events(d, "handler.return")] == ["cancelled"]


def test_a_start_the_ledger_refuses_is_asked_about_at_once_and_a_go_on_starts_the_row(tmp_path):
    """The refusal stands in for the secret gate's; the `fault` ask opens at the first one, with no retries."""
    d = lab(tmp_path)
    tried: list[str] = []
    write = EventStore.apply_decided

    def refusing(self, decisions, at, **kw):
        whole = [list(x) for x in decisions]
        if any(isinstance(e, dict) and e["kind"] == "handler.spawn" for x in whole for e in x):
            tried.append("start")
            raise Refused("objective carries a secret")
        return write(self, whole, at, **kw)
    with patch.object(EventStore, "apply_decided", refusing):
        assert run_to_end(d, FakeRuntime(handler_script(CLEAN)[0]), wait_for_operator=False) == "paused"
    assert tried == ["start"] and _events(d, "handler.spawn") == []
    assert [(g["ask"], g["status"]) for g in open_gates(d)] == [(GT.FAULT, "pending")]
    on_row(d, "reopen")
    assert run_to_end(d, FakeRuntime(handler_script(CLEAN)[0]), wait_for_operator=False) == "done"


def test_a_brakes_go_on_restarts_its_own_count_alone(tmp_path):
    """With a spawn budget of 2 and a stall limit of 3, the budget's `go on` leaves the stall count standing."""
    d = lab(tmp_path, limits={"SPAWN_CAP": 2, "per_target_attempt_cap": 99})
    asks: list[str] = []
    for _ in range(2):
        rt = FakeRuntime(lambda role, call: handback("nothing",
                                                     next_objective=f"stage {len(_events(d, 'handler.spawn'))}"))
        tuned("coordinator.stages.STALL_STAGES", 3)
        assert run_to_end(d, rt, wait_for_operator=False) == "paused"
        [g] = [g for g in open_gates(d, None) if g["status"] == "pending"]
        asks.append(g["ask"])
        on_row(d, "reopen")
    assert asks == [GT.SPAWN_BUDGET, GT.STALL]


def test_a_stopped_sessions_calls_reach_the_next_session_whatever_write_a_kill_follows(tmp_path):
    """A kill at the second start's record leaves the calls for the session that start opens."""
    d = lab(tmp_path / "live")
    empty = {"status": "empty_turn", "journal": ["exec(cmd=nmap -p- 10.0.0.5) → 3 ports"]}
    live = kills(d, tmp_path, lambda: run_to_end(d, FakeRuntime(_by_ledger(d, empty, MAPPED, CLEAN))))
    recorded = [k for k in live if "handler.spawn" in k.after]
    rt = FakeRuntime(_by_ledger(recorded[1].dir, empty, MAPPED, CLEAN))
    assert run_to_end(recorded[1].dir, rt) == "done"
    told = ["3 ports" in c["extra"] for c in calls_of(rt, "handler")]
    assert told[0] and not any(told[1:])
