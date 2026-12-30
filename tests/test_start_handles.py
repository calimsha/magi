"""A start takes nothing until a session opens: what it resumes, avoids and tells is read from the row's records.
So a restarted coordinator goes on as the live one."""
import asyncio

from fixtures.coordinator import (
    CLEAN,
    DELIV,
    SI,
    FakeRuntime,
    coordinator,
    cut_coordinator,
    handler_script,
    hold_handlers,
    lab,
    on_row,
    open_gates,
    run_coordinator,
    run_to_end,
    run_until,
    runner_down,
    steer,
)
from fixtures.tuned import tuned

from magi.runtime.base import ResumeFailed
from magi.state import EventStore
from magi.state import gates as GT


def _log(d, *kinds: str) -> list[dict]:
    store = EventStore(d)
    try:
        return store.log.events(kinds=kinds)
    finally:
        store.close()


def test_a_stopped_session_s_calls_wait_for_the_session_that_opens(tmp_path):
    """A start that never opened, its runner down, must not take the calls from the row's record."""
    d = lab(tmp_path)
    script, seen = handler_script(
        {"status": "empty_turn", "journal": ["exec(cmd=nmap -p- 10.0.0.5) → 3 ports"]}, CLEAN)
    rt = FakeRuntime(script)
    c = coordinator(d, rt, DELIV)
    tuned("coordinator.capacity.RUNNER_COOLDOWN_S", 0.01)
    ran, downs = rt.run_worker, iter([runner_down()])

    async def run_worker(eng_dir, request, binding, **hooks):
        if request.role == "handler" and seen and (down := next(downs, None)) is not None:
            raise down
        return await ran(eng_dir, request, binding, **hooks)
    rt.run_worker = run_worker
    assert run_coordinator(c) == "done"
    assert next(downs, None) is None and len(seen) == 2
    assert "nmap -p- 10.0.0.5" in seen[1]["extra"]


def test_a_restart_passes_over_the_binding_a_stage_s_sessions_failed_on(tmp_path):
    """The bindings a stage avoids are read from the ledger, not held by the process."""
    d = lab(tmp_path)
    script, seen = handler_script({"status": "empty_turn"}, CLEAN)
    assert run_to_end(d, FakeRuntime(script)) == "done"
    assert [x["binding"] for x in seen] == ["glm", "mistral-large"]
    script, after = handler_script(CLEAN)
    cut = cut_coordinator(d, tmp_path / "cut", _log(d, "handler.spawn")[1]["seq"] - 1, FakeRuntime(script))
    assert run_coordinator(cut) == "done"
    assert [x["binding"] for x in after] == ["mistral-large"]


def test_a_session_the_operator_cut_goes_on_with_its_steer_once_the_row_is_reopened(tmp_path):
    """The live coordinator resumes the cut session as a restarted one does."""
    d = lab(tmp_path)
    script, seen = handler_script(CLEAN)
    rt = FakeRuntime(script)
    held = hold_handlers(rt)

    async def cut_steered_then_reopened():
        c = coordinator(d, rt, DELIV)
        run = await run_until(c, lambda: bool(c.running and rt.calls))    # the session open, not its start alone
        on_row(d, "hold")
        while SI in c.running:
            await asyncio.sleep(0.01)
        held.set()
        steer(d, SI, "the admin panel answers on 8080")
        await asyncio.sleep(0.3)                    # passes of the live run, the steer recorded
        assert len(_log(d, "handler.spawn")) == 1 and open_gates(d)[0]["ask"] == GT.HOLD
        on_row(d, "reopen")
        return await run
    assert asyncio.run(cut_steered_then_reopened()) == "done"
    second = _log(d, "handler.spawn")[1]
    assert (second["resume"], second["session_id"]) == (True, _log(d, "handler.return")[0]["session_id"])
    assert "answers on 8080" in seen[-1]["objective"] + seen[-1]["extra"]


def test_a_restart_does_not_resume_a_session_found_gone(tmp_path):
    d = lab(tmp_path)
    script, seen = handler_script({"status": "error", "error": "the session broke", "cause": "work"},
                                  ResumeFailed("no stored messages"), CLEAN)
    rt = FakeRuntime(script)
    ran = rt.run_worker

    async def run_worker(eng_dir, request, binding, **hooks):    # the real driver raises before the spawn is recorded
        if request.resume is not None and len(seen) == 1:
            seen.append({"resume": request.resume.session_id})
            raise ResumeFailed("no stored messages")
        return await ran(eng_dir, request, binding, **hooks)
    rt.run_worker = run_worker
    assert run_to_end(d, rt) == "done"
    assert [bool(x["resume"]) for x in seen] == [False, True, False]
    script, after = handler_script(CLEAN)
    cut = cut_coordinator(d, tmp_path / "cut", _log(d, "handler.spawn")[1]["seq"] - 1, FakeRuntime(script))
    assert run_coordinator(cut) == "done"
    assert [x["resume"] for x in after] == [None]


