"""Whether a planner directs is a term of the engagement (`state/steers.py`): what the planner asked of a session or
of the pass takes effect only while a planner directs since before it was asked."""
from __future__ import annotations

import asyncio
import copy

import pytest
from fixtures.coordinator import (
    CLEAN,
    FakePlanner,
    FakeRuntime,
    _closing,
    capture_log,
    code_audit,
    coordinator,
    handler_script,
    hold_handlers,
    idle_runtime,
    lab,
    own_cfg,
    read_stop,
    result_reads,
    run_coordinator,
    steer,
)
from fixtures.ledger_seed import ret, seed, spawn

from magi.coordinator.live_commands import interrupt_sessions
from magi.coordinator.loop import Coordinator
from magi.state import EventStore
from magi.state import requests as RQ
from magi.state import steers as SR
from magi.state import tracks as TR
from magi.state.views import plan as PL

SI, S2, REPO = "10.0.0.5", "10.0.0.6", "https://git.example/app"      # `code_audit` scopes REPO


def _direct(d, rt: FakeRuntime, **kw) -> Coordinator:
    """A coordinator over `d` whose planner's session is `direct` and gives steers alone, so that no row waits for a
    reading of its turns, which do nothing."""
    own_cfg(rt).setdefault("coordinator", {}).update(planner_session="direct", planner_directs=["steer"])
    return coordinator(d, rt, planner=FakePlanner(), **kw)


def _turned(rt: FakeRuntime, value: str) -> None:
    """The operator sets `coordinator.planner_session` to `value` in harness.yaml: the runtime's next look at the file
    takes it."""
    def reload() -> bool:
        rt.cfg = copy.deepcopy(rt.cfg)
        rt.cfg["coordinator"]["planner_session"] = value
        del rt.reload_if_changed
        return True
    rt.reload_if_changed = reload


def _standings(st: EventStore) -> list[tuple[str, str]]:
    return [(s["text"], PL.steer_standing(st.state, s)) for s in st.state["steers"]]


def test_o4_the_planners_word_to_a_session_ends_as_its_session_is_turned_off_and_does_not_come_back(tmp_path):
    """From the pass that takes `off`, what the planner said before it is never read or acted on, even once a
    planner directs again. The operator's steer is still read."""
    asyncio.run(_turned_off_and_on(lab(tmp_path, hosts=(SI, S2))))


async def _turned_off_and_on(d) -> None:
    rt = FakeRuntime(_closing)
    hold = hold_handlers(rt)
    c = _direct(d, rt)
    st = seed(c.store, SI, S2)
    await c.tick()
    while len(rt.calls) < 2:
        await c.effects.drain(0.01)
    reads = {si: result_reads(c, si) for si in (SI, S2)}
    st.apply({"kind": "steer", "scope_item": SI, "text": "look at the admin panel"}, actor="planner")
    st.apply({"kind": "handler.end", "scope_item": SI, "how": "retire", "reason": "it repeats"}, actor="planner")
    st.apply({"kind": "steer", "scope_item": S2, "text": "drop the brute force", "interrupt": True}, actor="planner")
    assert all(c.inbox.urgent(si) is not None for si in (SI, S2))

    _turned(rt, "off")
    await c.tick()
    assert [c.inbox.urgent(si) for si in (SI, S2)] == [None, None]
    assert [reads[si]() for si in (SI, S2)] == [None, None]
    assert _standings(st) == [("look at the admin panel", SR.LAPSED), ("drop the brute force", SR.LAPSED)]
    lines = capture_log(c)
    interrupt_sessions(c)
    assert len(c.controls) == 2 and lines == []             # the beat acts on neither session
    st.apply({"kind": "steer", "scope_item": S2, "text": "a turn in flight says it late"}, actor="planner")
    steer(st, S2, "keep to the web service")
    said = reads[S2]()
    assert said is not None and "keep to the web service" in said and "says it late" not in said

    _turned(rt, "direct")
    await c.tick()
    assert [c.inbox.urgent(si) for si in (SI, S2)] == [None, None] and reads[SI]() is None
    st.apply({"kind": "steer", "scope_item": SI, "text": "read the backup share"}, actor="planner")
    said = reads[SI]()
    assert said is not None and "read the backup share" in said and "admin panel" not in said
    assert st.verify()
    hold.set()
    await c.effects.drain(None)
    c.close()


@pytest.mark.parametrize("again", [False, True], ids=["off", "on again"])
def test_o4_the_planners_request_no_pass_applied_lapses_once_its_session_is_turned_off(tmp_path, again):
    """The request lapses even if a planner directs again by the time a pass reads it."""
    d = code_audit(tmp_path, mode="auto")
    rt = idle_runtime()
    c = _direct(d, rt)
    st = seed(c.store, REPO)

    def ask(n: int) -> int:
        event = TR.surface_event(REPO, ("auth-bypass", "upload-path")[n], "the map calls for it")
        return st.apply_many([RQ.request([event], run=c.run_id)], actor="planner").positions[0]

    def settled(at: int) -> tuple[str, str | None]:
        row = st.projected(RQ.REQUESTS).get(at)
        return row.state, row.why
    late = ask(0)
    for value in ("off", *(("direct",) if again else ())):
        _turned(rt, value)
        c.refresh_cfg()
    rows = {r["scope_item"] for r in st.state["coverage"]}
    c.poll_commands()
    assert settled(late) == ("lapsed", "superseded") and {r["scope_item"] for r in st.state["coverage"]} == rows
    if again:
        on = ask(1)
        c.poll_commands()
        assert settled(on) == ("applied", None) and len(st.state["coverage"]) == len(rows) + 1
    c.close()


def test_a_run_started_without_a_planner_reads_none_of_an_earlier_planners_steers(tmp_path):
    """A run without a planner records so before any session starts, so a later one brings no old steer back."""
    d = lab(tmp_path)
    c = _direct(d, idle_runtime())
    st = seed(c.store, SI)
    st.apply({"kind": "steer", "scope_item": SI, "text": "look at the admin panel"}, actor="planner")
    assert "admin panel" in c.inbox.brief(SI, "worker:next").text
    c.close()
    alone = coordinator(d, idle_runtime())
    assert alone.inbox.brief(SI, "worker:next").text == ""
    alone.close()
    c = _direct(d, idle_runtime())
    assert c.inbox.brief(SI, "worker:next").text == ""
    c.close()


def test_a_planners_steer_outlives_the_stop_of_its_run(tmp_path):
    """The session is still `direct`: a stop ends nothing the planner said."""
    d = lab(tmp_path)
    c = _direct(d, FakeRuntime(_closing))
    seed(c.store, SI)
    c.store.apply({"kind": "steer", "scope_item": SI, "text": "look at the admin panel"}, actor="planner")
    read_stop(c)
    assert asyncio.run(c.tick()) == "stopped"
    c.store.apply({"kind": "run.end", "status": "stopped", "cause": "operator", "why": "stop"})
    c.close()
    script, calls = handler_script(CLEAN)
    run_coordinator(_direct(d, FakeRuntime(script)), once=True)
    assert "look at the admin panel" in calls[0]["extra"]


@pytest.mark.parametrize(("then", "amended", "read"), [("fault", True, "amended"), ("off", False, "none")])
def test_the_planners_answer_to_a_stage_outlives_its_fault_and_gives_way_once_its_session_is_turned_off(
        tmp_path, then, amended, read):
    """After a planner fault the row runs its answer; after `off` it runs the stage the hand-back named."""
    d = lab(tmp_path)
    rt = FakeRuntime(_closing)
    hold = hold_handlers(rt)
    c = _direct(d, rt)
    st = seed(c.store, SI)
    spawn(st, SI, worker_id="worker:w1", stage="unwritten")
    ret(st, SI, ending="handback", session_id="s1", next_objective="map the admin panel", next_stop_condition="mapped",
        writes_stage=True)
    st.apply({"kind": "coverage.stage", "scope_item": SI, "how": "amend", "note": "start with the backup share",
              "of": st.state["last_seq"]}, actor="planner")
    if then == "fault":
        c._planner_failed(RuntimeError("its provider refused the turn"))
    else:
        _turned(rt, "off")

    async def go() -> None:
        await c.tick()
        while not rt.calls:
            await c.effects.drain(0.01)
        hold.set()
        await c.effects.drain(None)
    asyncio.run(go())
    start = next(e for e in st.log.events(kinds=("handler.spawn",)) if e["worker_id"] != "worker:w1")
    assert ("backup share" in start["objective"], start["read"]) == (amended, read)
    c.close()


def test_a_steer_that_lapsed_as_its_row_closed_is_not_read_when_the_row_reopens_on_the_same_stage(tmp_path):
    d = lab(tmp_path)
    c = coordinator(d, idle_runtime())
    st = seed(c.store, SI)
    spawn(st, SI, worker_id="worker:w1", stage="unwritten")
    st.apply({"kind": "steer", "scope_item": SI, "text": "read the panel's reference"}, actor="harness")
    ret(st, SI, ending="error", session_id="s1")
    assert "panel's reference" in c.inbox.brief(SI, "worker:next").text
    st.apply({"kind": "coverage.close", "scope_item": SI, "state": "covered", "verdict": "clean", "by_operator": True,
              "note": "enough"}, actor="operator")
    assert SR.in_course(st.state, SI) and st.state["steers"][0]["lapsed"] == "stage-ended"
    assert c.inbox.brief(SI, "worker:next").text == ""
    c.close()
