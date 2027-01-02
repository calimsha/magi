"""The run's phase, window and end read where they stand, and the planner's wakes and stalls read from the change feed:
close-out runs alone, and a coordinator restarted at any head tells, wakes and asks what the one it replaced would."""
from __future__ import annotations

import asyncio
import shutil
from datetime import UTC, datetime, timedelta

import pytest
from fixtures.assistant import ScriptedRt
from fixtures.checklists import corpus, decl
from fixtures.commands import operator_ctx
from fixtures.content import run_content
from fixtures.coordinator import (
    DELIV,
    SI,
    FakePlanner,
    FakeRuntime,
    _closing,
    calls_of,
    coordinator,
    cut_coordinator,
    eventually,
    handback,
    handler_script,
    hold_handlers,
    hold_role,
    hold_target,
    idle_runtime,
    in_flight,
    lab,
    on_row,
    open_gate,
    own_cfg,
    read_stop,
    reviewer_script,
    roles_of,
    run_coordinator,
    run_until,
    scout_script,
    shadow_coordinator,
    steer,
    turn_settled,
    verdicts,
    written,
)
from fixtures.coordinator_gates import _spend
from fixtures.engyaml import amend_engagement, scoped
from fixtures.ledger_seed import (
    as_worker,
    attempt,
    finding_event,
    host_lead,
    lead_rows,
    ret,
    row,
    seed,
    spawn,
)
from fixtures.planner_session import OTHER, _turn
from fixtures.planner_session import _direct as _direct_rt
from fixtures.runtime import fake_hub  # noqa: F401  (autouse: an in-memory hub serves the tools)
from fixtures.tuned import tuned

from magi.commands import execute
from magi.coordinator import stages as ST
from magi.coordinator.loop import Coordinator
from magi.coordinator.planner import LlmPlanner
from magi.coordinator.turns import Wake
from magi.engagement import threads as TH
from magi.engagement.layout import coordinator_status
from magi.engagement.settings import change_settings
from magi.state import EventStore
from magi.state import lifecycle as LC

DRAFT = f"/workspace/findings/{SI}-weak-config.md"
FINISH = {"kind": "finish", "note": "the client ended the test window"}


def _log(d, *kinds: str, after: int = 0) -> list[dict]:
    with EventStore(d, readonly=True) as s:
        return s.log.events(after, kinds or None)


def _head(d) -> int:
    with EventStore(d, readonly=True) as s:
        return s.state["last_seq"]


# ---------------------------------------------------------------- close-out runs alone


def test_no_session_but_close_outs_own_starts_while_it_runs_and_its_reviews_pass_the_finish_and_the_spend(tmp_path):
    """O1, O2: while close-out runs no other session or planner's turn starts, and its reviews run though the operator
    finished the run and the spend ceiling is reached."""
    d = lab(tmp_path, budgets={"max_cost_usd": 10})
    handler, _ = handler_script(handback("mapped", drafts_pending=[DRAFT], next_objective="try the admin panel",
                                         next_stop_condition="tried"))
    script, reviews = reviewer_script(verdicts((DRAFT, "accept", "repro ok")), base=handler)

    def finishes(role, call):
        if role == "handler":
            EventStore(d).apply(FINISH, actor="operator")
            _spend(d, 10.0)
        return script(role, call)
    rt, planner = FakeRuntime(finishes), FakePlanner()
    own_cfg(rt).setdefault("coordinator", {})["planner_session"] = "shadow"
    held = hold_role(rt, "reporter")

    async def drive() -> str:
        c = coordinator(d, rt, {**DELIV, DRAFT: "# weak config\nevidence: evidence/x.txt\n"}, planner=planner)
        runner = await run_until(c, lambda: calls_of(rt, "reporter"))
        before, turns = len(rt.calls), len(planner.wakes)
        assert reviews and not c.answers
        await eventually(lambda: coordinator_status(d)["phase"] == "closing")      # the beat's next heartbeat
        assert coordinator_status(d)["phase_why"] == "finish"
        steer(d, SI, "try the admin panel first")
        TH.post(d, "operator", "what comes next?")
        beats = c.telemetry
        seen: list[int] = []
        beat = beats.heartbeat
        beats.heartbeat = lambda *a, **kw: (seen.append(1), beat(*a, **kw))[1]
        await eventually(lambda: len(seen) >= 10)
        assert {x["role"] for x in rt.calls[before:]} <= {"reporter"}
        held.set()
        status = await asyncio.wait_for(runner, 20)
        assert {x["role"] for x in rt.calls[before:]} <= {"reporter", "reviewer"} and len(planner.wakes) == turns
        return status
    assert asyncio.run(drive()) == "done"
    assert roles_of(rt).count("handler") == 1
    assert [x for x in calls_of(rt, "reviewer") if "Deliverable" in x["objective"]]
    assert (_log(d, "run.end")[-1]["status"], _log(d, "run.end")[-1]["why"]) == ("done", "finish")


def test_a_coordinator_that_closed_out_works_the_row_reopened_before_its_next_run(tmp_path):
    d = lab(tmp_path)
    rt = FakeRuntime(_closing)
    c = coordinator(d, rt, DELIV)
    assert run_coordinator(c) == "done"
    worked = roles_of(rt).count("handler")
    on_row(d, "reopen")
    c.max_spawns = c.memory.spawns + 1
    asyncio.run(asyncio.wait_for(c.run(), 20))
    assert roles_of(rt).count("handler") == worked + 1


# ---------------------------------------------------------------- the notices


def _standing_notices(d, after: int) -> tuple[list[str], list[str]]:
    """The notices recorded past position `after` and the lapses of one."""
    return ([e["about"] for e in _log(d, "notice", after=after)],
            [e["reason"] for e in _log(d, "receipt", after=after) if e.get("of") == "notice"])


def test_a_coordinator_restarted_while_the_run_settles_tells_the_goals_met_no_second_time(tmp_path):
    """A notice the sessions already have is neither lapsed nor recorded again by a restarted coordinator."""
    d = lab(tmp_path / "live")
    rt = FakeRuntime(_closing)
    hold_handlers(rt)

    async def drive() -> int:
        c = coordinator(d, rt, DELIV, type_goals=True)
        runner = await run_until(c, lambda: calls_of(rt, "handler"))
        st = EventStore(d)
        for g in list(st.state["goals"]):
            st.apply({"kind": "goal.set", "id": g["id"], "status": "withdrawn", "reason": "not this run"},
                     actor="operator")
        st.apply({"kind": "goal.set", "goal_kind": "result", "text": "the root flag of the box is read"},
                 actor="operator")
        st.apply({"kind": "goal.met", "id": st.state["goals"][-1]["id"], "note": "read"}, actor="operator")
        await eventually(lambda: _log(d, "notice"))
        at = _head(d)
        read_stop(c, now=True)
        await asyncio.wait_for(runner, 20)
        return at
    at = asyncio.run(drive())
    assert [e["about"] for e in _log(d, "notice")] == ["goals met"]
    c = cut_coordinator(d, tmp_path / "cut", at, type_goals=True)
    c.poll_commands()
    asyncio.run(c.tick())
    c.close()
    assert _standing_notices(tmp_path / "cut", at) == ([], [])


T_IN = datetime(2026, 10, 10, 9, 0, tzinfo=UTC)
WINDOW = {"window": {"start": "2026-10-10T08:00:00Z", "end": "2026-10-10T18:00:00Z"}}


def test_a_run_started_under_the_hold_an_earlier_run_told_records_no_second_notice(tmp_path):
    """The window closes over a session, which is cut after the drain's grace and the run ends paused;
    the next run finds the notice still standing."""
    d = amend_engagement(lab(tmp_path), roe=WINDOW)
    rt, clock = FakeRuntime(_closing), [T_IN]
    hold_handlers(rt)

    async def drive() -> str:
        c = coordinator(d, rt, DELIV, clock=lambda: clock[0])
        tuned("coordinator.loop.DRAIN_S", 1)
        runner = await run_until(c, lambda: calls_of(rt, "handler"))
        clock[0] += timedelta(hours=10)
        return await asyncio.wait_for(runner, 20)
    assert asyncio.run(drive()) == "paused"
    with EventStore(d, readonly=True) as s:
        assert [(x["status"], x["cause"]) for x in s.runs.sessions()] == [("interrupted", "operator")]
        assert LC.row_held(s.state, s.state["coverage"][0]) is None
    assert [e["about"] for e in _log(d, "notice")] == ["roe"]
    at = _head(d)
    assert run_coordinator(coordinator(d, rt, DELIV, clock=lambda: clock[0])) == "paused"
    assert _standing_notices(d, at) == ([], [])
    assert [(e["status"], e["why"]) for e in _log(d, "run.end")] == [("paused", "roe window")] * 2


def test_s5_a_change_of_another_window_gives_a_session_under_the_hold_no_more_grace(tmp_path):
    """S5: blackouts the operator keeps adding for a later day
    do not restart the grace of a session under a closed window."""
    d = amend_engagement(lab(tmp_path), roe=WINDOW)
    rt, clock = FakeRuntime(_closing), [T_IN]
    hold_handlers(rt)

    async def drive() -> str:
        c = coordinator(d, rt, DELIV, clock=lambda: clock[0])
        tuned("coordinator.loop.DRAIN_S", 2)
        runner = await run_until(c, lambda: calls_of(rt, "handler"))
        clock[0] += timedelta(hours=10)
        spans: list[dict] = []
        for day in range(1, 29):
            if runner.done():
                break
            spans.append({"start": f"2027-02-{day:02}T08:00:00Z", "end": f"2027-02-{day:02}T18:00:00Z"})
            change_settings(d, c.store, {"roe.blackout": spans}, cfg=c.rt.cfg)
            await asyncio.sleep(0.25)
        assert runner.done(), "the session outlived its grace"
        return await runner
    assert asyncio.run(drive()) == "paused"
    assert len(_log(d, "setting.set")) > 1
    with EventStore(d, readonly=True) as s:
        assert [(x["status"], x["cause"]) for x in s.runs.sessions()] == [("interrupted", "operator")]


# ---------------------------------------------------------------- the planner's step


def _direct(d, planner: FakePlanner, make=coordinator, *at) -> Coordinator:
    """A coordinator over `d` (`make`: `cut_coordinator`, cut `at`) whose planner's session is on `direct`."""
    rt = idle_runtime()
    own_cfg(rt).setdefault("coordinator", {}).update(planner_session="direct", planner_directs=["stage"])
    tuned("coordinator.stages.STALL_STAGES", 2)
    return make(d, *at, rt, planner=planner)


def test_a_restarted_coordinator_names_the_rows_that_wait_for_the_planners_reading_before_its_first_pass(tmp_path):
    """A row that handed back with no plan is in the first heartbeat's `awaiting`,
    and gone once a session of it runs."""
    d = lab(tmp_path)
    st = seed(d, SI)
    spawn(st, SI, worker_id="worker:w1", stage="unwritten")
    ret(st, SI, ending="handback")
    c = _direct(d, FakePlanner())
    c.heartbeat()
    assert coordinator_status(d)["awaiting"] == [SI]
    spawn(st, SI, worker_id="worker:w2", stage="unwritten")
    c.heartbeat()
    assert coordinator_status(d)["awaiting"] == []
    c.close()


def test_the_heartbeat_reads_why_a_running_start_started_from_the_ledger(tmp_path):
    """The heartbeat says who produced a running start and what its first read held; a returned session has none."""
    d = lab(tmp_path)
    st = seed(d, SI)
    spawn(st, SI, worker_id="worker:w1", producer="first", why="first")
    ret(st, SI, ending="parked")
    c = coordinator(d, idle_runtime())
    spawn(c.store, SI, worker_id="worker:w1", resume=True, producer="course", why="course")
    key = in_flight(c)
    c.apply({"kind": "session.read", "scope_item": SI, "worker_id": "worker:w1", "upto": c.store.state["last_seq"]})
    c.heartbeat()
    assert coordinator_status(d)["starts"] == {SI: {"producer": "course", "why": "course", "cause": "steer"}}
    ret(c.store, SI, ending="handback")
    c.heartbeat()
    assert coordinator_status(d)["starts"] == {}
    del c.effects.works[key]
    c.close()


def _woken(c: Coordinator, planner: FakePlanner) -> list:
    """The causes of the turns one planner step of `c` starts."""
    before = len(planner.wakes)

    async def step() -> None:
        c.wake_planner()
        await turn_settled(c)
    asyncio.run(step())
    return planner.wakes[before:]


def test_a_skipped_wake_stays_owed_and_a_coordinator_restarted_at_any_head_answers_it_as_the_live_one(tmp_path):
    """A wake skipped because nothing the plan rests on moved opens its turn once the plan moves, here by a hold, in the
    live coordinator as in a restarted one."""
    d = lab(tmp_path / "live")
    st = seed(d, SI)
    planner = FakePlanner()
    c = shadow_coordinator(d, planner)                  # records the operator's goal: the turn below reads it
    st.apply(finding_event(SI, "key", "exposed-key"))
    _turn(ScriptedRt({"opus": "read"}), d, st)
    records = [({"kind": "finding.review", "id": "F-001", "verdict": "accept"},
                "coordinator", []),
               ({"kind": "journal", "category": "run", "text": "a line"}, "coordinator", []),
               ({"kind": "coverage.set", "scope_item": SI, "state": "deferred", "note": "not tonight"}, "operator",
                [Wake("access")])]
    assert _woken(c, planner) == []
    for n, (ev, by, turns) in enumerate(records):
        st.apply(ev, actor=by)
        again = FakePlanner()
        # the whole engagement: `cut_coordinator`'s cut leaves the planner no session to be quiet in
        now = shadow_coordinator(shutil.copytree(d, tmp_path / f"now{n}"), again)
        assert (_woken(c, planner), _woken(now, again)) == (turns, turns), ev["kind"]
        now.close()
    _turn(ScriptedRt({"opus": "read"}), d, st)          # the turn the wake opened is recorded: nothing is owed
    assert _woken(c, planner) == []
    c.close()


NAMED = {"next_objective": "read the upload form", "next_stop_condition": "read"}


def _paced(d, ahead: list[float], *busy: str) -> tuple[Coordinator, FakeRuntime]:
    """A coordinator over `d`, whose planner directs stages and answers each turn. Its clock stands `ahead[0]` seconds past
    the last turn, however long the test takes. The rows `busy` have a session in flight."""
    def clock() -> datetime:
        turn = c.store.log.last("planner.turn")
        return (datetime.now(UTC) if turn is None else datetime.fromisoformat(turn["ts"])) + timedelta(seconds=ahead[0])

    rt = idle_runtime()
    own_cfg(rt).setdefault("coordinator", {}).update(planner_session="direct", planner_directs=["stage"])
    c = coordinator(d, rt, planner=LlmPlanner(_direct_rt(ScriptedRt(), "stage"), d),
                    clock=clock)
    for si in busy:
        in_flight(c, si)
    return c, rt


def _read(c: Coordinator) -> list[tuple[str, dict]]:
    """The cause of each turn one planner step of `c` starts, with what the turn read by cause."""
    before = c.store.state["last_seq"]

    async def step() -> None:
        c.wake_planner()
        await turn_settled(c)
    asyncio.run(step())
    return [(e["cause"], e["batch"]) for e in c.store.log.events(before, ["planner.turn"])]


def _handed_back(d, *busy: str, si: str = SI, **named) -> tuple[Coordinator, FakeRuntime, list[float]]:
    """`_paced` with the clock two seconds past a turn that read all there was, after which `si` handed back `named`."""
    ahead = [0.0]
    c, rt = _paced(d, ahead, *busy)
    spawn(c.store, si, worker_id="worker:w1", stage="unwritten")
    assert [cause for cause, _ in _read(c)] == ["host"]
    ahead[0] = 2.0
    ret(c.store, si, ending="handback", **named)
    return c, rt, ahead


def test_what_can_wait_opens_no_turn_until_ten_seconds_after_the_last_and_one_turn_reads_all_that_came(tmp_path):
    """The pause is read from the ledger, so a coordinator restarted within it keeps it."""
    d = lab(tmp_path, hosts=(SI, OTHER))
    seed(d, SI, OTHER)
    c, _rt, ahead = _handed_back(d, OTHER, **NAMED)
    assert _read(c) == []
    c.close()
    c, _rt = _paced(d, ahead, OTHER)
    open_gate(c.store, OTHER, "state-change", "write a marker")
    ahead[0] = 9.0
    assert _read(c) == []
    ahead[0] = 10.0
    assert _read(c) == [("handback", {"handback": 1, "gate": 1})]
    c.close()


@pytest.mark.parametrize(("came", "cause"), [
    ({"kind": "handler.ask", "scope_item": OTHER, "question": "which form comes first?"}, "question"),
    ({"kind": "facet.stall", "scope_item": OTHER, "why": "stages", "facets": ["FT-1"], "stages": 2}, "stall"),
    ({"kind": "run.idle", "reasons": "nothing starts"}, "idle"),
    ({"kind": "coverage.seed", "items": ["shop.lab"]}, "host"),
    ("what runs there?", "said"), (None, None)])
def test_a_record_that_cannot_wait_a_message_or_a_run_with_no_worker_in_flight_ends_the_pause(tmp_path, came, cause):
    """The turn reads what waited with it."""
    d = lab(tmp_path, hosts=(SI, OTHER))
    seed(d, SI, OTHER)
    c, _rt, _ahead = _handed_back(d, OTHER, **NAMED)
    assert _read(c) == []
    if isinstance(came, str):
        TH.post(d, "operator", came)
    elif came is not None:
        c.store.apply(came)
    else:
        c.effects.works.clear()
    [(woke, read)] = _read(c)
    assert woke == ("said" if cause == "said" else "handback")
    assert read == {"handback": 1, **({cause: 1} if came and cause != "said" else {})}
    c.close()


@pytest.mark.parametrize(("mode", "named"), [("ctf", {}), ("supervised", NAMED)])
def test_a_row_that_begins_nothing_before_the_reading_is_read_and_started_within_the_pause(tmp_path, mode, named):
    """The clock stays two seconds past the last turn: a turn that waited would hold the row for good."""
    d = lab(tmp_path, hosts=(SI, OTHER), mode=mode)
    seed(d, SI, OTHER)
    c, rt, _ahead = _handed_back(d, OTHER, **named)
    release = hold_handlers(rt)

    async def go() -> None:
        await c.tick()
        await turn_settled(c)
        await c.tick()
        c.effects.works.pop(f"handler:{OTHER}")
        release.set()
        await c.effects.join()
    asyncio.run(go())
    assert [(e["scope_item"], e.get("read")) for e in _log(d, "handler.spawn")[1:]] == [(SI, "turn")]
    c.close()


def test_a_row_whose_host_has_no_place_for_it_is_read_at_once_so_that_it_can_take_the_next(tmp_path):
    """One session a host: a lead's row that named nothing waits for the other lead's to end, which may be sooner than
    the pause and the reading after it."""
    d = lab(tmp_path, budgets={"max_handlers_per_host": 1})
    st = seed(d, SI)
    form, upload = lead_rows(st, SI, host_lead(st, SI, "/login"), host_lead(st, SI, "/upload"))
    c, _rt, _ahead = _handed_back(d, upload, si=form)
    spawn(st, upload, worker_id="worker:w2", stage="unwritten")
    assert ST.awaiting(c) == []
    assert _read(c) == [("handback", {"handback": 1})]
    c.close()


def _stage(st: EventStore, worker: str, facet: str, *, touched: bool = False) -> None:
    """A stage of SI that names `facet` and ends with a failed try at it (`touched`) or with no record on it."""
    spawn(st, SI, worker_id=worker, stage="unwritten", facets=[facet])
    if touched:
        attempt(st, SI, facet, "failed", actor=worker)
    ret(st, SI, ending="handback")


def _facets(st: EventStore) -> list[str]:
    """Two declared facets of the seeded row SI; their ids."""
    seed(st, SI)
    for n in (1, 2):
        st.apply({"kind": "facet.open", "scope_item": SI, "declared": f"lab-methodology/check-{n}",
                  "subject": {"per": "row"}, "closes": {"fact": f"check-{n}", "shape": "text"}, "title": f"check {n}",
                  "phase": "recon", "do": f"settle check {n}", "skill": "lab-methodology", "digest": "a" * 8})
    [r] = st.state["coverage"]
    return [f["id"] for f in r["facets"]]


def _stalled(c: Coordinator) -> list[dict]:
    """What `stalls` of `c` records."""
    at = c.store.state["last_seq"]
    c.stalls()
    return written(c.store.log.events(at, ["facet.stall"]), at)


def test_a_facet_that_stalls_is_asked_about_once_by_the_live_run_and_by_one_restarted_at_any_hand_back(tmp_path):
    """With `STALL_STAGES` 2, a facet two stages in a row leave unrecorded is asked about once;
    one a stage tried is not."""
    d = lab(tmp_path / "live")
    st = EventStore(d)
    left, tried = _facets(st)
    c = _direct(d, FakePlanner())
    assert _stalled(c) == []
    asked = []
    for n, (facet, touched) in enumerate([(left, False), (tried, True), (tried, True), (left, False), (left, False)]):
        _stage(st, f"worker:s{n}", facet, touched=touched)
        cut = _direct(d, FakePlanner(), cut_coordinator, tmp_path / f"cut{n}", st.state["last_seq"])
        live = _stalled(c)
        assert _stalled(cut) == live and _stalled(c) == _stalled(cut) == [], n
        cut.close()
        asked.append([(e["why"], e["facets"], e["stages"]) for e in live])
    assert asked == [[], [], [], [("stages", [left], 2)], []]
    c.close()


def test_a_stall_the_planners_fault_kept_from_the_run_is_asked_by_the_next_one(tmp_path):
    """The stage count is then past `STALL_STAGES`: the next run asks all the same."""
    d = lab(tmp_path)
    st = EventStore(d)
    left, tried = _facets(st)
    for n in range(3):
        _stage(st, f"worker:s{n}", left)
    c = _direct(d, FakePlanner())
    assert [(e["facets"], e["stages"]) for e in _stalled(c)] == [([left], 3)] and _stalled(c) == []
    c.close()
    c = _direct(d, FakePlanner())
    assert _stalled(c) == []
    c.close()
    assert tried != left


def _waives(st: EventStore, fid: str) -> None:
    """The session of SI says step `fid` does not apply."""
    as_worker(st, {"kind": "facet.waive", "scope_item": SI, "facet": fid, "why": "absent",
                   "reason": "nothing answers there"}, "worker:w1")


def test_a_scouts_step_that_does_not_apply_is_read_by_one_turn_before_the_run_stands_still(tmp_path):
    """A scout's "does not apply" is put to the planner for a ruling before the run's standstill, beside what waited for
    a turn, and only once, though the planner rules nothing."""
    first, late = "shop.lab", "desk.lab"
    d = amend_engagement(scoped(tmp_path / "e", [("domain", first), ("domain", late)], mode="ctf"), tracks=False, checklists=["web-recon"])

    def scout(call: dict) -> dict:
        si = call["scope_item"]
        with EventStore(d, readonly=True) as s:
            snmp, web = (f["id"] for f in row(s, si)["facets"])
        none = {"kind": "facet.answer", "scope_item": si, "value": "none", "evidence": "evidence/x.txt"}
        return handback("mapped", emit=[
            {**none, "facet": snmp} if si == first else
            {"kind": "facet.waive", "scope_item": si, "facet": snmp, "why": "absent", "reason": "nothing answers there"},
            {**none, "facet": web}])
    rt, planner_rt = FakeRuntime(scout_script(scout)[0]), _direct_rt(ScriptedRt(), "rule")
    rt.content_dir = run_content(corpus(tmp_path, {"web-recon": [decl("snmp"), decl("web")]}, live=["web-recon"]))
    own_cfg(rt).setdefault("coordinator", {}).update(planner_session="direct", planner_directs=["rule"])
    second = hold_target(rt, late)
    c = coordinator(d, rt, DELIV, planner=LlmPlanner(planner_rt, d))

    async def go() -> str:
        run = await run_until(c, lambda: _log(d, "planner.turn"))
        second.set()
        await eventually(lambda: _log(d, "gate.open"))
        await asyncio.sleep(0.2)                                  # many passes
        with EventStore(d) as s:
            execute(operator_ctx(d, s), "facet accept", {"target": late})
        return await asyncio.wait_for(run, 20)
    assert asyncio.run(go()) == "done"
    [waive], [idle] = _log(d, "facet.waive"), _log(d, "run.idle")
    [turn] = [e for e in _log(d, "planner.turn") if "stall" in e["batch"]]
    assert waive["seq"] <= turn["read_to"] < idle["seq"]
    [text] = [t for t in planner_rt.texts if f"#{waive['seq']} stall: {late}: facet {waive['facet']}; why absent" in t]
    assert f"waiting for a ruling {waive['facet']}" in text


def test_a_step_wakes_the_planner_while_it_waits_for_a_ruling_and_once_each_time_it_comes_to_wait(tmp_path):
    """Saying twice that a step does not apply wakes once; a refusal or an answer before the turn wakes nothing, and the
    step said again after a refusal wakes once more."""
    d = lab(tmp_path)
    st = EventStore(d)
    one, two = _facets(st)
    planner = FakePlanner()
    c = _direct(d, planner)
    spawn(st, SI, worker_id="worker:w1", stage="unwritten")

    def reads() -> None:
        at = st.state["last_seq"]
        st.apply({"kind": "planner.turn", "cause": "stall", "seen_to": at, "read_to": at, "started_at": at, "answered": True})

    def refuses() -> None:
        st.apply({"kind": "facet.rule", "scope_item": SI, "refuse": [{"id": one, "reason": "ask it over UDP"}]},
                 actor="operator")
    reads()
    _waives(st, one)
    assert _woken(c, planner) == [Wake("stall")]
    reads()
    _waives(st, one)
    assert _woken(c, planner) == []
    refuses()
    _waives(st, one)
    refuses()
    _waives(st, two)
    as_worker(st, {"kind": "facet.answer", "scope_item": SI, "facet": two, "value": "none", "evidence": "evidence/x.txt"},
              "worker:w1")
    assert _woken(c, planner) == []
    _waives(st, one)
    assert _woken(c, planner) == [Wake("stall")]
    c.close()
