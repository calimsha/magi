"""The order in which a row's steps are taken is its kind of work's (`order` in the work file), seen on runs through the
coordinator: which session starts next, when a row whose work is ended closes, and what the run's end waits for."""
import asyncio

import pytest
from fixtures.coordinator import (
    DELIV,
    SI,
    FakeRuntime,
    coordinator,
    handback,
    handler_script,
    idle_runtime,
    in_flight,
    lab,
    run_to_end,
    ticked,
)
from fixtures.coordlog import log_texts
from fixtures.engyaml import amend_engagement, new_engagement
from fixtures.ledger_seed import attempt_event, row_of, seed, session_says, stamp_of
from fixtures.owed_ledgers import AGAIN, OWN, session
from fixtures.profiles import work_doc
from pydantic import ValidationError

from magi.coordinator.closeout import closeout
from magi.engagement.profile import WorkProfile
from magi.state import EventStore
from magi.state import gates as GT

NEXT = "Read the flag of the mail host"
OWES = attempt_event(SI, "login", "achieved")
SETTLES = attempt_event(SI, "login", "achieved", not_a_finding="a lab milestone, not a flaw")


def _run(d, *answers) -> list[tuple[str | None, str]]:
    """Each handler session of a run of `d` that answers `answers`: the kind of its stage aside and its objective."""
    script, calls = handler_script(*answers)
    asyncio.run(asyncio.wait_for(coordinator(d, FakeRuntime(script), DELIV).run(), timeout=20))
    return [(x["set_aside"], x["objective"]) for x in calls]


def _goal(d) -> None:
    with EventStore(d) as s:
        s.apply({"kind": "goal.set", "goal_kind": "result", "text": "the flag is read"}, actor="operator")


def _met(d):
    def answer(call: dict) -> dict:
        with EventStore(d) as s:
            s.apply({"kind": "goal.met", "id": "G-1", "note": "read"}, actor="operator")
        return handback("the flag is read")
    return answer


def test_a_flag_hunt_works_its_next_stage_before_the_records_its_row_owes(tmp_path):
    d = lab(tmp_path)
    _goal(d)
    ran = _run(d, handback("in", emit=[OWES], next_objective=NEXT),
               handback("settled as it worked", emit=[SETTLES]), _met(d))
    assert [aside for aside, _ in ran] == [None, None, None] and ran[1][1] == NEXT


def test_a_flag_hunt_settles_what_is_left_of_its_records_once_its_goals_are_met(tmp_path):
    d = lab(tmp_path)
    _goal(d)
    ran = _run(d, handback("in", emit=[OWES], next_objective=NEXT), _met(d), handback("settled", emit=[SETTLES]))
    assert [aside for aside, _ in ran] == [None, None, "owed"]


def test_a_pentest_settles_the_records_its_row_owes_before_its_next_stage(tmp_path):
    d = lab(tmp_path, type_="pentest/lab")
    _goal(d)
    ran = _run(d, handback("in", emit=[OWES], next_objective=NEXT), handback("settled", emit=[SETTLES]), _met(d))
    assert [aside for aside, _ in ran] == [None, "owed", None] and ran[2][1] == NEXT


@pytest.mark.parametrize("finish", [False, True])
def test_a_row_whose_work_is_exhausted_closes_while_every_slot_is_taken_and_after_the_finish(tmp_path, finish):
    other = "10.0.0.6"
    d = lab(tmp_path, hosts=(SI, other), budgets={"max_concurrent_handlers": 1})
    with EventStore(d) as s:
        seed(s, SI, other)
        for n, stage in enumerate((OWN, AGAIN), 1):
            session(s, SI, n, stage, {})
        session(s, other, 9, OWN, None)
        if finish:
            s.apply({"kind": "finish", "note": "enough"}, actor="operator")
    rt = idle_runtime()
    c = coordinator(d, rt, DELIV)
    in_flight(c, other)
    asyncio.run(c.tick())
    row = row_of(d, SI)
    assert (row["state"], row["verdict"]) == ("covered", "exhausted_transient") and not rt.calls


def _worked(s: EventStore, *evs: dict, **end) -> None:
    """A session of `SI` that ran its first stage, recorded `evs` and handed back `end`."""
    def during(worker: str) -> None:
        for ev in evs:
            s.apply(ev, actor=worker, stamp=stamp_of(s, worker))
    session(s, SI, 1, OWN, end, during)


@pytest.mark.parametrize(("evs", "end", "held", "waits"), [
    ([OWES], {}, False, True),
    ([OWES], {}, True, False),                                               # the operator holds the row
    ([], {"next_objective": NEXT, "next_stop_condition": "read"}, False, False),     # no work of a settling run
], ids=["records", "held", "queued"])
def test_close_out_hands_the_run_back_for_a_step_the_settling_run_can_start_and_for_no_other(
        tmp_path, evs, end, held, waits):
    """A decision on a target's author-family gate landed before close-out, which then asks what the rows still owe."""
    other = "10.0.0.6"
    d = lab(tmp_path, hosts=(SI, other))
    _goal(d)
    with EventStore(d) as s:
        seed(s, SI, other)
        _worked(s, *evs, **end)
        s.apply({"kind": "coverage.close", "scope_item": other, "verdict": "clean"}, actor="operator")
        s.apply({"kind": "gate.open", "scope_item": other, "gate_kind": "operator", "ask": GT.REVIEW_FAMILY,
                 "next_step": "review it in the family that wrote it"})
        s.apply({"kind": "gate.decide", "scope_item": other, "next_step": "review it in the family that wrote it",
                 "status": "denied"}, actor="operator")
        if held:
            s.apply(GT.hold_gate(SI), actor="operator")
        s.apply({"kind": "goal.met", "id": "G-1", "note": "read"}, actor="operator")
    c = coordinator(d, FakeRuntime(handler_script(handback("settled"))[0]), DELIV, type_goals=True)
    assert (asyncio.run(closeout(c)) is None) is waits


@pytest.mark.parametrize(("work", "first"), [("flag-hunt/lab", None), ("pentest/lab", "owed")])
@pytest.mark.parametrize("named", [NEXT, None])
def test_a_decision_the_spent_allowance_keeps_from_its_row_is_told_by_the_next_runs_first_stage_of_the_rows_own(
        tmp_path, work, first, named):
    """The next run takes the row's first step in its work's order, which may be a records stage aside."""
    d = lab(tmp_path, type_=work)
    _goal(d)
    with EventStore(d) as s:
        seed(s, SI)
        _worked(s, OWES, **({"next_objective": named, "next_stop_condition": "read"} if named else {}))
        s.apply({"kind": "gate.open", "scope_item": SI, "gate_kind": "state-change", "next_step": "restart the mail host"})
        s.apply({"kind": "gate.decide", "scope_item": SI, "next_step": "restart the mail host", "status": "approved"},
                actor="operator")
    idle = idle_runtime()
    assert run_to_end(d, idle, type_goals=True, max_spawns=0, wait_for_operator=False) == "paused" and not idle.calls
    script, calls = handler_script(*[handback("settled", emit=[SETTLES])] * bool(first), _met(d))
    run_to_end(d, FakeRuntime(script), type_goals=True, wait_for_operator=False)
    assert calls[0]["set_aside"] == first
    own = next(x for x in calls if x["set_aside"] is None)
    assert "APPROVED" in own["extra"] and named in (None, own["objective"])


WILD = "*.shop.lab"


def _marked(tmp_path, *evs: dict):
    """A wildcard that waits for its scout, with an approval nobody was told, a shell left on it and a stage queued, and what
    the operator recorded since."""
    d = amend_engagement(lab(tmp_path, hosts=(WILD,), type_="pentest/client", mode="supervised"), admission="map")
    _goal(d)
    with EventStore(d) as s:
        seed(s, WILD)
        s.apply({"kind": "target.memory", "scope_item": WILD, "rescout": True})
        s.apply({"kind": "cleanup.add", "what": "a shell", "where": WILD, "scope_item": WILD,
                 "cleanup_kind": "c2-session", "owner": "us"})
        s.apply({"kind": "coverage.stage", "scope_item": WILD, "how": "replace", "objective": NEXT, "stop_condition": "read"},
                actor="operator")
        s.apply({"kind": "gate.open", "scope_item": WILD, "gate_kind": "state-change", "next_step": "restart the mail host"})
        s.apply({"kind": "gate.decide", "scope_item": WILD, "next_step": "restart the mail host", "status": "approved"},
                actor="operator")
        for ev in evs:
            s.apply(ev, actor="operator")
    return d


def _scouts_first(d) -> tuple[str, bool]:
    """The role of the first session a run of `d` starts, and whether it is told the approval."""
    rt = FakeRuntime(handler_script(handback("none"))[0])
    asyncio.run(ticked(coordinator(d, rt, DELIV, type_goals=True)))
    first = rt.calls[0]
    return first["role"], "APPROVED" in first["objective"] + (first.get("extra") or "")


def test_the_scout_a_row_waits_for_is_told_the_decision_of_its_gate(tmp_path):
    assert _scouts_first(_marked(tmp_path)) == ("scout", True)


@pytest.mark.parametrize(("over", "again"), [
    ({"kind": "goal.met", "id": "G-1", "note": "read"}, {"kind": "goal.set", "goal_kind": "result", "text": "the second flag is read"}),
    ({"kind": "finish", "note": "enough"}, {"kind": "finish.withdraw", "reason": "more to test"})], ids=["settling", "finishing"])
def test_a_run_that_starts_no_scout_ends_past_a_decision_its_row_keeps_for_the_next_working_run(tmp_path, over, again):
    """A settling or finishing run keeps the decision. Caught: a settling run waited for that scout for ever."""
    d = _marked(tmp_path, over)
    rt = FakeRuntime(handler_script(handback("none"))[0])
    c = coordinator(d, rt, DELIV, type_goals=True)
    assert asyncio.run(asyncio.wait_for(c.run(), timeout=20)) == "done"
    assert not [x for x in rt.calls if x["role"] in ("handler", "scout")]
    with EventStore(d) as s:
        assert [g["status"] for g in GT.of(s.state, WILD)] == ["approved"]
        s.apply(again, actor="operator")
    assert _scouts_first(d) == ("scout", True)


@pytest.mark.parametrize(("work", "opens"), [("red-team", False), ("flag-hunt", True)])
def test_a_red_team_holds_its_own_port_scan_and_no_checklists_step_and_starts_what_is_directed(tmp_path, work, opens):
    d = amend_engagement(new_engagement(tmp_path / "e", "e", f"{work}/lab", "supervised"),
                         scope={"in": [{"kind": "host", "value": SI}]})
    with EventStore(d) as s:
        seed(s, SI)
        session(s, SI, 1, OWN, {})
        s.apply({"kind": "coverage.stage", "scope_item": SI, "how": "replace", "objective": NEXT, "stop_condition": "read"},
                actor="operator")
    script, calls = handler_script(handback("read"))
    c = coordinator(d, FakeRuntime(script), DELIV)
    asyncio.run(ticked(c))
    assert [x["objective"] for x in calls] == [NEXT]
    held = {f["decl"]["declared"] for f in row_of(d, SI)["facets"]}
    assert ("red-team/host-ports" in held) is not opens and any(not x.startswith("red-team/") for x in held) is opens


@pytest.mark.parametrize(("system", "skill", "each", "as_user"), [
    ("Ubuntu 22.04", "linux-host-methodology", 5, {"sudo-suid", "timers-writable"}),
    ("Windows Server 2022", "windows-host-methodology", 11, {"autoruns", "token-privileges"})])
def test_a_red_teams_host_owes_its_systems_steps_once_an_account_runs_commands_there_and_none_before(tmp_path, system, skill, each, as_user):
    """The system is known and an account logs in before one runs commands. What an escalation needs is asked of an account
    that is a user."""
    d = amend_engagement(new_engagement(tmp_path / "e", "e", "red-team/lab", "supervised"),
                         scope={"in": [{"kind": "host", "value": SI}]})
    held: list[set[str]] = []

    def steps() -> dict[str, str]:
        return {f["decl"]["declared"]: f["id"] for f in row_of(d, SI)["facets"] if not f["decl"]["declared"].startswith("red-team/")}

    def works(_call: dict) -> dict:
        held.append({*steps()})
        if len(held) == 1:
            return handback("mapped", emit=[{"kind": "map.upsert_host", "host": SI, "facts": [f"os={system}|its banner"]},
                                            session_says("opened", SI, accounts=["noah"])])
        if len(held) == 2:
            return handback("a shell", emit=[session_says("runs", SI, accounts=["noah"])])
        return handback("a user", emit=[{"kind": "facet.answer", "scope_item": SI, "facet": steps()[f"{skill}/privilege-level"],
                                         "value": "user", "evidence": "evidence/id.txt"}] if len(held) == 3 else [])
    c = coordinator(d, FakeRuntime(handler_script(works)[0]), DELIV, max_spawns=4)
    asyncio.run(asyncio.wait_for(c.run(), timeout=20))
    assert held[:2] == [set(), set()] and len(held[2]) == each and f"{skill}/privilege-level" in held[2]
    assert {*steps()} - held[2] == {f"{skill}/{x}" for x in as_user} and {x.split("/")[0] for x in steps()} == {skill}


def test_the_stage_of_a_step_of_the_works_own_has_the_skill_of_the_rows_first_stage(tmp_path):
    """A credential that logs in on the row opens red-team's own step about it, which no skill keeps. The stage for that
    step runs with the material the row's first stage has, and nothing says that an unknown skill was dropped."""
    d = amend_engagement(new_engagement(tmp_path / "e", "e", "red-team/lab", "supervised"),
                         scope={"in": [{"kind": "host", "value": SI}]})
    credential = {"kind": "cred.set", "cred": "evidence/noah.pw", "type": "password", "found_on": SI, "username": "noah"}
    script, calls = handler_script(handback("mapped", emit=[credential, session_says("opened", SI, cred=credential["cred"])]), handback("read"))
    c = coordinator(d, FakeRuntime(script), DELIV, max_spawns=2)
    asyncio.run(asyncio.wait_for(c.run(), timeout=20))
    first, own = calls[:2]
    assert "red-team/credential-reach" in {f["decl"]["declared"] for f in row_of(d, SI)["facets"]}
    assert own["objective"].startswith("Settle these open facets") and "What the credential opens" in own["objective"]
    assert first["skill"] and (own["skill"], own["skill_refs"]) == (first["skill"], first["skill_refs"])
    assert not [line for line in log_texts(d) if "unknown skill" in line]


@pytest.mark.security
@pytest.mark.parametrize("step", ["records", "revise", "close", "told", "cleanup"])
def test_a_work_file_that_leaves_out_a_step_the_records_need_does_not_load(step):
    """R4: what a row owes is settled on every kind of work; only a CVE stage and a verdict review may go."""
    order = [k for k in WorkProfile.model_validate(work_doc("lab")).order.steps if k != step]
    with pytest.raises(ValidationError, match=f"order.steps leaves out {step}"):
        WorkProfile.model_validate(work_doc("lab") | {"order": {"steps": order}})
