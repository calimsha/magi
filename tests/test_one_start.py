"""The one start (`due` and `start`): a decided gate makes its row due, and the session the pass starts there reads
the decision in its first prompt, which ends the gate. Driven through the coordinator."""
import pytest
from fixtures.coordinator import (
    CLEAN,
    DELIV,
    RECORDS_FIRST,
    SI,
    FakeRuntime,
    code_audit,
    coordinator,
    cut_coordinator,
    decide,
    handback,
    handler_script,
    lab,
    open_gates,
    run_coordinator,
    run_to_end,
    runner_down,
    scope_values,
    steer,
)
from fixtures.coordinator_gates import _spend
from fixtures.engyaml import amend_engagement
from fixtures.ledger_seed import attempt_event, surfaces
from fixtures.pod import FakePod
from fixtures.tuned import tuned

from magi.state import EventStore
from magi.state import inbox as IB

PARK = {"status": "parked", "gate": ("state-change", "write a marker file on the target")}
NEXT = "Test the authenticated mail configuration"
# a session that asks a scope gate (one no hand-back lapses) and hands back planning its row's next stage
PLANS_WITH_A_GATE = {**handback("mapped", next_objective=NEXT), "gate": ("scope", "fetch the schema", "10.10.14.21")}


def _told(call: dict, words: str) -> bool:
    return words in call["objective"] or words in call["extra"]


def _due(d) -> bool:
    store = EventStore(d)
    try:
        with store.pinned():
            return IB.due(store.state, store, SI, ())
    finally:
        store.close()


def test_a_decided_gate_makes_its_parked_row_due_and_its_start_reads_the_decision_once(tmp_path):
    """A restarted coordinator reads from the ledger that the row is due by the decision alone."""
    d = lab(tmp_path, mode="supervised")
    script, seen = handler_script(PARK, CLEAN)
    rt = FakeRuntime(script)
    assert run_to_end(d, rt, wait_for_operator=False) == "paused"
    assert not _due(d)
    decide(d, SI, "approved")
    assert run_to_end(d, rt, wait_for_operator=False) == "done"
    assert len(seen) == 2 and seen[1]["resume"] == "sess-handler-1" and _told(seen[1], "APPROVED")
    assert [g for g in open_gates(d, None) if g["kind"] == "state-change"] == []


def test_a_decision_no_start_can_tell_while_the_spend_holds_keeps_the_run_from_ending_done(tmp_path):
    """At the spend ceiling every start is refused: the run pauses, never done with the decision untold."""
    d = lab(tmp_path, mode="supervised", budgets={"max_cost_usd": 10})
    script, seen = handler_script(PARK, CLEAN)
    rt = FakeRuntime(script)
    assert run_to_end(d, rt, wait_for_operator=False) == "paused"
    _spend(d, 10.0)
    decide(d, SI, "approved")
    assert run_to_end(d, rt, wait_for_operator=False) == "paused" and len(seen) == 1 and _due(d)
    decide(d, "coordinator", "approved")
    assert run_to_end(d, rt, wait_for_operator=False) == "done"
    assert seen[1]["resume"] == "sess-handler-1" and _told(seen[1], "APPROVED")


def test_a_decision_a_spent_spawn_allowance_keeps_from_its_start_ends_the_run_paused_and_reaches_the_next_run(
        tmp_path):
    """A decided gate is still to settle, so the run ends paused and no stop reaps the pod."""
    d = lab(tmp_path, mode="supervised")
    script, seen = handler_script(PLANS_WITH_A_GATE, CLEAN)
    rt, pod = FakeRuntime(script), FakePod(dict(DELIV))
    assert run_to_end(d, rt, wait_for_operator=False) == "paused"
    decide(d, SI, "approved", "fetch the schema")
    assert run_coordinator(d, rt, pod=pod, max_spawns=0) == "paused"
    assert len(seen) == 1 and pod.reaps == 0 and [g["status"] for g in open_gates(d, "scope")] == ["approved"]
    assert run_to_end(d, rt, wait_for_operator=False) == "done"
    assert len(seen) == 2 and seen[1]["objective"].startswith(NEXT) and _told(seen[1], "APPROVED")
    assert open_gates(d, "scope") == []


STEERED = "the admin panel answers on 8080: try it"


def test_an_operator_steer_reopens_an_exhausted_row_whose_start_reads_it_once(tmp_path):
    """The row's clean verdict left nothing to follow, and a pending gate kept it open."""
    d = lab(tmp_path, mode="supervised")
    script, seen = handler_script({**CLEAN, "gate": ("scope", "fetch the schema", "10.10.14.21")}, CLEAN)
    rt = FakeRuntime(script)
    assert run_to_end(d, rt, wait_for_operator=False) == "paused"
    steer(d, SI, STEERED)
    decide(d, SI, "approved", "fetch the schema")
    assert run_to_end(d, rt, wait_for_operator=False) == "done"
    assert len(seen) == 2 and _told(seen[1], STEERED) and _told(seen[1], "APPROVED")
    assert open_gates(d, "scope") == []


PLANNED = {"kind": "coverage.stage", "scope_item": SI, "how": "replace", "objective": "Work the admin panel",
           "stop_condition": "the panel is mapped"}


def _starts(d) -> list[dict]:
    return EventStore(d).log.events(0, ["handler.spawn"])


def test_g4_the_row_s_stage_started_again_is_in_course_and_its_gate_s_decision_is_told_before_another_begins(tmp_path):
    """G4: the restarted stage is marked, so its gate is its own. Caught: the operator's next stage closed the
    approval lapsed, told to nobody."""
    d = lab(tmp_path, mode="supervised")
    script, seen = handler_script(handback("no conclusion yet"), PARK, handback("marked"), CLEAN)
    rt = FakeRuntime(script)
    assert run_to_end(d, rt, wait_for_operator=False) == "paused"
    assert len(seen) == 2 and [e.get("begins") for e in _starts(d)] == [True, True]
    decide(d, SI, "approved")
    EventStore(d).apply(PLANNED, actor="operator")
    assert run_to_end(d, rt, wait_for_operator=False) == "done"
    assert seen[2]["resume"] == "sess-handler-2" and _told(seen[2], "APPROVED")
    assert seen[3]["objective"].startswith(PLANNED["objective"]) and not _told(seen[3], "APPROVED")
    assert [e.get("outcome") for e in EventStore(d).log.events(0, ["gate.close"]) if e.get("outcome") == "lapsed"] == []


def test_a_queued_stage_nobody_wrote_begins_its_stage_after_a_restart(tmp_path):
    """Caught: an entry read back as the stage in course gave a start that named no stage, so its gates had none."""
    d = lab(tmp_path)
    script, seen = handler_script(handback("no conclusion yet"), CLEAN)
    rt = FakeRuntime(script)
    run_coordinator(d, rt, pod=FakePod(dict(DELIV)), max_spawns=1)
    assert len(seen) == 1
    assert run_to_end(d, rt, wait_for_operator=False) == "done"
    second = _starts(d)[1]
    assert second["begins"] and second["stage"] == "unwritten"
    store = EventStore(d)
    assert store.state["handlers"][0]["marker"] == second["seq"] and not store.state.get("stages")


FLAG, RECORDS_STEP = "read the user flag", "write the proof file the finding names"


def test_g4_the_records_session_parked_on_its_own_gate_is_resumed_with_that_decision_alone(tmp_path):
    """G4: a session that ran the row aside is told its own gate's decision; the planned stage after it reads none."""
    d = lab(tmp_path, mode="supervised", type_=RECORDS_FIRST)
    script, seen = handler_script(
        handback("flag read", emit=[attempt_event(SI, FLAG, "achieved")], next_objective=NEXT),
        {"status": "parked", "gate": ("state-change", RECORDS_STEP)},
        handback("settled", emit=[attempt_event(SI, FLAG, "achieved", not_a_finding="a lab milestone, not a flaw")]),
        CLEAN)
    rt = FakeRuntime(script)
    assert run_to_end(d, rt, wait_for_operator=False) == "paused"
    assert len(seen) == 2 and seen[1]["set_aside"] == "owed"
    decide(d, SI, "approved", RECORDS_STEP)
    assert run_to_end(d, rt, wait_for_operator=False) == "done"
    records, resumed, planned = seen[1:4]
    assert resumed["resume"] == f"sess-{records['worker_id']}" and _told(resumed, RECORDS_STEP)
    assert planned["objective"].startswith(NEXT) and not _told(planned, RECORDS_STEP)
    assert open_gates(d, None) == []


def test_a_stage_a_down_runner_kept_from_running_is_due_again_from_the_ledger(tmp_path):
    """The row is due by the ledger alone, and the lost session is continued."""
    d = lab(tmp_path)
    script, seen = handler_script(handback("mapped", next_objective=NEXT), runner_down(), CLEAN)
    lines: list[str] = []
    c = coordinator(d, FakeRuntime(script), DELIV, log=lines.append)
    tuned("coordinator.capacity.RUNNER_COOLDOWN_S", 0.01)
    assert run_coordinator(c) == "done"
    assert [x["objective"].startswith(NEXT) for x in seen] == [False, True, False]
    assert (seen[2]["resume"], seen[2]["resume_kind"]) == (f"sess-{seen[1]['worker_id']}", "continue")
    assert not [ln for ln in lines if "without a plan" in ln or "left it no plan" in ln]


def test_a_rate_limited_stage_goes_on_as_the_stage_in_course_and_begins_none(tmp_path):
    d = lab(tmp_path)
    script, seen = handler_script(handback("mapped", next_objective=NEXT),
                                  {"status": "rate_limited", "error": "429 too many requests"}, CLEAN)
    assert run_to_end(d, FakeRuntime(script)) == "done"
    assert [x["objective"].startswith(NEXT) for x in seen] == [False, True, True]
    store = EventStore(d)
    try:
        spawns = store.log.newest(("handler.spawn",), limit=20, scope_item=SI)[::-1]
    finally:
        store.close()
    assert [bool(e.get("begins")) for e in spawns] == [True, True, False]


def test_an_unfinished_stage_goes_on_after_the_records_stage_that_ran_before_it(tmp_path):
    """The next start is the row's own stage in a new session, and a restarted coordinator holds none to resume."""
    d = lab(tmp_path, type_=RECORDS_FIRST)
    script, seen = handler_script(
        {"status": "error", "error": "the session broke", "emit": [attempt_event(SI, FLAG, "achieved")]},
        handback("settled", emit=[attempt_event(SI, FLAG, "achieved", not_a_finding="a lab milestone, not a flaw")]),
        CLEAN)
    assert run_to_end(d, FakeRuntime(script)) == "done"
    assert [x["set_aside"] for x in seen] == [None, "owed", None]
    assert seen[2]["objective"] == seen[0]["objective"] and seen[2]["resume"] is None
    store = EventStore(d)
    try:
        returned = store.log.newest(("handler.return",), limit=20, scope_item=SI)[::-1][1]["seq"]
        settled = store.log.events(returned, ("target.memory",))[0]["seq"]      # the settlement's one write
    finally:
        store.close()
    assert cut_coordinator(d, tmp_path / "cut", settled).memory.session(SI).id is None


def test_a_repository_whose_surfaces_run_its_work_is_never_due_by_what_its_own_handler_would_read(tmp_path):
    """It runs no handler once it has surfaces, so a decision or a steer for it must not keep the run open."""
    d = amend_engagement(code_audit(tmp_path), tracks=False)
    [repo] = scope_values(d)
    script, seen = handler_script(PARK, CLEAN)
    rt = FakeRuntime(script)
    assert run_to_end(d, rt, wait_for_operator=False) == "paused"
    store = EventStore(d)
    try:
        [surface] = surfaces(store, repo, "auth-session")
    finally:
        store.close()
    decide(d, repo, "approved")
    steer(d, repo, "the admin panel answers on 8080")
    lines: list[str] = []
    assert run_to_end(d, rt, wait_for_operator=False, log=lines.append) == "done"
    assert [x["scope_item"] for x in seen] == [repo, surface]
    assert not [ln for ln in lines if "runs no handler of its own" in ln] and not _due(d)


@pytest.mark.parametrize("host", ["k8s-default-ingress-3f2a9c1b7d-1284390217.eu-west-1.elb.amazonaws.com",
                                  "a1f3c9d27b5e84f0692ad13c7be850f4.lambda-url.us-east-1.on.aws"])
def test_a_host_whose_name_reads_as_a_secret_is_worked_like_any_other(tmp_path, host):
    """Caught: a secret gate that reads the name refuses the start and the hold without end, and an audit that reads
    it keeps every document naming the target in the pod."""
    d = lab(tmp_path, mode="supervised", type_="client", hosts=(host, SI))
    script, seen = handler_script(CLEAN)
    lines: list[str] = []
    analysis = f"**{host.upper()}** answers at https://{host}:443/login (evidence/{host}-headers.txt), not on {host}.\n"
    files = {**DELIV, "/workspace/analysis.md": analysis}
    assert run_to_end(d, FakeRuntime(script), files, log=lines.append) == "done"
    assert {x["scope_item"] for x in seen} == {host, SI}
    assert not [ln for ln in lines if "REFUSED" in ln]
    assert analysis in (d / "analysis.md").read_text() and host in (d / "report.md").read_text()
