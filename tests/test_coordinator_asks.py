"""The planner session's question, the one gate the planner records, and a decision and a reopen of one row taken by
a live run oldest first."""

import pytest
from fixtures.coordinator import (
    CLEAN,
    DELIV,
    SI,
    FakeRuntime,
    coordinator,
    decide,
    handler_script,
    lab,
    on_row,
    open_gates,
    run_to_end,
)
from fixtures.ledger_seed import seed
from fixtures.prerequisite import ANSWER

from magi.coordinator import directives as DR
from magi.coordinator import gate_kinds as GK
from magi.state import EventStore, Refused
from magi.state import gates as GT
from magi.state import requests as RQ
from magi.state.models import PLANNER_QUESTION

DECISION_QUESTION = "Confirm whether 10.0.0.5 is in scope — approve to include it, deny to leave it out"


@pytest.mark.parametrize("first", ["decision", "reopen"])
def test_a_live_runs_admit_step_takes_the_decision_and_the_reopen_of_its_row_oldest_first(tmp_path, first):
    """O3 with a run live: the first recorded decides and the other lapses, so the released stage reads the approval's
    note only when the approval came first."""
    d = lab(tmp_path, mode="supervised")
    script, calls = handler_script(CLEAN)
    c = coordinator(d, FakeRuntime(script), DELIV)
    try:
        c.store.apply({"kind": "coverage.set", "scope_item": SI, "state": "untouched"}, actor="operator")
        c.apply(GK.stall_gate(SI, ["map it"], 3))
        (step,) = [g["next_step"] for g in open_gates(d)]
        words = {"reopen": lambda: on_row(d, "reopen"),
                 "decision": lambda: decide(c.store, SI, "approved", step, note=ANSWER)}      # naming its gate
        words.pop(first)()
        for word in words.values():
            word()
        c.poll_commands()
    finally:
        c.close()
    with EventStore(d) as s:
        (note,) = [e.get("note") for e in s.log.events(kinds=["gate.decide"]) if e["next_step"] == step]
        asked = [s.projected(RQ.REQUESTS).get(e["seq"]) for e in s.log.events(kinds=["request"])]
    assert [(r.state, r.why) for r in asked if r is not None] == [("applied", None), ("lapsed", "superseded")]
    assert (note == ANSWER) is (first == "decision")
    assert run_to_end(d, FakeRuntime(script), wait_for_operator=False) == "done"
    assert (ANSWER in calls[0]["extra"] + calls[0]["first"]) is (first == "decision")


def _session_asked(st: EventStore, question: str) -> None:
    st.apply(DR.build_ask({"question": question}, st, {}), actor=DR.ACTOR)


def test_the_planner_records_no_gate_but_its_sessions_question_on_the_run(tmp_path):
    """From the planner the store takes a `gate.open` only as its session's question on the run."""
    d = lab(tmp_path)
    st = seed(d, SI)
    for ev in (GK.question_gate(SI, DECISION_QUESTION, session=True),
               GK.question_gate("coordinator", DECISION_QUESTION), GK.checkpoint_gate(8)):
        with pytest.raises(Refused, match="planner"):
            st.apply(ev, actor=DR.ACTOR)
    assert st.log.events(0, ["gate.open"]) == []
    _session_asked(st, DECISION_QUESTION)
    assert [(e["actor"], e["scope_item"]) for e in st.log.events(0, ["gate.open"])] == [("planner", "coordinator")]


def test_the_planners_session_question_outside_its_namespace_is_refused(tmp_path):
    """Its step must start with `PLANNER_QUESTION`."""
    d = lab(tmp_path)
    st = seed(d, SI)
    ev = GK.question_gate("coordinator", DECISION_QUESTION, session=True)
    with pytest.raises(Refused, match="planner question: "):
        st.apply({**ev, "next_step": DECISION_QUESTION}, actor=DR.ACTOR)
    assert st.log.events(0, ["gate.open"]) == []


@pytest.mark.parametrize("who", ["coordinator-question", "coordinator-session-question", "coordinator-checkpoint"])
def test_a_gate_in_the_planners_namespace_is_refused_unless_it_is_the_planners_question(tmp_path, who):
    d = lab(tmp_path)
    st = seed(d, SI)
    step = PLANNER_QUESTION + DECISION_QUESTION
    ev = {"coordinator-question": GK.question_gate("coordinator", step),
          "coordinator-session-question": GK.question_gate("coordinator", DECISION_QUESTION, session=True),
          "coordinator-checkpoint": {**GK.checkpoint_gate(8), "next_step": step}}[who]
    with pytest.raises(Refused, match="coordinator"):
        st.apply(ev)
    assert st.log.events(0, ["gate.open"]) == []


def test_the_planner_asking_its_sessions_question_again_on_its_step_is_admitted(tmp_path):
    """It stays the one pending session question."""
    d = lab(tmp_path)
    st = seed(d, SI)
    _session_asked(st, DECISION_QUESTION)
    _session_asked(st, DECISION_QUESTION)
    assert [e["actor"] for e in st.log.events(0, ["gate.open"])] == [DR.ACTOR, DR.ACTOR]
    (g,) = open_gates(d)
    assert (g["next_step"], g["status"], GT.session_question(g)) == (PLANNER_QUESTION + DECISION_QUESTION, "pending",
                                                                       True)
