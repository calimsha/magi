"""The ledger's gates (their standing, their notes and the reads of them) and the port state a map host keeps."""
import random
from datetime import UTC, datetime

import pytest
from fixtures.ledger_seed import (
    gate_decide,
    gate_open,
    mk,
    notes,
    on_a_line,
    refused,
    reopened,
    seed,
)

from magi.state import gates as GT
from magi.state import receipts as RC
from magi.state import rows as RW
from magi.state.frozen import freeze
from magi.state.refusal import GateDecided
from magi.state.views import planner as PV


def test_a_decided_gate_is_told_in_its_standing_to_the_operator_and_the_planner_and_names_its_decider_in_the_notes(
        tmp_path):
    """The gate policy's approval and the operator's answer each say in the notes whose they were."""
    s = mk(tmp_path, mode="auto")
    seed(s, "h1")
    steps: dict[str, GT.Standing] = {"zebra-wait": "pending", "zebra-yes": "stands", "zebra-no": "denied",
                                     "zebra-policy": "stands"}
    for step in steps:
        gate_open(s, "h1", step)
    gate_decide(s, "h1", "approved", "zebra-yes", actor="operator")
    gate_decide(s, "h1", "denied", "zebra-no", actor="operator")
    gate_decide(s, "h1", "approved", "zebra-policy", actor="coordinator")
    gate_open(s, "h1", "which tenant is ours?", "operator", ask="question")
    gate_decide(s, "h1", "approved", "which tenant is ours?", actor="operator", note="the second")
    with s.pinned():
        history = s.projected(GT.HISTORY)
        listed = RC.standing_lines(s.state, history)
        read = PV.reading(s.state, {}, history, {"h1": []}, saved={}, planner=True, now=datetime.now(UTC))
    for step, standing in steps.items():
        assert on_a_line(read, step, GT.worded(standing, "planner"))
        [line] = [ln for ln in listed if step in ln]
        assert (GT.worded(standing, "operator", who=GT.OPERATOR) in line) and ("pending" in line) is (standing == "pending")
    assert on_a_line(notes(s), "zebra-policy", GT.worded("stands", "note", who=f"{GT.POLICY} (auto)"))
    assert on_a_line(notes(s), "which tenant is ours?", GT.worded("stands", "note", who=GT.OPERATOR), "the second")


def test_a_gate_note_rides_its_own_gate(tmp_path):
    s = mk(tmp_path, mode="supervised")
    seed(s, "h1")
    for step in ("write marker", "restart service"):
        gate_open(s, "h1", step)
    gate_decide(s, "h1", "approved", "write marker", actor="operator", note="only under /tmp")
    gate_decide(s, "h1", "denied", "restart service", actor="operator")
    gates = {g["next_step"]: g for g in s.state["gates"]["open"]}
    assert gates["write marker"]["note"] == "only under /tmp" and "note" not in gates["restart service"]
    assert "only under /tmp" not in notes(s)                             # an operator's decision note is the gate's
    s = reopened(s, tmp_path)
    with pytest.raises(GateDecided):                                                     # asked again: refused
        gate_open(s, "h1", "write marker")
    assert next(g for g in s.state["gates"]["open"] if g["next_step"] == "write marker")["note"] == "only under /tmp"
    gate_decide(s, "h1", "approved", "restart service", actor="operator", note="after 18:00")
    gate_decide(s, "h1", "denied", "restart service", actor="operator")
    assert "note" not in next(g for g in s.state["gates"]["open"] if g["next_step"] == "restart service")
    assert s.verify()


def test_operator_gate_kind_is_recorded_and_a_repeat_question_never_resets_its_decision(tmp_path):
    s = mk(tmp_path)
    seed(s, "h1")
    q = {"kind": "gate.open", "scope_item": "h1", "gate_kind": "operator", "next_step": "is 10.0.0.9 in scope?"}
    s.apply(q)
    s.apply(q)
    assert [(g["kind"], g["status"]) for g in s.state["gates"]["open"]] == [("operator", "pending")]
    gate_decide(s, "h1", "denied", q["next_step"], actor="operator", note="no")
    with pytest.raises(GateDecided):                                    # re-asked before the coordinator closed it
        s.apply(q)
    g = s.state["gates"]["open"][0]
    assert (g["status"], g["note"]) == ("denied", "no") and s.verify()


def _named_by(rows, handler, kind, status, step):
    """The reference reading of `gates.of`: every open gate tested against the handler, the step, the kind and the
    status the read names."""
    want = (status,) if isinstance(status, str) else status
    return [g for g in rows if (handler is None or g["handler"] == handler) and (not step or g["next_step"] == step)
            and (kind is None or g.get("kind") == kind) and (want is None or g["status"] in want)]


def test_a_lent_gates_section_answers_every_read_as_a_walk_of_its_gates_would():
    """The index kept with a lent gates section finds what a walk of every open gate finds, oldest first, for each
    section read in turn: an index is never served for a section it was not built from."""
    rng = random.Random(16)
    handlers, steps = ["coordinator", "h1", "h2", "h3"], ["a", "b", "c"]
    kinds, statuses = ["operator", "budget", "cred-use"], ["pending", "approved", "denied"]
    sections = []
    for _ in range(6):
        ids = rng.sample([(h, s) for h in handlers for s in steps], rng.randint(0, 9))
        sections.append([{"handler": h, "next_step": s, "kind": rng.choice(kinds), "status": rng.choice(statuses)}
                         for h, s in ids])
    lent = [{"gates": {"open": freeze(rows)}} for rows in sections]
    for _ in range(600):
        i = rng.randrange(len(sections))
        q = (rng.choice([None, *handlers, "h9"]), rng.choice([None, *kinds]),
             rng.choice([None, *statuses, GT.DECIDED, ("pending", "denied")]), rng.choice([None, "", *steps, "z"]))
        handler, kind, status, step = q
        assert GT.of(lent[i], handler, kind=kind, status=status, step=step) == _named_by(sections[i], *q), q


def test_port_state_is_carried_from_the_structured_port(tmp_path):
    s = mk(tmp_path)
    seed(s, "h1")

    def state():
        return {p["port"]: p["state"] for p in RW.hosts(s.map)[0]["ports"]}
    s.apply({"kind": "map.upsert_host", "host": "h1", "ports": [{"port": 445, "state": "filtered"}, "80/tcp:http"]})
    assert state() == {445: "filtered", 80: "open"}
    s.apply({"kind": "map.upsert_host", "host": "h1", "ports": ["445/tcp:microsoft-ds", {"port": 80, "service": "http",
                                                                                          "notes": "a:b"}]})
    assert state() == {445: "filtered", 80: "open"}          # no state given: unchanged
    assert RW.hosts(s.map)[0]["ports"][1]["notes"] == "a:b"
    s.apply({"kind": "map.upsert_host", "host": "h1", "ports": [{"port": 445, "state": "closed"}, {"port": 80, "state": "open"}]})
    assert state() == {445: "closed", 80: "open"}
    refused(s, {"kind": "map.upsert_host", "host": "h1", "ports": [{"port": 22, "state": "half-open"}]}, match="state")
    assert s.verify()
    s.rebuild()
    assert state() == {445: "closed", 80: "open"}
