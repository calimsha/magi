"""The gates of the asks whose approval covers one run of a command (`gate_table.ONCE`, ADR-0034, ADR-0074): what the ledger
takes of an opening and of a use."""

import pytest
from fixtures.ledger_seed import gate_decide, gate_open, mk, seed

from magi.state import Refused
from magi.state import gate_table as TB
from magi.state import gates as GT
from magi.state.refusal import ApprovalLeft, ApprovalSpent, StatementDenied


@pytest.mark.parametrize("ask", TB.ONCE)
def test_a_use_is_refused_for_a_denial_of_a_statement_its_own_gate_names_alone(tmp_path, ask):
    s = seed(mk(tmp_path), "10.0.0.5")

    def asked(step: str, statement: str) -> str:
        gate_open(s, "10.0.0.5", TB.ONCE[ask] + step, TB.TABLE[ask].policy, ask=ask, facts={"statements": [statement]})
        return TB.ONCE[ask] + step
    mine, other, again = asked("a", "rm -rf /a"), asked("b", "rm -rf /b"), asked("b again", "rm -rf /b")
    for step, status in ((mine, "approved"), (other, "approved"), (again, "denied")):
        gate_decide(s, "10.0.0.5", status, step, actor="operator")
    with pytest.raises(StatementDenied, match="rm -rf /b"):
        s.apply({"kind": GT.USE, "scope_item": "10.0.0.5", "next_step": other})
    with pytest.raises(ApprovalLeft):
        asked("a", "rm -rf /a")
    s.apply({"kind": GT.USE, "scope_item": "10.0.0.5", "next_step": mine})
    with pytest.raises(ApprovalSpent):
        s.apply({"kind": GT.USE, "scope_item": "10.0.0.5", "next_step": mine})
    assert asked("a", "rm -rf /a") == mine and [g["status"] for g in GT.of(s.state, step=mine)] == ["pending"]


@pytest.mark.parametrize("ask", TB.ONCE)
def test_what_a_gate_of_one_ask_denied_opens_none_of_another_and_no_other_gate_takes_its_step(tmp_path, ask):
    s = seed(mk(tmp_path), "10.0.0.5")
    gate_open(s, "10.0.0.5", f"{TB.ONCE[ask]}reboot", TB.TABLE[ask].policy, ask=ask, facts={"statements": ["reboot"]})
    gate_decide(s, "10.0.0.5", "denied", f"{TB.ONCE[ask]}reboot", actor="operator")
    for other, start in TB.ONCE.items():
        with pytest.raises(StatementDenied, match="reboot"):
            gate_open(s, "10.0.0.5", f"{start}reboot, then id", TB.TABLE[other].policy, ask=other, facts={"statements": ["id", "reboot"]})
        for given in ({}, {"ask": next(a for a in TB.ONCE if a != other), "facts": {"statements": ["id"]}}):
            with pytest.raises(Refused, match="step"):
                gate_open(s, "10.0.0.5", f"{start}id", TB.TABLE[given.get("ask", other)].policy, **given)
        with pytest.raises(Refused, match="statements"):
            gate_open(s, "10.0.0.5", f"{start}id", TB.TABLE[other].policy, ask=other)
