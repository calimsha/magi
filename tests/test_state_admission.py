"""The use of a bulk delete's gate (ADR-0034) is refused for a denial of a statement that gate names, and for no
other."""

import pytest
from fixtures.ledger_seed import gate_decide, gate_open, mk, seed

from magi.state import gates as GT
from magi.state.refusal import StatementDenied


def test_a_use_is_refused_for_a_denial_of_a_statement_its_own_gate_names_alone(tmp_path):
    s = seed(mk(tmp_path), "10.0.0.5")

    def asked(step: str, statement: str) -> str:
        gate_open(s, "10.0.0.5", GT.BULK_DELETE_STEP + step, "destructive", ask=GT.BULK_DELETE,
                  facts={"statements": [statement]})
        return GT.BULK_DELETE_STEP + step
    mine, other, again = asked("a", "rm -rf /a"), asked("b", "rm -rf /b"), asked("b again", "rm -rf /b")
    for step, status in ((mine, "approved"), (other, "approved"), (again, "denied")):
        gate_decide(s, "10.0.0.5", status, step, actor="operator")
    with pytest.raises(StatementDenied, match="rm -rf /b"):
        s.apply({"kind": GT.USE, "scope_item": "10.0.0.5", "next_step": other})
    s.apply({"kind": GT.USE, "scope_item": "10.0.0.5", "next_step": mine})
