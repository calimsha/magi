"""What Needs you holds of the pending gates and whom each waits for, on a `ctf` lab, whose gate policy decides a
worker's risky step and leaves a scope gate to the operator. The real ledger and web app, no coordinator."""

import pytest
from fixtures.engyaml import new_engagement, set_scope
from fixtures.ledger_seed import seed
from fixtures.web import signed_in

from magi.state import EventStore

SI = "10.0.0.5"
SCOPE = {"kind": "gate.open", "scope_item": SI, "gate_kind": "scope", "next_step": "fetch the schema",
         "host": "api.out.example"}                                         # the operator's, in ctf
RISKY = {"kind": "gate.open", "scope_item": SI, "gate_kind": "state-change", "next_step": "write marker"}  # the policy's


@pytest.fixture
def ctf(tmp_path) -> tuple:
    """(engagements root, the `ctf` lab `labs/box` scoping SI, its open ledger with SI seeded)."""
    root = tmp_path / "engagements"
    d = new_engagement(root / "labs" / "box", "box", "lab", mode="ctf")
    set_scope(d, SI)
    st = EventStore(d)
    seed(st, SI)
    return root, d, st


def test_needs_you_tells_the_gates_the_policy_decides_at_its_next_pass_from_the_operators(ctf):
    root, _d, st = ctf
    st.apply(SCOPE)
    st.apply(RISKY)
    with signed_in(root) as c:
        gates = c.get("/api/inbox").json()["gates"]
    assert [(g["kind"], g["waits"]) for g in gates] == [("scope", True), ("state-change", False)]
