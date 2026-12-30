"""A run at its spend ceiling closes out with its documents reviewed: the one start the ceiling does not hold
(`coordinator/admission.py`)."""

from fixtures.coordinator import (
    FakeRuntime,
    calls_of,
    costly_handler,
    lab,
    open_gates,
    run_to_end,
)


def test_a_run_at_its_spend_ceiling_closes_out_with_its_documents_reviewed(tmp_path):
    """Close-out's reporter and document reviews start while the cost-ceiling gate still waits for the operator."""
    d = lab(tmp_path, budgets={"max_cost_usd": 5})
    rt = FakeRuntime(costly_handler)
    assert run_to_end(d, rt) == "done"
    assert calls_of(rt, "reporter") and [x for x in calls_of(rt, "reviewer") if "Deliverable" in x["objective"]]
    assert [g["status"] for g in open_gates(d, "budget")] == ["pending"]
