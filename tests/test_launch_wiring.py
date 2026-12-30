"""The retire line as the real coordinator applies it to a parked session's wake; the fakes are
`fixtures.coordinator`'s."""

import pytest
from fixtures.coordinator import (
    CLEAN,
    SI,
    FakeRuntime,
    decide,
    handler_script,
    lab,
    own_cfg,
    run_to_end,
)
from fixtures.ledger_seed import hops_of

from magi.runtime.base import Usage
from magi.state import EventStore


@pytest.mark.parametrize(("fixed", "fresh"), [(0, True), (30_000, False)])
def test_a_session_past_its_retire_line_starts_fresh_on_a_gate_wake(tmp_path, fixed, fresh):
    """The line is held against the gauge less the fixed prompt the session measured, so a session below it by that much
    is resumed, and one past it starts fresh on the same binding."""
    d = lab(tmp_path, mode="supervised")
    script, calls = handler_script(
        {"status": "parked", "gate": ("state-change", "write a marker"),
         "usage": Usage(input_tokens=10, output_tokens=1, context_used=120_000, context_size=1_000_000)}, CLEAN)
    rt = FakeRuntime(script)
    cfg = own_cfg(rt)
    cfg["roles"]["handler"]["context_retire_tokens"] = 100_000
    assert run_to_end(d, rt, wait_for_operator=False) == "paused"
    with EventStore(d) as s:
        s.runs.set_fixed_prompt(calls[0]["worker_id"], fixed)
    decide(d, SI, "approved")
    assert run_to_end(d, rt, wait_for_operator=False) == "done"
    assert len(calls) == 2 and (calls[1]["resume"] is None) is fresh
    assert calls[0]["binding"] == calls[1]["binding"] == "glm"
    assert [h["reason"] for h in hops_of(d, "retired")] == (
        ["context 120000 (gauge 120000, fixed 0) >= retire budget 100000"] if fresh else [])
