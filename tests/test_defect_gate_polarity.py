"""The operator's denial of the run's checkpoint stops the run's new work and the checkpoint is not asked again."""
from fixtures.coordinator import (
    DELIV,
    FakeRuntime,
    _clean_handler,
    calls_of,
    coordinator,
    decide,
    lab,
    open_gates,
    run_coordinator,
)

from magi.coordinator import gate_kinds as GK


def test_denying_the_runs_checkpoint_stops_its_new_work_and_does_not_ask_again(tmp_path):
    """The run's checkpoint is due after one fresh session; the operator denies it, its `stop` option. The run starts
    no further handler, ends stopped, and leaves no checkpoint pending."""
    d = lab(tmp_path, hosts=["10.0.0.1", "10.0.0.2", "10.0.0.3"], mode="supervised",
            budgets={"max_concurrent_handlers": 1}, limits={"CHECKPOINT_EVERY": 1})
    rt = FakeRuntime(_clean_handler)
    assert run_coordinator(coordinator(d, rt, DELIV, wait_for_operator=False)) == "paused"
    (g,) = open_gates(d, "checkpoint")
    assert GK.CHECKPOINT.of(g) and g["handler"] == "coordinator" and g["status"] == "pending"
    started = len(calls_of(rt, "handler"))
    decide(d, "coordinator", "denied")
    status = run_coordinator(coordinator(d, rt, DELIV, wait_for_operator=False))
    assert len(calls_of(rt, "handler")) == started
    assert (status, [x["next_step"] for x in open_gates(d, "checkpoint")]) == ("stopped", [])
