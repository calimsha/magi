"""Two runs a coordinator test starts from: one that spent money and one parked at a gate."""
from fixtures.coordinator import CFG, CLEAN, FakeRuntime, handler_script, run_to_end

from magi.coordinator import policy as P
from magi.state import EventStore


def _spend(d, usd: float) -> None:
    """A handler call that cost `usd`, recorded in the usage of `d`, which the cost ceiling reads."""
    binding = P.primary(CFG, "handler")
    assert binding is not None
    with EventStore(d) as s:
        s.runs.record_usage(worker_id="handler-0", role="handler", binding=binding, input_tokens=10, output_tokens=1,
                            cost_usd=usd)


def _parked(d) -> tuple[FakeRuntime, list[dict]]:
    """A run over `d` whose first handler session parks on a state-change gate and whose next hands back clean, ended
    `paused` at that gate; returns the runtime and the list that gathers the handler calls."""
    script, seen = handler_script({"status": "parked", "gate": ("state-change", "write a marker file on the target")},
                                  CLEAN)
    rt = FakeRuntime(script)
    assert run_to_end(d, rt, wait_for_operator=False) == "paused"
    return rt, seen
