"""A mapped 3389 gives the first handler stage no screen and no other binding."""

from fixtures.coordinator import (
    FakeRuntime,
    _clean_handler,
    calls_of,
    lab,
    run_to_end,
)
from fixtures.ledger_seed import private

from magi.state import EventStore
from magi.state import rows as RW
from magi.state.views import viewed


def test_detection_does_not_set_needs_gui_a_mapped_3389_runs_the_first_stage_on_the_normal_binding(tmp_path):
    d = lab(tmp_path, hosts=("10.0.0.5",))
    with private(d) as s:
        s.apply({"kind": "map.upsert_host", "host": "10.0.0.5", "ports": ["22/tcp:ssh", "3389/tcp:ms-wbt-server"]})
    rt = FakeRuntime(_clean_handler)
    assert run_to_end(d, rt) == "done"
    handler_bindings = calls_of(rt, "handler", "binding")
    assert handler_bindings == ["glm"]                             # the handler chain, NOT the vision binding
    st = EventStore(d)
    h = next(x for x in RW.hosts(st.map) if x["host"] == "10.0.0.5")
    assert any(p["port"] == 3389 for p in h["ports"])              # the surface IS mapped
    assert "RDP on tcp/3389" in viewed(st, "spawn-brief", "10.0.0.5")   # and visible in the brief
