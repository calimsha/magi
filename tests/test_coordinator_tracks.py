"""How a run works a host: handlers on its one row from the first session on, whatever its services are."""

import pytest
from fixtures.coordinator import CLEAN, SI, FakeRuntime, handler_script, lab, run_to_end
from fixtures.ledger_seed import private


@pytest.mark.parametrize("type_", ["client", "bugbounty", "lab"])
def test_a_web_host_is_one_row_whose_first_session_is_its_handlers(tmp_path, type_):
    d = lab(tmp_path, type_=type_, mode="supervised")
    with private(d) as s:
        s.apply({"kind": "map.upsert_host", "host": SI, "ports": ["80/tcp:http", "443/tcp:https", "22/tcp:ssh"]})
    rt = FakeRuntime(handler_script(CLEAN)[0])
    run_to_end(d, rt, wait_for_operator=False)
    assert [(x["role"], x["scope_item"]) for x in rt.calls if x["role"] in ("scout", "handler")][:1] == [("handler", SI)]
    assert "scout" not in {x["role"] for x in rt.calls}
    with private(d) as s:
        assert [r["scope_item"] for r in s.state["coverage"]] == [SI]
        assert not list(s.log.events(kinds=("coverage.tracks",))) and s.verify()
