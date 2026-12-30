"""What the web pages read of the planner's work: the ranked facets and standing orders, and while a run is live the
rows that await its reading and who produced each running start."""
import pytest
from fixtures.heartbeat import live_heartbeat, worker_status
from fixtures.plan_ledger import CENSUS, ROW, every_facet
from fixtures.web import ENG, command, seeded_client

from magi.state import EventStore
from magi.web.console import run_version


@pytest.fixture
def plan(tmp_path):
    """(client, engagement dir, the facets' ids): the seeded lab with `every_facet` recorded in it."""
    c, _root, d = seeded_client(tmp_path, browser=True)
    with EventStore(d) as s:
        ids = every_facet(s)
    return c, d, ids


def test_a_live_run_adds_the_rows_that_await_the_planner_and_who_produced_each_running_start(plan):
    c, d, _ids = plan
    assert c.get(f"{ENG}/plan").json()["awaiting"] == [] and c.get(f"{ENG}/plan").json()["starts"] == {}   # no live run
    live_heartbeat(d, "running", running=(ROW,), worker_status={f"handler:{ROW}": worker_status()}, awaiting=[CENSUS],
                   starts={ROW: {"producer": "planner", "why": "retired", "read": "replaced"}})
    out = c.get(f"{ENG}/plan").json()
    assert out["awaiting"] == [CENSUS] and out["starts"] == {ROW: {"producer": "planner", "why": "retired", "read": "replaced"}}
    assert set(out["directs"]) == {"lead", "rule", "rank", "order", "steer", "stage"}


def test_the_plan_names_the_facets_it_ranks_and_offers_each_order_in_force_its_withdrawal(plan):
    c, _d, ids = plan
    out = c.get(f"{ENG}/plan").json()
    assert out["rank"]["ids"][0] == ids["planner"] and out["rank"]["names"][ids["planner"]] == "The backup share is readable"
    active = [o["id"] for o in out["orders"] if o["status"] == "active"]
    assert set(out["a"]) == {"order", "order-withdraw", "picture-reset"} and active
    assert out["a"]["order-withdraw"]["choices"]["order"] == active and out["a"]["order"]["on"] == {}
    assert command(c, "order-withdraw", order=active[0]).status_code == 200
    assert c.get(f"{ENG}/plan").json()["a"]["order-withdraw"]["choices"]["order"] == active[1:]


def test_a_row_that_starts_or_stops_awaiting_the_planner_moves_the_run_on_the_stream(plan):
    """The target's pane and the plan are read again when the stream names the run."""
    c, d, _ids = plan
    live_heartbeat(d, "running")
    before = run_version(c.get(f"{ENG}/coordinator").json()["co"])
    live_heartbeat(d, "running", awaiting=[CENSUS])
    assert run_version(c.get(f"{ENG}/coordinator").json()["co"]) != before
