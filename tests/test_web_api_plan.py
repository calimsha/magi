"""What the web pages read of the planner's work: the ranked facets and standing orders, while a run is live the rows
that await its reading and who produced each running start, and on the Notes page what it decided and its picture."""
import pytest
from fixtures.heartbeat import live_heartbeat, worker_status
from fixtures.ledger_seed import attempt, deadend
from fixtures.plan_ledger import CENSUS, ROW, WORKER, every_facet
from fixtures.web import ENG, HOSTILE_MARKUP, command, seeded_client

from magi.coordinator import directives as DR
from magi.state import EventStore
from magi.state import kinds as K
from magi.web.console import run_version
from magi.web.tabs import planner as PN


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


def test_every_kind_the_planner_decides_by_is_on_the_notes_page_under_a_word_for_what_it_did():
    """A request holds an event that stands by itself once the run took it, and the picture has a place of its own."""
    theirs = {k.name for k in K.TABLE if K.PLANNER in k.writers} - {"request", "picture.set"}
    assert set(PN.DECIDED) == theirs and len(PN.DECIDED) == len(theirs)
    shape = {"how": "keep", "gate_kind": "question"}
    assert {DR.did({"kind": k, **shape}) for k in theirs} <= {*DR.DID}


def test_what_the_planner_decided_is_listed_newest_first_with_its_own_reason_and_counted_since_the_last_look(plan):
    """The operator's own order and steer are no decision of the planner's. What it wrote is given as it wrote it: the
    page draws it as text."""
    c, d, ids = plan

    def read(**q):
        return c.get(f"{ENG}/frags/decisions", params=q).json()
    before = read()["rows"][0]["seq"]
    long = "Read what the API answers to a plain customer. " * 8
    with EventStore(d) as s:
        s.apply({"kind": "steer", "scope_item": ROW, "text": long}, actor="planner")
        s.apply({"kind": "order.add", "text": "nothing at night"}, actor="operator")
        s.apply({"kind": "order.add", "text": HOSTILE_MARKUP, "rows": []}, actor="planner")
        s.apply({"kind": "picture.set", "text": "the export first", "started_at": 1}, actor="planner")
    new = read(kind="new", since=before)
    assert [(r["did"], r["row"], r["target"]) for r in new["rows"]] == [("order", "", ""), ("steer", ROW, ROW)]
    assert (new["new"], new["more"], new["rows"][0]["why"]) == (2, False, HOSTILE_MARKUP)
    assert new["rows"][1]["why"].endswith("…") and {"name": "text", "value": long} in new["rows"][1]["says"]
    assert read(since=before)["new"] == 2 and read(kind="told")["rows"][0]["did"] == "steer"
    first = read()["rows"]
    assert [r["seq"] for r in read(before=first[0]["seq"])["rows"]] == [r["seq"] for r in first[1:]]
    assert c.get(f"{ENG}/frags/picture").json()["picture"]["text"] == "the export first"
    with EventStore(d) as s:
        s.apply({"kind": "facet.rule", "scope_item": ROW, "accept": [ids["waiting"]]}, actor="planner")
    [ruled] = read(kind="new", since=new["rows"][0]["seq"])["rows"]
    assert (ruled["why"], ruled["says"]) == ("", [{"name": "accept", "value": [f"the host's OS ({ids['waiting']})"]}])     # no reason of its own


def test_a_decision_on_a_goal_names_it_by_its_text(plan):
    c, d, _ids = plan
    order, export = "another customer's order is read", "the export of the shop is read"
    with EventStore(d) as s:
        before = s.state["last_seq"]
        s.apply({"kind": "goal.set", "goal_kind": "result", "text": order}, actor="operator")
        s.apply({"kind": "goal.set", "goal_kind": "result", "text": export, "record": "F-001"}, actor="planner")
        attempt(s, ROW, "read the order of another customer", "achieved", goal="G-1", not_a_finding="a milestone", actor=WORKER)
        s.apply({"kind": "goal.withdraw", "id": "G-2", "reason": "the shop has no export"}, actor="planner")
        s.apply({"kind": "goal.met", "id": "G-1", "results": [{"row": ROW, "facet": "read the order of another customer"}]},
                actor="planner")
    rows = c.get(f"{ENG}/frags/decisions", params={"kind": "new", "since": before}).json()["rows"]
    assert [(r["did"], r["target"], r["why"]) for r in rows] == [
        ("goal_met", order, ""), ("goal", export, "the shop has no export"), ("goal", "", export)]
    assert [[x["value"] for x in r["says"] if x["name"] == "goal"] for r in rows] == [[order], [export], []]
    assert {"name": "record", "value": "F-001"} in rows[-1]["says"]


@pytest.mark.security
def test_c1_the_credential_that_met_a_dead_end_is_withheld_from_its_decision_where_it_reads_as_a_secret(plan):
    c, d, _ids = plan
    key = "AKIA" + "IOSFODNN7EXAMPLE"
    with EventStore(d) as s:
        for n, ref in enumerate(("evidence/export.token", f"ref:{key}")):
            s.apply(deadend(ROW, objective=f"read export {n}", failure_signature="401", unless=["a token of the export"],
                            facet=f"export {n}", severity="high"))
            s.apply({"kind": "cred.set", "cred": ref, "type": "token", "found_on": ROW})
            s.apply({"kind": "deadend.meet", "deadend": s.state["dead_ends"][-1]["id"], "condition": 1, "cred": ref}, actor="planner")
    read = c.get(f"{ENG}/frags/decisions", params={"kind": "dead-ends"})
    assert [[x["value"] for x in r["says"] if x["name"] == "cred"] for r in read.json()["rows"][:2]] == [
        ["(reference withheld)"], ["evidence/export.token"]] and key not in read.text
