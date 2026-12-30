"""The core of the ledger on the SQLite event store: validation and rebuild, component facts, resume and control
knobs."""

from fixtures.ledger_seed import (
    init_event,
    knobs,
    mk,
    refused,
    ret,
    row,
    seed,
    spawn,
)
from fixtures.raw_ledger import tamper

from magi.state import EventStore
from magi.state import rows as RW
from magi.state.fold.handlers import SESSIONS


def test_validation_is_on_and_rebuild_repairs(tmp_path):
    s = mk(tmp_path)
    seed(s, "x")
    refused(s, {"kind": "coverage.set", "scope_item": "x", "state": "covered"}, match="verdict not_reached")
    tamper(s.path, "UPDATE coverage SET state='bogus' WHERE scope_item='x'")
    assert not s.verify()                                # the tables no longer equal a replay of the log
    s.rebuild()
    assert row(s, "x")["state"] == "untouched" and s.verify()
    s.apply({"kind": "journal", "category": "operator", "text": "hi"})                # the repaired store takes writes again
    assert s.log.events()[-1]["kind"] == "journal" and s.verify()


def test_requires_init_first(tmp_path):
    s = EventStore(tmp_path, create=True)
    refused(s, {"kind": "journal", "category": "operator", "text": "x"}, match="not initialised")
    s.apply(init_event())
    refused(s, init_event(slug="t2"), match="re-init")


def test_a_component_takes_facts_in_the_host_fact_shape_and_an_event_without_kind_says_so(tmp_path):
    """A component takes a fact as `what=value|method` or as {what, value, method}, as a host does; an event with a
    missing or unknown `kind` is refused naming the event kinds."""
    s = mk(tmp_path)
    s.apply({"kind": "map.upsert_component", "component": "api gateway",
             "facts": [{"what": "error-format", "value": "spring", "method": "curl"}, "server=nginx"]})
    comp = next(c for c in RW.components(s.map) if c["path"] == "api gateway")
    assert sorted((f["what"], f["value"]) for f in comp["facts"]) == [("error-format", "spring"), ("server", "nginx")]
    for bad in ({"facts": ["a=b"]}, {"kind": "map.upsert", "host": "h"}):
        refused(s, bad, match="map.upsert_component")
    assert s.verify()


def test_resume_takes_the_target_without_counting_as_a_spawn(tmp_path):
    s = mk(tmp_path)
    seed(s, "h1")
    spawn(s, "h1", objective="stage one", stop="done", worker_id="worker:a", binding="glm")
    ret(s, "h1", session_id="sess-1")
    assert s.state["control"]["spawns_used"] == 1
    # a resume: continuation text as objective, counter untouched, stage objective kept
    spawn(s, "h1", objective="Gate decision: APPROVED. auth step.", stop="continue", worker_id="worker:a", binding="glm",
          session_id="sess-1", resume=True)
    assert s.state["control"]["spawns_used"] == 1
    h = s.state["handlers"][0]
    assert h["status"] == "active" and h["objective"] == "stage one" and h["session_id"] == "sess-1"
    refused(s, {"kind": "handler.spawn", "scope_item": "h1", "objective": "x", "stop_condition": "y", "resume": True}, match="ACTIVE")
    ret(s, "h1")
    assert s.verify() and s.projected(SESSIONS).totals()[:2] == (1, 1)


def test_control_knobs_drive_the_fold(tmp_path):
    s = mk(tmp_path)
    knobs(s, max_handlers_per_host=3, max_cost_usd=25)
    assert (s.state["control"]["max_handlers_per_host"], s.state["control"]["max_cost_usd"]) == (3, 25.0)
    s.apply({"kind": "finding.add", "id": "F", "title": "t", "severity": "low", "artifact": "findings/f.md"})
    s.apply({"kind": "finding.review", "id": "F", "verdict": "revise", "reviewer": "glm"})
    refused(s, {"kind": "finding.review", "id": "F", "verdict": "revise", "reviewer": "glm"}, match="revised 1x")
    s.apply({"kind": "finding.review", "id": "F", "verdict": "accept", "note": "shortfall noted"})     # the cap bars a revise, not the verdict
    assert s.state["findings"][0]["review"] == "accept" and s.state["findings"][0]["revise_rounds"] == 1
    s.apply({"kind": "finding.review", "id": "F", "verdict": "reject"})
    refused(s, {"kind": "setting.set", "key": "budgets.max_handlers_per_host", "value": 0})
    refused(s, {"kind": "setting.set", "key": "budgets.max_cost_usd", "value": -1})
    assert s.verify()
