"""Coordinator startup and restart: provided credentials, brief intake, the engagement lock, rehydrating a
row's memory and sessions from the ledger."""

import pytest
from fixtures.coordinator import (
    CFG,
    DELIV,
    SI,
    FakePlanner,
    FakeRuntime,
    _clean_handler,
    _closing,
    calls_of,
    coordinator,
    decide,
    lab,
    run_to_end,
)
from fixtures.engyaml import scaffolded, with_provided
from fixtures.ledger_seed import planned, seed
from fixtures.pod import FakePod

from magi.coordinator.launch import spawn_event
from magi.engagement import loader
from magi.runtime.ending import Limiter
from magi.state import EventStore
from magi.state import lifecycle as LC


def test_provided_credential_that_cannot_be_installed_stops_the_run(tmp_path):
    d = with_provided(lab(tmp_path), {"username": "jdoe", "secret_file": "creds/jdoe", "targets": ["10.0.0.5"]})
    rt = FakeRuntime(_closing)
    with pytest.raises(ValueError, match="evidence/provided/jdoe.password"):
        run_to_end(d, rt, pod=FakePod(down=True))
    assert EventStore(d).state["cred_approvals"] == [] and rt.calls == []


def test_a_target_the_operator_adds_to_a_finished_engagement_is_worked_by_the_next_run(tmp_path):
    from magi.engagement.models import ScopeEntry
    d = lab(tmp_path)
    assert run_to_end(d, FakeRuntime(_clean_handler), DELIV) == "done"
    with loader.edit_engagement(d, EventStore(d), cfg=CFG, source="operator") as ed:
        for value in ("10.0.0.7", "127.0.0.9"):          # a target, and a special address that is no row
            loader.add_scope_entry(ed.doc, ScopeEntry(kind="host", value=value), "in", work=ed.work)
    rt = FakeRuntime(_clean_handler)
    assert run_to_end(d, rt, DELIV) == "done"
    rows = {r["scope_item"]: r for r in EventStore(d).state["coverage"]}
    assert list(rows) == ["10.0.0.5", "10.0.0.7"] and LC.state(rows["10.0.0.7"]) != LC.UNTOUCHED
    assert "10.0.0.7" in calls_of(rt, "handler", "scope_item")


@pytest.mark.parametrize(("type_", "kind", "value"), [
    ("lab", "ad_domain", "corp.lab"), ("client", "asn", "AS64496"), ("lab", "host", "127.0.0.9")])
def test_a_run_whose_scope_holds_no_target_says_so_pauses_and_works_the_one_the_operator_adds(tmp_path, type_, kind, value):
    """The run pauses at its standstill instead of closing out; once that ask is answered with stop, the next run
    works the target added since."""
    from magi.engagement.models import ScopeEntry
    d = scaffolded(tmp_path, type_, "auto" if type_ == "client" else "ctf",
                   scope={"in": [{"kind": kind, "value": value}]})
    rt, lines = FakeRuntime(_clean_handler), []
    assert run_to_end(d, rt, DELIV, log=lines.append, wait_for_operator=False) == "paused"
    assert rt.calls == []
    with EventStore(d) as s:
        assert s.state["coverage"] == []
        (said,) = [e["text"] for e in s.log.events(0) if e["kind"] == "journal" and "holds no target" in e["text"]]
        assert f"{kind} {value}" in said and "magi scope add in" in said and lines.count(f"  {said}") == 1
        with loader.edit_engagement(d, s, cfg=CFG, source="operator") as ed:
            loader.add_scope_entry(ed.doc, ScopeEntry(kind="host", value="10.0.0.7"), "in", work=ed.work)
    decide(d, "coordinator", "denied")                       # `stop`, the answer the entry asks for
    rt = FakeRuntime(_clean_handler)
    assert run_to_end(d, rt, DELIV, wait_for_operator=False) == "done"
    assert set(calls_of(rt, "handler", "scope_item")) == {"10.0.0.7"}


@pytest.mark.security
def test_a_second_coordinator_built_before_the_first_runs_never_writes_the_ledger(tmp_path):
    """The lock is held from construction: the second fails before its rehydration releases the live handler row."""
    from magi.coordinator.lock import CoordinatorLocked
    d = lab(tmp_path)
    c1 = coordinator(d, FakeRuntime(_closing), DELIV)
    EventStore(d).apply_many([{"kind": "coverage.seed", "items": ["10.0.0.5"]},
                              spawn_event("10.0.0.5", "map the surface", "mapped", worker_id="worker:handler-1", binding="glm",
                                          session_id=None)])
    n = len(EventStore(d).log.events(0))
    with pytest.raises(CoordinatorLocked):
        coordinator(d, FakeRuntime(_closing), DELIV)
    assert len(EventStore(d).log.events(0)) == n
    assert [h["status"] for h in EventStore(d).state["handlers"]] == ["active"]
    c1.close()
    coordinator(d, FakeRuntime(_closing), DELIV)             # free once the first is closed


def test_a_restart_closes_stale_working_session_rows_interrupted_naming_the_restart(tmp_path):
    d = lab(tmp_path)
    st = EventStore(d)
    st.runs.upsert_session(worker_id="handler-1", role="handler", binding="glm", session_id="s1", status="working", scope_item=SI)
    st.runs.upsert_session(worker_id="scout-2", role="scout", binding="glm", session_id="s2", status="done", scope_item=SI)
    coordinator(d, FakeRuntime(_closing), DELIV)
    rows = {r["worker_id"]: r for r in EventStore(d).runs.sessions()}
    assert (rows["handler-1"]["status"], rows["handler-1"]["limiter"]) == ("interrupted", Limiter.RESTART)
    assert rows["handler-1"]["ended_ts"]
    assert (rows["scout-2"]["status"], rows["scout-2"]["limiter"]) == ("done", None)


def test_the_planners_stage_of_an_unworked_row_survives_a_restart_before_the_first_spawn_which_runs_it_stamped(
        tmp_path):
    d = lab(tmp_path)
    store = seed(d, SI)
    at, _ = planned(store, SI, objective="Probe the RDP console", stop_condition="a session", skill="internal-methodology",
                    refs=["remote-access"], needs_gui=True)
    rt = FakeRuntime(_clean_handler)
    assert run_to_end(d, rt, max_spawns=0) == "stopped"
    assert calls_of(rt, "handler") == []
    assert run_to_end(d, rt, max_spawns=1) == "done"
    first = calls_of(rt, "handler")[0]
    assert (first["objective"], first["skill"], first["skill_refs"]) == (
        "Probe the RDP console", "internal-methodology", ["remote-access"])
    assert 'spawn_helper(role="screen"' in first["extra"]                  # needs_gui survived too
    assert [e.get("staged") for e in EventStore(d).log.events(kinds=("handler.spawn",))] == [at]


def test_what_brief_intake_leaves_out_of_scope_or_order_parks_the_run_before_any_worker(tmp_path):
    """An item of the brief that intake does not keep is the operator's to settle: denied, the run stops; approved, it
    goes on without it."""
    from magi.state import gates as GT
    brief = "Audit the source in /workspace/app first, then test 10.0.0.5.\n"
    intake = {"order": [{"value": "10.0.0.5", "after": ["/workspace/app"]}]}

    def parked(name):
        d = lab(tmp_path / name, hosts=("10.0.0.5",), mode="supervised")
        (d / "brief.md").write_text(brief)
        rt = FakeRuntime(_closing)
        assert run_to_end(d, rt, planner=FakePlanner(intake=intake), wait_for_operator=False) == "paused"
        assert rt.calls == []
        (g,) = GT.pending(EventStore(d).state)
        assert g["handler"] == "coordinator" and "order 10.0.0.5 after /workspace/app" in g["next_step"]
        return d

    d = parked("denied")
    decide(d, "coordinator", "denied")
    rt = FakeRuntime(_closing)
    assert run_to_end(d, rt, planner=FakePlanner(intake=intake), wait_for_operator=False) == "stopped"
    assert rt.calls == []

    d = parked("approved")
    decide(d, "coordinator", "approved")
    rt = FakeRuntime(_closing)
    run_to_end(d, rt, planner=FakePlanner(intake=intake), wait_for_operator=False)
    assert rt.calls and not GT.pending(EventStore(d).state)
