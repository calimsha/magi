"""The steers a session reads: a fresh one those given after its objective was written, a resumed one those it has not
read, and the one that runs a retired session's stage again those it took mid-turn."""

from fixtures.coordinator import (
    CLEAN,
    DELIV,
    SI,
    FakeRuntime,
    coordinator,
    decide,
    handback,
    handler_script,
    lab,
    result_read,
    run_coordinator,
    run_to_end,
    steer,
)
from fixtures.planner_stage import (
    NEXT,
    RETIRED,
)

from magi.coordinator import memory as M
from magi.state import EventStore


def test_a_fresh_session_reads_only_the_steers_given_after_its_objective_was_written(tmp_path):
    """The session that planned the next stage had read the earlier ones; the new one carries the time it was
    given."""
    d = lab(tmp_path)
    steer(d, SI, "start with the web root")
    steer(d, SI, "skip the admin panel")
    script, calls = handler_script(handback("mapped", next_objective=NEXT, next_stop_condition="x"), CLEAN)
    rt = FakeRuntime(script)
    assert run_to_end(d, rt, max_spawns=1) == "stopped"
    steer(d, SI, "use the service account")
    assert run_to_end(d, rt) == "done"
    first, fresh = calls[0]["extra"], calls[1]["extra"]
    given = EventStore(d).state["steers"][2]["ts"][11:16]
    assert "start with the web root" in first and "skip the admin panel" in first
    assert f"{given} UTC): use the service account" in fresh
    assert "web root" not in fresh and "admin panel" not in fresh


def test_a_steer_a_retired_session_took_mid_turn_reaches_the_session_that_runs_its_stage_again(tmp_path):
    d = lab(tmp_path)

    def cut(call):
        steer(d, SI, "use the vpn route")
        assert "use the vpn route" in (result_read(call["steer_claim"]) or "")    # the running session's poll takes it
        return RETIRED
    script, calls = handler_script(cut, CLEAN)
    c = coordinator(d, FakeRuntime(script), DELIV)
    assert run_coordinator(c) == "done"
    assert calls[1]["objective"] == calls[0]["objective"] and "use the vpn route" in calls[1]["extra"]


def test_a_resumed_session_is_told_only_the_steers_it_has_not_read_and_a_steer_of_another_day_carries_its_date(
        tmp_path, monkeypatch):
    d = lab(tmp_path, mode="supervised")
    steer(d, SI, "start with the web root")
    script, calls = handler_script({"status": "parked", "gate": ("state-change", "write a marker")}, CLEAN)
    rt = FakeRuntime(script)
    assert run_to_end(d, rt, wait_for_operator=False) == "paused"
    steer(d, SI, "then the api")
    decide(d, SI, "approved")
    given = EventStore(d).state["steers"][1]["ts"]
    monkeypatch.setattr(M, "utc_stamp", lambda: "2099-01-01T00:00:00Z")      # the resume is read on a later day
    assert run_to_end(d, rt, wait_for_operator=False) == "done"
    told = calls[1]["extra"]
    assert calls[1]["resume"] == "sess-handler-1" and "web root" not in told
    assert f"steer {SI} ({given[:10]} {given[11:16]} UTC): then the api" in told
