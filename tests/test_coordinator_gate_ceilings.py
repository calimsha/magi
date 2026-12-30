"""The attempt-ceiling gate and its spend ceiling, what a denial leaves and an approval's note reaches, and a row
whose facets are spent (all closed, none achieved), which asks nothing."""
import asyncio

from fixtures.coordinator import (
    CLEAN,
    SI,
    FakeRuntime,
    coordinator,
    decide,
    handback,
    handler_script,
    lab,
    open_gates,
    run_to_end,
)
from fixtures.coordinator_gates import _spend
from fixtures.engyaml import amend_engagement
from fixtures.ledger_seed import attempt_event, planned, rows_of, seed

from magi.coordinator import gates as G
from magi.engagement.settings import change_settings
from magi.state import EventStore


def _ceiling_lab(tmp_path, mode, *then, type_="lab", spend_ceiling=1000.0):
    """An engagement whose first hand-back's attempt reaches the per-target attempt ceiling (a cap of 1), `then` the
    later sessions' answers. Returns (directory, runtime, handler calls)."""
    d = lab(tmp_path, mode=mode, type_=type_, budgets={"max_cost_usd": spend_ceiling},
            limits={"per_target_attempt_cap": 1})
    script, calls = handler_script(handback("ssh refused the key", next_objective="try the web login",
                                            next_stop_condition="a session", emit=[attempt_event(SI, "ssh")]), *then)
    return d, FakeRuntime(script), calls


def _at_ceiling(tmp_path, *then, mode="supervised", type_="lab", spend_ceiling=1000.0):
    """`_ceiling_lab` run to its ceiling gate; returns (directory, runtime, handler calls, open budget gates)."""
    d, rt, calls = _ceiling_lab(tmp_path, mode, *then, type_=type_, spend_ceiling=spend_ceiling)
    assert run_to_end(d, rt, wait_for_operator=False) == "paused"
    return d, rt, calls, open_gates(d, "budget")


def test_g2_the_attempt_ceiling_is_judged_by_the_spend_ceiling_the_ledger_holds(tmp_path):
    """G2: the operator takes off a spent ceiling after a pass read its configuration: with no finite ceiling to bound
    the grants, the attempt-ceiling gate waits for him."""
    d, rt, _calls, [gate] = _at_ceiling(tmp_path, spend_ceiling=10.0)       # supervised: the gate waits
    amend_engagement(d, mode="ctf")
    _spend(d, 10.0)
    c = coordinator(d, rt)
    try:
        c.refresh_cfg()
        assert G.waits(c, gate)
        change_settings(d, c.store, {"budgets.max_cost_usd": 0}, cfg=c.rt.cfg)
        asyncio.run(G.process_gates(c))
        assert [(g["ask"], g["status"]) for g in open_gates(c.store, "budget")] == [("attempt-ceiling", "pending")]
    finally:
        c.close()


def test_denying_the_attempt_ceiling_gate_leaves_the_target_deferred(tmp_path):
    d, rt, calls, [gate] = _at_ceiling(tmp_path)
    decide(d, SI, "denied", gate["next_step"])
    assert run_to_end(d, rt) == "done"
    st = EventStore(d).state
    assert len(calls) == 1 and st["gates"]["open"] == []
    assert st["coverage"][0]["state"] == "deferred" and not st["coverage"][0].get("held")
    assert "revisits" not in st["coverage"][0]


def test_the_note_on_an_attempt_ceiling_approval_reaches_the_stage_it_runs(tmp_path):
    """Told to the fresh stage, not only kept on the coverage row, which no worker reads."""
    d, rt, calls, [gate] = _at_ceiling(tmp_path, CLEAN)
    decide(d, SI, "approved", gate["next_step"], note="the notes payload should work")
    assert run_to_end(d, rt, wait_for_operator=False) == "done"
    assert calls[1]["objective"].startswith("try the web login")
    assert "the notes payload should work" in calls[1]["extra"]


# The hand-back that leaves the row spent: its one subject closed, none achieved, and no stage named.
DEAD = handback("upload route dead", emit=[attempt_event(SI, "web-foothold", "structural")])


def test_a_spent_row_with_no_stage_written_closes_and_the_unattended_run_ends(tmp_path):
    d = lab(tmp_path)
    script, calls = handler_script(DEAD, CLEAN)
    assert run_to_end(d, FakeRuntime(script), wait_for_operator=False) == "done"
    s = EventStore(d)
    assert len(calls) == 1 and not s.log.events(kinds=("gate.open",))
    row = rows_of(d)[SI]
    assert (row["state"], row["verdict"]) == ("covered", "exhausted_transient") and s.verify()


def test_a_spent_row_reads_the_denial_of_the_access_it_is_blocked_on_before_it_closes(tmp_path):
    """A spent row blocked on an access the lab's policy denies gets one more session, which reads the denial."""
    d = lab(tmp_path)
    blocked = handback("upload route dead", emit=[attempt_event(SI, "web-foothold", "structural")],
                       blocked_on="a VPN account")
    script, calls = handler_script(blocked, CLEAN)
    assert run_to_end(d, FakeRuntime(script), wait_for_operator=False) == "done"
    assert len(calls) == 2 and "Not provided" in calls[1]["extra"]
    assert rows_of(d)[SI]["state"] == "covered" and EventStore(d).verify()


def test_a_stage_the_planner_wrote_for_a_spent_row_runs(tmp_path):
    d = lab(tmp_path)
    with EventStore(d) as s:
        seed(s, SI)
        planned(s, SI, objective="Work the admin panel", stop_condition="the panel is mapped")
        s.apply(attempt_event(SI, "web-foothold", "structural"))
    script, calls = handler_script(CLEAN)
    assert run_to_end(d, FakeRuntime(script), wait_for_operator=False) == "done"
    assert len(calls) == 1 and calls[0]["objective"].startswith("Work the admin panel")
    assert not EventStore(d).log.events(kinds=("gate.open",))


def test_a_revisit_runs_a_stage_on_a_spent_row_before_it_closes_again(tmp_path):
    """A revisit for a new credential opens no facet, yet a stage runs with it."""
    d = lab(tmp_path)
    script, calls = handler_script(DEAD, handback("still nothing"), CLEAN)
    rt = FakeRuntime(script)
    assert run_to_end(d, rt, wait_for_operator=False) == "done" and len(calls) == 1
    with EventStore(d) as s:
        s.apply({"kind": "coverage.revisit", "scope_item": SI, "key": "loot/late.pw", "reason": "valid_on"})
    assert run_to_end(d, rt, wait_for_operator=False) == "done" and len(calls) == 2
    assert rows_of(d)[SI]["state"] == "covered"
