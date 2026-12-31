"""Operator gates: the mode's policy, gates the run works past, the source of a derived credential, and the
checkpoint and cost-ceiling gates."""
import itertools

import pytest
from fixtures.coordinator import (
    SI,
    FakeRuntime,
    _clean_handler,
    calls_of,
    cost_lab,
    costly_handler,
    decide,
    handback,
    handler_script,
    lab,
    open_gates,
    run_to_end,
)
from fixtures.engyaml import engagement
from fixtures.profiles import shipped, variant

from magi.coordinator import gates as G
from magi.coordinator import policy as P
from magi.runtime.ending import Limiter
from magi.state import EventStore, Refused
from magi.state import gate_ask as GA
from magi.state import gate_table as TB
from magi.state.modes import MODES


def test_auto_ends_the_run_paused_at_a_budget_gate_instead_of_waiting(tmp_path):
    d = lab(tmp_path, hosts=["10.0.0.5", "10.0.0.6", "10.0.0.7"], mode="auto",
            budgets={"max_cost_usd": 10, "max_concurrent_handlers": 1})
    assert run_to_end(d, FakeRuntime(costly_handler)) == "paused"
    [g] = open_gates(d, "budget")
    assert g["status"] == "pending"


def test_auto_acknowledges_a_checkpoint_where_supervised_waits(tmp_path):
    hosts = [f"10.0.0.{i}" for i in range(1, 10)]
    d = lab(tmp_path, hosts=hosts, mode="auto", limits={"CHECKPOINT_EVERY": 8})
    assert run_to_end(d, FakeRuntime(_clean_handler)) == "done"
    st = EventStore(d).state
    assert st["control"]["last_checkpoint_at"] == 8 and not open_gates(d, "checkpoint")


@pytest.mark.parametrize("source", ["evidence/unknown.txt", "evidence/token.txt"])
def test_a_derived_credential_names_a_recorded_source_other_than_itself(tmp_path, source):
    s = EventStore(lab(tmp_path, mode="supervised"))
    with pytest.raises(Refused):
        s.apply({"kind": "cred.set", "cred": "evidence/token.txt", "type": "token", "found_on": "10.0.0.5",
                 "derived_from": source})


@pytest.mark.parametrize("hosts", [("10.0.0.5", "10.0.0.6", "10.0.0.7"), ("10.0.0.5", "10.0.0.6")])
def test_cost_ceiling_denied_stops_the_run_without_closeout(tmp_path, hosts):
    """Holds whether or not a row was still waiting."""
    d = cost_lab(tmp_path, hosts=hosts)
    rt = FakeRuntime(costly_handler)
    assert run_to_end(d, rt, wait_for_operator=False) == "paused"
    decide(d, "coordinator", "denied")
    assert len(calls_of(rt, "handler")) == 2
    rt.calls.clear()
    assert run_to_end(d, rt, wait_for_operator=False) == "stopped"
    st = EventStore(d).state
    assert st["control"]["max_cost_usd"] == 10.0
    assert sum(1 for r in st["coverage"] if r["state"] == "covered") == 2
    assert rt.calls == [] and not (d / "debrief.md").exists()


def test_a_gate_whose_subjects_fall_under_several_kinds_takes_the_most_restrictive_ruling():
    """G2: a worker's step gate naming a burst is ruled as its kind and as `noise`, and takes the stricter: a denial
    before a wait for the operator before an approval."""
    profiles = shipped()
    lab_ = profiles["lab"]
    variants = {**profiles, **{f"lab-{kind}-{p}": variant(lab_, gate_policy={**lab_.owner.gate_policy, kind: p})
                               for kind in ("noise", "state-change") for p in ("auto_log", "block", "deny")}}
    strictness, changed = ("auto_log", "block", "deny"), 0
    for (name, prof), mode, approve in itertools.product(variants.items(), MODES, ((), ("noise",), ("state-change",))):
        eng = engagement(prof.name, mode, roe={"auto_approve": list(approve)})
        for kind in sorted(GA.STEP_KINDS):
            gate = {"handler": "10.0.0.5", "kind": kind, "next_step": "step", "status": "pending"}
            alone = P.open_gate_policy(prof.owner, prof.work.contact, eng, gate)
            noise = P.open_gate_policy(prof.owner, prof.work.contact, eng, {**gate, "kind": "noise"})
            both = P.open_gate_policy(prof.owner, prof.work.contact, eng, {**gate, "facts": {"burst": ["/login"]}})
            assert both == max(alone, noise, key=strictness.index), (name, mode, approve, kind)
            changed += both != alone
    assert changed


@pytest.mark.parametrize("gate, worked_past", [
    *(({"kind": TB.TABLE[ask].policy, "ask": ask}, True) for ask in TB.ONCE), ({"kind": "pipeline", "ask": "pipeline-run"}, True),
    ({"kind": "operator", "ask": "stall"}, True),
    ({"kind": "operator", "ask": "question", "handler": "app.client.test#infra"}, True),
    ({"kind": "budget", "ask": "cost-ceiling"}, False),
    ({"kind": "operator", "ask": "question", "handler": "coordinator"}, False),
    ({"kind": "destructive"}, False), ({"kind": "scope"}, False)])
def test_a_run_that_does_not_wait_works_past_the_gates_of_one_row_or_one_step_and_stops_for_the_rest(gate, worked_past):
    """A gate about one worker's step or a row's hold is worked past; a run that waits for the operator waits on
    all."""
    assert (gate not in G.awaited_of([gate], False)) is worked_past
    assert G.awaited_of([gate], True) == [gate]


_SPENT = handback("paths left to try", coverage_verdict="exhausted_budget", next_objective="Try the next path.",
                  next_stop_condition="mapped")
_CUT_SPENT = {**_SPENT, "limiter": Limiter.TOOL_BUDGET}
_CUT_STALLED = {**handback("nothing yet", next_objective="Try the next path.", next_stop_condition="mapped"),
                "limiter": Limiter.STALL}


@pytest.mark.parametrize("stages", [
    pytest.param([_SPENT] * 3, id="spent by its own word"),
    pytest.param([_SPENT, _CUT_SPENT, _SPENT, _SPENT], id="one spent at the tool budget"),
    pytest.param([_CUT_STALLED] * 3, id="cut as stalled")])
def test_a_spent_budget_spares_a_stage_the_stall_count_only_where_a_limit_of_the_harness_cut_it(tmp_path, stages):
    """The third counted stage opens the `stall` gate, so the stages that ran say which were counted."""
    d = lab(tmp_path, mode="supervised")
    rt = FakeRuntime(handler_script(*stages, _SPENT)[0])
    assert run_to_end(d, rt, wait_for_operator=False) == "paused"
    assert len(calls_of(rt, "handler")) == len(stages)
    [g] = open_gates(d, None)
    [kept] = EventStore(d).state["target_memory"]
    assert (g["ask"], g["handler"], kept["stall_stages"]) == ("stall", SI, 3)
