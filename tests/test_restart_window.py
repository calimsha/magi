"""A row's memory is its record in the ledger: a transition of it is written in one decision
with the records it belongs to, and between two transitions the coordinator reads the record and holds nothing beside
it. So a coordinator that dies after any of its writes is followed by one that decides what it would have. Driven
through the coordinator as a run uses it (`fixtures.coordinator`)."""
from contextlib import contextmanager
from unittest.mock import patch

import pytest
from fixtures.coordinator import (
    CLEAN,
    SI,
    FakeRuntime,
    coordinator,
    cut_coordinator,
    decide,
    handback,
    handler_script,
    idle_runtime,
    lab,
    open_gates,
    run_coordinator,
    run_to_end,
)
from fixtures.ledger_seed import row_of, seed
from fixtures.tuned import tuned

from magi.coordinator import gate_kinds as GK
from magi.coordinator.stages import STALL_STAGES
from magi.state import EventStore
from magi.state import gates as GT
from magi.state import lifecycle as LC


@contextmanager
def _writes():
    """The ledger's position after each write of the block's coordinator, in order: where a process can die."""
    heads: list[int] = []
    whole = EventStore._write

    def write(self, *a, **kw):
        done = whole(self, *a, **kw)
        heads.append(self.state["last_seq"])
        return done
    with patch.object(EventStore, "_write", write):
        yield heads


def _log(d, *kinds: str) -> list[dict]:
    store = EventStore(d)
    try:
        return store.log.events(0, kinds)
    finally:
        store.close()


@pytest.mark.parametrize("limits, stalls", [
    ({"SPAWN_CAP": 1}, STALL_STAGES),
    ({}, 1),
], ids=["spawn budget", "stall"])
def test_a_granted_budget_stands_in_a_coordinator_cut_right_after_the_grant(tmp_path, limits, stalls):
    """The count a grant restarts must be written with the operator's decision, or a restarted coordinator holds the
    row again and asks him again."""
    d = lab(tmp_path, mode="supervised", limits=limits)

    def runtime(*answers):
        script, seen = handler_script(*answers)
        return FakeRuntime(script), seen
    tuned("coordinator.stages.STALL_STAGES", stalls)
    rt, seen = runtime(handback("no conclusion yet", next_objective="Work the console"), CLEAN)
    assert run_to_end(d, rt, wait_for_operator=False) == "paused" and len(seen) == 1
    (gate,) = open_gates(d, None)
    decide(d, SI, "approved", gate["next_step"])
    with _writes() as heads:
        assert run_to_end(d, rt, wait_for_operator=False) == "done" and len(seen) == 2
    granted = _log(d, "gate.decide")[-1]["seq"]
    rt, after = runtime(CLEAN)
    c = cut_coordinator(d, tmp_path / "cut", next(h for h in heads if h >= granted), rt, wait_for_operator=False)
    assert run_coordinator(c) == "done"
    assert [x["objective"] for x in after] == [seen[1]["objective"]] and not open_gates(tmp_path / "cut", None)


SECRET = "secretsdump → Administrator:500:aad3b435b51404eeaad3b435b51404ee:8846f7eaee8fb117ad06bdd830b7586c:::"


def test_a_hold_stands_when_the_gate_refuses_the_memory_written_with_it_and_the_live_one_reads_what_a_restart_does(
        tmp_path):
    """A gated type refuses a memory whose text holds a hash. The hold and the memory's counts are still recorded,
    and the live coordinator drops the text a restarted one would not have."""
    d = lab(tmp_path, type_="client", mode="supervised")
    seed(d, SI)
    c = coordinator(d, idle_runtime())
    try:
        with c.memory.changing(SI) as mem:
            mem.kept.errors, mem.kept.stopped_work = 1, SECRET
        assert (mem.kept.errors, mem.kept.stopped_work) == (1, None)
        with c.memory.changing(SI):
            mem.kept.errors, mem.kept.stopped_work = 2, SECRET
            assert GK.hold(c, GK.fault_gate(SI, "harness", "its sessions were cut"))
        held = LC.row_held(c.store.state, row_of(d))
        assert held is not None and (held["ask"], held["facts"]) == (GT.FAULT, {"cause": "harness"})
        assert "its sessions were cut" in held["next_step"]        # the hold in its own words: the memory's were refused
        assert (mem.kept.errors, mem.kept.stopped_work) == (2, None)
        at = c.store.state["last_seq"]
    finally:
        c.close()
    again = cut_coordinator(d, tmp_path / "cut", at)
    try:
        assert again.memory.m(SI).kept == mem.kept
    finally:
        again.close()


def test_a_transition_that_breaks_off_leaves_the_row_s_memory_as_the_ledger_holds_it(tmp_path):
    """What a transition changed before it raised must not stay in memory for the row's next one to record."""
    d = lab(tmp_path)
    seed(d, SI)
    c = coordinator(d, idle_runtime())
    try:
        with pytest.raises(RuntimeError), c.memory.changing(SI) as mem:
            mem.kept.errors += 1
            raise RuntimeError("the pod is gone")
        assert mem.kept.errors == 0
        with c.memory.changing(SI):
            mem.kept.no_progress += 1
        assert (mem.kept.errors, mem.kept.no_progress) == (0, 1)
    finally:
        c.close()


def test_a_view_of_the_row_s_memory_stands_as_it_was_read_and_changes_nowhere_else(tmp_path):
    """A change made outside a transition raises, since a restart would lose it without a word."""
    d = lab(tmp_path)
    seed(d, SI)
    c = coordinator(d, idle_runtime())
    try:
        mem = c.memory.m(SI)
        view = mem.kept
        with c.memory.changing(SI):
            mem.kept.drafts.append("loot/drafts/a.md")
        assert (view.drafts, mem.kept.drafts) == ([], ["loot/drafts/a.md"])
        with pytest.raises(ValueError, match="frozen"):
            mem.kept.errors = 1
    finally:
        c.close()
