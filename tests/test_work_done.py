"""When a row's work is done: its last hand-back, the starts since and what is due say it, and no memory of the
coordinator does, so a coordinator restarted at any start or close decides the rest of the run as the live one did.
Driven through the coordinator as a run uses it (`fixtures.coordinator`)."""
import pytest
from fixtures.coordinator import (
    CLEAN,
    SI,
    FakeRuntime,
    cut_coordinator,
    decide,
    handback,
    handler_script,
    lab,
    run_coordinator,
    run_to_end,
    steer,
)

from magi.state import EventStore
from magi.state import gates as GT

NO_PLAN = handback("no conclusion yet")
NEXT = "Test the mail configuration"
REMOVE = "Remove the reverse shell"
SHELL = {"kind": "cleanup.add", "what": "reverse shell, pid 3416", "where": SI, "cleanup_kind": "c2-session",
         "owner": "us"}


def _decided(d, after: int = 0) -> list[dict]:
    """What the coordinator decided of the row after event `after`: its starts and its close."""
    store = EventStore(d)
    try:
        return store.log.events(after, ("handler.spawn", "coverage.close"))
    finally:
        store.close()


def _words(decided: list[dict]) -> list[tuple]:
    """Each start of `decided` by its producer and objective, each close by its verdict."""
    return [(e.get("producer") or e["verdict"], e.get("objective")) for e in decided]


def _waived(d):
    def answer(call: dict) -> dict:
        """The hand-back names the removal of the shell as the row's next stage; the operator waives the shell first."""
        EventStore(d).apply({"kind": "cleanup.waive", "ids": ["cl-1"], "note": "the box is reset"}, actor="operator")
        return handback("shell caught", next_objective=REMOVE, next_stop_condition="gone", next_cleanup=["cl-1"])
    return answer


@pytest.mark.parametrize(("name", "answers", "ends"), [
    # caught: the count of endings with no plan was the process's, so a restart ran the row's stage once more
    ("no plan", lambda d: [NO_PLAN], ["first", "again", "exhausted_transient"]),
    # caught: the verdict of the hand-back before the last closed the row, `clean` over a stage that stated none
    ("older verdict", lambda d: [handback("mapped", coverage_verdict="clean", next_objective=NEXT), NO_PLAN],
     ["first", "handback", "again", "exhausted_transient"]),
    # caught (mutant: the hand-back's `next_cleanup` unread): the run did not end once the stage dropped
    ("nothing left to remove", lambda d: [handback("mapped", emit=[SHELL], next_objective=NEXT), _waived(d), CLEAN],
     ["first", "handback", "exhausted_transient"]),
])
def test_a_coordinator_restarted_before_any_start_or_close_decides_the_rest_as_the_live_one(tmp_path, name, answers,
                                                                                            ends):
    """Restarted on the ledger as it stood before each later start or close, it makes the same starts and the same
    close."""
    d = lab(tmp_path)
    script, _ = handler_script(*answers(d))
    assert run_to_end(d, FakeRuntime(script)) == "done"
    live = _decided(d)
    assert [w for w, _ in _words(live)] == ends, name
    for n, e in enumerate(live[1:], 1):
        cut, at = tmp_path / f"cut{n}", e["seq"] - 1
        left = answers(cut)
        script, _ = handler_script(*(left[n:] or left[-1:]))
        c = cut_coordinator(d, cut, at, FakeRuntime(script))
        assert run_coordinator(c) == "done"
        assert _words(_decided(cut, at)) == _words(live[n:]), (name, e["kind"], at)


def test_an_approval_answered_after_the_last_hand_back_is_read_before_the_row_closes(tmp_path):
    """The session that asked has handed back a clean verdict: the row's stage runs again to read the answer, then
    closes."""
    d = lab(tmp_path, mode="supervised")
    gate = GT.pipeline_gate(SI, "ext-default-login", SI, ["10.0.0.5:8080"])

    def asked(call: dict) -> dict:
        EventStore(d).apply(gate, actor="operator")
        return CLEAN
    script, seen = handler_script(asked, CLEAN)
    rt = FakeRuntime(script)
    assert run_to_end(d, rt, wait_for_operator=False) == "paused"
    decide(d, SI, "approved", gate["next_step"])
    assert run_to_end(d, rt, wait_for_operator=False) == "done"
    assert len(seen) == 2 and "The operator approved ext-default-login" in seen[1]["objective"] + seen[1]["extra"]


def test_a_steer_on_a_row_whose_cleanup_stage_removed_everything_starts_a_stage_that_reads_it(tmp_path):
    """With nothing left to remove, the stage that replaces the cleanup runs once, with the steer, and is no cleanup."""
    d = lab(tmp_path, mode="supervised")

    def removed(call: dict) -> dict:
        return {**CLEAN, "emit": [{"kind": "cleanup.set", "id": "cl-1", "status": "resolved", "note": "killed"}],
                "gate": ("scope", "fetch the schema", "10.10.14.21")}
    script, seen = handler_script(
        handback("shell caught", emit=[SHELL], next_objective=REMOVE, next_stop_condition="gone", next_cleanup=["cl-1"]),
        removed, CLEAN)
    rt = FakeRuntime(script)
    assert run_to_end(d, rt, wait_for_operator=False) == "paused" and len(seen) == 2
    steer(d, SI, "the admin panel answers on 8080")
    decide(d, SI, "denied", "fetch the schema")
    assert run_to_end(d, rt, wait_for_operator=False, max_spawns=3) == "done"
    assert len(seen) == 3 and "answers on 8080" in seen[2]["objective"] + seen[2]["extra"]
    assert not seen[2]["objective"].startswith(REMOVE)
