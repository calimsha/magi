"""The stage aside a row runs is held by the row's handler spawn, not by the coordinator's memory: it is in course
until its own hand-back, and a coordinator restarted at any record reads what the live one does."""
from typing import get_args

import pytest
from fixtures.coordinator import (
    CLEAN,
    RECORDS_FIRST,
    SI,
    FakeRuntime,
    cut_coordinator,
    decide,
    handback,
    handler_script,
    lab,
    run_coordinator,
    run_to_end,
)
from fixtures.ledger_seed import attempt_event

from magi.coordinator.launch import spawn_event
from magi.runtime.base import Usage
from magi.state import EventStore
from magi.state.fold.handlers import aside_kind
from magi.state.models import SetAside

FLAG, OWN_STEP = "read the user flag", "write a marker file on the target"
SETTLED = handback("settled", emit=[attempt_event(SI, FLAG, "achieved", not_a_finding="a lab milestone, not a flaw")])


def _log(d, *kinds: str) -> list[dict]:
    store = EventStore(d)
    try:
        return store.log.events(0, kinds)
    finally:
        store.close()


@pytest.mark.parametrize("kind", get_args(SetAside))
def test_a_spawn_says_the_kind_of_the_stage_aside_it_runs(kind):
    """A spawn that named no kind would let the row's own stage go on in the aside's place after a park."""
    spawn = spawn_event(SI, "o", "s", worker_id="worker:w", binding="b", session_id=None, set_aside=kind, producer=kind)
    assert aside_kind(spawn) == kind and aside_kind({**spawn, "stage": "unwritten"}) is None


def test_a_coordinator_cut_between_the_records_stage_s_return_and_its_settlement_goes_on_with_the_own_stage(tmp_path):
    """The coordinator dies after the records stage handed back and before it settles that ending; the next one goes
    on with the row's own stage in a session of its own, not by resuming the records session."""
    d = lab(tmp_path, type_=RECORDS_FIRST)
    script, seen = handler_script(
        {"status": "error", "error": "the session broke", "emit": [attempt_event(SI, FLAG, "achieved")]}, SETTLED, CLEAN)
    assert run_to_end(d, FakeRuntime(script)) == "done"
    assert [x["set_aside"] for x in seen] == [None, "owed", None]
    returned = _log(d, "handler.return")[1]["seq"]
    script, after = handler_script(CLEAN)
    c = cut_coordinator(d, tmp_path / "cut", returned, FakeRuntime(script))
    assert c.memory.session(SI).id is None
    assert run_coordinator(c) == "done"
    assert [(x["set_aside"], x["resume"], x["objective"]) for x in after] == [(None, None, seen[0]["objective"])]


def test_a_parked_stage_goes_on_in_a_session_of_its_own_after_the_records_stage_and_its_hand_back_ends_it(tmp_path):
    """Resumed in the records session, the parked stage's hand-back would end no stage and the row would resume it
    after every hand-back."""
    d = lab(tmp_path, mode="supervised", type_=RECORDS_FIRST)
    script, seen = handler_script(
        {"status": "parked", "gate": ("state-change", OWN_STEP), "emit": [attempt_event(SI, FLAG, "achieved")]}, SETTLED,
        handback("no conclusion yet"), CLEAN)
    rt = FakeRuntime(script)
    assert run_to_end(d, rt, wait_for_operator=False) == "paused"
    decide(d, SI, "approved", OWN_STEP)
    assert run_to_end(d, rt, wait_for_operator=False) == "done"
    assert [x["set_aside"] for x in seen] == [None, "owed", None, None]
    own = seen[2]
    assert (own["resume"], own["objective"]) == (None, seen[0]["objective"]) and "APPROVED" in own["extra"]
    spawns, returns = _log(d, "handler.spawn"), _log(d, "handler.return")
    assert returns[2]["ends"] == spawns[0]["seq"] and spawns[3]["begins"]


def test_a_stage_aside_whose_parked_session_is_full_goes_on_in_a_fresh_one_with_its_own_text(tmp_path):
    """The handler row holds the row's own stage, so the aside's text must come from the spawn that recorded it."""
    d = lab(tmp_path, mode="supervised", type_=RECORDS_FIRST)
    script, seen = handler_script(
        handback("flag read", emit=[attempt_event(SI, FLAG, "achieved")], next_objective="Test the mail configuration"),
        {"status": "parked", "gate": ("scope", OWN_STEP, "10.10.14.21"),
         "usage": Usage(input_tokens=10, output_tokens=1, context_used=190_000, context_size=200_000)}, SETTLED, CLEAN)
    rt = FakeRuntime(script)
    assert run_to_end(d, rt, wait_for_operator=False) == "paused"
    decide(d, SI, "approved", OWN_STEP)
    assert run_to_end(d, rt, wait_for_operator=False) == "done"
    assert [x["set_aside"] for x in seen] == [None, "owed", "owed", None]
    assert seen[2]["resume"] is None and seen[2]["objective"] == seen[1]["objective"]
