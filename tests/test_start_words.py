"""A start has no kind of its own: why a stage in course went on is read from the first `session.read` of its
session (`views.plan.start_data`, `account`). A revise stage is a stage aside."""
from fixtures.coordinator import (
    CLEAN,
    SI,
    FakeRuntime,
    decide,
    handback,
    handler_script,
    lab,
    result_read,
    reviewer_script,
    run_coordinator,
    run_to_end,
    steer,
    verdicts,
)

from magi.state import EventStore
from magi.state import account as AC
from magi.state import invariants as INV
from magi.state.views import plan as PL

PARK = {"status": "parked", "gate": ("state-change", "write a marker file on the target")}


def _words(d) -> tuple[list[tuple[str | None, str | None]], dict[str, int]]:
    """The row's starts as the target page reads them, (producer, cause) oldest first, and the account's counts of
    those that went on with their stage, by cause."""
    store = EventStore(d)
    try:
        starts = [PL.start_data(e, store.log) for e in store.log.newest(("handler.spawn",), limit=20, scope_item=SI)]
        course = AC.account(INV.recorded(store))["sessions"]["handler"]["course"]
        return [(s["producer"], s["cause"]) for s in reversed(starts)], course
    finally:
        store.close()


def test_a_start_after_a_decision_says_a_decision(tmp_path):
    d = lab(tmp_path, mode="supervised")
    script, _ = handler_script(PARK, CLEAN)
    rt = FakeRuntime(script)
    assert run_to_end(d, rt, wait_for_operator=False) == "paused"
    decide(d, SI, "approved")
    assert run_to_end(d, rt, wait_for_operator=False) == "done"
    starts, course = _words(d)
    assert starts[1:] == [("course", "decision")] and course == {"decision": 1}


def test_a_start_after_an_operator_steer_says_a_steer(tmp_path):
    d = lab(tmp_path)
    script, seen = handler_script({"status": "error", "error": "the session broke"}, CLEAN)
    rt = FakeRuntime(script)
    assert run_coordinator(d, rt, once=True) == "continue" and len(seen) == 1
    steer(d, SI, "the admin panel answers on 8080: try it")
    assert run_to_end(d, rt) == "done"
    starts, course = _words(d)
    assert len(seen) == 2 and starts[1] == ("course", "steer") and course == {"steer": 1}


def test_a_start_after_an_error_says_unfinished(tmp_path):
    """Its first read held nothing."""
    d = lab(tmp_path)
    script, _ = handler_script({"status": "error", "error": "the session broke"}, CLEAN)
    assert run_to_end(d, FakeRuntime(script)) == "done"
    starts, course = _words(d)
    assert starts[1:] == [("course", "unfinished")] and course == {"unfinished": 1}


def test_a_revise_start_is_a_stage_aside_by_its_notes_and_the_stage_in_course_stands(tmp_path):
    """Its spawn marks no stage and resumes the stored session with the reviewer's gap."""
    d = lab(tmp_path)
    draft = "/workspace/findings/10.0.0.5-weak-config.md"
    handler, calls = handler_script(handback("mapped", drafts_pending=[draft], coverage_verdict="clean"),
                                    handback("revised", drafts_pending=[draft], coverage_verdict="n/a"))
    script, _ = reviewer_script(verdicts((draft, "revise", "the repro names no request")),
                                verdicts((draft, "accept", "repro ok")), base=handler)
    files = {draft: "# weak config\nevidence: evidence/x.txt\n", "/workspace/analysis.md": "# analysis\n",
             "/workspace/writeup.md": "# writeup\n"}
    assert run_to_end(d, FakeRuntime(script), files) == "done"
    store = EventStore(d)
    try:
        first, revise = [e for e in store.log.newest(("handler.spawn",), limit=20, scope_item=SI)][::-1][:2]
    finally:
        store.close()
    assert (revise["producer"], revise["stage"], revise["why"], bool(revise.get("begins"))) == (
        "revise", "aside", "begins", False)
    assert first.get("begins") and "the repro names no request" in calls[1]["objective"]


def test_a_revise_stage_is_given_its_notes_as_records_and_answers_those_whatever_their_text(tmp_path):
    """The note is answered though the hand-back names no draft, and a session that goes on with the stage is given
    the same one."""
    d = lab(tmp_path)
    draft = "/workspace/findings/10.0.0.5-weak-config.md"
    handler, calls = handler_script(handback("mapped", drafts_pending=[draft], coverage_verdict="clean"),
                                    {"status": "error", "error": "the session broke"},
                                    handback("the draft stands", coverage_verdict="n/a"))
    script, _ = reviewer_script(verdicts((draft, "revise", "the repro names\nno request")), base=handler)
    files = {draft: "# weak config\nevidence: evidence/x.txt\n", "/workspace/analysis.md": "# analysis\n",
             "/workspace/writeup.md": "# writeup\n"}
    run_to_end(d, FakeRuntime(script), files)
    with EventStore(d) as store:
        spawns = store.log.newest(("handler.spawn",), limit=20, scope_item=SI)[::-1]
        kept = [m.get("revise_notes") for m in store.state.get("target_memory") or ()]
    note = {"file": "10.0.0.5-weak-config.md", "gap": "the repro names\nno request"}
    assert [e.get("revises") for e in spawns] == [[], [note], [note]] and not any(kept)
    assert "\n- Revise 10.0.0.5-weak-config.md: the repro names" in calls[1]["objective"]


def test_a_steer_read_after_the_first_prompt_leaves_an_unfinished_start_unfinished(tmp_path):
    """The first read counted is the first prompt's, recorded though it held nothing, not a later tool result's."""
    d = lab(tmp_path)
    said = "the admin panel answers on 8080: try it"

    def steered_then_done(call: dict) -> dict:
        steer(d, SI, said)
        assert said in (result_read(call["steer_claim"]) or "")
        return CLEAN
    script, _ = handler_script({"status": "error", "error": "the session broke"}, steered_then_done)
    assert run_to_end(d, FakeRuntime(script)) == "done"
    starts, course = _words(d)
    assert starts[1:] == [("course", "unfinished")] and course == {"unfinished": 1}
