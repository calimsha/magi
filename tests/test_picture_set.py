"""The planner's picture as its own fact: a `picture.set` the
planner records when a turn's session calls its `picture` tool, never a field of the turn's control record. Real
one-shot turns on a scripted backend (`fixtures.assistant.ScriptedRt`), the real ledger and the real hub app."""
from fixtures import planner_session as PS
from fixtures.assistant import ScriptedRt, called
from fixtures.planner_session import _turn, _turns
from fixtures.runtime import fake_hub  # noqa: F401  (autouse: an in-memory hub serves the tools)

from magi.state import standing as SD

seeded = PS.seeded  # the shared fixture of fixtures.planner_session, named here for pytest

FIRST = "the admin API's upload is the way in"
SECOND = "the upload is filtered; the backup host's share is the way in"


def test_each_picture_call_is_the_planners_own_record_before_the_turns_and_the_last_is_the_picture(seeded):
    """Each call of `picture` is recorded at once as the planner's `picture.set`, before the turn's record, which
    carries no picture; the snapshot holds the last one and the log every one, newest first."""
    d, st = seeded
    before = st.state["last_seq"]
    _turn(ScriptedRt({"opus": called(("picture", {"text": FIRST}), ("picture", {"text": SECOND}))}), d, st)
    written = st.log.events(before)
    assert [(e["kind"], e.get("text")) for e in written] == [
        ("picture.set", FIRST), ("picture.set", SECOND), ("planner.turn", None)]
    assert {e["actor"] for e in written[:2]} == {"planner"}
    (turn,) = _turns(st)
    assert "picture" not in turn
    assert st.state["picture"] == [{"text": SECOND, "ts": written[1]["ts"]}]
    assert [e["text"] for e in SD.pictures(st, st.state["last_seq"])] == [SECOND, FIRST]
