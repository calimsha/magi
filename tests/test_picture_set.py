"""The planner's picture as its own fact, and the status for the operator that comes with it: a `picture.set` the
planner records when a turn's session calls its `picture` tool, never a field of the turn's control record. Real
one-shot turns on a scripted backend (`fixtures.assistant.ScriptedRt`), the real ledger and the real hub app."""
import json

import pytest
from fixtures import planner_session as PS
from fixtures.assistant import ScriptedRt, called
from fixtures.coordinator import SI, lab
from fixtures.ledger_seed import seed
from fixtures.planner_session import _turn, _turns
from fixtures.raw_ledger import tamper
from fixtures.runtime import fake_hub  # noqa: F401  (autouse: an in-memory hub serves the tools)

from magi.state import DB_NAME, EventStore
from magi.state import models as M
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


STATUS = {"where": "2 of 5 accounts of the shop are ours", "next": "The order export, as a plain customer",
          "why": "It answers without asking who we are.", "holds": None}


def test_the_status_stands_until_a_picture_brings_another_and_goes_with_a_reset(seeded):
    """A picture without a status leaves the one before, which a fresh session reads. A replay gives the same."""
    d, st = seeded
    _turn(ScriptedRt({"opus": called(("picture", {"text": FIRST, "status": {**STATUS, "next": "The order\n export"}}),
                                     ("picture", {"text": SECOND}))}), d, st)
    first = st.log.events(0, ["picture.set"])[0]
    said = {"where": STATUS["where"], "next": "The order export", "why": STATUS["why"], "ts": first["ts"]}
    assert SD.status(st.state) == said and st.verify()
    st.apply({"kind": "gate.open", "scope_item": SI, "gate_kind": "state-change", "next_step": "write marker"})
    rt = ScriptedRt({"opus": called(("picture", {"text": SECOND, "status": STATUS}))})
    rt.lost.add("sess-1")
    _turn(rt, d, st)
    assert said["next"] in rt.texts[0] and SD.status(st.state)["next"] == STATUS["next"]
    st.apply({"kind": "picture.reset"}, actor="operator")
    assert SD.status(st.state) is None and st.verify()


def test_a_ledger_of_a_schema_without_the_status_opens_read_only_and_takes_one_once_written(seeded):
    d, st = seeded
    st.close()
    tamper(d / DB_NAME, "DROP TABLE planner_status", "UPDATE meta SET value='112' WHERE key='schema_version'")
    with EventStore(d, readonly=True) as old:
        assert SD.status(old.state) is None
    with EventStore(d) as old:
        old.apply({"kind": "picture.set", "text": FIRST, "status": STATUS, "started_at": 1}, actor="planner")
        assert SD.status(old.state)["where"] == STATUS["where"]


@pytest.mark.security
def test_c2_a_secret_in_the_planners_status_is_redacted_as_in_its_picture_and_never_reaches_the_ledger(tmp_path):
    secret, seen = "password: Summer2026!", []
    d = lab(tmp_path, type_="client", mode="supervised")
    st = seed(d, SI)
    full = f"{secret} " + "x" * (M.STATUS_LINE_MAX - len(secret) - 1)
    _turn(ScriptedRt({"opus": called(
        ("picture", {"text": FIRST, "status": {**STATUS, "where": full}}),
        ("picture", {"text": f"log in with {secret}", "status": {**STATUS, "why": f"We log in with {secret}"}}), seen=seen)}), d, st)
    assert seen[0].startswith("REFUSED:") and "2 value(s)" in seen[1]
    assert SD.status(st.state)["why"] == "We log in with password: [secret: redacted]"
    assert "Summer2026" not in json.dumps(st.log.events(0))
