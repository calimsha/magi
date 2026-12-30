"""The operator's finish (GLOSSARY: Finish): who records it and withdraws it, the phase it puts the run in, a live
run's drain to close-out, a run started while it stands, a stop read during its drain, and the planner's card."""
import asyncio

from fixtures.assistant import ScriptedRt, propose
from fixtures.coordinator import (
    DELIV,
    FakeRuntime,
    _closing,
    coordinator,
    handback,
    lab,
)
from fixtures.ledger_seed import mk, refused, seed
from fixtures.runtime import fake_hub  # noqa: F401  (autouse: an in-memory hub serves the tools)
from fixtures.web import ENG
from fixtures.web_console import _client, _say, _thread, planner_session_in_shadow

from magi.state import EventStore
from magi.state import goals as GL
from magi.state.views import viewed

_FINISH = {"kind": "finish", "note": "the client ended the test window"}
_WITHDRAW = {"kind": "finish.withdraw", "reason": "the window was extended"}
_NEXT = handback("partly", next_objective="try the admin panel", next_stop_condition="tried")


def _plans_more(role, call):
    """Handlers hand back naming a next stage; every other role answers as in `_closing`."""
    return _NEXT if role == "handler" else _closing(role, call)


def test_one_finish_stands_at_a_time_and_only_one_that_stands_is_withdrawn(tmp_path):
    s = mk(tmp_path)
    refused(s, {**_FINISH, "actor": "operator"}, match="no coverage row")
    seed(s, "h1")
    refused(s, {**_WITHDRAW, "actor": "operator"}, match="no finish stands")
    s.apply(_FINISH, actor="operator")
    assert GL.phase(s.state) == GL.FINISHING and GL.closes_out(s.state)
    refused(s, {**_FINISH, "actor": "operator"}, match="stands already")
    s.apply(_WITHDRAW, actor="operator")
    assert GL.finish(s.state) is None and GL.phase(s.state) == GL.WORKING and s.verify()


def test_the_planner_proposes_a_finish_as_a_card_whose_approval_records_the_operators_finish_once(tmp_path):
    planner_session_in_shadow()
    c, _root, d = _client(tmp_path, ScriptedRt({"opus": propose("/finish the goals the operator named are met")}))
    with c:
        tid = _thread(c, ENG)
        events = _say(c, tid, "what now?", ENG)
        [card] = events[-1][1]["proposals"]
        approved = c.post(f"{ENG}/threads/{tid}/proposals/{card['id']}/approve", json={"confirm": "yes"}).json()
        again = c.post(f"{ENG}/threads/{tid}/proposals/{card['id']}/approve", json={"confirm": "yes"}).json()
    assert card["level"] == "confirm" and approved["proposal"]["state"] == "approved"
    assert again["proposal"]["state"] == "approved"
    with EventStore(d) as s:
        assert [(e["actor"], e["note"]) for e in s.log.events() if e["kind"] == "finish"] == [
            ("operator", "the goals the operator named are met")]
        assert GL.phase(s.state) == GL.FINISHING


def test_a_finish_recorded_while_no_run_is_live_reads_as_not_closed_until_a_run_closes_out(tmp_path):
    d = lab(tmp_path)
    assert asyncio.run(coordinator(d, FakeRuntime(_plans_more), DELIV, max_spawns=1).run()) != "done"
    EventStore(d).apply(_FINISH, actor="operator")
    with EventStore(d) as s:
        assert "NOT CLOSED" in viewed(s, "debrief")
    assert asyncio.run(coordinator(d, FakeRuntime(_plans_more), DELIV).run()) == "done"
    with EventStore(d) as s:
        assert "CLOSED finished by the operator" in viewed(s, "debrief")
