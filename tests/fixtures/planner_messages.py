"""The operator writing to the planner's thread over the web, with the planner's session in shadow."""
import pytest
from fixtures.coordinator import SI, turn_settled
from fixtures.web import PLANNER_ENG, in_shadow, planner_lab, stream_events
from fixtures.web_console import _turn_of

from magi.engagement import threads as TH
from magi.state import EventStore
from magi.state import wakes as W

BASE = PLANNER_ENG
ASKED = "what should run next?"


def _send(web, text: str) -> dict:
    """What the message route answers to `text` posted to the planner's thread."""
    r = web.post(f"{BASE}/threads/{TH.PLANNER}/messages", json={"text": text})
    assert r.status_code == 200, r.text
    return r.json()


def _said(web, text: str) -> dict:
    """The finished record of the turn that answers `text`, posted to the planner's thread."""
    return _done(web, _turn_of(web, TH.PLANNER, _send(web, text)["messages"][0]["id"], BASE))


def _done(web, rec: dict) -> dict:
    """Record `rec` of the planner's thread as its stream ends."""
    events = stream_events(web, f"{BASE}/threads/{TH.PLANNER}/stream?m={rec['id']}")
    assert events[-1][0] == "done", events
    return events[-1][1]


def _turns(d) -> list[dict]:
    """The planner's turn records of the thread, oldest first."""
    return [r for r in TH.records(d, TH.PLANNER) if r["role"] == "planner"]


def _ledger_turns(d) -> list[dict]:
    with EventStore(d, readonly=True) as st:
        return st.log.events(0, [W.TURN])


async def _nudged(c) -> None:
    """The coordinator reads what was asked, as its beat does, and the turn this started settles."""
    c.poll_commands()
    await turn_settled(c)


@pytest.fixture
def shadow_lab(tmp_path, harness_yaml) -> tuple:
    """`planner_lab` scoping SI, with the planner's session in shadow."""
    root, d, st = planner_lab(tmp_path, SI)
    in_shadow(harness_yaml)
    return root, d, st
