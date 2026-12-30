"""Fixtures shared by the console API's test files (`tests/test_web_api_console*.py`)."""
import time

from fixtures.core import Core
from fixtures.web import ENG, in_shadow, seeded_client, stream_events

from magi.config.paths import harness_path
from magi.engagement import threads as TH

SECRET = "password: Hunter2Secret!"


def _client(tmp_path, rt):
    return seeded_client(tmp_path, browser=True, runs=Core(rt))


def _thread(c, base=ENG) -> str:
    """The thread that takes the operator's messages: the planner's."""
    return TH.PLANNER


def _send(c, tid: str, text: str, base=ENG) -> dict:
    """Post a message to the planner's thread: the pending record of the turn that takes it, which is the one the post
    returned or the next turn that names the message."""
    message, *started = c.post(f"{base}/threads/{tid}/messages", json={"text": text}).json()["messages"]
    return started[0] if started else _turn_of(c, tid, message["id"], base)


def _turn_of(c, tid: str, mid: str, base=ENG) -> dict:
    """The record of the turn of thread `tid` that names message `mid` in its `said`, once one does."""
    for _ in range(1000):
        for line in c.get(f"{base}/threads/{tid}").json()["messages"]:
            if line["role"] == "planner" and mid in (rec := _whole(c, tid, line["id"], base)[0])["said"]:
                return rec
        time.sleep(0.01)
    raise AssertionError(f"no turn took message {mid}")


def _whole(c, tid: str, mid: str, base=ENG) -> list[dict]:
    """Record `mid` of thread `tid` whole, a command's with its result."""
    return c.get(f"{base}/threads/{tid}/{mid}").json()["messages"]


def planner_session_in_shadow() -> None:
    """`in_shadow` on the suite's copy of harness.yaml, which the web app of this test reads."""
    in_shadow(harness_path())


def _stream_of(tid: str, pending: dict, base=ENG) -> str:
    return f"{base}/threads/{tid}/stream?m={pending['id']}"


def _say(c, tid: str, text: str, base=ENG) -> list[tuple[str, dict]]:
    """Post a message and read its answer's stream to `done`."""
    return stream_events(c, _stream_of(tid, _send(c, tid, text, base), base))


def _typed(c, text: str, tid: str = "", base: str = ENG):
    return c.post(f"{base}/console", json={"text": text, **({"thread": tid} if tid else {})})


def _answered(d, tid: str) -> dict:
    """The last turn record of thread `tid`."""
    return [r for r in TH.records(d, tid) if r["role"] == "planner"][-1]
