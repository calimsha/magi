"""Restarts and races around the operator's messages to the planner's thread: what cannot answer one, the session
turned off under a claim, a dead turn's record and a turn cut short."""
import asyncio
import contextlib
import threading
from typing import Any

import pytest
from fixtures import planner_messages as PM
from fixtures.assistant import ScriptedRt, called
from fixtures.coordinator import SI, shadow_coordinator, woken
from fixtures.core import Core
from fixtures.engyaml import amend_engagement, edit_yaml, names_key
from fixtures.ledger_seed import seed
from fixtures.planner_messages import ASKED, BASE, _done, _ledger_turns, _said, _send, _turns
from fixtures.runtime import FakeDriver, fake_hub  # noqa: F401  (autouse: an in-memory hub serves the tools)
from fixtures.web import planner_lab, signed_in

from magi.commands.runs import MagiProc, RunManager
from magi.coordinator import commands as CM
from magi.coordinator import thread as PT
from magi.coordinator.planner import LlmPlanner, Outside
from magi.engagement import threads as TH
from magi.state import EventStore
from magi.state import gates as GT
from magi.state import requests as RQ
from magi.state import wakes as W

shadow_lab = PM.shadow_lab  # the shared fixture of fixtures.planner_messages, named here for pytest


def _waiting_ids(d) -> list[str]:
    return [m["id"] for m in TH.waiting(TH.records(d, TH.PLANNER))]


@pytest.fixture
def waiting(shadow_lab) -> tuple:
    """(engagement dir, the operator's message waiting in its planner's thread) of `shadow_lab`."""
    _root, d, _st = shadow_lab
    return d, TH.post(d, "operator", ASKED) or {}


def test_a_message_waiting_on_an_engagement_that_no_longer_loads_gets_the_refusal_from_the_answer_route(
        shadow_lab):
    """The refusal names the key at fault; no model is asked and the message still waits."""
    root, d, _st = shadow_lab
    message = TH.post(d, "operator", ASKED) or {}
    amend_engagement(d, roles={"hacker": {"binding": "opus"}})
    rt = ScriptedRt()
    with signed_in(root, runs=Core(rt)) as web:
        answered = web.post(f"{BASE}/threads/{TH.PLANNER}/answer")
    assert answered.status_code == 409 and names_key(answered.json()["error"], "roles", "hacker")
    assert rt.calls == [] and _turns(d) == [] and _waiting_ids(d) == [message["id"]]


class Unstartable(RunManager):
    """A RunManager whose container is not there: nothing starts in it."""

    def run_magi(self, args, log, *, head):
        raise OSError("docker.sock unreachable")


class Killed(RunManager):
    """A RunManager whose `magi turns` is killed after its first words."""

    def run_magi(self, args, log, *, head):
        log.write_text(f"{head}\n  planner: asking opus\n")
        return MagiProc(None, lambda: 137)


def _no_runtime():
    raise OSError("docker.sock unreachable")


@pytest.mark.parametrize(("runs", "why"), [
    (lambda: Core(_no_runtime), ("docker.sock unreachable",)),
    (Unstartable, ("no process could start", "docker.sock unreachable")),
    (Killed, ("exit code 137", "asking opus"))])
def test_when_no_turn_can_start_the_message_is_kept_and_the_answer_route_says_why(shadow_lab, runs, why):
    root, d, _st = shadow_lab
    with signed_in(root, runs=runs()) as web:
        [message] = web.post(f"{BASE}/threads/{TH.PLANNER}/messages", json={"text": ASKED}).json()["messages"]
        answered = web.post(f"{BASE}/threads/{TH.PLANNER}/answer")
    assert answered.status_code == 409 and all(w in answered.json()["error"] for w in why), answered.text
    assert _turns(d) == [] and _waiting_ids(d) == [message["id"]]


def test_a_harness_yaml_that_stopped_loading_is_the_reason_the_answer_route_gives(shadow_lab, harness_yaml):
    """The web takes the message on its last good reading; the process that answers does not start on the file."""
    root, d, _st = shadow_lab
    rt = ScriptedRt()
    with signed_in(root, runs=Core(rt)) as web:
        assert web.get(f"{BASE}/threads/{TH.PLANNER}").json()["takes"] is True
        with edit_yaml(harness_yaml) as doc:
            doc["not_a_harness_key"] = 1
        [message] = web.post(f"{BASE}/threads/{TH.PLANNER}/messages", json={"text": ASKED}).json()["messages"]
        answered = web.post(f"{BASE}/threads/{TH.PLANNER}/answer")
    assert answered.status_code == 409 and "not_a_harness_key" in answered.json()["error"]
    assert rt.calls == [] and _waiting_ids(d) == [message["id"]]


def test_the_session_turned_off_while_a_claim_waits_on_the_thread_lock_asks_no_model_and_claims_nothing(
        shadow_lab, harness_yaml, monkeypatch):
    """The claim reads the setting again under the thread's lock."""
    root, d, _st = shadow_lab
    real = TH.begin

    def turned_off(*a, **kw):
        with edit_yaml(harness_yaml) as doc:
            doc["coordinator"]["planner_session"] = "off"
        return real(*a, **kw)
    monkeypatch.setattr(TH, "begin", turned_off)
    rt = ScriptedRt()
    with signed_in(root, runs=Core(rt)) as web:
        [message] = _send(web, ASKED)["messages"]
        answered = web.post(f"{BASE}/threads/{TH.PLANNER}/answer")          # once the process that claimed it is gone
    assert answered.json().get("messages", []) == []
    assert rt.calls == [] and _turns(d) == [] and _waiting_ids(d) == [message["id"]]


def test_a_message_sent_as_the_process_that_answers_looks_for_the_last_time_is_answered_by_another(
        shadow_lab, monkeypatch):
    """None is started for it while the first is still there; the answer route starts one once that has ended."""
    root, d, _st = shadow_lab
    looked, sent = threading.Event(), threading.Event()
    real, stale = Outside.due, []

    def due(self) -> dict[str, Any] | None:
        got = real(self)
        if got is None and not stale:
            stale.append(got)
            looked.set()                                        # the look read the thread: nothing waits
            assert sent.wait(10)
        return got
    monkeypatch.setattr(Outside, "due", due)
    runs = Core(ScriptedRt())
    with signed_in(root, runs=runs) as web:
        first = _send(web, "first question")
        assert looked.wait(10)
        [later] = web.post(f"{BASE}/threads/{TH.PLANNER}/messages", json={"text": "second question"}).json()["messages"]
        joined = len(runs.started)
        sent.set()
        [turn] = web.post(f"{BASE}/threads/{TH.PLANNER}/answer").json()["messages"]
        _done(web, turn)
    assert (joined, len(runs.started)) == (1, 2)
    assert [(t["said"], t["state"]) for t in _turns(d)] == [([first["messages"][0]["id"]], "done"),
                                                            ([later["id"]], "done")]


@pytest.mark.parametrize("newer", [False, True])
def test_a_message_a_dead_turn_took_is_answered_by_the_answer_route_oldest_first(shadow_lab, newer):
    """A dead turn's claim is no answer, and a newer message (`newer`) is not answered ahead of the one it took."""
    root, d, _st = shadow_lab
    sent = [TH.post(d, "operator", "first question") or {}]

    async def died() -> None:
        PT.turn_record(d, W.SAID, [], said=[sent[0]["id"]], outside=True)
    asyncio.run(died())
    if newer:
        sent.append(TH.post(d, "operator", "second question") or {})
    with signed_in(root, runs=Core(ScriptedRt())) as web:
        [turn] = web.post(f"{BASE}/threads/{TH.PLANNER}/answer").json()["messages"]
        _done(web, turn)
    assert [(t["said"], t["state"]) for t in _turns(d)] == [([], "error"), ([m["id"] for m in sent], "done")]


def test_a_turn_ends_the_record_a_dead_turn_left_pending_before_it_writes_its_own(shadow_lab):
    """While the new turn runs, its own record is the one pending."""
    root, d, _st = shadow_lab
    first = TH.post(d, "operator", "first question") or {}

    async def died() -> str:
        return PT.turn_record(d, W.SAID, [], said=[first["id"]], outside=True).mid
    dead = asyncio.run(died())
    pending: list[list[str]] = []

    def step(_ctx, _text, _emit) -> str:
        pending.append([r["id"] for r in TH.records(d, TH.PLANNER) if r.get("state") == "pending"])
        return "Answered."
    rt = ScriptedRt({"opus": step})
    with signed_in(root, runs=Core(rt)) as web:
        mine = _said(web, "second question")
    assert pending == [[mine["id"]]]
    assert (TH.record(d, TH.PLANNER, dead) or {}).get("error") == PT.INTERRUPTED


def test_a_process_stopped_while_its_claim_waits_on_the_thread_lock_to_append_writes_no_record(
        waiting, harness_yaml, monkeypatch):
    """The claim reads the cancel under that lock before it writes."""
    d, message = waiting
    reached, go = threading.Event(), threading.Event()
    real = TH.begin

    def waits(*a, **kw):
        if not reached.is_set():
            reached.set()
            assert go.wait(10)                                  # the worker waits here until the cancel is in
        return real(*a, **kw)
    monkeypatch.setattr(TH, "begin", waits)
    rt = ScriptedRt(harness=harness_yaml)

    async def stopping() -> None:
        task = asyncio.create_task(Outside(rt, d).answer(lambda _rec: None))
        assert await asyncio.to_thread(reached.wait, 10)
        task.cancel()
        asyncio.get_running_loop().call_soon(go.set)            # queued behind the cancel's delivery
        with pytest.raises(asyncio.CancelledError):
            await task
    asyncio.run(stopping())
    assert _turns(d) == [] and rt.calls == [] and _waiting_ids(d) == [message["id"]]


def test_a_hold_asked_while_a_turn_answers_is_in_force_when_the_turn_is_cut_short(waiting, harness_yaml):
    """The turn's lock keeps the /hold from being applied; it is applied before the lock is let go."""
    d, _message = waiting

    async def go() -> str:
        reached = asyncio.Event()

        async def step(_ctx, _text, _emit) -> str:
            reached.set()
            await asyncio.sleep(30)
            return "never"
        with EventStore(d) as st:
            seed(st, SI)
            task = asyncio.create_task(Outside(ScriptedRt({"opus": step}, harness=harness_yaml), d).answer(lambda _rec: None))
            await reached.wait()
            asked = CM.request(st, [GT.hold_gate(SI)], word=f"/hold {SI}").state
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task
        return asked
    assert asyncio.run(go()) == "recorded"
    with EventStore(d, readonly=True) as st:
        assert GT.hold_of(st.state, SI) is not None and not st.projected(RQ.REQUESTS).open()


def test_a_messages_turn_that_ends_on_a_tool_call_with_no_text_is_no_answer_and_an_event_turn_keeps_its_success(
        tmp_path):
    """An event turn's tool calls are its work; the operator's message wants words."""
    _root, d, st = planner_lab(tmp_path, SI)
    silent = called(("ledger_view", {"lens": "brief"}), answer="")
    rt = ScriptedRt({"opus": silent, "mistral-large": silent})
    c = shadow_coordinator(d, LlmPlanner(rt, d))
    try:
        seed(st, SI)
        asyncio.run(woken(c))
        TH.post(d, "operator", ASKED)
        asyncio.run(woken(c))
    finally:
        c.close()
    assert [(t["cause"], t["state"]) for t in _turns(d)] == [("host", "done"), (W.SAID, "error")]
    assert [(t["cause"], t["answered"]) for t in _ledger_turns(d)] == [("host", True), (W.SAID, False)]
