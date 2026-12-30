"""The planner's thread: a gate posted before a paused run ends, and a stream over an answer that a second
session takes over."""
import asyncio
import threading

from fixtures import planner_thread as FT
from fixtures.coordinator import FakePlanner, shadow_coordinator
from fixtures.heartbeat import held_turn
from fixtures.planner_thread import BASE, _gate, _lab, _thread
from fixtures.runtime import fake_hub  # noqa: F401  (autouse: an in-memory hub serves the tools)
from fixtures.web import signed_in, stream_events

from magi.coordinator import thread as PT
from magi.engagement import threads as TH
from magi.runtime.base import SessionEvent

si_seeded = FT.si_seeded  # the shared fixture of fixtures.planner_thread, named here for pytest


def test_a_gate_a_no_wait_run_pauses_at_is_posted_before_the_run_ends(si_seeded):
    _root, d, st = si_seeded
    gate = _gate(st)
    c = shadow_coordinator(d, FakePlanner(), wait_for_operator=False)
    try:
        status = asyncio.run(c.tick())
    finally:
        c.close()
    assert status == "paused" and [(r["role"], r["seq"]) for r in _thread(d)] == [("gate", gate)]


def test_the_stream_replaces_the_text_when_a_second_session_takes_the_answer_over(tmp_path, monkeypatch):
    root, d, _st = _lab(tmp_path)
    written, read = threading.Event(), threading.Event()
    real = TH.record

    def reading(*a, **kw):
        got = real(*a, **kw)
        read.set()
        return got
    monkeypatch.setattr(TH, "record", reading)

    async def write() -> None:
        said = PT.turn_record(d, "gate", [])
        said.on_event(SessionEvent("text", "The first session's words"))
        said.flush()
        written.set()
        assert await asyncio.to_thread(read.wait, 10)
        said.attempt()
        said.on_event(SessionEvent("text", "The second session's answer."))
        await said.end(state="done", binding="mistral-large")
    writer = threading.Thread(target=lambda: asyncio.run(write()))
    with held_turn(d):
        writer.start()
        assert written.wait(10)
        [turn] = _thread(d)
        with signed_in(root) as web:
            events = stream_events(web, f"{BASE}/threads/{TH.PLANNER}/stream?m={turn['id']}")
        writer.join(10)
    assert [k for k, _ in events] == ["text", "text", "done"], events
    assert events[1][1] == {"text": "The second session's answer."} and events[2][1]["text"] == events[1][1]["text"]
