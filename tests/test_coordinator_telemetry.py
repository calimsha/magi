"""The coordinator's operator-facing channels: the heartbeat and the log."""
import asyncio
import json
import threading
from pathlib import Path

from fixtures.coordlog import log_records, log_texts
from fixtures.heartbeat import heartbeat_of

from magi.coordinator import telemetry as T
from magi.coordinator.telemetry import Telemetry
from magi.runtime.base import SessionEvent


def test_what_a_session_streams_in_fragments_is_one_record_per_kind_written_before_its_next_event(tmp_path):
    """A call's `usage` also ends its text and is not logged; another worker's records meanwhile split neither."""
    tel, h = Telemetry(tmp_path, lambda m: None), "handler:10.0.0.5"
    thought, text = ["The DC", " answers LDAP", " anonymously."], ["Anonymous LDAP yields", " only referrals."]

    async def stream() -> None:
        sink, scout = tel.sink(h), tel.sink("scout:10.0.0.6")
        for part in thought:
            sink(SessionEvent("thought", part))
            scout(SessionEvent("status", "mapping"))
        for part in text:
            sink(SessionEvent("text", part))
        sink(SessionEvent("tool_call", "mcp__magi__exec", {"input": {"command": "id"}}))
        sink(SessionEvent("text", "Done."))
        sink(SessionEvent("usage", "", {"used": 10, "size": 100}))
        assert log_texts(tmp_path)[-1] == "Done."
    asyncio.run(stream())
    assert [(r["worker"], r["kind"], r["text"]) for r in log_records(tmp_path)] == [
        *[("scout:10.0.0.6", "status", "mapping")] * 3, (h, "thought", "".join(thought)), (h, "text", "".join(text)),
        (h, "tool_call", "mcp__magi__exec"), (h, "text", "Done.")]


def test_a_text_cut_off_mid_message_is_written_when_the_task_that_streamed_it_ends(tmp_path):
    tel = Telemetry(tmp_path, lambda m: None)

    async def stream() -> None:
        sink = tel.sink("handler:10.0.0.5")

        async def turn() -> None:
            sink(SessionEvent("text", "Reading the"))
            sink(SessionEvent("text", " two hosts"))
            await asyncio.Event().wait()
        t = asyncio.create_task(turn())
        await asyncio.sleep(0)
        t.cancel()
        await asyncio.wait({t})
        assert log_texts(tmp_path) == ["Reading the two hosts"]
    asyncio.run(stream())


def test_the_heartbeat_is_replaced_whole_and_a_failed_write_keeps_the_last_record(tmp_path, monkeypatch):
    import os

    from magi.coordinator.telemetry import Telemetry
    from magi.engagement.layout import STATE_FILE
    tel = Telemetry(tmp_path, lambda m: None)

    def beat(status):
        tel.heartbeat(status, running=[], helpers={}, cooled=[], inflight={})

    beat("starting")
    real_replace, seen = os.replace, []

    def replace(src, dst):
        seen.append((json.loads(Path(dst).read_text())["status"], json.loads(Path(src).read_text())["status"]))
        real_replace(src, dst)
    monkeypatch.setattr(os, "replace", replace)
    beat("running")
    assert seen == [("starting", "running")]          # the live file stayed whole until the new record replaced it

    def broken(src, dst):
        raise OSError("disk full")
    monkeypatch.setattr(os, "replace", broken)
    beat("done")
    assert heartbeat_of(tmp_path)["status"] == "running"     # a failed write keeps the last record
    assert [p.name for p in tmp_path.iterdir()] == [STATE_FILE]                        # and leaves no temp file


def test_a_streamed_text_past_the_held_budget_has_its_head_written_at_a_line_break_and_its_rest_held(tmp_path,
                                                                                                      monkeypatch):
    """The records joined are the whole text, in order."""
    monkeypatch.setattr(T, "HELD_CHARS", 50)
    tel, h = Telemetry(tmp_path, lambda m: None), "handler:10.0.0.5"
    whole = "".join(f"line {i} of a long message\n" for i in range(12))

    async def stream() -> None:
        sink = tel.sink(h)
        for at in range(0, len(whole), 5):
            sink(SessionEvent("text", whole[at:at + 5]))
        assert len(whole) - len("".join(log_texts(tmp_path))) <= 50       # what is still held
        sink(SessionEvent("tool_call", "mcp__magi__exec", {"input": {"command": "id"}}))
    asyncio.run(stream())
    texts = [r["text"] for r in log_records(tmp_path) if r["kind"] == "text"]
    assert "".join(texts) == whole and len(texts) > 2
    assert all(len(t) <= 50 for t in texts) and all(t.startswith("\n") for t in texts[1:])


def test_a_streamed_record_is_stamped_when_its_first_fragment_came(tmp_path, monkeypatch):
    """So a coordinator line logged while the message streams stands after it by time."""
    stamps = iter(f"t{i}" for i in range(10))
    monkeypatch.setattr(T, "utc_stamp", lambda: next(stamps))
    tel = Telemetry(tmp_path, lambda m: None)

    async def stream() -> None:
        sink = tel.sink("handler:10.0.0.5")
        sink(SessionEvent("text", "Reading"))
        tel.log("a coordinator line")
        sink(SessionEvent("text", " the hosts"))
        sink(SessionEvent("tool_call", "mcp__magi__exec", {"input": {"command": "id"}}))
    asyncio.run(stream())
    assert [(r["kind"], r["text"], r["ts"]) for r in log_records(tmp_path)] == [
        ("log", "a coordinator line", "t1"), ("text", "Reading the hosts", "t0"), ("tool_call", "mcp__magi__exec", "t2")]


def test_an_event_from_a_tool_thread_is_taken_on_the_sinks_loop_in_the_order_it_came(tmp_path):
    """No write runs on the tool's thread."""
    tel = Telemetry(tmp_path, lambda m: None)
    writers: set[int] = set()
    write = tel.write_log

    def recorded(rec: dict) -> None:
        writers.add(threading.get_ident())
        write(rec)
    tel.write_log = recorded

    async def stream() -> None:
        sink = tel.sink("handler:10.0.0.5")
        sink(SessionEvent("text", "Before"))
        await asyncio.to_thread(sink, SessionEvent("status", "refused: from a tool thread"))
        sink(SessionEvent("text", "After"))
        tool = threading.Thread(target=sink, args=(SessionEvent("status", "refused: within one step"),))
        tool.start()
        tool.join()
        sink(SessionEvent("text", "Then"))
        sink(SessionEvent("tool_call", "mcp__magi__exec", {"input": {"command": "id"}}))
    asyncio.run(stream())
    assert [(r["kind"], r["text"]) for r in log_records(tmp_path)] == [
        ("text", "Before"), ("status", "refused: from a tool thread"), ("text", "After"),
        ("status", "refused: within one step"), ("text", "Then"), ("tool_call", "mcp__magi__exec")]
    assert writers == {threading.get_ident()}


def test_a_sink_whose_loop_has_closed_takes_a_tool_threads_event_on_the_next_running_loop(tmp_path):
    """A sink outlives the loop it was bound to: the planner's lives as long as its coordinator."""
    tel = Telemetry(tmp_path, lambda m: None)
    writers: set[int] = set()
    write = tel.write_log

    def recorded(rec: dict) -> None:
        writers.add(threading.get_ident())
        write(rec)
    tel.write_log = recorded
    sink = tel.sink("planner")

    async def turn(said: str) -> None:
        sink(SessionEvent("text", said))
        await asyncio.to_thread(sink, SessionEvent("status", f"after {said}"))
        sink(SessionEvent("text", "next"))
    asyncio.run(turn("first"))
    asyncio.run(turn("second"))
    assert [(r["kind"], r["text"]) for r in log_records(tmp_path)] == [
        ("text", "first"), ("status", "after first"), ("text", "next"),
        ("text", "second"), ("status", "after second"), ("text", "next")]
    assert writers == {threading.get_ident()}
