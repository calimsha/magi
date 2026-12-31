"""The planner's thread (`coordinator/thread.py`): what a run in shadow writes there, what a restart leaves, what a
secret-gated type has redacted, and the writes themselves (side file, dead writer, locks, cancel)."""
import asyncio
import contextlib
import fcntl
import json
import logging
import os
import threading
from pathlib import Path
from typing import Any

import pytest
from fixtures.assistant import ScriptedRt, called
from fixtures.coordinator import (
    SI,
    FakePlanner,
    coordinator,
    idle_runtime,
    lab,
    run_coordinator,
    shadow_coordinator,
)
from fixtures.engyaml import amend_engagement
from fixtures.heartbeat import held_turn
from fixtures.ledger_seed import seed
from fixtures.planner_thread import BASE, ORDER, OTHER, _gate, _lab, _ran, _seq, _thread
from fixtures.runtime import fake_hub  # noqa: F401  (autouse: an in-memory hub serves the tools)
from fixtures.web import seed_bounty, signed_in, stream_events

from magi.coordinator import answer as AN
from magi.coordinator import thread as PT
from magi.coordinator.planner import LlmPlanner
from magi.engagement import threads as TH
from magi.engagement.layout import THREADS_DIR
from magi.redaction import REDACTED_SECRET
from magi.runtime.base import DriverError, PromptResult, SessionEvent, Usage
from magi.state import EventStore
from magi.state import wakes as W
from magi.web import assistant as WA

LEAKED = "password: Summer2026!"
TOKEN = "q7Rt2Lx9" + "Vb4Nc8Ks" + "Jm3Wp6Zd" + "Ha5Yf1Ge"     # the detector reads it whole, and not its first 14 characters


def _index_fails_once(monkeypatch) -> None:
    """The next write of the threads' index raises; each one after it lands."""
    real, failed = TH.write_atomic, []

    def write(path, data, *a, **kw):
        if Path(path).name == TH.INDEX and not failed:
            failed.append(path)
            raise OSError("no space left on device")
        return real(path, data, *a, **kw)
    monkeypatch.setattr(TH, "write_atomic", write)


@pytest.fixture
def seeded(tmp_path) -> tuple:
    """`_lab` with both its hosts seeded."""
    root, d, st = _lab(tmp_path)
    seed(st, SI, OTHER)
    return root, d, st


def test_with_the_switch_off_a_run_writes_nothing_of_the_planners_thread(tmp_path):
    """With `coordinator.planner_session` off, a run's planner step over an order, a gate and new rows starts no turn
    and makes no thread: the threads directory is not even created."""
    _root, d, st = _lab(tmp_path)
    seed(st, SI, OTHER)
    st.apply({"kind": "order.add", "text": ORDER}, actor="operator")
    _gate(st)
    rt = ScriptedRt()
    _ran(coordinator(d, idle_runtime(), planner=LlmPlanner(rt, d)), None, None)
    assert rt.calls == [] and not (d / THREADS_DIR).exists()


def test_on_a_secret_gated_type_a_gate_whose_step_reads_as_a_secret_is_posted_with_the_secret_redacted(tmp_path):
    _root, d = seed_bounty(tmp_path)
    with EventStore(d) as st:
        _gate(st, f"log in to the admin page with {LEAKED}")
    _ran(shadow_coordinator(d, FakePlanner()), None)
    [posting] = _thread(d)
    assert (posting["role"], posting["text"]) == ("gate", "log in to the admin page with password: [secret: redacted]")
    assert "Summer2026" not in (d / THREADS_DIR / f"{TH.PLANNER}.jsonl").read_text()


def test_a_turn_in_flight_is_streamed_from_the_file_by_a_web_process_started_after_it_that_never_ran_it(
        tmp_path, monkeypatch):
    """The writer is a stand-in that writes the record as a turn does, holding the turn lock."""
    root, d, _st = _lab(tmp_path)
    first, rest = "The gate on 10.0.0.5 asks to write a marker; ", "the brief allows it."
    written, read = threading.Event(), threading.Event()
    real = TH.record

    def reading(*a, **kw):
        got = real(*a, **kw)
        read.set()                                      # the writer's next write lands once the stream has read
        return got
    monkeypatch.setattr(TH, "record", reading)

    async def write() -> None:
        said = PT.turn_record(d, "gate", [])
        said.on_event(SessionEvent("text", first))
        said.flush()
        written.set()
        assert await asyncio.to_thread(read.wait, 10)
        said.on_event(SessionEvent("text", rest))
        await said.end(state="done", binding="opus")
    writer = threading.Thread(target=lambda: asyncio.run(write()))
    with held_turn(d):                                  # the turn holds the turn lock, as its process does
        writer.start()
        assert written.wait(10)
        [turn] = _thread(d)
        with signed_in(root) as web:
            events = stream_events(web, f"{BASE}/threads/{TH.PLANNER}/stream?m={turn['id']}")
        writer.join(10)
    assert events[0] == ("text", {"text": first}), events
    assert [e["text"] for k, e in events if k == "text"] == [first, first + rest]
    assert events[-1][0] == "done" and (events[-1][1]["state"], events[-1][1]["text"]) == ("done", first + rest)


def test_a_turn_a_killed_shadow_run_left_pending_is_ended_at_the_next_runs_start_whatever_its_setting(seeded):
    """The text it had written is kept."""
    _root, d, _st = seeded
    amend_engagement(d, checklists=[])                        # no first look holds the planner's turn back

    async def killed() -> str:
        said = PT.turn_record(d, "host", [])
        said.on_event(SessionEvent("text", "The two hosts"))
        said.flush()
        return said.mid
    left = asyncio.run(killed())
    run_coordinator(coordinator(d, idle_runtime(), planner=FakePlanner()), once=True)
    [old] = _thread(d)
    assert old["id"] == left and (old["state"], old["error"], old["text"]) == ("error", PT.INTERRUPTED, "The two hosts")
    _ran(shadow_coordinator(d, LlmPlanner(ScriptedRt(), d)), None)
    assert [(r["id"] == left, r.get("state")) for r in _thread(d) if r["role"] == "planner"] == [(True, "error"),
                                                                                                (False, "done")]


def test_a_deleted_thread_file_loses_no_wake_no_position_and_no_directive(tmp_path):
    """The thread is no ledger: the next write makes it again."""
    _root, d, st = _lab(tmp_path)
    rows = _seq(st, {"kind": "coverage.seed", "items": [SI, OTHER]})
    steer = ("steer", {"row": SI, "text": "start with the API routes"})
    _ran(shadow_coordinator(d, LlmPlanner(ScriptedRt({"opus": called(steer)}), d)), None)
    (d / THREADS_DIR / f"{TH.PLANNER}.jsonl").unlink()
    gate = _gate(st)
    rt = ScriptedRt()
    _ran(shadow_coordinator(d, LlmPlanner(rt, d)), None)
    assert rt.calls == [("opus", "sess-1")] and f"#{gate} gate" in rt.texts[0] and f"#{rows} host" not in rt.texts[0]
    turns = st.log.events(0, [W.TURN])
    assert [t["session_id"] for t in turns] == ["sess-1", "sess-1"] and turns[-1]["read_to"] == gate
    assert [e["text"].split()[:2] for e in st.log.events(0, ["journal"]) if e["category"] == "planner"] == [
        ["shadow", "steer"]]
    assert [r["role"] for r in _thread(d)] == ["gate", "planner"]


def test_a_turn_no_binding_answers_is_in_the_thread_with_each_bindings_reason(seeded):
    _root, d, _st = seeded
    rt = ScriptedRt({"opus": PromptResult("refusal", "", Usage(), []), "mistral-large": DriverError("backend down")})
    _ran(shadow_coordinator(d, LlmPlanner(rt, d)), None)
    [turn] = _thread(d)
    assert (turn["state"], turn["binding"], turn["asked"]) == ("error", None, ["opus", "mistral-large"])
    assert "opus" in turn["error"] and "backend down" in turn["error"]


def test_on_a_secret_gated_type_a_turns_prose_and_directive_reach_the_thread_redacted_at_every_write(
        tmp_path, monkeypatch):
    d = lab(tmp_path, hosts=(SI,), type_="client", mode="supervised")
    st = seed(d, SI)
    writes: list[str] = []
    chipped: list[str] = []
    landed = threading.Event()

    def kept(real):
        def write(path, data, *a, **kw):
            writes.append(str(data))
            got = real(path, data, *a, **kw)
            if "ledger_view" in str(data) and not landed.is_set():
                chipped.append(str(data))
                landed.set()                                    # the tool call's write landed
            return got
        return write
    for name in ("write_atomic", "write_private"):
        monkeypatch.setattr(TH, name, kept(getattr(TH, name)))

    async def step(ctx, text, emit):
        emit(SessionEvent("text", f"The admin page takes {LEAKED} as its login. "))
        await called(("ledger_view", {"lens": "brief"}))(ctx, text, emit)
        assert await asyncio.to_thread(landed.wait, 10)
        return await called(("steer", {"row": SI, "text": f"log in with {LEAKED}"}))(ctx, text, emit)
    _ran(shadow_coordinator(d, LlmPlanner(ScriptedRt({"opus": step}), d)), None)
    [turn] = _thread(d)
    [chip] = chipped
    assert turn["state"] == "done" and turn["directives"]
    assert "The admin page takes" in chip and "as its login" in chip and "Summer2026" not in chip
    assert not [w for w in writes if "Summer2026" in w] and "Summer2026" not in str(st.log.events(0, ["journal"]))


def test_on_a_secret_gated_type_the_records_a_turn_read_are_stored_redacted(tmp_path):
    d = lab(tmp_path, hosts=(SI,), type_="client", mode="supervised")

    async def write() -> None:
        said = PT.turn_record(d, "gate", [], read=[f"#3 gate: {SI}: next_step log in with {LEAKED}"])
        await said.end(state="done", binding="opus")
    asyncio.run(write())
    [turn] = _thread(d)
    assert turn["read"][0].startswith("#3 gate") and "Summer2026" not in str(turn)
    assert "Summer2026" not in (d / THREADS_DIR / f"{TH.PLANNER}.jsonl").read_text()


def test_a_chip_on_an_engagement_whose_yaml_does_not_decode_is_read_as_secret_gated(tmp_path):
    """A field's cut neither raises nor keeps a secret."""
    (tmp_path / "engagement.yaml").write_bytes(b"\xff")
    assert TH.fit(tmp_path, "x " * 30 + TOKEN, TH.CHIP_MAX) == REDACTED_SECRET
    assert TH.fit(tmp_path, "plain\n text", 5) == "plain"


def test_a_turn_whose_read_record_holds_a_unicode_line_separator_is_read_back_whole_with_its_answer(tmp_path):
    """U+2028, U+2029 and U+0085, as a finding's text can hold."""
    d = lab(tmp_path, hosts=(SI,))
    line = "#3 finding: F1 one\u2028two\u2029three\x85four"

    async def write() -> None:
        said = PT.turn_record(d, "finding", [], read=[line])
        await said.end(state="done", binding="opus", text="Answered.")
    asyncio.run(write())
    [turn] = _thread(d)
    assert (turn["read"], turn["state"], turn["text"]) == ([line], "done", "Answered.")


def test_a_silent_turns_record_is_left_while_a_turn_holds_the_turn_lock_and_ended_interrupted_once_none_does(
        tmp_path, monkeypatch):
    root, d, _st = _lab(tmp_path)
    monkeypatch.setattr(WA, "KEEPALIVE_S", 0.0)
    monkeypatch.setattr(WA, "POLL_S", 0.0)
    held, real, asked = contextlib.ExitStack(), WA.turn_live, []

    def live(eng_dir) -> bool:
        asked.append(real(eng_dir))
        if len(asked) == 3:
            held.close()                                        # the turn lets the lock go after the third asking
        return asked[-1]
    monkeypatch.setattr(WA, "turn_live", live)

    async def silent() -> str:
        said = PT.turn_record(d, "host", [])
        said.on_event(SessionEvent("text", "Reading"))
        said.flush()
        return said.mid
    mid = asyncio.run(silent())
    held.enter_context(held_turn(d))
    with held, signed_in(root) as web:
        events = stream_events(web, f"{BASE}/threads/{TH.PLANNER}/stream?m={mid}")
    assert asked == [True, True, True, False]
    assert events[-1][0] == "done" and (events[-1][1]["state"], events[-1][1]["error"]) == ("error", PT.INTERRUPTED)
    assert (TH.record(d, TH.PLANNER, mid) or {}).get("state") == "error"


def test_a_planner_turns_answer_is_written_at_its_start_its_tool_call_and_its_end(seeded, monkeypatch):
    _root, d, _st = seeded
    real, writes = TH.update, []

    def update(eng_dir, tid, mid, **kw):
        writes.append((tid, kw.get("state")))
        return real(eng_dir, tid, mid, **kw)
    monkeypatch.setattr(TH, "update", update)
    rt = ScriptedRt({"opus": called(("ledger_view", {"lens": "brief"}), answer="The two hosts are unworked.")})
    _ran(shadow_coordinator(d, LlmPlanner(rt, d)), None)
    [turn] = _thread(d)
    assert [w for w in writes if w[0] == TH.PLANNER] == [(TH.PLANNER, None), (TH.PLANNER, "done")]
    assert (turn["tools"], turn["text"], turn["asked"]) == (["ledger_view brief"], "The two hosts are unworked.", ["opus"])


def _chip(said: AN.Answer, tool: str, first: str) -> None:
    """The session's call of magi tool `tool` (its first argument `first`) reaching turn record `said`, written."""
    said.on_event(SessionEvent("tool_call", f"mcp__magi__{tool}", {"input": {"first": first}}))
    said.flush()


def test_a_messages_answer_written_in_three_steps_writes_the_threads_file_once_with_one_append(tmp_path):
    """Until the end the thread's file is untouched and the side file holds what each write carried."""
    _root, d, _st = _lab(tmp_path)
    asked = TH.post(d, "operator", "what now?") or {}
    path, side = d / THREADS_DIR / f"{TH.PLANNER}.jsonl", d / THREADS_DIR / f"{TH.PLANNER}{TH.HELD}"
    before, inode = path.read_bytes(), path.stat().st_ino
    steps: list[tuple[bytes, list[str]]] = []

    async def answer() -> str:
        said = PT.turn_record(d, W.SAID, [], said=[asked["id"]])
        for tool, first in (("ledger_view", "brief"), ("target_view", SI)):
            _chip(said, tool, first)
            steps.append((path.read_bytes(), json.loads(side.read_text())["tools"]))
        await said.end(state="done", binding="opus", text="Answered.")
        return said.mid
    mid = asyncio.run(answer())
    after = path.read_bytes()
    assert steps == [(before, ["ledger_view brief"]), (before, ["ledger_view brief", f"target_view {SI}"])]
    assert path.stat().st_ino == inode and after.startswith(before) and not side.exists()
    [line] = after[len(before):].decode().splitlines()
    assert len(after.splitlines()) == len(before.splitlines()) + 1
    assert (json.loads(line)["id"], json.loads(line)["state"], json.loads(line)["tools"]) == (
        mid, "done", ["ledger_view brief", f"target_view {SI}"])


def test_a_stream_of_a_messages_answer_reads_each_of_its_writes(tmp_path, monkeypatch):
    """Each write waits for the stream to read the one before."""
    root, d, _st = _lab(tmp_path)
    monkeypatch.setattr(WA, "POLL_S", 0.0)
    asked = TH.post(d, "operator", "what now?") or {}
    reads, begun, real, mids = threading.Semaphore(0), threading.Event(), TH.record, []

    def reading(*a, **kw):
        got = real(*a, **kw)
        reads.release()
        return got
    monkeypatch.setattr(TH, "record", reading)

    async def write() -> None:
        said = PT.turn_record(d, W.SAID, [], said=[asked["id"]])
        mids.append(said.mid)
        _chip(said, "ledger_view", "brief")
        begun.set()
        assert await asyncio.to_thread(reads.acquire, True, 10)    # the stream read the first chip
        _chip(said, "target_view", SI)
        assert await asyncio.to_thread(reads.acquire, True, 10)    # and the second
        said.on_event(SessionEvent("text", "Answered."))
        await said.end(state="done", binding="opus")
    writer = threading.Thread(target=lambda: asyncio.run(write()))
    with held_turn(d):
        writer.start()
        assert begun.wait(10)
        with signed_in(root) as web:
            events = stream_events(web, f"{BASE}/threads/{TH.PLANNER}/stream?m={mids[0]}")
        writer.join(10)
    assert [(k, data.get("label") or data.get("text")) for k, data in events] == [
        ("tool", "ledger_view brief"), ("tool", f"target_view {SI}"), ("text", "Answered."), ("done", "Answered.")]
    assert events[-1][1]["state"] == "done"


@pytest.mark.parametrize("end", ["", "\r"])
def test_a_messages_record_a_dead_writer_left_held_is_appended_whole_with_its_card_after_a_torn_line(tmp_path, end):
    r"""An append that stopped before its line end left text the web reads no record from; a bare `\r` ends none."""
    root, d, _st = _lab(tmp_path)
    first = TH.post(d, "operator", "first question") or {}
    dead = PT.turn_record(d, W.SAID, [], said=[first["id"]], outside=True).mid
    card = TH.add_proposal(d, TH.PLANNER, dead, {"slug": "hold", "args": {"target": SI}, "level": "none"},
                           if_pending=True) or {}
    second = TH.post(d, "operator", "second question") or {}
    path, url = d / THREADS_DIR / f"{TH.PLANNER}.jsonl", f"{BASE}/threads/{TH.PLANNER}"
    with path.open("ab") as f:
        f.write((json.dumps({"id": TH.new_id(), "role": "command", "ts": second["ts"], "text": f"/hold {SI}"})
                 + end).encode())
    with signed_in(root) as web:
        torn = {m["id"] for m in web.get(url).json()["messages"]}
        live = PT.turn_record(d, W.SAID, [], said=[second["id"]], outside=True).mid
        shown = {m["id"]: m for m in web.get(url).json()["messages"]}
    assert torn == {first["id"], second["id"], dead}
    assert {i: m.get("state") for i, m in shown.items()} == {first["id"]: None, second["id"]: None, dead: "error", live: "pending"}
    assert (shown[dead]["error"], [p["id"] for p in shown[dead]["proposals"]]) == (PT.INTERRUPTED, [card["id"]])
    *lines, after = path.read_bytes().split(b"\n")
    assert after == b"" and [json.loads(line)["id"] for line in lines] == [first["id"], second["id"], dead]


def test_a_messages_answer_appended_by_a_writer_that_died_before_removing_its_side_file_streams_as_finished(
        tmp_path):
    """The side file still holds the answer pending and a turn holds the turn lock; the stream gives it finished."""
    _root, d, _st = _lab(tmp_path)
    asked = TH.post(d, "operator", "what now?") or {}
    side = d / THREADS_DIR / f"{TH.PLANNER}{TH.HELD}"

    async def answered() -> tuple[str, bytes]:
        said = PT.turn_record(d, W.SAID, [], said=[asked["id"]])
        _chip(said, "ledger_view", "brief")
        left = side.read_bytes()
        said.on_event(SessionEvent("text", "Answered."))
        await said.end(state="done", binding="opus")
        return said.mid, left
    mid, left = asyncio.run(answered())
    side.write_bytes(left)

    async def streamed() -> tuple[str, Any] | None:
        return await anext(await WA.follow_message(d, TH.PLANNER, mid))
    with held_turn(d):
        at_once = asyncio.run(streamed())
        recs, held = TH.read(d, TH.PLANNER)
        TH.post(d, "operator", "and now?")
        later = asyncio.run(streamed())
    assert held is None and (recs[-1]["id"], recs[-1]["state"]) == (mid, "done")
    for event in (at_once, later):
        assert event is not None and (event[0], event[1]["state"], event[1]["text"]) == ("done", "done", "Answered.")


def test_on_a_secret_gated_type_a_messages_record_is_held_redacted_at_every_write(tmp_path, monkeypatch):
    """`docs/security.md` (C3): no write of the thread's file or the side file holds the value."""
    d = lab(tmp_path, hosts=(SI,), type_="client", mode="supervised")
    seed(d, SI)
    asked = TH.post(d, "operator", "what now?") or {}
    writes: list[tuple[str, str]] = []

    def kept(real):
        def write(path, data, *a, **kw):
            writes.append((Path(path).name, str(data)))
            return real(path, data, *a, **kw)
        return write
    for name in ("write_atomic", "write_private"):
        monkeypatch.setattr(TH, name, kept(getattr(TH, name)))

    async def answer() -> None:
        said = PT.turn_record(d, W.SAID, [], read=[f"#3 gate: {SI}: next_step log in with {LEAKED}"],
                              said=[asked["id"]])
        said.on_event(SessionEvent("text", f"The admin page takes {LEAKED} as its login. "))
        _chip(said, "ledger_view", LEAKED)
        said.add("directives", {"line": f"shadow steer log in with {LEAKED}", "args": {"limits": [{"text": f"use {LEAKED}"}]}})
        said.flush()
        await said.end(state="done", binding="opus")
    asyncio.run(answer())
    held = [data for name, data in writes if name == f"{TH.PLANNER}{TH.HELD}"]
    [turn] = [r for r in _thread(d) if r["role"] == "planner"]
    assert "The admin page takes" in held[-1] and "shadow steer log in with" in held[-1] and turn["state"] == "done"
    assert not [data for _name, data in writes if "Summer2026" in data]
    assert "Summer2026" not in json.dumps(turn)


def test_on_a_secret_gated_type_a_turn_is_cut_where_it_took_a_message_in_its_words_as_they_are_stored(tmp_path):
    d = lab(tmp_path, hosts=(SI,), type_="client", mode="supervised")
    said = PT.turn_record(d, "handback", [])
    asked = TH.post(d, "operator", "what now?")
    said.on_event(SessionEvent("text", f"The admin page takes {LEAKED} as its login."))
    _chip(said, "ledger_view", "brief")
    said.take()
    said.on_event(SessionEvent("text", "Next is the export."))
    said.flush()
    before, after = PT.parts(TH.record(d, TH.PLANNER, said.mid) or {})
    assert "Summer2026" not in str(before) and before["text"].endswith("as its login.")
    assert (after["said"], after["text"], after["tools"]) == ([asked["id"]], "Next is the export.", [])


def test_a_turn_whose_record_met_a_failing_index_write_leaves_none_pending_and_its_message_waiting(
        tmp_path, monkeypatch):
    """A record left pending would have no writer to end it."""
    _root, d, _st = _lab(tmp_path)
    asked = TH.post(d, "operator", "what now?") or {}
    _index_fails_once(monkeypatch)
    assert PT.turn_record(d, W.SAID, [], said=[asked["id"]], outside=True).mid == ""
    assert [r["role"] for r in _thread(d)] == ["operator"]
    assert [m["id"] for m in TH.waiting(_thread(d))] == [asked["id"]]


def test_a_write_fails_once_the_threads_lock_stayed_held_past_its_wait_and_the_next_one_lands(tmp_path, monkeypatch):
    """The write gives up with an `OSError`; a turn whose record that was writes none."""
    _root, d, _st = _lab(tmp_path)
    TH.post(d, "operator", "first")
    monkeypatch.setattr(TH, "LOCK_WAIT_S", 0.05)
    ended: list[object] = []

    def write() -> None:
        try:
            ended.append(TH.post(d, "operator", "second"))
        except OSError as e:
            ended.append(e)
        ended.append(PT.turn_record(d, "host", []).mid)
    holder = os.open(d / THREADS_DIR / TH.LOCK, os.O_RDWR)
    try:
        fcntl.flock(holder, fcntl.LOCK_EX)
        writer = threading.Thread(target=write, daemon=True)
        writer.start()
        writer.join(10)
        assert not writer.is_alive()
    finally:
        os.close(holder)
    assert isinstance(ended[0], OSError) and ended[1] == ""
    TH.post(d, "operator", "third")
    assert [r["text"] for r in _thread(d)] == ["first", "third"]


def test_a_write_that_fails_raises_at_a_flush_and_is_logged_at_the_end(tmp_path, monkeypatch, caplog):
    _root, d, _st = _lab(tmp_path)

    def failing(*a, **kw):
        raise OSError("disk full")

    async def answer() -> None:
        said = PT.turn_record(d, "host", [])
        monkeypatch.setattr(TH, "update", failing)
        said.on_event(SessionEvent("text", "Reading"))
        with pytest.raises(OSError, match="disk full"):
            said.flush()
        with caplog.at_level(logging.WARNING, logger=AN.__name__):
            await said.end(state="done")
    asyncio.run(answer())
    assert "disk full" in caplog.text and _thread(d)[0]["state"] == "pending"


def test_a_turn_cancelled_once_its_final_write_is_queued_ends_done_in_the_file(tmp_path, monkeypatch):
    _root, d, _st = _lab(tmp_path)
    entered, go, real = threading.Event(), threading.Event(), TH.update

    def held(*a, **kw):
        entered.set()
        assert go.wait(10)
        return real(*a, **kw)

    async def cut() -> bool:
        said = PT.turn_record(d, "host", [])
        monkeypatch.setattr(TH, "update", held)
        ending = asyncio.create_task(said.end(state="done", text="Read."))
        assert await asyncio.to_thread(entered.wait, 10)
        ending.cancel()
        for _ in range(3):
            await asyncio.sleep(0)                              # the cancel reaches the turn while its write is held
        waited = not ending.done()
        go.set()
        with pytest.raises(asyncio.CancelledError):
            await ending
        return waited
    assert asyncio.run(cut())
    [turn] = _thread(d)
    assert (turn["state"], turn["text"]) == ("done", "Read.")


def test_an_answers_write_after_its_record_was_ended_interrupted_changes_nothing(tmp_path):
    _root, d, _st = _lab(tmp_path)

    async def late() -> None:
        said = PT.turn_record(d, "host", [])
        TH.interrupt(d, TH.PLANNER, PT.INTERRUPTED)
        said.on_event(SessionEvent("tool_call", "mcp__magi__ledger_view", {"input": {"lens": "brief"}}))
        await said.end(state="done", text="Read.")
    asyncio.run(late())
    [turn] = _thread(d)
    assert (turn["state"], turn["error"], turn["tools"]) == ("error", PT.INTERRUPTED, [])


def test_a_card_proposed_for_an_answer_ended_meanwhile_is_not_stored(tmp_path):
    """Nothing the operator could click is left on an answer whose writer is gone."""
    _root, d, _st = _lab(tmp_path)
    card = {"slug": "hold", "args": {"target": SI}, "level": "none"}

    async def proposed() -> tuple[dict | None, dict | None]:
        live = PT.turn_record(d, "host", [])
        kept = TH.add_proposal(d, live.tid, live.mid, card, if_pending=True)
        TH.interrupt(d, TH.PLANNER, PT.INTERRUPTED)
        return kept, TH.add_proposal(d, live.tid, live.mid, card, if_pending=True)
    kept, late = asyncio.run(proposed())
    assert kept is not None and late is None
    assert [p["id"] for p in _thread(d)[0]["proposals"]] == [kept["id"]]


def test_the_planners_thread_has_its_index_entry_before_its_first_record_is_written(tmp_path, monkeypatch):
    """Never a record without the thread's change counter."""
    _root, d, _st = _lab(tmp_path)

    def failing(*a, **kw):
        raise OSError("disk full")
    monkeypatch.setattr(TH, "write_private", failing)
    with pytest.raises(OSError, match="disk full"):
        TH.post(d, "change", "Standing order O-1 recorded", seq=1, change="order")
    assert TH.get(d, TH.PLANNER) is not None and _thread(d) == []
