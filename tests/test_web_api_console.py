"""The client's console resources (`web/api/console.py`): the planner's thread, a message, the stream of the turn
that takes it and the stream's framing. Fake runtimes, the real ledger and web app; no model, no Docker."""
import asyncio
import json
import re
import threading

import pytest
from fixtures.assistant import ANSWER, ScriptedRt, propose, read
from fixtures.core import Core
from fixtures.engyaml import saved_anew
from fixtures.fake_docker import Client, MemoryRunner
from fixtures.ledger_seed import hops
from fixtures.runtime import fake_hub  # noqa: F401  (autouse: an in-memory hub serves the tools)
from fixtures.tuned import tuned
from fixtures.web import ENG, command, pod_status_is, seed_bounty, seeded_client, signed_in, stream_events
from fixtures.web_console import (
    SECRET,
    _answered,
    _client,
    _say,
    _send,
    _stream_of,
    _thread,
    _whole,
    planner_session_in_shadow,
)
from typer.testing import CliRunner

from magi.cli.main import app
from magi.commands.runs import TURNS_FILE, RunManager
from magi.config.paths import harness_path
from magi.config.schema import HarnessConfigError, HarnessFile
from magi.coordinator import turns as TU
from magi.engagement import threads as TH
from magi.engagement.layout import THREADS_DIR, release_turn_lock, take_turn_lock
from magi.runtime.base import DriverError
from magi.state import EventStore
from magi.web import assistant as WA
from magi.web import logview as LV


def _held_propose(gate: threading.Event, *lines: str):
    """A scripted turn that waits for `gate`, then proposes `lines` and answers."""
    inner = propose(*lines)

    async def step(ctx, text, emit):
        while not gate.is_set():
            await asyncio.sleep(0.01)
        return await inner(ctx, text, emit)
    return step


# ---------------------------------------------------------------- threads and messages
def test_a_turns_stream_gives_its_chips_cards_and_text_then_done_and_a_finished_one_done_at_once(tmp_path, monkeypatch):
    planner_session_in_shadow()
    gate = threading.Event()
    real = WA._record

    def read(d, tid: str, mid: str) -> dict | None:
        got = real(d, tid, mid)
        if got is not None and got.get("state") == "pending":
            gate.set()                                  # the stream holds the record pending: the turn goes on
        return got
    monkeypatch.setattr(WA, "_record", read)
    rt = ScriptedRt({"opus": _held_propose(gate, "/hold 10.0.0.5")})
    c, _root, d = _client(tmp_path, rt)
    with c:
        tid = _thread(c)
        pending = _send(c, tid, "what should I do?")
        assert (pending["role"], pending["state"], pending["text"], pending["proposals"]) == ("planner", "pending", "", [])
        events = stream_events(c, _stream_of(tid, pending))
        again = stream_events(c, _stream_of(tid, pending))
    assert [k for k, _ in events] == ["tool", "proposal", "text", "done"], events
    assert [data["label"] for k, data in events if k == "tool"] == ["propose /hold 10.0.0.5"]
    [card] = [data for k, data in events if k == "proposal"]
    assert (card["line"], card["slug"], card["level"], card["state"]) == ("/hold 10.0.0.5", "hold", "none", "open")
    assert card["why"] == "because /hold 10.0.0.5" and "args" not in card          # the stored arguments never leave
    done = events[-1][1]
    assert (done["state"], done["text"], done["proposals"]) == ("done", "Proposed.", [card])
    assert done["tools"] == _answered(d, tid)["tools"] == ["propose /hold 10.0.0.5"]
    assert [k for k, _ in again] == ["done"] and again[0][1] == done


def test_an_empty_message_is_refused_and_records_nothing(tmp_path):
    planner_session_in_shadow()
    rt = ScriptedRt()
    c, _root, d = _client(tmp_path, rt)
    with c:
        empty = c.post(f"{ENG}/threads/{TH.PLANNER}/messages", json={"text": "  "})
    assert empty.status_code == 400 and empty.json() == {"ok": False, "error": TU.EMPTY}
    assert TH.records(d, TH.PLANNER) == [] and rt.calls == []


def test_a_web_started_on_a_harness_yaml_that_does_not_load_refuses_a_message_and_a_start_with_the_files_error(tmp_path, monkeypatch):
    """The refusal (409) is the file's rejection, not that the planner's session is off, and the Settings page and the
    run itself say it too; nothing is written, no runtime is made and no run is launched."""
    path = harness_path()
    path.write_text(path.read_text() + "\nnot_a_harness_key: 1\n")
    with pytest.raises(HarnessConfigError) as rejected:
        HarnessFile(path).current()
    made: list[ScriptedRt] = []
    started: list[str] = []
    monkeypatch.setattr(RunManager, "start", lambda self, eng_dir, **_kw: started.append(eng_dir))
    pod_status_is(monkeypatch, {"status": "running"})

    def runtime() -> ScriptedRt:
        made.append(ScriptedRt())
        return made[-1]
    c, _root, d = seeded_client(tmp_path, browser=True, runs=Core(runtime))
    with c:
        settings = c.get("/api/settings/roles").json()
        start = command(c, "start")
        shown = c.get(f"{ENG}/threads/{TH.PLANNER}").json()
        sent = c.post(f"{ENG}/threads/{TH.PLANNER}/messages", json={"text": "what now?"})
        answered = c.post(f"{ENG}/threads/{TH.PLANNER}/answer")
    why = str(rejected.value)
    assert "not_a_harness_key" in why and why != WA.PLANNER_OFF
    assert (shown["takes"], shown["why"]) == (False, why)
    for refused in (sent, answered):
        assert (refused.status_code, refused.json()["error"]) == (409, why)
    ran = CliRunner().invoke(app, ["run", "-d", str(d)])
    assert ran.exit_code == 2 and start.status_code == 409
    assert all("not_a_harness_key" in said for said in (settings["cfg_error"], start.json()["error"], ran.output))
    assert TH.records(d, TH.PLANNER) == [] and made == started == []


def test_an_assistants_text_reaches_the_client_only_as_sanitised_markdown(tmp_path):
    """`docs/security.md`: the output of `md()` is sanitised before it reaches a page. The client shows an answer only
    through its `html`: no script, no event handler, no remote image, no `javascript:` link."""
    planner_session_in_shadow()
    evil = ("**bold** <script>alert(1)</script> <img src=x onerror=alert> ![t](http://evil.example/t.png) "
            "[click](javascript:void) [fine](https://example.org/x)")
    rt = ScriptedRt({"opus": evil})
    c, _root, _d = _client(tmp_path, rt)
    with c:
        tid = _thread(c)
        done = _say(c, tid, "show me")[-1][1]
        [read] = _whole(c, tid, done["id"])
    for html in (done["html"], read["html"]):
        assert "<strong>bold</strong>" in html and 'href="https://example.org/x"' in html
        assert "<script" not in html and "javascript:" not in html and "evil.example" not in html
        assert not re.search(r"<[^>]*\bon\w+\s*=", html), html               # no tag carries an event handler
    assert read["text"] == evil                                      # the text as stored: never shown as markup


def test_a_record_the_thread_does_not_hold_and_a_thread_that_is_not_the_planners_are_404(tmp_path):
    """A stream or a read of a record the thread does not hold, or of none, is a 404, and so is every route of another
    thread, a file of that name in the engagement's threads or not: nothing there is read or written."""
    c, _root, d = _client(tmp_path, ScriptedRt())
    TH.post(d, "change", "Standing order O-1 recorded")
    other = d / THREADS_DIR / "0a1b2c3d.jsonl"
    other.write_text(text := '{"id": "deadbeef", "role": "operator", "text": "hi", "ts": "2026-10-08T00:00:00Z"}\n')
    with c:
        for path in (f"{TH.PLANNER}/stream?m=deadbeef", f"{TH.PLANNER}/stream", f"{TH.PLANNER}/deadbeef", "0a1b2c3d",
                     "0a1b2c3d/deadbeef", "0a1b2c3d/stream?m=deadbeef"):
            assert c.get(f"{ENG}/threads/{path}").status_code == 404, path
        for path in ("messages", "proposals/deadbeef/approve", "proposals/deadbeef/dismiss"):
            assert c.post(f"{ENG}/threads/0a1b2c3d/{path}", json={"text": "hi"}).status_code == 404, path
    assert other.read_text() == text


def test_a_turns_stream_whose_thread_file_is_deleted_ends_with_an_error_saying_the_message_is_gone(tmp_path, monkeypatch):
    """A planner's turn in flight (its writer holds the turn lock) whose thread's file is deleted once its stream has
    read the record: the stream sends one `error`, the message gone, and ends."""
    c, _root, d = _client(tmp_path, ScriptedRt())
    turn = TH.post(d, "planner", "", state="pending")
    assert turn is not None
    real = WA._record

    def read_then_deleted(eng_dir, tid: str, mid: str) -> dict | None:
        got = real(eng_dir, tid, mid)
        (eng_dir / THREADS_DIR / f"{tid}.jsonl").unlink(missing_ok=True)
        return got
    monkeypatch.setattr(WA, "_record", read_then_deleted)
    events: list[list[tuple[str, dict]]] = []
    lock = take_turn_lock(d)
    assert lock is not None
    try:
        stream = threading.Thread(target=lambda: events.append(stream_events(c, _stream_of(TH.PLANNER, turn))),
                                  daemon=True)
        stream.start()
        stream.join(10)
    finally:
        release_turn_lock(lock)
    assert [[k for k, _ in e] for e in events] == [["error"]]


# ---------------------------------------------------------------- the planner's session and its binding chain
def test_the_planners_session_is_resumed_for_each_message(tmp_path):
    """The planner's thread holds one session: the second message's turn resumes the one the first opened and reads
    the message, never the thread's summary."""
    planner_session_in_shadow()
    rt = ScriptedRt()
    c, _root, d = _client(tmp_path, rt)
    with c:
        tid = _thread(c)
        _say(c, tid, "what is going on?")
        _say(c, tid, "and now?")
    assert rt.calls == [("opus", None), ("opus", "sess-1")]
    assert "what is going on?" not in rt.texts[1] and "and now?" in rt.texts[1]
    assert [r["role"] for r in TH.records(d, tid)] == ["operator", "planner", "operator", "planner"]
    assert (_answered(d, tid)["text"], _answered(d, tid)["state"]) == (ANSWER, "done")


def test_an_edit_of_harness_yaml_reaches_the_next_message_without_a_restart(tmp_path):
    planner_session_in_shadow()
    rt = ScriptedRt(harness=harness_path())
    c, _root, _d = _client(tmp_path, rt)
    with c:
        tid = _thread(c)
        _say(c, tid, "what is going on?")
        with saved_anew(harness_path()) as doc:
            doc["roles"]["planner"]["binding"] = "ds-flash"
        _say(c, tid, "and now?")
    assert [b for b, _ in rt.calls] == ["opus", "ds-flash"]


def test_a_planners_session_that_cannot_be_resumed_is_followed_by_a_fresh_one_primed_with_the_threads_summary(
        tmp_path):
    planner_session_in_shadow()
    rt = ScriptedRt()
    c, _root, d = _client(tmp_path, rt)
    with c:
        tid = _thread(c)
        _say(c, tid, "first question about the gate")
        rt.lost.add("sess-1")
        done = _say(c, tid, "second question")[-1][1]
    assert rt.calls == [("opus", None), ("opus", "sess-1"), ("opus", None)]
    primed = rt.texts[-1]
    assert "first question about the gate" in primed and ANSWER[:20] in primed
    with EventStore(d, readonly=True) as st:
        assert done["state"] == "done" and (st.log.last("planner.turn") or {}).get("session_id") == "sess-2"


def test_a_message_s_tool_calls_stop_at_its_turns_budget(tmp_path):
    """`turns.MESSAGE_CALLS` is the cap of one message's turn: past it a call is refused."""
    planner_session_in_shadow()
    seen: list[str] = []
    rt = ScriptedRt({"opus": propose("/hold 10.0.0.5", "/hold 10.0.0.5", seen=seen)})
    c, _root, _d = _client(tmp_path, rt)
    tuned("coordinator.turns.MESSAGE_CALLS", 1)
    with c:
        _say(c, _thread(c), "what should I do?")
    assert not seen[0].startswith("REFUSED:") and seen[1].startswith("REFUSED:")


def test_on_a_secret_gated_type_the_assistant_reads_a_file_as_it_is_and_what_the_thread_stores_is_redacted(tmp_path):
    """`docs/security.md`: on a secret-gated engagement the assistant reads a file as it is, and every text a thread
    record carries passes `redact_secret_text`."""
    planner_session_in_shadow()
    root, d = seed_bounty(tmp_path)
    (d / "evidence").mkdir(exist_ok=True)
    (d / "evidence" / "leak.txt").write_text(f"found {SECRET} on the admin page\n")
    seen: list[str] = []
    rt = ScriptedRt({"opus": read("evidence/leak.txt", seen, answer=f"The leak shows {SECRET}.")})
    base = "/api/e/bugbounty/prog"
    with signed_in(root, runs=Core(rt)) as c:
        tid = _thread(c, base)
        done = _say(c, tid, f"is {SECRET} still valid?", base)[-1][1]
    assert "Hunter2Secret" in seen[0]
    assert "Hunter2Secret" not in done["text"] and "Hunter2Secret" not in done["html"]
    assert all("Hunter2Secret" not in r["text"] for r in TH.records(d, tid))
    assert "Hunter2Secret" not in (d / "threads" / f"{tid}.jsonl").read_text()
    assert "Hunter2Secret" not in rt.texts[0]


def test_a_failing_binding_moves_the_turn_to_the_next_with_one_fallback_hop_and_a_note(tmp_path):
    planner_session_in_shadow()
    rt = ScriptedRt({"opus": RuntimeError("the turn\nended on a malformed tool call")})
    c, _root, d = _client(tmp_path, rt)
    with c:
        tid = _thread(c)
        done = _say(c, tid, "status?")[-1][1]
        [read_back] = _whole(c, tid, done["id"])
    rec = _answered(d, tid)
    assert rec["binding"] == "mistral-large" and rec["state"] == "done"
    assert "opus" in rec["note"] and "malformed tool call" in rec["note"]
    assert (done["binding"], done["note"]) == (rec["binding"], rec["note"])
    assert read_back["binding"] == "mistral-large"
    assert hops(EventStore(d, readonly=True)) == [("fallback", "opus", "mistral-large")]
    logged = (d / TURNS_FILE).read_text()
    assert logged.count("hop fallback") == 1 and "malformed tool call" in logged.split("hop fallback")[1]


def test_no_binding_answering_ends_the_turn_with_every_bindings_failure(tmp_path):
    planner_session_in_shadow()
    runner = MemoryRunner()
    rt = ScriptedRt({"opus": DriverError("planner turn on opus ended without an answer (billing: 402 API budget "
                                         "exhausted)"), "mistral-large": ""}, client=Client(lambda name: runner))
    c, _root, d = _client(tmp_path, rt)
    with c:
        tid = _thread(c)
        events = _say(c, tid, "status?")
    rec = _answered(d, tid)
    assert rec["state"] == "error" and rec["binding"] is None and "opus" in rec["error"] and "mistral-large" in rec["error"]
    assert events[-1][0] == "done" and events[-1][1]["state"] == "error" and "mistral-large" in events[-1][1]["error"]
    assert json.loads(runner.files["/var/lib/magi/runner-state.json"])["cooling"]["anthropic"]["cause"] == "billing"


def test_sse_data_is_one_data_field_per_line_then_a_blank_line():
    """The framing of each server-sent event of the live log's stream."""
    def event_data(message: str) -> str:               # what EventSource's `event.data` is: the `data` fields joined by LF
        assert message.endswith("\n\n")
        return "\n".join(ln[len("data: "):] for ln in message[:-2].split("\n"))
    assert LV.sse_data("<div>x</div>") == "data: <div>x</div>\n\n"
    assert LV.sse_data("a\nb") == "data: a\ndata: b\n\n"
    assert LV.sse_data("a\r\nb") == "data: a\ndata: b\n\n"
    assert LV.sse_data("a\rb") == "data: a\ndata: b\n\n"
    assert LV.sse_data("a\n") == "data: a\ndata: \n\n"
    for text in ("<div>x</div>", "a\nb", "a\r\nb\rc\n"):
        assert event_data(LV.sse_data(text)) == text.replace("\r\n", "\n").replace("\r", "\n")
