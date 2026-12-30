"""The operator's messages to the planner's thread, which is their queue: each is answered once, by a turn of the
planner's session with no directive, in the live run or else in a `magi turns` process, and the cards it proposes."""
import asyncio
import contextlib
import sys
import threading
from typing import Any

import pytest
from fixtures import planner_messages as PM
from fixtures.assistant import ScriptedRt, called, propose
from fixtures.coordinator import (
    SI,
    shadow_coordinator,
    woken,
)
from fixtures.core import Core
from fixtures.engyaml import saved_anew
from fixtures.frozen import REPO
from fixtures.heartbeat import held_turn
from fixtures.ledger_seed import row_of, seed, turned
from fixtures.planner_messages import ASKED, BASE, _done, _ledger_turns, _nudged, _said, _send, _turns
from fixtures.runtime import fake_hub  # noqa: F401  (autouse: an in-memory hub serves the tools)
from fixtures.web import in_shadow, planner_lab, seed_bounty, signed_in, stream_events
from fixtures.web_console import _turn_of

from magi.cli.run_cmd import run_planner
from magi.commands import runs as R
from magi.coordinator import answer as AN
from magi.coordinator import thread as PT
from magi.coordinator import turns as TU
from magi.coordinator.commands import SAID, nudge, take_commands
from magi.coordinator.planner import LlmPlanner
from magi.engagement import threads as TH
from magi.engagement.layout import THREADS_DIR
from magi.mcp.worker import build_worker_mcp
from magi.runtime.base import SessionEvent
from magi.state import EventStore
from magi.state import lifecycle as LC
from magi.state import standing as SD
from magi.state import wakes as W
from magi.web import assistant as WA

shadow_lab = PM.shadow_lab  # the shared fixture of fixtures.planner_messages, named here for pytest

OTHER = "10.0.0.6"


ORDER = "work the admin API before the login page"
LEAKED = "password: Summer2026!"


def _approve(web, pid: str, base: str = BASE):
    """The card route's answer to approving card `pid` of the planner's thread."""
    return web.post(f"{base}/threads/{TH.PLANNER}/proposals/{pid}/approve", json={})


def _cards(d) -> list[dict]:
    """Every card the planner's thread holds, of any record."""
    return [p for r in TH.records(d, TH.PLANNER) for p in r.get("proposals") or []]


def test_a_message_with_no_run_is_answered_by_the_magi_turns_process_the_web_starts(shadow_lab, monkeypatch):
    """The process is the real subcommand: no reading takes it for a run, and it ends by itself."""
    root, d, st = shadow_lab
    seed(st, SI)
    monkeypatch.setattr(R, "magi_argv", lambda: [sys.executable, str(REPO / "tests/fixtures/magi_turns.py")])
    runs = R.RunManager(container=None)
    with signed_in(root, runs=runs) as web:
        sent = web.post(f"{BASE}/threads/{TH.PLANNER}/messages", json={"text": ASKED}).json()
        at_work, live = runs.processes(), runs.live(d)
        [turn] = web.post(f"{BASE}/threads/{TH.PLANNER}/answer").json()["messages"]
        done = _done(web, turn)
        approved = _approve(web, done["proposals"][0]["id"])
        ended = runs.answers[str(d.resolve())].ended.result(20)
    assert [m["role"] for m in sent["messages"]] == ["operator"] and turn["said"] == [sent["messages"][0]["id"]]
    assert [(p.verb, p.eng) for p in at_work] == [(f"turns -d {d.resolve()}", None)] and live is None
    assert (done["state"], done["text"], done["outside"]) == ("done", "Held, once you approve.", True)
    assert approved.status_code == 200 and [c["state"] for c in _cards(d)] == ["approved"]
    assert ended == 0 and runs.processes() == []
    assert (d / R.TURNS_FILE).read_text().splitlines()[1].endswith(f"turns -d {d.resolve()}")


def test_with_no_run_a_message_is_answered_by_one_turn_served_no_directive_and_journaling_none(
        shadow_lab):
    """A directive the model's session remembers is refused before any hook; `picture` is still served."""
    root, d, st = shadow_lab
    seed(st, SI)
    seen: dict[str, Any] = {}

    async def step(ctx, text, emit):
        seen["tools"], seen["prompt"] = set(ctx.tools), text
        with contextlib.suppress(Exception):        # the hub's refusal of a tool it does not serve
            seen["steer"] = await build_worker_mcp(ctx).call_tool("steer", {"row": SI, "text": "the API first"})
        return await called(("picture", {"text": "the API first"}), answer="The API routes are next.")(ctx, text, emit)
    rt = ScriptedRt({"opus": step}, cost=0.5)
    with signed_in(root, runs=Core(rt)) as web:
        sent = _send(web, ASKED)
        [message] = sent["messages"]
        done = _done(web, _turn_of(web, TH.PLANNER, message["id"], BASE))
    assert (sent["by"], message["role"], done["cause"], done["said"], done["outside"]) == (
        "outside", "operator", W.SAID, [message["id"]], True)
    assert (done["state"], done["text"], done["picture"]) == ("done", "The API routes are next.", True)
    assert not seen["tools"] & TU.DIRECTIVES and {"picture", "ledger_view", "read_source_file"} <= seen["tools"]
    assert "steer" not in seen and ASKED in seen["prompt"] and TU.OUTSIDE[0] in seen["prompt"]
    with EventStore(d, readonly=True) as ro:
        assert [e for e in ro.log.events(0, ["journal"]) if e["category"] == "planner"] == []
        assert [t["cause"] for t in ro.log.events(0, [W.TURN])] == [W.SAID]
        assert [(p["actor"], p["text"]) for p in ro.log.events(0, [W.PICTURE])] == [("planner", "the API first")]
        assert {r["worker_id"] for r in ro.runs.usage_rows() if r["role"] == "planner"} == {W.usage_worker(W.SAID)}


def test_with_no_run_and_the_session_on_direct_a_turn_holds_no_directive_and_records_none(tmp_path, harness_yaml):
    root, d, st = planner_lab(tmp_path, SI)
    seed(st, SI)
    with saved_anew(harness_yaml) as doc:
        doc.setdefault("coordinator", {}).update(planner_session="direct", planner_directs=["queue"])
    seen: dict[str, Any] = {}

    async def step(ctx, text, emit):
        seen["tools"] = set(ctx.tools)
        with contextlib.suppress(Exception):        # the hub's refusal of a tool it does not serve
            seen["queue"] = await build_worker_mcp(ctx).call_tool("queue", {"rows": [SI], "reason": "the one host"})
        return "The host is next."
    rt = ScriptedRt({"opus": step})
    with signed_in(root, runs=Core(rt)) as web:
        done = _said(web, ASKED)
    assert (done["state"], done["outside"], done["directives"]) == ("done", True, [])
    assert not seen["tools"] & TU.DIRECTIVES and "queue" not in seen
    with EventStore(d, readonly=True) as ro:
        assert ro.log.events(0, ["coverage.queue"]) == []
        assert [e for e in ro.log.events(0, ["journal"]) if e["category"] == "planner"] == []


def test_a_message_sent_while_a_turn_answers_waits_and_the_next_turn_answers_it_once(shadow_lab):
    root, d, _st = shadow_lab
    entered, go, second, prompts = threading.Event(), threading.Event(), threading.Event(), []

    async def step(_ctx, text, _emit):
        prompts.append(text)
        if len(prompts) == 1:
            entered.set()
            assert await asyncio.to_thread(go.wait, 10)         # the first turn runs until the second message is in
        else:
            second.set()
        return f"Answer {len(prompts)}."
    rt = ScriptedRt({"opus": step})
    with signed_in(root, runs=Core(rt)) as web:
        first = _send(web, "first question")
        assert entered.wait(10)
        later = _send(web, "second question")
        go.set()
        _done(web, _turns(d)[0])
        assert second.wait(10)
        _done(web, _turns(d)[1])
    asked, answered = first["messages"][0], later["messages"][0]
    assert [m["role"] for m in later["messages"]] == ["operator"] and later["by"] == "outside"
    assert [(t["said"], t["state"]) for t in _turns(d)] == [([asked["id"]], "done"), ([answered["id"]], "done")]
    assert "second question" in prompts[1] and "first question" not in prompts[1] and len(prompts) == 2
    assert [t["cause"] for t in _ledger_turns(d)] == [W.SAID, W.SAID]


def test_a_message_sent_as_a_turn_reads_the_thread_is_in_the_record_of_the_turn_that_answers_it(shadow_lab, monkeypatch):
    """One sent just before the thread is read is the first turn's, one sent just after it the next turn's."""
    _root, d, st = shadow_lab
    sent, read = [TU.take(d, "first question")["id"]], TH.read

    def reading(*a):
        if len(sent) > 1:
            return read(*a)
        sent.append(TU.take(d, "just before")["id"])
        got = read(*a)
        sent.append(TU.take(d, "just after")["id"])
        return got
    monkeypatch.setattr(TH, "read", reading)
    planner = LlmPlanner(ScriptedRt(), d)
    for _ in range(2):
        turned(planner, st, TU.Said())
    at = {e["id"]: e["seq"] for e in st.log.events(0, [TU.MESSAGE])}
    assert [t["said"] for t in _turns(d)] == [sent[:2], sent[2:]]
    assert [[m["at"] for m in t["messages"]] for t in _ledger_turns(d)] == [[at[x] for x in sent[:2]], [at[sent[2]]]]


@pytest.mark.parametrize("when", ["claim", "answer"])
def test_a_command_run_after_a_messages_turn_read_the_thread_is_read_once_by_the_next_resumed_turn(
        shadow_lab, monkeypatch, when):
    """The command is stamped before the turn began, and its record stands before the turn's in the thread."""
    root, d, _st = shadow_lab
    prompts: list[str] = []

    def typed() -> None:
        with monkeypatch.context() as m:
            m.setattr(TH, "utc_stamp", lambda: "2000-01-01T00:00:00Z")
            TH.record_command(d, f"/hold {SI}", f"{SI} is held", ok=True)
    real = TH.begin

    def begin(*a, **kw):
        if when == "claim" and not prompts:
            typed()
        return real(*a, **kw)
    monkeypatch.setattr(TH, "begin", begin)

    def step(_ctx, text, _emit):
        prompts.append(text)
        if when == "answer" and len(prompts) == 1:
            typed()
        return f"Answer {len(prompts)}."
    rt = ScriptedRt({"opus": step})
    with signed_in(root, runs=Core(rt)) as web:
        for text in ("first question", "second question", "third question"):
            _said(web, text)
    assert [r["role"] for r in TH.records(d, TH.PLANNER)] == [
        "operator", "command", "result", "planner", "operator", "planner", "operator", "planner"]
    assert rt.calls == [("opus", None), ("opus", "sess-1"), ("opus", "sess-1")]     # each turn after the first resumed
    assert [p.count(f"/hold {SI}") for p in prompts] == [0, 1, 0]
    assert [p.count(f"{SI} is held") for p in prompts] == [0, 1, 0]


def test_with_the_session_off_a_message_is_refused_untouched_and_a_typed_line_makes_the_planners_thread(tmp_path):
    """No runtime is made. A `/` line typed there runs all the same."""
    root, d, st = planner_lab(tmp_path, SI)
    seed(st, SI)
    made: list[ScriptedRt] = []

    def runtime() -> ScriptedRt:
        made.append(ScriptedRt())
        return made[-1]
    with signed_in(root, runs=Core(runtime)) as web:
        sent = web.post(f"{BASE}/threads/{TH.PLANNER}/messages", json={"text": ASKED})
        untouched = not (d / THREADS_DIR).exists()
        typed = web.post(f"{BASE}/console", json={"text": f"/hold {SI}", "thread": TH.PLANNER}).json()
        shown = web.get(f"{BASE}/threads/{TH.PLANNER}").json()
    recs = TH.records(d, TH.PLANNER)
    assert (sent.status_code, sent.json()["error"]) == (409, WA.PLANNER_OFF) and untouched and made == []
    assert typed["ok"] is True and [(r["role"], r["id"]) for r in recs] == [
        (m["role"], m["id"]) for m in typed["messages"]]
    assert [r["role"] for r in recs] == ["command", "result"] and TH.get(d, TH.PLANNER) is not None
    assert (shown["takes"], shown["why"]) == (False, sent.json()["error"])


def test_a_message_left_when_its_run_was_killed_is_answered_by_the_next_run_and_with_no_run_by_the_answer_route(
        shadow_lab):
    """The next run answers at its first look at the thread, before it reads the nudge."""
    root, d, _st = shadow_lab
    left = TH.post(d, "operator", "first question") or {}
    nudge(d, SAID)
    c = shadow_coordinator(d, LlmPlanner(ScriptedRt(), d))
    try:
        asyncio.run(woken(c))
        first_look = [t["said"] for t in _turns(d)]
        asyncio.run(_nudged(c))
    finally:
        c.close()
    later = TH.post(d, "operator", "second question") or {}
    rt = ScriptedRt()
    with signed_in(root, runs=Core(rt)) as web:
        answered = web.post(f"{BASE}/threads/{TH.PLANNER}/answer").json()
        _done(web, answered["messages"][0])
    assert first_look == [[left["id"]]] and take_commands(d) == ""
    assert [(t["said"], t["state"], t.get("outside")) for t in _turns(d)] == [
        ([left["id"]], "done", None), ([later["id"]], "done", True)]
    assert [t["cause"] for t in _ledger_turns(d)] == [W.SAID, W.SAID]


def test_a_turn_whose_process_died_ends_interrupted_when_read_and_its_message_waits_for_the_answer_route(shadow_lab):
    """A pending record with no holder of the turn lock is ended at the web's first read, which frees the message."""
    root, d, _st = shadow_lab
    message = TH.post(d, "operator", ASKED) or {}

    async def died() -> str:
        said = PT.turn_record(d, W.SAID, [], said=[message["id"]], outside=True)
        said.on_event(SessionEvent("tool_call", "mcp__magi__ledger_view", {"input": {"lens": "brief"}}))
        said.flush()
        return said.mid
    mid = asyncio.run(died())
    rt = ScriptedRt()
    with signed_in(root, runs=Core(rt)) as web:
        events = stream_events(web, f"{BASE}/threads/{TH.PLANNER}/stream?m={mid}")
        [turn] = web.post(f"{BASE}/threads/{TH.PLANNER}/answer").json()["messages"]
        _done(web, turn)
        again = web.post(f"{BASE}/threads/{TH.PLANNER}/answer").json()
    assert events[-1][0] == "done" and (events[-1][1]["state"], events[-1][1]["error"]) == ("error", PT.INTERRUPTED)
    assert turn["said"] == [message["id"]] and again["messages"] == [] and len(rt.calls) == 1
    assert [(t["id"], t["state"]) for t in _turns(d)] == [(mid, "error"), (turn["id"], "done")]


def test_a_run_starting_while_a_turn_holds_the_turn_lock_yields_to_it_and_loses_no_message_and_no_wake(tmp_path):
    """The run leaves the turn's record alone and runs none itself until the lock is free."""
    _root, d, st = planner_lab(tmp_path, SI)
    first = TH.post(d, "operator", "first question") or {}
    rt = ScriptedRt()
    with contextlib.ExitStack() as held:
        held.enter_context(held_turn(d))

        async def outside() -> str:
            return PT.turn_record(d, W.SAID, [], said=[first["id"]], outside=True).mid
        mid = asyncio.run(outside())
        second = TH.post(d, "operator", "second question") or {}
        seed(st, SI)
        woke = st.state["last_seq"]                             # the waking record's ledger position
        asyncio.run(PT.end_left(d))                             # the run's start
        c = shadow_coordinator(d, LlmPlanner(rt, d))
        try:
            asyncio.run(woken(c))
            yielded = (TH.record(d, TH.PLANNER, mid) or {}).get("state"), list(rt.calls), _ledger_turns(d)
            TH.update(d, TH.PLANNER, mid, state="done", text="Answered.")      # that turn ends, then lets go
            held.close()
            asyncio.run(woken(c))
            asyncio.run(woken(c))
        finally:
            c.close()
    assert yielded == ("pending", [], [])
    assert [(t["said"], t["state"]) for t in _turns(d)] == [([first["id"]], "done"), ([second["id"]], "done")]
    assert [(t["cause"], t["records"], t["read_to"] >= woke) for t in _ledger_turns(d)] == [(W.SAID, 1, True)]
    assert f"#{woke} " in rt.texts[0]
    with EventStore(d, readonly=True) as ro:
        assert TU.pending(ro) is None


def test_with_no_run_a_card_proposed_in_a_messages_turn_is_stored_after_its_chip_and_its_approval_runs_it(
        shadow_lab, monkeypatch):
    """The chip's write is held until another is queued behind it. A picture reset is one no card may hold."""
    root, d, st = shadow_lab
    seed(st, SI)
    hold, queued, chipped = threading.Event(), [], []
    update, add_proposal, writer = TH.update, TH.add_proposal, AN.WRITER

    def held_update(*a, **kw):
        if any(t.startswith("propose") for t in kw.get("tools") or []):
            assert hold.wait(10)
        return update(*a, **kw)

    class Counted:
        def submit(self, fn, *a):
            queued.append(fn)
            if len(queued) > 1:                                 # a write queued behind the chip's
                hold.set()
            return writer.submit(fn, *a)

    def storing(eng_dir, tid, mid, card, **kw):
        chipped.append(any(t.startswith("propose") for t in (TH.record(eng_dir, tid, mid) or {}).get("tools", [])))
        hold.set()
        return add_proposal(eng_dir, tid, mid, card, **kw)
    monkeypatch.setattr(TH, "update", held_update)
    monkeypatch.setattr(AN, "WRITER", Counted())
    monkeypatch.setattr(TH, "add_proposal", storing)
    seen: list[str] = []
    rt = ScriptedRt({"opus": propose(f"/order {ORDER}", "/picture reset", seen=seen)})
    with signed_in(root, runs=Core(rt)) as web:
        done = _said(web, ASKED)
        [card] = done["proposals"]
        approved = _approve(web, card["id"])
    assert seen[0].startswith(f"proposed /order {ORDER}") and seen[1].startswith("REFUSED:")
    assert chipped == [True] and (card["line"], card["state"]) == (f"/order {ORDER}", "open")
    assert approved.status_code == 200 and [c["state"] for c in _cards(d)] == ["approved"]
    assert [o["text"] for o in SD.active(EventStore(d, readonly=True).state)] == [ORDER]


def test_a_messages_turn_proposes_prioritise_as_a_card_and_its_approval_prioritises_the_row(tmp_path, harness_yaml):
    root, d, st = planner_lab(tmp_path, SI, OTHER)
    seed(st, SI, OTHER)
    in_shadow(harness_yaml)
    seen: list[str] = []
    rt = ScriptedRt({"opus": propose(f"/prioritise {OTHER}", seen=seen)})
    with signed_in(root, runs=Core(rt)) as web:
        [card] = _said(web, ASKED)["proposals"]
        approved = _approve(web, card["id"])
    assert seen[0].startswith(f"proposed /prioritise {OTHER}")
    assert (card["line"], card["slug"], card["state"]) == (f"/prioritise {OTHER}", "prioritise", "open")
    assert approved.status_code == 200 and [c["state"] for c in _cards(d)] == ["approved"]
    assert (LC.prioritised(row_of(d, OTHER)), LC.prioritised(row_of(d, SI))) == (True, False)


def test_a_turn_the_runs_records_woke_is_refused_propose_and_its_thread_holds_no_card(tmp_path):
    """A card is proposed only in answer to the operator."""
    _root, d, st = planner_lab(tmp_path, SI)
    seed(st, SI)
    seen: list[str] = []
    c = shadow_coordinator(d, run_planner(ScriptedRt({"opus": propose(f"/hold {SI}", seen=seen)}), d, lambda _m: None))
    try:
        asyncio.run(woken(c))
    finally:
        c.close()
    [turn] = _turns(d)
    assert turn["cause"] != W.SAID and len(seen) == 1 and seen[0].startswith("REFUSED:")
    assert _cards(d) == []


def test_on_a_bug_bounty_a_planners_card_holds_its_free_text_redacted_and_a_gate_step_reading_as_a_secret_is_no_card(
        tmp_path):
    """The order's line is rendered from the redacted text; the approval's card is refused."""
    root, d = seed_bounty(tmp_path)
    EventStore(d).apply({"kind": "gate.open", "scope_item": SI, "gate_kind": "state-change",
                         "next_step": f"log in with {LEAKED}"})
    TH.post(d, "operator", ASKED)
    nudge(d, SAID)
    seen: list[str] = []
    rt = ScriptedRt({"opus": propose(f"/order try {LEAKED} on the admin panel", f"/approve {SI}", seen=seen)})
    c = shadow_coordinator(d, run_planner(rt, d, lambda _m: None))
    try:
        asyncio.run(_nudged(c))
    finally:
        c.close()
    [turn] = _turns(d)
    [card] = turn["proposals"]
    with signed_in(root, runs=Core(ScriptedRt())) as web:
        approved = _approve(web, card["id"], base="/api/e/bugbounty/prog")
    assert seen[0].startswith("proposed /order") and seen[1].startswith("REFUSED:")
    assert "Summer2026" not in card["line"] and card["line"] == f"/order {card['args']['text']}"
    assert approved.status_code == 200
    assert [o["text"] for o in SD.active(EventStore(d, readonly=True).state)] == [card["args"]["text"]]
    assert "Summer2026" not in (d / THREADS_DIR / f"{TH.PLANNER}.jsonl").read_text()
