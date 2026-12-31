"""The planner's thread as the Planner tab reads it (`GET …/threads/planner`, `…/planner/<id>`): its newest lines
and those before them, what one line holds of a command, a turn and a decided ask with its repeats, the turns that said
nothing to the operator folded into one line and all that stands between two messages into another, what stands whole
while the operator or a writer has it open, how a message of his stands, and when an unchanged thread is answered
`304`."""
import asyncio
import threading
from typing import Any

import pytest
from fixtures.engyaml import amend_engagement
from fixtures.heartbeat import held_turn
from fixtures.planner_thread import SI
from fixtures.web import ENG, HOSTILE_MARKUP, command, in_shadow, saved_anew, seeded_client, stream_events

from magi.config.paths import harness_path
from magi.coordinator import thread as PT
from magi.engagement import threads as TH
from magi.runtime.base import SessionEvent
from magi.state import EventStore
from magi.state import gates as GT
from magi.web import assistant as WA

THREAD = f"{ENG}/threads/{TH.PLANNER}"
STEP = "write marker"
COVERS = [{"label": "Covers", "value": "a write on 10.0.0.5 that names no path, for good"}]


@pytest.fixture
def web(tmp_path):
    """(the signed-in client, the engagement directory) of `seed_engagement`'s lab, in the mode that leaves a worker's
    step to the operator."""
    c, _root, d = seeded_client(tmp_path, browser=True)
    amend_engagement(d, mode="supervised")
    with c:
        yield c, d


def _read(c, **q) -> dict:
    return c.get(THREAD, params=q).json()


def _ask(d, seq: int, step: str = STEP, *, decided: str = "") -> dict:
    """The posting of a gate opened at `seq`, settled as `decided`."""
    rec = TH.post(d, "gate", step, seq=seq, target=SI, kind="state-change", ask=None, covers=COVERS)
    if decided:
        TH.settle_posting(d, seq, decided)
    return rec


def _pending(d, step: str = STEP) -> dict:
    """The posting of the gate of `step`, pending in the ledger."""
    with EventStore(d) as st:
        st.apply({"kind": "gate.open", "scope_item": SI, "gate_kind": "state-change", "next_step": step})
        [at] = [at for g, at in GT.opened(st) if g["next_step"] == step]
    return _ask(d, at, step)


def _turn(d, text: str = "Read and noted.", **fields) -> dict:
    return TH.post(d, "planner", text, **{"state": "done", "cause": "gate", "read": [], "directives": [], **fields})


def test_the_thread_opens_at_its_newest_thirty_lines_and_goes_back_from_a_line_without_losing_what_is_on_show(web):
    c, d = web
    ids = [TH.post(d, "operator", f"message {i}")["id"] for i in range(70)]
    first = _read(c)
    assert [m["id"] for m in first["messages"]] == ids[40:] and (first["earlier"], first["earlier_asks"]) == (40, 0)
    back = _read(c, before=ids[40], limit=30)
    assert [m["id"] for m in back["messages"]] == ids[10:] and back["earlier"] == 10
    later = TH.post(d, "operator", "one more")["id"]
    assert [m["id"] for m in _read(c, before=ids[10])["messages"]] == [*ids[10:], later]
    assert [m["id"] for m in _read(c, before="deadbeef")["messages"]] == [*ids[41:], later]     # the file was made anew
    assert c.get(THREAD, params={"before": ids[40], "limit": -5}).status_code == 422


def test_a_command_is_one_line_with_its_result_and_a_picture_rewritten_is_said_of_its_turn(web):
    c, d = web
    ran, _result = TH.record_command(d, "/hold 10.0.0.5", "10.0.0.5 is no target\nof this run", ok=False)
    turn = _turn(d, "## Where it stands\n\n**The API** answers without a session; it is next, and more follows.", picture=True, cause="said",
                 read=["#1 gate: a", "#2 gate: b"], directives=[{"line": "queue 10.0.0.5", "did": "queue"}, {"line": "an older one"}, {"line": "refused stage", "name": "stage", "refused": True},
                             {"line": "shadow rank F-1", "name": "rank", "trial": True}],
                 proposals=[{**TH.opened({"slug": "hold", "args": {"target": SI}}), "state": "dismissed"}])
    TH.post(d, "change", "The planner rewrote its picture (#9)", seq=9, change="picture")
    order = TH.post(d, "change", "Standing order O-1 recorded: no scan at night", seq=10, change="order")
    command, planner, change = _read(c)["messages"]
    assert (command["id"], command["name"], command["ok"], command["result"]) == (
        ran["id"], "/hold 10.0.0.5", False, "10.0.0.5 is no target of this run")
    assert (planner["name"], planner["reads"], planner["did"], planner["aside"], planner["picture"]) == (
        "The API answers without a session", 2, {"queue": 1, "other": 1}, 2, True)
    assert "<strong>The API</strong>" in planner["html"] and (change["id"], change["change"]) == (order["id"], "order")
    whole = c.get(f"{THREAD}/{ran['id']}").json()["messages"]
    assert [(m["role"], m["text"]) for m in whole] == [("command", "/hold 10.0.0.5"), ("result", "10.0.0.5 is no target\nof this run")]
    [turned] = c.get(f"{THREAD}/{turn['id']}").json()["messages"]
    assert "<strong>The API</strong>" in turned["html"] and [x["line"] for x in turned["directives"]] == [
        "queue 10.0.0.5", "an older one", "refused stage", "shadow rank F-1"]


def test_turns_that_said_nothing_to_the_operator_are_one_line_between_what_he_reads(web):
    """The line keeps the id of its first turn as the run goes on, so a page that starts there keeps its place, and holds
    the newest thirty. What a turn put to the operator, and a turn that answers him, stands in the conversation whole."""
    c, d = web
    asked = TH.post(d, "operator", "how far is the shop?\nand the wiki?")
    quiet = [_turn(d, f"Read {i}.", cause="handback", directives=[{"line": "S-1", "did": "steer"}]) for i in range(32)]
    TH.update(d, TH.PLANNER, quiet[-1]["id"], error="no answer: a rate limit", text="")
    answer = _turn(d, "The shop is **ours**.", cause="said", said=[asked["id"]])
    carded = _turn(d, "Hold it?", proposals=[{**TH.opened({"slug": "hold", "args": {"target": SI}}), "state": "approved"}])
    last = _turn(d, "Nothing new.")
    mine, worked, said, card, after = _read(c)["messages"]
    assert (mine["text"], mine["role"]) == ("how far is the shop?\nand the wiki?", "operator")
    assert (worked["id"], worked["role"], worked["count"], worked["failures"]) == (quiet[0]["id"], "worked", 32, 1)
    assert [x["id"] for x in worked["turns"]] == [r["id"] for r in quiet[2:]] and worked["turns"][0]["did"] == {"steer": 1}
    assert (said["id"], card["id"], card["proposals"][0]["state"], after["count"]) == (answer["id"], carded["id"], "approved", 1)
    assert "<strong>ours</strong>" in said["html"] and "html" not in worked["turns"][0]
    more = _turn(d, "Read again.")
    [grown] = _read(c, before=last["id"])["messages"]
    assert (grown["id"], [x["id"] for x in grown["turns"]]) == (last["id"], [last["id"], more["id"]])
    assert _read(c, before=quiet[9]["id"])["messages"] == _read(c)["messages"][1:]


def test_what_waits_for_nobody_between_two_messages_is_one_line_and_a_card_that_waits_parts_it(web):
    """The line holds the lines it folds, from the first one's start to the last one's end. A page that starts at a card
    keeps it on show once it is decided and folds into the line before it."""
    c, d = web
    TH.post(d, "operator", "go on")
    first = _turn(d, ts="2026-12-29T18:00:00Z")
    _turn(d)
    allowed = _ask(d, 1, "read the export", decided="approved")
    TH.post(d, "change", "Standing order O-1 recorded: no scan at night", seq=2, change="order")
    waits = _pending(d)
    after = _turn(d, gates=[waits["seq"]])
    ran, _result = TH.record_command(d, "/hold shop.example.com", "held", ok=True, proposal="planner:a:b")
    typed, _result = TH.record_command(d, "/status", "running", ok=True)
    alone = _turn(d)
    said, fold, card, later, command, last = _read(c)["messages"]
    assert (said["role"], fold["role"], fold["id"], fold["since"]) == ("operator", "fold", first["id"], first["ts"])
    assert [(x["role"], x.get("count")) for x in fold["lines"]] == [("worked", 2), ("gate", None), ("change", None)]
    assert (fold["lines"][1]["id"], fold["ts"], fold["asks"]) == (allowed["id"], fold["lines"][-1]["ts"], False)
    assert (card["id"], card["asks"], command["id"]) == (waits["id"], True, typed["id"])
    assert [x["id"] for x in later["lines"]] == [after["id"], ran["id"]] and (last["role"], last["id"]) == ("worked", alone["id"])
    assert _read(c, before=waits["id"])["messages"][0]["id"] == waits["id"]
    TH.settle_posting(d, waits["seq"], "denied")
    page = _read(c, before=waits["id"])
    assert (page["earlier"], page["messages"][0]["id"], len(page["messages"][0]["lines"])) == (1, first["id"], 6)


def test_what_a_planner_on_trial_would_have_directed_reads_by_name_and_is_left_out_where_the_planner_directs(web):
    c, d = web
    held = {"line": "shadow steer {…", "name": "steer", "trial": True, "args": {
        "row": "10.0.0.5", "text": "try the API", "refs": [], "limits": [{"text": "no scan", "source": "O-1"}]}}
    worded = {"line": "refused to nobody: shadow of a doubt", "did": "steer"}    # the ledger's words of one that took effect
    turn = _turn(d, "", cause="said", directives=[{"line": "O-2 recorded", "did": "order"}, held, {
        "line": "shadow refused rank", "name": "rank", "refused": True, "trial": True}, worded])

    def read() -> tuple[dict, list[dict]]:
        return _read(c)["messages"][0], c.get(f"{THREAD}/{turn['id']}").json()["messages"][0]["directives"]
    in_shadow(harness_path())
    line, [took, steer, refused, also] = read()
    assert (line["name"], line["did"], line["aside"]) == ("O-2 recorded", {"order": 1, "steer": 1}, 2)
    assert took == {"line": "O-2 recorded", "name": "", "did": "order", "refused": False, "trial": False, "says": []}
    assert (steer["name"], steer["trial"], steer["line"]) == ("steer", True, held["line"]) and steer["says"] == [
        {"name": "row", "value": "10.0.0.5"}, {"name": "text", "value": "try the API"},
        {"name": "limits", "value": [{"text": "no scan", "source": "O-1"}]}]
    assert (refused["name"], refused["refused"], also["name"], also["refused"]) == ("rank", True, "", False)
    writing = _turn(d, "", state="pending", directives=[held, {"line": "O-3 recorded"}])

    def streamed() -> list[str]:
        """The directives of the turn being written, as its stream names them."""
        with held_turn(d):
            ended = threading.Timer(0.5, TH.update, (d, TH.PLANNER, writing["id"]), {"state": "done"})
            ended.start()
            return [x["name"] or x["line"] for kind, x in stream_events(c, f"{THREAD}/stream?m={writing['id']}") if kind == "directive"]
    assert streamed() == ["steer", "O-3 recorded"]
    with saved_anew(harness_path()) as doc:
        doc["coordinator"]["planner_session"] = "direct"
    line, directives = read()
    assert (line["did"], line["aside"], directives) == ({"order": 1, "steer": 1}, 0, [took, also])
    TH.update(d, TH.PLANNER, writing["id"], state="pending")
    assert streamed() == ["O-3 recorded"]


def test_decided_asks_of_one_step_are_one_line_and_a_pending_one_is_never_folded(web):
    """Decided asks of one step fold into the last even with another step's ask between them; a pending one stands
    whole."""
    c, d = web
    old = [_ask(d, 1, decided="denied"), _ask(d, 2, decided="closed")]
    other = _ask(d, 3, "delete marker", decided="approved")
    last = _ask(d, 4, decided="asked again")
    pending = _pending(d)
    fold, whole = _read(c)["messages"]
    lines = [*fold["lines"], whole]
    assert [(m["id"], m["whole"], [(r["id"], r["decided"]) for r in m["repeats"]]) for m in lines] == [
        (other["id"], False, []), (last["id"], False, [(old[1]["id"], "closed"), (old[0]["id"], "denied")]),
        (pending["id"], True, [])]
    assert "covers" not in lines[1] and lines[2]["covers"] == COVERS
    assert lines[2]["gate"]["next_step"] == lines[2]["text"] == STEP
    [folded] = c.get(f"{THREAD}/{old[0]['id']}").json()["messages"]
    assert (folded["decided"], folded["covers"]) == ("denied", COVERS)


def test_a_turn_that_read_a_pending_ask_stands_whole_until_the_last_ask_it_read_is_decided(web):
    """The asks name the turn that read them, which stands whole."""
    c, d = web
    first, second = _pending(d), _pending(d, "delete marker")
    turn = _turn(d, "The marker proves the write; approve it.", gates=[first["seq"], second["seq"]])
    one, two, read = _read(c)["messages"]
    assert (read["whole"], one["read_by"], two["read_by"]) == (True, [turn["id"]], [turn["id"]]) and "approve it" in read["html"]
    assert command(c, "approve", target=SI, step=STEP).json()["ok"]
    assert [(m["whole"], m["asks"]) for m in _read(c)["messages"]] == [(True, False), (True, True), (True, False)]    # answered
    TH.settle_posting(d, first["seq"], "approved")
    one, two, read = _read(c)["messages"]
    assert (read["whole"], one["read_by"], two["read_by"]) == (True, [], [turn["id"]])
    TH.settle_posting(d, second["seq"], "denied")
    [fold] = _read(c)["messages"]
    assert [(m["id"], m["whole"]) for m in fold["lines"]] == [(first["id"], False), (second["id"], False), (turn["id"], False)]


def test_a_turn_with_an_open_card_or_in_flight_stands_whole_and_a_line_before_the_page_is_counted(web):
    c, d = web
    carded = _turn(d, "Hold it until the client answers.")
    card = TH.add_proposal(d, TH.PLANNER, carded["id"], {"slug": "hold", "args": {"target": SI}, "why": "the client asked"}) or {}
    asked = TH.post(d, "operator", HOSTILE_MARKUP)
    assert [(m["whole"], m.get("standing")) for m in _read(c)["messages"]] == [(True, None), (False, "sent")]
    assert _read(c)["owed"] is True and _read(c)["messages"][1]["name"] == HOSTILE_MARKUP
    TH.begin(d, "planner", "", left="gone", cause="said", said=[asked["id"]], last=asked["id"])
    with held_turn(d):
        TH.post(d, "operator", "and then?")
        page, tag = _read(c), {"If-None-Match": c.get(THREAD).headers["ETag"]}
    assert [(m["whole"], m.get("standing")) for m in page["messages"]] == [(True, None), (False, "seen"), (True, None), (False, "sent")]
    assert page["messages"][0]["proposals"][0]["why"] == "the client asked" and page["messages"][2]["state"] == "pending"
    assert (page["owed"], c.get(THREAD, headers=tag).json()["owed"]) == (False, True)      # the turn's writer is gone
    for i in range(30):
        TH.post(d, "operator", f"message {i}")
    assert (_read(c)["earlier"], _read(c)["earlier_asks"]) == (4, 1)
    TH.dismiss(d, TH.PLANNER, card["id"])
    assert _read(c)["earlier_asks"] == 0


@pytest.mark.parametrize("ends", ["done", "error", "dead"])
def test_a_message_a_turn_took_on_its_way_reads_sent_seen_being_answered_and_answered_and_parts_the_turn(
        web, monkeypatch, ends):
    """The turn's earlier words and look-ups stand apart from its answer, in the page and in the turn's stream. A turn
    that ends without an answer says why of the message, and one whose writer died gives it back. The turn stands after
    the messages it holds and before one that it did not take, though it ends after that one came."""
    c, d = web
    monkeypatch.setattr(WA, "POLL_S", 0.0)
    said = PT.turn_record(d, "handback", [])
    said.on_event(SessionEvent("text", "Reading the **report** 🔎."))
    said.on_event(SessionEvent("tool_call", "mcp__magi__ledger_view", {"input": {"lens": "brief"}}))
    asked = TH.post(d, "operator", "how far is the shop?")

    def standing() -> tuple[list[str], str, str]:
        """The roles of the lines in their order, and how the first message stands."""
        lines = _read(c)["messages"]
        mine = next(m for m in lines if m["role"] == "operator")
        return [m["role"] for m in lines], mine["standing"], mine["turn"]

    async def go() -> list[tuple[str, Any] | None]:
        said.flush()
        with held_turn(d):
            events = await WA.follow_message(d, TH.PLANNER, said.mid)
            got = [await anext(events), await anext(events)]
            assert standing() == (["planner", "operator"], "sent", "")
            said.take()
            got.append(await anext(events))
            assert standing() == (["operator", "planner"], "seen", said.mid)
            said.on_event(SessionEvent("text", "The shop is **ours**."))
            said.flush()
            assert standing() == (["operator", "planner"], "answering", said.mid)
            got += [await anext(events), await anext(events)]
            TH.post(d, "operator", "and the wiki?")
            if ends != "dead":
                await said.end(state=ends, error="no answer: a rate limit" if ends == "error" else None)
        if ends == "dead":
            TH.interrupt(d, TH.PLANNER, PT.INTERRUPTED)
        return got
    got = [ev for ev in asyncio.run(go()) if ev]
    earlier = {"said": [], "text": "Reading the **report** 🔎.", "tools": ["ledger_view brief"]}
    answer = {"said": [asked["id"]], "text": "The shop is **ours**.", "tools": []}
    assert [k for k, _ in got] == ["tool", "text", "parts", "text", "parts"]
    assert [x for k, x in got if k == "parts"] == [[earlier, {**answer, "text": ""}], [earlier, answer]]
    between = ["operator", "planner", "operator"]
    assert standing() == {"done": (between, "answered", said.mid), "error": (between, "unanswered", said.mid),
                          "dead": (["worked", "operator", "operator"], "sent", "")}[ends]
    assert [m.get("why") for m in _read(c)["messages"] if m["role"] == "operator"] == ["a rate limit" if ends == "error" else None, None]
    [turn] = c.get(f"{THREAD}/{said.mid}").json()["messages"]
    assert [(p["said"], "<strong>" in p["html"]) for p in turn["parts"]] == (
        [] if ends == "dead" else [([], True), ([asked["id"]], True)])
    assert stream_events(c, f"{THREAD}/stream?m={said.mid}")[-1][1]["parts"] == turn["parts"]


def test_an_unchanged_thread_is_answered_304_but_while_a_cards_approval_runs(web):
    """A card claimed by an approval that is gone is ended by the read that finds no approval holding the lock, which no
    write of the thread announces: a read made while one ran holds no tag."""
    c, d = web
    turn = _turn(d)
    card = TH.add_proposal(d, TH.PLANNER, turn["id"], {"slug": "hold", "args": {"target": SI}}) or {}
    tag = {"If-None-Match": c.get(THREAD).headers["ETag"]}
    assert c.get(THREAD, headers=tag).status_code == 304
    with TH.approving(d):
        TH.claim(d, TH.PLANNER, card["id"])
        running = c.get(THREAD, headers=tag)
    assert "ETag" not in running.headers and running.json()["messages"][0]["proposals"][0]["state"] == "running"
    ended = c.get(THREAD)
    assert [p["state"] for p in ended.json()["messages"][0]["proposals"]] == ["refused"] and "ETag" in ended.headers
