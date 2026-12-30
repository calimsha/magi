"""The client's console proposal cards (`web/api/console.py`): approval, confirmation, dismissal, the gate a card
decides and the redaction of its free text on a type that gates secrets."""
import dataclasses
import json
import threading
from pathlib import Path

import pytest
from fixtures.assistant import ScriptedRt, propose
from fixtures.audit import audit_lines
from fixtures.coordinator import FakePlanner, admitted, shadow_coordinator
from fixtures.core import Core
from fixtures.engyaml import new_engagement, set_scope
from fixtures.heartbeat import live_heartbeat
from fixtures.ledger_seed import as_worker, seed, spawn
from fixtures.planner_thread import _ran
from fixtures.runtime import fake_hub  # noqa: F401  (autouse: an in-memory hub serves the tools)
from fixtures.web import (
    ENG,
    STUCK_HANDLER,
    live_handler,
    seed_bounty,
    signed_in,
)
from fixtures.web_console import _answered, _client, _say, _thread, _whole, planner_session_in_shadow

from magi.commands import REGISTRY
from magi.commands import cards as CA
from magi.commands import ops as OPS
from magi.coordinator import directives as DR
from magi.coordinator import gate_kinds as GK
from magi.engagement import threads as TH
from magi.state import EventStore
from magi.state import gate_ask as GA
from magi.state import gates as GT
from magi.state import requests as RQ


def _carded(tmp_path, *lines, live=False):
    c, root, d = _client(tmp_path, ScriptedRt({"opus": propose(*lines)}))
    if live:
        live_handler(d, **STUCK_HANDLER)
    return c, root, d


def _cards_of(c, base=ENG) -> tuple[str, list[dict]]:
    """The planner's thread once the turn answering a message has proposed its scripted lines: (the thread, its cards
    in order)."""
    tid = _thread(c, base)
    events = _say(c, tid, "what now?", base)
    assert events[-1][0] == "done"
    return tid, events[-1][1]["proposals"]


def _approve(c, tid: str, pid: str, base=ENG, **body) -> dict:
    return c.post(f"{base}/threads/{tid}/proposals/{pid}/approve", json=body).json()


# ---------------------------------------------------------------- a card's decision
def test_a_card_whose_command_left_a_part_undone_is_approved_and_its_result_is_kept_as_a_failure(tmp_path, monkeypatch):
    """The card ran, so it is no refusal and cannot run again; the thread's result says it did not do all it was
    asked."""
    planner_session_in_shadow()

    def half(ctx, _a) -> str:
        ctx.incomplete = True
        return "noted; the rest is not done"
    monkeypatch.setitem(REGISTRY, "note", dataclasses.replace(REGISTRY["note"], run=half))
    c, _root, _d = _carded(tmp_path, "/note the VPN drops")
    with c:
        tid, [card] = _cards_of(c)
        out = _approve(c, tid, card["id"])
    assert (out["claimed"], out["proposal"]["state"]) == (True, "approved")
    assert [(m["role"], m.get("ok")) for m in out["messages"]] == [("command", None), ("result", False)]
    assert out["messages"][1]["text"] == "noted; the rest is not done"


def test_approving_a_card_runs_its_stored_command_once_with_provenance_and_posts_the_result(tmp_path):
    """`docs/security.md`: approval sends only the card's identity; the stored arguments run once, and only that audit
    line names the card."""
    planner_session_in_shadow()
    c, root, d = _carded(tmp_path, "/steer 10.0.0.5 try the API", "/approve 10.0.0.5 read-only")
    with c:
        tid, cards = _cards_of(c)
        steer, gate = ({p["line"].split()[0]: p for p in cards}[k] for k in ("/steer", "/approve"))
        assert "args" not in steer and steer["state"] == "open" and steer["level"] == "none"
        assert steer["label"] == REGISTRY["steer"].label and steer["says"] == [
            {"name": "target", "label": "Target", "value": "10.0.0.5"}, {"name": "text", "label": "Instruction", "value": "try the API"}]
        assert [x["name"] for x in gate["says"]] == ["target", "note"] and gate["subject"] == "write marker"    # never its step
        first = _approve(c, tid, steer["id"])
        replay = _approve(c, tid, steer["id"])
        approved = _approve(c, tid, gate["id"])
        c.post(f"{ENG}/commands/steer", json={"target": "10.0.0.5", "text": "typed"})
        thread = c.get(f"{ENG}/threads/{tid}").json()
        [msg] = _whole(c, tid, thread["messages"][1]["id"])
    admitted(d)                                                       # the next run's admit step writes the decision
    store = EventStore(d, readonly=True)
    assert [e["text"] for e in store.log.events() if e["kind"] == "steer"] == ["try the API", "typed"]    # the card's ran once
    assert first["claimed"] is True and first["proposal"]["state"] == "approved" and first["proposal"]["result"]
    assert [(m["role"], m.get("from_card"), m.get("ok")) for m in first["messages"]] == [("command", True, None),
                                                                                         ("result", None, True)]
    assert replay["claimed"] is False and replay["messages"] == [] and replay["proposal"]["state"] == "approved"
    assert "no longer open" in replay["proposal"]["notice"]
    assert [(e["status"], e["next_step"]) for e in store.log.events() if e["kind"] == "gate.decide"] == [
        ("approved", "write marker")]
    assert approved["proposal"]["state"] == "approved"
    by_id = {p["id"]: p for p in msg["proposals"]}
    assert by_id[steer["id"]]["state"] == "approved" and by_id[steer["id"]]["result"]
    steers = audit_lines(root, "cmd.steer")
    proposed = [a for a in steers if "proposal" in a["detail"]]
    assert len(steers) == 2 and len(proposed) == 1                   # a typed command audits no provenance
    assert f"proposal {tid}:{msg['id']}:{steer['id']}" in proposed[0]["detail"]
    assert [a["outcome"] for a in audit_lines(root, "console.approve")] == ["refused"]      # the replay, audited as refused
    assert [m["from_card"] for m in thread["messages"][-1]["lines"]] == [True, True]
    assert [r.get("proposal") for r in TH.records(d, tid) if r["role"] == "command"] == [
        f"{tid}:{msg['id']}:{steer['id']}", f"{tid}:{msg['id']}:{gate['id']}"]      # the record names its card


@pytest.mark.security
def test_two_approves_of_one_card_in_flight_at_once_run_its_command_once(tmp_path, monkeypatch):
    """`docs/security.md`: the claim open → running is a compare-and-set under the thread lock."""
    planner_session_in_shadow()
    c, root, d = _carded(tmp_path, "/steer 10.0.0.5 try the API")
    with c:
        tid, [card] = _cards_of(c)
        inside, go = threading.Event(), threading.Event()
        real = TH.find_proposal

        def held(recs, pid):                                        # the first claim waits for `go` once it has read
            if not inside.is_set():
                inside.set()
                assert go.wait(10)
            return real(recs, pid)
        monkeypatch.setattr(TH, "find_proposal", held)
        answers: list[dict] = []
        first = threading.Thread(target=lambda: answers.append(_approve(c, tid, card["id"])))
        second = threading.Thread(target=lambda: answers.append(_approve(c, tid, card["id"])))
        first.start()
        try:
            assert inside.wait(10)
            second.start()
            second.join(0.5)                                        # in flight while the first holds the card
        finally:
            go.set()
            first.join(10)
            second.join(10)
    claimed = [a for a in answers if a["claimed"]]
    assert len(answers) == 2 and len(claimed) == 1, answers
    assert [a["messages"] for a in answers if not a["claimed"]] == [[]]
    assert [e["text"] for e in EventStore(d, readonly=True).log.events() if e["kind"] == "steer"] == ["try the API"]
    assert len(audit_lines(root, "cmd.steer")) == 1


def test_a_confirm_level_card_asks_for_its_confirmation_and_runs_only_with_it(tmp_path):
    planner_session_in_shadow()
    c, _root, d = _carded(tmp_path, "/stop --now", "/stop --now", live=True)
    with c:
        tid, [asked, confirmed] = _cards_of(c)
        refused = _approve(c, tid, asked["id"])                     # a post without the confirmation
        approved = _approve(c, tid, confirmed["id"], confirm="yes")
    assert asked["level"] == "confirm"
    assert refused["proposal"]["state"] == "refused" and approved["proposal"]["state"] == "approved"
    assert len((d / "coordinator.cmd").read_text().splitlines()) == 1       # only the confirmed card stopped the run


def test_a_proposed_gate_card_decides_only_the_gate_opening_it_was_stored_for(tmp_path):
    """A card whose step another gate has since taken lapses `superseded` and decides nothing; a card bound to no
    opening runs nothing."""
    planner_session_in_shadow()
    c, _root, d = _carded(tmp_path, "/approve 10.0.0.5 --step=proceed", "/approve 10.0.0.5 --step=retry")
    with EventStore(d) as st:
        for step in ("proceed", "retry"):
            st.apply({"kind": "gate.open", "scope_item": "10.0.0.5", "gate_kind": "state-change", "next_step": step})
        opened = {e["next_step"]: e["seq"] for e in st.log.events(0, ["gate.open"]) if e["next_step"] != "write marker"}
    with c:
        tid, cards = _cards_of(c)
        with EventStore(d) as st:
            st.apply({"kind": "gate.open", "scope_item": "10.0.0.5", "gate_kind": "budget", "next_step": "proceed"})
        unbound = TH.add_proposal(d, tid, _answered(d, tid)["id"], {
            "line": "/approve 10.0.0.5", "slug": "approve", "args": {"target": "10.0.0.5", "step": "write marker"},
            "level": "none"})
        assert unbound is not None
        replaced, kept, legacy = (_approve(c, tid, p["id"])["proposal"] for p in (*cards, unbound))
    assert [p.get("opening") for p in _answered(d, tid)["proposals"]] == [opened["proceed"], opened["retry"], None]
    assert [p["state"] for p in (replaced, kept, legacy)] == ["approved", "approved", "refused"]
    assert "recorded" in replaced["result"]
    admitted(d)
    with EventStore(d, readonly=True) as ro:
        assert [e["next_step"] for e in ro.log.events(0, ["gate.decide"])] == ["retry"]
        asked = [ro.projected(RQ.REQUESTS).get(e["seq"]) for e in ro.log.events(0, ["request"])]
        assert [(r.events[0]["next_step"], r.on, r.state) for r in asked if r is not None] == [
            ("proceed", opened["proceed"], "lapsed"), ("retry", opened["retry"], "applied")]
        gates = {g["next_step"]: (g["kind"], g["status"]) for g in ro.state["gates"]["open"]}
    assert gates == {"write marker": ("state-change", "pending"), "proceed": ("budget", "pending"),
                     "retry": ("state-change", "approved")}


def test_a_proposed_gate_card_decides_nothing_in_a_ledger_other_than_the_one_it_was_made_from(tmp_path):
    planner_session_in_shadow()
    c, _root, d = _carded(tmp_path, "/approve 10.0.0.5 ok")
    with c:
        tid, [card] = _cards_of(c)
        [stored] = _answered(d, tid)["proposals"]
        with EventStore(d, readonly=True) as st:
            assert stored["ledger"] == st.ledger_id
            assert stored["opening"] == next(e["seq"] for e in st.log.events(0, ["gate.open"])
                                             if e["next_step"] == "write marker")
        other = TH.add_proposal(d, tid, _answered(d, tid)["id"], {
            **{k: stored[k] for k in ("line", "slug", "args", "level", "opening")}, "ledger": "0" * 16})
        assert other is not None
        refused = _approve(c, tid, other["id"])["proposal"]
        assert refused["state"] == "refused" and OPS.OTHER_LEDGER in refused["result"], refused
        assert EventStore(d, readonly=True).log.events(0, ["gate.decide"]) == []
        assert _approve(c, tid, card["id"])["proposal"]["state"] == "approved"
    admitted(d)
    assert [g["status"] for g in GT.of(EventStore(d, readonly=True).state, "10.0.0.5")] == ["approved"]


def test_a_gate_decision_card_names_the_gate_it_decides_and_any_other_card_names_none(tmp_path):
    planner_session_in_shadow()
    c, _root, _d = _carded(tmp_path, "/approve 10.0.0.5 ok", "/hold 10.0.0.5")
    with c:
        tid, cards = _cards_of(c)
        stored = c.get(f"{ENG}/threads/{tid}").json()["messages"][-1]["proposals"]
    for shown in (cards, stored):
        gate, hold = shown
        assert (gate["slug"], gate["subject"], hold["slug"], hold["subject"]) == ("approve", "write marker", "hold", "")
        assert "args" not in gate and "args" not in hold


@pytest.mark.security
def test_a_card_whose_line_is_not_the_one_its_arguments_render_runs_nothing(tmp_path):
    """O3, on a type that gates no secrets too: what an approval runs is what the card showed. A card whose stored
    line says another thing than its stored arguments is refused at the click, and the refusal settles it."""
    planner_session_in_shadow()
    c, _root, d = _carded(tmp_path, "/steer 10.0.0.5 try the API")
    with c:
        tid, [card] = _cards_of(c)
        file = d / "threads" / f"{tid}.jsonl"
        shown, stored = '"line": "/steer 10.0.0.5 try the API"', file.read_text()
        assert stored.count(shown) == 1
        file.write_text(stored.replace(shown, '"line": "/steer 10.0.0.5 read the docs"'))
        got = _approve(c, tid, card["id"])
    assert got["proposal"]["state"] == "refused" and got["proposal"]["line"] == "/steer 10.0.0.5 read the docs"
    assert not [e for e in EventStore(d, readonly=True).log.events() if e["kind"] in ("steer", "request")]


def test_a_card_stored_with_its_options_in_another_order_runs_and_one_that_shows_another_value_runs_nothing(tmp_path):
    """O3: a stored line that writes the card's options in another order than the command renders them still says its
    arguments; one with another stop condition does not."""
    planner_session_in_shadow()
    c, _root, d = _client(tmp_path, ScriptedRt({"opus": propose()}))
    with EventStore(d) as st:
        seed(st, "10.0.0.7")
    args = {"target": "10.0.0.7", "stop": "every form is listed", "needs_gui": True, "text": "map the panel"}
    with c:
        tid = _thread(c)
        _say(c, tid, "what now?")
        mid = _answered(d, tid)["id"]
        cards = [TH.add_proposal(d, tid, mid, {"slug": "stage", "args": args, "level": "none", "line":
                                               f'/stage 10.0.0.7 --needs-gui --stop="{stop}" map the panel'})
                 for stop in ("every form is read", args["stop"])]
        other, same = (_approve(c, tid, p["id"])["proposal"] for p in cards if p is not None)
    assert (other["state"], same["state"]) == ("refused", "approved"), (other, same)
    with EventStore(d, readonly=True) as ro:
        assert [(e["objective"], e["stop_condition"], e["needs_gui"]) for e in ro.log.events(0, ["coverage.stage"])] == [
            ("map the panel", "every form is listed", True)]


def test_a_card_whose_command_became_unavailable_is_refused(tmp_path):
    planner_session_in_shadow()
    c, _root, d = _carded(tmp_path, "/handback 10.0.0.5 write your state", live=True)
    with c:
        tid, [card] = _cards_of(c)
        live_heartbeat(d, "stopped")                                    # the worker ended
        refused = _approve(c, tid, card["id"])
    assert refused["proposal"]["state"] == "refused" and "unavailable" in refused["proposal"]["result"]
    assert not (d / "coordinator.cmd").exists() or "handback" not in (d / "coordinator.cmd").read_text()


def test_dismissing_a_card_marks_it_dismissed_and_it_never_runs(tmp_path):
    planner_session_in_shadow()
    c, _root, d = _carded(tmp_path, "/steer 10.0.0.5 try the API")
    with c:
        tid, [card] = _cards_of(c)
        dismissed = c.post(f"{ENG}/threads/{tid}/proposals/{card['id']}/dismiss").json()["proposal"]
        after = _approve(c, tid, card["id"])
        unknown = c.post(f"{ENG}/threads/{tid}/proposals/deadbeef/dismiss")
    assert dismissed["state"] == "dismissed"
    assert after["claimed"] is False and "no longer open" in after["proposal"]["notice"]
    assert not [e for e in EventStore(d, readonly=True).log.events() if e["kind"] == "steer"]
    assert unknown.status_code == 404


BOUNTY = "/api/e/bugbounty/prog"


LEAKED = "password: Summer2026!"


def _bounty(tmp_path, step, *, gate: str = "write marker", rows: tuple[str, ...] = ()):
    """(client, dir) of the bug bounty `bugbounty/prog` with a gate pending on 10.0.0.5 whose next step is `gate` and
    the coverage `rows` added, whose assistant answers with the scripted `step`."""
    root, d = seed_bounty(tmp_path)
    if rows:
        set_scope(d, "10.0.0.5", *rows)
    with EventStore(d) as st:
        if rows:
            seed(st, *rows)
        st.apply({"kind": "gate.open", "scope_item": "10.0.0.5", "gate_kind": "state-change", "next_step": gate})
    rt = ScriptedRt({"opus": step})
    return signed_in(root, runs=Core(rt)), d


def _bounty_carded(tmp_path, *lines, seen: list[str] | None = None, **kw):
    return _bounty(tmp_path, propose(*lines, seen=seen), **kw)


def test_on_a_secret_gated_type_a_cards_free_text_is_stored_shown_and_run_redacted_and_its_target_and_step_kept(tmp_path):
    """The line the operator reads is rendered from the redacted stored arguments, which are what an approval runs."""
    planner_session_in_shadow()
    c, d = _bounty_carded(tmp_path, f"/note {LEAKED}", f"/steer! 10.0.0.5 {LEAKED}", f"/approve 10.0.0.5 {LEAKED}")
    with c:
        tid, cards = _cards_of(c, BOUNTY)
        stored = _answered(d, tid)["proposals"]
        decided = [_approve(c, tid, p["id"], BOUNTY)["proposal"] for p in cards]
    admitted(d)
    note, steer, gate = (p["args"] for p in stored)
    assert (steer["target"], gate["target"], gate["step"]) == ("10.0.0.5", "10.0.0.5", "write marker")
    texts = (note["text"], steer["text"], gate["note"])
    assert all(t and "Summer2026" not in t for t in texts), texts
    rendered = [REGISTRY[p["slug"]].line(REGISTRY[p["slug"]].parse({k: v for k, v in p["args"].items() if k != "step"}))
                for p in stored]                            # a gate card's line names its target, not its step
    assert [p["line"] for p in stored] == [p["line"] for p in cards] == rendered
    assert [p["state"] for p in decided] == ["approved"] * 3, decided
    events = list(EventStore(d, readonly=True).log.events())
    assert "Summer2026" not in json.dumps(events) and "Summer2026" not in (d / "threads" / f"{tid}.jsonl").read_text()
    assert [e["text"] for e in events if e["kind"] == "journal" and e.get("category") == "operator"] == [texts[0]]
    assert [e["text"] for e in events if e["kind"] == "steer"] == [texts[1]]
    assert [(e["note"], e["next_step"]) for e in events if e["kind"] == "gate.decide"] == [(texts[2], "write marker")]


def test_on_a_secret_gated_type_an_order_proposed_as_a_card_and_approved_is_recorded_redacted(tmp_path):
    """A standing order the assistant proposes on a bug bounty, holding a password, is approved as a card: the order
    the approval records holds the value redacted, and no record or thread file holds it."""
    planner_session_in_shadow()
    c, d = _bounty_carded(tmp_path, f"/order keep to the admin API, {LEAKED}")
    with c:
        tid, cards = _cards_of(c, BOUNTY)
        decided = [_approve(c, tid, p["id"], BOUNTY)["proposal"] for p in cards]
    assert [p["state"] for p in decided] == ["approved"], decided
    events = list(EventStore(d, readonly=True).log.events())
    assert [e["text"] for e in events if e["kind"] == "order.add"] == [
        "keep to the admin API, password: [secret: redacted]"]
    assert "Summer2026" not in json.dumps(events) and "Summer2026" not in (d / "threads" / f"{tid}.jsonl").read_text()


def test_on_a_secret_gated_type_a_card_whose_line_or_step_the_redaction_would_change_is_refused_and_stores_nothing(
        tmp_path):
    """The line is checked assembled too: its parts may pass alone."""
    planner_session_in_shadow()
    hashy = "0123456789abcdef0123456789abcdef.example"
    seen: list[str] = []
    c, d = _bounty_carded(tmp_path, "/steer 10.0.0.5 / Passw0rd", f"/hold {hashy}", "/approve 10.0.0.5", seen=seen,
                          gate=LEAKED, rows=(hashy,))
    with c:
        tid, cards = _cards_of(c, BOUNTY)
    assert len(seen) == 3 and all(s.startswith("REFUSED:") for s in seen), seen
    assert "a secret" in seen[0] and "a secret" in seen[1]
    assert "a secret" in seen[2]
    assert cards == [] and not _answered(d, tid).get("proposals")
    assert not [e for e in EventStore(d, readonly=True).log.events() if e["kind"] in ("steer", "gate.decide", "coverage.set")]


CLOUD = "a1f3c9d27b5e84f0692ad13c7be850f4.lambda-url.us-east-1.on.aws"      # a target whose name holds a 32-hex run
CLIENT = "/api/e/clients/acme"


def _client_gate(tmp_path, gate: dict) -> tuple[Path, Path]:
    """(engagements root, dir) of the client `clients/acme` scoping CLOUD, with `gate` pending on it."""
    root = tmp_path / "engagements"
    d = new_engagement(root / "clients" / "acme", "acme", "client", mode="supervised")
    set_scope(d, CLOUD)
    with EventStore(d) as st:
        seed(st, CLOUD)
        st.apply({"kind": "gate.open", "scope_item": CLOUD, **gate})
    return root, d


_NAMED = {
    "step": {"gate_kind": "state-change", "next_step": f"write a marker file on https://{CLOUD}/upload"},
    "option": GA.blocked_ask(CLOUD, "which host comes first?", [{"label": f"work {CLOUD}", "effect": "go on"},
                                                               {"label": "leave it", "effect": "set aside"}]),
    "covered": {"gate_kind": "scope", "next_step": "fetch the schema", "host": CLOUD}}


def _in_chat(c, gate: dict, answer: str):
    """The response to `answer`, picked on the card the thread draws of `gate`."""
    slug, option = ("answer", {"option": answer}) if gate.get("options") else (answer, {})
    return c.post(f"{CLIENT}/commands/{slug}", json={"target": gate["handler"], "step": gate["next_step"], "opening": gate["opening"],
                                                     "ledger": gate["ledger"], **option})


@pytest.mark.security
@pytest.mark.parametrize("gate", list(_NAMED))
def test_c3_a_gate_on_a_target_whose_name_reads_as_a_secret_is_shown_whole_in_the_thread_and_decided_there(tmp_path, gate):
    """C3: the thread shows the ledger's gate, whose exact step the answer names; a masked step would decide no gate."""
    planner_session_in_shadow()
    root, d = _client_gate(tmp_path, _NAMED[gate])
    _ran(shadow_coordinator(d, FakePlanner()), None)
    [step] = [g["next_step"] for g in GT.of(EventStore(d, readonly=True).state, CLOUD)]
    with signed_in(root) as c:
        [shown] = [x["gate"] for x in c.get(f"{CLIENT}/threads/{TH.PLANNER}").json()["messages"] if x["asks"]]
        assert CLOUD in json.dumps([shown[k] for k in ("next_step", "covers", "answers")])
        out = _in_chat(c, shown, shown["answers"][0]["id"]).json()
    assert out["ok"], out
    admitted(d)
    assert [(e["scope_item"], e["next_step"], e["status"]) for e in EventStore(d, readonly=True).log.events()
            if e["kind"] == "gate.decide"] == [(CLOUD, step, "approved")]


def test_a_card_that_an_older_thread_holds_on_a_gates_posting_is_no_card(tmp_path):
    """The thread is read as if it held none, one whose approval was cut short among them, and their ids decide nothing.
    The gate is answered as any other, and a posting settled before still reads by the option he picked."""
    planner_session_in_shadow()
    root, d = _client_gate(tmp_path, _NAMED["option"])
    _ran(shadow_coordinator(d, FakePlanner()), None)
    [posting], file = TH.records(d, TH.PLANNER), d / "threads" / f"{TH.PLANNER}.jsonl"
    old = [{"id": f"0000000{n}", "slug": "answer", "args": {"target": CLOUD, "option": str(n), "step": posting["text"]}, "level": "none",
            "state": state, "result": None} for n, state in ((1, "open"), (2, "running"))]
    before = {**posting, "id": "00000003", "decided": "denied", "choice": "2", "proposals": old[:1]}
    file.write_text("".join(json.dumps(r) + "\n" for r in (before, {**posting, "proposals": old})))
    with signed_in(root) as c:
        page = c.get(f"{CLIENT}/threads/{TH.PLANNER}")
        settled, waits = page.json()["messages"]
        assert "ETag" in page.headers and "proposals" not in waits and (settled["answer"], waits["asks"]) == ("leave it", True)
        for card in old:
            for act in ("approve", "dismiss"):
                assert c.post(f"{CLIENT}/threads/{TH.PLANNER}/proposals/{card['id']}/{act}", json={}).status_code == 404
        assert EventStore(d, readonly=True).log.events(0, ["gate.decide", "request"]) == []
        assert _in_chat(c, waits["gate"], "1").json()["ok"]
    admitted(d)
    _ran(shadow_coordinator(d, FakePlanner()), None)
    assert [(r["decided"], r["choice"]) for r in TH.records(d, TH.PLANNER)] == [("denied", "2"), ("approved", "1")]


SHOP, MAY = "shop.example.com", "May I try the word list on the shop's sign-in?"


def _questions(tmp_path) -> tuple[Path, Path]:
    """(engagements root, dir) of the client `clients/acme` with a question of each kind posted by a run's pass: a choice
    of a blocked hand-back, a worker's step whose words hold a secret, and the planner's own question."""
    root, d = _client_gate(tmp_path, _NAMED["option"])
    set_scope(d, CLOUD, SHOP)
    with EventStore(d) as st:
        seed(st, SHOP)
        spawn(st, SHOP, worker_id="worker:w1")
        as_worker(st, {"kind": "gate.open", "scope_item": SHOP, "gate_kind": "state-change",
                       "next_step": f"sign in to the shop with {LEAKED}"}, "worker:w1")
        st.apply(GK.question_gate(DR.RUN, MAY, session=True), actor="planner")
    _ran(shadow_coordinator(d, FakePlanner()), None)
    return root, d


def test_every_question_that_waits_is_in_the_thread_the_card_that_needs_you_shows(tmp_path):
    """The card says who asks and what, once, without the ledger's mark of a choice or of the planner's question and
    without a fact only the harness reads. The thread's file holds no secret that the gate's step does."""
    planner_session_in_shadow()
    root, d = _questions(tmp_path)
    with signed_in(root) as c:
        thread, inbox = c.get(f"{CLIENT}/threads/{TH.PLANNER}").json(), c.get("/api/inbox").json()["gates"]
    cards = [x["gate"] for x in thread["messages"] if x["asks"]]
    assert cards == [{k: v for k, v in g.items() if k not in ("engagement", "holds_run")} for g in inbox]
    choice, step, question = cards
    assert [g["asker"] for g in cards] == ["worker", "worker", "planner"] and thread["planner_asks"] == 1
    assert (choice["text"], choice["name"], choice["covers"]) == ("which host comes first?", "Which host comes first?", [])
    assert (question["text"], question["name"], question["covers"]) == (MAY, MAY, []) and LEAKED in step["text"]
    assert [[(a["label"], a["plain"]) for a in g["answers"]] for g in cards] == [
        [(f"work {CLOUD}", False), ("leave it", False)], [("Allow", True), ("Deny", True)], [("answer", False), ("no answer", True)]]
    assert "Summer2026" not in (d / "threads" / f"{TH.PLANNER}.jsonl").read_text()


def test_the_planners_question_is_answered_from_the_thread_in_his_words_and_takes_no_second_answer(tmp_path):
    """The answer goes by the registry's command as from Needs you, which refuses a key. The line then reads as he
    answered, also where no pass has settled the posting, and the thread's file holds a password of his redacted."""
    planner_session_in_shadow()
    root, d = _questions(tmp_path)
    with signed_in(root) as c:
        def line(text: str) -> tuple[dict, dict]:
            thread = c.get(f"{CLIENT}/threads/{TH.PLANNER}").json()
            return thread, next(y for x in thread["messages"] for y in (x.get("lines") or [x]) if y["name"] == text)

        def answer(option: str, note: str):
            return c.post(f"{CLIENT}/commands/answer", json={**bound, "option": option, "note": note})
        gate = line(MAY)[1]["gate"]
        bound = {"target": gate["handler"], "step": gate["next_step"], "opening": gate["opening"], "ledger": gate["ledger"]}
        assert answer("answer", "").status_code == 409
        refused = answer("answer", "Yes, with the key AKIA" + "IOSFODNN7EXAMPLE")
        assert refused.status_code == 409 and "a secret" in refused.json()["error"], refused.json()
        tag = {"If-None-Match": c.get(f"{CLIENT}/threads/{TH.PLANNER}").headers["ETag"]}
        said = f"Yes, as shopper, {LEAKED}"
        assert answer("answer", said).json()["ok"]
        assert c.get(f"{CLIENT}/threads/{TH.PLANNER}", headers=tag).status_code == 200      # the thread's files are as they were
        thread, asked = line(MAY)
        assert (asked["gate"]["answered"], asked["asks"], thread["planner_asks"]) == (said, False, 0)
        admitted(d)
        assert [line(MAY)[1][k] for k in ("decided", "answer")] == ["approved", said]
        assert answer("no-answer", "").status_code == 409
        _ran(shadow_coordinator(d, FakePlanner()), None)
        _, asked = line(MAY)
    assert (asked["decided"], asked["answer"], asked["asks"]) == (
        "approved", "Yes, as shopper, password: [secret: redacted]", False)
    assert "Summer2026" not in (d / "threads" / f"{TH.PLANNER}.jsonl").read_text()
    assert [(e["choice"], e["note"]) for e in EventStore(d, readonly=True).log.events(0, ["gate.decide"])] == [("answer", said)]
    assert [a["outcome"] for a in audit_lines(root, "cmd.answer")] == ["refused", "refused", "ok", "refused"]


@pytest.mark.parametrize(("gate", "by", "decided", "answer"), [
    ("option", "chat", "denied", "leave it"), ("option", "needs-you", "approved", f"work {CLOUD}"),
    ("step", "needs-you", "approved", ""), ("step", "policy", "approved by policy", "")])
def test_a_decided_question_reads_in_the_thread_by_who_decided_it_and_the_answer_he_picked(tmp_path, gate, by, decided, answer):
    planner_session_in_shadow()
    root, d = _client_gate(tmp_path, _NAMED[gate])
    _ran(shadow_coordinator(d, FakePlanner()), None)
    [step] = [g["next_step"] for g in GT.of(EventStore(d, readonly=True).state, CLOUD)]
    at = {"target": CLOUD, "step": step}
    with signed_in(root) as c:
        if by == "chat":
            [asked] = c.get(f"{CLIENT}/threads/{TH.PLANNER}").json()["messages"]
            assert _in_chat(c, asked["gate"], "2").json()["ok"]
        elif by == "needs-you":
            slug, more = ("answer", {"option": "1"}) if gate == "option" else ("approve", {})
            assert c.post(f"{CLIENT}/commands/{slug}", json={**at, **more}).json()["ok"]
        else:
            with EventStore(d) as st:
                st.apply({"kind": "gate.decide", "scope_item": CLOUD, "next_step": at["step"], "status": "approved"}, actor="coordinator")
        admitted(d)
        _ran(shadow_coordinator(d, FakePlanner()), None)
        lines = [y for x in c.get(f"{CLIENT}/threads/{TH.PLANNER}").json()["messages"] for y in (x.get("lines") or [x])]
    assert [(x["decided"], x["answer"]) for x in lines if x["role"] == "gate"] == [(decided, answer)]


@pytest.mark.parametrize("slug", ["approve", "deny"])
def test_c3_a_proposed_decision_of_a_gate_that_names_such_a_target_is_a_card_that_decides_it(tmp_path, slug):
    """C3: the planner proposes the decision of a gate on such a target: the card's line and step hold the name, and
    approving the card decides the gate."""
    planner_session_in_shadow()
    step = _NAMED["step"]["next_step"]
    root, d = _client_gate(tmp_path, _NAMED["step"])
    with signed_in(root, runs=Core(ScriptedRt({"opus": propose(f"/{slug} {CLOUD}")}))) as c:
        tid, [card] = _cards_of(c, CLIENT)
        out = _approve(c, tid, card["id"], CLIENT)
    assert CLOUD in card["line"] and out["proposal"]["state"] == "approved", out
    admitted(d)
    assert [(e["next_step"], e["status"]) for e in EventStore(d, readonly=True).log.events()
            if e["kind"] == "gate.decide"] == [(step, "approved" if slug == "approve" else "denied")]


@pytest.mark.security
def test_c3_a_secret_beside_such_a_targets_name_is_in_nothing_the_thread_keeps_of_the_gate_and_in_no_card(tmp_path):
    """C3: a password beside the name, in the gate's step and in what its decision covers: the posting holds both redacted,
    and the planner's proposal to approve it is refused."""
    planner_session_in_shadow()
    seen: list[str] = []
    root, d = _client_gate(tmp_path, {"gate_kind": "state-change", "next_step": f"log in to {CLOUD} with {LEAKED}",
                                      "facts": {"object": f"user/{LEAKED.replace(': ', '=')}"}})
    _ran(shadow_coordinator(d, FakePlanner()), None)
    [posting] = TH.records(d, TH.PLANNER)
    assert "[secret: redacted]" in posting["text"] and [("[secret: redacted]" in x["value"]) for x in posting["covers"]] == [True], posting
    with signed_in(root, runs=Core(ScriptedRt({"opus": propose(f"/approve {CLOUD}", seen=seen)}))) as c:
        _tid, cards = _cards_of(c, CLIENT)
    assert cards == [] and "step reads as holding a secret" in seen[0]
    assert "Summer2026" not in (d / "threads" / f"{TH.PLANNER}.jsonl").read_text()


def test_on_a_type_that_does_not_gate_secrets_a_card_keeps_the_models_arguments(tmp_path):
    planner_session_in_shadow()
    c, _root, d = _carded(tmp_path, f"/note {LEAKED}")
    with c:
        tid, [card] = _cards_of(c)
    [stored] = _answered(d, tid)["proposals"]
    assert (stored["args"], stored["line"], card["line"]) == ({"text": LEAKED}, f"/note {LEAKED}", f"/note {LEAKED}")


def test_propose_refuses_what_is_not_a_valid_available_proposable_command_and_makes_a_valid_one_a_card(tmp_path):
    """`docs/security.md`: a proposal is checked against the registry when the assistant makes it."""
    planner_session_in_shadow()
    assert all(head in REGISTRY for head in CA.PROPOSABLE)
    seen: list[str] = []
    rt = ScriptedRt({"opus": propose("/hold 10.0.0.5", "/stop now", "/nosuch x", "/budget 10.0.0.5 lots",
                                       "/delete", "/steer * go", "/hold 10.9.9.9", "just text", seen=seen)})
    c, _root, d = _client(tmp_path, rt)
    with c:
        tid = _thread(c)
        events = _say(c, tid, "what should I do?")
    assert seen[0].startswith("proposed /hold 10.0.0.5")
    assert all(s.startswith("REFUSED:") for s in seen[1:]), seen
    assert "unavailable" in seen[1] and "may propose" in seen[4] and "never *" in seen[5]
    [card] = _answered(d, tid)["proposals"]
    assert (card["line"], card["slug"], card["args"], card["state"]) == ("/hold 10.0.0.5", "hold",
                                                                         {"target": "10.0.0.5"}, "open")
    [shown] = [data for k, data in events if k == "proposal"]
    assert (shown["id"], shown["line"], shown["state"]) == (card["id"], "/hold 10.0.0.5", "open")
    assert events[-1][1]["proposals"] == [shown]


def test_propose_refuses_an_ambiguous_gate_decision_and_a_command_that_needs_a_typed_confirmation(tmp_path, monkeypatch):
    """Two gates pending on 10.0.0.5: `/approve` and `/deny` of the target alone are refused, the step names one. No
    command the assistant may propose asks a typed confirmation; one that did is refused."""
    planner_session_in_shadow()
    monkeypatch.setattr(CA, "PROPOSABLE", (*CA.PROPOSABLE, "delete"))
    seen: list[str] = []
    rt = ScriptedRt({"opus": propose("/approve 10.0.0.5", "/deny 10.0.0.5", "/approve 10.0.0.5 --step=other", "/delete",
                                       seen=seen)})
    c, _root, d = _client(tmp_path, rt)
    EventStore(d).apply({"kind": "gate.open", "scope_item": "10.0.0.5", "gate_kind": "state-change", "next_step": "other"})
    with c:
        tid = _thread(c)
        _say(c, tid, "decide it")
    assert seen[0].startswith("REFUSED:") and "2 pending gates" in seen[0] and "write marker" in seen[0] and "other" in seen[0]
    assert seen[1].startswith("REFUSED:") and "2 pending gates" in seen[1]
    assert seen[2].startswith("proposed /approve 10.0.0.5")
    assert seen[3].startswith("REFUSED:") and "typed confirmation" in seen[3]
    [card] = _answered(d, tid)["proposals"]
    assert card["args"]["step"] == "other" and card["state"] == "open"


def test_propose_checks_an_order_withdrawal_against_the_orders_that_are_active(tmp_path):
    """`/order-withdraw` names an `order`, not a `target`: an order that is withdrawn or never was is refused at
    proposal time with the command's answer, and an active one is a card."""
    planner_session_in_shadow()
    seen: list[str] = []
    rt = ScriptedRt({"opus": propose("/order-withdraw O-1", "/order-withdraw O-9", "/order-withdraw O-2", seen=seen)})
    c, _root, d = _client(tmp_path, rt)
    s = EventStore(d)
    for text in ("first", "second"):
        s.apply({"kind": "order.add", "text": text}, actor="operator")
    s.apply({"kind": "order.withdraw", "id": "O-1"}, actor="operator")
    with c:
        tid = _thread(c)
        _say(c, tid, "tidy the orders")
    assert seen[0].startswith("REFUSED:") and "does not take O-1" in seen[0] and "O-2" in seen[0], seen
    assert seen[1].startswith("REFUSED:") and "does not take O-9" in seen[1], seen
    assert seen[2].startswith("proposed /order-withdraw O-2"), seen
