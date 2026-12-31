"""What the console's API returns of the ledger's records (holds and their answers, gates, tries, test accounts, leads,
dead ends, starts), and the operator's messages and requests beside a turn outside a run. The real registry, ledger
and app; no model, no Docker."""
import asyncio
import re
import threading
import time
from typing import Any

import pytest
from fixtures import planner_messages as PM
from fixtures.assistant import ScriptedRt
from fixtures.coordinator import SI, admitted
from fixtures.core import Core
from fixtures.heartbeat import held_lock, live_heartbeat
from fixtures.ledger_seed import (
    ALICE,
    BOB,
    REPO,
    as_worker,
    attempt,
    audited,
    cut,
    deadend,
    host_lead,
    lead_rows,
    on_one_host,
    provided,
    ret,
    seed,
    spawn,
    surfaces,
)
from fixtures.planner_messages import ASKED, BASE, _done, _send, _turns
from fixtures.runtime import fake_hub  # noqa: F401  (autouse: an in-memory hub serves the tools)
from fixtures.web import ENG, actions, command, index_lines, seeded_client, signed_in, target_pane

from magi.coordinator import planner as PL
from magi.engagement import threads as TH
from magi.state import EventStore
from magi.state import gate_ask as GA
from magi.state import gates as GT
from magi.state import receipts as RC
from magi.state.views import viewed
from magi.web import assistant as WA

HOST, OTHER = "10.0.0.5", "10.0.0.6"
shadow_lab = PM.shadow_lab  # the shared fixture of fixtures.planner_messages, named here for pytest


@pytest.fixture
def lab(tmp_path):
    """(client, engagement dir) of the seeded lab with a second target `OTHER`, on which nothing is recorded."""
    c, _root, d = seeded_client(tmp_path, browser=True)
    with EventStore(d) as s:
        seed(s, OTHER)
    return c, d


def _listed(c, si: str, **params) -> dict[str, Any]:
    return next(x for g in c.get(f"{ENG}/targets", params=params).json()["groups"] for x in g["rows"] if x["id"] == si)


def _takes(c, slug: str, si: str) -> bool:
    """Whether command `slug` is offered on target `si`."""
    return si in actions(c)[slug]["choices"].get("target", ())


def _detail(c, si: str) -> dict[str, Any]:
    return c.get(f"{ENG}/targets/{si.replace('#', '%23')}").json()


def _answer(c, hold: dict[str, Any], option: str):
    """The answer a card sends: the option, bound to the opening and the ledger the card was shown for."""
    return command(c, "answer", target=hold["handler"], step=hold["next_step"], opening=hold["opening"],
                   ledger=hold["ledger"], option=option)


# ---------------------------------------------------------------- a target on hold

def test_a_held_target_shows_the_one_question_that_holds_it_with_its_two_answers(lab):
    """The pane gives the opening an answer binds to, though another ask is pending; a held target takes a steer and no
    second hold."""
    c, d = lab
    with EventStore(d) as s:
        s.apply(GA.blocked_ask(OTHER, "a VPN profile"))
    assert command(c, "hold", target=OTHER).json()["ok"] is True
    card, row = target_pane(c, OTHER), _listed(c, OTHER, state="held")
    hold = card["hold"]
    assert (hold["ask"], [o["id"] for o in hold["options"]]) == (GT.HOLD, [GT.GO_ON, GT.SET_ASIDE])
    assert isinstance(hold["opening"], int) and hold["ledger"] and hold["answered"] is None
    assert (card["status"], row["status"]) == ("held", "held")
    assert row["gate"]["ask"] == GT.HOLD and len(card["gates"]) == 2
    assert all(word in card["sentence"] for word in ("go on", "set aside", "held by the operator"))
    assert _takes(c, "steer", OTHER) and _takes(c, "reopen", OTHER) and not _takes(c, "hold", OTHER)


def test_an_answer_with_no_run_live_shows_on_the_hold_until_a_pass_applies_it_and_then_the_target_works(lab):
    """Until the next run's first pass applies the answer, the target stays held and shows what was answered."""
    c, d = lab
    command(c, "hold", target=OTHER)
    hold = target_pane(c, OTHER)["hold"]
    assert _answer(c, hold, GT.GO_ON).json()["ok"] is True
    _answer(c, hold, GT.SET_ASIDE)
    card = target_pane(c, OTHER)
    assert (card["status"], card["hold"]["answered"]) == ("held", "go on")
    assert GT.worded("pending", "operator", who=GT.waits_for(True, "go on")) in card["sentence"]
    [asked] = [g for g in c.get("/api/inbox").json()["gates"] if g["handler"] == OTHER]
    assert asked["answered"] == "go on" and _detail(c, OTHER)["standing"][0]["waits"] == GT.waits_for(True, "go on")
    assert index_lines(c)["box1"]["yours"] == 0                                      # the seeded gate is the policy's
    admitted(d)
    card = target_pane(c, OTHER)
    assert (card["status"], card["hold"]) == ("untouched", None)


def test_an_answer_sent_from_a_card_whose_hold_was_answered_and_asked_again_does_not_show_as_its_answer(lab):
    """The answer is bound to the first opening, so the second question still waits for the operator."""
    c, d = lab
    command(c, "hold", target=OTHER)
    old = target_pane(c, OTHER)["hold"]
    _answer(c, old, GT.GO_ON)
    admitted(d)
    with EventStore(d) as s:                                                         # a session read the decision
        s.apply({"kind": "gate.close", "scope_item": OTHER, "next_step": old["next_step"]})
    command(c, "hold", target=OTHER)
    _answer(c, old, GT.SET_ASIDE)
    hold = target_pane(c, OTHER)["hold"]
    assert hold["opening"] != old["opening"] and hold["answered"] is None


def test_a_repository_with_a_held_surface_names_it_and_only_the_surface_carries_the_question(lab):
    c, d = lab
    with EventStore(d) as s:
        session, parser = cut(s, "auth-session", "xml-parser")
    command(c, "hold", target=session)
    repo, held, free = (target_pane(c, si) for si in (REPO, session, parser))
    assert (repo["status"], repo["hold"]) == ("held", None) and "auth-session" in repo["sentence"]
    assert _takes(c, "hold", REPO)                                                   # its other surface takes one
    assert held["hold"]["handler"] == session and free["hold"] is None
    command(c, "hold", target=parser)
    assert not _takes(c, "hold", REPO)


def test_a_host_with_a_leads_row_counts_both_and_carries_its_own_question_beside_the_leads(lab):
    """A host is worked on its own row beside its leads': held on the lead's row alone it names that row and shows no
    question of its own; held itself, it shows its own. The list calls the lead's row by the lead's number and name."""
    c, d = lab
    with EventStore(d) as s:
        [lead] = lead_rows(s, OTHER, host_lead(s, OTHER, "/login"))
    assert _listed(c, OTHER)["closed"] == {"closed": 0, "rows": 2} and _listed(c, lead)["parent"] == OTHER
    assert _listed(c, lead)["name"] == "F-001 The input at /login is a way in"
    command(c, "hold", target=lead)
    host, held = target_pane(c, OTHER), target_pane(c, lead)
    assert (host["status"], host["hold"]) == ("held", None) and f"1 of its 2 rows ({held['track']})" in host["sentence"]
    assert held["hold"]["handler"] == lead
    command(c, "hold", target=OTHER)
    assert target_pane(c, OTHER)["hold"]["handler"] == OTHER


def test_a_gate_the_policy_decides_is_not_told_as_waiting_for_the_operator_while_a_question_is(lab):
    """A ctf lab's gate policy decides the state-change gate at its next pass; a question is the operator's."""
    c, d = lab
    [gate] = c.get(f"{ENG}/tabs/console").json()["pending"]
    card = target_pane(c, HOST)
    assert gate["waits"] is False and card["status"] != "waiting"
    assert GT.worded("pending", "operator", who=GT.waits_for(False)) in card["sentence"]
    with EventStore(d) as s:
        s.apply(GA.gate("operator", HOST, "which tenant is ours?", ask="question"))
    card = target_pane(c, HOST)
    assert card["status"] == "waiting" and "which tenant is ours?" in card["sentence"]


def test_the_targets_page_words_an_open_gate_as_the_status_listing_does(lab):
    """The client words none: the page gives the words `magi status` prints, not the standing's name."""
    c, d = lab

    def told() -> str:
        [gate] = _detail(c, HOST)["standing"]
        with EventStore(d) as s, s.pinned():
            [line] = RC.standing_lines(s.state, s.projected(GT.HISTORY), lambda g: False)
        assert f"GATE [{gate['said']}]" in line and f"waits for {gate['waits']}" in line
        return gate["said"]
    assert told() == "pending"
    with EventStore(d) as s:
        s.apply({"kind": "gate.decide", "scope_item": HOST, "status": "approved"}, actor="operator")
    assert GT.worded("stands", "operator") in told()


# ---------------------------------------------------------------- tries, accounts, leads, dead ends, starts

def test_a_targets_tries_are_those_the_ledger_counted_on_every_surface(lab):
    """A structural try spends none, so the list and the pane count two while the pane lists all three, oldest first."""
    c, d = lab
    with EventStore(d) as s:
        for facet, outcome in (("ssh", "failed"), ("smb", "failed"), ("rdp", "structural")):
            attempt(s, OTHER, facet, outcome, actor=None)
    assert (_listed(c, OTHER)["attempts"], _detail(c, OTHER)["x"]["attempts"]) == (2, 2)
    assert [a["facet"] for a in _detail(c, OTHER)["attempts"]] == ["ssh", "smb", "rdp"]
    assert c.get(f"{ENG}/targets", params={"sort": "attempts"}).json()["groups"][0]["rows"][0]["id"] == OTHER


def test_a_test_account_shows_how_targets_share_it_and_which_one_holds_it(lab):
    c, d = lab
    with EventStore(d) as s:
        auth, _web = on_one_host(s, "10.0.0.7")
        provided(s, "alice", on="10.0.0.7", sharing="exclusive")
        provided(s, "bob", on="10.0.0.7", sharing="shared")
        s.apply({"kind": "cred.set", "cred": "loot/db.pw", "type": "password", "username": "sa", "found_on": OTHER})
        s.apply({"kind": "account.lease", "cred": ALICE, "scope_item": auth})
    creds = {x["cred"]: x for x in c.get(f"{ENG}/tabs/intel", params={"sub": "creds"}).json()["creds"]}
    assert creds[ALICE]["account"] == {"sharing": "exclusive", "holder": auth, "own": False, "draining": []}
    assert (creds[BOB]["account"]["sharing"], creds[BOB]["account"]["holder"]) == ("shared", None)
    assert (creds[ALICE]["status"], creds["loot/db.pw"]["status"]) == ("approved", "pending")
    assert creds["loot/db.pw"]["account"] is None                                    # a captured credential is no test account


def test_a_lead_is_listed_with_the_row_that_owes_it_and_told_on_that_rows_card(lab):
    """Until its surface is open a lead is the repository's to answer; a dead end of the surface ends it."""
    c, d = lab
    with EventStore(d) as s:
        audited(s, REPO)
        spawn(s, REPO, worker_id="worker:w1")
        as_worker(s, {"kind": "lead.add", "claim": "the session cookie is unsigned", "for_class": "auth-session",
                      "saw": "the Set-Cookie header of the login"}, "worker:w1")
        ret(s, REPO)

    def lead() -> dict[str, Any]:
        [group] = c.get(f"{ENG}/tabs/findings", params={"sub": "leads"}).json()["groups"]
        assert group["key"] == "owed"
        return c.get(f"{ENG}/frags/lead", params={"id": group["rows"][0]["id"]}).json()["lead"]
    assert (lead()["where"], lead()["row"]) == (f"{REPO}#auth-session", REPO)
    page = _detail(c, REPO)
    assert lead()["id"] in [f["id"] for f in page["facets"]]
    assert any(lead()["id"] in x["text"] for x in (*page["card"]["lines"], *page["card"]["history"]))
    with EventStore(d) as s:
        [surface] = surfaces(s, REPO, "auth-session")
    fid = lead()["id"]
    assert lead()["row"] == surface
    with EventStore(d) as s:
        spawn(s, surface, worker_id="worker:w2")
        as_worker(s, deadend(surface, facets=[fid]), "worker:w2")
        assert _leads(c, s) == ([], 1)
        ret(s, surface)
        s.apply({"kind": "coverage.close", "scope_item": surface, "state": "covered", "verdict": "clean"}, actor="coordinator")
        assert _leads(c, s) == ([], 1) and s.verify()
    assert {f["id"]: f["state"] for f in _detail(c, surface)["facets"]}[fid] == "closed"


def _leads(c, s) -> tuple[list[str], int]:
    """The leads the page lists, which the planner's lens and the counts of the brief hold too, and how many ended."""
    groups = {g["key"]: g for g in c.get(f"{ENG}/tabs/findings", params={"sub": "leads"}).json()["groups"]}
    ids = sorted(f["id"] for key in ("settle", "owed") if key in groups for f in groups[key]["rows"])
    assert re.findall(r"^ *(F-\d+) ", viewed(s, "planner-chain").partition("-- leads")[2], re.MULTILINE) == ids
    assert sum(map(int, re.findall(r"LEADS (\d+)", viewed(s, "brief")))) == len(ids)
    return ids, sum(g["total"] for key, g in groups.items() if key not in ("settle", "owed"))


def test_only_a_lead_that_still_owes_an_answer_is_listed_and_not_tested_says_why_each_other_ended(lab):
    """Listed: open, doubted and imported leads. "Not tested" says why each other one ended, and a met condition lists a
    waiting one again."""
    c, d = lab
    with EventStore(d) as s:
        open_, doubted, refuted, moot, spent, parked = (host_lead(s, OTHER, f"/{x}") for x in (
            "open", "doubted", "refuted", "moot", "spent", "parked"))
        asked = s.apply({"kind": "lead.add", "scope_item": OTHER, "claim": "an order is read by its number", "saw": "ids in a row"},
                        actor="operator").split()[1]
        abroad = s.apply({"kind": "finding.lead", "scope_item": "10.0.0.9", "title": "SQL injection", "root_cause": "sqli",
                          "lead_from": "labs/v1 F-001"}, actor="operator").split()[1]
        assert _leads(c, s) == ([open_, doubted, refuted, moot, spent, parked, asked, abroad], 0)
        spawn(s, OTHER, worker_id="worker:w1")
        as_worker(s, {"kind": "facet.waive", "scope_item": OTHER, "facet": doubted, "why": "absent", "reason": "no such form is served"}, "worker:w1")
        as_worker(s, deadend(OTHER, facets=[refuted, asked]), "worker:w1")
        s.apply({"kind": "facet.rule", "scope_item": OTHER, "rule_out": [{"id": moot, "reason": "the form is a demo"}]}, actor="operator")
        attempt(s, OTHER, spent, "failed", exhausted=True)
        as_worker(s, deadend(OTHER, "transient", facets=[parked], unless=["the signing key read"], severity="high",
                             objective="forge it", failure_signature="no key"), "worker:w1")
        assert _leads(c, s) == ([open_, doubted, abroad], 5)
        gaps = viewed(s, "debrief").partition("-- Not tested --")[2]
        for fid, said, why in ((refuted, "a lead, tried and no flaw shown", "sqli on /login: waf 403"),
                               (moot, "a lead ruled out without a try", "the form is a demo"),
                               (spent, "a lead, tried and no flaw shown", "its tries are exhausted"),
                               (parked, "a lead, waiting for a condition", "forge it: no key"),
                               (asked, "a lead, tried and no flaw shown", "sqli on /login: waf 403")):
            assert [f"{said} — " in x and why in x for x in gaps.splitlines() if f"[{fid}; on {OTHER}" in x] == [True], fid
        s.apply({"kind": "map.upsert_host", "host": OTHER, "facts": ["signing-key=in the backup"]})
        s.apply({"kind": "deadend.meet", "deadend": "DE-2", "condition": 1, "fact": "signing-key", "on": OTHER}, actor="operator")
        assert _leads(c, s) == ([open_, doubted, parked, abroad], 4) and s.verify()


def test_a_claim_a_later_session_ended_without_confirming_reads_unconfirmed(lab):
    c, d = lab
    with EventStore(d) as s:
        for worker in ("worker:w1", "worker:w2"):
            spawn(s, OTHER, worker_id=worker)
            if worker == "worker:w1":
                as_worker(s, deadend(OTHER), worker)
            ret(s, OTHER)
    assert c.get(f"{ENG}/frags/dead_end", params={"id": "DE-1"}).json()["dead_end"]["state"] == "unconfirmed"


def test_a_start_that_goes_on_with_its_stage_says_what_it_started_for(lab):
    c, d = lab
    with EventStore(d) as s:
        spawn(s, OTHER, worker_id="worker:w1", session_id="s1", producer="first", why="first")
        ret(s, OTHER, ending="error")
        s.apply({"kind": "steer", "scope_item": OTHER, "text": "look at 8080"}, actor="operator")
        spawn(s, OTHER, worker_id="worker:w1", session_id="s1", producer="course", why="course")
        s.apply({"kind": "session.read", "scope_item": OTHER, "worker_id": "worker:w1",
                 "upto": s.state["steers"][0]["at"]})
    assert [(x["producer"], x["why"], x["cause"]) for x in _detail(c, OTHER)["starts"]] == [
        ("course", "course", "steer"), ("first", "first", None)]


# ---------------------------------------------------------------- the messages and requests beside a turn

def test_a_message_sent_while_a_run_that_does_not_answer_holds_the_ledger_is_answered_once_that_run_is_gone(
        shadow_lab, monkeypatch):
    """The live run holds the coordinator's lock and answers no message, so it waits until the run lets go."""
    root, d, _st = shadow_lab
    monkeypatch.setattr(PL, "RETRY_S", 0.05)
    monkeypatch.setattr(WA, "FIRST_S", 0.2)
    answered = threading.Event()

    def step(_ctx, _text, _emit) -> str:
        answered.set()
        return "The API is next."
    rt = ScriptedRt({"opus": step})
    with signed_in(root, runs=Core(rt)) as web:
        with held_lock(d):
            live_heartbeat(d, "draining", answers=False)
            sent = _send(web, ASKED)
            waited = web.post(f"{BASE}/threads/{TH.PLANNER}/answer").json()
            assert (waited["by"], waited["messages"]) == ("outside", []) and _turns(d) == [] and not answered.is_set()
        live_heartbeat(d, "done")
        assert answered.wait(10)
        [turn] = _turns(d)
        done = _done(web, turn)
    assert (done["state"], done["said"]) == ("done", [sent["messages"][0]["id"]]) and len(_turns(d)) == 1


def test_a_hold_typed_while_a_turn_answers_a_message_takes_effect_when_the_turn_ends_with_no_run_live(shadow_lab):
    """The turn holds the coordinator's lock, so the /hold is only recorded; the turn's process applies it as the turn
    ends."""
    root, d, st = shadow_lab
    seed(st, SI)
    reached, go = threading.Event(), threading.Event()

    async def step(_ctx, _text, _emit) -> str:
        reached.set()
        assert await asyncio.to_thread(go.wait, 10)
        return "The host is next."
    rt = ScriptedRt({"opus": step})
    with signed_in(root, runs=Core(rt)) as web:
        _send(web, ASKED)
        assert reached.wait(10)
        [pending] = _turns(d)
        held = web.post(f"{BASE}/commands/hold", json={"target": SI}).json()
        before = web.get(f"{BASE}/targets/{SI}").json()["x"]["held"]
        go.set()
        _done(web, pending)
        deadline = time.monotonic() + 10
        while not (after := web.get(f"{BASE}/targets/{SI}").json()["x"])["held"] and time.monotonic() < deadline:
            time.sleep(0.02)
    assert held["ok"] is True and before is False
    assert after["held"] is True and after["hold"]["ask"] == GT.HOLD
    assert TH.waiting(TH.records(d, TH.PLANNER)) == []
