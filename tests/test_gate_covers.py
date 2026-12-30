"""What a decision of a gate covers, its destination and its typed subjects, is shown wherever the operator decides
it or reads it (`state/gate_ask.py::shown`): the posting in the planner's thread, a card the planner proposes for
`/approve`, Needs you, `/status` and `magi status`, and the answer of the command that decides it. The worker words
the step, so the step alone never says what an approval reaches. Real `gate_request` calls, the real ledger,
coordinator and web app; no model, no Docker."""
import asyncio

import pytest
from fixtures.assistant import ScriptedRt, propose
from fixtures.coordinator import SI, FakePlanner, shadow_coordinator
from fixtures.core import Core
from fixtures.frozen import frozen_cfg
from fixtures.ledger_seed import seed, spawn
from fixtures.planner_thread import BASE, _lab, _thread
from fixtures.runtime import fake_hub  # noqa: F401  (autouse: an in-memory hub serves the tools)
from fixtures.web import signed_in
from fixtures.web_console import _say, planner_session_in_shadow
from fixtures.worker import caller, context_of, mcp_over, tool_text

from magi.coordinator.gates import standing
from magi.engagement import threads as TH
from magi.state import EventStore

pytestmark = pytest.mark.security

MILD = "reach the login API on 10.1.2.3"
ASKS = {
    "a network": ({"kind": "scope", "host": "10.0.0.0/8"}, [("Destination", "10.0.0.0/8")]),
    "every loop": ({"kind": "noise", "burst": "*"},
                   [("Covers", f"every request loop on {SI} that names no path, for good")]),
    "a tool and an object": (
        {"kind": "state-change", "burst": "tool:hydra", "object": "user/admin"},
        [("Covers", f"every run of hydra on {SI}, for good"), ("Covers", "changes to user/admin")]),
}


@pytest.fixture(params=ASKS)
def asked(request, tmp_path) -> tuple:
    """(engagements root, engagement directory, its ledger, what the gate covers): a supervised lab whose handler of
    SI asked for a step in mild words that covers more than they say."""
    root, d, st = _lab(tmp_path)
    seed(st, SI)
    spawn(st, SI, worker_id="worker:w1")
    ask, covers = ASKS[request.param]
    said = tool_text(caller(mcp_over(context_of(d, "handler", store=st)))("gate_request", next_step=MILD, **ask))
    assert said.startswith("parked"), said
    return root, d, st, [{"label": label, "value": value} for label, value in covers]


def test_the_posting_in_the_planners_thread_and_needs_you_show_what_an_approval_covers(asked):
    """O3: one card decides the gate, the ledger's, in the chat and in Needs you. It shows what each answer does, and the
    destination and the subjects that its approval, bound to that opening, then covers."""
    root, d, _st, covers = asked
    c = shadow_coordinator(d, FakePlanner(), wait_for_operator=False)
    try:
        asyncio.run(c.tick())
    finally:
        c.close()
    [posting] = [r for r in _thread(d) if r["role"] == "gate"]
    with signed_in(root) as web:
        [shown] = [m for m in web.get(f"{BASE}/threads/{TH.PLANNER}").json()["messages"] if m["id"] == posting["id"]]
        [gate] = web.get("/api/inbox").json()["gates"]
        card = shown["gate"]
        slug, option = ("answer", {"option": card["answers"][0]["id"]}) if card.get("options") else ("approve", {})
        ran = web.post(f"{BASE}/commands/{slug}", json={"target": card["handler"], "step": card["next_step"], "opening": card["opening"],
                                                        "ledger": card["ledger"], **option}).json()
    assert card == {k: v for k, v in gate.items() if k not in ("engagement", "holds_run")}
    assert card["covers"] == shown["covers"] == covers and all(a["effect"] for a in card["answers"])
    assert ran["ok"] and all(c["value"] in ran["message"] for c in covers), ran


def test_a_card_the_planner_proposes_for_approve_shows_what_it_covers_and_so_does_its_answer(asked):
    root, _d, _st, covers = asked
    planner_session_in_shadow()
    rt = ScriptedRt({"opus": propose(f"/approve {SI}", f"/steer {SI} try the API")})
    with signed_in(root, runs=Core(rt)) as web:
        cards = {p["slug"]: p for p in _say(web, TH.PLANNER, "what now?", BASE)[-1][1]["proposals"]}
        ran = web.post(f"{BASE}/threads/{TH.PLANNER}/proposals/{cards['approve']['id']}/approve", json={}).json()
    assert cards["approve"]["covers"] == covers and MILD in cards["approve"]["subject"]
    assert cards["steer"]["covers"] == []
    assert all(c["value"] in ran["proposal"]["result"] for c in covers), ran["proposal"]["result"]


def test_status_shows_what_an_open_gate_covers(asked):
    root, d, _st, covers = asked
    with signed_in(root) as web:
        typed = web.post(f"{BASE}/console", json={"text": "/status"}).json()["message"]
    [line] = [x for x in standing(EventStore(d, readonly=True), frozen_cfg()) if x.startswith("GATE")]
    assert line in typed
    assert all(f"{c['label']}: {c['value']}" in line for c in covers), line
