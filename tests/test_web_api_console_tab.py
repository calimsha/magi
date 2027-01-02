"""The client's Overview (`GET …/tabs/console`): the pending gates, the live workers and the timeline it carries,
and the gate decisions typed or carried by a needs-you card."""
import shutil

import pytest
from fixtures.coordinator import admitted
from fixtures.heartbeat import live_heartbeat, worker_status
from fixtures.ledger_seed import last_seq, notes_of, on_a_line, seed
from fixtures.runtime import fake_hub  # noqa: F401  (autouse: an in-memory hub serves the tools)
from fixtures.web import (
    ENG,
    command,
    empty_client,
    live_handler,
    seed_engagement,
    seeded_client,
)
from fixtures.web_console import _typed

from magi.commands import ops as OPS
from magi.state import EventStore
from magi.state import gates as GT
from magi.web import console as WC


def _text(entries) -> str:
    return "\n".join(i["text"] for i in entries)


def _timeline(c) -> list[dict]:
    return c.get(f"{ENG}/tabs/console").json()["lines"]


# ---------------------------------------------------------------- the run view: the gates, the workers, the timeline
def test_the_console_tab_carries_the_pending_gates_and_the_timeline(tmp_path):
    c, _root, _d = seeded_client(tmp_path, browser=True)
    tab = c.get(f"{ENG}/tabs/console").json()
    [gate] = tab["pending"]
    assert (gate["handler"], gate["kind"], gate["next_step"], gate["status"]) == ("10.0.0.5", "state-change",
                                                                                  "write marker", "pending")
    assert gate["ctx"]["objective"] == "map the surface" and gate["ctx"]["binding"] == "glm"   # the gate with its handler
    entries = _timeline(c)
    assert [i["kind"] for i in entries] == ["event", "gate", "finding"]     # spawn, gate, finding; init, seed, map and cleanup have no line
    assert on_a_line(_text(entries), "10.0.0.5", "glm")


def test_each_live_worker_is_told_with_the_row_it_works_and_what_its_session_takes(tmp_path):
    """A hold leaves a row's session at work and open to a steer; a deliverable's reviewer is on no row, so it takes
    only what is asked of a session."""
    c, _root, d = seeded_client(tmp_path, browser=True)
    assert c.get(f"{ENG}/tabs/console").json()["workers"] == []
    keys = ("handler:10.0.0.5", "reviewer:deliverable")
    live_heartbeat(d, "running", running=("10.0.0.5",), workers=keys, worker_status={k: worker_status(tool_calls=2) for k in keys},
                   notices=["RoE hold: blackout window"])

    def told() -> list[tuple]:
        return [(w["key"], w["calls"], w["row"], w["objective"], w["binding"])
                for w in c.get(f"{ENG}/tabs/console").json()["workers"]]

    def takes() -> dict[str, list[str]]:
        """The commands a page offers on each live session: those on the session itself and those on its row."""
        m = c.get(f"{ENG}/tabs/console").json()
        return {w["key"]: sorted(a["slug"] for a in m["a"].values() for thing, about in (("worker", w["key"]), ("row", w["row"]))
                                 if about and thing in a["on"] and about in a["choices"].get(a["on"][thing], ()))
                for w in m["workers"]}
    assert told() == [(keys[0], 2, "10.0.0.5", "map the surface", "glm"), (keys[1], 2, None, None, None)]
    assert takes() == {keys[0]: ["budget", "cancel", "handback", "retire", "steer"], keys[1]: ["budget", "cancel"]}
    with EventStore(d) as s:
        s.apply(GT.hold_gate("10.0.0.5"), actor="operator")
    assert "steer" in takes()[keys[0]]
    assert c.get(f"{ENG}/tabs/console").json()["notices"] == ["RoE hold: blackout window"]
    live_heartbeat(d, "stopped", notices=["RoE hold: blackout window"])
    assert c.get(f"{ENG}/tabs/console").json()["notices"] == []                     # a notice of a run that is not live


def test_typed_commands_decide_the_gates_and_a_refusal_writes_nothing(tmp_path):
    c, _root, d = seeded_client(tmp_path, browser=True)
    assert _typed(c, "/steer 10.0.0.5 try the login form last").json()["ok"] is True
    seq = last_seq(d)
    for slug in ("approve", "deny"):                                # a refusal decides nothing and writes nothing
        bad = command(c, slug, target="nope")
        assert bad.status_code >= 400 and bad.json()["ok"] is False and "nope" in bad.json()["error"]
    assert last_seq(d) == seq
    assert _typed(c, "/approve 10.0.0.5 only read-only").json()["ok"] is True
    admitted(d)
    g = EventStore(d).state["gates"]["open"][0]
    assert g["status"] == "approved" and g["note"] == "only read-only" and "only read-only" not in notes_of(d)
    assert any(i["kind"] == "gate" and "only read-only" in i["text"] for i in _timeline(c))
    assert c.get(f"{ENG}/tabs/console").json()["pending"] == []
    seq = last_seq(d)
    assert _typed(c, "/approve").json()["ok"] is False and _typed(c, "/bogus").json()["ok"] is False
    assert last_seq(d) == seq                                                        # no gate left to decide, no such command


def test_a_decision_in_the_gates_removes_its_card_and_keeps_the_note(tmp_path):
    c, _root, d = seeded_client(tmp_path, browser=True)
    assert _typed(c, "/deny 10.0.0.5 too noisy").json()["ok"] is True
    admitted(d)
    g = EventStore(d).state["gates"]["open"][0]
    assert g["status"] == "denied" and g["note"] == "too noisy"
    assert c.get(f"{ENG}/tabs/console").json()["pending"] == []                    # nothing pending: the box is gone
    assert [g for g in c.get("/api/inbox").json()["gates"] if g["handler"] == "10.0.0.5"] == []


def test_a_hostile_scope_item_is_plain_data_to_the_client_and_decides_exactly_its_own_gate(tmp_path):
    """A Needs-you card sends its gate's scope item and step as arguments, so a quote or a semicolon in them is only
    data."""
    c, _root, d = seeded_client(tmp_path, browser=True)
    hostile = "x';alert(1);//"
    s = EventStore(d)
    seed(s, hostile)
    s.apply({"kind": "gate.open", "scope_item": hostile, "gate_kind": "state-change", "next_step": "x"}, actor="operator")
    s.close()
    tab = c.get(f"{ENG}/tabs/console").json()
    assert hostile in [g["handler"] for g in tab["pending"]]
    assert c.get(f"{ENG}/targets/{hostile}").status_code == 200
    r = c.post(f"{ENG}/commands/approve", json={"target": hostile, "step": "x", "note": "fine"})
    assert r.json()["ok"] is True
    admitted(d)
    states = {(g["handler"], g["next_step"]): g["status"] for g in EventStore(d).state["gates"]["open"]}
    assert states == {("10.0.0.5", "write marker"): "pending", (hostile, "x"): "approved"}
    assert [g["handler"] for g in c.get(f"{ENG}/tabs/console").json()["pending"]] == ["10.0.0.5"]


def test_a_needs_you_card_decides_its_gate_when_another_of_its_target_differs_from_its_step_by_blanks_alone(tmp_path):
    """The registry trims an argument, so the two steps read alike: the card's opening tells them apart."""
    c, _root, d = seeded_client(tmp_path, browser=True)
    with EventStore(d) as s:
        s.apply({"kind": "gate.open", "scope_item": "10.0.0.5", "gate_kind": "state-change", "next_step": "write marker "})
    cards = {g["next_step"]: g for g in c.get(f"{ENG}/tabs/console").json()["pending"]}

    def decide(slug: str, step: str) -> dict[str, str]:
        g = cards[step]
        r = command(c, slug, target=g["handler"], step=step, opening=g["opening"], ledger=g["ledger"])
        assert r.json()["ok"] is True, r.json()
        admitted(d)
        return {g["next_step"]: g["status"] for g in GT.of(EventStore(d, readonly=True).state, "10.0.0.5")}
    assert decide("approve", "write marker ") == {"write marker": "pending", "write marker ": "approved"}
    assert decide("deny", "write marker") == {"write marker": "denied", "write marker ": "approved"}


def test_a_needs_you_card_shown_before_its_engagement_was_made_anew_decides_nothing(tmp_path):
    """The gate of the new engagement pends at the same ledger position, so only the ledger's id tells the old card from
    the new one."""
    c, _root, d = seeded_client(tmp_path, browser=True)
    [card] = c.get(f"{ENG}/tabs/console").json()["pending"]
    with EventStore(d, readonly=True) as s:
        assert card["ledger"] == s.ledger_id
    assert [g["ledger"] for g in c.get("/api/inbox").json()["gates"]] == [card["ledger"]]
    shutil.rmtree(d)
    seed_engagement(tmp_path)
    [again] = c.get(f"{ENG}/tabs/console").json()["pending"]
    assert again["opening"] == card["opening"] and again["ledger"] != card["ledger"]
    sent = {"target": card["handler"], "step": card["next_step"], "opening": card["opening"], "ledger": card["ledger"]}
    r = command(c, "approve", **sent)
    assert r.status_code == 409 and OPS.OTHER_LEDGER in r.json()["error"], r.json()
    assert command(c, "approve", **{**sent, "ledger": 7}).status_code == 400
    with EventStore(d, readonly=True) as s:
        assert [g["status"] for g in GT.of(s.state, "10.0.0.5")] == ["pending"] and s.log.events(0, ["gate.decide"]) == []
    assert command(c, "deny", **{**sent, "ledger": again["ledger"]}).json()["ok"] is True
    admitted(d)
    assert [g["status"] for g in GT.of(EventStore(d, readonly=True).state, "10.0.0.5")] == ["denied"]


@pytest.mark.security
def test_a_past_decision_is_turned_round_by_its_opening_and_a_card_of_that_opening_changes_none(tmp_path):
    """G3: the card of a denied burst approves nothing afterwards; only the operator's word on the decision, which names
    its opening and no ledger, allows the burst."""
    c, _root, d = seeded_client(tmp_path, browser=True)
    step = "guess the login"
    with EventStore(d) as s:
        s.apply({"kind": "gate.open", "scope_item": "10.0.0.5", "gate_kind": "noise", "next_step": step, "facts": {"burst": ["/login"]}})
    [card] = [g for g in c.get(f"{ENG}/tabs/console").json()["pending"] if g["next_step"] == step]
    sent = {"target": "10.0.0.5", "opening": card["opening"]}
    assert command(c, "deny", **sent, step=step, ledger=card["ledger"]).json()["ok"] is True
    admitted(d)

    def pane() -> tuple[list, list[str]]:
        out = c.get(f"{ENG}/targets/10.0.0.5").json()
        return [(e["status"], e["opening"]) for e in out["decisions"]], out["a"]["approve"]["choices"].get("opening", [])
    assert pane() == ([("denied", card["opening"])], [str(card["opening"])])
    for ledger in (card["ledger"], None):
        assert command(c, "approve", **sent, step=step, ledger=ledger).json()["ok"] is False
    admitted(d)
    assert pane()[1] == [str(card["opening"])]
    said = command(c, "approve", target="10.0.0.5", opening=str(card["opening"])).json()
    assert said["ok"] is True, said
    admitted(d)
    decisions, turnable = pane()
    assert decisions[0][0] == "approved" and turnable == []
    assert command(c, "deny", **sent).json()["ok"] is True             # its opening an integer, and still no ledger
    admitted(d)
    assert pane()[0][0][0] == "denied"


def test_a_deliverable_review_is_a_line_of_the_timeline(tmp_path):
    c, _root, d = seeded_client(tmp_path, browser=True)
    st = EventStore(d)
    st.apply({"kind": "deliverable.review", "artifact": "/workspace/writeup.md", "round": 1, "verdict": "revise",
              "note": "no timeline"})
    st.apply({"kind": "deliverable.review", "artifact": "/workspace/writeup.md", "round": 2, "verdict": "accept"})
    feed = _text(_timeline(c))
    assert on_a_line(feed, "revise", "no timeline") and on_a_line(feed, "/workspace/writeup.md", "accept")
    assert on_a_line(feed, "F1", "weak config")


def test_the_run_view_stands_until_a_line_lands_or_a_workers_figures_change(tmp_path):
    c, _root, d = seeded_client(tmp_path, browser=True)

    def moved() -> bool:
        """Whether the view is another than the one last asked for: a 200 to its tag, not a 304."""
        r = c.get(f"{ENG}/tabs/console", headers={"If-None-Match": tag[0]} if tag else {})
        tag[:] = [r.headers["etag"]]
        return r.status_code == 200
    tag: list[str] = []
    assert moved() and not moved()
    EventStore(d).apply({"kind": "journal", "category": "run", "text": "a line of no card"}, actor="coordinator")
    assert not moved()
    EventStore(d).apply({"kind": "journal", "category": "planner", "text": "chain: top=10.0.0.5"})   # a line
    assert moved()
    for status in (worker_status(tool_calls=3), worker_status(tool_calls=4), worker_status(tool_calls=4, refusal_streak=2)):
        live_handler(d, **status)                                       # the workers change, the ledger does not
        assert moved() and not moved()


def test_the_empty_run_view_says_whether_a_run_is_live_and_picks_the_first_event_up(tmp_path):
    c, d, base = empty_client(tmp_path)                                                        # no rows, no events

    def view() -> tuple:
        m = c.get(f"{base}/tabs/console").json()
        return m["live"], m["co_status"], m["workers"], len(m["lines"])
    assert view() == (False, "never run", [], 0)
    live_heartbeat(d)
    assert view()[0] is True
    live_heartbeat(d, "stopped")
    assert view() == (False, "stopped", [], 0)
    assert _typed(c, "/note first", base=base).json()["ok"] is True
    assert view()[-1] == 1


def test_the_run_view_says_why_the_run_ended_and_of_no_other_run_than_the_last(tmp_path):
    """A live run shows no end, and neither does one that was killed, which recorded none."""
    c, d, base = empty_client(tmp_path)

    def ended() -> str | None:
        return c.get(f"{base}/tabs/console").json()["ended"]
    assert ended() is None
    for why, cause, status in (("standstill", "work", "paused"), ("once", "operator", "continue")):
        with EventStore(d) as s:
            s.apply({"kind": "run.end", "status": "paused", "cause": cause, "why": why}, actor="coordinator")
        live_heartbeat(d, status)
        assert ended() == why
    live_heartbeat(d)
    assert ended() is None
    live_heartbeat(d, "running", age_s=3600)
    m = c.get(f"{base}/tabs/console").json()
    assert (m["live"], m["co_status"], m["ended"]) == (False, "stale (no heartbeat)", None)


def test_the_overview_confirms_a_goal_counts_the_cleanup_and_takes_a_finish_back(tmp_path):
    c, _root, d = seeded_client(tmp_path, browser=True)

    def view() -> dict:
        return c.get(f"{ENG}/tabs/console").json()

    def taken(slug: str) -> list[str]:
        a = view()["a"][slug]
        return a["choices"].get(a["on"]["goal"], [])
    with EventStore(d) as s:
        s.apply({"kind": "setting.set", "key": "mode", "value": "supervised", "source": "operator"}, actor="operator")
        s.apply({"kind": "goal.set", "goal_kind": "result", "text": "the admin panel is reached", "record": "F-001"}, actor="planner")
    assert view()["cleanup"] == 1
    assert command(c, "cleanup-waive", note="the lab resets", confirm="yes").json()["ok"] is True
    assert view()["cleanup"] == 0
    [goal] = view()["goals"]
    assert (goal["standing"], goal["record"]) == ("proposed", "F-001") and taken("goal-confirm") == [goal["id"]]
    assert command(c, "goal-confirm", id=[goal["id"]]).json()["ok"] is True
    assert view()["goals"][0]["standing"] == "unmet" and taken("goal-confirm") == [] and taken("goal-met") == [goal["id"]]

    def offered() -> list[bool]:
        return [view()["a"][slug]["available"] for slug in ("finish", "finish-withdraw")]
    assert offered() == [True, False]
    assert command(c, "finish", confirm="yes").json()["ok"] is True
    assert offered() == [False, True]


def test_the_timeline_holds_the_last_six_entries_a_run_of_routine_lines_as_one(tmp_path):
    c, _root, d = seeded_client(tmp_path, browser=True)
    with EventStore(d) as s:
        s.apply_many([{"kind": "journal", "category": "operator", "text": f"line {n}"} for n in range(8)])
        s.apply_many([{"kind": "checkpoint"}] * 5, actor="coordinator")
    *lines, routine = _timeline(c)
    assert [x["text"].rpartition("line ")[2] for x in lines] == ["3", "4", "5", "6", "7"]
    assert routine["kind"] == "group" and routine["text"].startswith("5 routine updates")


def test_a_coverage_review_and_an_uncarried_verdict_are_lines_of_the_timeline():
    ev = {"ts": "t", "scope_item": "10.0.0.5"}
    events = [{**ev, "seq": 1, "kind": "coverage.review", "verdict": "accept"},
              {**ev, "seq": 2, "kind": "coverage.review", "verdict": "reject", "note": "the web port was never probed"},
              {**ev, "seq": 3, "kind": "handler.return", "uncarried_verdict": "covered", "summary": "done"},
              {**ev, "seq": 4, "kind": "handler.return", "uncarried_verdict": "covered", "refused_on": "glm"},
              {**ev, "seq": 5, "kind": "handler.return", "coverage_verdict": "covered", "summary": "done"}]
    texts = [x["text"] for x in WC.lines_of(events, {"findings": [], "dead_ends": []})]
    carried = (("accept",), ("reject", "the web port was never probed"), ("covered", "not carried", "done"),
               ("covered", "not carried", "refused"), ("covered", "done"))
    assert len(texts) == len(carried), texts
    for text, tokens in zip(texts, carried, strict=True):
        assert all(t in text for t in ("10.0.0.5", *tokens)), (text, tokens)
    assert "refused" not in texts[2] and "not carried" not in texts[4]
