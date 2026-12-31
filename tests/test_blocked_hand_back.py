"""A handler's hand-back blocked on an access to the target: who is asked and what it is told, the refusal where the
answer is already no, and the row whose access is missing, which sleeps until a record brings it."""
from __future__ import annotations

from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor

import pytest
from fixtures.coordinator import (
    CLEAN,
    SI,
    FakeRuntime,
    decide,
    handback,
    handler_script,
    lab,
    open_gates,
    run_to_end,
)
from fixtures.engyaml import amend_engagement, new_engagement
from fixtures.ledger_seed import CLIENTS, attempt_event, on_a_line, rows_of, session_says
from fixtures.worker import context_of, text_caller

from magi.engagement.render import Selection, render
from magi.mcp.worker import build_worker_mcp
from magi.state import EventStore
from magi.state.views import viewed

LOGIN = "a login on the internal panel"
PUBLIC = {"next_objective": "Read the public pages.", "next_stop_condition": "mapped"}
# accesses of several kinds, each with the work that needs it and what the session that lacks it waits for
ACCESSES = {"account": (LOGIN, "read the invoices of the panel", {"kind": "right", "host": SI, "at": "service"}),
            "cloud role": ("a role that lists the project's buckets", "read the nightly export",
                           {"kind": "right", "host": "storage.cloud.example", "right": "administers"}),
            "build": ("the build of the client the kiosk runs", "find the key the client signs with", {"kind": "judgement"})}


def _blocked(**stage):
    return handback("the panel wants a login", blocked_on=LOGIN, **stage)


def _asleep(access: str, work: str, awaits: dict) -> tuple[str, dict]:
    """The call that records `work` as closed until `access` is there."""
    return "record_deadend", {"objective": work, "failure_signature": f"it needs {access}", "deadend_kind": "transient",
                              "unless": [access], "awaits": [awaits], "facet": work, "severity": "high"}


def _served(d, said: list[str], *calls: tuple[str, dict]) -> Callable[[dict], dict]:
    """A handler's session that makes `calls` on its tools as a run serves them, their answers added to `said`. It ends
    with the last hand-back its tool took."""
    def session(call: dict) -> dict:
        ctx = context_of(d, "handler", call["worker_id"], scope_item=call["scope_item"])
        tool = text_caller(build_worker_mcp(ctx))
        said.extend(tool(name, **args) for name, args in calls)
        return {"handback": ctx.handbacks[-1]}

    def answer(call: dict) -> dict:
        with ThreadPoolExecutor(1) as pool:         # a tool call runs a loop of its own
            return pool.submit(session, call).result()
    return answer


def _ledger(d, *kinds):
    return list(EventStore(d).log.events(kinds=kinds))


def _told(call) -> str:
    return call["objective"] + (call.get("extra") or "")


@pytest.mark.parametrize("kind", ACCESSES)
def test_a_row_whose_access_nobody_gives_closes_after_one_session_and_reopens_once_a_record_brings_it(tmp_path, kind):
    """On a lab the hand-back that asks is refused and names the record that takes its place. With that recorded and
    nothing else left the row closes, and the session that a met condition starts reads the route as open."""
    access, work, awaits = ACCESSES[kind]
    d, said, briefs = lab(tmp_path), [], []

    def goes_on(_call: dict) -> dict:
        with EventStore(d) as s:
            briefs.append(viewed(s, "spawn-brief", SI))
        return CLEAN
    script, calls = handler_script(_served(
        d, said, ("handback", {"summary": f"it needs {access}", "blocked_on": access,
                               "next_objective": f"Once {access} is there, {work}.", "next_stop_condition": "read"}),
        _asleep(access, work, awaits), ("handback", {"summary": "nothing goes on without it"})), goes_on)
    assert run_to_end(d, FakeRuntime(script), wait_for_operator=False) == "done"
    refused, _recorded, taken = said
    assert refused.startswith("REFUSED") and "record_deadend" in refused and "`unless`" in refused and "`of: client`" in refused
    assert not taken.startswith("REFUSED") and _ledger(d, "gate.open") == [] and len(calls) == 1
    assert (rows_of(d)[SI]["state"], rows_of(d)[SI]["verdict"]) == ("covered", "exhausted_transient")
    with EventStore(d) as s:
        assert on_a_line(viewed(s, "debrief"), "a route closed until a condition is met", f"(1) {access}", "DE-1")
        s.apply({"kind": "map.upsert_host", "host": SI, "facts": ["access-found=in the backup"]})
        s.apply({"kind": "deadend.meet", "deadend": "DE-1", "condition": 1, "fact": "access-found", "on": SI}, actor="operator")
    assert run_to_end(d, FakeRuntime(script), wait_for_operator=False) == "done"
    assert [e["reason"] for e in _ledger(d, "coverage.revisit")] == ["condition"] and len(calls) == 2
    assert on_a_line(briefs[0], "DE-1", work, "open again")


def test_a_row_whose_access_is_missing_goes_on_with_its_other_open_facet_before_it_closes(tmp_path):
    """The other facet is the step a credential opens, met in the session that lacked the access."""
    d = amend_engagement(new_engagement(tmp_path / "e", "e", "red-team/lab", "supervised"),
                         scope={"in": [{"kind": "host", "value": SI}]})
    credential = {"kind": "cred.set", "cred": "evidence/noah.pw", "type": "password", "found_on": SI, "username": "noah"}
    waits = {"kind": "deadend.add", "target": SI, **_asleep(*ACCESSES["cloud role"])[1]}

    def works_the_step(_call: dict) -> dict:
        steps = [f["id"] for f in rows_of(d)[SI]["facets"]]
        return handback("it opens nothing", emit=[{"kind": "facet.answer", "scope_item": SI, "facet": x, "value": [],
                                                   "evidence": "evidence/reach.txt"} for x in steps])
    script, calls = handler_script(handback("no way on", emit=[credential, session_says("opened", SI, cred=credential["cred"]), waits]), works_the_step, CLEAN)
    assert run_to_end(d, FakeRuntime(script), wait_for_operator=False) == "done"
    assert len(calls) == 2 and "What the credential opens" in calls[1]["objective"]
    assert rows_of(d)[SI]["state"] == "covered"


def test_a_row_that_achieved_something_and_sleeps_on_the_rest_closes_and_one_that_achieved_the_rest_too_goes_on(tmp_path):
    """A dead end keeps its condition when its work was achieved without a record that meets it: nothing sleeps then."""
    access, work, awaits = ACCESSES["account"]
    won = {"not_a_finding": "a milestone, no flaw"}
    for name, sessions, achieved in (("asleep", 1, ["read the public pages"]), ("achieved", 2, ["read the public pages", work])):
        d = lab(tmp_path / name)
        waits = {"kind": "deadend.add", "target": SI, **_asleep(access, work, awaits)[1]}
        script, calls = handler_script(
            handback("done", emit=[waits, *(attempt_event(SI, x, "achieved", **won) for x in achieved)]), CLEAN)
        assert run_to_end(d, FakeRuntime(script), wait_for_operator=False) == "done"
        assert len(calls) == sessions, name


@pytest.mark.parametrize("status", ["approved", "denied"])
def test_a_clients_access_ask_waits_for_the_operator_while_its_row_runs_the_stage_named(tmp_path, status):
    """O1, G2: on a client the ask is the operator's, in one write with the return. The row runs the stage the hand-back
    named, then neither repeats its own nor closes, and the unattended run ends paused. Provided, its stage runs again and
    is told. Not provided, it is told once: the same ask is refused, and what needs the access is the client's to answer."""
    d, said = lab(tmp_path, mode="auto", type_="client"), []
    again = _served(d, said, ("handback", {"summary": "the panel still wants a login", "blocked_on": f"  {LOGIN}\n"}),
                    _asleep(*ACCESSES["account"][:2], CLIENTS[0]), ("handback", {"summary": "nothing goes on without it"}))
    script, calls = handler_script(_blocked(**PUBLIC), handback("read them"), CLEAN if status == "approved" else again)
    assert run_to_end(d, FakeRuntime(script)) == "paused"
    [g] = open_gates(d, "access")
    [ret] = [e for e in _ledger(d, "handler.return") if e.get("blocked_on")]
    [ask] = _ledger(d, "gate.open")
    assert g["status"] == "pending" and ask["seq"] == ret["seq"] + 1 and len(calls) == 2
    assert calls[1]["objective"].startswith("Read the public pages.")
    assert rows_of(d)[SI]["state"] not in ("covered", "deferred")
    decide(d, SI, status, g["next_step"])
    assert run_to_end(d, FakeRuntime(script)) == "done"
    assert len(calls) == 3 and calls[2]["objective"].startswith("Read the public pages.")
    assert ("The access is there." if status == "approved" else "`unless`") in _told(calls[2])
    assert rows_of(d)[SI]["state"] == "covered" and len(_ledger(d, "gate.open")) == 1
    if status == "denied":
        assert said[0].startswith("REFUSED") and "record_deadend" in said[0] and not said[2].startswith("REFUSED")
        with EventStore(d) as s:
            report = render(s, Selection(audience="client"))[-1].text
        assert on_a_line(report.split("Questions only the client can answer")[1], SI, LOGIN)


@pytest.mark.parametrize("asks", [{"blocked_on": LOGIN}, {"blocked_on": "which way?", "choices": [
    {"label": "work the console", "effect": "go on"}, {"label": "leave the host", "effect": "set aside"}]}],
    ids=["access", "choice"])
def test_a_blocked_hand_back_repeated_before_its_answer_was_read_leaves_the_answer_to_the_rows_next_session(
        tmp_path, asks):
    """O1: a records stage aside that hands back blocked on the same words asks nothing again, so the operator's note
    still reaches the row's next session of its own."""
    d = lab(tmp_path, mode="auto", type_="client")
    flag, note = "read the user flag", "the login is in the shared vault"
    script, calls = handler_script(
        handback("no way on", emit=[attempt_event(SI, flag, "achieved")], **asks),
        handback("settled", emit=[attempt_event(SI, flag, "achieved", not_a_finding="a milestone, no flaw")], **asks),
        CLEAN)
    rt = FakeRuntime(script)
    run_to_end(d, rt, max_spawns=1)
    [g] = open_gates(d, None)
    assert (g["status"], len(calls)) == ("pending", 1)
    decide(d, SI, "approved", g["next_step"], note=note)
    assert run_to_end(d, rt) == "done"
    assert [x["set_aside"] for x in calls] == [None, "owed", None]
    assert [note in _told(x) for x in calls] == [False, False, True]
    assert len(_ledger(d, "gate.open")) == len(_ledger(d, "gate.close")) == 1


def test_a_use_its_session_left_unanswered_starts_no_stage_and_is_told_to_the_rows_next_session(tmp_path):
    """The session was cut before it could say what came of the login. The row owes nothing for it: it goes on, and closes."""
    d, ref, briefs = lab(tmp_path), "loot/console.token", []

    def cut_off(call: dict) -> dict:
        return handback("cut", next_objective="Read the public pages.", next_stop_condition="mapped", emit=[
            {"kind": "cred.set", "cred": ref, "type": "token", "found_on": SI},
            {"kind": "cred.use", "cred": ref, "scope_item": SI, "worker": call["worker_id"], "target": SI}])

    def goes_on(_call: dict) -> dict:
        with EventStore(d) as s:
            briefs.append(viewed(s, "spawn-brief", SI))
        return CLEAN
    script, calls = handler_script(cut_off, goes_on)
    assert run_to_end(d, FakeRuntime(script), wait_for_operator=False) == "done"
    assert [(x["set_aside"], x["objective"].startswith("Read the public pages.")) for x in calls[1:]] == [(None, True)]
    assert on_a_line(briefs[0].split("used here with no outcome on record")[1], f"- cred {ref}: {SI}")
    assert rows_of(d)[SI]["state"] == "covered"


@pytest.mark.parametrize("status", ["approved", "denied"])
def test_a_choice_sets_its_row_aside_only_by_the_option_that_says_so(tmp_path, status):
    """O1: a hand-back's choice is the operator's, on a lab too, and holds nothing; the option that goes on is told
    to the row's next session, the one that sets the row aside defers it and starts none."""
    d, said = lab(tmp_path, mode="ctf"), []
    asks = _served(d, said, ("handback", {"summary": "two ways on", "blocked_on": "which way?", "choices": [
        {"label": "work the console", "effect": "go on"}, {"label": "leave the host", "effect": "set aside"}]}))
    script, calls = handler_script(asks, CLEAN)
    assert run_to_end(d, FakeRuntime(script), wait_for_operator=False) == "paused"
    [g] = open_gates(d)
    assert (g["ask"], g["status"], len(calls)) == ("choice", "pending", 1)
    assert rows_of(d)[SI]["state"] not in ("covered", "deferred")
    decide(d, SI, status, g["next_step"])
    run_to_end(d, FakeRuntime(script), wait_for_operator=False)
    if status == "approved":
        assert len(calls) == 2 and "work the console" in _told(calls[1])
        assert rows_of(d)[SI]["state"] == "covered"
    else:
        assert len(calls) == 1 and rows_of(d)[SI]["state"] == "deferred" and rows_of(d)[SI]["by_operator"]
