"""The engagement's goals (GLOSSARY: Goal): who states, confirms, changes and declares met a goal, each refusal of the
store's (`state/fold/goals.py`) and of a handler's `record_attempt` naming one, the defaults of the kind of
work recorded at a run's start, and a goal history replayed to the goals the store holds."""
import asyncio
import contextlib
import random
from collections.abc import Callable

import pytest
from fixtures.assistant import ScriptedRt, called
from fixtures.checklists import Coord, scan
from fixtures.commands import operator_ctx
from fixtures.content import CONTENT
from fixtures.coordinator import (
    CLEAN,
    SI,
    FakePlanner,
    FakeRuntime,
    coordinator,
    handler_script,
    lab,
    run_to_end,
)
from fixtures.ledger_seed import attempt, gated_store, mk, refused, ret, seed, spawn
from fixtures.planner_session import _direct, _turn
from fixtures.pod import MemoryPod
from fixtures.raw_ledger import recorded, tamper
from fixtures.runtime import fake_hub  # noqa: F401 -- the planner's turn is served from the in-memory hub
from fixtures.worker import context_of, mcp_over, text_caller

from magi.commands import CommandError, execute
from magi.coordinator.commands import Commands
from magi.state import DB_NAME, EventStore, Refused
from magi.state import gate_ask as GA
from magi.state import gates as GT
from magi.state import goals as GL
from magi.state import requests as RQ
from magi.state import wakes as W
from magi.state.views import viewed

FLAG = "the root flag of the box is read"


def _no(s, ev, actor="coordinator", match=None):
    refused(s, {**ev, "actor": ev.get("actor", actor)}, match=match)


def _store(tmp_path, mode="supervised"):
    s = seed(mk(tmp_path), "h1", "h2")
    s.apply({"kind": "setting.set", "key": "mode", "value": mode})
    return s


def _goal(s, actor="planner", **kw) -> str:
    s.apply({"kind": "goal.set", "goal_kind": "result", "text": FLAG, **kw}, actor=actor)
    return GL.goals(s.state)[-1]["id"]


def _withdrawal(s, gid: str) -> int:
    """The planner's withdrawal of `gid` as its tool records it (`directives.build_goal`, `turns._hooks`): its request,
    bound to run r1; its position."""
    event = {"kind": "goal.withdraw", "id": gid, "reason": "the map says it is moot"}
    [at] = s.apply_many([RQ.request([event], run="r1")], actor="planner").positions
    return at


def _pass(s) -> None:
    """The pass of run r1 admitting the open requests (`Commands.poll`), with its grant."""
    Commands(s.dir, s, lambda line: None).poll(run="r1",
                                               execute=lambda cmd: ("applied", None, ""), grant=s.grant())


def _came(s, at: int) -> tuple[str, str | None]:
    r = s.projected(RQ.REQUESTS).get(at)
    assert r is not None
    return r.state, r.refusal


def test_the_planners_withdrawal_is_a_request_the_pass_admits_while_it_leaves_a_goal_in_force_unmet(tmp_path):
    """O2: the planner withdraws a goal only by a request that the pass applies, refused on a goal of the operator's
    or one whose withdrawal would leave no goal in force unmet."""
    s = _store(tmp_path, mode="ctf")
    own, operators = _goal(s), _goal(s, actor="operator")
    _no(s, {"kind": "goal.set", "id": own, "status": "withdrawn", "reason": "moot"}, actor="planner",
        match="states a new goal and changes none")
    asked = _withdrawal(s, operators)
    _pass(s)
    assert _came(s, asked)[0] == "refused" and "the operator's" in str(_came(s, asked)[1])
    s.apply({"kind": "goal.set", "id": operators, "status": "withdrawn", "reason": "the brief changed"},
            actor="operator")
    asked = _withdrawal(s, own)
    _pass(s)
    outcome, why = _came(s, asked)
    assert outcome == "refused" and own in str(why)
    assert GL.standing(s.state, GL.find(s.state, own) or {}) == "unmet"
    second, third = _goal(s), _goal(s)
    first_ask, second_ask, third_ask = _withdrawal(s, own), _withdrawal(s, second), _withdrawal(s, third)
    _pass(s)
    assert [_came(s, a)[0] for a in (first_ask, second_ask, third_ask)] == ["applied", "applied", "refused"]
    assert [(GL.find(s.state, g) or {}).get("status") for g in (own, second, third)] == ["withdrawn", "withdrawn",
                                                                                           "open"]
    withdrawn = [e for e in s.log.backward(("goal.set",)) if e.get("status") == "withdrawn" and e["id"] == own]
    assert withdrawn[0]["actor"] == "coordinator" and s.verify()


LEAD = {"kind": "lead.add", "topic": "other", "claim": "the shop keeps its customers in one database", "saw": "a login page of the database"}


def _leads(s, si: str, n: int = 1) -> list[str]:
    s.apply_many([{**LEAD, "scope_item": si, "claim": f"{LEAD['claim']}, part {x}"} for x in range(n)], actor="operator")
    return [f["id"] for f in s.state["findings"]][-n:]


def _stated(d, s, *given: dict) -> list[str]:
    """What the planner reads of each of its `goal` calls, made in the turn that a hand-back wakes."""
    spawn(s, SI, worker_id="worker:w1")
    ret(s, SI, ending="handback")
    seen: list[str] = []
    _turn(_direct(ScriptedRt({"opus": called(*(("goal", x) for x in given), seen=seen)}), "goal"), d, s)
    assert len(seen) == len(given)
    return seen


@pytest.mark.parametrize("mode, standing", [("ctf", "unmet"), ("supervised", "proposed")])
def test_the_planner_states_three_open_goals_from_records_the_ledger_holds_beside_those_of_the_brief(tmp_path, mode, standing):
    """A goal of the brief names no record and takes no place of the three. One that is met, withdrawn or made the operator's
    frees its place."""
    d = lab(tmp_path, mode=mode)
    s = seed(d, SI)
    brief = [_goal(s, text=f"flag {n} of the box is read") for n in range(4)]
    lead, other = _leads(s, SI, 2)
    s.apply({"kind": "map.upsert_host", "host": SI, "facts": [{"what": "shop-admin", "value": "a login page"}]})
    text = "the customers' table is read, part {}"
    said = _stated(d, s, {"text": text.format(0)}, {"text": text.format(0), "record": "F-404"}, {"text": text.format(0), "record": "FT-404"},
                   {"text": text.format(0), "record": f"{SI} no-such-fact"},
                   *({"text": text.format(n), "record": r} for n, r in enumerate((lead, other, f"{SI} shop-admin", SI))))
    assert [x.startswith("REFUSED") for x in said] == [True] * 4 + [False] * 3 + [True], said
    assert "names the `record`" in said[0] and all("holds no such record" in x for x in said[1:4])
    own = [g["id"] for g in GL.found(s.state)]
    assert len(own) == 3 and ", ".join(own) in said[-1] and not {*own} & {*brief}
    assert [(GL.record(g), GL.standing(s.state, g)) for g in GL.found(s.state)] == [
        (r, standing) for r in (lead, other, f"{SI} shop-admin")]
    assert f"the planner's from {lead}: {text.format(0)}" in viewed(s, "brief")
    s.apply({"kind": "goal.confirm", "ids": own} if mode != "ctf" else {"kind": "journal", "category": "run", "text": "a lab confirms none"},
            actor="operator")
    s.apply({"kind": "goal.met", "id": own[0], "note": "read by hand"}, actor="operator")
    s.apply({"kind": "goal.set", "id": own[1], "status": "withdrawn", "reason": "the host is gone"}, actor="operator")
    s.apply({"kind": "goal.set", "id": own[2], "text": "the shop is administered"}, actor="operator")
    said = _stated(d, s, *({"text": text.format(n), "record": other} for n in range(4, 8)))
    assert [x.startswith("REFUSED") for x in said] == [False] * 3 + [True] and GL.find(s.state, own[2]) not in GL.found(s.state), said
    assert _goal(s, text="flag 5 of the box is read") and s.verify()
    s.close()


def test_a_goal_from_a_record_stands_in_for_none_the_run_was_given_and_is_withdrawn_while_one_is_unmet(tmp_path):
    """O2: in a lab the planner could else withdraw the coverage for a goal of its own, and the run end once that is met."""
    s = _store(tmp_path, mode="ctf")
    s.apply({"kind": "goal.set", "goal_kind": "coverage", "text": "every target is covered"})
    given, own, last = GL.goals(s.state)[-1]["id"], *(_goal(s, record=r) for r in _leads(s, "h1", 2))
    asked = [_withdrawal(s, given), _withdrawal(s, own)]
    _pass(s)
    assert [_came(s, a)[0] for a in asked] == ["refused", "applied"] and given in str(_came(s, asked[0])[1])
    s.apply({"kind": "goal.met", "id": last, "note": "read by hand"}, actor="operator")
    assert GL.phase(s.state) == GL.WORKING


def test_a_run_whose_targets_are_covered_asks_about_an_open_goal_from_a_record_once_it_is_in_force(tmp_path):
    """The question and the answer of the operator show the record the goal rests on. Once he withdraws the goal the next run
    closes out."""
    d = lab(tmp_path, type_="client", mode="supervised")
    with EventStore(d) as s:
        s.apply({"kind": "map.upsert_host", "host": SI, "ports": ["5432/tcp:postgresql"]})
        gid = _goal(s, record=SI)
    assert _started(d)[:2] == ("paused", 0)
    with EventStore(d) as s:
        [ask] = GT.of(s.state, "coordinator", status="pending")
        assert f"from {SI} — " in str({c["label"]: c["value"] for c in GA.shown(ask)}[gid])
        assert f"{gid} from {SI}" in str(execute(operator_ctx(d, s), "goal confirm", {}))
    assert _started(d)[:2] == ("paused", 1)
    with EventStore(d) as s:
        [ask] = GT.of(s.state, "coordinator", status="pending")
        assert GA.subject(ask) == gid
        execute(operator_ctx(d, s), "goal withdraw", {"id": gid, "reason": "nobody gets there"}, confirm="yes")
    assert _started(d)[:2] == ("done", 0)


@pytest.mark.security
@pytest.mark.parametrize("act", [None, {"text": "the customers' table is read and shown"}, {"status": "open", "reason": "I want to see it"}],
                         ids=["untouched", "reworded", "reopened"])
def test_o2_an_open_goal_from_a_record_holds_the_run_only_by_the_operators_own_act(tmp_path, act):
    """O2: a lab run with its flag read closes out beside such a goal, which its debrief lists as not reached. Where no other
    goal is in force it ends by none, met or not."""
    d = lab(tmp_path)
    with EventStore(d) as s:
        s.apply({"kind": "map.upsert_host", "host": SI, "ports": ["5432/tcp:postgresql"]})
        flag, gid = _goal(s), _goal(s, record=SI, text="the customers' table is read")
        assert GL.standing(s.state, GL.find(s.state, gid) or {}) == "unmet"
        s.apply({"kind": "goal.met", "id": flag, "note": "read by hand"}, actor="operator")
        if act:
            s.apply({"kind": "goal.set", "id": gid, **act}, actor="operator")
    assert _started(d)[:2] == (("paused", 1) if act else ("done", 0))
    with EventStore(d) as s:
        told = viewed(s, "debrief")
        assert "UNMET" in next(x for x in told.splitlines() if x.startswith(f"  {gid} result"))
        assert (f"CLOSED goals met; not reached: {gid}" in told) is (act is None)
        s.apply({"kind": "goal.set", "id": flag, "status": "withdrawn", "reason": "not this run"}, actor="operator")
        s.apply({"kind": "goal.met", "id": gid, "note": "read by hand"}, actor="operator")
        assert GL.phase(s.state) == (GL.SETTLING if act else GL.WORKING)


def _proposing(tmp_path, n: int = 1) -> tuple:
    """A client's engagement whose goals he confirmed, and `n` goals the planner proposed since, each on host SI."""
    d = lab(tmp_path, type_="client", mode="supervised")
    _started(d)
    with EventStore(d) as s:
        execute(operator_ctx(d, s), "goal confirm", {})
        s.apply({"kind": "map.upsert_host", "host": SI, "ports": ["5432/tcp:postgresql"]})
        return d, [_goal(s, record=SI, text=f"part {x} of the customers' table is read") for x in range(n)]


def _proposals(s, status: str | None = "pending") -> list[dict]:
    return [g for g in GT.of(s.state, "coordinator", status=status) if g.get("ask") == "proposed-goals"]


def _openings(s) -> list[list[str]]:
    return [e["facts"]["goals"] for e in s.log.events(kinds=["gate.open"]) if e.get("ask") == "proposed-goals"]


def _said(d, option: str, note: str = "") -> str:
    with EventStore(d) as s:
        [g] = _proposals(s)
        return str(execute(operator_ctx(d, s), "answer", {"target": "coordinator", "option": option, "note": note, "step": g["next_step"]}))


@pytest.mark.parametrize("waits", [False, True], ids=["unattended", "waiting"])
def test_the_goals_the_planner_proposes_are_asked_once_in_one_question_that_no_run_waits_for(tmp_path, waits):
    d, goals = _proposing(tmp_path, 2)
    script, calls = handler_script(CLEAN)
    assert run_to_end(d, FakeRuntime(script), type_goals=True, wait_for_operator=waits) == "done" and len(calls) == 1
    with EventStore(d) as s:
        [ask] = _proposals(s)
        shown = {c["label"]: c["value"] for c in GA.shown(ask)}
        assert all(f"from {SI} — " in str(shown[x]) for x in goals) and _openings(s) == [goals]
    assert _started(d)[0] == "done"
    with EventStore(d) as s:
        assert _openings(s) == [goals]


@pytest.mark.parametrize("waits", [False, True], ids=["unattended", "waiting"])
def test_a_run_with_another_goal_unmet_comes_to_its_standstill_beside_the_question(tmp_path, waits):
    """It neither pauses at the question nor waits for it: the operator is asked what to do about the goal left unmet."""
    d, _ = _proposing(tmp_path)
    with EventStore(d) as s:
        _goal(s, actor="operator")

    def heard(line: str) -> None:
        if waits and "standstill: nothing starts" in line:
            execute(operator_ctx(d, c.store), "finish", {}, confirm="yes")
    c = coordinator(d, FakeRuntime(handler_script(CLEAN)[0]), type_goals=True, wait_for_operator=waits, log=heard)
    assert asyncio.run(asyncio.wait_for(c.run(), 20)) == ("done" if waits else "paused")
    with EventStore(d) as s:
        end = s.log.last("run.end") or {}
        assert end["why"] == ("finish" if waits else "standstill") and len(_proposals(s)) == 1


def test_a_proposal_confirmed_by_its_question_holds_the_run_until_it_is_met(tmp_path):
    d, goals = _proposing(tmp_path)
    assert _started(d)[0] == "done"
    assert goals[0] in _said(d, "confirm")
    assert _started(d)[0] == "paused"
    with EventStore(d) as s:
        assert not _proposals(s, None) and [x["id"] for x in GL.holding(s.state)] == goals
        s.apply({"kind": "goal.met", "id": goals[0], "note": "read by hand"}, actor="operator")
    assert _started(d)[0] == "done"


def test_a_proposal_turned_down_is_withdrawn_for_the_operators_reason_which_the_planner_reads(tmp_path):
    d, goals = _proposing(tmp_path, 2)
    _started(d)
    with pytest.raises(CommandError, match="needs your text"):
        _said(d, "turn-down")
    _said(d, "turn-down", "the table is another team's")
    assert _started(d)[0] == "done"
    with EventStore(d) as s:
        assert {GL.standing(s.state, GL.find(s.state, x) or {}) for x in goals} == {"withdrawn"}
        assert [e["reason"] for e in s.log.events(kinds=["goal.set"]) if e.get("status") == "withdrawn"] == ["the table is another team's"] * 2
        assert not _proposals(s, None) and _openings(s) == [goals]
        read = W.waking(s, 0, s.state["last_seq"])
        [asked] = [e for e in read if e.get("ask") == "proposed-goals"]
        [told] = [e for e in read if e["kind"] == "gate.decide" and e["next_step"] == asked["next_step"]]
        assert told["note"] == "the table is another team's" and asked[W.WOKE] is told[W.WOKE] is None


@pytest.mark.parametrize("act", ["goal confirm", "goal withdraw"])
def test_the_question_follows_the_goals_that_still_wait(tmp_path, act):
    """One of two goals answered for by a command, or withdrawn: the next pass asks about the other alone, and closes the
    question with the last."""
    d, (one, two) = _proposing(tmp_path, 2)
    _started(d)
    for gid, left in ((one, [[two]]), (two, [])):
        with EventStore(d) as s:
            args = {"id": [gid]} if act == "goal confirm" else {"id": gid, "reason": "out of reach"}
            execute(operator_ctx(d, s), act, args, confirm="yes")
        _started(d)
        with EventStore(d) as s:
            assert [g["facts"]["goals"] for g in _proposals(s, None)] == left
    with EventStore(d) as s:
        assert _openings(s) == [[one, two], [two]]


def test_the_question_of_a_runs_start_takes_the_proposals_in_and_a_lab_asks_nothing(tmp_path):
    d, goals = _proposing(tmp_path / "client")
    _started(d)
    with EventStore(d) as s:
        for g in GL.in_force(s.state):
            s.apply({"kind": "goal.set", "id": g["id"], "status": "withdrawn", "reason": "not this one"}, actor="operator")
    assert _started(d)[:2] == ("paused", 0)
    with EventStore(d) as s:
        assert [(g["ask"], g["facts"]["goals"]) for g in GT.of(s.state, "coordinator", status="pending")] == [("goals", goals)]
    box = lab(tmp_path / "box")
    with EventStore(box) as s:
        s.apply({"kind": "map.upsert_host", "host": SI, "ports": ["5432/tcp:postgresql"]})
        _goal(s, record=SI)
    _started(box)
    with EventStore(box) as s:
        assert not _openings(s)


def test_a_flag_goal_is_met_only_once_the_flag_is_in_evidence(tmp_path):
    """The planner's `goal_met` on a flag goal is refused until the goal's evidence facet, on the second row it names, is
    answered with the file that holds the flag."""
    d = lab(tmp_path)
    s = seed(d, SI, "h2")
    gid = _goal(s, actor="operator")
    attempt(s, "h2", "user flag", "achieved", actor=None, not_a_finding="a flag read, the lab's milestone")
    both = [{"row": "h2", "facet": "user flag"}, {"row": SI, "facet": "root flag"}]

    def declares(worker: str, work: Callable[[], object]) -> str:
        """`worker`'s session on SI does `work` and hands back; what the planner's next turn reads of its `goal_met`."""
        spawn(s, SI, worker_id=f"worker:{worker}")
        work()
        ret(s, SI, ending="handback")
        seen: list[str] = []
        _turn(_direct(ScriptedRt({"opus": called(("goal_met", {"goal": gid, "results": both}), seen=seen)}),
                      "goal_met"), d, s)
        return seen[0]

    def answers() -> None:
        call = text_caller(mcp_over(context_of(d, "handler", "w3", store=s, scope_item=SI),
                                    MemoryPod({"evidence/root.txt": "the flag\n"})))
        [(_, left)] = GL.evidence(s.state, gid)
        call("record_answer", answers=[{"facet": left["id"], "value": "evidence/root.txt", "evidence": "evidence/root.txt"}])
    assert "opens an evidence facet" in declares("w1", lambda: attempt(
        s, SI, "root flag", "achieved", goal=gid, not_a_finding="a flag read, the lab's milestone"))
    scan(Coord(s, CONTENT))
    assert "is open or waiting" in declares("w2", lambda: None)
    assert not GL.goals_met(s.state)
    assert not declares("w3", answers).startswith("REFUSED") and GL.goals_met(s.state)
    s.close()


def test_a_declaration_of_one_row_and_facet_replays_as_recorded_and_a_ledger_without_the_later_tables_of_goals_opens(tmp_path):
    """A declaration that names its one result by `row` and `facet` folds to the same state and shows that result. The
    ledger it stands in may be of a schema that has no table of the results, nor of the records goals rest on: it is read as it is, then written."""
    s = _store(tmp_path, mode="ctf")
    gid, attempted = _goal(s), s.state["last_seq"]
    attempt(s, "h1", "root flag", "achieved", actor=None, not_a_finding="a flag read, the lab's milestone")
    recorded(s, "goal.met", {"id": gid, "row": "h1", "facet": "root flag", "by": "planner", "cites": attempted},
             actor="planner", ts="2026-12-30T00:00:00Z")
    s.rebuild()
    held = {"id": gid, "by": "planner", "row": "h1", "facet": "root flag", "cites": attempted, "ts": "2026-12-30T00:00:00Z",
            "after_seq": attempted + 1}
    s.close()
    tamper(tmp_path / DB_NAME, "DROP TABLE goal_results", "DROP TABLE goal_rests_on", "UPDATE meta SET value='110' WHERE key='schema_version'")
    for readonly in (True, False):
        with EventStore(tmp_path, readonly=readonly) as s:
            assert s.state["goals_met"] == [held] and GL.goals_met(s.state) and s.verify()
            assert "MET by the planner citing 'root flag' on h1 at" in viewed(s, "debrief")
    with EventStore(tmp_path) as s:
        s.apply({"kind": "goal.met", "id": _goal(s), "note": "read by hand"}, actor="operator")
        s.apply({"kind": "goal.set", "id": gid, "status": "open", "reason": "the flag was stale"}, actor="operator")
        attempt(s, "h1", "root flag", "achieved", actor=None, not_a_finding="the new flag read")
        s.apply({"kind": "goal.met", "id": gid, "results": [{"row": "h1", "facet": "root flag"}]}, actor="planner")
        assert GL.goals_met(s.state) and s.verify()
        own = _goal(s, record="F-001")
    with EventStore(tmp_path) as s:
        assert GL.record(GL.find(s.state, own) or {}) == "F-001" and s.verify()


@pytest.mark.parametrize("field", ["text", "reason"])
def test_a_goal_holding_a_secret_value_is_refused_on_a_secret_gated_type(tmp_path, field):
    s = gated_store(tmp_path, "h1")
    s.apply({"kind": "goal.set", "goal_kind": "result", "text": FLAG}, actor="operator")
    at = s.state["last_seq"]
    secret = "AKIA" + "IOSFODNN7EXAMPLE"
    ev = ({"kind": "goal.set", "goal_kind": "result", "text": f"log in with the key {secret} on the box"}
          if field == "text" else {"kind": "goal.set", "id": "G-1", "status": "withdrawn",
                                   "reason": f"the key {secret} was rotated"})
    with pytest.raises(Refused):
        s.apply(ev, actor="operator")
    assert s.state["last_seq"] == at


FLAG_READ, COVERED = "the flags: each flag the brief asks for is read", "every target in scope tested, or set aside by the operator"
BRIEF_GOAL = "an account with the rights of a Domain Admin is held"


def _started(d, *brief: dict) -> tuple[str, int, list[tuple[str, str, str]]]:
    """A run of `d` whose planner reads `brief` as the goals: how it ended, its handler sessions, the goals of the ledger
    as (kind, text, by)."""
    script, calls = handler_script(CLEAN)
    end = run_to_end(d, FakeRuntime(script), type_goals=True, wait_for_operator=False, planner=FakePlanner(intake={"goals": list(brief)}))
    with EventStore(d) as s:
        return end, len(calls), [(g["kind"], g["text"], g["by"]) for g in GL.goals(s.state)]


@pytest.mark.parametrize(("type_", "brief", "held"), [
    ("client", "result", [("result", BRIEF_GOAL, "planner"), ("coverage", COVERED, "work")]),
    ("client", "coverage", [("coverage", BRIEF_GOAL, "planner")]),
    ("client", None, [("coverage", COVERED, "work")]),
    ("lab", "result", [("result", BRIEF_GOAL, "planner")]),
    ("lab", None, [("result", FLAG_READ, "work")])])
def test_a_run_records_each_default_goal_of_its_work_of_a_kind_the_ledger_has_no_goal_of(tmp_path, type_, brief, held):
    """The brief's goals come first, and a second start adds none."""
    d = lab(tmp_path, type_=type_, mode="supervised")
    goals = [{"kind": brief, "text": BRIEF_GOAL}] if brief else []
    assert _started(d, *goals) == ("paused", 0, held) == _started(d, *goals)


def test_a_run_whose_briefs_result_is_met_works_its_open_rows_until_the_coverage_goal_is_met_or_withdrawn(tmp_path):
    """Each goal stands whole in the one question. The operator who withdraws the coverage goal has the run end at the results,
    and no later start brings the goal back."""
    results = {f"G-{n}": f"{BRIEF_GOAL} in the forest {n}{', and one on each of its hosts' * 7}" for n in range(1, 7)}

    def confirmed(name: str, *withdrawn: str):
        d = lab(tmp_path / name, type_="client", mode="supervised")
        _started(d, *({"text": text} for text in results.values()))
        with EventStore(d) as s:
            [ask] = GT.of(s.state, "coordinator", status="pending")
            assert ask["facts"]["goals"] == [*results, "G-7"]
            assert {c["label"]: c["value"] for c in GA.shown(ask)}.items() >= {
                **{gid: f"{text} — result, the planner's" for gid, text in results.items()}, "G-7": f"{COVERED} — coverage, the work's"}.items()
            ctx = operator_ctx(d, s)
            for gid in withdrawn:
                execute(ctx, "goal withdraw", {"id": gid, "reason": "the result is enough"}, confirm="yes")
            execute(ctx, "goal confirm", {})
            for gid in results:
                execute(ctx, "goal met", {"id": gid, "note": "the ticket was used on the controller"}, confirm="yes")
        return d
    assert _started(confirmed("both"))[:2] == ("done", 1)
    ended = confirmed("results alone", "G-7")
    assert _started(ended)[:2] == ("done", 0) and len(_started(ended)[2]) == 7


def _scope_in(s, kind, value):
    s.apply({"kind": "scope.add", "section": "in", "entry_kind": kind, "value": value, "source": "engagement.yaml"})


def test_a_results_declaration_shows_it_met_until_the_operators_reopen_and_leaves_the_goal_as_stated(tmp_path):
    """A result shows met while its `goal.met` came after the operator's last reopen; the declaration changes nothing
    of the goal as stated. A goal that waits for the operator changes none of it: his status and the planner's show it
    beside the counts of those in force, and no session's brief does."""
    s = seed(mk(tmp_path, mode="ctf"), "10.0.0.5")
    _scope_in(s, "host", "10.0.0.5")
    gid = _goal(s, actor="operator", rows=["10.0.0.5"])
    stated = dict(GL.find(s.state, gid) or {})
    s.apply({"kind": "goal.met", "id": gid, "note": "the root flag was read"}, actor="operator")
    g = GL.find(s.state, gid) or {}
    assert (g, GL.standing(s.state, g), GL.phase(s.state)) == (stated, "met", GL.SETTLING)
    _no(s, {"kind": "goal.met", "id": gid, "note": "read again"}, actor="operator", match="met already")
    s.apply({"kind": "goal.set", "id": gid, "status": "open", "reason": "the flag was stale"}, actor="operator")
    g = GL.find(s.state, gid) or {}
    assert (GL.standing(s.state, g), GL.declared(s.state, g), GL.phase(s.state)) == ("unmet", None, GL.WORKING)
    s.apply({"kind": "goal.met", "id": gid, "note": "the new flag was read"}, actor="operator")
    assert GL.standing(s.state, GL.find(s.state, gid) or {}) == "met" and GL.phase(s.state) == GL.SETTLING
    s.apply({"kind": "setting.set", "key": "mode", "value": "supervised"})
    waits, withdrawn = _goal(s), _goal(s)
    s.apply({"kind": "goal.set", "id": withdrawn, "status": "withdrawn", "reason": "stated twice"}, actor="operator")
    assert GL.standing(s.state, GL.find(s.state, waits) or {}) == "proposed" and GL.phase(s.state) == GL.SETTLING
    for lens, shown in (("brief", {gid, waits}), ("planner-brief", {gid, waits}), ("spawn-brief", {gid})):
        lines = viewed(s, lens, "10.0.0.5" if lens == "spawn-brief" else None).splitlines()
        assert "GOALS 1 in force, 1 met" in lines
        assert {g for g in (gid, waits, withdrawn) if any(x.startswith(f"  {g} result") for x in lines)} == shown, lens
    assert s.verify()


def test_a_goal_and_an_order_name_rows_by_the_scopes_names_and_never_by_a_coverage_row_alone(tmp_path):
    """A named row is checked against the scope's names, so it may be named before its coverage row exists, and a
    coverage row that no scope entry names is refused."""
    s = mk(tmp_path, mode="ctf")
    _scope_in(s, "cidr", "10.0.0.0/24")
    _scope_in(s, "url", "https://app.example/")
    s.apply({"kind": "scope.add", "section": "out", "entry_kind": "host", "value": "10.0.0.7", "source": "operator"})
    seed(s, "10.9.9.9")
    named = (["10.0.0.5"], ["https://app.example/"], ["10.0.0.5#web"], ["https://app.example/#auth"])
    for rows in named:
        _goal(s, actor="operator", rows=rows)
        s.apply({"kind": "order.add", "text": "no brute force", "rows": rows}, actor="operator")
    for rows in (["10.9.9.9"], ["10.0.0.7"], ["https://other.example/"]):
        _no(s, {"kind": "goal.set", "goal_kind": "result", "text": FLAG, "rows": rows}, actor="operator",
            match="the scope names no")
        _no(s, {"kind": "order.add", "text": "no brute force", "rows": rows}, actor="operator",
            match="the scope names no")
    assert [g["rows"] for g in GL.goals(s.state)] == [list(r) for r in named] and s.verify()


@pytest.mark.parametrize("seed_", [1, 2, 3])
def test_a_random_goal_history_replays_to_the_goals_the_store_holds(tmp_path, seed_):
    s = _store(tmp_path, mode=random.Random(seed_).choice(("ctf", "supervised")))
    rnd = random.Random(f"goals {seed_}")
    for i in range(80):
        ids = [g["id"] for g in GL.goals(s.state)]
        pick, actor = rnd.random(), rnd.choice(("planner", "operator", "coordinator"))
        if pick < 0.35 or not ids:
            ev = {"kind": "goal.set", "goal_kind": rnd.choice(("result", "result", "coverage")),
                  "text": f"goal number {i} of the run", "rows": rnd.choice(([], ["h1"])),
                  **({"record": "F-001"} if actor == "planner" and i % 2 else {})}
        elif pick < 0.55:
            ev = {"kind": "goal.set", "id": rnd.choice(ids), "status": rnd.choice(("open", "withdrawn")),
                  "reason": f"reason {i}"}
        elif pick < 0.65:
            ev = {"kind": "goal.set", "id": rnd.choice(ids), "text": f"goal reworded at {i}"}
        elif pick < 0.8:
            ev, actor = {"kind": "goal.confirm", "ids": [rnd.choice(ids)]}, "operator"
        else:
            ev = {"kind": "goal.met", "id": rnd.choice(ids), "note": f"met {i}"}
        with contextlib.suppress(Refused, ValueError):          # the refused ones are left out
            s.apply(ev, actor=actor)
    assert GL.goals(s.state) and s.verify()
