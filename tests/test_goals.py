"""The engagement's goals (GLOSSARY: Goal): who states, confirms, changes and declares met a goal, each refusal of the
store's (`state/fold/goals.py`) and of a handler's `record_attempt` naming one, the defaults of the kind of
work recorded at a run's start, and a goal history replayed to the goals the store holds."""
import contextlib
import random
from collections.abc import Callable

import pytest
from fixtures.assistant import ScriptedRt, called
from fixtures.checklists import Coord, scan
from fixtures.commands import operator_ctx
from fixtures.content import CONTENT
from fixtures.coordinator import CLEAN, SI, FakePlanner, FakeRuntime, handler_script, lab, run_to_end
from fixtures.ledger_seed import attempt, gated_store, mk, refused, ret, seed, spawn
from fixtures.planner_session import _direct, _turn
from fixtures.pod import MemoryPod
from fixtures.raw_ledger import recorded, tamper
from fixtures.runtime import fake_hub  # noqa: F401 -- the planner's turn is served from the in-memory hub
from fixtures.worker import context_of, mcp_over, text_caller

from magi.commands import execute
from magi.coordinator.commands import Commands
from magi.state import DB_NAME, EventStore, Refused
from magi.state import gate_ask as GA
from magi.state import gates as GT
from magi.state import goals as GL
from magi.state import requests as RQ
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


def test_a_declaration_of_one_row_and_facet_replays_as_recorded_and_a_ledger_without_the_results_table_opens(tmp_path):
    """A declaration that names its one result by `row` and `facet` folds to the same state and shows that result. The
    ledger it stands in may be of a schema that has no table of the results: it is read as it is, then written."""
    s = _store(tmp_path, mode="ctf")
    gid, attempted = _goal(s), s.state["last_seq"]
    attempt(s, "h1", "root flag", "achieved", actor=None, not_a_finding="a flag read, the lab's milestone")
    recorded(s, "goal.met", {"id": gid, "row": "h1", "facet": "root flag", "by": "planner", "cites": attempted},
             actor="planner", ts="2026-12-30T00:00:00Z")
    s.rebuild()
    held = {"id": gid, "by": "planner", "row": "h1", "facet": "root flag", "cites": attempted, "ts": "2026-12-30T00:00:00Z",
            "after_seq": attempted + 1}
    s.close()
    tamper(tmp_path / DB_NAME, "DROP TABLE goal_results", "UPDATE meta SET value='110' WHERE key='schema_version'")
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
                  "text": f"goal number {i} of the run", "rows": rnd.choice(([], ["h1"]))}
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
