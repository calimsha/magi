"""A run bound to one row (`magi run --row ROW [--stage "objective --stop condition"]`): it starts that row's stages
and scouts and nothing else, leaves what the engagement owes other rows to the next run and ends `paused`."""
from __future__ import annotations

import random
from pathlib import Path
from typing import Any

import pytest
from fixtures.coordinator import (
    CLEAN,
    DELIV,
    SI,
    FakePlanner,
    FakeRuntime,
    _closing,
    calls_of,
    coordinator,
    decide,
    handback,
    lab,
    on_row,
    own_cfg,
    roles_of,
    run_to_end,
    steer,
    verdict_said,
)
from fixtures.kill import kills
from fixtures.ledger_seed import finding_event, private, ret, seed, spawn, tries
from fixtures.pod import FakeExec
from fixtures.tuned import tuned
from typer.testing import CliRunner

from magi.cli.main import app
from magi.coordinator import loop as L
from magi.coordinator.lock import CoordinatorLock
from magi.engagement.models import Engagement
from magi.runtime import worker_run

B, C = "10.0.0.6", "10.0.0.7"
NEXT_NET = "10.0.1.0/24"        # a range: a scout maps it first
FILES = {**DELIV, **{f"/workspace/findings/{si}-weak-config.md": "# weak config\nthe draft" for si in (SI, B, C)}}
MINE = "Test the mail configuration --stop every setting read"
STEP = "write a marker file on the target"
NEXT = handback("mapped", next_objective="test the admin panel", next_stop_condition="every page read")


@pytest.fixture
def magi_run(monkeypatch, harness_yaml):
    """`magi run ARGS -d D` over the runtime `rt` and the pod `pod`; `kw` goes to `fixtures.coordinator.coordinator`.
    Returns the command's result."""
    def run(d: Path, rt: FakeRuntime, *args: str, pod: FakeExec | None = None, **kw: Any):
        monkeypatch.setattr(worker_run, "default_runtime", lambda: rt)
        monkeypatch.setattr(L, "Coordinator", lambda d_, rt_, **given: coordinator(
            d_, rt_, dict(FILES), pod=pod, **given, **kw))
        return CliRunner().invoke(app, ["run", *args, "-d", str(d)])
    return run


def _script(*handler: dict):
    """Handlers answer `handler` in turn, repeating the last; a scout maps;
    close-out's sessions get the answers of `_closing`."""
    left = list(handler)

    def script(role: str, call: dict) -> dict:
        if role == "handler":
            return left.pop(0) if len(left) > 1 else left[0]
        return handback("mapped") if role == "scout" else _closing(role, call)
    return script


def _head(d: Path) -> int:
    with private(d) as s:
        return s.head()[1]


def _log(d: Path, *kinds: str) -> list[dict]:
    with private(d) as s:
        return list(s.log.events(kinds=kinds))


def _state(d: Path) -> dict[str, Any]:
    with private(d) as s:
        return s.state


def _worked(d: Path, si: str, **returned: Any) -> None:
    """Row `si` worked by one session that handed back (`returned`: the return's other fields)."""
    with private(d) as s:
        spawn(s, si, worker_id=f"worker:handler-{si}", session_id=f"sess-{si}")
        ret(s, si, summary="mapped", ending="handback", session_id=f"sess-{si}", **returned)


def _owe(d: Path, si: str, debt: str) -> None:
    """What the ledger owes row `si` before the run: its first stage or scout (`none`), a stage of the operator's, the
    stage its hand-back named, the review of a draft, the start a decided gate makes due, or a steer."""
    if debt == "none":
        if si == NEXT_NET:
            with private(d) as s:
                s.apply({"kind": "target.memory", "scope_item": si, "rescout": True}, actor="coordinator")
        return
    _worked(d, si, **({"next_objective": "go on", "next_stop_condition": "done"} if debt == "next" else {}),
            **({"drafts": 1} if debt == "review" else {}))
    if debt == "stage":
        on_row(d, "stage", si, text=MINE)
    elif debt == "review":
        with private(d) as s:
            s.apply(finding_event(si, "weak-config", "weak-config"))
    elif debt == "gate":
        with private(d) as s:
            s.apply({"kind": "gate.open", "scope_item": si, "gate_kind": "state-change", "next_step": STEP})
        decide(d, si, "approved")
    elif debt == "steer":
        steer(d, si, "look at the backup share")


@pytest.mark.security
@pytest.mark.parametrize("n", range(24))
def test_whatever_the_rows_are_owed_a_bound_run_starts_the_bound_rows_work_alone(tmp_path, magi_run, n):
    """O1: for any mix of debts in the ledger, goals met or not,
    every session the run starts is a handler's or a scout's of the bound row."""
    rnd = random.Random(n)
    rows = [SI, B, NEXT_NET]
    d = lab(tmp_path, hosts=rows, mode=rnd.choice(("ctf", "supervised")))
    seed(d, *rows).close()
    for si in rows:
        _owe(d, si, rnd.choice(("none", "stage", "next", "gate", "steer", *(("review",) if si != NEXT_NET else ()))))
    head, row, rt = _head(d), rnd.choice(rows), FakeRuntime(_script(rnd.choice((NEXT, CLEAN))))
    res = magi_run(d, rt, "--row", row, "--max-spawns", str(rnd.randint(0, 3)))
    assert res.exit_code in (0, 1) and verdict_said(res) == "paused", res.output
    assert {(x["role"], x["scope_item"]) for x in rt.calls} <= {("handler", row), ("scout", row)}
    assert {e["scope_item"] for e in _log(d, "handler.spawn") if e["seq"] > head} <= {row}


def test_the_stage_given_with_the_run_is_the_operators_and_the_run_ends_when_it_hands_back(tmp_path, magi_run):
    """`--stage` is the operator's `/stage` of the row, recorded before the run starts; the run plans it, runs that one
    stage and ends 0, the next stage its hand-back names queued for the next run. Another row's stage stays queued."""
    d = lab(tmp_path, hosts=(SI, B))
    seed(d, SI, B).close()
    _worked(d, B)
    on_row(d, "stage", B, text="Test the printers --stop done")
    rt = FakeRuntime(_script(NEXT))
    res = magi_run(d, rt, "--row", SI, "--stage", MINE)
    assert (res.exit_code, verdict_said(res)) == (0, "paused"), res.output
    assert [(x["scope_item"], x["objective"]) for x in rt.calls] == [(SI, "Test the mail configuration")]
    assert _log(d, "handler.spawn")[-1]["producer"] == "operator"
    assert {e["scope_item"]: e["objective"] for e in _state(d)["stages"]} == {SI: "test the admin panel",
                                                                             B: "Test the printers"}
    assert _log(d, "run.end")[-1]["why"] == "spawns spent"


@pytest.mark.parametrize("args", [("--row", "10.0.0.9", "--stage", MINE), ("--row", SI, "--stage", "no stop condition"),
                                  ("--row", "10.0.0.9"), ("--stage", MINE)])
def test_a_row_or_a_stage_the_run_cannot_take_is_refused_before_anything_is_recorded(tmp_path, magi_run, args):
    d = lab(tmp_path)
    run_to_end(d, FakeRuntime(_script(NEXT)), max_spawns=1)
    head, rt = _head(d), FakeRuntime(_script(CLEAN))
    res = magi_run(d, rt, *args)
    assert res.exit_code == 2 and "magi: " in res.output and rt.calls == [] and _head(d) == head


def test_a_stage_given_beside_a_live_run_is_refused_and_not_recorded(tmp_path, magi_run):
    """The live run would take the stage that the refused run never starts."""
    d = lab(tmp_path)
    seed(d, SI).close()
    lock, head = CoordinatorLock(d), _head(d)
    lock.acquire()
    try:
        res = magi_run(d, FakeRuntime(_script(CLEAN)), "--row", SI, "--stage", MINE)
    finally:
        lock.release()
    assert res.exit_code == 2 and "already running" in res.output and _head(d) == head


def test_the_seed_of_a_bound_run_records_every_row_and_its_scout_runs_alone(tmp_path, magi_run):
    """A new ledger is seeded with every row; `--max-spawns 0` on a network runs its scout alone."""
    d = lab(tmp_path, hosts=(SI, NEXT_NET, C))
    rt = FakeRuntime(_script(CLEAN))
    res = magi_run(d, rt, "--row", NEXT_NET, "--max-spawns", "0")
    assert (res.exit_code, [(x["role"], x["scope_item"]) for x in rt.calls]) == (0, [("scout", NEXT_NET)]), res.output
    assert [r["scope_item"] for r in _state(d)["coverage"]] == [SI, NEXT_NET, C]
    fresh = lab(tmp_path / "fresh", hosts=(SI,))
    assert magi_run(fresh, rt, "--row", B).exit_code == 2 and len(rt.calls) == 1


def test_a_full_run_after_a_bound_one_finds_what_it_was_owed(tmp_path, magi_run):
    """The bound run records nothing of the planner and takes no default goal; the next run reviews its draft, works the
    other rows and tells them the planner's steer."""
    d = lab(tmp_path, hosts=(SI, B))
    (d / "brief.md").write_text("Read the root flag.\n")
    seed(d, SI, B).close()
    steer(d, B, "start with the backup share", actor="planner")
    draft = handback("drafted", drafts_pending=[f"findings/{SI}-weak-config.md"],
                     emit=[finding_event(SI, "weak-config", "weak-config")])
    rt = FakeRuntime(_script(draft))
    assert magi_run(d, rt, "--row", SI, type_goals=True).exit_code == 0
    st = _state(d)
    assert roles_of(rt) == ["handler"] and not st.get("goals")
    assert not [e for e in _log(d, "setting.set") if e["key"] == "coordinator.planner_session"]
    after = FakeRuntime(_script(CLEAN))
    own_cfg(after).setdefault("coordinator", {}).update(planner_session="direct")
    tuned("coordinator.directives.READING_WAIT_S", 0)

    def intake(eng: Engagement, brief: str) -> dict:
        return {"goals": [{"kind": "result", "text": "the root flag is read"}]}
    run_to_end(d, after, dict(FILES), planner=FakePlanner(intake=intake), type_goals=True, wait_for_operator=False,
               max_spawns=3)
    assert [g["text"] for g in _state(d)["goals"]] == ["the root flag is read"]
    told = next(x for x in calls_of(after, "handler") if x["scope_item"] == B)
    assert "start with the backup share" in told["extra"]
    assert calls_of(after, "reviewer")


@pytest.mark.parametrize(("state", "why"), [("held", "ask"), ("finish", "finish"), ("closed", "standstill"),
                                            ("met", "standstill")])
def test_a_bound_run_on_a_row_that_takes_no_work_starts_nothing_reviews_nothing_and_says_why(tmp_path, magi_run, state,
                                                                                             why):
    """O2: on a held or finished row, after the operator's finish or with the goals met,
    nothing starts, no close-out runs and the command exits 1."""
    d = lab(tmp_path, hosts=(SI, B), mode="supervised")
    seed(d, SI, B).close()
    if state == "held":
        on_row(d, "hold", SI)
    elif state == "closed":
        on_row(d, "defer", SI)
    with private(d) as s:
        if state == "finish":
            s.apply({"kind": "finish", "note": "enough"}, actor="operator")
        elif state == "met":
            s.apply({"kind": "goal.set", "goal_kind": "result", "text": "the flag is read"}, actor="operator")
            s.apply({"kind": "goal.met", "id": s.state["goals"][0]["id"], "note": "read"}, actor="operator")
    rt = FakeRuntime(_script(CLEAN))
    res = magi_run(d, rt, "--row", SI)
    assert (res.exit_code, rt.calls, verdict_said(res)) == (1, [], "paused"), res.output
    assert _log(d, "run.end")[-1]["why"] == why
    said = [e["text"] for e in _log(d, "journal") if f"bound to {SI}" in e["text"]]
    assert state == "finish" or said and B not in said[-1]
    assert state != "closed" or said[-1].endswith(f"starts nothing more — {SI}(deferred)")


def test_a_bound_run_ends_no_pod_work_of_another_row(tmp_path, magi_run):
    """I4: the shells other rows' sessions left stay up through a bound run, its start and its end."""
    d, pod = lab(tmp_path, hosts=(SI, B)), FakeExec(dict(DELIV))
    seed(d, SI, B).close()
    _worked(d, B)
    pod.work[f"handler-{B}"] = ["session revshell"]
    assert magi_run(d, FakeRuntime(_script(NEXT)), "--row", SI, pod=pod).exit_code == 0
    assert pod.work == {f"handler-{B}": ["session revshell"]}


def test_a_bound_run_derives_no_stage_of_another_row(tmp_path, magi_run):
    """A hand-back that named no stage leaves its row's default to the planner's reading; a bound run queues none."""
    d = lab(tmp_path, hosts=(SI, B))
    seed(d, SI, B).close()
    _worked(d, B)
    assert magi_run(d, FakeRuntime(_script(NEXT)), "--row", SI).exit_code == 0
    assert B not in {e["scope_item"] for e in _state(d)["stages"]} | {e["scope_item"] for e in _log(d, "stage.set")}


def test_a_bound_run_waits_for_the_gate_policy_on_an_ask_of_its_own_pass(tmp_path, magi_run):
    """The mode's policy raises the attempt ceiling's ask at the next pass, so the run goes on instead of ending."""
    d = lab(tmp_path, budgets={"max_cost_usd": 100}, limits={"per_target_attempt_cap": 1})
    with seed(d, SI) as s:
        tries(s, SI, 1)
    rt = FakeRuntime(_script(NEXT))
    assert magi_run(d, rt, "--row", SI).exit_code == 0 and len(calls_of(rt, "handler")) == 1
    assert [e["gate_kind"] for e in _log(d, "gate.open")] == ["budget"]


def test_a_session_that_parks_ends_the_run_at_its_ask_and_the_next_bound_run_goes_on_from_the_answer(tmp_path, magi_run):
    """A resume is no start that `--max-spawns` counts, so `--max-spawns 0` runs it."""
    d = lab(tmp_path, mode="supervised")
    seed(d, SI).close()
    parked = {"status": "parked", "gate": ("state-change", STEP)}
    rt = FakeRuntime(_script(parked, NEXT))
    res = magi_run(d, rt, "--row", SI)
    assert res.exit_code == 1 and _log(d, "run.end")[-1]["why"] == "ask" and STEP in res.output
    on_row(d, "approve")
    assert magi_run(d, rt, "--row", SI, "--max-spawns", "0").exit_code == 0
    first, again = calls_of(rt, "handler")
    assert again["resume"] and again["worker_id"] == first["worker_id"] and STEP in again["extra"]


def test_a_bound_run_killed_after_any_write_is_settled_by_the_full_run_after_it(tmp_path, magi_run):
    """The next run settles the cut session once, runs the operator's stage once, works the other row
    and leaves no start active."""
    d = lab(tmp_path / "live", hosts=(SI, B))
    seed(d, SI, B).close()

    def script_of(at: Path):
        def script(role: str, call: dict) -> dict:
            return CLEAN if role == "handler" else _closing(role, call)
        return FakeRuntime(script)
    made = kills(d, tmp_path, lambda: magi_run(d, script_of(d), "--row", SI, "--stage", MINE))
    assert {"coverage.stage", "handler.spawn", "handler working", "handler done", "run.end"} <= {k.after for k in made}
    for k in [x for x in made if (x.dir / "magi.db").exists()]:
        staged = [e for e in _log(k.dir, "coverage.stage")]
        assert run_to_end(k.dir, script_of(k.dir)) == "done", k.after
        with private(k.dir) as s:
            assert s.verify() and not [h for h in s.state["handlers"] if h["status"] == "active"], k.after
            ended = [e for e in s.log.events(kinds=("handler.return",)) if e["ending"] == "handback"]
        assert sorted(e["scope_item"] for e in ended) == [SI, B], k.after
        ran = [e for e in _log(k.dir, "handler.spawn") if e["begins"] and e["producer"] == "operator"]
        assert len(ran) == len(staged), k.after
