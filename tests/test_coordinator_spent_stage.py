"""A spent stage: one a hand-back or the planner wrote, whose session took a gate's decision or an operator's steer
and whose hand-back then named no next stage. No session starts on it again. A stage the coordinator derives is never
spent, nor is one whose hand-back carries a verdict, reports a refusal or waits."""
from dataclasses import replace
from typing import Any

import pytest
from fixtures.coordinator import (
    CLEAN,
    SI,
    FakeRuntime,
    _cve_fact,
    decide,
    handback,
    handler_script,
    lab,
    open_gates,
    run_to_end,
)
from fixtures.ledger_seed import attempt_event, row_of
from fixtures.planner_stage import (
    RETIRED,
    _restarts,
)
from fixtures.runtime import (  # noqa: F401  (fake_hub: autouse)
    ScriptedSession,
    end,
    fake_hub,
    fast_guard,
    run_worker,
    runtime_over,
    serve,
)

from magi.runtime.base import Usage
from magi.state import EventStore

CRACK = "crack the captured hash offline, then log on with the recovered password"
CRACK_STEP, MARKER_STEP = "offline crack of tmp/svc.hash", "write a marker file on the target"


PARKED_ON_CRACK = {"status": "parked", "gate": ("state-change", CRACK_STEP)}
NAMES_CRACK = handback("mapped", next_objective=CRACK, next_stop_condition="logged on")
FOUND = {"kind": "map.upsert_host", "host": SI, "facts": ["admin_panel=/admin"]}     # progress: a new fact of the host
# a session that parks with its context over the retire line: the gate's decision wakes a fresh one
FULL = Usage(input_tokens=10, output_tokens=1, context_used=190_000, context_size=200_000)


def _decided_gate(tmp_path, status: str, *after: Any, parked: dict = PARKED_ON_CRACK, runtime=FakeRuntime,
                  limits: dict | None = None):
    """A supervised run: the first session names stage CRACK, whose session parks at gate CRACK_STEP (`parked`); the
    operator decides it `status`; later sessions answer `after`. Returns (directory, runtime, handler calls)."""
    d = lab(tmp_path, mode="supervised", limits=limits)
    script, calls = handler_script(NAMES_CRACK, parked, *after)
    rt = runtime(script)
    assert run_to_end(d, rt, wait_for_operator=False) == "paused"
    decide(d, SI, status, CRACK_STEP)
    run_to_end(d, rt, wait_for_operator=False)
    return d, rt, calls


def _fresh(calls: list[dict]) -> list[bool]:
    """Whether each of `calls` started a fresh session."""
    return [x["resume"] is None for x in calls]


DECISIONS = pytest.mark.parametrize("status", ["approved", "denied"])


@DECISIONS
def test_a_stage_a_gate_decision_woke_is_not_run_again_by_a_hand_back_that_names_no_stage(tmp_path, status):
    """The row is left with no plan: the next fresh session starts on the default objective, journaled once."""
    d, _, calls = _decided_gate(tmp_path, status, handback("no other route"), CLEAN)
    assert _fresh(calls) == [True, True, False, True]
    assert CRACK not in calls[3]["objective"] and len(_restarts(d)) == 1
    assert (row_of(d)["state"], open_gates(d, None)) == ("covered", [])


@DECISIONS
def test_a_stage_a_gate_decision_woke_runs_again_when_its_session_ended_without_a_hand_back(tmp_path, status):
    _, _, calls = _decided_gate(tmp_path, status, RETIRED, CLEAN)
    assert _fresh(calls) == [True, True, False, True]
    assert calls[3]["objective"] == CRACK


def _step(d, kind: str | None = "operator") -> str:
    """The step of the one pending gate of `kind` on SI."""
    (g,) = [x for x in open_gates(d, kind) if x["handler"] == SI and x["status"] == "pending"]
    return g["next_step"]


def test_a_stage_named_again_with_another_stop_condition_is_another_stage(tmp_path):
    """No wake reaches the newly named stage, so it is the row's to run again."""
    again = handback("go on", next_objective=CRACK, next_stop_condition="the hash cracked", emit=[FOUND])
    _, _, calls = _decided_gate(tmp_path, "approved", again, handback("nothing yet"), CLEAN)
    assert _fresh(calls) == [True, True, False, True, True]
    assert [x["objective"] for x in calls[3:]] == [CRACK, CRACK]


def _never_told(request):
    """`request` of a handler whose session never takes its first prompt."""
    part = request.handler
    return replace(request, part=replace(part, first_sent=lambda wid, sent: part.first_sent(wid, False)))


class _WrappedUp(FakeRuntime):
    """A runtime whose resumed sessions never take their first prompt: a wrap-up prompt takes its place."""

    async def run_worker(self, eng_dir, request, binding, **hooks):
        return await super().run_worker(eng_dir, _never_told(request) if request.resume else request, binding, **hooks)


def test_a_gate_wake_whose_prompt_never_reached_its_session_leaves_the_stage_in_course(tmp_path):
    _, _, calls = _decided_gate(tmp_path, "approved", handback("wrapped up"), CLEAN, runtime=_WrappedUp)
    assert _fresh(calls) == [True, True, False, True] and calls[3]["objective"] == CRACK


CVE = "CVE-2021-41773"


def _stages(d) -> list[str | None]:
    """What each handler spawn says its stage is: `written` for a hand-back's or the planner's (`authored`), else its
    `stage`; None for a resume or the stage in course."""
    return ["written" if e.get("authored") is not None else e.get("stage")
            for e in EventStore(d).log.events(kinds=("handler.spawn",))]


def _spends(d) -> list[bool]:
    """Whether each hand-back of the ledger of `d` spent its row's stage (`HandlerReturn.spends`)."""
    return [bool(e.get("spends")) for e in EventStore(d).log.events(kinds=("handler.return",))
            if e.get("ending") == "handback"]


class _ThirdWrappedUp(FakeRuntime):
    """A runtime whose third handler session never takes its first prompt: a wrap-up prompt takes its place."""

    async def run_worker(self, eng_dir, request, binding, **hooks):
        third = request.handler is not None and sum(1 for x in self.calls if x["role"] == "handler") == 2
        return await super().run_worker(eng_dir, _never_told(request) if third else request, binding, **hooks)


def test_a_gate_wake_held_for_the_rows_spawn_budget_reaches_its_stage_only_once_its_prompt_is_taken(tmp_path):
    """The granted session is asked to wrap up before its first prompt, so the decision never reached it."""
    d, rt, calls = _decided_gate(tmp_path, "approved", handback("wrapped up"), CLEAN, runtime=_ThirdWrappedUp,
                                 parked={**PARKED_ON_CRACK, "usage": FULL}, limits={"SPAWN_CAP": 2})
    decide(d, SI, "approved", _step(d, "budget"))
    assert run_to_end(d, rt, wait_for_operator=False) == "done"
    assert _fresh(calls) == [True, True, True, True] and calls[3]["objective"].startswith(CRACK)


def test_a_woken_stage_whose_hand_back_waits_for_an_account_is_not_spent(tmp_path):
    d, _, calls = _decided_gate(tmp_path, "approved", handback("the account is in use", waiting_for="account"), CLEAN)
    returns = [e for e in EventStore(d).log.events(kinds=("handler.return",)) if e.get("ending") == "handback"]
    assert "account" in [e.get("waiting_for") for e in returns] and not any(e.get("spends") for e in returns)
    assert len(calls) > 3 and all(CRACK in x["objective"] for x in calls[3:]) and _restarts(d) == []


# ---------------------------------------------------------------- a stage nobody wrote is never spent


def test_a_cve_stage_a_gate_decision_woke_is_never_spent(tmp_path):
    """The coordinator derives the CVE stage from the row's CVE facts."""
    d = lab(tmp_path, mode="supervised")
    closes = handback("not vulnerable", coverage_verdict="clean", emit=[attempt_event(SI, CVE, "structural")])
    script, calls = handler_script(handback("mapped", emit=[_cve_fact(CVE)]),
                                   {"status": "parked", "gate": ("state-change", f"run the {CVE} exploit")},
                                   handback("the exploit did not land"), closes)
    rt = FakeRuntime(script)
    assert run_to_end(d, rt, wait_for_operator=False) == "paused"
    decide(d, SI, "approved")
    assert run_to_end(d, rt, wait_for_operator=False) == "done"
    assert _stages(d) == ["unwritten", "unwritten", None, "unwritten"] and not any(_spends(d))
    assert CVE in calls[1]["objective"] and CVE in calls[3]["objective"]


def test_the_hand_back_that_spent_a_stage_counts_as_one_ending_that_left_the_row_no_plan(tmp_path):
    """`policy.RETRIES` allows one such ending, so the replacing stage's hand-back naming no stage exhausts the
    row."""
    d = lab(tmp_path, mode="supervised")
    script, calls = handler_script(NAMES_CRACK, PARKED_ON_CRACK, handback("no other route"), handback("nothing more"),
                                   CLEAN)
    rt = FakeRuntime(script)
    assert run_to_end(d, rt, wait_for_operator=False) == "paused"
    decide(d, SI, "approved", CRACK_STEP)
    assert run_to_end(d, rt, wait_for_operator=False) == "done"
    assert len(calls) == 4 and CRACK not in calls[3]["objective"] and len(_restarts(d)) == 1
    assert (row_of(d)["state"], row_of(d)["verdict"]) == ("covered", "exhausted_transient")
