"""The one start of a row (`stages.start`): a start, the ask that holds the row in its place, or nothing. Driven
through the coordinator, and beside the reference model (`fixtures.ledger_model.start`)."""
from __future__ import annotations

import asyncio
import random
from collections.abc import Callable
from typing import NamedTuple

import pytest
from fixtures import ledger_model as LM
from fixtures.coordinator import (
    CLEAN,
    SI,
    FakeRuntime,
    add_finding,
    calls_of,
    code_audit,
    coordinator,
    decide,
    handback,
    handed_back,
    handler_script,
    hold_handlers,
    lab,
    on_row,
    open_gates,
    run_coordinator,
    run_to_end,
    scope_values,
)
from fixtures.kill import kills
from fixtures.ledger_seed import (
    attempt_event,
    host_lead,
    knobs,
    lead_rows,
    private,
    refused_spawn,
    ret,
    seed,
    spawn,
)
from fixtures.tuned import tuned
from fixtures.wait import eventually

from magi.runtime.base import Usage
from magi.state import gates as GT
from magi.state import tracks as TR

MARKER = "write a marker file on the target"
PARK = {"status": "parked", "gate": ("state-change", MARKER)}
REFUSED = {"status": "refusal", "error": "safeguards flagged this message"}
LOW = Usage(input_tokens=10, output_tokens=1, context_used=1_000, context_size=200_000)


# ---------------------------------------------------------------- beside the model

class Brake(NamedTuple):
    ask: str
    limits: dict[str, int]                          # its limit at LM.LIMIT, every other brake's out of reach
    stalls: int
    left: Callable[[int, int], list[dict]]           # what the row's n-th stage, the k-th since its last `go on`, records


FAR = {"SPAWN_CAP": 99, "per_target_attempt_cap": 99}
BRAKES = [
    Brake(GT.SPAWN_BUDGET, {**FAR, "SPAWN_CAP": LM.LIMIT}, 99, lambda n, k: []),
    Brake(GT.ATTEMPT_CEILING, {**FAR, "per_target_attempt_cap": LM.LIMIT}, 99,
          lambda n, k: [attempt_event(SI, f"path {n}")]),
    Brake(GT.STALL, FAR, LM.LIMIT, lambda n, k: []),
]


class Drive:
    """One row under one brake, driven by the same random acts in model and code, each pass a `--once` run; the
    starts each pass recorded are those of the model's `start`."""

    def __init__(self, tmp_path, brake: Brake, seed_: int) -> None:
        self.d = lab(tmp_path, mode="supervised", limits=brake.limits)
        seed(self.d, SI).close()
        self.brake, self.rnd, self.log = brake, random.Random(seed_), LM.Log()
        self.log.record("planner", [{"kind": "queue", "row": SI}])
        self.rt = FakeRuntime(self._answer)
        tuned("coordinator.stages.STALL_STAGES", brake.stalls)
        self.answers = 0
        self.parks = False
        self.begun_in = set[bool]()                  # whether the stages begun resumed a session

    @property
    def row(self) -> LM.Row:
        return self.log.head.rows[SI]

    def _answer(self, role: str, call: dict) -> dict:
        """Parks or hands back naming the next stage, the gauge at times low enough for that stage to begin in it."""
        usage = {"usage": LOW} if self.rnd.random() < 0.6 else {}
        if self.parks:
            return {**PARK, **usage}
        self.answers += 1
        return {**handback("nothing yet", next_objective=f"Try path {self.answers}.", next_stop_condition="mapped",
                           emit=self.brake.left(self.answers, self.row.tried)), **usage}

    def word(self) -> None:
        """A word of the operator's that applies: /hold, /reopen or /defer, or the approval of the parked session's
        gate."""
        head, held = self.log.head, LM.holding(self.log.head, SI)
        parked = [k for k, g in head.gates.items() if g.status == "pending" and not g.holds]
        words = (["reopen", "reopen", "defer"] if held else ["hold"]) + ["approve"] * 2 * bool(parked)
        word = self.rnd.choice(words)
        if word == "approve":
            decide(self.d, SI, "approved", MARKER)
            events = [{"kind": "gate.decide", "row": SI, "step": MARKER}]
        else:
            on_row(self.d, word)
            events = [{"kind": "gate.open", "row": SI, "step": "hold", "holds": "operator"} if word == "hold" else
                      {"kind": "gate.decide", "row": SI, "step": held and held[1],
                       "choice": "aside" if word == "defer" else "go on"}]
        self.log._write([{**e, "actor": "operator"} for e in events], granted=True)

    def pass_(self) -> None:
        """One pass of each, the session it starts taken to its end."""
        self.parks = self.rnd.random() < 0.3
        begun = LM.start(self.log.head, SI, "w")
        if begun is not None:
            self.log.record("coordinator", [begun]) if begun["kind"] == "spawn" else self.log._write(
                [{**begun, "actor": "coordinator"}], granted=True)
        with private(self.d) as s:
            at = s.state["last_seq"]
        run_coordinator(self.d, self.rt, once=True, wait_for_operator=False)
        with private(self.d) as s:
            wrote = [e for e in s.log.events(at, ["handler.spawn", "gate.open"]) if e["kind"] == "handler.spawn"
                     or e["actor"] == "coordinator" and GT.holds(e)]
        did = [("spawn", bool(e.get("begins"))) if e["kind"] == "handler.spawn" else ("hold", e["ask"]) for e in wrote]
        self.begun_in |= {bool(e.get("resume")) for e in wrote if e.get("begins")}
        assert did == ([] if begun is None else [("spawn", begun["begins"])] if begun["kind"] == "spawn"
                       else [("hold", self.brake.ask)])
        if begun is not None and begun["kind"] == "spawn":
            self._ended()

    def _ended(self) -> None:
        """The session's first prompt read, then its end: parked at its gate, or handed back naming a stage."""
        told = [g.decided for g in self.log.head.gates.values() if g.status == "decided"]
        self.log.record("worker", [{"kind": "read", "row": SI, "worker": "w", "upto": 0, "told": told}])
        if self.parks:
            self.log.record("worker", [{"kind": "gate.open", "row": SI, "step": MARKER, "lapses": True, "by": "w"}])
            self.log.record("coordinator", [{"kind": "return", "row": SI, "ending": "parked"}])
        else:
            self.log.record("coordinator", [{"kind": "return", "row": SI}])
            self.log.record("planner", [{"kind": "queue", "row": SI}])


@pytest.mark.parametrize("seed_", (2, 13, 18))
@pytest.mark.parametrize("brake", BRAKES, ids=[b.ask for b in BRAKES])
def test_a_pass_starts_asks_or_leaves_a_row_as_the_model_does(tmp_path, brake, seed_):
    """O5: a brake's `go on` lets the next stage start and its count starts again.
    A stage whose session parked at a gate counts toward a stall like any other."""
    run = Drive(tmp_path, brake, seed_)
    for _ in range(14):
        if run.rnd.random() < 0.5 and not run.row.shut:
            run.word()
        run.pass_()
    asked = [e for e in run.log.events if e["kind"] == "gate.open" and e.get("holds") == "brake"]
    assert asked and run.begun_in == {True, False}


def test_the_ledger_takes_no_start_that_begins_a_stage_at_the_ceiling_fresh_or_resumed(tmp_path):
    """O5: whoever records the spawn. A resume that goes on with its stage is taken, and so is a revise stage."""
    d = lab(tmp_path)
    stage = {"stage": "unwritten", "worker_id": "worker:w1", "session_id": "sess-1"}
    with private(d) as s:
        seed(s, SI)
        knobs(s, per_target_attempt_cap=1)
        spawn(s, SI, **stage)
        s.apply(attempt_event(SI, "ssh"))
        ret(s, SI, ending="handback", session_id="sess-1")
        for resume in (False, True):
            refused_spawn(s, SI, "attempt ceiling 1/1", **{**stage, "resume": resume, "objective": "another"})
        spawn(s, SI, worker_id="worker:w1", session_id="sess-1", resume=True)
        ret(s, SI, ending="parked", session_id="sess-1")
        spawn(s, SI, worker_id="worker:w2", stage="aside", revise=True)


# ---------------------------------------------------------------- the run's allowance, the binding

def test_a_resume_that_goes_on_with_its_stage_passes_the_spent_spawn_allowance(tmp_path):
    """O1, O5: the operator approves the gate a session parked at, and the next run may start no fresh session: it
    resumes the parked one, which reads the decision, and the run closes out."""
    d = lab(tmp_path, mode="supervised")
    script, calls = handler_script(PARK, CLEAN)
    rt = FakeRuntime(script)
    assert run_to_end(d, rt, wait_for_operator=False) == "paused"
    decide(d, SI, "approved")
    assert run_to_end(d, rt, wait_for_operator=False, max_spawns=0) == "done"
    assert len(calls) == 2 and calls[1]["resume"] and "APPROVED" in calls[1]["objective"] + calls[1]["extra"]


def test_a_finished_row_whose_host_is_full_waits_for_a_place_and_nobody_is_asked(tmp_path):
    """The host takes two sessions. A finished row's start counts its host's places, not the run's alone."""
    d = lab(tmp_path, budgets={"max_concurrent_handlers": 8, "max_handlers_per_host": 2})
    store = handed_back(d)
    leads = lead_rows(store, SI, *(host_lead(store, SI, f"/form{n}") for n in range(2)))
    add_finding(store, verdict="revise")
    store.apply({"kind": "coverage.close", "scope_item": SI, "state": "covered", "verdict": "finding"},
                actor="coordinator")
    store.close()

    def works(role: str, call: dict) -> dict:
        si = call["scope_item"]
        slug = TR.split(si or "")[1]
        return CLEAN if role != "handler" or not slug else handback("nothing", coverage_verdict="clean", emit=[
            attempt_event(si, TR.lead_id(slug), "achieved", not_a_finding="the form is static")])
    rt = FakeRuntime(works)
    held = hold_handlers(rt)
    c = coordinator(d, rt)

    async def passes() -> None:
        for _ in range(2):
            await c.tick()
            await eventually(lambda: len(rt.calls) >= 2)
            assert [x["scope_item"] for x in rt.calls] == leads and open_gates(d, None) == []
        held.set()
        await c.effects.drain(None)
        await c.tick()
        await eventually(lambda: SI in [x["scope_item"] for x in rt.calls])
        await c.effects.drain(None)
    asyncio.run(passes())
    c.close()
    assert {x["set_aside"] for x in calls_of(rt, "handler") if x["scope_item"] == SI} == {"revise"}
    assert open_gates(d, None) == []


def test_a_run_killed_after_any_write_asks_the_vouch_of_a_refused_row_once(tmp_path):
    """No session runs on a binding that refused already."""
    d = lab(tmp_path / "live")
    seen = kills(d, tmp_path, lambda: run_to_end(d, FakeRuntime(lambda role, call: REFUSED), wait_for_operator=False))
    assert any("gate.open" in k.after for k in seen)
    for k in seen:
        assert run_to_end(k.dir, FakeRuntime(lambda role, call: REFUSED), wait_for_operator=False) == "paused", k.after
        with private(k.dir) as s:
            assert [e["ask"] for e in s.log.events(kinds=["gate.open"])] == [GT.BLOCKED], k.after
            blocks = [e["model"] for e in s.log.events(kinds=["guardrail.add"])]
        assert len(blocks) == len(set(blocks)) == 2, k.after


def test_a_repository_whose_consolidation_every_binding_refuses_asks_and_the_run_closes_out(tmp_path):
    """Close-out must not wait on a stage that no binding can run."""
    d = code_audit(tmp_path)
    [repo] = scope_values(d)
    store = handed_back(d, repo, drafts=0)
    for name in ("one", "two"):
        draft = f"findings/{name}.md"
        store.apply({"kind": "finding.add", "title": name, "severity": "low", "draft": draft, "artifact": draft,
                     "scope_item": repo, "root_cause": name})
        store.apply({"kind": "finding.review", "id": store.state["findings"][-1]["id"], "verdict": "accept"})
    store.apply({"kind": "coverage.close", "scope_item": repo, "state": "covered", "verdict": "clean"},
                actor="coordinator")
    store.close()
    rt = FakeRuntime(handler_script(*[REFUSED] * 9)[0])
    assert run_to_end(d, rt, wait_for_operator=False) == "done"
    assert {c["set_aside"] for c in calls_of(rt, "handler")} == {"consolidation"}
    assert [(g["ask"], g["status"]) for g in open_gates(d) if g["handler"] == repo] == [(GT.BLOCKED, "pending")]
