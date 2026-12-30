"""The gate pass beside the ledger: what it decided is its gates' own state, so a
coordinator restarted between an ask, its decision, its effect and its telling goes on as the one it replaced; the call
that asked a gate waits by the gate's own opening; no decision is lost untold and none is told while a hold stands.
Driven through the coordinator as a run uses it (`fixtures.coordinator`)."""
import asyncio
import shutil
import time
from collections.abc import Callable
from datetime import UTC, datetime, timedelta

import pytest
from fixtures.accounts import CredRig
from fixtures.coordinator import (
    CLEAN,
    DELIV,
    SI,
    FakeRuntime,
    calls_of,
    coordinator,
    cut_coordinator,
    decide,
    handback,
    hold_handlers,
    idle_runtime,
    lab,
    on_row,
    open_gate,
    open_gates,
    read_stop,
    result_reads,
    role_script,
    run_coordinator,
    run_to_end,
    run_until,
    ticked,
)
from fixtures.coordinator_gates import _spend
from fixtures.engyaml import amend_engagement
from fixtures.ledger_seed import planned, seed, spawn
from fixtures.tuned import tuned
from fixtures.wait import eventually
from test_restart_window import _writes

from magi.coordinator import gate_kinds as GK
from magi.coordinator.loop import Coordinator
from magi.engagement.layout import ENGAGEMENT_FILE
from magi.state import EventStore
from magi.state import gates as GT

MARKER = "write a marker file on the target"          # a gate ctf's policy approves
FETCH, OUTSIDE = "fetch the login page of the mail host", "198.51.100.7"   # a public host's: the operator's, with an effect
WHICH = "Which tenant is ours?"                       # an operator's question, past which a run works
PARKS = {"status": "parked", "gate": ("state-change", MARKER)}


def _handlers(*answers) -> tuple[FakeRuntime, list[dict]]:
    script, seen = role_script("handler", *answers)
    return FakeRuntime(script), seen


def _asks(step: str, kind: str, **more) -> dict:
    return {"kind": "gate.open", "scope_item": SI, "gate_kind": kind, "next_step": step, **more}


def _log(d, *kinds: str) -> list[dict]:
    store = EventStore(d)
    try:
        return store.log.events(0, kinds or None)
    finally:
        store.close()


def _told(d, step: str) -> int:
    """How many reads recorded in the ledger of `d` told the decision of gate `step`."""
    return sum(step in (e.get("told") or {}) for e in _log(d, "session.read"))


# ---------------------------------------------------------------- the call that asked


def test_a_call_that_asked_a_gate_waits_for_the_operator_as_long_as_the_gates_own_opening_allows(tmp_path, monkeypatch):
    """The call parks `gates.ANSWER_S` after the gate opened, not at the first pass that leaves it pending, so an
    operator who answers within that time answers the call."""
    d = lab(tmp_path, mode="supervised")
    rt, _ = _handlers(CLEAN)
    held = hold_handlers(rt)

    async def drive() -> None:
        c = coordinator(d, rt, DELIV)
        tuned("coordinator.gates.ANSWER_S", 1)
        runner = await run_until(c, lambda: calls_of(rt, "handler"))
        [wid] = calls_of(rt, "handler", "worker_id")

        looks, wait_head = [], c.store.wait_head

        def waited_on(after: int, timeout: float) -> int:
            looks.append(after)
            return wait_head(after, timeout)
        monkeypatch.setattr(c.store, "wait_head", waited_on)

        async def call(step: str) -> tuple:
            at = time.monotonic()
            got = await asyncio.to_thread(c.gate_answer, SI, (SI, step), wid)
            return got, time.monotonic() - at
        open_gate(d, SI, "state-change", MARKER, actor=f"worker:{wid}")
        got, waited = await call(MARKER)
        assert got is None and waited >= 1
        looks.clear()
        got, _ = await call(MARKER)
        assert got is None and not looks

        open_gate(d, SI, "state-change", "restart the service", actor=f"worker:{wid}")
        asked = asyncio.create_task(call("restart the service"))
        await asyncio.sleep(0.4)                               # passes that leave the gate to the operator
        decide(d, SI, "approved", "restart the service")
        got, _ = await asked
        assert got is not None and got.approved
        got.deliver(True)
        assert [g["next_step"] for g in open_gates(d, None)] == [MARKER]
        read_stop(c, now=True)
        held.set()
        await runner
    asyncio.run(asyncio.wait_for(drive(), 30))


# ---------------------------------------------------------------- G4: no decision under a hold


T_IN = datetime(2026, 10, 10, 9, 0, tzinfo=UTC)
T_OUT = T_IN + timedelta(hours=10)
WINDOW = {"window": {"start": "2026-10-10T08:00:00Z", "end": "2026-10-10T18:00:00Z"}}


def _operator(d, ev: dict, actor: str = "operator") -> None:
    store = EventStore(d)
    try:
        store.apply(ev, actor=actor)
    finally:
        store.close()


HOLDS: dict[str, tuple[Callable[[Coordinator, list], None], Callable]] = {      # how each hold is set, and lifted
    "stop": (lambda c, clock: read_stop(c),
             lambda d: _operator(d, {"kind": "run.end", "status": "stopped", "cause": "operator", "why": "stop"}, "coordinator")),
    "finish": (lambda c, clock: _operator(c.eng_dir, {"kind": "finish"}),
               lambda d: _operator(d, {"kind": "finish.withdraw", "reason": "go on"})),
    "window": (lambda c, clock: clock.__setitem__(0, T_OUT), lambda d: None),
    "spend": (lambda c, clock: _spend(c.eng_dir, 10.0), lambda d: decide(d, "coordinator", "approved")),
}


@pytest.mark.security
@pytest.mark.parametrize("hold", HOLDS)
def test_g4_no_carrier_tells_a_decision_while_a_hold_stands_and_the_first_start_after_it_tells_it_once(tmp_path, hold):
    """G4: under a hold no session starts and no tool result, brief or objective shows the approval. Once the hold is
    lifted the next run tells it once, so nothing decided under a hold is lost."""
    d = amend_engagement(lab(tmp_path, mode="supervised", budgets={"max_cost_usd": 10}), roe=WINDOW)
    rt, seen = _handlers(PARKS, CLEAN)
    assert run_to_end(d, rt, wait_for_operator=False, clock=lambda: T_IN) == "paused"
    decide(d, SI, "approved", MARKER)
    clock = [T_IN]
    c = coordinator(d, rt, DELIV, clock=lambda: clock[0])
    try:
        tuned("coordinator.gates.ANSWER_S", 0.01)
        c.poll_commands()                                       # the operator's decision, written before the hold
        assert [g["status"] for g in open_gates(d, "state-change")] == ["approved"]
        put, lift = HOLDS[hold]
        put(c, clock)
        asyncio.run(ticked(c))
        assert len(seen) == 1
        assert c.gate_answer(SI, (SI, MARKER), seen[0]["worker_id"]) is None
        assert "APPROVED" not in (result_reads(c, SI)() or "")
        assert c.inbox.brief(SI, seen[0]["worker_id"]).decisions == c.inbox.scout(SI).decisions == ""
        assert [g["status"] for g in open_gates(d, "state-change")] == ["approved"] and _told(d, MARKER) == 0
    finally:
        c.close()
    lift(d)
    assert run_to_end(d, rt, wait_for_operator=False, clock=lambda: T_IN) == "done"
    assert len(seen) == 2 and (seen[1]["objective"] + seen[1]["extra"]).count("APPROVED") == 1
    assert _told(d, MARKER) == 1 and open_gates(d, "state-change") == []


@pytest.mark.security
@pytest.mark.parametrize(("status", "words"), [("approved", ("LAPSED", "the stage that asked ended")), ("denied", ("DENIED",))])
@pytest.mark.parametrize("ended", ["its hand-back", "another stage's start", "its row's close"])
def test_g4_a_decision_whose_gate_lapsed_before_anyone_was_told_is_told_once_as_it_stands(tmp_path, ended, status, words):
    """G4: the stage that asked ends before anything told the decision; the next session on the row reads it once, an
    approval as lapsed and a denial as denied. A row that stays closed starts nothing for it."""
    d = lab(tmp_path, mode="supervised")
    goes_on = handback("asked", next_objective="Try the panel.", next_stop_condition="tried")
    rt, seen = _handlers(goes_on if ended == "its hand-back" else {"status": "retired", "gate": ("state-change", MARKER)},
                         CLEAN, CLEAN)

    async def drive() -> None:
        held = hold_handlers(rt)
        run = await run_until(coordinator(d, rt, DELIV, wait_for_operator=False), lambda: calls_of(rt, "handler"))
        open_gate(d, SI, "state-change", MARKER, actor=f"worker:{calls_of(rt, 'handler', 'worker_id')[0]}")
        decide(d, SI, status, MARKER)
        await eventually(lambda: [g["status"] for g in open_gates(d, "state-change")] == [status])
        held.set()
        assert await asyncio.wait_for(run, 20) == "done"
    if ended == "its hand-back":
        asyncio.run(drive())
    else:
        assert run_to_end(d, rt, wait_for_operator=False) == "paused"
        decide(d, SI, status, MARKER)
        if ended == "its row's close":
            c = coordinator(d, rt, DELIV)
            c.poll_commands()                                   # the decision written, and no session started for it
            c.apply({"kind": "coverage.close", "scope_item": SI, "state": "covered", "verdict": "clean"})
            c.close()
            assert run_to_end(d, rt, wait_for_operator=False) == "done" and len(seen) == 1
            on_row(d, "reopen", SI)
        else:
            with EventStore(d) as s:
                planned(s, SI, objective="Fingerprint the admin panel", stop_condition="its framework known")
        assert run_to_end(d, rt, wait_for_operator=False) == "done"
    assert [e.get("reason") for e in _log(d, "gate.close") if e["next_step"] == MARKER] == ["lapsed"]
    told = seen[1]["objective"] + (seen[1].get("extra") or "")
    assert told.count(f"Step: {MARKER}") == 1 and all(w in told for w in words) and "APPROVED" not in told
    assert _told(d, MARKER) == 1 and not any(MARKER in x["objective"] + (x.get("extra") or "") for x in seen[2:])


# ---------------------------------------------------------------- G4: a cut anywhere in a gate's life


@pytest.mark.security
def test_g4_a_coordinator_cut_anywhere_between_an_ask_and_its_telling_decides_and_tells_what_the_live_one_did(tmp_path):
    """G4: a coordinator built on the ledger cut after any write between the asks and the last gate's end reaches the
    same decisions, scope rule and tellings as the uncut run."""
    d = lab(tmp_path / "live")
    rt, seen = _handlers({**PARKS, "emit": [_asks(FETCH, "scope", host=OUTSIDE)]}, CLEAN)
    with _writes() as heads:
        assert run_to_end(d, rt, wait_for_operator=False) == "paused"
        before = shutil.copy2(d / ENGAGEMENT_FILE, tmp_path)
        decide(d, SI, "approved", FETCH)
        assert run_to_end(d, rt, wait_for_operator=False) == "done"
    assert len(seen) == 2
    early = shutil.copytree(d, tmp_path / "early")       # the recording, its engagement file as the approval found it
    shutil.copy2(before, early)

    def ends(at) -> tuple:
        """What the ledger of `at` holds of the gates: each one's decisions and ends, the rules, the tellings."""
        return (sorted((e["kind"], e["next_step"], e.get("status")) for e in _log(at, "gate.decide", "gate.close")
                       if e["scope_item"] == SI),
                [(e["host"], e["action"]) for e in _log(at, "scope.rule") if e["host"] == OUTSIDE],
                [_told(at, step) for step in (MARKER, FETCH)], open_gates(at, None))
    live = ends(d)
    assert live[1:] == ([(OUTSIDE, "allow")], [1, 1], [])
    events = _log(d)
    asked = max(e["seq"] for e in events if e["kind"] == "gate.open")
    ended = max(e["seq"] for e in events if e["kind"] == "gate.close")
    cuts = sorted({h for h in heads if asked <= h <= ended})
    kinds = {e["kind"] for e in events if asked < e["seq"] <= ended}
    entered = next(h for h in heads if h >= next(e["seq"] for e in events if e["kind"] == "scope.rule"))
    assert {"gate.decide", "request", "scope.rule", "handler.spawn", "session.read"} <= kinds and len(cuts) > 6
    for at in cuts:
        cut = tmp_path / f"cut{at}"
        rt, _ = _handlers(CLEAN)
        c = cut_coordinator(early if at <= entered else d, cut, at, rt, wait_for_operator=False)
        if not any(e["kind"] == "request" for e in events if e["seq"] <= at):
            decide(c.store, SI, "approved", FETCH)
        assert run_coordinator(c) == "done", at
        assert ends(cut) == live, at


# ---------------------------------------------------------------- a row parked on several gates


def _two_gates(tmp_path) -> tuple:
    """A ctf lab whose row's session parks on a gate the policy approves beside a question that is the operator's."""
    rt, seen = _handlers({**PARKS, "emit": [GK.question_gate(SI, WHICH)]}, CLEAN)
    return lab(tmp_path), rt, seen


def test_a_decision_goes_on_past_a_gate_the_operator_has_not_answered_once_it_waited_its_time(tmp_path):
    """The row goes on after `stages.GATE_WAKE_S` (0 here) and the run ends paused at the question, so a pending gate
    cannot keep an unattended run ticking for ever."""
    d, rt, seen = _two_gates(tmp_path)

    async def drive() -> str:
        return await asyncio.wait_for(coordinator(d, rt, DELIV, wait_for_operator=False).run(), 20)
    assert asyncio.run(drive()) == "paused"
    assert len(seen) == 2 and seen[1]["resume"] and "APPROVED" in seen[1]["extra"]
    assert [(g["next_step"], g["status"]) for g in open_gates(d, None)] == [(WHICH, "pending")]


def test_a_row_parked_on_several_gates_waits_for_the_others_and_one_session_reads_them_all(tmp_path):
    """Within `stages.GATE_WAKE_S` of its first decision the row waits for its other gate: passes start nothing, and
    once the operator answers, one session reads both decisions."""
    d, rt, seen = _two_gates(tmp_path)

    async def drive() -> None:
        c = coordinator(d, rt, DELIV)
        tuned("coordinator.stages.GATE_WAKE_S", 3600)
        seed(c.store, SI)
        for _ in range(4):
            await ticked(c)
        assert len(seen) == 1 and sorted(g["status"] for g in open_gates(d, None)) == ["approved", "pending"]
        decide(d, SI, "approved", WHICH, note="tenant 7")
        await ticked(c)
        c.close()
    asyncio.run(drive())
    assert len(seen) == 2 and MARKER in seen[1]["extra"] and "tenant 7" in seen[1]["extra"]


# ---------------------------------------------------------------- what no session reads


def test_a_review_gates_decision_is_no_word_to_the_rows_session_and_waits_for_the_review(tmp_path):
    """The approval of a same-family review is the review's: the row's session is not told it, and the gate stays
    decided until a reviewer starts."""
    d = lab(tmp_path, mode="supervised")
    c = coordinator(d, idle_runtime(), DELIV)
    try:
        seed(c.store, SI)
        spawn(c.store, SI, worker_id="worker:w1", stage="unwritten")
        c.store.apply(GK.family_gate(SI, SI, {"zai"}, "leave the drafts UNREVIEWED"))
        decide(c.store, SI, "approved")
        c.poll_commands()
        assert result_reads(c, SI)() is None
        assert [g["status"] for g in GK.family_gates(c.store.state, SI, SI)] == ["approved"]
    finally:
        c.close()


# ---------------------------------------------------------------- what the pass writes about credentials


def test_a_pass_writes_no_approval_of_a_test_account_denied_on_its_account_gate(tmp_path):
    """The operator denied a test account on its `account` gate, then set the mode whose `cred-use` policy logs: the
    store takes no approval of that account, and no pass writes one."""
    said: list[str] = []
    rig = CredRig(tmp_path, log=said.append)
    try:
        rig.record(rig.tools(), "loot/qa1.pw", "password", username="qa1", test_account=True)
        rig.passes()
        rig.operator("deny", "loot/qa1.pw")
        amend_engagement(rig.d, mode="ctf")
        rig.c.refresh_cfg()
        assert rig.account("loot/qa1.pw") == {"cred": "loot/qa1.pw", "account": "denied"}
        rig.passes()
        rig.passes()
        assert [ln for ln in said if "REFUSED" in ln] == []
        assert rig.account("loot/qa1.pw") == {"cred": "loot/qa1.pw", "account": "denied"}
    finally:
        rig.close()


# ---------------------------------------------------------------- the lines said once


def test_a_restart_says_the_waiting_checkpoint_and_ceiling_once_more_and_asks_neither_again(tmp_path):
    """What the coordinator keeps of the gates between passes is which waiting line it said: three passes of one
    coordinator say each once, one restarted says each once more, and the ledger holds one gate of each throughout."""
    d = lab(tmp_path, mode="supervised", budgets={"max_cost_usd": 10}, limits={"CHECKPOINT_EVERY": 1})
    rt, _ = _handlers(CLEAN)
    first = coordinator(d, rt, DELIV)
    seed(first.store, SI)
    spawn(first.store, SI, worker_id="worker:w1", stage="unwritten")
    _spend(d, 10.0)
    first.close()
    said: list[str] = []
    for _ in range(2):
        lines: list[str] = []
        c = coordinator(d, rt, DELIV, log=lines.append)
        for _ in range(3):
            asyncio.run(ticked(c))
        c.close()
        said += [ln.split("—")[0].split("(")[0].strip() for ln in lines if ln.endswith("waiting for the operator")]
    assert said == ["checkpoint due", "cost ceiling reached"] * 2
    assert sorted(g["kind"] for g in open_gates(d, None)) == ["budget", "checkpoint"]
    assert [GT.is_pending(g) for g in open_gates(d, None)] == [True, True]
