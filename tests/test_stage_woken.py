"""A stage is woken by what its session read (GLOSSARY: Spent stage): a gate's decision or a later operator steer
marks it in the write of the read, so a hand-back naming no next stage spends it. No kill falls between."""
from collections.abc import Callable
from typing import Any

import pytest
from fixtures.coordinator import (
    CLEAN,
    DELIV,
    SI,
    FakeRuntime,
    _answer_of,
    _closing,
    coordinator,
    cut_coordinator,
    decided,
    handback,
    handler_script,
    idle_runtime,
    lab,
    open_gate,
    open_gates,
    result_read,
    result_reads,
    run_coordinator,
    run_to_end,
    steer,
)
from fixtures.ledger_seed import ret, seed, spawn
from fixtures.tuned import tuned
from test_restart_window import _writes

from magi.coordinator.loop import Coordinator
from magi.runtime.base import Usage
from magi.state import EventStore, Refused
from magi.state.steers import DIRECT, PLANNER_SESSION

NEXT, W1 = "Test the mail configuration", "worker:w1"
ASKED = "write a marker file on the target"               # a gate ctf's policy approves
SAID = "the admin panel answers on 8080: try it"
ROOM = Usage(input_tokens=10, output_tokens=1, context_used=1_000, context_size=200_000)    # a session a stage resumes
NAMES = handback("mapped", next_objective=NEXT, next_stop_condition="tested")
NO_ROUTE = handback("no route")
PARKS = {"status": "parked", "gate": ("state-change", ASKED)}
BROKE = {"status": "error", "error": "the session broke"}


def _log(d, *kinds: str) -> list[dict]:
    store = EventStore(d)
    try:
        return store.log.events(0, kinds)
    finally:
        store.close()


def _ran(d) -> list[tuple[bool, str, bool]]:
    """The endings of the row's sessions, oldest first, but those of the sessions a cut killed: whether the stage each
    ran is one a hand-back wrote, its ending and whether it spent that stage."""
    ran, written = [], False
    for e in _log(d, "handler.spawn", "handler.return"):
        if e["kind"] == "handler.spawn":
            written = e.get("authored") is not None if e.get("begins") else written
        elif e["ending"] != "cancelled":
            ran.append((written, e["ending"], bool(e.get("spends"))))
    return ran


# ---------------------------------------------------------------- which reads wake a stage


def _asked(c: Coordinator, worker: str) -> None:
    """The gate ASKED, asked by session `worker` and decided."""
    open_gate(c.store, SI, "state-change", ASKED, actor=f"worker:{worker}")
    decided(c.store, SI, "approved", ASKED)


def _answered(c: Coordinator, worker: str, sent: bool) -> None:
    """The call of session `worker` that asked the gate ASKED is answered with its decision, in a result that reached
    the session (`sent`) or not."""
    _asked(c, worker)
    tuned("coordinator.gates.ANSWER_S", 60)
    got = c.gate_answer(SI, (SI, ASKED), worker)
    assert got is not None and got.approved
    got.deliver(sent)


def _at_a_result(c: Coordinator, call: dict) -> None:
    _asked(c, call["worker_id"])
    assert "APPROVED" in (result_read(call["steer_claim"]) or "")


def _by_the_call(c: Coordinator, call: dict) -> None:
    _answered(c, call["worker_id"], sent=True)


def _by_a_steer(c: Coordinator, call: dict) -> None:
    steer(c.eng_dir, SI, SAID)
    assert SAID in (result_read(call["steer_claim"]) or "")


@pytest.mark.parametrize("reads", [None, _at_a_result, _by_the_call, _by_a_steer],
                         ids=["first prompt", "tool result", "the asking call", "a steer at a tool result"])
def test_o5_a_stage_whose_session_read_its_word_and_named_no_next_one_is_started_by_nobody_again(tmp_path, reads):
    """O5: whatever text carried the word, the ledger refuses a fresh session of the spent stage and the resume of
    the session that ran it."""
    d = lab(tmp_path)

    def woken(call: dict) -> dict:
        reads(c, call)
        return NO_ROUTE
    script, calls = handler_script(NAMES, *([PARKS, NO_ROUTE] if reads is None else [woken]), CLEAN)
    c = coordinator(d, FakeRuntime(script), DELIV)
    assert run_coordinator(c) == "done"
    assert _ran(d)[-2:] == [(True, "handback", True), (False, "handback", False)]
    assert calls[1]["objective"] == NEXT and NEXT not in calls[-1]["objective"]
    [stage] = {e["authored"] for e in _log(d, "handler.spawn") if e.get("authored") is not None}
    by_hand = {"objective": NEXT, "worker_id": "worker:hand"}
    with EventStore(d) as store:
        for start in ({"authored": stage}, {"resume": True, "session_id": f"sess-{calls[1]['worker_id']}"}):
            with pytest.raises(Refused, match="no session starts"):
                spawn(store, SI, **by_hand, **start)


def _on_a_written_stage(tmp_path) -> Coordinator:
    """A coordinator whose row runs session `w1` of a stage a hand-back wrote."""
    c = coordinator(lab(tmp_path, mode="supervised"), idle_runtime(), DELIV)
    seed(c.store, SI)
    spawn(c.store, SI, NEXT, worker_id=W1, session_id="s1", authored=c.store.state["last_seq"])
    return c


def _spent(c: Coordinator) -> bool:
    """Whether the hand-back of the row's running session, which names no next stage, spends the stage."""
    ret(c.store, SI, ending="handback")
    return bool(c.store.log.events(0, ("handler.return",))[-1].get("spends"))


def _a_session_aside(c: Coordinator) -> None:
    ret(c.store, SI, ending="parked")
    spawn(c.store, SI, "record what you owe", worker_id="worker:w2", session_id="s2", stage="aside", producer="owed")
    steer(c.store, SI, SAID)
    assert SAID in (result_reads(c, SI)() or "")
    ret(c.store, SI, ending="handback")
    spawn(c.store, SI, NEXT, worker_id="worker:w3", session_id="s3")


def _a_scout(c: Coordinator) -> None:
    open_gate(c.store, SI, "scope", ASKED, actor=W1, host="10.10.14.31")
    decided(c.store, SI, "approved", ASKED)
    c.inbox.brief_sent(SI, "scout-1", True, c.inbox.scout(SI))
    assert open_gates(c.store, "scope") == []


def _the_planner(c: Coordinator) -> None:
    c.store.apply({"kind": "setting.set", "key": PLANNER_SESSION, "value": DIRECT, "origin": "harness"})
    steer(c.store, SI, SAID, actor="planner")
    assert SAID in (result_reads(c, SI)() or "")


def _a_text_that_reached_nobody(c: Coordinator) -> None:
    steer(c.store, SI, SAID)
    claimed = c.inbox.poll(SI)()
    assert claimed is not None and SAID in claimed[0]
    claimed[1](False)


def _an_answer_that_reached_nobody(c: Coordinator) -> None:
    _answered(c, "w1", sent=False)
    assert len(open_gates(c.store, "state-change")) == 1


def _the_operator(c: Coordinator) -> None:
    steer(c.store, "*", SAID)
    assert SAID in (result_reads(c, SI)() or "")


@pytest.mark.parametrize(("reads", "spent"), [
    (_the_operator, True), (_a_session_aside, False), (_a_scout, False), (_the_planner, False),
    (_a_text_that_reached_nobody, False), (_an_answer_that_reached_nobody, False)])
def test_only_a_word_the_stages_own_session_read_wakes_it(tmp_path, reads, spent):
    """An operator steer to every row counts. An aside session, a scout, the planner's steer and an undelivered
    text or answer wake nothing."""
    c = _on_a_written_stage(tmp_path)
    try:
        reads(c)
        assert _spent(c) is spent
    finally:
        c.close()


def test_a_steer_older_than_the_stage_is_what_the_stage_began_with_and_wakes_nothing(tmp_path):
    """A resumed session's first prompt tells the steer given to the stage before; it must not spend the new one."""
    d = lab(tmp_path)

    def steered(call: dict) -> dict:
        steer(d, SI, SAID)
        return {**NAMES, "usage": ROOM}
    script, calls = handler_script(steered, {**NO_ROUTE, "usage": ROOM}, CLEAN)
    assert run_to_end(d, FakeRuntime(script)) == "done"
    assert calls[1]["resume"] and [x["extra"].count(SAID) for x in calls] == [0, 1, 0]
    assert _ran(d) == [(False, "handback", False), (True, "handback", False), (True, "handback", False)]


# ---------------------------------------------------------------- a kill anywhere between a word and the stage's end


def _script(d, shown: list[str], *answers: Any) -> Callable[[str, dict], dict]:
    """Handlers answered by the endings the ledger of `d` holds, so a cut session answers again as it did;
    `shown` gathers what each was told."""
    def script(role: str, call: dict) -> dict:
        if role != "handler":
            return _closing(role, call)
        shown.append(call["objective"] + call["extra"])
        return _answer_of(answers[min(len(_ran(d)), len(answers) - 1)], call)
    return script


def _steered(d, shown: list[str]) -> Callable[[dict], dict]:
    """A session the operator steers once in the run, that reads the steer at a tool result and ends on an error."""
    def step(call: dict) -> dict:
        if not _log(d, "steer"):
            steer(d, SI, SAID)
        shown.append(result_read(call["steer_claim"]) or "")
        return BROKE
    return step


@pytest.mark.parametrize("word", ["decision", "steer"])
def test_a_run_cut_after_any_write_tells_the_word_once_and_spends_its_stage_as_the_live_one(tmp_path, word):
    """Cuts run from the stage's start to its end. A session killed as it asked asks again, and is decided again."""
    def run(at, built: Callable[[FakeRuntime], Coordinator]) -> list[str]:
        shown: list[str] = []
        said = PARKS if word == "decision" else _steered(at, shown)
        assert run_coordinator(built(FakeRuntime(_script(at, shown, NAMES, said, NO_ROUTE, CLEAN)))) == "done"
        return shown
    marks, kind = ("APPROVED", "gate.decide") if word == "decision" else (SAID, "steer")
    d = lab(tmp_path / "live")
    with _writes() as heads:
        live = run(d, lambda rt: coordinator(d, rt, DELIV))
    assert sum(text.count(marks) for text in live) == 1
    ran = [(False, "handback", False), (True, "parked" if word == "decision" else "error", False),
           (True, "handback", True), (False, "handback", False)]
    assert _ran(d) == ran

    log = _log(d, "handler.spawn", "session.read", "handler.return", kind)
    began = next(e["seq"] for e in log if e.get("authored") is not None)
    ended = next(e["seq"] for e in log if e.get("spends"))
    [given] = [e["seq"] for e in log if e["kind"] == kind]
    told = next(e["seq"] for e in log if e["kind"] == "session.read" and (e["told"] or e["upto"] >= given))
    cuts = sorted({h for h in heads if began <= h <= ended})
    assert began < given < told < ended and len(cuts) > 6
    for at in cuts:
        cut = tmp_path / f"cut{at}"
        shown = run(cut, lambda rt, at=at, cut=cut: cut_coordinator(d, cut, at, rt, files=DELIV))
        assert sum(text.count(marks) for text in shown) == len(_log(cut, kind)) - (at >= told), at
        assert _ran(cut) == ran, at
        assert open_gates(cut, None) == [], at
