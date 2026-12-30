"""A handler's hand-back blocked on an access to the target: what it asks in its own write, who decides it, and the
row that works on past it."""
from __future__ import annotations

import pytest
from fixtures.coordinator import (
    CLEAN,
    SI,
    FakeRuntime,
    cut_coordinator,
    decide,
    handback,
    handler_script,
    lab,
    open_gates,
    run_coordinator,
    run_to_end,
)
from fixtures.ledger_seed import attempt_event, rows_of

from magi.state import EventStore

LOGIN = "a login on the internal panel"
PUBLIC = {"next_objective": "Read the public pages.", "next_stop_condition": "mapped"}


def _blocked(**stage):
    return handback("the panel wants a login", blocked_on=LOGIN, **stage)


def _ledger(d, *kinds):
    return list(EventStore(d).log.events(kinds=kinds))


def _told(call) -> str:
    return call["objective"] + (call.get("extra") or "")


def test_a_blocked_hand_back_asks_in_its_write_and_a_lab_denies_it_and_the_row_works_on(tmp_path):
    """O1: the return and its `access` gate are one write; a lab's policy denies it, in ctf too, the stage the
    hand-back named runs, and a session of the row reads the refusal."""
    d = lab(tmp_path, mode="ctf")
    script, calls = handler_script(_blocked(**PUBLIC), CLEAN)
    assert run_to_end(d, FakeRuntime(script)) == "done"
    [ret] = [e for e in _ledger(d, "handler.return") if e.get("blocked_on")]
    [ask] = _ledger(d, "gate.open")
    assert (ask["gate_kind"], ask["seq"]) == ("access", ret["seq"] + 1)
    assert [e["status"] for e in _ledger(d, "gate.decide")] == ["denied"]
    assert len(calls) == 2 and calls[1]["objective"].startswith("Read the public pages.")
    assert "the target's to yield" in _told(calls[1])
    assert not [e for e in _ledger(d, "coverage.set") if e.get("held")]
    assert rows_of(d)[SI]["state"] == "covered"


@pytest.mark.parametrize("status", ["approved", "denied"])
def test_a_clients_access_ask_waits_for_the_operator_while_its_row_runs_the_stage_named(tmp_path, status):
    """O1, G2: on a client the ask is the operator's. The row runs the stage the hand-back named, then neither repeats
    its own nor closes, and the unattended run ends paused; decided either way, the row goes on and is told."""
    d = lab(tmp_path, mode="auto", type_="client")
    script, calls = handler_script(_blocked(**PUBLIC), handback("read them"), CLEAN)
    assert run_to_end(d, FakeRuntime(script)) == "paused"
    [g] = open_gates(d, "access")
    assert g["status"] == "pending" and len(calls) == 2
    assert calls[1]["objective"].startswith("Read the public pages.")
    assert rows_of(d)[SI]["state"] not in ("covered", "deferred")
    decide(d, SI, status, g["next_step"])
    assert run_to_end(d, FakeRuntime(script)) == "done"
    assert len(calls) == 3
    assert ("The access is there." if status == "approved" else "the target's to yield") in _told(calls[2])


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


def test_a_restart_after_any_write_past_a_blocked_hand_back_loses_and_repeats_nothing(tmp_path):
    d = lab(tmp_path, mode="ctf")
    script, _ = handler_script(_blocked(**PUBLIC), CLEAN)
    assert run_to_end(d, FakeRuntime(script)) == "done"
    [ask] = _ledger(d, "gate.open")
    [closed] = _ledger(d, "coverage.close")
    for seq in range(ask["seq"], closed["seq"]):
        again, _ = handler_script(CLEAN)
        c = cut_coordinator(d, tmp_path / f"cut{seq}", seq, FakeRuntime(again))
        assert run_coordinator(c) == "done", seq
        cut = c.eng_dir
        assert [len(_ledger(cut, k)) for k in ("gate.open", "gate.decide", "gate.close", "coverage.close")] == [
            1, 1, 1, 1], seq
        assert sum(bool(e.get("begins")) for e in _ledger(cut, "handler.spawn")) == sum(
            bool(e.get("begins")) for e in _ledger(d, "handler.spawn")), seq


@pytest.mark.parametrize("status", ["approved", "denied"])
def test_a_choice_sets_its_row_aside_only_by_the_option_that_says_so(tmp_path, status):
    """O1: a hand-back's choice is the operator's, on a lab too, and holds nothing; the option that goes on is told
    to the row's next session, the one that sets the row aside defers it and starts none."""
    d = lab(tmp_path, mode="ctf")
    asks = handback("two ways on", blocked_on="which way?", choices=[
        {"label": "work the console", "effect": "go on"}, {"label": "leave the host", "effect": "set aside"}])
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


def test_three_blocked_hand_backs_with_no_progress_are_a_stall(tmp_path):
    """A blocked hand-back counts as any other: a row that names stage after stage and gains nothing is asked
    about."""
    d = lab(tmp_path, mode="ctf")
    script, calls = handler_script(*[_blocked(next_objective=f"Try path {n}.", next_stop_condition="mapped")
                                     for n in range(6)])
    assert run_to_end(d, FakeRuntime(script), wait_for_operator=False) == "paused"
    assert [g["ask"] for g in open_gates(d)] == ["stall"] and len(calls) == 3
