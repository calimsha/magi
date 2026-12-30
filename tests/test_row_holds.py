"""A row's hold, the pending gate that holds it (`gates.holds`): what each reader answers of a held row, each way a row
comes to be held, and the operator's words on it (/hold, /cancel, /reopen, /defer, a steer)."""
from __future__ import annotations

import asyncio
from collections.abc import Callable
from types import SimpleNamespace
from typing import Any, NamedTuple, cast

import pytest
from fixtures.coordinator import (
    CLEAN,
    DELIV,
    NET,
    SI,
    FakeRuntime,
    add_finding,
    calls_of,
    code_audit,
    coordinator,
    cut_coordinator,
    decide,
    handback,
    handed_back,
    handler_script,
    hold_target,
    lab,
    on_row,
    open_gates,
    run_coordinator,
    run_to_end,
    run_until,
    scope_values,
    scout_answer,
    scout_script,
    steer,
)
from fixtures.ledger_seed import (
    REPO,
    attempt_event,
    audited,
    host_lead,
    lead_rows,
    mk,
    private,
    ret,
    rows_of,
    seed,
    spawn,
)
from fixtures.pod import FakePod
from fixtures.wait import eventually
from typer.testing import CliRunner

from magi.cli.main import app
from magi.commands import CommandError
from magi.coordinator import live_commands as LV
from magi.coordinator.commands import append_command
from magi.engagement import scope_order
from magi.engagement.models import Engagement
from magi.state import EventStore, Refused
from magi.state import gates as GT
from magi.state import invariants as INV
from magi.state import lifecycle as LC
from magi.state import store as S
from magi.state import tracks as TR
from magi.state.lines import LINES, lines_of

OTHER = "10.0.0.6"


# ---------------------------------------------------------------- what the readers answer

class Says(NamedTuple):
    held: bool
    takes_work: bool
    counts_closed: bool      # towards its host's rollup
    frees_order: bool        # the targets the scope order puts after it may start
    gives_up_work: bool      # its pod work and its listeners are ended
    hold: bool               # /hold applies
    reopen: bool             # /reopen applies
    defer: bool              # /defer applies


OPEN = Says(False, True, False, False, False, True, False, True)
CLOSED = Says(False, False, True, True, True, False, True, True)
ASIDE = CLOSED._replace(gives_up_work=False, defer=False)
HELD = Says(True, False, False, False, False, True, True, True)       # by a fault, which `/hold` takes the place of
FAULT = {"gate_kind": "operator", "ask": GT.FAULT, "next_step": "it cannot go on"}

TABLE: list[tuple[str, dict[str, Any], bool, Says]] = [
    ("untouched", {"state": "untouched"}, False, OPEN),
    ("in progress", {"state": "in_progress"}, False, OPEN),
    ("revisit", {"state": "revisit"}, False, OPEN),
    ("covered", {"state": "covered", "verdict": "clean"}, False, CLOSED),
    ("deferred with a verdict", {"state": "deferred", "verdict": "exhausted_budget"}, False, CLOSED),
    ("set aside by the operator", {"state": "deferred", "by_operator": True}, False, ASIDE),
    ("held, untouched", {"state": "untouched"}, True, HELD),
    ("held, in progress", {"state": "in_progress"}, True, HELD),
    ("a finished row its settling stage's fault holds", {"state": "covered", "verdict": "clean"}, True,
     CLOSED._replace(held=True)),
]


@pytest.mark.parametrize(("fields", "gate", "want"), [t[1:] for t in TABLE], ids=[t[0] for t in TABLE])
def test_every_reader_of_a_rows_hold_answers_by_its_gate_and_its_state(fields, gate, want):
    row = {"scope_item": SI, "verdict": "not_reached"} | fields
    held = [{"handler": SI, "kind": "operator", "status": "pending", "ask": GT.FAULT, "next_step": "x"}] if gate else []
    st = {"coverage": [row], "findings": [], "gates": {"open": held}}
    order = cast(Engagement, SimpleNamespace(scope=SimpleNamespace(in_=[SimpleNamespace(value="next", after=[SI])])))
    assert Says(
        held=LC.row_held(st, row) is not None,
        takes_work=LC.takes_work(st, row),
        counts_closed=TR.rollup(st, [row])["closed"] == 1,
        frees_order=not scope_order.open_predecessors(order, st),
        gives_up_work=LC.ended(row),
        hold=not LV.HOLD.refusal(st, row),
        reopen=not LV.REOPEN.refusal(st, row),
        defer=not LV.DEFER.refusal(st, row),
    ) == want


# ---------------------------------------------------------------- each way a row is held

def _ledger(d, *kinds: str) -> list[dict]:
    with private(d) as s:
        return list(s.log.events(kinds=kinds))


def _holds(d) -> list[dict]:
    return [e for e in _ledger(d, "gate.open") if GT.holds(e)]


def _run(d, rt, **kw) -> str:
    return run_to_end(d, rt, wait_for_operator=False, **kw)


REFUSED = {"status": "refusal", "error": "safeguards flagged this message"}
BROKEN = {"status": "error", "error": "the backend broke"}
BLOCKED = handback("the target blocks the sweep", blocked_on="a WAF block page")
IDLE = [handback("nothing yet", next_objective=f"Try path {n}.", next_stop_condition="mapped") for n in range(3)]
NEXT = {"next_objective": "Try the web login.", "next_stop_condition": "a session"}


def _handlers(*answers: Any) -> Callable[[], FakeRuntime]:
    return lambda: FakeRuntime(handler_script(*answers)[0])


def _untried(call: dict) -> dict:
    return CLEAN if "vouched" in call["objective"] + (call.get("extra") or "") else REFUSED


class Way(NamedTuple):
    ask: str
    rt: Callable[[], FakeRuntime]
    limits: dict[str, Any] | None = None
    si: str = SI
    budgets: dict[str, Any] | None = None


WAYS = [
    Way(GT.HOLD, _handlers(CLEAN)),
    Way(GT.FAULT, _handlers(*[BROKEN] * 4, CLEAN)),
    Way(GT.BLOCKED, _handlers(_untried)),
    Way(GT.SPAWN_BUDGET, _handlers(IDLE[0], CLEAN), {"SPAWN_CAP": 1}),
    Way(GT.ATTEMPT_CEILING, _handlers(handback("refused", emit=[attempt_event(SI, "ssh")], **NEXT), CLEAN),
        {"per_target_attempt_cap": 1}),
    Way(GT.STALL, _handlers(*IDLE, CLEAN)),
    Way(GT.TARGET_BLOCK, lambda: FakeRuntime(scout_script(BLOCKED, scout_answer())[0]), si=NET),
]
ways = pytest.mark.parametrize("way", WAYS, ids=[w.ask for w in WAYS])


def _held_by(tmp_path, way: Way, *beside: str) -> tuple[Any, FakeRuntime]:
    """An engagement whose run ended paused with its row held as `way` holds it."""
    d = lab(tmp_path, hosts=(way.si, *beside), mode="supervised", budgets=way.budgets, limits=way.limits)
    rt = way.rt()
    if way.ask == GT.HOLD:
        seed(d, way.si, *beside).close()
        on_row(d, "hold")
    assert _run(d, rt) == "paused"
    return d, rt


@ways
def test_each_way_a_row_is_held_is_one_gate_and_one_release(tmp_path, way):
    """G2, O1, O3: the hold is one pending gate, its row stays open and the next run starts nothing on it;
    `/reopen` decides that gate alone and the row is worked to its close."""
    d, rt = _held_by(tmp_path, way)
    for _ in range(2):
        [g] = open_gates(d, None)
        assert (g["ask"], g["status"], g["handler"]) == (way.ask, "pending", way.si)
        assert [o["id"] for o in g["options"]] == [GT.GO_ON, GT.SET_ASIDE]
        assert rows_of(d)[way.si]["state"] in ("untouched", "in_progress") and len(_holds(d)) == 1
        ran = len(rt.calls)
        assert _run(d, rt) == "paused" and len(rt.calls) == ran
    on_row(d, "reopen", way.si)
    assert _run(d, rt) == "done"
    [dec] = [e for e in _ledger(d, "gate.decide") if e["scope_item"] == way.si]
    assert (dec["choice"], dec["status"], dec["actor"]) == (GT.GO_ON, "approved", "operator")
    assert len(_holds(d)) == 1 and not open_gates(d, None) and rows_of(d)[way.si]["state"] == "covered"
    s = EventStore(d)
    [read] = [r for r in INV.read(INV.recorded(s)) if r.invariant.id == "one-hold-a-row"]
    assert s.verify() and not read.breaches and read.figures == {"holds": 1, "held_at_end": []}


@ways
def test_set_aside_is_the_operators_word_on_each_hold(tmp_path, way):
    """`/defer` on a held row picks its ask's `set aside`: the row is deferred as the operator's and nothing starts."""
    d, rt = _held_by(tmp_path, way)
    ran = len(calls_of(rt, "handler"))
    on_row(d, "defer", way.si)
    _run(d, rt)
    row = rows_of(d)[way.si]
    assert (row["state"], row["by_operator"], row["verdict"]) == ("deferred", True, "not_reached")
    assert len(calls_of(rt, "handler")) == ran and not open_gates(d, None) and len(_holds(d)) == 1


@ways
def test_a_restart_after_any_write_of_a_hold_and_of_its_release_loses_and_repeats_nothing(tmp_path, monkeypatch, way):
    """The run cut after each write from the hold's opening to the row's close, and started again with the operator's
    `/reopen` where the cut lost it: one hold, one release, one close."""
    heads, write = set[int](), S.EventStore._write

    def watched(store, *args, **kw):
        out = write(store, *args, **kw)
        heads.add(store.state["last_seq"])
        return out
    monkeypatch.setattr(S.EventStore, "_write", watched)
    d, rt = _held_by(tmp_path / "live", way)
    on_row(d, "reopen", way.si)
    assert _run(d, rt) == "done"
    monkeypatch.setattr(S.EventStore, "_write", write)
    [hold] = _holds(d)
    [closed] = _ledger(d, "coverage.close")
    for seq in sorted(x for x in heads if hold["seq"] <= x < closed["seq"]):
        clean = scout_script()[0] if way.si == NET else handler_script(CLEAN)[0]
        c = cut_coordinator(d, tmp_path / f"cut{seq}", seq, FakeRuntime(clean), wait_for_operator=False)
        cut = c.eng_dir
        if (said := run_coordinator(c)) == "paused":
            on_row(cut, "reopen", way.si)
            said = run_to_end(cut, FakeRuntime(clean), wait_for_operator=False)
        assert said == "done", seq
        assert len(_holds(cut)) == 1, seq
        assert len([e for e in _ledger(cut, "gate.decide") if e["scope_item"] == way.si]) == 1, seq
        assert len(_ledger(cut, "coverage.close")) == 1, seq


@ways
def test_an_unattended_run_works_the_other_row_past_a_held_one_and_ends_paused(tmp_path, way):
    """G2: under each kind of hold the run works the other row to its close
    and ends paused once nothing else can run."""
    def script(role: str, call: dict) -> dict:
        return (one if call.get("scope_item") == way.si else other)(role, call)
    one = way.rt().script
    other = handler_script(CLEAN)[0]
    d, _ = _held_by(tmp_path, way._replace(rt=lambda: FakeRuntime(script)), OTHER)
    rows = rows_of(d)
    assert rows[OTHER]["state"] == "covered" and rows[way.si]["state"] in ("untouched", "in_progress")
    assert [g["ask"] for g in open_gates(d, None)] == [way.ask]


@ways
def test_the_leads_of_a_host_are_worked_past_a_hold_of_its_rows_stage_and_wait_under_a_hold_of_the_host(tmp_path, way):
    """Under a stall, fault or refusal hold of the host row's stage its lead is worked, and the lead's first session,
    which gains nothing, counts towards no hold; under any other hold no lead row opens."""
    def script(role: str, call: dict) -> dict:
        si = call.get("scope_item") or ""
        if TR.SEP not in si:
            return host(role, call)
        worked.append(si)
        return IDLE[0] if len(worked) == 1 else handback("looked", coverage_verdict="clean", emit=[
            attempt_event(si, TR.lead_id(TR.split(si)[1] or ""), "achieved", not_a_finding="the form is static")])
    worked: list[str] = []
    host = way.rt().script
    d, rt = _held_by(tmp_path, way._replace(rt=lambda: FakeRuntime(script), budgets={"max_concurrent_handlers": 1},
                                          limits={**(way.limits or {}), "SPAWN_CAP": (way.limits or {}).get("SPAWN_CAP", 9)}))
    with private(d) as s:
        host_lead(s, way.si, "/login")
    ran = len(rt.calls)
    assert _run(d, rt) == "paused"
    lead = f"{way.si}#f-001"
    assert [c["scope_item"] for c in rt.calls[ran:]] == worked
    if way.ask in (GT.STALL, GT.FAULT, GT.BLOCKED):
        assert worked == [lead, lead] and rows_of(d)[lead]["state"] == "covered"
    else:
        assert not worked and lead not in rows_of(d)
    assert [g["ask"] for g in open_gates(d, None)] == [way.ask] and len(_holds(d)) == 1


def test_a_repository_held_for_a_stage_of_its_own_takes_no_surface_of_the_coordinators(tmp_path):
    with mk(tmp_path) as s:
        audited(s)
        s.apply({"kind": "gate.open", "scope_item": REPO, **FAULT})
        with pytest.raises(Refused, match="is held"):
            s.apply({"kind": "coverage.tracks", "scope_item": REPO, "tracks": ["crypto"], "added": {"crypto": "counted"}},
                    actor="coordinator")


def test_a_leads_row_opened_beside_a_finished_host_row_leaves_the_question_of_its_settling_stage_open(tmp_path):
    with mk(tmp_path) as s:
        seed(s, SI)
        s.apply({"kind": "coverage.close", "scope_item": SI, "verdict": "clean"})
        s.apply({"kind": "gate.open", "scope_item": SI, **FAULT})
        lead_rows(s, SI, host_lead(s, SI, "/login"))
        assert (GT.hold_of(s.state, SI) or {}).get("ask") == GT.FAULT


def test_at_most_one_gate_holds_a_row_and_none_a_row_set_aside(tmp_path):
    """A second hold is refused whoever asks for it, `/hold` with a sentence; a row set aside takes none, and one set
    aside while held gives up its hold in that write."""
    d = lab(tmp_path, hosts=(SI, OTHER))
    seed(d, SI, OTHER).close()
    on_row(d, "hold")
    with pytest.raises(CommandError, match="on hold already"):
        on_row(d, "hold")
    with private(d) as s:
        for actor, ev in (("coordinator", FAULT), ("operator", GT.hold_gate(SI))):
            with pytest.raises(Refused, match="held already"):
                s.apply({"kind": "gate.open", "scope_item": SI, **ev}, actor=actor)
        s.apply(LC.defer_event(SI, "aside"), actor="operator")
        assert LC.row_held(s.state, s.state["coverage"][0]) is None and not s.state["gates"]["open"]
        with pytest.raises(Refused, match="nothing to hold"):
            s.apply(GT.hold_gate(SI), actor="operator")
    with pytest.raises(CommandError, match="set aside"):
        on_row(d, "hold")


def test_the_invariant_locates_a_second_hold_and_a_start_on_a_held_row():
    """RP-36, on records no store admits: each breach by the hold's opening and the record beside it."""
    hold, spawned = {"scope_item": SI, **FAULT, "kind": "gate.open"}, {"kind": "handler.spawn", "scope_item": SI}
    ended = {"kind": "gate.decide", "scope_item": SI, "next_step": FAULT["next_step"], "status": "approved"}
    events = [hold, {**hold, "next_step": "again"}, spawned, {**ended, "next_step": "again"}, ended, spawned]
    run = cast(INV.Run, SimpleNamespace(events=[{**e, "seq": n} for n, e in enumerate(events, 1)]))
    breaches, figures = INV._one_hold_a_row(run)
    assert [(b.what, b.at) for b in breaches] == [("a second hold", (1, 2)), ("a session started on a held row", (1, 3))]
    assert figures == {"holds": 2, "held_at_end": []}


def test_no_session_starts_on_a_held_row_whoever_records_the_spawn(tmp_path):
    d = lab(tmp_path)
    seed(d, SI).close()
    on_row(d, "hold")
    with private(d) as s, pytest.raises(Refused, match="is held"):
        spawn(s, SI)


# ---------------------------------------------------------------- the operator's words

def test_a_steer_releases_no_hold_and_its_row_reads_it_once_released(tmp_path):
    """O5: the reply names the hold and the word that ends it; the row waits, and its next session is told the
    steer."""
    d = lab(tmp_path)
    seed(d, SI).close()
    on_row(d, "hold")
    said = on_row(d, "steer", text="start with the web login")
    assert "is held" in said and f"/reopen {SI}" in said
    script, calls = handler_script(CLEAN)
    rt = FakeRuntime(script)
    assert _run(d, rt) == "paused" and not calls
    on_row(d, "reopen")
    assert _run(d, rt) == "done"
    assert "start with the web login" in calls[0]["objective"] + (calls[0].get("extra") or "")


def test_a_reopen_lapses_when_another_decision_of_the_hold_came_first(tmp_path):
    """O3: `/reopen` is bound to the opening it was given on: a decision recorded before it stands."""
    d = lab(tmp_path)
    seed(d, SI).close()
    on_row(d, "hold")
    on_row(d, "defer")
    on_row(d, "reopen")
    _run(d, FakeRuntime(handler_script(CLEAN)[0]))
    [dec] = _ledger(d, "gate.decide")
    assert dec["choice"] == GT.SET_ASIDE and rows_of(d)[SI]["state"] == "deferred"
    assert [e["reason"] for e in _ledger(d, "receipt") if e.get("outcome") == "lapsed"] == ["superseded"]


def test_a_word_answered_recorded_says_what_it_came_to_in_magi_status_and_the_lines_of_the_journal(tmp_path):
    """With no run live, `/reopen` and `/defer` of one hold are both recorded. The next run applies the first and lapses
    the second, and `magi status` and the journal's lines say so with the reason."""
    d = lab(tmp_path)
    seed(d, SI).close()
    on_row(d, "hold")
    said = [on_row(d, w) for w in ("reopen", "defer")]
    assert all("recorded" in s for s in said)
    took, late = (s.split("#")[1].split()[0] for s in said)
    assert _run(d, FakeRuntime(handler_script(CLEAN)[0])) == "done"
    shown = CliRunner().invoke(app, ["status", "-d", str(d)])
    assert shown.exit_code == 0, shown.output
    why = "the record it answered was superseded"
    assert f"REQUEST #{took} /reopen {SI} · applied" in shown.output
    assert f"REQUEST #{late} /defer {SI} · lapsed: {why}" in shown.output
    with EventStore(d, readonly=True) as s:
        told = [x["text"] for x in lines_of(s.log.recorded_at(s.projected(LINES).window(50)), s.state)]
    assert f"Request #{took} applied" in told and f"Request #{late} lapsed: {why}" in told


@pytest.mark.parametrize(("word", "ends"), [("hold", False), ("cancel", True), ("defer", False)])
def test_a_word_on_a_running_row_ends_its_session_and_the_cancel_alone_its_pod_work(tmp_path, word, ends):
    """The session is cut and none follows; `/cancel` ends the row's shells and jobs too, `/hold` and `/defer` keep
    them. A release goes on with the stage in course."""
    d = lab(tmp_path, mode="supervised")
    rt = FakeRuntime(handler_script(CLEAN)[0])
    hold_target(rt, SI)
    c = coordinator(d, rt, pod=(pod := FakePod()), wait_for_operator=False)

    async def go() -> str:
        run = await run_until(c, lambda: calls_of(rt, "handler") or SI in c.running and rt.calls)
        pod.work[rt.calls[0]["worker_id"]] = ["session revshell"]
        on_row(d, word)
        return await run
    said = asyncio.run(go())
    assert bool(pod.work) is not ends
    assert said == ("done" if word == "defer" else "paused")
    assert len(_ledger(d, "handler.spawn")) == 1
    if word != "defer":
        rt.block.clear()
        on_row(d, "reopen")
        assert _run(d, rt) == "done"
        assert [bool(e.get("begins")) for e in _ledger(d, "handler.spawn")].count(True) <= 1


def test_a_cancel_takes_a_held_row_whose_pod_work_runs_on(tmp_path):
    """`/cancel` of a held row replaces its hold by one that ends its pod work, one gate at every head.
    A row on which no handler session ran has nothing to end and is refused."""
    d = lab(tmp_path, hosts=(SI, OTHER))
    with private(d) as s:
        seed(s, SI, OTHER)
        spawn(s, SI, worker_id="worker:w1")
        ret(s, SI, status="idle", summary="mapped", ending="handback")
    with pytest.raises(CommandError, match="nothing to end"):
        on_row(d, "cancel", OTHER)
    on_row(d, "hold")
    on_row(d, "cancel")
    with private(d) as s:
        [g] = s.state["gates"]["open"]
        assert g["ask"] == GT.HOLD and GT.ends_work(s.state, SI)
    with pytest.raises(CommandError, match="no target is open"):
        on_row(d, "cancel")


@pytest.mark.parametrize("how", ["hold", "defer", "close"])
def test_only_a_close_with_a_verdict_ends_a_rows_listener_and_pod_work(tmp_path, how):
    """I4: a row held or set aside keeps its listener and what its sessions left in the pod, in the run and
    over the next run's start; a close with a verdict ends both."""
    d = lab(tmp_path, hosts=(SI, OTHER), mode="supervised")
    script, _ = handler_script(handback("a shell is up", next_objective="use it", next_stop_condition="user flag"))
    c = coordinator(d, FakeRuntime(script), pod=FakePod(), max_spawns=1, wait_for_operator=False)
    c.store.apply({"kind": "coverage.set", "scope_item": OTHER, "state": "deferred"}, actor="operator")
    run_coordinator(c)
    with private(d) as s:
        s.apply({"kind": "listener.alloc", "port": 4444, "handler": SI, "purpose": "shell"})
        if how == "close":
            s.apply({"kind": "coverage.close", "scope_item": SI, "state": "deferred", "verdict": "exhausted_budget",
                     "by_operator": True}, actor="coordinator")
    if how != "close":
        on_row(d, how)
    _run(d, FakeRuntime(handler_script(CLEAN)[0]), max_spawns=0)
    with private(d) as s:
        assert bool(s.state.get("listeners")) is (how != "close")


@pytest.mark.parametrize("word", ["reopen", "defer"])
@pytest.mark.parametrize(("broken", "ask"), [
    (BROKEN, GT.FAULT), ({"status": "error", "error": "turn timeout"}, GT.FAULT),
    ({"status": "refusal", "error": "safeguards flagged this message"}, GT.BLOCKED)], ids=["provider", "work", "refused"])
def test_a_finished_rows_failing_revise_stage_is_held_and_the_run_closes_out_past_it(tmp_path, word, broken, ask):
    """The sessions fail past their retries, or every binding refuses: one gate, no further start and the run ends.
    `/reopen` starts the stage again; `/defer` leaves it unstarted and still owed."""
    d = lab(tmp_path)
    store = handed_back(d)
    add_finding(store, verdict="revise")
    store.apply({"kind": "coverage.close", "scope_item": SI, "state": "covered", "verdict": "clean"},
                actor="coordinator")
    store.close()
    rt = FakeRuntime(handler_script(*[broken] * 9, CLEAN)[0])
    assert _run(d, rt) == "done"
    assert len(calls_of(rt, "handler")) < 9
    [g] = _holds(d)
    assert g["ask"] == ask and rows_of(d)[SI]["state"] == "covered"
    on_row(d, word)
    again = FakeRuntime(handler_script(CLEAN)[0])
    assert _run(d, again) == "done"
    assert bool(calls_of(again, "handler")) is (word == "reopen")


@pytest.mark.parametrize("kind", ["revise", "consolidation"])
def test_a_finished_rows_settling_session_the_operator_cancelled_is_not_started_again_until_he_reopens_it(tmp_path, kind):
    """O3: after `/cancel` of the session that settles a finished row, the run closes out with the stage still owed
    and no later run starts it until `/reopen`."""
    d = lab(tmp_path) if kind == "revise" else code_audit(tmp_path)
    [si] = scope_values(d)
    store = handed_back(d, si, drafts=0) if kind == "consolidation" else handed_back(d)
    if kind == "revise":
        add_finding(store, verdict="revise")
    for name in ("one", "two") if kind == "consolidation" else ():
        draft = f"findings/{name}.md"
        store.apply({"kind": "finding.add", "title": name, "severity": "low", "draft": draft, "artifact": draft,
                     "scope_item": si, "root_cause": name})
        store.apply({"kind": "finding.review", "id": store.state["findings"][-1]["id"], "verdict": "accept"})
    store.apply({"kind": "coverage.close", "scope_item": si, "state": "covered", "verdict": "clean"},
                actor="coordinator")
    store.close()
    rt = FakeRuntime(handler_script(CLEAN)[0])
    held = hold_target(rt, si)

    async def go() -> str:
        run = await run_until(coordinator(d, rt, dict(DELIV), wait_for_operator=False), lambda: calls_of(rt, "handler"))
        append_command(d, {"cmd": "cancel", "target": f"handler:{si}"})
        await eventually(lambda: rt.cuts)
        held.set()
        return await asyncio.wait_for(run, 20)
    assert asyncio.run(go()) == "done"
    assert [c["set_aside"] for c in calls_of(rt, "handler")] == [kind] and rows_of(d)[si]["state"] == "covered"
    again = FakeRuntime(handler_script(CLEAN)[0])
    assert _run(d, again) == "done" and not calls_of(again, "handler")
    on_row(d, "reopen", si)
    _run(d, again)
    assert calls_of(again, "handler")


def test_a_row_reopened_after_its_close_is_worked_again_with_its_counts_anew(tmp_path):
    """`/reopen` of a closed row: its own stage starts again, though its verdict was carried and its work done, and what
    stopped it before counts no more."""
    d = lab(tmp_path)
    script, calls = handler_script(CLEAN)
    rt = FakeRuntime(script)
    assert _run(d, rt) == "done" and len(calls) == 1
    with private(d) as s:
        s.apply({"kind": "target.memory", "scope_item": SI, "errors": 2, "fresh_no_progress": 9, "stall_stages": 9})
    on_row(d, "reopen")
    with private(d) as s:
        assert not any(m.get("fresh_no_progress") for m in s.state.get("target_memory") or ())
    assert _run(d, rt) == "done" and len(calls) == 2
    assert rows_of(d)[SI]["state"] == "covered" and not open_gates(d, None)


def test_a_stage_and_a_steer_of_the_planners_on_a_held_row_are_recorded_and_release_nothing(tmp_path):
    """O4: both wait for the operator's release."""
    d = lab(tmp_path)
    with private(d) as s:
        seed(s, SI)
        spawn(s, SI, worker_id="worker:w1")
        s.apply({"kind": "facet.open", "scope_item": SI, "declared": "lab-methodology/login", "subject": {"per": "row"},
                 "closes": {"fact": "login", "shape": "text"}, "title": "the login", "phase": "recon",
                 "do": "try the login", "skill": "lab-methodology", "digest": "a" * 8})
        ret(s, SI, status="idle", summary="mapped", ending="handback")
    on_row(d, "hold")
    with private(d) as s:
        s.apply({"kind": "coverage.stage", "scope_item": SI, "how": "replace", "objective": "try the login",
                 "stop_condition": "a session", "facets": ["FT-1"]}, actor="planner")
    steer(d, SI, "the login takes no lockout", actor="planner")
    [g] = open_gates(d)
    assert g["ask"] == GT.HOLD and g["status"] == "pending"


def test_a_hold_decided_with_a_note_tells_the_rows_next_session(tmp_path):
    way = next(w for w in WAYS if w.ask == GT.STALL)
    d, rt = _held_by(tmp_path, way)
    [g] = open_gates(d)
    decide(d, SI, "approved", g["next_step"], note="work the mail server instead")
    assert _run(d, rt) == "done"
    last = calls_of(rt, "handler")[-1]
    assert "work the mail server instead" in last["objective"] + (last.get("extra") or "")
