"""What stops a work: the table of `reconcile.cuts` over the ledger and the clock, and the cancel of each work it
names, beside a live run."""
from __future__ import annotations

import asyncio
from collections.abc import Callable
from pathlib import Path
from typing import Any, cast

import pytest
from fixtures.coordinator import (
    CLEAN,
    DELIV,
    NET,
    SI,
    FakeRuntime,
    calls_of,
    code_audit,
    coordinator,
    handed_back,
    handler_script,
    hold_role,
    hold_target,
    lab,
    on_row,
    run_to_end,
    run_until,
    scope_values,
)
from fixtures.kill import kills
from fixtures.ledger_seed import mk, seed, spawn, stamp_of, surfaces
from fixtures.pod import FakePod
from fixtures.tuned import tuned
from fixtures.wait import eventually

from magi.commands import CommandError
from magi.coordinator import helpers as H
from magi.coordinator import reconcile as R
from magi.coordinator import seeding as SD
from magi.coordinator import stages as ST
from magi.coordinator.closeout import End
from magi.coordinator.commands import append_command
from magi.engagement.layout import coordinator_status
from magi.runtime.ending import Limiter
from magi.state import EventStore
from magi.state import gates as GT
from magi.state import helpers as HS

OTHER = "10.0.0.6"
BOOKING = {"kind": "helper.spawn", "role": "scout", "scope_item": SI, "asked": {"task": "sweep the web"}}


def _log(d: Path, *kinds: str) -> list[dict]:
    with EventStore(d) as s:
        return list(s.log.events(kinds=kinds or None))


def _run_beside(d: Path, rt: FakeRuntime, body: Callable[..., Any], role: str = "handler", **kw: Any) -> str:
    """`body(c)` awaited beside a live run once a session of `role` opened; returns the run's end."""
    async def go() -> str:
        c = coordinator(d, rt, DELIV, **kw)
        run = await run_until(c, lambda: calls_of(rt, role))
        await body(c)
        return await asyncio.wait_for(run, 20)
    return asyncio.run(go())


# ---------------------------------------------------------------- the table

def _table(tmp_path: Path) -> tuple[EventStore, dict[str, R.Work]]:
    """A ledger of two rows with a session on the first, and one work of each kind begun at its head."""
    s = mk(tmp_path)
    seed(s, SI, OTHER)
    spawn(s, SI, worker_id="worker:w1")
    keys = (f"handler:{SI}", f"{SI}|scout-1", f"scout:{OTHER}", f"review:{SI}", f"reviewer:{SI}", "reporter:report.md",
            "pipeline:j1", "planner")
    return s, {k: R.Work(k, cast(Any, None), at=s.state["last_seq"]) for k in keys}


def _cut(s: EventStore, works: dict[str, R.Work], *, grace: float = 60, drain: R.Drain | None = None) -> dict[str, tuple]:
    return {k: (cut.limiter, cut.cause) for k, cut in R.cuts(s, works, None, grace, drain).items()}


OPERATOR, DRAINED = (Limiter.OPERATOR, "operator"), (Limiter.DRAIN, "harness")
ROW = {f"handler:{SI}", f"{SI}|scout-1"}


@pytest.mark.parametrize(("events", "cut"), [
    ([{"kind": "run.stop"}], None),
    ([{"kind": "run.stop", "now": True}], "all"),
    ([{"kind": "run.stop"}, {"kind": "run.stop", "now": True}], "all"),
    ([GT.hold_gate(SI)], ROW),
    ([GT.hold_gate(OTHER)], {f"scout:{OTHER}"}),
    ([{"kind": "coverage.set", "scope_item": SI, "state": "deferred"}], ROW),
    ([{"kind": "handler.end", "scope_item": SI, "how": "cancel", "reason": "cancelled"}], ROW),
    ([{"kind": "handler.end", "worker": f"reviewer:{SI}", "how": "cancel", "reason": "cancelled"}], {f"reviewer:{SI}"}),
    ([{"kind": "handler.end", "scope_item": SI, "how": "retire", "reason": "enough of it"}], None)],
    ids=["stop", "stop now", "stop, then now", "hold", "hold of a scouted row", "defer", "cancel a session",
         "cancel a worker", "retire"])
def test_the_operators_word_stops_what_it_names_and_only_what_ran_when_it_came(tmp_path, events, cut):
    s, works = _table(tmp_path)
    for e in events:
        s.apply(e, actor="operator")
    named = set(works) if cut == "all" else cut or set()
    assert _cut(s, works) == dict.fromkeys(named, OPERATOR)
    for w in works.values():
        w.at = s.state["last_seq"]
    assert _cut(s, works) == {}


def test_a_row_the_coordinator_sets_aside_keeps_its_session_and_a_released_one_is_not_cut(tmp_path):
    s, works = _table(tmp_path)
    s.apply({"kind": "coverage.set", "scope_item": SI, "state": "deferred", "note": "its work is done"})
    assert _cut(s, works) == {}
    s.apply(gate := GT.hold_gate(OTHER), actor="operator")
    s.apply({"kind": "gate.decide", "scope_item": OTHER, "next_step": gate["next_step"], "status": "approved",
             "choice": GT.GO_ON}, actor="operator")
    assert _cut(s, works) == {}


def test_a_drain_cuts_what_it_waits_for_past_its_time_the_rest_once_nothing_is_left_and_nothing_of_close_out(tmp_path):
    """The planner's turn answering the operator survives a `finish`."""
    s, works = _table(tmp_path)
    pause = End("paused", "ask")
    assert _cut(s, works, drain=R.Drain(pause, float("inf"))) == {}
    assert _cut(s, works, drain=R.Drain(pause, 0)) == dict.fromkeys(works, DRAINED)
    left = {k: w for k, w in works.items() if not k.startswith(("handler:", "scout:", "review:"))}
    assert _cut(s, left, drain=R.Drain(pause, float("inf"))) == dict.fromkeys(left, DRAINED)
    assert _cut(s, works, drain=R.Drain(pause, 0, closing=True)) == {}
    s.apply({"kind": "finish"}, actor="operator")
    assert _cut(s, works, grace=60) == {}
    assert _cut(s, works, grace=0) == dict.fromkeys(set(works) - {"planner"}, (Limiter.DRAIN, "operator"))
    done = End("done", "finish", closes=True)
    assert _cut(s, works, grace=0, drain=R.Drain(done, 0, closing=True)) == {}
    s.apply({"kind": "finish.withdraw", "reason": "one more target to test"}, actor="operator")
    assert _cut(s, works, grace=0, drain=R.Drain(done, 0)) == {}


# ---------------------------------------------------------------- beside a live run

def _row(d: Path) -> dict[str, Any]:
    """SI's row in the ledger: its holds, handler state and endings, spawns and working sessions."""
    with EventStore(d) as s:
        assert s.verify()
        st = s.state
        [h] = [h for h in st["handlers"] if h["scope_item"] == SI]
        ends = [e["ending"] for e in s.log.events(kinds=("handler.return",)) if e["scope_item"] == SI]
        return {"holds": [(g["ask"], GT.ends_work(st, SI)) for g in st["gates"]["open"] if g["handler"] == SI],
                "state": next(r["state"] for r in st["coverage"] if r["scope_item"] == SI), "status": h["status"],
                "ends": ends, "spawns": len(list(s.log.events(kinds=("handler.spawn",)))),
                "working": [w["worker_id"] for w in s.runs.sessions() if w["status"] == "working"]}


@pytest.mark.parametrize("word", ["hold", "cancel", "defer"])
def test_a_word_on_a_running_row_killed_after_any_write_ends_in_the_same_ledger(tmp_path, word):
    """O3: the word is recorded before the cut, so a run killed at any write leaves the next one the same row: its
    session returned once, none started under the hold."""
    d = lab(tmp_path)

    def live() -> None:
        rt = FakeRuntime(handler_script(CLEAN)[0])
        hold_target(rt, SI)

        async def body(c) -> None:
            on_row(d, word)
        _run_beside(d, rt, body, wait_for_operator=False)
    after = kills(d, tmp_path / "kills", live)
    want = _row(d)
    assert want["ends"] == ["cancelled"] and want["spawns"] == 1 and want["status"] == "idle"
    asked = next(n for n, k in enumerate(after) if k.after == "request")
    wrong = {}
    for n, k in enumerate(after[asked:]):
        rt = FakeRuntime(handler_script(CLEAN)[0])
        run_to_end(k.dir, rt, wait_for_operator=False)
        if (got := _row(k.dir)) != want or calls_of(rt, "handler"):
            wrong[n, k.after] = got
    assert wrong == {}


@pytest.mark.security
def test_a_stop_now_and_a_cancel_reach_a_worker_while_the_pass_waits_and_cut_it_once(tmp_path):
    """O1: the beat reads the word while the pass waits; a session slow to end is cancelled once."""
    d = lab(tmp_path)
    rt = FakeRuntime(handler_script(CLEAN)[0])
    hold_target(rt, SI)
    cancels: list[int] = []
    run_worker = rt.run_worker

    async def slow(*a: Any, **kw: Any) -> Any:
        try:
            return await run_worker(*a, **kw)
        except asyncio.CancelledError:
            for _ in range(20):                                # its runner takes twenty beats to close it
                await asyncio.sleep(0.01)
            cancels.append(asyncio.current_task().cancelling())        # type: ignore[union-attr]
            raise
    rt.run_worker = slow                                       # type: ignore[method-assign]

    async def body(c) -> None:
        c.poll = 60
        await asyncio.sleep(0.05)                              # the pass is in its wait
        append_command(d, {"cmd": "stop", "now": True})
    assert _run_beside(d, rt, body) == "stopped"
    assert cancels == [1] and len(rt.calls) == 1
    [end] = _log(d, "handler.return")
    assert (end["ending"], end["cause"]) == ("cancelled", "operator")


def test_a_cancel_by_worker_key_cuts_the_handler_of_a_repository_whose_surfaces_are_done(tmp_path):
    """O3: `handler:<repository>` cuts the consolidation session; the bare repository name is its surfaces'."""
    d = code_audit(tmp_path)
    [repo] = scope_values(d)
    store = handed_back(d, repo, drafts=0)
    for name in ("one", "two"):
        draft = f"findings/{name}.md"
        store.apply({"kind": "finding.add", "title": name, "severity": "low", "draft": draft, "artifact": draft,
                     "scope_item": repo, "root_cause": name})
        store.apply({"kind": "finding.review", "id": store.state["findings"][-1]["id"], "verdict": "accept"})
    store.apply({"kind": "scope.add", "section": "in", "entry_kind": "repo", "value": repo, "source": "engagement.yaml"})
    [surface] = surfaces(store, repo, "xml-parser")
    store.apply({"kind": "coverage.close", "scope_item": surface, "state": "covered", "verdict": "clean"},
                actor="coordinator")
    store.close()
    rt = FakeRuntime(handler_script(CLEAN)[0])
    held = hold_target(rt, repo)

    async def body(c) -> None:
        await eventually(lambda: f"handler:{repo}" in coordinator_status(d)["workers"])
        with pytest.raises(CommandError, match="covered"):
            on_row(d, "cancel", repo)
        on_row(d, "cancel", f"handler:{repo}")
        await eventually(lambda: rt.cuts)
        held.set()
        append_command(d, {"cmd": "stop"})
    assert _run_beside(d, rt, body, wait_for_operator=False) == "stopped"
    first = next(e for e in _log(d, "handler.spawn") if e.get("reason") == "consolidation")
    [asked] = [e for e in _log(d, "request") if e["word"].startswith("/cancel")]
    ended = next(e for e in _log(d, "handler.return") if e["seq"] > first["seq"])
    assert asked["spawn"] == first["seq"] and (ended["ending"], ended["cause"]) == ("cancelled", "operator")


def test_a_cancel_and_a_stop_a_dead_run_left_stop_nothing_of_the_next(tmp_path):
    """O3: both are bound to the run they were taken in and lapse."""
    d = lab(tmp_path)
    with EventStore(d) as s:
        s.apply({"kind": "request", "run": "gone", "word": f"/cancel reviewer:{SI}", "events": [
            {"kind": "handler.end", "worker": f"reviewer:{SI}", "how": "cancel", "reason": "cancelled"}]}, actor="operator")
        s.apply({"kind": "request", "run": "gone", "word": "/stop now",
                 "events": [{"kind": "run.stop", "now": True}]}, actor="operator")
    rt = FakeRuntime(handler_script(CLEAN)[0])
    assert run_to_end(d, rt) == "done" and calls_of(rt, "handler")
    assert [(e["outcome"], e["reason"]) for e in _log(d, "receipt") if e["of"] == "request"] == [("lapsed", "run-ended")] * 2
    assert not _log(d, "handler.end", "run.stop")


def test_a_finish_withdrawn_during_its_drain_cuts_nothing_more(tmp_path):
    """O2: the sessions in flight end by themselves, past the drain's time."""
    d = lab(tmp_path)
    rt = FakeRuntime(handler_script(CLEAN)[0])
    held = hold_target(rt, SI)
    tuned("coordinator.loop.DRAIN_S", 2)      # a record's stamp is to the second

    async def body(c) -> None:
        _finish(d, "finish")
        await eventually(lambda: c._drain is not None)
        _finish(d, "finish-withdraw", reason="one more target to test")
        await asyncio.sleep(2.5)
        assert not rt.cuts and SI in c.running and c._drain is None
        held.set()
    assert _run_beside(d, rt, body) == "done"
    assert [e["ending"] for e in _log(d, "handler.return")] == ["handback"]


def _finish(d: Path, word: str, **args: Any) -> None:
    from fixtures.frozen import frozen_cfg

    from magi.commands import Ctx, execute
    from magi.commands.runs import RunManager
    ctx = Ctx(root=d.parents[1], eng_dir=d, source="cli", runs=RunManager(), cfg=frozen_cfg, docker=lambda: None)
    try:
        execute(ctx, word, args, confirm="yes")
    finally:
        ctx.close()


def test_a_cancel_after_the_hold_that_cut_a_session_ends_the_pod_work_the_hold_kept(tmp_path):
    """The cut session leaves its row's pod work to be ended, so the later `/cancel` reaps it."""
    d = lab(tmp_path, mode="supervised")
    rt = FakeRuntime(handler_script(CLEAN)[0])
    hold_target(rt, SI)
    pod = FakePod(dict(DELIV))

    async def body(c) -> None:
        pod.work[rt.calls[0]["worker_id"]] = ["session revshell"]
        on_row(d, "hold")
        await eventually(lambda: rt.cuts and SI not in c.running)
        await asyncio.sleep(0.1)
        assert pod.work
        on_row(d, "cancel")
        await eventually(lambda: not pod.work)
        append_command(d, {"cmd": "stop"})
    assert _run_beside(d, rt, body, pod=pod) == "stopped"
    assert pod.reaped == [(rt.calls[0]["worker_id"],)]


@pytest.mark.parametrize(("word", "by"), [("hold", "handler"), ("cancel", "handler"), ("hold", "coordinator")])
def test_a_helper_booked_just_before_its_rows_word_starts_no_session(tmp_path, word, by):
    """O1: a booking admitted before the word starts no helper on the stopped row and is not left running."""
    d = lab(tmp_path)
    rt = FakeRuntime(handler_script(CLEAN)[0])
    hold_target(rt, SI)

    async def go() -> None:
        c = coordinator(d, rt, DELIV)
        SD.seed(c)
        ST.allocate(c)
        await eventually(lambda: calls_of(rt, "handler"))
        who = f"worker:{rt.calls[-1]['worker_id']}" if by == "handler" else None
        c.store.apply(BOOKING, actor=who, stamp=stamp_of(c.store, who))
        on_row(d, word)
        H.step(c)
        await eventually(lambda: c.effects._ended)
        c.poll_commands()
        await eventually(lambda: rt.cuts)
        await c.effects.join()
        c.close()
    asyncio.run(go())
    with EventStore(d) as s:
        [b] = HS.bookings(s.state)
    assert not calls_of(rt, "scout") and b["ending"] in ("not_started", "cancelled") and not b.get("sessions")


def test_a_hold_of_a_row_ends_its_scout_and_a_restart_scouts_it_only_once_released(tmp_path):
    """O1: `/hold` of the row does what the cancel of its scout does."""
    d = lab(tmp_path, hosts=(NET,))
    rt = FakeRuntime(handler_script(CLEAN)[0])
    hold = hold_role(rt, "scout")

    async def body(c) -> None:
        on_row(d, "hold", NET)
    assert _run_beside(d, rt, body, "scout", wait_for_operator=False) == "paused"
    assert len(rt.cuts) == 1 and [e["ask"] for e in _log(d, "gate.open")] == [GT.HOLD]
    hold.set()
    assert run_to_end(d, rt, wait_for_operator=False) == "paused" and len(calls_of(rt, "scout")) == 1
    on_row(d, "reopen", NET)
    assert run_to_end(d, rt) == "done" and len(calls_of(rt, "scout")) == 2
