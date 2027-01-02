"""The run's works (`coordinator/reconcile.py`): one task under each key, a slot given back once whatever ends its
task, every end settled once, in the order the works ended, by the one wait; and the kill harness (`fixtures.kill`)
the tests of an effect's records use, on a flow whose end a kill does not change."""
from __future__ import annotations

import asyncio
import random
from pathlib import Path

import pytest
from fixtures.coordinator import (
    CFG,
    CLEAN,
    DELIV,
    NET,
    SI,
    FakeRuntime,
    _closing,
    calls_of,
    coordinator,
    handback,
    handler_script,
    lab,
    run_coordinator,
    run_to_end,
    runner_down,
)
from fixtures.kill import kills
from fixtures.ledger_seed import seeded_store
from fixtures.tuned import tuned

from magi.coordinator import helpers as H
from magi.coordinator.capacity import Capacity
from magi.coordinator.reconcile import Cut, Effects, Work, cuts
from magi.runtime.base import Usage
from magi.runtime.ending import Ending, Limiter, WorkResult
from magi.runtime.prompt import ContentFault
from magi.state import EventStore
from magi.state.kinds import granted

KEYS = ("handler:a", "handler:b", "review:a", "a|cve-1", "scout:c", "planner")
SLOTS = ("glm", "mistral-large", None)
CUT = Cut(Limiter.OPERATOR, "operator", "cut by the test")
BOOKING = {"kind": "helper.spawn", "role": "scout", "scope_item": SI, "asked": {"task": "sweep the web"}}


class _Run:
    """Random works over one `Effects`, and what the test knows of them: `ended` in the order their tasks ended,
    `settled` as they were settled, the slots each may hold (`counted`)."""

    def __init__(self, seed: int) -> None:
        self.rnd = random.Random(seed)
        self.capacity = Capacity(CFG, lambda m: None)
        self.fx = Effects(self.capacity, lambda m: None, lambda: 0)
        self.go: dict[Work, asyncio.Event] = {}
        self.counted: dict[Work, str] = {}
        self.bodies: list[Work] = []
        self.ended: list[Work] = []
        self.settled: list[Work] = []

    def start(self) -> None:
        key, slot, how = self.rnd.choice(KEYS), self.rnd.choice(SLOTS), self.rnd.choice(("take", "hold"))
        fails = self.rnd.random() < 0.3
        before = self.fx.works.get(key)
        flying = before is not None and not before.task.done()

        async def body() -> str:
            self.bodies.append(work)
            if how == "take" and slot is not None:
                self.fx.take_slot()
                try:
                    await self.go[work].wait()
                finally:
                    self.capacity.release(slot)              # the session that took it gives it back
                    self.counted.pop(work, None)
            await self.go[work].wait()
            if fails:
                raise RuntimeError("the session broke")
            return key

        work = Work(key, body, slot=slot, settle=self.settled.append if self.rnd.random() < 0.6 else None)
        self.go[work] = asyncio.Event()
        if slot is not None and not flying:
            self.counted[work] = slot
        got = self.fx.start(work)
        assert got is (before if flying else work), "a key in flight starts no second task"
        if got is work:
            work.task.add_done_callback(lambda t: self._end(work, t))

    def _end(self, work: Work, task: asyncio.Task) -> None:
        self.ended.append(work)
        self.counted.pop(work, None)
        if not task.cancelled():
            task.exception()                                 # read, so that asyncio reports none unread

    def flying(self) -> list[Work]:
        return [w for w in self.go if hasattr(w, "task") and not w.task.done()]

    async def step(self) -> None:
        act = self.rnd.choice(("start", "start", "go", "cancel", "drain", "settle"))
        flying = self.flying()
        if act == "start":
            self.start()
        elif act == "go" and flying:
            self.go[self.rnd.choice(flying)].set()
        elif act == "cancel" and flying:
            self.fx.stop({self.rnd.choice(flying).key: CUT})
        elif act == "drain":
            await self.fx.drain(0)
        if self.rnd.random() < 0.7:                          # else the next step comes before the tasks take one
            await self.rest()

    async def rest(self) -> None:
        for _ in range(4):
            await asyncio.sleep(0)
        slots = list(self.counted.values())
        assert self.capacity.inflight == {b: slots.count(b) for b in slots}


@pytest.mark.parametrize("seed", range(12))
def test_random_works_run_once_under_a_key_give_their_slot_back_once_and_are_settled_once_in_order(seed):
    """A work cancelled before its first step still gives its slot back, and one whose session took the slot gives it
    back only once."""
    async def drive() -> _Run:
        run = _Run(seed)
        for _ in range(120):
            await run.step()
        for w in run.flying():
            run.go[w].set()
        await run.rest()
        await run.fx.drain(0)
        return run
    run = asyncio.run(drive())
    assert not run.flying() and run.capacity.inflight == {}
    assert run.settled == [w for w in run.ended if w.settle is not None]
    assert run.fx.works == {} and len(run.bodies) == len(set(run.bodies))


def test_the_wait_ends_at_a_nudge_with_nothing_to_settle_in_flight_and_at_once_with_no_timeout():
    """A nudge ends the wait though no handler runs,
    and a wait with no timeout does not hang on a work nobody settles."""
    async def drive() -> None:
        fx = Effects(Capacity(CFG, lambda m: None), lambda m: None, lambda: 0)
        scout = fx.start(Work("scout:c", lambda: asyncio.sleep(60)))
        await asyncio.wait_for(fx.drain(None), 1)
        asyncio.get_running_loop().call_soon(fx.nudge)
        await asyncio.wait_for(fx.drain(60), 1)
        fx.stop({"scout:c": CUT})
        await fx.join()
        assert scout.task.cancelled() and scout.cause == "operator" and fx.workers == {}
    asyncio.run(drive())


def test_an_awaited_session_past_its_wall_time_comes_back_retired_and_its_caller_s_cancel_ends_it(tmp_path):
    """A review or a close-out awaits its session, which must not outlive either the wall time or the caller."""
    store = seeded_store(tmp_path)

    async def drive() -> None:
        capacity = Capacity(CFG, lambda m: None)
        fx = Effects(capacity, lambda m: None, lambda: 0)

        async def session() -> WorkResult:
            await asyncio.sleep(60)
            return WorkResult("r", "reporter", "glm", "", Ending.HANDBACK, None, Usage(), 0, "")
        capping = asyncio.create_task(fx.run(Work("reporter:a.md", session, slot="glm"), wall=0.05))
        await asyncio.sleep(0)
        fx.stop(cuts(store, fx.works, None, 60, None))
        assert fx.works["reporter:a.md"].cut is None
        await asyncio.sleep(0.06)
        fx.stop(cuts(store, fx.works, None, 60, None))
        capped = await capping
        assert (capped.limiter, capped.retired, capped.binding) == (Limiter.WALL_TIME, True, "glm")
        work = Work("reviewer:a", session, slot="glm")
        caller = asyncio.create_task(fx.run(work, wall=None))
        await asyncio.sleep(0)
        caller.cancel()
        with pytest.raises(asyncio.CancelledError):
            await caller
        assert work.task.cancelled() and capacity.inflight == {} and fx.works == {}
    asyncio.run(drive())


# ---------------------------------------------------------------- what a work came to is the pass's to record

REFUSED = {"status": "refusal", "error": "safeguards flagged this message"}


def _controls(monkeypatch) -> list[tuple[str, str]]:
    """(the task that wrote it, the kind) of each control event written from here on."""
    seen: list[tuple[str, str]] = []
    write = EventStore._apply_locked

    def noted(self: EventStore, evs: list, *a, **kw):
        task = asyncio.current_task()
        seen.extend((task.get_name() if task else "", ev.kind) for ev in evs if ev.kind in granted())
        return write(self, evs, *a, **kw)
    monkeypatch.setattr(EventStore, "_apply_locked", noted)
    return seen


def test_a_scouts_and_a_helpers_walks_record_nothing_and_their_hops_and_refusals_come_with_their_ends(tmp_path, monkeypatch):
    """The pass records each work's hops and refusals, never the work's own task, and no later helper of the row goes
    to the family that refused."""
    wild = "*.corp.lab"

    def script(role: str, call: dict) -> dict:
        if role == "scout":
            return REFUSED if call["binding"] == "ds-flash" else handback("swept")
        if role != "handler":
            return _closing(role, call)
        if "again" in call["objective"]:
            return handback("done", coverage_verdict="clean")
        return handback("on", emit=[BOOKING | {"scope_item": wild}], next_objective="look again", next_stop_condition="done")
    d, rt = lab(tmp_path, hosts=(wild,)), FakeRuntime(script)
    c = coordinator(d, rt, DELIV)
    wrote = _controls(monkeypatch)
    assert run_coordinator(c) == "done"
    works = ("handler:", "scout:", "review", f"{wild}|")
    assert "hop" in [k for _, k in wrote] and [w for w in wrote if w[0].startswith(works)] == []
    scouted, first, *_ = [h for h in EventStore(d).log.events(kinds=("hop",)) if h["binding"] == "glm"]
    assert (scouted["reason"], first["reason"]) == ("scout: refusal", "scout: refusal")
    assert [(x["booking"], x["binding"]) for x in calls_of(rt, "scout")] == [
        (None, "ds-flash"), (None, "glm"), (f"{wild}|scout-1", "ds-flash"), (f"{wild}|scout-1", "glm")]
    choice = H._walk(coordinator(d, rt, DELIV), wild, "scout", []).pick()        # a restart's, for the row's next helper
    assert choice is not None and choice.name == "glm"


@pytest.mark.parametrize("role", ["scout", "handler", "reviewer", "reporter"])
def test_content_that_does_not_read_as_a_session_starts_stops_the_run_once_by_the_pass(tmp_path, monkeypatch, role):
    """The record of the work's end stops the run: one stop and one entry, nothing charged to the row, no document
    given up unreviewed. The fault is not read as a lost runner, which a run waits for."""
    d, rt = lab(tmp_path, hosts=(NET if role == "scout" else SI,)), FakeRuntime(lambda r, call: _closing(r, call) if r != "handler" else CLEAN | {})
    rt.starting[role] = ContentFault("content invalid: rules/core.md: line 3")
    c = coordinator(d, rt, DELIV)
    wrote = _controls(monkeypatch)
    assert run_coordinator(c) == "stopped"
    [stop] = EventStore(d).log.events(kinds=("run.stop",))
    said = [e["text"] for e in EventStore(d).log.events(kinds=("journal",)) if e["category"] in ("run", "infra")]
    assert stop["why"] == "content" and len([t for t in said if "line 3" in t]) == 1
    assert not [t for t in said if "runner unavailable" in t]
    assert not [name for name, kind in wrote if kind == "run.stop" and name.startswith(("handler:", "scout:", "review"))]
    assert not EventStore(d).state["gates"]["open"] and calls_of(rt, role) == []


@pytest.mark.parametrize("role", ["scout", "handler", "reviewer"])
def test_a_runner_lost_as_a_session_starts_is_said_by_the_pass_and_the_work_goes_on_once_it_is_back(tmp_path, role):
    """Only the session's task sees the runner is lost, so its end must carry that to the journal."""
    d, rt = lab(tmp_path, hosts=(NET if role == "scout" else SI,)), FakeRuntime(handler_script(CLEAN)[0])
    tuned("coordinator.capacity.RUNNER_COOLDOWN_S", 0.01)
    rt.starting[role] = runner_down()
    c = coordinator(d, rt, DELIV)
    cool = c.capacity.runner_failed

    def failed(binding: str, error: str) -> None:
        cool(binding, error)
        rt.starting.pop(role, None)                          # its container came back meanwhile
    c.capacity.runner_failed = failed
    assert run_coordinator(c) == "done"
    [said] = [e["text"] for e in EventStore(d).log.events(kinds=("journal",)) if e["category"] == "infra"]
    assert "runner unavailable under" in said and "container magi-runner-pi not found" in said


# ---------------------------------------------------------------- the kill harness

def _read(d: Path) -> tuple[list[str], list[str], list[tuple[str, str]]]:
    """What the ledger at `d` holds of its row's handler: its spawns, its returns, its sessions rows."""
    with EventStore(d) as store:
        assert store.verify()
        return ([e["worker_id"] for e in store.log.events(kinds=("handler.spawn",))],
                [e["ending"] for e in store.log.events(kinds=("handler.return",))],
                [(s["role"], s["status"]) for s in store.runs.sessions() if s["role"] == "handler"])


@pytest.mark.security
def test_a_run_killed_after_any_write_ends_its_row_as_the_live_one(tmp_path):
    """Every handler start has its return and no session stays working. Kills also part a spawn from its sessions row,
    and that row's end from the settlement, which cuts between events cannot."""
    d = lab(tmp_path)
    live = kills(d, tmp_path, lambda: run_to_end(d, FakeRuntime(handler_script(CLEAN)[0])))
    after = [k.after for k in live]
    recorded, opened, ended = (_read(live[after.index(x)].dir)
                               for x in ("handler.spawn", "handler working", "handler done"))
    assert len(recorded[0]) == 1 and recorded[1:] == ([], [])
    assert opened == (recorded[0], [], [("handler", "working")])
    assert (ended[0], ended[2]) == (recorded[0], [("handler", "done")])
    assert "coverage.close" in after[after.index("handler done"):]
    wrong = {}
    for n, k in enumerate(live):
        ended = run_to_end(k.dir, FakeRuntime(handler_script(CLEAN)[0]), DELIV)
        spawns, returns, _ = _read(k.dir)
        with EventStore(k.dir) as store:
            rows = [(r["scope_item"], r["state"], r["verdict"]) for r in store.state["coverage"]]
            working = [s["worker_id"] for s in store.runs.sessions() if s["status"] == "working"]
        if (ended, rows, working, len(spawns)) != ("done", [(SI, "covered", "clean")], [], len(returns)):
            wrong[n, k.after] = ended, rows, working, spawns, returns
    assert wrong == {}
