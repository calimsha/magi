"""The pod work a pass ends: what each row gave up, read from the ledger and the sessions table
(`reconcile.given_up`), ended by one reap and marked on the sessions rows, its listener given back after. The pod
outlives the coordinator (`KeptPod`), so a run killed anywhere is restarted over the pod work the kill left."""
from __future__ import annotations

import ast
import asyncio
import json
import threading
from collections.abc import Callable, Iterable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast

import pytest
from fixtures.content import SRC
from fixtures.coordinator import (
    CLEAN,
    DELIV,
    SI,
    FakeRuntime,
    calls_of,
    coordinator,
    handback,
    handler_script,
    handler_tools,
    hold_handlers,
    hold_target,
    lab,
    on_row,
    open_gate,
    run_coordinator,
    run_until,
)
from fixtures.engyaml import amend_engagement
from fixtures.kill import kills
from fixtures.ledger_seed import private, ret, seed, spawn
from fixtures.pod import FakeExec
from fixtures.tuned import tuned
from fixtures.wait import eventually, until
from fixtures.worker import context_of, mcp_over, text_caller

from magi.coordinator import driver as DV
from magi.coordinator import loop as L
from magi.coordinator import preflight as PF
from magi.coordinator import reconcile as R
from magi.coordinator.commands import append_command
from magi.exec import side as SD
from magi.exec.service import REAP_LEFT, ExecError
from magi.mcp.worker import DRIVER
from magi.runtime.ending import Limiter
from magi.state import EventStore
from magi.state import lifecycle as LC
from magi.state import reach as RC
from magi.state import tracks as TR
from magi.state.queries import map_host
from magi.state.supports import Job, Look

OTHER = "10.0.0.6"
INNER, TUNNEL = "10.99.6.3", "20270101-200934-6770ad"          # a host behind a tunnel, and the job of its proxy
CARRIES = Job("handler-a", {"10.99.6.0/24": True}, (8443,), (SI,))
ALONE = CARRIES._replace(nets={}, peers=())                     # the proxy as its agent's loss leaves it: no interface, no route
ONGOING = handback("a shell is up", next_objective="use it", next_stop_condition="user flag")


class KeptPod(FakeExec):
    """A pod whose work is a file of the engagement `d`, so the copy a kill leaves holds it as it stood. A shell left
    with a port listens on it while it lives. `fail`: what the next reaps of rows' work come to in place of ending
    anything, an exception raised or a job left alive."""

    def __init__(self, d: Path):
        super().__init__(dict(DELIV))
        self._kept = d / "pod.json"
        kept = json.loads(self._kept.read_text()) if self._kept.exists() else {"work": {}, "ports": {}, "carried": {}}
        self.work, self.ports = kept["work"], kept["ports"]
        self.carried = {j: Job(who, nets, tuple(ports), tuple(peers)) for j, (who, nets, ports, peers) in kept["carried"].items()}
        self.fail: list[Exception | str] = []

    def leave(self, worker: str, *items: str, port: int | None = None) -> None:
        self.work.setdefault(worker, []).extend(items)
        self.ports.update({} if port is None else dict.fromkeys(items, port))
        self._keep()

    def carry(self, jid: str, job: Job) -> None:
        self.carried[jid] = job
        self._keep()

    def _keep(self) -> None:
        self._kept.write_text(json.dumps({"work": self.work, "ports": self.ports, "carried": self.carried}))

    def _failed(self) -> list[str] | None:
        if not self.fail:
            return None
        if isinstance(bad := self.fail.pop(0), Exception):
            raise bad
        return [f"{REAP_LEFT}job {bad}"]

    def look(self) -> Look:
        got, held = super().look(), {item for items in self.work.values() for item in items}
        return got._replace(listening=got.listening | {p for item, p in self.ports.items() if item in held})

    def take_over(self, froms: Iterable[str], worker_id: str, *, jobs: Iterable[str] | None = None) -> list[tuple[str, str]]:
        moved = super().take_over(froms, worker_id, jobs=jobs)
        self._keep()
        return moved

    def reap_owner(self, *worker_ids: str) -> list[str]:
        if (left := self._failed()) is not None:
            return left
        ended = super().reap_owner(*worker_ids)
        self._keep()
        return ended

    def reap_unkept(self, keep: Iterable[str], jobs: Iterable[str]) -> list[str]:
        if (left := self._failed()) is not None:
            return left
        ended = super().reap_unkept(keep, jobs)
        self._keep()
        return ended

    def reap_jobs(self, *jids: str) -> list[str]:
        ended = super().reap_jobs(*jids)
        self._keep()
        return ended


def _leaves(pod: KeptPod, ending: Any) -> Callable[[dict], Any]:
    """A handler session's answer that leaves a shell of its own in `pod`, listening on the port SI booked."""
    def answer(call: dict) -> Any:
        pod.leave(call["worker_id"], f"session sh-{len(pod.work)}", port=443)
        return ending
    return answer


def _log(d: Path, *kinds: str) -> list[dict]:
    with EventStore(d) as s:
        return list(s.log.events(kinds=kinds or None))


def _sessions(d: Path) -> dict[str, dict]:
    with EventStore(d) as s:
        return {x["worker_id"]: x for x in s.runs.sessions()}


def _held_beside(tmp_path: Path) -> Path:
    """A run of this engagement pauses once SI closes, for the operator holds OTHER, which keeps a shell and a
    listener. The pod also holds work of an ended scout, of a worker unknown to the ledger and of the operator."""
    d = lab(tmp_path, hosts=(SI, OTHER), mode="supervised")
    with private(d) as s:
        seed(s, SI, OTHER)
        spawn(s, OTHER, worker_id="worker:handler-o")
        ret(s, OTHER, status="idle", summary="mapped", ending="handback")
        s.runs.upsert_session(worker_id="scout-1", role="scout", binding="b", session_id="x", status="done", scope_item=SI)
        for port, si in ((443, SI), (8443, OTHER)):
            s.apply({"kind": "listener.alloc", "port": port, "handler": si, "purpose": "shell"})
    on_row(d, "hold", OTHER)
    pod = KeptPod(d)
    for worker in ("handler-o", "scout-1", "handler-gone", "operator"):
        pod.leave(worker, f"session of-{worker}")
    return d


def _pauses(d: Path, *answers: Any) -> tuple[KeptPod, FakeRuntime]:
    pod = KeptPod(d)
    rt = FakeRuntime(handler_script(*(_leaves(pod, a) for a in answers or (CLEAN,)))[0])
    assert run_coordinator(coordinator(d, rt, pod=pod, wait_for_operator=False)) == "paused"
    return pod, rt


@pytest.mark.security
def test_a_side_container_that_never_answers_holds_no_run_up(tmp_path, monkeypatch):
    """A target can write to the side container, its shell included, so a run's start and end must not wait on it."""
    d = _held_beside(tmp_path)
    asked, never = threading.Event(), threading.Event()

    def stuck(*_a: Any) -> list[str]:
        asked.set()
        never.wait()
        return []
    aside = SimpleNamespace(client=None, container_name="magi-side-x", reap_owner=stuck, reap_unkept=stuck, reap_workers=stuck)
    monkeypatch.setattr(SD, "by_name", lambda *_a: SimpleNamespace(status="running"))
    pod = KeptPod(d)
    c = coordinator(d, FakeRuntime(handler_script(_leaves(pod, CLEAN))[0]), pod=pod, wait_for_operator=False)
    c.aside = lambda: cast(Any, aside)
    monkeypatch.setattr(PF, "_side", lambda _c: [])                 # it stands apart, as the run start asks
    try:
        assert run_coordinator(c) == "paused"
        assert asked.is_set() and set(pod.work) == {"handler-o", "operator"}
    finally:
        never.set()


def test_a_run_killed_after_any_write_ends_a_closed_rows_pod_work_and_gives_its_listener_back_once(tmp_path):
    """I4: after a kill at any write, the next run leaves nothing of the closed row in the pod and records one release
    of its listener. The held row keeps its shell and listener, the operator his session."""
    d = _held_beside(tmp_path / "live")
    made = kills(d, tmp_path, lambda: _pauses(d))
    assert {"coverage.close", "pod work ended", "sessions marked", "listener.release"} <= {k.after for k in made}
    for k in [*made, *made[-1:]]:
        pod, _ = _pauses(k.dir)
        assert set(pod.work) == {"handler-o", "operator"}, k.after
        assert [e["port"] for e in _log(k.dir, "listener.release")] == [443], k.after
        with EventStore(k.dir) as s:
            assert [x["handler"] for x in s.state["listeners"]] == [OTHER], k.after
        assert {w: x["reaped"] for w, x in _sessions(k.dir).items() if x["role"] == "handler"} == {
            w: int(x["scope_item"] == SI) for w, x in _sessions(k.dir).items() if x["role"] == "handler"}, k.after


def test_a_session_resumed_after_its_row_was_reaped_has_the_work_it_left_since_reaped_again(tmp_path):
    """I4: a resumed session keeps its worker id, so an earlier reap's mark must not spare a shell opened since."""
    d = _held_beside(tmp_path)

    async def cancelled(rt: FakeRuntime, pod: KeptPod, seen: int) -> None:
        hold_target(rt, SI)
        run = await run_until(coordinator(d, rt, pod=pod, wait_for_operator=False), lambda: len(calls_of(rt, "handler")) > seen)
        pod.leave(rt.calls[-1]["worker_id"], "session revshell")
        on_row(d, "cancel")
        assert await asyncio.wait_for(run, 20) == "paused"

    rt = FakeRuntime(handler_script(ONGOING, CLEAN)[0])
    pod = KeptPod(d)
    asyncio.run(cancelled(rt, pod, 0))
    [first] = calls_of(rt, "handler")
    assert set(pod.work) == {"handler-o", "operator"} and _sessions(d)[first["worker_id"]]["reaped"] == 1
    on_row(d, "reopen")
    asyncio.run(cancelled(rt, pod, 1))
    again = calls_of(rt, "handler")[-1]
    assert again["worker_id"] == first["worker_id"] and again["resume"]
    assert set(pod.work) == {"handler-o", "operator"} and _sessions(d)[first["worker_id"]]["reaped"] == 1


@pytest.mark.parametrize("word", ["defer", "reopen"])
def test_what_a_cancel_ends_is_ended_though_its_hold_is_answered_while_the_session_unwinds(tmp_path, word):
    """I4: `/cancel`, then `/defer` or `/reopen` before the cut session closed its row: the row's shell still ends,
    also in a run killed anywhere after the answer."""
    d = _held_beside(tmp_path / "live")
    pod = KeptPod(d)

    def live() -> None:
        rt = FakeRuntime(handler_script(ONGOING, CLEAN)[0])
        hold_target(rt, SI)
        run_worker, answered = rt.run_worker, asyncio.Event()

        async def slow(*a: Any, **kw: Any) -> Any:
            try:
                if rt.calls:                                       # the reopened row's session finds the shell gone
                    await eventually(lambda: set(pod.work) == {"handler-o", "operator"})
                return await run_worker(*a, **kw)
            except asyncio.CancelledError:
                await answered.wait()
                raise
        rt.run_worker = slow                                       # type: ignore[method-assign]

        async def drive() -> str:
            c = coordinator(d, rt, pod=pod, wait_for_operator=False)
            run = await run_until(c, lambda: calls_of(rt, "handler"))
            pod.leave(rt.calls[0]["worker_id"], "session revshell")
            on_row(d, "cancel")
            await eventually(lambda: c.effects.works["handler:" + SI].cut)
            on_row(d, word)
            await eventually(lambda: any(e["scope_item"] == SI for e in c.store.log.events(kinds=("gate.decide",))))
            rt.block[SI].set()
            answered.set()
            return await asyncio.wait_for(run, 20)
        assert asyncio.run(drive()) == "paused"
    made = kills(d, tmp_path, live)
    assert set(pod.work) == {"handler-o", "operator"}
    assert [e["port"] for e in _log(d, "listener.release")] == [443]
    decided = next(i for i, k in enumerate(made) if "gate.decide" in k.after)
    for k in made[decided:]:
        after, _ = _pauses(k.dir)
        assert set(after.work) == {"handler-o", "operator"}, k.after


@pytest.mark.parametrize(("word", "kept"), [("hold", True), ("defer", True), ("cancel", False)])
def test_a_row_held_or_set_aside_keeps_its_shell_through_a_restart_and_a_cancelled_one_none(tmp_path, word, kept):
    """I4: the word is given with no run live, so the next run's first comparison reads it."""
    d = _held_beside(tmp_path)
    pod = KeptPod(d)
    c = coordinator(d, FakeRuntime(handler_script(_leaves(pod, ONGOING))[0]), pod=pod, wait_for_operator=False, max_spawns=1)
    run_coordinator(c, once=True)
    [worker] = [w for w, x in _sessions(d).items() if x["role"] == "handler" and x["scope_item"] == SI]
    assert worker in pod.work
    on_row(d, word)
    after, rt = _pauses(d)
    assert (worker in after.work) is kept and not calls_of(rt, "handler")
    with EventStore(d) as s:
        assert {x["handler"] for x in s.state["listeners"]} == ({SI, OTHER} if kept else {OTHER})


def _booked_by_number(s: EventStore, si: str) -> None:
    """A session of `si` that books 445 with its tool and ends."""
    spawn(s, si, worker_id="worker:handler-n")
    use = text_caller(mcp_over(context_of(s.dir, "handler", "handler-n", store=s, scope_item=si)))
    assert "booked for " + si in use("listener_request", port=445)
    ret(s, si, summary="mapped", ending="handback")


@pytest.mark.parametrize(("left", "freed"), [
    ("nothing", True), ("a relay", False), ("no answer", False), ("a relay, the row cancelled", True)])
def test_a_port_booked_by_its_number_is_free_once_its_row_has_no_session_and_nothing_listens_on_it(tmp_path, left, freed):
    """The row stays open with no session, one handler running at a time, while another row's session asks for the port.
    What still listens keeps it, for a late callback must not reach the row that books it next."""
    d = lab(tmp_path, hosts=(SI, OTHER), pod={"vpn": "lab.ovpn"}, budgets={"max_concurrent_handlers": 1})
    with private(d) as s:
        seed(s, SI, OTHER)
        _booked_by_number(s, SI)
        spawn(s, OTHER, worker_id="worker:handler-o")
        ret(s, OTHER, summary="mapped", ending="handback")
    on_row(d, "prioritise", OTHER)
    looks, pod, rt = list[int](), FakeExec({}), FakeRuntime(handler_script(ONGOING)[0])
    if "relay" in left:
        pod.carried = {TUNNEL: Job("handler-n", ports=(445,))}
    see = pod.look

    def look() -> Look:
        looks.append(445)
        if left == "no answer":
            raise ExecError("pod container exegol-e not found")
        return see()
    pod.look = look                                                # type: ignore[method-assign]
    hold_handlers(rt)

    async def drive() -> str:
        c = coordinator(d, rt, pod=pod, wait_for_operator=False)
        run = await run_until(c, lambda: calls_of(rt, "handler") and looks and R.REAP not in c.effects.works)
        try:
            [call] = calls_of(rt, "handler")
            assert call["scope_item"] == OTHER
            if "cancelled" in left:
                on_row(d, "cancel", SI)
                await eventually(lambda: _log(d, "listener.release"))
            await asyncio.sleep(0.1)
            seen = len(looks)
            await asyncio.sleep(0.1)
            assert len(looks) == seen                              # no row waits for it: not at every pass
            return await handler_tools(c, call)("listener_request", port=445)
        finally:
            run.cancel()
            await asyncio.gather(run, return_exceptions=True)
    said = asyncio.run(drive())
    assert ("booked for " + OTHER in said) is freed and (f"{SI} holds port 445" in said) is not freed, said


@pytest.mark.parametrize("word", ["hold", "defer"])
def test_a_row_held_or_set_aside_gives_back_a_port_booked_by_its_number_and_keeps_one_of_a_pool(tmp_path, word):
    d = lab(tmp_path, hosts=(SI, OTHER), pod={"vpn": "lab.ovpn"})
    with private(d) as s:
        seed(s, SI, OTHER)
        _booked_by_number(s, SI)
        s.apply({"kind": "listener.alloc", "port": 443, "handler": SI, "purpose": "shell"})
    on_row(d, word)
    run_coordinator(coordinator(d, FakeRuntime(handler_script(CLEAN)[0]), pod=FakeExec(dict(DELIV)), wait_for_operator=False))
    assert [e["port"] for e in _log(d, "listener.release")] == [445]


T_IN = datetime(2026, 10, 10, 9, 0, tzinfo=UTC)
WINDOW = {"window": {"start": "2026-10-10T08:00:00Z", "end": "2026-10-10T18:00:00Z"}}


def test_the_windows_cut_ends_its_rows_pod_work_a_kill_between_the_two_included_and_the_row_keeps_its_listener(tmp_path):
    """S5: the shells of a row's sessions, earlier ones too, end as the window closes on the session at work,
    though the row stays open."""
    d = _held_beside(tmp_path / "live")
    amend_engagement(d, roe=WINDOW)
    clock, pod = [T_IN], KeptPod(d)
    with private(d) as s:
        spawn(s, SI, worker_id="worker:handler-e", session_id="gone")
        ret(s, SI, status="idle", summary="mapped", ending="handback")
    pod.leave("handler-e", "session early")

    def live() -> None:
        rt = FakeRuntime(handler_script(CLEAN)[0])
        hold_handlers(rt)

        async def drive() -> str:
            clock[0] = T_IN
            c = coordinator(d, rt, pod=pod, clock=lambda: clock[0])
            tuned("coordinator.loop.DRAIN_S", 1)
            run = await run_until(c, lambda: calls_of(rt, "handler"))
            pod.leave(rt.calls[0]["worker_id"], "session revshell")
            clock[0] += timedelta(hours=10)
            return await asyncio.wait_for(run, 20)
        assert asyncio.run(drive()) == "paused"
    made = kills(d, tmp_path, live)
    assert _log(d, "listener.release") == []
    cut = next(i for i, k in enumerate(made) if k.after == "handler interrupted")
    for k in [*made[cut:]]:
        end = KeptPod(k.dir)
        c = coordinator(k.dir, FakeRuntime(handler_script(CLEAN)[0]), pod=end, clock=lambda: clock[0])
        assert run_coordinator(c) == "paused"
        assert set(end.work) == {"handler-o", "operator"}, k.after
        assert next(x["limiter"] for x in _sessions(k.dir).values() if x["status"] == "interrupted") == Limiter.ROE_GRACE


def test_a_reap_that_fails_or_leaves_a_job_alive_is_sent_again_and_its_listener_waits_for_the_one_that_took(
        tmp_path, monkeypatch):
    """I4: the pod does not answer, then a job outlives the kill, then a reap takes.
    No listener is given back before that."""
    d = _held_beside(tmp_path)
    pod = KeptPod(d)
    rt = FakeRuntime(handler_script(_leaves(pod, CLEAN))[0])
    hold_target(rt, OTHER)
    c = coordinator(d, rt, pod=pod, wait_for_operator=True)
    sent: list[tuple[tuple[str, ...], bool]] = []
    send = pod.reap_owner

    def watched(*worker_ids: str) -> list[str]:
        sent.append((worker_ids, any(x["handler"] == SI for x in c.store.state["listeners"])))
        return send(*worker_ids)
    monkeypatch.setattr(pod, "reap_owner", watched)

    async def go() -> str:
        run = await run_until(c, lambda: calls_of(rt, "handler"))
        pod.fail = [RuntimeError("no answer"), "j1"]
        await eventually(lambda: not any(x["handler"] == SI for x in c.store.state["listeners"]))
        assert not c.effects.tried and set(pod.work) == {"handler-o", "operator"}
        on_row(d, "reopen", OTHER)
        rt.block.clear()
        return await asyncio.wait_for(run, 20)
    assert asyncio.run(go()) == "done"
    assert sent[:3] == [((rt.calls[0]["worker_id"],), True)] * 3 and [w for w, _ in sent].count(sent[0][0]) == 3


def test_a_stop_now_admitted_during_a_rows_reap_ends_every_rows_pod_work(tmp_path, monkeypatch):
    """O1: `/stop now` typed while a run that would pause waits for a row's reap makes the run end stopped, with the
    held row's shell ended too."""
    d = _held_beside(tmp_path)
    pod = KeptPod(d)
    c = coordinator(d, FakeRuntime(handler_script(_leaves(pod, CLEAN))[0]), pod=pod, wait_for_operator=False)
    send, typed = pod.reap_owner, list[bool]()

    def stopped(*workers: str) -> list[str]:
        if not typed:
            typed.append(True)
            append_command(d, {"cmd": "stop", "now": True})
            until(lambda: bool(_log(d, "run.stop")), 5)
        return send(*workers)
    monkeypatch.setattr(pod, "reap_owner", stopped)
    assert run_coordinator(c) == "stopped" and typed
    assert set(pod.work) == {"operator"}
    assert [(e["status"], e["why"]) for e in _log(d, "run.end")] == [("stopped", "stop")]


# ---------------------------------------------------------------- what other rows work through (`state/supports.py`)

def _tunnel(tmp_path: Path, hosts: tuple[str, ...] = (SI, INNER), **kw: Any) -> Path:
    """SI's session built a tunnel to INNER's network, its proxy on the port SI booked, and another job beside it. The last of
    `hosts` is worked through it."""
    d = lab(tmp_path, hosts=hosts, **kw)
    with private(d) as s:
        seed(s, SI, INNER if INNER in hosts else hosts[-1])
        spawn(s, SI, worker_id="worker:handler-a")
        s.apply({"kind": "listener.alloc", "port": 8443, "handler": SI, "purpose": "c2"})
        ret(s, SI, summary="mapped", ending="handback")
    pod = KeptPod(d)
    pod.carry(TUNNEL, CARRIES)
    pod.leave("handler-a", "job 20270101-200934-000001")
    return d


def _works_through(d: Path, rt: FakeRuntime, then: Callable[[Any, asyncio.Event], Any], pod: KeptPod | None = None) -> None:
    """A run in which SI closes while INNER's session is at work, then `then(c, go)`, whose `go` lets that session end."""
    pod = pod or KeptPod(d)

    async def drive() -> None:
        go = hold_target(rt, INNER)
        c = coordinator(d, rt, pod=pod, wait_for_operator=False)
        run = await run_until(c, lambda: calls_of(rt, "handler", "scope_item").count(INNER) and "handler-a" not in pod.work
                              and R.REAP not in c.effects.works)
        await then(c, go)
        go.set()
        await asyncio.wait_for(run, 20)
    asyncio.run(drive())


def _support(d: Path) -> tuple[Any, ...]:
    """What the ledger holds of the tunnel: its support's id, state and networks, and the ports booked."""
    with EventStore(d) as s:
        assert s.verify()
        return (*((x["id"], x["state"], x["nets"]) for x in s.state.get("supports") or ()),
                [x["port"] for x in s.state.get("listeners") or ()])


def test_a_tunnel_outlives_its_makers_row_and_ends_with_the_last_row_behind_it_a_kill_at_any_write_between_included(tmp_path):
    """SI closes while INNER's session works through the tunnel: the proxy goes to the harness and SI's other job ends."""
    d = _tunnel(tmp_path / "live")

    async def kept(c: Any, go: asyncio.Event) -> None:
        with EventStore(d) as s:
            assert LC.ended(TR.coverage_row(s.state, SI) or {}) and not LC.done(TR.coverage_row(s.state, INNER) or {})
        assert _support(d) == (("su-1", "up", {"10.99.6.0/24": "up"}), [8443])
        assert c.exec().carried[TUNNEL].owner == DRIVER and not _log(d, "listener.release", "support.end")
    made = kills(d, tmp_path, lambda: _works_through(d, FakeRuntime(handler_script(CLEAN)[0]), kept), pod=KeptPod)
    over = (("su-1", "ended", {"10.99.6.0/24": "down"}), [])
    assert _support(d) == over and not KeptPod(d).carried
    closed = next(i for i, k in enumerate(made) if "coverage.close" in k.after)
    assert {"pod written", "support.set"} <= {k.after for k in made[closed:]}
    for k in made[closed:]:
        pod = KeptPod(k.dir)
        run_coordinator(coordinator(k.dir, FakeRuntime(handler_script(CLEAN)[0]), pod=pod, wait_for_operator=False))
        assert _support(k.dir) == over and not pod.carried and not pod.work, k.after
        assert [e["port"] for e in _log(k.dir, "listener.release")] == [8443], k.after


def test_the_operators_cancel_of_a_support_ends_its_job_though_a_row_works_through_it_and_says_so_in_the_journal(tmp_path):
    """The cancel of the row that made it ended that row's own work alone."""
    d = _tunnel(tmp_path)

    async def cancels(c: Any, go: asyncio.Event) -> None:
        assert TUNNEL in c.exec().carried
        on_row(d, "cancel", "su-1")
        await eventually(lambda: TUNNEL not in c.exec().carried and _log(d, "listener.release"))
    _works_through(d, FakeRuntime(handler_script(CLEAN)[0]), cancels)
    assert _support(d) == (("su-1", "ended", {"10.99.6.0/24": "up"}), [])
    [end] = _log(d, "support.end")
    assert end["actor"] == "operator"
    [said] = [e["text"] for e in _log(d, "journal") if "su-1" in e["text"]]
    assert TUNNEL in said and "10.99.6.0/24" in said and INNER in said


@pytest.mark.security
@pytest.mark.parametrize("owner", ["the row", "the harness"])
def test_s5_the_windows_end_ends_every_supports_job_whoever_owns_it_and_keeps_the_record_and_its_rows(tmp_path, owner):
    """S5: a tunnel's agent would else go on calling the pod through the closed window. The run has no session at work as
    the window closes, so nothing else of the row's work ends."""
    d = _tunnel(tmp_path, mode="supervised")
    amend_engagement(d, roe=WINDOW)
    for si in (SI, INNER):
        on_row(d, "hold", si)
    pod, clock = KeptPod(d), [T_IN]
    pod.carried[TUNNEL] = pod.carried[TUNNEL]._replace(owner=DRIVER if owner == "the harness" else "handler-a")
    run_coordinator(coordinator(d, FakeRuntime(handler_script(CLEAN)[0]), pod=pod, clock=lambda: clock[0], wait_for_operator=False))
    assert TUNNEL in pod.carried and _support(d)[0][1] == "up"
    clock[0] += timedelta(hours=10)
    run_coordinator(coordinator(d, FakeRuntime(handler_script(CLEAN)[0]), pod=pod, clock=lambda: clock[0], wait_for_operator=False))
    assert not pod.carried and pod.work == {"handler-a": ["job 20270101-200934-000001"]}
    assert _support(d) == (("su-1", "down", {"10.99.6.0/24": "down"}), [8443])


@pytest.mark.parametrize(("back", "waits"), [({"coverage_verdict": "exhausted_transient"}, True), ({}, True), (CLEAN["handback"], False)],
                         ids=["used up", "no verdict", "clean"])
def test_a_row_behind_a_path_that_is_down_hands_back_to_wait_for_it_and_starts_again_once_it_is_up(tmp_path, back, waits):
    """The maker's session goes on all the while. A web application on its host, which no tunnel carries, starts meanwhile."""
    tuned("coordinator.stages.PORT_LOOK_S", 0.05)
    d, web = _tunnel(tmp_path), f"http://{SI}:8080"
    pod, inner = KeptPod(d), iter([handback("no answer", **{k: v for k, v in back.items() if k != "summary"}), CLEAN])
    rt = FakeRuntime(handler_script(lambda call: next(inner) if call["scope_item"] == INNER else CLEAN)[0])
    at_work, go = hold_target(rt, SI), hold_target(rt, INNER)

    def sessions(si: str) -> int:
        return calls_of(rt, "handler", "scope_item").count(si)

    async def drive() -> None:
        c = coordinator(d, rt, pod=pod, wait_for_operator=False)
        run = await run_until(c, lambda: sessions(SI) and sessions(INNER) and _support(d)[0][1:2] == ("up",))
        pod.carry(TUNNEL, ALONE)
        await eventually(lambda: _support(d)[0][1] == "down")
        [told], [maker] = ([e for e in _log(d, "steer") if e["scope_item"] == si] for si in (INNER, SI))
        assert "su-1" in maker["text"] and maker["refs"] == ["pivot-ligolo-chisel"]          # it is told to repair, at once
        assert told["actor"] == "harness" and "su-1" in told["text"] and "10.99.6.0/24" in told["text"] and SI in told["text"]
        go.set()
        seed(c.store, web)
        await eventually(lambda: sessions(web) and len(_log(d, "handler.return")) >= 2)
        await asyncio.sleep(0.3)
        [came] = [e for e in _log(d, "handler.return") if e["scope_item"] == INNER]
        closed = [e for e in _log(d, "coverage.close") if e["scope_item"] == INNER]
        assert sessions(INNER) == 1
        if waits:
            assert not closed and (came["waiting_for"], came["waiting_on"]) == ("support", {"support": ["su-1"]})
            assert came.get("coverage_verdict") is None and came.get("uncarried_verdict") == back.get("coverage_verdict")
        else:
            assert closed and came["coverage_verdict"] == "clean" and not came.get("waiting_for")
        if waits:
            pod.carry(TUNNEL, CARRIES)
            await eventually(lambda: sessions(INNER) == 2)
            assert _support(d)[0][1] == "up"
            first, again = [e for e in _log(d, "handler.spawn") if e["scope_item"] == INNER]
            assert again["producer"] == "again" and again["objective"] == first["objective"]
        at_work.set()
        await asyncio.wait_for(run, 20)
    asyncio.run(drive())
    assert [e["verdict"] for e in _log(d, "coverage.close") if e["scope_item"] == INNER] == ["clean"]
    _support(d)


AGAIN = "20270101-221947-919978"            # the proxy's job after a repair


def _lost(tmp_path: Path, **kw: Any) -> Path:
    """The tunnel's agent went while no run looked. SI, which made it, is closed, and the map holds INNER to be reached."""
    d = _tunnel(tmp_path, **kw)
    with private(d) as s:
        s.apply({"kind": "support.set", "id": "su-1", "job": TUNNEL, "nets": {"10.99.6.0/24": "up"}, "ports": [8443],
                 "stands_on": [SI], "by": SI, "state": "up"})
        s.apply({"kind": "map.upsert_host", "host": INNER, "facts": ["reach=direct|it answered"], "source": "a probe"})
        s.apply({"kind": "coverage.close", "scope_item": SI, "verdict": "clean"})
    KeptPod(d).carry(TUNNEL, ALONE._replace(owner=DRIVER))
    return d


def _mending(pod: KeptPod, mends: bool) -> FakeRuntime:
    """Sessions that close their row clean, but for a repair's: it `mends` the tunnel, starting its proxy anew, or cannot."""
    def answer(call: dict) -> Any:
        call["owner"] = {j: x.owner for j, x in pod.carried.items()}.get(TUNNEL)
        if call["set_aside"] != "repair":
            return CLEAN
        if mends:
            pod.carried.pop(TUNNEL, None)
            pod.carry(AGAIN, CARRIES._replace(owner=call["worker_id"]))
        return handback("the agent is back" if mends else "the host is gone")
    return FakeRuntime(handler_script(answer)[0])


NAMED, ASIDE = "files.corp.test", "web.corp.test"


@pytest.mark.parametrize("at", [{"host": INNER, "hostnames": [NAMED]}, {"host": NAMED, "addresses": [INNER]}], ids=["an address", "a name"])
def test_a_row_known_by_its_name_keeps_the_tunnel_its_host_is_behind_waits_for_it_and_has_it_repaired(tmp_path, at):
    """The map has the host keyed by `at`. The maker's row closes first, so the named row alone keeps the tunnel. ASIDE has an
    address that no tunnel carries beside one that this carries, so it starts while the path is down."""
    tuned("coordinator.stages.PORT_LOOK_S", 0.05)
    d = _tunnel(tmp_path, hosts=(SI, NAMED))
    with private(d) as s:
        s.apply({"kind": "map.upsert_host", **at}, actor="coordinator")
        s.apply({"kind": "map.upsert_host", "host": ASIDE, "addresses": ["10.99.6.4", OTHER]}, actor="coordinator")
    pod = KeptPod(d)
    rt = _mending(pod, True)
    go = hold_target(rt, NAMED)

    def rows(aside: str | None = None) -> list[str]:
        return [x["scope_item"] for x in calls_of(rt, "handler") if x["set_aside"] == aside]

    async def drive() -> None:
        c = coordinator(d, rt, pod=pod, wait_for_operator=False)
        run = await run_until(c, lambda: NAMED in rows() and "handler-a" not in pod.work and R.REAP not in c.effects.works)
        assert LC.ended(TR.coverage_row(c.store.state, SI) or {}) and pod.carried[TUNNEL].owner == DRIVER
        mend = hold_target(rt, SI)
        pod.carry(TUNNEL, ALONE._replace(owner=DRIVER))
        await eventually(lambda: rows("repair") == [SI])
        assert [e["scope_item"] for e in _log(d, "steer")] == [NAMED]
        go.set()
        seed(c.store, ASIDE)
        await eventually(lambda: ASIDE in rows() and len([e for e in _log(d, "handler.return") if e["scope_item"] == NAMED]) == 1)
        await asyncio.sleep(0.3)
        assert rows().count(NAMED) == 1
        mend.set()
        await asyncio.wait_for(run, 20)
    answer = rt.script
    first = iter([handback("no answer", coverage_verdict="exhausted_transient")])
    rt.script = lambda role, call: next(first, None) or answer(role, call) if call["scope_item"] == NAMED else answer(role, call)
    asyncio.run(drive())
    assert rows().count(NAMED) == 2 and rows("repair") == [SI]
    assert [e["nets"] for e in _log(d, "support.set") if e.get("nets")][:3] == [{"10.99.6.0/24": x} for x in ("up", "down", "up")]
    assert _support(d)[0][1] == "ended"


@pytest.mark.parametrize("mends", [True, False], ids=["mended", "given up"])
def test_one_repair_at_a_time_brings_a_path_back_or_two_give_it_up_and_its_rows_go_on_a_kill_at_any_write_between_included(
        tmp_path, mends):
    """The closed row that made the tunnel repairs it, and INNER starts in the pass after. What no repair brings back is let
    go: INNER starts as a row with no route and is told so, and the run ends."""
    d = _lost(tmp_path / "live")

    def run(at: Path) -> tuple[FakeRuntime, KeptPod]:
        pod = KeptPod(at)
        rt = _mending(pod, mends)
        assert run_coordinator(coordinator(at, rt, pod=pod, wait_for_operator=False)) == "done"
        return rt, pod

    def repairs(at: Path) -> list[dict]:
        return [e for e in _log(at, "handler.spawn") if e.get("reason") == "repair"]
    live: list[FakeRuntime] = []
    made = kills(d, tmp_path, lambda: live.append(run(d)[0]), pod=KeptPod)
    assert calls_of(live[0], "handler", "scope_item") == [SI] * (1 if mends else 2) + [INNER]
    assert all(c["owner"] == c["worker_id"] and "su-1" in c["objective"] and TUNNEL in c["objective"]
               for c in calls_of(live[0], "handler")[:-1])
    told = calls_of(live[0], "handler")[-1]["extra"]
    assert ("given up" in told) is not mends
    for at in (d, *(k.dir for k in made)):
        pod = KeptPod(at)
        if at is not d:
            _, pod = run(at)
        which = next((k.after for k in made if k.dir == at), "live")
        assert _support(at)[0][:2] == ("su-1", "ended") and not pod.carried and not pod.work, which
        assert _support(at)[0][2] == ({"10.99.6.0/24": "down"} if mends else {}), which
        assert {e["scope_item"] for e in repairs(at)} == {SI} and not [e for e in _log(at, "gate.open") if e["handler"] != "coordinator"], which
        ended = [e for e in _log(at, "handler.return") if e["scope_item"] == SI and e["seq"] > repairs(at)[0]["seq"] and e["cause"] == "work"]
        assert len(ended) in ((0, 1) if mends else (2,)), which      # none: a session that was cut had mended it
        with EventStore(at) as s:
            reach = RC.recorded(map_host(s.map, INNER))
            assert LC.ended(TR.coverage_row(s.state, INNER) or {}) and reach == RC.Reach("direct" if mends else "unrouted"), which
            inner = s.log.scoped(INNER, ("handler.spawn",)) or {}
            back = [e for e in s.log.events(kinds=("support.set",)) if e["seq"] < inner["seq"] and e.get("nets") is not None][-1]
            assert back["nets"] == ({"10.99.6.0/24": "up"} if mends else {}), which


@pytest.mark.parametrize("word", ["hold", "defer", "cancel", "parked"])
def test_a_row_that_cannot_take_it_hands_the_repair_on_to_the_oldest_row_that_waits_whose_own_stage_goes_on_waiting(tmp_path, word):
    """INNER had handed back to wait for the path; its own stage runs again after the repair, behind the first stage of the
    other row, which no session has worked."""
    second = "10.99.6.4"
    d = lab(tmp_path, hosts=(SI, INNER, second), mode="supervised")
    with private(d) as s:
        seed(s, SI, INNER, second)
        spawn(s, SI, worker_id="worker:handler-a")
        if word == "parked":
            open_gate(s, SI, "state-change", "restart the service")
        ret(s, SI, summary="mapped", ending="parked" if word == "parked" else "handback")
        s.apply({"kind": "support.set", "id": "su-1", "job": TUNNEL, "nets": {"10.99.6.0/24": "down"}, "ports": [8443],
                 "stands_on": [SI], "by": SI, "state": "down"})
        spawn(s, INNER, objective="read the share", worker_id="worker:handler-b")
        ret(s, INNER, summary="no answer", ending="handback", coverage_verdict="exhausted_transient", work_calls=2)
        assert next(h for h in s.state["handlers"] if h["scope_item"] == INNER)["waiting_on"] == {"support": ["su-1"]}
    if word != "parked":
        on_row(d, word, SI)
    pod = KeptPod(d)
    pod.carry(TUNNEL, ALONE)
    rt = _mending(pod, True)

    async def drive() -> None:                 # a run that waits for the operator: another ends at the parked row's gate
        run = await run_until(coordinator(d, rt, pod=pod), lambda: len(calls_of(rt, "handler")) >= 3)
        run.cancel()
        await asyncio.gather(run, return_exceptions=True)
    asyncio.run(drive())
    assert [(c["scope_item"], c["set_aside"]) for c in calls_of(rt, "handler")[:3]] == [(INNER, "repair"), (second, None), (INNER, None)]
    first, _, own = calls_of(rt, "handler")[:3]
    assert first["owner"] == first["worker_id"] and own["objective"] == "read the share"
    assert [e["by"] for e in _log(d, "support.set") if e.get("by")] == [SI, INNER]


@pytest.mark.security
def test_i4_a_repair_alone_takes_a_supports_job_from_the_harness(tmp_path):
    """I4: any other session that could end the tunnel would cut off the rows that are worked through it."""
    tuned("coordinator.stages.PORT_LOOK_S", 0.05)
    d = _lost(tmp_path, hosts=(SI, INNER, OTHER))
    pod = KeptPod(d)
    pod.carry(TUNNEL, CARRIES._replace(owner=DRIVER))
    rt = _mending(pod, True)
    go = hold_target(rt, INNER)

    async def drive() -> None:
        c = coordinator(d, rt, pod=pod, wait_for_operator=False)
        run = await run_until(c, lambda: {INNER, OTHER} <= set(calls_of(rt, "handler", "scope_item")) and _log(d, "coverage.close")[1:])
        assert pod.carried[TUNNEL].owner == DRIVER and [x["owner"] for x in calls_of(rt, "handler") if x["scope_item"] == OTHER] == [DRIVER]
        pod.carry(TUNNEL, ALONE._replace(owner=DRIVER))
        await eventually(lambda: calls_of(rt, "handler")[-1]["set_aside"] == "repair" and AGAIN in pod.carried)
        assert calls_of(rt, "handler")[-1]["owner"] == calls_of(rt, "handler")[-1]["worker_id"]
        go.set()
        await asyncio.wait_for(run, 20)
    asyncio.run(drive())


def test_a_look_that_fails_holds_no_reap_back_and_the_reap_spares_what_a_support_of_other_rows_names(tmp_path):
    """The pod stops telling once SI's session began: the support is on record by then."""
    d = _tunnel(tmp_path)
    pod, rt = KeptPod(d), FakeRuntime(handler_script(CLEAN)[0])
    run_worker = rt.run_worker

    async def blind(*a: Any, **kw: Any) -> Any:
        pod.unreadable = True
        return await run_worker(*a, **kw)
    rt.run_worker = blind                                           # type: ignore[method-assign]

    async def kept(c: Any, go: asyncio.Event) -> None:
        assert pod.unreadable and pod.carried[TUNNEL].owner == DRIVER
        pod.unreadable = False
    _works_through(d, rt, kept, pod)
    assert _support(d)[0][1] == "ended" and not pod.carried


def test_the_loop_alone_stops_a_work_or_ends_pod_work():
    """What stops a work and what a row gave up are each asked at one place, so no second path can race it."""
    sites = [(node.func.attr, path.name) for path in sorted((SRC / "coordinator").glob("*.py"))
             for node in ast.walk(ast.parse(path.read_text(), str(path)))
             if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in ("stop", "reap")
             and isinstance(node.func.value, ast.Attribute) and node.func.value.attr == "effects"]
    assert sorted(sites) == [("reap", "loop.py"), ("stop", "loop.py")]


def test_what_failed_is_tried_at_each_look_ten_times_then_every_half_hour_by_the_one_clock(monkeypatch):
    """`Effects.due`: a key is due `CUT_TRIES` times, then once each `RECUT_S` seconds,
    and each key is counted on its own."""
    now = [1000.0]
    monkeypatch.setattr(R.time, "monotonic", lambda: now[0])
    e = R.Effects(None, lambda _m: None, lambda: 0)          # pyright: ignore[reportArgumentType]
    for n in range(DV.CUT_TRIES):
        assert e.due("handler-1", DV.CUT_TRIES, DV.RECUT_S) and e.count("handler-1") == n + 1
    assert not e.due("handler-1", DV.CUT_TRIES, DV.RECUT_S) and e.due("handler-2", DV.CUT_TRIES, DV.RECUT_S)
    now[0] += DV.RECUT_S
    assert e.due("handler-1", DV.CUT_TRIES, DV.RECUT_S)


def test_no_cut_stops_a_reap_in_flight_and_the_runs_drain_waits_for_it(tmp_path):
    """`stop now` is read while a reap waits for the pod: what that reap ends must still be recorded."""
    d = _held_beside(tmp_path)

    async def go() -> None:
        c = coordinator(d, FakeRuntime(handler_script(CLEAN)[0]), pod=KeptPod(d))
        done = asyncio.Event()
        loop = asyncio.get_running_loop()

        def slow() -> list[str]:
            asyncio.run_coroutine_threadsafe(done.wait(), loop).result(10)
            return ["session revshell"]
        ended: list[list[str]] = []
        c.effects.reap(slow, lambda w: ended.append(w.task.result()))
        c.apply({"kind": "run.stop", "why": "stop", "now": True})
        c._drain = c._draining(L.End("stopped", "stop"))
        drain = asyncio.create_task(c.drain())
        await asyncio.sleep(0.1)
        assert not drain.done() and "reap" not in c.workers
        done.set()
        await asyncio.wait_for(drain, 5)
        assert ended == [["session revshell"]]
        c.close()
    asyncio.run(go())
