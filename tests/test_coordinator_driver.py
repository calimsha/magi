"""The harness's run of pipelines (`coordinator/driver.py`, ADR-0036): the driver takes over the job of a run its
session left and follows every started run to its end or its bounds."""
import asyncio
import copy
import time
from types import SimpleNamespace
from typing import Any, cast

import pytest
from fixtures.autoingest import ROW, Worker

from magi.coordinator import driver as DV
from magi.coordinator.reconcile import Effects
from magi.mcp.recording import ran
from magi.mcp.worker import DRIVER

SEED = "10.0.0.0/24"


def runs(w: Worker) -> list[tuple]:
    return [(e["pipeline"], e["status"], e["job"], e["exit"], e["actor"]) for e in w.st.log.events(kinds=("pipeline.run",))]


def started(w: Worker, command: str) -> str:
    jid = w.call("job_start", command=command).strip()
    assert ran(w.ctx, "int-sweep", SEED, "started", job=jid) is None
    return jid


def driver_of(w: Worker) -> Worker:
    """A context of the driver on `w`'s pod and ledger, `w`'s session ended resumable."""
    w.st.runs.upsert_session(worker_id=w.ctx.worker_id, role="scout", binding="b", session_id="x", status="handback",
                             scope_item=ROW)
    d = copy.copy(w)
    d._start(w.st, DRIVER, "scout")
    return d


def coordinator_of(w: Worker, tmp_path, monkeypatch) -> Any:
    """A coordinator stand-in for the driver over `w`'s pod and ledger, with real `Effects` and a fresh `DRIVER`
    context for each `worker_context` call."""
    def context(*_a, **_k):
        fresh = copy.copy(w)
        fresh._start(w.st, DRIVER, "scout")
        return fresh.ctx
    monkeypatch.setattr(DV, "worker_context", context)
    return SimpleNamespace(store=w.st, cfg={}, eng=None, work=None, owner=None, eng_dir=tmp_path, pod_container="x",
                           rt=SimpleNamespace(skills=None, client=None), stop_reason=None, roe_hold=lambda: None,
                           log=lambda m: None, effects=Effects(cast(Any, None), lambda m: None, lambda: 0),
                           journal=lambda category, text, *, scope_item=None: w.st.apply(
                               {"kind": "journal", "category": category, "text": text, "scope_item": scope_item},
                               actor="coordinator"))


def test_the_driver_takes_over_a_run_its_session_left_and_its_wait_records_the_end_once(tmp_path, monkeypatch):
    w = Worker(tmp_path, monkeypatch, "scout", scope=(f"cidr {SEED}",))
    jid = started(w, "for i in $(seq 300); do [ -e go ] && break; sleep 0.1; done; exit 4")
    d = driver_of(w)
    assert DV.adopt(d.ctx, jid) == DV.MINE and w.ctx.exec.job_owner(jid) == DRIVER
    assert DV.adopt(d.ctx, jid) == DV.MINE                                           # its own now: nothing moves again
    (w.ws / "go").touch()
    w.call("job_wait", job_id=jid, max_seconds=30)                                   # the cut session's wait records nothing
    assert [r[1] for r in runs(w)] == ["started"]
    d.call("job_wait", job_id=jid, max_seconds=30)
    assert runs(w)[-1] == ("int-sweep", "ended", jid, 4, "coordinator")


def test_the_driver_takes_over_the_pipelines_job_alone_and_the_scout_keeps_the_rest_of_its_pod_work(
        tmp_path, monkeypatch):
    """The scout's resumed session still drives its pane and kills its own job, and its reap leaves the pipeline's."""
    w = Worker(tmp_path, monkeypatch, "scout", scope=(f"cidr {SEED}",))
    svc, scout = w.ctx.exec, w.ctx.worker_id
    try:
        run, other = started(w, "sleep 30"), w.call("job_start", command="sleep 30").strip()
        svc.session_open("notes", worker_id=scout)
        assert DV.adopt(driver_of(w).ctx, run) == DV.MINE
        assert svc.job_owner(run) == DRIVER and svc.job_owner(other) == scout
        svc.session_send("notes", "echo kept", worker_id=scout)                     # the scout's own pane, refused to none
        assert svc.job_kill(other, worker_id=scout)
        assert svc.reap_owner(scout) == ["session notes"] and w.pod.job_running(run)
    finally:
        w.pod.close()


def test_a_job_that_ended_while_nobody_waited_is_the_drivers_too_and_a_working_session_keeps_its_run(tmp_path, monkeypatch):
    w = Worker(tmp_path, monkeypatch, "scout", scope=(f"cidr {SEED}",))
    done = started(w, "exit 0")
    while w.ctx.exec.job_status(done)[0] == "running":
        time.sleep(0.05)
    d = driver_of(w)
    assert DV.adopt(d.ctx, done) == DV.MINE
    d.call("job_wait", job_id=done, max_seconds=30)
    assert [(r[1], r[3]) for r in runs(w)] == [("started", None), ("ended", 0)]

    live = Worker(tmp_path / "b", monkeypatch, "scout", scope=(f"cidr {SEED}",))
    jid = started(live, "sleep 30")
    other = copy.copy(live)
    other._start(live.st, DRIVER, "scout")                    # the owner's session is still working: it is left to it
    assert DV.adopt(other.ctx, jid) == DV.BUSY and live.ctx.exec.job_owner(jid) == "scout-1"
    assert DV.adopt(other.ctx, "20260101-000000-abcdef") == DV.LOST        # a job the pod holds none of


CHATTER = "while :; do echo found; sleep 0.05; done"          # a scan a target keeps feeding: it is never quiet


@pytest.mark.security
def test_o5_a_pipelines_job_that_never_ends_is_cut_at_its_wall_time_and_told_as_a_quiet_one(tmp_path, monkeypatch):
    """O5: a job past `coordinator.pipeline_wall_seconds` is ended, recorded with why and journaled on its row."""
    monkeypatch.setattr(DV, "WAIT_S", 0.2)
    w = Worker(tmp_path, monkeypatch, "scout", scope=(f"cidr {SEED}",))
    try:
        jid = started(w, CHATTER)
        driver_of(w)
        c = coordinator_of(w, tmp_path, monkeypatch)
        c.operator_stopped, c.cfg = (lambda: False), {"coordinator": {"pipeline_wall_seconds": 1}}
        [(run, _)] = DV.started_jobs(c)

        async def followed() -> str:
            return await asyncio.wait_for(asyncio.shield(DV.follow(c, run, jid, ROW)), 20)
        assert asyncio.run(followed()) == DV.ENDED
        end = w.st.log.events(kinds=("pipeline.run",))[-1]
        assert end["status"] == "ended" and "pipeline_wall_seconds" in end["reason"] and not w.pod.job_running(jid)
        [told] = [e for e in w.st.log.events(kinds=("journal",)) if jid in e["text"]]
        assert told["scope_item"] == ROW and "coordinator.pipeline_wall_seconds: the harness ended it" in told["text"]
    finally:
        w.pod.close()


@pytest.mark.security
def test_o5_a_job_that_outlives_its_kills_holds_neither_its_census_nor_the_runs_end(tmp_path, monkeypatch):
    """O5: past `CUT_TRIES` kills its follow ends, the run still recorded started, the row's journal asks for a hand
    kill, and nothing waits for it."""
    monkeypatch.setattr(DV, "WAIT_S", 0.05)
    monkeypatch.setattr(DV, "CUT_TRIES", 3)
    w = Worker(tmp_path, monkeypatch, "scout", scope=(f"cidr {SEED}",))
    try:
        jid = started(w, CHATTER)
        driver_of(w)
        c = coordinator_of(w, tmp_path, monkeypatch)
        c.operator_stopped, c.cfg = (lambda: False), {"coordinator": {"pipeline_wall_seconds": 1}}
        monkeypatch.setattr(type(w.ctx.exec), "job_kill", lambda self, jid, *, worker_id="operator": False)
        [(run, _)] = DV.started_jobs(c)

        async def followed() -> tuple[str, bool]:
            assert DV.driving(c)
            how = await asyncio.wait_for(asyncio.shield(DV.follow(c, run, jid, ROW)), 20)
            DV.sweep(c)                                       # a later look follows it again
            return how, DV.driving(c)
        assert asyncio.run(followed()) == (DV.LEFT, False)
        assert runs(w)[-1][1] == "started" and w.pod.job_running(jid)
        told = [e["text"] for e in w.st.log.events(kinds=("journal",)) if jid in e["text"]]
        assert len(told) == 2 and "hand kill" in told[-1]
    finally:
        w.pod.close()
