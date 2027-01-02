"""A coverage row's pod work across its handler sessions: what a session's end reaps and what the next session takes
over (the exec service faked), and end to end on a local pod (this host's sh, a private tmux server, real job
processes)."""
import shutil

import pytest
from fixtures.pod import FakePod, local_pod
from fixtures.runtime import (
    ending,
    fake_hub,  # noqa: F401  (autouse: run_worker serves its MCP from an in-memory hub)
    run_worker,
    runtime_over,
    serve_pod,
    serve_script,
)

from magi.exec.service import ExecError
from magi.mcp.worker import DRIVER
from magi.runtime import turnloop, worker_run
from magi.state import EventStore
from magi.state.supports import Job

JOB = "job 20260101-000000-abcdef"
EARLIER = "handler-earlier"


def test_a_worker_that_cannot_be_resumed_reaps_its_pod_jobs_but_a_resumable_one_keeps_them(monkeypatch, tmp_path):
    """A session that ends for good (error, refusal, retire, crash) has its pod jobs/sessions reaped by owner; one that
    hands back or parks may be resumed under the same worker id (revise, steer, gate) and keeps them."""
    d, rt = runtime_over(tmp_path)
    pod = serve_pod(monkeypatch, FakePod())
    serve_script(rt)
    for status in ("handback", "parked", "no_handback"):
        monkeypatch.setattr(turnloop.TurnLoop, "run", ending(status))
        run_worker(rt, d, worker_id=f"reviewer-{status}")
    assert pod.reaped == []                                        # resumable: its jobs wait for the resume
    monkeypatch.setattr(turnloop.TurnLoop, "run", ending("error"))
    run_worker(rt, d, worker_id="reviewer-error")
    assert pod.reaped == [("reviewer-error",)]
    monkeypatch.setattr(turnloop.TurnLoop, "run", ending("handback", retire_why="context"))   # a retired session is never resumed
    run_worker(rt, d, worker_id="reviewer-retired")
    assert pod.reaped == [("reviewer-error",), ("reviewer-retired",)]


def test_a_rows_handler_session_keeps_its_pod_work_at_every_ending_and_takes_over_before_its_first_prompt(
        monkeypatch, tmp_path):
    """A `takes_over` session reaps nothing at its end and takes the earlier sessions' work before its first prompt;
    a failed take-over is a status line and a hook naming nobody makes no pod call."""
    d, rt = runtime_over(tmp_path)
    pod = serve_pod(monkeypatch, FakePod(moved=[(JOB, EARLIER), ("session revshell", EARLIER)]))
    serve_script(rt)
    firsts: list[str] = []
    asked: list[tuple[str, str | None]] = []

    def hook(wid):                                  # in a run: the coordinator's `stages.earlier_handlers`
        asked.append((wid, (EventStore(d).runs.session_for_worker(wid) or {}).get("status")))
        return [EARLIER]

    def handler(**kw):
        return run_worker(rt, d, "handler", scope_item="10.0.0.5", **kw)

    line = worker_run.TAKEN_OVER.format(items=f"{JOB}, session revshell", readers="session_read, job_tail")
    endings = (("handback", None), ("retired", "context"), ("error", None))
    for status, why in endings:
        monkeypatch.setattr(turnloop.TurnLoop, "run", ending(status, why, firsts=firsts))
        r = handler(takes_over=hook)
        assert any(e.kind == "status" and JOB in e.text and "session revshell" in e.text for e in r.events), status
        assert line in firsts[-1], status
    assert pod.reaped == []                         # no ending reaped the row's work
    assert [st for _, st in asked] == ["working"] * len(endings) and len({w for w, _ in asked}) == len(endings)
    assert pod.took == [([EARLIER], w) for w, _ in asked]
    pod.broken = True
    monkeypatch.setattr(turnloop.TurnLoop, "run", ending("handback", firsts=firsts))
    r = handler(takes_over=hook)
    assert r.status == "handback" and line not in firsts[-1]
    assert any(e.kind == "status" and "pod gone" in e.text for e in r.events)
    pod.broken = False
    handler(takes_over=lambda wid: [])
    assert len(pod.took) == len(endings) and line not in firsts[-1]     # nobody named: no pod call
    tunnel, other = "20270101-200934-6770ad", "20270101-200934-000001"
    pod.carried = {j: Job(DRIVER) for j in (tunnel, other)}
    r = handler(takes_over=lambda wid: [], takes_jobs=([DRIVER], [tunnel]))                 # a repair's
    assert pod.carried[tunnel].owner == r.worker_id and pod.carried[other].owner == DRIVER
    assert tunnel in firsts[-1] and len(pod.took) == len(endings)


# ---------------------------------------------------------------- end to end on a local pod


_needs_local_pod = pytest.mark.skipif(
    not all(shutil.which(t) for t in ("tmux", "flock", "setsid", "pkill")),
    reason="the local pod needs tmux, flock, setsid and pkill")


@pytest.mark.security
@_needs_local_pod
def test_i4_a_closed_rows_support_is_no_workers_to_end_and_its_end_by_its_id_touches_no_terminal(monkeypatch, tmp_path):
    """I4: once the harness took the job over, neither its maker nor another worker ends it. The harness ends it by its id,
    every process of it, and nothing else of its maker's; the operator's job is his though its id is named."""
    pod = local_pod(monkeypatch, tmp_path)
    svc, ws = pod.exec(), pod.workspace
    try:
        tunnel, other, his = (svc.job_start("timeout 300 sleep 300", cwd=ws, worker_id=w) for w in ("handler-a", "handler-a", "operator"))
        svc.session_open("shell-a", cwd=ws, worker_id="handler-a")
        assert svc.take_over(["handler-a"], DRIVER, jobs=[tunnel, his]) == [(f"job {tunnel}", "handler-a")]
        for who in ("handler-a", "handler-b"):
            with pytest.raises(ExecError, match="owned by"):
                svc.job_kill(tunnel, worker_id=who)
        assert pod.job_running(tunnel) and svc.reap_jobs() == []
        assert svc.reap_jobs(tunnel, his) == [f"job {tunnel}"] and not pod.job_running(tunnel)
        assert pod.job_running(other) and pod.job_running(his) and pod.has_session("shell-a")
    finally:
        pod.close()


@_needs_local_pod
def test_a_reap_of_the_unkept_ends_every_other_workers_jobs_and_shells_and_spares_the_named_jobs_and_the_operators(
        monkeypatch, tmp_path):
    """`ExecService.reap_unkept`, sent at a run's start, spares the operator, the kept workers, the named jobs and a job
    under no owner marker; each thing it ends is recorded under its owner's id."""
    import os

    pod = local_pod(monkeypatch, tmp_path)
    records: list = []
    svc, ws = pod.exec(on_record=records.append), pod.workspace
    try:
        kept = svc.job_start("sleep 300", cwd=ws, worker_id="handler-a1")
        svc.session_open("revshell", cwd=ws, worker_id="handler-a1")
        helper = svc.job_start("sleep 300", cwd=ws, worker_id="generator-a")
        pipeline = svc.job_start("sleep 300", cwd=ws, worker_id="scout-a")
        scouts = svc.job_start("sleep 300", cwd=ws, worker_id="scout-a")
        svc.session_open("scan", cwd=ws, worker_id="scout-a")
        stray = svc.job_start("sleep 300", cwd=ws, worker_id="handler-gone")
        ops = svc.job_start("sleep 300", cwd=ws, worker_id="operator")
        svc.session_open("ops", cwd=ws, worker_id="operator")
        unowned = svc.job_start("sleep 300", cwd=ws, worker_id="handler-gone")
        os.remove(pod.jobs / f"{unowned}.owner")
        ended = svc.reap_unkept(["handler-a1"], [pipeline])
        assert sorted(ended) == sorted([f"job {helper}", f"job {scouts}", f"job {stray}", "session scan"])
        assert all(pod.job_running(j) for j in (kept, pipeline, ops, unowned))
        assert pod.has_session("revshell") and pod.has_session("ops") and not pod.has_session("scan")
        assert not any(pod.job_running(j) for j in (helper, scouts, stray))
        assert sorted((r.summary, r.worker_id) for r in records if r.tool == "reap") == sorted(
            [(f"job {helper}", "generator-a"), (f"job {scouts}", "scout-a"), (f"job {stray}", "handler-gone"),
             ("session scan", "scout-a")])
    finally:
        pod.close()
