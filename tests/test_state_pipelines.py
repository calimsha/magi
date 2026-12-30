"""The runs of the pipelines (`pipeline.run`, `state/fold/pipelines.py`): what `pipeline_start` records of a
start, the end the auto-ingest records for the job's own session, and the kills refused while a pipeline's job runs."""
import copy
import subprocess

import pytest
from fixtures.autoingest import ROW, Worker, nmap_xml
from fixtures.ledger_seed import spawn
from fixtures.pipelines import JobPod, inventory, scout
from fixtures.pod import needs
from fixtures.scope import scope_check
from fixtures.worker import caller, mcp_over, refused_text, tool_text

from magi.exec.pipelines import Policy, resolve_seed, seeds
from magi.exec.service import ExecError
from magi.mcp import run_left
from magi.mcp import tools_pipelines as TP
from magi.mcp.recording import ran
from magi.state import EventStore
from magi.state import pipeline_runs as RN
from magi.state import rows as RW
from magi.state import scanned as SC

SEED = "*.acme.test"


def runs(s: EventStore) -> list[tuple]:
    """Each run the ledger of `s` records, oldest first: its status, pipeline, seed, job, exit code, row and actor."""
    return [(e["status"], e["pipeline"], e["seed"], e["job"], e["exit"], e["scope_item"], e["actor"])
            for e in s.log.events(kinds=("pipeline.run",))]


def test_each_seed_resolves_to_the_name_seeds_lists_it_by():
    sc = scope_check("domain *.acme.test", "host www.other.test", "cidr 10.0.0.0/24", "host 10.0.1.5")
    listed = seeds(sc)
    assert len(listed) == 4 and [resolve_seed(sc, s).listed for s in listed] == listed
    assert resolve_seed(sc, "ACME.test").listed == SEED and resolve_seed(sc, "10.0.1.5").listed == "10.0.1.5/32"


def test_a_start_records_its_run_started_with_its_job_on_the_seed_as_seeds_lists_it(tmp_path):
    pod, ctx = JobPod(), scout(tmp_path, Policy())
    inventory(ctx.store, "www.acme.test", resolves_to=["10.0.0.5"], sources=["dnsx"])
    text = tool_text(caller(mcp_over(ctx, pod))("pipeline_start", pipeline="ext-ports", seed="acme.test"))
    assert "job j1" in text
    assert runs(ctx.store) == [("started", "ext-ports", SEED, "j1", None, SEED, "worker:scout-1")]
    st = ctx.store.state
    assert RN.job(st, "j1") == RN.get(st, SEED, "ext-ports") is not None and RN.of(st, "h1") == {}


def test_a_start_on_no_input_records_its_run_empty_and_a_start_refused_otherwise_records_none(tmp_path):
    pod, ctx = JobPod(), scout(tmp_path, Policy())
    call = caller(mcp_over(ctx, pod))
    assert "no input" in refused_text(call("pipeline_start", pipeline="ext-ports", seed=SEED))
    assert "brute_force: off" in refused_text(call("pipeline_start", pipeline="ext-brute", seed=SEED))
    assert "no scope.in entry" in refused_text(call("pipeline_start", pipeline="ext-web", seed="evil.example.org"))
    assert runs(ctx.store) == [("empty", "ext-ports", SEED, None, None, SEED, "worker:scout-1")] and pod.jobs == []


def test_the_end_of_a_started_runs_job_records_the_run_ended_with_its_exit_code(tmp_path, monkeypatch):
    w = Worker(tmp_path, monkeypatch, "scout", scope=("cidr 10.0.0.0/24",))
    jid = w.call("job_start", command="exit 3").strip()
    other = w.call("job_start", command="true").strip()
    assert ran(w.ctx, "int-sweep", "10.0.0.0/24", "started", job=jid) is None       # as `pipeline_start` records it
    waited = {job: w.call("job_wait", job_id=job, max_seconds=30) for job in (jid, other)}
    assert runs(w.st) == [("started", "int-sweep", "10.0.0.0/24", jid, None, ROW, "worker:scout-1"),
                          ("ended", "int-sweep", "10.0.0.0/24", jid, 3, ROW, "worker:scout-1")]
    assert "int-sweep on 10.0.0.0/24 ended with exit 3" in waited[jid]
    assert "`pipeline_start` runs it again" in waited[jid] and "ended with" not in waited[other]
    for pod, at in ((w.ctx.exec, "sh"), (run_left, "read")):         # a first look at what the job left that fails
        out, before = f"{w.ws}/recon/{at}", len(runs(w.st))
        jid = w.call("job_start", command=f"mkdir -p {out} && echo '{nmap_xml('10.0.0.5')}' > {out}/sweep.xml").strip()
        assert ran(w.ctx, "int-sweep", "10.0.0.0/24", "started", job=jid, path=out) is None
        look, failed = getattr(pod, at), []

        def looks(*given, look=look, failed=failed, **kw):
            if not failed and (look.__name__ == "read" or f"{w.ws}/recon" in list(kw.get("args") or ())):
                failed.append(given)
                raise ExecError("the pod went away")
            return look(*given, **kw)
        monkeypatch.setattr(pod, at, looks)
        ends = []
        for _ in range(3):
            w.call("job_wait", job_id=jid, max_seconds=30)
            ends.append([(r[0], r[4]) for r in runs(w.st)[before + 1:]])
        assert len(failed) == 1 and ends == [[], [("ended", 0)], [("ended", 0)]]
    assert [h["host"] for h in RW.hosts(w.st.map)] == ["10.0.0.5"]


def test_what_a_run_leaves_is_recorded_as_its_own_whichever_job_beside_it_ends_first(tmp_path, monkeypatch):
    """A list of URLs is selected once: read by another job first, its addresses would be no run's, which the check of the
    archived addresses and the list of hosts do not read."""
    w = Worker(tmp_path, monkeypatch, "scout", scope=("host www.acme.test",))
    out, over = f"{w.ws}/recon/ext-archive-x", w.ws / "over"
    beside = w.call("job_start", command=f"until [ -e {over} ]; do sleep 0.05; done").strip()
    jid = w.call("job_start", command=f"mkdir -p {out} && echo https://www.acme.test/.env > {out}/urls.txt && touch {over}").strip()
    assert ran(w.ctx, "ext-archive", "www.acme.test", "started", job=jid, path=out) is None
    for job in (beside, jid):
        w.call("job_wait", job_id=job, max_seconds=30)
    assert [(h, f["what"], f["run"]) for h, facts in SC.facts(w.st.map).items() for f in facts if "://" in f["what"]] == [
        ("www.acme.test", "https://www.acme.test/.env", "ext-archive")]


def test_a_wait_on_a_started_runs_job_by_another_worker_records_no_end(tmp_path, monkeypatch):
    w = Worker(tmp_path, monkeypatch)
    jid = w.call("job_start", command="true").strip()
    assert ran(w.ctx, "int-sweep", "10.0.0.0/24", "started", job=jid) is None
    w.successor("w2").call("job_wait", job_id=jid, max_seconds=30)
    assert [r[0] for r in runs(w.st)] == ["started"]


def started(w: Worker, command: str) -> str:
    """A job of `w`'s session that `pipeline_start` would have started as the int-sweep run on 10.0.0.0/24, recorded so."""
    jid = w.call("job_start", command=command).strip()
    assert ran(w.ctx, "int-sweep", "10.0.0.0/24", "started", job=jid) is None
    return jid


def test_a_start_whose_run_a_session_holds_starts_nothing_and_takes_nothing_over(tmp_path, monkeypatch):
    """`pipeline_start` never starts such a run again or moves its job to the caller: a run changes owner in the
    driver alone."""
    w = Worker(tmp_path, monkeypatch, "scout", scope=("cidr 10.0.0.0/24",), row="10.0.0.0/24")
    jid = started(w, "sleep 30")
    assert "it is yours" in w.call("pipeline_start", pipeline="int-sweep", seed="10.0.0.0/24")
    with monkeypatch.context() as m:
        def silent(_jid):
            raise ExecError("the pod did not answer")
        m.setattr(w.ctx.exec, "job_status", silent)
        assert "did not answer" in w.call("pipeline_start", pipeline="int-sweep", seed="10.0.0.0/24")
        assert TP.job_running(w.ctx.exec, jid)                                      # and its part of the rate stays held
    nxt = w.next_scout("scout-2")
    refusal = refused_text(nxt._call("pipeline_start", pipeline="int-sweep", seed="10.0.0.0/24"))
    assert jid in refusal and "No second run" in refusal and w.ctx.exec.job_owner(jid) == "scout-1"
    assert [r[0] for r in runs(w.st)] == ["started"]


def test_a_pipelines_job_is_never_read_as_stalled_and_a_scout_cannot_kill_it_where_any_other_quiet_job_is(
        tmp_path, monkeypatch):
    """nuclei prints only what it finds and can be silent for an hour, so a quiet pipeline job is reported as
    running; the operator can still kill it."""
    monkeypatch.setattr("magi.mcp.tools_exec.JOB_STALLED_S", 0.0)               # any silence is a stall
    w = Worker(tmp_path, monkeypatch, "scout", scope=("cidr 10.0.0.0/24",))
    plain, run = w.call("job_start", command="sleep 60").strip(), started(w, "sleep 60")
    assert "stalled" in w.call("job_wait", job_id=plain, max_seconds=1)             # any other quiet job is still
    assert "job_kill it" in w.call("job_wait", job_id=plain, max_seconds=1)
    w.ctx.pipeline_jobs[run] = ""                                                   # as `pipeline_start` registers it
    text = w.call("job_wait", job_id=run, max_seconds=1)
    assert "running, started" in text and "stalled" not in text and "job_kill" not in text, text
    assert "a pipeline's run" in refused_text(w._call("job_kill", job_id=run))
    assert w.ctx.exec.job_status(run)[0] == "running"
    assert w.ctx.exec.job_kill(run, worker_id="operator") is True
    assert w.call("job_kill", job_id=plain) == "killed"                              # a scout's own other job


def test_a_later_session_of_the_worker_whose_pipeline_runs_never_reads_it_stalled_and_is_refused_its_kill(
        tmp_path, monkeypatch):
    """That a job is a pipeline's is recorded in the ledger, so the guard holds in every session of the worker."""
    monkeypatch.setattr("magi.mcp.tools_exec.JOB_STALLED_S", 0.0)               # any silence is a stall
    w = Worker(tmp_path, monkeypatch, "scout", scope=("cidr 10.0.0.0/24",), row="10.0.0.0/24")
    run = started(w, "sleep 60")
    later = copy.copy(w)
    later._start(w.st, w.ctx.worker_id, "scout")                                # the worker's next session
    assert "it is yours" in later.call("pipeline_start", pipeline="int-sweep", seed="10.0.0.0/24")
    text = later.call("job_wait", job_id=run, max_seconds=1)
    assert "running, started" in text and "stalled" not in text and "job_kill" not in text, text
    assert "a pipeline's run" in refused_text(later._call("job_kill", job_id=run))
    assert w.ctx.exec.job_status(run)[0] == "running"
    assert w.ctx.exec.job_kill(run, worker_id="operator") is True


def _pids(pattern: str) -> list[int]:
    """The ids of the processes whose command line holds `pattern`, as pgrep -f finds them."""
    return [int(p) for p in subprocess.run(["pgrep", "-f", pattern], capture_output=True, text=True,
                                           check=False).stdout.split()]


def _passes(w: Worker, tool: str, **arguments) -> str:
    text = w.call(tool, **arguments)
    assert not text.startswith("REFUSED"), (arguments, text)
    return text


@pytest.mark.security
@needs("pgrep", "ps")
def test_a_kill_that_may_reach_a_pipelines_job_is_refused_on_every_route_the_line_checks_read(tmp_path, monkeypatch):
    """By pattern, name, pid, process group, `-1` or an untraced target, from exec, job_start, a `-c` line, a
    script or a session line."""
    w = Worker(tmp_path, monkeypatch, "scout", scope=("cidr 10.0.0.0/24",))
    run = started(w, "sleep 61")
    leader = int((w.pod.jobs / f"{run}.pid").read_text())
    sleeper = next(p for p in _pids("sleep 61") if p != leader)
    w.call("write_file", path="stop.sh", content="#!/bin/sh\npkill -f 'sleep 61'\n")
    lines = ["pkill -f 'sleep 61'", "pkill sleep", "killall -9 sleep", f"kill -9 {sleeper}", f"kill {leader}",
             f"kill -TERM -- -{leader}", "kill -9 -1", "kill $PID", "pgrep sleep | xargs kill",
             f"P={sleeper}; kill -KILL $P", "bash -c 'pkill -f \"sleep 61\"'", "sh stop.sh"]
    for line in lines:
        assert f"job {run} is a pipeline's run" in refused_text(w._call("exec", command=line,
                                                                         cwd=w.pod.workspace)), line
    assert f"job {run} is a pipeline's run" in refused_text(w._call("job_start", command="pkill sleep",
                                                                     cwd=w.pod.workspace))
    spawn(w.st, w.row, worker_id="worker:w1")
    handler = copy.copy(w)                               # the row's handler on the same pod, served the session tools
    handler._start(w.st, "w1", "handler")
    handler.call("session_open", name="s1", cwd=w.pod.workspace)
    assert f"job {run} is a pipeline's run" in refused_text(handler._call("session_send", name="s1",
                                                                           text=f"kill -9 {sleeper}"))
    assert w.ctx.exec.job_status(run)[0] == "running" and sleeper in _pids("sleep 61")
    assert w.ctx.exec.job_kill(run, worker_id="operator") is True


@needs("pgrep", "ps")
def test_a_kill_an_option_narrows_or_a_runner_hands_its_items_is_refused_as_the_wider_one_is(tmp_path, monkeypatch):
    """I4: a signaller's selection is read as a superset of its own, so a narrowing option or a runner's
    placeholder does not make a kill pass."""
    w = Worker(tmp_path, monkeypatch, "scout", scope=("cidr 10.0.0.0/24",))
    run = started(w, "sleep 61")
    for line in ["pkill -g 0 sleep", "pkill -P 1 -f 'sleep 61'", "pkill -u nobody sleep", "killall -o 1h sleep",
                 "killall 'sleep 61'", "pgrep x | xargs -I% sh -c 'kill -9 %'", "find /proc -name x -exec sh -c 'kill $0' {} \\;"]:
        assert f"job {run} is a pipeline's run" in refused_text(w._call("exec", command=line,
                                                                         cwd=w.pod.workspace)), line
    for line in ["pkill -g 0 my_server; true", "pkill -s 0 -f 'my_[s]erver.py'; true"]:
        _passes(w, "exec", command=line)
    # signal zero in its other spellings is a liveness check; a signal under the same spellings is none
    for line in ["killall -s9 sleep", "pkill --sign=9 sleep", 'sig=9; kill -s "$sig" $PID',
                 'kill -s "$sig" $PID', 'for sig in 0 9; do kill -s "$sig" $PID; done',
                 'sig=0; read sig; kill -s "$sig" $PID']:
        assert f"job {run} is a pipeline's run" in refused_text(w._call("exec", command=line,
                                                                         cwd=w.pod.workspace)), line
    for line in ["killall -s0 sleep", "pkill --sign=0 sleep", 'sig=0; kill -s "$sig" $PID 2>/dev/null; true']:
        _passes(w, "exec", command=line)
    assert w.ctx.exec.job_status(run)[0] == "running"
    assert w.ctx.exec.job_kill(run, worker_id="operator") is True


@needs("pgrep", "ps")
def test_a_scouts_kill_of_its_own_processes_passes_while_a_pipelines_job_runs(tmp_path, monkeypatch):
    w = Worker(tmp_path, monkeypatch, "scout", scope=("cidr 10.0.0.0/24",))
    _passes(w, "exec", command="kill $PID 2>/dev/null; true")
    run = started(w, "sleep 61")
    plain = w.call("job_start", command="sleep 62").strip()
    lead = int((w.pod.jobs / f"{plain}.pid").read_text())
    for line in ["sleep 300 & kill %1", "sleep 300 & kill $!", "sleep 300 & P=$!; kill -9 $P",
                 "kill -0 $PID 2>/dev/null; true", "kill -l >/dev/null", "pkill -f '[m]y_script.py'; true",
                 "pkill -f 'sleep 6[2]'; true", f"kill -- -{lead} 2>/dev/null; true"]:
        _passes(w, "exec", command=line)
    assert w.ctx.exec.job_status(run)[0] == "running"
    assert w.ctx.exec.job_kill(run, worker_id="operator") is True
