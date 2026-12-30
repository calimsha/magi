"""Which coordinators and `magi run` processes are live (heartbeat, held lock, magi-core's process table), the
one answer every reader takes from that, what the stack guards read from a runner's processes, and how
`RunManager` starts and stops a run."""
import contextlib
import json
import os
import socket

import pytest
from fixtures.agent import agent_client
from fixtures.engyaml import dump_yaml, engagement_doc
from fixtures.fake_docker import (
    LINGERING_RUN,
    PI_SESSION,
    Client,
    FakeDocker,
    ProcessRunner,
    Unreachable,
    docker_from_env,
    stack,
)
from fixtures.frozen import frozen_cfg
from fixtures.heartbeat import held_lock, live_heartbeat
from fixtures.ledger_seed import on_a_line
from fixtures.lifecycle import lifecycle
from fixtures.pod_host import pod_up_host
from fixtures.web import index_lines, pod_status_is, seed_engagement, seeded_client
from typer.testing import CliRunner

import magi.commands.runs as R
from magi.cli.main import app
from magi.commands.lifecycle import LifecycleError
from magi.commands.pods import DOING, HostPods
from magi.commands.runs import RunManager
from magi.coordinator.lock import CoordinatorLock
from magi.engagement.layout import (
    STATE_FILE,
    LiveRun,
    MagiProcess,
    coordinator_live,
    coordinator_status,
    live_coordinators,
    live_run,
    lock_holder,
    read_heartbeat,
)
from magi.runtime import maintenance as M
from magi.runtime import prune as PR
from magi.runtime import updates as U


def test_live_coordinators_counts_a_starting_heartbeat_without_a_ledger(tmp_path):
    live_heartbeat(tmp_path / "labs" / "booting", "starting")              # no magi.db yet: still live
    live_heartbeat(tmp_path / "labs" / "busy", "running")
    live_heartbeat(tmp_path / "labs" / "silent", "running", age_s=600)     # stale heartbeat: the process is gone
    live_heartbeat(tmp_path / "labs" / "done", "stopped")
    live_heartbeat(tmp_path / "_archive" / "labs", "running")              # archived trees never count
    assert live_coordinators(tmp_path) == ["labs/booting", "labs/busy"]
    assert live_coordinators(tmp_path / "missing") == []


def test_live_coordinators_lists_a_run_whose_directory_fails_the_engagement_directory_rule(tmp_path):
    """Liveness reads a superset of `layout.engagements`, or a stack guard would recreate the core under a
    ticking run."""
    live_heartbeat(tmp_path / "labs" / "_odd", "running")
    linked = tmp_path / "labs" / "linked"
    live_heartbeat(linked, "running")
    dump_yaml(tmp_path / "elsewhere.yaml", engagement_doc("lab", "linked"))
    (linked / "engagement.yaml").symlink_to(tmp_path / "elsewhere.yaml")
    from magi.engagement.layout import engagements
    assert list(engagements(tmp_path)) == []                                  # the rule rejects both
    assert live_coordinators(tmp_path) == ["labs/_odd", "labs/linked"]


def test_live_coordinators_counts_a_held_coordinator_lock_whatever_the_heartbeat(tmp_path):
    live_heartbeat(tmp_path / "labs" / "blocked", "running", age_s=600)
    (tmp_path / "labs" / "quiet").mkdir(parents=True)
    live_heartbeat(tmp_path / "labs" / "ended", "stopped")
    with held_lock(tmp_path / "labs" / "blocked", tmp_path / "labs" / "quiet"):
        ended = CoordinatorLock(tmp_path / "labs" / "ended")
        ended.acquire()
        ended.release()                                              # the file stays, nobody holds it
        assert live_coordinators(tmp_path) == ["labs/blocked", "labs/quiet"]
    assert live_coordinators(tmp_path) == []


def test_runner_sessions_are_the_processes_exec_d_into_the_runner():
    runner = {"container": "magi-runner-pi"}
    assert U.runner_sessions(stack(ProcessRunner()), runner) == []                    # init + sleep only: idle
    assert U.runner_sessions(stack(ProcessRunner(PI_SESSION)), runner) == [
        "pi --mode rpc -ne", "node mcp-server"]                                       # the agent and its child
    assert U.runner_sessions(stack(ProcessRunner(PI_SESSION, status="exited")), runner) == []
    assert U.runner_sessions(Client({}), runner) == []                                # no such container


def test_a_magi_run_lingering_in_magi_core_is_live_to_runtime_live_and_every_stack_guard(tmp_path, monkeypatch):
    """Its heartbeat says `stopped` and its lock is free, yet the process is there. A process table Docker cannot
    read refuses the same way."""
    root = tmp_path / "engagements"
    live_heartbeat(root / "labs" / "box1", "stopped")
    dk = FakeDocker()
    core = dk.core(LINGERING_RUN, (2101137, 18, "docker exec -i magi-runner-pi pi --mode rpc -ne"))
    docker_from_env(monkeypatch, dk)
    line = "labs/box1 (magi run, host pid 1973007, up 2211s)"
    res = CliRunner().invoke(app, ["runtime", "live", "--root", str(root)])
    assert res.exit_code == 0 and res.output.splitlines() == [line]
    assert ("top", "magi-core", "-eo pid,etimes,args") in dk.log
    cfg = {"runtime": {"runners": {"pi": {"container": "magi-runner-pi"}}}}
    [reason] = M.Stack(lambda: stack(ProcessRunner(), core), root).guard(cfg, ["pi"]).lines()
    assert line in reason
    assert PR.plan(stack(ProcessRunner(), core), {"runtime": {"runners": {}}}, root).live == [line]
    c = agent_client(tmp_path, monkeypatch, core)
    r = c.post("/compose", json={"action": "up", "services": ["magi-core"]}, headers={"X-Magi-Token": "t0k"})
    assert r.status_code == 409 and line in r.json()["detail"]
    core.procs = []                                                                    # the process ended
    assert CliRunner().invoke(app, ["runtime", "live", "--root", str(root)]).output == ""
    assert c.post("/compose", json={"action": "up", "services": []}, headers={"X-Magi-Token": "t0k"}).status_code == 200
    live_heartbeat(root / "labs" / "box2", "starting")                                  # a starting run with no process yet is listed too
    assert CliRunner().invoke(app, ["runtime", "live", "--root", str(root)]).output.split() == ["labs/box2"]
    live_heartbeat(root / "labs" / "box2", "stopped")

    docker_from_env(monkeypatch, Unreachable())                                        # a process table Docker cannot read
    res = CliRunner().invoke(app, ["runtime", "live", "--root", str(root)])
    assert res.exit_code == 0 and res.output.startswith("magi-core (its processes could not be read:")


def test_a_magi_turns_in_magi_core_refuses_a_rebuild_and_is_a_run_of_no_engagement(tmp_path, monkeypatch):
    """A rebuild would cut it, so the guards name it; the engagement it answers can still be started."""
    root = tmp_path / "engagements"
    live_heartbeat(root / "labs" / "box1", "stopped")
    dk = FakeDocker()
    core = dk.core((1973007, 11, "/magi/.venv/bin/python /usr/local/bin/magi turns -d /magi/engagements/labs/box1"))
    docker_from_env(monkeypatch, dk)
    line = "magi turns -d /magi/engagements/labs/box1 (host pid 1973007, up 11s)"
    assert CliRunner().invoke(app, ["runtime", "live", "--root", str(root)]).output.splitlines() == [line]
    runs = RunManager(container="magi-core", docker=lambda: dk)
    assert [str(p) for p in runs.processes()] == [line] and runs.live(root / "labs" / "box1") is None
    c = agent_client(tmp_path, monkeypatch, core)
    r = c.post("/compose", json={"action": "up", "services": ["magi-core"]}, headers={"X-Magi-Token": "t0k"})
    assert r.status_code == 409 and line in r.json()["detail"]


@pytest.mark.parametrize("container", [None, "magi-core"])
def test_a_signal_never_reaches_a_pid_recorded_by_another_host_or_by_no_host(tmp_path, monkeypatch, container):
    """A recorded pid means something only in the pid namespace of the host recorded with it."""
    dk = FakeDocker()
    dk.core()
    runs = RunManager(container=container, docker=lambda: dk)
    kills: list[tuple[int, int]] = []
    monkeypatch.setattr(os, "kill", lambda pid, sig: kills.append((pid, sig)))
    for host in ("another-host", None):
        d = tmp_path / str(host) / "labs" / "box1"
        live_heartbeat(d, "running", pid=os.getpid(), host=host)
        with pytest.raises(RuntimeError, match="^cannot signal"):
            runs.signal(d)
    assert kills == [] and not any(call[0] == "exec" for call in dk.log)


@pytest.mark.parametrize("stamp", ["not a stamp", "", None, 12])
def test_a_heartbeat_whose_stamp_does_not_read_has_no_age_and_is_not_a_ticking_one(tmp_path, stamp):
    """A malformed `last_tick_ts` is an absent one, so a `running` status reads stale, without a crash."""
    d = tmp_path / "labs" / "box1"
    live_heartbeat(d, "running", pid=66, host="core")
    beat = json.loads((d / STATE_FILE).read_text())
    (d / STATE_FILE).write_text(json.dumps({**beat, "last_tick_ts": stamp}))
    got = read_heartbeat(d)
    assert got["age_s"] is None and got["status"] == "stale (no heartbeat)" and not coordinator_live(d)


def test_live_run_names_the_coordinator_by_its_heartbeat_then_its_lock_then_the_processes(tmp_path):
    """Pid and host are the ticking heartbeat's, else the lock holder's. A lock held for no run does not count."""
    d = tmp_path / "labs" / "box1"
    assert live_run(d) is None and not coordinator_live(d)
    none = RunManager(container=None)
    for word in (none.stop, none.signal, lambda at: none.cancel(at, "10.0.0.5")):
        with pytest.raises(RuntimeError, match="^no run is going$"):
            word(d)
    live_heartbeat(d, "running", pid=66, host="core")
    ticking = live_run(d)
    assert ticking is not None and (ticking.pid, ticking.host, str(ticking)) == (66, "core", "pid 66 on core")
    assert ticking.coordinator

    live_heartbeat(d, "running", pid=66, host="core", age_s=600)                    # it stopped ticking
    assert "alive" not in read_heartbeat(d) and read_heartbeat(d)["status"] == "stale (no heartbeat)"
    assert not coordinator_status(d)["alive"] and not coordinator_live(d)
    with held_lock(d):
        silent = live_run(d)
        assert coordinator_status(d)["alive"] and coordinator_status(d)["status"] == "stale (no heartbeat)"
        with pytest.raises(RuntimeError, match=rf"already running \(pid {os.getpid()} on {socket.gethostname()}\)"):
            RunManager(container=None).start(d)
    assert silent is not None and (silent.pid, silent.host) == (os.getpid(), socket.gethostname()) and silent.coordinator
    alone = CoordinatorLock(d, runs=False)            # a holder that is no run: a turn outside a run, the admit step
    alone.acquire()
    try:
        assert live_run(d) is None and not coordinator_live(d)
    finally:
        alone.release()

    run = MagiProcess(7, 12, "run", "labs/box1")
    only = live_run(d, [run, MagiProcess(8, 1, "run", "labs/box2")])
    assert only is not None and only == LiveRun(False, None, None, (run,))
    assert str(only) == "magi run, host pid 7, up 12s"


def test_every_reader_takes_a_run_that_holds_its_lock_as_live_though_its_heartbeat_stopped(tmp_path, monkeypatch):
    c, root, box1 = seeded_client(tmp_path, browser=True)
    pod_status_is(monkeypatch, {"container": "exegol-box1", "status": "running", "mode": "wrapper", "network": "nat"})
    c.post("/api/commands/new", json={"work": "flag-hunt", "owner": "lab", "slug": "idle", "scope": "host 10.0.0.9"})
    held = []
    for d in (box1, root / "labs" / "idle"):
        live_heartbeat(d, "running", running=("10.0.0.5",), age_s=600)
        held.append(CoordinatorLock(d))
        held[-1].acquire()
    try:
        assert index_lines(c)["idle"]["next"]["a"]["slug"] == "stop"
        header = c.get("/api/e/labs/box1").json()["status"]["a"]
        assert header["stop"]["available"] and not header["start"]["available"]
        sessions = c.get("/api/e/labs/box1/frags/sessions").json()["rows"]
        assert [r["label"] for r in sessions if r["status"] == "working"] == [["working", False]]
        assert [w["key"] for w in c.get("/api/e/labs/box1/tabs/console").json()["workers"]] == ["handler:10.0.0.5"]
        listing = CliRunner().invoke(app, ["ls", "--root", str(root)]).output
        assert on_a_line(listing, "labs/idle", "stale (no heartbeat)", "(live)")
    finally:
        for lock in held:
            lock.release()


@pytest.mark.parametrize("killed", (False, True))
def test_a_pod_up_goes_on_beside_a_live_run_and_takes_the_lock_that_a_killed_one_dropped(tmp_path, monkeypatch, killed):
    """The heartbeat of a killed run is fresh for a while. The lock alone says that no run is live."""
    host = pod_up_host(tmp_path, monkeypatch)
    _root, d = seed_engagement(tmp_path)
    live_heartbeat(d, "running")
    holders: list = []
    host.meanwhile = lambda: holders.append(lock_holder(d))
    with contextlib.nullcontext() if killed else held_lock(d):
        before = lock_holder(d)
        assert "status=running" in HostPods(d, frozen_cfg).up(no_wait=True)
        assert before == lock_holder(d) and (before is None) == killed
    assert holders[0]["doing"] == DOING["up"] if killed else holders == [before]


def test_archive_and_delete_refuse_an_engagement_only_a_magi_run_process_shows_live(tmp_path):
    """The heartbeat says `stopped` and the lock is free; a process naming another engagement does not hold this one."""
    root, d = seed_engagement(tmp_path)
    live_heartbeat(d, "stopped")
    dk = FakeDocker()
    dk.core(LINGERING_RUN)                                                  # `magi run -d …/labs/box1`
    procs = RunManager(container="magi-core", docker=lambda: dk).processes()
    lc = lifecycle(root, dk)
    for call, verb in ((lc.archive, "archiving"), (lc.delete, "deleting")):
        with pytest.raises(LifecycleError) as e:
            call("labs", "box1", procs=procs)
        assert e.value.status == 409 and f"stop the coordinator before {verb}" in str(e.value) and d.is_dir()
    arc, _note = lc.archive("labs", "box1", procs=[MagiProcess(77, 30, "run", "labs/box2")])
    assert arc.is_dir() and not d.exists()


# ---------------------------------------------------------------- the run manager

def _no_process(pid, sig):
    """`os.kill` for a pid that is gone: no test signals a real process."""
    raise ProcessLookupError(pid)


def test_run_manager_starts_and_stops_runs_inside_the_core_container(tmp_path, monkeypatch):
    class Core:
        """magi-core as docker's exec API shows it to the run manager."""
        id = "0279283c5396abcdef"

        def __init__(self):
            self.calls = []

        def exec_create(self, container, cmd, **kw):
            assert container == "magi-core"                 # by name: magi-web's proxy takes no container id
            self.calls.append((cmd, kw))
            return {"Id": f"x{len(self.calls)}"}

        def exec_start(self, exec_id, **kw):
            self.calls[-1][1].update(kw)

        def exec_inspect(self, exec_id):
            return {"Running": False, "ExitCode": 0}

    core = Core()
    monkeypatch.setattr(os, "kill", _no_process)
    rm = RunManager(container="magi-core", docker=lambda: Client({"magi-core": core}))
    d = tmp_path / "eng"
    d.mkdir()
    r = rm.start(d, once=True, planner=False, max_spawns=3, wait=False)
    assert r.proc is None and r.pid is None
    cmd, kw = core.calls[0]
    assert cmd[:2] == ["sh", "-c"] and "magi run -d" in cmd[2] and "--once" in cmd[2] and "--no-planner" in cmd[2] \
        and "--max-spawns 3" in cmd[2] and "--no-wait" in cmd[2] and str(d / "coordinator.out") in cmd[2] and kw["detach"]
    assert "[magi-core]" in cmd[2] and not (d / "coordinator.out").exists()   # the started run's shell writes the header
    # signal: the heartbeat names the core container as host → kill -INT inside it
    live_heartbeat(d, "running", pid=66, host="0279283c5396")
    rm.signal(d)                                                                  # the fallback goes through the shell builtin
    assert core.calls[-1][0] == ["sh", "-c", "kill -INT 66"]
    assert rm.status(d)["managed"]["where"] == "magi-core" and rm.status(d)["managed"]["pid"] == 66
    # the run ended: a second start from the same web process launches again (the first run's entry has no proc)
    live_heartbeat(d, "stopped", pid=66, host="elsewhere")
    rm.start(d)
    assert sum("magi run -d" in c[0][2] for c in core.calls) == 2 and "--max-spawns" not in core.calls[-1][0][2]
    rm.start(d, max_spawns=0)                                                     # an allowance of none, not no allowance
    assert "--max-spawns 0" in core.calls[-1][0][2]


def test_run_manager_on_the_host_writes_the_header_only_for_a_run_that_started(tmp_path, monkeypatch):
    """Without MAGI_RUN_CONTAINER the run is a child of the web process, whose own shell writes the header."""
    import subprocess
    d = tmp_path / "eng"
    d.mkdir()
    rm = RunManager(container=None)
    monkeypatch.setattr(R, "magi_argv", lambda: ["echo"])
    popen = subprocess.Popen

    def refused(*_a, **_k):
        raise OSError("fork refused")

    monkeypatch.setattr(subprocess, "Popen", refused)
    with pytest.raises(OSError):
        rm.start(d)
    assert not (d / "coordinator.out").exists()
    monkeypatch.setattr(subprocess, "Popen", popen)
    run = rm.start(d, once=True)
    assert run.proc is not None and run.proc.wait(10) == 0
    lines = (d / "coordinator.out").read_text().splitlines()
    assert lines[0] == "" and lines[1].startswith("=== ") and lines[1].endswith(f"echo run -d {d} --once")
    assert lines[2:] == [f"run -d {d} --once"]
