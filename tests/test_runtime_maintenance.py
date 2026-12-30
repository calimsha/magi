"""Guarded stack maintenance (`runtime/maintenance.py`): what refuses an action, what forcing it skips, and the conform
job and wrapper release lookup. The update itself is in test_runtime_updates."""
import pytest
from fixtures.fake_docker import PI_SESSION, ProcessRunner
from fixtures.heartbeat import live_heartbeat
from fixtures.runner import Launcher, maintenance_stack
from fixtures.wait import until

from magi.runtime import maintenance as M
from magi.runtime import updates as U

CFG = {"runtime": {"runners": {"pi": {"container": "magi-runner-pi"}, "other": {"container": "magi-runner-other"}}}}


def test_a_guarded_action_is_refused_while_a_run_is_live_or_its_runner_has_a_session_unless_forced(tmp_path):
    on = maintenance_stack(tmp_path)
    on.check(M.HARM_RUNNER, cfg=CFG, runners=["pi"])                                  # idle: nothing refuses
    live_heartbeat(tmp_path / "labs" / "box1", "starting")
    with pytest.raises(M.Refused) as refused:
        on.check(M.HARM_RUNNER, cfg=CFG, runners=["pi"])
    assert refused.value.reasons == ["at work: labs/box1"] and refused.value.harm == M.HARM_RUNNER
    advice = refused.value.advice("update", "pass --force")
    assert all(fact in advice for fact in ("update", "at work: labs/box1", "pass --force", M.HARM_RUNNER))
    on.check(M.HARM_RUNNER, cfg=CFG, runners=["pi"], force=True)                      # forced: nothing is read

    live_heartbeat(tmp_path / "labs" / "box1", "stopped")
    busy = maintenance_stack(tmp_path, ProcessRunner(PI_SESSION))
    with pytest.raises(M.Refused) as refused:
        busy.check(M.HARM_RUNNER, cfg=CFG, runners=["pi"])
    assert len(refused.value.reasons) == 1 and refused.value.reasons[0].startswith("pi: 2 live session process(es)")
    busy.check(M.HARM_RUNNER)                                                          # no runner named: sessions do not count


def test_a_compose_action_is_checked_only_when_it_stops_or_recreates_containers(tmp_path):
    on = maintenance_stack(tmp_path)
    live_heartbeat(tmp_path / "labs" / "box1", "running")
    for action in ("up", "restart", "down"):
        with pytest.raises(M.Refused, match="labs/box1") as refused:
            on.check_compose(action)
        assert refused.value.harm == M.HARM_COMPOSE
        on.check_compose(action, force=True)
    for action in ("build", "pull"):                                                   # images only
        on.check_compose(action)


def test_a_runner_container_restarts_and_stops_under_the_guard_and_starts_without_it(tmp_path):
    runner = ProcessRunner()
    on = maintenance_stack(tmp_path, runner)
    on.runner_container(CFG, "pi", "restart")
    on.runner_container(CFG, "pi", "stop")
    on.runner_container(CFG, "pi", "start")
    assert runner.calls == ["restart", "stop", "start"]

    runner.procs += PI_SESSION                                                         # a session runs in it
    for action in ("restart", "stop"):
        with pytest.raises(M.Refused, match="pi: 2 live session"):
            on.runner_container(CFG, "pi", action)
    on.runner_container(CFG, "pi", "start")
    on.runner_container(CFG, "pi", "restart", force=True)
    assert runner.calls == ["restart", "stop", "start", "start", "restart"]
    with pytest.raises(M.Unknown):
        on.runner_container(CFG, "nothing", "restart")
    with pytest.raises(ValueError, match="explode"):
        on.runner_container(CFG, "pi", "explode")


def test_one_conform_job_runs_at_a_time_guarded_by_the_live_runs(tmp_path):
    runs = Launcher()
    jobs = M.ConformJobs(maintenance_stack(tmp_path / "engagements"), runs, tmp_path / "conform.out")
    assert jobs.view() == (None, "") and not jobs.running
    live_heartbeat(tmp_path / "engagements" / "labs" / "box1", "running")
    with pytest.raises(M.Refused, match="labs/box1") as refused:
        jobs.start()
    assert refused.value.harm == M.HARM_CONFORM and runs.runs == []

    job = jobs.start(force=True)
    assert runs.runs == [["runtime", "conform"]] and job.running and job.where == "the test"
    with pytest.raises(M.ConformBusy, match="already running"):
        jobs.start(force=True)
    with pytest.raises(M.ConformBusy, match="replaces its record"):
        jobs.ack("glm")
    snapshot, tail = jobs.view()
    assert snapshot is not None and snapshot.id == job.id and snapshot.running and "opus: open ok" in tail

    runs.done.set()
    assert until(lambda: not jobs.running)
    snapshot, tail = jobs.view()
    assert snapshot is not None and snapshot.code == 0 and snapshot.error is None and not snapshot.running
    assert jobs.ack("glm") == (True, "glm: failed conform acknowledged")


def test_the_wrapper_release_is_looked_up_once_per_ttl_and_a_registry_that_is_down_hides_the_delta(monkeypatch):
    monkeypatch.setitem(M._wrapper_latest, "at", float("-inf"))
    asked: list[str] = []
    monkeypatch.setattr(U, "get_json", lambda url, timeout: (asked.append(url), {"info": {"version": "4.3.11"}})[1])
    assert M.wrapper_latest() == "4.3.11" and M.wrapper_latest() == "4.3.11"
    assert asked == [M.WRAPPER_PACKAGE_URL]                                            # the second answer was cached

    health = {"ok": True, "wrapper": "[*] Exegol is currently in version v4.3.9"}
    assert M.wrapper_versions(health) == {"installed": "4.3.9", "latest": "4.3.11", "outdated": True}
    assert M.wrapper_versions({"ok": False, "error": "down"}) == {"installed": None, "latest": None, "outdated": None}

    def down(url, timeout):
        raise OSError("no route")
    monkeypatch.setattr(U, "get_json", down)
    monkeypatch.setitem(M._wrapper_latest, "at", float("-inf"))
    assert M.wrapper_versions(health) == {"installed": "4.3.9", "latest": None, "outdated": None}
