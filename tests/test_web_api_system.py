"""The System page's resources (`web/api/system.py`) and the host commands it posts to the root command route: the
Runners and Compose reads, the host agent's read, and what a command the page offers does to the state the next read
shows. The commands themselves, their guards and the host agent's relayed answers are test_commands_host's."""
from fastapi.routing import APIRoute
from fixtures.agent import FakeAgent
from fixtures.audit import audit_lines
from fixtures.fake_docker import MemoryRunner, ProcessRunner
from fixtures.heartbeat import live_heartbeat
from fixtures.web import Containers, seed_engagement, seeded_client, stub_runner_page
from fixtures.web_shell import _routes
from fixtures.web_system import RUNNER, host

from magi.runtime import maintenance as M
from magi.runtime import updates as U
from magi.runtime.health import Health
from magi.web.app import create_app
from magi.web.urls import ROOT_COMMAND


def _runner_versions(client, cfg, check_latest=True):
    """`updates.versions` as the runner page reads it: every runner's CLI at 1.0 with 1.1 out, its status Docker's."""
    return [U.RunnerVersion(runner=n, container=r["container"], status=client.get(r["container"]).status, installed="1.0",
                            pinned=r.get("cli_version"), latest="1.1")
            for n, r in cfg["runtime"]["runners"].items()]


def _runners(tmp_path, monkeypatch, harness_yaml, *, docker=None, **app):
    """(client, root, engagement dir, docker, updated): the web over the frozen config's one runner (`pi`), whose page
    reads no docker (`stub_runner_page`) and whose updates are recorded in `updated`, not run."""
    updated: list[str] = []
    monkeypatch.setattr(U, "update", lambda client, cfg, name, version, **kw: (updated.append(name), (True, "ok", "9.9.9"))[1])
    monkeypatch.setattr(U, "update_component",
                        lambda client, rcfg, comp, version: (updated.append(comp), (True, "ok", version))[1])
    monkeypatch.setattr(U, "record_pin", lambda hy, name, v: "synced")
    stub_runner_page(monkeypatch, versions=_runner_versions, auth={"pi": {"auth": "logged in"}},
                     health={"opus": "ok", "glm": "stale", "ds-flash": "failed"})
    dk = docker or Containers(make=lambda _name: ProcessRunner())
    c, root, d = seeded_client(tmp_path, browser=True, harness=harness_yaml, docker_client=dk, **app)
    return c, root, d, dk, updated


def test_the_runners_read_lists_each_runner_with_its_components_bindings_and_the_work_that_guards_it(
        tmp_path, monkeypatch, harness_yaml):
    c, _root, d, _dk, _updated = _runners(tmp_path, monkeypatch, harness_yaml)
    live_heartbeat(d, "stopped")
    out = c.get("/api/system/runners").json()
    assert out["error"] is None and out["live"] == [] and out["guard"] == [] and out["sessions"] == {}
    (pi,) = out["runners"]
    assert (pi["runner"], pi["container"], pi["status"], pi["auth"]) == ("pi", RUNNER, "running", "logged in")
    assert pi["components"] == [{"key": "pi", "title": "CLI", "installed": "1.0", "pinned": "1.1.0", "latest": "1.1",
                                 "outdated": True, "error": None, "missing": None}]
    assert [(x["runner"], x["key"]) for x in out["outdated"]] == [("pi", "pi")]
    bindings = {b["name"]: b["conform"] for b in out["bindings"]}
    assert (bindings["opus"], bindings["glm"], bindings["ds-flash"]) == ("ok", "stale", "failed")      # the seeded health records
    assert {"name": "glm", "runner": "pi", "model": "mistral/zai-glm-5-3", "conform": "stale", "why": ""} in out["bindings"]
    assert out["cooling"] == [] and set(out["conform_help"]) == set(Health)

    live_heartbeat(d, "running")                                       # a live run guards every action of the runner
    out = c.get("/api/system/runners").json()
    (run,) = out["live"]
    assert "labs/box1" in run and len(out["guard"]) == 1 and run in out["guard"][0]
    system = c.get("/api/system").json()
    assert out["runners"][0]["guard"] == out["guard"] and system["live"] == [run]
    offered = {slug: rec["available"] for slug, rec in system["a"].items()}         # the plain form, and the one that asks why
    assert (offered["runtime-restart"], offered["runtime-restart!"], offered["runtime-start"], offered["runtime-prune"]) == (
        False, True, True, False)
    assert run in system["a"]["runtime-restart"]["reason"] and "steer" not in offered

    down, _r, _d, _dk, _u = _runners(tmp_path / "down", monkeypatch, harness_yaml,
                                     docker=Containers(error=ConnectionError("docker is down")))
    out = down.get("/api/system/runners").json()                      # unreadable Docker: the runners as harness.yaml names them
    assert out["error"] == "docker is down" and [(r["runner"], r["status"]) for r in out["runners"]] == [("pi", "unknown")]
    assert out["runners"][0]["components"][0]["pinned"] == "1.1.0" and out["outdated"] == []


def test_what_guards_an_action_in_a_read_is_what_refuses_its_command_and_a_reason_runs_the_forced_form(
        tmp_path, monkeypatch, harness_yaml):
    agent = FakeAgent()
    c, root, d, dk, updated = _runners(tmp_path, monkeypatch, harness_yaml, agent_factory=agent)
    runner = dk.get(RUNNER)
    live_heartbeat(d, "running")
    (guard,) = c.get("/api/system/runners").json()["guard"]
    asked = (("runtime-restart", {"runner": "pi"}), ("runtime-update", {"target": "pi-auth", "version": "3.5.0"}),
             ("runtime-update", {"all": True}), ("stack-restart", {"services": ["magi-core"]}))
    for slug, args in asked:
        r = host(c, slug, **args)
        assert r.status_code == 409 and r.json()["ok"] is False and guard in r.json()["error"], (slug, r.json())
    assert runner.calls == [] and updated == [] and agent.calls == []
    for i, (slug, args) in enumerate(asked):
        r = host(c, f"{slug}!", reason=f"reason {i}", **args)
        assert r.status_code == 200 and r.json()["ok"] is True and not r.json()["incomplete"], r.json()
    assert runner.calls == ["restart"] and updated == ["pi-auth", "pi"]     # every outdated component: the CLI alone
    assert agent.calls == [("compose", "restart", ["magi-core"], True)]
    lines = [a for a in audit_lines(root) if a["action"].startswith(("cmd.runtime-", "cmd.stack-"))]
    assert [(a["action"], a["outcome"], a["status"]) for a in lines] == [
        *((f"cmd.{slug}", "refused", 409) for slug, _ in asked), *((f"cmd.{slug}!", "ok", 200) for slug, _ in asked)]
    assert all("labs/box1" in a["detail"] for a in lines[:4])               # a refusal names the run
    assert all(f"reason {i}" in a["detail"] and a["form"]["reason"] == f"reason {i}" for i, a in enumerate(lines[4:]))


def test_a_forced_command_s_reason_holding_a_secret_is_redacted_in_its_audit_line_and_an_ordinary_one_kept(tmp_path):
    c, root, d = seeded_client(tmp_path, browser=True, agent_factory=FakeAgent())
    live_heartbeat(d, "running")
    for reason in ("password: Summer2024!", "hotfix"):
        r = host(c, "stack-up!", services=["magi-core"], reason=reason)
        assert r.status_code == 200 and r.json()["ok"] is True
    assert "Summer2024!" not in (root / ".audit.jsonl").read_text()
    secret, plain = audit_lines(root, "cmd.stack-up!")
    assert [a["form"]["reason"] for a in (secret, plain)] == ["password: [secret: redacted]", "hotfix"]
    assert "[secret: redacted]" in secret["detail"] and "hotfix" in plain["detail"]


def test_a_version_that_is_not_a_semver_never_reaches_the_runner(tmp_path, harness_yaml):
    rc = ProcessRunner()
    c, root, _d = seeded_client(tmp_path, browser=True, harness=harness_yaml, docker_client=Containers(make=lambda _name: rc))
    r = host(c, "runtime-update", target="pi", version="1.2.3; touch /tmp/pwned")
    outcome, *output = r.json()["error"].split("\n")
    assert r.status_code == 502 and r.json()["ok"] is False and outcome == "pi/CLI - → - FAILED"
    assert "refusing version '1.2.3; touch /tmp/pwned'" in "\n".join(output) and rc.calls == []
    assert audit_lines(root)[-1]["form"]["version"] == "1.2.3; touch /tmp/pwned"       # what was asked is on the line


def test_the_compose_read_lists_the_hosts_services_which_a_compose_form_offers_and_the_guarded_ones_say_so(tmp_path):
    agent = FakeAgent(services=[
        {"service": "runner-pi", "name": RUNNER, "status": "exited", "image": "magi-runner-pi"},
        {"service": "magi-core", "name": "magi-core", "status": "running", "image": "magi-magi-core"}])
    c, _root, d = seeded_client(tmp_path, browser=True, agent_factory=agent)
    live_heartbeat(d, "stopped")
    out = c.get("/api/system/compose").json()
    assert [s["service"] for s in out["services"]] == ["magi-core", "runner-pi"] and out["error"] is None
    services = c.get("/api/system/actions/stack-up").json()["services"]
    assert [s["value"] for s in services] == ["runner-pi", "magi-core"]
    assert c.get("/api/system/actions/steer").status_code == 404 and c.get("/api/system/actions/nope").status_code == 404
    actions = ("up", "restart", "build", "pull")
    for action in actions:
        r = host(c, f"stack-{action}")
        assert r.status_code == 200 and "j1" in r.json()["message"], action
    assert agent.calls == [("compose", action, [], False) for action in actions]
    assert host(c, "stack-down").status_code == 404 and len(agent.calls) == 4

    live_heartbeat(d, "starting")
    a = c.get("/api/system").json()["a"]
    refused = {x for x in actions if host(c, f"stack-{x}").status_code == 409}
    assert refused == {"up", "restart"} == {x for x in actions if not a[f"stack-{x}"]["available"]}
    agent.down = True
    r = c.get("/api/system/actions/stack-up")
    assert r.status_code == 409 and "connection refused" in r.text
    out = c.get("/api/system/compose").json()
    assert out["services"] == [] and "connection refused" in out["error"]
    r = host(c, "stack-pull")                                          # an unreachable agent is a failure, not a refusal
    assert r.status_code == 502 and r.json()["error"] == "host agent unavailable: connection refused"


def test_the_host_agent_read_states_its_health_and_its_jobs_and_the_wrapper_upgrade_answers_its_job(tmp_path, monkeypatch):
    agent = FakeAgent(healthy={"ok": True, "wrapper": "[*] Exegol is currently in version v4.3.9", "compose": "v2"},
                      listed=[{"id": "j1", "cmd": "docker compose build", "running": False, "code": 0, "started": 1.0,
                               "ended": 2.0, "output": "built"}])
    monkeypatch.setattr(M, "wrapper_latest", lambda: "4.3.11")
    c, _root, _d = seeded_client(tmp_path, browser=True, agent_factory=agent)
    out = c.get("/api/system/agent").json()
    assert out == {"agent": {"ok": True, "compose": "v2", "wrapper": "[*] Exegol is currently in version v4.3.9"},
                   "wrapper": {"installed": "4.3.9", "latest": "4.3.11", "outdated": True}}
    assert c.get("/api/system/agent/jobs").json() == {"jobs": agent.listed, "error": None}
    monkeypatch.setattr(M, "wrapper_latest", lambda: "4.3.9")                                         # up to date: not outdated
    assert c.get("/api/system/agent").json()["wrapper"] == {"installed": "4.3.9", "latest": "4.3.9", "outdated": False}

    r = c.post("/api/commands/wrapper-upgrade", json={})
    assert r.status_code == 428 and r.json()["ok"] is False and agent.calls == []
    r = host(c, "wrapper-upgrade")
    assert r.status_code == 200 and "j3" in r.json()["message"] and agent.calls == [("wrapper_upgrade",)]

    agent.down = True
    jobs = c.get("/api/system/agent/jobs").json()
    assert jobs["jobs"] == [] and "connection refused" in jobs["error"]
    gone = FakeAgent(healthy={"ok": False, "error": "ConnectError: refused", "url": "http://172.18.0.1:8782"})
    c2, _root, _d = seeded_client(tmp_path / "gone", browser=True, agent_factory=gone)
    out = c2.get("/api/system/agent").json()                           # the agent's address is not part of the model
    assert out == {"agent": {"ok": False, "error": "ConnectError: refused"},
                   "wrapper": {"installed": None, "latest": None, "outdated": None}}


def test_a_component_is_offered_an_update_only_when_outdated_and_running_and_update_all_updates_exactly_those(
        tmp_path, monkeypatch, harness_yaml):
    """An exited runner's component cannot be updated, so `outdated` does not list it."""
    rows = [U.RunnerVersion("pi", "magi-runner-pi", "running", "1.1.0", "1.1.0", "1.1.0"),
            U.RunnerVersion("pi", "magi-runner-pi", "running", "3.4.2", "3.4.2", "3.5.0", component="pi-auth",
                            title="Anthropic auth extension"),
            U.RunnerVersion("solo", "magi-runner-solo", "running", "2.0.0", "2.0.0", None),
            U.RunnerVersion("spare", "magi-runner-spare", "exited", None, "1.0.0", "1.1.0")]
    current = list(rows)
    stub_runner_page(monkeypatch, versions=current, auth={"pi": {"auth": "logged in"}}, health={"opus": "ok", "mythos": "failed"})
    updated: list[tuple] = []
    monkeypatch.setattr(U, "update_component",
                        lambda client, rcfg, comp, version: (updated.append((comp, version)), (True, "ok", version))[1])
    monkeypatch.setattr(U, "record_pin", lambda hy, name, v: "synced")
    c, _root, d = seeded_client(tmp_path, browser=True, harness=harness_yaml,
                                docker_client=Containers(make=lambda _name: ProcessRunner()))
    live_heartbeat(d, "stopped")

    out = c.get("/api/system/runners").json()
    by_runner = {r["runner"]: r for r in out["runners"]}
    assert [c_["outdated"] for c_ in by_runner["pi"]["components"]] == [False, True]      # the CLI is current
    assert by_runner["pi"]["components"][1]["key"] == "pi-auth" and by_runner["pi"]["components"][1]["latest"] == "3.5.0"
    assert not by_runner["solo"]["components"][0]["outdated"]                             # no latest: no update
    assert by_runner["spare"]["status"] == "exited"
    assert [(x["runner"], x["key"], x["installed"], x["latest"]) for x in out["outdated"]] == [("pi", "pi-auth", "3.4.2", "3.5.0")]
    assert {b["name"]: b["conform"] for b in out["bindings"]}["mythos"] == "failed"

    r = host(c, "runtime-update", all=True)
    outcome, *output = r.json()["message"].split("\n")
    assert r.status_code == 200 and updated == [("pi-auth", "3.5.0")] and "3.4.2 → 3.5.0" in outcome and output[-1] == "ok"
    current[:] = [rows[0]]
    assert c.get("/api/system/runners").json()["outdated"] == []
    r = host(c, "runtime-update", all=True)
    assert r.json()["ok"] is True and "nothing to update" in r.json()["message"] and len(updated) == 1


def test_a_component_the_image_does_not_hold_shows_why_and_its_update_is_refused(tmp_path, monkeypatch, harness_yaml):
    """The refusal (409) says how to build an image that holds it."""
    missing = U.not_held("pi-auth")
    stub_runner_page(monkeypatch, versions=[
        U.RunnerVersion("pi", RUNNER, "running", "1.1.0", "1.1.0", "1.1.0"),
        U.RunnerVersion("pi", RUNNER, "running", None, "3.6.0", None, component="pi-auth",
                        title="Anthropic auth extension", missing=missing)])
    runner = MemoryRunner(lambda cmd, user: (0, U.NOT_INSTALLED.encode()) if cmd[0] == "node" else None)
    c, _root, d = seeded_client(tmp_path, browser=True, harness=harness_yaml,
                                docker_client=Containers({RUNNER: runner}, make=lambda _name: ProcessRunner()))
    live_heartbeat(d, "stopped")
    out = c.get("/api/system/runners").json()
    ext = out["runners"][0]["components"][1]
    assert (ext["key"], ext["installed"], ext["outdated"], ext["error"], ext["missing"]) == (
        "pi-auth", None, None, None, missing)
    assert out["outdated"] == []
    r = host(c, "runtime-update", target="pi-auth", version="3.6.0")
    assert r.status_code == 409 and "MAGI_PI_AUTH_EXTENSION=1" in r.json()["error"]
    assert [cmd for cmd, _user in runner.execs if cmd[0] == "sh"] == []


def test_stop_and_start_move_the_state_the_next_read_shows(tmp_path, monkeypatch, harness_yaml):
    c, _root, d, _dk, _updated = _runners(tmp_path, monkeypatch, harness_yaml)
    live_heartbeat(d, "stopped")

    def status() -> str:
        return c.get("/api/system/runners").json()["runners"][0]["status"]
    assert status() == "running"                                                      # idle: stop offered, not start
    assert host(c, "runtime-stop", runner="pi").status_code == 200 and status() == "exited"
    assert host(c, "runtime-start", runner="pi").status_code == 200 and status() == "running"
    assert host(c, "runtime-restart", runner="nope").status_code == 404


def test_a_command_is_the_one_way_to_act_on_the_stack(tmp_path):
    root, _d = seed_engagement(tmp_path)
    changing = [r.path for r in _routes(create_app(root, token="s3cret").router.routes, APIRoute)
                if (r.methods or set()) & {"POST", "PUT", "PATCH", "DELETE"}]
    assert ROOT_COMMAND in changing and not [p for p in changing if p.startswith("/api/system")]
