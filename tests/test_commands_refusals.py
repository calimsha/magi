"""The registry's refusals: availability comes from state, a refusal holds on every surface with its reason, a forced
pod stop needs a reason and is audited, and the server enforces confirmations."""
import contextlib
import os
import socket
import subprocess
from pathlib import Path

import pytest
import yaml
from fastapi.testclient import TestClient as _AnyClient
from fixtures import commands as FX
from fixtures.agent import FakeAgent, tool_repo
from fixtures.audit import audit_lines
from fixtures.commands import (
    _TRACKED,
    SURFACES,
    SURFACES_OF,
    _apply,
    _cmd,
    _effects,
    _invoke,
    _live,
)
from fixtures.engyaml import edit_doc, new_engagement
from fixtures.frozen import frozen_cfg
from fixtures.heartbeat import held_lock, live_heartbeat
from fixtures.ledger_seed import REPO, last_seq
from fixtures.pod import PODS, FakePods
from fixtures.pod_host import pod_up_host
from fixtures.profiles import profiles
from fixtures.web import ENG, Containers, command, seed_engagement, seeded_client, signed_in
from fixtures.web import BrowserClient as TestClient
from fixtures.web import actions as _actions
from typer.testing import CliRunner

from magi.cli.main import app as cli
from magi.commands import REGISTRY
from magi.commands.core import CommandError
from magi.commands.pods import HostPods
from magi.coordinator.lock import CoordinatorLock, CoordinatorLocked
from magi.pods import provisioning as PV
from magi.runtime.maintenance import AgentError
from magi.state import EventStore
from magi.state import goals as GL
from magi.state import lifecycle as LC
from magi.state import requests as RQ
from magi.web import pods as web_pods

fakes = FX.fakes  # the shared fixture of fixtures.commands, named here for pytest


@pytest.fixture(autouse=True)
def _tools_recorded(tmp_path_factory, monkeypatch):
    """Records every manifest tool at its pin, so a pod up installs nothing unless a test points
    `MAGI_EXEGOL_MY_RESOURCES` elsewhere."""
    held = tmp_path_factory.mktemp("recorded")
    (held / ".provisioned").mkdir()
    for tool, spec in PV.manifest().items():
        (held / ".provisioned" / tool).write_text(spec.version)
    monkeypatch.setenv("MAGI_EXEGOL_MY_RESOURCES", str(held))


def _pod(status: str, blocked: str = ""):
    """A setup: the pod's status and the backend's reachability every surface sees."""
    def setup(_d: Path) -> None:
        FakePods.status_of, FakePods.blocked_why = status, blocked
    return setup


# ---------------------------------------------------------------- availability from state, on every surface


def _hosts_alone(d: Path) -> None:
    """A setup: tracks on, and no repository in scope."""
    with edit_doc(d) as doc:
        doc["tracks"] = True


# what a pod backend answers when it cannot act now: the registry passes it on as given
BLOCKED = "pod backend blocked"
# slug, setup, console line, CLI args, web form, a word of the reason the command is unavailable
REFUSALS = [
    ("start", _live, "/start", ["start"], {}, "running"),
    ("stop", None, "/stop", ["stop"], {}, "no run is going"),
    ("cancel", _apply({"kind": "coverage.set", "scope_item": "10.0.0.5", "state": "deferred"}), "/cancel 10.0.0.5 --yes",
     ["cancel", "10.0.0.5", "--yes"], {"target": "10.0.0.5", "confirm": "1"}, "no target is open"),
    ("approve", _apply({"kind": "gate.decide", "scope_item": "10.0.0.5", "status": "approved", "next_step": "write marker"}),
     "/approve", ["approve"], {}, "gate"),
    ("deny", _apply({"kind": "gate.decide", "scope_item": "10.0.0.5", "status": "denied", "next_step": "write marker"}),
     "/deny 10.0.0.5", ["deny", "10.0.0.5"], {"target": "10.0.0.5"}, "gate"),
    ("start", _pod("exited"), "/start", ["start"], {}, "exited"),
    ("pod-down", _pod("exited"), "/pod down", ["pod", "down"], {}, "exited"),
    ("pod-down", _pod("absent"), "/pod down", ["pod", "down"], {}, "no pod"),
    ("pod-up", _pod("absent", BLOCKED), "/pod up", ["pod", "up"], {}, BLOCKED),
    ("pod-remove", _pod("absent"), "/pod remove --yes", ["pod", "remove", "--yes"], {"confirm": "1"}, "no pod"),
    ("pod-remove", _pod("exited", BLOCKED), "/pod remove --yes", ["pod", "remove", "--yes"], {"confirm": "1"}, BLOCKED),
    ("open-surface", None, "/open-surface 10.0.0.5 logic the checkout total",
     ["open-surface", "10.0.0.5", "logic", "the checkout total"],
     {"target": "10.0.0.5", "slug": "logic", "reason": "the checkout total"}, "turn on the setting tracks"),
    ("open-surface", _hosts_alone, "/open-surface 10.0.0.5 logic the checkout total",
     ["open-surface", "10.0.0.5", "logic", "the checkout total"],
     {"target": "10.0.0.5", "slug": "logic", "reason": "the checkout total"}, "no repository"),
]


@pytest.mark.parametrize(("slug", "setup", "line", "args", "form", "why"), REFUSALS, ids=[r[0] for r in REFUSALS])
def test_unavailable_commands_are_refused_on_every_surface_with_the_reason(tmp_path, fakes, slug, setup, line, args, form, why):
    for surface in SURFACES:
        root, d = seed_engagement(tmp_path / surface)
        if setup:
            setup(d)
        before = _effects(root, d, 0)
        ok, msg = _invoke(surface, root, d, slug, line, args, form)
        assert not ok and why in msg and "unavailable" in msg, (surface, msg)
        assert _effects(root, d, 0) == before, surface                       # nothing changed


# the pod commands that end what a live run executes in the pod: slug, console line, CLI args, web form, the refusal's
# verb, what reaches the pod backend once no run is live
POD_ENDS = [("pod-down", "/pod down", ["pod", "down"], {}, "taking the pod down", ("stop", "box1", "")),
            ("pod-remove", "/pod remove --yes", ["pod", "remove", "--yes"], {"confirm": "1"}, "removing the pod",
             ("remove", "box1", ""))]


def _refusal(verb: str, slug: str) -> str:
    """The live-run refusal of pod command `slug` while this process holds the coordinator lock."""
    return (f"a coordinator is running (pid {os.getpid()} on {socket.gethostname()}): stop it before {verb} (/stop), "
            f"or give a reason: /{REGISTRY[slug].name}! <reason>")


@pytest.mark.security
@pytest.mark.parametrize(("slug", "line", "args", "form", "verb", "done"), POD_ENDS, ids=[p[0] for p in POD_ENDS])
def test_pod_down_and_remove_are_refused_on_every_surface_while_a_run_is_live_and_run_once_it_ended(
        tmp_path, fakes, slug, line, args, form, verb, done):
    """Live means `layout.live_run`: the coordinator holds the lock, here with no fresh heartbeat. The refusal
    names the forced form and the pages offer `/stop` beside it."""
    run = _refusal(verb, slug)
    for surface in SURFACES:
        root, d = seed_engagement(tmp_path / surface, env=fakes)
        FakePods.status_of = "running"
        PODS.clear()
        with held_lock(d):
            before = _effects(root, d, 0)
            ok, msg = _invoke(surface, root, d, slug, line, args, form)
            assert not ok and f"/{REGISTRY[slug].name} is unavailable: {run}" in msg, (surface, msg)
            acts = _actions(signed_in(root))
            assert not acts[slug]["available"] and acts[slug]["reason"] == run and acts["stop"]["available"], surface
            assert _effects(root, d, 0) == before, surface                   # nothing changed, the pod untouched
        assert [a["outcome"] for a in audit_lines(root, f"cmd.{slug}")] == ["refused"], surface
        ok, msg = _invoke(surface, root, d, slug, line, args, form)
        assert ok and PODS == [done], (surface, msg)


def test_while_a_run_is_live_the_pod_is_not_removed_whatever_its_state(tmp_path, fakes):
    """A stopped pod still holds the workspace the live run uses."""
    for surface in SURFACES:
        root, d = seed_engagement(tmp_path / surface)
        PODS.clear()
        with held_lock(d):
            for status in ("exited", "created", "unknown"):
                FakePods.status_of = status
                ok, msg = _invoke(surface, root, d, "pod-remove", "/pod remove --yes", ["pod", "remove", "--yes"],
                                  {"confirm": "1"})
                assert not ok and _refusal("removing the pod", "pod-remove") in msg, (surface, status, msg)
            FakePods.status_of = "exited"
            ok, msg = _invoke(surface, root, d, "pod-down", "/pod down", ["pod", "down"], {})
            assert not ok and msg.endswith("unavailable: pod exited"), (surface, msg)
        assert PODS == [], surface


# the forced variants: slug, the command that takes no reason, console line, CLI args and web form ({} the reason),
# what reaches the pod backend
FORCED = [("pod-down!", "pod down", "/pod down! {}", ["pod", "down!", "{}"], {}, "stop"),
          ("pod-remove!", "pod remove", "/pod remove! --yes {}", ["pod", "remove!", "{}", "--yes"], {"confirm": "1"},
           "remove")]


@pytest.mark.parametrize(("slug", "plain", "line", "args", "form", "act"), FORCED, ids=[f[0] for f in FORCED])
def test_a_forced_pod_down_or_remove_needs_a_reason_runs_only_while_a_run_is_live_and_is_audited_with_it(
        tmp_path, fakes, slug, plain, line, args, form, act):
    """The reason reaches the pod backend and the audit line; with no run live the refusal names the plain command."""
    reason = "the lab is reset at noon"
    for surface in SURFACES:
        root, d = seed_engagement(tmp_path / surface, env=fakes)
        FakePods.status_of = "running"
        PODS.clear()
        with held_lock(d):
            ok, msg = _invoke(surface, root, d, slug, line.format("").strip(), [a for a in args if a != "{}"], form)
            assert not ok and "reason" in msg.lower() and PODS == [], (surface, msg)
            ok, msg = _invoke(surface, root, d, slug, line.format(reason), [a.format(reason) for a in args],
                              {**form, "reason": reason})
            assert ok and PODS == [(act, "box1", reason)], (surface, msg)
        done = [a for a in audit_lines(root, f"cmd.{slug}") if a["outcome"] == "ok"]
        assert len(done) == 1 and reason in done[0]["detail"], (surface, audit_lines(root))
        PODS.clear()
        ok, msg = _invoke(surface, root, d, slug, line.format(reason), [a.format(reason) for a in args],
                          {**form, "reason": reason})
        assert not ok and f"no run is going: /{plain} takes no reason" in msg and PODS == [], (surface, msg)


@pytest.mark.parametrize(("slug", "line", "args", "form", "verb", "done"), POD_ENDS, ids=[p[0] for p in POD_ENDS])
def test_a_run_that_takes_the_lock_after_the_check_refuses_the_hosts_pod_stop_and_removal(
        tmp_path, monkeypatch, slug, line, args, form, verb, done):
    """The host's pod backend holds the coordinator lock while it stops or removes, so a run that got
    there first refuses."""
    from magi.commands import core, pods
    from magi.engagement.layout import lock_holder
    from magi.pods.manager import PodManager
    root, d = seed_engagement(tmp_path, env=monkeypatch)
    acted: list[tuple] = []
    monkeypatch.setattr(pods.HostPods, "status", lambda _self: {"status": "running", "mode": "wrapper"})
    monkeypatch.setattr(PodManager, "stop", lambda _self, eng: acted.append(("stop", eng.slug)))
    monkeypatch.setattr(PodManager, "remove", lambda _self, eng, _d: acted.append(("remove", eng.slug)))
    run, check = CoordinatorLock(d), core._check_confirm

    def a_run_starts(*a, **kw):                    # after availability, before the pod is touched
        check(*a, **kw)
        run.acquire()
    monkeypatch.setattr(core, "_check_confirm", a_run_starts)
    try:
        res = CliRunner().invoke(cli, [*args, "-d", str(d)])
    finally:
        run.release()
    assert res.exit_code == 2 and _refusal(verb, slug) in res.output and acted == [], res.output
    monkeypatch.setattr(core, "_check_confirm", check)
    res = CliRunner().invoke(cli, [*args, "-d", str(d)])
    assert res.exit_code == 0 and acted == [done[:2]] and lock_holder(d) is None, res.output
    assert [a["outcome"] for a in audit_lines(root, f"cmd.{slug}")] == ["refused", "ok"]


@pytest.mark.parametrize("fails", (False, True), ids=("made", "failed"))
def test_no_run_starts_while_the_host_makes_the_pod_and_one_does_once_that_is_over(tmp_path, monkeypatch, fails):
    """The container runs before it is ready, so its status alone would offer the start. What the operator asks
    meanwhile is admitted as the creation ends, however it ends."""
    host = pod_up_host(tmp_path, monkeypatch)
    root, d = seed_engagement(tmp_path, env=monkeypatch)
    web = signed_in(root, docker_client=host.docker, agent_factory=FakeAgent())
    during: list[str] = []

    def meanwhile() -> None:
        assert host.docker.by_name["exegol-box1"].status == "running"
        offered = web.get(ENG).json()["status"]["primary"]
        assert (offered["label"], offered["a"]["available"]) == ("Start", False)
        during.append(offered["a"]["reason"])
        said = CliRunner().invoke(cli, ["start", "-d", str(d)])
        assert said.exit_code == 2
        during.append(said.output)
        with pytest.raises(CoordinatorLocked) as run:                      # one whose start was allowed just before
            CoordinatorLock(d).acquire()
        during.append(str(run.value))
        with pytest.raises(CommandError) as second:
            HostPods(d, frozen_cfg).up(no_wait=True)
        during.append(str(second.value))
        assert CliRunner().invoke(cli, ["hold", "10.0.0.5", "-d", str(d)]).exit_code == 0
        with EventStore(d) as s:
            assert len(s.projected(RQ.REQUESTS).open()) == 1
        if fails:
            raise subprocess.TimeoutExpired("exegol", 1)
    host.meanwhile = meanwhile
    with pytest.raises(CommandError, match="timed out") if fails else contextlib.nullcontext():
        HostPods(d, frozen_cfg).up(no_wait=True)
    assert len(during) == 4 and all("still being made" in x and "already running" not in x for x in during), during
    assert _actions(web)["start"]["available"]
    with EventStore(d) as s:
        assert s.projected(RQ.REQUESTS).open() == [] and LC.row_held(s.state, s.state["coverage"][0]) is not None


def test_the_host_agent_relays_a_forced_removal_as_the_forced_command_with_its_reason_as_one_argument(tmp_path, fakes):
    """The reason follows `--`, so one that reads as an option still reaches the forced command whole."""
    from magi import agent as A
    spawned: list[list[str]] = []
    fakes.setattr(A.Host, "spawn", lambda _self, cmd: spawned.append(cmd) or {"id": "j", "cmd": " ".join(cmd)})
    root, d = seed_engagement(tmp_path, env=fakes)
    c = _AnyClient(A.create_app(token="t0k", repo=tmp_path))
    reason = "--root /tmp the lab is reset"
    for body in ({"dir": str(d)}, {"dir": str(d), "reason": reason}):
        assert c.post("/pod/remove", json=body, headers={"X-Magi-Token": "t0k"}).status_code == 200
    head = len(A.magi_argv(tmp_path))
    plain, forced = (cmd[head:] for cmd in spawned)
    assert plain == ["pod", "remove", "-d", str(d.resolve()), "--yes"]
    assert forced == ["pod", "remove!", "-d", str(d.resolve()), "--yes", "--", reason]
    FakePods.status_of = "running"
    with held_lock(d):
        res = CliRunner().invoke(cli, forced)
    assert res.exit_code == 0 and PODS == [("remove", "box1", reason)], res.output
    assert reason in audit_lines(root, "cmd.pod-remove!")[-1]["detail"]


def test_cancel_names_only_a_running_worker(tmp_path, fakes):
    c, _root, d = seeded_client(tmp_path, browser=True)
    _live(d)
    acts = _actions(c)
    assert acts["cancel"]["available"] and acts["cancel"]["choices"] == {"target": ["10.0.0.5", "handler:10.0.0.5"]}
    r = command(c, "cancel", target="10.0.0.9", confirm="yes")
    assert r.status_code == 409 and "10.0.0.9" in r.json()["error"] and not (d / "coordinator.cmd").exists()


def test_a_signal_that_reaches_no_process_is_a_refusal_and_audited_as_one(tmp_path, fakes):
    """The run ticks on a host this web cannot signal."""
    c, root, d = seeded_client(tmp_path, browser=True)
    live_heartbeat(d, "running", pid=66, host="elsewhere")
    r = command(c, "stop", signal=True, confirm="yes")
    assert r.status_code == 409 and "cannot signal pid 66" in r.json()["error"]
    assert audit_lines(root, "cmd.stop")[-1]["outcome"] == "refused"


def test_available_actions_reports_each_command_and_whether_it_can_run(tmp_path, fakes):
    c, _root, d = seeded_client(tmp_path, browser=True)                              # paused heartbeat, one pending gate
    paused = _actions(c)
    assert set(paused) == set(REGISTRY)
    assert {b["name"] for b in c.get(f"{ENG}/actions").json()["console"]} == {"status", "help"}
    assert not paused["start"]["available"] and not paused["stop"]["available"]
    assert paused["cancel"]["available"] and paused["cancel"]["choices"] == {"target": ["10.0.0.5"]}  # its session's work
    assert paused["approve"]["choices"] == {"target": ["10.0.0.5"]}
    delete = paused["delete"]
    assert delete["confirm"] == "typed" and delete["typed"] == "box1" and paused["stop"]["max_confirm"] == "confirm"
    assert paused["steer"]["choices"] == {"target": ["*", "10.0.0.5"]} and paused["steer!"]["choices"] == {"target": ["10.0.0.5"]}
    assert paused["set"]["choices"]["key"][0] == "mode"
    _live(d)
    live = _actions(c)
    assert not live["start"]["available"] and live["stop"]["available"] and not live["archive"]["available"]
    # every unavailable command carries its reason
    assert all(a["reason"] for acts in (paused, live) for a in acts.values() if not a["available"])
    assert c.get("/api/e/labs/nope/actions").status_code == 404


def test_pod_commands_report_the_pod_and_the_backend(tmp_path, fakes):
    c, _root, _d = seeded_client(tmp_path, browser=True)

    def acts(status: str, blocked: str = "") -> dict:
        FakePods.status_of, FakePods.blocked_why = status, blocked
        a = _actions(c)
        return {"up": a["pod-up"], "start": a["start"], "stop": a["pod-down"], "remove": a["pod-remove"]}

    def can(got: dict) -> list[bool]:
        return [got[k]["available"] for k in ("up", "start", "stop", "remove")]

    running, exited = acts("running"), acts("exited")
    assert can(running) == [False, True, True, True] and can(exited) == [True, False, False, True]
    assert running["remove"]["confirm"] == "confirm" and running["stop"]["max_confirm"] == "none"   # only a removal asks
    assert can(acts("absent"))[2:] == [False, False]  # no pod to stop or remove
    down = acts("absent", BLOCKED)
    assert not down["up"]["available"] and down["up"]["reason"] == BLOCKED and not down["start"]["available"]
    agentless = acts("running", BLOCKED)
    assert agentless["stop"]["available"]  # stopping needs no agent
    assert not agentless["remove"]["available"] and agentless["remove"]["reason"] == BLOCKED


def test_agent_pods_read_the_host_agents_last_answer_without_calling_it(tmp_path):
    calls: list[str] = []

    class Agent(FakeAgent):
        def jobs(self):
            calls.append("jobs")
            return super().jobs()

    agent = Agent()
    agent.down = True                                    # the host agent answers no call
    pods = web_pods.AgentPods(tmp_path, dict, lambda: None, agent)
    assert pods.blocked("up", "absent") == "" and pods.blocked("remove", "exited") == "" and not calls   # nothing seen yet
    with pytest.raises(AgentError):
        web_pods.agent_call(agent, lambda a: a.jobs())
    down = pods.blocked("up", "absent")
    assert "refused" in down and pods.blocked("remove", "exited") == down  # the agent's own failure, named
    assert pods.blocked("up", "exited") == ""                     # an existing container starts through Docker
    agent.down = False
    web_pods.agent_call(agent, lambda a: a.jobs())
    assert pods.blocked("up", "absent") == "" and calls == ["jobs", "jobs"]
    agent.token = ""
    assert "MAGI_AGENT_TOKEN" in pods.blocked("remove", "exited")


def test_start_with_docker_unreachable_is_a_refusal_and_leaves_no_run_header(tmp_path, monkeypatch):
    """Start in the stack reaches the core container by Docker: unreachable is an audited refusal, never a 500."""
    import docker.errors
    unreachable = Containers(error=docker.errors.DockerException("Error while fetching server API version: Connection refused"))

    monkeypatch.setattr(web_pods, "AgentPods", FakePods)
    monkeypatch.setattr(FakePods, "status_of", "running")
    monkeypatch.setenv("MAGI_RUN_CONTAINER", "magi-core")
    monkeypatch.setenv("DOCKER_HOST", "unix:///nonexistent.sock")                 # the console's app: Docker from env
    c, root, d = seeded_client(tmp_path, browser=True, docker_client=unreachable)
    r = command(c, "start")
    msg = r.json()["error"]
    assert r.status_code == 409 and r.json()["ok"] is False and "Docker" in msg and "Connection refused" in msg
    assert not (d / "coordinator.out").exists()
    line = audit_lines(root)[-1]
    assert line["action"] == "cmd.start" and line["outcome"] == "refused" and "Docker" in line["detail"]
    ok, msg = _invoke("console", root, d, "start", "/start", [], {})                         # the console: the same refusal
    assert not ok and "Docker" in msg and not (d / "coordinator.out").exists()


@pytest.mark.security
def test_every_pod_creating_path_refuses_a_pod_that_reaches_the_host(tmp_path, monkeypatch, harness_yaml):
    """`magi pod up`, `magi new --up` and the host agent's /pod/up apply the one `pods/hostsafe.py` check, to
    engagement.yaml and to harness.yaml's `pods.wrapper_default_args`."""
    import magi.agent as A
    from magi.engagement.loader import load_engagement
    from magi.pods import hostsafe
    from magi.pods.manager import PodInfo, PodManager
    created: list[Path] = []

    def create(self, eng, d, wait_ready=True):
        created.append(d)
        return PodInfo(slug=eng.slug, container=f"exegol-{eng.slug}", status="running")
    monkeypatch.setattr(PodManager, "info_for", lambda self, eng, d: None)
    monkeypatch.setattr(PodManager, "wrapper_available", lambda self: "/opt/exegol")
    monkeypatch.setattr(PodManager, "create", create)
    monkeypatch.setattr(A, "Job", lambda *_a, **_k: pytest.fail("the host agent spawned a pod job"))
    root, d = seed_engagement(tmp_path)
    doc = yaml.safe_load((d / "engagement.yaml").read_text())
    doc["pod"] = {"wrapper_args": ["--privileged"], "caps": ["SYS_ADMIN"], "workspace": "../..",
                  "vpn": "../../../.env", "ports": ["127.0.0.1:80:80"], "image": "full;id"}
    (d / "engagement.yaml").write_text(yaml.safe_dump(doc))
    why = hostsafe.refusal_text(load_engagement(d).pod, d)
    assert all(k in why for k in ("pod.wrapper_args", "pod.caps", "pod.workspace", "pod.vpn",
                                  "pod.ports", "pod.image"))
    res = CliRunner().invoke(cli, ["pod", "up", "-d", str(d)])
    assert res.exit_code != 0 and why in " ".join(res.output.split()) and not created
    r = TestClient(A.create_app(token="t0k", repo=tmp_path)).post("/pod/up", json={"dir": str(d)}, headers={"X-Magi-Token": "t0k"})
    assert r.status_code == 400 and r.json()["detail"] == why
    monkeypatch.setattr(hostsafe, "refusal_text", lambda pod, eng_dir: "pod.caps: not allowed: ['SYS_ADMIN']")
    res = CliRunner().invoke(cli, ["new", "box2", "--work", "flag-hunt", "--owner", "lab", "--root", str(root), "--scope", "host 10.0.0.9", "--up"])
    assert res.exit_code == 2 and "pod.caps: not allowed" in res.output and not created
    monkeypatch.setattr(hostsafe, "refusal_text", lambda pod, eng_dir: "")
    doc["pod"] = {}
    (d / "engagement.yaml").write_text(yaml.safe_dump(doc))
    for bad, said in (({"network": "host"}, "gateway needs a network of the pod's own"),
                      ({"wrapper_args": ["-p", "80:80"]}, "name the port in pod.ports")):
        (d / "engagement.yaml").write_text(yaml.safe_dump({**doc, "pod": {"gateway": "record", **bad}}))
        res = CliRunner().invoke(cli, ["pod", "up", "-d", str(d)])
        assert res.exit_code != 0 and said in " ".join(res.output.split()) and not created, (bad, res.output)
    (d / "engagement.yaml").write_text(yaml.safe_dump(doc))
    good = harness_yaml.read_text()
    for bad in (["--privileged"], ["--cap", "SYS_ADMIN"], ["--device", "/dev/sda"]):
        cfg = yaml.safe_load(good)
        cfg["pods"]["wrapper_default_args"] = bad
        harness_yaml.write_text(yaml.safe_dump(cfg))
        res = CliRunner().invoke(cli, ["pod", "up", "-d", str(d)])
        assert res.exit_code != 0 and f"pods.wrapper_default_args: not allowed: {bad}" in res.output, (bad, res.output)
        assert not created, bad
    harness_yaml.write_text(good)
    assert CliRunner().invoke(cli, ["pod", "up", "-d", str(d)]).exit_code == 0 and created == [d]


def test_pod_up_installs_the_tools_its_type_declares_before_it_creates_the_pod(tmp_path, monkeypatch):
    """Only the manifest ids not recorded at their pin, in one call with one audit line; a failed install
    creates no pod."""
    from magi.commands import pods as P
    from magi.pods.manager import PodInfo, PodManager
    body = 'echo "$@" >> "$(dirname "$0")/calls"; echo "stand-in: $*"; exit "${STAND_IN_EXIT:-0}"'
    repo = tool_repo(tmp_path, body=body)                       # the checkout the install runs in: a stand-in script
    calls = repo / "scripts" / "calls"
    held = tmp_path / "my-resources"
    (held / ".provisioned").mkdir(parents=True)
    pins = {i: s.version for i, s in PV.manifest().items()}
    tools = profiles("codeaudit").work.tools
    assert len(tools) >= 3
    current, outdated, *absent = tools
    (held / ".provisioned" / current).write_text(pins[current])        # recorded at its pin: skipped
    (held / ".provisioned" / outdated).write_text("0.0.1")             # recorded at an older pin: installed again
    monkeypatch.setenv("MAGI_EXEGOL_MY_RESOURCES", str(held))
    monkeypatch.setattr(P, "repo_root", lambda: repo)
    created: list[str] = []

    def create(self, eng, d, wait_ready=True):
        created.append(calls.read_text() if calls.exists() else "")     # what had been installed when the pod was made
        return PodInfo(slug=eng.slug, container=f"exegol-{eng.slug}", status="running")
    monkeypatch.setattr(PodManager, "info_for", lambda self, eng, d: None)
    monkeypatch.setattr(PodManager, "wrapper_available", lambda self: "/opt/exegol")
    monkeypatch.setattr(PodManager, "create", create)
    root = tmp_path / "engagements"
    source = {"kind": "repo", "value": "https://git.example/app", "commit": "0123456789abcdef0123456789abcdef01234567"}
    ca = new_engagement(root / "codeaudits" / "src", "src", "codeaudit", scope=[source])
    lab = new_engagement(root / "osints" / "box", "box", "osint", scope=[{"kind": "host", "value": "10.0.0.5"}])

    want = ",".join([outdated, *absent])
    res = CliRunner().invoke(cli, ["pod", "up", "-d", str(ca)])
    assert res.exit_code == 0 and f"installed {want.replace(',', ', ')} in " in res.output
    assert created == [f"--only {want} --apply --image free\n"]             # built in the pod's image
    [line] = audit_lines(root, "agent.tool.install")
    assert (line["outcome"], line["status"], line["tool"], line["client"], line["engagement"]) == (
        "ok", 200, want, "cli", "codeaudits/src")

    for i in tools:                                                    # what the script records when it installs
        (held / ".provisioned" / i).write_text(pins[i])
    res = CliRunner().invoke(cli, ["pod", "up", "-d", str(ca)])
    assert res.exit_code == 0 and "installed" not in res.output
    assert len(created) == 2 and calls.read_text() == created[0]       # created again, nothing installed first

    (held / ".provisioned" / absent[0]).unlink()
    monkeypatch.setenv("STAND_IN_EXIT", "3")
    res = CliRunner().invoke(cli, ["pod", "up", "-d", str(ca)])
    out = " ".join(res.output.split())
    assert res.exit_code == 2 and "Pod up refused" in out and f"stand-in: --only {absent[0]} --apply --image free" in out
    assert len(created) == 2                                           # the pod was not created
    assert [(a["outcome"], a["code"]) for a in audit_lines(root, "agent.tool.install")][-1] == ("error", 3)

    installs = calls.read_text()
    assert CliRunner().invoke(cli, ["pod", "up", "-d", str(lab)]).exit_code == 0           # a type without tools
    assert len(created) == 3 and calls.read_text() == installs


def test_a_tool_built_on_another_interpreter_of_the_image_is_held_and_one_of_another_commit_is_not(tmp_path):
    """The operator pins SkillSpector's commit; the interpreter in the version is the image's."""
    known = PV.manifest()
    spec = known["skillspector"]
    commit, rest = spec.version.split(" ", 1)
    assert rest.startswith("py=")
    marker = tmp_path / ".provisioned" / "skillspector"
    marker.parent.mkdir()

    def in_pod(script, args):
        return 0, f"{args[0]}\n{marker.read_text()}\n{args[0]}\n", ""
    for text, held in ((spec.version, True), (f"{commit} py=/root/.pyenv/versions/3.13.99/bin/python3", True),
                       (f"{'0' * 40} {rest}", False), (f"{commit} extra==1 {rest}", False), ("", False)):
        marker.write_text(text)
        assert PV.unprovisioned(["skillspector"], known, tmp_path) == ([] if held else ["skillspector"])
        assert PV.held_in_pod([spec], in_pod) == ({"skillspector"} if held else set())


# ---------------------------------------------------------------- confirmations are the server's
def test_confirm_levels_are_enforced_server_side_whatever_the_front_end(tmp_path, fakes):
    c, root, d = seeded_client(tmp_path, browser=True)
    for body in ({}, {"confirm": "yes"}, {"confirm": "BOX1"}):            # the typed slug, exactly
        r = command(c, "delete", **body)
        assert r.status_code == 428 and "box1" in r.json()["error"] and d.exists(), body
    assert command(c, "set", key="mode", value="auto").status_code == 428
    ok, msg = _invoke("console", root, d, "delete", "/delete", [], {})
    assert not ok and "box1" in msg and d.exists()
    for line in ("/archive", "/delete --confirm=nope"):                    # the console's refusals wait on the confirmation too
        ok, msg = _invoke("console", root, d, line.split()[0].lstrip("/"), line, [], {})
        assert not ok and d.exists(), line
    res = CliRunner().invoke(cli, ["delete", "-d", str(d)])
    assert res.exit_code == 2 and "REFUSED" in res.output and "box1" in res.output and d.exists()
    for body in ({"confirm": "yes"}, {"confirm": "BOX1"}):                  # purging evidence: the typed slug too
        r = command(c, "archive", purge_evidence=True, **body)
        assert r.status_code == 428 and "box1" in r.json()["error"] and d.exists(), body
    res = CliRunner().invoke(cli, ["archive", "--purge-evidence", "--yes", "-d", str(d)])
    assert res.exit_code == 2 and "REFUSED" in res.output and "box1" in res.output and d.exists()
    acts = _actions(c)
    assert acts["archive"]["confirm"] == "confirm" and acts["archive"]["typed"] == "box1"
    r = command(c, "delete", confirm="box1", remove_pod=False)
    assert r.status_code == 200 and r.json()["ok"] and r.json()["redirect"] == {"page": "/"} and not d.exists()


def test_refused_and_confirmed_commands_are_audited(tmp_path, fakes):
    c, root, d = seeded_client(tmp_path, browser=True)
    assert _cmd(c, "finish", note="the client ended the test window")["status"] == 428
    assert _cmd(c, "finish", note="the client ended the test window", confirm="1")["ok"]
    refused, ok = audit_lines(root, "cmd.finish")
    assert refused["outcome"] == "refused" and ok["outcome"] == "ok"
    assert "web" in ok["detail"] and "/finish" in ok["detail"]
    assert GL.finish(EventStore(d).state)


def test_a_row_command_naming_a_repository_with_surfaces_acts_on_each_surface(tmp_path, fakes):
    c, _root, d = seeded_client(tmp_path, browser=True, env=fakes)
    _apply(*_TRACKED)(d)
    rows = [f"{REPO}#{t}" for t in SURFACES_OF]
    assert _cmd(c, "steer", target=REPO, text="read the parser")["ok"]
    assert _cmd(c, "hold", target=REPO)["ok"]
    st = EventStore(d).state
    assert [(x["scope_item"], x["text"]) for x in st["steers"]] == [(si, "read the parser") for si in rows]
    held = {r["scope_item"]: LC.row_held(st, r) for r in st["coverage"]}
    assert {si: g["ask"] for si, g in held.items() if g} == dict.fromkeys(rows, "hold")
    seq = last_seq(d)
    # every surface is held: nothing to hold, nothing recorded
    assert not _cmd(c, "hold", target=REPO)["ok"] and last_seq(d) == seq
