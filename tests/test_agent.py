"""The host agent (`magi.agent`): token auth and its throttle, the pod and compose endpoints and what they refuse,
the TCP source allowlist and gateway bind, and the listeners `run` serves."""
import pytest
import yaml
from fastapi.testclient import TestClient
from fixtures.agent import MagiNetwork as _FakeDocker
from fixtures.agent import agent_client as _agent
from fixtures.agent import agent_repo as _agent_repo
from fixtures.agent import tool_repo as _tool_repo
from fixtures.audit import audit_lines
from fixtures.engyaml import new_engagement
from fixtures.fake_docker import ProcessRunner as _RunnerC
from fixtures.fake_docker import stack as _Docker
from fixtures.heartbeat import live_heartbeat
from fixtures.host_agent import _SPAWNED, _NoJob

from magi.config.edit import HarnessEditor


@pytest.mark.security
def test_host_agent_compose_takes_only_build_up_restart_pull_or_down_behind_the_token_and_lists_the_job_it_spawns(
        tmp_path, monkeypatch):
    """The job's command is recorded and never run (`fixtures.agent.agent_client`)."""
    c = _agent(tmp_path, monkeypatch)
    assert c.get("/health").status_code == 401
    h = c.get("/health", headers={"X-Magi-Token": "t0k"})
    assert h.status_code == 200 and h.json()["ok"] is True
    assert c.post("/pod/up", json={"dir": str(tmp_path / "nope")}, headers={"X-Magi-Token": "t0k"}).status_code == 404
    assert c.post("/compose", json={"action": "rm", "services": []}, headers={"X-Magi-Token": "t0k"}).status_code == 400
    for action in ("stop", "kill", "exec", "run", "create", "config", "logs", "up -d", "UP", ""):
        r = c.post("/compose", json={"action": action, "services": []}, headers={"X-Magi-Token": "t0k"})
        assert r.status_code == 400, action
    assert c.get("/jobs", headers={"X-Magi-Token": "t0k"}).json() == []                   # nothing spawned
    r = c.post("/compose", json={"action": "pull", "services": ["nothing-here"]}, headers={"X-Magi-Token": "t0k"})
    assert r.status_code == 200
    jobs = c.get("/jobs", headers={"X-Magi-Token": "t0k"})                  # the spawn happened: the job is listed
    assert jobs.status_code == 200 and any(j["id"] == r.json()["id"] for j in jobs.json())


def test_host_agent_compose_rejects_flag_tokens_in_services(tmp_path):
    """compose parses argv: a services token like -f or --profile would be a flag, so only plain
    compose service names are accepted — anything else is a 400 and no job is spawned."""
    from magi.agent import create_app
    c = TestClient(create_app(token="t0k", repo=tmp_path, docker=lambda: _Docker(_RunnerC())))
    for bad in (["-f", "/tmp/evil.yaml"], ["--profile=evil"], ["x", "-v", "/:/x"], [""], ["UPPER"]):
        r = c.post("/compose", json={"action": "up", "services": bad}, headers={"X-Magi-Token": "t0k"})
        assert r.status_code == 400, bad
    assert c.get("/jobs", headers={"X-Magi-Token": "t0k"}).json() == []
    r = c.post("/compose", json={"action": "up", "services": ["runner-pi", "magi-core"]},
               headers={"X-Magi-Token": "t0k"})
    assert r.status_code == 200 and r.json()["cmd"].split() == ["docker", "compose", "up", "-d",
                                                                "runner-pi", "magi-core"]


@pytest.mark.parametrize("pins_sync", [True, False])
def test_host_agent_build_syncs_dockerfile_pins_before_spawning(tmp_path, pins_sync):
    """A build first syncs the Dockerfile's version pins from harness.yaml; when they cannot be synced it is a 500
    and nothing is spawned."""
    from magi.agent import create_app
    repo = _agent_repo(tmp_path)
    dockerfile = repo / "docker/runner-pi/Dockerfile"
    if pins_sync:
        # harness.yaml's pins drift ahead of the Dockerfile (a web update wrote the yaml pins only)
        HarnessEditor(repo / "harness.yaml").set_runner("pi", cli_version="1.2.0", extension_version="3.5.0")
    else:
        dockerfile.write_text("FROM debian:trixie-slim\nRUN true\n")   # no ARG line
    c = TestClient(create_app(token="t0k", repo=repo))
    r = c.post("/compose", json={"action": "build", "services": []}, headers={"X-Magi-Token": "t0k"})
    jobs = c.get("/jobs", headers={"X-Magi-Token": "t0k"}).json()
    if pins_sync:
        assert r.status_code == 200 and len(jobs) == 1
        pins = dockerfile.read_text()
        assert "ARG PI_VERSION=1.2.0" in pins and "ARG PI_AUTH_VERSION=3.5.0" in pins
    else:
        assert r.status_code == 500
        assert jobs == []                                                   # nothing spawned


def test_host_agent_compose_refuses_stop_or_recreate_while_a_coordinator_is_live(tmp_path, monkeypatch):
    c = _agent(tmp_path, monkeypatch)
    hdr = {"X-Magi-Token": "t0k"}
    live_heartbeat(tmp_path / "engagements" / "labs" / "box1", "starting")
    for action in ("up", "restart", "down"):
        r = c.post("/compose", json={"action": action, "services": []}, headers=hdr)
        assert r.status_code == 409 and "labs/box1" in r.json()["detail"] and "force" in r.json()["detail"], action
    assert c.get("/jobs", headers=hdr).json() == []                                     # nothing spawned
    r = c.post("/compose", json={"action": "pull", "services": []}, headers=hdr)        # images only: not guarded
    assert r.status_code == 200
    r = c.post("/compose", json={"action": "up", "services": ["magi-core"], "force": True}, headers=hdr)
    assert r.status_code == 200 and r.json()["cmd"] == "docker compose up -d magi-core"


def test_host_agent_compose_proceeds_without_a_live_coordinator(tmp_path, monkeypatch):
    c = _agent(tmp_path, monkeypatch)
    live_heartbeat(tmp_path / "engagements" / "labs" / "box1", "stopped")
    live_heartbeat(tmp_path / "engagements" / "labs" / "box2", "running", age_s=600)
    r = c.post("/compose", json={"action": "restart", "services": []}, headers={"X-Magi-Token": "t0k"})
    assert r.status_code == 200 and r.json()["cmd"] == "docker compose restart"


def test_host_agent_lists_the_compose_services_to_its_token_holder_only(tmp_path, monkeypatch):
    """magi-web asks because its Docker proxy lists no container; both output forms of `docker compose ps` are
    read, and over TCP magi-web alone is answered."""
    import json
    import os

    import magi.agent as A
    rows = [{"Service": "magi-core", "Name": "magi-core", "State": "running", "Image": "magi-magi-core", "ID": "c1"},
            {"Service": "runner-pi", "Name": "magi-runner-pi", "State": "exited", "Image": "magi-runner-pi"}]
    want = [{"service": "magi-core", "name": "magi-core", "status": "running", "image": "magi-magi-core"},
            {"service": "runner-pi", "name": "magi-runner-pi", "status": "exited", "image": "magi-runner-pi"}]
    bin_dir, seen = tmp_path / "bin", tmp_path / "seen"
    bin_dir.mkdir()
    docker = bin_dir / "docker"

    def compose_prints(out: str, code: int = 0) -> None:
        docker.write_text(f'#!/bin/sh\necho "$(pwd -P) $*" > "{seen}"\ncat <<\'EOF\'\n{out}\nEOF\nexit {code}\n')
        docker.chmod(0o755)
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ['PATH']}")
    app, h = A.create_app(token="t0k", repo=tmp_path), {"X-Magi-Token": "t0k"}
    c = TestClient(app)
    compose_prints("\n".join(json.dumps(r) for r in rows))
    assert c.get("/compose/ps").status_code == 401 and not seen.exists()
    r = c.get("/compose/ps", headers=h)
    assert r.status_code == 200 and r.json() == want
    compose_prints(json.dumps(rows))
    assert c.get("/compose/ps", headers=h).json() == want
    gated = A.SourceGate(app, A.Reach(["172.19.0.3/32"]).grant)
    assert TestClient(gated, client=("172.19.0.3", 1)).get("/compose/ps", headers=h).status_code == 200
    assert TestClient(gated, client=("172.19.0.5", 1)).get("/compose/ps", headers=h).status_code == 403   # a runner
    compose_prints("no configuration file provided: not found", code=14)
    r = c.get("/compose/ps", headers=h)
    assert r.status_code == 502 and "no configuration file provided" in r.json()["detail"]


def _agent_engagements(tmp_path, monkeypatch):
    from magi import agent as A
    monkeypatch.setattr(A, "Job", _NoJob)
    _SPAWNED.clear()
    root = tmp_path / "engagements"
    good = new_engagement(root / "labs" / "box1", "box1", "lab")
    outside = new_engagement(tmp_path / "elsewhere" / "labs" / "box2", "box2", "lab")
    return A, root, good, outside


# ---------------------------------------------------------------- reach: bind set, source allowlist, auth throttle, engagement dirs, wrapper_args
def test_host_agent_pod_endpoints_accept_only_engagement_dirs_under_the_root(tmp_path, monkeypatch):
    A, root, good, outside = _agent_engagements(tmp_path, monkeypatch)
    (root / "labs" / "escape").symlink_to(outside, target_is_directory=True)           # symlinked dir leaving the root
    linked = root / "labs" / "linkedyaml"
    linked.mkdir()
    (linked / "engagement.yaml").symlink_to(outside / "engagement.yaml")               # yaml leaving the dir
    (root / "_archive" / "labs" / "old").mkdir(parents=True)
    (root / "_archive" / "labs" / "old" / "engagement.yaml").write_text((good / "engagement.yaml").read_text())
    c = TestClient(A.create_app(token="t0k", repo=tmp_path))
    h = {"X-Magi-Token": "t0k"}
    cases = {str(outside): 403, str(root / "labs" / "escape"): 403, str(linked): 403, str(root / "_archive" / "labs" / "old"): 403,
             str(root / "labs"): 403, str(root): 403, str(root / "labs" / "box1" / ".." / ".." / ".." / "elsewhere" / "labs" / "box2"): 403,
             "engagements/labs/box1": 400, str(root / "labs" / "nope"): 404, "/etc": 403}
    for endpoint in ("/pod/up", "/pod/remove"):
        for d, code in cases.items():
            assert c.post(endpoint, json={"dir": d}, headers=h).status_code == code, (endpoint, d)
    assert _SPAWNED == []                                                               # nothing was spawned
    via_dotdot = str(root / "labs" / "box1" / ".." / "box1")
    assert c.post("/pod/up", json={"dir": via_dotdot}, headers=h).status_code == 200
    assert c.post("/pod/remove", json={"dir": str(good)}, headers=h).status_code == 200
    up, down = _SPAWNED
    assert up[-4:] == ["pod", "up", "-d", str(good.resolve())]        # the resolved path, not the raw one; the job waits for the pod
    assert down[-4:] == ["remove", "-d", str(good.resolve()), "--yes"]


def test_host_agent_refuses_wrapper_args_that_reach_the_host(tmp_path, monkeypatch):
    from magi.pods.hostsafe import wrapper_args_refused
    A, _root, good, _outside = _agent_engagements(tmp_path, monkeypatch)
    for bad in (["--privileged"], ["-V", "/:/host"], ["--volume=/:/host"], ["-d", "/dev/sda"], ["-w", "/etc"], ["-cwd"],
                ["--hosts-file", "/etc/shadow"], ["--network", "host"], ["--cap", "SYS_ADMIN"], ["--desktop-config", "http:0.0.0.0:80"],
                ["--comment"], ["--comment", "--privileged"], ["other-tag"], ["--priv"], ["-eFOO=1"], ["--vpn", "/x"],
                ["-p", "127.0.0.1:8443:443"], ["--port=0.0.0.0:80:80"], ["-p", "80/tcp"], ["-p", "70000"]):
        assert wrapper_args_refused(bad), bad
    assert wrapper_args_refused(["-e", "FOO=1", "--env=BAR=2", "--comment", "client X", "-P", "redteam", "-l",
                                 "--no-gui", "--log-method", "script", "-p", "8443:443", "--port=9000-9002:tcp"]) == []
    c = TestClient(A.create_app(token="t0k", repo=tmp_path))
    h = {"X-Magi-Token": "t0k"}
    doc = yaml.safe_load((good / "engagement.yaml").read_text())
    doc.setdefault("pod", {})["wrapper_args"] = ["-e", "FOO=1", "--privileged"]
    (good / "engagement.yaml").write_text(yaml.safe_dump(doc))
    r = c.post("/pod/up", json={"dir": str(good)}, headers=h)
    assert r.status_code == 400 and "--privileged" in r.json()["detail"] and _SPAWNED == []
    for field, value, shown in (("caps", ["NET_ADMIN", "SYS_ADMIN"], "SYS_ADMIN"), ("workspace", "../..", "pod.workspace"),
                                ("workspace", "findings", "pod.workspace")):
        doc["pod"] = {field: value}                       # a hand edit the settings resolver never saw
        (good / "engagement.yaml").write_text(yaml.safe_dump(doc))
        r = c.post("/pod/up", json={"dir": str(good)}, headers=h)
        assert r.status_code == 400 and shown in r.json()["detail"] and _SPAWNED == [], field
    doc["pod"] = {"caps": ["NET_ADMIN"], "workspace": "workspace"}
    doc["pod"]["wrapper_args"] = ["-e", "FOO=1", "--comment", "lab"]
    (good / "engagement.yaml").write_text(yaml.safe_dump(doc))
    assert c.post("/pod/up", json={"dir": str(good)}, headers=h).status_code == 200 and len(_SPAWNED) == 1


@pytest.mark.parametrize("path", ["/jobs", "/tool/install"])
def test_host_agent_throttles_failed_tokens_per_source(tmp_path, path):
    """Failed tokens lock the source out (the right token refused too, with Retry-After) on every authenticated
    endpoint; another source is unaffected, the lock expires, and a success clears the failures."""
    from magi.agent import create_app
    repo = _tool_repo(tmp_path)
    app = create_app(token="t0k", repo=repo)
    now = [0.0]
    app.state.auth_throttle.clock = lambda: now[0]
    c = TestClient(app)

    def hit(headers: dict[str, str]):
        if path == "/jobs":
            return c.get(path, headers=headers)
        return c.post(path, json={"tool": "grpcurl"}, headers=headers)
    for hdr in [{}] + [{"X-Magi-Token": "guess"}] * app.state.auth_throttle.free:
        assert hit(hdr).status_code == 401
    locked = hit({"X-Magi-Token": "t0k"})
    assert locked.status_code == 429 and int(locked.headers["retry-after"]) >= 1       # right token refused while locked
    assert not (repo / "scripts" / "ran").exists() and audit_lines(repo / "engagements") == []
    assert TestClient(app, client=("172.19.0.3", 1)).get("/jobs", headers={"X-Magi-Token": "t0k"}).status_code == 200
    now[0] += 3
    assert c.get("/jobs", headers={"X-Magi-Token": "t0k"}).status_code == 200          # lock over; success clears it
    for _ in range(app.state.auth_throttle.free):
        assert c.get("/jobs", headers={"X-Magi-Token": "guess"}).status_code == 401    # the free failures are back
    assert c.get("/jobs", headers={"X-Magi-Token": "t0k"}).status_code == 200


_SERVED = '''
import os
import sys
from pathlib import Path

sys.path[:0] = sys.argv[1].split(os.pathsep)
import docker
from fixtures.agent import MagiNetwork

import magi.agent as A

docker.from_env = lambda *a, **k: MagiNetwork("172.19.0.3", gateway="127.0.0.1")
A.socket_path = lambda repo=A.REPO: Path(sys.argv[2])
A.run(port=int(sys.argv[3]), token="t0k")
'''


def test_host_agent_run_serves_the_unix_socket_as_is_and_every_tcp_listener_behind_the_source_gate(tmp_path):
    """The unix socket's file mode is its gate. The TCP gate reads the peer's address, never a forwarded header;
    here the magi network's gateway is loopback and magi-web is 172.19.0.3."""
    import os
    import signal
    import socket
    import subprocess
    import sys
    from pathlib import Path

    import httpx
    from fixtures.wait import until

    import magi.agent as A
    sock = tmp_path / "agent" / "agent.sock"
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    # the agent's own variables are the test's to give; FORWARDED_ALLOW_IPS left at uvicorn's default (loopback)
    env = {k: v for k, v in os.environ.items() if not k.startswith("MAGI_AGENT_") and k != "FORWARDED_ALLOW_IPS"}
    paths = os.pathsep.join([str(Path(A.__file__).resolve().parents[1]), str(Path(__file__).resolve().parent)])
    agent = subprocess.Popen([sys.executable, "-c", _SERVED, paths, str(sock), str(port)], env=env,
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)

    def listening() -> bool:
        with socket.socket(socket.AF_UNIX) as u, socket.socket() as t:
            return u.connect_ex(str(sock)) == 0 and t.connect_ex(("127.0.0.1", port)) == 0
    try:
        assert until(lambda: agent.poll() is not None or listening(), timeout=30) and agent.poll() is None
        assert A.AgentClient(url=f"unix:{sock}", token="t0k").jobs() == []                 # the unix socket: as is
        h = {"X-Magi-Token": "t0k"}
        r = httpx.get(f"http://127.0.0.1:{port}/jobs", headers=h)
        assert (r.status_code, r.json()) == (403, {"detail": "source not allowed"})       # TCP: the gate, first
        r = httpx.get(f"http://127.0.0.1:{port}/jobs", headers={**h, "X-Forwarded-For": "172.19.0.3"})
        assert (r.status_code, r.json()) == (403, {"detail": "source not allowed"})       # the peer, never the header
    finally:
        agent.send_signal(signal.SIGTERM)
        out = agent.communicate(timeout=30)[0]
    assert agent.returncode == 0 and f"magi agent listening on 127.0.0.1:{port}" in out, out


@pytest.mark.security
def test_host_agent_answers_only_magi_web_on_tcp_never_loopback_or_a_host_address(tmp_path, monkeypatch):
    """The allowlist is magi-web's own address, not the network's subnet, and a refused source gets 403 before its
    token is read; the gateway and LAN addresses are what a `pod.network=host` pod connects from."""
    import ipaddress

    import pytest

    import magi.agent as A
    docker = _FakeDocker("172.19.0.3")
    reach = A.Reach()
    assert reach.refresh(docker) == "172.19.0.1"                                         # the gateway to bind
    app = A.create_app(token="t0k", repo=tmp_path)
    gated = A.SourceGate(app, reach.grant)
    h = {"X-Magi-Token": "t0k"}
    for source, code in (("172.19.0.3", 200), ("::ffff:172.19.0.3", 200), ("127.0.0.1", 403), ("::1", 403),
                         ("::ffff:127.0.0.1", 403), ("172.19.0.5", 403), ("172.19.0.1", 403), ("172.18.0.4", 403),
                         ("172.17.0.5", 403), ("172.20.0.2", 403), ("192.168.1.20", 403), ("testclient", 403), ("", 403)):
        r = TestClient(gated, client=(source, 1)).get("/jobs", headers=h)
        assert r.status_code == code, (source, r.status_code)
    runner = TestClient(gated, client=("172.19.0.5", 1))                                # another container's address
    for _ in range(10):
        assert runner.get("/jobs", headers={"X-Magi-Token": "guess"}).status_code == 403
    assert app.state.auth_throttle.retry_after("172.19.0.5") == 0                       # refused before the token is read
    docker.web_ip = "172.19.0.7"                                                         # magi-web recreated: new address
    reach.refresh(docker)
    assert TestClient(gated, client=("172.19.0.7", 1)).get("/jobs", headers=h).status_code == 200
    assert TestClient(gated, client=("172.19.0.3", 1)).get("/jobs", headers=h).status_code == 403   # the old one is gone
    docker.web_ip = None                                                                 # magi-web down: nothing on TCP
    reach.refresh(docker)
    assert reach.nets == [] and reach.grant("172.19.0.3") is None
    pinned = A.Reach(["172.19.0.9/32", "10.8.0.0/24"])                                   # MAGI_AGENT_ALLOW replaces magi-web
    docker.web_ip = "172.19.0.3"
    pinned.refresh(docker)
    assert pinned.grant("172.19.0.9") == "agent" and pinned.grant("10.8.0.4") == "agent"
    assert pinned.grant("127.0.0.1") is None and pinned.grant("172.19.0.3") is None
    monkeypatch.setattr(A, "host_address", lambda ip: ip == ipaddress.ip_address("10.8.0.1"))    # a host interface
    assert pinned.grant("10.8.0.1") is None and pinned.grant("10.8.0.4") == "agent"
    monkeypatch.undo()
    for bad in (["127.0.0.0/8"], ["127.0.0.1"], ["::1"], ["0.0.0.0/0"], ["::/0"], ["172.19.0.9/32", "100.0.0.0/1"], ["nope"]):
        with pytest.raises(ValueError):
            A.allowed_networks(None, bad)
    assert A.host_address(ipaddress.ip_address("127.0.0.1")) and not A.host_address(ipaddress.ip_address("192.0.2.77"))


def test_host_agent_answers_magi_core_on_tcp_for_the_pod_install_only(tmp_path):
    """magi-core, where a web-started run's coordinator lives, is refused every other path before any token is
    read."""
    import magi.agent as A
    docker = _FakeDocker("172.19.0.3", core_ip="172.19.0.2")
    reach = A.Reach()
    reach.refresh(docker)
    app = A.create_app(token="t0k", install_token="i0k", repo=tmp_path)
    gated = A.SourceGate(app, reach.grant)
    core, web = TestClient(gated, client=("172.19.0.2", 1)), TestClient(gated, client=("172.19.0.3", 1))
    for token in ("t0k", "i0k", "guess"):
        for method, path in (("GET", "/jobs"), ("GET", "/health"), ("POST", "/compose"), ("POST", "/tool/install"),
                             ("POST", "/pod/up"), ("GET", "/compose/ps"), ("POST", "/pod/install/x")):
            r = core.request(method, path, json={}, headers={"X-Magi-Token": token})
            assert r.status_code == 403 and r.json()["detail"] == A.INSTALL_ONLY_TEXT, (token, path)
    assert app.state.auth_throttle.retry_after("172.19.0.2") == 0 and not app.state.auth_throttle._fails
    (tmp_path / "engagements").mkdir()
    r = core.post("/pod/install", json={"dir": str(tmp_path / "engagements" / "labs" / "nope"), "packages": ["flex"]},
                  headers={"X-Magi-Token": "i0k"})
    assert r.status_code == 404 and "no engagement at" in r.json()["detail"]     # past both gates: the directory's
    assert web.get("/jobs", headers={"X-Magi-Token": "t0k"}).status_code == 200
    assert TestClient(gated, client=("172.19.0.5", 1)).post("/pod/install", json={}).status_code == 403   # a runner
    pinned = A.Reach(["172.19.0.0/24"])                                                # an allowlist covering magi-core
    pinned.refresh(docker)
    assert pinned.grant("172.19.0.2") == "install" and pinned.grant("172.19.0.3") == "agent"
    docker.core_ip = "172.19.0.8"                                                      # magi-core recreated
    reach.refresh(docker)
    assert reach.grant("172.19.0.8") == "install" and reach.grant("172.19.0.2") is None


def test_host_agent_binds_only_the_magi_gateway_on_tcp():
    import pytest

    from magi.agent import MAGI_NETWORK, bind_hosts, magi_network
    assert bind_hosts(None, "172.19.0.1") == ["172.19.0.1"]
    assert bind_hosts(None, None) == []                                                  # stack not up yet: the socket only
    assert bind_hosts("172.19.0.1", "172.19.0.1") == ["172.19.0.1"]
    for bad in ("127.0.0.1", "::1", "0.0.0.0", "::", "", "192.168.1.10", "172.17.0.1", "localhost", "172.19.0.1"):
        with pytest.raises(SystemExit):
            bind_hosts(bad, "172.19.0.2" if bad == "172.19.0.1" else "172.19.0.1")
    with pytest.raises(SystemExit):
        bind_hosts("172.19.0.1", None)

    class Nets:
        def __init__(self, nets):
            self.nets = nets

        def get(self, name):
            return self.nets[name]

    class Net:
        def __init__(self, cfg):
            self.attrs = {"IPAM": {"Config": cfg}}

    class Client:
        def __init__(self, nets):
            self.networks = Nets(nets)

    dual = Net([{"Subnet": "fd00::/64", "Gateway": "fd00::1"}, {"Subnet": "172.19.0.0/16", "Gateway": "172.19.0.1"}])
    assert magi_network(Client({MAGI_NETWORK: dual, "bridge": Net([{"Subnet": "172.17.0.0/16", "Gateway": "172.17.0.1"}])})) \
        == ("172.19.0.1", "172.19.0.0/16")
    assert magi_network(Client({})) is None                                              # KeyError → not up


def test_host_agent_unix_socket_is_private_and_serves_host_side_callers(tmp_path):
    """The socket is 0600 in a 0700 directory and has no source gate: a pod on the host's network has its own
    filesystem."""
    import stat
    import threading
    import time

    import pytest
    import uvicorn

    import magi.agent as A
    assert A.socket_path(tmp_path) == tmp_path / ".magi" / "agent.sock"
    path = A.socket_path(tmp_path)
    sock = A.unix_listener(path)
    assert stat.S_ISSOCK(path.stat().st_mode) and stat.S_IMODE(path.stat().st_mode) == 0o600
    assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700
    server = uvicorn.Server(uvicorn.Config(A.create_app(token="t0k", repo=tmp_path), log_level="warning", proxy_headers=False))
    t = threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
    t.start()
    try:
        deadline = time.monotonic() + 10
        while not server.started and time.monotonic() < deadline:
            time.sleep(0.02)
        client = A.AgentClient(url=f"unix:{path}", token="t0k")
        assert client.health()["ok"] is True and client.jobs() == []
        assert A.AgentClient(url=f"unix:{path}", token="guess").health()["ok"] is False      # the token still applies
        with pytest.raises(SystemExit, match="another agent"):
            A.unix_listener(path)
    finally:
        server.should_exit = True
        t.join(10)
        sock.close()
    A.unix_listener(path).close()                                                        # stale: replaced
    path.unlink()
    path.write_text("")
    with pytest.raises(SystemExit, match="not a socket"):
        A.unix_listener(path)


def test_host_agent_client_defaults_to_the_containers_gateway_never_a_lan_router(tmp_path, monkeypatch):
    from magi.agent import REPO, AgentClient, default_agent_url
    routes = tmp_path / "route"
    routes.write_text("Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\n"
                      "eth1\t00000000\t010013AC\t0003\t0\t0\t0\t00000000\n"
                      "eth0\t000012AC\t00000000\t0001\t0\t0\t0\t0000FFFF\n")
    dockerenv = tmp_path / ".dockerenv"
    assert default_agent_url(dockerenv, routes) == f"unix:{REPO / '.magi' / 'agent.sock'}"   # on the host: the socket
    dockerenv.write_text("")
    assert default_agent_url(dockerenv, routes) == "http://172.19.0.1:8790"             # in magi-web: the magi gateway
    monkeypatch.setenv("MAGI_AGENT_URL", "http://10.1.2.3:8790/")
    assert AgentClient().url == "http://10.1.2.3:8790"
