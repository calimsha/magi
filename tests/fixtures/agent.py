"""The host agent, on both sides. For its own tests: a checkout it builds from, a client of its app that never runs
docker compose, and the Docker client it reads the stack's network from. For its callers: `FakeAgent`, which records
what it is asked, and a client with no agent to reach."""
import shutil
from collections.abc import Callable
from pathlib import Path

import httpx
from fastapi.testclient import TestClient
from fixtures.fake_docker import ProcessRunner, stack
from fixtures.frozen import REPO, frozen_harness_in

import magi.agent as A
from magi.runtime.maintenance import AgentError


def agent_repo(tmp_path):
    """A minimal checkout: harness.yaml, every image's Dockerfile and a compose.yaml whose images are all the stack's
    own build."""
    frozen_harness_in(tmp_path)
    for src in (REPO / "docker").glob("*/Dockerfile"):
        (tmp_path / "docker" / src.parent.name).mkdir(parents=True)
        shutil.copy(src, tmp_path / "docker" / src.parent.name / "Dockerfile")
    (tmp_path / "compose.yaml").write_text(
        "name: magi\nservices:\n  magi-core:\n    build: .\n  magi-web:\n    image: magi-magi-core\n")
    return tmp_path


def tool_repo(tmp_path, body: str = 'echo "$@"; exit 0') -> Path:
    """A checkout for the tool installs. Its provisioning script is a stand-in that touches `scripts/ran`, then runs
    `body`; the tool manifest is the real one."""
    repo = tmp_path / "repo"
    (repo / "content").mkdir(parents=True)
    shutil.copy(REPO / "content" / "tools.yaml", repo / "content" / "tools.yaml")
    script = repo / "scripts" / "provision-tools.sh"
    script.parent.mkdir()
    script.write_text(f"#!/bin/bash\ntouch \"$(dirname \"$0\")/ran\"\n{body}\n")
    script.chmod(0o755)
    (repo / "engagements").mkdir()
    return repo


def agent_client(tmp_path, monkeypatch, core=None):
    """A client of the agent's app over `tmp_path`, no process running in the runner. A compose job is recorded and
    never run; `core` None: no magi-core."""
    monkeypatch.setattr(A.Job, "_run", lambda self: None)          # never run docker compose from a test
    return TestClient(A.create_app(token="t0k", repo=tmp_path, docker=lambda: stack(ProcessRunner(), core)))


class MagiNetwork:
    """The Docker client the agent's `Reach.refresh` reads: the stack's network with its gateway, and the addresses of
    magi-web and magi-core on it (None: not attached)."""

    def __init__(self, web_ip: str | None, core_ip: str | None = None, *, gateway: str = "172.19.0.1"):
        self.web_ip, self.core_ip, self.gateway = web_ip, core_ip, gateway
        self.networks, self.containers = self, self

    def close(self) -> None:
        """A client's `close`: nothing to release."""

    def get(self, name):
        if name == A.MAGI_NETWORK:
            return type("Net", (), {"attrs": {"IPAM": {"Config": [{"Subnet": "172.19.0.0/16", "Gateway": self.gateway}]}}})()
        ip = {A.MAGI_WEB_CONTAINER: self.web_ip, A.MAGI_CORE_CONTAINER: self.core_ip}.get(name)
        if ip:
            nets = {A.MAGI_NETWORK: {"IPAddress": ip}, "other_default": {"IPAddress": "172.18.0.4"}}
            return type("Ctr", (), {"attrs": {"NetworkSettings": {"Networks": nets}}})()
        raise KeyError(name)


def no_agent_installer(tmp_path) -> Callable[[], A.AgentClient]:
    """A factory of host-agent clients with nothing to reach: its socket has no listener. The client has no token
    either, so an install is refused before anything is dialled."""
    def client() -> A.AgentClient:
        agent = A.AgentClient(url=f"unix:{tmp_path / 'no-agent.sock'}")
        agent.token = ""
        return agent
    return client


class FakeAgent:
    """The host agent's client: a call that starts a job is appended to `calls`, and starts none. `refuse` answers in
    its place, a refusal's `detail` or a whole `httpx.Response`; `down` makes every call fail."""

    def __init__(self, calls: list | None = None, listed: list | None = None, *, healthy: dict | None = None,
                 token: str = "t", refuse: str | httpx.Response | None = None, install: dict | BaseException | None = None,
                 hold=None, services: list | None = None):
        self.calls = [] if calls is None else calls
        self.listed = listed or []
        self.healthy = healthy or {"ok": True, "wrapper": "4.3", "compose": "v2"}
        self.services = services or []
        self.token, self.refuse, self.install, self.hold, self.down = token, refuse, install, hold, False

    def __call__(self):
        return self

    def _reach(self) -> None:
        if self.down:
            raise AgentError("connection refused")

    def _refusing(self, status: int) -> None:
        if not self.refuse:
            return
        A.answered(self.refuse if isinstance(self.refuse, httpx.Response) else
                   httpx.Response(status, json={"detail": self.refuse}))

    def pod_up(self, host_dir):
        self._reach()
        self._refusing(400)
        self.calls.append(("up", host_dir))
        return {"id": "j-up", "cmd": "magi pod up"}

    def pod_remove(self, host_dir, *, reason=""):
        self._reach()
        self.calls.append(("remove", host_dir, reason))
        return {"id": "j-rm", "cmd": "magi pod remove!" if reason else "magi pod remove"}

    def jobs(self):
        self._reach()
        return list(self.listed)

    def health(self):
        self._reach()
        return self.healthy

    def compose(self, action, services, *, force=False):
        self._reach()
        self._refusing(409)
        self.calls.append(("compose", action, services, force))
        return {"id": "j1", "cmd": f"docker compose {action}"}

    def compose_ps(self):
        self._reach()
        return list(self.services)

    def wrapper_upgrade(self):
        self._reach()
        self._refusing(403)
        self.calls.append(("wrapper_upgrade",))
        return {"id": "j3", "cmd": "pipx upgrade exegol"}

    def install_tool(self, tool: str) -> dict:
        self._reach()
        self.calls.append(("install_tool", tool))
        return self._installed()

    def install_packages(self, eng_dir: str, packages: list[str] | None = None, *, tool: str | None = None) -> dict:
        self._reach()
        self.calls.append(("install_packages", eng_dir, packages) if tool is None else ("install_packages", eng_dir, tool))
        return self._installed()

    def install_project(self, eng_dir: str, project: str, requirements: list[str]) -> dict:
        self._reach()
        self.calls.append(("install_project", eng_dir, project, requirements))
        return self._installed()

    def _installed(self) -> dict:
        if self.hold is not None:
            assert self.hold.wait(10)
        if isinstance(self.install, BaseException):
            raise self.install
        return self.install or {}


def pod_job(host_dir, id: str = "j1", **fields) -> dict:
    """The job record the host agent lists for a pod being brought up: running, no output yet. `fields` replace what a
    test varies."""
    return {"id": id, "cmd": f"magi pod up -d {host_dir}", "running": True, "code": None,
            "output": ""} | fields
