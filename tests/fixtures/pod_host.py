"""A host as `PodManager` sees it: Exegol's directories under a home of the test's, a wrapper that makes and removes
containers, and a docker command, both over one `FakeDocker`."""
import subprocess
from collections.abc import Callable
from pathlib import Path
from typing import Any, cast

from fixtures.engyaml import acme_engagement
from fixtures.fake_docker import Bound, ExecResult, FakeDocker, docker_from_env, options
from fixtures.frozen import frozen_cfg

from magi.exec.service import HOME_FILES_SH
from magi.pods import provisioning as PV
from magi.pods.manager import SETUP, PodManager

CFG = frozen_cfg()


class NewPod(Bound):
    """A container the wrapper made: it logs READY, and its setup answers `setup` (exit code, output) or raises it."""

    def __init__(self, dk: FakeDocker, name: str, setup: tuple[int, bytes] | Exception, mounts: dict[str, tuple[str, bool]]):
        super().__init__(dk, name, mounts, "running")
        self.setup = setup
        self.attrs["Image"] = "sha256:exegol"
        dk.images.tags.add("sha256:exegol")

    def exec_run(self, cmd, demux=False, user="", workdir=None):
        ran = super().exec_run(cmd, demux, user, workdir)
        if SETUP not in cmd:
            return ran
        if isinstance(self.setup, Exception):
            raise self.setup
        return ExecResult(*self.setup)

    def logs(self, **_kw) -> bytes:
        self.dk.log.append(("logs", self.name))
        return b"Starting exegol\nREADY\n"


class Host:
    """The wrapper makes a `NewPod` on the network it was asked for. `commands` keeps each `exegol exec` line,
    `docker` holds the containers, the networks and what reached them."""

    def __init__(self, home: Path):
        self.home, self.docker = home, FakeDocker()
        self.commands: list[list[str]] = []
        self.meanwhile: Callable[[], Any] = lambda: None      # what happens on the host while the wrapper runs
        self.setup: tuple[int, bytes] | Exception = (0, b"")
        self.workspace: Path | None = None                    # the host's directory of the next pod's workspace; None: no bind
        self.my_resources, self.resources = home / ".exegol/my-resources", home / ".exegol/exegol-resources"
        self.my_resources.mkdir(parents=True)
        self.resources.mkdir()

    def run(self, cmd, **_kw):
        """`subprocess.run` of the docker command or of the wrapper."""
        if cmd[0] == "docker":
            return self.docker.cli(cmd)
        if cmd[1] == "remove":
            self.docker.log.append(("wrapper", "remove"))
            self.docker.by_name[f"exegol-{cmd[-1]}"].remove()
            return subprocess.CompletedProcess(cmd, 0, "", "")
        self.commands.append(cmd)
        name = f"exegol-{cmd[-2]}"
        network = cmd[cmd.index("--network") + 1]
        mounts = {at: (host, False) for host, at, _ro in (cmd[i + 1].split(":") for i, a in enumerate(cmd) if a == "-V")}
        if self.workspace is not None:
            mounts["/workspace"] = (str(self.workspace), True)
        self.docker.by_name[name] = pod = NewPod(self.docker, name, self.setup, mounts)
        pod.attrs["Config"]["Env"] = options(cmd, "-e")
        if "--desktop" in cmd:
            pod.attrs["Config"]["Labels"]["org.exegol.feature.desktop"] = "http:127.0.0.1:40123"
        if network == "nat":
            self.docker.network(name, "172.30.0.0/16", labels={"source": "exegol"})
        pod.attrs["HostConfig"]["NetworkMode"] = on = {"docker": "bridge", "nat": name}.get(network, network)
        pod.attrs["NetworkSettings"]["Networks"][on] = {}
        self.meanwhile()
        return subprocess.CompletedProcess(cmd, 0, "", "")

    def created(self, eng_dir: Path, *default_args: str, **pod: Any) -> list[str]:
        """The `exegol exec` line of a pod created with these settings."""
        self.docker.by_name.clear()
        cfg = {**CFG["pods"], "wrapper_default_args": list(default_args)}
        PodManager(cfg, client=cast(Any, self.docker)).create(acme_engagement(**pod), eng_dir)
        return self.commands[-1]

    def setups(self) -> list[tuple]:
        return [e for e in self.docker.log if e[0] == "exec" and SETUP in e[2]]

    def names(self) -> list[dict[str, str]]:
        """The files each write of the browser's name put into the pod's home, by path."""
        writes = [e[2][4:] for e in self.docker.log if e[0] == "exec" and HOME_FILES_SH in e[2]]
        return [dict(zip(w[::2], w[1::2], strict=True)) for w in writes]


def host_at(tmp_path: Path, monkeypatch) -> Host:
    """A `Host` in place of this one: its home, its checkout and its commands."""
    from magi.config import exegol
    h = Host(tmp_path / "home")
    monkeypatch.setenv("HOME", str(h.home))
    monkeypatch.setattr(exegol, "repo_root", lambda: tmp_path / "checkout")
    monkeypatch.delenv(exegol.ENV_MY_RESOURCES)
    monkeypatch.setattr(subprocess, "run", h.run)
    monkeypatch.setattr(PodManager, "wrapper_available", lambda self: "/opt/exegol")
    return h


def pod_up_host(tmp_path: Path, monkeypatch) -> Host:
    """`host_at` as a whole `pod up` needs it: every tool installed, and the workspace a directory of the host."""
    h = host_at(tmp_path, monkeypatch)
    h.workspace = tmp_path / "workspace"
    h.workspace.mkdir()
    monkeypatch.setattr(PV, "unprovisioned", lambda *_a: [])
    docker_from_env(monkeypatch, h.docker)
    return h
