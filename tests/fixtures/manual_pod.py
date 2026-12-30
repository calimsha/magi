"""A pod's manual entries behind the web, over containers whose shells echo (`EchoPod`), and the ways a run is live on
the pod (`layout.coordinator_live`)."""
import contextlib
from typing import Any

import pytest
from fixtures.fake_docker import LINGERING_RUN, EchoPod, FakeDocker, MagiCore
from fixtures.heartbeat import live_heartbeat
from fixtures.web import Containers, seeded_client
from starlette.websockets import WebSocketDisconnect

import magi.commands.runs as R
from magi.coordinator.lock import CoordinatorLock
from magi.engagement.layout import read_heartbeat

TARGETS = ("10.0.0.5", "10.0.0.6")          # the targets a live run's workers are on


def pod_app(tmp_path, monkeypatch, evidence: str = "none"):
    """(client, box1's directory, its pod, the runner). With `process` evidence the run container `magi-core` lists a
    `magi run` on box1."""
    pod, runner = EchoPod(), EchoPod()
    served: dict[str, Any] = {"exegol-box1": pod, "magi-runner-pi": runner}
    if evidence == "process":
        monkeypatch.setenv("MAGI_RUN_CONTAINER", "magi-core")
        monkeypatch.setattr(R, "PROCS_TTL", 0.0)
        served["magi-core"] = MagiCore(FakeDocker(), [LINGERING_RUN])
    c, _root, d = seeded_client(tmp_path, browser=True, docker_client=Containers(served))
    return c, d, pod, runner


@contextlib.contextmanager
def run_live(d, evidence: str):
    """A run live on `d` by `evidence` alone: `lock`, held under a heartbeat that stopped ticking; `heartbeat`, one
    ticking; `process`, which `pod_app` set up."""
    held = CoordinatorLock(d)
    if evidence == "lock":
        live_heartbeat(d, "running", running=TARGETS, age_s=600)
        assert read_heartbeat(d)["status"] == "stale (no heartbeat)"
        held.acquire()
    elif evidence == "heartbeat":
        live_heartbeat(d, "running", running=TARGETS)
    try:
        yield
    finally:
        held.release()


def closed_with(c, url: str) -> int:
    """The code the socket at `url` is closed with before it is accepted."""
    with pytest.raises(WebSocketDisconnect) as e, c.websocket_connect(url):
        pass
    return e.value.code


def shell_echo(c, url: str) -> None:
    """Type into the shell the socket at `url` opens and read the echo."""
    with c.websocket_connect(url) as ws:
        ws.send_bytes(b"echo hi\n")
        assert b"hi" in ws.receive_bytes()
