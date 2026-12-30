"""The side container of a pod, made on this host (docs/architecture/pods.md, "The side container"). It is never given a
network, not even to be set up. It is made from the Exegol image the pod was made from, never from the pod.

The pod could put a link in the place of `<workspace>/taken`, which Docker would follow on the host. The directory is
therefore compared with the one the container was given each time one is made. A container that stopped is made anew and
never started again, and Docker restarts none."""
from __future__ import annotations

import os
import stat
from typing import cast

import docker
from magi.engagement.models import pod_container, side_container
from magi.exec.dockerapi import DOCKER_FAILURES, NamedContainer, by_name
from magi.exec.side import ABSENT, APART, SHARED, TAKEN, state

from .dockercli import PodError, docker_run

PIDS = 4096
# run in the pod, so that root owns what the side container, which has no capability, has to write
_TREE = f"mkdir -p {TAKEN}/jobs {TAKEN}/transcripts"
# run in the side container: its jobs and its terminals' logs lie in the tree
_LINKS = f"{_TREE} && ln -sfn {TAKEN}/jobs /workspace/jobs && ln -sfn {TAKEN}/transcripts /workspace/transcripts"


class Side:
    def __init__(self, client: docker.DockerClient, slug: str):
        self.client, self.slug = client, slug
        self.pod, self.name = pod_container(slug), side_container(slug)

    def stand(self) -> str:
        """Have the side container run apart, and return what the operator is told. A failure leaves the pod, where a
        line that names the tree is then refused."""
        try:
            pod = by_name(self.client, self.pod)
            if (workspace := next((str(m["Source"]) for m in pod.attrs.get("Mounts") or ()
                                   if m.get("Destination") == "/workspace" and m.get("Type") == "bind"), None)) is None:
                raise PodError("the pod's /workspace is no directory of this host")
            if state(self.client, self.slug, workspace) == APART:
                return f"side container: {APART}"
            self._make(pod, workspace)
            said = state(self.client, self.slug, workspace)
        except (PodError, *DOCKER_FAILURES) as e:
            said = f"not made: {str(e)[:300]}"
        return f"side container: {said}" + ("" if said == APART else "; a line that names taken/ is refused")

    def _make(self, pod: NamedContainer, workspace: str) -> None:
        self.remove()
        _run(pod, _TREE)
        tree = _identity(f"{workspace}/taken")
        shared = [f"{m['Source']}:{m['Destination']}:ro" for m in pod.attrs["Mounts"] if m.get("Destination") in SHARED]
        # TAR_OPTIONS: tar run by root gives files the archive's owners, which takes a capability
        docker_run("create", "--name", self.name, "--init", "--network", "none", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                "--pids-limit", str(PIDS), "--workdir", "/workspace", "-e", "TAR_OPTIONS=--no-same-owner",
                "-v", f"{workspace}/taken:{TAKEN}", *(a for v in shared for a in ("-v", v)),
                "--entrypoint", "sleep", str(pod.attrs["Image"]), "infinity")
        try:
            docker_run("start", self.name)
            side = by_name(self.client, self.name)
            if _run(side, f"stat -c '%d %i' {TAKEN}").split() != tree:
                raise PodError(f"{workspace}/taken was replaced while the container was made")
            _run(side, _LINKS)
        except (PodError, *DOCKER_FAILURES):
            self.remove()
            raise

    def remove(self) -> None:
        if state(self.client, self.slug) != ABSENT:
            docker_run("rm", "-f", self.name)


def _identity(path: str) -> list[str]:
    """The device and inode of directory `path` of this host. PodError for a link."""
    try:
        st = os.lstat(path)
    except OSError as e:
        raise PodError(f"{path}: {e.strerror}") from None
    if not stat.S_ISDIR(st.st_mode):
        raise PodError(f"{path} is no directory: remove it in the pod, then run `magi pod up` again")
    return [str(st.st_dev), str(st.st_ino)]


def _run(c: NamedContainer, script: str) -> str:
    code, out = cast(tuple[int | None, bytes], c.exec_run(["sh", "-c", script], user="root"))
    if code != 0:
        raise PodError(f"{c.name} (exit {code}): {out.decode(errors='replace')[-300:]}")
    return out.decode(errors="replace")
