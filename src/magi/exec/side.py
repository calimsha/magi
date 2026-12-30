"""An engagement's side container, where the lines that use files taken from a target run. It is given the taken tree,
the image's tools and a loopback, and no other file of the engagement (docs/architecture/pods.md, "The side container").
`why_not_apart` is the one reading of whether that holds, from its inspect; `pods/side.py` makes it, on the host."""
from __future__ import annotations

import contextlib
from collections.abc import Callable, Mapping
from typing import TYPE_CHECKING, Any, Final

from docker.errors import NotFound

import docker
from magi.config.exegol import MY_RESOURCES_DIR, RESOURCES_DIR
from magi.engagement.models import side_container
from magi.exec.dockerapi import DOCKER_FAILURES, by_name
from magi.exec.service import ExecError

if TYPE_CHECKING:
    from magi.engagement.profile import Contact
    from magi.exec.service import ExecService

WORKSPACE: Final = "/workspace"
TAKEN: Final = "/workspace/taken"
SHARED: Final = (MY_RESOURCES_DIR, RESOURCES_DIR)      # the directories pods share, read-only
APART: Final = "apart"
ABSENT: Final = "no side container"


def stands(contact: Contact) -> bool:
    """Whether an engagement whose kind of work has this contact has a side container: one that contacts a target."""
    return contact == "remote"


def as_pod_names(path: str) -> str:
    """The pod's path of what the side container holds at `path` of its jobs or its transcripts, which are links into
    the taken tree."""
    return TAKEN + path.removeprefix(WORKSPACE)


def why_not_apart(attrs: Mapping[str, Any], workspace: str | None = None) -> str:
    """What the container of inspect `attrs` is given beyond the taken tree, "" for nothing; `workspace`: the host's
    directory of the pod's workspace, where the caller knows it."""
    host = attrs.get("HostConfig") or {}
    if not (attrs.get("State") or {}).get("Running"):
        return "it is not running"
    if host.get("NetworkMode") != "none" or set((attrs.get("NetworkSettings") or {}).get("Networks") or ()) - {"none"}:
        return "it has a network"
    if host.get("Privileged") or host.get("CapAdd") or [str(c).upper() for c in host.get("CapDrop") or ()] != ["ALL"]:
        return "it has a capability"
    if not any(str(o).startswith("no-new-privileges") and not str(o).endswith("false") for o in host.get("SecurityOpt") or ()):
        return "it may gain privileges"
    if host.get("Devices") or any(str(host.get(m) or "").startswith(("host", "container")) for m in ("PidMode", "IpcMode", "UTSMode")):
        return "it shares the host's or another container's"
    if (host.get("PidsLimit") or 0) <= 0:
        return "it has no process limit"
    mounts = {str(m.get("Destination")): m for m in attrs.get("Mounts") or ()}
    for at, m in mounts.items():
        if at != TAKEN and (at not in SHARED or m.get("RW") is not False):
            return f"it mounts {at}"
    if TAKEN not in mounts or workspace is not None and mounts[TAKEN].get("Source") != f"{workspace}/taken":
        return "it does not mount the pod's taken tree"
    return ""


def state(client: docker.DockerClient, slug: str, workspace: str | None = None) -> str:
    """`APART`, `ABSENT` or `not apart: <why>` for the side container of engagement `slug`, looked up now."""
    try:
        why = why_not_apart(by_name(client, side_container(slug)).attrs, workspace)
    except NotFound:
        return ABSENT
    return f"not apart: {why}" if why else APART


def in_side(side: ExecService | None, act: Callable[[ExecService], list[Any]]) -> list[Any]:
    """What `act` (a reap, a take-over, a list) gives of the side container while it runs. Its files are the target's to
    write, so what it answers holds nothing up: a failure there gives nothing."""
    with contextlib.suppress(ExecError, *DOCKER_FAILURES):
        if side is not None and by_name(side.client, side.container_name).status == "running":
            return act(side)
    return []


def in_both(pod: ExecService, side: ExecService | None, act: Callable[[ExecService], list[Any]]) -> list[Any]:
    """What `act` gives of the pod, then of the side container (`in_side`)."""
    return [*act(pod), *in_side(side, act)]
