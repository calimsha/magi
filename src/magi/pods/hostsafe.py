"""Which values of a pod's settings would let its container reach the host (docs/architecture/pods.md, "Host safety").
`refusals` is the one check of them, for a setting that is changed and for a pod that is created. A path is judged by
where it leads once links are followed. The allowlists of flags, capabilities and ports are in `magi.wrapperflags`."""
from __future__ import annotations

import re
from pathlib import Path

from magi.config.containers import POD_CONTAINER
from magi.engagement.models import POD_WORKSPACE_DIR, Pod
from magi.wrapperflags import (
    POD_CAPS,
    WRAPPER_BOOL_FLAGS,
    WRAPPER_VALUE_FLAGS,
    caps_refused,
    ports_refused,
    wrapper_args_refused,
)

# the subdirectory of an engagement that holds the pod's VPN config and auth file
VPN_DIR = "vpn"
# An image reference is one word, since the wrapper reads it from a line of stdin.
IMAGE_REF = re.compile(r"[a-z0-9][a-z0-9._/-]*(?::[A-Za-z0-9._-]+)?(?:@sha256:[0-9a-f]{64})?")


def workspace_dir(workspace: str, eng_dir: str | Path) -> Path:
    """The host directory `pod.workspace` names, relative to the engagement's, with links resolved."""
    return (Path(eng_dir).resolve() / workspace).resolve()


def workspace_refused(workspace: str, eng_dir: str | Path) -> str | None:
    """Why `workspace` may not be mounted in the pod, None when it may. Elsewhere in the engagement's directory the pod
    could write the harness's own files, such as engagement.yaml, the ledger and the credentials."""
    home = Path(eng_dir).resolve()
    try:
        real = workspace_dir(workspace, home)
    except (OSError, RuntimeError, ValueError):
        return f"{workspace!r} is not a usable path"
    rel = real.relative_to(home).parts if real.is_relative_to(home) else ()
    if not rel or rel[0] != POD_WORKSPACE_DIR:
        return f"{workspace!r} resolves to {real}, not {home / POD_WORKSPACE_DIR} or a directory below it"
    if any(p.startswith(".") for p in rel):
        return f"{workspace!r} resolves to {real}, under a dot entry"
    if real.exists() and not real.is_dir():
        return f"{workspace!r} resolves to {real}, which is not a directory"
    return None


def vpn_path(value: str, eng_dir: str | Path) -> Path:
    """The host file `pod.vpn` or `pod.vpn_auth` names, relative to the engagement's directory, with links resolved."""
    return (Path(eng_dir).resolve() / value).resolve()


def vpn_refused(value: str, eng_dir: str | Path) -> str | None:
    """Why `value` may not name the pod's VPN config or auth file, None when it may. The file is mounted into the pod,
    and MAGI may write in an OpenVPN config."""
    why = f"must be a file under <engagement>/{VPN_DIR}/"
    home = Path(eng_dir).resolve() / VPN_DIR
    try:
        real = vpn_path(value, eng_dir)
    except (OSError, RuntimeError, ValueError):
        return f"{why}: {value!r} is not a usable path"
    if Path(value).is_absolute():
        return f"{why}: {value!r} is an absolute path"
    if real == home or not real.is_relative_to(home):
        return f"{why}: {value!r} resolves to {real}"
    return None


def image_refused(image: str) -> str | None:
    """Why `image` may not be the pod's image, None when it may."""
    return None if IMAGE_REF.fullmatch(image) else f"{image!r} is not an image reference"


def container_refused(name: str) -> str | None:
    """Why `name` may not be a pod's container, None when it may. magi-web's Docker proxy reaches no other name."""
    return None if re.fullmatch(POD_CONTAINER, name) else f"{name!r} does not match {POD_CONTAINER}"


def refusals(pod: Pod, eng_dir: str | Path) -> dict[str, str]:
    """Each setting of the pod that would reach the host, by its key, with why. Empty: the pod may be created."""
    out: dict[str, str] = {}
    if bad := wrapper_args_refused(pod.wrapper_args):
        out["pod.wrapper_args"] = (f"not allowed: {bad[:5]!r} (allowed flags: "
                                   f"{', '.join(sorted(WRAPPER_VALUE_FLAGS | WRAPPER_BOOL_FLAGS))}; -p/--port take a "
                                   "port spec without a host interface)")
    if bad := caps_refused(pod.caps):
        out["pod.caps"] = f"not allowed: {bad[:5]!r} (allowed: {', '.join(sorted(POD_CAPS))})"
    if pod.workspace and (why := workspace_refused(pod.workspace, eng_dir)):
        out["pod.workspace"] = why
    for key, value in (("pod.vpn", pod.vpn), ("pod.vpn_auth", pod.vpn_auth)):
        if value and (why := vpn_refused(value, eng_dir)):
            out[key] = why
    if bad := ports_refused(pod.ports):
        out["pod.ports"] = (f"not allowed: {bad[:5]!r} (a wrapper -p spec without a host interface: "
                            "<host_port>[-<end>][:<container_port>[-<end>]][:tcp|udp|sctp])")
    if pod.image and (why := image_refused(pod.image)):
        out["pod.image"] = why
    return out


def refusal_text(pod: Pod, eng_dir: str | Path) -> str:
    """`refusals` in one line, '' when the pod may be created. `PodManager.create` does not ask it: its caller has
    to."""
    return "; ".join(f"{k}: {why}" for k, why in refusals(pod, eng_dir).items())
