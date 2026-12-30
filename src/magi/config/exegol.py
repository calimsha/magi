"""The host's Exegol wrapper binary, the image its pods are created from and the two directories every pod mounts:
My-Resources and the Exegol resources.

All are host-specific, so harness.yaml holds none of them. The first three can be overridden in the process environment
or in the checkout's `.env`; the Exegol resources are only where the wrapper's own configuration says.
"""
from __future__ import annotations

import os
import re
import shutil
from pathlib import Path

from magi.config.paths import repo_root

ENV_WRAPPER = "MAGI_EXEGOL_WRAPPER"
ENV_IMAGE = "MAGI_EXEGOL_IMAGE"
ENV_MY_RESOURCES = "MAGI_EXEGOL_MY_RESOURCES"
DEFAULT_IMAGE = "free"                # Exegol Community; the other images need an Exegol subscription
RESOURCES_DIR = "/opt/resources"      # where a pod mounts the Exegol resources
MY_RESOURCES_DIR = "/opt/my-resources"


def _override(name: str) -> str | None:
    """`name` from the environment, else from the checkout's .env, which a host shell running `magi` has not loaded."""
    if v := os.environ.get(name):
        return v
    try:
        lines = (repo_root() / ".env").read_text().splitlines()
    except OSError:
        return None
    for line in lines:
        key, sep, value = line.strip().partition("=")
        if sep and key.strip() == name:
            return value.strip().strip("'\"") or None
    return None


def wrapper_bin() -> str:
    """The wrapper command; the bare name when it is found nowhere."""
    if v := _override(ENV_WRAPPER):
        return v
    if found := shutil.which("exegol"):
        return found
    pipx = Path.home() / ".local" / "bin" / "exegol"        # a systemd user unit has no ~/.local/bin on its PATH
    return str(pipx) if pipx.is_file() else "exegol"


def default_image() -> str:
    """The image a pod without its own `pod.image` is created from."""
    return _override(ENV_IMAGE) or DEFAULT_IMAGE


def _wrapper_setting(key: str) -> str:
    """The value of `key` in the wrapper's `~/.exegol/config.yml`, '' when the file or the key is missing."""
    try:
        text = (Path.home() / ".exegol" / "config.yml").read_text()
    except OSError:
        return ""
    m = re.search(rf"^[ \t]*{key}:[ \t]*(.*?)[ \t]*(?:[ \t]#.*)?$", text, re.MULTILINE)
    return m.group(1).strip("'\"") if m else ""


def my_resources() -> Path:
    """The My-Resources directory every pod mounts, not checked for existence. `scripts/provision-tools.sh` installs the
    tools into it and must find the same one."""
    if v := _override(ENV_MY_RESOURCES):
        return Path(v)
    return Path(_wrapper_setting("my_resources_path") or "~/.exegol/my-resources").expanduser()


def exegol_resources() -> Path | None:
    """The Exegol resources, the tools a session uploads to targets, not checked for existence. None when the wrapper's
    configuration turns them off."""
    if _wrapper_setting("enable_exegol_resources").lower() in ("false", "no", "off"):
        return None
    return Path(_wrapper_setting("exegol_resources_path") or "~/.exegol/exegol-resources").expanduser()
