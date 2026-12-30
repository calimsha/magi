"""Where the checkout, the harness configuration, the content tree and the engagements root are. The environment
variables that move them are read here.

The harness configuration is two files. The default is the checkout's tracked harness.default.yaml, which MAGI never
writes. The live file, harness.yaml or $MAGI_HARNESS_YAML, is the operator's. While it is missing, a read takes the
default and creates nothing, so a fresh clone runs on the default; a write creates it first as a copy of the default.
"""
from __future__ import annotations

import os
import shutil
import stat
import sys
from pathlib import Path

from magi.fileio import write_atomic

_REPO = Path(__file__).resolve().parents[3]
CONTAINER_ENGAGEMENTS = "/magi/engagements"     # where magi-web and magi-core mount the checkout's ./engagements


def repo_root() -> Path:
    """The checkout this magi runs from."""
    return _REPO


def engagements_root() -> Path:
    """The engagements root, <root>/<owner directory>/<slug>; the default is ./engagements of the working directory."""
    return Path(os.environ.get("MAGI_ENGAGEMENTS_ROOT") or "engagements")


def magi_argv(repo: Path | None = None) -> list[str]:
    """The command line that runs `magi` on this host."""
    exe = shutil.which("magi")
    if exe:
        return [exe]
    if repo is not None:
        return ["uv", "run", "--project", str(repo), "magi"]
    return [sys.executable, "-c", "from magi.cli.main import app; app()"]


def host_path(d: Path) -> str:
    """The engagement directory as the host sees it, from inside a container of the stack too."""
    repo = os.environ.get("MAGI_REPO_DIR")
    s = str(d)
    if repo and s.startswith(CONTAINER_ENGAGEMENTS):
        return repo.rstrip("/") + "/engagements" + s[len(CONTAINER_ENGAGEMENTS):]
    return s


def harness_path() -> Path:
    return Path(os.environ.get("MAGI_HARNESS_YAML") or _REPO / "harness.yaml")


def harness_default_path() -> Path:
    return _REPO / "harness.default.yaml"


def harness_source(live: Path) -> Path:
    """The file a read of the live configuration `live` takes."""
    return live if live.exists() else harness_default_path()


def ensure_harness(live: Path) -> Path:
    """`live`, created as a copy of the default when it is missing; a writer of the configuration calls it first.
    ValueError when `live` is the default itself."""
    default = harness_default_path()
    if live.resolve() == default.resolve():
        raise ValueError(f"{default} is the tracked default, never written: edit the live configuration, harness.yaml")
    if not live.exists():
        write_atomic(live, default.read_bytes(), mode=stat.S_IMODE(default.stat().st_mode))
    return live


def harness_cfg() -> dict:
    """The configuration in force as a validated dict, {} when the file cannot be read. An invalid one raises
    HarnessConfigError."""
    from magi.config.schema import load_harness  # magi.config.schema imports this module
    try:
        return load_harness(harness_source(harness_path()))
    except OSError:
        return {}


def content_dir() -> Path:
    return Path(os.environ.get("MAGI_CONTENT_DIR") or _REPO / "content")
