"""What identifies the harness a bench run ran on, which the engagement does not record. MAGI has no seed or temperature
setting, so two runs of the same provenance still differ: repeated runs are the control for that, not this record."""
from __future__ import annotations

import hashlib
import subprocess
from pathlib import Path
from typing import Any

import yaml

from magi.config.paths import harness_source
from magi.fileio import tree_sha256
from magi.state import EventStore


def _git(repo: Path, *args: str) -> str:
    r = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True, check=False)
    return r.stdout.strip() if r.returncode == 0 else ""


def provenance(repo: Path, eng_dir: Path | None = None) -> dict[str, Any]:
    """The provenance of a run of the checkout at `repo`, as it is now; with `eng_dir`, the engagement's role overrides
    and the models that served its sessions too."""
    repo = Path(repo)
    read = harness_source(repo / "harness.yaml")
    harness = yaml.safe_load(read.read_text()) or {}
    roles = {r: {"binding": v.get("binding"), "fallback": list(v.get("fallback") or [])}
             for r, v in (harness.get("roles") or {}).items()}
    served: list[str] = []
    if eng_dir is not None:
        eng_dir = Path(eng_dir)
        own = eng_dir / "engagement.yaml"
        overrides = ((yaml.safe_load(own.read_text()) or {}).get("roles") or {}) if own.exists() else {}
        for r, v in overrides.items():
            roles.setdefault(r, {}).update({k: v[k] for k in ("binding", "fallback") if k in v})
        with EventStore(eng_dir, readonly=True) as s:
            served = sorted({m for models in s.runs.served_models().values() for m in models})
    bindings = harness.get("bindings") or {}
    used = {b for v in roles.values() for b in [v.get("binding"), *v.get("fallback", [])] if b}
    return {
        "commit": _git(repo, "rev-parse", "HEAD"),
        "dirty": bool(_git(repo, "status", "--porcelain", "--", ".", ":(exclude)engagements")),
        "harness_sha256": hashlib.sha256(read.read_bytes()).hexdigest(),
        "content_sha256": tree_sha256(repo / "content"),
        "roles": roles,
        "models": {b: bindings[b].get("model") for b in sorted(used) if b in bindings},
        "pi_version": ((harness.get("runtime") or {}).get("runners") or {}).get("pi", {}).get("cli_version"),
        "served_models": served,
    }
