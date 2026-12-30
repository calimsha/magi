"""The docker command, through which the containers beside a pod are made on this host, and `PodError`."""
from __future__ import annotations

import subprocess


class PodError(Exception):
    """Why a pod could not be created, started or removed."""


def docker_run(*argv: str, timeout: float = 120) -> None:
    """Run the docker command to its end. PodError with its last lines when it fails."""
    what = f"docker {' '.join(argv[:2])}"
    try:
        r = subprocess.run(["docker", *argv], capture_output=True, text=True, timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired) as e:
        raise PodError(f"{what}: {e}") from None
    if r.returncode != 0:
        raise PodError(f"{what} failed (exit {r.returncode}): " + " | ".join((r.stdout + r.stderr).strip().splitlines()[-6:]))
