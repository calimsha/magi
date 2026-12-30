"""Whether this process runs where `scripts/sandbox.sh` puts it: one that can write neither the invoking user's home
directory nor this checkout.

The unit suite refuses to start elsewhere (`tests/conftest.py`). `LocalPod`, `host_exec`, `DirPod`, `LocalDockerApi`
and `HostRunner`, which run command lines in this host's shell, refuse to be built elsewhere, so a throwaway script
that builds one is held there too."""
import os
import pwd
from pathlib import Path

from fixtures.frozen import REPO


def writable() -> list[str]:
    """Of the invoking user's home directory (the passwd entry's, not $HOME's) and this checkout, those this process
    may write."""
    return [str(path) for path in (Path(pwd.getpwuid(os.getuid()).pw_dir), REPO) if os.access(path, os.W_OK)]


def require(stand_in: str) -> None:
    """Refuse to build `stand_in`, which runs command lines as the invoking user, in a process that can write
    either."""
    if found := writable():
        raise RuntimeError(f"{stand_in} runs command lines in this host's shell and this process can write "
                           f"{' or '.join(found)}: run it under `scripts/sandbox.sh`")
