"""Private files, atomic writes and file locks.

A private file has mode 0600 and a private directory 0700, whatever the umask or an earlier mode. A reader of a file
written with `staged` or `write_atomic` sees the old file or the new one, never a part. A lock is waited for a bounded
time, so that no caller hangs on a holder that is stuck."""
from __future__ import annotations

import asyncio
import contextlib
import fcntl
import hashlib
import os
import tempfile
import time
from collections.abc import Callable, Collection, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO

PRIVATE_FILE = 0o600
PRIVATE_DIR = 0o700
LOCK_STEP_S = 0.02      # seconds between two tries of `poll_until`


def write_private(path: Path, data: str | bytes, *, append: bool = False, fsync: bool = False) -> None:
    """Write or append `data` to `path` in place, as a private file. A reader can see a part of it: `write_atomic` is
    for a file read while it is replaced."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | (os.O_APPEND if append else os.O_TRUNC), PRIVATE_FILE)
    with os.fdopen(fd, "wb") as f:
        os.fchmod(fd, PRIVATE_FILE)
        f.write(data if isinstance(data, bytes) else data.encode("utf-8"))
        if fsync:
            f.flush()
            os.fsync(fd)


@dataclass
class Staged:
    """A file being written under a name of its own, `path`. When the block of `staged` ends cleanly it is renamed over
    `target`, or removed if the block set none."""
    file: BinaryIO
    path: Path
    target: Path | None = None


@contextlib.contextmanager
def staged(directory: Path, prefix: str, suffix: str, *, mode: int = PRIVATE_FILE,
           fsync: bool = False) -> Iterator[Staged]:
    """A new file in `directory`, written whole in the block before it takes its name (`Staged.target`). Any failure
    removes it and is raised. `directory` must be on the file system of `target`, or the rename fails."""
    fd, name = tempfile.mkstemp(prefix=prefix, suffix=suffix, dir=directory)
    path = Path(name)
    try:
        with os.fdopen(fd, "wb") as f:
            os.fchmod(fd, mode)
            out = Staged(f, path)
            yield out
            f.flush()
            if fsync:
                os.fsync(fd)
        if out.target is not None:
            os.replace(path, out.target)
        else:
            os.unlink(path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(path)
        raise


def write_atomic(path: Path, data: str | bytes, *, mode: int = PRIVATE_FILE, fsync: bool = False) -> None:
    """Replace `path` with `data` in one rename; on any failure `path` stays as it was and the error is raised."""
    path = Path(path)
    with staged(path.parent, f".{path.name}.", ".tmp", mode=mode, fsync=fsync) as out:
        out.file.write(data if isinstance(data, bytes) else data.encode("utf-8"))
        out.target = path


def tree_sha256(root: Path, skip: Collection[str] = ()) -> str:
    """One digest of the paths and contents of the files under `root`, without compiled Python and the directories
    `skip` names relative to `root`."""
    h = hashlib.sha256()
    for at, dirs, files in root.walk():
        rel = at.relative_to(root)
        dirs[:] = sorted(d for d in dirs if d != "__pycache__" and (rel / d).as_posix() not in skip)
        for name in sorted(files):
            h.update((rel / name).as_posix().encode() + b"\0" + hashlib.sha256((at / name).read_bytes()).digest())
    return h.hexdigest()


def private_dir(path: Path) -> Path:
    """`path`, made when missing, with mode 0700. A missing parent is made with the umask's mode."""
    path.mkdir(mode=PRIVATE_DIR, parents=True, exist_ok=True)
    path.chmod(PRIVATE_DIR)
    return path


def poll_until[T](take: Callable[[], T | None], wait: float) -> T | None:
    """The first result of `take()` that is not None, or None when none came within `wait` seconds. It is tried at least
    once, also with a `wait` of 0."""
    deadline = time.monotonic() + wait
    while (got := take()) is None:
        left = deadline - time.monotonic()
        if left <= 0:
            return None
        time.sleep(min(LOCK_STEP_S, left))
    return got


async def apoll_until[T](take: Callable[[], T | None], wait: float) -> T | None:
    """`poll_until` for the event loop. `take` runs on the loop, so it must not block."""
    deadline = time.monotonic() + wait
    while (got := take()) is None:
        left = deadline - time.monotonic()
        if left <= 0:
            return None
        await asyncio.sleep(min(LOCK_STEP_S, left))
    return got


def try_flock(fd: int, how: int) -> bool:
    """Whether the flock `how` (`LOCK_SH` or `LOCK_EX`) on `fd` was taken at once: False while another descriptor holds
    it. Any other failure is raised, not read as a held lock."""
    try:
        fcntl.flock(fd, how | fcntl.LOCK_NB)
    except BlockingIOError:
        return False
    return True


def flock_wait(fd: int, how: int, wait: float) -> bool:
    """Whether the flock `how` on `fd` was taken within `wait` seconds. Closing `fd` releases it."""
    return poll_until(lambda: True if try_flock(fd, how) else None, wait) is True


@contextlib.contextmanager
def flock_within(path: Path, how: int, wait: float, *, mode: int = PRIVATE_FILE, flags: int = 0) -> Iterator[None]:
    """The flock `how` on the file at `path` held for the block, or `TimeoutError` when it was not free within `wait`
    seconds. Not re-entrant: a holder that takes it again waits for itself."""
    fd = os.open(path, os.O_RDWR | os.O_CREAT | flags, mode)
    try:
        if not flock_wait(fd, how, wait):
            raise TimeoutError(f"{path} stayed locked by another for {wait:g} s")
        yield
    finally:
        os.close(fd)
