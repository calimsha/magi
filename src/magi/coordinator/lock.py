"""The two locks of an engagement: one coordinator at a time, and one turn of the planner's session at a time.

Both are exclusive `flock`s. The kernel drops them when the holder exits, so a crash leaves no stale lock. A second
holder is refused and not made to wait: a take is retried for PROBE_RETRY_S alone, to get past a probe
(`layout.lock_holder`, `layout.turn_live`), which holds a lock for an instant.

The coordinator lock's file names its holder and what it does, so that a refused start can say who holds it and what for
(`layout.lock_said`). The file stays, and a release empties it, so a run named there while nobody holds the lock was
killed and has no recorded end yet.

The turn lock's file lies beside the engagement directory (`layout.turn_lock_path`). A prune, an archive and a delete
take that lock too, for what they read and remove. `layout.coordinator_live` is the test of whether a run is live."""
from __future__ import annotations

import contextlib
import fcntl
import json
import os
import secrets
import socket
from pathlib import Path
from typing import Self

from magi.clock import utc_stamp
from magi.engagement.layout import (
    LOCK_FILE,
    PROBE_RETRY_S,
    lock_said,
    read_lock_holder,
    release_turn_lock,
    take_turn_lock,
)
from magi.fileio import apoll_until, flock_wait


class CoordinatorLocked(RuntimeError):
    """Another live process holds the engagement's coordinator lock."""

    def __init__(self, holder: dict):
        self.holder = holder
        super().__init__(lock_said(holder))


class CoordinatorLock:
    """The coordinator lock of one engagement. A run's take (`runs`) writes the id of the run (`run`) into the file,
    which a command recorded meanwhile is bound to. Any other holder that keeps it for longer than an instant says in
    `doing` what it does, as the operator reads it."""

    def __init__(self, eng_dir: Path, *, runs: bool = True, doing: str = ""):
        self.path = Path(eng_dir) / LOCK_FILE
        self._fd: int | None = None
        self._runs, self._doing = runs, doing
        self.run = ""
        # The record of a run killed holding the lock. The next run records its end, and a holder that did not
        # writes the record back as it releases.
        self.killed: dict = {}

    @property
    def held(self) -> bool:
        return self._fd is not None

    def acquire(self) -> None:
        """Take the lock or raise CoordinatorLocked naming the holder; a no-op when this instance holds it."""
        if self._fd is not None:
            return
        fd = os.open(self.path, os.O_RDWR | os.O_CREAT, 0o644)
        if not flock_wait(fd, fcntl.LOCK_EX, PROBE_RETRY_S):
            holder = read_lock_holder(fd)
            os.close(fd)
            raise CoordinatorLocked(holder)
        found = read_lock_holder(fd)
        self.killed = found.get("killed", found)
        self.run = secrets.token_hex(6)
        rec = {"pid": os.getpid(), "host": socket.gethostname(), "since": utc_stamp(),
               **({"run": self.run} if self._runs else {"doing": self._doing, "killed": self.killed})}
        os.ftruncate(fd, 0)
        os.pwrite(fd, json.dumps(rec).encode(), 0)
        self._fd = fd

    def release(self) -> None:
        if self._fd is None:
            return
        fd, self._fd = self._fd, None
        with contextlib.suppress(OSError):
            os.ftruncate(fd, 0)
            if self.killed.get("run"):
                os.pwrite(fd, json.dumps(self.killed).encode(), 0)
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)


class TurnLock:
    """The engagement's turn lock for an `async with` block. `held` is False when another holder, in any process, has
    it."""

    def __init__(self, eng_dir: Path):
        self.eng_dir = Path(eng_dir)
        self.held = False
        self._fd: int | None = None

    async def __aenter__(self) -> Self:
        fd = await apoll_until(lambda: take_turn_lock(self.eng_dir), PROBE_RETRY_S)
        self._fd, self.held = fd, fd is not None
        return self

    async def __aexit__(self, *exc: object) -> None:
        if self._fd is None:
            return
        fd, self._fd, self.held = self._fd, None, False
        release_turn_lock(fd)
