"""The coordinator's lock and its grant on the ledger, taken for a block. The ledger admits the coordinator's control
records from the lock's holder alone, and this tool writes some."""
from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from magi.coordinator.lock import CoordinatorLock
from magi.state import EventStore
from magi.state.store import Grant


@contextmanager
def held(d: Path, store: EventStore) -> Iterator[Grant]:
    """The lock holder's grant on `store`, the open ledger of the engagement at `d`. CoordinatorLocked when a run holds
    the lock."""
    lock = CoordinatorLock(d, runs=False)
    lock.acquire()
    try:
        yield store.grant()
    finally:
        store.revoke()
        lock.release()
