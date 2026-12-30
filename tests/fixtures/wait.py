"""Waiting for what another thread, task or process brings about."""
import asyncio
import time
from collections.abc import Callable


def until(cond: Callable[[], bool], timeout: float = 10.0) -> bool:
    """Whether `cond()` holds within `timeout` seconds, polled every 20 ms."""
    deadline = time.monotonic() + timeout
    while not cond():
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.02)
    return True


async def eventually(cond: Callable[[], object], timeout: float = 10.0) -> None:
    """Await until `cond()` holds, polled every 10 ms; fails the test after `timeout` seconds."""
    deadline = time.monotonic() + timeout
    while not cond():
        assert time.monotonic() < deadline, "condition never held"
        await asyncio.sleep(0.01)
