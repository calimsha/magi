"""The throttle of failed logins, shared by the web and the host agent."""
from __future__ import annotations

import threading
import time
from collections.abc import Callable


class FailureThrottle:
    """After `free` failures each further one locks its key, for `base` seconds and then twice as long each time, up to
    `cap`. A caller refuses a locked key before it checks the credential: a right guess must not show."""

    def __init__(self, *, free: int = 5, base: float = 2.0, cap: float = 900.0, forget: float = 3600.0,
                 clock: Callable[[], float] = time.monotonic, max_keys: int = 4096):
        self.free, self.base, self.cap, self.forget = free, base, cap, forget
        self.clock = clock
        self.max_keys = max_keys
        self._fails: dict[str, tuple[int, float, float]] = {}     # key -> (failures, last failure, locked until)
        self._lock = threading.Lock()

    def retry_after(self, key: str) -> float:
        """Seconds until `key` may try again (0: not locked)."""
        with self._lock:
            hit = self._live(key)
            return max(0.0, hit[2] - self.clock()) if hit else 0.0

    def fail(self, key: str) -> tuple[int, float]:
        """Record a failure; returns (failures so far, lock seconds now imposed)."""
        with self._lock:
            now = self.clock()
            n = (self._live(key) or (0, 0.0, 0.0))[0] + 1
            lock = 0.0 if n <= self.free else min(self.cap, self.base * 2 ** (n - self.free - 1))
            if key not in self._fails and len(self._fails) >= self.max_keys:
                self._prune(now)
            self._fails[key] = (n, now, now + lock)
            return n, lock

    def ok(self, key: str) -> None:
        with self._lock:
            self._fails.pop(key, None)

    def _live(self, key: str) -> tuple[int, float, float] | None:
        hit = self._fails.get(key)
        if hit and self.clock() - hit[1] > max(self.forget, hit[2] - hit[1]):
            del self._fails[key]
            return None
        return hit

    def _prune(self, now: float) -> None:
        for k, (_n, last, until) in list(self._fails.items()):
            if now - last > self.forget and now >= until:
                del self._fails[k]
        while len(self._fails) >= self.max_keys:                   # still full: drop the stalest key
            del self._fails[min(self._fails, key=lambda k: self._fails[k][1])]
