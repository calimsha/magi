"""The engagement's request rate (`roe.rate_limit_rps`): one bucket in this process.

- A token is one command line or request that contacts a destination, not one packet: a tool's own flags hold what it sends.
- A bucket starts empty, so a process that takes over from a dead one admits no line the old bucket would have refused.
- A pipeline's job holds a part of a share (`pipeline_share`) for its life: its tools' rate flags are capped at the part, and
  the bucket refills at the rate less the parts. A start reserves the part before its job exists (`hold`, `bind`).
- The part comes back by `release`, or once the bucket finds the job gone, however it ended. A job may outlive this process:
  the next one holds its recorded part again (`adopt`), so the target sees the same rate.
- A changed rate binds a running session from its next line. The parts keep their size, so they may exceed the new share
  until their jobs end; while they leave nothing, worker lines wait.
- A limit taken away leaves the bucket with its parts (`off`): one set later starts it empty, with the parts still held."""
from __future__ import annotations

import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

PIPELINE_SHARE = 0.5      # the fraction of `roe.rate_limit_rps` the running pipelines hold between them
PART_FLOOR = 5            # requests a second: the smallest part the share is split into
PROBE_S = 5.0             # how often the bucket asks whether a job holding a part still runs


def flag_rate(rps: float) -> int:
    """The whole number a tool's rate flag may take under `rps`, at least 1."""
    return max(1, int(rps))


def pipeline_share(rps: float) -> int | None:
    """The whole requests a second the running pipelines hold between them under rate limit `rps`. None under 2, where the
    share is less than 1 a second, the least a tool's rate flag takes."""
    share = int(rps * PIPELINE_SHARE)
    return share if share >= 1 else None


def least_part(share: int, alone: bool) -> int:
    """The smallest part of `share` a start takes: `PART_FLOOR` where two such parts fit, else the whole share, as for a
    pipeline `alone`, which no rate flag holds to a part."""
    return PART_FLOOR if share >= 2 * PART_FLOOR and not alone else share


class NoShare(ValueError):
    """The rate `rps` is too low for a pipeline share."""

    def __init__(self, rps: float):
        super().__init__(f"no pipeline share fits in {rps:g} request(s)/s")
        self.rps = rps


@dataclass(eq=False)
class Part:
    """A part of the pipeline share: `rate` requests a second. The bucket keeps it under this object until it is bound to its
    job."""
    rate: int
    alive: Callable[[], bool] | None = None            # whether its job still runs; None while it has none
    probed: float = 0.0                                # when `alive` was last asked


class RateBucket:
    """Token bucket of `rps` tokens a second, less the parts that pipelines hold. It starts empty and holds at most one
    second's worth, or one token where that is less."""

    def __init__(self, rps: float, clock: Callable[[], float] = time.monotonic):
        self.rps = rps
        self.capacity = max(1.0, rps)
        self.tokens = 0.0
        self.off = False                                   # no limit is in force: nobody is given the bucket
        self._clock = clock
        self._at = clock()
        self._lock = threading.Lock()
        self._parts: dict[Part | str, Part] = {}           # by job, or by itself while its start has none

    def _held(self) -> int:
        return sum(p.rate for p in self._parts.values())

    def _refill(self, now: float) -> None:
        self.tokens = min(self.capacity, self.tokens + (now - self._at) * max(0.0, self.rps - self._held()))
        self._at = now

    def retune(self, rps: float) -> None:
        """Refill at `rps` from now on, from empty where no limit was in force; a held part stays as it was taken."""
        with self._lock:
            self._refill(self._clock())
            self.rps = rps
            self.capacity = max(1.0, rps)
            self.tokens = 0.0 if self.off else min(self.tokens, self.capacity)
            self.off = False

    def take(self) -> float:
        """0.0 when a token was taken, else the seconds until one is available, or `PROBE_S` while the parts leave nothing to
        refill with."""
        self._reap()
        with self._lock:
            self._refill(self._clock())
            if self.tokens >= 1.0:
                self.tokens -= 1.0
                return 0.0
            rate = self.rps - self._held()
            return (1.0 - self.tokens) / rate if rate > 0 else PROBE_S

    def hold(self, among: int = 1, *, alone: bool = False) -> Part | None:
        """Reserve a part for a start: the share divided by `among`, the runs that go at once, or what is free, never less
        than `least_part`. None while less than that is free; NoShare where the rate is too low for a share."""
        self._reap()
        with self._lock:                # the rate read and the part taken under one lock: no retune comes between
            if (share := pipeline_share(self.rps)) is None:
                raise NoShare(self.rps)
            least = least_part(share, alone)
            if (free := share - self._held()) < least:
                return None
            part = Part(min(max(least, share // among), free))
            self._refill(self._clock())
            self._parts[part] = part
            return part

    def adopt(self, job: str, alive: Callable[[], bool], rate: int) -> None:
        """Hold `rate`, the part its start took, for job `job`, which already runs. The rate in force and the other parts do
        not change it: the job's flags are set already."""
        with self._lock:
            now = self._clock()
            self._refill(now)
            self._parts[job] = Part(rate, alive, now)

    def bind(self, part: Part, job: str, alive: Callable[[], bool]) -> None:
        """The reserved `part` is job `job`'s from now on; the bucket takes it back once `alive` says the job is gone."""
        with self._lock:
            del self._parts[part]
            part.alive, part.probed = alive, self._clock()
            self._parts[job] = part

    def release(self, held: Part | str) -> None:
        """Give back the part of job `held`, or the reserved part `held`, if it is still held."""
        with self._lock:
            if held in self._parts:
                self._refill(self._clock())
                del self._parts[held]

    def _reap(self) -> None:
        with self._lock:
            now = self._clock()
            due = [(job, p, p.alive) for job, p in self._parts.items() if p.alive is not None and now - p.probed >= PROBE_S]
            for _, p, _ in due:
                p.probed = now
        for job, _, alive in due:
            if not alive():
                self.release(job)


_BUCKETS: dict[str, RateBucket] = {}
_BUCKETS_LOCK = threading.Lock()


def _key(engagement_dir: str | Path) -> str:
    return str(Path(engagement_dir).resolve())


def bucket_of(engagement_dir: str | Path) -> RateBucket | None:
    """The engagement's bucket in this process, at the rate last set; None without a limit."""
    key = _key(engagement_dir)
    with _BUCKETS_LOCK:
        b = _BUCKETS.get(key)
        return None if b is None or b.off else b


def rate_bucket(engagement_dir: str | Path, rps: float | None) -> RateBucket | None:
    """The engagement's one bucket in this process, made or retuned to `rps`. None where there is no limit: the bucket is
    then kept, with its parts, for the next one."""
    key = _key(engagement_dir)
    with _BUCKETS_LOCK:
        b = _BUCKETS.get(key)
        if rps is None:
            if b is not None:
                b.off = True
            return None
        if b is None:
            b = _BUCKETS[key] = RateBucket(rps)
        elif b.off or b.rps != rps:
            b.retune(rps)
        return b
