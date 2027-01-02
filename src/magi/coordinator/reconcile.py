"""The works of a run: what runs in tasks beside the passes, started, stopped and settled here alone. One work runs
under a key at a time (`Effects`):
- `handler:<row>`, `review:<row>`, `scout:<row>`, and `scout:<row>|<first host>` for a part of a seed;
- `<row>|<role>-<n>` for a helper, `drive:<row>|<pipeline>|<subject>` for the run a row's step asks for;
- a turn of the planner, a reap of pod work, a heal probe, a pipeline's follower, a reviewer's or reporter's session.

A work with a `settle` is settled once, by the pass's wait (`Effects.drain`), in the order the works ended. One without
leaves the table as its task ends.

`cuts` decides from the ledger and the clock which works are stopped, and `Effects.stop` cancels each once. `given_up`
decides whose pod work ends, and `Effects.reap` ends it. docs/architecture/sessions.md (Limiters, Pod work) tells
both."""
from __future__ import annotations

import asyncio
import contextlib
import time
from collections import deque
from collections.abc import Callable, Coroutine, Iterator, Mapping
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from magi.clock import seconds_since
from magi.runtime.base import Usage
from magi.runtime.control import WorkerControl
from magi.runtime.ending import Ending, Limiter, WorkResult, raised
from magi.state import gates as GT
from magi.state import goals as GL
from magi.state import lifecycle as LC
from magi.state.models import Cause
from magi.state.runs import WORKING
from magi.state.tracks import coverage_row

if TYPE_CHECKING:
    from magi.state import EventStore

    from .capacity import Capacity
    from .closeout import End

HANDLER = "handler:"                    # the key prefix of a row's handler: `handler:<scope item>`
REVIEW = "review:"                      # the key prefix of a row's review, no worker itself: its reviewer sessions are
SCOUT = "scout:"                        # the key prefix of a row's scout, one no handler started
DRIVE = "drive:"                        # the key prefix of a run a row's declared step asks for
PLANNER = "planner"                     # the key of a turn of the planner's session
REAP = "reap"                           # the key of a look at the pod and the reap it leads to, which no cut stops
WALL_CAPPED = "wall-time cap reached"   # the retire reason of an awaited worker cancelled at its wall-time cap


@dataclass(frozen=True)
class Cut:
    """Why a work is stopped: the limit its session's row names, whose doing it is, and what the log says of it."""
    limiter: Limiter
    cause: Cause
    why: str


@dataclass(frozen=True)
class Drain:
    """The run's end in flight: the `end` a pass gave, and `until` when its works may finish (monotonic time). While
    close-out runs for it (`closing`) no drain cuts a work."""
    end: End
    until: float
    closing: bool = False


@dataclass(eq=False)
class Work:
    """One effect: `run` is called as the work starts, and `task` runs its coroutine."""
    key: str
    run: Callable[[], Coroutine[Any, Any, Any]]
    slot: str | None = None                       # its first session's binding, counted until taken or given back
    settle: Callable[[Work], None] | None = None  # called with the ended work by `Effects.drain`
    until: float | None = None                    # when its wall time is over, monotonic; None: no cap
    hosts: tuple[str, ...] = ()                   # the part of a seed a scout reads: no other part holds them meanwhile
    at: int = 0                                   # the ledger's head as it started
    cut: Cut | None = None                        # why the coordinator stopped it
    task: asyncio.Task[Any] = field(init=False, repr=False)

    @property
    def cause(self) -> Cause:
        """Whose doing the cancel that ended it is: the harness's when no stop of the coordinator's named one."""
        return self.cut.cause if self.cut is not None else "harness"


def row_of(key: str) -> str | None:
    """The row whose work `key` is, a handler's, a helper's, a scout's or a run of its steps; None for any other
    work."""
    row, bar, _ = key.partition("|")
    return next((row.removeprefix(p) for p in (HANDLER, SCOUT, DRIVE) if row.startswith(p)), row if bar else None)


def stands(st: Mapping[str, Any], end: End) -> bool:
    """Whether the `end` a pass gave still stands. A finish's end needs the operator's finish, and any other that
    close-out follows needs what closes the run out. Every end stands once a stop is recorded."""
    if GL.stop(st) is not None:
        return True
    if end.why == "finish":
        return GL.phase(st) == GL.FINISHING
    return not end.closes or GL.closes_out(st)


def drain_cause(st: Mapping[str, Any], end: End) -> Cause:
    """Whose doing a cut of the run's drain for `end` is: the operator's under a stop or a finish, the harness's for the
    drain of a pause or of any other end."""
    return "operator" if GL.stop(st) is not None or GL.phase(st) == GL.FINISHING or end.why == "finish" else "harness"


def _left(store: EventStore, st: dict[str, Any], si: str, after: int) -> bool:
    """Whether the operator held, set aside or closed row `si` since position `after`, and it still takes no work. A row
    that the coordinator takes out of work keeps what runs on it."""
    row = coverage_row(st, si)
    if row is None or LC.takes_work(st, row):
        return False
    return any(e["actor"] == "operator" and (e.get(LC.BY_OPERATOR) or e["kind"] == "gate.open" and GT.holds(e))
               for e in store.log.tail(after, ("gate.open", "coverage.set", "coverage.close"), scope_item=si))


def given_up(store: EventStore, works: Mapping[str, Work]) -> dict[str, list[str]]:
    """The rows whose pod work ends, each with the workers that still hold some: closed with a verdict, cancelled by the
    operator, or cut by the rules-of-engagement window. A row with a session at work is none of them."""
    # a row held or set aside keeps its pod work, unless a /cancel came before: that ends it until the row's next start
    st, busy, left = store.state, set[str](), dict[str, list[dict[str, Any]]]()
    for s in store.runs.unreaped():
        if s["status"] == WORKING:
            busy.add(s["scope_item"])
        else:
            left.setdefault(s["scope_item"], []).append(s)
    cut = {f"worker:{s['worker_id']}" for ss in left.values() for s in ss if s["limiter"] == Limiter.ROE_GRACE}
    over = GT.work_over(st)
    if cut:
        over |= {h["scope_item"] for h in st["handlers"] if h.get("worker_id") in cut}
    return {si: [s["worker_id"] for s in left.get(si, ())] for r in st["coverage"]
            if (si := r["scope_item"]) in over and si not in busy and HANDLER + si not in works}


def cuts(store: EventStore, works: Mapping[str, Work], closed: str | None, grace: float,
         drain: Drain | None) -> dict[str, Cut]:
    """Which of `works` are stopped, each by the first reason that applies (`why`). `closed`: since when the window's
    notice stands, None without one. `grace`: the seconds that a closed window or a finish leaves the works."""
    if not works:
        return {}
    st, since, mono = store.state, min(w.at for w in works.values()), time.monotonic()
    ended = {e.get("worker") or HANDLER + e["scope_item"]: e["seq"]
             for e in store.log.tail(since, ("handler.end",)) if e["how"] == "cancel"}
    stop_now = GL.stop(st) is not None and any(e.get("now") for e in store.log.tail(since, ("run.stop",)))

    def older(ts: object) -> bool:
        return (age := seconds_since(ts)) is not None and age >= grace
    shut = older(closed)
    closing = drain is not None and drain.closing
    finished = not closing and GL.phase(st) == GL.FINISHING and older((GL.finish(st) or {}).get("ts"))
    drained = drain is not None and not closing and stands(st, drain.end) and (
        mono >= drain.until or not any(k.startswith((HANDLER, SCOUT, REVIEW)) for k in works))

    def why(key: str, w: Work) -> Cut | None:
        row = row_of(key)
        if stop_now:
            return Cut(Limiter.OPERATOR, "operator", "stop now")
        if max(ended.get(key, 0), ended.get(f"{HANDLER}{row}", 0)) > w.at:
            return Cut(Limiter.OPERATOR, "operator", "cancelled by the operator")
        if row is not None and _left(store, st, row, w.at):
            return Cut(Limiter.OPERATOR, "operator", f"the operator took {row} from it")
        if w.until is not None and mono >= w.until:
            return Cut(Limiter.WALL_TIME, "harness", "wall-time cap reached")
        if shut and row is not None:
            return Cut(Limiter.ROE_GRACE, "operator", "the rules-of-engagement window closed, its wrap-up grace over")
        if finished and key != PLANNER:
            return Cut(Limiter.DRAIN, "operator", "the finish's drain is over")
        if drained and drain is not None:
            return Cut(Limiter.DRAIN, drain_cause(st, drain.end), "the run's drain is over")
        return None
    return {key: cut for key, w in works.items() if key != REAP and (cut := why(key, w)) is not None}


class Rows(Mapping[str, asyncio.Task[Any]]):
    """The tasks of the works whose key starts with `prefix`, by the rest of the key. A live view: a task is there until
    its work is settled."""

    def __init__(self, works: Mapping[str, Work], prefix: str):
        self._works, self._prefix = works, prefix

    def __getitem__(self, si: str) -> asyncio.Task[Any]:
        return self._works[f"{self._prefix}{si}"].task

    def __iter__(self) -> Iterator[str]:
        return (k.removeprefix(self._prefix) for k in self._works if k.startswith(self._prefix))

    def __len__(self) -> int:
        return sum(1 for _ in self)


class Effects:
    def __init__(self, capacity: Capacity, log: Callable[[str], None], head: Callable[[], int]):
        self.works: dict[str, Work] = {}                  # key -> its work, until it is settled, else until it ends
        self.running = Rows(self.works, HANDLER)
        self.reviewing = Rows(self.works, REVIEW)
        self.scouting = Rows(self.works, SCOUT)
        self.driving = Rows(self.works, DRIVE)
        self.controls: dict[str, WorkerControl] = {}      # worker key -> the control of its running session
        self._ended: deque[Work] = deque()                # the ended works still to settle, in the order they ended
        self.tried: dict[str, tuple[int, float]] = {}     # what is tried again -> its tries and time.monotonic() of the last
        self._background: set[asyncio.Task[None]] = set()       # background tasks, held until they end
        self._waker: asyncio.Future[None] | None = None   # what ends the wait in course, or the next one, early (`nudge`)
        self._capacity = capacity
        self._log = log
        self._head = head                                 # the ledger's head, which a work begins at (`Work.at`)

    @property
    def workers(self) -> dict[str, asyncio.Task[Any]]:
        """The task of every worker in flight by its key: what stop now, cancel and the heartbeat name. A row's review
        and a reap are none."""
        return {k: w.task for k, w in self.works.items()
                if k != REAP and not k.startswith(REVIEW) and not w.task.done()}

    # ---------------------------------------------------------------- start

    def start(self, work: Work) -> Work:
        """Start `work` and return it, or the work of its key already in flight. Its slot is counted before the task's
        first step and goes back once, whatever ends the task."""
        if (now := self.works.get(work.key)) is not None and not now.task.done():
            return now
        work.at = self._head()
        work.task = asyncio.get_running_loop().create_task(work.run(), name=work.key)
        self.works[work.key] = work
        if work.slot is not None:
            self._capacity.reserve(work.slot)
        work.task.add_done_callback(lambda _: self._end(work))
        return work

    def _end(self, work: Work) -> None:
        self._give_back(work)
        if work.settle is None:
            self._drop(work)
            return
        self._ended.append(work)
        if self._waker is not None and not self._waker.done():
            self._waker.set_result(None)

    def _drop(self, work: Work) -> None:
        if self.works.get(work.key) is work:            # else a later work has its key
            del self.works[work.key]

    def _give_back(self, work: Work) -> None:
        if work.slot is not None:
            self._capacity.release(work.slot)
            work.slot = None

    def _current(self) -> Work | None:
        """The work the current task runs, None in any other task."""
        task = asyncio.current_task()
        work = self.works.get(task.get_name()) if task is not None else None
        return work if work is not None and work.task is task else None

    def take_slot(self) -> None:
        """The session the current work opens takes the slot the work holds: that session gives it back."""
        if (work := self._current()) is not None:
            work.slot = None

    @contextlib.contextmanager
    def control(self, note: str | None) -> Iterator[WorkerControl]:
        """The control of a session that runs in the current task, in `controls` under its work's key meanwhile. That of
        a session outside a work is reached by no live command. `note`: why it runs on its binding."""
        ctl, work = WorkerControl(note), self._current()
        if work is not None:
            self.controls[work.key] = ctl
        try:
            yield ctl
        finally:
            if work is not None and self.controls.get(work.key) is ctl:
                del self.controls[work.key]

    async def run(self, work: Work, *, wall: float | None) -> WorkResult:
        """Run a worker session for a caller that awaits it. One cut or that raised comes back as an error result, never
        an exception. A caller cancelled meanwhile ends only once the session did, so none outlives its caller."""
        role, binding = work.key.split(":", 1)[0], work.slot or ""

        def errored(text: str, **kw: Any) -> WorkResult:
            return WorkResult(work.key, role, binding, "", Ending.ERROR, None, Usage(), 0, "", text, **kw)
        work.until = None if wall is None else time.monotonic() + wall
        t = self.start(work).task
        try:
            await asyncio.wait({t})
        except asyncio.CancelledError:
            if work.cut is None:
                t.cancel()
            await asyncio.wait({t})
            raise
        if work.cut is not None and work.cut.limiter is Limiter.WALL_TIME and (t.cancelled() or t.exception() is not None):
            return errored(f"{WALL_CAPPED} ({wall:.0f}s)", retired=True, retire_reason=WALL_CAPPED,
                           limiter=Limiter.WALL_TIME)
        if t.cancelled():
            return errored("cancelled by the operator", cause=work.cause)
        try:
            r: WorkResult = t.result()
        except Exception as e:  # noqa: BLE001 - neither a review nor close-out ends on a worker's error
            self._log(f"← {work.key} on {binding} raised {type(e).__name__}: {e}")
            return failure(work.key, role, binding, e)
        r.binding = r.binding or binding
        return r

    # ---------------------------------------------------------------- settle

    def nudge(self) -> None:
        """End the wait in course (`drain`), or the next one, at once. Called on the loop."""
        if self._waker is None:
            self._waker = asyncio.get_running_loop().create_future()
        if not self._waker.done():
            self._waker.set_result(None)

    async def drain(self, timeout: float | None) -> None:
        """The pass's one wait, for a work to settle or a nudge, then the settling of every work that ended. With no
        `timeout` it does not wait when no work in flight has a `settle`."""
        self._waker = waker = self._waker or asyncio.get_running_loop().create_future()
        try:
            if not self._ended and (timeout is not None or any(w.settle for w in self.works.values())):
                await asyncio.wait({waker}, timeout=timeout)
        finally:
            self._waker = None
        while self._ended:
            work = self._ended.popleft()
            self._drop(work)
            assert work.settle is not None
            work.settle(work)

    # ---------------------------------------------------------------- stop

    def stop(self, cuts: Mapping[str, Cut]) -> None:
        """Cancel each running work that `cuts` names, its session's row naming why. One cut before keeps its first
        reason."""
        stopped = [(w, cut) for key, cut in cuts.items() if (w := self.works[key]).cut is None and not w.task.done()]
        for work, cut in stopped:
            work.cut = cut
            if (ctl := self.controls.get(work.key)) is not None:
                ctl.cut(cut.limiter, cut.cause)
            self._log(f"  cancelling {work.key}: {cut.why}")
            work.task.cancel()

    async def join(self) -> None:
        """Wait for the works in flight to end, each cut already, then for a heal probe's save (30 s at most), and
        settle those works (`drain`)."""
        if tasks := {w.task for w in self.works.values()}:
            await asyncio.wait(tasks)
        if self._background:
            await asyncio.wait(set(self._background), timeout=30)
        await self.drain(0)

    # ---------------------------------------------------------------- reap

    def reap(self, act: Callable[[], list[str]], settle: Callable[[Work], None]) -> None:
        """End pod work: `act` blocks, so it runs on a thread, one reap at a time. No cut reaches it: the pod's own
        timeouts bound it."""
        self.start(Work(REAP, lambda: asyncio.to_thread(act), settle=settle))

    async def reaped(self) -> None:
        """Wait for the reap in flight, and for those its settling starts, and settle them."""
        while REAP in self.works:
            await self.drain(None)

    def due(self, key: str, tries: int, every: float) -> bool:
        """Whether what `key` names may be tried now: under `tries` tries of it are counted (`count`), else `every`
        seconds passed since the last."""
        n, at = self.tried.get(key, (0, 0.0))
        return n < tries or time.monotonic() - at >= every

    def count(self, key: str) -> int:
        """One more try of what `key` names, now: how many it makes."""
        n = self.tried.get(key, (0, 0.0))[0] + 1
        self.tried[key] = (n, time.monotonic())
        return n

    # ---------------------------------------------------------------- a heal probe's save

    def background[T](self, fn: Callable[[], T], *, name: str, then: Callable[[T], None]) -> None:
        """Run blocking `fn` on a thread, then `then` with its result on the loop. No stop cancels it, and `join` waits
        for it. With no running loop both run at once."""
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            then(fn())
            return

        async def run() -> None:
            then(await asyncio.to_thread(fn))
        t = loop.create_task(run(), name=name)
        self._background.add(t)
        t.add_done_callback(self._background.discard)

    def snapshot(self) -> dict[str, Any]:
        """The heartbeat's worker keys: running, workers and worker_status (each running session's
        `WorkerControl.status()`)."""
        return {"running": self.running, "workers": self.workers,
                "worker_status": {k: ctl.status() for k, ctl in self.controls.items() if not ctl.done}}


def failure(worker: str, role: str, binding: str, e: BaseException) -> WorkResult:
    """A worker task that raised, as a result (`ending.raised`: infrastructure failures keep their own status, so none
    is charged to the target)."""
    status, cause = raised(e)
    return WorkResult(worker, role, binding, "", status, None, Usage(), 0, "", str(e), cause=cause)
