"""The coordinator's control over one running worker: interrupt or retire its session, raise its tool budget, read its
status. This module decides which interrupt a session takes.

The control exists before the worker's context and outlasts it. What is asked before the context is attached waits for
it, and what is asked once the worker has ended is refused, so the caller falls back to its normal path. The methods can
be called from any thread.

An interrupt is the operator's or the planner's, and the operator's ranks first: the planner's is refused while one of
his is pending, and his replaces a pending one of the planner's. Two of one author become one, of the stronger kind with
both texts. An interrupt that no turn will take is settled as not sent; one the turn loop takes, the loop settles."""
from __future__ import annotations

import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Final, Literal

from magi.mcp.budget import ToolBudget
from magi.state.models import Cause

from .ending import LIMIT_CAUSE, Limiter

if TYPE_CHECKING:
    from magi.mcp.worker import WorkerContext

InterruptKind = Literal["steer", "handback", "retire"]
_STRENGTH = {"steer": 0, "handback": 1, "retire": 2}
Author = Literal["operator", "planner"]
OPERATOR: Final = "operator"
PLANNER: Final = "planner"


@dataclass(frozen=True)
class Interrupt:
    kind: InterruptKind
    text: str
    by: Author = OPERATOR
    # each is told once whether a prompt sent the text, so that the records it carries count as read or stay unread
    settles: tuple[Callable[[bool], None], ...] = field(default=(), compare=False)

    def settle(self, sent: bool) -> None:
        """Tell every claim, also after one that raises; the first error is raised at the end."""
        failed: Exception | None = None
        for s in self.settles:
            try:
                s(sent)
            except Exception as e:  # noqa: BLE001 - the others are still told; the caller reports the first
                failed = failed or e
        if failed is not None:
            raise failed


class WorkerControl:
    def __init__(self, note: str | None = None) -> None:
        self._lock = threading.Lock()
        self._note = note                    # why this session runs on its binding, shown in status()
        self._pending: Interrupt | None = None
        self._extra = 0                      # budget raises made before the context was attached
        self._ctx: WorkerContext | None = None
        self._done = False
        self._loop_ended = False             # the turn loop returned: no turn takes an interrupt
        self._error: str | None = None       # why the worker failed
        self._turn_no = 0
        self._cut_by: Limiter | None = None
        self._cut_cause: Cause | None = None
        self._turn_at: float | None = None
        self._wrapping = False               # the wrap-up turn has begun: no interrupt of the planner's is taken
        self._spawn: int | None = None

    # ------------------------------------------------------------ the operator's and the planner's side

    def interrupt(self, text: str, kind: Literal["steer", "handback"], *, by: Author = OPERATOR,
                  settle: Callable[[bool], None] | None = None) -> bool:
        """Stop the current turn. After a `steer` the session goes on with `text` as its next prompt; after a `handback`
        it gets one wrap-up turn, with `text` as the author's note. False when the interrupt is refused."""
        if kind not in ("steer", "handback"):
            raise ValueError(f"unknown interrupt kind {kind!r}")
        return self._queue(Interrupt(kind, text.strip(), by, (settle,) if settle else ()))

    def retire(self, reason: str = "operator retire", *, by: Author = OPERATOR) -> bool:
        """Stop the current turn and end the session as retired, with no wrap-up turn. False when that is refused."""
        return self._queue(Interrupt("retire", reason.strip() or f"{by} retire", by))

    def extend_budget(self, n: int) -> int | None:
        """Raise the session's tool budget by `n` calls and return the new one. None: the worker has ended, the session
        has no budget, or its context is not attached yet, in which case the raise waits for it."""
        if n < 1:
            raise ValueError("a budget extension is a positive number of calls")
        with self._lock:
            if self._done:
                return None
            if self._ctx is None:
                self._extra += n
                return None
            return self._ctx.budget.raise_cap(n)

    def status(self) -> dict[str, Any]:
        """The worker's counters, for the heartbeat. `budget_extensions` holds a note for each time the cap was raised
        for the session's progress."""
        with self._lock:
            ctx, now = self._ctx, time.monotonic()
            budget = ctx.budget if ctx is not None else ToolBudget()      # not attached: nothing counted, no cap
            streak, result, last = (ctx.turn.refusal_streak, ctx.turn.last_result, ctx.turn.last_call_at) \
                if ctx is not None else (0, None, None)
            extensions = budget.extensions
            return {"running": ctx is not None and not self._done,
                    "tool_calls": budget.calls,
                    "max_tool_calls": budget.cap,
                    "refusal_streak": streak,
                    "last_result": result,
                    "last_magi_call_age_s": round(now - last, 1) if last is not None else None,
                    "turn_age_s": round(now - self._turn_at, 1) if self._turn_at is not None else None,
                    "turn_no": self._turn_no,
                    **({"budget_extensions": list(extensions)} if extensions else {}),
                    **({"note": self._note} if self._note else {}),
                    **({"error": self._error} if self._error else {})}

    def waits_on(self, span: float) -> tuple[str, str] | None:
        """The session's worker and the running job that it saw last (`WorkerContext.waiting_on`), where it has done nothing
        but wait in the last `span` seconds of its turn; None when it did anything else."""
        with self._lock:
            ctx, at = self._ctx, self._turn_at
        if ctx is None or at is None or ctx.waiting_on is None or not ctx.budget.stall.polling_only(at, span):
            return None
        return ctx.worker_id, ctx.waiting_on.split()[1]                  # "job <id> <its clock>"

    @property
    def done(self) -> bool:
        return self._done

    @property
    def spawn(self) -> int | None:
        """The ledger position of the session's `handler.spawn`, None for another role. A command bound to a session
        acts only on the control that holds its position."""
        return self._spawn

    @property
    def cut_by(self) -> Limiter | None:
        """The limit at which the coordinator cancelled the worker's task, None when it did not."""
        return self._cut_by

    @property
    def cut_cause(self) -> Cause | None:
        """Whose doing the coordinator's cut is, None without one."""
        return self._cut_cause

    def cut(self, limiter: Limiter, cause: Cause | None = None) -> None:
        """Say at which limit the coordinator is about to cancel the worker's task, and whose doing it is (by default
        the limit's own cause). A later cut changes nothing."""
        with self._lock:
            if self._cut_by is None:
                self._cut_by, self._cut_cause = limiter, cause or LIMIT_CAUSE[limiter]

    # ------------------------------------------------------------ worker side (run_worker / the turn loop)

    def attach(self, ctx: WorkerContext) -> None:
        with self._lock:
            self._ctx = ctx
            if self._extra:
                ctx.budget.raise_cap(self._extra)
                self._extra = 0

    def spawned(self, seq: int) -> None:
        with self._lock:
            self._spawn = seq

    def detach(self, error: str | None = None) -> None:
        """The worker ended, with `error` when it failed. A second call may add the error."""
        with self._lock:
            dropped, self._done, self._pending, self._turn_at = self._pending, True, None, None
            if error:
                self._error = error
        _dropped(dropped)

    def loop_ended(self) -> None:
        """The turn loop returned, so no turn is left to take an interrupt, although the worker still has work to do
        before its `detach`."""
        with self._lock:
            dropped, self._loop_ended, self._pending = self._pending, True, None
        _dropped(dropped)

    def take(self) -> Interrupt | None:
        """The pending interrupt, which the caller then has to settle."""
        with self._lock:
            i, self._pending = self._pending, None
            return i

    def wrap_up_turn(self) -> None:
        """The session's next turn is its wrap-up turn, which no interrupt of the planner's disturbs."""
        with self._lock:
            self._wrapping, dropped = True, None
            if self._pending is not None and self._pending.by != OPERATOR:
                dropped, self._pending = self._pending, None
        _dropped(dropped)

    def turn_started(self) -> None:
        with self._lock:
            self._turn_no += 1
            self._turn_at = time.monotonic()

    def turn_ended(self) -> None:
        with self._lock:
            self._turn_at = None

    def _refuses(self, by: Author) -> bool:
        """Whether an interrupt of `by` is not taken now: the session ended or, for one of the planner's, it is in its
        wrap-up turn or an interrupt of the operator's is pending."""
        return self._done or self._loop_ended or (by != OPERATOR and (
            self._wrapping or (self._pending is not None and self._pending.by == OPERATOR)))

    def _queue(self, new: Interrupt) -> bool:
        with self._lock:
            old, dropped = self._pending, None
            if self._refuses(new.by):
                dropped = new
            elif old is None or old.by != new.by:     # none pending, or the operator's in place of the planner's
                self._pending, dropped = new, old
            else:
                kind = new.kind if _STRENGTH[new.kind] >= _STRENGTH[old.kind] else old.kind
                self._pending = Interrupt(kind, "\n".join(t for t in (old.text, new.text) if t), old.by,
                                          old.settles + new.settles)
        _dropped(dropped)
        return dropped is not new


def _dropped(i: Interrupt | None) -> None:
    """Settle an interrupt no turn takes as not sent. Called outside the control's lock: a claim is the coordinator's
    code."""
    if i is not None:
        i.settle(False)
