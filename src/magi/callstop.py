"""How the thread that serves a worker's tool call learns that the call was stopped.

`CALL_STOPPED` holds a predicate that turns true once the call is cancelled or its session has ended, and None outside a
tool call. Work that a call may wait on asks it between steps, since a thread cannot be interrupted."""
from __future__ import annotations

import contextvars
from collections.abc import Callable

CALL_STOPPED: contextvars.ContextVar[Callable[[], bool] | None] = contextvars.ContextVar("magi_call_stopped",
                                                                                         default=None)
