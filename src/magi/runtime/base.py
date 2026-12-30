"""The interface between the harness and the agent CLI in a runner container. A driver opens a session, prompts it,
streams its events and can resume it by id. What is particular to one agent stays behind this interface."""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, Literal, Protocol

from magi.config import defaults as D
from magi.state.models import Cause

StopReason = Literal["end_turn", "max_turns", "refusal", "rate_limited", "billing", "cancelled", "error"]
# `sent`: the backend took the turn's prompt, so what the prompt carries is delivered
EventKind = Literal["text", "thought", "tool_call", "tool_result", "usage", "status", "error", "sent"]


@dataclass
class SessionEvent:
    kind: EventKind
    text: str = ""
    data: dict[str, Any] = field(default_factory=dict)


@dataclass
class Usage:
    """The usage of one model call or of a whole turn. `input_tokens` includes the cache reads and writes, and
    `output_tokens` leaves out the `thought_tokens`."""
    input_tokens: int = 0
    output_tokens: int = 0
    cost_usd: float | None = None
    context_used: int | None = None    # the context gauge after the last model call
    context_size: int | None = None
    cache_read_tokens: int = 0
    cache_write_tokens: int = 0
    thought_tokens: int = 0
    tokens_scope: str = "turn"         # `request`: one model call; `turn`: the whole prompt
    cost_source: str | None = None     # `reported` by the driver, `list`, `equivalent` or `mixed`; None: no cost

    def add(self, other: Usage) -> None:
        self.input_tokens += other.input_tokens
        self.output_tokens += other.output_tokens
        self.cache_read_tokens += other.cache_read_tokens
        self.cache_write_tokens += other.cache_write_tokens
        self.thought_tokens += other.thought_tokens
        if other.cost_usd is not None:
            self.cost_usd = (self.cost_usd or 0.0) + other.cost_usd
            self.cost_source = other.cost_source if self.cost_source in (None, other.cost_source) else "mixed"
        if other.context_used is not None:
            self.context_used, self.context_size = other.context_used, other.context_size


@dataclass
class ModelCall:
    """One model call of a turn. `served_model` is None when the backend named no model."""
    usage: Usage
    served_model: str | None = None


@dataclass
class PromptResult:
    stop_reason: StopReason
    text: str
    usage: Usage
    tool_calls: list[str]
    error: str | None = None
    served_model: str | None = None    # the model the backend says answered; None: it named none
    lost: bool = False                 # the session is unusable after this turn: never resume it
    timed_out: bool = False            # the turn hit its wall clock; `lost` says whether the session still answered
    stderr_tail: list[str] = field(default_factory=list)   # the agent's last stderr lines when the turn failed
    # whose failure an `error` stop is, for `ending.cause_of`. None: the provider's, whose own text `error` then is
    fault: Cause | None = None
    model_calls: list[ModelCall] = field(default_factory=list)
    """The calls that ended in this turn, in order. Empty when the driver reports the turn's total alone."""
    fixed_prompt: int = 0              # of a one-shot turn's fresh session, in tokens; 0: not measured

    @property
    def empty(self) -> bool:
        """The backend billed output, thinking included, for an ended turn that brought no text and no tool call."""
        return (self.stop_reason == "end_turn" and not self.text.strip() and not self.tool_calls
                and self.usage.output_tokens + self.usage.thought_tokens > 0)


@dataclass
class SessionSpec:
    worker_id: str
    role: str
    binding: str                 # name in harness.yaml bindings
    model: str
    system_prompt: str
    mcp_url: str | None          # the worker's magi MCP endpoint; None: no tools
    cwd: str                     # the worker's directory in its runner: `plumbing.worker_dir`
    thinking: str | None = None
    resume_session_id: str | None = None
    env: dict[str, str] = field(default_factory=dict)   # what the session adds to the agent's environment
    stopping: Callable[[], bool] | None = None          # the caller's stop, read right before the backend starts


class WorkerSession(Protocol):
    session_id: str

    async def prompt(self, text: str, on_event: Callable[[SessionEvent], None] | None = None) -> PromptResult: ...
    async def cancel(self) -> None:
        """Ask the backend to end the open turn: its `prompt()` then returns "cancelled" with the usage so far. A no-op
        when no turn is open."""
    def partial_turn(self) -> PromptResult | None:
        """What the turn has so far, stop "cancelled", read without waiting on the backend. A turn whose `prompt()` was
        cancelled or raised can still be read until `close()`; None once `prompt()` returned."""
    async def close(self) -> None:
        """End the session; the agent process is gone when this returns or is cancelled."""
    async def transcript(self) -> bytes | None:
        """The backend's own record of the session, read after `close()`. None when it kept none; DriverError when the
        record cannot be read."""


class Driver(Protocol):
    async def open(self, spec: SessionSpec) -> WorkerSession: ...


class DriverFactory(Protocol):
    """What builds a runner's driver. `client` is the docker client for its one-shot access to the runner."""

    def __call__(self, container: str, command: list[str], *, client: Any) -> Driver: ...


STDERR_IN_MESSAGE = 5        # agent stderr lines a DriverError's message ends with


class DriverError(Exception):
    """A session could not be run. `stderr_tail` holds the agent's last stderr lines, secret-redacted, when one was
    running."""

    stderr_tail: tuple[str, ...] = ()

    def __str__(self) -> str:
        msg = super().__str__()
        if not self.stderr_tail:
            return msg
        return f"{msg} — agent stderr: " + " | ".join(self.stderr_tail[-STDERR_IN_MESSAGE:])


class RunnerUnavailable(DriverError):
    """The runner, the pod or the docker API cannot host a session right now. A later try may work, and the target is
    not at fault."""


class ResumeFailed(DriverError):
    """A stored backend session could not be loaded: it is gone, and only a fresh one can go on."""


class NotStarted(DriverError):
    """The caller's stop held before the backend started: no agent ran and nothing of the session was recorded."""


class TurnRefused(DriverError):
    """The backend's safeguard refused a one-shot turn. The whole model family shares its classifier."""


def list_cost(usage: Usage, price: dict) -> float:
    """USD at list price. `price` is per million tokens: {input, output, cached_input?, cache_write?}. A missing cache
    price is the input price."""
    pin = float(price.get("input", 0.0)) / 1e6
    pout = float(price.get("output", 0.0)) / 1e6
    pcache = float(price["cached_input"]) / 1e6 if price.get("cached_input") is not None else pin
    pwrite = float(price["cache_write"]) / 1e6 if price.get("cache_write") is not None else pin
    fresh = max(usage.input_tokens - usage.cache_read_tokens - usage.cache_write_tokens, 0)
    return round(fresh * pin + usage.cache_read_tokens * pcache + usage.cache_write_tokens * pwrite + (usage.output_tokens + usage.thought_tokens) * pout, 6)


def priced(binding: dict, usage: Usage) -> Usage:
    """`usage`, changed in place, with its cost as the binding bills it. A subscription's is `equivalent`, what the same
    work costs by the API's prices."""
    if usage.cost_usd is None and binding.get("price"):
        usage.cost_usd, usage.cost_source = list_cost(usage, binding["price"]), "list"
    if usage.cost_usd is not None and D.pick(binding, D.BINDING, "billing") == "subscription":
        usage.cost_source = "equivalent"
    return usage
