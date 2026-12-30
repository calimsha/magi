"""A worker session's tool-call budget (`ToolBudget`) and the watch for one that spins (`StallWatch`, its `stall`), as
docs/architecture/worker-tools.md, "Budgets", tells them. Both go by the same progress, marked by `mark_progress`:
ledger evidence the session added, or a screenshot that changed."""
from __future__ import annotations

import contextvars
import hashlib
import json
import re
import time
from collections import deque
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from magi.config import defaults as D

if TYPE_CHECKING:
    from .registry import Tool


EXTEND_WINDOW = 20           # the calls up to the cap one of which must have recorded progress for an extension
EXTEND_CEILING = 2           # extensions stop at this multiple of the session's original cap
STALL_WINDOW = 25            # calls without progress, half of them polling or repeats, that end a session
BUDGET_WARN_RATIO = 0.8      # from this share of the current cap on, every result says how many calls are left
BUDGET_REMIND_LAST = 5       # within this many calls of the cap the note asks for the hand-back
WRAPUP_CALLS = 3             # the calls past those counted a budget trip's wrap-up turn gets to record what the ledger still lacks


# Tools that only wait for or read back something already running: a call to one is polling, never work (in the stall
# window, one that brought back something new is not idle: `StallWatch.read_back`).
POLL_TOOLS = frozenset({"job_wait", "job_tail", "session_read", "wait_for"})
# Commands a poll may run: they wait for or read back something, never act on a target.
_IDLE_COMMANDS = frozenset({"sleep", "test", "[", "[[", "ls", "cat", "tail", "head", "grep", "wc", "echo", "printf",
                            "true", "false", ":", "date", "pgrep", "pidof", "stat", "ss", "netstat"})
_SEGMENT_SPLIT = re.compile(r"&&|\|\||[;|\n&]")
_LEAD_KEYWORDS = re.compile(r"^(?:(?:do|then|else|elif|while|until|if|!|time)\s+)+")
_FD_DUP = re.compile(r"\d*>&\d+")
_WATCH = re.compile(r"^watch(?:\s+-\w+(?:\s+\d+(?:\.\d+)?)?)*\s+")
_LOOP_HEADER = re.compile(r"^for\s+\w+\s+in\b")


def _poll_command(command: str) -> bool:
    """Whether an `exec` command only waits: it sleeps, watches or follows a file, and each command in it is idle
    (`_IDLE_COMMANDS`). Text this cannot classify is work, never polling."""
    text = command.strip()
    if "$(" in text or "`" in text:
        return False
    head = text.split(None, 1)[0] if text else ""
    if head not in {"sleep", "while", "until", "for", "watch", "tail"}:
        return False
    text = _WATCH.sub("", text) if head == "watch" else text
    sleeps = head in {"watch", "sleep"} or bool(re.match(r"tail\s+-\w*f\b", text))
    for segment in _SEGMENT_SPLIT.split(_FD_DUP.sub("", text)):
        segment = _LEAD_KEYWORDS.sub("", segment.strip())
        if not segment or segment in {"done", "fi", "else"} or _LOOP_HEADER.match(segment):
            continue
        word = segment.split(None, 1)[0]
        if word not in _IDLE_COMMANDS:
            return False
        sleeps = sleeps or word == "sleep"
    return sleeps


def _polls(name: str, kw: dict[str, Any]) -> bool:
    """A call of `exec` whose command only waits (`_poll_command`), or of `exec_batch` whose every command does."""
    commands = [kw.get("command")] if name == "exec" else kw.get("commands") if name == "exec_batch" else None
    return isinstance(commands, list) and bool(commands) and all(_poll_command(str(c or "")) for c in commands)


def _same_bottom(before: str, now: str) -> bool:
    """Two reads of one session or job show nothing new: the lines at the bottom of both agree (a read of more or fewer
    lines of an unchanged pane or output ends the same), or both are empty."""
    a, b = before.splitlines(), now.splitlines()
    n = min(len(a), len(b))
    return a[len(a) - n:] == b[len(b) - n:] if n else a == b


def _digest(text: str) -> str:
    return hashlib.sha256(text.encode(errors="surrogatepass")).hexdigest()


# From this many calls in a row with the same tool, arguments and result on, each result ends with `REPEATED`.
REPEAT_FROM = 3
REPEATED = "[{n} calls in a row with the same arguments and the same result]"


@dataclass(slots=True)
class StallCall:
    """One call of the window in flight: whether it polls, whether a progress door ran inside it, and what a read
    brought back (`StallWatch.read_back`: the session or job, and its output)."""
    polling: bool
    progressed: bool = False
    read: tuple[str, str] | None = None


# The call the running task is inside: tools of one message run concurrently, and each task sees only its own call.
_CURRENT_CALL: contextvars.ContextVar[StallCall | None] = contextvars.ContextVar("magi_stall_call", default=None)


class StallWatch:
    """Detects a session that spins: its last `window` calls made no progress and at least half polled or repeated an
    earlier one. `begin` and `end` bracket each call of a tool not `stall_exempt`; a `window` of 0 never trips."""

    def __init__(self, window: int, clock: Callable[[], float] = time.monotonic) -> None:
        self._window, self._clock = window, clock
        self._calls: deque[tuple[str, bool, bool]] = deque(maxlen=window or 1)   # (key, polling, progressed)
        self._work_at: float | None = None        # when the last non-polling call began (or progressed)
        self._poll_at: float | None = None        # when the last polling call began
        self._stalled: str | None = None
        self._reads: dict[tuple[str, str], str] = {}   # (tool, session or job) → the output its last read brought back
        self._last: str | None = None             # the tool, arguments and result digest of the call that ended last
        self._run = 0                             # the calls in a row that ended with them

    @property
    def stalled(self) -> str | None:
        return self._stalled

    def progress(self) -> None:
        """A progress door ran: it belongs to the call the running task is inside, never to a concurrent sibling."""
        call = _CURRENT_CALL.get()
        if call is not None:
            call.progressed = True

    def read_back(self, source: str, output: str) -> None:
        """A read (`POLL_TOOLS`) brought back `output` from `source`, the session or job it reads: it belongs to the
        call the running task is inside, judged at `end`."""
        call = _CURRENT_CALL.get()
        if call is not None:
            call.read = source, output

    @staticmethod
    def _poll_call(name: str, kw: dict[str, Any]) -> bool:
        return name in POLL_TOOLS or _polls(name, kw)

    def begin(self, name: str, kw: dict[str, Any]) -> StallCall:
        """A call of the window starts in the running task: polling by its name and arguments (a screenshot is judged at
        `end`, and counts as polling until then). Pass the result to `end`."""
        call = StallCall(name == "gui_screenshot" or self._poll_call(name, kw))
        _CURRENT_CALL.set(call)
        if call.polling:
            self._poll_at = self._clock()
        else:
            self._work_at = self._clock()
        return call

    def end(self, name: str, kw: dict[str, Any], call: StallCall, result: str | None = None) -> str:
        """The call ended with `result`, the text its result compares by (None: no text): record it in the window,
        judge the window, and count it among the calls in a row (`repeat`), whose line it returns."""
        _CURRENT_CALL.set(None)
        key = name + json.dumps(kw, sort_keys=True, default=str)
        self._record(name, key, call)
        return self._repeated(key, result)

    def repeat(self, name: str, kw: dict[str, Any], result: str | None) -> str:
        """A call that was refused before it began (past the budget, after the session ended) is no call of the
        window, and one of the calls in a row all the same: counted as `end` counts, with the line `end` returns."""
        return self._repeated(name + json.dumps(kw, sort_keys=True, default=str), result)

    def _repeated(self, key: str, result: str | None) -> str:
        """Count the calls in a row, in the order they end, with the same tool, arguments and result: the `REPEATED`
        line from the REPEAT_FROM-th on, else ""."""
        if not self._window:
            return ""
        same = None if result is None else key + _digest(result)
        self._run = self._run + 1 if same is not None and same == self._last else 1
        self._last = same
        return REPEATED.format(n=self._run) if self._run >= REPEAT_FROM else ""

    def _record(self, name: str, key: str, call: StallCall) -> None:
        """Record the ended call in the window, and judge the window."""
        polling, progressed = call.polling, call.progressed
        if name == "gui_screenshot":
            polling = not progressed
        if progressed and polling:
            self._work_at = self._clock()
        if not self._window:
            return
        if call.read is not None:
            source, output = call.read
            before = self._reads.get((name, source))
            self._reads[name, source] = output
            # a read is idle unless it ends otherwise than this tool's last read of the source; a first one is idle too
            polling = before is None or _same_bottom(before, output)
            key += _digest(output)
        self._calls.append((key, polling, progressed))
        if len(self._calls) < self._window or self._stalled is not None:
            return
        if any(p for _, _, p in self._calls):
            return
        seen: set[str] = set()
        idle = 0
        for k, poll, _ in self._calls:
            idle += poll or k in seen
            seen.add(k)
        if idle * 2 >= self._window:
            self._stalled = (f"stalled: {self._window} tool calls with no progress, {idle} of them polling or repeating "
                             "an earlier call")

    def polling_only(self, since: float, span: float) -> bool:
        """Only polling calls ran for the last `span` seconds of the turn that began at `since` (at least one did)."""
        ref = max(since, self._work_at or 0.0)
        return self._poll_at is not None and self._poll_at >= ref and self._clock() - ref >= span


class ToolBudget:
    """One session's tool-call budget: `cap` calls (None: unlimited), extended by `extend_calls` at the cap after recent
    progress, up to `EXTEND_CEILING` × the original cap. `finish`: what the refusal and the last notes ask for."""

    def __init__(self, cap: int | None = None, *, extend_calls: int | None = None,
                 on_extension: Callable[[str], None] | None = None,
                 stall_window: int | None = None, finish: str = "call handback") -> None:
        self._cap = self._base = cap
        self._calls = 0
        self._extend_calls = extend_calls
        self._progress_at: int | None = None      # the call that last recorded progress
        self._extended_at: int | None = None      # the call the last extension let through
        self._exhausted = False                   # a call was refused past the cap
        self._work_calls = 0                      # the work tools' calls that ran (`worked`)
        self._extensions: list[str] = []
        self._on_extension = on_extension         # each extension's note, to the coordinator log
        self._finish = finish
        self.stall = StallWatch(STALL_WINDOW if stall_window is None else stall_window)     # the session's polling/repeat window (same progress notion)

    @classmethod
    def for_role(cls, cfg: dict[str, Any], role: str, *, on_extension: Callable[[str], None] | None = None) -> ToolBudget:
        """The budget of a `role` session: the role's `max_tool_calls` and `extend_calls` (`defaults.limit`)."""
        return cls(D.limit(cfg, role, "max_tool_calls"), extend_calls=D.limit(cfg, role, "extend_calls"),
                   on_extension=on_extension)

    # ------------------------------------------------------------ read model

    @property
    def calls(self) -> int:
        """The calls counted so far, refused ones included."""
        return self._calls

    @property
    def work_calls(self) -> int:
        """The calls of work tools (`registry.Tool.work`) that ran and did more than wait (`worked`)."""
        return self._work_calls

    @property
    def cap(self) -> int | None:
        """The cap in force; None: unlimited."""
        return self._cap

    @property
    def exhausted(self) -> bool:
        """A call was refused past the cap and no raise has left calls since: the turn guard ends the turn."""
        return self._exhausted

    @property
    def extensions(self) -> tuple[str, ...]:
        """One note per budget extension; an operator raise is not one."""
        return tuple(self._extensions)

    @property
    def exhaustion(self) -> str:
        """Why the turn guard stops the turn once `exhausted`."""
        return f"tool budget exhausted ({self._cap} calls this session)"

    @property
    def refusal(self) -> str:
        """The reason a call past the cap is refused."""
        return f"{self.exhaustion}: {self._finish} now"

    def note(self, tool: Tool) -> str:
        """What a result says of the calls left, once BUDGET_WARN_RATIO of the cap is used or as an extension lets the
        call through. "" for a budget-free tool, and past the cap, where the refusal says it."""
        cap = self._cap
        if cap is None or tool.budget_free:
            return ""
        left = cap - self._calls
        if left >= 0 and self._extended_at == self._calls:
            return f"[tool budget extended for your recent progress: {left} calls left]"
        if left < 0 or self._calls < cap * BUDGET_WARN_RATIO:
            return ""
        if left <= BUDGET_REMIND_LAST:
            if grant := self._grant():
                return f"[{left} calls left; your recent progress extends the budget by {grant} calls at the cap]"
            return f"[{left} calls left: {self._finish} before they run out]"
        return f"[{left} calls left]"

    # ------------------------------------------------------------ doors

    def charge(self, tool: Tool) -> bool:
        """Count a call to `tool` (a `budget_free` tool is free): False when it is past the cap and no budget
        extension lets it through, the session then `exhausted`."""
        if tool.budget_free:
            return True
        self._calls += 1
        if self._cap is not None and self._calls > self._cap and not self._extend():
            self._exhausted = True
            return False
        return True

    def worked(self, tool: Tool, kw: dict[str, Any], parts: Sequence[tuple[Tool, dict[str, Any]]] | None = None) -> None:
        """A call to `tool` with arguments `kw` ran: a work call when `tool` is a work tool and the call does not only
        wait. `parts`: the calls of a batch that ran, one work call together when any of them would be."""
        if any(t.work and not _polls(t.name, k) for t, k in ([(tool, kw)] if parts is None else parts)):
            self._work_calls += 1

    def mark_progress(self) -> None:
        """The current call recorded progress (the ledger evidence it added, `state.progress.gained`, or a changed
        screenshot): it is in the progress window of the next `EXTEND_WINDOW` calls."""
        self._progress_at = self._calls
        self.stall.progress()

    def raise_cap(self, n: int) -> int | None:
        """The operator's raise by `n` calls: the new cap, or None without one, where nothing changes. The ceiling stays
        a multiple of the original cap, so a raise past it leaves no room for an extension."""
        if self._cap is None:
            return None
        self._cap += n
        if self._calls < self._cap:
            self._exhausted = False
        return self._cap

    def stop_extensions(self) -> None:
        """A wrap-up turn never gets a budget extension."""
        self._extend_calls = None

    def allow_wrap_up(self) -> None:
        """After a budget trip: the wrap-up turn gets WRAPUP_CALLS calls past those counted, to record what the ledger
        still lacks before it hands back (the hand-back itself is free)."""
        self._cap = self._calls + WRAPUP_CALLS
        self._exhausted = False

    def _grant(self) -> int:
        """The calls an extension at the current cap grants; 0 for a session that never extends, made no progress within
        the `EXTEND_WINDOW` calls up to the cap, or has reached the ceiling."""
        cap, base, at = self._cap, self._base, self._progress_at
        if self._extend_calls is None or cap is None or base is None or at is None or at <= cap - EXTEND_WINDOW:
            return 0
        return max(0, min(cap + self._extend_calls, base * EXTEND_CEILING) - cap)

    def _extend(self) -> bool:
        """A call past the cap: raise the cap by `_grant()` and let the call through, with its note; False (the cap
        holds) when it grants nothing."""
        grant = self._grant()
        if not grant or self._cap is None or self._base is None:
            return False
        old = self._cap
        self._cap = old + grant
        self._extended_at = self._calls
        note = (f"tool budget extended +{grant} ({old} → {self._cap}, ceiling {self._base * EXTEND_CEILING}): progress "
                f"at call {self._progress_at}, within the last {EXTEND_WINDOW} calls")
        self._extensions.append(note)
        if self._on_extension is not None:
            self._on_extension(note)
        return True
