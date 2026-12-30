"""The pi driver: one `pi --mode rpc` process for each session, run inside the pi runner container.

The process is started with the docker CLI's `docker exec -i`, because a session is one long conversation over stdin and
stdout; the one-shot reads and writes in the runner go through `runner_access`. pi speaks JSON, one record a line: a
response repeats the `id` of its command, an event of the session carries none. A turn is one `prompt` command, and its
events are those between pi's response to it and `agent_settled`.

The system prompt is a file of the session's own, written before every start, since sessions may share a directory. The
flags isolate the tools: a session with an MCP URL is given `mcp__magi__*` alone, and `docker/runner-pi/magi.ts` refuses
any other name; a session without one runs with `--no-tools`.
"""
from __future__ import annotations

import asyncio
import contextlib
import itertools
import json
import os
import re
import uuid
from collections import deque
from collections.abc import Callable
from dataclasses import replace
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit

from magi.redaction import redact_secret_text

from . import context_budget
from .base import (
    STDERR_IN_MESSAGE,
    DriverError,
    ModelCall,
    NotStarted,
    PromptResult,
    ResumeFailed,
    RunnerUnavailable,
    SessionEvent,
    SessionSpec,
    StopReason,
    Usage,
)
from .provider_errors import model_matches, model_mismatch_note, stop_for_error
from .runner_access import in_runner, place_file, runner_read, running_container

if TYPE_CHECKING:
    import docker


OPEN_TIMEOUT = 120.0        # wall-clock ceiling for placing the system prompt, spawning pi and configuring the session
COMMAND_TIMEOUT = 30.0      # a pi RPC command's response
CANCEL_TIMEOUT = 2.0        # a cancel is a write: only the write can block
EXIT_TIMEOUT = 8.0          # an orderly exit after stdin EOF, before terminate and kill
STOP_TIMEOUT = 2.0         # terminate's wait, then kill's
DRAIN_TIMEOUT = 1.0        # the output readers' EOF once the process is gone
CLOSE_TIMEOUT = CANCEL_TIMEOUT + EXIT_TIMEOUT + 2 * STOP_TIMEOUT + DRAIN_TIMEOUT   # the longest `close()` runs
STDERR_LINES = 50
STDERR_LINE_CHARS = 500
STDOUT_RECORD_LIMIT = 64 * 1024 * 1024   # one RPC record (a message carrying images is large)
PLACE_TIMEOUT = 30.0        # writing the system prompt into the runner
TRANSCRIPT_TIMEOUT = 60.0   # reading a session file out of the runner
BUSY_RETRY = 1.0            # a prompt refused as PI_BUSY: the longest wait for that run's settle before it is sent again
_BACKGROUND: set[asyncio.Task[Any]] = set()   # shutdowns that outlive a cancelled close()


class StderrRing:
    """The agent's last stderr lines."""

    def __init__(self) -> None:
        self._lines: deque[str] = deque(maxlen=STDERR_LINES)

    async def drain(self, stream: asyncio.StreamReader) -> None:
        """Read `stream` to its end: an unread pipe fills and blocks the agent."""
        pending = b""
        with contextlib.suppress(Exception):
            while chunk := await stream.read(4096):
                *lines, pending = (pending + chunk).split(b"\n")
                if len(pending) > STDERR_LINE_CHARS:
                    lines, pending = [*lines, pending], b""
                for ln in lines:
                    self.keep(ln)
        self.keep(pending)

    def keep(self, raw: bytes) -> None:
        line = raw[:STDERR_LINE_CHARS].decode(errors="replace").rstrip()
        if line.strip():
            self._lines.append(line)

    def tail(self) -> list[str]:
        """The kept lines, secret-redacted."""
        return [redact_secret_text(ln) for ln in self._lines]


def docker_env() -> dict[str, str]:
    """The docker CLI's environment: what it needs to run and to find its daemon, nothing else of the harness's own."""
    return {k: v for k, v in os.environ.items() if k in ("HOME", "PATH", "USER", "LOGNAME", "SHELL", "TERM")
            or k.startswith("DOCKER_")}


def system_prompt_file(session_id: str) -> str:
    """The session's system-prompt file in its cwd: the same across resumes, another for every session."""
    return f"SYSTEM-{session_id}.md"


SESSIONS_DIR = "sessions"
MAGI_EXTENSION = "/opt/pi-ext/magi.ts"
MAGI_TOOLS = "mcp__magi__*"
PI_STOP: dict[str, StopReason] = {"stop": "end_turn", "toolUse": "end_turn", "length": "max_turns", "aborted": "cancelled"}
# `sh -c _READ_SESSION sh <sessions dir> <session id>` prints the session's newest file. Both values are arguments,
# never script text. It is read with its stderr, so nothing in it may write there unless it fails.
NO_SESSION_FILE = 3
_READ_SESSION = ('f=; for g in "$1"/*_"$2".jsonl; do [ -f "$g" ] && f=$g; done; '
                 f'[ -n "$f" ] || exit {NO_SESSION_FILE}; exec cat -- "$f"')
# a session id, the lowercase uuid `PiSession` makes: pi names its session file by it
SESSION_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_DIALOGS = ("select", "confirm", "input", "editor")   # extension UI requests that block until answered
# the opening of pi's refusal of a prompt while a run of its own is active
PI_BUSY = "Agent is already processing."


class PiDriver:
    def __init__(self, container: str, command: list[str], *, client: docker.DockerClient, docker_bin: str = "docker"):
        """`command` is the runner's own pi invocation, to which each session's flags are added. `client` serves the
        one-shot reads and writes, `docker_bin` starts the pi process."""
        self.container, self.command, self.docker_bin, self.client = container, list(command), docker_bin, client

    async def open(self, spec: SessionSpec) -> PiSession:
        """A started session, or a `DriverError` with pi's last stderr lines. A start that fails, times out or is
        cancelled ends its pi process before the error goes on."""
        s = PiSession(self, spec)
        try:
            await asyncio.wait_for(s._start(), timeout=OPEN_TIMEOUT)
        except BaseException as e:
            await s._terminate()
            if not isinstance(e, Exception):
                raise
            err = s._open_error(e)
            err.stderr_tail = tuple(s.stderr_tail())
            if err is e:
                raise
            raise err from None
        return s


class _Turn:
    """What pi reported of one prompt so far."""

    def __init__(self) -> None:
        self.done_texts: list[str] = []       # completed assistant messages' text (message_end, authoritative)
        self.partial: list[str] = []          # the streaming assistant message's text deltas
        self.calls: list[str] = []
        self.usage = Usage()
        self.last: dict[str, Any] | None = None   # the last completed assistant message
        self.served: list[tuple[str, str]] = []   # (provider, model) of every assistant message
        self.gauge: int | None = None             # the last context gauge an assistant message reported
        self.model_calls: list[ModelCall] = []    # the usage of every assistant message, one entry each

    def text(self) -> str:
        return "".join(self.done_texts) + "".join(self.partial)

    def gauged(self, context_size: int | None) -> Usage:
        """A copy of the usage with the last context gauge a model call reported."""
        usage = replace(self.usage)
        if self.gauge is not None:
            usage.context_used, usage.context_size = self.gauge, context_size
        return usage


def _served_name(served: tuple[str, str]) -> str:
    """`provider/model`, or the model alone when pi named no provider."""
    provider, name = served
    return f"{provider}/{name}" if provider else name


def _content_text(content: Any) -> str:
    if isinstance(content, str):
        return content
    return "".join(str(b.get("text") or "") for b in content or () if isinstance(b, dict) and b.get("type") == "text")


class PiSession:
    def __init__(self, driver: PiDriver, spec: SessionSpec):
        self.driver, self.spec = driver, spec
        self.session_id = spec.resume_session_id or str(uuid.uuid4())
        self.proc: asyncio.subprocess.Process | None = None
        self.context_size: int | None = None
        self._phase = "system_prompt"                 # the open step in progress: names a timeout
        self._stderr = StderrRing()
        self._drain: asyncio.Task[None] | None = None
        self._reader: asyncio.Task[None] | None = None
        self._eof = False                             # pi's stdout ended: the process is gone
        self._ids = itertools.count(1)
        self._pending: dict[str, asyncio.Future[dict[str, Any]]] = {}
        self._events: asyncio.Queue[dict[str, Any] | None] | None = None   # the open turn's event queue
        self._write_lock = asyncio.Lock()
        self._turn_open = False                       # a prompt was sent and pi has not settled it
        self._aborted = False                         # the open turn was cancelled: a refused prompt is not sent again
        self._turn: _Turn | None = None               # the running prompt's accumulators (`partial_turn`)
        # the context stop policy, and the fixed prompt in tokens, which the first gauged model call measures
        self._policy = context_budget.read_context_policy(spec.env.get(context_budget.CONTEXT_ENV))
        self._fixed = int(self._policy.get("fixed") or 0) if self._policy else 0
        self._fixed_measured = self._fixed > 0 or not (self._policy and self._policy.get("measure"))
        self._first_chars: int | None = None
        self._fixed_reported = False
        self._refused: str | None = None

    def stderr_tail(self) -> list[str]:
        """pi's last stderr lines, secret-redacted."""
        return self._stderr.tail()

    def _passed(self) -> dict[str, str]:
        """What this session adds to pi's environment."""
        if not (url := self.spec.mcp_url):
            return self.spec.env
        # the runner's proxy reaches public hosts alone, and a hub on the host is at the host's address
        return self.spec.env | {"MAGI_MCP_URL": url, "NO_PROXY": urlsplit(url).hostname or ""}

    def argv(self) -> list[str]:
        """The docker command line of the session: the runner's own pi command and the session's flags."""
        cwd, spec = self.spec.cwd, self.spec
        # Named here and valued in the docker CLI's environment, never on a command line: whoever has the MCP URL is the
        # session.
        env_args = [x for k in self._passed() for x in ("-e", k)]
        flags = ["--system-prompt", f"{cwd}/{system_prompt_file(self.session_id)}", "--model", spec.model]
        if spec.thinking:
            flags += ["--thinking", spec.thinking]
        flags += ["--session-dir", f"{cwd}/{SESSIONS_DIR}", "--session-id", self.session_id]
        flags += ["-e", "builtin:mcp", "-e", MAGI_EXTENSION, "--tools", MAGI_TOOLS] if spec.mcp_url else ["--no-tools"]
        return [self.driver.docker_bin, "exec", "-i", *env_args, "-w", cwd, self.driver.container,
                *self.driver.command, *flags]

    def _open_error(self, e: Exception) -> DriverError:
        """The error of a failed open as a `DriverError`: a hang or a broken connection is the runner's."""
        container = self.driver.container
        if isinstance(e, TimeoutError):
            return RunnerUnavailable(f"pi in {container} did not answer within {OPEN_TIMEOUT:.0f}s ({self._phase})")
        if isinstance(e, DriverError):
            return e
        if isinstance(e, OSError | EOFError):
            return RunnerUnavailable(f"pi in {container} lost its connection during {self._phase}: {e}")
        return DriverError(f"session open in {container} failed during {self._phase}: {e}")

    async def _start(self) -> None:
        name, drv = system_prompt_file(self.session_id), self.driver
        await in_runner(f"could not place {name} in {drv.container}:{self.spec.cwd}", PLACE_TIMEOUT,
                        lambda: place_file(running_container(drv.client, drv.container), self.spec.cwd, name,
                                           self.spec.system_prompt.encode()))
        if self.spec.stopping is not None and self.spec.stopping():
            raise NotStarted(f"the run is stopping: pi in {drv.container} is not started")
        self._phase = "spawn"
        env = self._passed() | docker_env()            # nothing a session passes changes how the docker CLI runs
        argv = self.argv()
        try:
            self.proc = await asyncio.create_subprocess_exec(
                argv[0], *argv[1:], stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE, env=env, limit=STDOUT_RECORD_LIMIT)
        except (OSError, ValueError) as e:             # no runnable docker binary, a NUL byte in an argument
            raise RunnerUnavailable(f"pi process in {self.driver.container} did not start: {e}") from None
        assert self.proc.stdout is not None and self.proc.stderr is not None
        self._drain = asyncio.create_task(self._stderr.drain(self.proc.stderr))
        self._reader = asyncio.create_task(self._read(self.proc.stdout))
        self._phase = "get_state"
        state = await self._command({"type": "get_state"})
        if state.get("sessionId") != self.session_id:
            raise DriverError(f"pi opened session {state.get('sessionId')!r}, magi asked for {self.session_id}")
        if self.spec.resume_session_id and not state.get("messageCount"):
            raise ResumeFailed(f"pi session {self.session_id} has no stored messages: its session file is missing or empty")
        model = state.get("model") or {}
        selected = f"{model.get('provider')}/{model.get('id')}" if model else "no model"
        if selected != self.spec.model:
            raise DriverError(f"pi selected {selected}, binding wants {self.spec.model}")
        self.context_size = model.get("contextWindow")
        self._phase = "configure"
        await self._command({"type": "set_auto_compaction", "enabled": False})

    # ------------------------------------------------------------------ transport

    async def _read(self, stream: asyncio.StreamReader) -> None:
        """Read pi's stdout to its end, each record to whoever waits for it. A line that is no JSON joins the stderr."""
        try:
            while True:
                try:
                    line = await stream.readline()
                except ValueError:                    # a record past STDOUT_RECORD_LIMIT: the stream is unusable
                    self._stderr.keep(b"stdout: a record exceeded the read limit")
                    return
                if not line:
                    return
                line = line.rstrip(b"\n").rstrip(b"\r")
                if not line.strip():
                    continue
                try:
                    rec = json.loads(line)
                except ValueError:
                    self._stderr.keep(b"stdout: " + line)
                    continue
                if isinstance(rec, dict):
                    await self._dispatch(rec)
        except Exception as e:  # noqa: BLE001
            self._stderr.keep(f"stdout reader failed: {e}".encode())
        finally:
            self._eof = True
            for fut in self._pending.values():
                if not fut.done():
                    fut.set_exception(ConnectionError("pi closed its stdout"))
            self._pending.clear()
            if self._events is not None:
                self._events.put_nowait(None)

    async def _dispatch(self, rec: dict[str, Any]) -> None:
        kind = rec.get("type")
        if kind == "response":
            fut = self._pending.pop(str(rec.get("id")), None)
            if fut is not None and not fut.done():
                fut.set_result(rec)
                if self._events is not None:           # where the events of a turn's prompt start
                    self._events.put_nowait(rec)
            return
        if kind == "extension_ui_request":
            if rec.get("method") in _DIALOGS:          # headless: nobody answers a dialog, pi would wait forever
                with contextlib.suppress(Exception):
                    await self._write({"type": "extension_ui_response", "id": rec.get("id"), "cancelled": True})
            return
        if self._events is not None:
            self._events.put_nowait(rec)

    async def _write(self, record: dict[str, Any]) -> None:
        proc = self.proc
        if proc is None or proc.stdin is None or self._eof:
            raise ConnectionError("the pi process is gone")
        async with self._write_lock:
            proc.stdin.write(json.dumps(record).encode() + b"\n")
            await proc.stdin.drain()

    async def _request(self, command: dict[str, Any], timeout: float = COMMAND_TIMEOUT) -> dict[str, Any]:
        """pi's response to `command`. `TimeoutError` past `timeout`, `ConnectionError` when the process is gone."""
        cid = f"m{next(self._ids)}"
        fut: asyncio.Future[dict[str, Any]] = asyncio.get_running_loop().create_future()
        self._pending[cid] = fut
        try:
            await self._write({"id": cid, **command})
            return await asyncio.wait_for(fut, timeout=timeout)
        finally:
            self._pending.pop(cid, None)

    async def _command(self, command: dict[str, Any]) -> dict[str, Any]:
        """The data of pi's response to `command`; a refused command is a `DriverError`."""
        r = await self._request(command)
        if not r.get("success"):
            raise DriverError(f"pi {command['type']} failed: {r.get('error') or 'no reason given'}")
        data = r.get("data")
        return data if isinstance(data, dict) else {}

    # ------------------------------------------------------------------ turns

    async def prompt(self, text: str, on_event: Callable[[SessionEvent], None] | None = None) -> PromptResult:
        assert self.proc is not None
        if self._first_chars is None:
            self._first_chars = len(text)
        events: asyncio.Queue[dict[str, Any] | None] = asyncio.Queue()
        self._events = events                          # before the prompt goes out: no event can be missed
        self._turn_open, self._aborted = True, False
        turn = self._turn = _Turn()
        try:
            result = await self._run(text, turn, events, on_event or (lambda e: None))
        except asyncio.CancelledError:
            raise                                      # still open: cancel() aborts it, partial_turn() reads it
        except BaseException:
            self._turn_open = False                    # it died: partial_turn() still reads what it billed
            raise
        finally:
            if self._events is events:
                self._events = None
        self._turn_open, self._turn = False, None
        return result

    async def _run(self, text: str, turn: _Turn, events: asyncio.Queue[dict[str, Any] | None],
                   emit: Callable[[SessionEvent], None]) -> PromptResult:
        busy = False
        while True:
            try:
                r = await self._request({"type": "prompt", "message": text})
            except TimeoutError:
                return PromptResult("error", "", turn.gauged(self.context_size), [],
                                    f"pi did not accept the prompt within {COMMAND_TIMEOUT:.0f}s",
                                    lost=True, stderr_tail=self.stderr_tail(), fault="runner")
            except (OSError, EOFError) as e:
                return await self._lost(turn, emit, str(e))
            if r.get("success") or not str(r.get("error") or "").startswith(PI_BUSY):
                break
            if not busy:
                busy = True
                emit(SessionEvent("status", "pi is still running an earlier run: the prompt is sent again once it "
                                            "settles"))
            if not await self._busy_wait(events):
                return await self._lost(turn, emit, "pi closed its stdout while the prompt waited")
            if self._aborted:
                return PromptResult("cancelled", "", turn.gauged(self.context_size), [])
        if not r.get("success"):
            err = f"pi rejected the prompt: {r.get('error') or 'no reason given'}"
            emit(SessionEvent("error", err))
            return PromptResult("error", "", turn.gauged(self.context_size), [], err, stderr_tail=self.stderr_tail(),
                                fault="runner")
        disposition = (r.get("data") or {}).get("disposition")
        if disposition != "started":
            err = f"pi did not start a run for the prompt (disposition {disposition!r})"
            emit(SessionEvent("error", err))
            return PromptResult("error", "", turn.gauged(self.context_size), [], err, fault="runner")
        emit(SessionEvent("sent"))                     # pi took the prompt: what it carries is delivered
        while (rec := await events.get()) is not r:     # what came before the response is an earlier run's
            if rec is None:
                return await self._lost(turn, emit, "pi closed its stdout mid-turn")
        while (rec := await events.get()) is not None:
            if rec.get("type") == "agent_settled":
                self._turn_open = False
                return await self._settled(turn, emit, bool(rec.get("aborted")))
            self._on_event(rec, turn, emit)
        return await self._lost(turn, emit, "pi closed its stdout mid-turn")

    @staticmethod
    async def _busy_wait(events: asyncio.Queue[dict[str, Any] | None]) -> bool:
        """Wait, BUSY_RETRY at most, for the run that made pi refuse the prompt to settle; its events are dropped. False
        when pi's stdout ended."""
        loop = asyncio.get_running_loop()
        until = loop.time() + BUSY_RETRY
        while (left := until - loop.time()) > 0:
            try:
                rec = await asyncio.wait_for(events.get(), left)
            except TimeoutError:
                return True
            if rec is None:
                return False
            if rec.get("type") == "agent_settled":
                return True
        return True

    def _on_event(self, rec: dict[str, Any], turn: _Turn, emit: Callable[[SessionEvent], None]) -> None:
        kind = rec.get("type")
        if kind == "message_update":
            ev = rec.get("assistantMessageEvent") or {}
            delta = ev.get("delta")
            if ev.get("type") == "text_delta" and delta:
                turn.partial.append(str(delta))
                emit(SessionEvent("text", str(delta)))
            elif ev.get("type") == "thinking_delta" and delta:
                emit(SessionEvent("thought", str(delta)))
        elif kind == "tool_execution_start":
            name = str(rec.get("toolName") or "")
            turn.calls.append(name)
            emit(SessionEvent("tool_call", name, {"input": rec.get("args"), "tool_call_id": rec.get("toolCallId")}))
        elif kind == "tool_execution_end":
            result = rec.get("result") or {}
            data: dict[str, Any] = {"tool_call_id": rec.get("toolCallId")}
            if rec.get("isError"):
                data["status"] = "failed"
            # whole: a reader that keeps a part of it redacts it first (`Telemetry.write_event`)
            emit(SessionEvent("tool_result", _content_text(result.get("content") if isinstance(result, dict) else None), data))
        elif kind == "message_end":
            msg = rec.get("message") or {}
            if msg.get("role") == "assistant":
                self._assistant_message(msg, turn, emit)
        elif kind == "auto_retry_start":
            emit(SessionEvent("status", f"retry {rec.get('attempt')}/{rec.get('maxAttempts')}: {rec.get('errorMessage') or ''}"))
        elif kind == "compaction_start":
            emit(SessionEvent("status", f"pi compaction started ({rec.get('reason')})"))
        elif kind == "extension_error":
            emit(SessionEvent("status", f"pi extension error in {rec.get('extensionPath')} ({rec.get('event')}): {rec.get('error')}"))

    def _assistant_message(self, msg: dict[str, Any], turn: _Turn, emit: Callable[[SessionEvent], None]) -> None:
        """One completed model call: its text replaces the streamed deltas, its usage adds to the turn's and its context
        gauge goes out as a `usage` event."""
        turn.partial = []
        turn.done_texts.append(_content_text(msg.get("content")))
        turn.last = msg
        provider = str(msg.get("provider") or "")
        names = (msg.get("model"), msg.get("responseModel"))
        named = [(provider, name) for name in names if isinstance(name, str) and name]
        turn.served.extend(named)
        u = msg.get("usage")
        reported = isinstance(u, dict)                 # without a usage there is no gauge, which is not a gauge of 0
        u = u if reported else {}
        inp, out = int(u.get("input") or 0), int(u.get("output") or 0)
        cread, cwrite = int(u.get("cacheRead") or 0), int(u.get("cacheWrite") or 0)
        reasoning = min(int(u.get("reasoning") or 0), out)     # pi counts it in `output` already
        gauge = inp + cread + cwrite + out if reported else None
        if gauge is not None:
            turn.gauge = gauge
        call = Usage(input_tokens=inp + cread + cwrite, output_tokens=out - reasoning, thought_tokens=reasoning,
                     cache_read_tokens=cread, cache_write_tokens=cwrite, context_used=gauge,
                     context_size=self.context_size, tokens_scope="request")
        cost = (u.get("cost") or {}).get("total") if isinstance(u.get("cost"), dict) else None
        if isinstance(cost, int | float) and cost > 0:
            call.cost_usd, call.cost_source = float(cost), "reported"
        turn.model_calls.append(ModelCall(call, _served_name(named[-1]) if named else None))
        turn.usage.add(call)
        if not self._fixed_measured and self._policy and gauge is not None:
            self._fixed_measured = True                    # measured on the first gauged model call
            fixed = context_budget.fixed_prompt_tokens(self._policy, gauge, self._first_chars)
            if fixed is not None:
                self._fixed = fixed
        data: dict[str, Any] = {"used": gauge, "size": self.context_size}
        if self._fixed and not self._fixed_reported:
            self._fixed_reported = True
            data["fixed"] = self._fixed
            if self.context_size and self._policy:     # a window with no room above the fixed prompt ends the turn
                why = context_budget.line_of_policy(self._policy, self._fixed).usable(self.context_size)
                if why is not None:
                    self._refused = f"context line refused on {self.spec.binding}: {why}"
                    emit(SessionEvent("error", self._refused))
                    with contextlib.suppress(RuntimeError):
                        asyncio.get_running_loop().create_task(self.cancel())
        emit(SessionEvent("usage", "", data))

    async def _settled(self, turn: _Turn, emit: Callable[[SessionEvent], None], aborted: bool) -> PromptResult:
        usage, last, ended = turn.gauged(self.context_size), turn.last, list(turn.model_calls)
        if self._refused is not None:
            return PromptResult("error", turn.text(), usage, list(turn.calls), self._refused,
                                served_model=self._served(turn), model_calls=ended, fault="harness")
        with contextlib.suppress(Exception):
            stats = await self._command({"type": "get_session_stats"})
            ctx = stats.get("contextUsage") or {}
            if ctx.get("tokens") is not None:
                usage.context_used = int(ctx["tokens"])
                usage.context_size = int(ctx["contextWindow"]) if ctx.get("contextWindow") else usage.context_size
        text, calls = turn.text(), list(turn.calls)
        stop_reason = (last or {}).get("stopReason")
        served = self._served(turn)
        wrong = next(((p, n) for p, n in turn.served if not model_matches(self.spec.model, n)), None)
        if wrong is not None and not aborted and stop_reason != "aborted":
            note = model_mismatch_note(self.spec.model, f"{wrong[0]}/{wrong[1]}" if wrong[0] else wrong[1])
            emit(SessionEvent("status", f"refusal: {note}"))
            return PromptResult("refusal", text, usage, calls, note, served_model=served, model_calls=ended)
        if aborted or stop_reason == "aborted":
            return PromptResult("cancelled", text, usage, calls, served_model=served, model_calls=ended)
        if last is None:
            err = "pi settled the turn without an assistant message"
            emit(SessionEvent("error", err))
            return PromptResult("error", text, usage, calls, err, stderr_tail=self.stderr_tail(), model_calls=ended,
                                fault="runner")
        if stop_reason == "error":
            msg = str(last.get("errorMessage") or "the model call failed")
            stop = stop_for_error(msg)
            if stop == "error" and not text:
                emit(SessionEvent("error", msg))
            return PromptResult(stop, text, usage, calls, msg, served_model=served, model_calls=ended,
                                stderr_tail=self.stderr_tail() if stop == "error" else [])
        if stop_reason in PI_STOP:
            return PromptResult(PI_STOP[stop_reason], text, usage, calls, served_model=served, model_calls=ended)
        err = f"pi ended the turn with stop reason {stop_reason!r}"
        return PromptResult("error", text, usage, calls, err, served_model=served, model_calls=ended, fault="runner")

    @staticmethod
    def _served(turn: _Turn) -> str | None:
        """The model that served the turn's last model call, the provider's response model when it named one."""
        return _served_name(turn.served[-1]) if turn.served else None

    def partial_turn(self) -> PromptResult | None:
        """The open turn as it stands. A turn whose `prompt()` was cancelled or raised stays readable until the next
        prompt or the close."""
        turn = self._turn
        if turn is None:
            return None
        return PromptResult("cancelled", turn.text(), turn.gauged(self.context_size), list(turn.calls),
                            served_model=self._served(turn), model_calls=list(turn.model_calls))

    async def _lost(self, turn: _Turn, emit: Callable[[SessionEvent], None], why: str) -> PromptResult:
        """The result of a turn whose process went away: an error that loses the session."""
        proc = self.proc
        if proc is not None:
            with contextlib.suppress(Exception):
                await asyncio.wait_for(proc.wait(), timeout=0.5)
        if self._drain is not None:                    # pi's last words, written as it died
            await asyncio.wait({self._drain}, timeout=0.5)
        code = proc.returncode if proc is not None else None
        tail = self.stderr_tail()
        err = f"pi connection lost: {why}" + (f" (exit {code})" if code is not None else "")
        emit(SessionEvent("error", err + (" — agent stderr: " + " | ".join(tail[-STDERR_IN_MESSAGE:]) if tail else "")))
        return PromptResult("error", turn.text(), turn.gauged(self.context_size), list(turn.calls), err, lost=True,
                            stderr_tail=tail, model_calls=list(turn.model_calls), fault="runner")

    async def cancel(self) -> None:
        """Abort the open turn, also one whose `prompt()` the caller already cancelled or whose prompt pi has not taken
        yet. Never raises."""
        if self.proc is None or not self._turn_open:
            return
        self._aborted = True
        with contextlib.suppress(Exception):
            await asyncio.wait_for(self._write({"type": "abort"}), timeout=CANCEL_TIMEOUT)

    async def close(self) -> None:
        """Abort an open turn and end the pi process, also when `close()` itself is cancelled."""
        try:
            await self.cancel()
        finally:
            await self._terminate()

    async def transcript(self) -> bytes | None:
        """pi's session file, its complete record of the session, or None when pi wrote none. Read it after `close()`:
        pi has written its last record only then."""
        if not SESSION_ID.fullmatch(self.session_id):
            raise DriverError(f"not a pi session id: {self.session_id!r}")
        drv, what = self.driver, f"could not read session {self.session_id} in {self.driver.container}"
        argv = ["sh", "-c", _READ_SESSION, "sh", f"{self.spec.cwd}/{SESSIONS_DIR}", self.session_id]
        code, out = await in_runner(what, TRANSCRIPT_TIMEOUT,
                                    lambda: runner_read(running_container(drv.client, drv.container), argv))
        if code == NO_SESSION_FILE:
            return None
        if code != 0:
            detail = out.decode(errors="replace").strip()[-200:]        # the failure's message ends the output
            raise RunnerUnavailable(f"{what}: exit {code}{': ' + detail if detail else ''}")
        return out

    async def _terminate(self) -> None:
        """End the pi process. Its stdin closes, which asks for an orderly exit, before the first await, and the rest
        runs shielded: no cancellation skips either."""
        proc, reader, drain = self.proc, self._reader, self._drain
        self.proc, self._turn_open, self._turn = None, False, None
        if proc is None:
            return
        if proc.stdin is not None:
            with contextlib.suppress(Exception):
                proc.stdin.close()
        task = asyncio.ensure_future(_shutdown(proc, reader, drain))
        _BACKGROUND.add(task)
        task.add_done_callback(_BACKGROUND.discard)
        await asyncio.shield(task)


async def _shutdown(proc: asyncio.subprocess.Process, *readers: asyncio.Task[None] | None) -> None:
    tasks = {t for t in readers if t is not None}
    try:
        for step, timeout in ((None, EXIT_TIMEOUT), (proc.terminate, STOP_TIMEOUT), (proc.kill, STOP_TIMEOUT)):
            if proc.returncode is not None:
                break
            if step is not None:
                with contextlib.suppress(ProcessLookupError):
                    step()
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(proc.wait(), timeout=timeout)
        if tasks:                                     # stdout and stderr reach EOF once the process is gone
            await asyncio.wait(tasks, timeout=DRAIN_TIMEOUT)
    finally:
        for t in tasks:
            if not t.done():
                t.cancel()
