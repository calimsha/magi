"""The writer of coordinator.log (JSON lines), of the user log and of the heartbeat, coordinator.state.json. This module
decides which events of a session are logged, and how their text is cut and masked.

A session's text is masked as a whole before it is cut or split, so that a cut leaves no part of a secret. The values of
the provided credentials are masked on every engagement, other secrets where the target owner gates them.
docs/architecture/engagement-directory.md tells what the files hold."""
from __future__ import annotations

import asyncio
import contextlib
import json
import os
import socket
import threading
from bisect import bisect_right
from collections import deque
from collections.abc import Callable, Iterable, Mapping
from pathlib import Path
from typing import Any

from magi.clock import utc_stamp
from magi.engagement.layout import ENGAGEMENT_FILE, LOG_FILE, STATE_FILE, RunPhase, rotated
from magi.engagement.loader import engagement_from, read_doc, restrict_tree
from magi.engagement.models import SecretUnreadable
from magi.fileio import write_atomic, write_private
from magi.redaction import (
    MarkedSpan,
    Rule,
    cut_redacted,
    masked,
    record_spans,
    redact_tool_input,
    redact_values,
)
from magi.state import goals as GL

LOG_MAX_BYTES = 20 << 20        # at this size the log moves to coordinator.log.1 (one generation) and starts afresh
_LOGGED = ("text", "thought", "tool_call", "tool_result", "status", "error")    # the session events the log keeps
_FREE_TEXT = ("text", "thought", "tool_result", "status", "error")    # a session's own text: prose on gated engagements
_STREAMED = ("text", "thought")  # what a driver streams in fragments of a model message (`Sink`)
TEXT_CHARS = 2000               # a record's text: an event's is cut there, a streamed text split there
HELD_CHARS = 64_000             # what a sink holds of a streamed text before it writes the head (`Sink`)
RESULT_CHARS = 600              # a tool result's text
TOOL_INPUT_CHARS = 4000         # a tool call's input as coordinator.log keeps it (after redaction on gated engagements)


class Telemetry:
    def __init__(self, eng_dir: Path, user_log, *, planner_name="", redact_secrets=False):
        self._logfile = eng_dir / LOG_FILE                # operator-facing event log (JSON lines), tailed by the web UI
        self._statefile = eng_dir / STATE_FILE                  # liveness heartbeat for the UI/CLI (pid, status, running)
        self._user_log = user_log
        self._started_ts: str | None = None
        self._redact = redact_secrets                     # secret-gated engagement: no record carries a credential value
        self._eng_dir = eng_dir
        self._provided: tuple[str, ...] = ()              # every provided credential value read: redacted on every engagement
        self._provided_key: tuple[int, int] | None = None   # engagement.yaml (mtime_ns, size) the values were read at
        # Only construction-frozen facts live here; anything the Coordinator mutates (spawns/resumes/max_spawns, whether
        # the run waits for the operator) is passed live to heartbeat() so a stale value can never be spread into the record.
        self.counters = {"planner": planner_name}
        self._once: set[str] = set()                      # lines log_once has written
        loose = restrict_tree(eng_dir)                    # files written before engagement files were private
        if loose:
            self.write_log({"kind": "log", "text": f"engagement files left readable (chmod refused): "
                                                   f"{', '.join(loose[:10])}{' …' if len(loose) > 10 else ''}"[:TEXT_CHARS]})

    def _provided_values(self) -> tuple[str, ...]:
        """Every value of the provided credentials read so far, read again when engagement.yaml changes. None is
        dropped, so a secret that was rotated or removed stays masked."""
        try:
            st = (self._eng_dir / ENGAGEMENT_FILE).stat()
        except OSError:
            return self._provided
        key = (st.st_mtime_ns, st.st_size)
        if key != self._provided_key:
            self._provided_key = key
            vals = dict.fromkeys(self._provided)
            with contextlib.suppress(Exception):
                for c in engagement_from(read_doc(self._eng_dir)).roe.provided_credentials:
                    with contextlib.suppress(SecretUnreadable):
                        if v := c.value(self._eng_dir):
                            vals[v] = None
            self._provided = tuple(vals)
        return self._provided

    def _scrub(self, text: str) -> str:
        return redact_values(text, self._provided_values())

    def write_log(self, rec: dict) -> None:
        for k in ("text", "input"):
            if isinstance(rec.get(k), str):
                rec[k] = self._scrub(rec[k])
        if "ts" not in rec:
            rec["ts"] = utc_stamp()
        with contextlib.suppress(OSError):
            if self._logfile.stat().st_size >= LOG_MAX_BYTES:
                os.replace(self._logfile, rotated(self._logfile))
        with contextlib.suppress(OSError):
            write_private(self._logfile, json.dumps(rec, ensure_ascii=False) + "\n", append=True)

    def log(self, msg: str) -> None:
        msg = self._scrub(msg)
        self._user_log(msg)
        self.write_log({"kind": "log", "text": msg[:TEXT_CHARS]})

    def log_once(self, msg: str) -> None:
        """`log`, unless this run logged the same line already (a check repeated every tick says it once)."""
        if msg not in self._once:
            self._once.add(msg)
            self.log(msg)

    def sink(self, worker: str) -> Sink:
        """The writer of `worker`'s session events to coordinator.log (`Sink`)."""
        return Sink(self, worker)

    def _spans(self, kind: str, text: str) -> list[MarkedSpan]:
        """What the record of an event of `kind` masks in `text`: the provided values and, on an engagement that gates
        secrets, what the rule for a command line or for prose finds."""
        rule: Rule | None = None
        if self._redact and kind == "tool_call":
            rule = "command"
        elif self._redact and kind in _FREE_TEXT:
            rule = "prose"
        return record_spans(text, self._provided_values(), rule)

    def _redactor(self, kind: str) -> Callable[[str], str]:
        return lambda t: masked(t, self._spans(kind, t))

    def write_event(self, worker: str, e) -> None:
        """Write `worker`'s session event `e` as one record, its text and a tool call's input masked, then cut."""
        text = cut_redacted(e.text or "", RESULT_CHARS if e.kind == "tool_result" else TEXT_CHARS,
                            self._redactor(e.kind))
        rec = {"kind": e.kind, "worker": worker, "text": text}
        if e.kind == "tool_call" and e.data.get("input") is not None:
            rec["input"] = cut_redacted(str(redact_tool_input(e.data["input"], self._redactor("tool_call"))),
                                        TOOL_INPUT_CHARS, self._scrub)
        self.write_log(rec)

    def write_streamed(self, worker: str, kind: str, text: str, ts: str, *, before: str = "",
                       room: int | None = None) -> int:
        """Write a streamed text as records of TEXT_CHARS characters at most, and return how many of its characters were
        written: all or, with `room`, a head of about that size. `before` is written already, read for the masking."""
        whole = before + text
        spans = self._spans(kind, whole)
        at = len(before)
        cut = len(text) if room is None else _cut(text, room, [(s - at, e - at) for s, e, _mark in spans])
        shown = masked(whole, spans, at, at + cut)
        for i in range(0, len(shown) or 1, TEXT_CHARS):
            self.write_log({"kind": kind, "worker": worker, "text": shown[i:i + TEXT_CHARS], "ts": ts})
        return cut

    def heartbeat(self, status: str, *, running: Iterable[str], helpers: Iterable[str],
                  workers: Mapping[str, asyncio.Task[Any]] | None = None, wait_for_operator: bool = True,
                  cooled: Iterable[str], inflight: Mapping[str, Any],
                  spawns_this_run: int = 0, resumes_this_run: int = 0, max_spawns: int | None = None,
                  runners_down: Iterable[Mapping[str, Any]] = (), notices: Iterable[str] = (),
                  worker_status: Mapping[str, Mapping[str, Any]] | None = None, answers: bool = False,
                  phase: GL.Phase | RunPhase = "starting", phase_why: str | None = None, run: str | None = None,
                  settings_kept: str | None = None, awaiting: Iterable[str] = (),
                  starts: Mapping[str, Mapping[str, str]] | None = None) -> None:
        """Write the heartbeat, by which the UI and the CLI tell a live coordinator from a dead one. It is renamed into
        place, so a reader never sees a part of it."""
        # `answers`: the run answers the operator's messages. `settings_kept`: why engagement.yaml is not applied.
        # `awaiting`: the rows that wait for the planner's reading. `starts`: who produced each running row's stage.
        now = utc_stamp()
        self._started_ts = self._started_ts or now
        rec = {"pid": os.getpid(), "host": socket.gethostname(), "status": status, "phase": phase, "phase_why": phase_why,
               "started_ts": self._started_ts, "last_tick_ts": now, **({"run": run} if run else {}),
               **({"settings_kept": settings_kept} if settings_kept else {}),
               "wait_for_operator": wait_for_operator, "answers": answers,
               "spawns_this_run": spawns_this_run, "resumes_this_run": resumes_this_run, "max_spawns": max_spawns,
               **self.counters,
               "running": sorted(running), "helpers": sorted(helpers),
               "workers": sorted(k for k, t in (workers or {}).items() if not t.done()),
               "cooled": sorted(cooled), "inflight": dict(inflight), "awaiting": sorted(awaiting),
               "starts": {k: dict(v) for k, v in sorted((starts or {}).items())},
               "runners_down": [dict(r) for r in runners_down], "notices": list(notices),
               "worker_status": {k: dict(v) for k, v in sorted((worker_status or {}).items())}}
        with contextlib.suppress(OSError):
            write_atomic(self._statefile, json.dumps(rec))


class Sink:
    """The writer of one worker's session events. The fragments of a streamed text are held and written as one text at
    the next event of another kind or when their task ends; past HELD_CHARS its head is written before that."""

    def __init__(self, telemetry: Telemetry, worker: str):
        self._telemetry, self._worker = telemetry, worker
        self._events: deque[tuple[Any, asyncio.Task[Any] | None]] = deque()    # to take: an event, the task it came from
        self._kind: str | None = None                   # the held text's kind
        self._parts: list[str] = []                     # its fragments, lost when the process is killed
        self._held = 0                                  # their characters
        self._ts = ""                                   # when its first fragment came
        self._before = ""                               # what of its message is already written (`Telemetry.write_streamed`)
        self._task: asyncio.Task[Any] | None = None     # the task that streams it
        self._loop = _running_loop()                    # the loop the sink's state belongs to
        self._thread = threading.get_ident() if self._loop is not None else None

    def __call__(self, e) -> None:
        if (self._loop is None or self._loop.is_closed()) and (loop := _running_loop()) is not None:
            self._loop, self._thread = loop, threading.get_ident()
        # events come from any thread, and one loop takes them in the queue's order, or the caller when none runs
        self._events.append((e, _current_task() if e.kind in _STREAMED else None))
        if self._loop is None or threading.get_ident() == self._thread or not self._loop.is_running():
            self._drain()
            return
        try:
            self._loop.call_soon_threadsafe(self._drain)
        except RuntimeError:                            # the loop closed meanwhile
            self._drain()

    def _drain(self) -> None:
        while self._events:
            self._take(*self._events.popleft())

    def _take(self, e, task: asyncio.Task[Any] | None) -> None:
        if e.kind == self._kind:
            self._hold(e.text or "")
            return
        self._write()
        if task is not None:
            self._kind, self._task, self._ts = e.kind, task, utc_stamp()
            self._hold(e.text or "")
            task.add_done_callback(self._ended)
        elif e.kind in _LOGGED:
            self._telemetry.write_event(self._worker, e)

    def _hold(self, part: str) -> None:
        """`part` added to the held text; past HELD_CHARS its head written and the rest held, stamped now."""
        self._parts.append(part)
        self._held += len(part)
        if self._held <= HELD_CHARS or self._kind is None:
            return
        text = "".join(self._parts)
        while len(text) > HELD_CHARS:
            cut = self._telemetry.write_streamed(self._worker, self._kind, text, self._ts, before=self._before,
                                                 room=HELD_CHARS)
            self._before, text, self._ts = self._before + text[:cut], text[cut:], utc_stamp()
        self._parts, self._held = [text], len(text)

    def _ended(self, task: asyncio.Task[Any]) -> None:
        if task is self._task:
            self._write()

    def _write(self) -> None:
        """The held text written, when one is held."""
        if self._kind is not None:
            kind, text, ts, before = self._kind, "".join(self._parts), self._ts, self._before
            self._kind, self._parts, self._held, self._task, self._before = None, [], 0, None, ""
            self._telemetry.write_streamed(self._worker, kind, text, ts, before=before)


def _cut(text: str, room: int, spans: list[tuple[int, int]]) -> int:
    """Where a head of `text` of about `room` characters ends, never inside one of `spans` (in order, none overlapping):
    at the last line break, else the last space, else at `room` or an edge of the span there."""
    starts = [s for s, _e in spans]

    def inside(at: int) -> tuple[int, int] | None:
        i = bisect_right(starts, at - 1) - 1
        return spans[i] if i >= 0 and spans[i][0] < at < spans[i][1] else None

    for sep in ("\n", " "):
        at = text.rfind(sep, 1, room + 1)
        while at > 0 and (held := inside(at)) is not None:
            at = text.rfind(sep, 1, max(held[0], 1))
        if at > 0:
            return at
    if (held := inside(room)) is None:
        return room
    return held[0] if held[0] > 0 else held[1]


def _current_task() -> asyncio.Task[Any] | None:
    """The task this code runs in; None outside one (no running loop, or a loop's callback)."""
    try:
        return asyncio.current_task()
    except RuntimeError:
        return None


def _running_loop() -> asyncio.AbstractEventLoop | None:
    """The event loop running in this thread; None when none is."""
    try:
        return asyncio.get_running_loop()
    except RuntimeError:
        return None
