"""The live view of coordinator.log: the stream of its last records and of those it gains, and how one record is shown.

The log is JSON lines and is only appended to. At its size cap the writer renames it to coordinator.log.1, which
replaces the one before, and starts a fresh file. The place where the last records start is looked for backwards from
the end within a byte budget, on into the renamed file; from there on one reader reads forwards."""
from __future__ import annotations

import ast
import asyncio
import contextlib
import json
import os
import re
from collections.abc import AsyncGenerator, AsyncIterator, Iterable
from pathlib import Path
from typing import Any

from starlette.responses import StreamingResponse

from magi.engagement.layout import Place, log_lines_backwards, log_places_backwards, rotated

# ---------------------------------------------------------------- coordinator log

TAIL_LINES = 300                # the lines a stream starts with
TAIL_BYTES = 4 << 20            # how far back they are looked for, across both generations
MERGED_TEXT = 4000              # a coalesced message keeps its newest characters
COALESCE = frozenset({"text"})  # a message: consecutive records of one worker form one line
HIDDEN = frozenset({"thought"})  # model reasoning stays in coordinator.log, never on the live view


def parse_log_line(ln: str) -> dict:
    try:
        d = json.loads(ln)
    except json.JSONDecodeError:
        return {"kind": "raw", "text": ln}
    return d if isinstance(d, dict) else {"kind": "raw", "text": ln}


def _who(r: dict) -> str:
    return r.get("worker") or "coordinator"


def _hidden(r: dict, worker: str | None) -> bool:
    """Whether the view leaves `r` out: reasoning, and another's record while `worker` alone is asked for."""
    return r.get("kind") in HIDDEN or bool(worker and _who(r) != worker)


def _joins(a: dict, b: dict) -> bool:
    """Whether two records shown one after the other are fragments of one message."""
    return a.get("kind") in COALESCE and a.get("kind") == b.get("kind") and _who(a) == _who(b)


def _tail_place(path: Path, n: int, worker: str | None, max_bytes: int = TAIL_BYTES) -> Place | None:
    """Where the last `n` shown records start, a message counted once; the newest line when none of the budget's is
    shown, None for an empty log."""
    at: Place | None = None
    last: dict | None = None
    for place, ln in log_places_backwards(path, max_bytes):
        at = at or place
        r = parse_log_line(ln)
        if _hidden(r, worker):
            continue
        if last is None or not _joins(r, last):
            if n == 0:
                break
            n -= 1
        at, last = place, r
    return at


def _shown(lines: Iterable[str], worker: str | None) -> list[dict]:
    """The records of `lines` that the view shows, the fragments of a message joined into its first."""
    out: list[dict] = []
    for ln in lines:
        r = parse_log_line(ln)
        if _hidden(r, worker):
            continue
        if out and _joins(out[-1], r):
            out[-1]["text"] = (str(out[-1].get("text") or "") + str(r.get("text") or ""))[-MERGED_TEXT:]
        else:
            out.append(r)
    return out


class LogReader:
    """A reader of the log that owns its place: the first `read` gives the last `n` shown records, each later one those
    appended since. When the log is renamed, the rest of the old file comes before the start of the new one."""

    def __init__(self, path: Path, n: int, worker: str | None) -> None:
        self.path, self.worker = path, worker
        self.ino, self.pos = _tail_place(path, n, worker) or (None, 0)
        self.cut = b""          # a line whose end is not written yet

    def _gained(self) -> bytes:
        try:
            fh = self.path.open("rb")
        except OSError:
            return b""
        rest = b""
        with fh:
            st = os.fstat(fh.fileno())
            if st.st_ino != self.ino:
                with contextlib.suppress(OSError), rotated(self.path).open("rb") as old:
                    if os.fstat(old.fileno()).st_ino == self.ino:
                        old.seek(self.pos)
                        rest = old.read()
                self.ino, self.pos = st.st_ino, 0
            elif st.st_size < self.pos:
                self.pos = 0                              # truncated in place
            fh.seek(self.pos)
            new = fh.read()
            self.pos += len(new)
        return rest + new

    def read(self) -> list[dict]:
        """The records, each with its `ev` display fields."""
        *lines, self.cut = (self.cut + self._gained()).split(b"\n")
        return [{**r, **ev(r)} for r in _shown((ln.decode("utf-8", "replace") for ln in lines if ln.strip()), self.worker)]


_WORKER = re.compile(r'"worker":\s*"((?:[^"\\]|\\.)*)"')


def named_workers(path: Path, max_bytes: int = TAIL_BYTES) -> list[str]:
    """The workers that the end of the log names."""
    seen: set[str] = set()
    for ln in log_lines_backwards(path, max_bytes):
        m = _WORKER.search(ln)
        if m:
            with contextlib.suppress(json.JSONDecodeError):
                seen.add(str(json.loads(f'"{m.group(1)}"')))
    return sorted(seen)


GLYPH = {"tool_call": "⚙", "tool_result": "↳", "text": "✎", "error": "✕", "status": "●"}
FOLD_AT = 160                   # a folded line's summary keeps this many characters
RESULT_PARSE_MAX = 1 << 20      # larger tool results stay as logged
# the head of a logged result envelope whose literal was cut short (the drivers cap what they log): its first text
_ENVELOPE = re.compile(r"""\{['"]type['"]: ['"](\w+)['"], ['"]content['"]: \[\{['"]type['"]: ['"]text['"], ['"]text['"]: (['"])""")
_ESCAPES = {"n": "\n", "t": "\t", "r": "\r", "\\": "\\", "'": "'", '"': '"'}


def _cut_envelope(s: str) -> tuple[str, bool] | None:
    """The text of a result envelope cut short by the log's cap (an unparsable literal), marked `…` at the cut."""
    m = _ENVELOPE.match(s)
    if m is None:
        return None
    body = s[m.end():]
    end = re.search(r"(?<!\\)" + m.group(2) + r"\}\]", body)
    body = body[:end.start()] if end else body + "…"
    return re.sub(r"\\(.)", lambda e: _ESCAPES.get(e.group(1), e.group(0)), body), m.group(1) == "error"


def result_text(text: str) -> tuple[str, bool]:
    """A tool result as the worker read it, out of its logged envelope, and whether it is an error; anything else as
    logged. The envelope, a Python or JSON literal that may be cut short, is parsed as a literal and never evaluated."""
    s = text.strip()
    if not s.startswith("{") or len(s) > RESULT_PARSE_MAX:
        return text, False
    try:
        d = json.loads(s)
    except ValueError:
        try:
            d = ast.literal_eval(s)
        except (ValueError, SyntaxError, MemoryError, RecursionError):
            return _cut_envelope(s) or (text, False)
    if not isinstance(d, dict):
        return text, False
    err = str(d.get("type") or "") == "error" or bool(d.get("is_error") or d.get("isError"))
    content = d.get("content")
    if isinstance(content, list):
        parts = [str(c.get("text")) for c in content if isinstance(c, dict) and c.get("text") is not None]
        if parts:
            return "\n".join(parts), err
    sc = d.get("structured_content") or d.get("structuredContent")
    if isinstance(sc, dict) and "result" in sc:
        return str(sc["result"]), err
    if "result" in d:
        return str(d["result"]), err
    if isinstance(sc, dict):
        return json.dumps(sc, ensure_ascii=False, default=str), err
    return text, err


def ev(r: dict) -> dict[str, Any]:
    """How the live view shows one log record. `fold`: the body collapses to `summary`. `merge`: the kind when
    consecutive records of one worker form one line, else ""."""
    kind, ts, text = str(r.get("kind") or "log"), str(r.get("ts") or ""), str(r.get("text") or "")
    err = kind == "error"
    if kind == "tool_call":
        body = f"{text} {r.get('input') or ''}".strip()
    elif kind == "tool_result":
        body, err = result_text(text)
    else:
        body = text
    one = " ".join(body.split())
    fold = kind == "tool_result" or (kind == "tool_call" and len(one) > FOLD_AT)
    return {"hm": ts[11:19] if len(ts) >= 19 and ts[10] in "T " else ts, "who": _who(r),
            "k": "✕" if err else GLYPH.get(kind, "·"), "cls": kind + (" error" if err and kind != "error" else ""),
            "body": body, "fold": fold, "summary": (one[:FOLD_AT] + ("…" if len(one) > FOLD_AT else "")) or "(empty)",
            "merge": kind if kind in COALESCE else ""}


def sse_data(data: str) -> str:
    """One SSE message whose data is `data`: a `data:` field per line (the SSE line terminators are CRLF, CR and LF),
    then the blank line. EventSource's `event.data` is `data` with its line breaks normalised to LF."""
    return "".join(f"data: {ln}\n" for ln in re.split(r"\r\n|\r|\n", data)) + "\n"


async def follow_log(path: Path, *, worker: str | None = None, poll: float = 0.5) -> AsyncGenerator[list[dict], None]:
    """What a `LogReader` of the log reads, now and at every poll."""
    log = await asyncio.to_thread(LogReader, path, TAIL_LINES, worker)
    while True:
        yield await asyncio.to_thread(log.read)
        await asyncio.sleep(poll)


async def sse_lines(path: Path, *, worker: str | None = None) -> AsyncGenerator[str, None]:
    """The live stream as SSE messages: the reconnect delay, a `tail` event with the last lines of the log and the
    workers it names, then a message for each record it gains, a JSON object with its display fields."""
    yield "retry: 2000\n\n"
    reads = follow_log(path, worker=worker or None)
    tail = {"lines": await anext(reads), "workers": await asyncio.to_thread(named_workers, path)}
    yield "event: tail\n" + sse_data(json.dumps(tail, ensure_ascii=False))
    async for records in reads:
        for rec in records:
            yield sse_data(json.dumps(rec, ensure_ascii=False))


def sse_log(path: Path, *, worker: str | None = None) -> StreamingResponse:
    return event_stream(sse_lines(path, worker=worker))


def event_stream(gen: AsyncIterator[str]) -> StreamingResponse:
    """Server-sent events from `gen`, neither cached nor buffered by a proxy."""
    return StreamingResponse(gen, media_type="text/event-stream", headers={"Cache-Control": "no-cache",
                                                                           "X-Accel-Buffering": "no"})
