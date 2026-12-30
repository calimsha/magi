"""A turn's record in the planner's thread, written as the turn goes, so that a browser can follow it there.

- The record is written at each tool chip and each listed item, and once more by `end`, never as its text grows. The
  text goes with the next write.
- Every write goes through `WRITER`, one thread for all records of the process, off the event loop and in order. It
  writes the record as it stands when the write runs.
- The writer needs nothing of the event loop, so a tool's thread can wait in `flush` without a deadlock.
- A write that fails does not end the turn. Only `flush` raises its error.
- A call has one chip, from its hook (`chip_once`) or from the session's event, whichever comes first.
- `on_event` and `end` are called on the turn's event loop. `add`, `chip_once` and `flush` may come from any thread."""
from __future__ import annotations

import asyncio
import logging
import threading
from collections import Counter
from collections.abc import Callable
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from magi.engagement import threads as TH
from magi.runtime.base import SessionEvent

log = logging.getLogger(__name__)
WRITER = ThreadPoolExecutor(max_workers=1, thread_name_prefix="answer-writer")     # the one ordered writer


def chip(eng_dir: Path, name: str, first: str) -> str:
    """The chip of a call of tool `name`, its first argument `first`, as the thread keeps one."""
    return TH.fit(eng_dir, f"{name} {first}", TH.CHIP_MAX)


def _first(e: SessionEvent) -> str:
    """The first argument of tool call `e` that is not empty."""
    given = e.data.get("input")
    args: dict[str, Any] = given if isinstance(given, dict) else {}
    return next((str(v) for v in args.values() if v not in (None, "")), "")


async def joined(fut: asyncio.Future[Any], on_cut: Callable[[], object] = lambda: None) -> bool:
    """Awaits `fut` to its end through every cancel, calling `on_cut` at each. Returns whether one came: the caller
    raises it, and reads what `fut` holds."""
    cut = False
    while not fut.done():
        try:
            await asyncio.shield(fut)
        except asyncio.CancelledError:
            cut = True
            on_cut()
        except Exception:  # noqa: BLE001 - the future holds its error
            break
    return cut


@dataclass
class Answer:
    """One turn's record `mid` of thread `tid` (nothing is written before `mid` is set): what it holds so far."""
    eng_dir: Path
    tid: str
    mid: str = ""
    text: str = ""                                  # the running attempt's answer so far
    tools: list[str] = field(default_factory=list)
    lists: dict[str, list[Any]] = field(default_factory=dict)
    picture: bool = False                           # a session of the turn recorded a picture
    _gap: bool = False
    _ended: bool = False                            # its final write is queued
    _order: threading.Lock = field(default_factory=threading.Lock)
    _hooked: Counter[str] = field(default_factory=Counter)     # chips by tool from a hook no event matched yet
    _evented: Counter[str] = field(default_factory=Counter)    # chips by tool from an event no hook matched yet

    def attempt(self) -> None:
        """A new session takes the turn: its text starts over."""
        self.text, self._gap = "", False

    def on_event(self, e: SessionEvent) -> None:
        if e.kind == "text" and e.text:
            self.text += ("\n\n" if self._gap and self.text and not self.text.endswith("\n\n") else "") + e.text
            self._gap = False
        elif e.kind == "tool_call":
            self._gap = True
            name = (e.text or "").removeprefix("mcp__magi__")
            with self._order:
                if self._hooked[name]:
                    self._hooked[name] -= 1
                else:
                    self._evented[name] += 1
                    self.tools.append(chip(self.eng_dir, name, _first(e)))
            self._queue({})

    def chip_once(self, name: str, first: str) -> None:
        """Records the chip of a call from its hook, unless the call's event did already. It is written with the
        record's next write."""
        with self._order:
            if self._evented[name]:
                self._evented[name] -= 1
            else:
                self._hooked[name] += 1
                self.tools.append(chip(self.eng_dir, name, first))

    def add(self, key: str, value: Any) -> None:
        """`value` added to the record's list `key`, and the record written."""
        self.lists.setdefault(key, []).append(value)
        self._queue({})

    def flush(self) -> None:
        """Writes what the record holds and returns once it is in the file. A write that fails raises its error here."""
        if (queued := self._queue({})) is not None:
            queued.result()

    async def end(self, **fields: Any) -> None:
        """The record's last write, with `fields` over what it holds. A cancel that comes meanwhile is raised once the
        write has landed, and a write that fails is logged."""
        if (queued := self._queue(fields, final=True)) is None:
            return
        landed = asyncio.wrap_future(queued)
        cut = await joined(landed)
        if not landed.cancelled() and (err := landed.exception()) is not None:
            log.warning("record %s of thread %s not written: %s", self.mid, self.tid, err)
        if cut:
            raise asyncio.CancelledError

    def _queue(self, fields: dict[str, Any], *, final: bool = False) -> Future[None] | None:
        """A write queued on WRITER; None before the record exists or once its final write is queued."""
        with self._order:
            if self._ended or not self.mid:
                return None
            self._ended = final
            return WRITER.submit(self._write, fields)

    def _write(self, fields: dict[str, Any]) -> None:
        held = {"text": self.text, "tools": list(self.tools), **({"picture": True} if self.picture else {}),
                **{k: list(v) for k, v in self.lists.items()}}
        TH.update(self.eng_dir, self.tid, self.mid, if_pending=True, **(held | fields))
