"""The kill harness: a live run of a coordinator killed right after each of its writes, with no clean-up.

`kills` takes one live run to its end and returns a copy of the engagement directory for each write it committed, as a
process that died there leaves it: the ledger, the sessions table, the files, and the lock still naming its holder. A
test then restarts a coordinator on each copy, takes it to its end and compares what must agree. Its script answers by
what the ledger holds, not by how often it was called, so a session the kill lost is answered again alike.

`Kill.after` is the write before the kill: an event's kind (those of one transaction joined by `+`), a sessions row as
`<role> <status>`, or `usage`. Two acts show in no write and have kills of their own: `turn ended`, before the pass
records a planner's turn, and `pod work ended`, before a reap is marked in the sessions table (`sessions marked`)."""
from __future__ import annotations

import shutil
import sqlite3
import threading
from collections.abc import Callable, Collection
from contextlib import closing, nullcontext, suppress
from pathlib import Path
from typing import Any, NamedTuple
from unittest.mock import patch

from magi.coordinator.answer import WRITER
from magi.coordinator.planner import LlmPlanner
from magi.state import EventStore
from magi.state.runs import Runs
from magi.state.store import DB_NAME


def _copied(src: str, dst: str) -> None:
    """Copies a file, but one that went since the directory was listed: the run goes on while its pod is written."""
    with suppress(FileNotFoundError):
        shutil.copy2(src, dst)


class Kill(NamedTuple):
    after: str
    dir: Path


def kills(d: Path, into: Path, run: Callable[[], Any], *, pod: type | None = None) -> list[Kill]:
    """The engagement `d` as a kill after each write of `run()` leaves it, each in a directory of its own under
    `into`. `run` writes no other engagement. `pod`: the class of a pod that keeps its work in a file of `d`, whose each
    write of it (`_keep`) is one more kill, `pod written`."""
    made: list[Kill] = []
    one = threading.RLock()                             # the pod writes on a thread of its own

    def kill(after: str) -> None:
        with one:
            dest = into / f"kill{len(made)}"
            WRITER.submit(lambda: None).result()        # no thread write is halfway in the files copied
            shutil.copytree(d, dest, ignore=shutil.ignore_patterns(f"{DB_NAME}*"), copy_function=_copied)
            with closing(sqlite3.connect(f"file:{d / DB_NAME}?mode=ro", uri=True)) as live, \
                    closing(sqlite3.connect(dest / DB_NAME)) as left:
                live.backup(left)
            made.append(Kill(after, dest))

    def kept(self: Any, *args: Any) -> None:
        keep(self, *args)
        kill("pod written")
    keep: Any = getattr(pod, "_keep", None)

    apply, row, usage, turn = EventStore._apply_locked, Runs.upsert_session, Runs.record_usage, LlmPlanner.turn
    mark = Runs.mark_reaped

    def applied(self: EventStore, evs: list[Any], *args: Any, **kw: Any) -> Any:
        done = apply(self, evs, *args, **kw)
        if done.positions:
            kill("+".join(ev.kind for ev in evs if not any(ev is x for x in done.returned)))
        return done

    def recorded(self: Runs, **kw: Any) -> None:
        row(self, **kw)
        kill(f"{kw['role']} {kw['status']}")

    def used(self: Runs, **kw: Any) -> None:
        usage(self, **kw)
        kill("usage")

    def marked(self: Runs, worker_ids: Collection[str]) -> None:
        if worker_ids:
            kill("pod work ended")
        mark(self, worker_ids)
        if worker_ids:
            kill("sessions marked")

    async def turned(self: LlmPlanner, *args: Any) -> Any:
        came = await turn(self, *args)
        kill("turn ended")
        return came

    with patch.object(EventStore, "_apply_locked", applied), patch.object(Runs, "upsert_session", recorded), \
            patch.object(Runs, "record_usage", used), patch.object(LlmPlanner, "turn", turned), \
            patch.object(Runs, "mark_reaped", marked), nullcontext() if pod is None else patch.object(pod, "_keep", kept):
        run()
    return made
