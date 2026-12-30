"""The client's live updates (docs/architecture/web.md, Streams). A page keeps one change stream open, which carries no
data: it names what changed, and the client reads again what depends on it. The first event names every source.

A sample reads each ledger's key and open gates, and of the engagement followed what its change feed says moved, but
never a snapshot. All that lands between two samples is named once. The live log is a stream of its own."""
from __future__ import annotations

import asyncio
import json
import time
from collections.abc import AsyncIterator, Callable

from fastapi import APIRouter, HTTPException, Request

from magi.engagement.layout import LOG_FILE, lock_busy
from magi.state import changes as CH

from .. import console as C
from ..logview import event_stream, sse_log
from ..tabs import HISTORIES, LEDGER, RUN, TICK, settings_stamp
from ..urls import API
from ..urls import API_ENGAGEMENT as ENG
from .reads import ledgers, pending_of

SAMPLE_S = 1.5      # how often a stream samples its sources
TICK_S = 5.0        # how often TICK is named, for what has no version
MAX_S = 1800.0      # a stream's life; the browser reconnects

Sample = Callable[[], dict[str, str]]


def engagement_sources(ctx, t: str, s: str) -> dict[str, str]:
    """The versions of a followed engagement's sources now: each part of its ledger, the run, and LEDGER, which a write
    leaves as it is and a restore or a rebuild moves."""
    d = ctx.eng_dir(t, s)
    with ctx.reading(t, s) as st:
        at = st.head()
        parts = {**st.positions(CH.names()), **{name: last(st) for name, last in HISTORIES.items()}}
    return {LEDGER: str((at[0], at.file, at[2])), RUN: C.run_version(ctx.runs.status(d)),
            **{name: str(parts[name]) for name in sorted(parts)}}


def all_engagements(ctx) -> dict[str, str]:
    """Every engagement, as `<directory>/<slug>`, → its ledger's head, its number of pending gates, whether a run is
    live, the stamp of its settings, which say what waits for the operator, and what keeps a run from starting."""
    return {f"{t}/{s}": "unreadable" if seen is None else
            f"{seen.head[1]}:{len(pending_of(seen))}:{int(ctx.runs.status(d)['alive'])}:{settings_stamp(ctx, d)}:{lock_busy(d)}"
            for t, s, d, seen in ledgers(ctx.root)}


def changed(before: dict[str, str] | None, now: dict[str, str]) -> list[str]:
    """The keys whose version differs between two samples, those gone since included; every key when `before` is
    None."""
    if before is None:
        return list(now)
    return [k for k in now if before.get(k) != now[k]] + [k for k in before if k not in now]


async def changes(request: Request, sample: Sample, *, tick: bool) -> AsyncIterator[str]:
    """The `change` events, the first at once, then one after each sample that differs, and a comment after any
    other."""
    start = last_tick = time.monotonic()
    before: dict[str, str] | None = None
    while True:
        now = await asyncio.to_thread(sample)
        keys = changed(before, now)
        if tick and (before is None or time.monotonic() - last_tick >= TICK_S):
            keys.append(TICK)
            last_tick = time.monotonic()
        before = now
        yield f"event: change\ndata: {json.dumps({'changed': keys})}\n\n" if keys else ": idle\n\n"
        if time.monotonic() - start >= MAX_S or await request.is_disconnected():
            return
        await asyncio.sleep(SAMPLE_S)


def log_stream(ctx, router: APIRouter) -> None:
    @router.get(ENG + "/log/stream")
    async def get_log_stream(t: str, s: str, worker: str | None = None):
        """The last lines of coordinator.log, then the records it gains, a message each; `worker` keeps those of one."""
        return sse_log(ctx.eng_dir(t, s) / LOG_FILE, worker=worker)


def build(ctx) -> APIRouter:
    router = APIRouter()

    @router.get(API + "/stream")
    def stream(request: Request, engagement: str | None = None):
        """The page's change stream, which also follows `engagement` (`<directory>/<slug>`) when one is named."""
        if engagement is None:
            return event_stream(changes(request, lambda: all_engagements(ctx), tick=False))
        t, _, s = engagement.partition("/")
        if not s:
            raise HTTPException(404, engagement)
        engagement_sources(ctx, t, s)       # one that is not there or does not open fails before the stream starts
        return event_stream(changes(request, lambda: {**all_engagements(ctx), **engagement_sources(ctx, t, s)},
                                    tick=True))

    log_stream(ctx, router)
    return router
