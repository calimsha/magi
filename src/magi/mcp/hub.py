"""The worker-MCP hub: one worker session's MCP app, served under an unguessable path by an HTTP server of its own.
`running` starts and stops it."""
from __future__ import annotations

import asyncio
import contextlib
import logging
import secrets
import time
from collections.abc import AsyncIterator, Iterator

import uvicorn
from starlette.applications import Starlette
from starlette.routing import Mount

from magi.runtime.base import RunnerUnavailable

from .worker import WorkerContext, build_worker_mcp, tool_definition_chars

HUB_START_TIMEOUT_S = 15.0   # a hub must be listening within this

log = logging.getLogger(__name__)


class _HubServer(uvicorn.Server):
    """A uvicorn server that leaves the process's signal handlers alone: the coordinator's process serves many hubs, and
    a Ctrl-C is the coordinator's."""

    @contextlib.contextmanager
    def capture_signals(self) -> Iterator[None]:
        yield


class WorkerHub:
    """Worker session `ctx`'s MCP app under /w/<token>/mcp. Who has `url` is the session, since it holds the token; it
    is valid once the hub is mounted."""

    def __init__(self, ctx: WorkerContext, host: str = "127.0.0.1", port: int = 0,
                 advertise: str | None = None) -> None:
        if ctx.role == "planner" and ctx.on_directive is None:
            raise ValueError("role planner is served to the planner's own session only (mcp.worker.planner_context)")
        self.ctx = ctx
        self.host, self.port = host, port
        self.advertise = advertise or host           # hostname/IP the *runners* use to reach the hub
        self.app = Starlette()
        self._token = secrets.token_urlsafe(24)
        self._mcp = build_worker_mcp(ctx)
        self.tool_chars = tool_definition_chars(self._mcp)   # the harness's fixed-prompt characters of this session's tools
        self._app_task: asyncio.Task | None = None
        self._ended = asyncio.Event()
        self._server: uvicorn.Server | None = None

    @property
    def url(self) -> str:
        return f"http://{self.advertise}:{self.bound_port}/w/{self._token}/mcp"

    async def mount(self) -> None:
        """Run the session's app and mount it under its path. A task of its own holds the library's session manager,
        whose context has to be left by the task that entered it."""
        mcp = self._mcp
        mount = Mount(f"/w/{self._token}", app=mcp.http_app())
        ready = asyncio.Event()

        async def app() -> None:
            async with mcp.session_manager.run():
                self.app.router.routes.append(mount)
                ready.set()
                await self._ended.wait()
            self.app.router.routes = [r for r in self.app.router.routes if r is not mount]

        self._app_task = asyncio.create_task(app())
        await ready.wait()

    async def end(self) -> None:
        """End the session: its context stops first, so that a call still running in a thread starts no pod call or
        ledger write (`WorkerContext.stop`), then its app ends with the requests in flight."""
        ctx = self.ctx
        if ctx.open_calls:
            log.warning("worker %s: session ended with %d call(s) in flight (%s); their requests end without a "
                        "response", ctx.worker_id, len(ctx.open_calls), ", ".join(ctx.open_calls))
        ctx.stop()
        self._ended.set()
        if self._app_task is not None:
            await self._app_task

    @property
    def bound_port(self) -> int:
        """The actual port (port=0 asks the OS for a free one)."""
        if self._server and self._server.started:
            try:
                return self._server.servers[0].sockets[0].getsockname()[1]
            except (IndexError, AttributeError):
                pass
        return self.port

    async def serve(self) -> None:
        """Run the hub's HTTP server until `stop()`."""
        cfg = uvicorn.Config(self.app, host=self.host, port=self.port, log_level="warning", lifespan="off")
        self._server = _HubServer(cfg)
        await self._server.serve()

    @property
    def started(self) -> bool:
        return bool(self._server and self._server.started)

    def stop(self) -> None:
        if self._server:
            self._server.should_exit = True


@contextlib.asynccontextmanager
async def running(hub: WorkerHub, timeout: float = HUB_START_TIMEOUT_S) -> AsyncIterator[WorkerHub]:
    """`hub` serving its session for the block; on exit the session ends before the server stops. A server that does not
    listen within `timeout` seconds is RunnerUnavailable."""
    async def serve() -> None:
        try:
            await hub.serve()
        # uvicorn answers a bind failure with sys.exit, and a SystemExit that leaves a task ends the event loop
        except (SystemExit, OSError) as e:
            raise RunnerUnavailable(f"worker hub could not listen on {hub.host}:{hub.port} ({e!r})") from None

    task = asyncio.create_task(serve())
    try:
        deadline = time.monotonic() + timeout
        while not hub.started:
            if task.done():
                task.result()                               # the bind failure, as serve raised it
                raise RunnerUnavailable(f"worker hub on {hub.host}:{hub.port} stopped before it started")
            if time.monotonic() >= deadline:
                raise RunnerUnavailable(f"worker hub on {hub.host}:{hub.port} did not start within {timeout:.0f}s")
            await asyncio.sleep(0.05)
        await hub.mount()
        yield hub
    finally:
        with contextlib.suppress(Exception):               # a request still in flight ends with its transport,
            await asyncio.wait_for(hub.end(), timeout=5)   # not with the server: nothing else drains it
        hub.stop()
        with contextlib.suppress(Exception):
            await asyncio.wait_for(task, timeout=5)
