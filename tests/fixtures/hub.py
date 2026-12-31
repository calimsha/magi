"""An in-memory stand-in for `magi.mcp.hub.WorkerHub`, and a raw HTTP client for the real one on loopback.

`FakeHub` opens no socket: `serve` reports started at once and returns when `stop` is called. The worker's MCP app is
built as the real hub builds it, and `end` stops the session's context for good, as there. `served(url)` is the context
behind a session's MCP URL from its `mount` to its `end`, which a scripted model's tool calls reach."""
from __future__ import annotations

import asyncio
import json
import logging
import secrets
from typing import TYPE_CHECKING, Any, Self
from urllib.parse import urlsplit

from magi.mcp.worker import WorkerContext, build_worker_mcp, tool_definition_chars

if TYPE_CHECKING:
    import magi.mcp.hub as H

_SERVED: dict[str, WorkerContext] = {}      # every mounted FakeHub's context, by token


def served(mcp_url: str | None) -> WorkerContext | None:
    """The worker context a mounted `FakeHub` serves at `mcp_url`, None when none does."""
    if not mcp_url or "/w/" not in mcp_url:
        return None
    return _SERVED.get(mcp_url.split("/w/", 1)[1].split("/", 1)[0])


class FakeHub:
    def __init__(self, ctx: WorkerContext, host: str = "127.0.0.1", port: int = 0, advertise: str | None = None) -> None:
        self.ctx = ctx
        self.tool_chars = tool_definition_chars(build_worker_mcp(ctx))
        self.host, self.port = host, port
        self.advertise = advertise or host
        self.started = False
        self._stop = asyncio.Event()
        self._token = secrets.token_urlsafe(8)

    @property
    def url(self) -> str:
        return f"http://{self.advertise}:{self.bound_port}/w/{self._token}/mcp"

    @property
    def bound_port(self) -> int:
        return self.port

    async def mount(self) -> None:
        _SERVED[self._token] = self.ctx

    async def end(self) -> None:
        self.ctx.stop()
        _SERVED.pop(self._token, None)

    async def serve(self) -> None:
        self.started = True
        await self._stop.wait()

    def stop(self) -> None:
        self._stop.set()


async def http_open(port: int, request: str) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    """A connection to loopback with `request` sent on it; nothing of the response is read."""
    r, w = await asyncio.open_connection("127.0.0.1", port)
    w.write(request.encode())
    await w.drain()
    return r, w


class UvicornErrors(logging.Handler):
    """The ERROR records of uvicorn's error logger. Enter it once the servers run: their logging set-up resets the
    logger."""

    def __init__(self) -> None:
        super().__init__(logging.ERROR)
        self.messages: list[str] = []
        self.log = logging.getLogger("uvicorn.error")

    def emit(self, record: logging.LogRecord) -> None:
        self.messages.append(record.getMessage())

    def __enter__(self) -> Self:
        self.log.addHandler(self)                    # after the servers configured the logger: their dictConfig resets it
        return self

    def __exit__(self, *exc: object) -> None:
        self.log.removeHandler(self)


def post_rpc(hub: H.WorkerHub, msg: dict[str, Any], path: str | None = None) -> str:
    """A raw HTTP/1.1 POST of JSON-RPC message `msg` to `hub`'s session app, or to `path` on the same server."""
    body = json.dumps(msg)
    return (f"POST {path or urlsplit(hub.url).path} HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\n"
            f"Accept: application/json, text/event-stream\r\nContent-Length: {len(body)}\r\n\r\n{body}")


def call_rpc(hub: H.WorkerHub, name: str, arguments: dict[str, Any], id: int = 1, path: str | None = None) -> str:
    """`post_rpc` of a `tools/call` of tool `name`."""
    return post_rpc(hub, {"jsonrpc": "2.0", "id": id, "method": "tools/call",
                          "params": {"name": name, "arguments": arguments}}, path)


async def json_reply(r: asyncio.StreamReader) -> tuple[bytes, dict[str, Any]]:
    """The status line and JSON body of one HTTP/1.1 response read from `r`."""
    head = await asyncio.wait_for(r.readuntil(b"\r\n\r\n"), 5)
    length = next(int(v) for k, _, v in (h.partition(b":") for h in head.split(b"\r\n")) if k.lower() == b"content-length")
    return head.split(b"\r\n", 1)[0], json.loads(await asyncio.wait_for(r.readexactly(length), 5))
