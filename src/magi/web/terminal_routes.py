"""Manual entry: a shell over a websocket into an engagement's pod or a configured runner, and the way to a pod's
desktop (docs/architecture/web.md, Manual entry).

No other container is ever a terminal's target. While a run is live on an engagement whose pod it is, the pod's socket
opens no shell without the operator's acknowledgement. Whether a run is live is asked again at every entry and connect.
A runner's shell never waits for a run. The bridge's Docker calls block, so they run in worker threads."""
from __future__ import annotations

import asyncio
import contextlib
import secrets
import threading
from dataclasses import dataclass
from typing import Any

from fastapi import APIRouter, HTTPException, WebSocket, WebSocketDisconnect

from magi.commands import pods as CP
from magi.exec.dockerapi import AttachedExec, by_name

from .urls import ENGAGEMENT_WS, TERMINAL_WS
from .viewmodels import live_pod_runs, pod_containers, pod_name

# `?ack=1` on the socket is the operator's acknowledgement. Without it a socket to a pod with a live run is refused
# before it is accepted, so the browser's script reads the close code 1006 and never ACK_REQUIRED.
ACK = "ack"
ACK_REQUIRED = 4409


def _stack_container(root, cfg: dict, name: str) -> bool:
    """Whether `name` is exactly a configured runner's container or the pod of an engagement under `root`. A pod's name
    must be one a pod may have, so magi-core, magi-web and the proxies never pass as one."""
    if not name:
        return False
    allowed = {r.get("container") for r in (cfg.get("runtime") or {}).get("runners", {}).values()}
    return name in allowed or name in pod_containers(root)


# Docker keeps a tty exec running after its socket closes, so a second exec ends the shell with a signal. The shell's
# pid as the container numbers it is recorded here, since Docker tells only the host's.
_WRAP = 'echo $$ > "$1"; exec "$2"'
# HUP first, since an interactive bash ignores TERM, then KILL after _HANGUP_TRIES × 0.1 s.
_HANGUP_TRIES = 10
_HANGUP = ('p=$(cat "$1" 2>/dev/null); if [ -n "$p" ]; then kill -HUP "$p" 2>/dev/null; i=0; '
           'while [ $i -lt {tries} ] && kill -0 "$p" 2>/dev/null; do sleep 0.1; i=$((i+1)); done; '
           'kill -KILL "$p" 2>/dev/null; fi; rm -f "$1"')
_FORGET = 'rm -f "$1"'


@dataclass
class _Shell:
    attached: AttachedExec        # the shell on its socket
    pidfile: str
    user: str


def _open_exec(client, container: str) -> _Shell | None:
    """An interactive shell in `container`, None when there is no such container. Blocking."""
    from docker.errors import NotFound
    try:
        c = by_name(client, container)
    except NotFound:
        return None
    shell = "/.exegol/spawn.sh" if c.exec_run(["test", "-x", "/.exegol/spawn.sh"])[0] == 0 else "/bin/bash"
    user = "runner" if c.exec_run(["id", "-u", "runner"])[0] == 0 else ""
    pidfile = f"/tmp/magi-term-{secrets.token_hex(8)}.pid"
    attached = c.exec_attach(["sh", "-c", _WRAP, "magi-term", pidfile, shell], user=user, tty=True,
                             environment={"TERM": "xterm-256color"}, timeout=None)    # a terminal waits as long as it is open
    return _Shell(attached, pidfile, user)


def _end_shell(shell: _Shell) -> None:
    """End the shell and remove its pid file. One that exited already gets no signal: its pid may be another process's.
    Blocking; it raises nothing."""
    running = True
    with contextlib.suppress(Exception):
        running = shell.attached.running()
    with contextlib.suppress(Exception):
        shell.attached.container.exec_run(["sh", "-c", _HANGUP.format(tries=_HANGUP_TRIES) if running else _FORGET,
                                  "magi-term-end", shell.pidfile], user=shell.user)


async def _bridge_terminal(ws: WebSocket, docker, container: str) -> None:
    await ws.accept()
    shell = await asyncio.to_thread(lambda: _open_exec(docker(), container))
    if shell is None:
        await ws.send_text(f"\r\nno pod container {container}\r\n")
        await ws.close()
        return
    attached = shell.attached
    raw = attached.raw
    loop = asyncio.get_running_loop()
    queue: asyncio.Queue = asyncio.Queue()

    def reader():
        try:
            while True:
                data = raw.recv(65536)
                if not data:
                    break
                loop.call_soon_threadsafe(queue.put_nowait, data)
        except OSError:
            pass
        loop.call_soon_threadsafe(queue.put_nowait, None)

    threading.Thread(target=reader, daemon=True).start()

    async def pump_out():
        while True:
            data = await queue.get()
            if data is None:
                break
            await ws.send_bytes(data)

    out_task = asyncio.create_task(pump_out())
    try:
        while True:
            msg = await ws.receive()
            if msg.get("type") == "websocket.disconnect":
                break
            if msg.get("bytes") is not None:
                await asyncio.to_thread(raw.sendall, msg["bytes"])
            elif msg.get("text"):
                txt = msg["text"]
                if txt.startswith("\x01resize:"):
                    with contextlib.suppress(Exception):
                        cols, rows = (int(x) for x in txt[len("\x01resize:"):].split("x"))
                        await asyncio.to_thread(attached.resize, rows, cols)
                else:
                    await asyncio.to_thread(raw.sendall, txt.encode())
    except WebSocketDisconnect:
        pass
    finally:
        # synchronous first: a cancelled or closed task may never resume past an await, and the shell must end anyway
        with contextlib.suppress(Exception):
            attached.close()
        threading.Thread(target=lambda: _end_shell(shell), daemon=False).start()   # bounded: ~1 s + two execs
        out_task.cancel()
        with contextlib.suppress(BaseException):
            await out_task


def live_runs(ctx, container: str) -> list[dict[str, Any]]:
    """The runs live on the engagements whose pod is `container`, as they stand at the call. Blocking."""
    return live_pod_runs(ctx.root, ctx.runs, container)


def pod_target(ctx, t: str, s: str) -> str:
    """The pod container of live engagement `t/s`; a 404 when its name is not one a pod may have, so no runner and no
    container of the stack is reached as a pod."""
    ctx.eng_dir(t, s)
    pod = pod_name(ctx.root, t, s)
    if pod not in pod_containers(ctx.root):
        raise HTTPException(404, pod)
    return pod


def stack_target(ctx, container: str) -> str:
    """`container` when a terminal may open in it, else 404."""
    if not _stack_container(ctx.root, ctx.cfg, container):
        raise HTTPException(404, container)
    return container


def terminal_model(ctx, container: str, ws_path: str) -> dict[str, Any]:
    """The terminal entry of `container`: its socket's path without and with the acknowledgement, and the live runs the
    client warns of before it uses the second. Blocking."""
    return {"pod": container, "ws_path": ws_path, "ws_ack_path": f"{ws_path}?{ACK}=1", "runs": live_runs(ctx, container)}


def desktop_model(ctx, t: str, s: str) -> dict[str, Any]:
    """The desktop entry of engagement `t/s`'s pod, a 404 when it publishes none. The endpoint is on the host and passes
    by magi-web, so this entry is the only place that can warn of a live run. Blocking."""
    pod = pod_target(ctx, t, s)
    status = CP.pod_status(ctx.eng_of(t, s), ctx.eng_dir(t, s), ctx.cfg, ctx.docker)
    url = status.get("desktop_url")
    if not url:
        raise HTTPException(404, f"{pod} publishes no desktop, whose link a pod gets when it is made (pod {status.get('status') or 'unknown'})")
    return {"type": t, "slug": s, "pod": pod, "url": url, "runs": live_runs(ctx, pod)}


def desktop_redirects(entry: dict[str, Any]) -> bool:
    """Whether the client goes on to the desktop at once: no run is live, and the endpoint is no `vnc://` address, since
    browsers refuse a redirect to one."""
    return not entry["runs"] and str(entry["url"]).startswith(("http://", "https://"))


def build(ctx, ws_guard) -> APIRouter:
    root = ctx.root
    router = APIRouter()

    async def may_open(ws: WebSocket, container: str) -> bool:
        """Whether the socket may open a shell in `container` now, whatever its entry showed before. A refused socket is
        closed before it is accepted, so nothing reaches the container."""
        if ws.query_params.get(ACK) == "1" or not await asyncio.to_thread(live_runs, ctx, container):
            return True
        await ws.close(code=ACK_REQUIRED)
        return False

    @router.websocket(TERMINAL_WS)
    async def ws_term_any(ws: WebSocket, container: str):
        if not await ws_guard(ws):
            return
        if not _stack_container(root, ctx.cfg, container):
            await ws.close(code=4404)
            return
        if not await may_open(ws, container):
            return
        await _bridge_terminal(ws, ctx.docker, container)

    @router.websocket(ENGAGEMENT_WS + "/terminal")
    async def ws_terminal(ws: WebSocket, t: str, s: str):
        if not await ws_guard(ws):
            return
        try:
            pod = pod_target(ctx, t, s)
        except HTTPException:
            await ws.close(code=4404)
            return
        if not await may_open(ws, pod):
            return
        await _bridge_terminal(ws, ctx.docker, pod)

    return router
