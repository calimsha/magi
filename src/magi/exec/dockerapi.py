"""Containers addressed by name (docs/architecture/pods.md, "Docker access"): every container the stack reaches, it
reaches through `by_name`, over the client an object holds (`EnvClient`).

Both Docker socket proxies let a container call through by the container's name only, and docker-py's `Container`
addresses every call by the container's id: a `NamedContainer` makes each call by the name it was looked up by. Exec ids
are docker's own, and the API calls on an exec take them as they are.

The name may come to name another container, one recreated under it: a create that no longer finds the container looks
it up once more, and an exec's inspect that names another id has it looked up again. A reply that has not the shape its
call answers with is a `MalformedReply`."""
from __future__ import annotations

import ipaddress
import logging
import socket
import threading
import time
from collections.abc import Callable, Iterator
from typing import Any, Self, cast

import requests
from docker.errors import DockerException, NotFound
from docker.models.containers import ExecResult
from docker.utils.socket import SocketError

import docker

log = logging.getLogger("magi.exec.dockerapi")

# what a docker API call raises when the container or the API behind the proxy cannot be reached, or answers short
DOCKER_FAILURES = (DockerException, requests.exceptions.RequestException, SocketError, OSError)


def absent(path: str, ls: Callable[[str], tuple[int, str]]) -> bool:
    """Whether a container holds nothing at the absolute `path`: the nearest directory above it that lists (`ls`: the
    exit code and output of `ls -A`) does not name the next step. A failure to look is no absence."""
    above, _, name = path.rstrip("/").rpartition("/")
    code, held = ls(above or "/")
    return name not in held.splitlines() if code == 0 else bool(above) and absent(above, ls)


class MalformedReply(DockerException):
    """A reply of the Docker API that has not the shape its call answers with. Its text names the field that is missing
    or the type that came instead, and nothing the reply holds."""


def _field(reply: Any, what: str, name: str, *types: type) -> Any:
    """Field `name` of `reply`, which `what` (a kind of reply) answered with. MalformedReply unless `reply` is an object
    that holds a value of one of `types` there."""
    if not isinstance(reply, dict):
        raise MalformedReply(f"{what} answered {type(reply).__name__}, not an object")
    if name not in reply:
        raise MalformedReply(f"{what} holds no {name}")
    if type(value := reply[name]) not in types:
        raise MalformedReply(f"{what} holds a {name} of type {type(value).__name__}")
    return value


def exec_exit_code(ran: Any) -> int | None:
    """The exit code the exec inspect `ran` gives (None: the exec has not ended)."""
    return _field(ran, "an exec inspect", "ExitCode", int, type(None))


# Seconds a request to the Docker API may wait, to connect and then for each part of the answer. `LONG_CALL_TIMEOUT` is
# for an exec that stays silent while it works, such as a runner's component update.
CALL_TIMEOUT = 60
LONG_CALL_TIMEOUT = 1800


class EnvClient:
    """A front-end's Docker clients: the one it was given, which is its giver's to close, else ones made on first use,
    which `close` closes. A call after `close` makes a new one."""

    def __init__(self, given: docker.DockerClient | None = None):
        self._clients: dict[bool, tuple[docker.DockerClient, bool]] = (
            {} if given is None else {False: (given, False), True: (given, False)})   # long? -> (client, made here)
        self._lock = threading.Lock()

    def __call__(self) -> docker.DockerClient:
        return self._client(long=False)

    def long(self) -> docker.DockerClient:
        """The client of a call that may stay silent longer than `CALL_TIMEOUT` and still be live."""
        return self._client(long=True)

    def _client(self, *, long: bool) -> docker.DockerClient:
        with self._lock:
            if (held := self._clients.get(long)) is None:
                held = self._clients[long] = docker.from_env(timeout=LONG_CALL_TIMEOUT if long else CALL_TIMEOUT), True
            return held[0]

    def close(self) -> None:
        with self._lock:
            clients, self._clients = self._clients, {}
        for client, made in clients.values():
            if made:
                client.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()


class ExecHandle:
    """An exec created in a container, by docker's exec id. Its inspect looks the container up again when the exec ran
    in another one than was looked up, recreated under the name."""

    def __init__(self, container: NamedContainer, exec_id: str):
        self.container, self.exec_id = container, exec_id

    def inspect(self) -> Any:
        ran = self.container.client.api.exec_inspect(self.exec_id)
        if isinstance(ran, dict) and (ran_in := ran.get("ContainerID")) and ran_in != self.container.id:
            self.container.reload()
        return ran

    def exit_code(self) -> int | None:
        """The exec's exit code, None while it has not ended."""
        return exec_exit_code(self.inspect())

    def running(self) -> bool:
        """Whether the exec still runs. MalformedReply when its inspect is no object."""
        if not isinstance(ran := self.inspect(), dict):
            raise MalformedReply(f"an exec inspect answered {type(ran).__name__}, not an object")
        return bool(ran.get("Running"))

    def wait(self, poll: float) -> int | None:
        """The exit code once the exec has ended, asked every `poll` seconds (None: docker reports none)."""
        while self.running():
            time.sleep(poll)
        return self.exit_code()


class ExecStream:
    """An exec's output as (stdout, stderr) frames as they arrive (closing `frames` ends the read), and its exit code
    once they have ended (None while the exec has not)."""

    def __init__(self, frames: Iterator[tuple[bytes | None, bytes | None]], handle: ExecHandle):
        self.frames, self._handle = frames, handle

    def exit_code(self) -> int | None:
        return self._handle.exit_code()


def _demuxed(frames: Any) -> Iterator[tuple[bytes | None, bytes | None]]:
    """`frames` as they are, the demultiplexer's refusal of a frame of no known stream as MalformedReply."""
    try:
        yield from frames
    except ValueError:
        raise MalformedReply("an exec's output holds a frame of no known stream") from None


class AttachedExec(ExecHandle):
    """An exec started with its input and output on one socket, `raw` the one under docker-py's wrapper. `timeout`: the
    seconds each wait of it takes, None to block; set here, so no exec waits on the client's own bound by chance."""

    def __init__(self, container: NamedContainer, exec_id: str, sock: Any, timeout: float | None):
        super().__init__(container, exec_id)
        self.sock = sock
        self.raw = cast(socket.socket, getattr(sock, "_sock", sock))     # docker wraps it in a SocketIO over TCP
        try:
            self.raw.settimeout(timeout)
        except BaseException:
            self.close()
            raise

    def end_input(self) -> None:
        """The exec's stdin ends: what it reads of it reaches EOF."""
        self.raw.shutdown(socket.SHUT_WR)

    def communicate(self, stdin: bytes) -> bytes:
        """`stdin` sent whole and ended, then the exec's output read to its end as the stream carries it: multiplexed
        frames unless the exec has a tty. A wait past the socket's timeout is `TimeoutError`."""
        self.raw.sendall(stdin)
        self.end_input()
        out = b""
        while chunk := self.raw.recv(65536):
            out += chunk
        return out

    def resize(self, rows: int, cols: int) -> None:
        """The exec's tty resized."""
        self.container.client.api.exec_resize(self.exec_id, height=rows, width=cols)

    def close(self) -> None:
        """Close the socket, the wrapper and the response: over TCP, closing docker-py's SocketIO alone leaves the real
        socket open. A close that fails is logged and masks nothing of the exec's own outcome."""
        for closable in (self.sock, self.raw, getattr(self.sock, "_response", None)):
            close = getattr(closable, "close", None)
            if close is not None:
                try:
                    close()
                # ValueError: a response over a unix socket whose file the wrapper's close already closed
                except (*DOCKER_FAILURES, ValueError) as e:
                    log.debug("an exec's %s did not close (%s: %s)", type(closable).__name__, type(e).__name__, e)

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()


class NamedContainer:
    """The container named `name`, with the part of docker-py's `Container` the stack uses; every call names it. `id`,
    `status` and `attrs` are those of the last lookup (`reload`)."""

    def __init__(self, client: docker.DockerClient, name: str):
        self.client, self.name = client, name
        self.reload()

    def reload(self) -> None:
        """Look the name up again. MalformedReply for an inspect that is no object, which docker-py refuses with a bare
        `Exception` that quotes it."""
        try:
            self._c: Any = self.client.containers.get(self.name)
        except Exception as e:
            if type(e) is not Exception:
                raise
            raise MalformedReply("a container inspect answered no object") from None

    @property
    def id(self) -> str:
        return self._c.id

    @property
    def status(self) -> str:
        return self._c.status

    @property
    def attrs(self) -> dict[str, Any]:
        return self._c.attrs

    def exec_create(self, cmd: list[str] | str, **kw: Any) -> str:
        """The exec id of `cmd` created in the container (`kw`: `client.api.exec_create`'s options). The name is looked
        up once more when docker does not find the container by it; NotFound when it is still gone."""
        for attempt in (1, 2):
            try:
                reply = self.client.api.exec_create(self.name, cmd, **kw)
            except NotFound:
                if attempt == 2:
                    raise
                self.reload()
                continue
            return _field(reply, "an exec create", "Id", str)
        raise AssertionError("unreachable")

    def exec_run(self, cmd: list[str] | str, *, user: str = "", workdir: str | None = None,
                 demux: bool = False) -> ExecResult:
        """`cmd` run to its end, as docker-py's `Container.exec_run`: (exit code, output)."""
        handle = ExecHandle(self, self.exec_create(cmd, user=user, workdir=workdir))
        try:
            out: Any = self.client.api.exec_start(handle.exec_id, demux=demux)   # bytes; (stdout, stderr) with `demux`
        except ValueError:                                                       # docker-py's demultiplexer
            raise MalformedReply("an exec's output holds a frame of no known stream") from None
        return ExecResult(handle.exit_code(), out)

    def exec_attach(self, cmd: list[str] | str, *, user: str = "", tty: bool = False,
                    environment: dict[str, str] | None = None, timeout: float | None = CALL_TIMEOUT) -> AttachedExec:
        """`cmd` started with its stdin, stdout and stderr on one socket (`AttachedExec`, whose `timeout` it takes:
        longer for an exec that may stay silent, None for an interactive one)."""
        kw: dict[str, Any] = {"stdin": True, "stdout": True, "stderr": True, "user": user}
        if tty:
            kw["tty"] = True
        if environment is not None:
            kw["environment"] = environment
        exec_id = self.exec_create(cmd, **kw)
        sock = self.client.api.exec_start(exec_id, socket=True, **({"tty": True} if tty else {}))
        return AttachedExec(self, exec_id, sock, timeout)

    def exec_stream(self, cmd: list[str]) -> ExecStream:
        """`cmd` started with its stdout and stderr read as frames as they arrive (`ExecStream`), and no stdin."""
        exec_id = self.exec_create(cmd, stdout=True, stderr=True, user="")
        frames = self.client.api.exec_start(exec_id, stream=True, demux=True)
        return ExecStream(_demuxed(frames), ExecHandle(self, exec_id))

    def exec_detach(self, cmd: list[str] | str) -> ExecHandle:
        """`cmd` started and left running, nothing attached: its handle, which waits for its end."""
        exec_id = self.exec_create(cmd, stdout=True, stderr=True)
        self.client.api.exec_start(exec_id, detach=True)
        return ExecHandle(self, exec_id)

    def top(self, ps_args: str | None = None):
        return self.client.api.top(self.name, ps_args)

    def put_archive(self, path: str, data: bytes) -> bool:
        return self.client.api.put_archive(self.name, path, data)

    def logs(self, **kw: Any) -> Any:
        return self.client.api.logs(self.name, **kw)

    def start(self) -> None:
        self.client.api.start(self.name)

    def stop(self, timeout: int | None = None) -> None:
        self.client.api.stop(self.name, timeout=timeout)

    def restart(self, timeout: int = 10) -> None:
        self.client.api.restart(self.name, timeout=timeout)


def by_name(client: docker.DockerClient, name: str) -> NamedContainer:
    """The container named `name`; docker's NotFound when there is none."""
    return NamedContainer(client, name)


def bridge(client: docker.DockerClient, network: str) -> tuple[str, str] | None:
    """(the host's address, the subnet) of the IPv4 pool of Docker network `network`; None when it has none. Read from
    the network: an internal one has the address too, and its containers' own settings leave it out."""
    for pool in (client.networks.get(network).attrs.get("IPAM") or {}).get("Config") or []:
        gateway, subnet = pool.get("Gateway"), pool.get("Subnet")
        if gateway and subnet and ipaddress.ip_address(gateway).version == 4:
            return gateway, subnet
    return None
