"""One-shot reads and writes of a runner container, through the docker API.

The socket proxies of magi-core and magi-web (`docker/docker-proxy/`) let no archive be read out of a container. So a
read is an exec whose output is the content, and a write is one archive put into the container.

`RunnerUnavailable` means that the infrastructure is missing, never that the worker is at fault: the container is absent
or stopped (`NotRunning`), or docker does not answer. pi itself is a long conversation and runs through the docker CLI
instead (`pi.PiSession.argv`).
"""
from __future__ import annotations

import asyncio
import contextlib
import io
import tarfile
import time
from collections.abc import Callable, Iterator, Mapping

from docker.errors import NotFound

import docker
from magi.exec.dockerapi import DOCKER_FAILURES, NamedContainer, by_name

from .base import RunnerUnavailable

WORK_ROOT = "/home/runner/work"        # the workers' directories in a runner


class NotRunning(RunnerUnavailable):
    """Docker answered, and the container is absent (`status` "absent") or not running (`status` is docker's)."""

    def __init__(self, message: str, status: str):
        super().__init__(message)
        self.status = status


# makes the directory `$1` as the container's user and prints that user's uid and gid
_MAKE_DIR = 'mkdir -p -- "$1" && id -u && id -g'


def get_container(client: docker.DockerClient, name: str) -> NamedContainer:
    try:
        return by_name(client, name)
    except NotFound:
        raise NotRunning(f"container {name} not found", "absent") from None
    except DOCKER_FAILURES as e:
        raise RunnerUnavailable(f"docker API unreachable for {name}: {e}") from None


def running_container(client: docker.DockerClient, name: str) -> NamedContainer:
    """The runner or pod container `name`; `NotRunning` when it is absent or not running."""
    c = get_container(client, name)
    if c.status != "running":
        raise NotRunning(f"container {name} is {c.status}", c.status)
    return c


def runner_read(c, argv: list[str], *, user: str | None = None, workdir: str | None = None) -> tuple[int, bytes]:
    """The exit code of `argv` run in a container, and its stdout and stderr together as written. Docker's errors
    propagate."""
    kw = {k: v for k, v in (("user", user), ("workdir", workdir)) if v is not None}
    code, out = c.exec_run(list(argv), **kw)
    return code, out if isinstance(out, bytes) else b""


def runner_exec(c, argv: list[str], *, user: str | None = None, workdir: str | None = None) -> tuple[int, str]:
    """`runner_read`, its output decoded with undecodable bytes replaced."""
    code, out = runner_read(c, argv, user=user, workdir=workdir)
    return code, out.decode(errors="replace")


def runner_write(c, dest: str, files: Mapping[str, bytes], *, dirs: tuple[str, ...] = (),
                 owner: tuple[int, int] = (0, 0)) -> None:
    """Write `files` (path below `dest` → content) and the directories `dirs` into a container as one archive, owned by
    `owner` (uid, gid). `dest` must exist, and a file already there is replaced whole. Docker's errors propagate."""
    uid, gid = owner
    now = time.time()
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for d in dirs:
            info = tarfile.TarInfo(d)
            info.type, info.mode, info.uid, info.gid, info.mtime = tarfile.DIRTYPE, 0o755, uid, gid, now
            tf.addfile(info)
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size, info.mode, info.uid, info.gid, info.mtime = len(data), 0o644, uid, gid, now
            tf.addfile(info, io.BytesIO(data))
    if not c.put_archive(dest, buf.getvalue()):
        raise RunnerUnavailable("could not write " + ", ".join(f"{dest.rstrip('/')}/{n}" for n in files))


def place_file(c, directory: str, name: str, data: bytes) -> None:
    """Write `<directory>/<name>` so that the file and each directory made for it belong to the container's user, as a
    write from inside would leave them. Docker's errors propagate."""
    code, out = runner_exec(c, ["sh", "-c", _MAKE_DIR, "sh", directory])
    ids = out.split()
    if code != 0 or len(ids) != 2 or not all(i.isdigit() for i in ids):
        raise RunnerUnavailable(out[:200] or f"exit {code}")
    runner_write(c, directory, {name: data}, owner=(int(ids[0]), int(ids[1])))


@contextlib.contextmanager
def unreachable(what: str) -> Iterator[None]:
    """Raise a docker or runner failure of the block as `RunnerUnavailable`, its message opening with `what`."""
    try:
        yield
    except (RunnerUnavailable, *DOCKER_FAILURES) as e:
        raise RunnerUnavailable(f"{what}: {e}") from None


async def in_runner[T](what: str, timeout: float, fn: Callable[[], T]) -> T:
    """`fn()` in a thread, under `unreachable(what)`; `RunnerUnavailable` too after `timeout` seconds. A call past its
    timeout still finishes in its thread, bounded by the docker client's own timeout."""
    def call() -> T:
        with unreachable(what):
            return fn()
    try:
        return await asyncio.wait_for(asyncio.to_thread(call), timeout=timeout)
    except TimeoutError:
        raise RunnerUnavailable(f"{what}: no answer within {timeout:g}s") from None
