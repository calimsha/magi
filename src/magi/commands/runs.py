"""Coordinator runs as a front-end starts and stops them. Coordinators run in the core container in the stack, and as
children of the front-end's own process on the host. A stop is a request in the ledger, which the run reads; only
`RunManager.signal` sends a SIGINT."""
from __future__ import annotations

import logging
import os
import shlex
import signal
import socket
import subprocess
import threading
import time
from collections.abc import Callable
from concurrent.futures import Future
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from magi.clock import utc_stamp
from magi.config.paths import magi_argv
from magi.coordinator.commands import append_command
from magi.engagement.layout import (
    OUT_FILE,
    LiveRun,
    MagiProcess,
    RunRead,
    eng_ref,
    heartbeat_workers,
    live_run,
    read_heartbeat,
)
from magi.exec.dockerapi import EnvClient, NamedContainer, by_name
from magi.runtime.updates import TURNS, core_processes

log = logging.getLogger(__name__)

TURNS_FILE = "planner.out"      # in the engagement directory: stdout and stderr of its `magi turns` processes
LAST_BYTES = 64 << 10           # bytes of its end, read for its last line


@dataclass
class ManagedRun:
    proc: subprocess.Popen | None       # the child on the host, None when it runs in the core container
    started: float
    once: bool
    planner: bool
    log: Path

    @property
    def pid(self) -> int | None:
        return self.proc.pid if self.proc else None


def _logged(head: str, cmd: list[str], out: Path) -> str:
    """A shell line that appends `head` to `out`, then the output of `cmd`."""
    o = shlex.quote(str(out))
    return f"printf '\\n%s\\n' {shlex.quote(head)} >> {o}; exec {shlex.join(cmd)} >> {o} 2>&1"


@dataclass
class MagiProc:
    """A magi subcommand that was started where coordinators run."""
    proc: subprocess.Popen | None           # the child on the host, None when it runs in the core container
    wait: Callable[[], int | None]          # blocks until it exits; its exit code (None: unknown)


@dataclass(frozen=True)
class Answering:
    """A `magi turns` process started here."""
    proc: subprocess.Popen | None           # the child on the host, None when it runs in the core container
    started: float
    ended: Future[int | None]               # its exit code (None: unknown), or the error that kept it from being read
    log: Path

    def refusal(self) -> str:
        """Why it could not answer, once ended, '' when it ended well: the last line it wrote. Without the lead `magi: `
        that line is no word of its own on its end, so the exit code is told too."""
        if (e := self.ended.exception()) is not None:
            return str(e)
        if (code := self.ended.result()) == 0:
            return ""
        with self.log.open("rb") as fh:
            fh.seek(max(0, fh.seek(0, 2) - LAST_BYTES))
            said = fh.read().decode("utf-8", "replace").strip().rpartition("\n")[2]
        own = said.removeprefix("magi: ")
        return own if own != said else f"`magi {TURNS}` ended with exit code {code}: {said}"


NO_RUN = "no run is going"
EXEC_POLL = 1.0         # seconds between the core container exec's state reads while waiting for its exit
PROCS_TTL = 2.0         # seconds one read of the core container's magi processes answers for: a page asks for each row


@dataclass
class RunManager:
    """Starts, stops and reads the runs of a front-end. With `container` a run lives in the core container, so that a
    rebuild or restart of the web does not kill it. What cannot be done raises RuntimeError."""
    runs: dict[str, ManagedRun] = field(default_factory=dict)
    answers: dict[str, Answering] = field(default_factory=dict)     # by engagement, the last started here
    container: str | None = field(default_factory=lambda: os.environ.get("MAGI_RUN_CONTAINER") or None)
    docker: Callable[[], Any] | None = None     # the Docker client; None: one from the environment
    long_docker: Callable[[], Any] | None = None    # the client for a call that stays silent for long; None: `docker`'s
    _procs: tuple[float, list[MagiProcess]] | None = field(default=None, repr=False)
    _procs_error: str | None = field(default=None, repr=False)
    _procs_lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    @property
    def where(self) -> str:
        """Where a subcommand runs, in the operator's words."""
        return self.container or "the web process"

    def __post_init__(self) -> None:
        if self.docker is None:
            env = self.docker = EnvClient()
            self.long_docker = self.long_docker or env.long
        self.long_docker = self.long_docker or self.docker

    def _client(self):
        assert self.docker is not None
        return self.docker()

    def _core(self, *, long: bool = False) -> NamedContainer:
        assert self.container is not None and self.long_docker is not None
        return by_name(self.long_docker() if long else self._client(), self.container)

    def _core_host(self) -> str:
        return str(self._core().id)[:12]        # the container's hostname, what the coordinator writes as `host`

    def processes(self) -> list[MagiProcess]:
        """The magi processes alive where coordinators run; on the host, those started here. [] while the container's
        table does not read: the heartbeat and the lock then decide alone. A `magi turns` is no engagement's run."""
        if not self.container:
            now = time.time()
            return [*(MagiProcess(r.proc.pid, int(now - r.started), "run", eng_ref(Path(key)))
                      for key, r in list(self.runs.items()) if r.proc is not None and r.proc.poll() is None),
                    *(MagiProcess(a.proc.pid, int(now - a.started), f"{TURNS} -d {key}", None)
                      for key, a in list(self.answers.items()) if a.proc is not None and not a.ended.done())]
        with self._procs_lock:
            if self._procs is None or time.monotonic() - self._procs[0] >= PROCS_TTL:
                try:
                    procs, error = core_processes(self._client(), self.container), None
                except Exception as e:  # noqa: BLE001 - an unreadable table leaves the heartbeat and lock to decide
                    procs, error = [], str(e)[:200]
                    if error != self._procs_error:
                        log.warning("processes of %s unreadable: %s", self.container, error)
                self._procs, self._procs_error = (time.monotonic(), procs), error
            return self._procs[1]

    def live(self, eng_dir: Path, heartbeat: dict[str, Any] | None = None) -> LiveRun | None:
        """The run live on the engagement, whoever started it; None when none is. `heartbeat`: one already read."""
        return live_run(eng_dir, self.processes(), heartbeat=heartbeat)

    def run_magi(self, args: list[str], log: Path, *, head: str) -> MagiProc:
        """Start `magi <args>` where coordinators run, in a process that outlives this one. Its own shell appends `head`
        and the output to `log`, so `log` gains nothing when the launch fails."""
        if self.container:
            cmd = ["magi", *args]
            ran = self._core().exec_detach(["sh", "-c", _logged(f"{head} [{self.container}] {' '.join(cmd)}", cmd, log)])
            return MagiProc(None, lambda: ran.wait(EXEC_POLL))
        cmd = [*magi_argv(), *args]
        proc = subprocess.Popen(["sh", "-c", _logged(f"{head} {' '.join(cmd)}", cmd, log)], stdin=subprocess.DEVNULL,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
        return MagiProc(proc, proc.wait)

    def call_magi(self, args: list[str], *, timeout: float) -> tuple[int | None, str]:
        """Run `magi <args>` where coordinators run and wait: (exit code, None when Docker reports none; its output).
        `timeout` bounds a child on the host only; in the container the timeout of the long client holds."""
        if self.container:
            code, out = self._core(long=True).exec_run(["magi", *args])
            return code, out.decode("utf-8", "replace") if isinstance(out, bytes) else str(out or "")
        r = subprocess.run([*magi_argv(), *args], stdin=subprocess.DEVNULL, capture_output=True, text=True,
                           timeout=timeout, check=False)
        return r.returncode, r.stdout + r.stderr

    def start(self, eng_dir: Path, *, once: bool = False, planner: bool = True, max_spawns: int | None = None, wait: bool = True) -> ManagedRun:
        if running := self.live(eng_dir):
            raise RuntimeError(f"a coordinator is already running ({running})")
        key = str(Path(eng_dir).resolve())
        opts: list[str] = []
        if not wait:
            opts.append("--no-wait")             # it ends where it would wait for the operator
        if once:
            opts.append("--once")
        if not planner:
            opts.append("--no-planner")
        if max_spawns is not None:
            opts += ["--max-spawns", str(max_spawns)]
        out = Path(eng_dir) / OUT_FILE
        p = self.run_magi(["run", "-d", str(eng_dir), *opts], out, head=f"=== {utc_stamp()}")
        run = ManagedRun(p.proc, time.time(), once, planner, out)
        self.runs[key] = run
        return run

    def answer(self, eng_dir: Path) -> Answering:
        """The process that answers the operator's waiting messages: the last started here while it runs, since it looks
        for more after each turn, else a new one."""
        key = str(Path(eng_dir).resolve())
        if (at_work := self.answers.get(key)) is not None and not at_work.ended.done():
            return at_work
        out = Path(eng_dir) / TURNS_FILE
        p = self.run_magi([TURNS, "-d", str(eng_dir)], out, head=f"=== {utc_stamp()}")
        started = self.answers[key] = Answering(p.proc, time.time(), Future(), out)

        def wait() -> None:
            try:
                started.ended.set_result(p.wait())
            except Exception as e:  # noqa: BLE001 - told to whoever waits for its end
                started.ended.set_exception(e)
        threading.Thread(target=wait, name="magi-turns", daemon=True).start()
        return started

    def stop(self, eng_dir: Path, *, now: bool = False) -> str:
        """Ask the run live now to stop, by a request in the ledger. `now` cancels the sessions at work; otherwise they
        finish their turn first."""
        running = self.live(eng_dir)
        if running is None:
            raise RuntimeError(NO_RUN)
        said = append_command(Path(eng_dir), {"cmd": "stop", "now": bool(now)})
        return f"stop{' now' if now else ''} requested ({running}): {said}"

    def signal(self, eng_dir: Path) -> str:
        """Send the coordinator a SIGINT, which cancels every session at once. A run that only the process table names
        is refused: its pid there is the host's, which this process cannot signal."""
        key = str(Path(eng_dir).resolve())
        run = self.runs.get(key)
        if run and run.proc and run.proc.poll() is None:
            run.proc.send_signal(signal.SIGINT)
            return f"SIGINT sent to pid {run.proc.pid}"
        running = self.live(eng_dir)
        if running is None:
            raise RuntimeError(NO_RUN)
        if running.pid is None:
            raise RuntimeError(f"cannot signal the run ({running}): no pid is recorded for it here; stop it where it runs")
        pid = int(running.pid)
        if running.host != (self._core_host() if self.container else socket.gethostname()):
            raise RuntimeError(f"cannot signal pid {pid}: it was recorded by host {running.host or 'unknown'}, "
                               "stop it where it runs")
        if self.container:
            r = self._core().exec_run(["sh", "-c", f"kill -INT {pid}"])        # kill is a shell builtin in the image
            code = getattr(r, "exit_code", 0)
            if code != 0:
                raise RuntimeError(f"could not signal pid {pid} in {self.container} (exit {code})")
            return f"SIGINT sent to pid {pid} in {self.container}"
        try:
            os.kill(pid, signal.SIGINT)
        except (ProcessLookupError, PermissionError) as e:
            raise RuntimeError(f"cannot signal pid {pid}: {e}") from None
        return f"SIGINT sent to pid {pid}"

    def cancel(self, eng_dir: Path, target: str, *, spawn: int | None = None) -> str:
        """Cancel the work of `target`: a scope item or a worker key, as the heartbeat last listed it. `spawn` binds it
        to the session an approved card was checked against."""
        hb = read_heartbeat(eng_dir)
        if self.live(eng_dir, hb) is None:
            raise RuntimeError(NO_RUN)
        known = heartbeat_workers(hb)
        if target not in known and not any(k.startswith(f"{target}|") for k in known):
            raise RuntimeError(f"{target} has no running session (workers: {', '.join(known) or '-'})")
        said = append_command(Path(eng_dir), {"cmd": "cancel", "target": target,
                                              **({"spawn": spawn} if spawn is not None else {})})
        return f"cancel requested for {target}: {said}"

    def read(self, eng_dir: Path) -> RunRead:
        """The run on the engagement, read once, so that a page's status and its commands' availability agree."""
        return RunRead.of(eng_dir, self.processes())

    def status(self, eng_dir: Path, read: RunRead | None = None) -> dict[str, Any]:
        """The coordinator as the pages show it, from `read` or read now. `managed` is there for a run started here."""
        co = (read or self.read(eng_dir)).status
        run = self.runs.get(str(Path(eng_dir).resolve()))
        if run:
            co["managed"] = {"pid": run.pid or co.get("pid"), "exit_code": run.proc.poll() if run.proc else None,
                             "once": run.once, "planner": run.planner,
                             "started": datetime.fromtimestamp(run.started, UTC).strftime("%H:%M:%S"),
                             "where": self.container or "web"}
        return co
