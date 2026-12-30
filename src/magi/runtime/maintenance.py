"""Maintenance of the stack, for the host commands, the System page and the host agent. This module decides whether an
action may run while work is live: `Stack` raises `Refused` for one that would break a live run or a session, unless the
caller forces it. docs/architecture/host-agent.md (Stack guards) lists the actions and what refuses each."""
from __future__ import annotations

import dataclasses
import logging
import secrets
import threading
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

from magi.clock import utc_stamp
from magi.exec.dockerapi import by_name

from . import updates as U
from .updates import CORE_CONTAINER

log = logging.getLogger(__name__)

COMPOSE_STOPS_RUNS = ("up", "restart", "down")      # compose actions that stop or recreate containers
CONTAINER_ACTIONS = ("restart", "stop", "start")    # what `runner_container` does; the first two are guarded
HARM_RUNNER = "their runs and sessions die"
HARM_COMPOSE = "their runs die with the containers"
HARM_CONFORM = "conform sessions share the runners with its workers, and new results change its binding picks"
HOST_PIN_NOTE = "Dockerfile pin not updated: run `magi runtime pins --sync` on the host"
UNREAD = "not compared: its installed version or its latest release could not be read"

AGENT_REASON = 200                     # characters of the host agent's own words an `AgentError` keeps

CONFORM = ["runtime", "conform"]       # with no option: every binding and every facet, recorded in the runners
CONFORM_LOG = ".conform.out"            # the last conform job's output, in the engagements root
CONFORM_TAIL = 40                       # lines of it a front end shows
CONFORM_ACK_TIMEOUT = 60.0

WRAPPER_PACKAGE_URL = "https://pypi.org/pypi/exegol/json"
WRAPPER_LATEST_TTL = 600.0
_wrapper_latest: dict[str, Any] = {"at": float("-inf"), "version": None}   # `at`: monotonic, of a failed lookup too
_wrapper_lock = threading.Lock()


class Refused(RuntimeError):
    """Live work stands against an action: `reasons` names it, a line each, and `harm` is what forcing would cost."""

    def __init__(self, reasons: list[str], harm: str):
        super().__init__("; ".join(reasons))
        self.reasons, self.harm = reasons, harm

    def advice(self, what: str, force: str) -> str:
        """The refusal of `what` for the operator. `force` is how the caller spells the forced form."""
        return f"{what} refused: {self} — stop them first, or {force} ({self.harm})"


class Unknown(LookupError):
    """A runner or component no runner carries."""


class AgentError(RuntimeError):
    """The host agent refused, `answered` being its HTTP status, or gave no answer of its own (None). `status` is the
    HTTP status a front end answers with."""

    def __init__(self, why: str, answered: int | None = None):
        said, self.status = ("unavailable", 502) if answered is None else ("refused", 409)
        super().__init__(f"host agent {said}: {why[:AGENT_REASON]}")
        self.answered = answered


@dataclass
class Guard:
    """The live work an action may break."""
    coordinators: list[str]
    sessions: dict[str, str] = field(default_factory=dict)     # runner → its live sessions, described

    def lines(self, runners: Sequence[str] | None = None) -> list[str]:
        """The live work, a line each: the runs, then the sessions of `runners`, or of every runner without it."""
        return [f"at work: {e}" for e in self.coordinators] + [
            f"{r}: {s}" for r, s in self.sessions.items() if runners is None or r in runners]


@dataclass
class Updated:
    """One component's in-place update."""
    runner: str
    component: str          # the recipe key (`pi`, `pi-auth`)
    title: str
    ok: bool
    before: str | None      # None: not read
    after: str | None
    output: str
    pinned: str | None = None       # the answer of `updates.record_pin`; None: no pin was asked for, or it failed
    pin_error: str | None = None
    fault: str = "FAILED"           # what the operator reads of an update that is not `ok`

    def __str__(self) -> str:
        return f"{self.runner}/{self.title} {self.before or '-'} → {self.after or '-'}" + ("" if self.ok else f" {self.fault}")

    @property
    def failed(self) -> bool:
        """The update is not complete. The new version may be installed all the same, with its pin not recorded."""
        return not self.ok or bool(self.pin_error)

    @property
    def pin_note(self) -> str:
        """What is left to do about the pin, "" for nothing."""
        if self.pin_error:
            return f"pin not recorded: {self.pin_error}"
        return HOST_PIN_NOTE if self.pinned == "host-only" else ""


def _pinned(done: Updated, name: str, pin_to: Path | None) -> Updated:
    """Record the installed version of `done` as the pin of `name` in the harness.yaml `pin_to`. A failure is reported
    in `done`, since the install stands."""
    if done.ok and done.after and pin_to is not None:
        try:
            done.pinned = U.record_pin(pin_to, name, done.after)
        except Exception as e:  # noqa: BLE001
            done.pin_error = str(e)[:160]
    return done


@dataclass(frozen=True)
class Stack:
    """The stack as a front end reaches it: its guards and the actions they guard. A guard needs `docker`, `root` and
    `container` alone."""
    docker: Callable[[], Any]
    root: Path                                  # the engagements root
    # where coordinators run; None: as the front end's own children, and heartbeats and locks alone tell a live run
    container: str | None = CORE_CONTAINER
    long_docker: Callable[[], Any] | None = None    # the client for an update, which is silent until it ends
    agent: Callable[[], Any] | None = None      # gives the host agent's client (`magi.agent.AgentClient`)
    harness: Path | None = None                 # the harness.yaml a host command records an update's pin in

    def _long(self) -> Any:
        return (self.long_docker or self.docker)()

    def live(self) -> list[str]:
        return U.live_runs(self.docker, self.root, self.container)

    def guard(self, cfg: dict | None = None, runners: Sequence[str] = ()) -> Guard:
        """The live runs, and the live sessions in each of `runners` (names in `cfg`)."""
        sessions = {}
        for name in runners:
            if procs := U.runner_sessions(self.docker(), (cfg or {})["runtime"]["runners"][name]):
                sessions[name] = f"{len(procs)} live session process(es) ({'; '.join(p[:60] for p in procs[:3])})"
        return Guard(self.live(), sessions)

    def check(self, harm: str, *, cfg: dict | None = None, runners: Sequence[str] = (), force: bool = False) -> None:
        """Raise `Refused` with `harm` while a run is live or one of `runners` has a session, unless `force`."""
        if force:
            return
        if reasons := self.guard(cfg, runners).lines():
            raise Refused(reasons, harm)

    def check_compose(self, action: str, *, force: bool = False) -> None:
        if action in COMPOSE_STOPS_RUNS:
            self.check(HARM_COMPOSE, force=force)

    def compose(self, action: str, services: Sequence[str], *, force: bool = False) -> dict[str, Any]:
        """Start compose `action` on `services`, or on all of them when empty, as a job of the host agent, which runs
        `check_compose` again on the host."""
        self.check_compose(action, force=force)
        return self._agent_job(lambda agent: agent.compose(action, list(services), force=force))

    def upgrade_wrapper(self) -> dict[str, Any]:
        """Start the upgrade of the Exegol wrapper as a job of the host agent."""
        return self._agent_job(lambda agent: agent.wrapper_upgrade())

    def _agent_job(self, start: Callable[[Any], dict[str, Any]]) -> dict[str, Any]:
        agent = self.agent() if self.agent is not None else None
        # nothing is sent without a token: the agent would count a failed attempt against this caller
        if agent is None or not agent.token:
            raise RuntimeError("host agent not configured (MAGI_AGENT_TOKEN unset where this runs)")
        return start(agent)

    def update(self, cfg: dict, target: str, version: str | None = None, *, force: bool = False,
               pin_to: Path | None = None) -> Updated:
        """Update runner `target` (its CLI) or component `target` in place to `version`, by default the latest release.
        `pin_to` is the harness.yaml to record the installed version in; None records no pin."""
        runners = cfg["runtime"]["runners"]
        hit = U.resolve(runners, target)
        if hit is None:
            raise Unknown(target)
        runner, comp = hit
        self.check(HARM_RUNNER, cfg=cfg, runners=[runner], force=force)
        ok, output, installed = U.update(self._long(), cfg, target, version)
        title = next(t for key, _pin, t in U.runner_components(runners[runner]) if key == comp)
        return _pinned(Updated(runner, comp, title, ok, None, installed, output), target, pin_to)

    def update_outdated(self, cfg: dict, *, force: bool = False, pin_to: Path | None = None) -> list[Updated]:
        """Bring every component the running runners hold to its latest release. The rows leave out what is up to date,
        but not what could not be compared. A recipe that fails, or that Docker cuts short, does not stop the others."""
        runners = cfg["runtime"]["runners"]
        self.check(HARM_RUNNER, cfg=cfg, runners=list(runners), force=force)
        long = self._long()
        running = [r for r in U.versions(self.docker(), cfg, check_latest=True) if r.status == "running" and not r.missing]
        done = [Updated(r.runner, r.component or r.runner, r.title, False, r.installed, r.latest, "", fault=UNREAD)
                for r in running if r.outdated is None]
        for r in filter(lambda r: r.outdated, running):
            comp = r.component or U.runner_components(runners[r.runner])[0][0]
            try:
                ok, output, installed = U.update_component(long, runners[r.runner], comp, r.latest)
            except Exception as e:  # noqa: BLE001 - what is installed by now is still told
                ok, output, installed = False, f"{type(e).__name__}: {e}", None
            done.append(_pinned(Updated(r.runner, comp, r.title, ok, r.installed, installed, output),
                                r.component or r.runner, pin_to))
        return done

    def runner_container(self, cfg: dict, name: str, action: str, *, force: bool = False) -> None:
        """`restart`, `stop` or `start` the container of runner `name`. A start breaks no work, so it has no guard."""
        if action not in CONTAINER_ACTIONS:
            raise ValueError(f"unknown runner container action {action!r}")
        rcfg = cfg["runtime"]["runners"].get(name)
        if rcfg is None:
            raise Unknown(name)
        if action != "start":
            self.check(HARM_RUNNER, cfg=cfg, runners=[name], force=force)
        c = by_name(self.docker(), rcfg["container"])
        if action == "restart":
            c.restart(timeout=10)
        elif action == "stop":
            c.stop(timeout=10)
        else:
            c.start()


# ---------------------------------------------------------------- the conform job


class ConformBusy(RuntimeError):
    pass


class Launched(Protocol):
    @property
    def wait(self) -> Callable[[], int | None]: ...


class Launcher(Protocol):
    """Runs `magi` subcommands where coordinators run (`commands.runs.RunManager`)."""
    @property
    def where(self) -> str: ...

    def run_magi(self, args: list[str], log: Path, *, head: str) -> Launched: ...

    def call_magi(self, args: list[str], *, timeout: float) -> tuple[int | None, str]: ...


@dataclass
class ConformJob:
    id: str
    cmd: str
    where: str
    started: float
    ended: float | None = None
    code: int | None = None
    error: str | None = None

    @property
    def running(self) -> bool:
        return self.ended is None

    def elapsed(self) -> str:
        s = int((self.ended or time.time()) - self.started)
        return f"{s // 60}m{s % 60:02d}s"


class ConformJobs:
    """`magi runtime conform` as one job at a time, run where coordinators run. The job outlives this process, which
    after a restart knows nothing of it."""

    def __init__(self, stack: Stack, runs: Launcher, log: Path):
        self.stack, self.runs, self.log = stack, runs, log
        self.job: ConformJob | None = None
        self._lock = threading.Lock()

    @property
    def running(self) -> bool:
        return bool(self.job and self.job.running)

    def start(self, *, force: bool = False) -> ConformJob:
        self.stack.check(HARM_CONFORM, force=force)
        with self._lock:
            if self.job and self.job.running:
                raise ConformBusy(f"a conform job is already running ({self.job.elapsed()})")
            started = time.time()
            self.log.write_bytes(b"")           # the log holds the last job only
            p = self.runs.run_magi(CONFORM, self.log, head=f"=== {utc_stamp(started)}")
            job = self.job = ConformJob(secrets.token_hex(4), "magi " + " ".join(CONFORM), self.runs.where, started)
            threading.Thread(target=self._finish, args=(job, p.wait), name="magi-conform", daemon=True).start()
            return job

    def _finish(self, job: ConformJob, wait: Callable[[], int | None]) -> None:
        try:
            job.code = wait()
        except Exception as e:      # shown with the job; the job is over for this process
            log.warning("conform job %s lost", job.id, exc_info=True)
            job.error = str(e)[:200]
        job.ended = time.time()

    def view(self) -> tuple[ConformJob | None, str]:
        """The job, None before the first, and the end of its output."""
        # the job is copied before the log is read, so the output of a job that shows as ended is complete
        job = self.job and dataclasses.replace(self.job)
        return job, self._tail() if job else ""

    def _tail(self, lines: int = CONFORM_TAIL, max_bytes: int = 64 << 10) -> str:
        try:
            with self.log.open("rb") as fh:
                fh.seek(max(0, fh.seek(0, 2) - max_bytes))
                data = fh.read()
        except OSError:
            return ""
        return "\n".join(data.decode("utf-8", "replace").splitlines()[-lines:])

    def ack(self, binding: str) -> tuple[bool, str]:
        """Acknowledge `binding`'s failure, and return whether that worked with the command's output. It raises while a
        job runs, whose results would replace the record it marks."""
        if self.running:
            raise ConformBusy("a conform job is running and replaces its record")
        code, text = self.runs.call_magi([*CONFORM, "--ack", "-b", binding], timeout=CONFORM_ACK_TIMEOUT)
        return code == 0, " ".join(text.split())


# ---------------------------------------------------------------- the Exegol wrapper


def wrapper_latest() -> str | None:
    """The newest Exegol wrapper release on PyPI, None when it cannot be read; cached WRAPPER_LATEST_TTL seconds."""
    with _wrapper_lock:
        if time.monotonic() - _wrapper_latest["at"] < WRAPPER_LATEST_TTL:
            return _wrapper_latest["version"]
        try:
            found = U.version_of(str(U.get_json(WRAPPER_PACKAGE_URL, 6.0)["info"]["version"]))
        except U.REGISTRY_FAILURES as e:  # a registry that is down only hides the version delta
            log.info("latest wrapper release from %s not read: %s: %s", WRAPPER_PACKAGE_URL, type(e).__name__, e)
            found = None
        _wrapper_latest.update(at=time.monotonic(), version=found)
        return found


def wrapper_versions(health: dict) -> dict[str, Any]:
    """The Exegol wrapper's versions, the installed one from the host agent's `health`. `outdated` is None when either
    is unknown."""
    installed = U.version_of(health.get("wrapper")) if health.get("ok") else None
    latest = wrapper_latest() if health.get("ok") else None
    return {"installed": installed, "latest": latest,
            "outdated": None if not (installed and latest) else installed != latest}
