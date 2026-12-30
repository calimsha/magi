"""What lies between a binding's name and a live driver session: the binding, its runner, the runner's setup and checks,
and the files kept of a session.

A worker's directory in its runner is `WORK_ROOT/<worker>` (`worker_dir`), and pi's session files lie in its `sessions`
directory, which is made before the runner's `setup` runs. The transcript read (`pi`) and the runner prune
(`prune.core`) find the files by this layout alone.
"""
from __future__ import annotations

import asyncio
import contextlib
import json
import os
import posixpath
import re
import shlex
from collections.abc import Callable, Collection, Mapping, Sequence
from pathlib import Path
from typing import Any

import requests
from docker.errors import DockerException

import docker
from magi.config import defaults as D
from magi.config.schema import HarnessFile, no_binding
from magi.engagement.layout import SERVED_SUFFIX, TRANSCRIPTS_DIR
from magi.exec.dockerapi import EnvClient, bridge, by_name
from magi.fileio import private_dir, write_atomic
from magi.skills.service import SkillsService

from . import context_budget
from .base import Driver, DriverError, DriverFactory, RunnerUnavailable, SessionSpec, WorkerSession
from .health import PROVIDER_KEYS, bindings_by_runner, provider_of
from .pi import SESSIONS_DIR, PiDriver
from .runner_access import WORK_ROOT, runner_exec, running_container, unreachable

_UNSET = object()
_TRANSCRIPT_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]*")


async def cancel_and_wait(fut: asyncio.Future[Any]) -> None:
    """Cancel `fut` and wait until it ended. What it raised, other than its cancellation, reaches the caller."""
    fut.cancel()
    try:
        await fut
    except asyncio.CancelledError:
        # a cancel of the waiting task arrives through `fut` too: it is the task's own and goes on
        if (task := asyncio.current_task()) is not None and task.cancelling():
            raise


async def keep_transcript(eng_dir: Path, worker: str, session: WorkerSession) -> Path | None:
    """Copy the session's backend record, raw, to a private file of `transcripts/`; None when the backend kept none. A
    resumed session's later copy replaces the earlier one whole."""
    name = f"{worker}-{session.session_id}.jsonl"
    if not _TRANSCRIPT_NAME.fullmatch(name):
        raise ValueError(f"no transcript file for worker {worker!r} session {session.session_id!r}")
    data = await session.transcript()
    if data is None:
        return None
    d = private_dir(Path(eng_dir) / TRANSCRIPTS_DIR)
    write_atomic(d / name, data)
    return d / name


def _served_name(worker_id: str, session_id: str) -> str:
    """The name of a session's served file; `ValueError` for ids that cannot name a file."""
    name = f"{worker_id}-{session_id}{SERVED_SUFFIX}"
    if not _TRANSCRIPT_NAME.fullmatch(name):
        raise ValueError(f"no served file for worker {worker_id!r} session {session_id!r}")
    return name


def keep_served(eng_dir: Path, spec: SessionSpec, session_id: str, tools: Collection[str],
                reviews: Collection[str], *, scope_at: int | None = None, settings_at: int | None = None,
                limits: Mapping[str, Any] | None = None) -> Path:
    """Keep what a session was started with beside its transcript; a resumed session's file replaces the earlier one.
    `scope_at` and `settings_at` are the ledger positions of the scope and the settings its calls started under."""
    name = _served_name(spec.worker_id, session_id)
    served = {"role": spec.role, "binding": spec.binding, "model": spec.model, "thinking": spec.thinking,
              "tools": sorted(tools), "reviews": sorted(reviews), "scope_at": scope_at, "settings_at": settings_at,
              "limits": dict(limits) if limits is not None else None, "system_prompt": spec.system_prompt}
    d = private_dir(Path(eng_dir) / TRANSCRIPTS_DIR)
    write_atomic(d / name, json.dumps(served, indent=1, ensure_ascii=False))
    return d / name


def served_of(eng_dir: Path, worker_id: str, session_id: str) -> dict[str, Any] | None:
    """What `keep_served` kept of a session, None when no file of it reads as a record."""
    try:
        got = json.loads((Path(eng_dir) / TRANSCRIPTS_DIR / _served_name(worker_id, session_id)).read_text())
    except (ValueError, OSError):
        return None
    return got if isinstance(got, dict) else None


_PI_AUTH = {0: "ready", 1: "not_ready", 2: "invalid"}   # `pi auth check` exit statuses
# the reasons the credentials line shows: a short lower-case identifier. Any other text of pi's could hold a key, and
# never reaches the line.
_PI_REASON = re.compile(r"[a-z_]{1,40}")
# `sh -c _KEYS_SET sh <variable>...` prints the names of the variables that are set in the container, one a line. No
# value leaves the container.
_KEYS_SET = 'for v; do [ -n "$(printenv "$v")" ] && echo "$v"; done; true'


def _pi_auth(c, binary: str, providers: Sequence[str]) -> str:
    """The pi runner's credential for each of `providers`: `key` when its environment carries the provider's API key,
    else what `pi auth check` finds."""
    if not providers:
        return "no bindings"
    names = [PROVIDER_KEYS[p] for p in providers if p in PROVIDER_KEYS]
    keyed = set(runner_exec(c, ["sh", "-c", _KEYS_SET, "sh", *names])[1].split()) if names else set()
    return "; ".join(f"{p} {'key' if PROVIDER_KEYS.get(p) in keyed else _pi_login(c, binary, p)}" for p in providers)


def _pi_login(c, binary: str, provider: str) -> str:
    """`provider`'s credential as `pi auth check` reports it: `login`, `none`, or pi's status with its reason."""
    code, out = runner_exec(c, [binary, "auth", "check", "--provider", provider, "--json"])
    reason = None
    with contextlib.suppress(ValueError, AttributeError):
        reason = json.loads(out or "{}").get("reason")
    if code == 0:
        return "login"
    if reason == "credentials_not_configured":
        return "none"
    status = _PI_AUTH.get(code, f"exit {code}")
    return f"{status} ({reason})" if isinstance(reason, str) and _PI_REASON.fullmatch(reason) else status


_PI_TOKENS = re.compile(r"(\d+(?:\.\d+)?)([KM]?)")
_PI_SCALE = {"": 1, "K": 1_000, "M": 1_000_000}


def pi_models(text: str) -> dict[str, dict[str, bool | int]]:
    """`pi --list-models` output by `provider/id`, the context in tokens. Its columns are provider, model, context,
    max-out, thinking and images; the header and any line that is no row are skipped."""
    out: dict[str, dict[str, bool | int]] = {}
    for line in text.splitlines():
        cols = line.split()
        if len(cols) != 6 or cols[0] == "provider" or cols[5] not in ("yes", "no"):
            continue
        if (m := _PI_TOKENS.fullmatch(cols[2])) is None:
            continue
        out[f"{cols[0]}/{cols[1]}"] = {"images": cols[5] == "yes", "context": round(float(m[1]) * _PI_SCALE[m[2]])}
    return out


def _list_models_argv(command: list[str]) -> list[str]:
    """The runner's command without its `--mode`, listing the models. Its extensions stay: they register providers."""
    out: list[str] = []
    skip = False
    for arg in command:
        if skip:
            skip = False
        elif arg == "--mode":
            skip = True
        elif not arg.startswith("--mode="):
            out.append(arg)
    return [*out, "--list-models"]


def model_capabilities(client, cfg: dict, bindings: list[str]) -> tuple[dict[str, dict[str, bool | int]], list[str]]:
    """What the runners report of the models of `bindings`, and a line for each runner that could not be read. A binding
    whose model its runner does not list is left out: nothing is known of it."""
    runners = (cfg.get("runtime") or {}).get("runners") or {}
    caps: dict[str, dict[str, bool | int]] = {}
    problems: list[str] = []
    if client is None:
        return caps, problems
    wanted = set(bindings)
    for name, held in bindings_by_runner(cfg, runners).items():
        if not (names := [b for b in held if b in wanted]):
            continue
        r = runners[name]
        try:
            code, out = runner_exec(running_container(client, r["container"]), _list_models_argv(list(r["command"])))
        except Exception as e:  # noqa: BLE001 - an unread runner leaves its bindings' capabilities unknown
            problems.append(f"{name}: model data not read: {str(e)[:120]}")
            continue
        if code != 0:
            problems.append(f"{name}: model data not read: `--list-models` exited {code}: {out.strip()[-160:]}")
            continue
        models = pi_models(out)
        caps |= {b: models[m] for b in names if (m := cfg["bindings"][b]["model"]) in models}
    return caps, problems


def worker_dir(worker: str) -> str:
    """The worker's directory in its runner."""
    return posixpath.join(WORK_ROOT, worker)


class RuntimeBase:
    def __init__(self, harness_yaml: Path, content_dir: Path | None = None, client: docker.DockerClient | None = None,
                 *, driver_factory: DriverFactory = PiDriver):
        """`driver_factory` builds the driver of each session from its runner."""
        self.driver_factory = driver_factory
        self.harness_yaml = Path(harness_yaml)
        self._harness = HarnessFile(self.harness_yaml)
        self.cfg = self._harness.current()            # an invalid file at start is fatal (HarnessConfigError)
        self._config_error_reported: str | None = None
        self.root = Path(harness_yaml).resolve().parent
        from magi.config.paths import content_dir as default_content_dir
        self.content_dir = Path(default_content_dir() if content_dir is None else content_dir)
        self._docker = EnvClient(client)
        self.client = self._docker()                  # the given one, else made here (bounded) and closed by `close`
        self.skills = SkillsService(self.content_dir / "skills")

    def close(self) -> None:
        """Close the Docker client this runtime made; one it was given stays open."""
        self._docker.close()

    def turn_timeout_for(self, role: str | None, cfg: dict | None = None) -> float:
        """The seconds of silence that end a working turn of `role`."""
        return float(D.limit(self.cfg if cfg is None else cfg, role, "turn_timeout_seconds"))

    @property
    def wrapup_timeout(self) -> float:
        """The seconds a wrap-up turn may last."""
        return float(D.coordinator(self.cfg, "wrapup_timeout_seconds"))

    def reload_if_changed(self) -> bool:
        """Take an edited harness.yaml; True when a valid one was loaded. An invalid one leaves the config in force as
        it is (`take_config_error`)."""
        if not self._harness.reload_if_changed():
            return False
        self.cfg = self._harness.current()
        return True

    def take_config_error(self) -> str | None:
        """Why the current harness.yaml is refused, told once for each error; None while the file is valid."""
        err = self._harness.error
        if err == self._config_error_reported:
            return None
        self._config_error_reported = err
        return err

    # ---------------------------------------------------------------- resolution

    def binding(self, name: str) -> dict:
        try:
            return dict(self.cfg["bindings"][name], name=name)
        except KeyError:
            raise DriverError(f"unknown binding {name!r}; known: {', '.join(self.cfg['bindings'])}") from None

    def runner(self, binding: dict) -> dict:
        r = self.cfg["runtime"]["runners"].get(binding["runner"])
        if not r:
            raise DriverError(f"binding {binding['name']} names unknown runner {binding['runner']}")
        return r

    def _fmt(self, template: str, binding: dict, worker: str = "") -> str:
        return template.format(binding=binding["name"], worker=worker)

    def driver_for(self, binding: dict, worker: str = "") -> tuple[Driver, dict]:
        """The driver for a binding's runner, and the runner. The setup runs first: no session opens where it failed."""
        r = self.runner(binding)
        self._run_setup(r, binding, worker)
        return self.driver_factory(r["container"], r["command"], client=self.client), r

    def _run_setup(self, r: dict, binding: dict, worker: str) -> None:
        """Make the worker's `sessions` directory, then run the runner's `setup`. Raises unless both succeed."""
        script = f"mkdir -p -- {shlex.quote(posixpath.join(worker_dir(worker), SESSIONS_DIR))}"
        if r.get("setup"):
            script += f" || exit\n{self._fmt(r['setup'], binding, worker)}"
        c = running_container(self.client, r["container"])
        try:
            code, out = runner_exec(c, ["sh", "-c", script])
        except (DockerException, requests.exceptions.RequestException) as e:
            raise RunnerUnavailable(f"runner setup in {r['container']} failed: {e}") from None
        if code != 0:
            detail = out.strip()[-300:]
            raise RunnerUnavailable(f"runner setup in {r['container']} exited {code}: tool isolation not applied, "
                                    f"no session opened: {detail or '(no output)'}")

    def make_spec(self, binding: dict, runner: dict, *, worker_id: str, role: str, system_prompt: str, mcp_url: str | None,
                  resume_session_id: str | None = None, thinking: Any = _UNSET, cfg: dict | None = None,
                  row: str | None = None, stopping: Callable[[], bool] | None = None, fixed_chars: int = 0,
                  fixed: int = 0, measure: bool = False, context_stop: bool = True) -> SessionSpec:
        """The spec of a session in the worker's directory, its role's context limits in its environment. `context_stop`
        is False for a one-shot turn, which is never stopped between two model calls."""
        effective = self.cfg if cfg is None else cfg
        env = (context_budget.environment(effective, role, binding["name"], row) if mcp_url else {})
        if context_stop:
            env |= context_budget.context_environment(effective, role, fixed_chars=fixed_chars,
                                                      fixed=fixed, measure=measure)
        return SessionSpec(worker_id=worker_id, role=role, binding=binding["name"], model=binding["model"], system_prompt=system_prompt,
                           mcp_url=mcp_url, cwd=worker_dir(worker_id),
                           thinking=binding.get("thinking") if thinking is _UNSET else thinking,
                           resume_session_id=resume_session_id, env=env, stopping=stopping)

    def hub_endpoint(self, runner: dict) -> tuple[str, str]:
        """(bind, advertise) for a worker hub: what the environment names in the stack. On the host a hub binds the
        host's address on the runner's network alone, never every address."""
        if os.environ.get("MAGI_HUB_BIND") and os.environ.get("MAGI_HUB_ADVERTISE"):
            return os.environ["MAGI_HUB_BIND"], os.environ["MAGI_HUB_ADVERTISE"]
        host = self.hub_host(runner)
        return host, host

    def hub_host(self, runner: dict) -> str:
        """The host's address on the runner's network."""
        with unreachable(f"the network of runner {runner['container']}"):
            for name in running_container(self.client, runner["container"]).attrs["NetworkSettings"]["Networks"]:
                if (found := bridge(self.client, name)) is not None:
                    return found[0]
        raise RunnerUnavailable(f"no network of runner {runner['container']} has an address of the host")

    def check_runners(self) -> dict[str, dict]:
        """Each runner's container, its state and its credentials for the providers its bindings name. A runner that
        cannot be read is `error`, and its `auth` says why."""
        out: dict[str, dict] = {}
        held = bindings_by_runner(self.cfg)
        unconfigured = no_binding(self.cfg)
        for name, r in self.cfg["runtime"]["runners"].items():
            providers = list(dict.fromkeys(provider_of(self.cfg, b) for b in held.get(name, [])))
            try:
                c = by_name(self.client, r["container"])
                out[name] = {"container": r["container"], "status": c.status,
                             "auth": unconfigured or _pi_auth(c, (r.get("command") or ["pi"])[0], providers)}
            except Exception as e:  # noqa: BLE001
                out[name] = {"container": r.get("container"), "status": "error", "auth": str(e)[:120]}
        return out
