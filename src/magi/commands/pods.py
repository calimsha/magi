"""The pod backends (`PodOps`) of the `/pod …` commands. `HostPods` acts on this host, for the CLI and the host agent's
jobs; the web's is `web.pods.AgentPods`. docs/architecture/pods.md tells what a creation does.

A creation, a stop and a removal hold the engagement's coordinator lock, so that no run starts meanwhile. A live run has that
lock: a creation goes on beside it, a stop or a removal is refused, and one with a reason is forced past whoever has it."""
from __future__ import annotations

import contextlib
import shlex
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any, Literal, Protocol

from magi.config.exegol import my_resources
from magi.config.paths import repo_root
from magi.coordinator import commands as CM
from magi.coordinator.lock import CoordinatorLock, CoordinatorLocked
from magi.engagement.layout import holds_ledger
from magi.engagement.models import Engagement, pod_container
from magi.pods import hostsafe
from magi.pods import provisioning as PV
from magi.state import EventStore
from magi.state.db import LEDGER_FAILURES

from . import audit as AU
from .core import CommandError

Docker = Callable[[], Any]              # returns the shared docker client; raises when Docker is unreachable
PodAction = Literal["up", "remove"]
# what a holder of the lock does, as the operator reads it
DOING = {"up": "the pod is still being made ready", "stop": "the pod is being stopped", "remove": "the pod is being removed"}


class PodOps(Protocol):
    def status(self) -> dict[str, Any]: ...
    def blocked(self, action: PodAction, status: str) -> str: ...       # why it cannot be done now, '' when it can
    def up(self, *, no_wait: bool) -> str: ...
    def stop(self, *, reason: str = "") -> str: ...
    def remove(self, *, reason: str = "") -> str: ...


@contextlib.contextmanager
def no_run_starts(d: Path, action: Literal["up", "stop", "remove"], *, past_run: bool = False) -> Iterator[None]:
    """The coordinator lock of engagement `d` held for the block, or nothing with `past_run` and for a creation beside a live
    run, which has it. CoordinatorLocked when a run has it otherwise, CommandError when another holder does. What the operator
    asked meanwhile is admitted at the end."""
    lock = CoordinatorLock(d, runs=False, doing=DOING[action])
    try:
        if not past_run:
            lock.acquire()
    except CoordinatorLocked as e:
        if not e.holder.get("run"):
            raise CommandError(str(e), 409) from None
        if action != "up":
            raise
    try:
        yield
    finally:
        if lock.held:
            lock.release()
            if holds_ledger(d):
                with contextlib.suppress(*LEDGER_FAILURES), EventStore(d) as store:
                    CM.admit_alone(d, store)


def pod_status(eng, d: Path, cfg: dict, docker: Docker) -> dict[str, Any]:
    """PodInfo as a dict. While Docker does not answer, its `status` says so and `error` why."""
    from magi.pods.manager import PodManager
    name = pod_container(eng.slug)
    try:
        pm = PodManager(cfg.get("pods", {}), client=docker())
        info = pm.info_for(eng, d)
    except Exception as e:  # noqa: BLE001
        return {"container": name, "status": "docker unavailable", "error": str(e)[:160]}
    if info is None:
        return {"container": name, "status": "absent", "network": eng.pod.network}
    return {**info.__dict__, "shell": shlex.join(pm.shell_command(eng))}


def pod_action(eng, d: Path, cfg: dict, docker: Docker, action: str) -> str:
    from magi.pods.manager import PodManager
    pm = PodManager(cfg.get("pods", {}), client=docker())
    if action == "start":
        pm.start(eng, d)
    elif action == "stop":
        pm.stop(eng)
    else:
        raise ValueError(action)
    return f"{action}: {pm.container_for(eng)}"


class HostPods:
    """The pod backend of this host: the Exegol wrapper and Docker."""

    def __init__(self, eng_dir: Path, cfg: Callable[[], dict]):
        self.d, self.cfg = Path(eng_dir), cfg

    def _pm(self):
        from magi.pods.manager import PodManager
        return PodManager(self.cfg().get("pods", {}))

    def status(self) -> dict[str, Any]:
        """`pod_status` with the state of the side container, which only the host can read. EngagementError when the
        engagement does not load."""
        from magi.engagement.loader import load_engagement
        eng = load_engagement(self.d)
        found = pod_status(eng, self.d, self.cfg(), lambda: None)       # None: the PodManager makes its own client
        if "workspace" in found:
            with self._pm() as pm:
                found["side_container"] = pm.side_of(eng, found["workspace"])
        return found

    def blocked(self, action: PodAction, status: str) -> str:
        return "Docker unavailable on this host" if status == "docker unavailable" else ""

    def _provision(self, eng: Engagement, image: str) -> str:
        """Install the tools the kind of work declares and My-Resources lacks, built in `image`. This comes before the
        container, whose first setup installs the queued packages. CommandError when an install did not finish."""
        from magi.engagement.loader import load_work
        tools = load_work(eng.work).tools
        if not tools:
            return ""
        try:
            missing = PV.unprovisioned(tools, PV.manifest(), my_resources())
        except (OSError, ValueError) as e:
            raise CommandError(f"Pod up refused: the tool manifest cannot be read: {str(e)[:200]}", 503) from None
        if not missing:
            return ""
        what = ", ".join(missing)
        d = self.d.resolve()
        audit = AU.install_audit(d.parents[1], method="CLI", path=None, engagement=f"{d.parent.name}/{d.name}",
                                 client="cli", ua=AU.cli_ua())
        try:
            r = PV.install_tools(repo_root(), missing, audit, image=image)
        except PV.InstallRefused as e:
            raise CommandError(f"Pod up refused: installing {what}: {e.detail}", e.status) from None
        if r["code"] != 0:
            how = "timed out" if r["timed_out"] else f"failed (exit {r['code']})"
            raise CommandError(f"Pod up refused: installing {what} {how} after {r['seconds']:.0f}s; the script said:\n"
                               + r["tail"])
        return f"installed {what} in {r['seconds']:.0f}s\n"

    def up(self, *, no_wait: bool) -> str:
        from magi.engagement.loader import validate_engagement
        from magi.pods.manager import PodError
        try:
            eng, *_, problems = validate_engagement(self.d, self.cfg())
            if problems:
                raise CommandError("engagement.yaml: " + "; ".join(problems), 400)
            if why := hostsafe.refusal_text(eng.pod, self.d):
                raise CommandError(why, 400)
            with self._pm() as pm:
                if not pm.wrapper_available():
                    raise CommandError(f"Exegol wrapper {pm.wrapper_bin!r} not found on this host; run `magi pod up` where the "
                                       "wrapper is installed (not inside magi-core), or set MAGI_EXEGOL_WRAPPER in .env")
                head = ("$ " + shlex.join(pm.wrapper_command(eng, self.d, pm.shared_directories(eng)))
                        + f"   # image: {pm.image(eng)}\n")
                with no_run_starts(self.d, "up"):
                    installed = self._provision(eng, pm.image(eng))
                    info = pm.create(eng, self.d, wait_ready=not no_wait)
                    browser = self._browser(eng, lambda: pm.client)
                shell = shlex.join(pm.shell_command(eng))
        except PodError as e:
            raise CommandError(str(e)) from None
        return (installed + head + f"pod {info.slug}: container={info.container} status={info.status} network={info.network} "
                f"ip={info.exegol_ip}\n  way out: {info.way_out}"
                + (f"\n  workspace: {info.workspace}" if info.workspace else "")
                + (f"\n  ports: {', '.join(info.ports)}" if info.ports else "")
                + (f"\n  memory: {info.memory} at most" if info.memory else "")
                + (f"\n  {info.setup}" if info.setup else "")
                + f"\n  browser: {browser}\n  shell: {shell}")

    @staticmethod
    def _browser(eng: Engagement, docker: Docker) -> str:
        """The browser's name written into the pod's home, or why it was not. That is no failure of the creation: a
        run's first command writes it again, or does not start."""
        from magi.engagement.loader import load_owner
        from magi.engagement.profile import scan_in_force
        from magi.exec.service import POD_FAILURES, ExecService
        scan = scan_in_force(eng, load_owner(eng.owner))
        try:
            ExecService(pod_container(eng.slug), client=docker(), scan=lambda: scan).show_browser()
        except POD_FAILURES as e:
            return f"not written ({type(e).__name__}: {str(e)[:200]})"
        return str(scan.user_agent)

    def stop(self, *, reason: str = "") -> str:
        from magi.engagement.loader import load_engagement
        from magi.pods.manager import PodError
        try:
            eng = load_engagement(self.d)
            with self._pm() as pm:
                with no_run_starts(self.d, "stop", past_run=bool(reason)):
                    pm.stop(eng)
                return f"pod {eng.slug} stopped ({pm.container_for(eng)})"
        except PodError as e:
            raise CommandError(str(e)) from None

    def remove(self, *, reason: str = "") -> str:
        from magi.engagement.loader import load_engagement
        from magi.pods.manager import PodError
        try:
            eng = load_engagement(self.d)
            with self._pm() as pm, no_run_starts(self.d, "remove", past_run=bool(reason)):
                pm.remove(eng, self.d)
            return f"pod {eng.slug} removed"
        except PodError as e:
            raise CommandError(str(e)) from None
