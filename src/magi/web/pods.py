"""magi-web's pod backend, and its reads of a pod's files and jobs. Docker stops a pod and starts one that stands alone;
the host agent does what only the host can."""
from __future__ import annotations

import contextlib
import logging
import posixpath
import shlex
import time
import weakref
from collections.abc import Callable, Collection
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from magi.commands import pods as CP
from magi.commands.core import CommandError
from magi.commands.pods import Docker
from magi.config.paths import host_path
from magi.engagement.deliverables import POD_ROOT
from magi.engagement.loader import EngagementError, load_work
from magi.engagement.models import PROVIDED_EVIDENCE_DIR, has_gateway
from magi.exec.service import Withheld
from magi.exec.side import stands
from magi.runtime.maintenance import AgentError

log = logging.getLogger("magi.web")
WRAPPER_REMOVE_WAIT = 330       # seconds: the wrapper's own `exegol remove` is bounded at 300
# the pod statuses that show no stopped container Docker could start: Pod up then asks the host agent
AGENT_UP = frozenset({"absent", "running", "docker unavailable", "unknown", ""})


# why the host agent did not answer its last call, '' when it did, by the owner of the agent factory (the web context)
_agent_seen: weakref.WeakKeyDictionary[Any, str] = weakref.WeakKeyDictionary()


def _owner(agent: Callable[[], Any]) -> Any:
    return getattr(agent, "__self__", agent)


def agent_call[T](agent: Callable[[], Any], call: Callable[[Any], T]) -> T:
    """One call to the host agent, remembering whether it answered; a refusal is an answer."""
    down = ""
    try:
        return call(agent())
    except AgentError as e:
        down = str(e) if e.answered is None else ""
        raise
    finally:
        with contextlib.suppress(TypeError):
            _agent_seen[_owner(agent)] = down


def agent_down(agent: Callable[[], Any]) -> str:
    """Why the host agent cannot take a pod job now, '' when it may, judged by its last call and without a new one."""
    if not getattr(agent(), "token", True):
        return "host agent not configured (MAGI_AGENT_TOKEN unset)"
    with contextlib.suppress(TypeError):
        return _agent_seen.get(_owner(agent), "")
    return ""


def agent_wrapper_remove(agent: Callable[[], Any]) -> Callable[[Path], None]:
    """A removal of an engagement's pod by the host agent. It returns once the agent's job is done, and raises when that
    failed or did not end in time."""

    def remove(d: Path) -> None:
        client = agent()
        jid = client.pod_remove(host_path(d)).get("id")
        deadline = time.monotonic() + WRAPPER_REMOVE_WAIT
        while time.monotonic() < deadline:
            job = next((j for j in client.jobs() if j.get("id") == jid), None)
            if job is None:
                raise RuntimeError(f"host agent job {jid} not listed")
            if not job.get("running"):
                if job.get("code") != 0:
                    raise RuntimeError(f"host agent job {jid} failed: {str(job.get('output', ''))[-160:]}")
                return
            time.sleep(1)
        raise RuntimeError(f"host agent job {jid} still running after {WRAPPER_REMOVE_WAIT}s")
    return remove


class AgentPods:
    """The pod backend (`commands.pods.PodOps`) of one engagement."""

    def __init__(self, eng_dir: Path, cfg: Callable[[], dict], docker: Callable[[], Any], agent: Callable[[], Any]):
        self.d, self.cfg, self.docker, self.agent = Path(eng_dir), cfg, docker, agent

    def _eng(self):
        from magi.engagement.loader import load_engagement
        return load_engagement(self.d)

    def status(self) -> dict[str, Any]:
        return CP.pod_status(self._eng(), self.d, self.cfg(), self.docker)

    def _beside(self) -> bool:
        """Whether the pod has a gateway or a side container beside it, which only the host makes; false for an engagement
        that does not load."""
        try:
            eng = self._eng()
            return has_gateway(eng.pod.gateway) or stands(load_work(eng.work).contact)
        except EngagementError:
            return False

    def _direct(self, action: str) -> str:
        try:
            return CP.pod_action(self._eng(), self.d, self.cfg(), self.docker, action)
        except Exception as e:
            log.warning("pod %s failed for %s", action, self.d, exc_info=True)
            raise CommandError(f"pod {action} failed: {str(e)[:160]}") from None

    def _agent(self, action: str, reason: str = "") -> str:
        """Pod up or remove as a job of the host agent. A `reason` makes a removal the forced one."""
        hd = host_path(self.d)
        manual = shlex.join(["magi", "pod", "up", "-d", hd] if action == "up" else
                            ["magi", "pod", "remove!", "-d", hd, "--yes", "--", reason] if reason else
                            ["magi", "pod", "remove", "-d", hd, "--yes"])
        try:
            j = agent_call(self.agent, lambda c: c.pod_up(hd) if action == "up" else c.pod_remove(hd, reason=reason))
        except AgentError as e:
            log.warning("host agent pod %s failed for %s", action, self.d, exc_info=True)
            raise CommandError(f"{e}; run on the host: {manual}") from None
        return f"host agent job {j.get('id')}: {j.get('cmd')} — the Pod panel follows it"

    def blocked(self, action: CP.PodAction, status: str) -> str:
        if action == "up" and status not in AGENT_UP and not self._beside():
            return ""                                # an existing container starts through Docker
        return agent_down(self.agent)

    def up(self, *, no_wait: bool) -> str:
        pod = self.status()                         # the host alone changes a memory limit
        if str(pod.get("status") or "") not in AGENT_UP and not pod.get("memory_due") and not self._beside():
            return self._direct("start")            # an existing, stopped container
        return self._agent("up")

    def stop(self, *, reason: str = "") -> str:
        with CP.no_run_starts(self.d, "stop", past_run=bool(reason)):
            return self._direct("stop")

    def remove(self, *, reason: str = "") -> str:
        """No lock is taken here: the host's `magi pod remove` holds the coordinator lock, unless a `reason` forces
        it."""
        return self._agent("remove", reason)


# ---------------------------------------------------------------- UI reads of pod files and jobs

def _reader(container: str, cfg: dict, docker: Docker):
    """An exec service for the pages' reads, which records nothing: a GET must leave no trace in the ledger."""
    from magi.exec.service import ExecService
    return ExecService(container, client=docker(), soft_limit=float((cfg or {}).get("exec", {}).get("soft_limit_seconds", 45)))


def _read(reader, path: str, offset: int, limit: int, exclude: Collection[str]):
    """Lines of pod file `path`. `Withheld` for any file of the provided credentials' directory, and for the file of a
    path in `exclude` whatever name or link leads to it."""
    if posixpath.normpath(posixpath.join(POD_ROOT, path)).startswith(f"{POD_ROOT}/{PROVIDED_EVIDENCE_DIR}/"):
        raise Withheld(f"{path}: withheld")
    if exclude:
        return reader.read_file(path, offset=offset, limit=limit, exclude=exclude)
    return reader.read_file(path, offset=offset, limit=limit)


def pod_read(container: str, path: str, *, docker: Docker, cfg: dict, limit: int = 400,
             exclude: Collection[str] = ()) -> str:
    """The first `limit` lines of a /workspace file in the pod; `exclude` holds the paths withheld."""
    return _read(_reader(container, cfg, docker), path, 1, limit, exclude)


@dataclass
class FileTail:
    text: str
    first: int                          # 1-based line number of the first line shown (0: empty file)
    last: int
    total: int


def pod_tail(container: str, path: str, *, docker: Docker, cfg: dict, lines: int = 400,
             exclude: Collection[str] = ()) -> FileTail:
    """The last `lines` lines of a /workspace file in the pod; `exclude` holds the paths withheld."""
    reader = _reader(container, cfg, docker)
    total = _read(reader, path, 1, 1, exclude).total_lines
    first = max(1, total - lines + 1)
    text = str(_read(reader, path, first, lines, exclude)) if total else ""
    return FileTail(text, first if total else 0, total, total)


def pod_jobs(container: str, *, docker: Docker, cfg: dict) -> list[dict]:
    return _reader(container, cfg, docker).job_list()[::-1]            # job ids are time-stamped: newest first
