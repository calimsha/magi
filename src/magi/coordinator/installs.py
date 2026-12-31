"""Tool installs through the host agent: what a tool gate asks for (`wanted`), its install (`run_install`,
`start_install`) and what came of it (`install_outcome`), and which toolchains a repository's map calls for
(`toolchains`).

A gate installs a manifest entry into My-Resources through the operator's script, Debian packages into the running pod
and My-Resources' list for new pods, or a code audit's project requirements into their venv in that pod.

An outcome is two texts: the worker's resume, which is recorded on the gate and carries every fact of the install, and
a note for the log and the approving command's reply. Both can reach the ledger, so they pass `ledger_safe`."""
from __future__ import annotations

import threading
import time
from collections.abc import Callable, Mapping
from concurrent.futures import Future
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, NamedTuple, Protocol

from magi.config import defaults as D
from magi.config.paths import host_path
from magi.engagement.loader import read_doc
from magi.engagement.models import has_gateway
from magi.exec import gateway, inventory
from magi.pods import provisioning as PV
from magi.pods import requirements as RQ
from magi.redaction import looks_like_secret
from magi.state import rows as RW

TAIL_NOTED = 300                 # characters of a failed install's output the note keeps
TAIL_RESUMED = 1500              # characters of it the worker's resume carries
WITHOUT = "continue without it, or ask for it with gate_request(kind=\"operator\")"
NO_LANGUAGE = frozenset({"multi", "markdown"})   # a component `language` naming nothing to build: no toolchain, no unknown


class ToolInstaller(Protocol):
    """The host agent's client. A call waits for its install and returns the agent's answer, whose `code` is None when
    it did not finish; it raises when the agent refuses or is not reached. `eng_dir` is the path on the host."""

    def install_tool(self, tool: str) -> dict[str, Any]: ...

    def install_packages(self, eng_dir: str, packages: list[str] | None = None, *, tool: str | None = None
                         ) -> dict[str, Any]: ...

    def install_project(self, eng_dir: str, project: str, requirements: list[str]) -> dict[str, Any]: ...


@dataclass(frozen=True)
class ToolInstall:
    """One install as its caller saw it."""
    code: int | None = None         # None: it did not finish, or none ran
    tail: str = ""
    seconds: float = 0.0
    timed_out: bool = False
    unserved: str = ""              # why the host agent ran none
    unqueued: str = ""              # why a pod install's packages are not queued for new pods
    refused: str = ""               # what the pod's gateway says of the time a failed pod install ran


class ToolOutcome(NamedTuple):
    """What a decided tool gate came to."""
    note: str                       # for coordinator.log and the approving command's reply
    resume: str                     # for the worker, and recorded on the gate as its `outcome`
    installed: bool = False


@dataclass(frozen=True)
class Wanted:
    """What a tool gate installs: a code audit's `project` venv, else Debian `packages`, else the manifest entry `spec`.
    With `packages`, a `spec` is the apt entry that lists them."""
    name: str
    spec: PV.ToolSpec | None = None
    packages: tuple[str, ...] = ()
    project: RQ.ProjectVenv | None = None

    @property
    def script(self) -> PV.ToolSpec | None:
        """The manifest entry the operator's script installs; None: an install in the running pod."""
        return None if self.packages or self.project else self.spec

    @property
    def shown(self) -> str:
        return f"{self.spec.id} {self.spec.pin()}" if self.spec is not None else self.name

    @property
    def by_hand(self) -> str:
        """What the operator runs when the host agent ran no install."""
        if (project := self.project) is not None:
            return (f"python3 -m venv {project.venv} && {project.venv}/bin/python -m pip install --index-url "
                    f"{RQ.PYPI_INDEX} <the {len(project.requirements)} requirements the gate names> in the pod's "
                    "terminal")
        if (script := self.script) is None:
            return f"apt-get install -y --no-install-recommends {' '.join(self.packages)} in the pod's terminal"
        return f"scripts/provision-tools.sh --only {script.id} --apply"

    def ask(self, agent: ToolInstaller, eng_dir: Path) -> dict[str, Any]:
        """The host agent's answer to its install, waited for. An apt entry goes by its id: the agent reads the list."""
        if (project := self.project) is not None:
            return agent.install_project(host_path(eng_dir), project.project, list(project.requirements))
        if (script := self.script) is not None:
            return agent.install_tool(script.id)
        if self.spec is not None:
            return agent.install_packages(host_path(eng_dir), tool=self.spec.id)
        return agent.install_packages(host_path(eng_dir), list(self.packages))

    def done(self, took: str, unqueued: str) -> str:
        """The resume's sentence once it is installed."""
        if (project := self.project) is not None:
            n = len(project.requirements)
            return (f"The {n} requirement{'' if n == 1 else 's'} of {project.project} are installed in the venv "
                    f"{project.venv} by pip from PyPI ({took}): run the project's code from its checkout with "
                    f"{project.venv}/bin/python. The project itself is not installed in it, nor a dependency it "
                    "declares only in code (setup.py, dynamic metadata).")
        if (script := self.script) is None:
            new = (f"it is not queued for new pods ({unqueued})" if unqueued
                   else "My-Resources (setup/apt/packages.list) queues it for every new pod")
            return f"{self.shown} is installed in this pod by apt-get ({took}), and {new}."
        return f"{self.shown} is installed in My-Resources ({took}): {script.where()}."


def wanted(f: Mapping[str, Any]) -> tuple[Wanted | None, str]:
    """What the facts `f` of a tool gate ask to install, else None and why nothing is. A project's requirements are
    checked again here."""
    name = PV.request_name(f)
    if project := f.get("project"):
        plan, why = RQ.project_venv(str(project), [str(r) for r in f.get("requirements") or []])
        return (Wanted(name, project=plan), "") if plan is not None else (None, str(why))
    if packages := f.get("packages"):
        return Wanted(name, packages=tuple(packages)), ""
    try:
        spec = PV.manifest().get(str(f.get("tool") or ""))
    except (OSError, ValueError) as e:
        return None, f"the tool manifest cannot be read ({str(e)[:160]})"
    if spec is None:
        return None, "it is not in the tool manifest"
    return Wanted(name, spec, spec.packages), ""


def run_install(installer: Callable[[], ToolInstaller] | None, want: Wanted, eng_dir: Path) -> ToolInstall:
    """Ask the host agent to install `want` and wait for it. A request the agent refuses or does not get is `unserved`.
    An install that exits 0 drops the note of the pod's tools, so the next fresh session reads the pod as it is."""
    if installer is None:
        return ToolInstall(unserved="no host agent client in this run")
    t0, began = time.monotonic(), time.time()
    try:
        r = want.ask(installer(), eng_dir)
        code = r.get("code")
        done = ToolInstall(code if type(code) is int else None, str(r.get("tail") or ""),
                           float(r.get("seconds") or time.monotonic() - t0), bool(r.get("timed_out")),
                           unqueued=str(r.get("unqueued") or ""))
        if done.code != 0 and want.script is None:
            mode = D.value_at(read_doc(eng_dir), ("pod", "gateway"))
            refuses = gateway.refuses(eng_dir if has_gateway(mode) else None, mode == "enforce")
            done = replace(done, refused=gateway.during(eng_dir, began, time.time(), enforce=refuses).line)
    except Exception as e:  # noqa: BLE001 - whatever kept the install from running is one outcome
        return ToolInstall(seconds=time.monotonic() - t0, unserved=str(e)[:300] or type(e).__name__)
    if done.code == 0:
        inventory.forget(eng_dir)
    return done


def start_install(installer: Callable[[], ToolInstaller] | None, want: Wanted, eng_dir: Path) -> Future[ToolInstall]:
    """`run_install` on a daemon thread, so that a run that ends meanwhile exits without waiting for it. The host agent
    finishes the install all the same, and the gate, still approved, asks for it again in the next run."""
    fut: Future[ToolInstall] = Future()
    threading.Thread(target=lambda: fut.set_result(run_install(installer, want, eng_dir)),
                     name=f"tool-install:{want.name}", daemon=True).start()
    return fut


def unlisted(gated: bool, si: str, tool: str, why: str) -> ToolOutcome:
    """The outcome of a request with nothing to install, and `why`."""
    return ToolOutcome(ledger_safe(gated, f"tool install {tool} for {si}: nothing installed, {why}"),
                       ledger_safe(gated, f"{tool} was not installed: {why}. It is not available: {WITHOUT}."))


def install_outcome(gated: bool, si: str, want: Wanted, r: ToolInstall) -> ToolOutcome:
    if r.unserved:
        why = ledger_safe(gated, r.unserved)
        return ToolOutcome(f"tool install {want.name} for {si}: not installed ({why}): run {want.by_hand} yourself",
                           f"{want.name} was approved but not installed ({why}), so the operator installs it by hand "
                           f"with {want.by_hand}. It is not available now: {WITHOUT}.")
    if r.code == 0:
        took, unqueued = f"exit 0, {r.seconds:.0f}s", ledger_safe(gated, r.unqueued)
        return ToolOutcome(f"tool install {want.shown} for {si}: installed ({took})"
                           + (f", not queued for new pods: {unqueued}" if unqueued else ""),
                           f"{want.done(took, unqueued)} Use it for the step you asked it for.", installed=True)
    how = f"timed out after {r.seconds:.0f}s" if r.timed_out or r.code is None else f"exit {r.code} after {r.seconds:.0f}s"
    how += f"; {ledger_safe(gated, r.refused)}" if r.refused else ""
    tail = ledger_safe(gated, r.tail.strip())
    return ToolOutcome(f"tool install {want.name} for {si}: FAILED ({how}), not retried — output ends: "
                       f"{tail[-TAIL_NOTED:]}",
                       f"Installing {want.name} failed ({how}), not retried: it is not available. Do not install it "
                       f"yourself; {WITHOUT}. The install's output ends:\n{tail[-TAIL_RESUMED:]}")


def ledger_safe(gated: bool, text: str) -> str:
    """`text` as a secret-gated ledger takes it: each word that reads as a secret, which a long path or URL can, becomes
    `[…]`, and a text that still reads as one is withheld."""
    if not gated:
        return text
    kept = "\n".join(" ".join("[…]" if looks_like_secret(w) else w for w in ln.split(" ")) for ln in text.splitlines())
    return kept if looks_like_secret(kept) is None else "(withheld: it reads as a secret)"


class Toolchains(NamedTuple):
    """What a repository row's map calls for."""
    ids: tuple[str, ...]            # of the manifest, in its order
    unknown: tuple[str, ...]        # the languages no entry lists, in map order


def toolchains(st: Mapping[str, Any], mp: Mapping[str, Any], si: str, known: Mapping[str, PV.ToolSpec]) -> Toolchains:
    """The toolchains that repository row `si`'s map calls for: the entries of the manifest `known` that list the
    language of one of its components."""
    names = RW.languages(st, mp, si)
    listed = {n for spec in known.values() for n in spec.languages}
    return Toolchains(tuple(i for i, spec in known.items() if not set(spec.languages).isdisjoint(names)),
                      tuple(dict.fromkeys(n for n in names if n not in listed and n not in NO_LANGUAGE)))
