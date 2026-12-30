"""The scope check on the paths a run has: a `GateRig` whose engagement states its scope and whose pod's resolver is a
table. Its pod and that pod's display each say what reached them."""
from __future__ import annotations

import base64
import itertools
import re
from collections.abc import Callable, Iterable, Mapping
from pathlib import Path
from typing import Any

from fixtures.engyaml import amend_engagement
from fixtures.frozen import frozen_cfg
from fixtures.gate_rig import SI, GateRig
from fixtures.poc import QuarantinePod
from fixtures.pod import GuiPod, stub_pod_network

from magi.commands import Ctx, execute
from magi.commands.runs import RunManager
from magi.exec.extract.signals import Process
from magi.exec.service import ExecError

_SEQ = itertools.count()             # what a pane holds is kept by its pod's name, so each pod has one of its own


def operator(d: Path, word: str, **args: Any) -> str:
    """The operator's `/word` on engagement `d`, as the registry runs it."""
    ctx = Ctx(root=Path(d).parents[1], eng_dir=Path(d), source="cli", runs=RunManager(), cfg=frozen_cfg,
              docker=lambda: None)
    try:
        return execute(ctx, word, args, confirm="yes")
    finally:
        ctx.close()


class LinePod(QuarantinePod):
    """A `QuarantinePod` whose jobs' processes are `processes`; with `down` no script of the service's runs on it."""
    TOOLS = (*QuarantinePod.TOOLS, "mktemp")

    def __init__(self, tmp_path: Path) -> None:
        super().__init__(tmp_path)
        self.container_name = f"line-pod-{next(_SEQ)}"
        self.processes: dict[str, list[Process]] = {}
        self.down = False

    def sh(self, script: str, *, args: Iterable[str] = (), stdin: bytes | None = None) -> tuple[int, str, str]:
        if self.down:
            raise ExecError("the pod does not answer")
        return super().sh(script, args=args, stdin=stdin)

    def edit_file(self, path: str, old: str, new: str, *, check: Callable[[str], object], worker_id: str) -> str:
        """As `ExecService.edit_file`: `check` sees the text the edit leaves before it is written."""
        check(text := (self.ws / path.removeprefix("/workspace/")).read_text().replace(old, new, 1))
        return self.write_file(path, text, worker_id)

    def job_processes(self, jids: Iterable[str]) -> dict[str, list[Process]]:
        return {j: self.processes[j] for j in jids if j in self.processes}

    def reached(self) -> list[str]:
        """Each command run or started, each line a session was given an Enter for, each URL its `curl` was given."""
        lines, open_ = [], dict[str, str]()
        for name, text, enter in self.sent:
            open_[name] = open_.get(name, "") + text
            if enter:
                lines.append(open_.pop(name))
        return [*self.ran, *lines, *(self.fetched.read_text().split("\n") if self.fetched.exists() else ())]


class Desk(GuiPod):
    """A `GuiPod` in a directory of the test's, whose files are those of `pod`."""

    def __init__(self, tmp_path: Path, pod: LinePod) -> None:
        super().__init__(tmp=str(tmp_path))
        self.container_name, self.pod = f"desk-{next(_SEQ)}", pod

    def sh(self, script: str, *, args: Iterable[str] = (), stdin: bytes | None = None) -> tuple[int, str, str]:
        reads = "__MAGI_RUN_FILE_" in script or "__MAGI_CHDIR_" in script
        return (self.pod if reads else super()).sh(script, args=args, stdin=stdin)

    def reached(self) -> list[str]:
        """Each client started and each text typed on the display."""
        typed = [re.search(r"echo (\S+) \| base64 -d \| xdotool type", argv[2]) for _thread, argv, _stdin in self.calls]
        return [*(command for command, _label, _worker in self.jobs),
                *(base64.b64decode(m.group(1)).decode() for m in typed if m)]


class ScopeRig(GateRig):
    """A lab engagement whose scope section takes the keys of `scope`; `dns` is what the pod resolves ({name:
    address})."""
    pod: LinePod

    def __init__(self, tmp_path: Path, monkeypatch: Any, mode: str = "supervised", *, dns: Mapping[str, str] | None = None,
                 scope: Mapping[str, Any] | None = None, **kw: Any) -> None:
        self.net, self.patch = stub_pod_network(monkeypatch, dns={n: ({a}, "") for n, a in (dns or {}).items()}), monkeypatch
        super().__init__(tmp_path, mode, pod=LinePod(tmp_path), **kw)
        amend_engagement(self.d, scope=lambda was: {**was, **(scope or {})})
        self.c.reload_engagement()
        self.desk = Desk(tmp_path, self.pod)

    def session(self, role: str = "handler", *, pod: Any = None, row: str = SI) -> Callable[..., str]:
        """`call(tool, **arguments)` of a session of `role` over `pod`, which resolves what `net` does; a screen
        session's pod is the display unless one is given."""
        pod = pod or (self.desk if role == "screen" else self.pod)
        for asked in ("resolve_many", "self_addresses", "routes"):
            self.patch.setattr(pod, asked, getattr(self.net, asked), raising=False)
        return self.tools(role, "w1" if role == "handler" else f"{role}-1", row, pod=pod)

    def reached(self, what: str) -> bool:
        """Whether anything that names `what` reached the pod or its display."""
        return any(what in x for x in (*self.pod.reached(), *self.desk.reached()))
