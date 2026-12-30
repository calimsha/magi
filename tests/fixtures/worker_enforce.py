"""What the worker scope-enforcement tests share."""
from typing import Any

from fixtures.pod import stub_pod_network
from fixtures.worker import context_of, scaffolded

from magi.exec.service import ExecResult, ExecService
from magi.mcp.worker import WorkerContext


def serve_eng(tmp_path, type_: str = "lab", **doc_keys):
    """A supervised engagement of `type_` whose scope.in is 10.0.0.5, handler w1 on it."""
    return scaffolded(tmp_path / "eng", type_=type_, scope_in=("10.0.0.5",), seed="10.0.0.5", **doc_keys)


def pod_context(monkeypatch, run, d, role: str = "handler", **kw: Any) -> WorkerContext:
    """`context_of(d, role, **kw)` with `ExecService.run` replaced by `run` and the pod's network stubbed."""
    monkeypatch.setattr(ExecService, "run", run)
    stub_pod_network(monkeypatch)
    return context_of(d, role, **kw)


def _ran(ran: list[str], text: str = "ran"):
    """An `ExecService.run` that records each command in `ran` and answers `text`."""
    def run(self, cmd, **kw):
        ran.append(cmd)
        return ExecResult("j1", "done", 0, text, "", 0.1)
    return run
