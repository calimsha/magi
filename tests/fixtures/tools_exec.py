"""What the exec-tool tests share."""
from collections.abc import Callable
from typing import Any

from fixtures.pod import LocalPod, local_pod
from fixtures.worker import caller, mcp_over, worker_ctx

from magi.mcp.worker import WorkerContext


def on_local_pod(monkeypatch, tmp_path) -> tuple[LocalPod, WorkerContext, Callable[..., Any]]:
    """(pod, ctx, call): a handler whose tools drive a `local_pod`, its exec service reading the pod every 0.05 s."""
    pod = local_pod(monkeypatch, tmp_path)
    ctx = worker_ctx(tmp_path, "handler")
    return pod, ctx, caller(mcp_over(ctx, pod.exec(poll=0.05)))
