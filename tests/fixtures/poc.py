"""The PoC quarantine of the cve tools' tests: a session over a pod that holds a fetched PoC whose hash the harness
recorded, the gates that open a build, and a pod that can run the scripts the cve tools send."""
from __future__ import annotations

import hashlib
import shlex

from fixtures.coordinator import decided, open_gate
from fixtures.pod import DirPod
from fixtures.worker import caller, mcp_over, scope_ctx

from magi.engagement.pochashes import record_hashes

POC, RUN_SH = "loot/pocs/CVE-2024-1234/poc.py", "loot/pocs/CVE-2024-1234/run.sh"
BUILD = "builds/CVE-2024-1234"
POC_TEXT = "print(1)\n"
QCVE = "CVE-2024-1234"
QDIR = f"loot/pocs/{QCVE}"


def sha(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def session(tmp_path, role: str, pod, eng):
    """(ctx, call): a `role` session over `pod` on a scope that declares 10.0.0.1 alone, with `eng` as its engagement
    directory."""
    ctx = scope_ctx(tmp_path, role=role)
    ctx.eng_dir = eng
    eng.mkdir()
    return ctx, caller(mcp_over(ctx, pod))


def poc_pod(tmp_path, role: str = "handler"):
    """(ctx, pod, call): a session over a pod that holds the quarantined POC, its sha256 recorded as poc_fetch records
    it, and an empty build directory."""
    pod = DirPod(tmp_path)
    (pod.ws / POC).parent.mkdir(parents=True)
    (pod.ws / POC).write_text(POC_TEXT)
    (pod.ws / BUILD).mkdir(parents=True)
    ctx, call = session(tmp_path, role, pod, tmp_path / "eng")
    record_hashes(tmp_path / "eng", QCVE, {"poc.py": sha(POC_TEXT)})
    return ctx, pod, call


def gate(ctx, step: str, *, kind: str = "state-change", status: str | None = "approved", row: str = "h1",
         **subjects: list[str]) -> None:
    """A gate on `row` whose facts name `subjects` (`build`, `burst`, ...), decided `status` as the operator's
    decision is written (None: left pending)."""
    open_gate(ctx.store, row, kind, step, actor="coordinator", **({"facts": subjects} if subjects else {}))
    if status is not None:
        decided(ctx.store, row, status, step)


class QuarantinePod(DirPod):
    """A `DirPod` with what the cve scripts run and a `curl` that reaches nothing: it appends its URL to `fetched` and
    writes `print(1)` to its `-o` file. `q`, the CVE's directory, is not made."""
    TOOLS = (*DirPod.TOOLS, "mkdir", "rm", "wc", "ln", "xargs", "tar")

    def __init__(self, tmp_path):
        super().__init__(tmp_path)
        self.fetched = tmp_path / "fetched"
        curl = self.bin / "curl"
        curl.write_text('#!/bin/sh\nwhile [ $# -gt 1 ]; do [ "$1" = -o ] && o=$2; shift; done\n'
                        f'echo "$1" >> {shlex.quote(str(self.fetched))}\nprintf "print(1)\\n" > "$o"\nprintf "200 "\n')
        curl.chmod(0o755)
        self.q, self.out = self.ws / QDIR, self.ws / "outside"
        self.out.mkdir()
