"""An engagement whose gates a test asks, decides and uses on the paths a run has: the sessions' tools as the hub
serves them, and the operator's commands as the registry runs them.

The coordinator is real and holds the ledger's lock, but runs no session: a test calls the tools of a session itself,
and the gate pass when it wants one. The pod is a directory of this machine (`fixtures.pod.RecordingPod`)."""
from __future__ import annotations

import asyncio
import dataclasses
from collections.abc import Callable
from pathlib import Path
from typing import Any

from fixtures.coordinator import SI, coordinator, idle_runtime, lab, on_row, open_gates
from fixtures.engyaml import amend_engagement
from fixtures.ledger_seed import helper_session, seed, spawn
from fixtures.poc import BUILD, POC_TEXT, QCVE, sha
from fixtures.pod import RecordingPod
from fixtures.tuned import tuned
from fixtures.worker import context_of, mcp_over, text_caller

from magi.coordinator import gates as G
from magi.state import gates as GT

VETTED = f"range: 1.0; exploit: poc; poc: poc.py; sha256: {sha(POC_TEXT)}; vetting: reads one file; deletes nothing"
LOGIN_BURST = "for i in $(seq 1 130); do curl -s http://10.0.0.5/login; done"
ADMIN_BURST = "for i in $(seq 1 130); do curl -s http://10.0.0.5/admin; done"
RUN_BUILD = f"python3 {BUILD}/exp.py 10.0.0.5"


class GateRig:
    """An engagement over `hosts`, each a row with a handler session in course: `w1` on the first, `w2` on the second.
    `roe` goes in its engagement.yaml, and `kw` are the coordinator's arguments."""

    def __init__(self, tmp_path: Path, mode: str = "supervised", *, hosts: tuple[str, ...] = (SI,),
                 roe: dict | None = None, pod: Any = None, type_: str = "lab", **kw: Any) -> None:
        self.d = lab(tmp_path, hosts=hosts, mode=mode, type_=type_)
        if roe:
            amend_engagement(self.d, roe=lambda was: {**(was or {}), **roe})
        self.pod = RecordingPod(tmp_path) if pod is None else pod
        self.c = coordinator(self.d, idle_runtime(), **kw)
        tuned("coordinator.gates.ANSWER_S", 0.01)
        self.store, self.hosts = self.c.store, hosts
        seed(self.store, *hosts)
        for n, h in enumerate(hosts, 1):
            spawn(self.store, h, worker_id=f"worker:w{n}")

    def close(self) -> None:
        self.c.close()

    def tools(self, role: str = "handler", worker: str = "w1", row: str = SI, *, pod: Any = None,
              reads: bool = False, **ctx: Any) -> Callable[..., str]:
        """`call(tool, **arguments)` of session `worker` on `row`: the text its hub answers. With `reads` a result
        carries the session's inbox as a run's does, so a decision is told and its gate ends."""
        if role != "handler" and self.store.runs.session_for_worker(worker) is None:
            helper_session(self.store, role, row, worker)
        got = context_of(self.d, role, worker, store=self.store, scope_item=row,
                         gate_answer=lambda gate, wid: self.c.gate_answer(row, gate, wid),
                         steer_poll=self.c.inbox.poll(row) if reads else None)
        return text_caller(mcp_over(dataclasses.replace(got, **ctx) if ctx else got, pod or self.pod))

    def operator(self, word: str, row: str = SI, *, live: bool = True, **args: Any) -> str:
        """What the operator's `/word row` answers, applied as a live run's next pass applies it. Not `live`, it is
        given between two runs, with the coordinator's lock free."""
        if live:
            return on_row(self.d, word, row, **args)
        self.c.close()
        try:
            return on_row(self.d, word, row, **args)
        finally:
            self.c._lock.acquire()
            self.c.grant = self.store.grant()

    def approved(self, call: Callable[..., str], row: str = SI, **asks: Any) -> int:
        """A gate that `call`'s session of `row` asks and the operator approves: the position of its opening."""
        assert (said := call("gate_request", **asks)).startswith("parked: gate recorded"), said
        [step] = [g["next_step"] for g in self.gates() if g["status"] == "pending" and g["handler"] == row]
        at = self.opening(step)
        self.operator("approve", row, step=step)
        return at

    def passes(self) -> bool:
        """One gate pass; whether the run goes on after it."""
        return asyncio.run(G.process_gates(self.c))

    def gates(self, kind: str | None = None) -> list[dict]:
        """The open gates of `kind` (None: every one), oldest first."""
        return open_gates(self.store, kind)

    def openings(self) -> list[int]:
        """The position of each opening the ledger holds, oldest first."""
        return [e["seq"] for e in self.store.log.events(kinds=("gate.open",))]

    def opening(self, step: str) -> int:
        """The ledger position of the opening that leaves the gate of `step` pending."""
        return next(at for g, at in GT.opened(self.store) if g["next_step"] == step)

    def built(self, cve: str = QCVE, row: str = SI) -> None:
        """The CVE fact of `cve` a cve session records on `row`, and a build of it the pod holds."""
        said = self.tools("cve", f"cve-{row}", row)(
            "record_map", hosts=[{"host": row, "source": f"https://nvd.nist.gov/vuln/detail/{cve}", "confidence": "high",
            "facts": [{"what": cve, "value": VETTED, "method": "advisory"}]}])
        assert not said.startswith("REFUSED: "), said
        at = self.pod.ws / "builds" / cve
        at.mkdir(parents=True, exist_ok=True)
        (at / "exp.py").write_text(POC_TEXT)

    def runs(self, call: Callable[..., str], command: str) -> bool:
        """Whether `command` given to `exec` reached the pod. A command that was refused must not have reached it."""
        before = len(self.pod.ran)
        text = call("exec", command=command)
        assert (self.pod.ran[before:] == [command]) is not text.startswith("REFUSED: "), text
        return not text.startswith("REFUSED: ")
