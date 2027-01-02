"""A coordinator whose rows' declared steps name pipelines, their jobs real processes of this host's shell."""
from __future__ import annotations

import asyncio
import os
import shutil
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

from fixtures.checklists import _write, corpus, decl
from fixtures.coordinator import FakeRuntime, calls_of, capture_log, coordinator, idle_runtime
from fixtures.engyaml import amend_engagement, scoped
from fixtures.pipelines import pipeline_file
from fixtures.pod import local_pod, stub_pod_network

from magi.coordinator import driver as DV
from magi.coordinator import seeding as SD
from magi.coordinator.loop import Coordinator
from magi.coordinator.reconcile import REAP
from magi.exec import pipelines as PX
from magi.mcp import worker as W
from magi.state import EventStore
from magi.state import facets as FC
from magi.state import pipeline_runs as RN
from magi.state import tracks as TR

CONTENT = Path(__file__).parents[2] / "content"

HEAD = "host\\torigin\\tmethod\\tpath\\tquery\\tparams"


def row_step(id_: str, run: str, *, per: str = "port", **kw: Any) -> dict:
    """The declared step `id_` whose pipeline is `run`, on each web port of its row unless `per` says another
    subject."""
    return decl(id_, per=per, run=run, **{**({"when": {"web": True}} if per == "port" else {}), **kw})


class StepRig:
    """A coordinator `c` on a live checklist that declares `steps`, their pipelines `pipes` (a name to the keys its
    file adds to `PIPE`'s). Each job notes in the workspace what it was given and leaves `t.tsv`."""

    PIPE: Mapping[str, Any] = {"stage": "row", "range": "any", "contacts": "target", "input": "subject", "gate": "none", "rate": "http_rps",
                               "after": []}

    def __init__(self, tmp_path: Path, monkeypatch, steps: list[dict], pipes: Mapping[str, Mapping[str, Any]], *,
                 scope: tuple[tuple[str, str], ...] = (("host", "10.0.0.5"),), out: tuple[tuple[str, str], ...] = (), rt: FakeRuntime | None = None,
                 type_: str = "lab", mode: str = "ctf", roe: Mapping[str, Any] | None = None,
                 budgets: Mapping[str, Any] | None = None, admission: str = "", **kw: Any) -> None:
        self.root = Path(f"/tmp/pod-{os.getpid()}")          # short, as the pod's own: a long path reads as a secret
        shutil.rmtree(self.root, ignore_errors=True)
        self.root.mkdir()
        self.pod, self.ws = local_pod(monkeypatch, self.root), self.root / "workspace"
        monkeypatch.setattr(PX, "RECON", f"{self.ws}/recon")
        monkeypatch.setattr(PX, "WORK", f"{self.ws}/pipelines")
        self.net = stub_pod_network(monkeypatch)
        real = W.make_exec
        monkeypatch.setattr(W, "make_exec", lambda store, *_a, **_k: self._here(real(store, "local-pod")))
        monkeypatch.setattr(DV, "RATE_RETRY_S", 0.02)
        root = tmp_path / "pipes"
        monkeypatch.setattr(PX, "pipelines_dir", lambda: root)
        for name, keys in pipes.items():
            pipeline_file(root, name, self._text(name, {**self.PIPE, **keys}))
        self.d = amend_engagement(scoped(tmp_path / "eng", scope, out=out, type_=type_, mode=mode), checklists=["recon"],
                                  **({"admission": admission} if admission else {}),
                                  roe=lambda was: {**(was or {}), **(roe or {})},
                                  budgets=lambda was: {**(was or {}), **(budgets or {})})
        self.content = self._content(tmp_path / "corpus", steps)
        self.kw = kw
        self.c = self.start(rt or idle_runtime())

    @staticmethod
    def _content(root: Path, steps: list[dict]) -> Path:
        """The shipped content with one checklist more, `recon`, which declares `steps`."""
        content = corpus(root, {"recon": steps})
        for p in (*CONTENT.iterdir(), *(CONTENT / "skills").iterdir(), *(CONTENT / "work").iterdir()):
            if (at := content / p.relative_to(CONTENT)).is_file():
                at.unlink()                                       # the kind of work `corpus` wrote
            if not at.exists():
                at.symlink_to(p)
        return content

    def _text(self, name: str, keys: Mapping[str, Any]) -> str:
        at = f"{self.ws}/{name}"
        return "\n".join([f"name: {name}", "description: a pipeline of this test, on a row's step", *(f"{k}: {v if isinstance(v, str) else list(v)}" for k, v in keys.items()),
                          "table: t.tsv", "steps:", "  - run: |",
                          f"      paste -sd, {{input}} >> {at}.ran",
                          f"      echo {{rate}} >> {at}.rate",
                          f"      cp {{exclude}} {at}.excluded",
                          *(["      cp {asked} {out}/default-logins.json"] if (gated := keys["gate"] == "default_credentials") else []),
                          f"      while [ -e {at}.hold ]; do sleep 0.02; done",
                          f"      [ ! -e {at}.fail ] || exit 1",
                          *(["      rm {out}/default-logins.json"] if gated else []),
                          f"      printf '{HEAD}\\n' > {{out}}/t.tsv",
                          f"      [ -e {at}.blank ] ||",
                          "      while IFS=: read -r x n; do printf '%s\\thttp://%s:%s\\tGET\\t/\\t\\t\\n' $x $x $n; "
                          + "done < {input} >> {out}/t.tsv",
                          f"      [ ! -e {at}.differs ] || printf 'host\\tname\\tstate\\n10.0.0.5\\tdev.acme.test\\tdiffers\\n' > {{out}}/t.tsv",
                          f"      [ ! -e {at}.login ] || printf 'host\\tpath\\tstate\\n10.0.0.5\\t/login\\tlogin\\n' > {{out}}/t.tsv",
                          ""])

    def _here(self, svc: Any) -> Any:
        """`svc` on this host, a job's working directory the pod's workspace."""
        svc, start = self.pod.adopt(svc), svc.job_start
        svc.poll = 0.02
        svc.job_start = lambda command, cwd="", **k: start(command, cwd=self.pod.workspace, **k)
        return svc

    def start(self, rt: FakeRuntime) -> Coordinator:
        c = coordinator(self.d, rt, pod=self._here(W.make_exec(EventStore(self.d), "local-pod")), **self.kw)
        c.rt.content_dir = self.content
        self.log = capture_log(c)
        SD.seed(c)
        return c

    async def killed(self, *, reap: bool = False) -> None:
        """The coordinator's process gone: its tasks end where they stand, and its lock is free. `reap`: it ended as a
        stop ends it, the pod's work reaped."""
        self.one_loop()
        works = [w.task for w in self.c.effects.works.values()]
        for t in works:
            t.cancel()
        await asyncio.gather(*works, return_exceptions=True)
        if reap:
            await self.c.reap_pod("stopped")
        self.c.close()

    def again(self, rt: FakeRuntime | None = None) -> Coordinator:
        self.c = self.start(rt or idle_runtime())
        return self.c

    @property
    def st(self) -> dict:
        return self.c.store.state

    def map(self, address: str, *ports: str, **kw: Any) -> None:
        """Host `address` mapped with `ports` ("PORT:service", or "PORT:service:product") open, as `host-ports`' run
        records it."""
        self.c.store.apply({"kind": "map.upsert_host", "host": address, "run": "host-ports", **kw, "ports": [
            {"port": int(n), "state": "open", **dict(zip(("service", "product"), named, strict=False))}
            for n, *named in (p.split(":", 2) for p in ports)]})

    def one_loop(self) -> None:
        """Drop what the end of the test's last `asyncio.run` left, a nudge and a look it cut: a run has one loop."""
        works = self.c.effects
        if works._waker is not None and works._waker.get_loop().is_closed():
            works._waker = None
        for w in {id(w): w for w in (*works._ended, *works.works.values())
                  if w.key == REAP and (w.task.get_loop().is_closed() or w.task.done() and w.task.cancelled())}.values():
            if w in works._ended:
                works._ended.remove(w)
            works._drop(w)

    def ends(self) -> str:
        """The coordinator's run to its end, and its status."""
        self.one_loop()
        return asyncio.run(self.c.run())

    async def passes(self, done: Callable[[], object], most: int = 1500) -> None:
        """Passes of the coordinator until `done()`; fails the test after `most`."""
        self.one_loop()
        for _ in range(most):
            await self.c.tick()
            if done():
                if (look := self.c.effects.works.get(REAP)) is not None:       # the end of a loop would cut it
                    await asyncio.wait({look.task})
                    await asyncio.sleep(0)
                return
        raise AssertionError(f"not reached after {most} passes: {self.runs()}\n" + "\n".join(self.log[-25:]))

    def ran(self, name: str) -> list[str]:
        """The input of each start of `name` whose job ran, its items joined by a comma, in order."""
        at = self.ws / f"{name}.ran"
        return at.read_text().split() if at.exists() else []

    def declare(self, *steps: dict) -> None:
        """The checklist `recon` declares `steps` from here on."""
        _write(self.content / "skills" / "recon" / "checklist.yaml", list(steps))

    # until lifted, `hold` keeps the jobs of `name` running, `fail` ends them with exit 1, `blank` leaves their table no
    # line, `differs` and `login` one line of that state
    def lay(self, word: str, name: str) -> None:
        (self.ws / f"{name}.{word}").touch()

    def lift(self, word: str, name: str) -> None:
        (self.ws / f"{name}.{word}").unlink()

    def runs(self) -> list[tuple[str, str, str, str]]:
        """Each `pipeline.run` record: its row, its pipeline, its subject, and its status with the exit code of an
        end."""
        return [(e["scope_item"], e["pipeline"], e.get("subject", ""),
                 e["status"] + ("" if e.get("exit") is None else f" {e['exit']}"))
                for e in self.c.store.log.events(kinds=("pipeline.run",))]

    def run(self, name: str, row: str = "10.0.0.5", subject: str = "") -> RN.Run | None:
        return RN.get(self.st, row, name, subject)

    def steps(self, id_: str, row: str = "10.0.0.5", subject: str | None = None) -> list[dict]:
        """The steps `id_` of row `row`, those on `subject` alone where it is given."""
        return [f for f in FC.of(TR.coverage_row(self.st, row))
                if (f.get("decl") or {}).get("declared") == f"recon/{id_}"
                and subject in (None, (f.get("subject") or {}).get("key", ""))]

    def standing(self, id_: str, row: str = "10.0.0.5", subject: str | None = None) -> str:
        """How the step `id_` of row `row` stands (`facets.standing`); "" while it is not opened."""
        with self.c.store.borrowed() as (st, mp):
            return next((FC.standing(st, row, f, mp) for f in self.steps(id_, row, subject)), "")

    def line(self, id_: str, row: str = "10.0.0.5", subject: str | None = None) -> str:
        """What the step's line in a brief says of its run."""
        [f] = self.steps(id_, row, subject)
        return FC.run_words(self.st, row, f)

    def sessions(self, role: str, row: str | None = None) -> list[dict]:
        """The calls of the runtime's sessions of `role`, those on `row` alone where it is given."""
        return [x for x in calls_of(self.c.rt, role) if row in (None, x["scope_item"])]

    def close(self) -> None:
        self.c.close()
        self.pod.close()
        shutil.rmtree(self.root)
