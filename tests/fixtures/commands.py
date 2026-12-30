"""The operator's commands run on each surface they have (console, CLI, API) with the pods and the runs replaced, and
what a command changed, to compare the surfaces by."""
import re
import types
from pathlib import Path
from typing import Any, cast

import pytest
from fastapi.testclient import TestClient as _AnyClient
from fixtures.engyaml import doc_of, edit_doc
from fixtures.heartbeat import live_heartbeat
from fixtures.ledger_seed import REPO
from fixtures.pod import PODS, FakePods
from fixtures.registries import acme
from fixtures.web import command, pod_status_is, signed_in
from typer.testing import CliRunner

from magi.cli.main import app as cli
from magi.commands import REGISTRY
from magi.commands import lifecycle as L
from magi.commands.core import Command, Ctx
from magi.commands.runs import RunManager
from magi.state import EventStore
from magi.state import kinds as K
from magi.web import pods as web_pods

SURFACES = ("console", "cli", "api")
STARTS: list[dict] = []


def run_with(cmd: Command, ctx: Ctx, **kw: Any) -> str:
    """What the operator is told of `cmd` run in `ctx` with the arguments `kw`."""
    return cmd.run(ctx, cast(Any, cmd.args)(**kw))


def _live(d: Path) -> None:
    live_heartbeat(d, "running", running=("10.0.0.5",))


def operator_ctx(d: Path, s: EventStore) -> Ctx:
    """The operator's command context on ledger `s` of engagement `d`, with no run live."""
    return Ctx(root=d.parent, eng_dir=d, source="cli", runs=RunManager(), cfg=dict, docker=lambda: None, _store=s)


def _apply(*events):
    """A setup that records `events` in order: the operator's where the kinds table lets him record the kind, but for
    those of `_TRACKED`, else the writer's the suite picks (`fixtures.writers`)."""
    def setup(d: Path) -> None:
        s = EventStore(d)
        for e in events:
            s.apply(e, actor="operator" if K.OPERATOR in K.KINDS[e["kind"]].writers and e not in _TRACKED else None)
        s.close()
    return setup


# a repository with two audit surfaces (a row command on a repository fans out to its surfaces)
SURFACES_OF = ("auth-session", "file-acl")
_TRACKED = ({"kind": "scope.add", "section": "in", "entry_kind": "repo", "value": REPO, "source": "engagement.yaml"},
            {"kind": "coverage.seed", "items": [REPO]},
            {"kind": "coverage.tracks", "scope_item": REPO, "tracks": list(SURFACES_OF)})


def _tracks_on(d: Path) -> None:
    """A setup: tracks on, and a repository cut into its surfaces."""
    with edit_doc(d) as doc:
        doc["tracks"] = True
    _apply(*_TRACKED)(d)


def launches(monkeypatch) -> list[str]:
    """The engagements for which a registry start would have launched `magi run`; none is launched. The pod reads as
    running."""
    started: list[str] = []

    def start(self, eng_dir, **_kw):
        started.append(Path(eng_dir).name)
        return type("Run", (), {"pid": 4242})()
    monkeypatch.setattr(RunManager, "start", start)
    pod_status_is(monkeypatch, {"status": "running"})
    return started


@pytest.fixture
def fakes(monkeypatch):
    from magi.commands import pods

    def start(self, eng_dir, **kw):
        STARTS.append({"eng": Path(eng_dir).name, **kw})
        return types.SimpleNamespace(pid=4242)
    STARTS.clear()
    PODS.clear()
    monkeypatch.setattr(RunManager, "start", start)
    monkeypatch.setattr(web_pods, "AgentPods", FakePods)
    monkeypatch.setattr(pods, "HostPods", FakePods)
    monkeypatch.setattr(FakePods, "status_of", "absent")
    monkeypatch.setattr(FakePods, "blocked_why", "")
    monkeypatch.setattr(L, "prune_owned", lambda *_a, **_k: "")
    monkeypatch.setattr(L, "purge_pod", lambda *_a, **_k: "; pod purged")
    acme().install(monkeypatch)
    return monkeypatch


def _invoke(surface: str, root: Path, d: Path, slug: str, line: str, args: list[str], form: dict) -> tuple[bool, str]:
    """Run one command on one surface: (ok, what the operator is told). A run that did only half of what it was asked
    is not ok. A tuple in `form` is an uploaded file."""
    cmd = REGISTRY[slug]
    if surface == "cli":
        extra = ["--root", str(root)] if cmd.root else ["-d", str(d)]
        res = CliRunner().invoke(cli, [*args, *extra])
        return res.exit_code == 0, (res.stdout if res.exit_code == 0 else res.output).strip().removeprefix("magi: REFUSED: ")
    c = signed_in(root)
    at = "/api/e/labs/other" if cmd.root else f"/api/e/{d.parent.name}/{d.name}"      # a root command's console is labs/other's
    if surface == "api":
        files = {k: v for k, v in form.items() if isinstance(v, tuple)}
        data = {k: v for k, v in form.items() if k not in files}
        path = f"/api/commands/{slug}" if cmd.root else f"{at}/commands/{slug}"
        out = (c.post(path, data=data, files=files) if files else c.post(path, json=data)).json()
        return out["ok"] and not out.get("incomplete"), (out.get("message") or out["error"]).removeprefix("refused: ")
    out = c.post(f"{at}/console", json={"text": line}).json()
    return out["ok"], out["message"].removeprefix("refused: ")


def _effects(root: Path, d: Path, after: int) -> dict:
    """What a command changed: ledger events past `after`, coordinator.cmd, files, and calls to the fake runs and
    pods. What differs between surfaces or by the clock is left out."""
    live = d if d.exists() else None
    events = None
    if live is not None:
        s = EventStore(live)
        events = [{k: v for k, v in e.items() if k not in ("seq", "ts", "source", "dir")} for e in s.log.events(after)]
        s.close()
    cmd = (d / "coordinator.cmd").read_text() if (d / "coordinator.cmd").exists() else ""
    arc = sorted(re.sub(r"@\d{8}T\d{6}Z", "@STAMP", f"{p.parent.name}/{p.name}") for p in (root / "_archive").glob("*/*"))
    kept = sorted(p.name for p in d.iterdir()) if live else None
    engs = {f"{p.parent.name}/{p.name}": doc_of(p) for p in root.glob("[!_]*/*")}
    return {"events": events, "cmd": cmd, "archive": arc, "files": kept, "starts": list(STARTS), "pods": list(PODS),
            "engagements": engs}


# ---------------------------------------------------------------- the declared scope, rules, settings and credentials
def _cmd(c: _AnyClient, slug: str, **args) -> dict:
    """The command endpoint's JSON for `slug` on labs/box1, with the HTTP `status` it came with."""
    r = command(c, slug, **args)
    return {**r.json(), "status": r.status_code}
