"""Cut-and-tick (`fixtures.coordinator.tick_at`): a coordinator restarted on a ledger, between passes or cut where the
live one took a pass, writes what the live one wrote. The passes compared are those of `test_inbox.Run`."""
from __future__ import annotations

import asyncio
import shutil
import sqlite3
from collections.abc import Callable
from contextlib import ExitStack, closing
from pathlib import Path
from typing import NamedTuple
from unittest.mock import patch

import pytest
from fixtures.coordinator import (
    DELIV,
    SI,
    FakePlanner,
    FakeRuntime,
    Script,
    _clean_handler,
    code_audit,
    handback,
    handed_back,
    idle_runtime,
    in_turn,
    lab,
    own_cfg,
    result_reads,
    run_to_end,
    scope_values,
    tick_at,
    verdict,
    written,
)
from fixtures.ledger_seed import audited
from fixtures.pod import KeptFiles
from test_inbox import Run

from magi.coordinator import gates as G
from magi.coordinator.loop import Coordinator
from magi.runtime.base import Usage
from magi.state import EventStore
from magi.state.store import DB_NAME


def _pass(c: Coordinator) -> list[str | None]:
    """The pass compared: the gate pass with every row's turn taken, so it starts no session, then what each handler
    row's session reads at a tool result."""
    with ExitStack() as turns:
        for r in c.store.state["coverage"]:
            turns.enter_context(in_turn(c, r["scope_item"]))
        asyncio.run(G.process_gates(c))
    return [result_reads(c, h["scope_item"])() for h in c.store.state.get("handlers") or []]


DECIDED = ("kind", "scope_item", "objective", "resume", "reason", "begins", "status", "ending", "coverage_verdict",
           "verdict", "next_objective", "asked", "port", "deliverable", "category", "text", "state", "tracks", "gate_kind", "ask",
           "next_step", "draft", "draft_sha", "review", "revise", "set_aside", "cleanup", "goal", "facets")
# what a run's start writes before its first pass: the run before's end, what runs it, the preflight's
STARTS = {"run.end", "run.start", "journal"}
# what a start gives back of the run that died before that pass would: compared apart
GIVEN_BACK = ("helper.return", "listener.release")
DRAFTS = [f"/workspace/findings/{SI}-{name}.md" for name in ("weak-config", "open-share")]
FILES = {**DELIV, **{d: f"# {d}\nGET /{n}\n" for n, d in enumerate(DRAFTS)}}
ROOM = Usage(input_tokens=10, output_tokens=1, context_used=1_000, context_size=200_000)


def _found(si: str, *drafts: str) -> list[dict]:
    return [{"kind": "finding.add", "title": Path(d).stem, "severity": "low", "draft": d, "artifact": d, "scope_item": si,
             "root_cause": Path(d).stem.rsplit("-", 1)[-1]} for d in drafts]


def _host(d: Path) -> Script:
    def script(role: str, call: dict) -> dict:
        if role == "reviewer" and call["review_copies"]:
            judged = {e["draft_sha"] for e in _log(d, "finding.review")}
            return {"verdicts": [verdict(k, "accept" if judged or "share" in k else "revise", "name the request")
                                 for k in call["review_copies"]]}
        if role != "handler":
            return _clean_handler(role, call)
        if call["set_aside"] == "revise":
            return handback("revised", drafts_pending=DRAFTS[:1], coverage_verdict="n/a")
        if any(e["kind"] == "gate.decide" for e in _log(d)):
            return handback("done", coverage_verdict="clean", drafts_pending=DRAFTS, emit=_found(SI, *DRAFTS))
        if call["objective"].startswith("work the web"):
            return {"status": "parked", "gate": ("state-change", "write a marker file on the target")}
        return handback("mapped", next_objective="work the web", next_stop_condition="done", emit=[
            {"kind": "helper.spawn", "role": "scout", "scope_item": SI, "asked": {"task": "sweep"}},
            {"kind": "listener.alloc", "port": 443, "handler": SI, "purpose": "shell"}]) | {"usage": ROOM}
    return script


def _finished(d: Path) -> Script:
    """The operator finishes the engagement while the first stage runs: the stage it names never starts."""
    def script(role: str, call: dict) -> dict:
        if role != "handler":
            return _clean_handler(role, call)
        if not _log(d, "finish"):
            EventStore(d).apply({"kind": "finish", "note": "the test window ended"}, actor="operator")
        return handback("mapped", next_objective="work the web", next_stop_condition="done")
    return script


def _cleaned(d: Path) -> Script:
    """A row that leaves a shell on an engagement that removes its cleanup: a cleanup stage removes it."""
    def script(role: str, call: dict) -> dict:
        if role != "handler":
            return _clean_handler(role, call)
        if call["set_aside"] == "cleanup":
            return handback("removed", coverage_verdict="n/a", emit=[
                {"kind": "cleanup.set", "id": "cl-1", "status": "resolved", "note": "the process is gone"}])
        return handback("covered", coverage_verdict="clean", emit=[
            {"kind": "cleanup.add", "what": "kiosk reverse shell", "where": SI, "cleanup_kind": "c2-session",
             "removal": "kill -9 3416"}])
    return script


def _consolidated(d: Path) -> Script:
    return _clean_handler


def _repository(tmp_path: Path) -> Path:
    d = code_audit(tmp_path, mode="auto")
    [repo] = scope_values(d)
    with closing(handed_back(d, repo, drafts=0)) as s:
        for f in _found(repo, *(x.replace(SI, "app") for x in DRAFTS)):
            s.apply(f)
            s.apply({"kind": "finding.review", "id": s.state["findings"][-1]["id"], "verdict": "accept"})
        s.apply({"kind": "coverage.close", "scope_item": repo, "state": "covered", "verdict": "clean"}, actor="coordinator")
    return d


def _landed(tmp_path: Path) -> Path:
    """A repository whose landing proposes two audit surfaces, none of them opened."""
    d = code_audit(tmp_path, mode="auto")
    [repo] = scope_values(d)
    with EventStore(d) as s:
        audited(s, repo)
        s.apply({"kind": "map.upsert_component", "component": "src", "scope_item": repo})
        s.apply({"kind": "coverage.scouted", "scope_item": repo,
                 "proposed": {"sql-injection-sinks": "sql sinks: 3", "path-handling": "path sinks: 2"}}, actor="coordinator")
    return d


class Flow(NamedTuple):
    lab: Callable[[Path], Path]
    script: Callable[[Path], Script]
    wrote: set[str]                      # kinds the live run writes, so that the flow is the one named


FLOWS = {
    "host": Flow(lab, _host, {"helper.return", "listener.alloc", "gate.decide", "finding.review", "finding.promote"}),
    "finish": Flow(lab, _finished, {"finish"}),
    "surfaces": Flow(_landed, lambda d: _clean_handler, {"coverage.tracks"}),
    "cleanup": Flow(lambda p: lab(p, type_="client", mode="auto"), _cleaned, {"cleanup.set"}),
    "consolidation": Flow(_repository, _consolidated, {"handler.spawn"}),
}


def _log(d: Path, *kinds: str) -> list[dict]:
    with EventStore(d) as s:
        return s.log.events(kinds=kinds or None)


def _after(d: Path, seq: int) -> list[dict]:
    return [{k: e[k] for k in DECIDED if k in e} for e in _log(d) if e["seq"] > seq and e["kind"] not in GIVEN_BACK]


@pytest.mark.security
@pytest.mark.parametrize("name", FLOWS)
def test_a_run_restarted_where_a_pass_began_with_nothing_running_writes_what_the_live_run_wrote_from_there(tmp_path, name):
    """The restart's own start writes decide nothing; what it gives back of the dead run is compared apart."""
    flow = FLOWS[name]
    d = flow.lab(tmp_path)
    cuts: list[tuple[Path, int]] = []
    tick = Coordinator.tick

    async def ticked(self: Coordinator) -> str:
        if not self.effects.works:
            dest = tmp_path / f"cut{len(cuts)}"
            shutil.copytree(d, dest, ignore=shutil.ignore_patterns(f"{DB_NAME}*"))
            with closing(sqlite3.connect(f"file:{d / DB_NAME}?mode=ro", uri=True)) as live, \
                    closing(sqlite3.connect(dest / DB_NAME)) as left:
                live.backup(left)
            cuts.append((dest, self.store.state["last_seq"]))
        return await tick(self)

    with patch.object(Coordinator, "tick", ticked):
        assert run_to_end(d, FakeRuntime(flow.script(d)), KeptFiles(d, FILES)) == "done"
    assert flow.wrote <= {e["kind"] for e in _log(d)}
    for dest, at in cuts:
        assert run_to_end(dest, FakeRuntime(flow.script(dest)), KeptFiles(dest, FILES)) == "done"
        again, live = _after(dest, at), _after(d, at)
        started = len(again) - len(live)
        assert again[started:] == live, at
        assert {e["kind"] for e in again[:started]} <= STARTS, at
        assert [(e["kind"], e.get("port")) for e in _log(dest, *GIVEN_BACK)] == [
            (e["kind"], e.get("port")) for e in _log(d, *GIVEN_BACK)], at
    assert len(cuts) > 1


def test_a_pass_taken_at_a_cut_is_the_pass_the_live_run_took_there(tmp_path):
    """No cursor write fails here: a restart forgets which items a failed write leaves to be shown marked repeated
    (`coordinator/inbox.py`), a stated limit."""
    kinds: set[str] = set()
    for seed_ in range(1, 9):
        run = Run(tmp_path / f"live{seed_}", seed_, tick=_pass, fails=0)
        took = [(s.at, written(s.wrote, s.at), s.info) for s in (run.step() for _ in range(80)) if s.act == "tick"]
        run.close()
        for n, (at, wrote, info) in enumerate(took):
            kinds |= {"told" if e.get("told") else e["kind"] for e in wrote}
            rt = idle_runtime()
            own_cfg(rt).setdefault("coordinator", {})["planner_session"] = info["directs"]
            tick = tick_at(run.dir, tmp_path / f"cut{seed_}-{n}", at, _pass, rt, planner=FakePlanner())
            assert (tick.wrote, tick.said) == (wrote, info["said"]), (seed_, at)
    assert {"gate.decide", "told", "gate.close", "session.read"} <= kinds
