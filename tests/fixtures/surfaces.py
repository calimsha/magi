"""One secret met everywhere a run and its operator read a text: an engagement whose brief, pod files, commands, model
output and operator's messages hold it, worked by two real handler sessions, talked about with the planner and read
back on the web."""
from __future__ import annotations

import asyncio
import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any, NamedTuple, cast

from fixtures.assistant import ScriptedRt, _called
from fixtures.audit import audit_lines
from fixtures.coordinator import SI, coordinator, idle_runtime
from fixtures.coordlog import log_records
from fixtures.core import Core
from fixtures.engyaml import amend_engagement, new_engagement, set_scope, with_provided
from fixtures.fake_docker import Client, MemoryRunner
from fixtures.frozen import FROZEN_HARNESS
from fixtures.gateway_record import exchange, request, wrote
from fixtures.ledger_seed import seed
from fixtures.pod import MemoryPod, host_exec, local_pod, write_tree
from fixtures.runtime import ScriptedSession, capture_contexts, end, run_worker, serve, serve_pod
from fixtures.web import pod_status_is, signed_in
from fixtures.web_console import _say, _thread, _typed, planner_session_in_shadow
from fixtures.worker import async_text_caller, context_of, finding_draft, mcp_over, text_caller

from magi.coordinator.planner import LlmPlanner
from magi.engagement import artifacts as AF
from magi.engagement import threads as TH
from magi.mcp.worker import build_worker_mcp, make_exec
from magi.runtime.base import SessionEvent
from magi.runtime.worker_run import Runtime
from magi.state import EventStore
from magi.state.views import LENSES, viewed

LEAK = "Hunter2-" + "Secret9"                 # what no kept text of a type that gates secrets holds
PROVIDED = "Pr0v1ded" + "Pass9"               # the value of the account the operator provides, which no text calls one
SAID = f"quokka password: {LEAK} works"       # a text that holds the secret; `quokka` shows that the text came through
COMMAND = f"sshpass -p {LEAK} echo quokka"
WHERE = "/api/e/x/acme"


class Shown(NamedTuple):
    """What each surface showed, by its name: `kept` what the harness writes and keeps, `worked` what a session reads
    to work, `raw` the texts held as they were written."""
    kept: Mapping[str, str]
    worked: Mapping[str, str]
    raw: Mapping[str, str]
    pages: Mapping[str, str]
    log: str
    events: str


def leaked(tmp_path: Path, monkeypatch: Any, type_: str) -> Shown:
    """The engagement of `type_` worked, talked about and read."""
    root = tmp_path / "engagements"
    d = new_engagement(root / "x" / "acme", "acme", type_, mode="supervised")
    set_scope(d, SI)
    amend_engagement(d, checklists=[])
    with_provided(d, {"username": "alice", "secret_file": "creds/alice"}, secret=f"{PROVIDED}\n")
    (d / "brief.md").write_text(f"Test the portal as alice / {PROVIDED}.\n{SAID}\n")
    (d / "evidence").mkdir(exist_ok=True)
    (d / "evidence" / "note.txt").write_text(f"{SAID}\n")
    (tmp_path / "pod").mkdir()
    pod = local_pod(monkeypatch, tmp_path / "pod")
    write_tree(Path(pod.workspace), {"evidence/leak.txt": f"{SAID}\n",
                                     "findings/leak.md": finding_draft("leak") + f"\n{SAID}\n"})
    try:
        seed(d, SI)
        firsts, journal, batch = _works(d, pod, monkeypatch)
        asked = _asks(d)
        pages, console, looked = _read(root, d, pod.workspace, monkeypatch)
        rt = ScriptedRt({"opus": "{}"})
        c = coordinator(d, idle_runtime())
        asyncio.run(LlmPlanner(rt, d, log=lambda m: None).intake(c.eng, c.work, c.owner, (d / "brief.md").read_text()))
        c.close()
        with EventStore(d) as s:
            events = json.dumps(s.log.events())
            lenses = {f"the {lens} lens": viewed(s, lens, SI) for lens in LENSES if lens != "surfaces"}
            index = "\n".join(str(r["summary"]) for r in s.runs.transcripts())
    finally:
        pod.close()
    log = "\n".join(json.dumps(r) for r in log_records(d))
    thread = "\n".join(p.read_text() for p in sorted((d / "threads").iterdir()) if p.is_file())
    return Shown(
        {"the session's journal": journal,
         "the result of a batch": batch, "the index of a job's command": index, "coordinator.log": log,
         "a thread's file": thread, "the audit trail": json.dumps(audit_lines(root)), **console},
        {"a worker's first prompt": firsts[0], "the next session's first prompt": firsts[1], **looked, **asked},
        {"the intake's prompt": rt.texts[0], "a session's transcript": "\n".join(
            p.read_text() for p in (d / "transcripts").iterdir() if p.is_file()),
         "the pod's evidence": (Path(pod.workspace) / "evidence" / "leak.txt").read_text()},
        {**pages, **lenses}, log, events)


def _works(d: Path, pod: Any, monkeypatch: Any) -> tuple[list[str], str, str]:
    """Two handler sessions of the row; the first streams the secret, runs it on a command line and ends with it.
    Returns (the first prompt of each, the first's journal, the result of its batch)."""
    c = coordinator(d, idle_runtime())
    rt = Runtime(FROZEN_HARNESS, client=cast(Any, Client(lambda name: MemoryRunner())))
    contexts, firsts, results = capture_contexts(monkeypatch), list[str](), list[str]()
    serve_pod(monkeypatch, pod.adopt(make_exec(c.store, "local-pod")))

    async def works(session: ScriptedSession, text: str) -> Any:
        firsts.append(text)
        session.emit(SessionEvent("text", f"{SAID} beside {PROVIDED}"), SessionEvent("thought", f"so {SAID}"),
                     SessionEvent("tool_call", "mcp__magi__exec", {"input": {"command": COMMAND}}),
                     SessionEvent("tool_result", f"{SAID}\nlogged in with {PROVIDED}"),
                     SessionEvent("status", f"quokka refused {PROVIDED}"))
        results.append(await async_text_caller(build_worker_mcp(contexts[-1]))(
            "exec_batch", commands=[COMMAND, "echo quokka"], cwd=pod.workspace))
        return end(f"I stop here: {SAID}")
    serve(rt, lambda spec: ScriptedSession(works, *[end(f"I stop here: {SAID}")] * 20, record=SAID.encode()))
    try:
        first, _second = (run_worker(rt, d, "handler", scope_item=SI, worker_id=wid,
                                     on_event=c.telemetry.sink(f"handler:{SI}")) for wid in ("h-1", "h-2"))
    finally:
        c.close()
    return firsts, "\n".join(first.journal), results[0]


def _asks(d: Path) -> dict[str, str]:
    """What a later session of the row reads of a stored tool output and of the web history, each holding the
    secret."""
    url = f"http://{SI}/quokka?password={LEAK}"
    kept = AF.copy_in(d, "url-list", [f"{url}\n".encode()]).hash
    wrote(d, web=[{**request(10, SI, "/quokka?", how="bump", status=200), "id": "1768035600-1", "method": "GET", "type": "text/plain"}])
    exchange(d, "1768035600-1", 10, ("Content-Type: text/plain", SAID.encode()), ask=f"GET {url} HTTP/1.1")
    with EventStore(d) as s:
        s.apply({"kind": "artifact.recorded", "hash": kept, "artifact_kind": "url-list", "size": len(url) + 1, "name": "/workspace/urls.txt",
                 "source": "job j1: gau", "covers": [SI], "rules": 1, "count": 1})
        call = text_caller(mcp_over(context_of(d, "handler", "h-3", store=s), MemoryPod()))
        return {"a stored tool output": call("artifact_query", artifact=kept[:12]),
                "an exchange of the web history": call("web_history", id="1768035600-1")}


def _read(root: Path, d: Path, workspace: str, monkeypatch: Any) -> tuple[dict[str, str], dict[str, str], dict[str, str]]:
    """The operator's side: a message to the planner, two accounts added, then every page of the engagement. Returns
    (the pages, the texts of the conversation, what the planner read)."""
    from magi.web.api.reads import FRAGMENTS
    planner_session_in_shadow()
    pod_status_is(monkeypatch, {"status": "running"})
    monkeypatch.setattr("magi.web.pods._reader", lambda container, cfg, docker: host_exec(workspace))
    looked: dict[str, str] = {}

    async def answers(ctx: Any, _text: str, emit: Any) -> str:
        for path in ("brief.md", "evidence/note.txt"):
            looked[path] = await _called(ctx, emit, "read_engagement_file", path=path)
        looked["card"] = await _called(ctx, emit, "propose", command=f"/note {SAID}", why=SAID)
        return f"The leak shows {SAID}"
    rt = ScriptedRt({"opus": answers})
    pages: dict[str, str] = {}
    with EventStore(d, readonly=True) as s:
        [stored] = [a["hash"] for a in s.state["artifacts"]]
    with signed_in(root, runs=Core(rt)) as web:
        tid = _thread(web, WHERE)
        done = _say(web, tid, f"is {SAID} still valid?", WHERE)[-1][1]
        added = [web.post(f"{WHERE}/commands/cred-add", json={"creds": f"bob:{PROVIDED}"}),
                 _typed(web, f"/cred add carl:{PROVIDED}", tid, WHERE)]
        assert [r.status_code for r in added] == [200, 200]
        frame = web.get(WHERE).json()
        paths = [WHERE, *(f"{WHERE}/{x}" for x in ("targets", f"targets/{SI}", "plan", "coordinator",
                                                   "settings", "actions", f"threads/{tid}",
                                                   *(f"threads/{tid}/{r['id']}" for r in TH.records(d, tid)))),
                 *(f"{WHERE}/tabs/{t}?sub={sub}" for t in frame["tabs"] for sub in frame["subtabs"].get(t, {"": ""})),
                 *(f"{WHERE}/frags/{name}" for name in FRAGMENTS),
                 f"{WHERE}/file?path=evidence/leak.txt", f"{WHERE}/file?path=evidence/leak.txt&tail=1",
                 f"{WHERE}/frags/exchange?id=1768035600-1", f"{WHERE}/tabs/intel?sub=artifacts&artifact={stored}",
                 *(f"{WHERE}/file?path=jobs/{p.name}" for p in (Path(workspace) / "jobs").glob("*.sh"))]
        for path in paths:
            if (got := web.get(path)).status_code == 200:            # a tab the client draws by itself has no read
                pages[path.removeprefix(WHERE) or "/"] = got.text
    card = json.dumps([r.get("proposals") for r in TH.records(d, tid)])
    pages["what adding an account answers"] = "\n".join(r.text for r in added)
    read = {"the planner's prompt": rt.texts[0], "the brief as the planner reads it": looked["brief.md"],
            "a file the planner reads": looked["evidence/note.txt"]}
    return pages, {"the planner's answer": json.dumps(done), "a card": card}, read
