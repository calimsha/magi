"""What `Runtime.run_worker` and the one-shot turn keep: the planner's answer, the transcript copy in the engagement,
the tool calls the run metrics count and a handler's notes file."""
import asyncio
import json
from typing import Any, cast

import pytest
from fixtures.fake_docker import Client, FakeDocker, MemoryRunner
from fixtures.frozen import FROZEN_HARNESS
from fixtures.hub import served
from fixtures.lifecycle import lifecycle
from fixtures.perms import mode_of
from fixtures.pod import DirPod, local_pod, needs
from fixtures.runtime import (
    ScriptedSession,
    capture_contexts,
    crashing,
    end,
    ending,
    fake_hub,  # noqa: F401  (autouse: run_worker serves its MCP from an in-memory hub)
    fast_guard,
    guarded_runtime,
    run_planner,
    run_worker,
    runtime_over,
    serve,
    serve_pod,
    serve_script,
)
from fixtures.worker import async_text_caller, scaffolded

from magi.exec.service import ExecError
from magi.mcp import registry
from magi.mcp import worker as W
from magi.mcp.worker import WorkerContext
from magi.runtime import turnloop, worker_run
from magi.runtime.base import (
    DriverError,
    PromptResult,
    RunnerUnavailable,
    SessionEvent,
    StopReason,
    TurnRefused,
    Usage,
)
from magi.runtime.ending import Ending, TurnOutcome, Wrapup, outcome, write_back
from magi.runtime.request import Resume
from magi.runtime.worker_run import Runtime
from magi.state import EventStore
from magi.state import gate_ask as GA
from magi.state.metrics import metrics


def test_run_planner_answers_with_the_turns_text_and_raises_on_a_turn_that_gives_none(tmp_path):
    """A safeguard's refusal is `TurnRefused`, on which the caller passes the model family over;
    a timeout, an error or a rate limit is a plain DriverError."""
    d, rt = runtime_over(tmp_path, seed=False)
    serve_script(rt, end("the plan"))
    assert run_planner(rt, d) == "the plan"
    serve_script(rt, PromptResult("refusal", "", Usage(input_tokens=10), [], "refused"))
    with pytest.raises(TurnRefused, match=r"planner turn on glm ended without an answer \(refusal: refused\)"):
        run_planner(rt, d)
    others: tuple[tuple[StopReason, str], ...] = (("cancelled", "turn timeout"), ("error", "the model call failed"),
                                                  ("rate_limited", "429"))
    for stop, error in others:
        serve_script(rt, PromptResult(stop, "", Usage(input_tokens=10), [], error))
        with pytest.raises(DriverError, match=rf"planner turn on glm ended without an answer \({stop}: {error}\)") as caught:
            run_planner(rt, d)
        assert not isinstance(caught.value, TurnRefused), stop


def test_a_one_shot_turn_serves_its_contexts_tools_from_a_hub_for_the_turn(tmp_path):
    """The turn runs under its context's role, on the session it resumes, and is returned even when it was refused."""
    from magi.exec.service import ExecService
    from magi.mcp.budget import ToolBudget
    d, rt = runtime_over(tmp_path, seed=False)
    ctx = W.planner_context(EventStore(d, readonly=True), d, rt.skills, ExecService("none"), budget=ToolBudget(1),
                            on_directive=lambda name, args: "")
    seen: list[WorkerContext | None] = []

    def resumed(spec):
        def turn(session, text):
            seen.append(served(spec.mcp_url))
            return PromptResult("refusal", "", Usage(input_tokens=10), [], "refused")
        return ScriptedSession(turn, session_id=spec.resume_session_id)

    drv = serve(rt, resumed)
    sid, r = asyncio.run(rt.one_shot(d, binding_name="sonnet", system_prompt="s", text="t", role="planner", ctx=ctx,
                                     resume_session_id="s-thread"))
    assert (sid, r.stop_reason, seen) == ("s-thread", "refusal", [ctx])
    assert served(drv.opened[-1].mcp_url) is None                     # the hub served the context for the turn only
    (row,) = EventStore(d).runs.usage_summary()
    assert (row["role"], row["binding"]) == ("planner", "sonnet")


def test_every_session_end_keeps_the_pi_session_file_in_the_engagement_through_archive(tmp_path, monkeypatch):
    """After a park, refusal, crash or planner turn the session file is copied to `transcripts/`, 0600 in a 0700 dir;
    a resumed session's copy replaces the earlier one, and an archive keeps them."""
    root = tmp_path / "root"
    d, rt = runtime_over(root / "labs")
    sid, crash_sid, plan_sid = ("5f0c7a52-1d1e-4c39-9a51-6f7b3c2d9e10", "6a1d8b63-2e2f-4d4a-8b62-7a8c4d3e0f21",
                                "7b2e9c74-3f30-4e5b-9c73-8b9d5e4f1032")
    kept = d / "transcripts" / f"handler-k-{sid}.jsonl"
    serve_script(rt, session_id=sid, record=b'{"turn": 1}\n')
    monkeypatch.setattr(turnloop.TurnLoop, "run", ending("parked", session_id=sid))
    run_worker(rt, d, "handler", scope_item="10.0.0.5", worker_id="handler-k")
    assert kept.read_bytes() == b'{"turn": 1}\n'
    serve_script(rt, session_id=sid, record=b'{"turn": 1}\n{"turn": 2}\n')
    monkeypatch.setattr(turnloop.TurnLoop, "run", ending("refusal", session_id=sid))
    run_worker(rt, d, "handler", scope_item="10.0.0.5", worker_id="handler-k", resume=Resume(session_id=sid, kind="gate"))
    assert kept.read_bytes() == b'{"turn": 1}\n{"turn": 2}\n'                 # the resumed session's copy replaced it
    serve_script(rt, session_id=crash_sid, record=b'{"crashed": true}\n')
    monkeypatch.setattr(turnloop.TurnLoop, "run", crashing())
    with pytest.raises(RuntimeError):
        run_worker(rt, d, worker_id="reviewer-x")
    serve_script(rt, end("{}", input_tokens=1, output_tokens=1), session_id=plan_sid, record=b'{"planner": true}\n')
    run_planner(rt, d, system_prompt="p", text="q")
    names = {f"handler-k-{sid}.jsonl", f"reviewer-x-{crash_sid}.jsonl", f"planner-{plan_sid}.jsonl"}
    served = {n.replace(".jsonl", ".served.json") for n in names}             # what each session was started with
    assert {p.name for p in (d / "transcripts").iterdir()} == names | served          # no temp file left behind
    assert mode_of(d / "transcripts") == 0o700
    assert all(mode_of(d / "transcripts" / n) == 0o600 for n in names | served)
    plan = json.loads((d / "transcripts" / f"planner-{plan_sid}.served.json").read_text())
    assert (plan["role"], plan["binding"], plan["tools"], plan["reviews"], plan["system_prompt"]) == (
        "planner", "glm", [], [], "p")
    review = json.loads((d / "transcripts" / f"reviewer-x-{crash_sid}.served.json").read_text())
    assert review["tools"] == sorted(registry.served("reviewer")) and "reviewer" in review["system_prompt"]
    log = EventStore(d, readonly=True).log                  # the positions its calls were launched under, its limits
    assert (review["scope_at"], review["settings_at"]) == (log.last_position(W.SCOPE_KINDS),
                                                           log.last_position(W.SETTING_KINDS))
    assert review["limits"]["max_turns"] > 0 and (plan["scope_at"], plan["limits"]) == (None, None)

    dk = FakeDocker()
    arc, _note = lifecycle(root, dk).archive("labs", "e")
    assert (arc / "transcripts" / kept.name).read_bytes() == b'{"turn": 1}\n{"turn": 2}\n'
    assert {p.name for p in (arc / "transcripts").iterdir()} == names | served


@pytest.mark.parametrize("type_", ["lab", "client"])
def test_the_kept_session_copy_is_raw_on_every_type(tmp_path, monkeypatch, type_):
    """A session's copy in `transcripts/` is the backend's record as it is, a credential in it included, on a
    secret-gated type as on any other."""
    sid = "5f0c7a52-1d1e-4c39-9a51-6f7b3c2d9e10"
    record = b'{"tool": "sshpass -p ' + b"Hun" + b'ter2 ssh root@10.0.0.5"}\n'
    d = scaffolded(tmp_path / "e", type_=type_, scope_in=("10.0.0.5",))
    rt = Runtime(FROZEN_HARNESS, client=cast(Any, Client(lambda name: MemoryRunner())))
    serve_script(rt, session_id=sid, record=record)
    monkeypatch.setattr(turnloop.TurnLoop, "run", ending("parked", session_id=sid))
    run_worker(rt, d, worker_id="reviewer-k")
    assert (d / "transcripts" / f"reviewer-k-{sid}.jsonl").read_bytes() == record


@pytest.mark.parametrize(("type_", "kept"), [("lab", True), ("client", False)])
def test_what_a_session_came_to_is_kept_on_its_row_without_a_secret_where_secrets_are_gated(tmp_path, type_, kept):
    """The row keeps the last text, error, last calls and wrap-up text:
    redacted on a secret-gated engagement, as written on a lab."""
    key = "AKIA" + "ABCDEFGHIJKLMNOP"
    with EventStore(scaffolded(tmp_path / "e", type_=type_, scope_in=("10.0.0.5",))) as store:
        write_back(store, TurnOutcome(1, Ending.ERROR, f"broke at {key}", f"found {key}", "s1", None, Usage(),
                                      wrapup=Wrapup(bound=None, kept_text=f"left {key}")),
                   worker_id="handler-1", role="handler", binding="glm", scope_item="10.0.0.5", handback=None,
                   journal=[f"exec(cmd=aws configure set aws_access_key_id {key}) → ok"])
        row = store.runs.session_for_worker("handler-1") or {}
        assert (row["outcome"].count(key) == 4) is kept and (key in json.dumps(row)) is kept
        assert (came := outcome(row)) is not None and came.status == Ending.ERROR


def test_a_runner_lost_under_a_session_is_the_end_its_row_keeps(tmp_path, monkeypatch):
    """The row and the return must agree on whose fault it was, or a kill between the two writes would change it."""
    async def lost(loop, first_text):
        raise RunnerUnavailable("the runner container is gone")
    d, rt = runtime_over(tmp_path)
    serve_script(rt)
    monkeypatch.setattr(turnloop.TurnLoop, "run", lost)
    with pytest.raises(RunnerUnavailable):
        run_worker(rt, d, worker_id="reviewer-k")
    with EventStore(d) as store:
        came = outcome(store.runs.session_for_worker("reviewer-k") or {})
    assert came is not None and (came.status, came.cause) == (Ending.UNAVAILABLE, "runner")


def test_a_session_whose_transcript_cannot_be_read_ends_as_it_ended(tmp_path, monkeypatch):
    """A transcript copy that fails never fails the session: the worker's ending stands, the failure is a status
    event and no copy is written."""
    sid = "5f0c7a52-1d1e-4c39-9a51-6f7b3c2d9e10"
    d, rt = runtime_over(tmp_path)
    serve_script(rt, session_id=sid,
                 record=RunnerUnavailable(f"could not read session {sid} in magi-runner-pi: exit 1: cat: denied"))
    monkeypatch.setattr(turnloop.TurnLoop, "run", ending(Ending.PARKED, session_id=sid))
    events: list = []
    r = run_worker(rt, d, worker_id="reviewer-k", on_event=events.append)
    assert r.status == "parked"
    assert len([e for e in events if e.kind == "status" and "denied" in e.text]) == 1       # the failure is reported once
    assert not list((d / "transcripts").glob("*.jsonl"))


class _SlowClose:
    """A session whose record is written only once its close finished (pi's session file after its shutdown); a
    transcript read takes `read_delay`."""
    session_id = "s-slow"

    def __init__(self, delay: float, read_delay: float = 0.0):
        self.delay, self.read_delay, self.written, self.reads = delay, read_delay, False, 0

    async def close(self):
        await asyncio.sleep(self.delay)
        self.written = True

    async def transcript(self):
        self.reads += 1
        await asyncio.sleep(self.read_delay)
        return b'{"turn": 1}\n' if self.written else None


def _end(tmp_path, s, events=None):
    asyncio.run(worker_run._end_session(tmp_path, "handler-1", cast(Any, s),
                                        (events if events is not None else []).append, None))
    return tmp_path / "transcripts" / "handler-1-s-slow.jsonl"


def test_a_close_longer_than_the_old_wait_has_its_transcript_kept(tmp_path, monkeypatch):
    """The wait is pi's longest close (`pi.CLOSE_TIMEOUT`):
    a close that outlasts a shorter wait has no record to read."""
    from magi.runtime import pi
    assert worker_run.CLOSE_WAIT_S == pi.CLOSE_TIMEOUT > 5.0
    monkeypatch.setattr(worker_run, "CLOSE_WAIT_S", 0.005)
    assert not _end(tmp_path, _SlowClose(0.008)).exists()
    monkeypatch.setattr(worker_run, "CLOSE_WAIT_S", 0.5)
    assert _end(tmp_path, _SlowClose(0.008)).read_bytes() == b'{"turn": 1}\n'


def test_a_close_that_outlasts_the_wait_never_has_its_transcript_read_early(tmp_path, monkeypatch):
    """A close still running at the wait's end leaves the record unread (it may be partial, or not yet written) and
    says so in a status event."""
    monkeypatch.setattr(worker_run, "CLOSE_WAIT_S", 0.005)
    s, events = _SlowClose(0.05), []
    assert not _end(tmp_path, s, events).exists()
    assert s.reads == 0
    assert [e.kind for e in events] == ["status"] and "transcript not kept" in events[0].text


@pytest.mark.parametrize("cancel_at, read_delay", [(0.01, 0.0), (0.06, 0.1)])      # during the close, during the copy
def test_a_cancel_while_closing_still_keeps_the_transcript(tmp_path, cancel_at, read_delay):
    s = _SlowClose(0.05, read_delay)

    async def go():
        t = asyncio.ensure_future(worker_run._end_session(tmp_path, "handler-1", cast(Any, s), lambda e: None, None))
        await asyncio.sleep(cancel_at)
        t.cancel()
        with pytest.raises(asyncio.CancelledError):
            await t
        await asyncio.gather(*worker_run._CLOSING)

    asyncio.run(go())
    assert (tmp_path / "transcripts" / "handler-1-s-slow.jsonl").read_bytes() == b'{"turn": 1}\n'


def _serve_dir_pod(monkeypatch, tmp_path):
    """A `DirPod` over `tmp_path` as the exec service of every worker `run_worker` serves: it resolves no name, has no
    address of its own and waits 45 s on a command, as the service does; returns it."""
    pod = serve_pod(monkeypatch, DirPod(tmp_path))
    monkeypatch.setattr(pod, "soft_limit", 45.0, raising=False)
    return pod


_MISFIT = {"no_such_argument": 1}       # an argument no tool's schema takes: the call is refused before its body runs


def test_the_run_metrics_count_each_roles_tool_calls_with_those_refused_and_errored_and_the_refusals_per_tool(
        tmp_path, monkeypatch):
    """`refused_by_tool` lists the most refused tool first."""
    d, rt = runtime_over(tmp_path)
    fast_guard(rt, monkeypatch)
    pod = _serve_dir_pod(monkeypatch, tmp_path)
    ran = pod.run

    def run(command, *a, **kw):
        if command == "echo gone":
            raise ExecError("the pod is gone")
        return ran(command, *a, **kw)
    monkeypatch.setattr(pod, "run", run)
    made = capture_contexts(monkeypatch)

    async def handler(session, text):
        call = async_text_caller(W.build_worker_mcp(made[-1]))
        for n in range(5):
            assert not (await call("exec", command=f"echo {n}")).startswith(("REFUSED", "ERROR"))
        assert (await call("exec", command="echo gone")).startswith("ERROR: ")
        assert (await call("exec", command="echo x", **_MISFIT)).startswith("REFUSED: ")
        assert (await call("record_attempt", **_MISFIT)).startswith("REFUSED: ")
        await call("record_attempt", facet="login", outcome="failed", note="default credentials")
        await call("handback", summary="tried the login", coverage_verdict="clean")
        return end("handed back")

    async def scout(session, text):
        call = async_text_caller(W.build_worker_mcp(made[-1]))
        assert not (await call("skill_load", name="web-recon")).startswith(("REFUSED", "ERROR"))
        for _ in range(2):
            assert (await call("skill_load", name="web-recon", **_MISFIT)).startswith("REFUSED: ")
        await call("handback", summary="mapped")
        return end("handed back")

    async def reviewer(session, text):
        await async_text_caller(W.build_worker_mcp(made[-1]))("handback", summary="reviewed")
        return end("handed back")

    for role, step in (("handler", handler), ("scout", scout), ("reviewer", reviewer)):
        serve(rt, lambda spec, step=step: ScriptedSession(step))
        r = run_worker(rt, d, role, scope_item="10.0.0.5", worker_id=f"{role}-1")
        assert r.status == "handback", (role, r.error)
    m = metrics(EventStore(d, readonly=True))
    assert m["tool_results"] == {"handler": {"sessions": 1, "calls": 10, "refused": 2, "errored": 1},
                                 "reviewer": {"sessions": 1, "calls": 1, "refused": 0, "errored": 0},
                                 "scout": {"sessions": 1, "calls": 4, "refused": 2, "errored": 0}}
    assert m["refused_by_tool"] == [{"tool": "skill_load", "refused": 2}, {"tool": "exec", "refused": 1},
                                    {"tool": "record_attempt", "refused": 1}]


def test_a_sessions_row_holds_the_tool_calls_of_every_part_of_it_and_of_a_part_that_crashed(tmp_path, monkeypatch):
    """A resumed session keeps its row: the row holds the calls of both parts as one session's. A session whose turn
    loop crashes after a refused call leaves that call on its row."""
    d, rt, made = guarded_runtime(tmp_path, monkeypatch)

    def part(*refused: str):
        async def step(session, text):
            call = async_text_caller(W.build_worker_mcp(made[-1]))
            for tool in refused:
                assert (await call(tool, **_MISFIT)).startswith("REFUSED: ")
            await call("handback", summary="done", next_objective="go on", next_stop_condition="done")
            return end("handed back")
        return step

    for resume, refused in ((None, ("handback",)), (Resume(session_id="s-kept", kind="gate"), ("handback", "read_file"))):
        serve(rt, lambda spec, refused=refused: ScriptedSession(part(*refused), session_id="s-kept"))
        run_worker(rt, d, "handler", scope_item="10.0.0.5", worker_id="handler-k", resume=resume)

    async def crashes(self, first_text):
        await async_text_caller(W.build_worker_mcp(self.ctx))("handback", **_MISFIT)
        raise RuntimeError("driver blew up")
    monkeypatch.setattr(turnloop.TurnLoop, "run", crashes)
    serve_script(rt)
    with pytest.raises(RuntimeError, match="driver blew up"):
        run_worker(rt, d, "handler", scope_item="10.0.0.5", worker_id="handler-x")
    m = metrics(EventStore(d, readonly=True))
    assert m["tool_results"] == {"handler": {"sessions": 2, "calls": 6, "refused": 4, "errored": 0}}
    assert m["refused_by_tool"] == [{"tool": "handback", "refused": 3}, {"tool": "read_file", "refused": 1}]


def _on_local_pod(tmp_path, monkeypatch):
    """A guarded runtime whose workers' exec services drive a local pod over `tmp_path` (`fixtures.pod.local_pod`):
    (d, rt, the pod, the worker contexts it makes)."""
    d, rt = runtime_over(tmp_path)
    fast_guard(rt, monkeypatch)
    pod = local_pod(monkeypatch, tmp_path)
    built = W.make_exec
    monkeypatch.setattr(W, "make_exec", lambda *a, **kw: pod.adopt(built(*a, **kw)))
    made = capture_contexts(monkeypatch)
    return d, rt, pod, made


@needs("tmux", "sha256sum", "realpath")
def test_a_handler_session_that_ends_with_its_notes_file_as_it_found_it_is_named_in_the_next_first_message(
        tmp_path, monkeypatch):
    """Only a session that neither changed the notes file nor handed back is named; notes the harness appends count as a
    change."""
    d, rt, pod, made = _on_local_pod(tmp_path, monkeypatch)
    firsts: list[str] = []
    notes = "handlers/10.0.0.5-notes.md"

    def session(writes: bool, hands_back: bool) -> ScriptedSession:
        async def step(session, text):
            firsts.append(text)
            call = async_text_caller(W.build_worker_mcp(made[-1]))
            if writes:
                out = await call("write_file", path=notes, content=f"tried the login form in session {len(firsts)}\n")
                assert not out.startswith(("REFUSED", "ERROR")), out
            if hands_back:
                await call("handback", summary="done", next_objective="go on", next_stop_condition="done")
                return end("handed back")
            return end("still mapping")
        return ScriptedSession(step, *([] if hands_back else [end("still mapping")] * turnloop.MAX_NUDGES))

    plan = [(False, False), (False, True), (True, True), (False, False), (False, True)]
    sessions = [session(*p) for p in plan]
    serve(rt, lambda spec: sessions.pop(0))
    try:
        for n, (_, hands_back) in enumerate(plan):
            r = run_worker(rt, d, "handler", objective="map it", stop_condition="mapped", scope_item="10.0.0.5",
                           worker_id=f"handler-{n}")
            assert r.status == ("handback" if hands_back else "no_handback")
    finally:
        pod.close()
    line = f"ended without changing {notes}"
    assert [line in first for first in firsts] == [False, True, False, False, True]
    assert [bool(e.get("notes_untouched")) for e in EventStore(d).log.events(kinds=("handler.return",))] == [
        True, False, False, True, False]


@needs("tmux", "sha256sum", "realpath")
def test_an_untouched_notes_file_gets_the_handbacks_notes_and_summary_once_and_keeps_its_content(
        tmp_path, monkeypatch):
    """A file the session wrote gets nothing appended, and a failed pod write leaves the hand-back standing."""
    d, rt, pod, made = _on_local_pod(tmp_path, monkeypatch)
    notes = "handlers/10.0.0.5-notes.md"

    def session(writes: bool, broken: bool = False) -> ScriptedSession:
        async def step(session, text):
            ctx = made[-1]
            call = async_text_caller(W.build_worker_mcp(ctx))
            if writes:
                out = await call("write_file", path=notes, content="model wrote this\n")
                assert not out.startswith(("REFUSED", "ERROR")), out
            if broken:
                def boom(*a, **kw):
                    raise RuntimeError("pod write failed")
                ctx.exec.write_file = boom
            await call("handback", summary="SUMMARY-TEXT", notes="NOTES-TEXT", next_objective="go on",
                       next_stop_condition="done")
            return end("handed back")
        return ScriptedSession(step)

    def run(n: int):
        return run_worker(rt, d, "handler", objective="map it", stop_condition="mapped", scope_item="10.0.0.5",
                          worker_id=f"handler-n{n}")

    try:
        sessions = [session(False), session(True), session(False)]
        serve(rt, lambda spec: sessions.pop(0))
        assert run(0).status == "handback"          # file absent: made from the hand-back
        assert run(1).status == "handback"          # the model wrote it: left as it wrote it
        assert run(2).status == "handback"          # untouched: appended after the model's text
        sessions[:] = [session(False, broken=True)]
        assert run(3).status == "handback"          # the pod write fails: the session stands
        final = made[-1].exec.read_file(notes, limit=1000)
    finally:
        pod.close()
    assert "model wrote this" in final
    assert final.count("magi-handback-notes handler-n2 ") == 1
    assert "NOTES-TEXT" in final and "SUMMARY-TEXT" in final
    assert "magi-handback-notes handler-n3 " not in final
    assert "magi-handback-notes handler-n1 " not in final
    # the file is behind only where nothing reached it: the failed append
    assert [bool(e.get("notes_untouched")) for e in EventStore(d).log.events(kinds=("handler.return",))] == [
        False, False, False, True]


@needs("tmux", "sha256sum", "realpath")
@pytest.mark.parametrize("waits", [False, True])
def test_a_wrap_up_turns_kept_text_reaches_an_untouched_notes_file(tmp_path, monkeypatch, waits):
    """The kept text is also on the return's wrap-up record,
    and reaches the file when the session waits for another row."""
    d, rt, pod, made = _on_local_pod(tmp_path, monkeypatch)
    notes = "handlers/10.0.0.5-notes.md"
    rt.cfg["roles"]["handler"]["context_retire_tokens"] = 1000

    def step(session, text):
        if waits:
            gate = GA.gate("noise", "10.0.0.5#auth", "sweep", burst=["/login"])
            made[-1].store.apply(gate, actor="coordinator")
            made[-1].waits_for(gate)
        session.emit(SessionEvent("usage", "", {"used": 50_000, "size": 200_000}))
        return end("first turn without a hand-back")

    def wrap(session, text):
        return end("WRAPUP-KEPT-TEXT")

    try:
        serve(rt, lambda spec: ScriptedSession(step, wrap))
        run_worker(rt, d, "handler", objective="map it", stop_condition="mapped", scope_item="10.0.0.5",
                   worker_id="handler-wrap")
    finally:
        pod.close()
    ret = EventStore(d).log.events(kinds=("handler.return",))[-1]
    assert ret["wrapup"]["kept_text"] == "WRAPUP-KEPT-TEXT"
    assert (ret["ending"], ret.get("waiting_on")) == (("handback", {"burst": ["/login"]}) if waits else ("retired", None))
    body = made[-1].exec.read_file(notes, limit=1000)
    assert "WRAPUP-KEPT-TEXT" in body


@needs("tmux", "sha256sum", "realpath")
def test_each_distinct_handback_of_a_resumed_handler_session_reaches_the_notes_file_once(tmp_path, monkeypatch):
    """A resumed session keeps its worker id: each distinct hand-back gets its own section, a repeated one none."""
    d, rt, pod, made = _on_local_pod(tmp_path, monkeypatch)
    notes = "handlers/10.0.0.5-notes.md"
    own = "# 10.0.0.5\nwritten by hand\n"

    def session(notes_text: str | None, writes: str | None = None) -> ScriptedSession:
        async def step(session, text):
            call = async_text_caller(W.build_worker_mcp(made[-1]))
            if writes is not None:
                out = await call("write_file", path=notes, content=writes)
                assert not out.startswith(("REFUSED", "ERROR")), out
            await call("handback", summary="done", notes=notes_text, next_objective="go on", next_stop_condition="done")
            return end("handed back")
        return ScriptedSession(step, session_id="s-resumed")

    sessions = [session("seed", writes=own), session("FIRST-TEXT"), session("SECOND-TEXT"), session("SECOND-TEXT")]
    serve(rt, lambda spec: sessions.pop(0))
    try:
        assert run_worker(rt, d, "handler", objective="map it", stop_condition="mapped", scope_item="10.0.0.5",
                          worker_id="handler-w").status == "handback"
        texts = []
        for n in range(3):
            r = run_worker(rt, d, "handler", objective="map it", stop_condition="mapped", scope_item="10.0.0.5",
                           worker_id="handler-r",
                           resume=Resume(session_id="s-resumed", kind="continue") if n else None)
            assert r.status == "handback"
            texts.append(made[-1].exec.read_file(notes, limit=10**6))
    finally:
        pod.close()
    first, second, replayed = texts
    assert first.startswith(own) and first.count("FIRST-TEXT") == 1
    assert second.startswith(first) and second.count("SECOND-TEXT") == 1
    assert second.count("magi-handback-notes handler-r ") == 2      # one per distinct hand-back
    assert replayed == second
    assert [bool(e.get("notes_untouched")) for e in EventStore(d).log.events(kinds=("handler.return",))] == [
        False, False, False, False]


@needs("tmux", "sha256sum", "realpath")
def test_a_notes_file_that_keeps_a_handbacks_marker_without_its_section_gets_the_section_again(tmp_path, monkeypatch):
    """A marker whose text another session removed does not count as holding that hand-back."""
    d, rt, pod, made = _on_local_pod(tmp_path, monkeypatch)
    notes = "handlers/10.0.0.5-notes.md"

    def session(sid: str, *, strips: bool = False) -> ScriptedSession:
        async def step(session, text):
            ctx = made[-1]
            call = async_text_caller(W.build_worker_mcp(ctx))
            if strips:
                kept = "".join(ln for ln in ctx.exec.read_file(notes, limit=10**6).splitlines(keepends=True)
                               if ln.startswith("<!--"))
                out = await call("write_file", path=notes, content=f"{kept}rewritten by another session\n")
                assert not out.startswith(("REFUSED", "ERROR")), out
            await call("handback", summary="done", notes="KEEP-TEXT", next_objective="go on", next_stop_condition="done")
            return end("handed back")
        return ScriptedSession(step, session_id=sid)

    sessions = [session("s-m"), session("s-x", strips=True), session("s-m")]
    serve(rt, lambda spec: sessions.pop(0))
    texts = []
    try:
        for wid, resume in (("handler-m", None), ("handler-x", None), ("handler-m", "s-m")):
            r = run_worker(rt, d, "handler", objective="map it", stop_condition="mapped", scope_item="10.0.0.5",
                           worker_id=wid, resume=Resume(session_id=resume, kind="continue") if resume else None)
            assert r.status == "handback"
            texts.append(made[-1].exec.read_file(notes, limit=10**6))
    finally:
        pod.close()
    appended, stripped, final = texts
    section = appended[appended.index("<!-- magi-handback-notes handler-m "):]
    assert "KEEP-TEXT" in section and "KEEP-TEXT" not in stripped and section.splitlines()[0] in stripped
    assert final.startswith(stripped) and final.endswith(section) and final.count("KEEP-TEXT") == 1
    assert [bool(e.get("notes_untouched")) for e in EventStore(d).log.events(kinds=("handler.return",))] == [
        False, False, False]
