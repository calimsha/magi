"""`Runtime.run_worker` around the session: the spec, the control, the system prompt and first message it opens with,
a handler's notes carried to its next session and the refusals before a session exists."""
import asyncio
import json
from types import SimpleNamespace
from typing import Any, cast

import pytest
from fixtures.engyaml import with_provided
from fixtures.fake_docker import Client, MemoryRunner
from fixtures.frozen import FROZEN_HARNESS, frozen_cfg
from fixtures.hub import FakeHub
from fixtures.ledger_seed import seed
from fixtures.runtime import (
    ScriptedSession,
    bare_runtime,
    end,
    ending,
    fake_hub,  # noqa: F401  (autouse: run_worker serves its MCP from an in-memory hub)
    fast_guard,
    guarded_runtime,
    run_worker,
    runtime_over,
    serve,
    serve_script,
    worker_call,
)
from fixtures.worker import async_caller, async_text_caller, scaffolded

from magi.engagement.loader import sync_ledger
from magi.mcp import registry
from magi.mcp import worker as W
from magi.runtime import turnloop, worker_run
from magi.runtime.base import DriverError
from magi.runtime.control import WorkerControl
from magi.runtime.ending import Ending
from magi.runtime.prompt import SCOUT_LIST
from magi.runtime.worker_run import Runtime
from magi.state import EventStore, Refused
from magi.state.models import NOTES_MAX


def test_make_spec_gives_the_workers_directory_under_the_work_root_and_the_binding_thinking():
    rt = bare_runtime()   # make_spec never reaches Docker
    for name in ("opus", "glm-oc"):
        b = rt.binding(name)
        spec = rt.make_spec(b, rt.runner(b), worker_id="w-1", role="handler", system_prompt="x", mcp_url=None)
        assert (spec.cwd, spec.model, spec.thinking) == ("/home/runner/work/w-1", b["model"], b["thinking"]), name
    b = rt.binding("opus")
    assert rt.make_spec(b, rt.runner(b), worker_id="w", role="planner", system_prompt="x", mcp_url=None, thinking="low").thinking == "low"
    assert rt.make_spec(b, rt.runner(b), worker_id="w", role="planner", system_prompt="x", mcp_url=None, thinking=None).thinking is None


def test_a_handler_session_on_a_container_row_admitted_by_inventory_is_refused_before_its_first_prompt(
        tmp_path, monkeypatch):
    """Under inventory admission the store refuses a handler's spawn on a `domain` row, so no prompt reaches
    the session; a host row of the same engagement gets one."""
    d = scaffolded(tmp_path / "e", type_="client", admission="inventory", scope={
        "in": [{"kind": "domain", "value": "acme.test"}, {"kind": "host", "value": "10.0.0.5"}]})
    with EventStore(d) as store:
        sync_ledger(d, store, cfg=frozen_cfg())
        seed(store, "acme.test", "10.0.0.5")
    rt = Runtime(FROZEN_HARNESS, client=cast(Any, Client(lambda name: MemoryRunner())))
    serve_script(rt)
    firsts: list[str] = []
    monkeypatch.setattr(turnloop.TurnLoop, "run", ending(Ending.PARKED, firsts=firsts))
    with pytest.raises(Refused):
        run_worker(rt, d, "handler", scope_item="acme.test")
    with EventStore(d) as store:
        assert firsts == [] and store.state["handlers"] == [] and store.log.events(kinds=("handler.spawn",)) == []
    run_worker(rt, d, "handler", scope_item="10.0.0.5")
    assert len(firsts) == 1 and [h["scope_item"] for h in EventStore(d).state["handlers"]] == ["10.0.0.5"]


def test_a_stop_read_while_a_session_starts_opens_no_backend(tmp_path, monkeypatch):
    """`stopping` is read once the hub is ready: a stop that came while it started ends the session not started."""
    d, rt = runtime_over(tmp_path)
    fast_guard(rt, monkeypatch)
    mounting, mount = asyncio.Event(), asyncio.Event()

    class SlowHub(FakeHub):
        async def mount(self) -> None:
            mounting.set()
            await mount.wait()
            await super().mount()

    monkeypatch.setattr(worker_run, "WorkerHub", SlowHub)
    drv = serve(rt, lambda spec: ScriptedSession(end("done"), end("done"), end("done")))
    stopped: list[bool] = []

    async def stop_while_starting():
        task = asyncio.ensure_future(worker_call(rt, d, "scout", scope_item="10.0.0.5",
                                                 stopping=lambda: bool(stopped)))
        await asyncio.wait_for(mounting.wait(), 10)
        stopped.append(True)
        mount.set()
        return await asyncio.wait_for(task, 10)

    r = asyncio.run(stop_while_starting())
    assert r.status is Ending.NOT_STARTED and drv.opened == [] and EventStore(d).runs.sessions() == []
    monkeypatch.setattr(worker_run, "WorkerHub", FakeHub)
    run_worker(rt, d, "scout", scope_item="10.0.0.5", stopping=lambda: False)
    assert len(drv.opened) == len(EventStore(d).runs.sessions()) == 1


def test_a_fresh_worker_runs_as_an_id_no_sessions_row_holds(tmp_path, monkeypatch):
    """An id a sessions row already holds is drawn again, so no session writes over another worker's row."""
    d, rt = runtime_over(tmp_path)
    fast_guard(rt, monkeypatch)
    EventStore(d).runs.upsert_session(worker_id="handler-aaaaaa", role="handler", binding="glm", session_id="s-old",
                                      status="done", scope_item="10.0.0.5")
    draws = iter(("aaaaaa", "bbbbbb"))
    monkeypatch.setattr(worker_run, "secrets", SimpleNamespace(token_hex=lambda n: next(draws)))
    serve(rt, lambda spec: ScriptedSession(end("done"), end("done"), end("done")))
    run_worker(rt, d, "handler", scope_item="10.0.0.5")
    st = EventStore(d)
    assert [e["worker_id"] for e in st.log.events(kinds=("handler.spawn",))] == ["worker:handler-bbbbbb"]
    assert (old := st.runs.session_for_worker("handler-aaaaaa")) is not None and old["session_id"] == "s-old"


# ---------------------------------------------------------------- the control and what a session carries on
@pytest.mark.parametrize("opens", [True, False])
def test_run_worker_attaches_the_control_before_the_session_opens_and_detaches_it_at_the_end(tmp_path, monkeypatch,
                                                                                           opens):
    """While the session opens, status and a budget extension already work; a failed open or an early refusal ends the
    control with the error."""
    d, rt = runtime_over(tmp_path, seed=False)
    fast_guard(rt, monkeypatch)
    control = WorkerControl()
    opening, release = asyncio.Event(), asyncio.Event()
    s = ScriptedSession(lambda session, text: session.until_cancel(), end("ok"), end("ok"), end("ok"))

    async def open_session(spec):
        opening.set()
        await release.wait()
        if not opens:
            raise RuntimeError("the runner refused the session")
        return s

    serve(rt, open_session)

    async def go():
        task = asyncio.ensure_future(worker_call(rt, d, worker_id="reviewer-ctl", control=control))
        await opening.wait()
        st = control.status()
        budget = st["max_tool_calls"]
        assert st["running"] and budget is not None and "error" not in st
        assert control.extend_budget(5) == budget + 5
        release.set()
        if opens:
            await s.started.wait()
            assert control.status()["running"] and control.status()["turn_no"] == 1
            assert control.interrupt("check the diff again", "steer")
        return await task

    if opens:
        r = asyncio.run(go())
        assert r.status == "no_handback" and not r.retired
        assert control.done and not control.status()["running"]
        return
    with pytest.raises(RuntimeError, match="refused the session"):
        asyncio.run(go())
    st = control.status()
    assert control.done and not st["running"] and st["error"] == "RuntimeError: the runner refused the session"
    assert not control.retire("too late")

    early = WorkerControl()
    with pytest.raises(DriverError, match="scope-item"):
        run_worker(rt, d, "handler", control=early)
    assert early.done and "--scope-item" in (early.status()["error"] or "")


def test_a_sessions_system_prompt_is_the_one_of_the_assignment_its_request_names(tmp_path, monkeypatch):
    d, rt, _made = guarded_runtime(tmp_path, monkeypatch)
    prompts: list[str] = []

    def opened(spec):
        prompts.append(spec.system_prompt)
        return ScriptedSession(end("ok"), end("ok"), end("ok"))
    serve(rt, opened)
    run_worker(rt, d, "scout", assignment=SCOUT_LIST, scope_item="10.0.0.5")
    assert "a list or a range.**" in prompts[0] and "the first look at a host.**" not in prompts[0]


def test_run_worker_extends_a_screen_session_from_its_role_config_and_logs_the_extension(tmp_path, monkeypatch):
    """The frozen config gives screen 60 tool calls and 50 more per extension:
    a call past the cap after a new port passes."""
    d, rt, made = guarded_runtime(tmp_path, monkeypatch)
    seen: list[str] = []

    async def works_past_the_cap(session, text):
        ctx = made[0]
        call = async_text_caller(W.build_worker_mcp(ctx))
        for _ in range(59):                                        # one call short of the cap
            ctx.budget.charge(registry.TOOLS["exec"])
        seen.append(await call("record_map", hosts=[{"host": "10.0.0.5", "ports": ["8080/tcp:http"]}]))
        seen.append(await call("skill_load", name="web-recon"))
        await asyncio.sleep(0.05)                                  # the guard polls meanwhile
        return end("ok")

    s = ScriptedSession(works_past_the_cap, end("ok"), end("ok"))
    serve(rt, lambda spec: s)
    events: list = []
    control = WorkerControl()
    r = run_worker(rt, d, "screen", binding="opus", scope_item="10.0.0.5", worker_id="screen-x", control=control,
                   on_event=events.append)
    assert not seen[1].startswith("REFUSED") and s.cancels == 0 and r.status == "no_handback" and not r.retired
    assert made[0].budget.cap == 110                               # 60 + the role's extend_calls 50
    [extension] = control.status()["budget_extensions"]
    assert any(e.kind == "status" and e.text.startswith(extension.split(":")[0]) for e in events)


def test_a_reviewer_session_is_given_the_files_its_verdict_takes(tmp_path, monkeypatch):
    """`ReviewPart.reviews` reaches the session's context and its served record,
    which a replay reads instead of the prompt."""
    d, rt, made = guarded_runtime(tmp_path, monkeypatch)
    serve_script(rt, end("reviewed"), end("reviewed"), end("reviewed"))
    run_worker(rt, d, "reviewer", reviews=frozenset({"findings/10.0.0.5-y.md", "findings/10.0.0.5-x.md"}))
    assert made[0].reviews == frozenset({"findings/10.0.0.5-y.md", "findings/10.0.0.5-x.md"})
    (kept,) = (d / "transcripts").glob("reviewer-*.served.json")
    assert json.loads(kept.read_text())["reviews"] == ["findings/10.0.0.5-x.md", "findings/10.0.0.5-y.md"]


def _with_repository_row(tmp_path, monkeypatch):
    """A guarded runtime over a lab whose scope and coverage also hold a repository row: (d, rt, the repository)."""
    d, rt = runtime_over(tmp_path)
    fast_guard(rt, monkeypatch)
    repo = "https://git.example/acme/app"
    with EventStore(d) as st:
        st.apply({"kind": "scope.add", "section": "in", "entry_kind": "repo", "value": repo, "source": "engagement.yaml"})
        seed(st, repo)
    return d, rt, repo


def test_a_session_opens_with_the_system_prompt_of_its_row_and_of_its_assignment(tmp_path, monkeypatch):
    """The system prompt follows the row's kind, as the served tools do, and the kinds of a reviewer's assignment."""
    d, rt, repo = _with_repository_row(tmp_path, monkeypatch)
    drv = serve(rt, lambda spec: ScriptedSession(end("done"), end("done"), end("done")))
    for si in ("10.0.0.5", repo):
        run_worker(rt, d, "handler", scope_item=si)
    run_worker(rt, d, "reviewer", kinds={"deliverable"})
    live, surface, review = (spec.system_prompt for spec in drv.opened)
    unserved = {"listener_request", "lease_account"}
    assert unserved <= registry.served("handler") - registry.served("handler", "repository")
    assert [t for t in unserved if t in surface] == [] and all(t in live for t in unserved)
    assert "**Deliverable mode.**" in review and "**Confirmation.**" not in review


def test_only_a_handler_on_a_repository_row_is_told_the_installable_toolchains(tmp_path, monkeypatch):
    """`tool_request` is a handler's tool and a repository row's builds need toolchains: that handler's first message
    names the manifest's `toolchain-*` entries; a live-row handler's and a scout's do not."""
    d, rt, repo = _with_repository_row(tmp_path, monkeypatch)
    sessions: list[ScriptedSession] = []

    def make(spec):
        sessions.append(ScriptedSession(end("done"), end("done"), end("done")))
        return sessions[-1]

    serve(rt, make)
    for role, si in (("handler", repo), ("handler", "10.0.0.5"), ("scout", repo)):
        run_worker(rt, d, role, scope_item=si)
    on_repo, on_live, scout = (x.prompts[0] for x in sessions)
    assert "toolchain-go" in on_repo and "tool_request" in on_repo
    assert "toolchain-go" not in on_live and "toolchain-go" not in scout


def test_a_handlers_notes_go_from_its_hand_back_tool_into_the_first_message_of_its_next_session(tmp_path, monkeypatch):
    """Through run_worker end to end: a handler's `handback` tool call leaves its notes on the row, and the next fresh
    session of the same target starts with them whole in its first message (the first session's message has none)."""
    d, rt, made = guarded_runtime(tmp_path, monkeypatch)
    notes = "START-" + "x" * (NOTES_MAX - 10) + "-END"              # the whole length a hand-back may carry
    firsts: list[str] = []

    def hands_back(**args: Any):
        async def step(session, text):
            firsts.append(text)
            await async_caller(W.build_worker_mcp(made[-1]))("handback", summary="done", **args)
            return end("handed back")
        return step

    sessions = [ScriptedSession(hands_back(notes=notes, next_objective="go deeper", next_stop_condition="a shell")),
                ScriptedSession(hands_back(coverage_verdict="clean"))]
    serve(rt, lambda spec: sessions.pop(0))
    for wid in ("handler-1", "handler-2"):
        r = run_worker(rt, d, "handler", objective="map it", stop_condition="mapped", scope_item="10.0.0.5", worker_id=wid)
        assert r.status == "handback"
    assert notes not in firsts[0] and notes in firsts[1]
    assert EventStore(d).state["handlers"][0]["notes"] == notes


def test_a_workers_first_prompt_carries_the_brief_with_a_provided_secret_as_its_reference(tmp_path, monkeypatch):
    """In the brief only the value of the provided account is replaced by its reference; other lines stay as written."""
    provided, vpn = "Spr1ng" + "Time9", "Hun" + "ter2x"
    d = scaffolded(tmp_path / "e", type_="client", scope_in=("10.0.0.5",))
    with_provided(d, {"username": "alice", "secret_file": "creds/alice"}, secret=provided)
    (d / "brief.md").write_text(f"Test the staff portal only.\nPortal account: alice / {provided}\nVPN password: {vpn}\n")
    rt = Runtime(FROZEN_HARNESS, client=cast(Any, Client(lambda name: MemoryRunner())))
    serve_script(rt)
    firsts: list[str] = []
    monkeypatch.setattr(turnloop.TurnLoop, "run", ending(Ending.PARKED, firsts=firsts))
    run_worker(rt, d)
    assert ("Test the staff portal only.\nPortal account: alice / [secret: evidence/provided/alice.password]\n"
            f"VPN password: {vpn}\n") in firsts[0] and provided not in firsts[0]
