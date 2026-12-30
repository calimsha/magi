"""The worker hub and a tool call whose session ends or whose client gives up: the one path a hub serves, the hub's
lifecycle (signals, the calls it interrupts) and the stop that reaches the call's thread (`WorkerContext.stop`,
`exec.service.stop_point`)."""
import asyncio
import contextlib
import logging
import signal
import threading
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from functools import partial
from types import SimpleNamespace
from typing import Any, cast
from urllib.parse import urlsplit

import pytest
from fixtures.coordinator import add_finding
from fixtures.hub import UvicornErrors, call_rpc, http_open, json_reply, post_rpc
from fixtures.ledger_seed import provided
from fixtures.linecheck_scope import passed
from fixtures.pod import DirPod, scripted_exec
from fixtures.scope import scope_check
from fixtures.wait import eventually
from fixtures.worker import async_caller, refused_text, worker_ctx
from mcp.server.mcpserver.exceptions import ToolError

import magi.mcp.hub as H
from magi.callstop import CALL_STOPPED
from magi.exec.service import _ENV_CACHE, CallStopped, ExecService
from magi.mcp.worker import REFUSALS, WorkerContext, bodies, build_worker_mcp
from magi.state import gates as GT
from magi.state.runs import MARKER_ISSUED


def test_a_hub_serves_its_session_only_under_its_token_path(tmp_path):
    """A hub serves only `/w/<token>/mcp`, the token 24 random bytes: any other path, another session's or a near miss
    included, is answered 404 and reaches no tool."""
    ctx = worker_ctx(tmp_path, "handler")
    other = urlsplit(H.WorkerHub(worker_ctx(tmp_path / "other", "handler"), port=0).url).path
    call = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "record_map", "arguments": {"hosts": [{"host": "h1", "ports": ["22/tcp:ssh"]}]}}}

    async def go():
        async with H.running(H.WorkerHub(ctx, port=0)) as hub:
            own = urlsplit(hub.url).path
            token = own.split("/")[2]
            assert own == f"/w/{token}/mcp" and len(token) >= 32 and other != own
            seq = ctx.store.state["last_seq"]
            for path in (other, f"/w/{token[:-1]}/mcp", f"/w/{token.swapcase()}/mcp", f"/W/{token}/mcp",
                         f"/{token}/mcp", "/w/mcp", "/mcp", "/"):
                r, w = await http_open(hub.bound_port, post_rpc(hub, call, path))
                head = await asyncio.wait_for(r.readuntil(b"\r\n\r\n"), 5)
                w.close()
                assert head.startswith(b"HTTP/1.1 404 "), (path, head)
            assert ctx.store.state["last_seq"] == seq and ctx.budget.calls == 0
            r, w = await http_open(hub.bound_port, post_rpc(hub, call))
            status, _ = await json_reply(r)
            w.close()
            assert status == b"HTTP/1.1 200 OK"
            assert [(e["kind"], e["actor"]) for e in ctx.store.log.events(seq)] == [("map.upsert_host", "worker:w1")]
    asyncio.run(go())


def test_a_hub_leaves_the_process_signal_handlers_alone(tmp_path):
    """uvicorn makes the server serving the process's SIGINT/SIGTERM handler; a coordinator serves a hub per worker
    session, so the hub never does: a Ctrl-C reaches the coordinator."""

    async def go():
        before = {s: signal.getsignal(s) for s in (signal.SIGINT, signal.SIGTERM)}
        async with H.running(H.WorkerHub(worker_ctx(tmp_path, "handler"), port=0)):
            assert {s: signal.getsignal(s) for s in before} == before
        assert {s: signal.getsignal(s) for s in before} == before
    asyncio.run(go())


def _with_a_slow_tool(monkeypatch) -> list[WorkerContext]:
    """Every hub built from here on also serves `slow`, a call that does not return; the session of each such call, as
    the call starts."""
    build, started = H.build_worker_mcp, []

    def built(ctx):
        mcp = build(ctx)

        @mcp.tool(name="slow")
        async def slow() -> str:
            started.append(ctx)
            await asyncio.sleep(60)
            return "never"
        return mcp
    monkeypatch.setattr(H, "build_worker_mcp", built)
    return started


def test_a_hub_offers_no_standing_stream(tmp_path):
    """Nothing is sent to a session unasked, so the stream a client asks for with a GET is answered 405 at once: the
    answer pi takes as none offered (any other failure it retries or reports)."""

    async def go():
        async with H.running(H.WorkerHub(worker_ctx(tmp_path, "handler"), port=0)) as hub:
            r, w = await http_open(hub.bound_port, f"GET {urlsplit(hub.url).path} HTTP/1.1\r\nHost: x\r\n"
                                                   "Accept: text/event-stream\r\n\r\n")
            status, _ = await json_reply(r)
            w.close()
            assert status == b"HTTP/1.1 405 Method Not Allowed"
    asyncio.run(go())


def test_a_hub_stopping_slowly_does_not_end_the_calls_of_a_hub_still_serving(tmp_path, monkeypatch):
    """One coordinator, several live worker sessions: a session ending stops its hub, which waits on a tool call still
    running. The call open on another hub stays open, and nothing is logged."""

    async def go():
        started = _with_a_slow_tool(monkeypatch)
        live = H.WorkerHub(worker_ctx(tmp_path / "a", "handler"), port=0)
        stopping = H.WorkerHub(worker_ctx(tmp_path / "b", "handler"), port=0)
        async with H.running(live):
            live_r, live_w = await http_open(live.bound_port, call_rpc(live, "slow", {}))
            serving = asyncio.create_task(stopping.serve())
            while not stopping.started:
                await asyncio.sleep(0.02)
            await stopping.mount()
            _, call_w = await http_open(stopping.bound_port, call_rpc(stopping, "slow", {}))
            try:
                await eventually(lambda: len(started) == 2)
                with UvicornErrors() as errors:
                    stopping.stop()                                      # draining: its call still runs
                    with pytest.raises(asyncio.TimeoutError):            # the live hub's call is still open
                        await asyncio.wait_for(live_r.read(1), 1)
                    assert errors.messages == [] and live.ctx.open_calls == ["slow"]
            finally:
                call_w.close()
                live_w.close()
                await stopping.end()                                     # ends the call: the server finishes stopping
                await asyncio.wait_for(serving, 5)
    asyncio.run(go())


def test_a_hub_stopping_answers_the_call_it_interrupts_with_an_error(tmp_path, monkeypatch):
    """A call still open when its session ends gets a complete response, an error and no result; uvicorn logs no
    `ASGI callable returned without completing response.`."""

    async def go():
        errors, started = UvicornErrors(), _with_a_slow_tool(monkeypatch)
        async with H.running(H.WorkerHub(worker_ctx(tmp_path, "handler"), port=0)) as hub:
            r, w = await http_open(hub.bound_port, call_rpc(hub, "slow", {}))
            await eventually(lambda: started)
            errors.log.addHandler(errors)                                # the hub's server is up and has configured it
        try:
            status, answer = await json_reply(r)
            w.close()
            assert status == b"HTTP/1.1 500 Internal Server Error" and "result" not in answer, answer
            assert errors.messages == []
        finally:
            errors.log.removeHandler(errors)
    asyncio.run(go())


def test_a_context_names_the_tool_calls_open_on_it(tmp_path):
    """`WorkerContext.open_calls`: the tool of each call between its arrival at the session's app and its end, an
    answered call and one that failed alike."""
    ctx = worker_ctx(tmp_path, "handler")
    mcp = build_worker_mcp(ctx)
    call = async_caller(mcp)
    seen: list[list[str]] = []

    @mcp.tool(name="peek")
    async def peek() -> str:
        seen.append(list(ctx.open_calls))
        return "ok"

    async def go():
        await call("peek")
        with pytest.raises(ToolError):
            await call("no_such_tool")
    asyncio.run(go())
    assert seen == [["peek"]] and ctx.open_calls == []


def test_a_session_ending_with_calls_in_flight_names_its_worker_and_each_tool(tmp_path, monkeypatch, caplog):
    """When a session's hub stops it logs the worker and the tool of each call it interrupted; a session ending with
    none in flight logs nothing."""

    async def go():
        entered = {n: asyncio.Event() for n in ("wait_one", "wait_two")}
        build = H.build_worker_mcp

        def waiting(started: asyncio.Event):
            async def tool() -> str:
                started.set()
                await asyncio.sleep(60)
                return "never"
            return tool

        def with_waiting_tools(ctx):
            mcp = build(ctx)
            for n, started in entered.items():
                mcp.tool(name=n)(waiting(started))
            return mcp
        monkeypatch.setattr(H, "build_worker_mcp", with_waiting_tools)
        idle = worker_ctx(tmp_path / "idle", "handler", worker_id="handler-idle00")
        busy = worker_ctx(tmp_path / "busy", "handler", worker_id="handler-ab12cd")
        writers = []
        with caplog.at_level(logging.INFO, logger="magi.mcp.hub"):
            async with H.running(H.WorkerHub(idle, port=0)):
                pass
            async with H.running(H.WorkerHub(busy, port=0)) as hub:
                for n, i in zip(entered, (1, 2), strict=True):
                    _, w = await http_open(hub.bound_port, call_rpc(hub, n, {}, id=i))
                    writers.append(w)
                await asyncio.wait_for(asyncio.gather(*(e.wait() for e in entered.values())), 5)
                assert sorted(busy.open_calls) == ["wait_one", "wait_two"]
        for w in writers:
            w.close()
    asyncio.run(go())
    lines = [r.getMessage() for r in caplog.records if r.name == "magi.mcp.hub"]
    assert len(lines) == 1, lines
    assert "handler-ab12cd" in lines[0] and "wait_one" in lines[0] and "wait_two" in lines[0]
    assert "handler-idle00" not in lines[0]


class _SlowPod:
    """A pod container (`ExecService._c`) whose every exec takes `delay` seconds; exec number `hold` sets `inside` and
    waits for `release` instead: a call caught in a pod call."""
    id = "slow-pod"

    def __init__(self, delay: float, hold: int = 0):
        self.delay, self.hold, self.calls = delay, hold, 0
        self.inside, self.release = threading.Event(), threading.Event()
        self._lock = threading.Lock()

    def exec_run(self, cmd, demux=True, user=""):
        with self._lock:
            self.calls += 1
            n = self.calls
        if n == self.hold:
            self.inside.set()
            self.release.wait(10)
        else:
            time.sleep(self.delay)
        return SimpleNamespace(exit_code=0, output=(b"", b""))


def _slow_ctf_ctx(tmp_path, pod: _SlowPod) -> WorkerContext:
    """A ctf (`add`) handler whose scope check keeps no DNS cache: each auto-scope step of a command naming lab names
    makes one call to `pod`."""
    ctx = worker_ctx(tmp_path, "handler")
    ctx.exec._c = pod
    sc = scope_check("host portal.lab.htb", rules=ctx.store)
    sc.resolve_ttl = 0.0
    sc.resolve_retry = 0.0
    sc.bind_pod(ctx.exec)
    ctx.scope, ctx.scope_unknown = sc, "add"
    return ctx


def _lab_names(n: int) -> str:
    return " ".join(f"n{i}.lab.htb" for i in range(n))


def _scope_rules(ctx: WorkerContext) -> int:
    return len(ctx.store.state.get("scope_rules", []))


def _scope_gates(ctx: WorkerContext) -> list[str]:
    """The host of each scope gate open in `ctx`'s ledger."""
    return [g["host"] for g in GT.of(ctx.store.state, kind="scope")]


def _on_own_executor(go) -> ThreadPoolExecutor:
    """Run coroutine function `go` on a fresh loop whose `asyncio.to_thread` calls run on a pool of their own, and
    return the pool: its threads are what `asyncio.run` and the interpreter's exit wait for before a process ends."""
    pool = ThreadPoolExecutor(max_workers=8)
    loop = asyncio.new_event_loop()
    loop.set_default_executor(pool)
    try:
        loop.run_until_complete(go())
    finally:
        loop.close()
    return pool


def _drained(pool: ThreadPoolExecutor, within: float) -> bool:
    """Whether every thread of `pool` has ended within `within` seconds."""
    joiner = threading.Thread(target=pool.shutdown, kwargs={"wait": True}, daemon=True)
    joiner.start()
    joiner.join(within)
    return not joiner.is_alive()


@pytest.mark.security
def test_a_cancelled_call_starts_no_pod_call_or_ledger_write_and_its_thread_ends(tmp_path):
    """A cancelled call's thread starts no further pod call, writes no ledger event and ends once the pod call in
    flight returns, so it cannot hold `magi run`."""
    pod = _SlowPod(delay=0.02, hold=5)
    ctx = _slow_ctf_ctx(tmp_path, pod)
    mcp = build_worker_mcp(ctx)
    at_cancel: dict[str, int] = {}

    async def go():
        call = asyncio.create_task(mcp.call_tool("exec", {"command": f"nmap -sn {_lab_names(20)}"}))
        await eventually(pod.inside.is_set)                 # the call is in a pod call; it has counted names already
        at_cancel.update(rules=_scope_rules(ctx), pod=pod.calls)
        call.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await call
        pod.release.set()                               # the pod call in flight finishes
    pool = _on_own_executor(go)
    assert _drained(pool, 0.5)
    assert at_cancel["rules"] == 0 == _scope_rules(ctx) and pod.calls == at_cancel["pod"]


def test_a_call_cancelled_while_its_destination_is_decided_opens_no_scope_gate(tmp_path):
    """A call cancelled while its destination is being decided opens no scope gate and starts no further pod call;
    the same call run to its end opens the gate."""
    pod = _SlowPod(delay=0.0, hold=1)
    ctx = _slow_ctf_ctx(tmp_path, pod)
    ctx.scope_unknown = "gate"
    mcp = build_worker_mcp(ctx)
    command = {"command": "curl -s http://files.example.org/"}
    at_cancel: dict[str, int] = {}

    async def go():
        call = asyncio.create_task(mcp.call_tool("exec", command))
        await eventually(pod.inside.is_set)             # deciding files.example.org: the scope's name resolving
        at_cancel["pod"] = pod.calls
        call.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await call
        pod.release.set()                               # the pod call in flight finishes
    pool = _on_own_executor(go)
    assert _drained(pool, 0.5)
    assert _scope_gates(ctx) == [] and pod.calls == at_cancel["pod"]
    refused_text(asyncio.run(mcp.call_tool("exec", command)))
    assert _scope_gates(ctx) == ["files.example.org"]


def test_a_session_ending_mid_call_stops_the_calls_thread(tmp_path):
    """The session ends while a tool call of it is in a pod call (`running` closing its hub): the context is stopped,
    and the call's thread starts no pod call, writes no ledger event and ends."""
    from magi.mcp.hub import WorkerHub, running
    pod = _SlowPod(delay=0.02, hold=5)
    ctx = _slow_ctf_ctx(tmp_path, pod)
    at_end: dict[str, int] = {}

    async def go():
        call_w = None
        try:
            async with running(WorkerHub(ctx, port=0)) as hub:
                _, call_w = await http_open(hub.bound_port, post_rpc(hub, {
                    "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                    "params": {"name": "exec", "arguments": {"command": f"nmap -sn {_lab_names(20)}"}}}))
                await eventually(pod.inside.is_set)
                at_end.update(rules=_scope_rules(ctx), pod=pod.calls)
        finally:
            if call_w is not None:
                call_w.close()
            pod.release.set()
    pool = _on_own_executor(go)
    assert _drained(pool, 0.5)
    assert at_end["rules"] == 0 == _scope_rules(ctx) and pod.calls == at_end["pod"]
    assert ctx.stopped.is_set()


@pytest.mark.parametrize("giving_up", ["cancel notification", "connection closed"])
def test_a_call_the_client_gives_up_on_stops_and_its_session_serves_the_next_call(tmp_path, giving_up):
    """A `notifications/cancelled` or a closed connection stops the call, though the stateless app serves each POST on
    its own, and the session serves its next call."""
    from magi.mcp.hub import WorkerHub, running
    pod = _SlowPod(delay=0.02, hold=5)
    ctx = _slow_ctf_ctx(tmp_path, pod)
    seen: dict[str, Any] = {}

    async def go():
        call_w = None
        try:
            async with running(WorkerHub(ctx, port=0)) as hub:
                call_r, call_w = await http_open(hub.bound_port, post_rpc(hub, {
                    "jsonrpc": "2.0", "id": 7, "method": "tools/call",
                    "params": {"name": "exec", "arguments": {"command": f"nmap -sn {_lab_names(20)}"}}}))
                await eventually(pod.inside.is_set)
                seen.update(rules=_scope_rules(ctx), pod=pod.calls)
                if giving_up == "cancel notification":
                    note_r, note_w = await http_open(hub.bound_port, post_rpc(hub, {
                        "jsonrpc": "2.0", "method": "notifications/cancelled",
                        "params": {"requestId": 7, "reason": "This operation was aborted"}}))
                    seen["note"] = (await asyncio.wait_for(note_r.readuntil(b"\r\n\r\n"), 5)).split(b"\r\n", 1)[0]
                    note_w.close()
                else:
                    call_w.close()
                await eventually(lambda: ctx.turn.calls_inflight == 0)        # ended, its pod call still in flight
                pod.release.set()
                if giving_up == "cancel notification":
                    seen["answer"] = await json_reply(call_r)
                await asyncio.sleep(10 * pod.delay)                   # room for several more pod calls: none come
                seen.update(rules_after=_scope_rules(ctx), pod_after=pod.calls)
                next_r, next_w = await http_open(hub.bound_port, post_rpc(hub, {
                    "jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": {"name": "skill_list", "arguments": {}}}))
                seen["next"] = await json_reply(next_r)
                next_w.close()
        finally:
            if call_w is not None:
                call_w.close()
            pod.release.set()
    pool = _on_own_executor(go)
    assert _drained(pool, 0.5)
    assert seen["rules"] == seen["rules_after"] == _scope_rules(ctx) == 0
    assert seen["pod_after"] == pod.calls == seen["pod"]
    if giving_up == "cancel notification":
        status, answer = seen["answer"]
        assert seen["note"] == b"HTTP/1.1 202 Accepted" and status == b"HTTP/1.1 200 OK", seen
        assert answer["id"] == 7, answer
    status, nxt = seen["next"]
    text = nxt["result"]["content"][0]["text"]
    assert status == b"HTTP/1.1 200 OK" and not nxt["result"]["isError"] and not text.startswith(("REFUSED", "ERROR")), nxt


def test_a_stopped_session_ends_a_running_auto_scope_loop_at_its_next_step(tmp_path):
    """`WorkerContext.stop` alone, no task cancelled: a check still looping in a thread adds none of the names it
    counted and ends with CallStopped, a refusal."""
    pod = _SlowPod(delay=0.0, hold=3)
    ctx = _slow_ctf_ctx(tmp_path, pod)
    raised: list[BaseException] = []

    def check() -> None:
        try:
            passed(ctx, f"nmap -sn {_lab_names(20)}")
        except BaseException as e:  # noqa: BLE001 - the test reads what ended the check
            raised.append(e)
    t = threading.Thread(target=check)
    t.start()
    assert pod.inside.wait(5)
    rules = _scope_rules(ctx)
    ctx.stop()
    pod.release.set()
    t.join(5)
    assert not t.is_alive() and rules == 0 == _scope_rules(ctx)
    assert len(raised) == 1 and isinstance(raised[0], CallStopped) and isinstance(raised[0], REFUSALS)


def test_a_stopped_call_starts_no_pod_call_and_no_probe_swallows_the_stop():
    """A stopped call starts no pod call, and the probes that read a pod failure as empty pass the stop on, so no
    empty answer is decided on or cached. Outside a tool call pod calls run."""
    pod = _SlowPod(delay=0.0)
    pod.id = "stopped-call-pod"
    svc = scripted_exec(container="x")
    svc._c = pod
    mark = CALL_STOPPED.set(lambda: True)
    try:
        for probe in (lambda: svc.sh("true"), lambda: svc.resolve_many(["a.lab.htb"]), svc.self_addresses):
            with pytest.raises(CallStopped):
                probe()
    finally:
        CALL_STOPPED.reset(mark)
    lookups = iter([False])                      # the container's id lookup passes; the shell probe after it is stopped
    mark = CALL_STOPPED.set(lambda: next(lookups, True))
    try:
        with pytest.raises(CallStopped):
            svc.shell_env_prelude()
    finally:
        CALL_STOPPED.reset(mark)
    assert pod.calls == 0 and pod.id not in _ENV_CACHE
    assert svc.sh("true")[0] == 0 and pod.calls == 1


def test_a_stopped_session_refuses_every_call_and_writes_no_ledger_event(tmp_path):
    """After `WorkerContext.stop` every call is refused at dispatch, a tool with no live check of its own included,
    and no ledger event is written."""
    ctx = worker_ctx(tmp_path, "handler")
    pod = DirPod(tmp_path)
    ctx.exec = cast(ExecService, pod)
    mcp = build_worker_mcp(ctx)
    calls = [("record_map", {"hosts": [{"host": "h1", "ports": ["3389/tcp:rdp"]}]}),
             ("gate_request", {"kind": "noise", "next_step": "sweep"}),
             ("tool_request", {"tool": "nmap", "reason": "scan"}),
             ("listener_request", {"purpose": "c2"}),
             ("skill_list", {}),
             ("exec", {"command": "echo hello"}),
             ("handback", {"summary": "done", "coverage_verdict": "clean"})]

    async def go():
        before = len(ctx.store.log.events())
        ctx.stop()
        for name, args in calls:
            assert "stopped" in refused_text(await mcp.call_tool(name, args)), name
        assert len(ctx.store.log.events()) == before
    asyncio.run(go())
    assert pod.ran == [] and ctx.handbacks == []


def test_a_record_tool_body_that_outlives_its_session_writes_nothing(tmp_path):
    """The ledger write boundary itself: a `record_*` body already past dispatch when the session stops raises
    `CallStopped` before `EventStore.apply`."""
    from magi.exec.service import CallStopped
    from magi.mcp.tools_ledger import RECORDS, _map_tool
    from magi.state.models import MapUpsertHost
    ctx = worker_ctx(tmp_path, "handler")
    rec = next(r for r in RECORDS if r.name == "record_map")
    body = _map_tool(rec, ctx, ctx.store)
    before = len(ctx.store.log.events())
    ctx.stop()
    with pytest.raises(CallStopped):
        body(hosts=[MapUpsertHost(host="h1", ports=["3389/tcp:rdp"])])
    assert len(ctx.store.log.events()) == before


_Tools = dict[str, Callable[..., str]]


_CAROL = "evidence/provided/carol.password"
_C1 = "evidence/c1.txt"


def _leased(ctx: WorkerContext, tools: _Tools, *, sharing: str | None = None) -> Callable[[], object]:
    """`lease_account` of a provided account of the row's host that no row holds: an exclusive one is leased to the
    row, a single-session one's login turn taken (`sharing`)."""
    provided(ctx.store, "carol", on="h1", sharing=sharing)
    return partial(tools["lease_account"], cred=_CAROL)


def _resolved_artifact(ctx: WorkerContext, tools: _Tools) -> Callable[[], object]:
    """`record_cleanup` resolving an artifact of the row whose removal nobody decided: its removal gate opens."""
    tools["record_cleanup"](what="web shell", where="/var/www/s.php", cleanup_kind="artifact")
    return partial(tools["record_cleanup"], id="cl-1", status="resolved")


def _built_with_a_finding(ctx: WorkerContext, tools: _Tools) -> Callable[[], object]:
    """`record_fixture` of an object built with an accepted finding whose capability nobody decided: the finding's
    capability gate opens."""
    add_finding(ctx.store, "role-grant", "accept", si="h1")
    return partial(tools["record_fixture"], what="admin role", where="/admin/roles",
                   removal="DELETE /admin/roles/magi-a", removable=True, capability="F-001")


def _recovered_cred_used(ctx: WorkerContext, tools: _Tools) -> Callable[[], object]:
    """A use on 10.0.0.1 of a credential recovered on the row's host, as gui_rdp makes it (`check_credential`):
    pending, its cred-use gate opens."""
    ctx.store.apply({"kind": "cred.set", "cred": _C1, "type": "password", "found_on": "h1"})
    return partial(ctx.check_credential, "10.0.0.1", _C1)


def _undeclared(ctx: WorkerContext, tools: _Tools) -> Callable[[], object]:
    """A command reaching a destination the scope does not declare, under the `gate` policy: its scope gate opens."""
    ctx.scope = scope_check("host 10.0.0.1", rules=ctx.store)
    ctx.scope_unknown = "gate"
    return partial(passed, ctx, "curl -s http://10.0.0.9/")


# Each body that writes the ledger itself, beside the record path: (its session's context, the ledger tool bodies) ->
# its call, the ledger set up while the session is live so that the call writes.
_WRITERS = [
    pytest.param(lambda ctx, t: partial(t["gate_request"], kind="noise", next_step="sweep"), id="gate_request"),
    pytest.param(lambda ctx, t: partial(t["tool_request"], packages=["gperf"], reason="build"), id="tool_request"),
    pytest.param(lambda ctx, t: partial(t["listener_request"], purpose="shell"), id="listener_request"),
    pytest.param(_leased, id="lease_account"),
    pytest.param(partial(_leased, sharing="single-session"), id="lease_account-login-turn"),
    pytest.param(_resolved_artifact, id="record_cleanup-removal-gate"),
    pytest.param(_built_with_a_finding, id="record_fixture-capability-gate"),
    pytest.param(_recovered_cred_used, id="credguard-cred-use-gate"),
    pytest.param(_undeclared, id="scope-gate"),
    pytest.param(lambda ctx, t: partial(ctx.record_counted, ["n1.lab.htb"]), id="record_counted"),
    pytest.param(lambda ctx, t: t["proof_marker"], id="proof_marker"),
]


@pytest.mark.parametrize("writer", _WRITERS)
def test_every_other_ledger_writing_body_that_outlives_its_session_writes_nothing(tmp_path, writer):
    """Each body that writes the ledger outside the record path (`_WRITERS`) checks its session is live first: run
    past dispatch once stopped, it raises `CallStopped` and writes nothing."""
    ctx = worker_ctx(tmp_path, "handler")
    write = writer(ctx, bodies(ctx))
    before = len(ctx.store.log.events())
    ctx.stop()
    with pytest.raises(CallStopped):
        write()
    assert len(ctx.store.log.events()) == before
    assert not [r for r in ctx.store.runs.transcripts(worker_id=ctx.worker_id) if r["tool"] == MARKER_ISSUED]
