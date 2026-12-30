"""Stand-ins for a session's runtime: the driver, a session whose turns are scripted, and patches of `TurnLoop.run`.

`runtime_over` is a real `Runtime` over a scaffolded engagement whose containers are all up; `serve` gives it its
driver. `run_worker` runs a session through it, `drive_turns` a `TurnLoop` alone, with no hub and no pod. A module that
runs `run_worker` or a one-shot turn imports the autouse `fake_hub`, else its workers' MCP is served by uvicorn.
The real thing: `docs/architecture/sessions.md`."""
import asyncio
import contextlib
import inspect
from dataclasses import fields, replace
from pathlib import Path
from typing import Any, cast
from unittest.mock import patch

import pytest
from fixtures.fake_docker import Client, MemoryRunner, no_client
from fixtures.frozen import FROZEN_HARNESS
from fixtures.hub import FakeHub
from fixtures.ledger_seed import held_grant
from fixtures.ledger_seed import seed as seed_rows
from fixtures.worker import repeat_call, scaffolded

from magi.config import defaults as D
from magi.coordinator import stages as ST
from magi.coordinator.launch import spawn_event
from magi.mcp import registry
from magi.mcp import worker as mcp_worker
from magi.mcp.worker import WorkerContext, build_worker_mcp
from magi.runtime import context_budget, worker_run
from magi.runtime.base import ModelCall, PromptResult, SessionEvent, Usage
from magi.runtime.control import WorkerControl
from magi.runtime.ending import Ending, TurnOutcome, WorkResult
from magi.runtime.prompt import REVIEW_KINDS, SCOUT_LIST
from magi.runtime.request import HandlerPart, HelperPart, ReportPart, ReviewPart, ScoutPart, SessionRequest
from magi.runtime.turnloop import GUARD_POLL_S, TurnLimits, TurnLoop
from magi.runtime.worker_run import Runtime
from magi.state import EventStore, Refused


@pytest.fixture(autouse=True)
def fake_hub(monkeypatch):
    """`run_worker` serves its worker MCP from an in-memory hub; a test that needs the uvicorn one sets it back."""
    monkeypatch.setattr(worker_run, "WorkerHub", FakeHub)
    monkeypatch.setenv("MAGI_HUB_BIND", "127.0.0.1")
    monkeypatch.setenv("MAGI_HUB_ADVERTISE", "127.0.0.1")


def runtime_over(tmp_path, *, seed: bool = True):
    """(engagement directory, Runtime) of a lab in ctf mode with scope 10.0.0.5, whose containers are all up."""
    d = scaffolded(tmp_path / "e", mode="ctf", scope_in=("10.0.0.5",))
    if seed:
        seed_rows(d, "10.0.0.5")
    return d, Runtime(FROZEN_HARNESS, client=cast(Any, Client(lambda name: MemoryRunner())))


def bare_runtime(harness=FROZEN_HARNESS) -> Runtime:
    """A `Runtime` whose docker client must not be reached (`no_client`)."""
    return Runtime(harness, client=no_client())


# what a handler's start says that its session is not given
START = ("staged", "authored", "unwritten", "why", "read", "set_aside")


class FakeDriver:
    """A driver and its own factory (`Runtime.driver_factory`): `open(spec)` returns `make(spec)`, awaited when it is
    a coroutine."""

    def __init__(self, make):
        self.make, self.opened = make, []

    def __call__(self, *a, **kw):
        return self

    async def open(self, spec):
        self.opened.append(spec)
        s = self.make(spec)
        return await s if inspect.isawaitable(s) else s


def serve(rt, make) -> FakeDriver:
    """`rt`'s driver factory hands out one `FakeDriver(make)`."""
    rt.driver_factory = drv = FakeDriver(make)
    return drv


def serve_script(rt, *steps, **session_kw) -> list:
    """`rt`'s driver opens a `ScriptedSession` with the same steps for each session; the list holds the sessions
    opened."""
    opened: list[ScriptedSession] = []

    def make(spec):
        opened.append(ScriptedSession(*steps, **session_kw))
        return opened[-1]
    serve(rt, make)
    return opened


def serve_pod(mp, pod):
    """The exec service of every worker `run_worker` serves is `pod`; returns it."""
    mp.setattr(mcp_worker, "make_exec", lambda *a, **kw: pod)
    mp.setattr(mcp_worker, "make_aside", lambda *a, **kw: None)
    return pod


def _settled(store: EventStore, si: str) -> None:
    """The return of row `si`'s start by what its session came to, as the pass records it; one that came to nothing is
    given back `cancelled`."""
    _, r = ST._session_of(store, store.log.scoped(si, ("handler.spawn",)) or {})
    r = r or WorkResult("", "handler", "", "", Ending.CANCELLED, None, Usage(), 0, cause="operator")
    try:
        store.apply(ST.returned(store, si, r), grant=held_grant(store))
    except Refused:
        store.apply(ST.returned(store, si, r.lost()), grant=held_grant(store))


# a role's part of a request and what a test that says nothing of it gives; any other role is a booking's helper
PARTS: dict[str, tuple[Any, dict[str, Any]]] = {
    "handler": (HandlerPart, {
        "spawn": 0, "worker_id": "handler-t", "resume": None, "producer": None, "facets": (), "port": None,
        "first_sent": lambda wid, sent: None, "steer_claim": lambda: None, "no_helper": lambda role: "no run starts one",
        "planner_reads": lambda: "no planner", "gate_answer": lambda gate, wid: None, "takes_over": lambda wid: ()}),
    "scout": (ScoutPart, {"assignment": SCOUT_LIST, "first_sent": lambda wid, sent: None, "steer_claim": lambda: None}),
    "reviewer": (ReviewPart, {"reviews": (), "copies": {}, "kinds": REVIEW_KINDS, "held_for": None, "limits_of": None,
                              "on_verdict": lambda wid, verdict: None}),
    "reporter": (ReportPart, {"deliverables": (), "report_text": True, "on_deliverable": lambda wid, name, hits: None}),
}


def request_of(role: str, **kw) -> SessionRequest:
    """The request of a session of `role`; `kw` overrides the fields every request has and those of its role's part
    (`PARTS`)."""
    part, given = PARTS.get(role) or (HelperPart, {"role": role, "booking": "H-1"})
    own = {f.name: kw.pop(f.name) for f in fields(part) if f.name in kw}
    return SessionRequest(part=part(**{**given, **own}), **{"objective": "o", "stop_condition": "s", **kw})


async def _in_turns(turns: int, call, worker_id: str | None = None):
    drawn = patch.object(worker_run, "new_worker_id", lambda store, role: worker_id) if worker_id \
        else contextlib.nullcontext()
    with patch.object(D, "WORKER_MAX_TURNS", turns), drawn:
        return await call


def worker_call(rt, d, role="reviewer", *, binding: str = "glm", max_turns: int = D.WORKER_MAX_TURNS,
                worker_id: str | None = None, **kw):
    """`rt.run_worker` as a coroutine; `kw` fills the request and names the coordinator's hooks. A handler's start is
    recorded before it and its return after; a call that opened no session leaves its start as it stands."""
    said = {k: kw.pop(k) for k in START if k in kw}
    hooks = {k: kw.pop(k) for k in ("control", "pass_due", "stopping") if k in kw}
    request = request_of(role, **kw)
    if (part := request.handler) is None or not (si := request.scope_item):
        return _in_turns(max_turns, rt.run_worker(d, request, binding, **hooks), worker_id)
    with EventStore(d) as store:
        resumed = part.resume.session_id if part.resume is not None else None
        wid = (worker_id or (resumed and (store.runs.session_for(resumed) or {}).get("worker_id"))
               or worker_run.new_worker_id(store, role))
        store.apply(spawn_event(si, request.objective, request.stop_condition, worker_id=f"worker:{wid}",
                                binding=binding, session_id=resumed, producer=part.producer, facets=part.facets,
                                **said), grant=held_grant(store))
        spawn = (store.log.scoped(si, ("handler.spawn",)) or {})["seq"]
    request = replace(request, part=replace(part, worker_id=wid, spawn=spawn))

    async def held():
        try:
            return await rt.run_worker(d, request, binding, **hooks)
        finally:
            with EventStore(d) as store:
                if store.runs.session_for_worker(wid) is not None:
                    _settled(store, si)
    return _in_turns(max_turns, held())


def run_worker(rt, d, role="reviewer", **kw):
    """`worker_call` run to its end: the worker's `WorkResult`."""
    return asyncio.run(worker_call(rt, d, role, **kw))


def one_shot_call(rt, d, **kw):
    """`rt.one_shot` as a coroutine for a planner's one-shot turn; `kw` adds or overrides its arguments."""
    return rt.one_shot(d, **{"binding_name": "glm", "system_prompt": "s", "text": "t", "role": "planner", **kw})


def one_shot(rt, d, **kw):
    """`one_shot_call` run to its end: (the session id, the turn)."""
    return asyncio.run(one_shot_call(rt, d, **kw))


def run_planner(rt, d, **kw):
    """`rt.run_planner` run to its end: the planner's answer."""
    return asyncio.run(rt.run_planner(d, **{"binding_name": "glm", "system_prompt": "s", "text": "t", **kw}))


async def cancelled_worker(rt, d, monkeypatch, role="reviewer", **kw) -> None:
    """`worker_call` with the turn loop patched to hang, cancelled once the loop is running."""
    entered = asyncio.Event()
    monkeypatch.setattr(TurnLoop, "run", hanging(entered))
    task = asyncio.ensure_future(worker_call(rt, d, role, **kw))
    await asyncio.wait_for(entered.wait(), 10)
    task.cancel()
    with contextlib.suppress(asyncio.CancelledError):
        await task


def capture_contexts(monkeypatch) -> list[WorkerContext]:
    """The worker contexts `run_worker` builds from here on, in order."""
    made: list[WorkerContext] = []

    class Ctx(WorkerContext):
        def __init__(self, *a: Any, **kw: Any) -> None:
            super().__init__(*a, **kw)
            made.append(self)
    monkeypatch.setattr(mcp_worker, "WorkerContext", Ctx)
    return made


UNSENT = object()     # a ScriptedSession step: the transport never writes that turn's prompt (no `sent`, a lost turn)


class ScriptedSession:
    """A WorkerSession whose steps are each a PromptResult or a callable `step(session, text)` that gives one. A
    callable runs at prompt time, so it can act as the worker's tools do: hand back, open a gate, emit events."""
    session_id = "s-scripted"

    def __init__(self, *steps, session_id: str | None = None, record: bytes | Exception | None = None):
        self.steps = list(steps)
        if session_id is not None:
            self.session_id = session_id
        self.record = record
        self.prompts: list[str] = []
        self.cancels = self.closes = 0
        self.on_event = None
        self.running: PromptResult | None = None        # the running turn as billed so far
        self._cancel = asyncio.Event()
        self.started = asyncio.Event()

    async def prompt(self, text, on_event=None):
        self.prompts.append(text)
        self.on_event = on_event
        self.running = PromptResult("cancelled", "", Usage(), [])
        self.started.set()
        step = self.steps.pop(0)
        if step is UNSENT:
            self.running = None
            return PromptResult("error", "", Usage(), [], "the pi process is gone", lost=True)
        if on_event is not None:
            on_event(SessionEvent("sent"))
        try:
            result = step(self, text) if callable(step) else step
            return await result if inspect.isawaitable(result) else result
        finally:
            self.running = None

    def bill(self, *, served_model: str | None = None, **usage: Any) -> None:
        """A model call of the running turn ended: its usage adds to the turn's, and its model is the turn's served
        one."""
        assert self.running is not None
        call = Usage(**usage, tokens_scope="request")
        self.running.usage.add(call)
        self.running.model_calls.append(ModelCall(call, served_model))
        self.running.served_model = served_model or self.running.served_model

    def partial_turn(self) -> PromptResult | None:
        return None if self.running is None else replace(self.running, usage=replace(self.running.usage))

    def emit(self, *events) -> None:
        """Stream `events` into the running turn (`run_worker` and `TurnLoop` always give a turn its sink)."""
        assert self.on_event is not None
        for e in events:
            self.on_event(e)

    async def until_cancel(self, usage: Usage | None = None):
        await self._cancel.wait()
        self._cancel.clear()
        return PromptResult("cancelled", "partial", usage or Usage(input_tokens=7), [])

    async def cancel(self):
        self.cancels += 1
        self._cancel.set()

    async def close(self):
        self.closes += 1

    async def transcript(self):
        if isinstance(self.record, Exception):
            raise self.record
        return self.record


async def never(session, text):
    await asyncio.sleep(3600)


async def stuck(session, text):
    """A turn that runs until it is cancelled, as an agent that honours session/cancel does."""
    return await session.until_cancel()


def end(text: str = "", /, **usage: Any) -> PromptResult:
    """A turn that ends normally with `text`, its usage given by keyword."""
    return PromptResult("end_turn", text, Usage(**usage), [])


def outcome(status, retire_why=None, session_id="s1") -> TurnOutcome:
    """What a patched turn loop reports. It is served as its binding's model, as the real loop reports a session whose
    turns named no other."""
    return TurnOutcome(turns=1, status=status, err=None, last_text="", session_id=session_id, retire_why=retire_why,
                       usage=Usage(), served_verified=True)


def ending(status, retire_why=None, session_id="s1", *, firsts: list | None = None):
    """A stand-in for `TurnLoop.run` that ends the session as `status` at once; its first message goes to `firsts`."""
    async def run(loop, first_text):
        if firsts is not None:
            firsts.append(first_text)
        return outcome(status, retire_why, session_id)
    return run


def crashing(message: str = "driver blew up"):
    async def run(loop, first_text):
        raise RuntimeError(message)
    return run


def hanging(entered: asyncio.Event):
    """A stand-in for `TurnLoop.run` that sets `entered` and waits to be cancelled."""
    async def run(loop, first_text):
        entered.set()
        await asyncio.sleep(30)
        raise AssertionError("not cancelled")
    return run


def loop_ctx(store, role="handler", handbacks=None) -> WorkerContext:
    """The worker context a turn loop reads. Its exec service and its skills must not be reached."""
    ctx = WorkerContext(worker_id="handler-t", role=role, scope_item="10.0.0.5", store=store,
                        exec=cast(Any, object()), skills=cast(Any, object()))
    if handbacks is not None:
        ctx.handbacks = handbacks
    return ctx


def default_limits(**over: Any) -> TurnLimits:
    """A session's `TurnLimits` at the defaults, with no retire line of a role; `over` replaces any of them."""
    c = D.COORDINATOR
    return replace(TurnLimits(turn_timeout=D.ROLE["turn_timeout_seconds"], wrapup_timeout=c["wrapup_timeout_seconds"],
                              max_turns=D.WORKER_MAX_TURNS, retire=context_budget.Line(),
                              refusal_streak=worker_run.REFUSAL_STREAK, idle_s=c["magi_idle_cancel_seconds"],
                              tool_error_streak=worker_run.TOOL_ERROR_STREAK, poll_timeout=worker_run.POLL_TIMEOUT_S,
                              poll_s=GUARD_POLL_S), **over)


def drive_turns(rt, d, session, *, ctx=None, handbacks=None, store=None, role="handler", binding="glm",
                steer_claim=None, first_sent=None, control=None, during=None, events=None, **limits):
    """(outcome, status lines, store) of a `TurnLoop` over `session`, or over the one a coroutine function opens on
    the loop. No refusal-streak or idle trip unless `limits` set one, a 10 ms poll, 6 turns at most."""
    store = store or EventStore(d)
    sink: list = [] if events is None else events
    lim = default_limits(**{"max_turns": 6, "refusal_streak": 0, "idle_s": 0, "poll_s": 0.01, **limits})

    async def go():
        opens = inspect.iscoroutinefunction(session)
        s = await session() if opens else session
        try:
            loop = asyncio.ensure_future(TurnLoop(
                cast(Any, s), store, ctx or loop_ctx(store, role, handbacks),
                {"name": binding} if rt is None else rt.binding(binding), lim,
                emit=sink.append, steer_claim=steer_claim, first_sent=first_sent, control=control).run("go"))
            if during is not None:
                await during(s)
            return await loop
        finally:
            if opens:
                await s.close()
    out = asyncio.run(go())
    return out, [e.text for e in sink if e.kind == "status"], store


def drive_session(ctx, session, **kw):
    """`drive_turns` of a session whose worker context is built, on that context's ledger."""
    return drive_turns(None, None, session, ctx=ctx, store=ctx.store, **kw)


def attached(ctx):
    """(control, call, seen): a `WorkerControl` attached to `ctx`, and `await call()`, the same `skill_load` each
    time, whose texts `seen` collects."""
    control = WorkerControl()
    control.attach(ctx)
    call, seen = repeat_call(build_worker_mcp(ctx), "skill_load", name="web-recon")
    return control, call, seen


def fast_guard(rt, monkeypatch) -> None:
    """`run_worker`'s turn guard as `drive_turns` runs it: no refusal-streak or idle trip, a 10 ms poll."""
    rt.cfg["coordinator"].update(magi_idle_cancel_seconds=0)
    monkeypatch.setattr(worker_run, "REFUSAL_STREAK", 0)
    monkeypatch.setattr(worker_run, "GUARD_POLL_S", 0.01)


def serve_probe_tools(monkeypatch, bodies: type[registry.Bodies]) -> None:
    """The probe role serves the tools of `bodies` through the worker pipeline; a probe session with no spec is served
    none of the conformance probes."""
    names = registry.body_names(bodies)
    monkeypatch.setattr(registry, "TOOLS", {**registry.TOOLS, **{n: registry.Tool(n, frozenset({"probe"})) for n in names}})
    monkeypatch.setattr(mcp_worker, "BODIES", (*mcp_worker.BODIES, bodies))


def guarded_runtime(tmp_path, monkeypatch) -> tuple[Path, Runtime, list[WorkerContext]]:
    """(engagement directory, Runtime, the worker contexts its sessions build): `runtime_over` under `fast_guard`."""
    d, rt = runtime_over(tmp_path)
    fast_guard(rt, monkeypatch)
    return d, rt, capture_contexts(monkeypatch)
