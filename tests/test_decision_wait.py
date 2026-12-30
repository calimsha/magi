"""A row whose step waits for a decision another row asked for (GLOSSARY: Decision wait), or for a port of the pod that
another row uses, through the coordinator's passes with the handlers' own tools."""
from __future__ import annotations

import asyncio
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from typing import Any

import pytest
from fixtures.coordinator import (
    DELIV,
    SI,
    FakeRuntime,
    _cve_fact,
    calls_of,
    coordinator,
    handback,
    hold_target,
    lab,
    on_row,
    role_script,
    run_coordinator,
    run_until,
)
from fixtures.gate_rig import LOGIN_BURST
from fixtures.ledger_seed import clock, on_one_host, private, ret, seed, spawn  # noqa: F401 (fixture)
from fixtures.pod import DirPod, FakeExec
from fixtures.runtime import ScriptedSession, drive_session, end
from fixtures.wait import eventually
from fixtures.worker import context_of, mcp_over, text_caller

from magi.runtime.base import Usage
from magi.runtime.context_budget import Line
from magi.state import EventStore
from magi.state import gate_ask as GA
from magi.state import gates as GT
from magi.state.tracks import hostkey
from magi.state.views import spawn as SP

KEY, CVE = "evidence/found/svc.key", "CVE-2024-0001"
USE = ("exec", {"command": f"curl -s http://{SI}/session -d @{KEY}"})
BURST = ("exec", {"command": LOGIN_BURST})
BUILD = ("gate_request", {"kind": "state-change", "next_step": "run the build", "build": CVE})
FAR = ("exec", {"command": "curl -s -m 1 http://203.0.113.9/"})
HOSTS, ONE_HOST = (SI, "10.0.0.6"), (SI, f"http://{SI}:8080")
ASKS = {"a credential": (USE, HOSTS, "lab"), "a burst": (BURST, ONE_HOST, "lab"), "a build": (BUILD, ONE_HOST, "lab"),
        "a destination": (FAR, HOSTS, "client")}
WAITS, NEXT = {"waiting_for": "decision"}, {"next_objective": "take the step", "next_stop_condition": "it is taken"}


def _hosts(rows: tuple[str, ...]) -> tuple[str, ...]:
    return tuple(dict.fromkeys(hostkey(r) for r in rows))


def _seeded(s: EventStore, rows: tuple[str, ...]) -> None:
    seed(s, *rows)
    s.apply({"kind": "cred.set", "cred": KEY, "type": "ssh-key", "found_on": SI})
    s.apply(_cve_fact(CVE))


def _ticks(c, n: int) -> None:
    async def run() -> None:
        for _ in range(n):
            await c.tick()
            await asyncio.sleep(0.05)
    asyncio.run(run())


def _works(d, pod, ask, back: dict, said: dict[str, list[str]], decided: list[str]) -> Callable[[dict], dict]:
    """A handler session that sends `ask`: it parks on its own row's gate, hands back `back` when told another row
    asked first, and is done once the operator decided (`decided`)."""
    def works(call: dict) -> dict:
        si = call["scope_item"]
        with ThreadPoolExecutor(1) as thread, EventStore(d) as s:    # a tool call runs a loop of its own
            ctx = context_of(d, "handler", call["worker_id"], store=s, scope_item=si)
            use = text_caller(mcp_over(ctx, pod))
            said.setdefault(si, []).append(thread.submit(use, ask[0], **ask[1]).result())
            if decided:
                return {"handback": {"summary": "ok", "coverage_verdict": "clean"}}
            if "waiting_for=\"decision\"" not in said[si][-1]:
                return {"status": "parked"}
            told = thread.submit(use, "handback", summary="the step waits", **back).result()
            assert told.startswith("hand-back recorded"), told
            return {"handback": ctx.handbacks[-1]}
    return works


@pytest.mark.security
@pytest.mark.parametrize("aside", [None, "pending", "decided"])
@pytest.mark.parametrize("word", ["approve", "deny"])
@pytest.mark.parametrize(("ask", "rows", "owner"), ASKS.values(), ids=ASKS)
def test_g4_a_row_that_waits_for_another_rows_decision_starts_once_it_is_made_and_is_told_none_of_it(
        tmp_path, ask, rows, owner, word, aside):
    """The waiting row is not started while the other row's gate is pending, over a restart too. Once it is decided
    the row starts and the refused call, not its brief, answers it, even if the asking row was set aside."""
    d, pod = lab(tmp_path, hosts=_hosts(rows), mode="supervised", type_=owner), DirPod(tmp_path)
    said, decided = dict[str, list[str]](), list[str]()
    script, calls = role_script("handler", _works(d, pod, ask, WAITS, said, decided))
    c = coordinator(d, FakeRuntime(script), pod=pod)
    try:
        _seeded(c.store, rows)
        _ticks(c, 6)
        [gate] = GT.pending(c.store.state)
        asker = gate["handler"]
        [waits] = [r for r in rows if r != asker]
        assert f"{asker} asked first" in said[waits][0]
        c.close()
        c = coordinator(d, FakeRuntime(script), pod=pod)
        if aside == "pending":
            on_row(d, "defer", asker)
        _ticks(c, 2)
        assert {r: len(x) for r, x in said.items()} == dict.fromkeys(rows, 1), said
        decided.append(word)
        on_row(d, word, asker, step=gate["next_step"])
        if aside == "decided":
            on_row(d, "defer", asker)
        _ticks(c, 4)
        assert len(said[waits]) >= 2 and not [g for g in c.store.log.events(kinds=("gate.open",)) if g.get("ask") == "fault"]
        assert ("denied" in said[waits][1]) is (word == "deny") and "parked" not in said[waits][1], said[waits]
        assert aside is None or len(said[asker]) == 1
        again = [x for x in calls if x["scope_item"] == waits][1]
        assert "Gate decision" not in again["first"] + again["extra"] and GT.DENIALS_HEAD not in again["first"]
        assert "denied" not in c.store.read(lambda st, mp: SP.stage_brief(st, mp, waits)[0])
    finally:
        c.close()


def test_a_hand_back_that_names_a_next_stage_and_no_wait_waits_for_nothing(tmp_path):
    """The stage named starts while the other row's gate is pending; needing that decision after all, it is refused
    and told so again, and opens no gate of its own."""
    d, pod, said = lab(tmp_path, hosts=HOSTS, mode="supervised"), DirPod(tmp_path), dict[str, list[str]]()
    script, _ = role_script("handler", _works(d, pod, USE, NEXT, said, []))
    c = coordinator(d, FakeRuntime(script), pod=pod)
    try:
        _seeded(c.store, HOSTS)
        _ticks(c, 6)
        [gate] = GT.of(c.store.state, kind="cred-use")
        [other] = [r for r in HOSTS if r != gate["handler"]]
        assert len(said[other]) >= 2 and all("asked first" in x for x in said[other])
        assert not any(e.get("waiting_for") for e in c.store.log.events(kinds=("handler.return",)))
    finally:
        c.close()


@pytest.mark.parametrize(("ask", "rows", "owner"), ASKS.values(), ids=ASKS)
def test_a_denial_the_policy_gave_and_its_row_was_not_told_sends_no_other_row_to_wait(tmp_path, ask, rows, owner):
    """The policy's denial of a credential or a destination is that gate's alone, so the other row's request asks on
    its own row; its denial of a burst or a build stands on the host and refuses the request."""
    d = lab(tmp_path, hosts=_hosts(rows), mode="supervised", type_=owner)
    pod = DirPod(tmp_path)
    with EventStore(d) as s:
        _seeded(s, rows)
        ctxs = [context_of(d, "handler", f"w{n}", store=s, scope_item=r) for n, r in enumerate(rows)]
        first, second = (text_caller(mcp_over(ctx, pod)) for ctx in ctxs)
        spawn(s, rows[0], worker_id="worker:w0")
        first(ask[0], **ask[1])
        [gate] = GT.pending(s.state)
        s.apply({"kind": "gate.decide", "scope_item": gate["handler"], "next_step": gate["next_step"],
                 "status": "denied"}, actor="coordinator")
        ret(s, rows[0], ending="parked")                        # a host's rows run one at a time
        spawn(s, rows[1], worker_id="worker:w1")
        said = second(ask[0], **ask[1])
        assert "asked first" not in said and not ctxs[1].waits(), said
        assert [g["handler"] for g in GT.pending(s.state)] == ([] if rows is ONE_HOST else [rows[1]])


@pytest.mark.parametrize("wrap", [False, True], ids=["nudges", "wrap-up"])
@pytest.mark.parametrize("pending", [True, False], ids=["pending", "decided"])
def test_a_session_that_never_hands_back_is_nudged_with_its_wait_and_ends_waiting_while_the_gate_is_pending(
        tmp_path, pending, wrap):
    """It gets its nudges, each saying how to wait, or its wrap-up turn, whose last text is kept. Once the gate is
    decided it ends as any session without a hand-back."""
    d = lab(tmp_path, hosts=HOSTS, mode="supervised")
    with EventStore(d) as s:
        _seeded(s, HOSTS)
        gate = GA.gate("cred-use", SI, "use the key", cred=KEY)
        s.apply(gate, actor="coordinator")
        ctx = context_of(d, "handler", "w2", store=s, scope_item=HOSTS[1])
        assert "asked first" in text_caller(mcp_over(ctx, DirPod(tmp_path)))(USE[0], **USE[1])

        def last(session, text):
            if not pending:
                s.apply({"kind": "gate.decide", "scope_item": SI, "next_step": gate["next_step"], "status": "denied"},
                        actor="coordinator")
            return end("the route found so far")
        turns: list[Any] = ([end("one", context_used=200, context_size=1000), last] if wrap else
                            [end("one"), end("two"), last])
        session = ScriptedSession(*turns)
        out, _, _ = drive_session(ctx, session, **({"retire": Line(tokens=150)} if wrap else {}))
        assert out.turns == len(turns) and out.last_text == "the route found so far"
        assert out.status == ("handback" if pending else "retired" if wrap else "no_handback")
        assert ctx.handbacks == ([{"waiting_for": "decision", "waiting_on": {"cred": [KEY]}}] if pending else [])
        if wrap:
            assert out.wrapup is not None and out.wrapup.kept_text == "the route found so far"
        else:
            assert all(GA.asked_first(gate) in p for p in session.prompts[1:])


@pytest.mark.parametrize("wrote", [{"coverage_verdict": "clean"}, {"blocked_on": "which portal first?", "choices": [
    {"label": "the public one", "effect": "go on"}, {"label": "neither", "effect": "set aside"}]}, NEXT,
                                   {**WAITS, "guardrail_blocked": True}])
def test_a_hand_back_waits_only_when_it_says_so_and_the_ledger_takes_the_wait_the_tool_took(tmp_path, wrote):
    """What the session wrote is all that makes its row wait. One that reports a refusal beside the wait is recorded
    with both."""
    d = lab(tmp_path, hosts=HOSTS, mode="supervised")
    with EventStore(d) as s:
        _seeded(s, HOSTS)
        spawn(s, HOSTS[1], worker_id="worker:w2")
        s.apply(GA.gate("cred-use", SI, "use the key", cred=KEY), actor="coordinator")
        ctx = context_of(d, "handler", "w2", store=s, scope_item=HOSTS[1])
        use = text_caller(mcp_over(ctx, DirPod(tmp_path)))
        use(USE[0], **USE[1])
        use("handback", summary="done", **wrote)
        [back] = ctx.handbacks
        assert back.get("waiting_on") == ({"cred": [KEY]} if "waiting_for" in wrote else None)
        if "waiting_for" in wrote:
            ret(s, HOSTS[1], ending="handback", waiting_for=back["waiting_for"], waiting_on=back["waiting_on"],
                guardrail_blocked=back["guardrail_blocked"], cause="provider")
            assert next(h for h in s.state["handlers"] if h["scope_item"] == HOSTS[1])["waiting_on"] == {"cred": [KEY]}


def test_a_request_for_what_the_gates_of_two_other_rows_ask_waits_for_both(tmp_path):
    """A request names two bursts, each asked about by the gate of another row of its host: it opens nothing, its
    reply says how the row waits, and its hand-back waits for both."""
    d = lab(tmp_path, mode="supervised")
    with EventStore(d) as s:
        rows = on_one_host(s, SI, 3)
        for row, path in zip(rows, ("/admin", "/login"), strict=False):
            s.apply(GA.gate("noise", row, f"sweep {path}", burst=[path]), actor="coordinator")
        ctx = context_of(d, "handler", "w3", store=s, scope_item=rows[2])
        use = text_caller(mcp_over(ctx, DirPod(tmp_path)))
        said = use("gate_request", kind="noise", next_step="sweep both", burst=["/admin", "/login"])
        assert said.startswith("parked: nothing recorded") and all(f"{r} asked first" in said for r in rows[:2])
        use("handback", summary="both wait", waiting_for="decision")
        assert ctx.handbacks[-1]["waiting_on"] == {"burst": ["/admin", "/login"]} and len(GT.pending(s.state)) == 2


def _relays(d) -> Callable[[dict], dict]:
    """A handler session that asks for port 445: it hands back the wait its refusal names, or is done with the port."""
    def works(call: dict) -> dict:
        si = call["scope_item"]
        with ThreadPoolExecutor(1) as thread, EventStore(d) as s:
            ctx = context_of(d, "handler", call["worker_id"], store=s, scope_item=si)
            use = text_caller(mcp_over(ctx, FakeExec({})))
            if "waiting_for=\"port\"" not in thread.submit(use, "listener_request", port=445).result():
                return handback("relayed", coverage_verdict="clean")
            told = thread.submit(use, "handback", summary="445 is refused", waiting_for="port").result()
            assert told.startswith("hand-back recorded"), told
            return {"handback": ctx.handbacks[-1], "usage": Usage(context_used=10_000, context_size=200_000)}   # resumed
    return works


def _bookings(s: EventStore) -> list[tuple[str, str | None]]:
    return [(e["kind"], e.get("handler") or e.get("scope_item")) for e in s.log.events(
        kinds=("listener.alloc", "handler.spawn", "listener.release"))]


def test_rows_that_wait_for_a_port_start_once_each_with_it_booked_in_the_order_they_waited(
        tmp_path, clock):  # noqa: F811 (fixture)
    """The holder is at work, then held by the operator with nothing left listening. The row that waited first ranks
    last; the second starts only once the first is done with the port. Nobody is asked."""
    second, first = "10.0.0.6", "10.0.0.7"
    d = lab(tmp_path, hosts=(SI, second, first), pod={"vpn": "lab.ovpn"}, budgets={"max_concurrent_handlers": 3})
    rt = FakeRuntime(role_script("handler", _relays(d))[0])
    hold_target(rt, SI)
    go = {si: hold_target(rt, si) for si in (first, second)}

    async def drive() -> None:
        c = coordinator(d, rt, files=dict(DELIV))
        seed(c.store, SI, second, first)
        c.store.apply({"kind": "listener.alloc", "port": 445, "handler": SI})

        def waits(si: str) -> bool:
            return bool((c.store.log.scoped(si, ("handler.return",)) or {}).get("waiting_for"))
        run = await run_until(c, lambda: len(calls_of(rt, "handler")) == 3)
        for si, at in ((first, "01:00"), (second, "02:00")):
            clock(at)
            go[si].set()
            await eventually(lambda si=si: waits(si))
        await asyncio.sleep(0.2)
        assert len(calls_of(rt, "handler")) == 3                              # neither is started to ask again
        assert not GT.pending(c.store.state)
        go[first].clear()
        on_row(d, "hold", SI)
        await eventually(lambda: len(calls_of(rt, "handler")) == 4)
        await asyncio.sleep(0.2)
        assert calls_of(rt, "handler", "scope_item")[3:] == [first]
        again = calls_of(rt, "handler")[3]
        assert again["resume"] and "booked for you now: 445" in again["extra"]
        go[first].set()
        await eventually(lambda: len(calls_of(rt, "handler")) == 5)
        assert calls_of(rt, "handler", "scope_item")[4:] == [second]
        assert _bookings(c.store)[4:] == [
            x for si in (first, second)
            for x in (("listener.release", None), ("listener.alloc", si), ("handler.spawn", si))]
        run.cancel()
        await asyncio.gather(run, return_exceptions=True)
    asyncio.run(drive())


def test_a_wait_for_a_port_outlasts_a_restart_while_a_relay_listens_or_the_pod_does_not_answer(tmp_path):
    """Its run pauses and its journal says who holds the port; the run after the relay ended starts the row."""
    waits = "10.0.0.6"
    d = lab(tmp_path, hosts=(SI, waits), pod={"vpn": "lab.ovpn"})
    with private(d) as s:
        seed(s, SI, waits)
        for si, n, back in ((SI, "a", {}), (waits, "b", {"waiting_for": "port", "waiting_on": {"port": ["445"]}})):
            spawn(s, si, worker_id=f"worker:handler-{n}")
            if si == SI:
                s.apply({"kind": "listener.alloc", "port": 445, "handler": SI})
            ret(s, si, summary="mapped", ending="handback", **back)
    on_row(d, "defer", SI)
    pod, rt = FakeExec(dict(DELIV)), FakeRuntime(role_script("handler", _relays(d))[0])
    pod.listening = {445}
    for unasked in (False, True):
        if unasked:
            pod.listens_on = FakeExec.sh.__get__(pod)             # type: ignore[method-assign]  # it runs no such script
        assert run_coordinator(coordinator(d, rt, pod=pod, wait_for_operator=False)) == "paused"
        with EventStore(d) as s:
            told = [e["text"] for e in s.log.events(kinds=("journal",)) if "waiting" in e["text"]][-1]
            assert f"{waits} waits for port 445 of the pod" in told and f"{SI} holds 445 (no session)" in told
            assert not calls_of(rt, "handler") and s.state["listeners"][0]["handler"] == SI
    del pod.listens_on
    pod.listening.clear()
    run_coordinator(coordinator(d, rt, pod=pod, wait_for_operator=False))
    assert calls_of(rt, "handler", "scope_item")[:1] == [waits]
    with EventStore(d) as s:
        assert _bookings(s)[3:6] == [("listener.release", None), ("listener.alloc", waits), ("handler.spawn", waits)]
        assert s.verify()
