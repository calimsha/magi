"""The commands on a session (steer!, handback, budget, retire, cancel): when they are available, what `submit`
refuses or writes, and that a request reaches only the session it was taken for. The beat's interrupt is
`test_planner_interrupts.py`'s, the operator's words on a row `test_row_holds.py`'s."""
import asyncio
from types import SimpleNamespace
from typing import Any, cast

import pytest
from fixtures.coordinator import (
    SI,
    FakeRuntime,
    calls_of,
    coordinator,
    handback,
    handler_script,
    hold_target,
    lab,
)
from fixtures.heartbeat import live_heartbeat
from fixtures.wait import eventually

from magi.commands import REGISTRY
from magi.coordinator import live_commands as LV
from magi.coordinator import seeding as SD
from magi.coordinator import stages as ST
from magi.coordinator.commands import command_event, submit
from magi.coordinator.loop import execute_live
from magi.state import Refused
from magi.state.store import Written
from magi.state.tracks import coverage_row

OTHER = "10.0.0.99"
ROWS: dict[str, dict[str, Any]] = {
    "untouched": {"state": "untouched"}, "in_progress": {"state": "in_progress"},
    "covered": {"state": "covered", "verdict": "clean"}, "deferred": {"state": "deferred"},
    "held": {"state": "deferred", "held": True}, "revisit": {"state": "revisit", "revisits": [{"by": "cred"}]}}
# a session's command as `submit` records it for a running session: the request for its event, typed as it was
STEER_ASK = {"events": [{"kind": "steer", "scope_item": SI, "text": "look at 8080", "interrupt": True}],
             "word": f"/steer! {SI}"}
HANDBACK_ASK = {"events": [{"kind": "handler.end", "scope_item": SI, "how": "wrap_up", "reason": "wrap up"}],
                "word": f"/handback {SI}"}
RETIRE_ASK = {"events": [{"kind": "handler.end", "scope_item": SI, "how": "retire", "reason": "retired by the operator"}],
              "word": f"/retire handler:{SI}"}
OFFLINE, IDLE, RUNNING = "offline", "idle", "running"     # no coordinator / a coordinator, no worker on SI / SI's handler runs


def _row(si: str, name: str, **extra: Any) -> dict[str, Any]:
    return {"scope_item": si, "verdict": "not_reached", "review": "none", **ROWS[name], **extra}


def _state(name: str) -> dict[str, Any]:
    """A snapshot with SI in row state `name`."""
    return {"coverage": [_row(SI, name)], "gates": {"open": []}, "handlers": [], "steers": [], "cred_approvals": []}


# ---------------------------------------------------------------- the registry

def _ctx(st: dict, *, alive: bool = False, workers: tuple[str, ...] = ()) -> Any:
    return cast(Any, SimpleNamespace(state=st, store=SimpleNamespace(state=st), alive=alive, workers=list(workers)))


def test_every_live_command_is_a_registry_command_of_its_own_name():
    assert set(LV.COMMANDS) <= set(REGISTRY)


def test_the_worker_commands_are_available_while_a_worker_runs():
    st = _state("untouched")
    for slug in ("handback", "budget", "retire"):
        cmd = REGISTRY[slug]
        assert cmd.available(_ctx(st))[0] is False and cmd.available(_ctx(st))[1], slug
        assert cmd.available(_ctx(st, alive=True))[0] is False and cmd.available(_ctx(st, alive=True))[1], slug
        ok, why = cmd.available(_ctx(st, alive=True, workers=(f"handler:{SI}",)))
        assert ok is True and f"handler:{SI}" in why, slug
    scout = _ctx(st, alive=True, workers=("scout:10.0.0.9",))
    ok, why = REGISTRY["budget"].available(scout)
    assert ok is True and "scout:10.0.0.9" in why                              # budget raises any worker's
    both = _ctx(st, alive=True, workers=(f"handler:{SI}", "scout:x"))
    for slug in ("handback", "retire"):                    # a session's command is a handler session's event alone
        assert REGISTRY[slug].available(scout)[0] is False, slug
        assert cast(Any, REGISTRY[slug].choices)(both)["target"] == [SI], slug
    for slug in ("steer", "steer!"):
        assert REGISTRY[slug].available(_ctx(st)) == (True, ""), slug             # with no live session a steer is queued
    live = _ctx(st, alive=True, workers=("scout:x",))
    assert cast(Any, REGISTRY["steer"].choices)(live)["target"] == ["*", SI, "scout:x"]
    assert cast(Any, REGISTRY["steer!"].choices)(live)["target"] == [SI]       # a row's steer: one row, no other worker


# ---------------------------------------------------------------- submit

class _Log:
    """The log of a ledger that records a session running on each row of `sessions` (its `handler.spawn` at #1, no
    return after it) and none on any other."""

    def __init__(self, sessions: tuple[str, ...] = ()):
        self.sessions = sessions

    def scoped(self, si: str, kinds) -> dict | None:
        return {"kind": "handler.spawn", "seq": 1, "scope_item": si} if si in self.sessions else None


class _Store:
    """The EventStore surface `submit` writes through: records each event with its actor at the next position."""

    def __init__(self, st: dict, sessions: tuple[str, ...] = ()):
        self.state = st
        self.log = _Log(sessions)
        self.written: list[tuple[str | None, dict]] = []

    def apply(self, ev: dict, *, actor: str | None = None) -> str:
        self.written.append((actor, ev))
        if ev["kind"] == "request":
            return f"request #{len(self.written)}: recorded"
        if ev["kind"] != "steer":
            return "delta"
        return f"steer #{sum(e['kind'] == 'steer' for _, e in self.written)} {ev['scope_item']}: {ev['text']!r}"

    def apply_many(self, evs, *, actor: str | None = None) -> Written:
        deltas = [self.apply(ev, actor=actor) for ev in evs]
        return Written(deltas, list(range(len(self.written) - len(deltas) + 1, len(self.written) + 1)), [])

    def projected(self, name: str) -> "_Store":
        return self

    def ask(self, name: str, question):
        return question(self.projected(name))

    def grant(self) -> object:                 # the admit step with no run live (`commands.admit_alone`)
        return object()

    def revoke(self) -> None:
        pass

    def open(self) -> list:                    # no request is open: the state folds no command
        return []


_n = iter(range(10**6))


def _bound(st: dict, ev: dict) -> str:
    """What a request record is bound to in state `st`: "session", "run" or, for hold and reopen, "engagement"."""
    if "events" in ev:
        return "session"
    if ev["cmd"] in ("hold", "reopen"):
        return "engagement"
    named = coverage_row(st, LV.scope_item(ev["target"])) is not None
    return "session" if named and ev["cmd"] in LV.ON_SESSION else "run"


def _refused_over(got: tuple[Any, ...], name: str) -> bool:
    """`got`, what `_submit` returned, is a refusal that names `name` and wrote nothing."""
    outcome, why, wrote, asked = got
    return outcome == "refused" and name in why and wrote == asked == []


def _submit(tmp_path, st: dict, cmd: dict, situation: str = OFFLINE, running: tuple[str, ...] = (SI,),
            workers: tuple[str, ...] = (), sessions: tuple[str, ...] | None = None,
            ) -> tuple[str, str | None, list[tuple[str | None, dict]], list[dict]]:
    """("ok"|"refused", the reason or None, the writes that are no request, the requests as named). The ledger
    records a session on the rows the heartbeat lists unless `sessions` names them."""
    d = tmp_path / f"e{next(_n)}"
    d.mkdir()
    up = running if situation == RUNNING else ()
    if situation != OFFLINE:
        live_heartbeat(d, "running", running=up, workers=[*(f"handler:{t}" for t in up), *workers], run="r1")
    store = _Store(st, up if sessions is None else sessions)
    try:
        submit(d, cmd, store)
        out, reason = "ok", None
    except Refused as e:
        out, reason = "refused", str(e)
    commands = [ev for _a, ev in store.written if ev["kind"] == "request"]
    assert all(("session" if "spawn" in ev else "run" if "run" in ev else "engagement") == _bound(st, ev)
               for ev in commands)
    return (out, reason, [(a, ev) for a, ev in store.written if ev["kind"] != "request"],
            [{k: v for k, v in ev.items() if k not in ("kind", "scope_item", "bound", "run", "spawn")}
             for ev in commands])


def test_submit_steer_records_the_steer_alone_with_no_running_session_and_asks_for_it_bound_to_a_running_session(tmp_path):
    """With no session the steer is queued for the row's next one; with one, `/steer!` is an interrupting request
    bound to it."""
    steer = ("operator", {"kind": "steer", "scope_item": SI, "text": "look at 8080"})
    cmd = {"cmd": "steer!", "target": SI, "text": "look at 8080"}
    for name in ROWS:
        for situation in (OFFLINE, IDLE):
            assert _submit(tmp_path, _state(name), cmd, situation) == ("ok", None, [steer], []), name
        assert _submit(tmp_path, _state(name), cmd, RUNNING) == ("ok", None, [], [STEER_ASK]), name
    other = {"cmd": "steer!", "target": OTHER, "text": "x"}
    for situation in (OFFLINE, RUNNING):
        assert _refused_over(_submit(tmp_path, _state("untouched"), other, situation), OTHER), situation


def test_a_session_command_names_a_scope_item_never_another_worker(tmp_path):
    """`/steer!`, `/handback` and `/retire` act on a row's handler session, so a key that names no row is refused."""
    workers = ("reviewer:deliverable",)
    for cmd in ({"cmd": "steer!", "target": "reviewer:deliverable", "text": "x"},
                {"cmd": "handback", "target": "reviewer:deliverable"},
                {"cmd": "retire", "target": "reviewer:deliverable"}):
        assert _refused_over(_submit(tmp_path, _state("untouched"), cmd, IDLE, workers=workers), "reviewer:deliverable"), cmd


@pytest.mark.parametrize(("cmd", "recorded"), [
    ({"cmd": "handback", "target": SI, "note": "wrap up"}, HANDBACK_ASK),
    ({"cmd": "budget", "target": f"handler:{SI}", "add": 50},
     {"cmd": "budget", "target": f"handler:{SI}", "add": 50, "word": f"/budget handler:{SI}"}),
    ({"cmd": "retire", "target": f"handler:{SI}"}, RETIRE_ASK)], ids=["handback", "budget", "retire"])
def test_submit_hands_a_worker_command_to_a_running_session_only(tmp_path, cmd, recorded):
    """`handback` and `retire` ask for a `handler.end`; `budget` is the named ask the coordinator carries out."""
    for name in ROWS:
        for situation in (OFFLINE, IDLE):
            assert _refused_over(_submit(tmp_path, _state(name), cmd, situation), cmd["target"]), (name, situation)
        assert _submit(tmp_path, _state(name), cmd, RUNNING) == ("ok", None, [], [recorded]), name


@pytest.mark.parametrize("cmd", [{"cmd": "steer!", "target": SI, "text": "look"},
                                 {"cmd": "handback", "target": SI, "note": "wrap up"},
                                 {"cmd": "budget", "target": f"handler:{SI}", "add": 50},
                                 {"cmd": "retire", "target": f"handler:{SI}"}],
                         ids=["steer!", "handback", "budget", "retire"])
def test_a_session_command_the_heartbeat_takes_for_a_session_the_ledger_shows_ended_is_refused_and_records_nothing(
        tmp_path, cmd):
    """Bound to neither session nor run, it would reach whichever session the row runs at the coordinator's poll."""
    assert _refused_over(_submit(tmp_path, _state("in_progress"), cmd, RUNNING, sessions=()), cmd["target"])


def test_submit_retire_names_a_scope_item_and_budget_any_worker(tmp_path):
    assert _refused_over(_submit(tmp_path, _state("untouched"), {"cmd": "retire", "target": "reviewer:deliverable"}, IDLE,
                   workers=("reviewer:deliverable",)), "reviewer:deliverable")
    budget = {"cmd": "budget", "target": "reviewer:deliverable", "add": 5}
    assert _submit(tmp_path, _state("untouched"), budget, IDLE, workers=("reviewer:deliverable",)) == (
        "ok", None, [], [{**budget, "word": "/budget reviewer:deliverable"}])


# ---------------------------------------------------------------- the coordinator

def test_a_budget_bound_to_a_running_session_reaches_it_and_one_bound_to_another_start_does_not(tmp_path):
    """A session is named by the position of its recorded start."""
    d = lab(tmp_path)
    rt = FakeRuntime(handler_script(handback("one", next_objective="two", next_stop_condition="done"))[0])
    hold_target(rt, SI)

    async def go() -> list[tuple]:
        c = coordinator(d, rt)
        SD.seed(c)
        ST.allocate(c)
        await eventually(lambda: calls_of(rt, "handler"))
        start = (c.store.log.scoped(SI, ("handler.spawn",)) or {})["seq"]
        budget = {"cmd": "budget", "target": f"handler:{SI}", "add": 50}
        try:
            return [execute_live(c, {**budget, "spawn": n}) for n in (start, start - 1)]
        finally:
            c.apply({"kind": "run.stop", "why": "stop", "now": True})
            c.poll_commands()
            await c.effects.join()
            c.close()
    applied, other = asyncio.run(go())
    assert applied[:2] == ("applied", None) and other[:2] == ("lapsed", "session-ended")


@pytest.mark.parametrize("successor", [False, True], ids=["returned", "another began"])
@pytest.mark.parametrize("cmd", [{"cmd": "steer!", "target": SI, "text": "look at 8080"},
                                 {"cmd": "handback", "target": SI, "note": "wrap up"},
                                 {"cmd": "budget", "target": f"handler:{SI}", "add": 50},
                                 {"cmd": "retire", "target": f"handler:{SI}"},
                                 {"cmd": "cancel", "target": f"handler:{SI}"}],
                         ids=["steer!", "handback", "budget", "retire", "cancel"])
def test_a_command_on_a_session_that_returned_before_the_pass_read_it_lapses_and_reaches_no_successor(
        tmp_path, cmd, successor):
    """O3: a wrap-up or a cancel meant for one session must not end the next one of its row."""
    d = lab(tmp_path)
    rt = FakeRuntime(handler_script(handback("one", next_objective="two", next_stop_condition="done"))[0])
    held = hold_target(rt, SI)

    async def go() -> tuple[list[dict], dict]:
        c = coordinator(d, rt)
        SD.seed(c)
        ST.allocate(c)
        await eventually(lambda: calls_of(rt, "handler"))
        [at] = c.store.apply_many([command_event(c.store, cmd, None)], actor="operator").positions     # not read yet
        held.set()
        await c.effects.drain(5)
        assert not c.running
        if successor:
            hold_target(rt, SI)
            ST.allocate(c)
            await eventually(lambda: len(calls_of(rt, "handler")) == 2)
        c.poll_commands()
        await asyncio.sleep(0.05)
        [receipt] = [e for e in c.store.log.events(at, ("receipt",)) if e.get("act") == at]
        written = list(c.store.log.events(at, ("steer", "handler.end")))
        assert not rt.cuts and bool(c.running) is successor
        c.apply({"kind": "run.stop", "why": "stop", "now": True})
        c.poll_commands()
        await c.effects.join()
        c.close()
        return written, receipt
    written, receipt = asyncio.run(go())
    assert written == [] and (receipt["outcome"], receipt["reason"]) == ("lapsed", "superseded")
