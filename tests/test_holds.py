"""The run's holds as a session's read and the pass meet them (`state/holds.py`): one reader over the ledger and the
clock, asked inside the read it decides, so a hold set after a decision and before the read that would tell it
withholds it. A notice stands while its hold does, and a session's command ends with its session."""
import asyncio
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta

import pytest
from fixtures import ledger_seed
from fixtures.coordinator import coordinator, decided, idle_runtime, lab, open_gate, open_gates, result_reads
from fixtures.coordinator_gates import _spend
from fixtures.engyaml import amend_engagement
from fixtures.ledger_seed import cleaned, ret, seed, spawn
from fixtures.tuned import tuned
from fixtures.worker import context_of, mcp_over, text_caller

from magi.coordinator.loop import Coordinator
from magi.engagement.settings import change_settings, reset_setting
from magi.state import EventStore

clock = ledger_seed.clock  # the shared fixture of fixtures.ledger_seed, named here for pytest
SI, W1 = "10.0.0.5", "worker:w1"
MARKER = "write a marker file on the target"
T_IN = datetime(2026, 10, 10, 9, 0, tzinfo=UTC)
WINDOW = {"window": {"start": "2026-10-10T08:00:00Z", "end": "2026-10-10T18:00:00Z"}}


def _writes(d, *events: dict, actor: str | None = None) -> None:
    """`events` recorded through a store of their own, as another process writes them."""
    store = EventStore(d)
    try:
        for ev in events:
            store.apply(ev, actor=actor)
    finally:
        store.close()


def _running(d, now: list[datetime]) -> Coordinator:
    """A coordinator over `d` whose clock reads `now[0]`, SI's session `w1` running with a gate it asked decided."""
    c = coordinator(d, idle_runtime(), clock=lambda: now[0])
    seed(c.store, SI)
    spawn(c.store, SI, worker_id=W1, stage="unwritten")
    open_gate(c.store, SI, "state-change", MARKER, actor=W1, facts={"object": ["file/marker"]})
    return c


def _tools(c: Coordinator, worker: str = "w1") -> Callable[..., str]:
    """The calls of SI's session `worker`, whose asks `c` answers as it does a running handler's: the text of each."""
    tuned("coordinator.gates.ANSWER_S", 0.01)
    return text_caller(mcp_over(context_of(c.eng_dir, "handler", worker, store=c.store, scope_item=SI,
                                           gate_answer=lambda gate, wid: c.gate_answer(SI, gate, wid))))


def _tells(c: Coordinator) -> dict[str, Callable[[], bool]]:
    """Each carrier of a session's read, by whether what it reads now tells the decision."""
    def called() -> bool:
        return c.inbox.decision(SI, W1, (SI, MARKER)) is not None

    def asked(**args) -> Callable[[], bool]:
        return lambda: "approved" in _tools(c)("gate_request", kind="state-change", **args).lower()
    return {"result": lambda: "APPROVED" in (result_reads(c, SI)() or ""), "call": called,
            "asked again": asked(next_step=MARKER),
            "asked in other words": asked(next_step="leave a marker", object="file/marker"),
            "brief": lambda: bool(c.inbox.brief(SI, W1).told),
            "scout": lambda: bool(c.inbox.scout(SI).told)}


HOLDS: dict[str, tuple[Callable, Callable]] = {          # how each hold is set, and lifted
    "stop": (lambda d, now: _writes(d, {"kind": "run.stop"}),
             lambda d, now: _writes(d, {"kind": "run.end", "status": "stopped", "cause": "operator", "why": "stop"})),
    "finish": (lambda d, now: _writes(d, {"kind": "finish"}, actor="operator"),
               lambda d, now: _writes(d, {"kind": "finish.withdraw", "reason": "go on"}, actor="operator")),
    "window": (lambda d, now: now.__setitem__(0, T_IN + timedelta(hours=10)), lambda d, now: now.__setitem__(0, T_IN)),
    "spend": (lambda d, now: _spend(d, 10.0),
              lambda d, now: _writes(d, {"kind": "setting.set", "key": "budgets.max_cost_usd", "value": 20.0})),
}


@contextmanager
def _as_it_pins(store: EventStore, act: Callable[[], None], monkeypatch) -> Iterator[None]:
    """`act` done as the block's first read of `store` takes its head: the last instant before the read that decides."""
    pinned, todo = store.pinned, [act]

    @contextmanager
    def first():
        while todo:
            todo.pop()()
        with pinned() as at:
            yield at
    with monkeypatch.context() as m:
        m.setattr(store, "pinned", first)
        yield
    assert not todo


@pytest.mark.parametrize("carrier", ("result", "call", "asked again", "asked in other words", "brief", "scout"))
@pytest.mark.parametrize("hold", HOLDS)
def test_g4_a_hold_set_between_a_decision_and_the_read_that_would_tell_it_withholds_it(
        tmp_path, monkeypatch, hold, carrier):
    """G4: a hold set as a session's read takes its head keeps a decided gate out of that read; the first read once
    the hold is lifted shows it."""
    now = [T_IN]
    d = amend_engagement(lab(tmp_path, mode="supervised", budgets={"max_cost_usd": 10}), roe=WINDOW)
    c = _running(d, now)
    try:
        decided(c.store, SI, "approved", MARKER)
        tells, (put, lift) = _tells(c)[carrier], HOLDS[hold]
        with _as_it_pins(c.store, lambda: put(d, now), monkeypatch):
            assert not tells()
        assert [g["status"] for g in open_gates(c.store, None)] == ["approved"]
        lift(d, now)
        assert tells()
    finally:
        c.close()


def test_g4_a_call_waiting_for_its_decision_is_answered_with_none_once_the_operator_closed_the_window(tmp_path):
    """G4: a call waiting for its gate is answered with no decision once the operator set a blackout, before any pass
    reread the settings."""
    d = lab(tmp_path, mode="supervised")
    c = _running(d, [datetime.now(UTC)])
    tuned("coordinator.gates.ANSWER_S", 1)

    async def drive() -> None:
        call = asyncio.create_task(asyncio.to_thread(c.gate_answer, SI, (SI, MARKER), "w1"))
        await asyncio.sleep(0.1)
        change_settings(d, c.store, {"roe.blackout": [{"start": "2026-01-01T00:00:00Z"}]}, cfg=c.rt.cfg)
        decided(c.store, SI, "approved", MARKER)
        assert await call is None
        assert [g["status"] for g in open_gates(c.store, None)] == ["approved"]
        reset_setting(d, c.store, "roe.blackout", cfg=c.rt.cfg)
        tuned("coordinator.gates.ANSWER_S", 60)
        got = await asyncio.to_thread(c.gate_answer, SI, (SI, MARKER), "w1")
        assert got is not None and got.approved
    try:
        asyncio.run(asyncio.wait_for(drive(), 30))
    finally:
        c.close()


@pytest.mark.parametrize("status", ["approved", "denied"])
def test_g4_a_request_repeated_on_a_decided_gate_is_answered_by_the_sessions_own_read(tmp_path, status):
    """G4, G3: a decided gate's step asked again opens nothing; a session aside is told no decision, and the row's own
    session is answered with it by a recorded read that ends the gate."""
    c = _running(lab(tmp_path, mode="supervised"), [datetime.now(UTC)])
    step, sweep = "drop the test user", "sweep the login page"
    try:
        open_gate(c.store, SI, "state-change", step, actor=W1, facts={"object": ["user/magi-a"]})
        open_gate(c.store, SI, "noise", sweep, actor=W1, facts={"burst": ["/login"]})
        for asked in (MARKER, step, sweep):
            decided(c.store, SI, status, asked, note="once only")
        opened = c.store.log.events(kinds=("gate.open",))
        ret(c.store, SI, ending="parked")
        spawn(c.store, SI, worker_id="worker:w3", stage="aside", producer="owed")
        again = ({"kind": "state-change", "next_step": MARKER},
                 {"kind": "state-change", "next_step": step, "object": "user/magi-a"},
                 {"kind": "noise", "next_step": "try more logins", "burst": "/login"})
        for args in again:
            text = _tools(c, "w3")("gate_request", **args)
            assert text.startswith("parked:") and status not in text.lower() and "once only" not in text, text
        assert c.store.log.events(kinds=("gate.open",)) == opened
        text = _tools(c, "w3")("gate_request", kind="noise", next_step="try two pages", burst=["/login", "/admin"])
        assert text.startswith("parked:") and "Left out:" in text and status not in text.lower(), text
        assert [(g["status"], g["facts"].get("burst")) for g in open_gates(c.store, None)] == [
            (status, None), (status, None), (status, ["/login"]), ("pending", ["/admin"])]
        opened = c.store.log.events(kinds=("gate.open",))
        ret(c.store, SI, ending="handback")
        spawn(c.store, SI, worker_id=W1, resume=True)
        for args in again:
            text = _tools(c)("gate_request", **args)
            assert text.startswith(f"{status}: ") and "once only" in text, text
        assert [g["status"] for g in open_gates(c.store, None)] == ["pending"]
        assert c.store.log.events(kinds=("gate.open",)) == opened
        assert [list(e["told"]) for e in c.store.log.events(kinds=("session.read",)) if e.get("told")] == [
            [MARKER], [step], [sweep]]
        told = _tools(c)("gate_request", **again[2])                # told: the burst's decision reads as it stands
        assert ("standing: nothing recorded" if status == "approved" else "the operator denied the burst /login") in told
    finally:
        c.close()


@pytest.mark.parametrize("other", ["pending", "denied"])
def test_g4_one_gates_decision_answers_a_request_only_when_that_gate_asks_about_all_of_it(tmp_path, other):
    """G4: a request that reaches past one decided gate opens nothing and is told no decision; each comes by the
    session's own read."""
    c = _running(lab(tmp_path, mode="supervised"), [datetime.now(UTC)])
    step, both = "drop the test user", ["file/marker", "user/magi-a"]
    try:
        open_gate(c.store, SI, "state-change", step, actor=W1, facts={"object": ["user/magi-a"]})
        decided(c.store, SI, "approved", MARKER)
        if other == "denied":
            decided(c.store, SI, "denied", step)
        head, call = c.store.state["last_seq"], _tools(c)
        for args, named in (({"next_step": "clean up", "object": both}, both),
                            ({"next_step": MARKER, "object": ["file/marker", "file/other"]}, ["file/marker", "file/other"])):
            text = call("gate_request", kind="state-change", **args)
            assert text.startswith("parked: nothing recorded") and all(o in text for o in named), text
            assert not [w for w in ("approved", "denied", "pending") if w in text.lower()], text
        assert c.store.state["last_seq"] == head
        read = result_reads(c, SI)() or ""
        assert ("APPROVED" in read, "DENIED" in read) == (True, other == "denied")
    finally:
        c.close()


@pytest.mark.parametrize("status", ["approved", "denied"])
def test_g4_the_refusal_of_a_removal_whose_gate_is_decided_says_nothing_of_the_decision(tmp_path, status):
    """G4: the refusal of a removal whose gate is decided, while the run stops, gives no decision and no note."""
    c = _running(lab(tmp_path, mode="supervised"), [datetime.now(UTC)])
    try:
        cleaned(c.store, SI, {"what": "web shell", "where": "/var/www/s.php", "cleanup_kind": "artifact"})
        call = _tools(c)
        assert call("record_cleanup", id="cl-1", status="resolved").startswith("REFUSED: ")
        [step] = [g["next_step"] for g in open_gates(c.store, "destructive")]
        c.store.apply({"kind": "run.stop"})
        decided(c.store, SI, status, step, note="once only")
        text = call("record_cleanup", id="cl-1", status="resolved")
        assert text.startswith("REFUSED: ") and not [w for w in ("APPROVED", "DENIED", "once only") if w in text], text
        assert [g["status"] for g in open_gates(c.store, "destructive")] == [status]
    finally:
        c.close()


def _blackout(*spans: tuple[str, str]) -> dict:
    return {"kind": "setting.set", "key": "roe.blackout", "value": [
        {"start": f"2026-11-01T{a}:00Z", "end": f"2026-11-01T{b}:00Z"} for a, b in spans]}


@pytest.mark.parametrize(("then", "told"), [
    pytest.param([[("02:00", "03:00"), ("05:00", "06:00")]], 1, id="another window added"),
    pytest.param([[("02:15", "04:00")]], 1, id="a longer one in its place"),
    pytest.param([[], [("02:00", "03:00")]], 2, id="lifted and set again"),
    pytest.param([[("02:30", "03:30")], [("02:00", "03:00")]], 2, id="put off and set again")])
def test_s5_a_hold_is_told_once_while_it_stands_without_a_break(tmp_path, clock, then, told):
    """The window's hold, told at 02:00, is told again only when a settings change between two passes let the run work
    in between."""
    now = [T_IN]

    def at(hhmm: str) -> None:
        clock(hhmm)
        now[0] = datetime.fromisoformat(f"2026-11-01T{hhmm}:00Z")
    at("01:00")
    c = _running(lab(tmp_path), now)
    try:
        c.store.apply(_blackout(("02:00", "03:00")))
        at("02:10")
        c.notify()
        for hhmm, spans in zip(("02:20", "02:25"), then, strict=False):
            at(hhmm)
            c.store.apply(_blackout(*spans))
        at("02:40")
        c.notify()
        c.notify()
        assert [e["about"] for e in c.store.log.events(0, ("notice",))] == ["roe"] * told
    finally:
        c.close()


def test_a_session_is_told_each_blackout_once_and_none_that_is_over(tmp_path, clock):
    """A notice ends with its blackout, whether or not a pass ran since the blackout ended."""
    d = amend_engagement(lab(tmp_path), roe={"blackout": [
        {"start": f"2026-11-01T{a}:00Z", "end": f"2026-11-01T{b}:00Z"} for a, b in (("02:00", "03:00"), ("04:00", "05:00"))]})
    now = [T_IN]

    def at(hhmm: str) -> None:
        clock(hhmm)
        now[0] = datetime.fromisoformat(f"2026-11-01T{hhmm}:00Z")
    at("01:00")
    c = coordinator(d, idle_runtime(), clock=lambda: now[0])
    try:
        seed(c.store, SI)
        spawn(c.store, SI, worker_id=W1, stage="unwritten")
        read = result_reads(c, SI)

        def told() -> int:
            return (read() or "").count("Rules of engagement:")
        seen = []
        for hhmm, passes in (("01:30", True), ("02:10", True), ("02:20", True), ("03:10", False), ("03:20", True),
                             ("04:10", True), ("04:20", True)):
            at(hhmm)
            if passes:
                c.notify()
            seen.append(told())
            if hhmm == "03:10":
                assert "Rules of engagement:" not in c.inbox.brief(SI, "worker:next").text
        assert seen == [0, 1, 0, 0, 0, 1, 0]
        assert c.inbox.brief(SI, "worker:next").text.count("Rules of engagement:") == 1
        assert [e["about"] for e in c.store.log.events(0, ("notice",))] == ["roe", "roe"]
    finally:
        c.close()


def test_a_command_its_session_did_not_read_ends_with_that_session(tmp_path):
    """The operator retires a running session, which returns before its beat reads the word: neither the row's next
    session nor that one resumed is retired by it, and one recorded since is read."""
    c = coordinator(lab(tmp_path), idle_runtime())
    retire = {"kind": "handler.end", "scope_item": SI, "how": "retire", "reason": "it repeats one request"}
    try:
        seed(c.store, SI)
        spawn(c.store, SI, worker_id=W1, stage="unwritten")
        c.store.apply(retire, actor="operator")
        urgent = c.inbox.urgent(SI)
        assert urgent is not None and urgent.how == "retire"            # not settled: the session returned first
        ret(c.store, SI, ending="error", session_id="sess-1")
        for start in ({"worker_id": W1, "resume": True, "session_id": "sess-1"}, {"worker_id": "worker:w2"}):
            spawn(c.store, SI, **start)
            assert c.inbox.urgent(SI) is None
            ret(c.store, SI, ending="error", session_id="sess-1")
        spawn(c.store, SI, worker_id="worker:w3")
        c.store.apply(retire, actor="operator")
        assert c.inbox.urgent(SI) is not None
    finally:
        c.close()
