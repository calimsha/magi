"""The scouts of the coverage's rows as works of the pass (`coordinator/seeding.py`): started from what the ledger
says a row waits for, settled by the pass while other works go on, and run again after a kill, a cut or a stop."""
from __future__ import annotations

import asyncio
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from fixtures.coordinator import (
    FakePlanner,
    FakeRuntime,
    calls_of,
    coordinator,
    decide,
    handback,
    hold_role,
    hold_target,
    lab,
    on_row,
    open_gate,
    open_gates,
    own_cfg,
    roles_of,
    run_coordinator,
    run_to_end,
    run_until,
    scout_answer,
    scout_script,
)
from fixtures.coordinator_gates import _spend
from fixtures.engyaml import amend_engagement, scoped
from fixtures.kill import kills
from fixtures.ledger_seed import planned, private, rows_of, seed
from fixtures.tuned import tuned
from fixtures.wait import eventually

from magi.coordinator import gate_kinds as GK
from magi.coordinator import seeding as SD
from magi.coordinator import tracking as TK
from magi.coordinator.commands import append_command
from magi.coordinator.turns import Turned
from magi.runtime.ending import Limiter
from magi.runtime.prompt import SCOUT_LIST, SCOUT_REPOSITORY
from magi.state import gates as GT
from magi.state.queries import map_host

ROW, OTHER = "shop.lab", "desk.lab"      # web domains under their bare names: a scout maps each, then a handler works it whole
NET, HOSTS = "10.0.0.0/24", ("10.0.0.5", "10.0.0.6")
WAF = "a WAF block page on every request"
SECRET = "nt hash 31d6cfe0d16ae931b73c59d7e0c089c0"
SSH = scout_answer(ports=["22/tcp:ssh"])


def _lab(tmp_path: Path, *rows: str, **kw: Any) -> Path:
    return scoped(tmp_path, [("domain", r) for r in rows or (ROW,)], **{"mode": "ctf", **kw})


def _log(d: Path, *kinds: str) -> list[dict]:
    with private(d) as s:
        return list(s.log.events(kinds=kinds or None))


def _marked(d: Path) -> set[str]:
    with private(d) as s:
        return {m["scope_item"] for m in s.state.get("target_memory") or () if m.get("rescout")}


def _on(rt: FakeRuntime, si: str = ROW) -> list[str]:
    """The role of each session on `si`, in order."""
    return [x["role"] for x in rt.calls if x["scope_item"] == si]


def _run(d: Path, rt: FakeRuntime, **kw: Any) -> str:
    return run_to_end(d, rt, wait_for_operator=False, **kw)


def _holds(d: Path) -> list[dict]:
    return [e for e in _log(d, "gate.open") if GT.holds(e)]


def _pending(d: Path) -> list[dict]:
    return [g for g in open_gates(d, None) if g["status"] == "pending"]


# ---------------------------------------------------------------- a kill

def _blocked_until_released(d: Path) -> Callable[[str, dict], dict]:
    """A script whose scouts are blocked, a port mapped first, until the operator let their row go on."""
    def script(role: str, call: dict) -> dict:
        if role != "scout" or _log(d, "gate.decide"):
            return scout_script(SSH)[0](role, call)
        return handback("the target blocks the sweep", blocked_on=WAF, emit=SSH(call)["emit"])
    return script


def test_a_blocked_scout_killed_at_any_write_runs_again_and_leaves_one_hold(tmp_path):
    """A kill between the scout's end and its row's hold must not count the scout as landed."""
    d = _lab(tmp_path / "live")
    live = kills(d, tmp_path, lambda: _run(d, FakeRuntime(_blocked_until_released(d))))
    assert {"scout working", "scout done"} <= {k.after for k in live}
    for k in live:
        rt = FakeRuntime(_blocked_until_released(k.dir))
        assert _run(k.dir, rt) == "paused", k.after
        assert (len(_holds(k.dir)), "handler" in _on(rt), list(rows_of(k.dir))) == (1, False, [ROW]), k.after
    last = live[-1].dir
    on_row(last, "reopen", ROW)
    rt = FakeRuntime(_blocked_until_released(last))
    assert _run(last, rt) == "done"
    assert _on(rt)[0] == "scout" and _marked(last) == set() and len(_holds(last)) == 1


def test_a_scout_is_assigned_what_its_row_is_and_a_host_has_none(tmp_path):
    repo, host = "github.com/acme/app", "192.168.7.5"
    d = scoped(tmp_path, [("host", host), ("cidr", NET), ("domain", ROW), ("repo", repo)], mode="ctf")
    rt = FakeRuntime(scout_script(handback("mapped"))[0])
    _run(d, rt)
    assert {x["scope_item"]: x["assignment"] for x in calls_of(rt, "scout")} == {
        NET: SCOUT_LIST, ROW: SCOUT_LIST, repo: SCOUT_REPOSITORY}
    assert _on(rt, host) == ["handler"]

@pytest.mark.parametrize("type_", ["lab", "client"])
def test_a_range_approved_during_a_run_gets_its_scout_and_its_split_and_no_handler_of_its_own(tmp_path, type_):
    host = "192.168.7.5"
    d = amend_engagement(scoped(tmp_path, [("host", host)], type_=type_, mode="supervised"), admission="map")
    with private(d) as s:
        seed(s, host)
        decide(s, host, "approved", open_gate(s, host, "new-host", "a network behind it", host=NET))
    rt = FakeRuntime(scout_script(scout_answer(*({"host": h, "ports": ["22/tcp:ssh"]} for h in HOSTS)))[0])
    _run(d, rt)
    rows = rows_of(d)
    assert {si: rows[si].get("parent") for si in (NET, *HOSTS)} == {NET: None, **dict.fromkeys(HOSTS, NET)}
    assert _on(rt, NET) == ["scout"] and all("handler" in _on(rt, h) for h in HOSTS)


@pytest.mark.parametrize("entry", [("domain", ROW), ("cidr", NET)])
def test_a_scout_killed_at_any_write_ends_its_row_as_the_live_run_does(tmp_path, entry):
    """Each host a network's scout mapped ends as a row under it, whenever the kill came. Caught: a kill between a scout's
    end and its row's leaves the row waiting for a second scout."""
    hosts = [{"host": HOSTS[0], "ports": ["22/tcp:ssh"]}, {"host": HOSTS[1], "ports": ["80/tcp:http"]}]
    answer = SSH if entry[0] == "domain" else scout_answer(*hosts)
    d = scoped(tmp_path / "live", [entry], mode="ctf")
    rt = FakeRuntime(scout_script(answer)[0])
    live = kills(d, tmp_path, lambda: _run(d, rt))
    want = {si: (r["state"], r.get("parent")) for si, r in rows_of(d).items()}
    assert set(want) == ({ROW} if entry[0] == "domain" else {NET, *HOSTS}) and roles_of(rt).count("scout") == 1
    for k in live:
        again = FakeRuntime(scout_script(answer)[0])
        assert _run(k.dir, again) == "done", k.after
        assert {si: (r["state"], r.get("parent")) for si, r in rows_of(k.dir).items()} == want, k.after
        assert _marked(k.dir) == set() and roles_of(again).count("scout") <= 1, k.after
        if entry[0] == "cidr":              # its hosts are worked while its scout still maps
            assert not _on(again, NET) or _on(again, NET) == ["scout"], k.after
            continue
        spawned = min((e["seq"] for e in _log(k.dir, "handler.spawn")), default=0)
        [*_, down] = [e["seq"] for e in _log(k.dir, "target.memory") if not e.get("rescout") and e["seq"] < spawned]
        assert down < spawned, k.after


STAGES = {"skill": "external-methodology", "refs": ["asm-inventory"],
          "objective_inventory": ["passive {item}", "class {item}", "census {item}"],
          "stop_inventory": ["names recorded", "names classed", "names probed"]}


def test_an_inventory_row_killed_at_any_write_runs_each_stage_to_its_end_and_closes_enumerated(tmp_path):
    """A stage counts once, when the pass settles its scout: a kill before that runs the stage again, one after it
    goes on with the next."""
    d = amend_engagement(scoped(tmp_path / "live", [("cidr", NET)], type_="client"), admission="inventory")

    def run(eng: Path) -> list[str]:
        rt = FakeRuntime(scout_script(handback("done"))[0])
        c = coordinator(eng, rt, wait_for_operator=False)
        c.cfg["coordinator"]["default_objectives"]["cidr"] = STAGES
        run_coordinator(c)
        assert "handler" not in roles_of(rt)
        return [x["objective"].split()[0] for x in calls_of(rt, "scout")]

    ran: list[list[str]] = []
    live = kills(d, tmp_path, lambda: ran.append(run(d)))
    order = ["passive", "class", "census"]
    assert ran == [order]
    for k in live:
        done = run(k.dir)
        assert done == order[len(order) - len(done):], k.after
        row = rows_of(k.dir)[NET]
        assert (row["state"], row["verdict"]) == ("covered", "enumerated") and _marked(k.dir) == set(), k.after
        assert len(_log(k.dir, "coverage.close")) == 1 and not _holds(k.dir), k.after


# ---------------------------------------------------------------- beside the other works of the run

def test_a_row_whose_scout_landed_is_worked_while_another_rows_scout_still_maps(tmp_path):
    d = _lab(tmp_path, ROW, OTHER)
    rt = FakeRuntime(scout_script(SSH)[0])
    slow = hold_target(rt, OTHER)
    c = coordinator(d, rt)

    async def go() -> str:
        run = await run_until(c, lambda: rows_of(d) and rows_of(d)[ROW]["state"] == "covered")
        assert _on(rt, OTHER) == ["scout"] and _marked(d) == {OTHER}
        slow.set()
        return await asyncio.wait_for(run, 10)
    assert asyncio.run(go()) == "done"
    assert _on(rt) == _on(rt, OTHER) == ["scout", "handler"]


def test_a_scout_that_ended_and_is_not_settled_is_not_started_again(tmp_path):
    """What a row waits for is read from the works, where a scout stays until settled, not from tasks in flight."""
    d = _lab(tmp_path)
    rt = FakeRuntime(scout_script(SSH)[0])
    c = coordinator(d, rt)

    async def go() -> None:
        SD.seed(c)
        await SD.track_stage(c)
        await c.effects.scouting[ROW]
        assert not c.workers and await SD.track_stage(c) is True and _marked(d) == {ROW}
        await c.effects.drain(0)
        assert not c.effects.works and await SD.track_stage(c) is False and _marked(d) == set()
    asyncio.run(go())
    assert _on(rt) == ["scout"]


def test_the_planner_is_woken_for_the_seed_once_a_row_has_its_scout_behind_it(tmp_path):
    """Its first turn reads a map, so the seed's own record must not wake it before any scout has mapped."""
    d = _lab(tmp_path, ROW, OTHER)
    rt, planner = FakeRuntime(scout_script(SSH)[0]), FakePlanner()
    own_cfg(rt).setdefault("coordinator", {})["planner_session"] = "shadow"
    first, second = hold_target(rt, ROW), hold_target(rt, OTHER)
    c = coordinator(d, rt, planner=planner)

    async def go() -> str:
        run = await run_until(c, lambda: len(calls_of(rt, "scout")) == 2)
        await asyncio.sleep(0.2)                                  # many passes
        assert planner.wakes == []
        first.set()
        await eventually(lambda: planner.wakes)
        assert _marked(d) == {OTHER}
        second.set()
        return await asyncio.wait_for(run, 10)
    assert asyncio.run(go()) == "done"


class _Stager(FakePlanner):
    """A planner whose turn stages each scouted row it has staged none for, by the ports the map holds of it then, and
    records the turn up to the head it read at."""
    c: Any = None

    async def turn(self, cause: Any) -> Turned:
        await super().turn(cause)
        store = self.c.store
        at = store.state["last_seq"]
        marked = {m["scope_item"] for m in store.state.get("target_memory") or () if m.get("rescout")}
        for r in store.state["coverage"]:
            si = r["scope_item"]
            if si not in marked and store.log.scoped(si, ("coverage.stage",)) is None:
                planned(store, si, stop_condition="mapped",
                        objective=f"work {[p['port'] for p in (map_host(store.map, si) or {}).get('ports', ())]}")
        return Turned(({"kind": "planner.turn", "cause": "map", "seen_to": at, "read_to": at, "started_at": at,
                        "answered": True},))


PORTS = {ROW: 22, OTHER: 80}


def _planned(d: Path, session: str = "direct", directs: tuple[str, ...] = ("stage",)) -> tuple[Any, FakeRuntime]:
    """A coordinator over `d`, tracks off, whose scouts map their host's own port and whose planner is a `_Stager`."""
    rt = FakeRuntime(scout_script(lambda call: scout_answer(ports=[f"{PORTS[call['scope_item']]}/tcp:x"])(call))[0])
    own_cfg(rt).setdefault("coordinator", {}).update(planner_session=session, planner_directs=list(directs))
    planner = _Stager()
    planner.c = c = coordinator(d, rt, planner=planner, wait_for_operator=False)
    return c, rt


def test_each_rows_first_stage_is_planned_after_its_own_scout_landed_whatever_write_a_kill_follows(tmp_path):
    """A landing no turn read would wait out `directives.READING_WAIT_S` (300 s), past this test's own time."""
    d = _lab(tmp_path / "live", ROW, OTHER)

    async def live() -> None:
        c, rt = _planned(d)
        slow = hold_target(rt, OTHER)
        run = await run_until(c, lambda: "handler" in _on(rt))
        slow.set()
        assert await asyncio.wait_for(run, 20) == "done"
    made = kills(d, tmp_path, lambda: asyncio.run(live()))
    assert len([k for k in made if k.after == "target.memory"]) >= 2
    for k in [*made, type(made[0])("the live run", d)]:
        if k.dir != d:
            c, _ = _planned(k.dir)
            assert run_coordinator(c) == "done", k.after
        for si, port in PORTS.items():
            evs = [e for e in _log(k.dir) if e.get("scope_item") == si]
            landed = next(e["seq"] for e in evs if e["kind"] == "target.memory" and not e.get("rescout"))
            [stage] = [e for e in evs if e["kind"] == "coverage.stage"]
            first = next(e for e in evs if e["kind"] == "handler.spawn")
            assert landed < stage["seq"] < first["seq"], (k.after, si)
            assert stage["objective"] == first["objective"] == f"work [{port}]", (k.after, si)
        with private(k.dir) as s:
            assert s.verify(), k.after


@pytest.mark.parametrize(("session", "directs"), [("off", ("stage",)), ("shadow", ("stage",)), ("direct", ("steer",))])
def test_a_landed_row_waits_for_no_reading_while_no_planner_directs_its_stage(tmp_path, session, directs):
    d = _lab(tmp_path, ROW, OTHER)
    c, rt = _planned(d, session, directs)
    c.planner.turn = lambda cause: asyncio.sleep(0)                 # it reads nothing and records nothing
    assert run_coordinator(c) == "done"
    assert _on(rt) == _on(rt, OTHER) == ["scout", "handler"]


def test_a_steer_given_before_a_rows_scout_is_delivered_by_its_first_prompt(tmp_path):
    """Told once: the scout's read is on record, and no session of the row is owed it still."""
    d = _lab(tmp_path)
    rt = FakeRuntime(scout_script(SSH)[0])
    c = coordinator(d, rt)
    c.store.apply({"kind": "steer", "scope_item": ROW, "text": "the portal is on 8443"}, actor="operator")
    run_coordinator(c)
    [scout] = calls_of(rt, "scout")
    assert "Operator steer (authoritative)" in scout["objective"] and "the portal is on 8443" in scout["objective"]
    assert _log(d, "session.read")[0]["worker_id"] == f"worker:{scout['worker_id']}"


def _waits(c) -> dict[str, str]:
    """What the next pass reads that the rows wait for."""
    c.steps.begin()
    return dict(TK.pending(c))


def test_a_row_the_operator_kept_from_its_first_scout_waits_for_it_once_he_lets_it_go(tmp_path):
    """Held or set aside."""
    aside = "wiki.lab"
    c = coordinator(_lab(tmp_path, ROW, aside), FakeRuntime(scout_script()[0]))
    SD.seed(c)
    assert _waits(c) == {ROW: "scout", aside: "scout"}
    hold = GT.hold_gate(ROW)
    c.store.apply_many([hold, {"kind": "coverage.set", "scope_item": aside, "state": "deferred", "note": "later"}],
                       actor="operator")
    assert _waits(c) == {}
    c.store.apply_many([{"kind": "gate.decide", "scope_item": ROW, "next_step": hold["next_step"], "status": "approved",
                         "choice": GT.GO_ON},
                        {"kind": "coverage.set", "scope_item": aside, "state": "untouched", "note": "now"}],
                       actor="operator")
    assert _waits(c) == {ROW: "scout", aside: "scout"}
    c.close()


@pytest.mark.parametrize("blocked", [False, True], ids=["its scout cut", "its scout blocked"])
def test_a_host_an_earlier_run_left_waiting_for_its_scout_goes_to_its_handler(tmp_path, blocked):
    """A ledger may mark a host row for a scout, or hold it by one's block: no scout starts, and the handler is told
    the steer and the operator's answer."""
    host = HOSTS[0]
    d = lab(tmp_path)
    with private(d) as s:
        seed(s, host)
        s.apply({"kind": "target.memory", "scope_item": host, "rescout": True}, actor="coordinator")
        s.apply({"kind": "steer", "scope_item": host, "text": "the portal is on 8443"}, actor="operator")
        if blocked:
            s.apply(GK.target_block_gate(host, WAF), actor="coordinator")
    rt = FakeRuntime(scout_script()[0])
    if blocked:
        assert _run(d, rt) == "paused" and rt.calls == []
        on_row(d, "reopen", host)
    assert _run(d, rt) == "done"
    [handler] = [x for x in rt.calls if x["role"] in ("scout", "handler")]
    told = handler["objective"] + handler["extra"]
    assert handler["role"] == "handler" and "the portal is on 8443" in told and (WAF in told) is blocked
    assert _marked(d) == set()

# ---------------------------------------------------------------- how a run's end leaves them

@pytest.mark.parametrize("how", ["stop", "once"])
def test_a_run_that_ends_lets_its_scouts_finish_and_settles_them(tmp_path, how):
    """A stop and `--once` drain the scouts before the run returns."""
    d = _lab(tmp_path)
    rt = FakeRuntime(scout_script(SSH)[0])
    hold = hold_role(rt, "scout")
    c = coordinator(d, rt)

    async def go() -> str:
        run = asyncio.create_task(c.run(once=how == "once"))
        await eventually(lambda: calls_of(rt, "scout"))
        if how == "stop":
            append_command(d, {"cmd": "stop"})
        await eventually(lambda: c._drain is not None)
        await asyncio.sleep(0.05)
        assert not run.done()
        hold.set()
        return await asyncio.wait_for(run, 10)
    assert asyncio.run(go()) == ("stopped" if how == "stop" else "continue")
    assert _on(rt) == ["scout"] and rt.cuts == [] and _marked(d) == set()
    assert _run(d, rt) == "done" and _on(rt) == ["scout", "handler"]


def test_a_scout_past_the_drains_deadline_is_cut_and_its_row_scouted_by_the_next_run(tmp_path):
    d = _lab(tmp_path)
    rt = FakeRuntime(scout_script(SSH)[0])
    hold = hold_role(rt, "scout")
    c = coordinator(d, rt)
    tuned("coordinator.loop.DRAIN_S", 0.2)

    async def go() -> str:
        run = await run_until(c, lambda: calls_of(rt, "scout"))
        append_command(d, {"cmd": "stop"})
        return await asyncio.wait_for(run, 10)
    assert asyncio.run(go()) == "stopped"
    assert len(rt.cuts) == 1 and _marked(d) == {ROW} and not _holds(d)
    hold.set()
    assert _run(d, rt) == "done" and _on(rt) == ["scout", "scout", "handler"]


@pytest.mark.security
def test_a_scout_still_running_past_the_windows_grace_is_cut_and_runs_again_once_the_window_opens(tmp_path):
    """S5: past the grace of the rules-of-engagement window the scout is cut, nothing else starts, and the row is left
    marked and unheld."""
    d = _lab(tmp_path)
    amend_engagement(d, roe={"window": {"start": "2026-10-10T08:00:00Z", "end": "2026-10-10T18:00:00Z"}})
    clock = [datetime(2026, 10, 10, 9, 0, tzinfo=UTC)]
    rt = FakeRuntime(scout_script(SSH)[0])
    hold = hold_role(rt, "scout")
    c = coordinator(d, rt, clock=lambda: clock[0])
    tuned("coordinator.loop.DRAIN_S", 1)            # a record's stamp is to the second

    async def go() -> str:
        run = await run_until(c, lambda: calls_of(rt, "scout"))
        clock[0] += timedelta(hours=10)
        return await asyncio.wait_for(run, 10)
    assert asyncio.run(go()) == "paused"
    assert len(rt.cuts) == 1 and _on(rt) == ["scout"] and _marked(d) == {ROW} and not _holds(d)
    with private(d) as s:
        assert [x["limiter"] for x in s.runs.sessions()] == [Limiter.ROE_GRACE]
    hold.set()
    clock[0] -= timedelta(hours=10)
    c = coordinator(d, rt, clock=lambda: clock[0])
    assert run_coordinator(c) == "done" and _on(rt) == ["scout", "scout", "handler"]


# ---------------------------------------------------------------- what holds a scout, and what its failure makes of a row

def test_the_spend_holds_a_rows_next_scout_and_never_its_first(tmp_path):
    """O1: at the spend's ceiling a seeded row's first scout starts, and the
    scout that runs again on a released row stays owed until the ceiling is raised."""
    d = amend_engagement(_lab(tmp_path), budgets={"max_cost_usd": 5.0})
    script, scouts = scout_script(handback("blocked", blocked_on=WAF), SSH)
    rt = FakeRuntime(script)
    c = coordinator(d, rt)
    _spend(d, 5.0)

    async def passes() -> None:
        for _ in range(3):
            await c.tick()
    SD.seed(c)
    asyncio.run(passes())
    assert len(scouts) == 1 and [e["ask"] for e in _holds(d)] == [GT.TARGET_BLOCK]
    c.close()
    on_row(d, "reopen", ROW)
    c = coordinator(d, rt)
    asyncio.run(passes())
    assert len(scouts) == 1 and _marked(d) == {ROW} and "handler" not in roles_of(rt)
    c.close()


def _raises(call: dict) -> dict:
    raise RuntimeError("the backend broke")


@pytest.mark.parametrize("fails", ["raises", "no binding"])
def test_a_row_whose_first_scout_cannot_run_goes_on_with_what_is_mapped(tmp_path, fails):
    """Its handler starts, though no session of a scout is on record, and no scout is tried again."""
    d = _lab(tmp_path)
    rt = FakeRuntime(scout_script(_raises)[0])
    if fails == "no binding":
        own_cfg(rt)["roles"]["scout"] = None
    else:
        rt.starting["scout"] = RuntimeError("the runner answered nothing")
    assert _run(d, rt) == "done"
    assert not _holds(d) and _marked(d) == set() and "scout" not in roles_of(rt)
    assert set(rows_of(d)) == {ROW} and "handler" in roles_of(rt)


@pytest.mark.parametrize("fails", ["start", "provider", "no binding"])
def test_a_range_whose_first_scout_cannot_run_waits_at_an_ask_for_it_and_is_never_told_as_enumerated(tmp_path, fails):
    """No handler works a range, so nobody else would look at it. The hosts on its map are worked meanwhile."""
    d = scoped(tmp_path, [("cidr", NET)], mode="ctf")
    with private(d) as s:
        s.apply({"kind": "map.upsert_host", "host": HOSTS[0], "ports": ["22/tcp:ssh"]})
    rt = FakeRuntime(scout_script(PROVIDER if fails == "provider" else handback("mapped"))[0])
    if fails == "no binding":
        own_cfg(rt)["roles"]["scout"] = None
    elif fails == "start":
        rt.starting["scout"] = RuntimeError("the runner answered nothing")
    assert _run(d, rt) == "paused"
    assert [e["ask"] for e in _holds(d)] == [GT.FAULT] and _marked(d) == {NET}
    row = rows_of(d)[NET]
    assert (row["state"], row["verdict"]) == ("untouched", "not_reached") and _on(rt, HOSTS[0]) == ["handler"]
    on_row(d, "reopen", NET)
    assert _run(d, FakeRuntime(scout_script(handback("mapped"))[0])) == "done"
    row = rows_of(d)[NET]
    assert (row["state"], row["verdict"]) == ("covered", "enumerated")


def test_an_ask_the_ledger_refuses_is_asked_in_fixed_words_with_none_of_the_scouts(tmp_path):
    """O1: a scout's `blocked_on` that reads as a secret is refused by a secret-gated ledger; its row is held all the
    same, by an ask that carries none of it, and its scout still runs again once released."""
    d = amend_engagement(_lab(tmp_path, type_="client", mode="auto"), admission="map")
    script, scouts = scout_script(handback("blocked", blocked_on=f"a login wall: {SECRET}"), SSH)
    rt = FakeRuntime(script)
    assert _run(d, rt) == "paused"
    [g] = [g for g in open_gates(d) if g.get("ask") == GT.TARGET_BLOCK]
    assert ROW in g["next_step"] and not g.get("facts") and _marked(d) == {ROW}
    assert SECRET not in str([e for e in _log(d) if e["kind"] != "journal"]) and "handler" not in roles_of(rt)
    on_row(d, "reopen", ROW)
    _run(d, rt)
    assert len(scouts) == 2 and _marked(d) == set()


def test_an_ask_the_ledger_refuses_twice_records_nothing_and_leaves_the_row_unheld(tmp_path, monkeypatch):
    """O1: with both refused, no ask is opened, the mark comes down and the row is its handler's, which meets the
    block itself."""
    d = _lab(tmp_path)
    rt = FakeRuntime(scout_script(handback("blocked", blocked_on=WAF))[0])
    c = coordinator(d, rt, wait_for_operator=False)
    asked, decide = [], c.memory._decide

    def refusing(evs, at=None):
        if any(e.get("ask") == GT.TARGET_BLOCK for e in evs):
            asked.append([e["next_step"] for e in evs])
            return None
        return decide(evs, at)
    monkeypatch.setattr(c.memory, "_decide", refusing)
    assert run_coordinator(c) == "done"
    assert len(asked) == 2 and WAF not in str(asked[1])
    assert not _holds(d) and _marked(d) == set() and _on(rt) == ["scout", "handler"]


PROVIDER = {"status": "error", "error": "stream ended", "cause": "provider"}


def _released(tmp_path) -> Path:
    """A row its blocked scout held, released by the operator: it waits for its scout again."""
    d = _lab(tmp_path)
    assert _run(d, FakeRuntime(scout_script(handback("blocked", blocked_on=WAF))[0])) == "paused"
    on_row(d, "reopen", ROW)
    return d


@pytest.mark.parametrize(("fails", "cause"), [("no binding", "harness"), ("raises", "harness"),
                                              ("provider", "provider")])
def test_a_row_whose_next_scout_cannot_run_is_held_by_a_fault_that_names_the_cause(tmp_path, fails, cause):
    """O1: no binding serves it, its session gives no result, or its chain is spent for a provider's cause: one
    `fault` ask, nothing on the row, and its release runs the scout before the handler."""
    d = _released(tmp_path)
    rt = FakeRuntime(scout_script(PROVIDER if fails == "provider" else _raises)[0])
    if fails == "no binding":
        own_cfg(rt)["roles"]["scout"] = None
    assert _run(d, rt) == "paused"
    [g] = _pending(d)
    assert (g["ask"], g["facts"]["cause"]) == (GT.FAULT, cause) and _marked(d) == {ROW} and "handler" not in _on(rt)
    on_row(d, "reopen", ROW)
    rt = FakeRuntime(scout_script(SSH)[0])
    assert _run(d, rt) == "done" and _on(rt) == ["scout", "handler"]


@pytest.mark.parametrize("next_scout", [False, True])
def test_the_operators_cancel_of_a_scout_holds_its_row_before_the_session_is_cut(tmp_path, monkeypatch, next_scout):
    """O1: the hold is recorded, then the task cut, so neither this run nor a restart scouts the row in its place; the
    release does."""
    d = _released(tmp_path) if next_scout else _lab(tmp_path)
    rt = FakeRuntime(scout_script(SSH)[0])
    hold = hold_role(rt, "scout")
    c = coordinator(d, rt, wait_for_operator=False)
    at_cut: list[list[str]] = []
    stop = c.effects.stop
    monkeypatch.setattr(c.effects, "stop", lambda cuts: (at_cut.extend(
        [g["ask"] for g in _pending(d)] for k in cuts if c.effects.works[k].cut is None), stop(cuts)))

    async def go() -> str:
        run = await run_until(c, lambda: calls_of(rt, "scout"))
        append_command(d, {"cmd": "cancel", "target": f"scout:{ROW}"})
        return await asyncio.wait_for(run, 10)
    assert asyncio.run(go()) == "paused"
    assert at_cut == [[GT.HOLD]] and [g["ask"] for g in _pending(d)] == [GT.HOLD] and _on(rt) == ["scout"]
    hold.set()
    on_row(d, "reopen", ROW)
    assert _run(d, rt) == "done" and _on(rt) == ["scout", "scout", "handler"]


def test_a_stop_of_the_run_holds_no_row_of_a_scout_it_cuts(tmp_path):
    """O1: `stop now` cuts the scout, records no hold, and the next run starts it again before the handler."""
    d = _released(tmp_path)
    rt = FakeRuntime(scout_script(SSH)[0])
    hold = hold_role(rt, "scout")
    c = coordinator(d, rt, wait_for_operator=False)

    async def go() -> str:
        run = await run_until(c, lambda: calls_of(rt, "scout"))
        append_command(d, {"cmd": "stop", "now": True})
        return await asyncio.wait_for(run, 10)
    assert asyncio.run(go()) == "stopped"
    assert len(rt.cuts) == 1 and not _pending(d) and _marked(d) == {ROW}
    hold.set()
    assert _run(d, rt) == "done" and _on(rt) == ["scout", "scout", "handler"]
