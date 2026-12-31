"""A helper's booking: the record of who books it, admitted in the call that makes it; the pass's start, from that
record, once its binding has a free slot; its one end, the coordinator's, whatever ended it. A handler books and
waits through the real tools over the hooks the coordinator gave its session (`fixtures.coordinator.handler_tools`)."""
from __future__ import annotations

import asyncio
import re
from collections.abc import Awaitable, Callable
from pathlib import Path

import pytest
from fixtures.coordinator import (
    DELIV,
    SI,
    FakeRuntime,
    _clean_handler,
    _closing,
    calls_of,
    coordinator,
    handback,
    handler_tools,
    hold_role,
    hold_target,
    lab,
    own_cfg,
    read_stop,
    run_to_end,
    settle_helpers,
)
from fixtures.coordinator_gates import _spend
from fixtures.engyaml import amend_engagement
from fixtures.kill import kills
from fixtures.ledger_seed import (
    REPO,
    as_worker,
    attempt,
    audited,
    cve_fact,
    deadend,
    helper_session,
    knobs,
    looked,
    mk,
    on_one_host,
    product_facet,
    refused,
    seed,
    seeded_store,
    spawn,
    stamp_of,
    surfaces,
)
from fixtures.tuned import tuned

from magi.coordinator import checklists as CHK
from magi.coordinator import helpers as H
from magi.coordinator import seeding as SD
from magi.coordinator import stages as ST
from magi.coordinator.commands import append_command
from magi.coordinator.reconcile import Cut
from magi.engagement.render import Selection, render
from magi.runtime.ending import Limiter
from magi.runtime.prompt import SCOUT_HELPER
from magi.state import EventStore, Refused
from magi.state import facets as FC
from magi.state import helpers as HS
from magi.state.models import HELPER_KEPT_MAX
from magi.state.queries import map_host
from magi.state.text import on_lines
from magi.state.views import plan as PL
from magi.state.views import planner as PV
from magi.state.views import viewed

OTHER = "10.0.0.6"
type Tool = Callable[..., Awaitable[str]]


def _booking(si: str, role: str = "scout", **asked) -> dict:
    return {"kind": "helper.spawn", "role": role, "scope_item": si, "asked": {"task": "map the API", **asked}}


def _by(s: EventStore, worker: str, ev: dict) -> str:
    """`ev` recorded by `worker`'s session as its tool records it; the id of the booking."""
    s.apply(ev, actor=worker, stamp=stamp_of(s, worker))
    return HS.bookings(s.state, ev["scope_item"])[-1]["id"]


def _ends(d: Path) -> dict[str, list[str]]:
    """Each booking of the ledger at `d` with the endings recorded of it, none of them still open at a run's end."""
    out: dict[str, list[str]] = {}
    for e in EventStore(d).log.events(kinds=("helper.spawn", "helper.return", "run.end")):
        if e["kind"] == "helper.spawn":
            assert e["id"] not in out
            out[e["id"]] = []
        elif e["kind"] == "helper.return":
            out[e["id"]].append(e["ending"])
        else:
            assert all(out.values()), f"{out} at a run's end"
    return out


# ---------------------------------------------------------------- the record and its admission

def test_a_handler_books_for_its_own_row_alone_and_no_other_worker_the_operator_or_the_planner_books(tmp_path):
    """I2: a booking is its handler's record for the row its session is of, and it keeps who recorded it."""
    s = seeded_store(tmp_path, ("h1", "h2"))
    audited(s, REPO)
    [surface] = surfaces(s, REPO, "auth-session")
    spawn(s, surface, worker_id="worker:w1")
    helper_session(s, "scout", "h1")
    for si in (REPO, "h2"):
        refused(s, {**_booking(si), "actor": "worker:w1"}, match=surface)
    refused(s, {**_booking("h1"), "actor": "worker:scout-1"})
    for actor in ("operator", "planner"):
        refused(s, {**_booking(surface), "actor": actor})
    assert HS.bookings(s.state) == []
    assert _by(s, "worker:w1", _booking(surface)) == f"{surface}|scout-1"
    booked = HS.booking(s.state, f"{surface}|scout-1")
    assert booked is not None and booked["by"] == "w1"              # who recorded it, whatever a record could claim


def test_a_bookings_end_is_the_coordinators_and_comes_once(tmp_path):
    """I2: only the coordinator ends a booking, and a returned booking's id is not given again."""
    s = seeded_store(tmp_path)
    spawn(s, "h1", worker_id="worker:w1")
    hid = _by(s, "worker:w1", _booking("h1"))
    end = {"kind": "helper.return", "id": hid, "scope_item": "h1", "ending": "handback"}
    refused(s, {**end, "actor": "worker:w1"}, match="coordinator")
    refused(s, {**end, "actor": "operator"})
    s.apply(end)
    refused(s, end, match="no running booking")
    assert _by(s, "worker:w1", _booking("h1")) == "h1|scout-2" and s.verify()


def test_the_caps_and_the_screen_of_a_host_are_held_in_the_bookings_own_write(tmp_path):
    """I2: read before the write, a cap would let two calls at once both pass. A helper its binding failed and the
    coordinator's own research charge no session's budget."""
    s = mk(tmp_path)
    seed(s, "h1", "h2")
    tuned("state.fold.helpers.A_SESSION", 3)
    spawn(s, "h1", worker_id="worker:w1")
    spawn(s, "h2", worker_id="worker:w2")

    def end(hid: str, ending: str) -> None:
        s.apply({"kind": "helper.return", "id": hid, "scope_item": hid.split("|")[0], "ending": ending})

    def book(worker: str, si: str, role: str = "scout", **asked) -> str | None:
        """The booking's id, None when the store refuses it."""
        n = len(HS.bookings(s.state))
        try:
            return _by(s, worker, _booking(si, role, **asked))
        except Refused as e:
            assert re.search("cap reached|budget exhausted|is held by", str(e)) and len(HS.bookings(s.state)) == n
            return None
    s.apply(_booking("h1", "cve"))                                    # the coordinator's research: no handler's
    a = book("worker:w1", "h1", "screen", surface="WIN-DC.corp.local")
    assert a == "h1|screen-1"
    assert book("worker:w2", "h2", "screen", surface="win-dc.corp.local") is None     # one screen per host, any row's
    b = book("worker:w1", "h1")
    assert b is not None and book("worker:w1", "h1") is None                          # two at once
    end(a, "handback")
    end(b, "refusal")                                                 # its binding's fault: no charge
    assert book("worker:w2", "h2", "screen", surface="win-dc.corp.local") is not None
    for _ in range(2):
        hid = book("worker:w1", "h1")
        assert hid is not None
        end(hid, "handback")
    assert book("worker:w1", "h1") is None                            # three charged: the session's budget is spent
    s.apply({"kind": "handler.return", "scope_item": "h1", "status": "idle"})
    s.runs.upsert_session(worker_id="w1", role="handler", binding="b", session_id="x", status="done", scope_item="h1")
    spawn(s, "h1", worker_id="worker:w3")
    assert book("worker:w3", "h1") is not None and s.verify()         # the row's next session has its own


# ---------------------------------------------------------------- the call, the start and the wait

def _in_flight(tmp_path, script, body, *, hosts=(SI,), cfg=None, **lab_kw) -> tuple[Path, FakeRuntime]:
    """`body(c, rt, tools)` run beside a live handler on each of `hosts`, `tools` its real tools by row, over a runtime
    whose helpers answer by `script`; then every handler goes on to its end and every booking is settled."""
    rt = FakeRuntime(lambda role, call: _clean_handler(role, call) if role == "handler" else script(role, call))
    if cfg is not None:
        cfg(own_cfg(rt))
    held = hold_role(rt, "handler")
    c = coordinator(d := lab(tmp_path, hosts=hosts, **lab_kw), rt, DELIV)

    async def drive() -> None:
        c._loop = asyncio.get_running_loop()
        SD.seed(c)
        ST.allocate(c)
        while len(calls_of(rt, "handler")) < len(hosts):
            await asyncio.sleep(0)
        await asyncio.sleep(0)
        await body(c, rt, {call["scope_item"]: handler_tools(c, call) for call in rt.calls if call["role"] == "handler"})
        held.set()
        await settle_helpers(c)
        while c.running:
            await c.effects.drain(None)
    asyncio.run(drive())
    return d, rt


def test_a_handlers_helpers_run_beside_each_other_and_it_reads_each_hand_back(tmp_path):
    async def body(c, rt, tools) -> None:
        call: Tool = tools[SI]
        gate = hold_role(rt, "scout")
        ids = [await call("spawn_helper", role="scout", task=f"sweep {n}") for n in (1, 2)]
        assert ids == [f"{SI}|scout-1", f"{SI}|scout-2"]
        H.step(c)
        for _ in range(10):
            await asyncio.sleep(0.01)
        assert len(calls_of(rt, "scout")) == 2
        assert "still running" in await call("helper_wait", helper_id=ids[1], max_seconds=0.05)
        gate.set()
        waits = asyncio.gather(*(call("helper_wait", helper_id=x, max_seconds=5) for x in ids))
        await settle_helpers(c)
        assert await waits == [f"{ids[0]} [handback] did sweep 1", f"{ids[1]} [handback] did sweep 2\nblocked_on: the WAF"]

    def script(role: str, call: dict) -> dict:
        blocked = {"blocked_on": "the WAF"} if "2" in call["objective"] else {}
        return handback(f"did {call['objective']}", emit=None, **blocked)
    d, rt = _in_flight(tmp_path, script, body)
    assert {x["assignment"] for x in calls_of(rt, "scout")} == {SCOUT_HELPER}
    assert _ends(d) == {f"{SI}|scout-{n}": ["handback"] for n in (1, 2)}


def test_a_handlers_scout_that_names_the_host_that_refuses_it_closes_it_before_the_handler_reads_so(tmp_path):
    """The host is denied though a handler, not the pass, asked for the scout."""
    async def body(c, rt, tools) -> None:
        call: Tool = tools[SI]
        hid = await call("spawn_helper", role="scout", task="sweep")
        H.step(c)
        said = asyncio.gather(call("helper_wait", helper_id=hid, max_seconds=5))
        await settle_helpers(c)
        assert (await said)[0].endswith("blocked_on: the WAF")
        assert [(r["host"], r["action"]) for r in c.store.state["scope_rules"]] == [(SI, "deny")]
    _in_flight(tmp_path, lambda role, call: handback("stopped", blocked_on="the WAF", blocked_host=SI), body)


def test_two_handlers_asking_for_one_screen_at_once_book_one_helper(tmp_path):
    async def body(c, rt, tools) -> None:
        said = await asyncio.gather(*(tools[si]("spawn_helper", role="screen", task="log in", surface="WIN-DC")
                                      for si in (SI, OTHER)))
        won = [x for x in said if not x.startswith("REFUSED")]
        assert won in ([f"{SI}|screen-1"], [f"{OTHER}|screen-1"])
        assert any(x.startswith("REFUSED") and won[0] in x for x in said)          # the loser is told who holds it
    d, rt = _in_flight(tmp_path, lambda role, call: handback("in", notes="logged in as svc"), body, hosts=(SI, OTHER))
    assert len(calls_of(rt, "screen")) == 1
    s = EventStore(d)
    assert [(n["host"], n["notes"]) for n in s.state["surface_notes"]] == [("win-dc", "logged in as svc")]


def test_a_helpers_session_starts_from_the_whole_record_and_the_snapshot_keeps_its_start(tmp_path):
    """The snapshot keeps the start of the task alone; the session reads all of it from the record."""
    task = "sweep the API " + "and every route of it " * 40

    async def body(c, rt, tools) -> None:
        await tools[SI]("spawn_helper", role="scout", task=task, constraints="ten requests a second", skill="web-recon",
                        refs=["discovery-fingerprinting"])
    d, rt = _in_flight(tmp_path, lambda role, call: handback("ok"), body)
    (call,) = [x for x in rt.calls if x["role"] == "scout"]
    assert call["objective"] == task and "ten requests a second" in call["extra"]
    assert (call["skill"], call["skill_refs"]) == ("web-recon", ["discovery-fingerprinting"])
    assert HS.bookings(EventStore(d).state, SI)[0]["asked"]["task"] == task[:HELPER_KEPT_MAX]


def test_a_booking_that_holds_a_literal_secret_is_refused_whole_where_secrets_are_gated(tmp_path):
    """The record keeps the task and the constraints, so the secret gate reads both."""
    s = seeded_store(tmp_path, type_="client", mode="supervised")
    spawn(s, "h1", worker_id="worker:w1")
    secret = "log in with AKIA" + "ABCDEFGHIJKLMNOP"
    for asked in ({"task": f"{'x ' * HELPER_KEPT_MAX}{secret}"}, {"constraints": secret}):
        refused(s, {**_booking("h1", **asked), "actor": "worker:w1"}, match="secret")
    assert HS.bookings(s.state) == []


def test_a_role_with_no_binding_and_a_run_that_stops_are_refused_in_the_call(tmp_path):
    """Nothing would ever start such a booking, and its handler would learn so only by waiting."""
    async def body(c, rt, tools) -> None:
        assert "roles.cve is not configured" in await tools[SI]("spawn_helper", role="cve", task="look up")
        read_stop(c)
        assert "the run is stopping" in await tools[SI]("spawn_helper", role="scout", task="sweep")
    d, _ = _in_flight(tmp_path, lambda role, call: handback("ok"), body,
                      cfg=lambda cfg: cfg["roles"].__setitem__("cve", None))
    assert _ends(d) == {}


# ---------------------------------------------------------------- the end

def test_a_helper_ends_with_its_cancel_or_with_the_hold_that_comes_before_its_session(tmp_path):
    """A booking cancelled, or turned away at the run's spend ceiling (O1), before its session opens names no session,
    and one the run turned away charges no budget."""
    async def body(c, rt, tools) -> None:
        gate = hold_role(rt, "scout")
        await tools[SI]("spawn_helper", role="scout", task="sweep")
        H.step(c)
        await asyncio.sleep(0.05)
        for row in (SI, OTHER, OTHER):
            await tools[row]("spawn_helper", role="scout", task="sweep")
        H.step(c)
        append_command(c.eng_dir, {"cmd": "cancel", "target": f"{SI}|scout-2"})
        c.poll_commands()
        _spend(c.eng_dir, 10.0)
        gate.set()
        await settle_helpers(c)
    d, rt = _in_flight(tmp_path, lambda role, call: handback("ok"), body, hosts=(SI, OTHER),
                       budgets={"max_cost_usd": 10.0})
    st = EventStore(d).state
    assert len(calls_of(rt, "scout")) == 1
    ends = {b["id"]: (b["ending"], b["cause"], len(b.get("sessions") or ())) for b in HS.bookings(st)}
    assert ends == {f"{SI}|scout-1": ("handback", "work", 1), f"{SI}|scout-2": ("cancelled", "operator", 0),
                    f"{OTHER}|scout-1": ("not_started", "operator", 0),
                    f"{OTHER}|scout-2": ("not_started", "operator", 0)}
    by = {b["scope_item"]: b["by"] for b in HS.bookings(st)}
    assert HS.charged(st, by[SI]) == 2 and HS.charged(st, by[OTHER]) == 0


def test_a_helper_the_drain_cuts_is_settled_before_the_runs_end(tmp_path):
    """No pass follows the drain, yet the cut helper's end is recorded."""
    d = lab(tmp_path)

    def script(role: str, call: dict) -> dict:
        return (handback("mapped", emit=[_booking(SI)], coverage_verdict="clean") if role == "handler"
                else _closing(role, call))
    rt = FakeRuntime(script)
    hold_role(rt, "scout")
    assert run_to_end(d, rt, max_spawns=1) in ("done", "stopped")
    assert _ends(d) == {f"{SI}|scout-1": ["cancelled"]}


def test_a_run_killed_after_any_write_ends_each_booking_once_and_tells_its_handler_how(tmp_path):
    """RP-31 through every kill: each booking ends once, none is open at a run's end, and a session that closed before
    the kill ends on its hand-back."""
    d = lab(tmp_path)

    def script(role: str, call: dict) -> dict:
        if role == "scout":
            return handback("swept", emit=[{"kind": "map.upsert_host", "host": SI, "ports": ["80/tcp:http"]}])
        if role != "handler":
            return _closing(role, call)
        done = {"map": "work the web", "work the web": "wrap up"}
        if (follow := next((n for o, n in done.items() if call["objective"].lower().startswith(o)), None)) is None:
            return handback("done", coverage_verdict="clean")
        return handback("on", next_objective=follow, next_stop_condition="done",
                        emit=[_booking(SI)] if follow == "work the web" else [])
    live = kills(d, tmp_path / "kills", lambda: run_to_end(d, FakeRuntime(script)))
    assert _ends(d) == {f"{SI}|scout-1": ["handback"]}
    after = [k.after for k in live]
    assert {"scout working", "scout done", "helper.return"} <= set(after) and any("helper.spawn" in a for a in after)
    wrong = {}
    for k in live:
        status = run_to_end(k.dir, FakeRuntime(script))
        ends = _ends(k.dir)
        if status != "done" or any(len(e) != 1 or e[0] not in ("handback", "cut", "cancelled") for e in ends.values()):
            wrong[k.after, k.dir.name] = (status, ends)
        if k.after == "scout done":
            assert [(b["ending"], b["summary"]) for b in HS.bookings(EventStore(k.dir).state)] == [("handback", "swept")]
        for b in HS.bookings(EventStore(k.dir).state):
            told = HS.told(b, {})
            if b["ending"] == "cut":
                assert ("map.upsert_host" in told) == bool(b["recorded"]["kinds"]), k.after
    assert wrong == {}


def test_an_end_whose_words_the_store_refuses_still_ends_its_booking(tmp_path):
    """A booking left running for its refused summary would keep its handler waiting and its screen held."""
    async def body(c, rt, tools) -> None:
        await tools[SI]("spawn_helper", role="screen", task="log in", surface="WIN-DC")
    d, _ = _in_flight(tmp_path, lambda role, call: handback("typed AKIA" + "ABCDEFGHIJKLMNOP", notes="logged in"), body,
                      type_="client", mode="supervised")
    s = EventStore(d)
    (b,) = HS.bookings(s.state)
    assert (b["status"], b["ending"], b.get("summary")) == (HS.RETURNED, "handback", None)
    assert HS.holder(s.state, "win-dc") is None


def test_a_booking_the_runs_end_cuts_tells_what_its_own_sessions_recorded(tmp_path):
    c = coordinator(lab(tmp_path), FakeRuntime(_clean_handler), DELIV)
    seed(c.store, SI)
    for _ in range(2):
        c.apply(_booking(SI))
    c.store.runs.upsert_session(worker_id="scout-1", role="scout", binding="ds-flash", session_id="x", status="working",
                                scope_item=SI, booking=f"{SI}|scout-1")
    c.store.apply({"kind": "map.upsert_host", "host": SI, "ports": ["80/tcp:http"]}, actor="worker:scout-1",
                  stamp=stamp_of(c.store, "worker:scout-1"))
    H.cut(c)
    ran, waited = HS.bookings(c.store.state)
    assert ran["sessions"] == ["scout-1"] and "1 map.upsert_host" in HS.told(ran, {})
    assert "sessions" not in waited and "nothing recorded" in HS.told(waited, {})


def _product(c) -> None:
    """A product of SI owed a research: its declared facet, open."""
    product_facet(c.store, SI, "openssh 8.2")


def test_a_booking_on_one_row_answers_for_its_product_on_another(tmp_path):
    """A lookup is read by its product, not its row, and outlives its facet's withdrawal; one booking looks up one
    product."""
    s = seeded_store(tmp_path, ("h1", "h2"))
    ssh, nginx = (product_facet(s, "h1", p) for p in ("OpenSSH 8.2", "nginx 1.26.2"))
    again = product_facet(s, "h2", "OpenSSH 8.2")
    failed = looked(s, "h2", [again], ending="error")
    unstarted = looked(s, "h2", [again], ending="not_started")
    alone = looked(s, "h1", [ssh])
    other = looked(s, "h1", [nginx])
    with pytest.raises(Refused, match="bad event"):
        looked(s, "h1", [ssh, nginx])
    s.apply({"kind": "helper.spawn", "role": "cve", "scope_item": "h2",
             "asked": {"task": "look up", "facets": HS.listed([{"id": again}])}}, actor="coordinator")
    running = HS.bookings(s.state)[-1]["id"]
    s.apply({"kind": "facet.withdraw", "scope_item": "h1", "ids": [ssh], "why": "condition"}, actor="coordinator")

    found = HS.lookups(s.state)
    assert found.keys() == {"openssh 8.2", "nginx 1.26.2"}
    said = {k: ([x.booking["id"] for x in xs if x.answered], [x.booking["id"] for x in xs if x.failed],
                [x.booking["id"] for x in xs if x.running]) for k, xs in found.items()}
    assert said == {"openssh 8.2": ([alone], [failed], [running]), "nginx 1.26.2": ([other], [], [])}
    assert unstarted in [x.booking["id"] for x in found["openssh 8.2"]]
    of = {b["id"]: b["sessions"] for b in HS.bookings(s.state) if b["id"] != running}
    assert HS.sessions(found["openssh 8.2"]) == [*of[failed], *of[unstarted], *of[alone]]
    assert HS.sessions(found["nginx 1.26.2"]) == of[other]


def test_a_handlers_own_cve_helper_gets_no_list_and_closes_no_research(tmp_path):
    """Only the coordinator's booking lists products, so a handler's helper that says it researched one closes
    nothing."""
    async def body(c, rt, tools) -> None:
        gate = hold_role(rt, "cve")
        _product(c)
        H.step(c)
        assert await tools[SI]("spawn_helper", role="cve", task="check CVE-2024-6387") == f"{SI}|cve-2"
        research, own = HS.running(c.store.state, SI)
        assert (research["by"], list(HS.labels(research)), HS.labels(own)) == (HS.COORDINATOR, ["P1"], {})
        gate.set()
        await settle_helpers(c)
        assert [b["ending"] for b in HS.bookings(c.store.state, SI)] == ["handback", "handback"]
        assert [f["subject"]["key"] for f in FC.open_research(c.store.state, SI)] == ["openssh 8.2"]

    def script(role: str, call: dict) -> dict:
        return handback("looked", researched=["P1"] if "CVE-2024-6387" in call["objective"] else [])
    _in_flight(tmp_path, script, body)


def test_the_coordinators_research_waits_for_its_slot_and_a_run_with_no_cve_chain_books_none(tmp_path):
    """With no binding for cve a booked research could only end unrun; with every slot taken it waits."""
    rt = FakeRuntime(_clean_handler)
    own_cfg(rt)["roles"]["cve"] = None
    c = coordinator(lab(tmp_path / "none"), rt, DELIV)
    seed(c.store, SI)
    _product(c)
    for _ in range(3):
        H.step(c)
    assert HS.bookings(c.store.state) == []
    c = coordinator(lab(tmp_path / "full"), FakeRuntime(_clean_handler), DELIV)
    seed(c.store, SI)
    _product(c)
    for b in c.cfg["bindings"]:
        for _ in range(9):
            c.capacity.reserve(b)

    async def passes() -> None:
        for _ in range(3):
            H.step(c)
        c.effects.stop({k: Cut(Limiter.DRAIN, "harness", "the test ends") for k in c.effects.works})
        await c.effects.join()
    asyncio.run(passes())
    (b,) = HS.bookings(c.store.state)
    assert (b["by"], list(HS.labels(b))) == (HS.COORDINATOR, ["P1"])


# ---------------------------------------------------------------- one lookup of a product in a run

NGINX, SSH = "nginx 1.26.2", "openssh 8.2"


def _books(tmp_path, monkeypatch, *hosts: str, checklists=()):
    """A coordinator over rows `hosts` whose pass books and starts nothing, so a test gives each booking its end."""
    monkeypatch.setattr(H, "start_booked", lambda c, st: None)
    d = amend_engagement(lab(tmp_path, hosts=hosts), checklists=list(checklists))
    c = coordinator(d, FakeRuntime(_clean_handler), DELIV)
    seed(c.store, *hosts)
    return c


def _passes(c, n: int = 2) -> list[tuple[str, list[str]]]:
    """What `n` passes booked, in order: each booking's row and the products it lists."""
    at = c.store.head()[1]
    for _ in range(n):
        c.steps.begin()
        H.book_research(c)
    about = {f["id"]: f["subject"]["key"] for r in c.store.state["coverage"] for f in FC.of(r)}
    return [(e["scope_item"], [about[f["id"]] for f in e["asked"]["facets"]])
            for e in c.store.log.events(at, ("helper.spawn",))]


def _back(c, ending: str = "handback") -> None:
    """The coordinator's running booking returns with `ending`, its product looked up when it handed back."""
    (b,) = [b for b in HS.running(c.store.state) if b["by"] == HS.COORDINATOR]
    c.apply({"kind": "helper.return", "id": b["id"], "scope_item": b["scope_item"], "ending": ending, "cause": "work",
             "researched": ["P1"] if ending == "handback" else []})


def _open(c, *rows: str) -> dict[str, list[str]]:
    """The products each of `rows` still owes a lookup."""
    return {si: [f["subject"]["key"] for f in FC.open_research(c.store.state, si)] for si in rows}


def test_a_product_is_looked_up_once_for_every_row_that_names_it(tmp_path, monkeypatch):
    """One booking holds one product, and a row that names the product after its lookup books no other."""
    late = "10.0.0.9"
    c = _books(tmp_path, monkeypatch, OTHER, "10.0.0.7", late)
    rows = [*on_one_host(c.store, SI), "10.0.1.1", "10.0.1.2", "10.0.1.3", OTHER, "10.0.0.7"]
    seed(c.store, *rows[2:5])
    for si in rows:
        product_facet(c.store, si, NGINX)
    product_facet(c.store, OTHER, SSH)
    assert _passes(c) == [(OTHER, [NGINX]), (OTHER, [SSH])]
    first, _ = HS.running(c.store.state)
    c.apply({"kind": "helper.return", "id": first["id"], "scope_item": OTHER, "ending": "handback", "cause": "work",
             "researched": ["P1"]})
    assert _open(c, *rows) == {**{si: [] for si in rows}, OTHER: [SSH]}
    _back(c)
    product_facet(c.store, late, NGINX)
    assert _open(c, OTHER, late) == {OTHER: [], late: []} and _passes(c) == []


def test_a_product_two_hosts_spell_in_two_ways_is_looked_up_once(tmp_path, monkeypatch):
    """Each host's facet is the one the checklist scan opens on what its map names."""
    c = _books(tmp_path, monkeypatch, SI, OTHER, checklists=["cve-research"])
    knobs(c.store, max_concurrent_handlers=2)
    for host, port in ((SI, "80/tcp:http:nginx:1.26.2"), (OTHER, "443/tcp:https:nginx:nginx/1.26.2")):
        spawn(c.store, host, worker_id=f"worker:{host}")
        c.store.apply({"kind": "map.upsert_host", "host": host, "ports": [port]}, actor="coordinator")
    c.steps.begin()
    CHK.scan(c)
    assert _open(c, SI, OTHER) == {SI: [NGINX], OTHER: [NGINX]}
    assert _passes(c) == [(SI, [NGINX])]


@pytest.mark.parametrize("retries", (0, 1, 2))
def test_a_failed_lookup_is_retried_for_the_product_and_not_for_each_row_that_names_it(tmp_path, monkeypatch, retries):
    """Retries are counted by product: neither each row that names it nor a handler's own cve helpers add to or spend
    them."""
    c = _books(tmp_path, monkeypatch, SI, OTHER)
    tuned("coordinator.policy.RETRIES", retries)
    spawn(c.store, OTHER, worker_id="worker:w1")
    for ending in ("error", "error", None):
        hid = _by(c.store, "worker:w1", _booking(OTHER, "cve"))
        if ending:
            c.apply({"kind": "helper.return", "id": hid, "scope_item": OTHER, "ending": ending})
    for si in (SI, OTHER):
        product_facet(c.store, si, NGINX)

    def turn(state: str) -> None:
        c.store.apply({"kind": "coverage.set", "scope_item": SI, "state": state, "note": "his word"}, actor="operator")
    booked = _passes(c)
    _back(c, "rate_limited")
    turn("deferred")
    for _ in range(retries):
        booked += _passes(c)
        _back(c, "error")
    turn("untouched")
    assert booked == [(SI, [NGINX]), *[(OTHER, [NGINX])] * retries]
    assert _passes(c) == [] and _open(c, SI, OTHER) == {SI: [NGINX], OTHER: [NGINX]}
    product_facet(c.store, OTHER, SSH)
    assert _passes(c) == [(OTHER, [SSH])]


def test_a_lookup_facet_the_operator_reopens_books_one_lookup_and_closes_at_its_return(tmp_path, monkeypatch):
    """The failures before the reopen leave the new lookup its retry, and the other rows' facets stay closed."""
    c = _books(tmp_path, monkeypatch, SI, OTHER)
    fids = {si: product_facet(c.store, si, NGINX) for si in (SI, OTHER)}

    def reopen(si: str) -> None:
        c.store.apply({"kind": "facet.rule", "scope_item": si, "reopen": [{"id": fids[si], "reason": "look again"}]},
                      actor="operator")
    assert _passes(c) == [(SI, [NGINX])]
    _back(c, "error")
    assert _passes(c) == [(SI, [NGINX])]
    _back(c)
    reopen(OTHER)
    assert _open(c, SI, OTHER) == {SI: [], OTHER: [NGINX]}
    assert _passes(c) == [(OTHER, [NGINX])]
    _back(c)
    assert _open(c, SI, OTHER) == {SI: [], OTHER: []} and _passes(c) == []
    reopen(SI)                                                # the failure was booked for this facet, before its reopen
    for ending in ("rate_limited", "error"):
        assert _passes(c) == [(SI, [NGINX])]
        _back(c, ending)
    assert _passes(c) == [] and _open(c, SI, OTHER) == {SI: [NGINX], OTHER: []}


# ---------------------------------------------------------------- what a lookup found reaches every host

CVE_A, CVE_B, CVE_C, CVE_D = (f"CVE-2026-100{n}" for n in range(4))


def _cves(c, host: str) -> list[dict]:
    """The CVE facts map host `host` names, in the order recorded, as their writer recorded them."""
    h = c.store.read(lambda st, mp: map_host(mp, host))
    return [{k: v for k, v in f.items() if k != "timestamp"} for f in (h or {}).get("facts") or ()]


def _ids(c, host: str) -> list[str]:
    return [f["what"] for f in _cves(c, host)]


def _steps(c, si: str) -> list[str]:
    """The CVEs row `si` holds a step for."""
    return [f["subject"]["label"] for f in FC.of(FC.row_of(c.store.state, si)) if (f.get("subject") or {}).get("per") == "cve"]


def _runs_nginx(c, *hosts: str) -> None:
    """Each of `hosts` with its handler at work and nginx on its map."""
    knobs(c.store, max_concurrent_handlers=len(c.store.state["coverage"]))
    for host in hosts:
        spawn(c.store, host, worker_id=f"worker:{host}")
        c.store.apply({"kind": "map.upsert_host", "host": host, "ports": ["80/tcp:http:nginx:1.26.2"]}, actor="coordinator")


def _turns(c, n: int = 2) -> list[tuple[str, list[str]]]:
    """What `n` passes booked, the checklist scan before the research step in each."""
    booked = []
    for _ in range(n):
        c.steps.begin()
        CHK.scan(c)
        booked += _passes(c, 1)
    return booked


def _found(c, *cves: dict) -> None:
    """The coordinator's running lookup records `cves` and hands back."""
    (b,) = [b for b in HS.running(c.store.state) if b["by"] == HS.COORDINATOR]
    worker = f"cve-{b['after_seq']}"
    helper_session(c.store, "cve", b["scope_item"], worker)
    for ev in cves:
        as_worker(c.store, ev, f"worker:{worker}")
    c.apply({"kind": "helper.return", "id": b["id"], "scope_item": b["scope_item"], "ending": "handback", "cause": "work",
             "researched": ["P1"], "sessions": [worker]})


def test_every_host_that_names_a_product_gets_the_cves_with_exploit_code_its_one_lookup_recorded(tmp_path, monkeypatch):
    """A CVE with no exploit code stays off the other hosts, and no later pass or coordinator lays a record again."""
    late = "10.0.0.9"
    c = _books(tmp_path, monkeypatch, SI, OTHER, late, checklists=["cve-research"])
    _runs_nginx(c, SI, OTHER)
    assert _turns(c) == [(SI, [NGINX])] and _cves(c, OTHER) == []
    _found(c, cve_fact(SI, CVE_A), cve_fact(SI, CVE_B, "none"), cve_fact(SI, CVE_C, "weaponized"))
    assert _turns(c) == []
    _runs_nginx(c, late)
    assert _turns(c, 3) == []
    a, _, weaponized = _cves(c, SI)
    assert _cves(c, OTHER) == _cves(c, late) == [a, weaponized]
    assert {si: _steps(c, si) for si in (SI, OTHER, late)} == {SI: [CVE_A, CVE_C], OTHER: [], late: []}
    at = c.store.head()
    assert _turns(c) == [] and c.store.head() == at
    d = c.store.dir
    c.close()
    c = coordinator(d, FakeRuntime(_clean_handler), DELIV)
    at = c.store.head()
    assert _turns(c) == [] and c.store.head() == at


def test_a_host_that_names_a_cve_keeps_its_own_word_and_the_others_get_the_lookups(tmp_path, monkeypatch):
    """A host's own word on a CVE is neither overwritten by the lookup's copy nor carried to another host; a CVE the
    lookup recorded twice is laid as last said."""
    split = "10.0.0.9"
    c = _books(tmp_path, monkeypatch, SI, OTHER)
    for host in (SI, OTHER, split):
        c.store.apply({"kind": "map.upsert_host", "host": host, "ports": ["80/tcp:http:nginx:1.26.2"]}, actor="coordinator")
    for si in (SI, OTHER, *on_one_host(c.store, split)):
        product_facet(c.store, si, NGINX)
    for si in (SI, OTHER):
        spawn(c.store, si, worker_id=f"worker:{si}")
    assert _passes(c) == [(SI, [NGINX])]
    as_worker(c.store, cve_fact(OTHER, CVE_A, "none"), f"worker:{OTHER}")
    _found(c, cve_fact(SI, CVE_A), cve_fact(SI, CVE_B), cve_fact(SI, CVE_A, "weaponized"))
    as_worker(c.store, cve_fact(SI, CVE_A, "none"), f"worker:{SI}")
    before = _cves(c, SI)
    assert _passes(c) == [] and _cves(c, SI) == before

    def said(host: str) -> list[tuple[str, str]]:
        return [(f["what"], f["value"].rsplit(" ", 1)[1]) for f in _cves(c, host)]
    assert said(OTHER) == [(CVE_A, "none"), (CVE_B, "poc")]
    assert said(split) == [(CVE_A, "weaponized"), (CVE_B, "poc")]


def test_a_product_the_operator_reopens_is_looked_up_once_more_and_its_new_cves_reach_every_host(tmp_path, monkeypatch):
    c = _books(tmp_path, monkeypatch, SI, OTHER, checklists=["cve-research"])
    _runs_nginx(c, SI, OTHER)
    _turns(c)
    _found(c, cve_fact(SI, CVE_A))
    _turns(c)
    (fid,) = [f["id"] for f in FC.of(FC.row_of(c.store.state, SI)) if f["subject"].get("key") == NGINX]
    c.store.apply({"kind": "facet.rule", "scope_item": SI, "reopen": [{"id": fid, "reason": "look again"}]},
                  actor="operator")
    assert _turns(c) == [(SI, [NGINX])]
    _found(c, cve_fact(SI, CVE_A), cve_fact(SI, CVE_D))
    assert _turns(c) == []
    assert _ids(c, OTHER) == [CVE_A, CVE_D] == _steps(c, SI) and _open(c, SI, OTHER) == {SI: [], OTHER: []}


def _try(c, si: str, cve: str, outcome: str, **kw) -> None:
    """Row `si`'s handler records `outcome` on its step for `cve`."""
    fid = next(f["id"] for f in FC.of(FC.row_of(c.store.state, si)) if f["subject"].get("key") == cve)
    attempt(c.store, si, fid, outcome, actor=f"worker:{si}", **kw)
    c.store.apply({"kind": "coverage.set", "scope_item": si, "state": "in_progress", "note": "worked"}, actor="operator")


def _owe(c, *rows: str) -> dict[str, list[str]]:
    """The CVEs each of `rows` holds a step for that is not withdrawn."""
    return {si: [f["subject"]["label"] for f in FC.of(FC.row_of(c.store.state, si))
                 if f["subject"].get("per") == "cve" and f.get("state") != FC.WITHDRAWN] for si in rows}


def test_one_host_of_a_product_tries_each_cve_and_a_proof_alone_opens_the_check_on_the_others(tmp_path, monkeypatch):
    third = "10.0.0.9"
    c = _books(tmp_path, monkeypatch, SI, OTHER, third, checklists=["cve-research"])
    _runs_nginx(c, SI, OTHER, third)
    _turns(c)
    _found(c, cve_fact(SI, CVE_A), cve_fact(SI, CVE_B))
    _turns(c)
    assert _ids(c, OTHER) == _ids(c, third) == [CVE_A, CVE_B]
    assert _owe(c, SI, OTHER, third) == {SI: [CVE_A, CVE_B], OTHER: [], third: []}
    _try(c, SI, CVE_A, "structural")
    _turns(c)
    assert _owe(c, SI, OTHER, third) == {SI: [CVE_A, CVE_B], OTHER: [], third: []}
    lens = next(ln for ln in viewed(c.store, "products").splitlines() if CVE_A in ln)
    assert f"closed without proof {SI}; not tested {OTHER}, {third}" in lens
    assert f"NOT TESTED for {CVE_A} of {NGINX}: {OTHER}, {third} — closed without proof {SI}" in viewed(c.store, "debrief")
    for doc in (render(c.store, Selection())[1], render(c.store, Selection(audience="internal"))[0]):
        assert f"| {NGINX} | {CVE_A} | {OTHER}, {third} | - | {SI} | - |" in doc.body
        assert "| Closed without proof |" in doc.body and "Not vulnerable" not in doc.body
    _try(c, SI, CVE_B, "achieved", not_a_finding="a lab milestone, not a flaw")
    _turns(c)
    assert _owe(c, SI, OTHER, third) == {SI: [CVE_A, CVE_B], OTHER: [CVE_B], third: [CVE_B]}


LONG = " ".join(["acme billing portal"] * 12)        # a product whose step keeps a digest for its key


@pytest.mark.parametrize(("there", "gone", "product"), (
    ({"ports": [{"port": 80, "state": "open", "service": "http", "product": "nginx", "version": "1.26.2"}]},
     {"ports": [{"port": 80, "state": "closed"}]}, NGINX),
    ({"facts": ["os-build=10.0.19041"]}, {"facts": ["os-build=10.0.19041.1234"]}, "os 19041"),
    ({"facts": ["kernel=5.15.0"]}, {"facts": ["kernel=5.15.12"]}, "linux kernel 5.15.0"),
    ({"ports": [{"port": 8080, "state": "open", "product": LONG, "version": "1.2.3"}]},
     {"ports": [{"port": 8080, "version": "1.2.4"}]}, FC.subject_key(f"{LONG} 1.2.3", "")),
), ids=("its port closed", "its os build refined", "its kernel updated", "its key a digest"))
def test_a_host_whose_map_lost_the_product_after_the_lookup_counts_as_running_it_only_once_it_shows_it_again(
        tmp_path, monkeypatch, there, gone, product):
    """Its answered lookup step stays closed all along, so nothing but the map moves between the readings."""
    c = _books(tmp_path, monkeypatch, SI, OTHER, checklists=["cve-research"])
    knobs(c.store, max_concurrent_handlers=2)

    def shows(host: str, on: dict) -> None:
        c.store.apply({"kind": "map.upsert_host", "host": host, **on}, actor="coordinator")
        _turns(c)

    def named() -> list[set[str]]:
        """The hosts that the lens, the debrief, the client's report and the internal one name for the product or its CVE."""
        lens = viewed(c.store, "products").splitlines()
        at = next(i for i, ln in enumerate(lens) if CVE_A in ln)
        texts = ["\n".join(lens[at - 1:at + 1]), *("\n".join(ln for ln in text.splitlines() if CVE_A in ln and (
            "NOT TESTED" in ln or ln.startswith("| "))) for text in (
            viewed(c.store, "debrief"), render(c.store, Selection())[1].body, render(c.store, Selection(audience="internal"))[0].body))]
        return [{h for h in (SI, OTHER) if h in text} for text in texts]
    for host in (SI, OTHER):
        spawn(c.store, host, worker_id=f"worker:{host}")
        c.store.apply({"kind": "map.upsert_host", "host": host, **there}, actor="coordinator")
    assert _turns(c) == [(SI, [product])]
    _found(c, cve_fact(SI, CVE_A))
    shows(OTHER, gone)
    assert CVE_A not in _ids(c, OTHER) and named() == [{SI}] * 4
    shows(OTHER, there)
    assert CVE_A in _ids(c, OTHER) and named() == [{SI, OTHER}] * 4
    shows(OTHER, gone)
    assert named() == [{SI}] * 4
    _try(c, SI, CVE_A, "achieved", not_a_finding="a lab milestone, not a flaw")
    _turns(c)
    assert _owe(c, SI, OTHER) == {SI: [CVE_A], OTHER: []} and "NOT TESTED" not in viewed(c.store, "debrief")
    step = next(f for f in FC.of(FC.row_of(c.store.state, OTHER)) if FC.product(f) == product)
    assert FC.standing(c.store.state, OTHER, step) == FC.CLOSED
    shows(OTHER, there)
    assert _owe(c, SI, OTHER) == {SI: [CVE_A], OTHER: [CVE_A]} and named() == [{SI, OTHER}] * 4


def test_a_cve_the_booked_row_leaves_untried_goes_to_the_next_and_a_hosts_own_record_stands(tmp_path, monkeypatch):
    """A host's own record of a CVE keeps its step though another host tries that CVE."""
    third = "10.0.0.9"
    c = _books(tmp_path, monkeypatch, SI, OTHER, third, checklists=["cve-research"])
    _runs_nginx(c, SI, OTHER, third)
    _turns(c)
    as_worker(c.store, cve_fact(third, CVE_B), f"worker:{third}")
    _found(c, cve_fact(SI, CVE_A), cve_fact(SI, CVE_B))
    _turns(c)
    assert _owe(c, SI, OTHER, third) == {SI: [CVE_A, CVE_B], OTHER: [], third: [CVE_B]}
    c.store.apply({"kind": "coverage.set", "scope_item": SI, "state": "deferred", "note": "later"}, actor="operator")
    _turns(c)
    assert _owe(c, OTHER, third) == {OTHER: [CVE_A, CVE_B], third: [CVE_B]}
    c.store.apply({"kind": "coverage.set", "scope_item": SI, "state": "in_progress", "note": "go on"}, actor="operator")
    _turns(c)
    assert _owe(c, SI, OTHER, third) == {SI: [CVE_A, CVE_B], OTHER: [], third: [CVE_B]}


def _unless(c, si: str) -> None:
    """Row `si`'s handler closes CVE_A under a condition, with no try recorded."""
    as_worker(c.store, deadend(si, facet=CVE_A, unless=["an account of the host"], severity="high"), f"worker:{si}")


def test_a_dead_end_with_a_condition_passes_the_try_to_the_next_host_and_counts_as_no_test(tmp_path, monkeypatch):
    third = "10.0.0.9"
    c = _books(tmp_path, monkeypatch, SI, OTHER, third, checklists=["cve-research"])
    _runs_nginx(c, SI, OTHER, third)
    _turns(c)
    _found(c, cve_fact(SI, CVE_A))
    _turns(c)
    (fid,) = [f["id"] for f in FC.of(FC.row_of(c.store.state, SI)) if f["subject"].get("key") == CVE_A]
    as_worker(c.store, {"kind": "facet.waive", "scope_item": SI, "facet": fid, "why": "absent",
                        "reason": "the module is off"}, f"worker:{SI}")
    _unless(c, OTHER)
    _turns(c)
    assert _owe(c, SI, OTHER, third) == {SI: [CVE_A], OTHER: [], third: []}
    _unless(c, SI)
    _turns(c)
    assert _owe(c, SI, OTHER, third) == {SI: [CVE_A], OTHER: [], third: [CVE_A]}
    assert f"NOT TESTED for {CVE_A} of {NGINX}: {SI}, {OTHER}, {third} — tried on no host" in viewed(c.store, "debrief")


def _rule(c, si: str, fid: str, how: str = "rule_out", actor: str = "operator") -> None:
    c.store.apply({"kind": "facet.rule", "scope_item": si, how: [{"id": fid, "reason": "its lookups keep failing"}]},
                  actor=actor)


def _lookup_facets(c, *hosts: str) -> dict[str, str]:
    """The lookup facet of nginx on each of `hosts`, by row."""
    return {si: next(f["id"] for f in FC.of(FC.row_of(c.store.state, si)) if FC.product(f) == NGINX) for si in hosts}


@pytest.mark.parametrize("actor", ["operator", "planner"])
def test_a_failed_product_ruled_once_is_given_up_on_every_row_until_the_operator_reopens_it(tmp_path, monkeypatch, actor):
    late = "10.0.0.9"
    c = _books(tmp_path, monkeypatch, SI, OTHER, late, checklists=["cve-research"])
    tuned("coordinator.policy.RETRIES", 0)
    _runs_nginx(c, SI, OTHER)
    assert _turns(c) == [(SI, [NGINX])]
    _back(c, "error")
    assert _turns(c) == [] and _open(c, SI, OTHER) == {SI: [NGINX], OTHER: [NGINX]}
    fid = _lookup_facets(c, SI)[SI]
    _rule(c, SI, fid, actor=actor)
    _runs_nginx(c, late)
    assert _turns(c) == [] and _open(c, SI, OTHER, late) == {SI: [], OTHER: [], late: []}
    _rule(c, SI, fid, "reopen")
    assert _open(c, SI, OTHER, late) == {SI: [NGINX], OTHER: [NGINX], late: [NGINX]}
    assert _turns(c) == [(SI, [NGINX])]
    _found(c, cve_fact(SI, CVE_A))
    assert _turns(c) == [] and _open(c, SI, OTHER, late) == {SI: [], OTHER: [], late: []}
    assert _ids(c, OTHER) == _ids(c, late) == [CVE_A] == _steps(c, SI)


def test_a_lookup_that_hands_back_after_the_ruling_closes_the_other_rows_and_the_ruled_one_at_its_reopen(tmp_path, monkeypatch):
    """One row's lookup failed, and another row's is running when the first row's facet is ruled out."""
    c = _books(tmp_path, monkeypatch, SI, OTHER, checklists=["cve-research"])
    _runs_nginx(c, SI, OTHER)
    _turns(c)
    _back(c, "error")

    def turn(state: str) -> None:
        c.store.apply({"kind": "coverage.set", "scope_item": SI, "state": state, "note": "his word"}, actor="operator")
    turn("deferred")
    assert _turns(c) == [(OTHER, [NGINX])]
    turn("untouched")
    ids = _lookup_facets(c, SI, OTHER)
    _rule(c, SI, ids[SI])
    _found(c, cve_fact(OTHER, CVE_A))

    def stands() -> list[str]:
        st = c.store.state
        return [FC.standing(st, si, FC.get(FC.row_of(st, si), fid) or {}) for si, fid in ids.items()]
    assert _turns(c) == [] and stands() == [FC.RULED_OUT, FC.CLOSED] and _ids(c, SI) == []
    _rule(c, SI, ids[SI], "reopen")
    assert _turns(c) == [] and stands() == [FC.CLOSED, FC.CLOSED] and _ids(c, SI) == [CVE_A]


def test_every_reader_is_told_a_failed_product_once_and_then_who_ruled_it_out_and_where(tmp_path, monkeypatch):
    """The other rows' briefs say who ruled and where but not the reason, which the run-wide lenses give."""
    late = "10.0.0.9"
    c = _books(tmp_path, monkeypatch, SI, OTHER, late)
    ids = {si: product_facet(c.store, si, NGINX) for si in (SI, OTHER, late)}
    for ending in ("rate_limited", "error"):
        _passes(c)
        _back(c, ending)

    def told(si: str) -> str:
        with c.store.borrowed() as (st, mp):
            return on_lines(PV.facet_block(st, mp, si, planner=True))

    def listed() -> list[str]:
        with c.store.borrowed() as (st, mp):
            return PV.open_facets(st, mp, planner=True).splitlines()
    ended = f"{SI}|cve-1 (rate_limited), {SI}|cve-2 (error)"
    (line,) = listed()
    assert line.startswith(f"  {SI}: {ids[SI]} ") and "open on 3 rows" in line and ended in line
    assert ended in told(SI) and "1 open" in told(OTHER) and ids[OTHER] not in told(OTHER)
    assert f"a ruling out of {ids[SI]} on {SI}" in viewed(c.store, "products")
    _rule(c, SI, ids[SI], actor="planner")
    given = f"for its product on {SI} ({ids[SI]}) by the planner (other)"
    assert listed() == []
    for text in (told(OTHER), viewed(c.store, "spawn-brief", OTHER)):
        assert given in text and "keep failing" not in text
    for lens in ("brief", "debrief", "products"):
        assert f"{given}: its lookups keep failing" in viewed(c.store, lens), lens
    with c.store.borrowed() as (st, mp):
        (page,) = PL.row_facets(st, mp, OTHER)
    assert (page["ruling"]["by"], page["ruling"]["row"], page["ruling"]["facet"]) == ("planner", SI, ids[SI])
    assert "for its product" not in told(SI) + viewed(c.store, "spawn-brief", SI)


def test_a_refused_record_is_said_once_and_laid_when_the_step_runs_again(tmp_path, monkeypatch):
    """The refusal keeps neither the other hosts from their CVEs nor the pass from booking."""
    late = "10.0.0.9"
    c = _books(tmp_path, monkeypatch, SI, OTHER, late, checklists=["cve-research"])
    _runs_nginx(c, SI, OTHER, late)
    _turns(c)
    _found(c, cve_fact(SI, CVE_A), cve_fact(SI, CVE_C))
    c.store.apply({"kind": "map.upsert_host", "host": SI, "ports": ["22/tcp:ssh:OpenSSH:8.2"]}, actor="coordinator")
    real, refusing = c.store.apply_many, True

    def apply_many(evs, **kw):
        if refusing and any(e.get("host") == OTHER for e in evs if isinstance(e, dict)):
            raise Refused("no such record today")
        return real(evs, **kw)
    said: list[str] = []
    monkeypatch.setattr(c.store, "apply_many", apply_many)
    monkeypatch.setattr(c.telemetry, "log", said.append)
    assert _turns(c, 3) == [(SI, [SSH])]
    c.steps.whole(H.RESEARCH)
    _turns(c, 1)
    assert (_ids(c, OTHER), _ids(c, late)) == ([], [CVE_A, CVE_C])
    assert len([x for x in said if "no such record today" in x]) == 1
    refusing = False
    c.steps.whole(H.RESEARCH)
    _turns(c)
    assert _ids(c, OTHER) == [CVE_A, CVE_C] == _steps(c, SI)


def test_a_product_is_booked_on_the_first_row_whose_chain_would_run_it(tmp_path, monkeypatch):
    """Every family of the chain refused the first row's helpers. Caught: a product that waits for that row for good."""
    c = _books(tmp_path, monkeypatch, SI, OTHER)
    for si in (SI, OTHER):
        product_facet(c.store, si, NGINX)
    product_facet(c.store, SI, SSH)
    c.apply_many(c.memory.changes(SI, lambda mem: mem.kept.helper_refused.update(c.cfg["bindings"])))
    assert _passes(c) == [(OTHER, [NGINX])] and _open(c, SI) == {SI: [NGINX, SSH]}


def test_the_run_sends_one_session_for_a_product_two_hosts_name(tmp_path):
    """Through the helper's session: what it is told, and its hand-back that settles every host."""
    async def body(c, rt, tools) -> None:
        for si in (SI, OTHER):
            product_facet(c.store, si, NGINX)
        for _ in range(3):
            H.step(c)
            await settle_helpers(c)
        assert _open(c, SI, OTHER) == {SI: [], OTHER: []}
    _, rt = _in_flight(tmp_path, lambda role, call: handback("looked", researched=["P1"]), body, hosts=(SI, OTHER))
    (call,) = calls_of(rt, "cve")
    assert call["scope_item"] == SI and f"  P1: {NGINX}" in call["extra"].splitlines()


def test_a_live_run_starts_a_booking_at_once_and_not_at_its_next_poll(tmp_path):
    """The booking call ends the pass's wait."""
    rt = FakeRuntime(lambda role, call: handback("swept") if role == "scout" else _clean_handler(role, call))
    held = hold_target(rt, SI)
    c = coordinator(lab(tmp_path), rt, DELIV)
    c.poll = 60

    async def drive() -> str:
        run = asyncio.create_task(c.run())
        while not calls_of(rt, "handler"):
            await asyncio.sleep(0.01)
        await asyncio.sleep(0.05)                                # the pass is in its wait
        del rt.block[SI]                                         # the helper of the row is not held with its handler
        call = handler_tools(c, rt.calls[-1])
        said = await call("helper_wait", helper_id=await call("spawn_helper", role="scout", task="sweep"), max_seconds=5)
        held.set()
        await run
        return said
    assert asyncio.run(asyncio.wait_for(drive(), 20)).endswith("[handback] swept")
