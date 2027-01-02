"""The hosts of a list read in parts (ADR-0032): the pass cuts and starts them, each host is in one, a host is due
until its reading, and the seed closes once none is. Scripted scouts over what scans recorded of a client's list."""
import re
from collections import Counter
from pathlib import Path
from typing import cast

import pytest
from fixtures.commands import operator_ctx
from fixtures.coordinator import (
    FakeRuntime,
    calls_of,
    coordinator,
    handback,
    lab,
    part_of,
    reads_part,
    run_coordinator,
    scout_script,
)
from fixtures.engyaml import amend_engagement, scoped
from fixtures.kill import kills
from fixtures.ledger_seed import each_line, rows_of
from fixtures.runtime import fake_hub  # noqa: F401  (autouse: an in-memory hub serves the tools)
from fixtures.worker import context_of, mcp_over, text_caller
from test_rank import page, reply, scan

from magi.commands import CommandError, execute
from magi.coordinator import checklists as CHK
from magi.coordinator import directives as DR
from magi.coordinator import parts as PT
from magi.coordinator.policy import RETRIES
from magi.engagement.render import inventory as INV
from magi.state import EventStore, Refused
from magi.state import gates as GT
from magi.state import rank as RK
from magi.state import recon as RCN
from magi.state import rows as RW
from magi.state import wakes as W
from magi.state.runs import WORKING
from magi.state.views import view, viewed

FLEET = [f"fleet{n:02d}.example" for n in range(50)]
SINGLES = [f"one{n}.example" for n in range(6)]
REFUSED, SILENT, SHUT, UNSEEN = "refused.example", "silent.example", "shut.example", "unseen.example"
LIST = [*FLEET, *SINGLES, REFUSED, SILENT, SHUT, UNSEEN]
READ = "a page, nothing stands out"      # what `reads_part` leaves of a host


def _list(tmp_path: Path, hosts: list[str] = LIST) -> Path:
    """A client's list under `roe.depth: recon`, its scans over: what each host gave is recorded and no step is owed."""
    d = amend_engagement(scoped(tmp_path, [("host", h) for h in hosts], type_="client", mode="auto"), admission="inventory",
                         roe=lambda was: {**(was or {}), "depth": "recon"})
    with EventStore(d) as s:
        for h in hosts:
            if h in FLEET:
                page(s, h, "Fleet")
            elif h == REFUSED:
                scan(s, h, reply(f"https://{h}/", 403))
            elif h not in (SILENT, UNSEEN):
                page(s, h, h.partition(".")[0].translate(str.maketrans("0123456789", "abcdefghij")))
        if SHUT in hosts:
            s.apply({"kind": "scope.rule", "host": SHUT, "action": "deny"}, actor="operator")
    return d


def _c(d: Path, answer=reads_part):
    c = coordinator(d, FakeRuntime(scout_script(answer)[0]), wait_for_operator=False)
    return c


def _run(d: Path, answer=reads_part) -> list[list[str]]:
    """The parts a run over `d` gave its scouts, in the order they started."""
    c = _c(d, answer)
    run_coordinator(c)
    return [part_of(x) for x in calls_of(c.rt, "scout")]


def test_a_list_killed_at_any_write_is_read_in_parts_each_host_once_and_accounted_for(tmp_path):
    """No part is over `HOSTS_MAX` hosts, the split cluster's rest is told its first host's reading, and the seed's
    counts add up to the list."""
    d = _list(tmp_path / "live")
    ran: list[list[list[str]]] = []
    live = kills(d, tmp_path, lambda: ran.append(_run(d)))
    due = {*FLEET, *SINGLES}
    assert Counter(h for part in ran[0] for h in part) == Counter(due) and max(map(len, ran[0])) == PT.HOSTS_MAX
    assert len(ran[0]) == 3
    with EventStore(d) as s:
        [told] = [x for part in ran[0] if part[0] in FLEET[1:] for x in part[:1]]
        assert told == FLEET[40] and f"{FLEET[0]}" not in ran[0][-1]
        [seed] = RK.recon(s)
        assert {k: len(v) for k, v in seed.account._asdict().items()} == {"read": 56, "blocked": 1, "refused": 1, "bare": 0, "left": 2}
        assert sum(map(len, seed.account)) == len(LIST) == len(seed.hosts)
        assert READ not in INV.document(s).text and s.verify()  # type: ignore[union-attr]
    for k in live[::7]:                                   # a pass over sixty hosts a kill: each seventh write
        with EventStore(k.dir) as s:
            left = {h.host for h in RK.due(s, RW.HOSTS)} if s.state["coverage"] else due
        again = Counter(h for part in _run(k.dir) for h in part)
        assert again == Counter(left), k.after
        row = rows_of(k.dir)[RW.HOSTS]
        assert (row["state"], row["verdict"]) == ("covered", "enumerated"), k.after


def test_no_part_in_flight_shares_a_host_with_another_and_the_free_slots_bound_them(tmp_path):
    """Twenty hosts that are alike to none, four slots: two parts go side by side, and a coordinator holds the hosts of both."""
    d = _list(tmp_path, [f"h{chr(97 + n)}.example" for n in range(20)])
    seen: list[set[str]] = []

    def answer(call: dict) -> dict:
        seen.append(PT.held(c))
        return reads_part(call)
    c = _c(d, answer)
    run_coordinator(c)
    parts = [part_of(x) for x in calls_of(c.rt, "scout")]
    assert [len(p) for p in parts] == [12, 8] and not set(parts[0]) & set(parts[1])
    assert seen[0] == {*parts[0], *parts[1]} and PT.held(c) == set()


@pytest.mark.parametrize(("answer", "said"), [(handback("nothing to say"), "left none"), ({"status": "max_turns"}, "left none"),
                                              (handback("no", blocked_on="a login wall that shows password: Hunter2-Winter"), "a login wall")],
                         ids=["a hand-back", "none", "blocked"])
def test_a_part_that_leaves_no_reading_spends_a_retry_and_the_row_is_held_past_them(tmp_path, answer, said):
    d = _list(tmp_path, SINGLES)
    parts = _run(d, answer)
    with EventStore(d) as s:
        [held] = [g for g in GT.of(s.state, RW.HOSTS) if GT.holds(g)]
        assert held["ask"] == "fault" and "no reading of 6 host(s)" in held["next_step"]
        assert said in held["next_step"] and "Hunter2" not in held["next_step"]
        assert len(parts) == 1 + RETRIES and rows_of(d)[RW.HOSTS]["state"] != "covered"


def test_a_part_whose_scout_a_host_begins_to_refuse_closes_that_host_and_the_rest_is_read_by_the_next(tmp_path):
    """The closed host is asked of no later scout, the others of its part are, and nothing holds the row: a part that closed a
    group spends no retry, however often one does."""
    d, refusing = _list(tmp_path, SINGLES), SINGLES[:3]

    def answer(call: dict) -> dict:
        first = part_of(call)[0]
        return handback("stopped", blocked_on="a challenge page with 403", blocked_host=first) if first in refusing else reads_part(call)
    assert _run(d, answer) == [SINGLES[n:] for n in range(4)]
    s = EventStore(d)
    [seed] = RK.recon(s)
    assert (seed.account.blocked, seed.account.read) == (tuple(refusing), tuple(SINGLES[3:])) and not GT.of(s.state, RW.HOSTS)
    assert [g.host for g in seed.closed] == refusing and rows_of(d)[RW.HOSTS]["verdict"] == "enumerated"


def test_a_run_bound_to_another_row_neither_reads_a_list_nor_closes_it(tmp_path):
    """Such a run asks for no run of the list's steps, so none is owed: that says nothing of what is left of it."""
    other = "10.9.0.0/28"
    d = amend_engagement(scoped(tmp_path, [("host", SILENT), ("cidr", other)], type_="client"), admission="inventory")
    with EventStore(d) as s:
        s.apply_many([{"kind": "inventory.upsert", "asset": SILENT}, {"kind": "coverage.seed", "items": [RW.HOSTS, other]}],
                     actor="coordinator")
    c = coordinator(d, FakeRuntime(scout_script(reads_part)[0]), wait_for_operator=False, row=other)
    run_coordinator(c)
    assert {x["scope_item"] for x in calls_of(c.rt, "scout")} == {other}
    assert {si: r["state"] for si, r in rows_of(d).items()} == {RW.HOSTS: "untouched", other: "covered"}


def test_a_host_a_session_left_unread_is_in_a_later_part(tmp_path):
    d = _list(tmp_path, SINGLES)

    def half(call: dict) -> dict:
        hosts = part_of(call)
        return handback("half", emit=[{"kind": "inventory.upsert", "asset": h, "read": READ} for h in hosts[:3]])
    assert _run(d, half) == [SINGLES, SINGLES[3:]]


def _closed_before(tmp_path: Path) -> Path:
    """A list whose seed the version before closed: its one scout read it, and no host has a reading of its own."""
    d = _list(tmp_path, SINGLES)
    with EventStore(d) as s:
        s.apply_many([*({"kind": "inventory.upsert", "asset": h} for h in SINGLES), {"kind": "coverage.seed", "items": [RW.HOSTS]},
                      {"kind": "target.memory", "scope_item": RW.HOSTS, "inventory_stages": 1},
                      {"kind": "coverage.close", "scope_item": RW.HOSTS, "state": "covered", "verdict": "enumerated"}],
                     actor="coordinator")
    return d


def test_a_seed_closed_by_the_version_before_starts_no_scout_until_it_is_reopened(tmp_path):
    d = _closed_before(tmp_path)
    assert _run(d) == []
    with EventStore(d) as s:
        execute(operator_ctx(d, s), "reopen", {"target": RW.HOSTS}, confirm="yes")
    assert _run(d) == [SINGLES] and rows_of(d)[RW.HOSTS]["verdict"] == "enumerated"


def test_what_a_run_leaves_after_a_reading_makes_that_host_due_again(tmp_path):
    d = _list(tmp_path, SINGLES)
    _run(d)
    with EventStore(d) as s:
        assert RK.due(s, RW.HOSTS) == []
        page(s, SINGLES[2], "Another page")
        assert [h.host for h in RK.due(s, RW.HOSTS)] == [SINGLES[2]]
        execute(operator_ctx(d, s), "reopen", {"target": RW.HOSTS}, confirm="yes")
    assert _run(d) == [[SINGLES[2]]]


def test_a_steer_to_a_row_read_in_parts_is_refused_with_the_two_ways_that_reach_its_scouts(tmp_path):
    d = _list(tmp_path, SINGLES)
    _run(d)
    with EventStore(d) as s:
        ctx = operator_ctx(d, s)
        for word in ("steer", "steer!"):
            with pytest.raises(CommandError, match="read in parts") as e:
                execute(ctx, word, {"target": RW.HOSTS, "text": "look at the portal"})
            assert "standing order" in str(e.value) and "add a lead" in str(e.value)
        c = _c(d)
        for name in ("steer", "interrupt"):
            why = DR.refusal(name, c.store, {"row": RW.HOSTS, "text": "look"}, False, c.eng, c.cfg)
            assert "read in parts" in str(why)
        assert not s.state.get("steers")
        assert execute(ctx, "order", {"text": "read the portal first", "rows": [RW.HOSTS]})
        assert execute(ctx, "lead add", {"target": SINGLES[0], "claim": "its export answers without a session"})


WILD = "*.shop.lab"


def test_a_steer_to_a_row_of_one_scout_is_delivered_by_its_first_prompt_and_told_to_no_later_session(tmp_path):
    d, said = lab(tmp_path, hosts=(WILD,)), "start with the export of the portal"
    with EventStore(d) as s:
        execute(operator_ctx(d, s), "steer", {"target": WILD, "text": said})
    c = coordinator(d, FakeRuntime(scout_script(handback("mapped"))[0]), wait_for_operator=False)
    run_coordinator(c)
    first, *later = cast(FakeRuntime, c.rt).calls
    assert first["role"] == "scout" and said in first["objective"]
    assert "handler" in {x["role"] for x in later} and not [x["role"] for x in later if said in str(x)]


def test_a_standing_order_reaches_a_scout_in_flight_once(tmp_path):
    d = _closed_before(tmp_path)
    c = _c(d)
    c.store.apply({"kind": "order.add", "text": "keep off the payment pages"}, actor="operator")
    claim = CHK.opened_since(c, RW.HOSTS, set())
    assert claim() is None                                   # its brief holds it
    c.store.apply({"kind": "order.add", "text": "ask nothing of api hosts", "rows": [RW.HOSTS]}, actor="operator")
    for sent in (False, True):
        text, settle = claim()  # type: ignore[misc]
        assert "ask nothing of api hosts" in text and "payment" not in text
        settle(sent)
    assert claim() is None


def test_a_scout_records_the_readings_of_its_own_part_alone(tmp_path):
    ctx = context_of(_closed_before(tmp_path), role="scout", scope_item=RW.HOSTS)
    ctx.store.runs.upsert_session(worker_id="w1", role="scout", binding="b", session_id="w1", status=WORKING, scope_item=RW.HOSTS)
    ctx.reads = frozenset({"a.example"})
    call = text_caller(mcp_over(ctx))
    said = call("record_inventory", entries=[{"asset": "https://A.example:8443", "read": READ}, {"asset": "b.example", "read": READ}])
    assert "recorded 1 of 2 entries" in said and "entry 2: b.example: " in said
    with pytest.raises(Refused, match="literal secret"):
        ctx.store.apply({"kind": "inventory.upsert", "asset": "a.example", "read": "key AKIA" + "Q3EGXAMPLE7WDZTN" + " in app.js"},
                        actor="coordinator")


def test_the_close_of_a_seed_on_its_inventory_wakes_the_planner_and_no_other_close_does(tmp_path):
    d = _closed_before(tmp_path)
    with EventStore(d) as s:
        assert W.first(s, 0, causes=("map",)) is not None
        s.apply_many([{"kind": "coverage.seed", "items": ["other.example"]}], actor="coordinator")
        after = s.state["last_seq"]
        s.apply({"kind": "coverage.close", "scope_item": "other.example", "state": "covered", "verdict": "clean"}, actor="operator")
        assert W.first(s, after) is None


def test_the_planner_reads_each_parts_hand_back_whole_beside_the_reading_of_each_host(tmp_path):
    """The hand-back of a part that left no reading among them, with the hosts it was given."""
    d, whole = _list(tmp_path, SINGLES), "two products share one sign-in. " * 25
    said = iter([handback("the wall let nobody in")])
    _run(d, lambda call: next(said, None) or {**reads_part(call), "handback": {"summary": whole}})
    with EventStore(d) as s:
        hosts = ", ".join(SINGLES)
        for lens in (viewed(s, "planner-chain"), viewed(s, "planner-chain", section="readings"), viewed(s, "planner-brief", section="readings")):
            assert f"6 host(s), {hosts}: {whole.strip()}" in lens and f"6 host(s), {hosts}: the wall let nobody in" in lens
            assert all(re.search(rf"\. {re.escape(h)} \(.*\): {READ}", lens) for h in SINGLES)
        assert each_line(RCN.accounts(RK.recon(s)), ("the named hosts: 6 host(s): 6 read, 0 refused",))
        with s.borrowed() as (st, mp):
            assert "none" in view(st, mp, "planner-chain", section="readings")
