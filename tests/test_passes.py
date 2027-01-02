"""The read a pass of the coordinator decides from and which of its steps run (`coordinator/passes.py`): a declared
step runs when a part or an input of it moved or its time came, and is owed what it did not act on. The planner's
thread follows the log by its own position."""
import asyncio
import random
import time
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any, cast

import pytest
from fixtures.assistant import ScriptedRt
from fixtures.coordinator import (
    SI,
    FakePlanner,
    coordinator,
    hold_handlers,
    idle_runtime,
    lab,
    shadow_coordinator,
)
from fixtures.engyaml import amend_engagement
from fixtures.ledger_seed import came_of, gate_open, mk, row, seed
from fixtures.planner_session import _turn
from fixtures.planner_thread import OTHER, _lab, _thread
from fixtures.runtime import fake_hub  # noqa: F401  (autouse: an in-memory hub serves the tools)

from magi.coordinator import accounts as AC
from magi.coordinator import checklists as CHK
from magi.coordinator import driver as DV
from magi.coordinator import loop as LP
from magi.coordinator import passes as PS
from magi.coordinator import seeding as SD
from magi.coordinator import skill_triggers as SKT
from magi.coordinator import stages as ST
from magi.coordinator import targets as T
from magi.engagement import threads as TH
from magi.state import EventStore
from magi.state import access as ACC
from magi.state import allocation as AL
from magi.state import changes as CH
from magi.state import facets as FC
from magi.state import gates as GT
from magi.state import wakes as W

LINE = {"kind": "journal", "category": "run", "text": "a line"}
STEPS = {"placement": T.PLACEMENT, "ranking": ST.RANKING, "skill scan": SKT.SCAN, "checklist scan": CHK.SCAN,
         "stalls": LP.STALLS, "quiet wake": LP.QUIET, "meetings": LP.MEETINGS, "reactions": LP.REACTIONS,
         "lead rows": SD.LEAD_ROWS, "closed aside": SD.CLOSED_ASIDE,
         "accounts given": AC.GIVEN, "accounts asked": AC.ASKED}


class Coord:
    """The sliver of Coordinator the pass's steps read: the store and the clock; `stamp`: an input of a step."""

    def __init__(self, store: EventStore) -> None:
        self.store = store
        self.at = datetime(2026, 1, 1, tzinfo=UTC)
        self.stamp = 0
        self.steps = PS.Steps(cast(Any, self))

    def now(self) -> datetime:
        return self.at

    def asked(self, step: PS.Declared, act: Callable[[CH.Changes], bool] = lambda _moved: True) -> CH.Changes | None:
        """What `step` read as moved, None when it did not run."""
        return self.steps.run(step, lambda _read, moved: moved, act)


COVERAGE = PS.Declared(frozenset({"coverage"}), inputs=lambda c: cast(Any, c).stamp)


@pytest.fixture
def c(tmp_path) -> Coord:
    return Coord(seed(mk(tmp_path), SI))


def _rows(moved: CH.Changes | None) -> set[str] | None:
    """The coverage rows `moved` names; None for a step that did not run."""
    return None if moved is None else set(moved.parts.get("coverage") or ())


def test_a_declared_step_runs_whole_at_first_then_only_for_a_part_or_an_input_that_moved(c):
    first = c.asked(COVERAGE)
    assert first is not None and first.whole
    c.steps.begin()
    assert c.asked(COVERAGE) is None
    c.store.apply(LINE)
    assert c.asked(COVERAGE) is None
    seed(c.store, OTHER)
    assert _rows(c.asked(COVERAGE)) == {OTHER}
    assert c.asked(COVERAGE) is None
    c.stamp = 1
    moved = c.asked(COVERAGE)
    assert moved is not None and moved.whole
    assert c.asked(COVERAGE) is None


def test_a_due_time_alone_runs_its_step_and_no_other(c):
    """The due time is compared with the clock of the pass, read at its top."""
    clocked = PS.Declared(frozenset({"coverage"}), due=lambda read: read.now + timedelta(seconds=60))
    ran = [c.asked(clocked), c.asked(COVERAGE)]
    assert None not in ran
    c.at += timedelta(seconds=59)
    c.steps.begin()
    assert c.asked(clocked) is None
    c.at += timedelta(seconds=1)
    assert c.asked(clocked) is None                             # the pass began before it
    c.steps.begin()
    moved = c.asked(clocked)
    assert moved is not None and not moved.whole and not moved.kinds
    assert c.asked(COVERAGE) is None and c.asked(clocked) is None


@pytest.mark.parametrize("raised", (False, True))
def test_a_step_whose_action_failed_is_owed_what_it_read_with_what_came_since(c, raised):
    """Nothing else moves after it: only what the step still owes runs it."""
    c.asked(COVERAGE)
    seed(c.store, OTHER)

    def fails(_moved: CH.Changes) -> bool:
        seed(c.store, "10.0.0.7")
        if raised:
            raise OSError("no")
        return False
    if raised:
        with pytest.raises(OSError, match="no"):
            c.asked(COVERAGE, fails)
    else:
        c.asked(COVERAGE, fails)
    c.steps.begin()
    assert _rows(c.asked(COVERAGE)) == {OTHER, "10.0.0.7"}
    assert c.asked(COVERAGE) is None


def test_a_step_no_pass_reached_is_owed_the_spans_of_all_of_them(c):
    """A pass a hold ended took its read at the top: a change set of the last pass alone would lose what it named."""
    c.asked(COVERAGE)
    for host in (OTHER, "10.0.0.7"):
        seed(c.store, host)
        c.steps.begin()
    c.store.apply(LINE)
    c.steps.begin()
    assert _rows(c.asked(COVERAGE)) == {OTHER, "10.0.0.7"}


def test_another_writers_record_between_two_writes_of_a_pass_is_seen_and_the_feed_is_asked_per_span(c, monkeypatch):
    asked: list[tuple[int, int]] = []
    real = c.store.changes

    def changes(since=None):
        ch = real(since)
        asked.append((since[1] if since else 0, ch.at[1]))
        return ch
    c.asked(COVERAGE)
    monkeypatch.setattr(c.store, "changes", changes)
    top = c.store.head()[1]
    seed(c.store, OTHER)
    c.steps.begin()
    at = c.store.head()[1]
    with EventStore(c.store.dir) as other:
        seed(other, "10.0.0.7")                                # between the pass's own two writes
    c.store.apply(LINE)
    end = c.store.head()[1]
    with c.steps.reading() as read:
        assert {r["scope_item"] for r in read.st["coverage"]} == {SI, OTHER, "10.0.0.7"} and read.at[1] == end
    assert _rows(c.asked(COVERAGE)) == {OTHER, "10.0.0.7"}
    c.steps.begin()
    assert c.asked(COVERAGE) is None
    assert asked == [(top, at), (at, end)]


def test_the_whole_pass_is_whole_for_one_run_of_each_step(c):
    c.asked(COVERAGE)
    c.steps.whole()
    moved = c.asked(COVERAGE)
    assert moved is not None and moved.whole
    c.steps.begin()
    assert c.asked(COVERAGE) is None


def test_a_hold_one_step_of_a_pass_writes_is_read_by_the_allocation_of_that_pass(tmp_path, monkeypatch):
    """The pipeline sweep stands for any step before allocation: the row it holds starts no session."""
    rt = idle_runtime()
    release = hold_handlers(rt)
    c = coordinator(lab(tmp_path, hosts=(SI, OTHER)), rt)
    SD.seed(c)
    ST.leased_state(c)                                         # a ranking kept from before the hold
    monkeypatch.setattr(DV, "sweep", lambda c: gate_open(c.store, SI, "write a marker", "operator"))

    async def one() -> set[str]:
        await c.tick()
        started = set(c.running)
        release.set()
        await c.effects.join()
        return started
    assert asyncio.run(one()) == {OTHER}
    c.close()


def test_a_right_on_a_host_puts_its_row_first_at_the_next_pass_and_a_pass_that_moved_no_right_asks_for_none(tmp_path, monkeypatch):
    c = coordinator(lab(tmp_path, hosts=(SI, OTHER)), idle_runtime())
    asked, real, key = list[int](), ACC.held, "loot/id_rsa"
    monkeypatch.setattr(ACC, "held", lambda *a: asked.append(1) or real(*a))
    SD.seed(c)
    c.store.apply({"kind": "cred.set", "cred": key, "type": "ssh-key", "username": "deploy", "found_on": SI})

    def order(*events: dict[str, Any], actor: str | None = None) -> tuple[list[str], int]:
        for ev in events:
            c.store.apply(ev, actor=actor)
        asked.clear()
        c.steps.begin()
        ranked = [x["scope_item"] for x in c.ranking.of(ST.leased_state(c)[0])[0]]
        assert [x["scope_item"] for x in AL.rank(c.store.state, c.store.read(lambda st, mp: ACC.by_name(st, mp, real(st, mp))), {}, places=c.ranking.places)[0]] == ranked
        return ranked, len(asked)
    assert order() == ([SI, OTHER], 1)
    login = {"kind": "login.seen", "realm": OTHER, "service": "ssh", "cred": key, "answers": {"runs": {OTHER: ["deploy"]}}}
    assert order(login) == ([OTHER, SI], 1)
    goal, journal = {"kind": "goal.set", "goal_kind": "result", "text": "read the flag"}, LINE
    assert order(journal) == order(goal, actor="operator") == ([OTHER, SI], 0)         # the second ranks anew, by the same rights
    assert order({"kind": "account.set", "cred": key, "status": "denied"}, actor="operator") == ([SI, OTHER], 1)
    assert order({"kind": "account.set", "cred": key, "status": "approved"}, actor="operator") == ([OTHER, SI], 1)
    denied = {"kind": "account.set", "cred": key, "status": "denied"}
    assert order(denied, actor="operator") == ([SI, OTHER], 1)
    assert order({**login, "cred": "", "answers": {"admin": {"web01.test": ["root"]}}}) == ([SI, OTHER], 1)     # no row goes by the name
    c.store.apply({"kind": "map.upsert_host", "host": OTHER, "hostnames": ["web01.test"]})
    ST.leased_state(c)                                          # an observation alone keeps the ranking, and the name is owed to it
    assert order({**goal, "text": "read the other flag"}, actor="operator") == ([OTHER, SI], 1)
    c.close()


def test_what_a_held_row_gained_is_opened_on_it_at_the_pass_after_its_answer(tmp_path):
    """The answer moves no other part, and the other row's session holds the one slot, so no start moves one."""
    rt = idle_runtime()
    release = hold_handlers(rt)
    d = amend_engagement(lab(tmp_path, hosts=(SI, OTHER), budgets={"max_concurrent_handlers": 1}),
                         checklists=["web-recon"])
    c = coordinator(d, rt)
    SD.seed(c)
    hold = GT.hold_gate(SI)
    c.store.apply(hold, actor="operator")

    def given() -> tuple[set[str], set[str]]:
        st = c.store.state
        return ({f["subject"]["label"] for f in FC.of(FC.row_of(st, SI)) if f.get("subject")},
                {x["skill"] for x in st.get("steers") or () if x["scope_item"] == SI and x.get("skill")})

    async def passes() -> list[tuple[set[str], set[str]]]:
        await c.tick()
        assert set(c.running) == {OTHER}
        c.store.apply({"kind": "map.upsert_host", "host": SI, "ports": [
            {"port": 80, "proto": "tcp", "state": "open", "service": "http"},
            {"port": 1433, "proto": "tcp", "state": "open", "service": "ms-sql-s"}]})
        await c.tick()
        out = [given()]
        c.store.apply({"kind": "gate.decide", "scope_item": SI, "next_step": hold["next_step"], "status": "approved",
                       "choice": GT.GO_ON}, actor="operator")
        await c.tick()
        out.append(given())
        release.set()
        await c.effects.join()
        return out
    held, answered = asyncio.run(passes())
    c.close()
    assert held == (set(), set())
    assert answered == ({"80/tcp"}, {"internal-methodology"})


def _reads(c, monkeypatch) -> tuple[set[str], list[str]]:
    """The declared steps `c` asks to run and those that read, by name, from now on."""
    names, asked, read = {step: name for name, step in STEPS.items()}, set[str](), list[str]()
    real, still = c.steps.run, c.steps.still

    def asks(*steps):
        asked.update(names[step] for step in steps)
        return still(*steps)

    def run(step, reads, act=lambda _value: True):
        def seen(lent, moved):
            read.append(names[step])
            return reads(lent, moved)
        return real(step, seen, act)
    monkeypatch.setattr(c.steps, "still", asks)
    monkeypatch.setattr(c.steps, "run", run)
    return asked, read


def test_a_quiet_pass_runs_none_of_the_declared_steps(tmp_path, monkeypatch):
    """The pass asks each step and none reads. The planner's quiet wake is asked only when a wake is owed."""
    rt = idle_runtime()
    release = hold_handlers(rt)
    c = shadow_coordinator(lab(tmp_path), FakePlanner(), rt)
    SD.seed(c)

    async def passes() -> tuple[set[str], list[str]]:
        head = None
        while head != c.store.head():
            head = c.store.head()
            await c.tick()
        asked, read = _reads(c, monkeypatch)
        await c.tick()
        assert c.store.head() == head
        release.set()
        await c.effects.join()
        return asked, read
    asked, read = asyncio.run(passes())
    c.close()
    assert asked == STEPS.keys() - {"quiet wake"} and read == []


def test_the_pass_over_the_whole_ledger_says_which_steps_the_scans_of_the_changes_missed(tmp_path, monkeypatch):
    """A step the narrowed scan should have opened is opened and told; one whose login no scan read yet is no miss."""
    d = amend_engagement(lab(tmp_path), checklists=["internal-methodology"])
    st = seed(EventStore(d), SI)
    c = shadow_coordinator(d, FakePlanner())
    said: list[str] = []
    monkeypatch.setattr(c.telemetry, "log_once", said.append)
    for ref in ("ref:c1", "ref:c2"):
        st.apply({"kind": "cred.set", "cred": ref, "type": "password", "found_on": SI})

    def settled() -> None:
        head = None
        while head != (head := c.store.head()):
            c.steps.begin()
            c.place_tick()
            c.scan_checklists()

    def steps(ref: str) -> list[str]:
        return [f["id"] for f in FC.of(row(st, SI)) if (f.get("subject") or {}).get("key") == ref]
    settled()
    st.apply(came_of("ref:c1", SI))
    c.steps.begin()
    c.reconcile()
    assert steps("ref:c1") and not [x for x in said if "checklist scan" in x]
    settled()
    st.apply(came_of("ref:c2", SI))
    with monkeypatch.context() as m:
        m.setattr(CHK, "dirty_rows", lambda *_a: set())
        c.steps.begin()
        c.scan_checklists()
    assert steps("ref:c2") == []
    c.steps.begin()
    c.reconcile()
    assert steps("ref:c2") and [x for x in said if "the checklist scan" in x and SI in x]
    c.close()


WEB = tuple(f"10.0.0.{n}" for n in range(1, 41))


class _Sliced:
    """A coordinator over the web hosts `WEB`, its clock moved by hand. `read`: what each checklist scan since `tick` was asked
    of, the rows or None for all."""

    def __init__(self, tmp_path, monkeypatch) -> None:
        self.d = amend_engagement(lab(tmp_path, hosts=WEB), checklists=["web-recon"])
        self.st = seed(EventStore(self.d), *WEB)
        self.at, self.read, self.said, self.monkeypatch = 1000.0, list[set[str] | None](), list[str](), monkeypatch
        monkeypatch.setattr(LP, "time", SimpleNamespace(monotonic=lambda: self.at, time=time.time))
        real = CHK.wanted

        def wanted(st, mp, held_to, rows=None, *a):
            self.read.append(None if rows is None else set(rows))
            return real(st, mp, held_to, rows, *a)
        monkeypatch.setattr(CHK, "wanted", wanted)
        self.start()

    def start(self) -> None:
        self.c = shadow_coordinator(self.d, FakePlanner())
        self.monkeypatch.setattr(self.c.telemetry, "log_once", self.said.append)
        self.monkeypatch.setattr(self.c, "log", self.said.append)

    def tick(self, after: float = 2.0) -> list[set[str] | None]:
        """The placement and the checklist steps of a tick `after` seconds from the last; what its scans read."""
        self.at += after
        self.read.clear()
        self.c.steps.begin()
        self.c.scan_checklists()
        self.c.place_tick()
        self.c.scan_checklists()
        return [*self.read]

    def begins(self) -> None:
        """Ticks until a whole pass in slices begins."""
        while self.c._whole is None or self.c._whole.sliced is None:
            assert self.tick(20.0) == []

    def opens_web(self, *hosts: str, missed: bool = False) -> None:
        """A web port on each of `hosts`; `missed`: the scan of the changes passes over them."""
        self.st.apply_many([{"kind": "map.upsert_host", "host": h, "ports": ["80/tcp:http"]} for h in hosts], actor="coordinator")
        if missed:
            with self.monkeypatch.context() as m:
                m.setattr(CHK, "dirty_rows", lambda *_a: set())
                self.c.steps.begin()
                self.c.scan_checklists()
                self.c.place_map()
                self.c.scan_checklists()

    def stepped(self) -> set[str]:
        return {r["scope_item"] for r in self.st.state["coverage"] if any(f["subject"]["per"] == "port" for f in FC.of(r))}

    def named(self) -> list[str]:
        """The rows the lines on what the scans of the changes missed name, in order."""
        return [h for x in self.said if "the checklist scan over the whole ledger made" in x
                for h in dict.fromkeys(w.rstrip(",") for w in x.split() if w.startswith("10."))]


@pytest.fixture
def sliced(tmp_path, monkeypatch):
    t = _Sliced(tmp_path, monkeypatch)
    yield t
    t.c.close()


def test_a_step_the_scans_of_the_changes_missed_comes_from_the_slices_of_the_next_whole_pass_and_is_named_once(sliced):
    """The first pass reads every row itself. The next begins in time for its last row, reads none in its own tick, and the
    rows of the ticks after it each once. A row that changes meanwhile is read by the scan of the changes."""
    t = sliced
    assert None in t.tick()
    while t.tick(0.0):
        pass
    late, missed = WEB[-1], WEB[:-1]
    t.opens_web(*missed, missed=True)
    t.begins()
    assert t.stepped() == set()
    slices = [t.stepped()]
    while not t.stepped() >= {*missed}:
        if len(slices) == 5:
            t.opens_web(late)
            assert late in set().union(*t.tick(0.0)) and late in t.stepped()            # long before its slice
        assert None not in t.tick()
        slices.append(t.stepped() - {late})
        assert len(slices[-1] - slices[-2]) <= 2
    assert t.at - 1000.0 <= LP.RECONCILE_S + 2 and t.named() == [*missed]
    assert [t.tick() for _ in range(5)][-1] == [] and t.st.verify()


def test_a_row_added_just_after_a_whole_pass_took_its_rows_is_read_by_the_next_within_five_minutes(sliced):
    t, late = sliced, "10.0.0.41"
    t.tick()
    t.begins()
    seed(t.st, late)
    t.opens_web(late, missed=True)
    added = t.at
    while late not in t.stepped():
        assert t.at - added <= LP.RECONCILE_S
        t.tick()
    assert t.named() == [late]


def test_a_run_ends_on_no_whole_pass_in_slices_and_a_coordinator_started_again_reads_every_row_first(sliced):
    t = sliced
    while t.tick():
        pass
    head = t.c.store.head()
    assert t.c._settled() and t.read == []                                              # the first pass, at this head
    t.opens_web(*WEB[-2:], missed=True)
    head = t.c.store.head()
    t.begins()
    assert {*WEB[:2]} <= set().union(*t.tick(4.0)) and t.c.store.head() == head         # between two slices, nothing written yet
    t.read.clear()
    assert not t.c._settled() and t.read[0] is None and t.stepped() == {*WEB[-2:]}
    assert not any(t.tick(0.0)[1:]) and t.c._settled()
    t.begins()
    t.tick(4.0)
    t.c.close()
    t.start()
    assert None in t.tick()


def test_a_slice_that_failed_is_told_as_a_whole_pass_is_and_read_again_with_the_next(sliced):
    t = sliced
    while t.tick():
        pass
    t.opens_web(*WEB[:3], missed=True)
    t.begins()
    with t.monkeypatch.context() as m:
        m.setattr(CHK, "wanted", lambda *_a: 1 / 0)
        t.tick(4.0)
    assert t.stepped() == set() and [x for x in t.said if "checklist scan failed (ZeroDivisionError" in x and "the next pass retries" in x]
    t.tick()
    assert t.stepped() == {*WEB[:3]}


@pytest.mark.parametrize("seed_", range(3))
def test_every_row_is_read_in_each_five_minutes_and_a_few_at_a_time_unless_the_ticks_come_minutes_apart(sliced, seed_):
    """A run's end is asked for between some of the ticks, and reads every row itself."""
    t, rnd = sliced, random.Random(seed_)
    t.tick()
    last = dict.fromkeys(WEB, t.at)

    def gaps(ticks: int, least: float, most: float) -> tuple[float, int]:
        """The longest a row went unread over `ticks` ticks `least` to `most` seconds apart, and the most rows a tick read."""
        longest, widest = 0.0, 0
        for _ in range(ticks):
            read = t.tick(rnd.uniform(least, most))
            widest = max([widest, *(len(WEB if rows is None else rows) for rows in read)])
            if most < 10 and rnd.random() < 0.01:
                assert t.c._settled()
                read = [*t.read]
            for si in {si for rows in read for si in (WEB if rows is None else rows)}:
                last[si] = t.at
            longest = max(longest, *(t.at - at for at in last.values()))
        return longest, widest
    longest, widest = gaps(600, 1, 9)
    assert longest <= LP.RECONCILE_S + 2 * 9 and 0 < widest <= 8
    gaps(2, 320, 400)
    assert gaps(6, 320, 400)[0] <= 400                          # each of these passes reads every row


def test_a_planner_found_quiet_is_asked_again_only_once_the_ledger_moved(tmp_path, monkeypatch):
    d = lab(tmp_path)
    st = seed(EventStore(d), SI)
    c = shadow_coordinator(d, FakePlanner())
    _turn(ScriptedRt({"opus": "read"}), d, st)
    st.apply({"kind": "cred.set", "cred": "ref:c1", "type": "password", "found_on": SI},
             actor="coordinator")
    st.apply(came_of("ref:c1", SI))
    taken: list[int] = []
    real = W.fingerprint
    monkeypatch.setattr(W, "fingerprint", lambda *a: taken.append(1) or real(*a))
    for _ in range(3):
        c.wake_planner()
    assert len(taken) == 1
    st.apply(LINE)
    c.wake_planner()
    c.wake_planner()
    c.close()
    assert len(taken) == 2


def test_a_post_that_failed_is_tried_again_on_a_pass_in_which_nothing_moved(tmp_path, monkeypatch):
    """The second of three orders fails to post: the first is not posted twice, the next pass posts the other two
    though the ledger stands still, and a restarted coordinator goes on from where the thread stands."""
    _root, d, st = _lab(tmp_path)
    c = shadow_coordinator(d, FakePlanner())
    for n in range(3):
        st.apply({"kind": "order.add", "text": f"order {n}"}, actor="operator")
    head, real, fails = st.head(), TH.post, [False, True]

    def post(*a, **kw):
        if fails and fails.pop(0):
            raise OSError("disk full")
        return real(*a, **kw)
    monkeypatch.setattr(TH, "post", post)

    def posted() -> list[str]:
        return [r["text"].rpartition(": ")[2] for r in _thread(d) if r["role"] == "change"]
    c.steps.begin()
    c.post_thread()
    assert posted() == ["order 0"]
    c.steps.begin()
    c.post_thread()
    assert posted() == ["order 0", "order 1", "order 2"] and st.head() == head
    c.post_thread()
    c.close()
    st.apply({"kind": "order.add", "text": "order 3"}, actor="operator")
    again = shadow_coordinator(d, FakePlanner())
    again.post_thread()
    again.close()
    assert posted() == ["order 0", "order 1", "order 2", "order 3"]
