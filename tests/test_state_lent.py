"""The snapshot the store lends is frozen and shared, not copied: how memos, pinned reads and a closing store behave
around it, and what a reader's own question to the ledger may do (it writes nothing)."""
import gc
import json
import os
import shutil
import sqlite3
import threading
from collections.abc import Callable
from contextlib import nullcontext, suppress
from pathlib import Path
from types import TracebackType
from typing import Any, cast
from unittest import mock

import pytest
from fixtures.ledger_random import ROWS, random_run
from fixtures.ledger_seed import (
    ALICE,
    attempt,
    mk,
    provided,
    seed,
    spawn,
)
from fixtures.projections import KINDS, holds, toys  # noqa: F401  (a view's question: the toy projections)

from magi.state import DB_NAME, EventStore, StaleRead, db
from magi.state import leases as LS
from magi.state import rows as RW
from magi.state import views as V
from magi.state.fold import projection as PR
from magi.state.frozen import FrozenDict, FrozenList
from magi.state.metrics import metrics
from magi.state.runs import WORKING, Runs

HOST = {"kind": "map.upsert_host", "ports": ["22/tcp:ssh"], "facts": ["os=linux|b"]}
JOURNAL = {"kind": "journal", "category": "run", "text": "x"}


def host(n: int) -> dict:
    return {**HOST, "host": f"10.0.0.{n}", "hostnames": [f"n{n}.corp.test"]}


def attempt_ev(si: str) -> dict:
    return {"kind": "attempt", "scope_item": si, "facet": "ssh", "outcome": "failed"}


# ------------------------------------------------------------------------------------------------ memo keyed by sections

def test_a_memo_keyed_by_sections_survives_an_event_that_touches_none_and_is_rebuilt_by_one_that_does(tmp_path):
    s = mk(tmp_path)
    seed(s, "h1")
    s.apply(host(1), actor="coordinator")
    built: list[tuple] = []

    def build(reading, key):
        built.append(key)
        return reading(lambda conn: db.count(conn, db.HOSTS))
    assert s.memo("hosts-count", build, sections=("hosts",)) == 1
    s.apply({"kind": "journal", "category": "run", "text": "x"})
    attempt(s, "h1", "ssh", "failed", actor=None)
    assert s.memo("hosts-count", build, sections=("hosts",)) == 1 and len(built) == 1
    s.apply(host(2), actor="coordinator")
    assert s.memo("hosts-count", build, sections=("hosts",)) == 2 and len(built) == 2
    assert s.memo("hosts-count", build, sections=("hosts",)) == 2 and len(built) == 2


def test_a_memo_keyed_by_the_head_is_rebuilt_by_every_event(tmp_path):
    s = mk(tmp_path)
    built: list[None] = []

    def build(conn, key):
        built.append(None)
        return len(built)
    assert s.memo("m", build) == 1 and s.memo("m", build) == 1
    s.apply({"kind": "journal", "category": "run", "text": "x"})
    assert s.memo("m", build) == 2


def test_a_memo_keyed_by_sections_is_rebuilt_when_the_ledger_is_rebuilt_and_takes_only_sections(tmp_path):
    s = mk(tmp_path)
    seed(s, "h1")
    built: list[None] = []

    def build(conn, key):
        built.append(None)
        return 1
    s.memo("m", build, sections=("coverage",))
    s.rebuild()
    s.memo("m", build, sections=("coverage",))
    assert len(built) == 2
    with pytest.raises(ValueError, match="scalar section"):
        s.memo("m", build, sections=("control",))


def test_the_hosts_of_the_map_are_kept_until_an_event_touches_the_hosts(tmp_path):
    s = mk(tmp_path)
    seed(s, "h1")
    s.apply(host(1), actor="coordinator")
    selects: list[None] = []
    real = db.select

    def counted(conn, name, where="", *a, **kw):
        if name == db.HOSTS and not where:                 # the whole section: a write loads the rows it names
            selects.append(None)
        return real(conn, name, where, *a, **kw)
    with mock.patch.object(db, "select", counted):
        first = RW.hosts(s.map)
        attempt(s, "h1", "ssh", "failed", actor=None)
        s.apply({"kind": "map.upsert_component", "component": "repo/a"}, actor="coordinator")
        assert RW.hosts(s.map) is first and len(selects) == 1
        s.apply(host(2), actor="coordinator")
        assert len(RW.hosts(s.map)) == 2 and len(selects) == 2


def test_the_hosts_of_the_map_are_frozen_to_the_rows_inside_them(tmp_path):
    s = mk(tmp_path)
    s.apply(host(1), actor="coordinator")
    s.apply(host(2), actor="coordinator")
    before = json.dumps(RW.hosts(s.map), sort_keys=True)
    hosts = RW.hosts(s.map)
    assert isinstance(hosts, FrozenList) and RW.hosts(s.snapshot()[1]) is hosts
    assert all(isinstance(h, FrozenDict) and isinstance(h["ports"], FrozenList) and isinstance(h["ports"][0], FrozenDict)
               and isinstance(h["hostnames"], FrozenList) and isinstance(h["facts"][0], FrozenDict) for h in hosts)
    attempts = [lambda: hosts.sort(key=lambda h: h["host"], reverse=True), lambda: hosts.append({}),
                lambda: hosts[0].__setitem__("label", "x"), lambda: hosts[0]["hostnames"].append("y"),
                lambda: hosts[0]["ports"][0].__setitem__("state", "closed"), lambda: hosts[1]["facts"].clear()]
    for attempted in attempts:
        with pytest.raises(TypeError, match="read-only"):
            attempted()
    assert json.dumps(RW.hosts(s.map), sort_keys=True) == before == json.dumps(hosts, sort_keys=True)
    assert RW.hosts(s.map) is hosts                                   # what a placement pass reads next is untouched


def test_the_tables_a_map_asks_without_keeping_them_are_read_fresh_for_each_question(tmp_path):
    """`components`, `hosts_naming`, `page` build their rows for the caller: no cache holds them."""
    s = mk(tmp_path)
    s.apply(host(1), actor="coordinator")
    s.apply({"kind": "map.upsert_component", "component": "repo/a"}, actor="coordinator")
    mp = s.snapshot()[1]
    assert RW.components(mp) is not RW.components(mp) and RW.components(mp) == RW.components(mp)
    named = RW.hosts_naming(mp, ("10.0.0.1",))
    assert named is not RW.hosts_naming(mp, ("10.0.0.1",)) and type(named[0]) is dict
    assert type(RW.map_page(mp, "hosts", offset=0, limit=5)[0]) is dict


# ------------------------------------------------------------------------------------------------ one head per read

def appended(w: EventStore) -> None:
    """Events that change the map and a snapshot section."""
    w.apply_many([host(2), {**host(1), "ports": ["443/tcp:https"]}, {"kind": "map.upsert_component", "component": "repo/b"},
                  attempt_ev(ROWS[0]), {"kind": "journal", "category": "run", "text": "meanwhile"}])


def test_a_lent_map_asked_after_the_ledger_moved_on_raises_instead_of_answering_two_heads(tmp_path):
    w = mk(tmp_path)
    seed(w, *ROWS)
    w.apply(host(1), actor="coordinator")
    ro = EventStore(tmp_path, readonly=True)
    st, mp = ro.snapshot()
    assert len(RW.hosts(mp)) == 1                                       # asked at the head it was lent at
    appended(w)
    for ask in (lambda: RW.hosts(mp), lambda: RW.components(mp), lambda: RW.map_counts(mp),
                lambda: RW.hosts_naming(mp, ("10.0.0.1",)), lambda: RW.map_page(mp, "hosts", offset=0, limit=1),
                lambda: RW.materialised(mp)):
        with pytest.raises(StaleRead, match="ledger head"):
            ask()
    st2, mp2 = ro.snapshot()                                            # borrowed again, it is the new head's
    assert len(RW.hosts(mp2)) == 2 and st2["last_seq"] > st["last_seq"]
    ro.close()


def test_a_borrowed_pair_is_one_head_in_the_block_and_the_map_alone_binds_at_its_first_question(tmp_path):
    w = mk(tmp_path)
    seed(w, *ROWS)
    w.apply(host(1), actor="coordinator")
    ro = EventStore(tmp_path, readonly=True)
    with ro.borrowed() as (st, mp):
        w.apply(host(2), actor="coordinator")
        assert len(RW.hosts(mp)) == 1 and RW.materialised(mp)["hosts"] == RW.hosts(mp) and st["last_seq"] == 3
    lone = ro.map                                                       # no snapshot beside it: its first question binds
    assert len(RW.hosts(lone)) == 2
    w.apply(host(3), actor="coordinator")
    with pytest.raises(StaleRead):
        RW.hosts(lone)
    assert len(RW.hosts(ro.map)) == 3
    ro.close()


def test_a_reader_pinned_to_an_older_head_gets_its_own_hosts_and_leaves_the_newer_ones_kept(tmp_path):
    w = mk(tmp_path)
    w.apply(host(1), actor="coordinator")
    ro = EventStore(tmp_path, readonly=True)
    selects: list[None] = []
    real = db.select

    def counted(conn, name, where="", *a, **kw):
        if name == db.HOSTS and not where:
            selects.append(None)
        return real(conn, name, where, *a, **kw)
    with mock.patch.object(db, "select", counted), ro.pinned():
        mp = ro.snapshot()[1]
        w.apply(host(2), actor="coordinator")                            # another connection moves the head
        newer = EventStore(tmp_path, readonly=True)
        later = RW.hosts(newer.map)                                     # which builds, and keeps, the newer hosts
        assert len(later) == 2 and len(selects) == 1
        assert [h["host"] for h in RW.hosts(mp)] == ["10.0.0.1"] and len(selects) == 2     # never the later head's list
        assert RW.hosts(newer.map) is later and len(selects) == 2        # the pinned read left the newer ones in place
        newer.close()
    ro.close()


def test_a_write_inside_ones_own_pin_raises_at_once_and_is_no_busy_ledger(tmp_path):
    """A pinned block reads; what it decided is applied after it. A write inside it is a fault of the caller, which
    nothing that waits out a busy ledger (`sqlite3.Error`) may take for one."""
    s = mk(tmp_path)
    seed(s, *ROWS)
    head = s.head()
    writes = (lambda: s.apply(JOURNAL), lambda: s.apply(JOURNAL, wait=False), lambda: s.apply_many([JOURNAL, JOURNAL]),
              s.rebuild)
    for block in (s.pinned, s.borrowed):
        for write in writes:
            with block(), pytest.raises(RuntimeError, match="pinned read") as e:
                write()
            assert not isinstance(e.value, sqlite3.Error)
    with pytest.raises(RuntimeError, match="pinned read"):
        s._reading(lambda conn: s.apply(JOURNAL))            # inside any read transaction of the store
    assert s.head() == head
    s.apply(JOURNAL)                                        # after the block the store writes as before
    assert s.head()[1] == head[1] + 1 and s.verify()


def test_a_run_table_write_inside_ones_own_pin_raises_at_once_and_writes_nothing(tmp_path):
    """The run tables' writers refuse a pinned thread as an apply does: what the block reads of them is its head's."""
    s = mk(tmp_path)
    seed(s, *ROWS)
    writes = (lambda: _transcript(s, "x"),
              lambda: s.runs.upsert_session(worker_id="w1", role="handler", binding="b", session_id=None,
                                            status="working", scope_item=ROWS[0]),
              lambda: s.runs.record_usage(worker_id="w1", role="handler", binding="b", input_tokens=1, output_tokens=1))
    for write in writes:
        with s.pinned(), pytest.raises(RuntimeError, match="pinned read"):
            write()
        with pytest.raises(RuntimeError, match="pinned read"):
            s._reading(lambda conn, write=write: write())
    assert (s.runs.transcripts(), s.runs.sessions(), s.runs.usage_rows()) == ([], [], [])
    for write in writes:                                    # after the block they write
        write()
    assert (len(s.runs.transcripts()), len(s.runs.sessions()), len(s.runs.usage_rows())) == (1, 1, 1)


def _transcript(s: EventStore, summary: str) -> None:
    s.runs.record_transcript(ts=0.0, worker_id="w1", tool="exec", summary=summary, path="/p", exit_code=0,
                             duration_ms=1)


def test_a_pinned_read_of_a_writable_store_reads_the_run_tables_of_its_head_while_another_thread_writes_them(tmp_path):
    s = mk(tmp_path)
    seed(s, *ROWS)
    _transcript(s, "one")
    s.runs.upsert_session(worker_id="w1", role="handler", binding="b", session_id=None, status="working",
                          scope_item=ROWS[0])
    done = threading.Event()

    def write() -> None:
        _transcript(s, "two")
        s.runs.upsert_session(worker_id="w1", role="handler", binding="b", session_id=None, status="done",
                              scope_item=ROWS[0])
        s.apply(JOURNAL)
        done.set()
    with s.pinned() as head:
        calls, sessions = s.runs.calls(), s.runs.sessions()
        writer = threading.Thread(target=write)
        writer.start()
        assert done.wait(10)                                # the run rows and the event are in, the block still open
        assert s.runs.calls() == calls and [c["summary"] for c in calls] == ["one"] and s.runs.calls_count() == 1
        assert s.runs.sessions() == sessions and s.runs.status_counts() == {"working": 1}
        assert s.log.events()[-1]["seq"] == head[1] == s.head()[1]
    writer.join()
    assert [c["summary"] for c in s.runs.calls()] == ["one", "two"] and s.runs.status_counts() == {"done": 1}
    assert s.head()[1] == head[1] + 1


def test_a_cursor_a_pinned_read_lets_out_carries_no_head_into_the_next_pin(tmp_path):
    """A cursor left half read is closed as its pin ends, so the pooled connection holds no statement of that head."""
    s = mk(tmp_path)
    seed(s, *ROWS)
    with s.pinned() as head:
        cur = s._reading(lambda conn: conn.execute("SELECT seq FROM events ORDER BY seq"))
        assert cur.fetchone()[0] == 1
    s.apply(JOURNAL)
    with s.pinned() as later:
        assert later[1] == head[1] + 1 and s.log.events()[-1]["seq"] == later[1] and s.state["last_seq"] == later[1]
    assert len(s._conns.idle) == 1                          # the one connection, kept
    with pytest.raises(sqlite3.ProgrammingError):
        cur.fetchone()


def test_a_closed_store_pins_no_read_and_a_pin_it_closed_under_ends_as_it_runs(tmp_path):
    s = mk(tmp_path)
    seed(s, *ROWS)
    with s.pinned():                                        # a connection left in the pool
        pass
    entered, closed = threading.Event(), threading.Event()
    seen: list[tuple] = []

    def pin() -> None:
        with s.pinned() as head:
            entered.set()
            assert closed.wait(10)
            seen.append((head[1], s.log.events()[-1]["seq"], s._pin()))
    reader = threading.Thread(target=pin)
    reader.start()
    assert entered.wait(10)
    s.close()
    closed.set()
    reader.join(10)
    [(at, last, txn)] = seen
    assert at == last and s._conns.idle == []
    assert _left(tmp_path) == [DB_NAME] and _held(tmp_path) == []      # its own closed last, after the pin's
    with pytest.raises(sqlite3.ProgrammingError):           # the connection it read on was closed as it ended
        txn.conn.execute("SELECT 1")
    with pytest.raises(sqlite3.ProgrammingError), s.pinned():
        pass
    with pytest.raises(sqlite3.ProgrammingError):
        metrics(s)


@pytest.mark.parametrize("put", ["another ledger", "a copy of itself"])
def test_a_reader_opened_on_a_file_put_in_place_of_the_ledgers_is_refused(tmp_path, put):
    """A copy has the ledger's id and is another file all the same."""
    s, other = mk(tmp_path / "a"), tmp_path / "b" / DB_NAME
    seed(s, *ROWS)
    mk(tmp_path / "b").close()
    s._conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    if put == "a copy of itself":
        shutil.copy(tmp_path / "a" / DB_NAME, other)
    os.replace(other, tmp_path / "a" / DB_NAME)
    with pytest.raises(sqlite3.DatabaseError, match="replaced under it"), s.pinned():
        pass
    assert s._conns.idle == [] and s._conns.out == 0
    s.close()


def _left(d: Path) -> list[str]:
    """The names of the files in `d`."""
    return sorted(p.name for p in d.iterdir())


def _held(d: Path) -> list[str]:
    """The files under `d` this process holds open."""
    held = []
    for fd in Path("/proc/self/fd").iterdir():
        with suppress(OSError):
            if (target := os.readlink(fd)).startswith(f"{d}/"):
                held.append(target)
    return held


@pytest.mark.parametrize("keep", [False, True])
@pytest.mark.parametrize("end", ["close", "drop"])
def test_a_store_closed_or_dropped_unclosed_holds_no_file_open_and_leaves_no_wal_beside_its_ledger(tmp_path, end, keep):
    """Pinned readers' connections close before the store's own, so the last one folds the WAL back and deletes it;
    a kept cache (`keep`) holds no connection."""
    mk(tmp_path).close()
    s = seed(EventStore(tmp_path, keep=keep), *ROWS)
    with s.pinned():
        assert s.state["last_seq"] == 2
    [reader] = s._conns.idle
    if end == "close":
        s.close()
    del s
    gc.collect()
    assert _left(tmp_path) == [DB_NAME] and _held(tmp_path) == []
    with pytest.raises(sqlite3.ProgrammingError):
        reader.execute("SELECT 1")


def test_stores_opened_pinned_and_dropped_one_after_another_leave_the_process_no_more_files_open(tmp_path):
    def dropped() -> None:
        s = seed(EventStore(tmp_path), "h1")
        with s.pinned():
            s.log.events()
    mk(tmp_path).close()
    gc.collect()
    before = len(os.listdir("/proc/self/fd"))
    for _ in range(50):
        dropped()
    gc.collect()
    assert len(os.listdir("/proc/self/fd")) <= before + 2
    assert _held(tmp_path) == [] and _left(tmp_path) == [DB_NAME]


def test_a_pin_holds_the_wal_for_its_block_and_no_longer(tmp_path):
    """The connection of an ended pin stays open without a transaction, so a checkpoint can fold the whole WAL and
    reset it."""
    s = mk(tmp_path)
    seed(s, *ROWS)
    wal = tmp_path / f"{DB_NAME}-wal"

    def checkpoint(mode: str) -> tuple[int, int, int]:
        return tuple(s._conn.execute(f"PRAGMA wal_checkpoint({mode})").fetchone())
    with s.pinned():
        assert s.state["last_seq"] == 2
        writer = threading.Thread(target=lambda: [s.apply(JOURNAL) for _ in range(5)])
        writer.start()
        writer.join()
        busy, logged, done = checkpoint("PASSIVE")
        assert done < logged                                # the frames written since the pin began wait for it
    for _ in range(40):                                     # a run's passes: a pin, a write, a pin
        with s.borrowed() as (_st, mp):
            RW.map_counts(mp)
        s.apply(JOURNAL)
    assert len(s._conns.idle) == 1                          # one thread pinned: one connection, kept between its pins
    busy, logged, done = checkpoint("PASSIVE")
    assert busy == 0 and done == logged
    assert checkpoint("TRUNCATE")[0] == 0 and wal.stat().st_size == 0
    assert s.state["last_seq"] == 47 and s.verify()


class _Queued:
    """A store's lock that tells, through `waiting`, when the thread named `writer` comes to take it."""

    def __init__(self, lock: threading.RLock) -> None:
        self.lock, self.waiting = lock, threading.Event()

    def __enter__(self) -> bool:
        if threading.current_thread().name == "writer":
            self.waiting.set()
        return self.lock.__enter__()

    def __exit__(self, t: type[BaseException] | None, v: BaseException | None, tb: TracebackType | None) -> None:
        self.lock.__exit__(t, v, tb)


def _write(s: EventStore, write: str) -> None:
    if write == "apply":
        s.apply(JOURNAL)
    elif write == "rebuild":
        s.rebuild()
    else:
        s.runs.record_transcript(ts=0.0, worker_id="w", tool="t", summary="s", path="", exit_code=None, duration_ms=0)


@pytest.mark.parametrize("write", ["apply", "rebuild", "run-table"])
@pytest.mark.parametrize("when", ["after-the-close", "waiting-for-the-lock"])
def test_a_store_closed_while_a_pin_runs_writes_nothing_and_the_pin_reads_to_its_end(tmp_path, write, when):
    """Once a close begins every write is refused, one already waiting for the store's lock included."""
    s = seed(mk(tmp_path), *ROWS)
    before = s.head()
    entered, go = threading.Event(), threading.Event()
    seen: list[tuple] = []

    def pin() -> None:
        with s.pinned() as head:
            entered.set()
            assert go.wait(10)
            seen.append((head, s.log.events()[-1]["seq"], len(s.runs.transcripts())))
    reader = threading.Thread(target=pin)
    reader.start()
    assert entered.wait(10)
    if when == "after-the-close":
        s.close()
        with pytest.raises(sqlite3.ProgrammingError):
            _write(s, write)
    else:
        lock = _Queued(s._lock)
        s._lock = s.runs._lock = cast(threading.RLock, lock)
        refused: list[BaseException] = []

        def writes() -> None:
            try:
                _write(s, write)
            except BaseException as e:     # noqa: BLE001
                refused.append(e)
        writer = threading.Thread(target=writes, name="writer")
        with lock.lock:                                     # a write in course holds the store's lock
            writer.start()
            assert lock.waiting.wait(10)                    # the write waits for it
            s.close()
        writer.join(10)
        assert [type(e) for e in refused] == [sqlite3.ProgrammingError]
    go.set()
    reader.join(10)
    assert seen == [(before, before[1], 0)]
    with EventStore(tmp_path) as again:
        assert again.head() == before and again.runs.transcripts() == []


# Every run-table write, on a ledger whose sessions table holds a running session of worker `w`.
_RUN_WRITES: dict[str, Callable[[Runs], object]] = {
    "transcript": lambda r: r.record_transcript(ts=0.0, worker_id="w", tool="t", summary="s", path="", exit_code=None,
                                                duration_ms=0),
    "usage": lambda r: r.record_usage(worker_id="w", role="handler", binding="b", input_tokens=1, output_tokens=1),
    "session": lambda r: r.upsert_session(worker_id="w", role="handler", binding="b", session_id="x", status="done",
                                          scope_item=None),
    "open-sessions": lambda r: r.close_open_sessions("interrupted", "gone", "none", "harness"),
    "tool-results": lambda r: r.add_tool_results("w", calls=1, errored=0, refused={}),
    "opened": lambda r: r.set_opened("w", [("skill", None)]),
}


def _run_tables(r: Runs) -> tuple:
    return r.sessions(), r.usage_rows(), r.transcripts()


@pytest.mark.parametrize("write", sorted(_RUN_WRITES))
@pytest.mark.parametrize("when", ["after-the-close", "waiting-for-the-lock", "pinned-while-a-read-holds-the-lock"])
def test_every_run_table_write_of_a_closing_store_is_refused_and_a_pinned_threads_write_waits_for_no_lock(tmp_path,
                                                                                                          write, when):
    """A pinned thread's write raises at once though another read holds the store's lock."""
    s = seed(mk(tmp_path), *ROWS)
    s.runs.upsert_session(worker_id="w", role="handler", binding="b", session_id=None, status=WORKING, scope_item=None)
    head, before = s.head(), _run_tables(s.runs)
    entered, go, asked, done = threading.Event(), threading.Event(), threading.Event(), threading.Event()
    refused: list[BaseException] = []
    seen: list[tuple] = []

    def attempt() -> None:
        try:
            _RUN_WRITES[write](s.runs)
        except BaseException as e:     # noqa: BLE001
            refused.append(e)

    def pin() -> None:
        with s.pinned() as at:
            entered.set()
            assert go.wait(10)
            if when == "pinned-while-a-read-holds-the-lock":
                attempt()
                asked.set()
                assert done.wait(10)
            seen.append((at, _run_tables(s.runs)))
    reader = threading.Thread(target=pin)
    reader.start()
    assert entered.wait(10)
    if when == "after-the-close":
        s.close()
        attempt()
    elif when == "waiting-for-the-lock":
        lock = _Queued(s._lock)
        s._lock = s.runs._lock = cast(threading.RLock, lock)
        writer = threading.Thread(target=attempt, name="writer")
        with lock.lock:                                     # a write in course holds the store's lock
            writer.start()
            assert lock.waiting.wait(10)                    # the write waits for it
            s.close()
        writer.join(10)
    else:
        s.close()
        holding, release = threading.Event(), threading.Event()
        holder = threading.Thread(target=lambda: s._reading(lambda _conn: (holding.set(), release.wait(10))))
        holder.start()
        assert holding.wait(10)                             # a read holds the store's lock
        try:
            go.set()
            assert asked.wait(5)                            # the pinned thread's write did not wait for it
        finally:
            release.set()
            holder.join(10)
            done.set()
    go.set()
    reader.join(10)
    assert [type(e) for e in refused] == [sqlite3.ProgrammingError]
    assert seen == [(head, before)]
    with EventStore(tmp_path) as again:
        assert again.head() == head and _run_tables(again.runs) == before


# ------------------------------------------------------------------------------------------------ lenses, metrics, frame


def _mapped(tmp_path) -> EventStore:
    s = mk(tmp_path)
    seed(s, *ROWS)
    spawn(s, ROWS[0])
    s.apply(host(1), actor="coordinator")
    return s


def test_every_lens_that_asks_the_map_is_named_as_one(tmp_path):
    """A lens outside both sets is rendered after the pin on the map it borrowed, so it asks that map nothing."""
    s = _mapped(tmp_path)
    st, mp = s.snapshot()
    asked = RW.MapView(dict(mp), cast(Any, None))           # a map with no tables to ask
    for lens in set(V.LENSES) - V.WHOLE_MAP_LENSES - V.ROW_MAP_LENSES:
        try:
            assert V.view(st, asked, lens, ROWS[0])
        except ValueError as e:                             # a surfaces lens on a row that is no repository row
            assert "repository" in str(e), lens


# ------------------------------------------------------------------------------------------------ what a memo lends

@pytest.mark.parametrize("made, rows", [({"hosts": [{"host": "a"}]}, lambda m: m["hosts"]), ([{"host": "a"}], lambda m: m)],
                         ids=["dict", "list"])
def test_what_a_memo_lends_is_frozen(tmp_path, made, rows):
    s = mk(tmp_path)
    lent = s.memo("m", lambda conn, key: made)
    assert s.memo("m", lambda conn, key: None) is lent and lent == made and lent is not made
    for write in (lent.clear, lambda: rows(lent)[0].update(x=1), lambda: rows(lent).append({})):
        with pytest.raises(TypeError, match="read-only"):
            write()
    assert lent == made
    with pytest.raises(TypeError, match="plain dicts"):      # a container a reader could write into is refused
        s.memo("t", lambda conn, key: {"hosts": {"a"}})


def test_a_reader_cannot_change_the_list_of_hosts_it_was_lent(tmp_path):
    """The list is built once per ledger state and handed to every reader, the promotion among them (O4)."""
    s = mk(tmp_path)
    for n in (1, 2, 3):
        s.apply({**host(n), "run": "ext-ports"}, actor="coordinator")
    lent = s.ranking()
    seen = ([h.host for h in lent.hosts], [c.key for c in lent.clusters], lent.get("10.0.0.1"), lent.cluster(lent.clusters[0].key))
    assert len(lent.hosts) == 3 and seen[2] is not None and seen[3] is not None
    # their type lends them read-only already: a reader that goes past it is refused by what they are
    by_name, by_key, assets = (cast(dict[str, Any], t) for t in (lent._by_name, lent._by_key, lent._assets))
    writes = [lambda: lent.hosts.append(lent.hosts[0]), lambda: lent.hosts.sort(key=lambda h: h.host), lambda: lent.hosts.pop(),
              lambda: lent.clusters.clear(), lambda: lent.clusters.reverse(), by_name.clear,
              lambda: by_key.update(x=lent.clusters[0]), lambda: assets.update(x="y")]
    for write in writes:
        with pytest.raises(TypeError, match="read-only"):
            write()
    for write in (lambda: setattr(lent, "hosts", []), lambda: setattr(lent.hosts[0], "place", 99),
                  lambda: setattr(lent.clusters[0], "members", ())):
        with pytest.raises(AttributeError):
            write()
    again = s.ranking()
    assert again is lent
    assert ([h.host for h in again.hosts], [c.key for c in again.clusters], again.get("10.0.0.1"),
            again.cluster(again.clusters[0].key)) == seen


# ------------------------------------------------------------------------------------------------ a reader's question, the lease pair, the log's pages

# statements that would write the ledger, and the others that are no read
LEDGER_WRITES = ("UPDATE meta SET value = value WHERE key = 'ledger_id'", "INSERT INTO p_kinds(kind, n) VALUES ('none', 1)",
                 "DELETE FROM p_kinds", "CREATE TABLE made(a)")
NO_READS = ("PRAGMA query_only=0", "PRAGMA writable_schema=1", "PRAGMA journal_mode=DELETE", "ATTACH ':memory:' AS other",
            "CREATE TEMP TABLE made(a)", "BEGIN IMMEDIATE", "COMMIT", "VACUUM")


@pytest.mark.usefixtures("toys")
@pytest.mark.parametrize("pinned", [False, True], ids=["the-stores-own-connection", "a-pins-connection"])
@pytest.mark.parametrize("through", ["reading", "a-views-question"])
def test_a_write_statement_inside_a_readers_question_is_refused_and_the_next_write_succeeds(tmp_path, through, pinned):
    """On the store's own connection every statement but a read is refused, even one prepared before the question;
    a pin's connection is read-only."""
    s = mk(tmp_path)
    random_run(s, 4, 30)
    s._conn.execute(LEDGER_WRITES[0])                            # prepared on the store's connection before any question
    head, counts = s.head(), s.projected(KINDS).counts()
    assert KINDS in s._reading(lambda conn: PR.held(conn, db.state_key(conn)))
    with s.pinned() if pinned else nullcontext():
        ask = s._reading if through == "reading" else s.projected(KINDS).ask
        for sql in (*LEDGER_WRITES, *(() if pinned else NO_READS)):
            with pytest.raises(sqlite3.DatabaseError):
                ask(lambda conn, sql=sql: conn.execute(sql))
        assert ask(lambda conn: dict(conn.execute("SELECT kind, n FROM p_kinds").fetchall())) == counts
    assert s.head() == head and s.projected(KINDS).counts() == counts
    s._conn.execute(LEDGER_WRITES[0])                            # the refusal ended with the question
    s.apply(JOURNAL)
    assert s.head()[1] == head[1] + 1 and s.verify()
    holds(s)


@pytest.mark.usefixtures("toys")
def test_a_question_asked_inside_another_leaves_the_outer_one_refusing_writes(tmp_path):
    s = seed(mk(tmp_path), *ROWS)

    def outer(conn: sqlite3.Connection) -> None:
        assert s.projected(KINDS).count("coverage.seed") == 1           # a view's question inside this one
        assert s._reading(lambda inner: inner.execute("SELECT COUNT(*) FROM coverage").fetchone()[0]) == len(ROWS)
        conn.execute(LEDGER_WRITES[0])
    with pytest.raises(sqlite3.DatabaseError, match="not authorized"):
        s._reading(outer)
    s.apply(JOURNAL)
    assert s.verify()


def test_the_state_and_its_lease_index_are_lent_as_the_pair_of_one_head_across_an_apply(tmp_path):
    """`leased()` inside a pin is the pair of the pin's head, though another thread's apply moved the credentials and
    the cache on meanwhile; after the pin it is the pair of the head that apply left."""
    s = seed(mk(tmp_path), *ROWS)
    provided(s, "alice", on=ROWS[0], sharing="exclusive")
    wrote: list[str] = []
    with s.pinned() as head:
        before = s.leased()
        lease = {"kind": "account.lease", "cred": ALICE, "scope_item": ROWS[0]}
        writer = threading.Thread(target=lambda: wrote.append(s.apply(lease)))
        writer.start()
        writer.join(10)
        during = s.leased()
        assert wrote and during.st is before.st and during.st["last_seq"] == head[1]
        assert during.ix == before.ix == LS.index(before.st) and ROWS[0] not in during.ix.leased
    after = s.leased()
    assert after.st["last_seq"] == head[1] + 1 and after.ix == LS.index(after.st) and list(after.ix.leased[ROWS[0]]) == [ALICE]


def test_a_snapshot_installed_at_another_version_of_the_credentials_than_the_ledger_holds_lends_no_lease_pair(tmp_path):
    s = seed(mk(tmp_path), *ROWS)
    provided(s, "alice", on=ROWS[0])
    assert s.leased().ix == LS.index(s.state)
    s._conn.execute("UPDATE section_seq SET seq = seq - 1 WHERE name = 'cred_approvals'")        # behind the store's back
    with pytest.raises(StaleRead, match="cred_approvals"):
        s.leased()


def test_a_bounded_read_of_the_log_refuses_a_call_that_names_no_page(tmp_path):
    s = seed(mk(tmp_path), *ROWS)
    loose = cast(Any, s.log)
    for read in (lambda **kw: loose.events_after(0, None, **kw), lambda **kw: loose.newest(None, **kw)):
        with pytest.raises(TypeError, match="limit"):
            read()
        for limit in (None, 0, -1, db.TAIL_MAX + 1):
            with pytest.raises(ValueError, match=f"1 to {db.TAIL_MAX} events"):
                read(limit=limit)
    with pytest.raises(ValueError, match=f"1 to {db.TAIL_MAX} events"):
        s.log.recorded_at(range(1, db.TAIL_MAX + 2))
    assert s.log.events_after(0, None, limit=db.TAIL_MAX) == s.log.events()
