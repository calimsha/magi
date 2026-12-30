"""The projections a store keeps, held to their references: a table one's stored rows to its rebuild from the ledger, a
memory one's value to its build over the snapshot.

`toys` registers two for a test: `KINDS`, a table every event moves, and `STATES`, a memory value advanced from the
coverage rows before and after each event that touches them."""
import sqlite3
from collections import Counter
from collections.abc import Iterator, Mapping
from contextlib import contextmanager

import pytest

from magi.state import EventStore, db
from magi.state.fold import FOLD
from magi.state.fold import projection as PR
from magi.state.frozen import freeze

KINDS, STATES = "kinds", "states"


def held(store: EventStore) -> frozenset[str]:
    """The table projections whose rows `store`'s ledger serves at its head; any other is answered from its
    reference."""
    return store._reading(lambda conn: PR.held(conn, db.state_key(conn)))


def holds(store: EventStore) -> None:
    """Every registered projection of `store`'s ledger equals its reference at one head."""
    with store.pinned():
        for name, p in PR.PROJECTIONS.items():
            if isinstance(p, PR.Table):
                stored, built = store._reading(lambda conn, p=p: (PR.contents(conn, p),
                                                                 PR.reference(conn, p).ask(lambda m: PR.contents(m, p))))
                assert stored == built, name
            else:
                assert store.projected(name) == p.build(*store.snapshot()), name


class Kinds:
    """The view of `KINDS`: how many events of a kind the ledger holds."""

    def __init__(self, ask: PR.Ask) -> None:
        self.ask = ask

    def count(self, kind: str) -> int:
        return self.ask(lambda conn: next(iter(conn.execute("SELECT n FROM p_kinds WHERE kind = ?", (kind,))), (0,))[0])

    def counts(self) -> dict[str, int]:
        return self.ask(lambda conn: dict(conn.execute("SELECT kind, n FROM p_kinds ORDER BY kind").fetchall()))


def _kinds_rows(conn: sqlite3.Connection) -> PR.Rows:
    return {"p_kinds": [tuple(r) for r in conn.execute("SELECT kind, count(*) FROM events GROUP BY kind")]}


def _kinds_update(conn: sqlite3.Connection, d: PR.Delta) -> None:
    conn.execute("INSERT INTO p_kinds(kind, n) VALUES (?, 1) ON CONFLICT(kind) DO UPDATE SET n = n + 1", (d.ev.kind,))


def _states_build(st: Mapping, mp: Mapping) -> Mapping[str, int]:
    return freeze(dict(Counter(r["state"] for r in st["coverage"])))


def _states_update(value: Mapping[str, int], d: PR.Delta) -> Mapping[str, int]:
    before, after = d.before.get("coverage", {}), d.after.get("coverage", {})
    out = Counter(value)
    out.subtract(r["state"] for r in before.values())
    out.update(r["state"] for r in after.values())
    return freeze({k: n for k, n in out.items() if n})


@contextmanager
def registered() -> Iterator[None]:
    """`KINDS` and `STATES` registered for the block."""
    PR.table(KINDS, reads=(), version=1, kinds=FOLD,
             ddl=("CREATE TABLE IF NOT EXISTS p_kinds(kind TEXT PRIMARY KEY, n INTEGER NOT NULL) WITHOUT ROWID",),
             tables=(("p_kinds", "kind"),), rows=_kinds_rows, update=_kinds_update, view=Kinds)
    PR.memory(STATES, reads=("coverage",), before=("coverage",), build=_states_build, update=_states_update)
    try:
        yield
    finally:
        PR.unregister(STATES)
        PR.unregister(KINDS)


@pytest.fixture
def toys():
    with registered():
        yield
