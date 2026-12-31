"""The event log of a ledger as its readers read it (`EventStore.log`). A question goes to the connection the calling
thread reads the ledger on, so inside a pinned read (`EventStore.pinned`) it is answered at that head.

The log has three readings. Whole, any span of it: `events` and `kinds`, for the modules that replay, audit or rebuild,
which `tests/test_log_reads.py` names. Keyed, one row through an index: `last`, `last_position`, `last_below`,
`scoped`, `span`, and `receipted`, which reads the receipts back to the one it asks for. Bounded, a page of
`db.TAIL_MAX` events at most: `events_after`, `newest`, `recorded_at`; `tail`, `backward` and `events_at` walk such
pages, each page a question of its own, so outside a pin the ledger may move between two of them."""
from __future__ import annotations

import sqlite3
from collections.abc import Callable, Collection, Iterable, Iterator
from contextlib import AbstractContextManager

from . import db


class Log:
    """The readings of one store's log, asked on the connection `use` lends for one question (`EventStore._use`)."""

    def __init__(self, use: Callable[[], AbstractContextManager[sqlite3.Connection]]) -> None:
        self._use = use

    def events(self, after_seq: int = 0, kinds: Collection[str] | None = None, limit: int | None = None, *,
               scope_item: str | None = None, exclude: Collection[str] | None = None, holding: str | None = None,
               newest: bool = False, before: int | None = None) -> list[dict]:
        """The log read whole: the events after `after_seq`, oldest first. `newest` turns the order round, so `limit`
        keeps the last; `holding` keeps the events that hold that text."""
        with self._use() as conn:
            return db.events(conn, after_seq, kinds, limit, scope_item=scope_item, exclude=exclude, holding=holding,
                             newest=newest, before=before)

    def events_after(self, after: int, kinds: Collection[str] | None, *, limit: int,
                     scope_item: str | None = None) -> list[dict]:
        """The first `limit` events of `kinds` (None: every kind) after position `after`, oldest first. `ValueError` for
        a `limit` outside 1 to `db.TAIL_MAX`; a full page says the log may hold more."""
        with self._use() as conn:
            return db.events_after(conn, after, kinds, limit=limit, scope_item=scope_item)

    def tail(self, after: int, kinds: Collection[str] | None, *, scope_item: str | None = None) -> Iterator[dict]:
        """The events of `kinds` (None: every kind) after position `after`, oldest first, each page read as the
        iteration reaches it."""
        while True:
            page = self.events_after(after, kinds, limit=db.TAIL_MAX, scope_item=scope_item)
            yield from page
            if len(page) < db.TAIL_MAX:
                return
            after = page[-1]["seq"]

    def newest(self, kinds: Collection[str] | None, *, limit: int, before: int | None = None,
               scope_item: str | None = None, actor: str | None = None, after: int = 0) -> list[dict]:
        """The last `limit` events of `kinds` (None: every kind) that `actor` recorded (None: whoever), after position
        `after` and before position `before` (None: the log's end), newest first. `ValueError` for a `limit` outside 1 to
        `db.TAIL_MAX`."""
        with self._use() as conn:
            return db.newest(conn, kinds, limit=limit, before=before, scope_item=scope_item, actor=actor, after=after)

    def backward(self, kinds: Collection[str] | None, *, before: int | None = None,
                 scope_item: str | None = None) -> Iterator[dict]:
        """The events of `kinds` (None: every kind) before position `before` (None: the log's end), newest first, each
        page read as the iteration reaches it."""
        while True:
            page = self.newest(kinds, limit=db.TAIL_MAX, before=before, scope_item=scope_item)
            yield from page
            if len(page) < db.TAIL_MAX:
                return
            before = page[-1]["seq"]

    def recorded_at(self, seqs: Collection[int]) -> list[dict]:
        """The events at the positions `seqs`, oldest first; a position the log does not hold gives none. `ValueError`
        for more than `db.TAIL_MAX` positions."""
        with self._use() as conn:
            return db.recorded_at(conn, seqs)

    def events_at(self, seqs: Iterable[int]) -> list[dict]:
        """`recorded_at` for any number of positions, each event once."""
        at = sorted(set(seqs))
        return [e for i in range(0, len(at), db.TAIL_MAX) for e in self.recorded_at(at[i:i + db.TAIL_MAX])]

    def span(self) -> tuple[str | None, str | None]:
        """The `ts` of the first and of the last event, None for each when the log holds none."""
        with self._use() as conn:
            return db.event_span(conn)

    def last(self, kind: str) -> dict | None:
        """The newest event of `kind`, None when the log holds none."""
        with self._use() as conn:
            return db.last_event(conn, kind)

    def last_position(self, kinds: Collection[str]) -> int:
        """The position of the newest event of one of `kinds`, 0 when the log holds none."""
        with self._use() as conn:
            return db.last_position(conn, kinds)

    def last_below(self, version: int) -> str | None:
        """The `ts` of the newest event recorded below event version `version`, None when the log holds none."""
        with self._use() as conn:
            row = conn.execute("SELECT ts FROM events WHERE seq = (SELECT MAX(seq) FROM events WHERE v < ?)", (version,)).fetchone()
        return row[0] if row else None

    def receipted(self, kinds: Collection[str], of: str) -> tuple[int, int]:
        """(the position of the newest event of one of `kinds`, the position the newest receipt of `of` names), each
        0 when the log holds none."""
        with self._use() as conn:
            return db.receipted(conn, kinds, of)

    def scoped(self, si: str, kinds: Collection[str], *, newest: bool = True) -> dict | None:
        """The newest event of one of `kinds` recorded on scope item `si` (with `newest` False: the oldest), None when
        the log holds none."""
        with self._use() as conn:
            return db.scoped_event(conn, si, kinds, newest=newest)

    def kinds(self) -> list[str]:
        """The kinds the log holds, sorted."""
        with self._use() as conn:
            return db.event_kinds(conn)
