"""The projection `footholds`: each place and level a record gave the run, with its account and what it rests on, when first and by
whose session, when last and how often. `state/footholds.py` names its rows and is its one reader."""
from __future__ import annotations

import json
import sqlite3
from collections.abc import Collection
from typing import Any

from .. import db
from .. import footholds as FH
from .. import models as M
from . import projection as PR


class Footholds:
    """The view of `footholds.FOOTHOLDS`."""

    def __init__(self, ask: PR.Ask) -> None:
        self.ask = ask

    def rows(self, hosts: Collection[str] | None = None) -> list[dict[str, Any]]:
        """The rows (`footholds.COLUMNS`), the oldest first, those recorded as one of `hosts` alone when given."""
        among = ("TRUE", ()) if hosts is None else ("host IN (SELECT value FROM json_each(?))", (json.dumps(sorted(hosts)),))
        return self.ask(lambda conn: [dict(zip(FH.COLUMNS, r, strict=True)) for r in conn.execute(
            f"SELECT {', '.join(FH.COLUMNS)} FROM p_footholds WHERE {among[0]} ORDER BY first_seq, {', '.join(FH.KEY)}", among[1])])


def _gives(ev: M.LoginSeen, seq: int, ts: str) -> list[tuple]:
    """The rows that record `ev` alone gives."""
    row = ev.stamp.row or "" if ev.stamp is not None else ""
    return [(*key, seq, ts, ev.cred, row, "", "", seq, 1) for key in FH.given(ev)]


_AT = len(FH.KEY)
_LAST, _COUNT = FH.COLUMNS.index("last_seq"), FH.COLUMNS.index("count")
_JOIN = (f"INSERT INTO p_footholds VALUES ({', '.join('?' * len(FH.COLUMNS))}) ON CONFLICT({', '.join(FH.KEY)}) DO UPDATE SET "
         "last_seq = excluded.last_seq, count = count + excluded.count")


def _rows(conn: sqlite3.Connection) -> PR.Rows:
    held: dict[tuple, tuple] = {}
    for e in db.events(conn, kinds=("login.seen",)):
        for row in _gives(M.parse_recorded(e), e["seq"], e["ts"]):
            was = held.get(row[:_AT])
            held[row[:_AT]] = row if was is None else (*was[:_LAST], row[_LAST], was[_COUNT] + row[_COUNT])
    return {"p_footholds": [*held.values()]}


def _update(conn: sqlite3.Connection, d: PR.Delta) -> None:
    conn.executemany(_JOIN, _gives(d.ev, d.seq, d.ts))


# a change to `footholds.given` changes the rows a ledger's events give, and bumps `version`
PR.table(FH.FOOTHOLDS, reads=(), kinds=("login.seen",), version=1,
         ddl=(("CREATE TABLE IF NOT EXISTS p_footholds(host TEXT NOT NULL, service TEXT NOT NULL, level TEXT NOT NULL, "
               "account TEXT NOT NULL, realm TEXT NOT NULL, finding TEXT NOT NULL, link TEXT NOT NULL, first_seq INTEGER NOT NULL, "
               "first_ts TEXT NOT NULL, cred TEXT NOT NULL, row TEXT NOT NULL, start TEXT NOT NULL, by TEXT NOT NULL, "
               f"last_seq INTEGER NOT NULL, count INTEGER NOT NULL, PRIMARY KEY({', '.join(FH.KEY)})) WITHOUT ROWID"),),
         tables=(("p_footholds", ", ".join(FH.KEY)),), rows=_rows, update=_update, view=Footholds)
