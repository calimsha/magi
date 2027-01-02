"""The projection `footholds`: each place and level a record gave the run, with its account and what it rests on, when first and by
whose session, when last and how often a tool showed it; and where each credential was first found. `state/footholds.py` names its rows
and is its one reader."""
from __future__ import annotations

import json
import sqlite3
from collections.abc import Collection
from typing import Any

from .. import access as AC
from .. import db
from .. import footholds as FH
from .. import models as M
from ..leases import PROVIDED_FOUND_ON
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


    def found(self) -> dict[str, tuple[str, int]]:
        """Each credential with the host it was first recorded as found on, and the position of that record."""
        return self.ask(lambda conn: {cred: (host, seq) for cred, host, seq in conn.execute("SELECT cred, host, seq FROM p_footholds_creds")})


def _gives(ev: M.LoginSeen | M.ChainLink, seq: int, ts: str) -> list[tuple]:
    """The rows that record `ev` alone gives."""
    row, tool = ev.stamp.row or "" if ev.stamp is not None else "", isinstance(ev, M.LoginSeen) and ev.basis != AC.WORD
    return [(*key, seq, ts, ev.cred if isinstance(ev, M.LoginSeen) else ev.credential or "", row, seq, int(tool)) for key in FH.given(ev)]


def _found(ev: M.CredSet, seq: int) -> list[tuple[str, str, int]]:
    """Where credential record `ev` says it was found: the host its text begins with, none where it begins with no host."""
    first = next(iter((ev.found_on or "").split()), "")
    return [(ev.cred, AC.host_key(first), seq)] if first and first != PROVIDED_FOUND_ON else []


_AT = len(FH.KEY)
_LAST, _SHOWN = FH.COLUMNS.index("last_seq"), FH.COLUMNS.index("shown")
_JOIN = (f"INSERT INTO p_footholds VALUES ({', '.join('?' * len(FH.COLUMNS))}) ON CONFLICT({', '.join(FH.KEY)}) DO UPDATE SET "
         "last_seq = excluded.last_seq, shown = shown + excluded.shown")


def _rows(conn: sqlite3.Connection) -> PR.Rows:
    held, found = dict[tuple, tuple](), dict[str, tuple[str, str, int]]()
    for e in db.events(conn, kinds=KINDS):
        if isinstance(ev := M.parse_recorded(e), M.CredSet):
            found |= {c[0]: c for c in _found(ev, e["seq"]) if c[0] not in found}
            continue
        for row in _gives(ev, e["seq"], e["ts"]):
            was = held.get(row[:_AT])
            held[row[:_AT]] = row if was is None else (*was[:_LAST], row[_LAST], was[_SHOWN] + row[_SHOWN])
    return {"p_footholds": [*held.values()], "p_footholds_creds": [*found.values()]}


def _update(conn: sqlite3.Connection, d: PR.Delta) -> None:
    if isinstance(d.ev, M.CredSet):
        conn.executemany("INSERT INTO p_footholds_creds VALUES (?, ?, ?) ON CONFLICT(cred) DO NOTHING", _found(d.ev, d.seq))
    else:
        conn.executemany(_JOIN, _gives(d.ev, d.seq, d.ts))


KINDS = ("login.seen", "chainlink", "cred.set")
# a change to `footholds.given` changes the rows a ledger's events give, and bumps `version`
PR.table(FH.FOOTHOLDS, reads=(), kinds=KINDS, version=3,
         ddl=(("CREATE TABLE IF NOT EXISTS p_footholds(host TEXT NOT NULL, service TEXT NOT NULL, level TEXT NOT NULL, "
               "account TEXT NOT NULL, realm TEXT NOT NULL, finding TEXT NOT NULL, link TEXT NOT NULL, first_seq INTEGER NOT NULL, "
               "first_ts TEXT NOT NULL, cred TEXT NOT NULL, row TEXT NOT NULL, "
               f"last_seq INTEGER NOT NULL, shown INTEGER NOT NULL, PRIMARY KEY({', '.join(FH.KEY)})) WITHOUT ROWID"),
              "CREATE TABLE IF NOT EXISTS p_footholds_creds(cred TEXT PRIMARY KEY, host TEXT NOT NULL, seq INTEGER NOT NULL) WITHOUT ROWID"),
         tables=(("p_footholds", ", ".join(FH.KEY)), ("p_footholds_creds", "cred")), rows=_rows, update=_update, view=Footholds)
