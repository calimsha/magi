"""The projection `scanned` (ADR-0034): what each pipeline's run recorded of a host's facts, a host's ports
and an asset's addresses, kept apart by run and never merged with another writer's record. Only records that
carry a run (`run`) feed it. Its one reader, `state/scanned.py`, says what counts as a scan's record."""
from __future__ import annotations

import json
import sqlite3
from collections.abc import Collection

from magi.addresses import address_key

from .. import db
from .. import inventory as IV
from .. import models as M
from ..scanned import KINDS, SCANNED
from . import projection as PR
from .map import _PORT_BLANK, _parsed, fact_rows, port_parts


class Scanned:
    """The view of `scanned`: its rows of the hosts or assets asked for (None: of all)."""
    __slots__ = ("_ask",)

    def __init__(self, ask: PR.Ask) -> None:
        self._ask = ask

    def _rows(self, columns: str, table: str, order: str, **among: Collection[str] | None) -> list[sqlite3.Row]:
        """The rows whose column is one of what `among` asks of it (None: any)."""
        asked = {column: json.dumps(sorted(set(of))) for column, of in among.items() if of is not None}
        where = " AND ".join(f"{column} IN (SELECT value FROM json_each(?))" for column in asked) or "TRUE"
        return self._ask(lambda conn: conn.execute(
            f"SELECT {columns} FROM {table} WHERE {where} ORDER BY {order}", list(asked.values())).fetchall())

    def facts(self, hosts: Collection[str] | None, methods: Collection[str] | None) -> list[sqlite3.Row]:
        """(host, run, what, method, value, source, confidence) of each fact, of `methods` alone when given."""
        return self._rows("host, run, what, method, value, source, confidence", "p_scanned_facts", "host, seq, n",
                          host=hosts, method=methods)

    def ports(self, hosts: Collection[str] | None) -> list[sqlite3.Row]:
        """(host, port, proto, state, service, product, version, notes) of each port, once for each way a run
        knew it (`_said`): what was guessed after what was only open, and what was read last."""
        return self._rows("host, port, proto, state, service, product, version, notes", "p_scanned_ports",
                          "host, known, seq, port, proto", host=hosts)

    def showing(self, port: int, fact: str) -> list[sqlite3.Row]:
        """(host,) of each host with `port` open or a fact whose name begins with `fact`."""
        return self._ask(lambda conn: conn.execute(
            "SELECT host FROM p_scanned_ports WHERE port = ? AND state = 'open' UNION SELECT host FROM p_scanned_facts "
            "WHERE what LIKE ? || '%'", (port, fact)).fetchall())

    def newest(self) -> list[tuple[str, int]]:
        """(host, seq) of each host, the position of the newest record that left a fact or a port on it."""
        return self._ask(lambda conn: list(map(tuple, conn.execute(
            "SELECT host, MAX(seq) FROM (SELECT host, seq FROM p_scanned_facts UNION ALL SELECT host, seq FROM p_scanned_ports) "
            "GROUP BY host"))))

    def port_runs(self, hosts: Collection[str] | None) -> list[sqlite3.Row]:
        """(host, port, proto, run) of each port, for each run that said it, once for each way it knew it (`_said`)."""
        return self._rows("host, port, proto, run", "p_scanned_ports", "host, seq, run", host=hosts)

    def addresses(self, assets: Collection[str] | None) -> list[sqlite3.Row]:
        """(asset, address), once for each run that found it."""
        return self._rows("asset, address", "p_scanned_addresses", "asset, address", asset=assets)

    def hosts(self) -> list[sqlite3.Row]:
        """(host,) of every host a run recorded, whatever it said of it."""
        return self._rows("host", "p_scanned_hosts", "host")


# table -> the columns that name what a run says there: a newer record of the same replaces every row of the older
_SAID = {"p_scanned_facts": ("host", "run", "what", "method"), "p_scanned_ports": ("host", "run", "port", "proto", "known"),
         "p_scanned_addresses": ("asset", "run"), "p_scanned_hosts": ("host",)}


def _said(seq: int, ev: M.MapUpsertHost | M.InventoryUpsert) -> PR.Rows:
    """The rows record `ev` at position `seq` gives each table. A port's `known` is 0 when it is only open, 1
    with a guessed service, 2 with one read: a record that knows less replaces none that knows more."""
    if isinstance(ev, M.InventoryUpsert):
        found = dict.fromkeys(a for x in ev.resolves_to if (a := address_key(x)) is not None)
        return {"p_scanned_addresses": [(ev.asset, ev.run, a) for a in found], "p_scanned_hosts": [(IV.host(ev.asset),)]}
    ports = {(port, proto): (ev.host, ev.run, port, proto, 2 if any(parts) else int(bool(guess)), seq,
                             state or _PORT_BLANK["state"], parts[0] or guess, *parts[1:])
             for port, proto, state, parts in _parsed(port_parts, ev.ports)
             for guess in ((ev.guessed or {}).get(f"{port}/{proto}", ""),)}
    facts = fact_rows(ev)
    # the host's OS, which the map keeps in a column every writer shares, and what a scanner guessed of it
    facts += [{"what": what, "method": "", "value": value, "source": ev.source or "", "confidence": ev.confidence}
              for what, value in (("os", ev.os), ("os-guess", (ev.guessed or {}).get("os"))) if value]
    return {"p_scanned_facts": [(ev.host, ev.run, f["what"], f["method"], seq, n, f["value"], f["source"], f["confidence"])
                                for n, f in enumerate(facts)],
            "p_scanned_ports": list(ports.values()), "p_scanned_hosts": [(ev.host,)]}


def _scanned_rows(conn: sqlite3.Connection) -> PR.Rows:
    held: dict[str, dict[tuple, list[tuple]]] = {t: {} for t in _SAID}
    for e in db.events(conn, kinds=KINDS):
        if not e.get("run"):
            continue
        for table, rows in _said(e["seq"], M.parse_recorded(e)).items():
            now: dict[tuple, list[tuple]] = {}
            for r in rows:
                now.setdefault(r[:len(_SAID[table])], []).append(r)
            held[table].update(now)
    return {t: [r for rows in said.values() for r in rows] for t, said in held.items()}


def _scanned_update(conn: sqlite3.Connection, d: PR.Delta) -> None:
    if not d.ev.run:
        return
    for table, rows in _said(d.seq, d.ev).items():
        if rows:
            named = _SAID[table]
            conn.executemany(f"DELETE FROM {table} WHERE {' AND '.join(f'{c} = ?' for c in named)}",
                             list(dict.fromkeys(r[:len(named)] for r in rows)))
            conn.executemany(f"INSERT INTO {table} VALUES ({', '.join('?' * len(rows[0]))})", rows)


# The rows are what `map.fact_rows` and `map.port_parts` parse of a marked record: a change to either changes the rows a
# ledger's events give, and bumps `version`.
PR.table(SCANNED, reads=(), kinds=KINDS, version=4,
         ddl=(("CREATE TABLE IF NOT EXISTS p_scanned_facts(host TEXT NOT NULL, run TEXT NOT NULL, what TEXT NOT NULL, "
               "method TEXT NOT NULL, seq INTEGER NOT NULL, n INTEGER NOT NULL, value TEXT NOT NULL, "
               "source TEXT NOT NULL, confidence TEXT NOT NULL, "
               "PRIMARY KEY(host, run, what, method, seq, n)) WITHOUT ROWID"),
              ("CREATE TABLE IF NOT EXISTS p_scanned_ports(host TEXT NOT NULL, run TEXT NOT NULL, port INTEGER NOT NULL, "
               "proto TEXT NOT NULL, known INTEGER NOT NULL, seq INTEGER NOT NULL, state TEXT NOT NULL, service TEXT NOT NULL, "
               "product TEXT NOT NULL, version TEXT NOT NULL, notes TEXT NOT NULL, "
               "PRIMARY KEY(host, run, port, proto, known)) WITHOUT ROWID"),
              ("CREATE TABLE IF NOT EXISTS p_scanned_addresses(asset TEXT NOT NULL, run TEXT NOT NULL, "
               "address TEXT NOT NULL, PRIMARY KEY(asset, run, address)) WITHOUT ROWID"),
              "CREATE TABLE IF NOT EXISTS p_scanned_hosts(host TEXT PRIMARY KEY) WITHOUT ROWID"),
         tables=(("p_scanned_facts", "host, run, what, method, seq, n"), ("p_scanned_ports", "host, run, port, proto, known"),
                 ("p_scanned_addresses", "asset, run, address"), ("p_scanned_hosts", "host")),
         rows=_scanned_rows, update=_scanned_update, view=Scanned)
