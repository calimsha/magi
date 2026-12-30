"""The inventory fold (`inventory.upsert`): one entry per asset, however it is spelled (`inventory.keyed`).

What an asset resolves to, its MX hosts, its sources and its services only grow; every other field is that of
the newest record that names it. `learned` keeps each class, liveness and bucket an entry has held, so that a
value recorded again is not learned twice (`state/progress.py`). A login-only host is refused where an entry
is recorded, not here: the ledger holds no `scope.login_only`.

Two projections are declared here: `first_records`, where each host was first recorded, by the inventory or,
an address, by the map; and `readings`, the newest reading (`read`) of each host, no field of its entry.

`docs/architecture/ledger.md` ("The inventory") tells what an entry is."""
from __future__ import annotations

import json
import sqlite3
from collections.abc import Collection
from urllib.parse import urlsplit

from magi.addresses import address_key, special
from magi.redaction import secret_place

from .. import db
from .. import inventory as IV
from .. import models as M
from ..refusal import Refused
from ..rows import find, find_or_add
from ..secret_gate import INSTEAD
from . import projection as PR
from .artifacts import pointer_refusal
from .registry import admit, fold, key, normalise, worker_kind

_GROWING = ("resolves_to", "mx", "sources", "services")
_NEWEST = ("provider", "asn_org", "cls", "evidence", "live", "bucket", "scope_item", "confidence")
_LEARNED = ("cls", "live", "bucket")       # the fields whose every value but `unknown` stays in `learned`

worker_kind("inventory.upsert", target="scope_item", helpers=M.HELPER_ROLES)


@normalise("inventory.upsert")
def _inventory_key(st, mp, ev: M.InventoryUpsert) -> M.InventoryUpsert:
    if (found := IV.keyed(ev.asset)) is None:
        raise Refused("asset is not a hostname, an IP address or a URL as scheme://host[:port][/path] with no user, "
                      "query or fragment (a wildcard, a host:port and a network are none)")
    asset, kind = found
    resolved = [IV.keyed_host(raw) for raw in ev.resolves_to]
    if None in resolved:
        raise Refused(f"{asset}: each of resolves_to is an IP address or a DNS name")
    mx = [IV.keyed(raw) for raw in ev.mx]
    if any(m is None or m[1] != "name" for m in mx):
        raise Refused(f"{asset}: each of mx is a DNS name")
    return ev.model_copy(update={"asset": asset, "asset_kind": kind, "read": ev.read and " ".join(ev.read.split()), "resolves_to": list(dict.fromkeys(resolved)),
                                 "mx": list(dict.fromkeys(m[0] for m in mx if m is not None))})


@admit("inventory.upsert")
def _inventory_admit(st, mp, ev: M.InventoryUpsert) -> None:
    host = IV.host(ev.asset)
    if address_key(host) is not None and special(host):
        raise Refused(f"{host} is a loopback, link-local, unspecified, multicast or reserved address, never a target: "
                      "no inventory entry names one")
    path = urlsplit(ev.asset).path if ev.asset_kind == "url" else None
    for what, text in (("evidence", ev.evidence), ("its reading", ev.read), ("the path of its URL", path)):
        if (place := secret_place(text)) is not None:
            raise Refused(f"{host}: {what} looks like a literal secret ({place}), and an inventory entry holds no "
                          f"credential value. {INSTEAD}")
    if ev.cls not in (None, "unknown") and not ev.evidence \
            and not (find(IV.loaded(st), "asset", ev.asset) or {}).get("evidence"):
        raise Refused(f"{ev.asset}: class {ev.cls} needs `evidence`, what shows whose the asset is")
    if (why := pointer_refusal(st, ev.pointer)) is not None:
        raise Refused(f"{ev.asset}: {why}")


@fold("inventory.upsert", inventory=key("asset"))
def _inventory(st, mp, ev: M.InventoryUpsert, ts: str) -> str:
    """The entry merged in place: the section holds the entry the event names (`inventory.loaded`), or every entry
    while a replay folds the whole log."""
    rows = st.setdefault(IV.SECTION, [])
    e = find_or_add(rows, "asset", ev.asset, {"kind": ev.asset_kind or "name", "resolves_to": [], "mx": [], "sources": [],
                                              "cls": "unknown", "evidence": "", "services": [], "learned": [],
                                              "confidence": "medium"})
    for k in _GROWING:
        if new := getattr(ev, k):
            e[k] = sorted({*e[k], *new})
    e.update((k, v) for k in _NEWEST if (v := getattr(ev, k)) is not None)
    if ev.pointer is not None:
        e["pointer"] = ev.pointer.model_dump()
    e["learned"] = sorted({*e["learned"], *(f"{k}={str(v).lower()}" for k in _LEARNED
                                             if (v := getattr(ev, k)) is not None and v != "unknown")})
    e["last_updated"] = ts
    return f"inventory {ev.asset}: {e['cls']}{' live' if e.get('live') else ''}"


class Firsts:
    """The view of `first_records`."""
    __slots__ = ("_ask",)

    def __init__(self, ask: PR.Ask) -> None:
        self._ask = ask

    def after(self, at: int) -> list[tuple[str, int, str, str]]:
        """(host, position, run, row) of the first record of each host first recorded after position `at`: the pipeline
        whose run left it and the row it was recorded for, "" for none."""
        return self._ask(lambda conn: list(map(tuple, conn.execute(
            "SELECT host, seq, run, scope_item FROM p_first_records WHERE seq > ?", (at,)))))

    def who(self, hosts: Collection[str]) -> dict[str, tuple[str, str]]:
        """Each of `hosts` with a first record -> the pipeline whose run left it ("": none), and its actor."""
        return self._ask(lambda conn: {host: (run, actor) for host, run, actor in conn.execute(
            "SELECT host, run, actor FROM p_first_records WHERE host IN (SELECT value FROM json_each(?))", (json.dumps(sorted(hosts)),))})


def _first(seq: int, ev: M.InventoryUpsert | M.MapUpsertHost) -> tuple[str, int, str, str, str] | None:
    """The row of the host record `ev` at `seq` is of, should it be the first; None for a name of the map."""
    host = IV.host(ev.asset) if isinstance(ev, M.InventoryUpsert) else address_key(ev.host)
    return None if host is None else (host, seq, ev.run or "", ev.scope_item or "", ev.actor)


_FIRST_KINDS = ("inventory.upsert", "map.upsert_host")


def _firsts_rows(conn: sqlite3.Connection) -> PR.Rows:
    held: dict[str, tuple] = {}
    for e in db.events(conn, kinds=_FIRST_KINDS):
        if (row := _first(e["seq"], M.parse_recorded(e))) is not None:
            held.setdefault(row[0], row)
    return {"p_first_records": list(held.values())}


def _firsts_update(conn: sqlite3.Connection, d: PR.Delta) -> None:
    if (row := _first(d.seq, d.ev)) is not None:
        conn.execute("INSERT OR IGNORE INTO p_first_records VALUES (?, ?, ?, ?, ?)", row)


PR.table(IV.FIRSTS, reads=(), kinds=_FIRST_KINDS, version=2,
         ddl=(("CREATE TABLE IF NOT EXISTS p_first_records(host TEXT PRIMARY KEY, seq INTEGER NOT NULL, run TEXT NOT NULL, "
               "scope_item TEXT NOT NULL, actor TEXT NOT NULL) WITHOUT ROWID"),),
         tables=(("p_first_records", "host"),), rows=_firsts_rows, update=_firsts_update, view=Firsts)


class Readings:
    """The view of `readings`."""
    __slots__ = ("_ask",)

    def __init__(self, ask: PR.Ask) -> None:
        self._ask = ask

    def all(self) -> dict[str, IV.Reading]:
        """Host -> its newest reading, of every host that has one."""
        return self._ask(lambda conn: {host: IV.Reading(*said) for host, *said in conn.execute(
            "SELECT host, seq, says, worker FROM p_readings")})


def _reading(seq: int, ev: M.InventoryUpsert) -> tuple[str, int, str, str] | None:
    return None if ev.read is None else (IV.host(ev.asset), seq, ev.read, ev.actor)


def _readings_rows(conn: sqlite3.Connection) -> PR.Rows:
    held = {row[0]: row for e in db.events(conn, kinds=("inventory.upsert",))
            if (row := _reading(e["seq"], M.parse_recorded(e))) is not None}
    return {"p_readings": list(held.values())}


def _readings_update(conn: sqlite3.Connection, d: PR.Delta) -> None:
    if (row := _reading(d.seq, d.ev)) is not None:
        conn.execute("INSERT OR REPLACE INTO p_readings VALUES (?, ?, ?, ?)", row)


PR.table(IV.READINGS, reads=(), kinds=("inventory.upsert",), version=1,
         ddl=(("CREATE TABLE IF NOT EXISTS p_readings(host TEXT PRIMARY KEY, seq INTEGER NOT NULL, says TEXT NOT NULL, "
               "worker TEXT NOT NULL) WITHOUT ROWID"),),
         tables=(("p_readings", "host"),), rows=_readings_rows, update=_readings_update, view=Readings)
