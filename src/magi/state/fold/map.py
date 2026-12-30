"""The folds of the map: hosts and components, created on first sight, with their ports, names, tags and
facts. Admission refuses a malformed spec; a recorded event folds what parses.

A host's names only grow, except by the coordinator's `drop_hostnames`. What a scanner guessed fills a blank
and replaces nothing. An address is recorded in one spelling (`address_key`), so it has one map host.

Three projections derive from the hosts: `HOST_NAMES`, which hosts a name names, the same relation as
`rows.hosts_naming`; `HOST_PLACE`, what each host's facts say of its place in the network; and `CVES`, which
worker session recorded a CVE fact, which the map's own fact does not say."""
from __future__ import annotations

import json
import sqlite3
from collections.abc import Callable, Collection
from typing import Any

from magi.addresses import address_key, hostname

from .. import db
from .. import environment as EN
from .. import facts as FT
from .. import models as M
from .. import placement as PL
from ..cve import CVE_ID_RE, check_cve_fact, is_cve_fact
from ..helpers import booker
from ..refusal import Refused
from ..rows import find_or_add, host_names
from . import projection as PR
from .artifacts import pointer_refusal
from .registry import admit, fold, key, normalise, worker_kind


def _host_row(mp: dict, host: str, ts: str) -> dict:
    return find_or_add(mp["hosts"], "host", host, {"hostnames": [], "scope_item": None, "tags": [], "os": None,
                                                   "ports": [], "facts": [], "notes": "", "last_updated": ts})


def _component_row(mp: dict, path: str, ts: str) -> dict:
    return find_or_add(mp.setdefault("components", []), "path", path,
                       {"language": None, "kind": None, "scope_item": None, "tags": [], "entrypoints": [],
                        "facts": [], "notes": "", "last_updated": ts})


def fact_row(spec: str, source: str | None, confidence: str) -> dict:
    """Parse `what=value[|method]` into a fact row without its timestamp. The first `=` ends `what`, and the
    first `|` after it starts `method`."""
    what, _, rest = spec.partition("=")
    value, _, method = rest.partition("|")
    if not what.strip():
        raise Refused(f"bad fact {spec!r}: expected what=value[|method]")
    return {"what": what.strip(), "value": value, "method": method or "reported",
            "confidence": confidence, "source": source or ""}


def port_parts(spec: str | M.PortSpec) -> tuple[int, str, str | None, list[str]]:
    """Parse `PORT[/proto][:service[:product[:version[:notes]]]]` or a PortSpec into (port, proto, state, the
    four texts). The text form gives no state: None leaves the port's as it is, open on first sight."""
    if isinstance(spec, M.PortSpec):
        return spec.port, spec.proto, spec.state, [spec.service or "", spec.product or "", spec.version or "",
                                                   spec.notes or ""]
    parts = (spec.split(":") + [""] * 5)[:5]
    pp = parts[0].strip().split("/")
    if len(pp) == 2 and not pp[0].isdigit() and pp[1].isdigit():
        pp = [pp[1], pp[0]]                      # tolerate "tcp/443"
    try:
        port = int(pp[0])
    except ValueError:
        raise Refused(f"bad port {spec!r}: expected PORT[/proto][:service[:product[:version[:notes]]]] "
                      "e.g. '443/tcp:https:nginx:1.24', or a {port, proto, state, service, product, version} "
                      "object") from None
    if len(pp) > 1 and " " in pp[1]:
        raise Refused(f"bad port {spec!r}: a filtered/closed port is the object form "
                      "{port, proto, state: filtered|closed}; notes go after a colon")
    if not 0 <= port <= 65535:
        raise Refused(f"bad port {spec!r}: {port} out of range 0-65535")
    proto = pp[1] if len(pp) > 1 else "tcp"
    if proto not in ("tcp", "udp", "sctp"):
        raise Refused(f"bad port {spec!r}: proto must be tcp|udp|sctp")
    return port, proto, None, parts[1:]


def _entrypoint(spec: str) -> list[str]:
    """Parse `NAME[|file:line[|auth[|notes]]]` into [name, ref, auth, notes]."""
    parts = [x.strip() for x in (spec.split("|") + [""] * 4)[:4]]
    if not parts[0]:
        raise Refused(f"bad entrypoint {spec!r}: expected NAME[|file:line[|auth[|notes]]]")
    return parts


def _parsed(parse, specs) -> list:
    """The specs `parse` accepts: a recorded event folds what it can."""
    out = []
    for spec in specs:
        try:
            out.append(parse(spec))
        except Refused:
            continue
    return out


def _spec(f) -> str:
    return f if isinstance(f, str) else f.spec()     # a FactSpec stays one only to carry its pointer


def fact_rows(ev: M.MapUpsertHost | M.MapUpsertComponent) -> list[dict]:
    """The rows of a record's facts that parse, each with its `pointer` (an artifact and a place in it) when
    it has one."""
    out = []
    for f in ev.facts:
        try:
            row = fact_row(_spec(f), ev.source, ev.confidence)
        except Refused:
            continue
        if not isinstance(f, str) and f.pointer is not None:
            row["pointer"] = f.pointer.model_dump()
        out.append(row)
    return out


_PORT_COLS = ("service", "product", "version", "notes")
_PORT_BLANK = {"state": "open", "service": None, "product": None, "version": None, "notes": ""}


def _sub_row(rows: list[dict], key: dict, blank: dict, parts: dict,
             ev: M.MapUpsertHost | M.MapUpsertComponent) -> None:
    """Lay the non-empty values of `parts` over the port or entrypoint of `rows` that matches `key`, created
    on first sight. A record with no `source` leaves the row's."""
    row = next((r for r in rows if all(r[k] == v for k, v in key.items())), None)
    if row is None:
        row = {**key, **blank, "source": ev.source or "", "confidence": ev.confidence}
        rows.append(row)
    row.update((col, val) for col, val in parts.items() if val)
    row["source"] = ev.source or row["source"]
    row["confidence"] = ev.confidence


def _raw_method(f) -> str | None:
    """The method as the spec wrote it, None when it wrote none (`fact_row` fills in a default)."""
    if isinstance(f, str):
        _, bar, method = f.partition("|")
        return method if bar else None
    return f.method


def _admit_facts(st: dict, ev: M.MapUpsertHost | M.MapUpsertComponent) -> None:
    """Refuse a fact that does not parse, breaks the shape its name asks for, or points to no recorded
    artifact. A CVE fact's advisory URL is the record's `source`."""
    for f in ev.facts:
        if not isinstance(f, str) and (why := pointer_refusal(st, f.pointer)) is not None:
            raise Refused(why)
        row = fact_row(_spec(f), ev.source, ev.confidence)
        if is_cve_fact(row["what"]):
            check_cve_fact(row["what"], row["value"], ev.source)
        elif EN.is_object_fact(row["what"]):
            EN.check_fact(row["what"], row["value"])
        else:
            FT.check(row["what"], row["value"], _raw_method(f))


def _renamed(spec: str | M.FactSpec) -> str | M.FactSpec:
    """`spec` with its fact name in the canonical form (`facts.name`)."""
    if isinstance(spec, M.FactSpec):
        named = FT.name(spec.what)
        return spec if named == spec.what else spec.model_copy(update={"what": named})
    what, sep, rest = spec.partition("=")
    if not sep:
        return spec
    named = FT.name(what.strip())
    return spec if named == what else f"{named}={rest}"


def _renamed_facts(facts: list[str | M.FactSpec]) -> list[str | M.FactSpec]:
    return [_renamed(f) for f in facts]


def host_facts(kind: str, *, target: str, fields: Callable[[Any], None] | None = None) -> None:
    """Register `kind` as facts about a host: every helper role records it, a handler about its own row, and a
    vhost row's handler also about the row owning the address it shares."""
    worker_kind(kind, target=target, helpers=M.HELPER_ROLES, shared_address=True, fields=fields)


def _no_drop_hostnames(ev: M.MapUpsertHost) -> None:
    if ev.drop_hostnames:
        raise Refused(f"drop_hostnames is the coordinator's — {ev.actor} records the names a host has; a name that "
                      "is not on it goes in your hand-back")


host_facts("map.upsert_host", target="scope_item", fields=_no_drop_hostnames)


@normalise("map.upsert_host")
def _map_host_key(st, mp, ev: M.MapUpsertHost) -> M.MapUpsertHost:
    addr = address_key(ev.host)
    update = {}
    if addr is not None and addr != ev.host:
        update["host"] = addr
    if (renamed := _renamed_facts(ev.facts)) != ev.facts:
        update["facts"] = renamed
    return ev.model_copy(update=update) if update else ev


@admit("map.upsert_host")
def _map_host_admit(st, mp, ev: M.MapUpsertHost) -> None:
    for p in ev.ports:
        port_parts(p)
    _admit_facts(st, ev)


@fold("map.upsert_host", hosts=key("host"))
def _map_host(st, mp, ev: M.MapUpsertHost, ts: str) -> str:
    h = _host_row(mp, ev.host, ts)
    if ev.hostnames:
        h["hostnames"] = sorted(set(h["hostnames"]) | set(ev.hostnames))
    if ev.drop_hostnames:
        drop = {hostname(n) for n in ev.drop_hostnames}
        h["hostnames"] = [n for n in h["hostnames"] if hostname(n) not in drop]
    if ev.tags:
        h["tags"] = sorted(set(h["tags"]) | set(ev.tags))
    if ev.os:
        h["os"] = ev.os
    if ev.scope_item:
        h["scope_item"] = ev.scope_item
    if ev.note:
        h["notes"] = ev.note
    for port, proto, state, parts in _parsed(port_parts, ev.ports):
        _sub_row(h["ports"], {"port": port, "proto": proto}, _PORT_BLANK,
                 {"state": state, **dict(zip(_PORT_COLS, parts))}, ev)
    if ev.guessed:
        h["os"] = h["os"] or ev.guessed.get("os")
        for p in h["ports"]:
            p["service"] = p["service"] or ev.guessed.get(f"{p['port']}/{p['proto']}")
    h["facts"].extend({**x, "timestamp": ts} for x in fact_rows(ev))
    h["last_updated"] = ts
    return f"map {ev.host}: ports={len(h['ports'])} facts={len(h['facts'])}"


host_facts("map.upsert_component", target="scope_item")


@normalise("map.upsert_component")
def _map_component_facts(st, mp, ev: M.MapUpsertComponent) -> M.MapUpsertComponent:
    renamed = _renamed_facts(ev.facts)
    return ev if renamed == ev.facts else ev.model_copy(update={"facts": renamed})


@admit("map.upsert_component")
def _map_component_admit(st, mp, ev: M.MapUpsertComponent) -> None:
    for spec in ev.entrypoints:
        _entrypoint(spec)
    _admit_facts(st, ev)


@fold("map.upsert_component", components=key("component"))
def _map_component(st, mp, ev: M.MapUpsertComponent, ts: str) -> str:
    c = _component_row(mp, ev.component, ts)
    if ev.tags:
        c["tags"] = sorted(set(c["tags"]) | set(ev.tags))
    if ev.language:
        c["language"] = ev.language
    if ev.component_kind:
        c["kind"] = ev.component_kind
    if ev.scope_item:
        c["scope_item"] = ev.scope_item
    if ev.note:
        c["notes"] = ev.note
    for name, ref, auth, notes in _parsed(_entrypoint, ev.entrypoints):
        _sub_row(c["entrypoints"], {"name": name}, {"ref": "", "auth": None, "notes": ""},
                 {"ref": ref, "auth": auth, "notes": notes}, ev)
    c["facts"].extend({**x, "timestamp": ts} for x in fact_rows(ev))
    c["last_updated"] = ts
    return f"map component {ev.component}: entrypoints={len(c['entrypoints'])} facts={len(c['facts'])}"


HOST_NAMES = "host_names"


class HostNames:
    """The view of `HOST_NAMES`: the keys of the map hosts a name names, in key order. Names are given
    normalised (`magi.addresses.hostname`)."""
    __slots__ = ("_ask",)

    def __init__(self, ask: PR.Ask) -> None:
        self._ask = ask

    def keys(self, names: Collection[str]) -> list[str]:
        """The hosts that any of `names` names."""
        if not names:
            return []
        wanted = json.dumps(sorted(set(names)))
        return self._ask(lambda conn: [r[0] for r in conn.execute(
            "SELECT DISTINCT host FROM host_names WHERE name IN (SELECT value FROM json_each(?)) ORDER BY host",
            (wanted,))])

    def named(self, names: Collection[str]) -> dict[str, list[str]]:
        """Each of `names` that names a host -> the hosts it names."""
        if not names:
            return {}
        wanted = json.dumps(sorted(set(names)))
        out: dict[str, list[str]] = {}
        for n, h in self._ask(lambda conn: conn.execute(
                "SELECT name, host FROM host_names WHERE name IN (SELECT value FROM json_each(?)) ORDER BY name, host",
                (wanted,)).fetchall()):
            out.setdefault(n, []).append(h)
        return out


def _names(h: dict) -> set[str]:
    return {n for n in host_names(h) if n}


def _host_names_rows(conn: sqlite3.Connection) -> PR.Rows:
    return {HOST_NAMES: [(n, h["host"]) for h in db.select(conn, db.HOSTS, lists=False) for n in _names(h)]}


def _host_names_update(conn: sqlite3.Connection, d: PR.Delta) -> None:
    """Replace the names of every host the event touched. One that was removed is in `before` alone."""
    hosts = d.after.get(db.HOSTS, {})
    conn.executemany("DELETE FROM host_names WHERE host = ?",
                     [(k,) for k in d.before.get(db.HOSTS, {}).keys() | hosts.keys()])
    conn.executemany("INSERT INTO host_names(name, host) VALUES (?, ?)",
                     [(n, r["host"]) for r in hosts.values() for n in _names(r)])


# a change to `rows.host_names`, `magi.addresses.hostname` or `tracks.hostkey` changes the rows a ledger
# gives, and bumps `version`
PR.table(HOST_NAMES, reads=(db.HOSTS,), before=(db.HOSTS,), version=1,
         ddl=(("CREATE TABLE IF NOT EXISTS host_names(name TEXT NOT NULL, host TEXT NOT NULL, PRIMARY KEY(name, host)) "
               "WITHOUT ROWID"),
              "CREATE INDEX IF NOT EXISTS host_names_host ON host_names(host)"),
         tables=((HOST_NAMES, "name, host"),), rows=_host_names_rows, update=_host_names_update, view=HostNames)


HOST_PLACE = "host_place"


class HostPlace:
    """The view of `HOST_PLACE`: the addresses each host's facts name as its own, and the pod's ends of the
    routes they record, for the whole map or for some hosts and addresses."""
    __slots__ = ("_ask",)

    def __init__(self, ask: PR.Ask) -> None:
        self._ask = ask

    def inputs(self) -> tuple[dict[str, list[str]], frozenset[str]]:
        """(host -> its own addresses, a host with none absent; the pod's side of every recorded route)."""
        def read(conn: sqlite3.Connection) -> tuple[dict[str, list[str]], frozenset[str]]:
            own: dict[str, list[str]] = {}
            routes: set[str] = set()
            for host, addrs, ends in conn.execute("SELECT host, own, routes FROM p_host_place ORDER BY host"):
                if addrs != "[]":
                    own[host] = json.loads(addrs)
                if ends != "[]":
                    routes.update(json.loads(ends))
            return own, frozenset(routes)
        return self._ask(read)

    def own_of(self, hosts: Collection[str]) -> dict[str, list[str]]:
        """Host -> its own addresses in fact order, for those of `hosts` (map keys) that have any."""
        if not hosts:
            return {}
        wanted = json.dumps(sorted(set(hosts)))
        return {host: json.loads(addrs) for host, addrs in self._ask(lambda conn: conn.execute(
            "SELECT host, own FROM p_host_place WHERE host IN (SELECT value FROM json_each(?)) AND own != '[]'",
            (wanted,)).fetchall())}

    def owning(self, addresses: Collection[str]) -> list[str]:
        """The map hosts whose facts name one of `addresses` as their own, by key."""
        return self._ends(addresses, "own", "host")

    def ends(self, addresses: Collection[str]) -> list[str]:
        """Those of `addresses` that are the pod's side of a route the map records."""
        return self._ends(addresses, "route", "address")

    def _ends(self, addresses: Collection[str], kind: str, column: str) -> list[str]:
        if not addresses:
            return []
        wanted = json.dumps(sorted(set(addresses)))
        return self._ask(lambda conn: [r[0] for r in conn.execute(
            f"SELECT DISTINCT {column} FROM p_host_place_ends "
            "WHERE kind = ? AND address IN (SELECT value FROM json_each(?)) ORDER BY 1", (kind, wanted))])


def _place(h: dict) -> tuple[list[str], list[str]]:
    """The own addresses and the route ends that map host `h`'s facts give."""
    return PL.own_addresses(h), PL.route_ends(h)


def _place_row(host: str, own: list[str], ends: list[str]) -> tuple:
    return host, json.dumps(own), json.dumps(ends)


def _ends_rows(host: str, own: list[str], ends: list[str]) -> list[tuple]:
    return [*((a, "own", host) for a in own), *((a, "route", host) for a in ends)]


def _place_rows(conn: sqlite3.Connection) -> PR.Rows:
    place: list[tuple] = []
    ends: list[tuple] = []
    for h in db.select(conn, db.HOSTS):
        if any(got := _place(h)):
            place.append(_place_row(h["host"], *got))
            ends += _ends_rows(h["host"], *got)
    return {"p_host_place": place, "p_host_place_ends": ends}


def _place_update(conn: sqlite3.Connection, d: PR.Delta) -> None:
    """Replace the rows of every host the event touched, a removed one losing its. A host whose facts gave
    nothing before the event holds no row in the ends table, so nothing is deleted there."""
    hosts, was = d.after.get(db.HOSTS, {}), d.before.get(db.HOSTS, {})
    conn.executemany("DELETE FROM p_host_place WHERE host = ?", [(k,) for k in was.keys() | hosts.keys()])
    conn.executemany("DELETE FROM p_host_place_ends WHERE host = ?", [(k,) for k, h in was.items() if any(_place(h))])
    now = {k: got for k, h in hosts.items() if any(got := _place(h))}
    conn.executemany("INSERT INTO p_host_place(host, own, routes) VALUES (?, ?, ?)",
                     [_place_row(k, *got) for k, got in now.items()])
    conn.executemany("INSERT INTO p_host_place_ends(address, kind, host) VALUES (?, ?, ?)",
                     [row for k, got in now.items() for row in _ends_rows(k, *got)])


# a change to `placement.own_addresses`, `placement.route_ends` or what they read changes the rows a ledger
# gives, and bumps `version`
PR.table(HOST_PLACE, reads=(db.HOSTS,), before=(db.HOSTS,), uses=(HOST_NAMES,), version=2,
         ddl=(("CREATE TABLE IF NOT EXISTS p_host_place(host TEXT PRIMARY KEY, own TEXT NOT NULL, "
               "routes TEXT NOT NULL) WITHOUT ROWID"),
              ("CREATE TABLE IF NOT EXISTS p_host_place_ends(address TEXT NOT NULL, kind TEXT NOT NULL, "
               "host TEXT NOT NULL, PRIMARY KEY(address, kind, host)) WITHOUT ROWID"),
              "CREATE INDEX IF NOT EXISTS p_host_place_ends_host ON p_host_place_ends(host)"),
         tables=(("p_host_place", "host"), ("p_host_place_ends", "address, kind, host")), rows=_place_rows,
         update=_place_update, view=HostPlace)


CVES = "cves"


class Cves:
    """The view of `CVES`: the CVE facts that workers' sessions recorded on hosts. The coordinator's are left
    out."""
    __slots__ = ("_ask",)

    def __init__(self, ask: PR.Ask) -> None:
        self._ask = ask

    def by_session(self, sessions: Collection[str]) -> dict[str, list[dict]]:
        """Worker id -> the CVE facts it recorded, oldest first, for those of `sessions` that recorded any."""
        if not sessions:
            return {}
        wanted = json.dumps(sorted(set(sessions)))
        out: dict[str, list[dict]] = {}
        for worker, *fact in self._ask(lambda conn: conn.execute(
                "SELECT worker, host, cve, value, method, source, confidence FROM p_cves "
                "WHERE worker IN (SELECT value FROM json_each(?)) ORDER BY seq, n", (wanted,)).fetchall()):
            out.setdefault(worker, []).append(
                dict(zip(("host", "what", "value", "method", "source", "confidence"), fact)))
        return out

    def beside(self, sessions: Collection[str]) -> dict[str, set[str]]:
        """Host -> the CVEs that sessions other than `sessions` recorded on it."""
        out: dict[str, set[str]] = {}
        for host, cve in self._ask(lambda conn: conn.execute(
                "SELECT DISTINCT host, cve FROM p_cves WHERE worker NOT IN (SELECT value FROM json_each(?))",
                (json.dumps(sorted(set(sessions))),)).fetchall()):
            out.setdefault(host, set()).add(cve)
        return out


def _cve_rows(seq: int, ev: M.MapUpsertHost) -> list[tuple]:
    """The rows of `p_cves` that `ev` gives: none unless a worker recorded it."""
    if not ev.actor.startswith("worker:"):
        return []
    return [(seq, n, booker(ev.actor), ev.host, f["what"], f["value"], f["method"], f["source"], f["confidence"])
            for n, f in enumerate(fact_rows(ev)) if CVE_ID_RE.fullmatch(f["what"])]


def _cves_rows(conn: sqlite3.Connection) -> PR.Rows:
    return {"p_cves": [r for e in db.events(conn, kinds=("map.upsert_host",))
                       for r in _cve_rows(e["seq"], M.parse_recorded(e))]}


def _cves_update(conn: sqlite3.Connection, d: PR.Delta) -> None:
    if rows := _cve_rows(d.seq, d.ev):
        conn.executemany("INSERT INTO p_cves VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", rows)


# a change to `fact_rows` or `cve.CVE_ID_RE` changes the rows a ledger's events give, and bumps `version`
PR.table(CVES, reads=(), kinds=("map.upsert_host",), version=1,
         ddl=(("CREATE TABLE IF NOT EXISTS p_cves(seq INTEGER NOT NULL, n INTEGER NOT NULL, worker TEXT NOT NULL, "
               "host TEXT NOT NULL, cve TEXT NOT NULL, value TEXT NOT NULL, method TEXT NOT NULL, "
               "source TEXT NOT NULL, confidence TEXT NOT NULL, PRIMARY KEY(seq, n)) WITHOUT ROWID"),
              "CREATE INDEX IF NOT EXISTS p_cves_worker ON p_cves(worker)"),
         tables=(("p_cves", "seq, n"),), rows=_cves_rows, update=_cves_update, view=Cves)
