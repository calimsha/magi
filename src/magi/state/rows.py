"""Which coverage row a name belongs to, which records of the map are a row's, and the keyed lookup of a section's rows.

Names compare normalised (`magi.addresses.hostname`). A row's own names are its scope item, its host row's scope item
and its host key; it goes by the key and the listed names of each of its map hosts too. A map host is a row's when one
of the row's own names is its key, a name it lists, the row it was recorded for or that row's host key. A map component
is a row's when its path or the row it was recorded for is that row or its host row. So a track shares the hosts and
the components of its host row.

`Names` decides which row a host belongs to; docs/architecture/ledger.md (Row names) gives the order. Within one clause
of it the ledger's order decides.

A container row stands for every host its scope entry covers and is no host itself: a network of more than one address,
a `*.x` domain, the row of the hosts scope.in names (HOSTS), and the row of a `domain` entry under its bare name."""
from __future__ import annotations

import copy
import posixpath
import re
from collections.abc import Callable, Collection, Hashable, Iterable, Iterator, Mapping
from functools import lru_cache
from typing import Any, Final, Protocol

from magi.addresses import address_key, hostname, network
from magi.addresses import host_of as host_named

from . import placement as PL
from .frozen import FrozenList, rows_by
from .tracks import LIVE, handler_host, host_of, hostkey, hostless, is_repo, is_track, row_kind


def find(rows: Iterable[dict], key: str, val: object, *, casefold: bool = False) -> dict | None:
    """The row of `rows` whose `key` is `val`, in any case with `casefold`."""
    if casefold:
        low = str(val).lower()
        return next((r for r in rows if str(r.get(key)).lower() == low), None)
    if type(rows) is FrozenList:
        return next(iter(rows_by(rows, key, val)), None)
    return next((r for r in rows if r.get(key) == val), None)


def find_or_add(rows: list[dict], key: str, val: object, create: dict, *, casefold: bool = False) -> dict:
    """The row of `rows` keyed `val`, appended as `create` when there is none."""
    r = find(rows, key, val, casefold=casefold)
    if r is None:
        r = {key: val, **create}
        rows.append(r)
    return r


_WORKSPACE = "/workspace"     # the pod directory every pod key is relative to


def pod_key(path: str) -> str | None:
    """A pod path as one key however it is spelled: relative to /workspace and normalised. None when it names nothing
    inside the workspace."""
    p = posixpath.normpath(path.strip() or ".")
    if p.startswith("/"):
        if not p.startswith(_WORKSPACE + "/"):
            return None
        p = p[len(_WORKSPACE) + 1:]
    return None if p in (".", "..") or p.startswith("../") else p


def pod_path(key: str) -> str:
    return f"{_WORKSPACE}/{key}"


def ident(path: str) -> str:
    """What a draft or an artifact identifies a finding by: its pod key, else the text as recorded."""
    return pod_key(path) or path.strip()


@lru_cache(maxsize=4096)
def names_of(si: str) -> frozenset[str]:
    """The names row `si` goes by itself, as recorded."""
    return frozenset({si, host_of(si), hostkey(si)})


NOTES_DIR = "handlers"       # of the workspace


def file_stems(si: str) -> tuple[str, ...]:
    """What the name of a pod file of row `si` starts with (`<scope-item>-<what>.md`): the scope item as it is, and with
    `_` for `/` and `:`."""
    return tuple(dict.fromkeys((si, si.replace("/", "_").replace(":", "_"))))


def notes_files(si: str) -> tuple[str, ...]:
    """The pod keys row `si`'s notes file may have. The last is the one a reader is shown."""
    return tuple(f"{NOTES_DIR}/{stem}-notes.md" for stem in file_stems(si) if "/" not in stem)


@lru_cache(maxsize=4096)
def _own(si: str) -> frozenset[str]:
    """`names_of`, normalised."""
    return frozenset(hostname(n) for n in names_of(si))


def listed(h: Mapping) -> list[str]:
    """The hostnames that map host `h`, or a `map.upsert_host`, lists, normalised."""
    return [hostname(n) for n in h.get("hostnames") or []]


def called(h: Mapping) -> list[str]:
    """What map host `h` is called, normalised: its key, then the names it lists. Unlike `host_names`, not the row it
    was recorded for."""
    return list(dict.fromkeys((hostname(h["host"]), *listed(h))))


def host_names(h: Mapping) -> Iterator[str]:
    """What map host `h` names its rows by, normalised. The projection `host_names` (`fold/map.py`) keeps them, and
    `hosts_naming` finds a host by them."""
    yield hostname(h.get("host") or "")
    if sc := h.get("scope_item"):
        yield hostname(sc)
        yield hostname(hostkey(sc))
    yield from listed(h)


def is_map_host(h: Mapping, si: str) -> bool:
    return not _own(si).isdisjoint(host_names(h))


def _host_row(st: Mapping, si: str) -> str:
    """The host row of `si`. The scope is asked first: a repository whose name holds a `#` is no track."""
    host = host_of(si)
    return si if host != si and is_repo(st, si) else host


def is_component(st: Mapping, c: Mapping, si: str) -> bool:
    rec = c.get("scope_item")
    return not {si, _host_row(st, si)}.isdisjoint({c.get("path"), rec, _host_row(st, rec) if rec else None})


class MapTables(Protocol):
    """The hosts and the components of the map, asked of the ledger's tables."""
    def hosts(self) -> list[dict]: ...
    def components(self) -> list[dict]: ...
    def whole(self) -> tuple[list[dict], list[dict]]: ...
    def counts(self) -> tuple[int, int]: ...
    def hosts_naming(self, names: frozenset[str], *, lists: bool, limit: int | None) -> list[dict]: ...
    def named(self, names: frozenset[str]) -> dict[str, list[str]]: ...
    def components_keyed(self, paths: frozenset[str]) -> list[dict]: ...
    def page(self, name: str, offset: int, limit: int) -> list[dict]: ...
    def hostnames(self) -> dict[str, list[str]]: ...
    def hosts_open(self, port: int | None, service: str) -> set[str]: ...
    def fact_values(self, what: str, hosts: Collection[str] | None) -> list[tuple[str, str]]: ...
    def kept(self, name: str, of: Hashable, build: Callable[[], Any], reads: frozenset[str] = ...) -> Any: ...
    def placement(self, st: Mapping) -> PL.Placement: ...
    def placement_around(self, st: Mapping, seeds: frozenset[str], limit: int | None) -> PL.Placement | None: ...
    def scanned(self, question: Callable[[Any], Any]) -> Any: ...
    def access(self, question: Callable[[Any], Any]) -> Any: ...
    def footholds(self, question: Callable[[Any], Any]) -> Any: ...
    def derived(self, creds: Collection[str]) -> dict[str, str]: ...


class MapView(Mapping[str, Any]):
    """A snapshot's map. It does not hold the hosts and components: the readers below ask `tables` for them, at the
    ledger as it stands when asked. A plain dict, such as the working map of a write, holds its own."""
    __slots__ = ("_sections", "tables")

    def __init__(self, sections: dict[str, Any], tables: MapTables) -> None:
        self._sections = sections
        self.tables = tables

    def __getitem__(self, name: str) -> Any:
        return self._sections[name]

    def __iter__(self) -> Iterator[str]:
        return iter(self._sections)

    def __len__(self) -> int:
        return len(self._sections)

    def __deepcopy__(self, memo: dict[int, Any]) -> MapView:
        """A copy of the sections, over the same tables."""
        return MapView(copy.deepcopy(self._sections, memo), self.tables)


def hosts(mp: Mapping) -> list[dict]:
    """Every map host, in map order. `hosts_of` and `hosts_naming` read less."""
    return mp.tables.hosts() if isinstance(mp, MapView) else mp.get("hosts") or []


def components(mp: Mapping) -> list[dict]:
    return mp.tables.components() if isinstance(mp, MapView) else mp.get("components") or []


def fact_values(mp: MapView, what: str, hosts_: Collection[str] | None = None) -> list[tuple[str, str]]:
    """(host, value) of each fact recorded under `what`, a name of `facts.READ`, without reading a host. No `hosts_`
    asks for every host."""
    return mp.tables.fact_values(what, hosts_)


def map_counts(mp: Mapping) -> tuple[int, int]:
    return mp.tables.counts() if isinstance(mp, MapView) else (len(hosts(mp)), len(components(mp)))


def map_page(mp: Mapping, name: str, *, offset: int, limit: int) -> list[dict]:
    """A page of the map's `hosts` or `components` (`name`), in map order."""
    if isinstance(mp, MapView):
        return mp.tables.page(name, offset, limit)
    return (hosts(mp) if name == "hosts" else components(mp))[offset:offset + limit]


def port_open(p: Mapping, port: int | None, service: str) -> bool:
    """Whether `p` is open and passes the filters given: its number, and a lower-case text in its service or product."""
    return (p.get("state") == "open" and (port is None or p.get("port") == port)
            and (not service or service in f"{p.get('service') or ''} {p.get('product') or ''}".lower()))


def open_ports(hosts_: Iterable[Mapping]) -> list[Mapping]:
    return [p for h in hosts_ for p in h.get("ports") or () if p.get("state", "open") == "open"]


def port_name(p: Mapping) -> str:
    return f"{p['port']}/{p.get('proto') or 'tcp'}"


def port_key(si: str, h: Mapping, p: Mapping) -> str:
    """The key of a step of row `si` about port `p` of map host `h`: its `port_name`, after the address of `h` where that is
    one the row's host holds (`machine`)."""
    if is_map_host(h, si):
        return port_name(p)
    return f"[{h['host']}]:{port_name(p)}" if ":" in h["host"] else f"{h['host']}:{port_name(p)}"


def port_at(key: str) -> tuple[str | None, str]:
    """(the held address, None for the row's own host; the port's name) of a `port_key`."""
    at, _, name = key.rpartition(":")
    return at.strip("[]") or None, name


_PORT_WORD = re.compile(r"(?<![\w.])(\d+)(?:/(?:tcp|udp))?(?![\w.])")


def ports_in(si: str, hosts_: Iterable[Mapping], site: str) -> set[str]:
    """The open ports of `hosts_`, those of row `si`'s `machine`, whose number stands as a word in `site`, where a record
    says it is, each by its `port_key`: of the held address that `site` names, else of the row's own host. A path names
    none."""
    named = set() if site.startswith("/") else set(_PORT_WORD.findall(site))
    if not named:
        return set()
    at = host_named(site)
    own = [h for h in hosts_ if is_map_host(h, si)]
    on = [h for h in hosts_ if h["host"] == at and not is_map_host(h, si)] or own
    return {port_key(si, h, p) for h in on for p in open_ports([h]) if str(p["port"]) in named}


def hostnames(mp: Mapping) -> dict[str, list[str]]:
    return mp.tables.hostnames() if isinstance(mp, MapView) else {h["host"]: h.get("hostnames") or [] for h in hosts(mp)}


def hosts_open(mp: Mapping, port: int | None, service: str) -> set[str]:
    """The map hosts with a port that passes `port_open`."""
    if isinstance(mp, MapView):
        return mp.tables.hosts_open(port, service)
    return {h["host"] for h in hosts(mp) if any(port_open(p, port, service) for p in h.get("ports") or [])}


def hosts_naming(mp: Mapping, names: Collection[str], *, lists: bool = True, limit: int | None = None) -> list[dict]:
    """The map hosts that one of the normalised `names` names (`host_names`), in map order. A reader that needs no ports
    and facts asks with `lists` off, and a view then does not read them."""
    wanted = frozenset(names)
    if not wanted:
        return []
    if isinstance(mp, MapView):
        return mp.tables.hosts_naming(wanted, lists=lists, limit=limit)
    return [h for h in hosts(mp) if not wanted.isdisjoint(host_names(h))][:limit]


def hosts_of(mp: Mapping, si: str, *, lists: bool = True, limit: int | None = None) -> list[dict]:
    """The map hosts that row `si` names, in map order. `machine` adds those of the addresses they hold."""
    return hosts_naming(mp, _own(si), lists=lists, limit=limit)


def hosts_of_rows(mp: Mapping, rows: Collection[str], *, lists: bool = True) -> dict[str, list[dict]]:
    """`hosts_of` for each of `rows`, asked in one question."""
    by_name: dict[str, list[str]] = {}
    for si in rows:
        for n in _own(si):
            by_name.setdefault(n, []).append(si)
    if isinstance(mp, MapView):
        by_name.pop("", None)       # a view's index keeps no empty name: a row's own question would find no host by it
    out: dict[str, list[dict]] = {si: [] for si in rows}
    for h in hosts_naming(mp, by_name.keys(), lists=lists):
        for si in dict.fromkeys(si for n in host_names(h) for si in by_name.get(n, ())):
            out[si].append(h)
    return out


def machine(st: Mapping, mp: Mapping, si: str, *, lists: bool = True) -> list[dict]:
    """The map hosts row `si` works: those it names (`hosts_of`), then those keyed by an address one of them holds
    (`placement.addresses`) that is no row of its own. A host held so is one of these also where it was recorded for the
    row, and is given with no row recorded, so that `is_map_host` and `port_key` tell it from the row's own."""
    return machines(st, mp, (si,), lists=lists)[si]


def machines(st: Mapping, mp: Mapping, rows: Collection[str], *, lists: bool = True) -> dict[str, list[dict]]:
    """`machine` for each of `rows`, asked in two questions at most."""
    out = hosts_of_rows(mp, rows, lists=lists)
    if not st.get(PL.ADDRESSES):
        return out
    held = {si: dict.fromkeys(a for h in found for a in PL.addresses(st, h["host"]) if a != h["host"])
            for si, found in out.items()}
    if addresses := {a for of in held.values() for a in of}:
        asked = addresses - own_names(st)
        keyed = {h["host"]: h for h in hosts_naming(mp, asked, lists=lists)}
        for si, of in held.items():
            if of:
                out[si] = [h for h in out[si] if h["host"] not in of or not _own(si).isdisjoint(called(h))]
                here = {h["host"] for h in out[si]}
                out[si] += [{**keyed[a], "scope_item": None} for a in of if a in keyed and a not in here]
    return out


def rows_with_hosts(st: Mapping, mp: Mapping, rows: Collection[str], keys: Collection[str]) -> dict[str, set[str]]:
    """Those of `rows` with a map host among `keys` in their `machine`, each with the keys of those hosts. Over a view only
    the index of the names is read."""
    wanted = frozenset(keys)
    out: dict[str, set[str]] = {}
    if not isinstance(mp, MapView):
        for si, held in machines(st, mp, rows).items():
            if here := wanted.intersection(h["host"] for h in held):
                out[si] = {*here}
        return out
    by_name: dict[str, list[str]] = {}
    for si in rows:
        for n in _own(si):
            by_name.setdefault(n, []).append(si)
    under: dict[str, set[str]] = {}         # a host -> those of `wanted` that are addresses it holds
    for a in wanted - own_names(st) if st.get(PL.ADDRESSES) else ():
        if (top := PL.holder(st, a)) is not None:
            under.setdefault(top, set()).add(a)
    for n, held in mp.tables.named(frozenset(by_name)).items():
        if here := wanted.intersection(held).union(*(under[h] for h in held if h in under)):
            for si in by_name[n]:
                out.setdefault(si, set()).update(here)
    return out


def host_keyed(mp: Mapping, host: str) -> dict | None:
    """The map host whose key is `host`, as recorded."""
    return next((h for h in hosts_naming(mp, (hostname(host),)) if h["host"] == host), None)


def components_of(st: Mapping, mp: Mapping, si: str) -> list[dict]:
    """The map components of row `si`, in map order."""
    return components_among(st, components(mp), si)


def components_among(st: Mapping, comps: Iterable[dict], si: str) -> list[dict]:
    """`components_of` over components that were read once for many rows."""
    return [x for x in comps if is_component(st, x, si)]


def components_keyed(mp: Mapping, paths: Collection[str]) -> list[dict]:
    """The map components whose `path` is one of `paths`, in map order."""
    wanted = frozenset(paths)
    if not wanted:
        return []
    if isinstance(mp, MapView):
        return mp.tables.components_keyed(wanted)
    return [x for x in components(mp) if x["path"] in wanted]


def placement(st: Mapping, mp: Mapping) -> PL.Placement:
    """What a placement pass reads of the state and the map. A plain dict's is computed from its rows and equals the
    view's, whose route ends come from the projection `host_place`."""
    return mp.tables.placement(st) if isinstance(mp, MapView) else PL.of_hosts(st, hosts(PL.whole(mp)))


def placement_around(st: Mapping, mp: Mapping, seeds: Collection[str], *, limit: int | None = None) -> PL.Placement | None:
    """What a placement pass over the map hosts keyed `seeds` reads: the placement of their component. None once that
    holds more than `limit` hosts."""
    if isinstance(mp, MapView):
        return mp.tables.placement_around(st, frozenset(seeds), limit)
    return PL.component(st, seeds, _Scan(placement(st, mp)), limit)


class _Scan:
    """The lookups of `placement.Around` over a whole placement, each a scan of it."""
    __slots__ = ("_hosts", "_whole")

    def __init__(self, whole: PL.Placement) -> None:
        self._whole = whole
        self._hosts = list(enumerate(whole.hosts))

    def keyed(self, keys: Collection[str]) -> list[tuple[int, dict]]:
        wanted = frozenset(keys)
        return [(i, h) for i, h in self._hosts if h["host"] in wanted]

    def naming(self, values: Collection[str]) -> list[tuple[int, dict]]:
        wanted = frozenset(values)
        return [(i, h) for i, h in self._hosts if not wanted.isdisjoint(called(h))]

    def called(self, h: Mapping) -> list[str]:
        return called(h)

    def ends(self, addresses: Collection[str]) -> frozenset[str]:
        return self._whole.routes & frozenset(addresses)


def materialised(mp: Mapping) -> Mapping:
    """`mp` holding its hosts and components whole, read at one head: for a reader that walks them many times. A plain
    dict is returned as it is."""
    if not isinstance(mp, MapView):
        return mp
    held_hosts, held_components = mp.tables.whole()
    return {**mp, "hosts": held_hosts, "components": held_components}


def languages(st: Mapping, mp: Mapping, si: str) -> list[str]:
    """The lower-case `language` of each map component of row `si` that names one, in map order."""
    return languages_in(components_of(st, mp, si))


def languages_in(comps: Iterable[Mapping]) -> list[str]:
    """`languages` of a row whose components are `comps`."""
    named = (str(x.get("language") or "").strip().lower() for x in comps)
    return [n for n in named if n]


def row_names(mp: Mapping, si: str) -> set[str]:
    """Every name row `si` goes by, normalised, those of its map hosts too."""
    return names_with(si, hosts_of(mp, si, lists=False))


def names_with(si: str, hosts_: Iterable[Mapping]) -> set[str]:
    """`row_names` of a row whose map hosts are `hosts_`."""
    out = set(_own(si))
    for h in hosts_:
        out |= {hostname(h["host"]), *listed(h)}
    return out


def mapped(mp: Mapping, host: str) -> str | None:
    """The key of the first map host called `host`."""
    n = hostname(host)
    return next((h["host"] for h in hosts_naming(mp, (n,), lists=False) if n in called(h)), None)


def row_named(st: Mapping, name: str) -> str | None:
    """The coverage row that has `name` among its own names, as recorded; a track is none."""
    return next((r["scope_item"] for r in st["coverage"]
                 if not is_track(r) and name in names_of(r["scope_item"])), None)


def own_names(st: Mapping) -> frozenset[str]:
    """Every name `row_named` finds a row by."""
    return frozenset(n for r in st["coverage"] if not is_track(r) for n in names_of(r["scope_item"]))


HOSTS: Final = "+hosts"       # the row of the hosts scope.in names under `admission: inventory`; no host is so written


def container(si: str) -> str | None:
    """The kind of container that the spelling of row `si` shows; a track of a container is none."""
    if si == HOSTS:
        return "hosts"
    if si.startswith("*."):
        return "domain" if "." in si[2:] and host_of(si) == si else None
    net = network(si)
    return "cidr" if net is not None and net.num_addresses > 1 else None


def container_kind(st: Mapping, si: str) -> str | None:
    """`container`, and `domain` for the row of a scope.in entry `domain x`, which covers what `*.x` covers. A track of
    a container is none: ask for its host row (`tracks.host_of`)."""
    if (kind := container(si)) is not None:
        return kind
    name = hostname(si)
    return "domain" if any(x["section"] == "in" and hostname(x["value"]) == name
                           for x in rows_by(st.get("scope") or [], "kind", "domain")) else None


def takes_scout(st: Mapping, si: str) -> bool:
    """Whether a scout works row `si`: a container, a repository before its audit, or a picked host."""
    return container_kind(st, si) is not None or is_repo(st, si) or hostless(st, si)


def own_host(st: Mapping, si: str) -> str | None:
    """The one host that row `si` is on, as hosts compare; None for a repository's row and a container's."""
    row = host_of(si)
    return hostkey(row) if row_kind(st, row) == LIVE and container_kind(st, row) is None else None


def on_addresses(st: Mapping, mp: Mapping, host: str) -> tuple[str, ...]:
    """The addresses that `host`, a row or a host as a record names it, is on: an address is itself, and no map is read. A
    name is on those of the map hosts called by it: the key where that is an address, else each one recorded of it."""
    if (at := address_key(hostkey(host_of(host)))) is not None:
        return (at,)
    if not (name := own_host(st, host)):
        return ()
    return tuple(dict.fromkeys(a for h in hosts_naming(mp, (name,), lists=False) if name in called(h)
                               for a in ((h["host"],) if address_key(h["host"]) is not None else PL.recorded(st, h["host"]))))


def listed_seed(text: str, *, domain: bool) -> str:
    """The seed `text` as a pipeline's run and its gate name it: `*.name` for a domain, `10.0.0.5/32` for an address."""
    net = network(text)
    return str(net) if net is not None else f"*.{text.removeprefix('*.')}" if domain else text


def vhosts(st: Mapping) -> dict[str, str]:
    """Each in-scope name that the scope attaches to a row as its virtual host -> that row. The first entry of a name
    counts."""
    out: dict[str, str] = {}
    for x in st.get("scope") or []:
        if x["section"] == "in" and x.get("vhost_of"):
            out.setdefault(hostname(x["value"]), x["vhost_of"])
    return out


def vhosts_by_row(st: Mapping) -> dict[str, list[str]]:
    """`vhosts` by row: the names attached to each, in scope order."""
    out: dict[str, list[str]] = {}
    for name, row in vhosts(st).items():
        out.setdefault(row, []).append(name)
    return out


def same_target(st: Mapping, mp: Mapping, si: str) -> Callable[[str], bool]:
    """Tells of a host, a repository or a row, as a record names it, whether it is the target row `si` works on. A host
    goes by each name the map and the scope give it, those of the addresses it holds among them. An address with no row of
    its own, given as `si`, stands for the host that holds it."""
    def key(name: str) -> str:
        return handler_host(st, name) or name
    own = host_of(si)
    if row_named(st, own) is None:
        own = PL.holder(st, key(own)) or own
    names = {key(own)}
    if own_host(st, own) is not None:
        works = machine(st, mp, own, lists=False)
        names |= {*names_with(own, works), *vhosts_by_row(st).get(own, ())}
        if held := {a for h in works for a in PL.addresses(st, h["host"])} - names:
            names |= held - own_names(st)
    return lambda name: key(name) in names


class Names:
    """Which rows each name and each map host of one snapshot belong to. `vhosts` and `owners` (normalised name -> row)
    are read at each lookup, so a caller may add to them meanwhile."""

    def __init__(self, st: Mapping, mp: Mapping, *, vhosts: Mapping[str, str] | None = None,
                 owners: Mapping[str, str] | None = None) -> None:
        rows = [r["scope_item"] for r in st["coverage"]]
        self._own: dict[str, list[str]] = {}            # name -> the rows it is an own name of, scope items first
        for si in rows:
            self._own.setdefault(hostname(si), []).append(si)
        for si in rows:
            for n in {hostname(host_of(si)), hostname(hostkey(si))}:
                if si not in (got := self._own.setdefault(n, [])):
                    got.append(si)
        self._mp = mp
        self._hosts: dict[str, list[Mapping]] = {}      # name -> the map hosts called by it, in map order
        self._whole = not isinstance(mp, MapView)       # a dict: indexed whole now; a view: asked a name at a time
        if self._whole:
            for h in hosts(mp):
                for n in called(h):
                    self._hosts.setdefault(n, []).append(h)
        self._vhosts = vhosts if vhosts is not None else {}
        self._owners = owners if owners is not None else {}

    def _named(self, n: str) -> list[Mapping]:
        """The map hosts called by the normalised name `n`, in map order."""
        if self._whole:
            return self._hosts.get(n, [])
        if (got := self._hosts.get(n)) is None:
            got = self._hosts[n] = [h for h in hosts_naming(self._mp, (n,), lists=False) if n in called(h)]
        return got

    def rows_of(self, h: Mapping) -> list[str]:
        """The rows map host `h` belongs to, the one that owns its address first."""
        out = [o] if (o := self._owners.get(hostname(h["host"]))) is not None else []
        for k in host_names(h):
            out += self._own.get(k, ())
        return list(dict.fromkeys(out))

    def owners_of(self, host: str) -> list[str]:
        """Every row whose names include `host`, the row it belongs to first."""
        n = hostname(host)
        out = list(self._own.get(n, ()))
        for h in self._named(n):
            out += self.rows_of(h)
        if (v := self._vhosts.get(n)) is not None:
            out += self._own.get(hostname(v), ())
        if (o := self._owners.get(n)) is not None:
            out.append(o)
        return list(dict.fromkeys(out))

    def answering(self, word: str) -> list[str]:
        """The rows that `word`, what a writer calls a target by, names: by a row's own name, a repository's among them,
        else by the host in it (a URL, `user@host`)."""
        return self.owners_of(word) or self.owners_of(hostkey(word))

    def owner_of(self, host: str) -> str | None:
        return next(iter(self.owners_of(host)), None)
