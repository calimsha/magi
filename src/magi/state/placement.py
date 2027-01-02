"""The addresses a host holds, and what a pass that places mapped hosts reads: the hosts' keys and names, those addresses,
and the pod's side of the recorded routes. docs/architecture/gates.md (Mapped hosts) tells what is placed.

The section `host_addresses` keeps each host's list as it was recorded. Where several hosts list one address, the first
that did holds it (`holder`), and a host whose key another holds passes what it lists on to that one.

A pass over a few hosts reads their component (`component`): the least set of hosts that holds them and is closed under
mentions. A host mentions its key, the names it lists and its own addresses. Related to a name or an address are the
hosts keyed by it, listing it or having it as their own address, and not those merely recorded for a row of that name.
Every lookup a pass makes about a host follows such a relation, so the component holds all that a pass over the whole
map would read to decide for the hosts it examines (`examined`). A route end relates no hosts, since every probed host
names the pod's gateway."""
from __future__ import annotations

import re
from collections.abc import Collection, Iterable, Mapping
from dataclasses import dataclass
from typing import Any, Protocol

from magi.addresses import address_key

from .frozen import freeze, rows_by
from .reach import ROUTE_FACT

ADDRESSES = "host_addresses"        # a row for each address a host was recorded to hold beside its key
# the pod's side of a route: its gateway (`via`) and its source address (`src`)
_ROUTE_ENDS = re.compile(r"\b(?:via|src)\s+([0-9A-Fa-f:.]+)")


def _listing(st: Mapping, address: str) -> Iterable[str]:
    """The hosts that list `address`, the first recorded first."""
    return (r["host"] for r in rows_by(st.get(ADDRESSES) or (), "address", address))


def recorded(st: Mapping, host: str) -> tuple[str, ...]:
    """The addresses recorded for map host `host` beside its key, the first recorded first."""
    return tuple(r["address"] for r in rows_by(st.get(ADDRESSES) or (), "host", host))


def own(st: Mapping) -> dict[str, tuple[str, ...]]:
    """`recorded` of every host that has any."""
    return {k: recorded(st, k) for k in dict.fromkeys(r["host"] for r in st.get(ADDRESSES) or ())}


def holder(st: Mapping, address: str) -> str | None:
    """The key of the host that holds `address`, None when no record lists it. The fold keeps no address that would turn
    the relation round, so the way up ends."""
    top, at = None, next(iter(_listing(st, address)), None)
    while at is not None:
        top, at = at, next(iter(_listing(st, at)), None)
    return top


def addresses(st: Mapping, host: str) -> list[str]:
    """The addresses of map host `host`: its key, if that is an address, and each one whose `holder` it is. A host that
    another holds has its key alone."""
    key = [a] if (a := address_key(host)) is not None else []
    if holder(st, host) is not None:
        return key
    held: list[str] = []
    for h in (reached := [host]):
        new = [a for a in recorded(st, h) if next(iter(_listing(st, a))) == h]
        reached += new
        held += new
    return key + held


def machine(st: Mapping, hosts: Iterable[str]) -> set[str]:
    """`hosts`, each the key of a map host or an address, with the host that holds each and every address that one holds."""
    out = {*hosts}
    for top in {holder(st, h) or h for h in out} if st.get(ADDRESSES) else ():
        out |= {top, *addresses(st, top)}
    return out


def route_ends(h: Mapping) -> list[str]:
    """The pod's gateways and source addresses that the `route` facts of map host `h` name, in fact order."""
    return list(dict.fromkeys(a for f in h.get("facts") or [] if f.get("what") == ROUTE_FACT
                              for x in _ROUTE_ENDS.findall(str(f.get("value") or ""))
                              if (a := address_key(x)) is not None))


@dataclass(frozen=True)
class Placement:
    """What a placement pass reads of the map. It is lent to its readers, so it is frozen."""
    hosts: list[dict]                   # each as `narrow` gives it, in map order
    own: Mapping[str, tuple[str, ...]]  # a host's addresses beside its key (`recorded`); a host with none is absent
    routes: frozenset[str]              # the pod's side of the recorded routes

    def as_map(self) -> NarrowMap:
        """The map a placement pass walks, which holds these hosts alone."""
        return NarrowMap(hosts=self.hosts)


class NarrowMap(dict[str, Any]):
    """A map of hosts without their ports and facts. A reader of those takes its map through `whole`, which refuses this
    one."""
    __slots__ = ()


def whole(mp: Mapping) -> Mapping:
    """`mp`, for a reader of its hosts' ports or facts. A `NarrowMap` raises `TypeError`, since it would read as a map
    on which no port is open."""
    if isinstance(mp, NarrowMap):
        raise TypeError("a placement pass's map holds no host's ports or facts: read the store's map")
    return mp


def narrow(h: Mapping) -> dict:
    """Map host `h` as a placement pass reads it."""
    return {"host": h["host"], "hostnames": h.get("hostnames") or [], "scope_item": h.get("scope_item")}


def placement(hosts: Iterable[Mapping], own: Mapping[str, tuple[str, ...]], routes: Iterable[str]) -> Placement:
    """The `Placement` of `hosts`, whole or `narrow` rows in map order."""
    return Placement(freeze([narrow(h) for h in hosts]), own, frozenset(routes))


def of_hosts(st: Mapping, hosts: Iterable[Mapping]) -> Placement:
    """The `Placement` of whole map host rows, in map order: the reference the projection `host_place` has to equal."""
    rows = list(hosts)
    return placement(rows, own(st), (a for h in rows for a in route_ends(h)))


class Around(Protocol):
    """What `component` asks of a map. A host comes as its position in map order and its `narrow` row."""
    def keyed(self, keys: Collection[str]) -> Iterable[tuple[int, dict]]: ...
    def naming(self, values: Collection[str]) -> Iterable[tuple[int, dict]]: ...
    def called(self, h: Mapping) -> Iterable[str]: ...
    def ends(self, addresses: Collection[str]) -> Iterable[str]: ...


def component(st: Mapping, seeds: Collection[str], at: Around, limit: int | None = None) -> Placement | None:
    """The `Placement` of the component (the module docstring) of the map hosts keyed `seeds`, None once it holds more
    than `limit` hosts. Its routes are the route ends among the names and addresses its hosts mention."""
    found: dict[str, tuple[int, dict]] = {}
    held: dict[str, tuple[str, ...]] = {}
    mentioned: set[str] = set()
    new = list(at.keyed(seeds))
    while new:
        fresh = {h["host"]: (pos, h) for pos, h in new if h["host"] not in found}
        found.update(fresh)
        if limit is not None and len(found) > limit:
            return None
        held.update((k, got) for k in fresh if (got := recorded(st, k)))
        values = {v for k, (_, h) in fresh.items() for v in (*at.called(h), *held.get(k, ()))} - mentioned
        if not values:
            break
        mentioned |= values
        new = [*at.naming(values), *at.keyed({h for v in values for h in _listing(st, v)} - found.keys())]
    return placement([h for _, h in sorted(found.values(), key=lambda got: got[0])], held, at.ends(mentioned))


def examined(found: Placement, seeds: Collection[str]) -> frozenset[str]:
    """The hosts of component `found` that a pass decides for: the `seeds`, the hosts keyed by an own address of one,
    and those that have a seed's key as their own address. The others only answer a lookup."""
    keys = {h["host"] for h in found.hosts}
    held = keys & set(seeds)
    claimed = {a for k in held for a in found.own.get(k, ())}
    keyed = {a for k in held if (a := address_key(k)) is not None}
    return frozenset(held | (keys & claimed) | {k for k, own in found.own.items() if not keyed.isdisjoint(own)})
