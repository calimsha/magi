"""What a pass that places mapped hosts reads of the map: the hosts' keys and names, the addresses each host's facts
name as its own, and the pod's side of the recorded routes. docs/architecture/gates.md (Mapped hosts) tells what is
placed.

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

from magi.addresses import address, address_key, network

from .frozen import freeze
from .reach import ROUTE_FACT

# an IPv4 address with its prefix length, as an interface has it (`10.13.37.182/24`), and not inside a URL or a path
_PREFIXED = re.compile(r"(?<![\w./@\\])((?:\d{1,3}\.){3}\d{1,3})/(\d{1,2})(?![\w/]|\.\w)")
# the port index of an interface name (`Gi0/1`, `Te1/0/1`, `ge-0/0/0`, `Gi0/1.100`)
_PORT_INDEX = re.compile(r"/\d+(?=[/.]\d|\s|$)")
# a `/` that opens a path segment (`http://h/ip`, `10.0.0.5/ip`, `host/interfaces`), in a text without its prefix
# lengths and port indexes
_PATH = re.compile(r"/\S")
# the words by which a fact's `what` names an address of the host itself (`interface eth1`, `ip`, `wlan2-ip`)
_ADDRESS_WORDS = frozenset({"interface", "interfaces", "iface", "nic", "inet", "inet6", "ip", "ipv4", "ipv6", "addr",
                            "address", "addresses"})
_INTERFACE_NAME = re.compile(r"(?:eth|ens|enp|eno|wlan|wlp|wlo|tun|tap|br|bond|veth|ppp|wg)\d\w*")
# the pod's side of a route: its gateway (`via`) and its source address (`src`)
_ROUTE_ENDS = re.compile(r"\b(?:via|src)\s+([0-9A-Fa-f:.]+)")


def _words(text: str) -> set[str]:
    return set(re.split(r"[^a-z0-9]+", text.lower())) - {""}


def _names_own_address(what: str) -> bool:
    """Whether a fact labelled `what` is about an interface or an address of its host. A URL or a path never is, and
    what follows a `|` is no part of the name but the method of a fact written without `=`."""
    if _PATH.search(_PORT_INDEX.sub(" ", _PREFIXED.sub(" ", what.partition("|")[0]))):
        return False
    words = _words(what)
    return bool(words & _ADDRESS_WORDS) or any(_INTERFACE_NAME.fullmatch(w) for w in words)


def _standing(text: str) -> str:
    """`text` without its URLs and share paths, in which no address is the host's own."""
    return " ".join(t for t in text.split() if "://" not in t and not t.startswith(("//", "\\\\")))


def own_addresses(h: Mapping) -> list[str]:
    """The addresses that map host `h`'s facts about an interface or an address name as its own: one with its prefix
    length, or a fact's whole value. One such a fact only mentions, a gateway or a DNS server, is not the host's."""
    out: dict[str, None] = {}
    for f in h.get("facts") or []:
        what, value = str(f.get("what") or ""), str(f.get("value") or "")
        if not _names_own_address(what):
            continue
        for a, bits in _PREFIXED.findall(_standing(f"{what} {value}")):
            # a network's own address or its broadcast address is no interface's, but in a /31 or a /32
            if (net := network(f"{a}/{bits}")) is not None and (
                    net.prefixlen >= net.max_prefixlen - 1 or address(a) not in (net.network_address, net.broadcast_address)):
                out[a] = None
        if (a := address_key(value.strip())) is not None:
            out[a] = None
    return list(out)


def route_ends(h: Mapping) -> list[str]:
    """The pod's gateways and source addresses that the `route` facts of map host `h` name, in fact order."""
    return list(dict.fromkeys(a for f in h.get("facts") or [] if f.get("what") == ROUTE_FACT
                              for x in _ROUTE_ENDS.findall(str(f.get("value") or ""))
                              if (a := address_key(x)) is not None))


@dataclass(frozen=True)
class Placement:
    """What a placement pass reads of the map. It is lent to its readers, so it is frozen."""
    hosts: list[dict]                   # each as `narrow` gives it, in map order
    own: Mapping[str, list[str]]        # a host's own addresses; a host that names none is absent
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


def placement(hosts: Iterable[Mapping], own: Mapping[str, list[str]], routes: Iterable[str]) -> Placement:
    """The `Placement` of `hosts`, whole or `narrow` rows in map order, with what their facts give."""
    return Placement(freeze([narrow(h) for h in hosts]), freeze(dict(own)), frozenset(routes))


def of_hosts(hosts: Iterable[Mapping]) -> Placement:
    """The `Placement` of whole map host rows, in map order: the reference the projection `host_place` has to equal."""
    rows = list(hosts)
    return placement(rows, {h["host"]: own for h in rows if (own := own_addresses(h))},
                     (a for h in rows for a in route_ends(h)))


class Around(Protocol):
    """What `component` asks of a map. A host comes as its position in map order and its `narrow` row."""
    def keyed(self, keys: Collection[str]) -> Iterable[tuple[int, dict]]: ...
    def naming(self, values: Collection[str]) -> Iterable[tuple[int, dict]]: ...
    def called(self, h: Mapping) -> Iterable[str]: ...
    def own_of(self, hosts: Collection[str]) -> Mapping[str, list[str]]: ...
    def owning(self, addresses: Collection[str]) -> Iterable[str]: ...
    def ends(self, addresses: Collection[str]) -> Iterable[str]: ...


def component(seeds: Collection[str], at: Around, limit: int | None = None) -> Placement | None:
    """The `Placement` of the component (the module docstring) of the map hosts keyed `seeds`, None once it holds more
    than `limit` hosts. Its routes are the route ends among the names and addresses its hosts mention."""
    found: dict[str, tuple[int, dict]] = {}
    own: dict[str, list[str]] = {}
    mentioned: set[str] = set()
    new = list(at.keyed(seeds))
    while new:
        fresh = {h["host"]: (pos, h) for pos, h in new if h["host"] not in found}
        found.update(fresh)
        if limit is not None and len(found) > limit:
            return None
        own.update(at.own_of(fresh.keys()))
        values = {v for k, (_, h) in fresh.items() for v in (*at.called(h), *own.get(k, ()))} - mentioned
        if not values:
            break
        mentioned |= values
        new = [*at.naming(values), *at.keyed(set(at.owning(values)) - found.keys())]
    return placement([h for _, h in sorted(found.values(), key=lambda got: got[0])], own, at.ends(mentioned))


def examined(found: Placement, seeds: Collection[str]) -> frozenset[str]:
    """The hosts of component `found` that a pass decides for: the `seeds`, the hosts keyed by an own address of one,
    and those that name a seed's key as their own address. The others only answer a lookup."""
    keys = {h["host"] for h in found.hosts}
    held = keys & set(seeds)
    claimed = {a for k in held for a in found.own.get(k, ())}
    keyed = {a for k in held if (a := address_key(k)) is not None}
    return frozenset(held | (keys & claimed) | {k for k, own in found.own.items() if not keyed.isdisjoint(own)})
