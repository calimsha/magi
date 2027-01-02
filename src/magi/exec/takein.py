"""What a self-scoping mode (ctf) takes into the scope by itself: what the target led to, and no guess
(docs/architecture/gates.md, "Self-scoping").

- A lab name, on no known address yet or on addresses that are in scope or are taken in themselves.
- One private address that a record of a host in scope names (`_named`), unless it lies beside a host the operator
  declared or the pod itself (`_beside`): in a network the pod routes by the link it reaches that host by (one wider
  than a /16, IPv6 /48, only where no narrower route leads to the address), or in the host's own /16 where the pod
  routes to it by a wider network or by none.

A range, a neighbour and the pod's own address are never taken in. A record is the worker's word: it says that a host in
scope named the address, not that its answer did."""
from __future__ import annotations

import ipaddress
import re
from collections.abc import Collection, Iterable, Mapping
from dataclasses import dataclass, replace
from typing import TYPE_CHECKING, Any, Final

from magi.addresses import address_key, hostname, in_domain, network, private
from magi.state import placement as PL
from magi.state import reach as R
from magi.state import rows as RW
from magi.state.models import HOST_GATES

from .scope import AUTO_SCOPE_PREFIX, AUTO_SCOPE_TEXT, ScopeCheck, auto_scopable, implicit
from .service import Route

if TYPE_CHECKING:
    from magi.state import EventStore

type Net = ipaddress.IPv4Network | ipaddress.IPv6Network

# the sources of a scope.in entry that a gate made: what they brought in is no declared host its neighbours are told by
_GATES: Final = frozenset({"new-host", "scope-gate"})
_SCOPE: Final = frozenset({"scope"})
_NONE: Final = frozenset[str]()
_V4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?!\d|\.\d)")
_V6 = re.compile(r"(?<![\w:.])[0-9A-Fa-f]*:[0-9A-Fa-f:]*:[0-9A-Fa-f:.]*")
BEHIND = ("a host behind the target is reached through a foothold on it, by the address read there (its hosts file, its "
          "neighbours, its connections), never by one tried from the pod")


@dataclass(frozen=True)
class Reading:
    """Whether the mode takes a host in by itself, and why. `gates`: the kinds of gate that put one it does not to the
    operator, none where the worker has something else to do first."""
    taken: bool
    why: str
    gates: frozenset[str] = HOST_GATES


def read(sc: ScopeCheck, store: EventStore, host: str, on: Iterable[str] = ()) -> Reading:
    """`Reading` of canonical destination `host`; `on`: the address a gate says a name was seen on. A name goes by every
    address known for it: that one, the map's and those the pod resolves it to."""
    net = network(host)
    if net is not None and net.num_addresses > 1:
        if sc.classify(host) == "in":
            return Reading(True, "the declared scope holds it")
        return Reading(False, f"{host} holds {net.num_addresses} addresses, and ctf takes in no range: a network the pod "
                              f"routes to is shared with other people's machines; {BEHIND}, and a tunnel's route names "
                              "that address alone (<address>/32)")
    if not auto_scopable(host):
        return Reading(False, f"{host} is not {AUTO_SCOPE_TEXT}: only the operator adds it", gates=_SCOPE)
    if net is not None:
        return _address(sc, store, str(net.network_address))
    if (got := sc.resolved([host]).get(host)) is None:
        return _unread(f"what {host} resolves to")
    known = sorted({*on, *mapped_on(store, host), *got[0]})
    for a in known:
        if not implicit(a, ipaddress.ip_network(a)) and sc.classify(a) not in ("in", "tooling") \
                and not (r := _address(sc, store, a)).taken:
            return replace(r, why=f"{host} is on {a}, and {r.why}")
    return Reading(True, f"a lab name on {', '.join(known) or 'no address known yet'}")


def _address(sc: ScopeCheck, store: EventStore, a: str) -> Reading:
    """`Reading` of one address."""
    if not auto_scopable(a):
        return Reading(False, f"{a} is no private address of a host: only the operator adds it", gates=_SCOPE)
    if sc.is_self(a):
        return Reading(False, f"{a} is the pod's own address: a listener on it needs no scope, and it is no target",
                       gates=_NONE)
    if (cls := sc.classify(a)) in ("excluded", "login-only"):
        return Reading(False, f"{a} is {cls}: no gate opens it", gates=_NONE)
    if cls == "in":
        return Reading(True, "the declared scope holds it")
    with store.borrowed() as (st, mp):
        hosts = RW.hosts(mp)
        nets, names, covered, mapped = _declared(sc, st, hosts)
    routes, found = sc.routes(), sc.resolved(sorted(names | covered))
    if (name := next((n for n, (addrs, _canon) in found.items() if a in addrs), None)) is not None:
        return Reading(True, f"the pod resolves {name} to it, which the scope declares")
    homes = mapped | {x for addrs, _canon in found.values() for x in addrs}
    # what a domain covers may stand behind the target: it tells a neighbour only while no host declared by itself does
    alone = {x for n in names & found.keys() for x in found[n][0]}
    anchors = [*nets, *map(ipaddress.ip_network, sorted((alone if nets or alone else homes) - {a} | sc.self_addresses()))]
    if routes is None or not (nets or homes) and len(found) < len(names | covered):
        return _unread("its routes and what the scope's names resolve to")
    if (near := _beside(routes, anchors, a)) is not None:
        return Reading(False, f"{a} is beside {near}: as likely as not another person's machine; {BEHIND}")
    by = "the map holds a declared name on it" if a in mapped else _named(sc, st, hosts, homes, a)
    if by is None:
        return Reading(False, f"no record of a host in scope names {a}, so it is a guess: record where the target gave it "
                              "(record_map: a fact of the host whose answer, file or certificate holds the address), then "
                              f"make the call again; {BEHIND}", gates=_NONE)
    return Reading(True, by)


def _unread(what: str) -> Reading:
    return Reading(False, f"the pod could not be asked for {what}: make the call again in a moment", gates=_NONE)


def _declared(sc: ScopeCheck, st: Mapping[str, Any],
              hosts: Iterable[Mapping[str, Any]]) -> tuple[list[Net], set[str], set[str], set[str]]:
    """The networks and the names scope.in declares, those the ledger says a gate brought in left out, the names of map
    hosts `hosts` a declared domain covers, and the addresses the map holds a name of either on."""
    brought = {hostname(x["value"]).removeprefix("*.") for x in st.get("scope") or () if x["source"] in _GATES}
    nets = [n for n in sc.scope_nets if brought.isdisjoint((str(n), str(n.network_address)))]
    names, under = sc.scope_names - brought, sc.scope_suffixes - brought
    covered, mapped = set[str](), set[str]()
    for h in hosts:
        if held := {n for n in RW.called(h) if n in names or any(in_domain(n, d) for d in under)}:
            covered |= held
            mapped |= {a} if (a := address_key(h["host"])) is not None else set()
    return nets, names, covered, mapped


def _beside(routes: Collection[Route], declared: Iterable[Net], a: str) -> str | None:
    """Which of `declared`, the declared hosts and networks and the pod's addresses, address `a` lies beside (the
    module's docstring says when), as the reason names it, or None."""
    ip = ipaddress.ip_address(a)

    def route(x: ipaddress.IPv4Address | ipaddress.IPv6Address) -> Route | None:
        """The narrowest private network the pod routes `x` by: a default route, whole or in halves, is none."""
        return max((r for r in routes if r.net.version == x.version and x in r.net and private(r.net)),
                   key=lambda r: r.net.prefixlen, default=None)
    link = route(ip)
    for net in declared:
        if net.version != ip.version:
            continue
        name, wide = str(net.network_address) if net.num_addresses == 1 else str(net), AUTO_SCOPE_PREFIX[net.version]
        to = route(net.network_address)
        if to is not None and any(r.dev == to.dev and ip in r.net and (r == link or r.net.prefixlen >= wide) for r in routes):
            return f"{name}, which the pod reaches by the same link ({to.dev})"
        if (to is None or to.net.prefixlen < wide) and ip in (home := net.supernet(new_prefix=min(wide, net.prefixlen))):
            return f"{name}, in its network {home}"
    return None


def _named(sc: ScopeCheck, st: Mapping[str, Any], hosts: Iterable[Mapping[str, Any]], homes: Collection[str], a: str) -> str | None:
    """Which record of a host in scope, by its key, a name it lists or an address in `homes`, names address `a`: its own
    addresses, or a fact of its map host, but for the reach probe's own, which name the pod's side."""
    for h in hosts:
        of = "addresses" if a in PL.recorded(st, h["host"]) else next(
            (f["what"] for f in h.get("facts") or () if f["what"] not in (R.FACT, R.ROUTE_FACT)
             and _mentions(f"{f['what']} {f.get('value')}", a)), None)
        if of is not None and (h["host"] in homes or any(map(sc.holds, RW.called(h)))):
            return f"a record of {h['host']} names it ({of})"
    return None


def _mentions(text: str, a: str) -> bool:
    return any(address_key(t.rstrip(".")) == a for t in (_V6 if ":" in a else _V4).findall(text))


def mapped_on(store: EventStore, name: str) -> list[str]:
    """The addresses the map lists `name` on, and those its own map host holds."""
    with store.borrowed() as (st, mp):
        return [a for h in RW.hosts_naming(mp, (name,)) if name in RW.called(h)
                for a in (address_key(h["host"]), *PL.recorded(st, h["host"])) if a is not None]
