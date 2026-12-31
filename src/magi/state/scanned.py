"""What the scans recorded, told from what the sessions did: the one reader of the projection `scanned`.

A scan's record is one that names the pipeline whose run left it (`run`), a mark that only the harness sets. What a
session's own tools or the coordinator recorded is not in it, and neither is the parse of a job that a session typed:
those are on the map and in the inventory, which merge every writer's records.

What a run says is kept as that run wrote it. Its newest record of a fact by one method, of a port or of an asset's
addresses replaces its older one and never another run's. A record that knows less of a port, that it is open alone or
under a guessed name, replaces nothing that was read of it."""
from __future__ import annotations

from collections.abc import Callable, Collection, Iterable, Mapping
from functools import cache
from typing import Any, Final

from . import replies as RP
from .rows import MapView

SCANNED: Final = "scanned"
KINDS: Final = ("map.upsert_host", "inventory.upsert")         # the kinds a run's mark is on


def _asked(mp: Mapping, question: Callable[[Any], Iterable[Iterable[Any]]]) -> Iterable[Iterable[Any]]:
    """`question` as the ledger's map answers it. A plain dict of rows does not say who wrote them: it is an error."""
    assert isinstance(mp, MapView), "what the scans recorded is asked of the ledger's own map"
    return mp.tables.scanned(question)


def facts(mp: Mapping, hosts: Collection[str] | None = None, methods: Collection[str] | None = None
          ) -> dict[str, list[dict[str, Any]]]:
    """Map host -> its facts, oldest record first, each with the `run` that said it; None asks for all. An OS is the
    fact `os`, one a scanner only guessed `os-guess`. A host with no such fact is absent."""
    out: dict[str, list[dict[str, Any]]] = {}
    for host, *fact in _asked(mp, lambda view: view.facts(hosts, methods)):
        out.setdefault(host, []).append(dict(zip(("run", "what", "method", "value", "source", "confidence"), fact)))
    return out


def ports(mp: Mapping, hosts: Collection[str] | None = None) -> dict[str, list[dict[str, Any]]]:
    """Map host -> its ports as the map keeps a port, hosts as in `facts`. What one run says of a port stands until
    another says something else of it."""
    found: dict[str, dict[tuple[int, str], dict[str, Any]]] = {}
    for host, *said in _asked(mp, lambda view: view.ports(hosts)):
        row: dict[str, Any] = dict(zip(("port", "proto", "state", "service", "product", "version", "notes"), said))
        held = found.setdefault(host, {}).setdefault((row["port"], row["proto"]), row)
        if held is not row:
            held.update((k, v) for k, v in row.items() if v)
    return {host: list(rows.values()) for host, rows in found.items()}


def newest(mp: Mapping) -> dict[str, int]:
    """Map host -> the position of its newest record of a fact or a port: until it moves, `facts` and `ports` answer the
    same for the host."""
    return {host: at for host, at in _asked(mp, lambda view: view.newest())}


def addresses(mp: Mapping, assets: Collection[str] | None = None) -> dict[str, list[str]]:
    """Asset -> the addresses it resolves to, sorted. An asset with none is absent."""
    out: dict[str, set[str]] = {}
    for asset, address in _asked(mp, lambda view: view.addresses(assets)):
        out.setdefault(asset, set()).add(address)
    return {asset: sorted(found) for asset, found in out.items()}


def fronts(mp: Mapping) -> Callable[[str], frozenset[str]]:
    """What a host stands behind: itself, its addresses, and the CDN or WAF that a web reply of either names. Two hosts
    that share one of these share what refuses a request to either."""
    at, said = addresses(mp), facts(mp, methods=("httpx",))

    @cache
    def of(host: str) -> frozenset[str]:
        places = {host, *at.get(host, ())}
        return frozenset(places | {f"cdn {name}" for p in places for f in said.get(p, ()) if (name := RP.edge(f["value"]))})
    return of


def shared(mp: Mapping) -> frozenset[str]:
    """The hosts whose latest `httpx` fact names a CDN or a WAF, with their addresses: machines that serve other parties
    too. A cloud's is not among them, since it is its customer's own."""
    on = {host for host, said in facts(mp, methods=("httpx",)).items() if RP.edge(said[-1]["value"])}
    return frozenset(on.union(*addresses(mp, on).values()))


def sharing(mp: Mapping, host: str, hosts: Iterable[str]) -> list[str]:
    """`host`, then those of `hosts` that share something of `fronts` with it."""
    of = fronts(mp)
    return [host, *(h for h in hosts if h != host and not of(host).isdisjoint(of(h)))]


def recorded(mp: Mapping) -> frozenset[str]:
    """Every host a run recorded, even when it said no more than that the host exists."""
    return frozenset(host for host, in _asked(mp, lambda view: view.hosts()))


def hosts(mp: Mapping, rows: Collection[Mapping[str, Any]], methods: Collection[str] | None = None
          ) -> list[dict[str, Any]]:
    """The map hosts `rows` with the ports and the facts of the scans alone. Their `hostnames` are the map row's,
    whoever wrote them."""
    keys = [h["host"] for h in rows]
    seen, said = (ports(mp, keys), facts(mp, keys, methods)) if keys else ({}, {})
    return [{"host": k, "hostnames": h.get("hostnames") or [], "ports": seen.get(k, []), "facts": said.get(k, [])}
            for k, h in zip(keys, rows, strict=True)]


def showing(mp: Mapping, port: int, fact: str) -> set[str]:
    """The hosts on which a scan saw `port` open or recorded a fact whose name begins with `fact`."""
    return {host for host, in _asked(mp, lambda view: view.showing(port, fact))}


def port_runs(mp: Mapping, hosts: Collection[str]) -> dict[str, dict[tuple[int, str], list[str]]]:
    """Map host -> (port, protocol) -> the runs that recorded it, oldest record first."""
    out: dict[str, dict[tuple[int, str], dict[str, None]]] = {}
    for host, port, proto, run in _asked(mp, lambda view: view.port_runs(hosts)):
        out.setdefault(host, {}).setdefault((port, proto), {})[run] = None
    return {host: {at: [*runs] for at, runs in found.items()} for host, found in out.items()}
