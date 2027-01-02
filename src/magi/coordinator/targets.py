"""Which hosts become targets, that is coverage rows, and which row a discovered name goes to.
docs/architecture/gates.md (Mapped hosts) and scope.md (Admission and promotion) tell the rules.

A name is placed on an address by the first source that knows one: the gate that reported it, the map, then the pod's
resolver. On an address that a row owns, the name is a virtual host of that row. With no address known it is in scope
without a row, until the map places it.

`place_mapped` is the placement pass. It decides for the map hosts that changed since the last one and for those that
their own addresses relate to them, and reads the rest of the component only to look names up. An address that a worked
host holds (`_Pass.held`) gets no row from it.

Where the engagement admits by its inventory (`by_inventory`), no row is split and a host becomes a target by a
promotion alone."""
from __future__ import annotations

import ipaddress
import time
from collections.abc import Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Final, NamedTuple

from magi.addresses import address_key, hostname, network, special, special_network
from magi.engagement.loader import (
    EngagementError,
    add_scope_entry,
    edit_engagement,
    scope_entry_for,
)
from magi.engagement.models import entry_value
from magi.engagement.settings import recorded_engagement
from magi.exec import takein
from magi.exec.pipelines import PipelineError, Seed, seed_of_row
from magi.exec.scope import ScopeCheck
from magi.state import Refused
from magi.state import changes as CH
from magi.state import directory as DIR
from magi.state import gate_ask as GA
from magi.state import gates as GT
from magi.state import holds as HD
from magi.state import inventory as IV
from magi.state import lifecycle as LC
from magi.state import picks as PK
from magi.state import placement as PL
from magi.state import rows as RW
from magi.state import tracks as TR
from magi.state.fold.control import recorded_settings
from magi.state.fold.scope import scope_id
from magi.state.frozen import rows_by
from magi.state.models import NO_TARGET, Journal, Origin, ScopeSource, is_hostname
from magi.state.modes import MODES
from magi.state.queries import map_host
from magi.state.tracks import hostkey

from . import gate_kinds as GK
from . import passes as PS
from .memory import TargetMemory

if TYPE_CHECKING:
    from magi.engagement.models import Engagement, ScopeEntry
    from magi.engagement.settings import Effective
    from magi.state import EventStore

    from .loop import Coordinator


POD_ADDRESSES_TTL = 300.0       # seconds the pod's own addresses are reused before the pod is asked again
PASS_MAX = 8                   # the targets, or their new-host gates, one pass makes of mapped hosts
DECOMPOSE_MAX = 256            # the host rows made of one range before the operator is asked about the rest
COMPONENT_MAX = 2000            # the map hosts of a component, past which a pass reads the whole map


def is_name(host: str | None) -> bool:
    """Whether `host` is a hostname, so no address, no network and not empty."""
    return is_hostname(host)


def by_inventory(c: Coordinator) -> bool:
    """Whether the run's engagement admits its targets from its inventory and none from the map."""
    return admits_by_inventory(c.settings)


def admits_by_inventory(eff: Effective) -> bool:
    """`by_inventory`, under the settings `eff`."""
    return eff.value(IV.ADMISSION) == IV.BY_INVENTORY


def seed_of(c: Coordinator, st: Mapping, si: str) -> Seed | None:
    """The seed the pipelines of row `si` run on, None for a row that is none. It is read under the scope the pass
    holds, since reading the scope anew may write, which a reader inside a lent snapshot must not."""
    try:
        return seed_of_row(ScopeCheck.from_engagement(c.eng, rules=c.store), st, si)
    except PipelineError:
        return None


def inventory_kind(c: Coordinator, si: str, st: Mapping | None = None) -> str | None:
    """The kind (`domain`, `cidr`, `hosts`) of row `si` when its work is its inventory: a container row, in any state,
    of an engagement that admits by its inventory. None for every other row."""
    if not by_inventory(c):
        return None
    return RW.container(si) or RW.container_kind(c.store.state if st is None else st, si)


def rowless(kind: str, value: str) -> bool:
    """Whether the scope.in entry of `kind` and `value` is seeded as no coverage row: one of a kind that is no target
    (`models.NO_TARGET`), or a `host`, `cidr` or `domain` entry made only of special addresses (`special_network`)."""
    return kind in NO_TARGET or (kind in ("host", "cidr", "domain") and special_network(value.strip()))


@dataclass(frozen=True)
class Seeds:
    """What scope.in entries are seeded as."""
    rows: tuple[str, ...] = ()      # the coverage rows to make
    hosts: tuple[str, ...] = ()     # the members of the row `rows.HOSTS`, to record as assets
    split: tuple[str, ...] = ()     # the entries that row is split into once the engagement admits by the map

    def __bool__(self) -> bool:
        return bool(self.rows or self.hosts or self.split)


def _row_of_entry(inventory: bool, kind: str, value: str) -> str | None:
    """The coverage row a scope.in entry is seeded as, None for one that gets none. Under an `inventory` the hosts that
    scope.in names share the row `rows.HOSTS`, and a special address among them is no asset."""
    if rowless(kind, value):
        return None
    if not (inventory and IV.names_host(kind, value)):
        return value
    return None if IV.named_host(kind, value) is None else RW.HOSTS


def _seeds(inventory: bool, entries: Iterable[tuple[str, str]]) -> Seeds:
    """What the scope.in `entries`, each a kind and a value, are seeded as."""
    of = [(kind, value, row) for kind, value in entries if (row := _row_of_entry(inventory, kind, value)) is not None]
    return Seeds(tuple(dict.fromkeys(row for *_, row in of)),
                 tuple(dict.fromkeys(h for k, v, row in of if row == RW.HOSTS and (h := IV.named_host(k, v)))))


def seedable(c: Coordinator, entries: Iterable[ScopeEntry]) -> Seeds:
    """What the scope.in `entries` are seeded as. The log and the journal name those dropped for their special
    addresses."""
    entries, inventory = list(entries), by_inventory(c)
    if dropped := [e.value for e in entries if e.kind not in NO_TARGET and _row_of_entry(inventory, e.kind, e.value) is None]:
        text = (f"scope.in {', '.join(dropped)}: from the pod a special address is the pod itself or its link — no "
                "coverage row; a command on another row may still name it")
        c.log(f"  {text}")
        c.journal("target", text)
    return _seeds(inventory, ((e.kind, e.value) for e in entries))


def rows_named(c: Coordinator) -> dict[str, str]:
    """The rows an order about a scope.in value may bind, each by the value as entries compare: those of the coverage, or
    before it is seeded those scope.in gives. A container's is left out: the hosts that come of it are rows with no tie to it."""
    st, inventory = c.store.state, by_inventory(c)
    rows = [r["scope_item"] for r in st["coverage"]] or [
        e.value for e in c.eng.scope.in_ if _row_of_entry(inventory, e.kind, e.value) == e.value]
    return {entry_value(si).lower(): si for si in rows if RW.container_kind(st, si) is None}


def named_asset(host: str) -> dict[str, Any]:
    """The record of `host`, which scope.in names, as an asset of the inventory."""
    return {"kind": "inventory.upsert", "asset": host, "cls": "in", "evidence": IV.NAMED,
            "sources": ["scope"]}


def seed_rows(c: Coordinator, seeds: Seeds) -> bool:
    """Write `seeds` in one transaction, and whether the ledger took it. A row that a scout works is marked
    (`TargetMemoryKept.rescout`), so that no handler, no track and no split comes before its scout."""
    def marked(si: str, waits: bool) -> list[dict]:
        return c.memory.changes(si, lambda m: setattr(m.kept, "rescout", waits))
    evs: list[dict | Journal] = [named_asset(h) for h in seeds.hosts]
    if seeds.split:
        evs += [{"kind": "coverage.decompose", "scope_item": RW.HOSTS, "hosts": list(seeds.split),
                 "note": "admission is map: each host scope.in names is a target of its own"}, *marked(RW.HOSTS, False)]
    if seeds.rows:
        evs.append({"kind": "coverage.seed", "items": list(seeds.rows)})
        evs += [e for si in seeds.rows if RW.takes_scout(c.store.state, si) for e in marked(si, True)]
    return c.apply_many(evs) is not None


# the scope sources that declare a target: an edit of the file, the operator's own command, and a prefix he confirmed
# with `scope expand`
DECLARED: frozenset[str] = frozenset({"engagement.yaml", "operator", "asn"})


def _undeclared(c: Coordinator, st: dict, mp: RW.MapView) -> Seeds:
    """What the scope.in entries added since the coverage was seeded are still to be seeded as, so that a target
    declared to a running or a finished engagement is worked like the first ones."""
    if not st["coverage"]:
        return Seeds()
    inventory = by_inventory(c)
    rows = {r["scope_item"]: r for r in st["coverage"]}
    counts = IV.SURFACE if inventory else DECLARED
    declared = [(x["kind"], x["value"]) for x in st.get("scope") or ()
                if x["section"] == "in" and x["source"] in counts and not x.get("vhost_of") and x["value"] not in rows]
    if inventory:
        # a host is recorded as an asset once, and not at all when a row goes by it
        named = RW.own_names(st)
        new = _seeds(True, [(k, v) for k, v in declared if IV.named_host(k, v) not in named])
        held = c.store.inventory.holding(new.hosts) if new.hosts else set()
        return Seeds(tuple(si for si in new.rows if si not in rows), tuple(h for h in new.hosts if h not in held))
    # a row of the named hosts made while the inventory admitted, and not worked, is split into them
    hosts = rows.get(RW.HOSTS)
    split = (() if hosts is None or LC.decomposed(hosts) or LC.state(hosts) != LC.UNTOUCHED
             else tuple(v for values in IV.named_hosts(st).values() for v in values))
    if not declared:
        return Seeds(split=split)
    # a name that a row owns already stays that row's until `magi scope promote` makes it a target
    names = RW.Names(st, mp, vhosts=RW.vhosts(st))
    return Seeds(_seeds(False, [(k, v) for k, v in declared
                                if not (k in ("host", "domain") and address_key(v) is None and names.owners_of(v))]).rows,
                 split=split)


def scope_check(c: Coordinator) -> ScopeCheck:
    """The scope as the file holds it now, since the web or the CLI may have just written it, with the operator's rules
    as the ledger holds them at each decision."""
    c.reload_engagement()
    return ScopeCheck.from_engagement(c.eng, rules=c.store)


def resolve(c: Coordinator, names: list[str]) -> dict[str, set[str]]:
    """{name: routable addresses} as the pod's resolver sees them; names that do not resolve (or a pod that cannot be
    asked) are left out. A special answer is no address of a target."""
    names = [n for n in dict.fromkeys(names) if is_name(n)]
    if not names:
        return {}
    try:
        got = c.exec().resolve_many(names)
    except Exception as e:  # noqa: BLE001 - no pod: the map alone decides
        c.log(f"  name resolution in the pod failed ({e}); deciding from the map")
        return {}
    out: dict[str, set[str]] = {}
    for n, (ips, _canon) in got.items():
        good = {a for a in map(address_key, ips) if a is not None and not special(a)}
        if good:
            out[n.lower()] = good
    return out


def _owns(r: Mapping) -> bool:
    """Whether row `r` can own an address or a virtual host. A container row cannot, split or not, nor can a track,
    whose host row owns them."""
    return not LC.decomposed(r) and not TR.is_track(r) and not RW.container(r["scope_item"])


def _owning_rows(st: dict) -> list[str]:
    return [r["scope_item"] for r in st["coverage"] if _owns(r)]


def _blocked(st: dict) -> frozenset[str]:
    """The rows that can own nothing. A row made since `st` was read is not among them, so it counts as one that can."""
    return frozenset(r["scope_item"] for r in st["coverage"]) - frozenset(_owning_rows(st))


def pod_addresses(c: Coordinator) -> frozenset[str]:
    """The pod's own addresses, asked of the pod now. A pod that cannot be asked raises, so it never passes for one that
    has none."""
    return frozenset(c.exec().own_addresses())


def _row_of(names: RW.Names, blocked: frozenset[str], h: dict) -> str | None:
    """The first row map host `h` belongs to that can own an address, the owner of its address before the others."""
    return next((r for r in names.rows_of(h) if r not in blocked), None)


def address_owners(st: dict, mp: Mapping, resolved: Mapping[str, set[str]] | None = None) -> dict[str, str]:
    """address -> the row that owns it, by its name, its map hosts, the addresses they hold or what its name resolves
    to (`resolved`)."""
    out: dict[str, str] = {}
    return _claimed(st, mp, RW.Names(st, mp, owners=out), out, _blocked(st),
                    (x["address"] for x in st.get(PL.ADDRESSES) or ()), resolved)


def _claimed(st: dict, mp: Mapping, names: RW.Names, out: dict[str, str], blocked: frozenset[str],
             recorded: Iterable[str], resolved: Mapping[str, set[str]] | None = None) -> dict[str, str]:
    """`address_owners`, filled into `out`, which `names` reads as it grows. `blocked` rows own nothing. An address
    among `recorded`, those the hosts list, goes to the row of its `placement.holder`."""
    rows = _owning_rows(st)

    def owner(name: str) -> str | None:
        return next((r for r in names.owners_of(name) if r not in blocked), None)

    for a in dict.fromkeys(address_key(k) for k in [*map(hostkey, rows), *(h["host"] for h in RW.hosts(mp))]):
        if a is not None and (si := owner(a)) is not None:
            out.setdefault(a, si)
    keyed = {h["host"]: h for h in RW.hosts(mp)}
    for a in dict.fromkeys(recorded):
        top = PL.holder(st, a)
        if top in keyed and (row := _row_of(names, blocked, keyed[top])) is not None:
            out.setdefault(a, row)
    for k in dict.fromkeys(map(hostkey, rows)):
        if (addrs := (resolved or {}).get(k)) and (si := owner(k)) is not None:
            for a in sorted(addrs):
                out.setdefault(a, si)
    return out


def listed(mp: Mapping) -> dict[str, list[str]]:
    """name -> the addresses whose map hosts list it (`rows.listed`), in map order."""
    out: dict[str, list[str]] = {}
    for h in RW.hosts(mp):
        if (a := address_key(h["host"])) is None:
            continue
        for n in RW.listed(h):
            got = out.setdefault(n, [])
            if a not in got:
                got.append(a)
    return out


def name_host(mp: Mapping, name: str) -> dict | None:
    """`name`'s own map host (keyed by the name); None when the map lists it only under addresses."""
    return next((h for h in RW.hosts_naming(mp, (name,)) if hostname(h["host"]) == name), None)


def placed(st: Mapping, mp: Mapping) -> dict[str, list[str]]:
    """name -> the addresses the map places it on: those that list it, then those its own map host holds. A special
    address places no name."""
    out = {n: kept for n, addrs in listed(mp).items() if (kept := [a for a in addrs if not special(a)])}
    for h in RW.hosts(mp):
        if address_key(h["host"]) is None and (mine := PL.recorded(st, h["host"])):
            got = out.setdefault(hostname(h["host"]), [])
            got += [a for a in mine if a not in got]
    return out


def map_addresses(st: Mapping, mp: Mapping, name: str) -> list[str]:
    return placed(st, mp).get(name, [])


# ---------------------------------------------------------------- placing one name


@dataclass(frozen=True)
class Place:
    """Where a name stands."""
    address: str | None     # None: no address is known for it
    owner: str | None       # the row that owns the address, None when no row does
    how: str                # how the address was found, as a clause of a reply


def place(c: Coordinator, name: str, address: str | None = None) -> Place:
    """Where `name` stands: on `address`, its gate's, which the caller has checked, else by the map, else by the pod's
    resolver. Of the last two, an address that is excluded, login-only or special places nothing."""
    name = hostname(name)
    with c.store.borrowed() as (st, mp):
        mp = RW.materialised(mp)
    if address is not None:
        return Place(address, address_owners(st, mp).get(address), "from your gate's address")
    sc = ScopeCheck.from_engagement(c.eng, rules=st)

    def usable(addrs: list[str]) -> list[str]:
        return [a for a in addrs if not special(a) and sc.classify(a) not in ("excluded", "login-only")]

    if found := usable(map_addresses(st, mp, name)):
        return _pick(found, address_owners(st, mp), sc, "the map lists it there")
    resolved = resolve(c, [name, *(hostkey(si) for si in _owning_rows(st) if is_name(hostkey(si)))])
    if found := usable(sorted(resolved.get(name, ()))):
        return _pick(found, address_owners(st, mp, resolved), sc, "the pod resolves it there")
    return Place(None, None, "no address is known for it")


def _pick(addrs: list[str], owners: Mapping[str, str], sc: ScopeCheck, how: str) -> Place:
    """An in-scope address that no row owns goes first, then one that a row owns, then any other."""
    a = (next((a for a in addrs if a not in owners and sc.classify(a) == "in"), None)
         or next((a for a in addrs if a in owners), None) or addrs[0])
    return Place(a, owners.get(a), how)


def attached(c: Coordinator, name: str) -> bool:
    """Whether a map host lists `name` already."""
    name = hostname(name)
    return any(name in RW.listed(h) for h in RW.hosts_naming(c.store.map, (name,)))


def _first_time(c: Coordinator, key: str) -> bool:
    """True the first time `key` is told in this run (`TargetState.told`)."""
    if key in c.target_state.told:
        return False
    c.target_state.told.add(key)
    return True


def attach(c: Coordinator, name: str, row: str, address: str, *, source: ScopeSource, why: str,
           steer: bool = True) -> str:
    """Make `name` a virtual host of `row` on `address`, which the row owns, and return a line that says so. It joins
    the scope when no entry covers it. A login-only name is refused."""
    name = hostname(name)
    sc = scope_check(c)
    if sc.classify(name) == "login-only":
        raise Refused(_login_only_text(name))
    if sc.classify(name) == "unknown":
        with edit_engagement(c.eng_dir, c.store, cfg=c.rt.cfg, source=source, vhost_of=row) as ed:
            add_scope_entry(ed.doc, scope_entry_for(name, f"vhost of {row}"), "in", work=ed.work)
        for dl in ed.deltas:
            c.log(f"  ledger: {dl}")
        c.reload_engagement()
    first = not attached(c, name)
    named = bool((h := RW.host_keyed(c.store.map, address)) and h.get("scope_item"))
    ev = {"kind": "map.upsert_host", "host": address, "hostnames": [name], "source": f"coordinator: vhost ({source})"}
    if not named:
        ev["scope_item"] = row
    c.apply(ev)
    if first:
        c.journal("target", f"vhost {name} attached to {row} ({address}; {source}): {why}"[:400], scope_item=row)
    if steer:
        steer_vhosts(c, row, [name], address)
    return f"vhost {name} → {row} ({address})"


def record_address(c: Coordinator, name: str, address: str) -> None:
    """Record that row `name` is on `address`, which no row owned. The address is the row's from then on, so no
    placement pass makes it a target."""
    c.apply({"kind": "map.upsert_host", "host": address, "hostnames": [name], "scope_item": name,
             "source": f"coordinator: {name} is on {address}"})


def record_unplaced(c: Coordinator, name: str, why: str) -> None:
    """Keep in-scope `name`, for which no address is known, on the map under its own name, so that an address recorded
    for it later places it."""
    name = hostname(name)
    if name_host(c.store.map, name) is None:
        c.apply({"kind": "map.upsert_host", "host": name, "source": f"coordinator: unplaced ({why})"})
        c.journal("target", f"{name} unplaced ({why}): in scope, no address known — no target and no vhost until the "
                            "map places it", scope_item=name)


def _steer(c: Coordinator, row: str, text: str) -> None:
    """Steer the rows whose sessions work `row`. One that is held or done is left out: the journal and the map carry
    it."""
    st = c.store.state
    for si in TR.session_rows(st, row):
        if (r := TR.coverage_row(st, si)) is not None and LC.takes_work(st, r):
            c.apply({"kind": "steer", "scope_item": si, "text": text})


def steer_vhosts(c: Coordinator, row: str, names: list[str], host: str) -> None:
    """Tell `row`'s handler about its virtual hosts."""
    listed_ = ", ".join(names[:20]) + (f" (+{len(names) - 20} more)" if len(names) > 20 else "")
    _steer(c, row, f"vhost(s) of this target on {host}: {listed_} — in scope; include them in this target's work "
                   "(Host header / SNI, the pod's /etc/hosts if they do not resolve). They are not separate targets.")


# the gate through which an inventory asset of each ownership class joins the scope when no scope entry covers it:
# the client's own by a new-host gate, any other by a scope gate
_SCOPE_GATE = {"owned": "new-host", "third-party": "scope", "unknown": "scope"}


def promotion_refusal(st: dict, sc: ScopeCheck, name: str, inventory: IV.Inventory) -> str | None:
    """Why host `name` is not promoted, None when it may be. A promotion adds no scope, so an inventory asset that no
    scope entry covers is told the gate that brings it in."""
    if RW.row_named(st, name) is not None:
        return f"{name} is already a target"
    if (why := HD.no_target(st, name)) is not None:
        return why
    if (key := address_key(name)) is not None and special(key):
        return f"{name} is a loopback, link-local, unspecified, multicast or reserved address: never a target"
    cls = sc.classify(name)
    if cls == "login-only":
        return (f"{name} is a login-only host (scope.login_only): never a target — remove it from "
                "scope.login_only to make it one")
    classes = frozenset(e["cls"] for e in inventory.by_host(name)) if cls == "unknown" else frozenset()
    if (found := next((c for c in _SCOPE_GATE if c in classes), None)) is not None:
        gate = _SCOPE_GATE[found]
        return (f"{name} is an inventory asset of class {found} that no scope entry covers, and a promotion adds no "
                f"scope — it joins through a {gate} gate (a worker's gate_request(kind=\"{gate}\", host=\"{name}\")) "
                "or a scope entry of the operator's, and is promoted after")
    if cls != "in":
        return f"{name} is not in scope — add it first (a scope rule or engagement.yaml)"
    return None


def cluster_host(store: EventStore, key: str) -> str:
    """The host that a promotion of cluster `key` makes a target: its first member in the order of the list, which may
    be an address."""
    cluster = store.ranking().cluster(key)
    if cluster is None:
        raise Refused(f"{key}: no cluster of the list goes by that key")
    return cluster.members[0]


def _resolved(store: EventStore, name: str) -> str:
    """The host that a promotion of `name` is for, a cluster's first when `name` is a cluster key."""
    return cluster_host(store, name.strip()) if IV.is_cluster(name.strip()) else hostname(name)


def _promotion(st: dict, inventory: IV.Inventory, sc: ScopeCheck, name: str, why: str,
               origin: Origin | None) -> dict[str, Any]:
    """The `coverage.set` that makes host `name` its own target, its row recording `origin`. It raises Refused with
    `promotion_refusal`'s reason."""
    if (refused := promotion_refusal(st, sc, name, inventory)) is not None:
        raise Refused(refused)
    owner = RW.vhosts(st).get(name)
    note = "promoted to its own target" + (f" (was a vhost of {owner})" if owner else "") + (f": {why}" if why else "")
    return {"kind": "coverage.set", "scope_item": name, "note": note[:500], **({"origin": origin} if origin else {})}


def promotion(store: EventStore, eng: Engagement, name: str, why: str = "") -> dict[str, Any]:
    """The operator's `scope promote` of one in-scope host. Its row records no origin, so it reads as declared and takes
    nothing of the run's target budget."""
    if IV.is_cluster(name.strip()):
        raise Refused(f"{name.strip()} is a cluster of the map: its first host is promoted from the inventory "
                      "(`inventory promote`)")
    return _promotion(store.state, store.inventory, ScopeCheck.from_engagement(eng, rules=store), hostname(name), why,
                      None)


def _named(names: Iterable[str]) -> list[str]:
    """`names`, cluster keys or hosts, normalised, each once and in order."""
    return list(dict.fromkeys(n.strip() if IV.is_cluster(n.strip()) else hostname(n) for n in names))


def promotions(store: EventStore, eng: Engagement, names: Iterable[str],
               why: str = "") -> tuple[list[dict[str, Any]], dict[str, str]]:
    """The event of each host that `names` promotes from the inventory, and each refused name with why. A refused name
    keeps no other from its row, and two names of one host make one row."""
    sc, st = ScopeCheck.from_engagement(eng, rules=store), store.state
    events: dict[str, dict[str, Any]] = {}
    refused: dict[str, str] = {}
    for name in _named(names):
        try:
            host = _resolved(store, name)
            events.setdefault(host, _promotion(st, store.inventory, sc, host, why, TR.INVENTORY))
        except Refused as e:
            refused[name] = str(e)
    return list(events.values()), refused


def promote_approved(c: Coordinator, names: Iterable[str], note: str | None = None) -> GK.Effect:
    """What the approval of a `promote` gate writes: the promotion of each of `names` from the inventory, within the
    run's target budget. A refused one leaves a journal entry in its place."""
    sc, st, why = scope_check(c), c.store.state, "its promote gate was approved"
    why += f" ({note})" if note else ""
    events: list[dict[str, Any] | Journal] = []
    made, spent = list[str](), IV.promoted_in_run(c.store.log)
    for name in _named(names):
        try:
            host = _resolved(c.store, name)
            if host in made:            # before the budget: a second name of a host made asks nothing more of it
                continue
            made_one = _promotion(st, c.store.inventory, sc, host, why, TR.INVENTORY)
            if (over := IV.over_budget(st, spent + len(made), 1)) is not None:
                raise Refused(over)
        except Refused as e:
            events.append(Journal(category="target", scope_item=name, text=f"promotion of {name} not applied: {e}"))
            continue
        made.append(host)
        events.append(made_one)
    return GK.Effect(events)


def place_new_host(c: Coordinator, host: str, address: str | None, si: str, *, as_target: bool) -> str:
    """Place `host` of an approved new-host gate from `si`, and return the sentence the reporter's session is told.
    `as_target`: the operator chose a row of its own for it, even on an address that a row owns."""
    sc = scope_check(c)
    if sc.classify(host) == "excluded":
        return (f"{host} was not added to scope: it is in scope.out or denied by the operator. "
                "Do not contact it; continue your assignment.")
    if address and sc.classify(address) == "excluded":
        return (f"{host} was not added to scope: its address {address} is in scope.out or denied by the operator. "
                "Do not contact it; continue your assignment.")
    if (out := login_only_resume(c, host, address)) is not None:
        return out
    known = RW.row_named(c.store.state, host) is not None
    p = place(c, host, address) if is_name(host) and not known else None
    if p is not None and not as_target:
        if p.owner is not None and p.address is not None:
            attach(c, host, p.owner, p.address, source="new-host", why=f"reported by {si}", steer=p.owner != si)
            c.log(f"  new host {host}: vhost of {p.owner} (on {p.address}: {p.how}), no new target")
            if p.owner == si:
                return (f"{host} is on {p.address}, your target's address ({p.how}): a vhost of your target — in "
                        "scope now and recorded on this host in the map. Include it in your own work (Host header / "
                        "SNI; add it to the pod's /etc/hosts if it does not resolve). It is not a separate target (the "
                        f"operator can make it one: `magi scope promote {host}`).")
            return (f"{host} is on {p.address}, the address of target {p.owner} ({p.how}): that target's vhost — in "
                    f"scope now, recorded on {p.owner}'s host in the map, and {p.owner}'s handler was told. Do not "
                    "take it over; continue your assignment.")
        if p.address is None and not by_inventory(c):
            _scope_in(c, host, si, sc)
            record_unplaced(c, host, f"new-host from {si}")
            c.log(f"  new host {host}: in scope, no address known — unplaced, no target yet (from {si})")
            return (f"{host} is in scope now, but no address is known for it (your gate named none, the map lists "
                    "none and the pod does not resolve it): it is not a target yet and not a vhost of your target. "
                    "When you learn its address, record it with record_map(hosts=[{\"host\": \"<that address>\", "
                    f"\"hostnames\": [\"{host}\"]}}]): "
                    "the coordinator then places it. Continue your assignment.")
    _scope_in(c, host, si, sc)
    if (inventory := by_inventory(c)) and IV.named_host("host", host) is not None:
        c.apply(named_asset(host))
    if inventory and not (known or as_target):
        c.log(f"  new host {host}: in scope and in the inventory, no target until it is promoted (from {si})")
        return (f"{host} is in scope now and no target: admission is inventory, so it is surveyed with the scope and "
                "tested once the operator promotes it. Do not take it over; continue your assignment.")
    if not (known or as_target) and (kept := _held(c, host)) is not None:
        said = _held_back(c, host, kept)
        c.log(f"  new host {host}: in scope, no new target: {said}")
        return f"{said}. Record what you saw there with record_map and continue your assignment."
    if not known:
        try:
            made = _promotion(c.store.state, c.store.inventory, scope_check(c), hostname(host), f"new-host from {si}", None)
            if RW.container(host) is None:
                c.apply(made)
            else:               # a container's row is a scout's first
                seed_rows(c, Seeds(rows=(host,)))
        except Refused as e:
            c.log(f"  new host {host}: in scope, not made a target: {e}")
            return f"{host} is in scope now and no target: {e}. Do not take it over; continue your assignment."
    on = ""
    if p is not None and p.address is not None and p.owner is None:
        record_address(c, host, p.address)
        on = f" on {p.address} ({p.how}, an address no target owns)"
    c.log(f"  new host {host}{on}: in scope, queued (from {si})")
    return f"{host}{on} is in scope now and queued as its own target. Do not take it over; continue your assignment."


def map_offer_left(c: Coordinator, host: str) -> str | None:
    """What the approval of a new-host gate that the map opened comes to once the inventory admits: nothing is placed,
    and the sentence returned says so. None while the map admits."""
    if not by_inventory(c):
        return None
    out = (f"{host} was not made a target: its new-host gate came of the map, and admission is inventory now — a "
           f"mapped host becomes a target by a promotion (magi scope promote {host})")
    c.journal("target", out, scope_item=host)
    return out


def no_scout(store: EventStore, eng: Engagement, lead: str, host: str) -> str:
    """Why the operator may not have a scout settle `lead` on `host`, "" when he may. The ledger does not hold which
    hosts are login-only, so the scope check is asked besides `picks.refusal`."""
    cls = ScopeCheck.from_engagement(eng, rules=store).classify(host) if host else "in"
    if cls == "login-only":
        return f"{host} is a login-only host (scope.login_only): no scout looks at it"
    return PK.refusal(store, lead, host) or ("" if cls == "in" else PK.OUT.format(host=host))


def login_only_resume(c: Coordinator, host: str, address: str | None = None) -> str | None:
    """What the worker is told when a gate approved for `host`, or its `address`, names a login-only one, which joins
    neither the scope nor the targets. None for any other."""
    sc = scope_check(c)
    named = next((h for h in (host, address) if h and sc.classify(h) == "login-only"), None)
    return None if named is None else _login_only_text(named)


def _login_only_text(host: str) -> str:
    return (f"{hostname(host)} is a login-only host (scope.login_only): reach it to log in, never test it; scope is "
            "unchanged. Continue your assignment.")


def _scope_in(c: Coordinator, host: str, si: str, sc: ScopeCheck) -> None:
    """Add `host` to scope.in, unless the scope check knows it already."""
    if sc.classify(host) != "unknown":
        return
    with edit_engagement(c.eng_dir, c.store, source="new-host", cfg=c.rt.cfg) as ed:
        add_scope_entry(ed.doc, scope_entry_for(host, f"new-host from {si}"), "in", work=ed.work)
    for dl in ed.deltas:
        c.log(f"  ledger: {dl}")
    c.reload_engagement()


# ---------------------------------------------------------------- placing the map again (every tick, new map hosts)


# what makes a coverage row that can own an address, or takes that power from one (`_owns`)
OWNING: Final = frozenset({"coverage.seed", "coverage.set", "coverage.decompose"})
PLACEMENT = PS.Declared(
    frozenset({"scope", "scope_rules", "setting.set", "coverage", "hosts", PL.ADDRESSES}),
    inputs=lambda c: (by_inventory(c), tuple(c.eng.scope.login_only)),
    aside={"engagement": "its mode, which moves with a setting",
           "directory": "the domains it holds, which only leave one out of what a pass recognises"})


@dataclass
class TargetState:
    """What this run keeps about mapped hosts beside the ledger: the pod's last answer and what was said once."""
    pod: tuple[float, frozenset[str]] | None = None   # (monotonic time read, the pod's own addresses)
    told: set[str] = field(default_factory=set)       # what this run told once (`_first_time`): log lines, journal entries
    waiting: bool = False                             # the last placement pass left hosts to the next (`Left.waiting`)


@dataclass(frozen=True)
class Left:
    """What a placement pass left undone."""
    waiting: bool = False               # a later pass has some of its map to place yet
    oversized: tuple[str, ...] = ()     # the units that fit no pass's room


class Held(NamedTuple):
    """Why an address becomes no target of its own."""
    host: str       # the map host that holds it
    row: str        # the row that works that host, or the host itself while its row is still to be made


@dataclass
class _Pass:
    """One placement pass over a ledger snapshot. Its map `mp` holds the keys and names of hosts alone, and a question
    that needs ports, facts or what the pass has written goes to the ledger's map (`map`)."""
    c: Coordinator
    st: dict
    mp: PL.NarrowMap
    sc: ScopeCheck
    owners: dict[str, str]                 # address -> owning row, kept current as the pass makes targets
    names: RW.Names                        # which rows each map host belongs to, `owners` first
    blocked: frozenset[str]                # the rows that can own no address or vhost (`_blocked`)
    nets: list[tuple[Any, dict]]           # each network that is a row, with that row
    own: Mapping[str, Sequence[str]]       # host -> the addresses recorded for it beside its key
    routes: frozenset[str]                 # the pod's gateways and source addresses its recorded routes name
    cap: int
    by_inventory: bool                     # the engagement admits by its inventory, as the ledger records it
    self_scoping: bool                     # its mode, as the ledger records it, makes targets with no gate
    hosts: frozenset[str] | None = None    # the keys of the hosts it decides for, None for every one
    called: frozenset[str] | None = None   # the names those hosts are called, None for every name
    made: int = 0                          # the targets and new-host gates it made
    asked: set[str] | None = None          # the addresses a new-host gate named (`_asked`)
    waiting: bool = False                  # a unit it deferred fits a pass's room
    oversized: list[str] = field(default_factory=list)   # the units it deferred that fit no pass's room
    seen_pod: frozenset[str] | None = None
    asked_pod: tuple[float, frozenset[str]] | None = None   # the pod's answer to this pass, as `TargetState.pod` keeps one

    def free(self, a: str) -> bool:
        """Whether address `a` may become a target, as far as the ledger tells. The pod's own are asked apart
        (`pod`)."""
        return a not in self.owners and self.network(a) is None and self.admits(a) and self.held(a) is None

    def admits(self, a: str) -> bool:
        """Whether the scope holds address `a`, and it is neither a special address nor the pod's side of a route."""
        return a not in self.routes and not special(a) and self.sc.classify(a) == "in"

    def held(self, a: str) -> Held | None:
        """The host that holds address `a`, which has no row of its own, once that host is worked: it has a row, or gets
        one as a network's child or from a self-scoping mode. None for any other address, which is placed by itself."""
        if (top := PL.holder(self.st, a)) is None:
            return None
        if (row := self.owners.get(a)) is not None:
            return None if a in RW.names_of(row) else Held(top, row)
        if (at := address_key(top)) is None:
            return None
        row = self.owners.get(at) or self.parent(at)
        if row is None and self.self_scoping and self.free(at) and self.lab(at) and at not in self.pod():
            row = at
        return None if row is None else Held(top, row)

    def network(self, a: str) -> dict | None:
        """The row of the narrowest network that holds address `a`, None when no network's row does."""
        ip = ipaddress.ip_address(a)
        return max(((n.prefixlen, r) for n, r in self.nets if ip.version == n.version and ip in n),
                   key=lambda held: held[0], default=(0, None))[1]

    def parent(self, a: str) -> str | None:
        """The network's row that address `a` becomes a child of, None when it becomes none: no network's row holds it, the
        operator set that row aside, or the host that holds the address is worked (`held`)."""
        if a in self.owners or (r := self.network(a)) is None or not self.admits(a):
            return None
        return None if LC.done(r) and r.get(LC.BY_OPERATOR) or self.held(a) is not None else r["scope_item"]

    def lab(self, a: str) -> bool:
        """Whether a self-scoping mode makes in-scope address `a` a target by itself. A public one it never does."""
        return takein.read(self.sc, self.c.store, a).taken

    @property
    def map(self) -> RW.MapView:
        """The ledger's map as it stands, with what the pass wrote so far."""
        return self.c.store.map

    def row_of(self, h: dict) -> str | None:
        return _row_of(self.names, self.blocked, h)

    def pod(self) -> frozenset[str]:
        """The pod's own interface addresses, asked once a pass at most. A pod that cannot be asked raises, which ends
        the pass, and the next one decides again for what it left."""
        if self.seen_pod is None:
            ts = self.c.target_state
            if ts.pod is None or time.monotonic() - ts.pod[0] > POD_ADDRESSES_TTL:
                got = pod_addresses(self.c)
                self.asked_pod = (time.monotonic(), got)
                self.seen_pod = got
            else:
                self.seen_pod = ts.pod[1]
        return self.seen_pod

    def defer(self, size: int, unit: str) -> None:
        """Leave a unit of `size` targets to a later pass, or to none when it is larger than the cap."""
        if size > self.cap:
            self.oversized.append(f"{unit}: {size} targets, more than the {self.cap} a pass makes")
        else:
            self.waiting = True
            _backlog(self)

    def decided(self) -> Iterator[dict]:
        """The hosts of the pass's map it decides for, in map order."""
        return (h for h in RW.hosts(self.mp) if self.hosts is None or h["host"] in self.hosts)

    def room(self, n: int = 1) -> bool:
        return self.made + n <= self.cap


def _declared(c: Coordinator, read: PS.Read, moved: CH.Changes) -> Seeds:
    """What was declared and is not seeded yet, looked for when the scope or the coverage moved."""
    if not moved.whole and moved.parts.keys().isdisjoint(("scope", "coverage")):
        return Seeds()
    return _undeclared(c, read.st, read.mp)


def _pass(c: Coordinator, read: PS.Read, moved: CH.Changes) -> _Pass | None:
    """The placement pass over what `moved`, None with no host to decide for. It takes the whole map when the scope, its
    rules, a setting or the row of a network moved, or when the component of the hosts holds over `COMPONENT_MAX`."""
    st, mp = read.st, read.mp
    found = decides = called = None
    hosts = moved.parts.get("hosts", {})
    rows = {} if moved.kinds.keys().isdisjoint(OWNING) else moved.parts.get("coverage", {})
    terms = ("scope" in moved.parts or "scope_rules" in moved.parts or "setting.set" in moved.kinds
             or any(RW.container(si) == "cidr" for si in rows or ()))
    if not (moved.whole or hosts is None or rows is None or terms):
        seeds = {*hosts, *(h["host"] for named in RW.hosts_of_rows(mp, list(rows), lists=False).values()
                           for h in named)}
        if not seeds:
            return None
        if (found := RW.placement_around(st, mp, seeds, limit=COMPONENT_MAX)) is not None:
            decides = PL.examined(found, seeds)
            called = frozenset(n for h in found.hosts if h["host"] in decides for n in RW.called(h))
    return _over(c, st, RW.placement(st, mp) if found is None else found, decides, called)


def _over(c: Coordinator, st: dict, found: PL.Placement, decides: frozenset[str] | None = None,
          called: frozenset[str] | None = None) -> _Pass:
    """The pass that reads `found` and decides for the hosts `decides` and the names `called`, None for every one."""
    recorded = recorded_settings(c.store)
    eng = recorded_engagement(c.eng, st, recorded, scope=True, settings=True)
    narrow, blocked = found.as_map(), _blocked(st)
    owners: dict[str, str] = {}
    names = RW.Names(st, narrow, owners=owners)
    _claimed(st, narrow, names, owners, blocked, (a for of in found.own.values() for a in of))
    return _Pass(c, st, narrow, ScopeCheck.from_engagement(eng, rules=st), owners, names, blocked,
                 [(n, r) for r in st["coverage"]
                  if RW.container(r["scope_item"]) == "cidr" and (n := network(r["scope_item"])) is not None],
                 found.own, found.routes, PASS_MAX,
                 recorded.get(IV.ADMISSION) == IV.BY_INVENTORY, MODES[eng.mode].self_scoping, decides, called)


def place_mapped(c: Coordinator) -> Left:
    """One placement pass, and what it left. What was declared since the coverage was seeded is seeded first, and the
    map is then left to the next pass, which knows the new rows."""
    ts = c.target_state
    placed = c.work.coverage_unit == "host"
    left = Left()

    def read(lent: PS.Read, moved: CH.Changes) -> tuple[Seeds, _Pass | None]:
        return _declared(c, lent, moved), _pass(c, lent, moved) if placed else None

    def act(seen: tuple[Seeds, _Pass | None]) -> bool:
        nonlocal left
        declared, p = seen
        if declared and seed_rows(c, declared):
            for what, names in (("a target of its own now", declared.rows), ("in the inventory now", declared.hosts)):
                if names:
                    c.log(f"  scope.in {', '.join(names[:20])}{' …' if len(names) > 20 else ''}: declared since the coverage "
                          f"was seeded — {what}")
            left = Left(waiting=placed)
            return False
        if p is not None:
            _recognise(p)
            if p.by_inventory:
                _attach_owned(p)
            else:
                _place_names(p)
                _place_addresses(p)
            left = Left(p.waiting, tuple(p.oversized))
        return not (declared or left.waiting)

    _, p = c.steps.run(PLACEMENT, read, act) or (Seeds(), None)
    # a pass that raised keeps no answer of the pod, and a changed answer makes the next pass read the whole map
    if p is not None and (asked := p.asked_pod) is not None:
        if ts.pod is not None and asked[1] != ts.pod[1]:
            c.steps.whole(PLACEMENT)
        ts.pod = asked if asked[1] else None
    ts.waiting = left.waiting
    return left


def _recognise(p: _Pass) -> None:
    """Record in the directory each AD domain that a `domain` fact of an in-scope host names, in every mode. Nothing
    joins the scope and nothing is asked of the network. A domain the scope excludes is passed over."""
    known = {d["domain"] for d in p.st.get("directory") or ()}
    rows = {h["host"]: h for h in p.decided()}
    for host, value in RW.fact_values(p.map, "domain", p.hosts):
        if ((dom := DIR.dns_name(p.st, value)) is None or dom in known or host not in rows or not p.sc.holds(host)
                or p.sc.classify(dom) == "excluded"):
            continue
        known.add(dom)
        p.c.apply_many([
            {"kind": "directory.upsert", "domain": dom, "source": f"map: {host}"},
            {"kind": "journal", "category": "target", "scope_item": p.row_of(rows[host]),
             "text": f"AD domain {dom} recognised: {host} is in it. What is collected of it is recorded; no scope "
                     "entry was added"}])


def _attach_owned(p: _Pass) -> None:
    """Attach the in-scope names listed on a further address of a row to that row, on its own map host. The address's
    map host stays no row's, so a name of it that is not attached, such as a login-only one, is no name of the row."""
    c = p.c
    rows = RW.own_names(p.st)
    known: dict[str, set[str]] = {}                 # row -> its names, read once per row of the pass
    for h in p.decided():
        a = address_key(h["host"])
        if (a is None or (row := p.owners.get(a)) is None or RW.is_map_host(h, row) or inventory_kind(c, row, p.st)
                or special(a) or p.sc.classify(a) in ("excluded", "login-only")
                or (own := map_host(p.map, row)) is None):
            continue
        if row not in known:
            known[row] = RW.row_names(p.map, row)
        names = [n for n in RW.listed(h)
                 if n not in rows and n not in known[row] and is_name(n) and p.sc.classify(n) == "in"]
        if not names:
            continue
        c.apply({"kind": "map.upsert_host", "host": own["host"], "hostnames": names,
                 "source": f"coordinator: vhost(s) on {a}, an address of {row}"})
        known[row].update(names)
        c.journal("target", f"vhost(s) {', '.join(names)} attached to {row} ({a}): the map lists them on {a}, an "
                            f"address {row} owns"[:400], scope_item=row)
        steer_vhosts(c, row, names, a)


def _place_names(p: _Pass) -> None:
    """Place each name, attached to a row or unplaced, that the map lists on in-scope addresses no row owns: as a target
    in a self-scoping mode, else by a new-host gate for each address, the name staying where it is until then."""
    st, mp = p.st, p.mp
    ctf = p.self_scoping
    attached_to: dict[str, set[str]] = {}
    for h in RW.hosts(mp):
        if (row := p.row_of(h)) is not None:
            for n in RW.listed(h):
                attached_to.setdefault(n, set()).add(row)
    for n, row in RW.vhosts(st).items():
        attached_to.setdefault(n, set()).add(row)
    rows = {hostkey(r["scope_item"]) for r in st["coverage"] if not TR.is_track(r)}
    on = listed(mp)
    named = {hostname(h["host"]): h for h in RW.hosts(mp) if address_key(h["host"]) is None}   # unplaced when in scope
    asked: set[str] | None = None                   # `_asked(p)`, read at the first name on a free address
    labels: dict[str, list[str]] | None = None      # address -> the names its map host lists, read at the first ask
    for n in sorted((set(attached_to) | set(named)) - rows):
        if p.called is not None and n not in p.called:
            continue
        if "." not in n or not is_name(n) or p.sc.classify(n) == "login-only" \
                or (n not in attached_to and p.sc.classify(n) != "in"):
            continue
        own = named.get(n)
        new = [a for a in dict.fromkeys([*on.get(n, []), *(p.own.get(own["host"], ()) if own else ())]) if p.free(a)]
        if new and not ctf:
            asked = _asked(p) if asked is None else asked   # `_ask` adds to it
            new = [a for a in new if a not in asked]
        if new and (pod := p.pod()):
            new = [a for a in new if a not in pod]
        if ctf:
            for a in (x for x in new if not p.lab(x)):
                _public(p, a)
            new = [a for a in new if p.lab(a)]
        if not new:
            continue
        as_name = ctf and own is not None and p.sc.classify(n) == "in" and not _no_target(st, n)
        # all that one name makes is a single unit against the pass's room
        if not p.room(size := 1 if as_name else len(new)):
            p.defer(size, f"{n} on {', '.join(new[:8])}{' …' if len(new) > 8 else ''}")
            continue
        if ctf:
            _move(p, n, new, as_name, attached_to.get(n, set()))
        else:
            if labels is None:
                labels = {k: h.get("hostnames") or [] for h in RW.hosts(mp) if (k := address_key(h["host"])) is not None}
            for a in new:
                _ask(p, a, ", ".join(labels.get(a) or [n]))


def _no_target(st: Mapping, name: str) -> bool:
    """Whether scope.in names `name` itself, and only by entries that are no target (`models.NO_TARGET`): its addresses
    may become rows, the name never."""
    kinds = {x["kind"] for x in st.get("scope") or ()
             if x["section"] == "in" and hostname(x["value"]).removeprefix("*.") == name}
    return bool(kinds) and kinds <= NO_TARGET


def _move(p: _Pass, name: str, addrs: list[str], as_name: bool, rows: set[str]) -> None:
    """Make `name` a target (`as_name`), or each of `addrs`, its addresses, when it only labels them. The name leaves
    the `rows` it was attached to, on the map and in its scope entry, and they are told."""
    c = p.c
    where = ", ".join(addrs)
    if as_name:
        p.made += c.apply({"kind": "coverage.set", "scope_item": name,
                           "note": f"{name} is on {where}, which no target owned: a target of its own"[:500]}) is not None
        for a in addrs:
            record_address(c, name, a)
            p.owners[a] = name
        target = name
    else:
        for a in addrs:
            p.made += c.apply({"kind": "coverage.set", "scope_item": a, "note": f"the map lists {name} on {a}, which "
                               "no target owned: a target of its own"[:500]}) is not None
            p.owners[a] = a
        target = where
    own = f"{target} is a target of its own" if as_name or len(addrs) == 1 else f"{target} are targets of their own"
    left = set(rows)
    for h in RW.hosts_naming(p.map, (name,), lists=False):
        if h["host"] in addrs or hostname(h["host"]) == name or name not in RW.listed(h):
            continue
        if (row := p.row_of(h)) is None:
            continue
        c.apply({"kind": "map.upsert_host", "host": h["host"], "drop_hostnames": [name],
                 "source": f"coordinator: {name} is on {where}"})
        left.add(row)
    left -= {target, *addrs}
    try:
        _rescope(c, name, None if as_name else addrs[0])
    except (EngagementError, ValueError, Refused, OSError) as e:
        c.log(f"  {name}: its scope entry still names the row it was a vhost of ({e})")
    for row in sorted(left):
        _steer(c, row, f"{name} is not a vhost of this target: the map lists it on {where}, an address no target "
                       f"owned, so {own} now. Leave {name} to it.")
    detached = f"; detached from {', '.join(sorted(left))}" if left else ""
    c.journal("target", f"{name} is on {where} (in scope, no target owned it): {own}{detached}"[:500], scope_item=name)
    c.log(f"  mapped: {name} on {where} — {own}, queued{detached}")


def _rescope(c: Coordinator, name: str, vhost_of: str | None) -> None:
    """Record the scope.in entry of virtual host `name` again, naming row `vhost_of`, or none. The remove and the add
    are one locked write, and the entry keeps its place in the file."""
    row = next((x for x in c.store.state.get("scope") or []
                if x["section"] == "in" and hostname(x["value"]) == name and x.get("vhost_of")), None)
    if row is None or row["vhost_of"] == vhost_of:
        return
    note = f"vhost of {vhost_of}" if vhost_of else "a target of its own"
    with edit_engagement(c.eng_dir, c.store, cfg=c.rt.cfg, source="new-host") as ed:
        for e in (ed.doc.get("scope") or {}).get("in") or []:
            if scope_id(str(e.get("kind")), str(e.get("value"))) == row["id"]:
                e["note"] = note
        ed.events += [{"kind": "scope.remove", "section": "in", "entry_kind": row["kind"], "value": row["value"],
                       "source": "new-host"},
                      {"kind": "scope.add", "section": "in", "entry_kind": row["kind"], "value": row["value"],
                       "source": "new-host", "note": note, **({"vhost_of": vhost_of} if vhost_of else {}),
                       **{k: row[k] for k in ("code", "first") if row.get(k)}}]
    for dl in ed.deltas:
        c.log(f"  ledger: {dl}")
    c.reload_engagement()


def _place_addresses(p: _Pass) -> None:
    """Make a target of each mapped in-scope address that no row owns: a child of the network's row that holds it
    (`_Pass.parent`). Outside every such row, a row at once in a self-scoping mode, for one it takes in (`_Pass.lab`), and
    a new-host gate in any other mode."""
    c = p.c
    ctf = p.self_scoping
    inside: dict[str, list[str]] = {}
    for h in p.decided():
        if (a := address_key(h["host"])) is None:
            continue
        if (kept := p.held(a)) is not None:
            if p.admits(a):
                _held_back(c, a, kept)
            continue
        if (si := p.parent(a)) is not None:
            if a not in p.pod():
                inside.setdefault(si, []).append(a)
            continue
        if not p.free(a) or (not ctf and a in _asked(p)) or a in p.pod():
            continue
        if ctf and not p.lab(a):
            _public(p, a)
            continue
        if not p.room():
            p.defer(1, a)
            continue
        names = ", ".join(h.get("hostnames") or [])
        if not ctf:
            _ask(p, a, names)
            continue
        p.made += c.apply({"kind": "coverage.set", "scope_item": a, "note": "mapped in scope, no target owned it: a "
                           "target of its own" + (f" ({names})" if names else "")}) is not None
        c.log(f"  mapped host {a}: in scope, no target owned it — queued as a target of its own")
        p.owners[a] = a
    for si, found in inside.items():
        _place_inside(p, si, found)


def _place_inside(p: _Pass, si: str, found: list[str]) -> None:
    """Make mapped addresses `found` children of network row `si`, as many as the pass has room for. Past `DECOMPOSE_MAX`
    children the operator is asked once for the rest, and his approval lifts that bound for the row."""
    c = p.c
    left = DECOMPOSE_MAX - sum(r.get("parent") == si for r in p.st["coverage"])
    if len(found) > left:
        asked, lifted = GT.recorded(c.store, lambda h: (_about_rest(h.opened_as("operator"), si),
                                                        _about_rest(h.approved(handler="coordinator"), si)))
        if not lifted:
            live = _open(p.map)                 # those with an open port first, as the bound cuts the rest
            found = sorted(found, key=lambda a: a not in live)
            if not asked:
                GK.ask(c, GK.decompose_gate(si, len(found) - max(left, 0), DECOMPOSE_MAX))
            found = found[:max(left, 0)]
    room = max(p.cap - p.made, 0)
    if over := found[room:]:
        p.defer(1, over[0])
    if not (new := found[:room]):
        return
    if c.apply({"kind": "coverage.decompose", "scope_item": si, "hosts": new, "standing": True,
                "note": f"{len(new)} host(s) mapped inside it: a target each"}) is not None:
        p.made += len(new)
        c.log(f"  mapped inside {si}: {', '.join(new)} — queued as targets of their own")


def _about_rest(gates: Iterable[Mapping[str, Any]], si: str) -> bool:
    """Whether one of `gates` asks for the hosts of row `si` past its bound."""
    return any(GK.DECOMPOSE.of(g) and GA.subject(g) == si for g in gates)


def placing(c: Coordinator, si: str) -> bool:
    """Whether hosts the map holds inside network row `si` may still get a row: by a later pass, or by the operator's
    answer."""
    return c.target_state.waiting or _about_rest(GT.pending(c.store.state), si)


def left_out(c: Coordinator, si: str) -> bool:
    """Whether the operator denied the hosts of network row `si` past its bound a row."""
    return GT.recorded(c.store, lambda h: _about_rest(h.denied(handler="coordinator"), si))


def _ask(p: _Pass, a: str, names: str) -> None:
    """Open a new-host gate for in-scope address `a`, which no row owns and no gate named yet."""
    c = p.c
    p.made += c.apply(GK.new_host_gate(a, names)) is not None
    _asked(p).add(a)
    c.log(f"  mapped host {a}: in scope, no target owned it — new-host gate opened")


def _asked(p: _Pass) -> set[str]:
    """The addresses that a new-host gate named, whatever became of it: the operator is asked once for an address."""
    if p.asked is None:
        p.asked = {x for g in GT.recorded(p.c.store, lambda h: h.opened_as("new-host"))
                   for x in (g.get("host"), g.get("address")) if x}
    return p.asked


def _held(c: Coordinator, host: str) -> Held | None:
    """`_Pass.held` of `host`, a name or a range among them, on the ledger as it stands."""
    with c.store.borrowed() as (st, mp):
        return _over(c, st, RW.placement(st, mp)).held(host)


def _held_back(c: Coordinator, a: str, kept: Held) -> str:
    """The clause that says why address `a` is no target of its own, which the journal gets once in a run."""
    by = next(x["by"] for x in rows_by(c.store.state[PL.ADDRESSES], "address", a))
    said = (f"{a} is an address of {kept.host}" + (f", which {kept.row} works" if kept.row != kept.host else "")
            + f" (recorded by {by}): no target of its own")
    if _first_time(c, f"held {a}"):
        c.journal("target", f"{said}; the operator can make it one (`magi scope promote {a}`)", scope_item=kept.row)
    return said


def _public(p: _Pass, a: str) -> None:
    if _first_time(p.c, f"public {a}"):
        p.c.journal("target", f"mapped host {a}: in scope, but public or the pod's own, so no target by itself in this mode; "
                              f"the operator can make it one (`magi scope promote {a}`)", scope_item=a)


def _backlog(p: _Pass) -> None:
    if _first_time(p.c, "backlog"):
        text = (f"mapped hosts: more than {p.cap} new targets at once — the rest "
                "follow on later passes")
        p.c.log(f"  {text}")
        p.c.journal("target", text)


# ---------------------------------------------------------------- the split of a wildcard or of the named hosts


def _open(mp: Mapping) -> set[str]:
    """The key of each map host with an open port, and the names it lists."""
    out: set[str] = set()
    for h in RW.hosts(PL.whole(mp)):
        if any(p.get("state", "open") == "open" for p in h.get("ports") or []):
            out.update((address_key(h["host"]) or hostname(h["host"]), *RW.listed(h)))
    return out


def _members(c: Coordinator, si: str, sc: ScopeCheck) -> tuple[list[str], dict[str, list[tuple[str, str]]], list[str]]:
    """(new host rows, {owner row: [(virtual host, address)]}, excluded hosts) inside row `si`, a wildcard's or that
    of the named hosts. Rows with an open port come first, as a cap may cut the rest. A name with no address known makes no row and no virtual host."""
    with c.store.borrowed() as (st, mp):
        inside = IV.covers(st, RW.container(si) or "domain", si)
        mp = RW.materialised(mp)
    hosts = RW.hosts(mp)
    live = _open(mp)
    rows: list[str] = []
    vhosts: dict[str, list[tuple[str, str]]] = {}
    excluded: list[str] = []
    names: set[str] = set()
    for h in hosts:
        for n in (hostname(h["host"]), *RW.listed(h)):
            if is_name(n) and inside(n):
                names.add(n)
    mapped = placed(st, mp)
    unmapped = [n for n in sorted(names) if n not in mapped]
    resolved = resolve(c, unmapped + [hostkey(r) for r in _owning_rows(st) if is_name(hostkey(r))])
    by_addr, owned = address_owners(st, mp, resolved), RW.own_names(st)
    for n in sorted(names):
        if n in owned or (cls := sc.classify(n)) == "login-only":
            continue
        if cls == "excluded":
            excluded.append(n)
            continue
        if not (addrs := sorted(set(mapped.get(n, [])) | resolved.get(n, set()))):
            continue
        addr = addrs[0]
        if addr in by_addr:
            vhosts.setdefault(by_addr[addr], []).append((n, addr))
            continue
        if _no_target(st, n):
            continue
        rows.append(n)
        by_addr[addr] = n
        if not live.isdisjoint(addrs):
            live.add(n)
    return sorted(rows, key=lambda n: n not in live), vhosts, excluded


def decompose(c: Coordinator, only: str | None = None) -> None:
    """Split each container row but a network's that a scout mapped and no handler worked, or row `only` alone, into host
    rows. An engagement that admits by its inventory splits none."""
    if by_inventory(c):
        return
    for r in c.store.state["coverage"]:
        si = r["scope_item"]
        if (LC.decomposed(r) or LC.state(r) != LC.UNTOUCHED or RW.container(si) in (None, "cidr") or si != (only or si)
                or c.store.runs.helper_count(si) == 0 or c.memory.m(si).kept.rescout):
            continue
        _decompose(c, si, DECOMPOSE_MAX)


def set_network_aside(c: Coordinator, si: str, note: str) -> bool:
    """Set network row `si` aside as one split into its hosts, which all are rows already, and end its wait for a scout.
    Whether the ledger took it. `note` says what is left of the row."""
    return c.apply_many([{"kind": "coverage.decompose", "scope_item": si, "hosts": [], "note": note[:500]},
                         *c.memory.changes(si, _forget_scout)]) is not None


def _forget_scout(m: TargetMemory) -> None:
    m.kept.rescout, m.kept.inventory_stages = False, 0


def decompose_rest(c: Coordinator, si: str) -> None:
    """Queue every host beyond the cap, which the operator released; a network's are left to the next placement pass. Where the inventory admits by then, nothing is
    split and the journal says why."""
    if by_inventory(c):
        c.journal("target", f"decompose {si}: its gate was approved, and admission is inventory now — no row is "
                            "split and the hosts beyond the cap stay in the map; one becomes a target by a "
                            "promotion (magi inventory promote)", scope_item=si)
        return
    if RW.container(si) == "cidr":
        c.steps.whole(PLACEMENT)
        return
    _decompose(c, si, None)


def _decompose(c: Coordinator, si: str, cap: int | None) -> None:
    rows, vhosts, excluded = _members(c, si, scope_check(c))
    queue = rows if cap is None else rows[:cap]
    over = rows[len(queue):]
    queued = set(queue) | {r["scope_item"] for r in c.store.state["coverage"]}
    vhosts = {o: v for o, v in vhosts.items() if o in queued}
    out = ", ".join(excluded)[:300]
    beyond = ", ".join(over[:20]) + (" …" if len(over) > 20 else "")
    if excluded and not queue and _first_time(c, f"decompose {si}"):          # no coverage.decompose names them
        c.journal("target", f"decompose {si}: nothing queued; in scope.out or denied by the operator: {out}", scope_item=si)
    if not queue and not vhosts:
        if not excluded and not over:
            c.log(f"  {si}: the scout mapped no host inside it that could become a row — it stays one target")
        return
    total = len(queue) + sum(1 for r in c.store.state["coverage"] if r.get("parent") == si)
    parts = [f"{len(queue)} host row(s)"] + ([f"{sum(map(len, vhosts.values()))} vhost(s) on existing rows"] if vhosts else []) \
        + ([f"{len(excluded)} in scope.out or denied by the operator skipped: {out}"] if excluded else []) \
        + ([f"{len(over)} beyond the cap of {cap} await the operator: {beyond}"] if over else [])
    if queue:
        c.apply({"kind": "coverage.decompose", "scope_item": si, "hosts": queue,
                 "note": f"decomposed into {total} host row(s); this pass: {'; '.join(parts)}"[:500]})
    for owner, names in vhosts.items():
        for n, addr in names:
            try:
                attach(c, n, owner, addr, source="new-host", why=f"discovered inside {si}", steer=False)
            except (EngagementError, ValueError, Refused) as e:
                c.log(f"  vhost {n} of {owner} not recorded: {e}")
        steer_vhosts(c, owner, [n for n, _ in names], names[0][1])
    if over and cap is not None:                     # hosts are over only under a cap
        GK.ask(c, GK.decompose_gate(si, len(over), cap))
    c.log(f"  decompose {si}: {'; '.join(parts)}")
