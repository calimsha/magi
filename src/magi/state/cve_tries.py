"""How far each host came with a CVE (`by_host`), which rows owe the try of one (`tries`), which closed hosts
its proof elsewhere reopens (`reopens`), and which hosts of a product nobody tested for it (`untested`).
`docs/architecture/roles.md` tells which host tries first and when the others owe a check (The cve helper).

A host none of whose rows takes work, or that keeps the CVE dormant under a dead end's condition, leaves the
try to the next. A try closed without a proof (exhausted, answered by a dead end, ruled out) opens nothing on
the other hosts, which have no verdict. What a host said of a CVE itself stands: a try, or a fact a session of
its own recorded. How a host stands with a CVE is `facets.settled`'s, over every row of the host."""
from __future__ import annotations

from collections.abc import Collection, Mapping
from functools import cache
from typing import TYPE_CHECKING, Any, Final, NamedTuple

from . import attempts as AT
from . import dead_ends as DE
from . import facets as FC
from . import helpers as HS
from . import lifecycle as LC
from . import products as PD
from . import rows as RW
from . import tracks as TR
from .cve import recorded_cve
from .queries import cve_facts

if TYPE_CHECKING:
    from .fold.map import Cves

# how far a row came with a CVE: no try, a try or a ruling that ended nothing, closed without a proof, a proof
UNTRIED, TRIED, UNPROVED, PROVED = range(4)
# the same of a host, as every lens and report names it, in the order of a report's columns
WORDS: Final[Mapping[int, str]] = {UNTRIED: "not tested", PROVED: "vulnerable", UNPROVED: "closed without proof",
                                   TRIED: "no verdict yet"}


class _Product(NamedTuple):
    """A product looked up: its words, the CVEs its lookups recorded that have exploit code, and the hosts a row of which
    holds a facet about it, in the order they try; `runs`: those whose map holds it still."""
    words: str
    cves: Collection[str]
    hosts: Collection[str]
    runs: Collection[str]


class Tries(NamedTuple):
    """`owing`: by CVE, the rows that owe its try or whose step about it holds what the host settled. `moved`: the rows that
    work a host and hold a step about a product's CVE they do not owe, or owe one they do not hold."""
    owing: Mapping[str, set[str]]
    moved: frozenset[str]

    def owes(self, si: str, cve: str) -> bool:
        return si in self.owing.get(cve, ())


NONE = Tries({}, frozenset())


def _products(st: Mapping[str, Any], mp: Mapping, cves: Cves) -> list[_Product]:
    """Each product a lookup recorded a CVE with exploit code for."""
    looked = HS.lookups(st)
    recorded = cves.by_session([w for xs in looked.values() for w in HS.sessions(xs)])
    listed = {key: found for key, xs in looked.items() if (found := HS.exploitable(xs, recorded))} if recorded else {}
    if not listed:
        return []
    held: dict[str, list[tuple[str, Mapping]]] = {key: [] for key in listed}
    for r in st["coverage"]:
        for f in FC.of(r):
            if (key := FC.product(f)) in held:
                held[key].append((r["scope_item"], f))
    on = PD.run_by(st, mp, {TR.host_of(si) for found in held.values() for si, _ in found})
    out = []
    for key, found in held.items():
        booked = [x.booking["scope_item"] for x in sorted(looked[key], key=lambda x: not x.answered)]
        runs = {h for si, _ in found if key in on[h := TR.host_of(si)]}
        # a host that runs the product no more is tried only when no other is left
        order = sorted(dict.fromkeys(TR.host_of(si) for si in (*booked, *(si for si, _ in found))),
                       key=lambda h: h not in runs)
        out.append(_Product(found[0][1]["subject"]["label"], listed[key], order, runs))
    return out


class _Said(NamedTuple):
    """What was recorded of each CVE, by its id."""
    came: dict[str, dict[str, int]]         # how far each host came with it; one with no try is left out
    dormant: Mapping[str, set[str]]         # the hosts that keep it dormant under a dead end's condition
    tried: Mapping[str, set[str]]           # the rows that tried it
    held: Mapping[str, set[str]]            # the rows that hold a step about it, a withdrawn one apart
    proof: dict[str, int]                   # the position of the newest try that proved it, no finding's


def _said(st: dict, ids: Collection[str]) -> _Said:
    """What was recorded of the CVEs `ids`, as `facets.settled` reads each host's step about one, or the CVE alone on a
    host that holds none and whose tries or conditional dead ends name it."""
    dormant, tried, held = ({cve: set[str]() for cve in ids} for _ in range(3))
    said = _Said({cve: {} for cve in ids}, dormant, tried, held, {})
    steps: dict[tuple[str, str], list[tuple[str, Mapping]]] = {}
    for r in st["coverage"]:
        for f in FC.of(r):
            if (cve := FC.cve_of(f)) is not None and cve in ids and f.get("state") != FC.WITHDRAWN:
                said.held[cve].add(r["scope_item"])
                steps.setdefault((TR.host_of(r["scope_item"]), cve), []).append((r["scope_item"], f))
    named = [*((a["scope_item"], AT.cves_of(a)) for a in st.get("attempts") or ()),
             *((d["target"], map(AT.canonical_cve, DE.named(d))) for d in st.get("dead_ends") or () if DE.conditional(d))]
    for si, cves in named:
        for cve in said.came.keys() & set(cves):
            steps.setdefault((host := TR.host_of(si), cve), [(host, FC.cve_step(st, host, cve))])
    for (host, cve), about in steps.items():
        for si, f in about:
            by = {a["scope_item"] for a in FC.tries_of(st, si, f) if AT.tried(a)}
            said.tried[cve].update(by)
            state, record, proof = FC.settled(st, si, f)
            if state == FC.DORMANT:
                said.dormant[cve].add(host)
            if proof and record is not None and (at := record.get("achieved_after")) is not None:
                said.proof[cve] = max(at, said.proof.get(cve, 0))
            came = (PROVED if proof else UNPROVED if state in (FC.CLOSED, FC.RULED_OUT)
                    else TRIED if by or f.get("ruling") else UNTRIED)
            if came > said.came[cve].get(host, UNTRIED):
                said.came[cve][host] = came
    return said


def by_host(st: dict, ids: Collection[str]) -> dict[str, dict[str, int]]:
    """How far each host came with each of the CVEs `ids`: a proof or a refutation on one of its rows is the host's
    (`facets.settled`). A host with no try, whatever step it holds, is left out."""
    return _said(st, ids).came


def by_state(came: Mapping[str, int], hosts: Collection[str]) -> dict[int, tuple[str, ...]]:
    """`hosts` by how far each came with one CVE (`came`, of `by_host`), for each state of `WORDS`."""
    return {at: tuple(h for h in hosts if came.get(h, UNTRIED) == at) for at in WORDS}


def _own(st: dict, mp: Mapping, hosts: Collection[str], beside: Mapping[str, set[str]]) -> set[tuple[str, str]]:
    """(host, CVE) for each CVE a session of its own recorded on one of `hosts`: on its map host (`beside`: map host -> the
    CVEs a session that looked up no product alone recorded there), or on a map component of it."""
    keyed = RW.rows_with_hosts(st, mp, hosts, beside) if beside else {}
    listed = [(c, cves) for c in RW.components(mp) if (cves := [f["what"] for f in c.get("facts") or () if recorded_cve(f)])]
    return ({(host, cve) for host, keys in keyed.items() for k in keys for cve in beside[k]}
            | {(host, cve) for c, cves in listed for host in hosts if RW.is_component(st, c, host) for cve in cves})


def tries(st: dict, mp: Mapping, cves: Cves) -> Tries:
    """Who owes the try of each CVE recorded on a host, over snapshot `st` and its map; `cves`: the CVE facts workers'
    sessions recorded."""
    products = _products(st, mp, cves)
    rows = {r["scope_item"]: r for r in st["coverage"]}
    own = _own(st, mp, dict.fromkeys(TR.host_of(si) for si in rows),
               cves.beside([w for xs in HS.lookups(st).values() for w in HS.sessions(xs)]))
    shared = {cve for p in products for cve in p.cves}
    if not (shared or own):
        return NONE
    said = _said(st, shared | {cve for _, cve in own})
    works: dict[str, list[str]] = {}
    for si, r in rows.items():
        if LC.takes_work(st, r):
            works.setdefault(TR.host_of(si), []).append(si)

    @cache
    def lists(host: str) -> frozenset[str]:
        return frozenset(f["id"] for f in cve_facts(st, mp, host) if f["exploit"] != "none")

    @cache
    def tries_for(host: str, cve: str) -> str | None:
        """The one row that tries for the CVE on a host, of its rows that take work: one that tried, else the
        row that works the host, else a lead's. None too when the host settled the CVE or keeps it dormant."""
        if said.came[cve].get(host, UNTRIED) > TRIED or host in said.dormant[cve]:
            return None
        return min(works.get(host, ()), default=None,
                   key=lambda si: (si not in said.tried[cve], not TR.works_host(rows[si])))
    owing: dict[str, set[str]] = {}
    for cve, came in said.came.items():
        # a step the host settled or keeps dormant stays with its record; a try in course stays with the one row
        owing[cve] = {si for si in said.held[cve]
                      if came.get(host := TR.host_of(si), UNTRIED) > TRIED or host in said.dormant[cve]}
        owing[cve].update(one for host, how in came.items() if how == TRIED and (one := tries_for(host, cve)) is not None)
    for p in products:
        for cve in p.cves:
            furthest = max(said.came[cve].get(h, UNTRIED) for h in p.hosts)
            able = ((h, si) for h in p.hosts if (si := tries_for(h, cve)) is not None)
            if furthest == PROVED:
                owing[cve].update(si for h, si in able if h in p.runs)
            elif furthest <= TRIED and (one := next((si for h, si in able if cve in lists(h)), None)):
                owing[cve].add(one)
    for host, cve in own:
        if (one := tries_for(host, cve)) is not None:
            owing[cve].add(one)
    steps = {si for sis in works.values() for si in sis if TR.works_host(rows[si])}
    return Tries(owing, frozenset(si for cve in shared for si in (owing[cve] ^ said.held[cve]) & steps))


def reopens(st: dict, mp: Mapping, cves: Cves) -> list[tuple[str, str]]:
    """The closed host rows to reopen, each with a CVE of a product it runs, proved on another host after it
    was done. One the operator set aside, that settled the CVE or that holds a grant of it stays closed."""
    closed = {r["scope_item"]: r for r in st["coverage"]
              if LC.done(r) and TR.works_host(r) and not r.get(LC.BY_OPERATOR)}
    products = _products(st, mp, cves) if closed else []
    if not products:
        return []
    said = _said(st, {cve for p in products for cve in p.cves})
    due: dict[str, dict[str, None]] = {}
    for p in products:
        for cve in p.cves:
            came = said.came[cve]
            for host in p.runs if PROVED in came.values() else ():
                row = closed.get(host)
                if (row is not None and came.get(host, UNTRIED) <= TRIED
                        and said.proof.get(cve, 0) > int(row.get("done_after") or 0)
                        and not any(g["cred"] == cve for g in row.get("revisits", []))):
                    due.setdefault(host, {})[cve] = None
    return [(si, cve) for si in closed for cve in due.get(si, ())]


class Untested(NamedTuple):
    """CVEs of one product that a host which runs it was not tested for, and the product's hosts by how far each came
    with them (`by_state`)."""
    product: str
    cves: list[str]
    hosts: Mapping[int, tuple[str, ...]]


def untested(st: dict, mp: Mapping, cves: Cves) -> list[Untested]:
    """The CVEs a product's lookup recorded that a host running it was not tested for, those of the same hosts together."""
    products = _products(st, mp, cves)
    came = by_host(st, {cve for p in products for cve in p.cves}) if products else {}
    out: dict[tuple, Untested] = {}
    for p in products:
        for cve in p.cves:
            hosts = by_state(came[cve], [h for h in p.hosts if h in p.runs or h in came[cve]])
            if hosts[UNTRIED]:
                out.setdefault((p.words, *hosts.values()), Untested(p.words, [], hosts)).cves.append(cve)
    return list(out.values())
