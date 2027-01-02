"""Progress: what a record adds to the evidence the ledger already holds. docs/architecture/stages.md (Progress) tells
what counts it.

Evidence is a set of content keys and never a count, so what the ledger holds already adds nothing when it is recorded
again. `_SECTIONS` lists the parts of the ledger that hold evidence and the reader of the keys of each. Nothing else is
evidence: a failed or structural attempt, a second `advanced` on a facet, a note or a cleanup leaves the set as it was.

A key holds a recorded value as it was written, so the same fact in other words is a new key."""
from __future__ import annotations

import json
from collections.abc import Callable, Iterator, Mapping
from collections.abc import Set as AbstractSet
from dataclasses import dataclass

from . import access as AC
from . import chain_links as CL
from . import facets as FC
from . import facts as FT
from . import inventory as IV
from . import rows as RW
from .directory import OBJECT_KINDS, PKI_KINDS, held_shares, served_domains
from .findings import entry_points, findings, linked
from .fold import projection as PR
from .fold.registry import TOUCHES
from .tracks import hostkey

Key = tuple[str | int | None, ...]
Evidence = frozenset[Key]


@dataclass(frozen=True, slots=True)
class _Target:
    """A target by its coverage row, its host, the names it goes by (`rows.names_of`), its first map host with those of the
    addresses it holds, and the names its map hosts give it."""
    si: str
    host: str
    names: frozenset[str]
    hosts: list[dict]
    called: set[str]

    @classmethod
    def of(cls, st: Mapping, mp: Mapping, si: str) -> _Target:
        hosts = RW.machine(st, mp, si)
        return cls(si, hostkey(si), RW.names_of(si), [*hosts[:1], *(h for h in hosts[1:] if not RW.is_map_host(h, si))],
                   RW.names_with(si, hosts))


def _hosts(st: dict, mp: Mapping, t: _Target | None) -> Iterator[Key]:
    """The ports and facts of every map host, or of the target's own."""
    for h in RW.hosts(mp) if t is None else t.hosts:
        yield from (("hosts", h["host"], "port", p["port"], p["proto"]) for p in h.get("ports") or [])
        yield from (("hosts", h["host"], "fact", FT.key(f["what"]), f["value"]) for f in h.get("facts") or [])


def _components(st: dict, mp: Mapping, t: _Target | None) -> Iterator[Key]:
    """The entrypoints and facts of the map components."""
    for c in RW.components(mp) if t is None else RW.components_of(st, mp, t.si):
        yield from (("components", c["path"], "entrypoint", e["name"]) for e in c.get("entrypoints") or [])
        yield from (("components", c["path"], "fact", FT.key(f["what"]), f["value"]) for f in c.get("facts") or [])


# no sections of the snapshot: what `EventStore.evidence` loads of the target beside it
RECORDS = "finding_records"     # the ids of the findings' instances and their entry points
RIGHTS = "rights"               # what `access.held` tells


def _findings(st: dict, mp: Mapping, t: _Target | None) -> Iterator[Key]:
    """The ids of findings, instances and entry points. Only the entry points of a finding's own draft are on its row;
    the instances and theirs are what `EventStore.evidence` loaded under RECORDS."""
    for f in findings(st):
        if t is None or linked(f, t.si):
            yield ("findings", str(f["id"]))
        yield from (("findings", e["id"]) for e in entry_points(f) if t is None or e.get("scope_item") == t.si)
    yield from (("findings", i) for i in st.get(RECORDS, ()))


def _dead_ends(st: dict, mp: Mapping, t: _Target | None) -> Iterator[Key]:
    """Each dead end by its target, objective and failure signature."""
    yield from (("dead_ends", d.get("target"), d.get("objective"), d.get("failure_signature"))
                for d in st.get("dead_ends") or [] if t is None or d.get("target") in t.names)


def _creds(st: dict, mp: Mapping, t: _Target | None) -> Iterator[Key]:
    """Where each credential was found, and the services it is recorded for. Where it is only suspected is no evidence
    yet."""
    for c in st.get("cred_approvals") or []:
        ref, found = c["cred"], c.get("found_on") or ""
        if found and (t is None or found in t.names or hostkey(found) == t.host):
            yield ("cred_approvals", ref, "found_on", found)
        yield from (("cred_approvals", ref, "service", w, s)
                    for w, services in (c.get("services") or {}).items() if t is None or w in t.names
                    for s in services)


def _rights(st: dict, mp: Mapping, t: _Target | None) -> Iterator[Key]:
    """Each right, up to its strength: one that got weaker or was shown by another credential is no new one."""
    r: AC.Right
    for r in st.get(RIGHTS, ()):
        who = r.account.casefold() or r.creds[0]
        yield from ((AC.ACCESS, who, r.realm, r.host, r.place, r.service, n) for n in range(AC.LOGS_IN, r.strength + 1))


def _chain(st: dict, mp: Mapping, t: _Target | None) -> Iterator[Key]:
    """The links of the attack chain, a target's those with an end on it. The status is part of the key, so taking a link back is new
    evidence."""
    at = CL.ended(st)

    def on(link: Mapping) -> set[str]:
        row = at.get(CL.ends(link)) or {}
        return {link["from"], link["to"], *(e["host"] for e in (row.get("start"), row.get("end")) if e and "host" in e)}
    yield from (("attack_chain", *CL.ends(link), link.get("credential"), link.get("status"))
                for link in st.get("attack_chain") or [] if t is None or not t.called.isdisjoint(on(link)))


def _facets(st: dict, mp: Mapping, t: _Target | None) -> Iterator[Key]:
    """The facets achieved, advanced or closed by an answer, as they stand. A facet's opening, a "does not apply", a
    ruling and a rank are no evidence."""
    for r in st["coverage"]:
        if t is not None and r["scope_item"] != t.si:
            continue
        si = r["scope_item"]
        for f, a in FC.recorded(st, si):
            if a.get("achieved"):
                yield ("attempts", si, f["name"], "achieved")
            if a.get("advanced"):
                yield ("attempts", si, f["name"], "advanced")
            if "scope_item" not in f and FC.answers(si, f, a.get("answer")):
                yield ("attempts", si, f["name"], "answered")


def _directory(st: dict, mp: Mapping, t: _Target | None) -> Iterator[Key]:
    """Each attribute of a directory domain and of its objects, and each membership; for a target, those of the domains
    it serves."""
    for d in (st.get("directory") or []) if t is None else served_domains(st, t.called):
        dom = d["domain"]
        yield from (("directory", dom, k, d[k]) for k in ("netbios", "sid") if k in d)
        if "counts" in d:
            yield ("directory", dom, "counts", json.dumps(d["counts"]))
        yield from (("directory", dom, "host", h) for h in d["hosts"])
        for kind in (*OBJECT_KINDS, *PKI_KINDS):
            yield from (("directory", dom, kind, o["key"], k, json.dumps(v) if isinstance(v, (list, dict)) else v)
                        for o in d.get(kind) or () for k, v in o.items() if k != "key")
        yield from (("directory", dom, "membership", m["member"], m["group"]) for m in d["memberships"])


def _shares(st: dict, mp: Mapping, t: _Target | None) -> Iterator[Key]:
    """Each share, and what each identity could do on it."""
    for r in (st.get("shares") or []) if t is None else held_shares(st, t.called):
        for s in r["shares"]:
            name = s["name"].lower()
            yield ("shares", r["host"], name)
            yield from (("shares", r["host"], name, a["identity"], k, a[k])
                        for a in s["access"] for k in ("read", "write") if k in a)


def _inventory(st: dict, mp: Mapping, t: _Target | None) -> Iterator[Key]:
    """Each inventory asset and what was learned of it, but not its evidence text. A class, a liveness or a bucket that
    returns after another replaced it is no new key, since `learned` keeps each one the entry has held."""
    for e in IV.loaded(st):
        if t is not None and e.get("scope_item") not in t.names:
            continue
        asset = e["asset"]
        yield (IV.SECTION, asset)
        yield from ((IV.SECTION, asset, k, v) for k in ("learned", "services", "resolves_to", "mx") for v in e[k])


_SECTIONS: dict[str, Callable[[dict, Mapping, _Target | None], Iterator[Key]]] = {
    "hosts": _hosts, "components": _components, "findings": _findings, "dead_ends": _dead_ends,
    "cred_approvals": _creds, AC.ACCESS: _rights, "attack_chain": _chain, "attempts": _facets, "directory": _directory, "shares": _shares,
    IV.SECTION: _inventory}


def sections_of(kind: str) -> frozenset[str]:
    """The evidence sections an event of `kind` can add to; none for a note or a cleanup."""
    return frozenset({*TOUCHES.get(kind, {}), *(p.name for p in PR.moving(kind))} & _SECTIONS.keys())


def evidence(st: dict, mp: Mapping, si: str | None = None, sections: AbstractSet[str] | None = None) -> Evidence:
    """The evidence of target `si`, or of the whole ledger, in all sections or in those named. A snapshot holds neither
    the inventory nor the findings' instances nor the rights: `EventStore.evidence` is the read that loads them into
    `st`."""
    t = None if si is None else _Target.of(st, mp, si)
    keys: set[Key] = set()
    for name, rows in _SECTIONS.items():
        if sections is None or name in sections:
            keys.update(rows(st, mp, t))
    return frozenset(keys)


def gained(before: Evidence | None, after: Evidence) -> bool:
    """Whether `after` holds evidence that `before` lacked: progress. With None before, any evidence is new."""
    return not after <= (before or frozenset())
