"""The operator's products lens: each product a row names or a lookup was booked for, how its lookups stand, and how far
the hosts that run it came with each CVE the lookups recorded (`cve_tries.by_host`)."""
from __future__ import annotations

from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass, field

from .. import cve_tries as CT
from .. import facets as FC
from .. import helpers as HS
from .. import products as PD
from .. import tracks as TR
from ..cve import recorded_cve
from ..text import cut, on_lines

_RANGE_MAX = 120


@dataclass
class _Product:
    words: str
    hosts: dict[str, None] = field(default_factory=dict)        # an ordered set


def _named(st: dict, mp: Mapping) -> dict[str, _Product]:
    """Each product a lookup step of any row is about, by key, with those of the rows' hosts whose map holds it."""
    products: dict[str, _Product] = {}
    for row in st["coverage"]:
        for f in FC.of(row):
            if key := FC.product(f):
                products.setdefault(key, _Product(f["subject"].get("label") or key)).hosts[TR.host_of(row["scope_item"])] = None
    on = PD.run_by(st, mp, {h for p in products.values() for h in p.hosts})
    for key, p in products.items():
        p.hosts = {h: None for h in p.hosts if key in on[h]}
    return products


def _lookup_words(looked: Sequence[HS.Lookup]) -> str:
    """The product's lookups, by how each stands. One the run let start no session counts as none."""
    parts = [f"{word} {ids}" for word, ids in (
        ("looked up by", ", ".join(x.booking["id"] for x in looked if x.answered)),
        ("lookup running", ", ".join(x.booking["id"] for x in looked if x.running)),
        ("lookup failed", ", ".join(x.ended for x in looked if x.failed))) if ids]
    return "; ".join(parts) or "not looked up"


def _ruling_lines(st: dict, key: str) -> list[str]:
    """The ruling that gave product `key` up, or once its lookups failed, the facet to rule out to give it up."""
    if ruled := FC.product_ruling(st, key):
        return [f"  {FC.WORDS[FC.RULED_OUT]} {FC.why_words(FC.FOR_PRODUCT, ruled, 'operator')}"]
    at = FC.to_rule(st, key)
    return [] if at is None else [
        f"  a ruling out of {at.facet['id']} on {at.booking['scope_item']} gives it up on every row"]


def _cve_line(cve: Mapping[str, str], hosts: Collection[str], came: Mapping[str, int]) -> str:
    """One CVE, then `hosts` by how far each came with it (`came`), the furthest first. Those not tested are named only
    when the CVE has public exploit code: no host owes the try of another."""
    by = CT.by_state(came, hosts)
    cells = "; ".join(f"{CT.WORDS[at]} {', '.join(by[at])}" for at in sorted(by, reverse=True)
                      if by[at] and (at != CT.UNTRIED or cve["exploit"] != "none"))
    return f"  {cve['id']} [exploit {cve['exploit']}] range {cut(cve['range'], _RANGE_MAX)}" + (f": {cells}" if cells else "")


def sessions(st: dict) -> list[str]:
    """The sessions whose CVE facts the lens lists."""
    return [w for looked in HS.lookups(st).values() for w in HS.sessions(looked)]


def products_view(st: dict, mp: Mapping, recorded: Mapping[str, Sequence[Mapping]]) -> str:
    """The lens; `recorded` holds the CVE facts of `sessions(st)`, by session."""
    products = _named(st, mp)
    lookups = HS.lookups(st)
    listed = {key: [x for f in HS.newest_cves(lookups.get(key, ()), recorded).values() if (x := recorded_cve(f)) is not None]
              for key in products}
    came = CT.by_host(st, {c["id"] for cves in listed.values() for c in cves})
    shown = [(key, p, looked, any(x.answered for x in looked)) for key, p in products.items()
             if (looked := lookups.get(key, [])) or p.hosts]
    out = [f"PRODUCTS {len(shown)}, {sum(answered for *_, answered in shown)} looked up"]
    for key, p, looked, answered in shown:
        out += [f"{p.words}: {_lookup_words(looked)}", *(() if answered else _ruling_lines(st, key)),
                f"  hosts {len(p.hosts)}: {', '.join(p.hosts) or '-'}",
                *(_cve_line(c, p.hosts, came[c["id"]]) for c in listed[key])]
        if not listed[key] and answered:
            out.append("  no CVE recorded")
    return on_lines(out)
