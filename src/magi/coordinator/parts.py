"""The parts the hosts of a seed are read in: which hosts the next one holds (`cut`) and what its scout is told of them
(`assignment`). The pass is the only starter (`seeding.read_parts`). A part in flight holds its hosts in the pass's works
(`Work.hosts`) and no record does, so a coordinator that starts cuts them again.

A cluster is one unit: one session tells what is alike of hosts that are one thing seen many times. One larger than a
part is split, and its other pieces are cut once its first host is in no part, so that each is given that host's reading."""
from __future__ import annotations

from collections.abc import Collection, Iterable, Sequence
from typing import TYPE_CHECKING, Final

from magi.config import defaults as D
from magi.state import facets as FC
from magi.state import inventory as IV
from magi.state import rank as RK
from magi.state.text import on_lines

if TYPE_CHECKING:
    from .loop import Coordinator

UNITS_MAX: Final = 12       # the clusters, and hosts of none, of a part
HOSTS_MAX: Final = 40       # its hosts, however few clusters they are of


def held(c: Coordinator, si: str = "") -> set[str]:
    """The hosts of the parts in flight, of row `si` when given."""
    from .reconcile import row_of
    return {h for w in c.effects.works.values() if not si or row_of(w.key) == si for h in w.hosts}


def cut(due: Iterable[RK.Host], ranked: RK.Ranking, held: Collection[str]) -> list[RK.Host]:
    """The next part of the hosts `due`, in the order of the list, less those `held`: the first UNITS_MAX clusters and hosts of
    none that fit in HOSTS_MAX. [] when none is left to take."""
    alike: dict[str, list[RK.Host]] = {}
    for h in due:
        first = c.members[0] if (c := ranked.cluster(h.cluster)) is not None else None
        if h.host not in held and first not in held:
            alike.setdefault(h.cluster or h.host, []).append(h)
    part, units = list[RK.Host](), UNITS_MAX
    for unit in alike.values():
        if len(part) + len(unit[:HOSTS_MAX]) <= HOSTS_MAX and units:
            part += unit[:HOSTS_MAX]
            units -= 1
    return part


def _line(h: RK.Host, ranked: RK.Ranking, among: Collection[str], leads: Sequence[str]) -> str:
    c = ranked.cluster(h.cluster)
    alike = "" if c is None or len(c.members) == 1 else (
        f"; one of {len(c.members)} hosts alike" + (f", as {c.members[0]}" if c.members[0] in among and c.members[0] != h.host else ""))
    return (f"- {h.place}. {h.host}: {h.told}{alike}" + (f"; not reached by {', '.join(h.missed)}" if h.missed else "")
            + (f"; its leads: {'; '.join(leads)}" if leads else ""))


def assignment(c: Coordinator, si: str, hosts: Sequence[str]) -> str:
    """The objective of the scout that reads `hosts` of row `si`: each with its place and why it has it, and the leads that
    name it, then the reading of the first host of a cluster that another part read."""
    with c.store.pinned():
        ranked, readings, st = c.store.ranking(), c.store.projected(IV.READINGS).all(), c.store.state
    part = [h for name in hosts if (h := ranked.get(name)) is not None]
    open_leads = FC.unanswered(st)
    leads = {h: [f"{f['id']} {f.get('title') or ''}".strip() for f in open_leads
                 if f.get("scope_item") == h or h in (f.get("title") or "").lower().split()] for h in hosts}
    firsts = dict.fromkeys(cl.members[0] for h in part if (cl := ranked.cluster(h.cluster)) is not None)
    read = [f"- {f} was read: {readings[f].says}" for f in firsts if f not in hosts and f in readings]
    return "\n".join([D.READING["objective"].format(item=si, n=len(part)), "",
                      on_lines([_line(h, ranked, hosts, leads[h.host]) for h in part] + read)])
