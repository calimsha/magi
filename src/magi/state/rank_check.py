"""What came of the hosts that show each signal of `content/rank.yaml`, for the operator who orders that file.

Nothing decides by it. It describes a ledger as it stands, with the signals a host shows at this moment and not those it
was promoted on. A finding names no family, so it counts for every signal of its hosts, by its accepted severity."""
from __future__ import annotations

from collections.abc import Iterator, Mapping
from typing import TYPE_CHECKING, NamedTuple

from . import findings as FD
from . import not_tested as NT
from . import rank as RK
from . import rows as RW
from . import tracks as TR

if TYPE_CHECKING:
    from .store import EventStore


class Shown(NamedTuple):
    """The hosts that show `signal`, counted."""
    signal: RK.Signal
    promotes: bool              # the signal stands above the floor
    hosts: int
    promoted: int               # a promotion made them targets
    worked: int                 # a session worked them
    found: int                  # with an accepted finding of medium or more
    lesser: int                 # with accepted findings, all below medium or unrated
    without: tuple[str, ...]    # the worked ones that are not among `found`


class Check(NamedTuple):
    """The check of one ledger."""
    signals: tuple[Shown, ...]          # in the order of the file
    floor: str                          # the file's sentence of its floor
    unshown: tuple[str, ...]            # `found` hosts with no signal above the floor, those outside the list last
    unplaced: tuple[RK.Unplaced, ...]


def _on(st: Mapping, f: dict) -> Iterator[str]:
    """The hosts finding `f` is on: those of the rows its records stand on and those it was confirmed on."""
    for rec in (f, *FD.holding(f)):
        if (si := rec.get("scope_item")) and (host := RW.own_host(st, si)) is not None:
            yield host
        yield from rec.get("hosts") or ()


def check(store: EventStore, st: dict) -> Check | None:
    """The check of `store`'s ledger, `st` its snapshot read in the caller's pin. None while the inventory holds
    nothing: there is then nothing to promote from."""
    if not store.inventory.count():
        return None
    ranked, file = store.ranking(), RK.table()

    def listed(name: str) -> str:
        return name if (h := ranked.get(name)) is None else h.host

    promoted, worked = set[str](), set[str]()
    for r in st["coverage"]:
        if (own := RW.own_host(st, r["scope_item"])) is not None:
            if TR.from_inventory(r):
                promoted.add(listed(own))
            if NT.worked(r):
                worked.add(listed(own))
    medium = FD.severity_rank("medium")
    found, lesser = set[str](), set[str]()
    for f in filter(FD.accepted, FD.findings(st)):
        (found if FD.severity_rank(f["severity"]) <= medium else lesser).update(map(listed, _on(st, f)))
    lesser -= found

    showing: dict[str, list[str]] = {}
    for h in ranked.hosts:
        for s in h.signals:
            showing.setdefault(s.id, []).append(h.host)
    out = []
    for s, _ in file.signals:
        hosts = showing.get(s.id, [])
        out.append(Shown(s, file.bands[s.band].promotes, len(hosts), len(promoted.intersection(hosts)),
                         len(worked.intersection(hosts)), len(found.intersection(hosts)), len(lesser.intersection(hosts)),
                         tuple(h for h in hosts if h in worked and h not in found)))
    unshown = [h.host for h in ranked.hosts if h.host in found and not h.band.promotes]
    outside = sorted(found.difference(h.host for h in ranked.hosts))
    return Check(tuple(out), file.floor, (*unshown, *outside), ranked.unplaced)
