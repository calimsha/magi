"""The text lenses over the ledger: `view` renders one over a snapshot, `viewed` over a store.

A lens reads the (state, map) snapshot and what `Logged` holds beside it, since the log, the run tables and the
inventory are no part of the snapshot. The sets of lens names below say which lens reads what. A finding's instances and
the decision on its capability are not in the snapshot either: the lenses that list them are given copies of the
findings' rows that carry them.

What `viewed` prints is of one head of the ledger. No lens reads the clock: the caller's time is `Logged.now`. A planner
lens named with a section (`planner.SECTIONS`) prints that section alone, a page at a time."""
from __future__ import annotations

import json
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from typing import TYPE_CHECKING, Any

from .. import access as AC
from .. import capability as CP
from .. import families as FAM
from .. import inventory as IV
from .. import not_tested as NT
from .. import rank as RK
from .. import rank_check as RC
from .. import rows as RW
from .. import steers as ST
from ..facets import FACET_ORIGINS, FacetPlace, with_proofs
from ..findings import linked
from ..fold.control import SETTINGS
from ..fold.map import CVES
from ..frozen import freeze
from ..landing import scouted
from ..queries import NoteLine, note_lines
from ..refusal import Refused
from . import access, debrief, directory, planner, products, spawn, status

if TYPE_CHECKING:
    from ..store import EventStore


@dataclass(frozen=True)
class Logged:
    """What a lens reads beside the snapshot."""
    notes: Sequence[NoteLine] = ()
    landing: Mapping[str, Any] | None = None        # the newest landing of the repository row the lens is for
    inventory: status.Digest | None = None
    cluster: spawn.ClusterBrief | None = None
    end: Mapping[str, Any] | None = None            # the run end the debrief says the run closed out by
    cves: Mapping[str, Sequence[Mapping]] = field(default_factory=dict)     # CVE facts by session
    left: NT.NotTested = NT.NOTHING
    unclassed: Sequence[FAM.Unclassed] = ()         # the scans' detections no family holds
    check: RC.Check | None = None                   # what came of the hosts that show each signal
    places: Sequence[FacetPlace] = FACET_ORIGINS    # the `order.facets` of the run's kind of work
    now: datetime | None = None                     # the caller's time; without it no refused login is counted


def _spawn_brief_lens(st: dict, mp: Mapping, scope_item: str | None, logged: Logged) -> str:
    if not scope_item:
        raise ValueError("scope_item required for spawn-brief")
    return spawn.spawn_brief(st, mp, scope_item, cluster=logged.cluster, planner=ST.since(st) != 0, now=logged.now)


_LENS_VIEWS: dict[str, Callable[[dict, Mapping, str | None, Logged], str]] = {
    "brief": lambda st, mp, si, logged: status.brief(st, inventory=logged.inventory, mp=mp),
    "next": lambda st, mp, si, logged: status.fmt_next(st, mp, AC.held(st, mp), logged.places, now=logged.now),
    "chain": lambda st, mp, si, logged: planner.chain(st, mp, inventory=None, places=logged.places, now=logged.now),
    "planner-chain": lambda st, mp, si, logged: planner.chain(st, mp, planner=True, inventory=logged.inventory,
                                                              places=logged.places, now=logged.now),
    "planner-brief": lambda st, mp, si, logged: status.brief(st, planner=True, inventory=logged.inventory, mp=mp),
    "spawn-brief": _spawn_brief_lens,
    "seed-summary": lambda st, mp, si, logged: planner.seed_summary(st, mp),
    "surfaces": lambda st, mp, si, logged: planner.surfaces(st, si, logged.landing),
    "rehydrate": lambda st, mp, si, logged: status.rehydrate(st, mp, logged.notes, inventory=logged.inventory,
                                                             places=logged.places, now=logged.now),
    "debrief": lambda st, mp, si, logged: debrief.debrief(st, mp, logged.notes, logged.end, logged.left,
                                                 logged.unclassed, logged.check),
    "directory": lambda st, mp, si, logged: directory.directory_view(st),
    "access": lambda st, mp, si, logged: access.access_view(st, mp),
    "products": lambda st, mp, si, logged: products.products_view(st, mp, logged.cves),
    "raw": lambda st, mp, si, logged: json.dumps({"state": st, "map": dict(RW.materialised(mp))}, indent=2,
                                                 ensure_ascii=False),
}
LENSES = tuple(_LENS_VIEWS)
NOTE_LENSES = frozenset({"rehydrate", "debrief"})        # the operator's note lines
LANDING_LENSES = frozenset({"surfaces"})                 # their repository row's newest landing
INVENTORY_LENSES = frozenset({"brief", "planner-brief", "planner-chain", "rehydrate"})   # the inventory's digest
PLANNER_LENSES = frozenset({"planner-brief", "planner-chain"})      # they can print a section alone
READING_LENSES = frozenset({"planner-chain"})            # what the scouts read of the lists and ranges, a model's text
DIGEST_SECTIONS = frozenset({"inventory", "readings"})   # the sections that read the inventory's digest
CLUSTER_LENSES = frozenset({"spawn-brief"})              # their row's cluster and its siblings
INSTANCE_LENSES = frozenset({"debrief", "spawn-brief", "raw"})      # the instances of findings
# the decision on a finding's capability, and the finding that proves a lead
DECISION_LENSES = frozenset({"debrief", "spawn-brief", "planner-brief", "planner-chain"})
# How a lens reads the map's hosts and components, which the snapshot does not hold (`rows.MapView`): the first set
# prints them whole, the second asks their tables while it renders, so inside the read transaction; the others ask none.
WHOLE_MAP_LENSES = frozenset({"raw"})
ROW_MAP_LENSES = frozenset({"brief", "planner-brief", "next", "spawn-brief", "seed-summary", "rehydrate", "debrief", "chain",
                            "planner-chain", "access", "products"})


def view(st: dict, mp: Mapping, lens: str, scope_item: str | None = None, logged: Logged = Logged(),
         section: str | None = None, offset: int = 0) -> str:
    """The snapshot through `lens`; `scope_item` is the row a spawn-brief or a surfaces lens is for. ValueError for a
    lens, a row or a section that cannot be printed."""
    if lens not in _LENS_VIEWS:
        raise ValueError(f"unknown lens {lens!r}; one of {', '.join(LENSES)}")
    if section is None and not offset:
        return _LENS_VIEWS[lens](st, mp, scope_item, logged)
    return _section(st, mp, lens, section, offset, logged)


def viewed(store: EventStore, lens: str, scope_item: str | None = None, section: str | None = None,
           offset: int = 0, *, end: Mapping[str, Any] | None = None,
           places: Sequence[FacetPlace] = FACET_ORIGINS, now: datetime | None = None) -> str:
    """`store`'s ledger through `lens` (`view`), all of it read at one head; `Refused` for what the lens refuses.
    `end`: the run end a debrief states when it is written before its `run.end` is recorded."""
    with store.borrowed() as (st, mp):
        if lens in INSTANCE_LENSES:
            st = _with_instances(store, st, scope_item if lens == "spawn-brief" else None)
        if lens in DECISION_LENSES:
            st = with_proofs(store, CP.with_decisions(store, st))
        digest = None
        if lens in INVENTORY_LENSES and (section is None or section in DIGEST_SECTIONS):
            tally = store.inventory.tally(RW.own_names(st))
            read = section == "readings" or (section is None and lens in READING_LENSES)
            digest = status.Digest(tally, RK.waiting(store, st) if _funnelled(store, tally) else (),
                                   IV.promoted_in_run(store.log), RK.parts_read(store) if read else (),
                                   RK.readings(store) if read else ())
        logged = Logged(note_lines(store) if lens in NOTE_LENSES else (),
                        scouted(store, scope_item) if lens in LANDING_LENSES and scope_item else None,
                        digest,
                        spawn.cluster_brief(store, scope_item) if lens in CLUSTER_LENSES and scope_item else None,
                        (end or store.log.last("run.end")) if lens == "debrief" else None,
                        store.projected(CVES).by_session(products.sessions(st)) if lens == "products" else {},
                        NT.not_tested(store, st, mp) if lens == "debrief" else NT.NOTHING,
                        FAM.unclassed(mp) if lens == "debrief" else (),
                        RC.check(store, st) if lens == "debrief" else None, places, now)
        if lens in WHOLE_MAP_LENSES:
            mp = RW.materialised(mp)
        elif lens in ROW_MAP_LENSES or section is not None:
            return _rendered(st, mp, lens, scope_item, logged, section, offset)
    return _rendered(st, mp, lens, scope_item, logged, section, offset)


def _rendered(st: dict, mp: Mapping, lens: str, scope_item: str | None, logged: Logged, section: str | None,
              offset: int) -> str:
    try:
        return view(st, mp, lens, scope_item, logged, section, offset)
    except ValueError as e:
        raise Refused(str(e)) from None


def _with_instances(store: EventStore, st: dict, si: str | None) -> dict:
    """`st` with the rows of the findings about row `si`, or of all for None, carrying their instances; frozen as the
    snapshot it was lent is."""
    rows = st["findings"] if si is None else [f for f in st["findings"] if linked(f, si)]
    attached = {f["id"]: f for f in store.instances.attached(rows)}
    return {**st, "findings": freeze([attached.get(f["id"], f) for f in st["findings"]])}


def _funnelled(store: EventStore, tally: IV.Tally) -> bool:
    """Whether the run works a range as a funnel (ADR-0032): its inventory holds entries, or its targets are admitted
    from it."""
    return bool(tally.total) or store.projected(SETTINGS).admission() == IV.BY_INVENTORY


def _section(st: dict, mp: Mapping, lens: str, section: str | None, offset: int, logged: Logged) -> str:
    if section is None:
        raise ValueError(f"an offset is a row of a section: name one of {', '.join(planner.SECTIONS)}")
    if lens not in PLANNER_LENSES:
        raise ValueError(f"the {lens} lens prints no section alone: name a section to {' or '.join(sorted(PLANNER_LENSES))}")
    if section not in planner.SECTIONS:
        raise ValueError(f"unknown section {section!r}; one of {', '.join(planner.SECTIONS)}")
    if offset < 0:
        raise ValueError(f"offset {offset}: a section's rows start at 0")
    return planner.section_page(st, mp, lens, section, offset, inventory=logged.inventory)
