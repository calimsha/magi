"""Tracks on the coordinator's side: which rows wait for their scout and which repositories for their audit surfaces
(`pending`), and the launch of a surface's first stage (`first_stage`).

A row that `pending` lists takes no handler. Where the engagement admits by its inventory, the work of a container row
is that inventory: no handler works the row or a track of it, and the tracks it has are set aside.

The scouts and a repository's landing run in `seeding.py`. Which tracks a row takes is `magi.state.tracks`'s, what a
landing holds `magi.state.landing`'s; docs/architecture/tracks.md tells the whole."""
from __future__ import annotations

from collections.abc import Collection, Mapping
from typing import TYPE_CHECKING, Any, Literal

from magi.engagement import threads as TH
from magi.state import gates as GT
from magi.state import landing as LD
from magi.state import lifecycle as LC
from magi.state import rows as RW
from magi.state import supports as SU
from magi.state import tracks as TR

from . import directives as DR
from . import driver as DV
from . import ordering as OR
from . import policy as P
from .memory import Launch, kept_in, rows_with
from .targets import by_inventory, inventory_kind

if TYPE_CHECKING:
    from magi.state import EventStore

    from .loop import Coordinator

# What a row waits for. `scout`: that one starts; `wait`: that a running session or scout is settled; `read`: the
# reading of an inventory's hosts; `ready`: a repository's landing; `landed`: the audit surfaces the planner opens
Status = Literal["ready", "scout", "wait", "landed", "read"]
SURFACE = "open_surface"        # the planner's directive that opens a repository's audit surfaces


def dropped(store: EventStore, h: str) -> set[str]:
    """The track slugs that a `coverage.tracks` record of row `h` dropped, whoever recorded it."""
    return {s for e in store.log.tail(0, ("coverage.tracks",), scope_item=h) for s in e.get("dropped") or ()}


def openings(store: EventStore, h: str) -> dict[str, dict]:
    """The newest `coverage.tracks` record of row `h` that added each track, by slug. Its actor gave the track's reason,
    and its `refs` go to the track's first stage."""
    return {s: e for e in store.log.tail(0, ("coverage.tracks",), scope_item=h) for s in e.get("added") or ()}


def enabled(c: Coordinator) -> bool:
    """Whether the engagement cuts its repositories into audit surfaces, by the `tracks` setting in force."""
    return bool(c.settings.value("tracks"))


def cut(c: Coordinator, si: str) -> bool:
    """Whether row `si` is a repository that the engagement cuts into audit surfaces."""
    return enabled(c) and TR.is_repo(c.store.state, si)


def components(c: Coordinator, si: str) -> list[dict]:
    return c.store.read(lambda st, mp: RW.components_of(st, mp, si))


def surfaces_directed(c: Coordinator) -> bool:
    """Whether the planner opens a repository's audit surfaces, itself or by its card in `supervised` mode. A
    repository's landing then settles on the planner's reading."""
    return DR.directs(SURFACE, c.cfg)


def carded(c: Coordinator) -> set[str]:
    """The rows for which one of the planner's cards, for an audit surface on them, waits for the operator."""
    return {str((p.get("args") or {}).get("target"))
            for p in TH.unsettled(TH.records(c.eng_dir, TH.PLANNER), DR.SURFACE_COMMAND)}


def rescout_owed(st: Mapping[str, Any], si: str) -> bool:
    """Whether row `si` waits for its scout. Until the pass has settled that scout's ending, the row gets no track, no
    split and no handler."""
    return kept_in(st, si).rescout or TR.awaits_scout(st, si)


def no_handler(c: Coordinator, si: str, st: Mapping | None = None) -> bool:
    """Whether no handler works row `si`, in any state: a network's row, any container row whose work is its inventory, or
    a track of one. It gets no track."""
    return RW.container(host := TR.host_of(si)) == "cidr" or inventory_kind(c, host, st) is not None


def inventory_owed(c: Coordinator, si: str, st: Mapping | None = None) -> bool:
    """Whether row `si` is a container row that takes work, its inventory. Scouts run the inventory's stages one after
    another, then its hosts are read in parts and the row closes."""
    if not by_inventory(c):
        return False
    st = c.store.state if st is None else st
    if inventory_kind(c, si, st) is None:
        return False
    r = TR.coverage_row(st, si)
    return r is not None and LC.takes_work(st, r)


def read_owed(c: Coordinator, si: str, st: Mapping) -> bool:
    """Whether open container row `si` has every scout of its own behind it, so that only its hosts are left: to be read
    where it owes its inventory, to get their rows where it is a network's."""
    kind, network = inventory_kind(c, si, st), RW.container(si) == "cidr"
    return (kind is not None or network) and kept_in(st, si).inventory_stages >= (
        1 if kind is None else P.inventory_stages(c.cfg, kind))


def set_aside_tracks(c: Coordinator) -> None:
    """Where the engagement admits by its inventory, defer the container rows' open tracks that no session works and
    close their gates in the same write. What a decided gate already did, a scope rule or a placed host, stands."""
    if not by_inventory(c):
        return
    st = c.store.state
    aside: dict[str, list[str]] = {}
    for r in st["coverage"]:
        host = r.get("parent")
        if (TR.is_track(r) and host and not LC.done(r) and r["scope_item"] not in c.running
                and inventory_kind(c, host, st) is not None):
            aside.setdefault(host, []).append(r["scope_item"])
    for host, tracks in aside.items():
        gates = [g for si in tracks for g in GT.of(st, si)]
        note = f"set aside: admission is inventory, and no handler works a track of {host}, whose work is its inventory"
        if c.apply_many([*({**LC.defer_event(si, note), LC.BY_INVENTORY: True} for si in tracks),
                         *({"kind": "gate.close", "scope_item": g["handler"], "next_step": g["next_step"]}
                           for g in gates)]) is None:
            continue
        closed = "; ".join(f"{g['kind']} on {g['handler']} ({g['status']}): {g['next_step'][:80]}" for g in gates)
        text = (f"{host}: admission is inventory — its track(s) {', '.join(tracks)} are set aside, no handler works "
                "them" + (f", and their gate(s) are closed, no decision reaching a session: {closed}" if gates else "")
                + f"; /reopen {host} runs its inventory when the row is not open")
        c.log(f"  {text}")
        c.journal("target", text[:900], scope_item=host)


def _rescouts(c: Coordinator, st: dict[str, Any], mp: RW.MapView, held_back: Collection[str]) -> dict[str, Status]:
    """The rows that wait for a scout, or for what their hosts are still owed (`read_owed`), and that nothing else holds:
    no ask, no pending gate, no path that is down or not yet asked about, no scope entry before theirs (`held_back`). The
    open row of a network waits for either, whoever made it or opened it again."""
    held = rows_with(st, "rescout")
    marked = [si for r in st["coverage"] if (si := r["scope_item"]) in held or TR.awaits_scout(st, si) or RW.container(si) == "cidr"]
    owing = [si for r in st["coverage"] if inventory_owed(c, si := r["scope_item"], st)] if by_inventory(c) else []
    marked += [si for si in owing if si not in marked]
    out: dict[str, Status] = {}
    for si in marked:
        r = TR.coverage_row(st, si)
        if (r is None or TR.host_of(si) in held_back or LC.row_held(st, r) or GT.holding(st, si)
                or SU.down(st, mp, si) is not None or DV.unlooked(c, si) is not None):
            continue
        if LC.done(r):
            continue
        # a session may still run on the row, or on a track of it, from before its admission went by the inventory
        out[si] = ("wait" if si in c.effects.scouting or any(TR.host_of(k) == si for k in c.running)
                   else "read" if read_owed(c, si, st) else "scout")
    return out


def pending(c: Coordinator) -> dict[str, Status]:
    """The rows that wait for their scout and the repositories that wait for their audit surfaces, each with what it
    waits for. A row the operator holds, or whose scope entry waits for others to close, is left out."""
    with c.store.borrowed() as (st, mp):
        held_back = OR.waiting(c, st)
        out = _rescouts(c, st, mp, held_back)
    # with no repository of the scope cut into surfaces, no row is held against the whole scope below
    if not (enabled(c) and any(x["kind"] == "repo" for x in st.get("scope") or ())):
        return out
    marked, containers = rows_with(st, "rescout"), TR.containers(st)
    worked = {h["scope_item"] for h in st["handlers"]}
    directed = surfaces_directed(c)
    landed = LD.landings(c.store) if directed else {}
    cards: set[str] | None = None if directed else set()        # `carded`, read once a repo given no surface asks
    for r in st["coverage"]:
        si = r["scope_item"]
        if (not TR.is_repo(st, si) or si in marked or LC.state(r) != LC.UNTOUCHED or si in containers or si in worked
                or si in held_back or LC.row_held(st, r)):
            continue
        if c.memory.m(si).kept.audited_whole:
            if cards is None:
                cards = carded(c)
            if si in cards:
                out[si] = "landed"
        else:
            out[si] = "landed" if si in landed else "ready"
    return out


def surveying(c: Coordinator) -> bool:
    """Whether the run is still at its first look, with nothing for the planner to read: no handler worked a row, and
    every row that could take one waits for its scout or for the harness's recon of it."""
    st = c.store.state
    if st["handlers"]:
        return False
    waits, held_back = pending(c), OR.waiting(c, st)
    rows = [r["scope_item"] for r in st["coverage"] if LC.takes_work(st, r) and r["scope_item"] not in held_back]
    return bool(rows) and all(waits.get(si) in ("scout", "wait", "read") or DV.holds(c, si) for si in rows)


def first_stage(c: Coordinator, si: str, slug: str) -> Launch:
    """The launch of an audit surface's first stage: its objective with the reason recorded for it, the skill of its
    first family, and the references recorded for it before the surface's own."""
    st = c.store.state
    opened = openings(c.store, TR.host_of(si)).get(slug) or {}
    obj, stop = TR.objective(slug, si, why=opened.get("added", {}).get(slug), by=opened.get("actor"))
    if TR.is_module(slug) and (repo := TR.repository(st, si)):
        obj += MODULE_STEPS.format(repo=repo, slug=slug)
    fams = TR.families(slug, [m.name for m in c.rt.skills.index()])
    t = TR.track_of(slug)
    refs = (*(opened.get("refs") or {}).get(slug, ()), *(t.refs if t else ())) if fams else ()
    return Launch(obj, stop, skill=fams[0] if fams else None, refs=tuple(dict.fromkeys(refs)))


# What a business module's surface reads after its objective; its facets come from its repository's landing
MODULE_STEPS = (" Its entry points are the rows gate_census(repo=\"{repo}\") lists under surface `{slug}`. A facet your "
                "brief lists as `unauthorised write: <path>` is the entry point among those rows at <path> (each "
                "directory in lower-case words joined by `-`) the census counted writing with no authorization idiom: "
                "read it, then record_attempt that facet achieved with the finding drafted when "
                "an unauthorised caller reaches the write, or structural naming where its check is enforced.")
