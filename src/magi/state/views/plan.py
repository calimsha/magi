"""A run's facets, the planner's rank, the standing orders and the steers as data. The status lens, the debrief, the web
and the `state` commands all read them here, so that no two of them count or word the same thing differently.

A withdrawn facet is neither counted nor listed. A facet that the map closes reads open where no map is given. A facet's
name and reasons are texts a worker may have written, so the planner's neutral lens takes only counts, ids and kinds
from here (`views.status`). The rank is given as recorded: whether a planner reads it is for the caller to say."""
from __future__ import annotations

from collections import Counter
from collections.abc import Collection, Iterable, Mapping, Sequence
from typing import TYPE_CHECKING, Any, Final

from .. import facets as FC
from .. import inbox as IB
from .. import pipeline_runs as RN
from .. import staged as SG
from .. import standing as SD
from .. import steers as ST
from ..rows import find
from .common import counted

if TYPE_CHECKING:
    from ..log import Log

HeldRow = tuple[str, list[tuple[dict, str]]]

OWING_ROWS: Final = 50          # rows `plan` lists as owing
STEERS_SHOWN: Final = 30        # steers `steers` lists, those still to reach a session first
STATE_ORDER: Final = (FC.OPEN, FC.WAITING, FC.DORMANT, FC.RULED_OUT, FC.CLOSED)   # a list's order, owing first
_FACET_KEYS: Final = ("claim", "site", "for_class", "serves", "ruling", "refused")
_TRIED_KEYS: Final = ("goal", "answer", "said")


def origin(f: Mapping) -> str:
    return str(f["origin"])


def held(st: dict, mp: Mapping | None) -> list[HeldRow]:
    """Every coverage row that holds a facet not withdrawn, with those facets and their states; the leads a row owes are
    among its facets."""
    out: list[HeldRow] = []
    leads = FC.leads_by_row(st)
    for r in st.get("coverage") or ():
        if live := [(f, s) for f, s in FC.states(st, r["scope_item"], mp, leads=leads) if s != FC.WITHDRAWN]:
            out.append((r["scope_item"], live))
    return out


def counts(pairs: Iterable[tuple[Mapping, str]]) -> dict[str, int]:
    """How many of the facets `pairs` are in each state that one is in, in the order of `facets.STATES`."""
    by = Counter(s for _, s in pairs)
    return {s: by[s] for s in FC.STATES if by[s]}


def origins(pairs: Iterable[tuple[Mapping, str]]) -> dict[str, int]:
    """How many of the facets `pairs` are of each origin that one has, in the order of `facets.ORIGINS`."""
    by = Counter(origin(f) for f, _ in pairs)
    return {o: by[o] for o in FC.ORIGINS if by[o]}


def tally(rows: Iterable[HeldRow]) -> dict[str, Any]:
    """The run's facets: how many, on how many rows, by state and by origin."""
    pairs = [p for _, ps in rows for p in ps]
    return {"facets": len(pairs), "rows": len({si for si, _ in rows}), "state": counts(pairs), "origin": origins(pairs)}


def tally_words(t: Mapping[str, Any]) -> str:
    """A `tally` in words: `3 open, 1 ruled out; by origin 3 content, 1 session`."""
    return f"{counted(t['state'], FC.WORDS)}; by origin {counted(t['origin'])}"


def row_words(pairs: Sequence[tuple[dict, str]]) -> str:
    """The facets `pairs` of one row in words, then by the phase of their declaration once one has a declaration."""
    phases = Counter((f.get("decl") or {}).get("phase") or "none" for f, _ in pairs)
    by = {p: phases[p] for p in (*FC.PHASES, "none") if phases[p]}
    return tally_words(tally([("", list(pairs))])) + (f"; by phase {counted(by)}" if by.keys() - {"none"} else "")


def row_counts(st: dict, mp: Mapping | None, si: str) -> dict[str, int]:
    return counts((f, s) for f, s in FC.states(st, si, mp) if s != FC.WITHDRAWN)


def pursued(st: dict, si: str) -> set[str]:
    """The ids of the facets that the running stage of row `si` names, or the next one that waits for a start."""
    h = find(st.get("handlers") or (), "scope_item", si) or {}
    queued = SG.entry(st, si) or {}
    return {*(h.get("facets") or () if h.get("status") == "active" else ()), *(queued.get("facets") or ())}


def rank_data(st: dict) -> dict[str, Any] | None:
    """The rank in force as recorded, None while none stands: none was recorded, or the newest one is a clear."""
    rank = st.get("facet_rank") or ()
    if not rank or not rank[-1].get("ids"):
        return None
    r = rank[-1]
    return {"ids": list(r["ids"]), "reason": r.get("reason") or "", "by": r.get("by"), "ts": r.get("ts")}


def _declared(f: Mapping) -> dict[str, Any] | None:
    d = f.get("decl")
    return {"id": d["declared"], "title": d["title"], "phase": d["phase"]} if d else None


def facet_data(st: Mapping, f: Mapping, a: Mapping, state: str, *, named: Collection[str] = (),
               rank: Mapping[str, int] | None = None) -> dict:
    """Facet `f` in state `state` as a page reads it. `a` is what stands of its tries (`facets.held`), `named` the ids a
    stage names (`pursued`), `rank` the place of each ranked id, from 1."""
    out: dict[str, Any] = {"id": f.get("id"), "name": FC.shown_name(f), "state": state, "origin": origin(f),
                           "by": f.get("by"), "closer": FC.closer(f), "closes": f.get("closes"),
                           "subject": f.get("subject"), "attempts": a.get("attempts") or 0,
                           "pursued": f.get("id") in named, "rank": (rank or {}).get(f["id"]),
                           "declared": _declared(f)}
    held = {**f, "ruling": FC.ruling(st, f, state)}
    out.update({k: held[k] for k in _FACET_KEYS if held.get(k)})
    out.update({k: a[k] for k in _TRIED_KEYS if a.get(k)})
    if state == FC.DORMANT and FC.waits_for_testing(st, f):
        out["waits"] = RN.LOOKS
    return out


def row_facets(st: dict, mp: Mapping | None, si: str) -> list[dict]:
    """Row `si`'s facets, each as `facet_data`: the ranked ones first, in the rank's order, then the others by state."""
    pairs = [(f, s) for f, s in FC.states(st, si, mp) if s != FC.WITHDRAWN]
    ranked = rank_data(st)
    pos: dict[str, int] = {fid: i + 1 for i, fid in enumerate(ranked["ids"] if ranked else ())}
    mine, ahead = pursued(st, si), STATE_ORDER
    pairs.sort(key=lambda p: (pos.get(p[0]["id"], len(pos) + 1), ahead.index(p[1]) if p[1] in ahead else len(ahead)))
    return [facet_data(st, f, FC.held(st, si, f), s, named=mine, rank=pos) for f, s in pairs]


def order_data(o: Mapping) -> dict[str, Any]:
    """Standing order `o` as a page reads it. One that names no row is for the whole engagement."""
    return {"id": o["id"], "by": SD.author(o), "text": o["text"], "status": o["status"], "rows": list(o.get("rows") or ()),
            "source": o.get("source"), "ts": o["ts"], "lifted": o.get("lifted")}


def orders(st: Mapping) -> list[dict]:
    """Every standing order of the run, oldest first, active or withdrawn."""
    return [order_data(o) for o in st.get("orders") or ()]


def _course(st: Mapping, si: str) -> int | None:
    """The marker of the stage in course on row `si`, None while there is none."""
    return ST.in_course(st, si) or None


def steer_standing(st: Mapping, s: Mapping) -> str:
    """Steer `s`'s standing with its row's sessions (`steers.standing`). One for every row (`*`) is delivered once each
    row whose sessions read anything was told it."""
    si = s["scope_item"]
    if si != "*":
        return ST.standing(st, s, ST.told(st, si), _course(st, si))
    told = ST.marks(st).values()
    return ST.LAPSED if s.get("lapsed") else ST.DELIVERED if told and all(t.reached(s) for t in told) else ST.WAITING


def steer_data(st: Mapping, s: Mapping) -> dict[str, Any]:
    return {"n": s["n"], "row": s["scope_item"], "by": s["actor"], "text": s["text"], "ts": s.get("ts"),
            "interrupt": bool(s.get("interrupt")), "for_stage": s.get("for_stage"), "standing": steer_standing(st, s)}


def steers(st: Mapping) -> dict[str, Any]:
    """How many of the run's steers are in each standing, and `STEERS_SHOWN` of them, those still to reach a session
    first and the newest first within each group."""
    every = [steer_data(st, s) for s in reversed(st.get("steers") or ())]
    by = Counter(x["standing"] for x in every)
    every.sort(key=lambda x: x["standing"] not in (ST.WAITING, ST.CARRIED))
    return {"counts": {k: by[k] for k in ST.STANDINGS if by[k]}, "shown": every[:STEERS_SHOWN]}


def first_read(log: Log, ev: Mapping) -> dict | None:
    """The row's first `session.read` after `handler.spawn` record `ev`, None unless the session it started wrote it.
    A read of the terms carried no text and is passed over."""
    reads = log.tail(ev["seq"], ("session.read",), scope_item=ev["scope_item"])
    first = next((e for e in reads if not e.get("terms")), None)
    return first if first is not None and first["worker_id"] == ev.get("worker_id") else None


def start_data(ev: Mapping, log: Log) -> dict[str, Any]:
    """A `handler.spawn` record as a page reads it. `cause` says why a start that goes on with its stage in course was
    made, and is None for any other."""
    return {"seq": ev["seq"], "ts": ev.get("ts"), "producer": ev.get("producer"), "why": ev.get("why"),
            "read": ev.get("read"),
            "cause": IB.cause(first_read(log, ev)) if ev.get("producer") == "course" else None,
            "resume": bool(ev.get("resume")), "begins": bool(ev.get("begins")),
            "facets": list(ev.get("facets") or ()), "objective": (ev.get("objective") or "")[:200]}


def owing(rows: list[HeldRow]) -> list[dict[str, Any]]:
    """The first `OWING_ROWS` rows that hold a facet open or waiting."""
    out = []
    for si, ps in rows:
        if ids := [f["id"] for f, s in ps if s in FC.OWES]:
            out.append({"si": si, "counts": counts(ps), "owing": ids})
    return out[:OWING_ROWS]


def plan(st: dict, mp: Mapping | None, row: str | None = None) -> dict[str, Any]:
    """The engagement's plan as data, or with `row` that row's facets alone beside the rank."""
    if row is not None:
        return {"row": row, "counts": row_counts(st, mp, row), "facets": row_facets(st, mp, row),
                "rank": rank_data(st)}
    rows, rank = held(st, mp), rank_data(st)
    if rank is not None:
        rank["names"] = {f["id"]: FC.shown_name(f) for _, ps in rows for f, _ in ps if f["id"] in rank["ids"]}
    return {"tally": tally(rows), "rank": rank, "owing": owing(rows), "orders": orders(st), "steers": steers(st)}
