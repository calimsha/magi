"""The scan that gives rows the skill material their ledger facts call for, as steers of the harness's own.

`state/triggers.py` decides which fact calls for which material. This module decides which rows are read, and records
each attachment once by row, trigger and material. A steer that a person gave with the same material suppresses none. A
row that is closed or held gets none, and may get it when it takes work again.

The scan is a declared step of the pass (ADR-0034) and reads only the rows a change can concern (`dirty_rows`)."""
from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import TYPE_CHECKING

from magi.mcp import results as R
from magi.state import Refused
from magi.state import lifecycle as LC
from magi.state import placement as PL
from magi.state import rows as RW
from magi.state import tracks as TR
from magi.state import triggers as TG
from magi.state.changes import Changes
from magi.state.triggers import HARNESS

from . import live_commands as LV
from . import passes as PS

if TYPE_CHECKING:
    from .loop import Coordinator


def _done_keys(st: dict) -> set[tuple[str, str | None, str | None, tuple[str, ...]]]:
    """The `(row, trigger, skill, refs)` of the harness steers the ledger holds."""
    return {(s["scope_item"], s.get("trigger"), s.get("skill"), tuple(s.get("refs") or ()))
            for s in st.get("steers") or () if s.get("actor") == HARNESS and s.get("trigger")}


@dataclass(frozen=True)
class _Scan:
    wanted: list[TG.Attachment]
    done: set[tuple[str, str | None, str | None, tuple[str, ...]]]
    parents: dict[str, str | None]


ALL_ROWS = frozenset({"scope", "directory"})          # parts every row's attachments read
ROW_PARTS = frozenset({"coverage", "gates", "hosts", PL.ADDRESSES, "components"}) | ALL_ROWS


# a skill file edited is no input: the reconcile reads it
SCAN = PS.Declared(ROW_PARTS, inputs=lambda c: c.content_stamp,
                   aside={"steers": "what is delivered already, which only leaves an attachment out"})


def dirty_rows(st: dict, mp: Mapping, ch: Changes,
               reads: Callable[[Mapping, Mapping], bool] = LC.takes_work) -> set[str] | None:
    """The rows change set `ch` can have given something new, None for every row."""
    if ch.whole:
        return None
    touched = {p: ch.parts[p] for p in ROW_PARTS if p in ch.parts}
    if any(p in ALL_ROWS or keys is None for p, keys in touched.items()):
        return None
    rows: set[str] = {*(touched.get("coverage") or ()), *(si for si, _step in touched.get("gates") or ())}
    # a row of an address that another host holds takes its record from the row of that host
    hosts = {*(touched.get("hosts") or ()), *(top for si in touched.get("coverage") or ()
                                              if (top := PL.holder(st, TR.hostkey(si))) is not None)}
    read = [r["scope_item"] for r in st["coverage"] if reads(st, r)] if hosts or "components" in touched else []
    if hosts:
        rows |= RW.rows_with_hosts(st, mp, read, hosts).keys()
    if keys := touched.get("components"):
        for x in RW.components_keyed(mp, keys):
            rows.update(si for si in read if RW.is_component(st, x, si))
    return rows


def scan(c: Coordinator) -> None:
    """Record the attachments of the rows that changed, but those the row or its parent row was given already. A refusal
    is logged, and the next pass reads the same rows again."""
    def read(lent: PS.Read, moved: Changes) -> _Scan | None:
        st, mp = lent.st, lent.mp
        if (rows := dirty_rows(st, mp, moved)) is not None and not rows:
            return None
        return _Scan(TG.attachments(st, mp, rows), _done_keys(st),
                     {r["scope_item"]: r.get("parent") for r in st.get("coverage") or ()})

    def act(scan: _Scan | None) -> bool:
        if scan is None:
            return True
        evs = []
        for a in scan.wanted:
            key = (a.scope_item, a.trigger, a.skill, tuple(a.refs))
            inherited = (scan.parents.get(a.scope_item), a.trigger, a.skill, tuple(a.refs)) in scan.done
            if key not in scan.done and not inherited:
                scan.done.add(key)
                evs.append(LV.steer_event(a.scope_item, R.unmarked(a.text), skill=a.skill, refs=a.refs,
                                          trigger=a.trigger))
        if evs:
            try:
                deltas = c.store.apply_many(evs, actor=HARNESS).deltas
            except Refused as e:
                c.log(f"  ledger REFUSED steer: {e}")
                return False
            for d in deltas:
                c.log(f"  ledger: {d}")
        return True

    c.steps.run(SCAN, read, act)
