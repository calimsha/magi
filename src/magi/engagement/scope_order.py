"""The scope order (`docs/architecture/scope.md`, Held targets): a scope.in entry whose `after` names other values is
held until every one of those is finished and none of their findings waits for its review. The coordinator starts no
scout and no handler on a held row, and the scope check refuses a held target to the sessions that could reach it from
another row.

The row of an entry is the one written as its value, else the one that goes by the host it names. A predecessor with no
coverage row yet counts as open."""
from __future__ import annotations

from collections.abc import Collection, Iterable, Mapping

from magi.engagement.models import Engagement, ScopeEntry
from magi.state import lifecycle as LC
from magi.state import rows as RW
from magi.state import tracks as TR
from magi.state.findings import findings

REVIEW_OPEN = ("pending", "revise")       # a finding's review still to decide


def _rows(st: Mapping, values: Iterable[str]) -> dict[str, str]:
    """Each of scope.in `values` -> the row it is worked as, itself while there is none."""
    rows = dict.fromkeys(r["scope_item"] for r in reversed(st["coverage"]) if not TR.is_track(r))
    named = {n: si for si in rows for n in RW.names_of(si)}       # of two rows of one host, the first's
    return {v: v if v in rows else named.get(TR.hostkey(v), v) for v in values}


def unfinished(st: dict, values: Collection[str]) -> set[str]:
    """Those of scope.in `values` with work left: no row yet, a row or child row not finished, or a finding under
    review."""
    rows = {r["scope_item"]: r for r in TR.with_rollup(st)}
    reviewing = {TR.host_of(f.get("scope_item") or "") for f in findings(st) if f.get("review") in REVIEW_OPEN}
    return {v for v, si in _rows(st, values).items() if si not in rows or not LC.done(rows[si]) or si in reviewing}


def open_predecessors(eng: Engagement, st: dict) -> dict[str, list[str]]:
    """The row of each held entry -> its unfinished predecessors, in the order its `after` lists them."""
    entries = [e for e in eng.scope.in_ if e.after]
    if not entries:
        return {}
    left = unfinished(st, {a for e in entries for a in e.after or ()})
    rows = _rows(st, [e.value for e in entries])
    return {rows[e.value]: pending for e in entries if (pending := [a for a in e.after or () if a in left])}


def held_behind(eng: Engagement, st: dict, si: str) -> list[ScopeEntry]:
    """The held entries that row `si` is refused: all of them on a container row, which may hold any, and on a
    repository row or one of its audit surfaces those whose `code` is that repository. None on any other row."""
    ours = [e for e in eng.scope.in_ if e.after]
    if not ours:
        return []
    if RW.container_kind(st, si) is None:
        repo = TR.repository(st, si) if TR.row_kind(st, si) == TR.REPOSITORY else None
        ours = [e for e in ours if e.code is not None and e.code == repo]
    held = open_predecessors(eng, st) if ours else {}
    rows = _rows(st, [e.value for e in ours])
    return [e for e in ours if rows[e.value] in held]
