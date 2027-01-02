"""The folds of a row's saved next stage, its one entry in the snapshot's `stages` section. A new entry
replaces the old one whole. `docs/architecture/stages.md` (Where a stage comes from) tells who may name a
stage.

The planner and the operator answer the row's default: a `keep` marks the entry read, an `amend` writes it
again with changes, a `replace` writes another. An amend or a replace of a stage a hand-back named keeps that
stage beneath it, and the operator's `clear` puts it back.

An entry goes when a start runs its stage or the one beneath it, when the row closes, when the operator or the
coordinator clears it, or when a hand-back that names no stage clears a hand-back's or the coordinator's. A
stage on a held row waits until the operator lets the row go on."""
from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from .. import facets as FC
from .. import lifecycle as LC
from .. import models as M
from .. import rows as RW
from .. import staged as SG
from .. import standing as SDG
from .. import tracks as TR
from ..refusal import Refused
from ..rows import find
from .registry import admit, fold, key, planner_kind


def refusal(st: dict, si: str) -> str | None:
    """Why row `si`'s shape takes no stage now, None when it does. A held row takes one."""
    r = TR.coverage_row(st, si)
    if r is None:
        return "is no coverage row"
    if TR.is_container(st, si):
        return "is worked by its audit surfaces: set the next stage of one of them"
    if LC.decomposed(r):
        return "is split into its hosts: set the next stage of one of them"
    if why := LC.shut(r):
        return why
    if RW.container(si) == "cidr":
        return "is a network, which no handler works: its scout maps it, and a host found inside it is a row once it is a target"
    h = find(st["handlers"], "scope_item", si)
    if h is not None and h.get("status") == "active":
        return "has a session at work: steer it, or wait for its hand-back"
    if TR.is_track(r) and h is None:
        return "has not been worked yet: its first stage is the one it was opened with"
    return None


def _planner_stage(st, mp, ev: M.CoverageStage) -> None:
    if (why := refusal(st, ev.scope_item)) is not None:
        raise Refused(f"stage: {ev.scope_item} {why}")


planner_kind("coverage.stage", check=_planner_stage)


def answer_refusal(st: dict, mp: Any, ev: M.CoverageStage) -> str | None:
    """Why stage `ev` is refused by what it says, None when it is not. The planner never replaces a stage of
    the operator's, and keeps or amends no default (`of`) that a start has taken since."""
    si, how, entry = ev.scope_item, ev.how, SG.entry(st, ev.scope_item)
    if (why := _carried_fields(ev)) is not None:
        return why
    fs = FC.subjects(st, si)
    if unknown := [i for i in ev.facets if FC.named(fs, i) is None]:
        return f"{', '.join(unknown)} is no facet of {si}"
    if how == "amend" and entry is None:
        return "has no stage to amend: keep the default, or replace it"
    if ev.actor == "operator":
        return _operators_refusal(how, entry)
    if how == "clear":
        return "a clear is the operator's"
    if entry is not None and SG.operators(entry):
        return "its next stage is the operator's, which the operator's record alone replaces"
    if how == "replace" and not [i for i in ev.facets
                                 if FC.standing(st, si, FC.named(fs, i) or {}, mp) == FC.OPEN]:
        return "a replace names an open facet of the row at least"
    h = find(st["handlers"], "scope_item", si) or {}
    if how in ("keep", "amend") and ev.of is not None and int(h.get("marker") or 0) > ev.of:
        return f"is answered already: the start at #{h['marker']} took the default of #{ev.of}"
    return None


_AMENDS = ("stop_condition", "skill", "refs", "facets", "limits")     # what an amend replaces of the entry's stage


def _carried_fields(ev: M.CoverageStage) -> str | None:
    """Why stage `ev` does not carry the fields its `how` takes, None when it does."""
    how = ev.how
    amends = {k for k in (*_AMENDS, "note") if getattr(ev, k)}
    if how == "replace" and (ev.objective is None or ev.stop_condition is None):
        return "a replace carries the whole stage: its objective and stop condition"
    if how in ("keep", "clear") and (amends or ev.objective or ev.needs_port or ev.needs_gui):
        return f"a {how} carries no stage"
    if how == "amend" and (ev.objective is not None or not amends):
        return "an amend carries a stop condition, a skill, references, facets, limits or a note, and no objective"
    if ev.note is not None and how != "amend":
        return "a note is an amendment's"
    return None


def _operators_refusal(how: str, entry: dict | None) -> str | None:
    if how == "keep":
        return "the operator's word to a row's stage is a stage, an amendment or a clear, not a keep"
    return clear_refusal(entry) if how == "clear" else None


def clear_refusal(entry: Mapping[str, Any] | None) -> str | None:
    """Why the operator's clear is refused, None when it is not: there is no entry, or the entry is a
    hand-back's own, which is the default already."""
    if entry is None:
        return "no next stage is set for it"
    if SG.handed_back(entry) and SG.default_stage(entry) is None:
        return "its next stage is the one its last session proposed: set another in its place"
    return None


@admit("coverage.stage")
def _stage_admit(st, mp, ev: M.CoverageStage) -> M.CoverageStage:
    """The operator's clear skips the check of the row's shape. The planner's stage had that check before
    this."""
    if ev.actor == "operator" and ev.how != "clear" and (why := refusal(st, ev.scope_item)) is not None:
        raise Refused(f"stage: {ev.scope_item} {why}")
    if (why := answer_refusal(st, mp, ev) or SDG.order_refusal(st, (x.source for x in ev.limits))) is not None:
        raise Refused(f"stage: {ev.scope_item}: {why}")
    return ev


@fold("coverage.stage", stages=key("scope_item"))
def _stage(st, mp, ev: M.CoverageStage, ts: str) -> str:
    """An amend keeps the entry's position, and its author unless the operator amends; its note goes into the
    objective under the name of who wrote it. A replace is known by its own position."""
    si, how = ev.scope_item, ev.how
    before = SG.entry(st, si)
    if how == "clear":
        if before is not None and (d := SG.default_stage(before)) is not None:
            SG.put(st, dict(d["stage"]))
            return (f"stage {si}: the {d['by']}'s answer to the stage its hand-back named is cleared: that stage is "
                    f"the row's next again: {SG.words(d['stage'])}")
        e = _taken(st, si)
        return (f"stage {si}: {SG.WHOSE[e['by']]} recorded after #{e['after_seq']} is cleared: the default is derived again"
                if e is not None else f"stage {si}: no stage to clear")
    if how == "keep":
        if before is not None:
            before["read"] = "kept"
        return f"stage {si}: the planner keeps the default of #{ev.of}"
    if how == "amend" and before is not None:
        whose = "operator's" if ev.actor == "operator" else "planner's"
        note = f"\n\nThe {whose} amendment: {ev.note}" if ev.note else ""
        by = {"by": SG.OPERATOR} if ev.actor == "operator" else {}
        amended = M.StageEntry(**{**_entry_fields(before), **by, "objective": (before.get("objective") or "") + note,
                                  **{k: v for k in _AMENDS if (v := getattr(ev, k))},
                                  "read": "amended", "amended": st["last_seq"]})
        row = _over(st, SG.build(si, amended, before["after_seq"], before["ts"]), before, ev.actor)
        SG.put(st, row)
        return f"stage {si}: the {whose[:-2]} amends {SG.WHOSE[before['by']]}: {SG.words(row)}"
    by = SG.OPERATOR if ev.actor == "operator" else SG.PLANNER
    row = SG.build(si, M.StageEntry(by=by, objective=ev.objective or "",
                                    stop_condition=ev.stop_condition or "", skill=ev.skill, refs=ev.refs,
                                    needs_port=ev.needs_port, needs_gui=ev.needs_gui, at=st["last_seq"],
                                    facets=ev.facets, limits=ev.limits, read="replaced"),
                   st["last_seq"], ts)
    SG.put(st, _over(st, row, before, ev.actor))
    return f"stage {si}: {SG.words(row)}{_replaces(before)}"


def _over(st: dict, row: dict, before: dict | None, by: str) -> dict:
    """Entry `row`, an answer of `by`, with the stage a hand-back named kept beneath it when `before` was or
    held one."""
    h = find(st["handlers"], "scope_item", row["scope_item"]) or {}
    if (d := SG.kept_default(before, by, h.get("next_after"))) is not None:
        row[SG.DEFAULT] = d
    return row


def _entry_fields(e: dict) -> dict[str, Any]:
    return {k: v for k, v in e.items() if k in M.StageEntry.model_fields}


def _replaces(before: dict | None) -> str:
    if before is None:
        return ""
    return f"; it replaces {SG.WHOSE[before['by']]} recorded after #{before['after_seq']}"


def handed_back(st: dict, ev: M.HandlerReturn, ts: str) -> str:
    """Make the stage a hand-back names its row's entry. Returns the words the return's delta gains."""
    before = SG.entry(st, ev.scope_item)
    row = SG.build(ev.scope_item, M.StageEntry(by=SG.HANDBACK, objective=ev.next_objective or "",
                                               stop_condition=ev.next_stop_condition or "", skill=ev.next_skill,
                                               refs=ev.next_refs, cleanup=ev.next_cleanup, needs_gui=ev.next_needs_gui,
                                               at=ev.next_after, facets=ev.next_facets),
                   st["last_seq"], ts)
    SG.put(st, row)
    return f"; its stage is the row's next: {SG.words(row)}{_replaces(before)}"


def _over_bound(e: M.StageEntry) -> str | None:
    """The name of the entry's first field over its bound, None when none is."""
    for name in ("objective", "stop_condition"):
        if len(getattr(e, name)) > M.MEMORY_TEXT_MAX:
            return name
    for name in ("refs", "cleanup"):
        if len(getattr(e, name)) > M.MEMORY_LIST_MAX:
            return name
    return None


@admit("stage.set")
def _set_admit(st, mp, ev: M.StageSet) -> None:
    if TR.coverage_row(st, ev.scope_item) is None:
        raise Refused(f"stage.set: {ev.scope_item} is no coverage row")
    e = ev.entry
    if e is None:
        return
    if (name := _over_bound(e)) is not None:
        raise Refused(f"stage.set: {ev.scope_item}'s entry's {name} is over its bound")


@fold("stage.set", stages=key("scope_item"))
def _set(st, mp, ev: M.StageSet, ts: str) -> str:
    """The coordinator's own write of an entry, None clearing it. It keeps the hand-back's stage beneath the
    entry, unless it writes that stage itself."""
    si = ev.scope_item
    if ev.entry is None:
        e = _taken(st, si)
        return (f"stage {si}: the entry recorded after #{e['after_seq']} is cleared" if e is not None
                else f"stage {si}: no entry to clear")
    row = SG.build(si, ev.entry, st["last_seq"], ts)
    d = SG.default_stage(SG.entry(st, si) or {})
    if d is not None and not SG.is_default(row, d):
        row[SG.DEFAULT] = d
    before = SG.put(st, row)
    return f"stage {si}: {SG.words(row)}, queued{_replaces(before)}"


def _taken(st: dict, si: str) -> dict | None:
    """Take row `si`'s entry out and return it, None when it had none."""
    e = SG.entry(st, si)
    if e is not None:
        st[SG.SECTION].remove(e)
    return e


def started(st: dict, ev: M.HandlerSpawn) -> str:
    """Take the row's entry out when the spawn runs its stage or the hand-back's beneath it; any other spawn
    leaves it. Returns the words the spawn's delta gains."""
    e = SG.entry(st, ev.scope_item)
    if e is None:
        return ""
    if SG.runs_entry(e, authored=ev.authored, stage=ev.stage, resume=ev.resume, begins=ev.begins):
        st[SG.SECTION].remove(e)
        return f"; it runs the stage recorded after #{e['after_seq']}, which is taken out"
    return f"; it leaves the entry recorded after #{e['after_seq']} in place"


def closed(st: dict, si: str) -> str:
    """Take the entry of closed row `si` out. Returns the words the close's delta gains."""
    e = _taken(st, si)
    return f"; {SG.WHOSE[e['by']]} recorded after #{e['after_seq']} is dropped" if e is not None else ""


def cleared(st: dict, si: str, *, written: bool = False) -> str:
    """Take out the entry an earlier hand-back wrote and, with `written`, one of the coordinator's: never the
    planner's or the operator's. Returns the words the return's delta gains."""
    e = SG.entry(st, si)
    if e is None or not (SG.handed_back(e) or (written and e.get("by") == SG.COORDINATOR)):
        return ""
    st[SG.SECTION].remove(e)
    return f"; it clears {SG.WHOSE[e['by']]} recorded after #{e['after_seq']}"
