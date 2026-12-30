"""The saved next stage of each coverage row, one entry a row in the snapshot's `stages` section, which `fold/stages.py`
writes: a newer entry replaces the row's older one whole.

An entry says who wrote it (`by`), its text, the position that identifies the stage (`at`) and the position of the
write itself (`after_seq`). When the planner or the operator answers the stage a hand-back named, the entry keeps that
stage beneath it (`default_stage`): the operator's clear puts it back, and a start of either takes both out.
docs/architecture/stages.md (Where a stage comes from) tells what a row runs when it has no entry."""
from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from .models import StageEntry

SECTION = "stages"          # the snapshot section of the next stages
LINE_MAX = 120              # characters of an objective's first line in an entry's words
# the values of an entry's `by`
PLANNER = "planner"
HANDBACK = "handback"
COORDINATOR = "coordinator"
OPERATOR = "operator"
DEFAULT = "default_stage"   # the hand-back's stage beneath an answer: {"stage": its entry, "by": who answered}
# A stage by its author, in words.
WHOSE: Mapping[str, str] = {PLANNER: "the planner's stage", OPERATOR: "the operator's stage",
                            HANDBACK: "the stage its hand-back named", COORDINATOR: "the coordinator's stage"}


def build(si: str, entry: StageEntry, after_seq: int, ts: str) -> dict:
    """The entry of row `si` as the fold writes it. A field at its default is left out, but for those all have."""
    row: dict[str, Any] = {"scope_item": si, "by": entry.by, "objective": entry.objective,
                          "stop_condition": entry.stop_condition, "refs": list(entry.refs), "after_seq": after_seq,
                          "ts": ts}
    return {**row, **entry.model_dump(exclude_defaults=True)}


def put(st: dict, row: dict) -> dict | None:
    """Writes `row` as its coverage row's entry; gives the entry it replaced."""
    rows = st.setdefault(SECTION, [])
    before = entry(st, row["scope_item"])
    if before is None:
        rows.append(row)
    else:
        rows[rows.index(before)] = row
    return before


def runs(at: int | None, *, authored: int | None, stage: str | None, resume: bool, begins: bool = False) -> bool:
    """Whether a spawn runs the stage at position `at`: it names that position, or no record wrote the stage it runs and
    `at` is None. A resume that begins no stage and a session aside run none."""
    if (resume and not begins) or stage == "aside":
        return False
    return (authored is not None and authored == at) or (stage == "unwritten" and at is None)


def handed_back(e: Mapping[str, Any]) -> bool:
    return e.get("by") == HANDBACK


def default_stage(e: Mapping[str, Any]) -> dict | None:
    """The hand-back's stage beneath entry `e`, as `DEFAULT` holds it."""
    return e.get(DEFAULT)


def kept_default(before: Mapping[str, Any] | None, by: str, named: int | None) -> dict | None:
    """What an answer of `by` written over `before` keeps beneath it: the stage a hand-back named, if `before` holds
    one. The coordinator's rewrite of that stage counts as it, known by its position `named`."""
    if before is None:
        return None
    if (d := default_stage(before)) is not None:
        return {**d, "by": by}
    if handed_back(before) or (before.get("by") == COORDINATOR and named is not None and before.get("at") == named):
        return {"stage": dict(before), "by": by}
    return None


_STAGE_TEXT = ("objective", "stop_condition", "skill", "refs", "facets", "limits")


def is_default(e: Mapping[str, Any], d: Mapping[str, Any]) -> bool:
    """Whether entry `e` is the very stage `d` keeps beneath an answer: the same position and the same text."""
    return e.get("at") == d["stage"].get("at") and all((e.get(k) or None) == (d["stage"].get(k) or None)
                                                       for k in _STAGE_TEXT)


def runs_entry(e: Mapping[str, Any], *, authored: int | None, stage: str | None, resume: bool,
               begins: bool = False) -> bool:
    """Whether a spawn runs the stage of entry `e` or the one beneath it."""
    d = default_stage(e)
    return any(runs(x.get("at"), authored=authored, stage=stage, resume=resume, begins=begins)
               for x in (e, *(() if d is None else (d["stage"],))))


def planners(e: Mapping[str, Any]) -> bool:
    """Whether entry `e` is a directed stage: the planner's or the operator's."""
    return e.get("by") in (PLANNER, OPERATOR)


def operators(e: Mapping[str, Any]) -> bool:
    """Whether entry `e` is the operator's stage, which the planner cannot replace."""
    return e.get("by") == OPERATOR


def entry(st: Mapping[str, Any], si: str) -> dict | None:
    """The saved next stage of row `si`, whoever wrote it."""
    return next((e for e in st.get(SECTION) or () if e["scope_item"] == si), None)


def closed_words(e: Mapping[str, Any]) -> str:
    """Entry `e` for a reader who gets no text a worker wrote: its facets by id. The objective is withheld whoever the
    author is, since an amendment keeps a hand-back's text under another name."""
    return "(objective withheld)" + (f" facets {', '.join(e['facets'])}" if e.get("facets") else "")


def words(e: Mapping[str, Any]) -> str:
    """Entry `e` in a few words: the first lines of its objective and its stop condition, and its skill."""
    def first(text: str) -> str:
        return (text.strip().splitlines() or [""])[0][:LINE_MAX]
    skill = f"; skill {e['skill']}" if e.get("skill") else ""
    return f"{first(e['objective'])} (stop: {first(e['stop_condition'])}{skill})"
