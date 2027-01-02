"""The folds of a support's record (`state/supports.py`): what a look at the pod showed of it, and its end."""
from __future__ import annotations

from .. import models as M
from .. import pipeline_runs as RN
from .. import supports as SU
from ..refusal import Refused
from ..rows import find_or_add, names_of
from .registry import admit, fold, key, observes

SET, END = "support.set", "support.end"


@admit(END)
def _end_standing(st, mp, ev: M.SupportEnd) -> None:
    if ev.id not in {s["id"] for s in SU.standing(st)}:
        raise Refused(f"{ev.id} is no support that stands")


@fold(SET, supports=key("id"))
def _set(st, mp, ev: M.SupportSet, ts: str) -> str:
    row = find_or_add(st.setdefault(SU.SECTION, []), "id", ev.id,
                      {"job": "", "nets": {}, "ports": [], "stands_on": [], "state": SU.DOWN})
    row.update(ev.model_dump(include={"job", "nets", "ports", "stands_on", "by", "state", "lost"}, exclude_none=True))
    nets = ", ".join(f"{net} {state}" for net, state in row["nets"].items()) or "no network"
    return f"{ev.id} {row['state']}: job {row['job']} carries {nets}"


@fold(END, supports=key("id"))
def _end(st, mp, ev: M.SupportEnd, ts: str) -> str:
    lost = {r.job: r.key for r in SU.through(st, mp, ev.id)}
    for row in st.get(SU.SECTION) or ():
        if row["id"] == ev.id:
            row["state"] = SU.ENDED
            row |= {"lost": {**(row.get("lost") or {}), **lost}} if lost else {}
    return f"{ev.id} ended"


observes(END, hosts=lambda st, mp, ev: [n for r in RN.started(st) for n in names_of(r.row)])
