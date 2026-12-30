"""The cracks of the pod's jobs (`crack.run`). Only the log holds them (`state/cracks.py` reads it), so the fold changes nothing. A
handler's session records the start of its own job, the coordinator each end."""
from __future__ import annotations

from .. import models as M
from ..cracks import KIND
from ..refusal import Refused
from .registry import fold, worker_kind


def _starts(ev: M.CrackRun) -> None:
    if ev.status != "started":
        raise Refused("the coordinator records the end of a crack")


worker_kind(KIND, target="scope_item", fields=_starts)


@fold(KIND)
def _crack(st, mp, ev: M.CrackRun, ts: str) -> str:
    if ev.status == "started":
        return f"crack started as job {ev.job}: " + "; ".join(
            f"{a.hashes} hash(es), {', '.join(a.lists) or 'no list'}" for a in ev.attacks)
    how = "went through all its guesses" if ev.whole else "stopped by the harness" if ev.stopped else "did not finish"
    said = ", ".join(x for x in (ev.found and f"found {ev.found}", ev.reached and f"came to {ev.reached}") if x)
    return f"crack of job {ev.job} {how}" + (f" ({said})" if said else "")
