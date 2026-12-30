"""The cracks of the pod's jobs as the run follows them: it records how each ended, and stops those that alone keep the run going.

A crack goes on beside the rest of the work, and its session may wait for it. Once every session in flight has only waited for
one for `WAIT_S` seconds, and the run waits for nothing else, the cracks are stopped: the sessions are told so by their wait, and
the report says what did not finish (`state/not_tested.py`)."""
from __future__ import annotations

import asyncio
from collections.abc import Collection
from typing import TYPE_CHECKING, Any

from magi.exec.service import NoJob
from magi.mcp.cracks import came_to
from magi.state import cracks as CR

from . import gates as G
from . import stages as ST
from .reconcile import PLANNER, REAP

if TYPE_CHECKING:
    from .loop import Coordinator

WAIT_S = 300.0             # half of what ends a session that only waits (`worker_run.POLL_TIMEOUT_S`)
LOOK_S = 20.0              # between two looks at the pod
_LOOK = "crack look"       # what `Effects.due` counts the looks by


def _alone(c: Coordinator, going: Collection[str]) -> bool:
    """Whether only the jobs `going` keep the run from its end: each work in flight is a session that waits for one of them,
    no row may still start and no decision is awaited."""
    works = [k for k in c.effects.works if k not in (REAP, PLANNER)]
    waits = [c.controls[k].waits_on(WAIT_S) if k in c.controls else None for k in works]
    if not works or not all(w is not None and any(w.startswith(f"job {jid} ") for jid in going) for w in waits):
        return False
    ready = [] if c.spawns_spent() else [x for x in c.ranking.of(ST.leased_state(c)[0])[0] if x["scope_item"] not in c.running]
    return not (ready or G.awaited(c) or G.end_hold(c) is not None or c.gate_state.installs)


async def follow(c: Coordinator, *, over: bool = False) -> None:
    """Record the end of each crack whose job ended, and stop those that keep the run going alone. `over`: the pod's work was
    ended just now, so every crack left is unfinished unless its output says otherwise."""
    if not over and not c.effects.due(_LOOK, 1, LOOK_S):
        return
    c.effects.count(_LOOK)
    left = {j: x for j, x in CR.cracks(c.store).items() if x.end is None}
    if not left:
        return
    pod = c.exec()

    def runs(jid: str) -> bool:
        try:
            return not over and pod.job_status(jid)[0] == "running"
        except NoJob:                    # the pod was made anew since
            return False

    def look() -> dict[str, tuple[bool, dict[str, Any]]]:
        """By job, whether it still runs and what it printed of its crack."""
        return {j: (runs(j), came_to(pod, j, x.tool, len(x.attacks))) for j, x in left.items()}
    try:
        seen = await asyncio.to_thread(look)
    except Exception as e:  # noqa: BLE001 - a pod that cannot be asked fails no run
        c.telemetry.log_once(f"  the pod could not be asked for its cracks: {type(e).__name__}: {str(e)[:160]}")
        return
    going = [j for j, (on, _) in seen.items() if on]
    stop = going if going and _alone(c, going) else []
    for j, (_, came) in seen.items():
        if j in stop or j not in going:
            # recorded before its job is ended, so that the session's wait says why it ended
            c.apply({"kind": CR.KIND, "scope_item": left[j].row, "job": j, "tool": left[j].tool, "status": "ended",
                     **came, **({"whole": False, "stopped": True} if j in stop else {})})
    for j in stop:
        c.log(f"  crack {j} of {left[j].row} stopped: nothing else is left to do")
        try:
            await asyncio.to_thread(pod.job_kill, j)
        except Exception as e:  # noqa: BLE001 - its session's own limit ends the wait, and close-out the job
            c.log(f"  crack {j} could not be ended in the pod: {type(e).__name__}: {str(e)[:160]}")
