"""The cracks of the pod's jobs as the run follows them: it stops those that alone keep it going, and records how each ended.

A crack goes on beside the rest of the work, and its session may wait for it. Once every session in flight has only waited for
one for `WAIT_S` seconds, and the run waits for nothing else, the cracks are stopped: the sessions are told so by their wait, and
the report says what did not finish (`Runs.cracks`). A job is a crack by its command as the index holds it, or by a script of
the pod that this runs."""
from __future__ import annotations

import asyncio
import time
from collections.abc import Collection, Iterable
from typing import TYPE_CHECKING

from magi.exec.extract.files import run_files
from magi.exec.extract.resolve import row
from magi.exec.extract.walk import walk
from magi.exec.service import JOBS_DIR, ExecService, NoJob, job_file
from magi.mcp import bruteguard
from magi.mcp.cracks import Named, stem
from magi.redaction import looks_like_secret
from magi.state.runs import CRACK_ENDED, CRACK_STOPPED, Job

from . import gates as G
from . import stages as ST
from .reconcile import PLANNER, REAP

if TYPE_CHECKING:
    from .loop import Coordinator

WAIT_S = 300.0             # half of what ends a session that only waits (`worker_run.POLL_TIMEOUT_S`)
LOOK_S = 20.0              # between two looks at the sessions
READ_MAX = 64 * 1024       # bytes read of a script, and of the end of a job's stdout and of its stderr
_LOOK = "crack look"       # what `Effects.due` counts the looks by


def _alone(c: Coordinator) -> set[tuple[str, str]]:
    """(worker, job) of each session in flight, which does nothing but wait for that job, where only these keep the run from its
    end: no other work is in flight, no row may still start and no decision is awaited. Empty otherwise."""
    works = [k for k in c.effects.works if k not in (REAP, PLANNER)]
    waits = {c.controls[k].waits_on(WAIT_S) if k in c.controls else None for k in works}
    if not waits or None in waits:
        return set()
    ready = [] if c.spawns_spent() else [x for x in c.ranking.of(ST.leased_state(c)[0])[0] if x["scope_item"] not in c.running]
    if ready or G.awaited(c) or G.end_hold(c) is not None or c.gate_state.installs:
        return set()
    return {w for w in waits if w is not None}


def _cracks(pod: ExecService, jobs: Iterable[Job]) -> list[tuple[Job, list[Named]]]:
    """Those of `jobs` that crack hashes, each with its cracks."""
    lines = {j: [walk(j.command)] for j in jobs}
    scripts = [(j, path) for j, [line] in lines.items() for path, how in run_files(line, at=j.cwd).items() if how.keys() & {"exec", "shell"}]
    for (j, _), text in zip(scripts, pod.read_each([p for _, p in scripts], limit=READ_MAX) if scripts else (), strict=True):
        if isinstance(text, bytes):
            lines[j].append(walk(text.decode(errors="replace")))
    held = {j: [f.crack for x in read for f in bruteguard.found(x) if f.crack is not None] for j, read in lines.items()}
    return [(j, found) for j, found in held.items() if found]


def _runs(pod: ExecService, jid: str) -> bool:
    try:
        return pod.job_status(jid)[0] == "running"
    except NoJob:                    # the pod was made anew since
        return False


def _came_to(pod: ExecService, jid: str, cracks: list[Named]) -> tuple[bool, str]:
    """Whether job `jid` went through all the guesses of `cracks` by what it printed, and in words what came of it."""
    says = found.attack if (found := row(cracks[0].tool)) is not None else None
    _, out, _ = pod.sh('for f in "$1" "$2"; do tail -c "$3" -- "$f" 2>/dev/null; echo; done',
                       args=[job_file(jid, "out"), job_file(jid, "err"), str(READ_MAX)])
    whole = says is not None and sum(1 for _ in says.whole.compiled().finditer(out)) >= len(cracks)
    reached = says.reached.compiled().findall(out) if says is not None else []
    lists = dict.fromkeys(stem(x) for a in cracks for x in a.lists)
    named = ", ".join(x if looks_like_secret(x) is None else "a list whose name is withheld" for x in lists)
    return whole, (f"a crack with {named or 'guesses that no list holds'} "
                   + ("went through all its guesses" if whole else
                      "did not finish" + (f": it came to {reached[-1][:40]}" if reached else "")))


async def follow(c: Coordinator, *, over: bool = False) -> None:
    """Stop the cracks that keep the run going alone. `over`: the run ended, so the end of each crack that no longer runs goes
    on record instead."""
    waits: Collection[tuple[str, str]] = ()
    if not over:
        if not c.effects.due(_LOOK, 1, LOOK_S) or not (waits := _alone(c)):
            return
        c.effects.count(_LOOK)
    pod, runs, workers = c.exec(), c.store.runs, {w for w, _ in waits}

    def look() -> tuple[list[tuple[Job, bool, tuple[bool, str]]], bool]:
        """Each crack whose end is not on record, whether it still runs, and what came of it; and whether a job that is none
        still runs for a session that waits."""
        known = runs.cracks()
        jobs = [j for j in runs.jobs() if j.id not in known and (over or j.end is None)]
        held = _cracks(pod, jobs)
        seen = [(j, _runs(pod, j.id), _came_to(pod, j.id, cracks)) for j, cracks in held]
        cracked = {j.id for j, _ in held}
        return seen, any(j.worker in workers and j.id not in cracked and _runs(pod, j.id) for j in jobs)
    try:
        seen, busy = await asyncio.to_thread(look)
    except Exception as e:  # noqa: BLE001 - a pod that cannot be asked fails no run
        c.telemetry.log_once(f"  the pod could not be asked for its cracks: {type(e).__name__}: {str(e)[:160]}")
        return
    # what the sessions do is read again after the look: one that began anything meanwhile waits no more
    if not over and (busy or not (waits := _alone(c)) or not {j.id for j, on, _ in seen if on}.issuperset(j for _, j in waits)):
        return
    for j, on, (whole, said) in seen:
        if on == over:
            continue
        # a stop is recorded before its job is ended, so that the session's wait says why it ended
        runs.record_transcript(ts=time.time(), worker_id=j.worker, tool=CRACK_ENDED, summary=said, path=f"{JOBS_DIR}/{j.id}",
                               exit_code=0 if whole else CRACK_STOPPED if on else 1, duration_ms=0)
        if not on:
            continue
        c.log(f"  crack {j.id} stopped, nothing else is left to do: {said}")
        try:
            await asyncio.to_thread(pod.job_kill, j.id)
        except Exception as e:  # noqa: BLE001 - its session's own limit ends the wait, and close-out the job
            c.log(f"  crack {j.id} could not be ended in the pod: {type(e).__name__}: {str(e)[:160]}")
