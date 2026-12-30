"""The runs of the pipelines (`pipeline.run`, ADR-0036): the section `pipeline_runs` keeps the newest run at
each key (`pipeline_runs.KEYS`): the row, the pipeline, what the run was about and the account it ran as.

The harness alone records a run, some for the session that asked for it: no worker tool takes the kind."""
from __future__ import annotations

from .. import models as M
from .. import pipeline_runs as RN
from .. import tracks as TR
from ..refusal import Refused
from .registry import admit, fold, worker_kind

RUN = "pipeline.run"

worker_kind(RUN, target="scope_item", helpers=("scout",))


def _key(st, mp, ev: M.PipelineRun) -> tuple[tuple[str, str, str, str]]:
    """The run's key in its section (`pipeline_runs.KEYS`)."""
    return ((TR.host_of(ev.scope_item), ev.pipeline, ev.subject, ev.cred),)


@admit(RUN)
def _run_current(st, mp, ev: M.PipelineRun) -> None:
    """The end of a job is refused once a newer run took the place of the run that names it, so it never
    stands for the newer run."""
    if ev.status != "ended" or ev.job is None:
        return
    newest = RN.get(st, *_key(st, mp, ev)[0])
    if newest is None or newest.job != ev.job:
        now = "none" if newest is None else newest.status + (f" with job {newest.job}" if newest.job else "")
        raise Refused(f"pipeline {ev.pipeline} on {ev.seed}: job {ev.job} is not its newest run (that run: {now}); "
                      "its end is not recorded")


_KEPT = ("job", "exit", "share", "table", "path", "unreached")     # what a run's row holds of it where it is set


@fold(RUN, pipeline_runs=_key)
def _run(st, mp, ev: M.PipelineRun, ts: str) -> str:
    named = dict(zip(RN.KEYS, _key(st, mp, ev)[0], strict=True))
    rows = st.setdefault(RN.SECTION, [])
    held = {**named, "seed": ev.seed, "status": ev.status, "seq": st["last_seq"] + 1,
            **{k: v for k in _KEPT if (v := getattr(ev, k)) is not None}, "ts": ts}
    if why := "; ".join(filter(None, (ev.reason, *(g.why for g in ev.silent or () if not g.names)))):
        held["reason"] = why[:300]
    row = next((r for r in rows if named.items() <= r.items()), None)
    # ends in a row that were no exit of 0 or were cut by the gateway; a run given up starts the count again
    counted = 0 if row is None or row["status"] == "failed" else row.get("failed", 0)
    failed = 0 if ev.exit == 0 and not ev.unreached else counted + (ev.status == "ended")
    held |= {"failed": failed} if failed else {}
    if row is None:
        rows.append(held)
    else:
        row.clear()
        row.update(held)
    said = (f"pipeline {ev.pipeline} on {ev.seed}{f' ({ev.subject})' if ev.subject else ''}"
            f"{f' as {ev.cred}' if ev.cred else ''}: {ev.status}")
    if ev.job:
        said += f", job {ev.job}" + ("" if ev.exit is None else f" exit {ev.exit}")
    return said + (f" ({why[:120]})" if why else "")
