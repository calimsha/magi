"""The pipeline-run kill guard: the job of a pipeline's run belongs to the harness (ADR-0036), and no worker signals its
processes. docs/architecture/worker-tools.md, "The pipeline-run kill guard", tells what is refused.
- A job's processes are those of the process group and the session its shell leads, as the pod lists them at the check.
- A text that does not spell what it signals (`kill $PID`, `xargs kill`, `killall5`) may reach any process, and is refused
  while such a job runs. While the ledger holds a run that has not ended, every kill is refused if the pod's process table
  cannot be read.
- A line typed into a remote pane signals another machine's processes and passes.
Best effort: a program's own kill call, a signaller that no row names and a process that left the job's group and session
are not seen."""
from __future__ import annotations

from typing import TYPE_CHECKING

from magi.exec.extract.signals import signalled
from magi.exec.service import ExecError
from magi.state import pipeline_runs as RN

from .refusal import ToolRefused

if TYPE_CHECKING:
    from .calltext import CallText


def pipeline_run(jid: str) -> str:
    """The refusal of a kill that reaches job `jid`."""
    return (f"job {jid} is a pipeline's run: its tools are quiet by design and the harness owns it, so no session "
            "kills it. Keep waiting on it with job_wait, or hand back if it does not end")


def check(ctx, text: CallText) -> None:
    """Refuse `text` when it may signal a process of a pipeline run's job in the pod."""
    selections = signalled(text.whole)
    if not selections or text.shell.elsewhere():       # a question to the pod: asked only of a text that signals
        return
    jobs = [r.job for r in RN.started(ctx.store.state) if r.job]
    if not jobs:
        return
    try:
        running = ctx.exec.job_processes(jobs)
    except ExecError as e:
        raise ToolRefused(f"`{selections[0].command}` signals processes, and the pod's processes could not be read to "
                          f"tell whether one is of job {' or '.join(jobs)}, a pipeline's run, which the harness owns "
                          f"and no session kills ({e}): retry, or hand back") from None
    for s in selections:
        for jid, processes in running.items():
            if any(s.selects(p) for p in processes):
                how = ("signals processes the line does not spell, so it may reach" if s.every
                       else "signals a process of")
                raise ToolRefused(f"`{s.command}` {how} job {jid} — {pipeline_run(jid)}. Kill your own processes "
                                  "by their job (%1), $! or their own id")
