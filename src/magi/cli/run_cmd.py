"""The coordinator run in the foreground, the planner's turns outside a run, and what a run stands at. The operator's
actions on a run (start, stop, steers, gate decisions) are registry commands (`magi.commands`)."""
from __future__ import annotations

import asyncio
import traceback
from collections.abc import Callable, Coroutine
from pathlib import Path
from typing import TYPE_CHECKING, Any

import typer

from magi.clock import utc_stamp
from magi.engagement.loader import EngagementError
from magi.state import EventStore, Refused
from magi.state import receipts as RC
from magi.state import requests as RQ
from magi.state import standing as SD
from magi.state.tracks import host_of
from magi.state.views import viewed

from .common import BoundedExit, DirOpt, EngOpt, cost_line, eng_dir, harness_cfg

if TYPE_CHECKING:
    from magi.coordinator.planner import LlmPlanner


def _checking[P: LlmPlanner](planner: P, d: Path) -> P:
    """`planner`, made to check each card its session proposes against the registry, over a read-only ledger. The
    coordinator cannot import `commands`, so the CLI hands it the check."""
    from magi.commands import cards

    from .registry import cli_ctx, home
    here = d.resolve()
    planner.check = cards.checker(lambda: cli_ctx(here.parent.parent, here, trail=home(), readonly=True))
    return planner


def run_planner(rt, d: Path, log):
    from magi.coordinator.planner import LlmPlanner
    return _checking(LlmPlanner(rt, d, log=log), d)


def answer_messages(d: Path, say: Callable[[str], object],
                    run: Callable[[Coroutine[Any, Any, None]], None] = asyncio.run) -> int:
    """Answer the messages waiting in the planner's thread of `d`; the exit status. On a failure the reason is the last
    line said, because the page shows that one."""
    from magi.coordinator.planner import Outside
    from magi.runtime.worker_run import default_runtime
    try:
        run(_checking(Outside(default_runtime(), d, log=say), d).answer_all())
    except Exception as e:  # noqa: BLE001 - whatever it is, the operator who wrote reads it
        say(traceback.format_exc())
        say("magi: " + " ".join((str(e) or type(e).__name__).split()))
        return 2
    return 0


def turns(dir: Path | None = DirOpt, eng: str | None = EngOpt) -> None:
    """Answer the operator's messages that wait in the planner's thread, one turn after another, and end: what magi-web
    starts when no run answers them (`commands.runs.RunManager.answer`)."""
    d = eng_dir(dir, eng)
    with BoundedExit() as end:
        raise typer.Exit(answer_messages(d, lambda m: typer.echo(m, err=True), end.run))


def _stage(d: Path, row: str, text: str) -> str:
    """Record `text` as the next stage of `row`, as `magi stage` does; the registry's answer. Refused while another
    process holds the coordinator lock: its pass would take the stage from this run."""
    from magi.commands import execute
    from magi.coordinator.lock import CoordinatorLocked
    from magi.engagement.layout import lock_holder

    from .registry import cli_ctx, home
    if (holder := lock_holder(d)) is not None:
        raise CoordinatorLocked(holder)
    here = d.resolve()
    ctx = cli_ctx(here.parent.parent, here, trail=home())
    try:
        return execute(ctx, "stage", {"target": row, "text": text})
    finally:
        ctx.close()


def _handed_back(d: Path, row: str, since: str) -> bool:
    """Whether the last handler or scout session on `row` or a track of it to end since `since` (a UTC stamp) ended on
    its hand-back."""
    from magi.runtime.ending import Ending, outcome
    with EventStore(d, readonly=True) as s:
        ended = sorted((x for x in s.runs.sessions() if x["role"] in ("handler", "scout") and not x["booking"]
                        and row in (x["scope_item"], host_of(x["scope_item"] or "")) and (x["ended_ts"] or "") >= since),
                       key=lambda x: x["ended_ts"])
        last = outcome(s.runs.session_for_worker(ended[-1]["worker_id"]) or {}) if ended else None
    return last is not None and last.status is Ending.HANDBACK


def run(dir: Path | None = DirOpt, eng: str | None = EngOpt,
        once: bool = typer.Option(False, help="one coordinator tick, then exit"),
        max_spawns: int | None = typer.Option(None, help="stop after N handler spawns this run"),
        no_wait: bool = typer.Option(False, help="exit instead of waiting when a gate or checkpoint needs the operator"),
        no_planner: bool = typer.Option(False, help="skip LLM planner calls; use default objectives only"),
        row: str | None = typer.Option(None, help="work this one coverage row and its tracks, with no planner, review or "
                                                  "close-out; one handler start unless --max-spawns says otherwise"),
        stage: str | None = typer.Option(None, help="with --row: record this as the row's next stage first, as `magi stage` "
                                                    "does: the objective, then ` --stop ` and the stop condition")
        ) -> None:
    """Run the coordinator loop for an engagement until done, paused on a gate, or stopped. Refused (exit 2), before
    anything is contacted, when no binding is configured or a role every run needs names none. With --row the run works
    that row alone and ends paused; it exits 0 when the row's last session handed back."""
    import logging

    from magi.agent import AgentClient
    from magi.commands.core import CommandError
    from magi.coordinator.lock import CoordinatorLocked
    from magi.coordinator.loop import Coordinator
    from magi.coordinator.startup import refusal
    from magi.runtime.worker_run import default_runtime
    logging.getLogger("mcp").setLevel(logging.WARNING)
    logging.getLogger("uvicorn").setLevel(logging.WARNING)
    if stage is not None and row is None:
        typer.echo("magi: --stage names the next stage of the row --row names", err=True)
        raise typer.Exit(2)
    d, since = eng_dir(dir, eng, ledger=stage is not None), utc_stamp()
    with BoundedExit() as end:
        try:
            if why := refusal(d, harness_cfg()):
                raise ValueError(why)
            if row is not None and stage is not None:
                typer.echo(_stage(d, row, stage), err=True)
            rt = default_runtime()
            planner = (None if no_planner or row is not None
                       else run_planner(rt, d, lambda m: typer.echo(m, err=True)))
            c = Coordinator(d, rt, log=lambda m: typer.echo(m, err=True), row=row,
                            max_spawns=1 if row is not None and max_spawns is None else max_spawns,
                            wait_for_operator=not no_wait, planner=planner, installer=AgentClient)
            status = end.run(c.run(once=once))
        except (ValueError, EngagementError, Refused, CoordinatorLocked, CommandError) as e:
            typer.echo(f"magi: {e}", err=True)
            raise typer.Exit(2)
        except KeyboardInterrupt:
            typer.echo("magi: interrupted", err=True)
            raise typer.Exit(130)
        typer.echo(status)
        raise typer.Exit(0 if (status == "done" if row is None else _handed_back(d, row, since)) else 1)


def status(dir: Path | None = DirOpt, eng: str | None = EngOpt) -> None:
    """What the planner last told of the run, then the brief (the run's phase and the goals among it) + sessions + usage
    for an engagement, the phase and the live workers of a running coordinator, and the requests not yet settled and the open gates with their standing
    (`coordinator.gates.standing`)."""
    from magi.engagement.layout import coordinator_status, worker_lines
    from magi.runtime.ending import limiter_tag
    d = eng_dir(dir, eng)
    s = EventStore(d, readonly=True)
    if (told := SD.status(s.state)) is not None:
        typer.echo(f"PLANNER ({told['ts']}): {told['where']}\n  next: {told['next']}")
    typer.echo(viewed(s, "brief"))
    sess = s.runs.sessions()
    if sess:
        typer.echo("SESSIONS: " + ", ".join(f"{x['worker_id']}({x['role']}/{x['binding']}/{x['status']}"
                                            f"{limiter_tag(x['limiter'])})" for x in sess[-8:]))
    co = coordinator_status(d)
    if co.get("alive"):
        typer.echo(f"RUN {co.get('status')}, phase {co.get('phase') or '?'}"
                   + (f" ({co['phase_why']})" if co.get("phase_why") else ""))
    for line in worker_lines(co):
        typer.echo(f"WORKER {line}")
    for u in s.runs.usage_summary():
        typer.echo(f"USAGE {u['binding']:14s} {u['role']:9s} calls={u['calls']} in={u['fresh_input_tokens']} cache_read={u['cache_read_tokens']} "
                   f"cache_write={u['cache_write_tokens']} out={u['output_tokens']} thought={u['thought_tokens']}"
                   + (f" cost=${u['cost_usd']:.2f}" if u['cost_usd'] is not None else ""))
    for line in [*RC.answered_lines(s.projected(RQ.REQUESTS).answered(RC.ANSWERED)), *_standing(s)]:
        typer.echo(line)
    typer.echo(cost_line(s))


def _standing(s: EventStore) -> list[str]:
    from magi.coordinator.gates import standing
    return standing(s, harness_cfg())


def gates(dir: Path | None = DirOpt, eng: str | None = EngOpt) -> None:
    """The requests not yet settled and the open gates, each with its standing and what it waits for
    (`coordinator.gates.standing`)."""
    with EventStore(eng_dir(dir, eng), readonly=True) as s:
        lines = _standing(s)
    typer.echo("\n".join(lines) if lines else "no open gates and no request awaiting the pass")
