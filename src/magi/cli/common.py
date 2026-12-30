"""What the CLI's command modules share: the options they take, the engagement they resolve, how they refuse and how a
command that drives worker sessions ends."""
from __future__ import annotations

import asyncio
import contextlib
import os
import sys
import threading
import time
import traceback
import warnings
from collections.abc import Callable, Coroutine, Iterator
from pathlib import Path
from types import TracebackType
from typing import Any, Self, cast

import typer

from magi.config.paths import engagements_root
from magi.engagement.layout import NotAnEngagement, find_engagement, holds_ledger
from magi.state import DB_NAME, EventStore
from magi.state.db import LedgerTooNew, LedgerTooOld
from magi.state.metrics import metrics

EXIT_GRACE_S = 10.0     # after a worker-driving command's loop returns: what its leftover tasks and threads get in all


class BoundedExit:
    """Ends a command that drives worker sessions within EXIT_GRACE_S of its event loop's return. A thread that never
    answers (a Docker call, say) cannot be cancelled, and `asyncio.run` and then CPython's exit would wait for it."""

    def __init__(self, grace: float | None = None) -> None:
        self.grace = EXIT_GRACE_S if grace is None else grace
        self.left: list[threading.Thread] = []      # the threads `run` left running

    def __enter__(self) -> Self:
        return self

    def run[T](self, main: Coroutine[Any, Any, T]) -> T:
        before = set(threading.enumerate())
        runner = asyncio.Runner()
        try:
            return runner.run(main)
        finally:
            try:
                loop = cast(asyncio.BaseEventLoop, runner.get_loop())      # the Runner's default loop factory's
                _close_loop(loop, time.monotonic() + self.grace)
            finally:
                self.left = [t for t in threading.enumerate() if t not in before and t.is_alive() and not t.daemon]

    def __exit__(self, kind: type[BaseException] | None, exc: BaseException | None, tb: TracebackType | None) -> bool:
        left = [t for t in self.left if t.is_alive()]
        if not left:
            return False
        code = exit_status(exc)
        if exc is not None and not isinstance(exc, (SystemExit, KeyboardInterrupt)) and not hasattr(exc, "exit_code"):
            traceback.print_exception(exc)
        typer.echo(f"magi: exiting without {len(left)} thread(s) still running after {self.grace:g}s: "
                   + ", ".join(t.name for t in left), err=True)
        sys.stdout.flush()
        sys.stderr.flush()
        os._exit(code)                # nothing written is lost: the ledger commits each event as it is applied


def _close_loop(loop: asyncio.BaseEventLoop, deadline: float) -> None:
    """Close `loop` by `deadline` (`time.monotonic()`), each step waiting only for what is left of the time."""
    def left() -> float:
        return max(0.0, deadline - time.monotonic())
    try:
        tasks = asyncio.all_tasks(loop)
        for t in tasks:
            t.cancel()
        if tasks:
            loop.run_until_complete(asyncio.wait(tasks, timeout=left()))
        with contextlib.suppress(TimeoutError):
            loop.run_until_complete(asyncio.wait_for(loop.shutdown_asyncgens(), left()))
        with warnings.catch_warnings():         # the executor's threads that outlast the time are BoundedExit's to name
            warnings.filterwarnings("ignore", "The executor did not finish", RuntimeWarning)
            loop.run_until_complete(loop.shutdown_default_executor(left()))
    finally:
        asyncio.set_event_loop(None)
        loop.close()


def exit_status(exc: BaseException | None) -> int:
    """The exit status of a command that ends with `exc`: what CPython or click would have given it."""
    if exc is None:
        return 0
    code = getattr(exc, "exit_code", None)
    if isinstance(code, int):
        return code
    if isinstance(exc, SystemExit):
        return exc.code if isinstance(exc.code, int) else int(exc.code is not None)
    return 130 if isinstance(exc, KeyboardInterrupt) else 1


def harness_cfg() -> dict:
    """The validated harness.yaml; an invalid file ends the command with its key-path errors."""
    from magi.config.paths import harness_cfg
    from magi.config.schema import HarnessConfigError
    try:
        return harness_cfg()
    except HarnessConfigError as e:
        typer.echo(f"magi: {e}", err=True)
        raise typer.Exit(2) from None


def harness_cfg_path() -> Path:
    from magi.config.paths import harness_path
    return harness_path()


def run_metrics(d: Path) -> dict[str, Any]:
    """The run metrics of the ledger at `d`, opened read-only. An engagement.yaml that does not resolve leaves the model
    calls over the context line uncounted."""
    from magi.engagement.loader import EngagementError
    from magi.engagement.settings import effective_in
    from magi.runtime.context_budget import over_line
    with EventStore(d, readonly=True) as s:
        try:
            test = over_line(effective_in(s, harness_cfg()).cfg)
        except EngagementError:
            test = None
        return metrics(s, test)


@contextlib.contextmanager
def ledger_unreadable() -> Iterator[None]:
    """Ends the command on one `magi:` line when the ledger cannot be read: exit 2 when a newer MAGI wrote it, else 1."""
    try:
        yield
    except (LedgerTooOld, ValueError) as e:                 # ValueError: an event the models refuse (`parse_event`)
        typer.echo(f"magi: {e}", err=True)
        raise typer.Exit(1) from None
    except LedgerTooNew as e:
        typer.echo(f"magi: {e}", err=True)
        raise typer.Exit(2) from None


def cost_line(s: EventStore) -> str:
    """The spend and the ceiling in force, in one line."""
    from magi.engagement.loader import EngagementError
    from magi.engagement.settings import effective_in
    unknown = ""
    try:
        ceiling: float | None = effective_in(s, harness_cfg()).max_cost_usd
    except EngagementError as e:
        ceiling, unknown = None, str(e)
    c = s.runs.spend(ceiling)
    limit = (f" (ceiling unknown: {unknown})" if c.ceiling is None
             else f" / ceiling ${c.ceiling:.2f} (budget gate at the ceiling)" if c.ceiling
             else " (no ceiling: budgets.max_cost_usd=0)")
    return (f"COST ${c.spent:.2f}{limit}; ${c.console:.2f} answering the operator, outside the ceiling; of both, invoiced "
            f"${c.spent + c.console - c.equiv:.2f} on API keys · ${c.equiv:.2f} API-equivalent on subscriptions" + (f"; {c.no_cost_calls} call(s) without a cost figure" if c.no_cost_calls else ""))


def resolve_eng(ref: str, root: Path | None = None) -> Path:
    """The directory of the engagement `OWNER/SLUG` names; OWNER is the target owner (lab) or its directory (labs)."""
    root = engagements_root() if root is None else root
    t, _, s = ref.strip().strip("/").partition("/")
    if not t or not s or "/" in s:
        typer.echo(f"magi: --eng takes OWNER/SLUG (e.g. labs/box1), got {ref!r}", err=True)
        raise typer.Exit(2)
    try:
        return find_engagement(root, t, s)
    except NotAnEngagement:
        typer.echo(f"magi: no engagement {t}/{s} under {root.resolve()}", err=True)
        raise typer.Exit(2) from None


def eng_dir(d: Path | None, eng: str | None, *, ledger: bool = True) -> Path:
    """The engagement directory a command acts on: `-d`, else `--eng`, else $MAGI_ENGAGEMENT_DIR, else the current
    directory. With `ledger`, a directory named by its path must hold a ledger."""
    if d is not None and eng:
        typer.echo("magi: pass --dir or --eng, not both", err=True)
        raise typer.Exit(2)
    if eng:
        return resolve_eng(eng)
    p = d if d is not None else Path(os.environ.get("MAGI_ENGAGEMENT_DIR") or ".")
    if ledger and not holds_ledger(p):
        typer.echo(f"magi: no {DB_NAME} in {p.resolve()} — create the engagement with `magi new`", err=True)
        raise typer.Exit(2)
    return p


def refuse(e: Exception) -> None:
    typer.echo(f"magi: REFUSED: {e}", err=True)
    raise typer.Exit(2)


def pod_manager():
    from magi.pods.manager import PodManager
    return PodManager(harness_cfg()["pods"])


def audit_sink(root: Path, ref: str = "-") -> Callable[..., None]:
    """Writes the CLI's lines `(action, detail, ok)` in the audit trail of engagements root `root`, the web's own. `ref`
    is the engagement, `-` for a root command; a root that is no directory takes no line."""
    from magi.commands import audit as AUDIT

    def write(action: str, detail: str, ok: bool) -> None:
        if not root.is_dir():
            return
        AUDIT.write(root, AUDIT.entry(action, detail, root=root, method="CLI", path=None, engagement=(None if ref == "-" else ref) or AUDIT.noted(action, detail),
                                      status=0 if ok else 2, outcome="ok" if ok else "refused", client="cli",
                                      ua=AUDIT.cli_ua(), authed=True))
    return write


DirOpt = typer.Option(None, "--dir", "-d", help="engagement directory (default: --eng, $MAGI_ENGAGEMENT_DIR, or .)")
EngOpt = typer.Option(None, "--eng", "-e", metavar="OWNER/SLUG",
                      help="engagement under the engagements root ($MAGI_ENGAGEMENTS_ROOT or ./engagements)")
RootOpt = typer.Option(None, "--root", help="engagements root, <root>/<owner directory>/<slug> (default $MAGI_ENGAGEMENTS_ROOT "
                                            "or ./engagements)")

