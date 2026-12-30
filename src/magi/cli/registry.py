"""The registry's CLI front-end: one `magi <command>` per registry command, its arguments and options generated from the
command's args model. A file argument is a path the CLI reads. A refusal prints `magi: REFUSED: …` and exits 2."""
from __future__ import annotations

import inspect
from collections.abc import Callable
from pathlib import Path
from typing import Any

import typer

from magi.commands import pods as P
from magi.commands.core import REGISTRY, Command, CommandError, Ctx, Outcome, Upload, run_command
from magi.commands.runs import RunManager
from magi.config.paths import engagements_root
from magi.exec.dockerapi import EnvClient
from magi.runtime import maintenance as M

from .common import DirOpt, EngOpt, RootOpt, audit_sink, eng_dir, harness_cfg, harness_cfg_path


def _agent() -> Any:
    from magi.agent import AgentClient
    return AgentClient()


def cli_ctx(root: Path, d: Path | None, *, trail: Path, readonly: bool = False) -> Ctx:
    """The context a registry command runs in from the CLI. `trail` is the engagements root whose audit trail is kept: a
    command on an engagement outside it leaves its trace in that engagement's ledger alone."""
    cache: dict[str, dict] = {}

    def cfg() -> dict:
        if "cfg" not in cache:
            cache["cfg"] = harness_cfg()
        return cache["cfg"]

    docker = EnvClient()
    runs = RunManager(docker=docker, long_docker=docker.long)
    stack = M.Stack(docker, root, long_docker=docker.long, agent=_agent, harness=harness_cfg_path())
    ctx = Ctx(root=root, eng_dir=d, source="cli", runs=runs, cfg=cfg, docker=docker,
              pods_for=lambda e: P.HostPods(e, cfg), stack=stack, conform=M.ConformJobs(stack, runs, root / M.CONFORM_LOG),
              on_close=docker.close, readonly=readonly)
    if root == trail:
        ctx.audit = audit_sink(root, ctx.ref)
    return ctx


def home() -> Path:
    """The engagements root of this process: $MAGI_ENGAGEMENTS_ROOT, else ./engagements."""
    return engagements_root().resolve()


def _signature(cmd: Command) -> list[inspect.Parameter]:
    out: list[inspect.Parameter] = []

    def add(name: str, ann: Any, default: Any) -> None:
        out.append(inspect.Parameter(name, inspect.Parameter.POSITIONAL_OR_KEYWORD, default=default, annotation=ann))

    for p in cmd.params:
        meta = (p.metavar or p.name).upper().replace(" ", "_")
        if p.positional:
            ann = str if p.commas else {"file": Path, "list": list[str]}.get(p.kind, str)
            add(p.name, ann if p.required else (ann | None),
                typer.Argument(... if p.required else None, help=p.help + (f" ({'|'.join(p.choices)})" if p.choices else ""),
                               metavar=meta, show_default=False))
        elif p.kind == "bool":
            add(p.name, bool, typer.Option(bool(p.default), f"{p.flag}/--no-{p.flag[2:]}" if p.default else p.flag, help=p.help))
        else:
            ann = {"int": int | None, "float": float | None, "file": Path | None, "list": list[str] | None}.get(p.kind, str | None)
            add(p.name, ann, typer.Option(None, p.flag, help=p.help))
    if cmd.root:
        add("root", Path | None, RootOpt)
    else:
        add("dir", Path | None, DirOpt)
        add("eng", str | None, EngOpt)
    if "confirm" in cmd.asks:
        add("yes", bool, typer.Option(False, "--yes", "-y", help="confirm (the web asks in a dialog)"))
    if "typed" in cmd.asks:
        add("confirm", str | None, typer.Option(None, "--confirm", help="the typed confirmation: the engagement slug"))
    return out


def answer(done: Outcome) -> int:
    """Print what a command came to; its exit code."""
    typer.echo(done.message if done.ok else f"magi: REFUSED: {done.message}", err=not done.ok)
    return 0 if done.well else 2


def _callback(cmd: Command) -> Callable[..., None]:
    def run(**kw: Any) -> None:
        if cmd.root:
            root = trail = (kw.pop("root") or engagements_root()).resolve()
            d = None
        else:
            d = eng_dir(kw.pop("dir"), kw.pop("eng"), ledger=cmd.ledger).resolve()
            root, trail = d.parent.parent, home()
        confirm = "yes" if kw.pop("yes", False) else kw.pop("confirm", None)
        try:
            caps = {p.name: p.cap for p in cmd.params}
            raw = {k: Upload.read(v, caps[k]) if isinstance(v, Path) else v for k, v in kw.items() if v is not None}
            done = run_command(cli_ctx(root, d, trail=trail), cmd.slug, raw, confirm)
        except CommandError as e:                   # a file it cannot read
            done = Outcome.refused(e)
        raise typer.Exit(answer(done))

    params = _signature(cmd)
    run.__signature__ = inspect.Signature(params)  # type: ignore[attr-defined]
    run.__annotations__ = {p.name: p.annotation for p in params}
    run.__doc__ = cmd.summary
    run.__name__ = cmd.slug.replace("-", "_")
    return run


def register(app: typer.Typer, groups: dict[str, typer.Typer]) -> None:
    """Add every registry command to the CLI; a two-word name goes to its group (`magi pod up`)."""
    for cmd in REGISTRY.values():
        group, _, leaf = cmd.name.rpartition(" ")
        (groups[group] if group else app).command(leaf)(_callback(cmd))
