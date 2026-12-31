"""The engagement, scope and pod commands that change no ledger. What the operator changes is a registry command
(`magi.commands`)."""
from __future__ import annotations

import json
import subprocess
from functools import partial
from pathlib import Path
from typing import get_args

import typer

from magi.config.paths import engagements_root
from magi.engagement.deliverables import set_shape
from magi.engagement.loader import (
    EngagementError,
    load_engagement,
    load_owners,
    load_works,
    validate_engagement,
)
from magi.engagement.models import Engagement, pod_container
from magi.engagement.profile import gate_policy_in_force
from magi.state import EventStore
from magi.state import gates as GT
from magi.state.models import GateKind
from magi.state.modes import MODES

from .common import DirOpt, EngOpt, RootOpt, audit_sink, eng_dir, harness_cfg, pod_manager
from .main import eng_app, pod_app, scope_app


@eng_app.command("validate")
def eng_validate(dir: Path | None = DirOpt, eng_ref: str | None = EngOpt) -> None:
    """Validate engagement.yaml against its kind of work, its target owner and harness.yaml: what keeps a run from starting."""
    d = eng_dir(dir, eng_ref, ledger=False)
    cfg = harness_cfg()
    try:
        eng, work, owner, problems = validate_engagement(d, cfg)
    except EngagementError as e:
        typer.echo(f"magi: {e}", err=True)
        raise typer.Exit(2)
    from magi.coordinator import policy as P
    from magi.engagement.settings import get_effective
    spend_ceiling = get_effective(d, cfg).max_cost_usd
    contact = work.contact
    pol: dict[str, str] = {k: gate_policy_in_force(eng, owner, contact, k) for k in get_args(GateKind)}
    taken = "what the target led to" if MODES[eng.mode].self_scoping else "private addresses and lab names"
    for kind in ("scope", "new-host"):
        public = P.open_gate_policy(owner, contact, eng, {"kind": kind, "host": "203.0.113.1"})   # the gate of a public host
        if public != pol[kind]:                 # approved unattended only for some hosts
            pol[kind] = f"{public} (auto_log for {taken})"
    ceiling = P.open_gate_policy(owner, contact, eng,                       # a target's attempt ceiling
                                 {"kind": "budget", "ask": GT.ATTEMPT_CEILING}, cost_ceiling=spend_ceiling)
    if ceiling != pol["budget"]:                # a ctf run with a spend ceiling; the other budget gates: the operator's
        pol["budget"] = (f"{pol['budget']} ({ceiling} for a target's attempt ceiling while the recorded spend is under "
                         "the cost ceiling)")
    typer.echo(f"{eng.slug}: work={eng.work} owner={eng.owner} mode={eng.mode} pod={pod_container(eng.slug)} scope.in={len(eng.scope.in_)} "
               f"out={len(eng.scope.out)} gate policy={pol}")
    for p in problems:
        typer.echo(f"  ! {p}")
    raise typer.Exit(1 if problems else 0)


@eng_app.command("kinds")
def eng_kinds() -> None:
    """List the kinds of work and the target owners an engagement may pair."""
    for name, w in load_works().items():
        typer.echo(f"work   {name:16s} unit={w.coverage_unit:9s} contact={w.contact:6s} deliverables={set_shape(w)}")
    for name, o in load_owners().items():
        typer.echo(f"owner  {name:16s} modes={','.join(o.modes_allowed):20s} default={o.default_mode:10s} "
                   f"secret_gate={o.secret_gate!s:5s} egress={o.egress_profile}")


@scope_app.command("list")
def scope_list(dir: Path | None = DirOpt, eng: str | None = EngOpt) -> None:
    """The engagement's scope rules and any pending scope gates."""
    with EventStore(eng_dir(dir, eng), readonly=True) as s:
        st = s.state
    for r in st.get("scope_rules", []):
        typer.echo(f"{r['action']:<5} {r['host']}" + (f"  — {r['note']}" if r.get("note") else ""))
    for g in GT.of(st, kind="scope"):
        typer.echo(f"gate  {g.get('host', '?')}  [{g['status']}] on {g['handler']}")


def _pod_engagement(dir: Path | None, eng_ref: str | None) -> Engagement:
    """The engagement a pod command acts on; exit 2 when it is invalid."""
    try:
        return load_engagement(eng_dir(dir, eng_ref, ledger=False))
    except EngagementError as e:
        typer.echo(f"magi: {e}", err=True)
        raise typer.Exit(2) from None


@pod_app.command("status")
def pod_status(dir: Path | None = DirOpt, eng_ref: str | None = EngOpt) -> None:
    """Show the engagement's container: network, address, where its traffic leaves, memory limit, workspace, ports, its side
    container."""
    with pod_manager() as pm:
        info = pm.info_for(eng := _pod_engagement(dir, eng_ref), eng_dir(dir, eng_ref, ledger=False))
        if info:
            info.side_container = pm.side_of(eng, info.workspace)
    if not info:
        typer.echo("no pod")
        raise typer.Exit(1)
    typer.echo(json.dumps(info.__dict__, indent=1))


@pod_app.command("shell")
def pod_shell(dir: Path | None = DirOpt, eng_ref: str | None = EngOpt) -> None:
    """Open an interactive shell in the engagement's container (`exegol start` when the wrapper manages it), audited as the
    web's terminal is."""
    from magi.pods.manager import PodError
    eng, d = _pod_engagement(dir, eng_ref), eng_dir(dir, eng_ref, ledger=False).resolve()
    audited = partial(audit_sink(d.parents[1], f"{d.parent.name}/{d.name}"), "terminal.open", pod_container(eng.slug))
    with pod_manager() as pm:
        try:
            pm.start(eng, d)                    # `exegol start` would create a missing container, with its own mounts
        except PodError as e:
            audited(ok=False)
            typer.echo(f"magi: {e}", err=True)
            raise typer.Exit(2) from None
        audited(ok=True)
        raise typer.Exit(subprocess.call(pm.shell_command(eng)))


def ls(root: Path | None = RootOpt, archived: bool = typer.Option(False, "--archived", help="list the archive instead")) -> None:
    """Engagements under the root: OWNER/SLUG, kind of work, target owner, mode and coordinator status."""
    from magi.commands import lifecycle as L
    r = root or engagements_root()
    if archived:
        for name in L.list_archived(r):
            typer.echo(name)
        return
    rows = L.list_engagements(r)
    if not rows:
        typer.echo(f"no engagements under {r.resolve()}")
        return
    w = max(len(f"{x['type']}/{x['slug']}") for x in rows)
    for x in rows:
        typer.echo(f"{x['type'] + '/' + x['slug']:<{w}}  {x['work']:<16} {x['owner']:<7} {x['mode']:<10} {x['status']}" + ("  (live)" if x["alive"] else ""))


