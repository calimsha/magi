"""The commands of the host: its services, harness.yaml, the runtime's checks and the comparison of runs. What acts on
the stack is a registry command (`commands/host.py`)."""
from __future__ import annotations

import contextlib
import json
from pathlib import Path
from typing import TYPE_CHECKING, Any, NoReturn

import typer
from typer.core import TyperCommand

from magi.config.defaults import BUDGETS
from magi.config.paths import engagements_root
from magi.config.schema import no_binding
from magi.engagement.layout import holds_ledger
from magi.state import DB_NAME, EventStore

from .common import (
    DirOpt,
    EngOpt,
    RootOpt,
    audit_sink,
    eng_dir,
    harness_cfg,
    harness_cfg_path,
    ledger_unreadable,
)
from .main import config_app, eval_app, rt_app

if TYPE_CHECKING:
    from magi.pods.pins.bump import Bumped
    from magi.web.harness_settings import Saved


def agent(host: str | None = typer.Option(None, help="TCP bind address for magi-web; only the magi network gateway may be "
                                                     "given (default: that gateway, followed as the network is recreated). "
                                                     "Host-side callers use the unix socket <repo>/.magi/agent.sock"),
          port: int = typer.Option(8790, help="TCP port on the magi network gateway"),
          token: str | None = typer.Option(None, help="shared secret magi-web and a host coordinator send; required "
                                                      "(default: $MAGI_AGENT_TOKEN)"),
          allow: str | None = typer.Option(None, help="comma-separated CIDRs the TCP listener answers instead of magi-web's "
                                                      "own address; never loopback or a host address (default: $MAGI_AGENT_ALLOW)")) -> None:
    """Host agent for the web UI and a host coordinator: Exegol pods through the wrapper, compose rebuilds, wrapper
    upgrades and the install of a tool whose tool gate the operator approved (/tool/install: its content/tools.yaml id
    through scripts/provision-tools.sh into My-Resources; /pod/install: Debian packages or a code audit's project venv
    in a running pod). Needs the token its callers share (--token or $MAGI_AGENT_TOKEN) and refuses to start without
    one; $MAGI_AGENT_INSTALL_TOKEN, magi-core's, reaches /pod/install alone. Listens on the unix socket
    <repo>/.magi/agent.sock (0600: this user's host-side `magi` and start.sh) and on the magi network gateway, where it
    answers magi-web, and magi-core on /pod/install alone."""
    from magi.agent import run as run_agent
    run_agent(host, port, token, None if allow is None else [x for x in allow.split(",") if x.strip()])


def web(root: Path | None = RootOpt,
        host: str = typer.Option("127.0.0.1"), port: int = typer.Option(8781),
        harness: Path = typer.Option(None, help="harness.yaml for this instance (default: the repo's, or $MAGI_HARNESS_YAML)")) -> None:
    """Serve the web UI (dashboard, gates, steer, live log, pod terminal). Needs MAGI_WEB_TOKEN, the UI's login token:
    refuses to start without it."""
    from magi.web.app import run as run_web
    run_web(root or engagements_root(), host, port, harness=harness)


@config_app.command("show")
def config_show(dir: Path | None = DirOpt, eng: str | None = EngOpt) -> None:
    """Roles → bindings → models as the runtime sees them; with --eng/--dir, every setting of that engagement in
    force and where it comes from (engagement.yaml, the owner's file, the work's file or harness.yaml)."""
    cfg = harness_cfg()
    if dir is not None or eng:
        _show_settings(eng_dir(dir, eng, ledger=False), cfg)
        return
    typer.echo(f"{'role':10s} {'binding':14s} {'model':34s} fallback / stuck")
    for role, r in cfg["roles"].items():
        b = cfg["bindings"].get(r["binding"], {})
        esc = r.get("stuck_escalation")
        typer.echo(f"{role:10s} {r['binding']:14s} {b.get('model', '?'):34s} {', '.join(r.get('fallback') or []) or '-'}"
                   + (f" / stuck→{esc if isinstance(esc, str) else ', '.join(esc)}" if esc else ""))
    typer.echo("\nbindings:")
    from magi.runtime import health as H
    for name, b in cfg["bindings"].items():
        typer.echo(f"  {name:14s} {H.runner_of(cfg, name) or '?':9s} {b.get('model', '?'):34s} thinking={b.get('thinking') or '-'} family={b.get('family') or '-'}")


def _show_settings(d: Path, cfg: dict) -> None:
    from magi.engagement.loader import EngagementError
    from magi.engagement.settings import get_effective
    try:
        eff = get_effective(d, cfg)
    except EngagementError as e:
        typer.echo(f"magi: {e}", err=True)
        raise typer.Exit(2) from None
    w = max(len(k) for k in eff.settings)
    typer.echo(f"{'setting':{w}s}  {'origin':10s} value")
    for k, s in eff.settings.items():
        typer.echo(f"{k:{w}s}  {s.origin:10s} {json.dumps(s.value, ensure_ascii=False)}"
                   + (f"  (default {json.dumps(s.default, ensure_ascii=False)} from {s.default_origin})" if s.origin == "engagement" else ""))
    for p in (*eff.problems, *eff.ignored):
        typer.echo(f"  ! {p}", err=True)


@config_app.command("set-role")
def config_set_role(role: str, binding: str | None = typer.Option(None), fallback: str | None = typer.Option(None, help="comma-separated chain, '' to clear"),
                    stuck: str | None = typer.Option(None, "--stuck-escalation", help="a binding, or a comma-separated escalation chain"),
                    retire: int | None = typer.Option(None, "--context-retire-tokens"),
                    max_tool_calls: int | None = typer.Option(None)) -> None:
    """Change a role's binding / fallback chain / escalation / budgets (applies to the next spawn, no restart), validated
    and audited as the Settings page's save of the same fields."""
    from magi.config.edit import Edit
    from magi.web import harness_settings as HS
    fields: dict = {}
    if binding is not None:
        fields["binding"] = binding
    if fallback is not None:
        fields["fallback"] = [x.strip() for x in fallback.split(",") if x.strip()] or None
    if stuck is not None:
        names = [x.strip() for x in stuck.split(",") if x.strip()]
        fields["stuck_escalation"] = names[0] if len(names) == 1 else names or None
    if retire is not None:
        fields["context_retire_tokens"] = retire
    if max_tool_calls is not None:
        fields["max_tool_calls"] = max_tool_calls
    _settings_saved(HS.save_values(harness_cfg_path(), "roles", ("roles", role), [Edit((k,), v) for k, v in fields.items()]),
                    f"role {role}", f"role {role} updated")


@config_app.command("set-budget")
def config_set_budget(key: str = typer.Argument(..., help="one of " + ", ".join(BUDGETS)),
                      value: float = typer.Argument(...)) -> None:
    """Change a default budget in harness.yaml (every engagement whose engagement.yaml does not set it follows),
    validated and audited as the Settings page's save of it: a budget counted in whole numbers takes a whole number."""
    from magi.config.edit import Edit
    from magi.web import harness_settings as HS
    v = int(value) if value.is_integer() else value
    _settings_saved(HS.save_values(harness_cfg_path(), "budgets", ("budgets",), [Edit((key,), v)]), f"budgets.{key}",
                    f"budgets.{key} = {v}")


@config_app.command("set-binding")
def config_set_binding(name: str, model: str | None = typer.Option(None), runner: str | None = typer.Option(None),
                       thinking: str | None = typer.Option(None), family: str | None = typer.Option(None),
                       ) -> None:
    """Create or change a binding (model id, runner, thinking, family), validated and
    audited as the Settings page's save of the same fields; a new binding as its added entry, whose name is letters,
    digits, '-', '_' or '.'."""
    from magi.config.edit import Edit
    from magi.web import harness_settings as HS
    fields = {k: v for k, v in (("model", model), ("runner", runner), ("thinking", thinking), ("family", family)) if v is not None}
    _settings_saved(HS.put_entry(harness_cfg_path(), "bindings", ("bindings",), name,
                                 [Edit((k,), v) for k, v in fields.items()]), f"binding {name}", f"binding {name} updated")


def _settings_saved(saved: Saved, subject: str, done: str) -> None:
    """End a `magi config set-*` on `subject`: its audit line in the web's trail, a refused write's too, then what came
    of it. A refusal exits 2."""
    from magi.web import harness_settings as HS
    if saved.audit:
        audit_sink(engagements_root().resolve())(*saved.audit, saved.status == HS.SAVED)
    if saved.status in (HS.REFUSED, HS.UNREADABLE):
        for p in saved.problems:
            typer.echo(f"magi: {p}", err=True)
        raise typer.Exit(2)
    typer.echo(done if saved.status == HS.SAVED else f"{subject} unchanged: no value differs from harness.yaml")


def _conform(names: list[str] | None, *, facets: tuple[str, ...] = (), jobs: int = 0, out: Path | None = None) -> bool:
    """Run conform on `names` (default: every binding); whether every row is ok. Only a full run, one with no `facets`,
    is recorded in the runners."""
    from magi.runtime import conform as C
    from magi.runtime import health as H
    from magi.runtime.worker_run import default_runtime
    with contextlib.closing(default_runtime()) as rt:
        results = C.run(rt, names or list(rt.cfg["bindings"]), facets=facets, jobs=jobs,
                        log=lambda m: typer.echo(m, err=True))
        md = C.render(results)
        typer.echo(md)
        if out:
            with out.open("a") as fh:
                fh.write("\n## Driver conformance\n\n" + md)
        if not facets:
            for line in H.record_conform(rt.client, rt.cfg, results):
                typer.echo(f"magi: {line}", err=True)
    return all(r.ok for r in results)


@rt_app.command("conform")
def rt_conform(bindings: list[str] = typer.Option(None, "--binding", "-b", help="bindings to check (default: all, in parallel)"),
               out: Path | None = typer.Option(None, help="append the markdown table here (e.g. conform.md)"),
               facet: list[str] = typer.Option(None, "--facet",
                                               help="run only these facets, repeatable: open, instructions, end_turn, "
                                                    "tokens, ctx_gauge, cost, resume_memory, images, builtins_denied, "
                                                    "refusal_text, steer_mid_turn, cancel"),
               jobs: int = typer.Option(0, "--jobs", help="max bindings checked at once (default: every binding)"),
               ack: bool = typer.Option(False, "--ack", help="run nothing: acknowledge the --binding bindings' failed "
                                                             "full conform, so the coordinator skips them as a role's "
                                                             "primary too without waiting for a repeat failure")) -> None:
    """Driver conformance per binding, in parallel: open, end_turn, usage + context gauge, resume memory, built-in
    tools denied (benign content). A full run retries each failed facet once, but not a built-in tool that ran, and is
    recorded in the runner: it clears `conform not run since update`. The coordinator skips a binding whose last full run failed, as a role's primary
    only after two consecutive failed runs or an `--ack`. With no binding configured it checks nothing, says so and
    exits 2."""
    if ack:
        if not bindings or facet or out:
            typer.echo("magi: --ack takes --binding names and nothing to run (no --facet, --out)", err=True)
            raise typer.Exit(2)
        from magi.exec.dockerapi import EnvClient
        from magi.runtime import health as H
        with EnvClient() as docker_clients:
            acked, problems = H.ack_conform(docker_clients(), harness_cfg(), list(bindings))
        for b in acked:
            typer.echo(f"{b}: failed conform acknowledged — skipped by binding selection until a full run passes")
        for line in problems:
            typer.echo(f"magi: {line}", err=True)
        raise typer.Exit(1 if problems else 0)
    if facet and out:
        typer.echo("magi: --out appends the full conformance record; a --facet run is partial and must not overwrite it "
                   "(drop --facet or --out)", err=True)
        raise typer.Exit(2)
    from magi.runtime import conform as C
    try:
        checked = C.resolve_facets(list(facet) if facet else None)
    except ValueError as e:
        typer.echo(f"magi: {e}", err=True)
        raise typer.Exit(2)
    if why := no_binding(harness_cfg()):
        typer.echo(f"magi: {why}", err=True)
        raise typer.Exit(2)
    raise typer.Exit(0 if _conform(list(bindings) if bindings else None, facets=checked, jobs=jobs, out=out) else 1)


@rt_app.command("versions")
def rt_versions(no_latest: bool = typer.Option(False, help="skip the online latest-release lookups")) -> None:
    """Installed vs pinned vs latest version of each runner component, and whether the runner's bindings were conformed
    since its last update; a component the runner's image does not hold is `not installed`, with how to build it in."""
    from magi.exec.dockerapi import EnvClient
    from magi.runtime import updates as U
    with EnvClient() as docker_clients:
        rows = U.versions(docker_clients(), harness_cfg(), check_latest=not no_latest)
    for r in rows:
        flag = "" if r.outdated is None else (" ← update available" if r.outdated else " ✓")
        typer.echo(f"{r.runner:10s} {r.container:20s} {r.status:8s} installed={r.installed or '-':12s} pinned={r.pinned or '-':12s} latest={r.latest or '-':12s}{flag}"
                   + (f"  conform: {r.conform}" if r.conform else "") + (f"  err={r.error}" if r.error else "")
                   + (f"  {r.title} not installed: {r.missing}" if r.missing else ""))


@rt_app.command("live")
def rt_live(root: Path | None = RootOpt) -> None:
    """Live runs, one per line; nothing when none is. An engagement whose coordinator is live (heartbeat `starting` or
    `running` and recently ticked, or the coordinator lock held) as `<type>/<slug>`; a `magi run` process
    still alive in magi-core that no such line covers (a run that outlived its heartbeat and lock)
    with its host pid and age; a `magi turns` process there, which answers the operator with no run, by its command line,
    pid and age; a process table Docker cannot read as a line of its own. ./start.sh checks this before it stops or
    recreates the stack."""
    from magi.exec.dockerapi import EnvClient
    from magi.runtime import maintenance as M
    with EnvClient() as docker_clients:
        live = M.Stack(docker_clients, root or engagements_root()).live()
    for e in live:
        typer.echo(e)


@rt_app.command("cooldowns")
def rt_cooldowns(clear: list[str] = typer.Option(None, "--clear", help="end the cool-down of this provider, its models' included, or of this one model (provider/model) (repeatable)"),
                 clear_all: bool = typer.Option(False, "--all", help="with nothing else: end every cool-down")) -> None:
    """Cool-downs in force, one line each: the provider or the one model (provider/model) that cools, cause, until,
    the bindings binding selection passes over and the error that started it. A provider cools when a session on one
    of its bindings ended on a refused spend or login (402, a usage limit, an OAuth grant to renew: up to
    6 hours), a rate limit or an outage; where runtime.providers gives the provider
    `rate_limit: model`, a rate limit cools the session's model alone. Every coordinator and the planner's turns outside
    a run honour it. --clear ends it (after the credit is topped up or the login renewed, say), as `magi runtime
    end-cooldown` does; a live coordinator sees that within two minutes."""
    import time

    from magi.clock import utc_stamp
    from magi.commands.core import run_command
    from magi.exec.dockerapi import EnvClient
    from magi.runtime import health as H

    from .registry import answer, cli_ctx, home
    cfg = harness_cfg()
    if clear and clear_all:
        typer.echo("magi: --all clears every cool-down: drop the --clear names", err=True)
        raise typer.Exit(2)
    with EnvClient() as docker_clients:
        records = H.read_runners(docker_clients(), cfg)
    resting = records.active(time.time())
    if clear_all and records.cooling is None:
        typer.echo("magi: no runner's record could be read: start the runner first", err=True)
        raise typer.Exit(2)
    if clear or clear_all:          # a provider's name ends its models' cool-downs too
        root = home()
        raise typer.Exit(max((answer(run_command(cli_ctx(root, None, trail=root), "runtime end-cooldown", {"what": name}))
                              for name in dict.fromkeys(clear or [c.provider for c in resting])), default=0))
    for c in resting:
        typer.echo(f"{c.key:12s} {c.cause:10s} until {utc_stamp(c.until)}  "
                   f"{', '.join(sorted(H.cooled_bindings(cfg, c)))}" + (f"  ({c.note})" if c.note else ""))


@rt_app.command("pins")
def rt_pins(sync: bool = typer.Option(False, "--sync", help="write the Dockerfile version ARGs from harness.yaml")) -> None:
    """Runner image pins against harness.yaml (harness.default.yaml while there is none): Dockerfile version ARGs, base
    image digests and the digest of every third-party image of compose.yaml (host-side; docker/ is not mounted in
    magi-core; reads files only). --sync rewrites the ARGs that differ from it; FROM and compose image lines are never
    rewritten."""
    from magi.runtime import updates as U
    try:
        if sync:
            for line in U.sync_arg_pins(harness_cfg_path()):
                typer.echo(line)
            raise typer.Exit(0)
        report = U.pin_report(harness_cfg_path())
    except ValueError as e:                    # HarnessConfigError included: an invalid harness.yaml names its problems
        typer.echo(f"magi: {e}", err=True)
        raise typer.Exit(1) from None
    for line, ok in report:
        typer.echo(f"{line} {'ok' if ok else 'DRIFT'}")
    typer.echo(U.BASE_BUMP)
    raise typer.Exit(0 if all(ok for _line, ok in report) else 1)


@rt_app.command("tools")
def rt_tools(bump: str | None = typer.Option(None, "--bump", metavar="ID", help="move this manifest id's pin (one per call)"),
             to: str | None = typer.Option(None, "--to", help="with --bump: this version instead of the latest stable release"),
             force: bool = typer.Option(False, "--force", help="with --bump --to: take a pre-release, a draft or a yanked release")) -> None:
    """The tool manifest's pins against their upstream's latest stable release, one line per pinned tool: its pin, the
    latest, and behind, current or unknown with the reason (host-side, in the checkout). Writes nothing; asks only the
    release listings (api.github.com, pypi.org, registry.npmjs.org, rubygems.org, and the host of a `url` upstream in
    content/tools.yaml: dl.google.com, builds.dotnet.microsoft.com, mirror.openshift.com), with the GitHub token in
    GITHUB_TOKEN (or GH_TOKEN) on requests to api.github.com alone. --bump ID moves that pin in content/tools.yaml: a
    release's file is downloaded from the tool's install hosts and its sha256 written once the vendor's checksum file or
    the digest the listing publishes agrees, and a commit pin moves to the commit of the release's tag. It never
    installs or commits: review the diff, commit it, and `scripts/provision-tools.sh --apply --only ID` installs the new
    pin."""
    from magi.config.paths import repo_root
    if bump is None:
        if to is not None or force:
            typer.echo("magi: --to and --force go with --bump", err=True)
            raise typer.Exit(2)
        raise typer.Exit(_tools_report(repo_root()))
    raise typer.Exit(_tools_bump(repo_root(), bump, to, force))


def _tools_report(repo: Path) -> int:
    """Print the drift of every pinned tool; the exit status, 1 when one is behind too."""
    from magi.pods.pins import drift as PD
    try:
        rows = PD.drift(repo)
    except (OSError, ValueError) as e:
        typer.echo(f"magi: {e}", err=True)
        return 1
    for d in rows:
        typer.echo(f"{d.id:24s} pinned={d.pinned:14s} latest={d.latest or '-':14s} {d.status}"
                   + (f"  ({d.reason})" if d.reason else ""))
    behind = [d.id for d in rows if d.status == "behind"]
    if behind:
        typer.echo(f"{len(behind)} behind; move one with `magi runtime tools --bump <id>`")
    return 1 if behind else 0


def _tools_bump(repo: Path, tool: str, to: str | None, force: bool) -> int:
    """Bump one pin; the exit status. A refusal or a failed write leaves every file as it was."""
    from magi.pods.pins import bump as PB
    from magi.pods.pins import script as PS
    from magi.pods.pins import upstream as UP
    try:
        done = PB.bump(repo, tool, to, force=force)
    except PB.UnknownTool as e:
        typer.echo(f"magi: {e}", err=True)
        return 2
    except (PS.Refused, UP.FetchError, ValueError) as e:
        typer.echo(f"magi: bump refused, nothing written: {e}", err=True)
        return 1
    except OSError as e:
        typer.echo(f"magi: bump failed, nothing written: {e}", err=True)
        return 1
    if not done.files:
        typer.echo(f"{tool}: already pinned at {done.new}; nothing written")
    else:
        _print_bumped(done)
    return 0


def _print_bumped(done: Bumped) -> None:
    moved = (f"{done.old} (its tag {done.tag} names another commit now)" if done.old == done.new
             else f"{done.old} -> {done.new}")
    typer.echo(f"{done.id}: {moved}" + (" (not a stable release: --force)" if done.prerelease else ""))
    hashed = done.hashed
    if done.commit:
        typer.echo(f"  commit: {done.commit}, of the tag {done.tag}")
    elif hashed is None:
        typer.echo(f"  no hash: a {done.unhashed} pin moves its version alone")
    else:
        if hashed.url:
            typer.echo(f"  download: {hashed.url} ({hashed.size} bytes)")
        typer.echo(f"  sha256: {hashed.sha256}, " + "; ".join(hashed.vouched))
    typer.echo("written: " + ", ".join(str(f) for f in done.files))
    typer.echo(f"review the diff and commit it; `scripts/provision-tools.sh --apply --only {done.id}` installs the new "
               "pin")


@rt_app.command("check")
def rt_check() -> None:
    """Probe each runner container (presence, auth), name each file its `command` loads with `-e` that the image
    does not hold, and say why a running runner's conform record cannot be read (its bindings are skipped until it
    can)."""
    from magi.runtime import health as H
    from magi.runtime import updates as U
    from magi.runtime.worker_run import default_runtime
    with contextlib.closing(default_runtime()) as rt:
        unreadable = H.read_runners(rt.client, rt.cfg).unreadable
        for name, r in rt.check_runners().items():
            gone = U.absent_paths(rt.client, rt.cfg["runtime"]["runners"][name]) if r.get("status") == "running" else []
            typer.echo(f"{name:9s} {r.get('container')!s:28s} {r.get('status')!s:8s} {r.get('auth')}"
                       + "".join(f"  command loads {p}, which the image does not hold" + (f" ({why})" if why else "")
                                 for p, why in gone)
                       + (f"  conform record unreadable: {unreadable[name]}" if name in unreadable else ""))


class _Groups(TyperCommand):
    """`--against A B C` takes every directory up to the next option."""

    def parse_args(self, ctx: Any, args: list[str]) -> list[str]:
        given, against = [], False
        for a in args:
            name, eq, value = a.partition("=")
            if a.startswith("-"):
                against = name == "--against"
                given += ["--against", value] if against and eq else [] if against else [a]
            else:
                given += ["--against", a] if against else [a]
        return super().parse_args(ctx, given)


@eval_app.command("report", cls=_Groups)
def eval_report(dirs: list[Path] = typer.Argument(..., help="the engagement directories of one group of runs, archived ones too"),
                against: list[Path] = typer.Option([], "--against", metavar="DIR...", help="those of a second group: the change"),
                measure: str | None = typer.Option(None, "--measure", help=(
                    "with --against, the one figure the verdict is on, named before the runs are read: cost:<words of a "
                    "goal>, time:<words of a goal>, spend, time, sessions, gates or refused")),
                out: Path | None = typer.Option(None, help="write the report here (default: stdout)")) -> None:
    """What each run of a group came to, its milestones with the cost and the time up to each, and what ran it; with
    `--against`, whether a second group is better or worse on `--measure`, and what else differs. Reads the ledgers
    alone, read-only."""
    from magi.state import compare as CMP

    def refused(why: object) -> NoReturn:
        typer.echo(f"magi: {why}", err=True)
        raise typer.Exit(2)
    if bool(against) != bool(measure):
        refused("--against and --measure go together: two groups are judged on one measure, named first")
    every = [*dirs, *against]
    if len({d.resolve() for d in every}) < len(every):
        refused("a run is given twice")
    if missing := [str(d) for d in every if not holds_ledger(d)]:
        refused(f"no {DB_NAME} in {', '.join(missing)}")
    alike = len({d.resolve().name for d in every}) < len(every)

    def read(d: Path) -> CMP.Sample:
        with ledger_unreadable(), EventStore(d, readonly=True) as s:
            return CMP.sample(s, str(d) if alike else d.resolve().name)
    try:
        named = CMP.measure(measure) if measure else None
        groups = [("baseline", [*map(read, dirs)]), ("change", [*map(read, against)])] if against else [("runs", [*map(read, dirs)])]
        text = CMP.render(groups, named)
    except ValueError as e:
        refused(e)
    if out:
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text + "\n")
        typer.echo(f"wrote {out}", err=True)
    else:
        typer.echo(text)
