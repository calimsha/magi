"""The host commands: what the operator does to the stack itself. Each is a root command, and no card may propose one.

A command that would break live work is refused while a run is live. That is asked for its availability and again as it
acts. It has a forced form, `<name>!`, which takes a reason for the audit line; `runtime prune` has none."""
from __future__ import annotations

import functools
import subprocess
import time
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any, cast

from docker.errors import DockerException
from pydantic import BaseModel, create_model

from magi.clock import utc_stamp
from magi.runtime import health as H
from magi.runtime import maintenance as M
from magi.runtime import prune as PR
from magi.runtime import updates as U

from . import audit as AU
from .core import (
    Args,
    Candidate,
    Command,
    CommandError,
    ConfirmLevel,
    Ctx,
    Given,
    Opt,
    Pos,
    reads,
    register,
)

ELSEWHERE = "the stack is not at hand here: use `magi` on the host, or the System page"
HARM_PRUNE = "their sessions would read as orphans"
OUTPUT_TAIL = 800           # characters of an update's output its answer keeps


class Forced(BaseModel):
    """What a forced form takes beside its command's own arguments. It comes first, so the audit line's cut keeps it."""
    reason: str = Opt(..., help="why it runs past the live work (the audit line records it)", min_length=3,
                      max_length=300)


def _stack(ctx: Ctx) -> M.Stack:
    if ctx.stack is None:
        raise CommandError(ELSEWHERE)
    return ctx.stack


def _jobs(ctx: Ctx) -> M.ConformJobs:
    if ctx.conform is None:
        raise CommandError(ELSEWHERE)
    return ctx.conform


def _cfg(ctx: Ctx) -> dict:
    if not (cfg := ctx.cfg()):
        raise CommandError(ctx.cfg_error() or "harness.yaml does not load")
    return cfg


def _root(ctx: Ctx) -> Path:
    """The engagements root. A missing one is refused: with no ledger to read, a prune would delete every session."""
    if not ctx.root.is_dir():
        raise CommandError(f"no engagements root {ctx.root}", 404)
    return ctx.root


def _here(ctx: Ctx) -> tuple[bool, str]:
    return (True, "") if ctx.stack is not None else (False, ELSEWHERE)


def _stop_first(reasons: Sequence[str], harm: str, forced: str) -> str:
    past = f", or run /{forced} with a --reason" if forced else ""
    return f"{'; '.join(reasons)} — stop them first{past} ({harm})"


def _idle(harm: str, forced: str = "") -> Callable[[Ctx], tuple[bool, str]]:
    def check(ctx: Ctx) -> tuple[bool, str]:
        here = _here(ctx)
        return (False, _stop_first(ctx.live_work, harm, forced)) if here[0] and ctx.live_work else here
    return check


def _host(name: str, summary: str, args: type[Args], run: Callable[[Ctx, Any], str], *, label: str, undo: str | None = None,
          after: str = "at once", requires: Callable[[Ctx], tuple[bool, str]] = _here, confirm: ConfirmLevel = "none",
          offers: tuple[str, ...] = ()) -> None:
    @functools.wraps(run)
    def answered(ctx: Ctx, a: Args) -> str:
        try:
            return run(ctx, a)
        except M.Refused as e:              # a run since the availability, or a session on the runner it names
            raise CommandError(_stop_first(e.reasons, e.harm, f"{name}!")) from None
        except M.Unknown as e:
            raise CommandError(f"unknown runner or component {e}", 404) from None
        except U.NotHeld as e:
            raise CommandError(str(e)) from None
    register(Command(name, summary, args, answered, requires=requires, offers=offers, confirm=confirm, root=True, host=True,
                     label=label, undo=undo, after=after))


def _guarded(name: str, summary: str, args: type[Args], run: Callable[[Ctx, Any], str], harm: str, *, label: str,
             undo: str | None = None, after: str = "at once", confirm: ConfirmLevel = "none", offers: tuple[str, ...] = ()) -> None:
    """Register `name`, refused while a run is live, and its forced form. That one is available without a live run too,
    since a session on the runner an argument names also holds the plain one."""
    _host(name, summary, args, run, requires=_idle(harm, f"{name}!"), confirm=confirm, offers=offers, label=label, undo=undo,
          after=after)
    _host(f"{name}!", f"{summary.removesuffix('.')}, although work is live, with your reason.",
          cast("type[Args]", create_model(f"{args.__name__}Forced", __base__=(args, Forced))), run, confirm=confirm,
          offers=offers, label=f"{label} under live work", undo=undo, after=after)


# ---------------------------------------------------------------- the runners


def _runners(ctx: Ctx) -> dict[str, dict]:
    return (ctx.cfg().get("runtime") or {}).get("runners") or {}


class UpdateArgs(Args):
    target: str = Pos("", help="runner or component (pi, pi-auth); none with --all", metavar="target", of="component")
    version: str | None = Opt(None, help="default: the latest release")
    all: bool = Opt(False, help="update every running component whose version differs from its latest release")
    no_pin: bool = Opt(False, label="Leave the pin as it is", help="don't write the installed version back to harness.yaml")
    conform: bool = Opt(False, label="Test the models afterwards", help="start the model test (`conform start`) once it is installed")


def _update(ctx: Ctx, a: UpdateArgs) -> str:
    """The outcome on the first line, which the audit line's cut and the System page's toast keep, then the output."""
    if not (a.all or a.target):
        raise CommandError("name a runner or a component, or pass --all", 400)
    stack, cfg, force = _stack(ctx), _cfg(ctx), isinstance(a, Forced)
    pin_to = None if a.no_pin else stack.harness
    done = (stack.update_outdated(cfg, force=force, pin_to=pin_to) if a.all
            else [stack.update(cfg, a.target, a.version or None, force=force, pin_to=pin_to)])
    said = [*map(str, done), *dict.fromkeys(u.pin_note for u in done if u.pin_note)] or [
        "nothing to update: every running component is at its latest release"]
    output = [f"{u.runner}/{u.title}:\n{tail}" for u in done if (tail := u.output.strip()[-OUTPUT_TAIL:])]
    updated = any(u.ok for u in done)
    ctx.incomplete = any(u.failed for u in done)
    if ctx.incomplete and not updated:
        raise CommandError("\n".join(["; ".join(said), *output]), 502)
    if updated and a.conform:
        try:
            said.append(_start_conform(ctx, force=force))
        except (RuntimeError, OSError, DockerException) as e:       # the update stands
            ctx.incomplete = True
            said.append(f"conform not started: {e}")
    elif updated:
        said.append("conform not run since the update: run `magi conform start` before the next engagement")
    return "\n".join(["; ".join(said), *output])


@reads("component")
def _components(ctx: Ctx, _given: Given) -> list[Candidate]:
    return [c for name, rcfg in _runners(ctx).items() for c in (
        Candidate(name, name, "the runner"), *(Candidate(key, title, f"in {name}") for key, _pin, title in U.runner_components(rcfg)))]


_guarded("runtime update", "Install the latest release of a runner's program, or the one you name, and pin it.", UpdateArgs,
         _update, M.HARM_RUNNER, confirm="confirm", offers=("target",), label="Update a runner", undo="runtime update")


class RunnerArgs(Args):
    runner: str = Pos(help="the runner, as harness.yaml names it", metavar="runner", of="runner")


def _container(ctx: Ctx, a: RunnerArgs, action: str) -> str:
    _stack(ctx).runner_container(_cfg(ctx), a.runner, action, force=isinstance(a, Forced))
    return f"{a.runner}: {action} done"


@reads("runner", none="No runner yet: add one under Runners")
def _runner_names(ctx: Ctx, _given: Given) -> list[Candidate]:
    return [Candidate(name, name) for name in _runners(ctx)]


_guarded("runtime restart", "Restart a runner's container; the sessions open in it end.", RunnerArgs, lambda ctx, a: _container(ctx, a, "restart"),
         M.HARM_RUNNER, confirm="confirm", offers=("runner",), label="Restart a runner")
_guarded("runtime stop", "Stop a runner's container; no session starts in it until it runs again.", RunnerArgs,
         lambda ctx, a: _container(ctx, a, "stop"), M.HARM_RUNNER, confirm="confirm", offers=("runner",), label="Stop a runner",
         undo="runtime start")
_host("runtime start", "Start a runner's container.", RunnerArgs, lambda ctx, a: _container(ctx, a, "start"),
      confirm="confirm", offers=("runner",), label="Start a runner", undo="runtime stop")


class PruneArgs(Args):
    runner: str | None = Opt(None, help="one runner only (default: every runner)", of="runner")


def _prune(ctx: Ctx, a: PruneArgs) -> str:
    stack = _stack(ctx)
    p = PR.prune_all(stack.docker(), _cfg(ctx), _root(ctx), only=a.runner or None, container=stack.container)
    if p.live:                              # a run or a turn since the availability, or a ledger that does not read
        raise CommandError(p.summary())
    ctx.incomplete = bool(p.failures)
    return f"{p.deleted} deleted\n{p.summary()}"


def _prune_plan(ctx: Ctx, a: PruneArgs) -> str:
    stack = _stack(ctx)
    return PR.plan(stack.docker(), _cfg(ctx), _root(ctx), only=a.runner or None, container=stack.container).summary()


_host("runtime prune", "Delete the sessions and working files in the runners that no live engagement can go on with.", PruneArgs,
      _prune, requires=_idle(HARM_PRUNE), confirm="confirm", offers=("runner",), label="Delete old sessions")
_host("runtime prune-plan", "Show which old sessions would be deleted, by runner; nothing is deleted.", PruneArgs, _prune_plan,
      offers=("runner",), label="Show the old sessions", undo="")


# ---------------------------------------------------------------- the model test


def _start_conform(ctx: Ctx, *, force: bool) -> str:
    jobs = _jobs(ctx)
    job = jobs.start(force=force)
    return f"conform job {job.id} started: every binding, its output in {jobs.log}, results recorded in their runners"


@reads("binding", none="No model yet: add one under Bindings")
def _bindings(ctx: Ctx, _given: Given) -> list[Candidate]:
    return [Candidate(name, name, str((b or {}).get("model") or "")) for name, b in (ctx.cfg().get("bindings") or {}).items()]


@reads("provider")
def _providers(ctx: Ctx, _given: Given) -> list[Candidate]:
    """The providers a runner takes a key for, then those harness.yaml names."""
    cfg = ctx.cfg()
    named = [*H.PROVIDER_KEYS, *(H.provider_of(cfg, b) for b in cfg.get("bindings") or {}),
             *((cfg.get("runtime") or {}).get("providers") or {})]
    return [Candidate(p, p) for p in dict.fromkeys(named) if p]


@reads("family", none="No family yet: type one")
def _families(ctx: Ctx, _given: Given) -> list[Candidate]:
    held = [str(b.get("family") or "") for b in (ctx.cfg().get("bindings") or {}).values()]
    return [Candidate(f, f) for f in dict.fromkeys(held) if f]


@reads("egress-extra", none="No set yet: add one under Pods")
def _egress_extras(ctx: Ctx, _given: Given) -> list[Candidate]:
    return [Candidate(name, name.replace("_", " "), ", ".join(hosts))
            for name, hosts in ((ctx.cfg().get("pods") or {}).get("egress_extras") or {}).items()]


class AckArgs(Args):
    binding: str = Pos(help="a binding whose last full model test failed", metavar="binding", of="binding")


def _ack(ctx: Ctx, a: AckArgs) -> str:
    if a.binding not in (_cfg(ctx).get("bindings") or {}):
        raise CommandError(f"no binding {a.binding}", 404)
    try:
        ok, out = _jobs(ctx).ack(a.binding)
    except subprocess.TimeoutExpired as e:
        raise CommandError(f"{a.binding}: acknowledge not answered within {e.timeout:.0f}s", 502) from None
    if not ok:
        raise CommandError(out or f"{a.binding}: acknowledge failed")
    return out or f"{a.binding}: failed conform acknowledged"


_guarded("conform start", "Test every model in short sessions of its own, which call it, as one job.", Args, lambda ctx, a: _start_conform(ctx, force=isinstance(a, Forced)),
         M.HARM_CONFORM, label="Test the models")
_host("conform ack", "Take note that a model failed its test: no role uses it as its first choice.", AckArgs, _ack,
      offers=("binding",), label="Acknowledge a failed test")


# ---------------------------------------------------------------- the cool-downs


@reads("cooldown", none="No model or provider rests now")
def _cooldowns(ctx: Ctx, _given: Given) -> list[Candidate]:
    return [Candidate(c.key, c.key, f"{c.cause.replace('_', ' ')}, until {utc_stamp(c.until)}")
            for c in H.read_runners(ctx.docker(), ctx.cfg()).active(time.time())]


class CooldownArgs(Args):
    what: str = Pos(help="the provider that rests, its models included, or the one model (provider/model)", metavar="name",
                    of="cooldown", label="Model or provider")


def _end_cooldown(ctx: Ctx, a: CooldownArgs) -> str:
    ended, problems = H.clear_cooling(ctx.docker(), _cfg(ctx), [a.what])
    if not ended:
        raise CommandError("; ".join([f"{a.what} does not rest", *problems]), 404)
    ctx.incomplete = bool(problems)
    return "; ".join([f"{', '.join(ended)}: the pause is over, sessions try it again", *problems])


_host("runtime end-cooldown", "End the pause of a model or a provider that rests after a rate limit, an outage or a refused spend.",
      CooldownArgs, _end_cooldown, label="End a pause", after="at once; in a live run within two minutes")


# ---------------------------------------------------------------- compose and the wrapper, through the host agent


class ComposeArgs(Args):
    services: list[str] = Pos([], help="compose services (default: every one)", metavar="service", of="service")


@reads("service")
def _services(ctx: Ctx, _given: Given) -> list[Candidate]:
    """The stack's services as the host agent lists them, none where this front-end does not reach it."""
    if ctx.stack is None or ctx.stack.agent is None:
        return []
    return [Candidate(s["service"], s["service"], s["status"]) for s in ctx.stack.agent().compose_ps()]


def _compose(ctx: Ctx, a: ComposeArgs, action: str) -> str:
    return _agent_job(_stack(ctx).compose(action, a.services, force=isinstance(a, Forced)))


def _agent_job(job: dict[str, Any]) -> str:
    return f"host agent job {job.get('id')}: {job.get('cmd')} — the System page follows it"


IMAGES = "when the stack's changes are applied"

_host("stack build", "Build MAGI's own images anew, on the newest images they rest on.", ComposeArgs,
      lambda ctx, a: _compose(ctx, a, "build"), confirm="confirm", label="Build the images", after=IMAGES)
_host("stack pull", "Download the images of others that the stack uses.", ComposeArgs, lambda ctx, a: _compose(ctx, a, "pull"),
      confirm="confirm", label="Download the images", after=IMAGES)
_guarded("stack up", "Replace the containers whose image or configuration changed.", ComposeArgs,
         lambda ctx, a: _compose(ctx, a, "up"), M.HARM_COMPOSE, confirm="confirm", label="Apply the stack's changes")
_guarded("stack restart", "Restart the stack's containers.", ComposeArgs, lambda ctx, a: _compose(ctx, a, "restart"),
         M.HARM_COMPOSE, confirm="confirm", label="Restart the stack")
_host("wrapper upgrade", "Upgrade the Exegol wrapper on the host, with pipx.", Args,
      lambda ctx, _a: _agent_job(_stack(ctx).upgrade_wrapper()), confirm="confirm", label="Upgrade the Exegol wrapper")


# ---------------------------------------------------------------- the audit trail


_host("audit sweep", "Move the audit lines of archived engagements into their archives, and drop those of engagements that are gone.",
      Args, lambda ctx, _a: str(AU.sweep(_root(ctx))), requires=lambda _ctx: (True, ""), confirm="confirm",
      label="Tidy the audit log")
