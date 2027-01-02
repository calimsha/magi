"""The commands of an engagement, each registered once here. Those that act on the stack are in `host.py`.

Availability is read from state and never from the arguments, so an action whose availability depends on a choice is two
commands, such as `pod down` and `pod down!`. A command that acts on one thing can list the values it may name, each
with the reason it is not taken (`core.Targets`), and it is available while it takes one of them.

A gate's decision, a promotion and a word that holds, closes or reopens a row are recorded as requests (`_requested`).
One bound to a gate's opening or to a session lapses once that is over.

docs/architecture/operator.md tells what a command, a request and a planner's card are, gates.md how a gate is decided,
and reviews.md the operator's word on an accepted finding."""
from __future__ import annotations

import re
import sys
import threading
from collections.abc import Callable, Collection, Mapping, Sequence
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from datetime import time as Clock
from functools import partial
from pathlib import Path
from typing import TYPE_CHECKING, Annotated, Any, Literal, cast, get_args

from pydantic import AfterValidator, BaseModel, ValidationError, field_validator

from magi.addresses import NAMES_UNDER, hostname, network
from magi.clock import parse_stamp
from magi.coordinator import commands as CM
from magi.coordinator import directives as DR
from magi.coordinator import gate_kinds as GK
from magi.coordinator import live_commands as LV
from magi.coordinator import owed as OW
from magi.coordinator.lock import CoordinatorLocked
from magi.engagement import hostlist as HL
from magi.engagement import render as RD
from magi.engagement.deliverables import (
    EVIDENCE_MAX_BYTES,
    audited,
    credential_values,
    finding_files,
    leak,
    naming,
    overtaken,
    promoted,
    rewrite,
)
from magi.engagement.layout import (
    DEBRIEF_FILE,
    RENDERS_DIR,
    NotAnEngagement,
    archive_ref,
    eng_ref,
    engagement_dir,
    find_engagement,
    lock_busy,
)
from magi.engagement.loader import (
    BRIEF_FILE,
    EngagementError,
    add_scope_entries,
    asn_section,
    edit_engagement,
    engagement_in,
    entry_id,
    expanded,
    host_name_hint,
    load_engagement,
    load_owner,
    load_work,
    parse_scope_line,
    provide,
    read_doc,
    record_expansion,
    record_scope_rule,
    save_provided_creds,
    scaffold,
    scope_added,
    scope_entry_for,
    sync_ledger,
    validate_engagement,
)
from magi.engagement.models import (
    Depth,
    Engagement,
    Platform,
    ProvidedSecret,
    ScopeEntry,
    entry_value,
    per_finding_only,
    pod_container,
    role_slug,
)
from magi.engagement.profile import gateway_unfit
from magi.exec.service import ExecService, files_given
from magi.fileio import private_dir, write_atomic, write_private
from magi.mcp import proofcheck as PC
from magi.state import EventStore, Refused
from magi.state import dead_ends as DE
from magi.state import facets as FC
from magi.state import gate_ask as GA
from magi.state import gates as GT
from magi.state import goals as GL
from magi.state import holds as HD
from magi.state import inventory as IV
from magi.state import leads as LD
from magi.state import lifecycle as LC
from magi.state import picks as PK
from magi.state import rank as RK
from magi.state import requests as RQ
from magi.state import rows as RW
from magi.state import staged as SG
from magi.state import standing as SD
from magi.state import supports as SU
from magi.state import wakes as W
from magi.state.findings import HOLDS, accepted, findings, is_lead, leads, own_severity, unconfirmed
from magi.state.fold import findings as FD
from magi.state.fold import stages as STG
from magi.state.fold.control import recorded_settings
from magi.state.fold.coverage import shut_to_leads
from magi.state.fold.gates import owed_cleanup
from magi.state.fold.leases import unusable
from magi.state.landing import scouted
from magi.state.listeners import ListenerPurpose
from magi.state.models import (
    FACET_REASON_MIN,
    GOAL_TEXT_MAX,
    GOAL_TEXT_MIN,
    GOALS_MAX,
    LIMITS_MAX,
    MEMORY_LIST_MAX,
    NO_TARGET,
    ORDER_MAX,
    ORDER_ROWS_MAX,
    SAID_MAX,
    CleanupWaive,
    CoverageStage,
    CredType,
    DeadEndLift,
    DeadendMeet,
    FacetId,
    FacetRank,
    FacetRule,
    FindingReviewEv,
    Finish,
    FinishWithdraw,
    GoalConfirm,
    GoalMet,
    GoalSet,
    Journal,
    LeadAdd,
    LeadPick,
    Limit,
    OrderAdd,
    OrderWithdraw,
    PictureReset,
    ProofShows,
    ScopeKind,
    ScopeRuleRemove,
    Severity,
    Sharing,
    WaiveKind,
    parse_event,
)
from magi.state.modes import Mode, Owner, Work
from magi.state.secret_gate import secret_gate
from magi.state.text import cut
from magi.state.tracks import (
    SLUG_MAX,
    SLUG_RE,
    SURFACES_MAX,
    active,
    coverage_row,
    hostless,
    is_container,
    kind_of,
    name_refusal,
    room,
    session_rows,
    surface_event,
    track_key,
)

from .core import (
    COMMAS,
    Args,
    Candidate,
    Command,
    CommandError,
    Ctx,
    Given,
    Opt,
    Pos,
    Redirect,
    Targets,
    Upload,
    get,
    reads,
    register,
)
from .pods import PodAction
from .runs import NO_RUN

if TYPE_CHECKING:
    from magi.coordinator.installs import ToolInstaller

_BUDGET_RE = re.compile(r"\+?([1-9]\d{0,3})")
_TARGET = "a target, or a session at work by its key (reviewer:deliverable:<document>, scout:<item>, …)"

IDLE = "no session is at work on it"

# when a command takes effect, as a form says it behind "Takes effect"
PASS = "at the run's next pass, or at once with no run live"
READ = "when its session next reads: at its next tool result, the end of its turn or its next start"


def _event[**P, E: BaseModel](model: Callable[P, E], *_: P.args, **fields: P.kwargs) -> E:
    """The event of `model` with `fields`, read as the ledger reads one it is given as a dict (`models.parse_event`): a
    bad shape is refused in the ledger's words, before anything is written."""
    return parse_event({"kind": cast(type[BaseModel], model).model_fields["kind"].default, **fields})


# ---------------------------------------------------------------- availability from state

def _live(ctx: Ctx) -> tuple[bool, str]:
    if ctx.alive:
        return True, f"coordinator running ({ctx.live_run})"
    return False, NO_RUN


def _running(run: object, verb: str, forced: str = "") -> str:
    """Why an action waits for no run while `run` is live: it is stopped first, or `forced` does it given a reason."""
    past = f" (/stop), or give a reason: /{forced} <reason>" if forced else ""
    return f"a coordinator is running ({run}): stop it before {verb}{past}"


def _idle(verb: str, forced: str = ""):
    """The availability of an action that needs no run live, refused in the words of `_running`."""
    def check(ctx: Ctx) -> tuple[bool, str]:
        if ctx.alive:
            return False, _running(ctx.live_run, verb, forced)
        return True, ""
    return check


def _with_workers(ctx: Ctx) -> tuple[bool, str]:
    if not ctx.alive:
        return False, NO_RUN
    if not ctx.workers:
        return False, IDLE
    return True, f"{len(ctx.workers)} running: {', '.join(ctx.workers)}"


def _handlers(ctx: Ctx) -> list[str]:
    """The rows whose handler runs, as the heartbeat lists the workers."""
    items = [w.removeprefix("handler:") for w in ctx.workers if ":" not in w or w.startswith("handler:")]
    rows = {r["scope_item"] for r in ctx.state["coverage"]}
    return [x for x in dict.fromkeys(items) if x in rows]


@reads("session")
def _session(ctx: Ctx, given: Given) -> list[Candidate]:
    """The session at work on the row given or, for a container, on one of its child rows."""
    on = session_rows(ctx.state, LV.scope_item(given.get("target") or ""))
    return [Candidate("yes", "The session at work")] if set(on).intersection(_handlers(ctx)) else []


def _on_row(ctx: Ctx, word: LV.RowWord, target: str) -> str:
    """The operator's word on each row `target` stands for that takes it, refused when none does. One that decides a
    gate is bound to the opening read here, so it lapses once another decision came first."""
    st = ctx.state
    said, refused = [], []
    for si in LV.fan_out(st, target):
        if (row := coverage_row(st, si)) is None:
            raise CommandError(LV.not_a_row(si))
        if why := word.refusal(st, row):
            refused.append((si, why))
            continue
        events = word.events(st, row)
        on = next((GT.recorded(ctx.store, lambda h, e=e: h.opening(e["scope_item"], e["next_step"])) for e in events
                   if e["kind"] == "gate.decide"), None)
        said.append(_requested(ctx, events, f"/{word.name} {si}", on, spawn=ctx.spawn))
    if not said:
        raise CommandError(f"{target}: {LV.on_no_row(target, refused)}")
    return "; ".join(said)


def _row_targets(word: LV.RowWord, none: str) -> Callable[[Ctx], Targets]:
    return lambda ctx: Targets(word.targets(ctx.state), none, LV.not_a_row)


def _words(step: str) -> str:
    return " ".join(step.split())


def _choices(gates: list[dict[str, Any]]) -> str:
    """The pending gates a refusal names: the target, kind and step of each."""
    return "; ".join(f"{g['handler']} [{g.get('ask') or g['kind']}] {g['next_step']!r}" for g in gates)


def pick_gate(opened: Sequence[tuple[dict[str, Any], int]], target: str | None, step: str | None = None,
              opening: int | None = None) -> tuple[dict[str, Any], int]:
    """The one pending gate of `opened` that a decision names, with the position of its opening. Where several match it
    is refused with the choices: a decision never picks among them."""
    mine = [(g, at) for g, at in opened if GT.gate_match(g, target or None, None)]
    # a step is matched by its words: a form posts a line break as CRLF, and an argument is trimmed
    worded = [x for x in mine if step and _words(x[0]["next_step"]) == _words(step)]
    # two steps may differ by blanks alone: the card's opening tells them apart, else the step as recorded
    hit = mine if not step else ([x for x in worded if x[1] == opening]
                                 or [x for x in worded if x[0]["next_step"] == step] or worded)
    if len(hit) == 1:
        return hit[0]
    on = f" for {target}" if target else ""
    if not mine:
        raise CommandError(f"no pending gate{on}")
    if not hit:
        raise CommandError(f"no pending gate{on} with step {step!r} — pending: {_choices([g for g, _ in mine])}")
    how = "with --step=<its step>" if target else "by its scope item, and --step=<its step> when that target has several"
    raise CommandError(f"{len(hit)} pending gates{on}: name one {how} (each gate card sends its own) — "
                       f"{_choices([g for g, _ in hit])}")


# ---------------------------------------------------------------- coordinator

class StartArgs(Args):
    once: bool = Opt(False, label="One pass only", help="it goes over the targets once, and ends when the sessions it started do")
    no_wait: bool = Opt(False, label="Without waiting for your answers",
                        help="it ends where it would wait for you; the questions stay open")
    no_planner: bool = Opt(False, label="Without the planner", help="each target works on its default objectives")
    max_spawns: int | None = Opt(None, label="Stop after this many sessions",
                                 help="how many fresh handler sessions it may start", ge=0)


def _start(ctx: Ctx, a: StartArgs) -> str:
    """Launch `magi run` where coordinators run. What the run itself would refuse is refused here, before the launch."""
    from magi.coordinator.startup import refusal
    if why := ctx.cfg_error() or refusal(ctx.d, ctx.cfg()):
        raise CommandError(why)
    r = ctx.runs.start(ctx.d, once=a.once, planner=not a.no_planner, max_spawns=a.max_spawns, wait=not a.no_wait)
    where = f"pid {r.pid}" if r.pid else f"in {ctx.runs.container}"
    return f"coordinator started ({where})"


def _start_ok(ctx: Ctx) -> tuple[bool, str]:
    if ctx.alive:
        return False, f"a coordinator is already running ({ctx.live_run})"
    if busy := lock_busy(ctx.d):
        return False, busy
    st = _pod_state(ctx)
    if st != "running":                     # workers run in the pod; a run never brings it up itself
        return False, f"pod {st}: Pod up first"
    return True, ""


register(Command("start", "Start the run in the background; it works the targets and waits for your answers.", StartArgs,
                 _start, requires=_start_ok, label="Start the run", undo="stop"))


class StopArgs(Args):
    now: bool = Opt(False, label="Cancel the sessions at work", help="it waits for no turn to end; their stages can be resumed")
    signal: bool = Opt(False, label="Force the process to stop",
                       help="for when Stop does nothing: it interrupts the run's process, and every session with it")


def _stop(ctx: Ctx, a: StopArgs) -> str:
    return ctx.runs.signal(ctx.d) if a.signal else ctx.runs.stop(ctx.d, now=a.now)


register(Command("stop", "Stop the run; a later start goes on from there.", StopArgs, _stop,
                 requires=_live, confirm_for=lambda a: "confirm" if a.now or a.signal else "none", label="Stop the run",
                 after="when the turns under way end, or at once if you cancel the sessions or force it", undo="start"))


class TargetArgs(Args):
    target: str = Pos(help=_TARGET + ", or by its id (su-1) a tunnel that several targets are worked through",
                      metavar="target", min_length=1, of="worker row support")


def _cancel(ctx: Ctx, a: TargetArgs) -> str:
    """Hold the rows `target` stands for and end what they run in the pod. Any other worker, a finished row's session
    among them, is cancelled by the run that runs it. A support (`state/supports.py`) ends for good."""
    st = ctx.state
    if (held := next((s for s in SU.standing(st) if s["id"] == a.target), None)) is not None:
        line = ctx.store.read(lambda st, mp: SU.line(st, mp, held))
        said = {"kind": "journal", "category": "operator", "text": f"the operator ended {line}"}
        return _requested(ctx, [{"kind": "support.end", "id": a.target}, said], f"/cancel {a.target}")
    rows = [r for si in LV.fan_out(st, a.target) if (r := coverage_row(st, si)) is not None]
    if is_container(st, a.target) or not all(map(LC.done, rows)):
        return _on_row(ctx, LV.CANCEL, a.target)
    return ctx.runs.cancel(ctx.d, a.target, spawn=ctx.spawn)


register(Command("cancel", "End the session at work with its jobs and shells in the pod; the open target of a handler or a scout "
                 "is on hold until you reopen it. A tunnel that other targets are worked through goes on until you name its id.",
                 TargetArgs, _cancel, confirm="confirm", label="Cancel the session", after=PASS,
                 targets=lambda ctx: Targets({**LV.CANCEL.targets(ctx.state), **dict.fromkeys(ctx.workers, ""),
                                              **{s["id"]: "" for s in SU.standing(ctx.state)}},
                                             "no session is at work and no target is open", LV.not_a_row)))


# ---------------------------------------------------------------- targets and live workers

_SKILL_HELP = "a skill it is to read with this"
_REFS_HELP = "only these pages, of that skill or of another"


class SteerArgs(Args):
    target: str = Pos(help="a target, or * for every one", metavar="target|*", min_length=1, of="row all worker")
    interrupt: bool = Opt(False, label="Interrupt it", help="it stops what it is doing now and reads this first",
                          of="session")
    skill: str | None = Opt(None, help=_SKILL_HELP, of="skill")
    refs: list[str] = Opt([], max_length=MEMORY_LIST_MAX, label="Pages", help=_REFS_HELP, of="reference")
    text: str = Pos(help="what to try, skip or keep in mind", rest=True, metavar="instruction", min_length=1,
                    label="Instruction")


class InterruptArgs(Args):
    target: str = Pos(help=_TARGET, metavar="target", min_length=1, of="row")
    skill: str | None = Opt(None, help=_SKILL_HELP, of="skill")
    refs: list[str] = Opt([], max_length=MEMORY_LIST_MAX, label="Pages", help=_REFS_HELP, of="reference")
    text: str = Pos(help="what to do now", rest=True, metavar="instruction", min_length=1, label="Instruction")


def _one(target: str) -> str:
    if target == "*":
        raise CommandError("a live command names one target, not *", 400)
    return target


def _live_cmd(ctx: Ctx, cmd: dict[str, Any]) -> str:
    """Submit live command `cmd`. From an approved card it is bound to the session the card was checked against."""
    return CM.submit(ctx.d, cmd if ctx.spawn is None else {**cmd, "spawn": ctx.spawn}, ctx.store)


def _selection(skill: str | None, refs: Sequence[str]) -> dict[str, Any]:
    """The skill material of a steer, checked against the content tree's skills before anything is written."""
    if skill is None and not refs:
        return {}
    from magi.config import paths
    from magi.skills.service import SkillError, SkillsService
    try:
        SkillsService(paths.content_dir() / "skills").select(skill, list(refs))
    except SkillError as e:
        raise CommandError(f"skill attachment refused: {e}", 400) from None
    return {**({"skill": skill} if skill is not None else {}), **({"refs": list(refs)} if refs else {})}


def _interrupt(ctx: Ctx, target: str, text: str, skill: str | None = None, refs: Sequence[str] = ()) -> str:
    _refuse_unread(ctx, target)
    return _live_cmd(ctx, {"cmd": "steer!", "target": _one(target), "text": text, **_selection(skill, refs)})


def _steer(ctx: Ctx, a: SteerArgs) -> str:
    if a.interrupt:
        return _interrupt(ctx, a.target, a.text, a.skill, a.refs)
    sel = _selection(a.skill, a.refs)
    with ctx.store.borrowed() as (st, _):           # the row set: one head, before it is recorded
        rows = session_rows(st, LV.scope_item(a.target) if sel else a.target)
        if sel and (gone := [t for t in rows if t != "*" and coverage_row(st, t) is None]):
            raise CommandError(f"{gone[0]} is not a scope item, so the attached skill material has nowhere to be recorded", 400)
        held = [t for t in rows if GT.hold_of(st, t) is not None]
    _refuse_unread(ctx, a.target)
    ctx.store.apply_many([LV.steer_event(t, a.text, **sel) for t in rows], actor=ctx.actor)
    where = a.target if rows == [a.target] else f"{a.target}'s {len(rows)} rows"
    return (f"steer for {where} recorded: {STEER_READ}. {STEER_LIVES}" + _held_still(ctx.state, held)
            + _finish_stands(ctx))


def _held_still(st: Mapping[str, Any], rows: Sequence[str]) -> str:
    """What the reply to a steer says of the held `rows` it names: a steer releases none ('' for none)."""
    return "".join(f" {si} is held ({g['ask']}: {g['next_step'][:160]}) and reads it once released: /reopen {si}."
                   for si in rows if (g := GT.hold_of(st, si)) is not None)


# what the reply to a steer says of when its rows read it (`state/inbox.py`) and of its lifetime (`state/steers.py`)
STEER_READ = "delivered once, at its next tool result, turn boundary or resume"
STEER_LIVES = "It lives for the stage it reaches: /order records what must outlast it."


def _steered(ctx: Ctx) -> dict[str, str]:
    """Each row with why no session would read a steer of it, '' when one would, at work or started later. A steer of a
    held row waits for its release."""
    st, live = ctx.state, set(_handlers(ctx))
    rows = {r["scope_item"]: r for r in st["coverage"]}

    def closed(si: str) -> str:
        on = LV.fan_out(st, si)
        return "" if any(t in live or not LC.done(rows[t]) for t in on) else f"it {LC.shut(rows[on[0]])}"
    return {si: LV.read_in_parts(ctx.store, si) or closed(si) for si in rows}


def _refuse_unread(ctx: Ctx, target: str) -> None:
    """Refuse a steer of `target` that no session would read (`_steered`)."""
    if why := _steered(ctx).get(LV.scope_item(target)):
        raise CommandError(f"{target}: {why}")


register(Command("steer", "Tell the session what to try, skip or keep in mind; it takes this as your word.", SteerArgs, _steer,
                 targets=lambda ctx: Targets({"*": "", **_steered(ctx), **dict.fromkeys(ctx.workers, "")}, "no target to steer",
                                             LV.not_a_row), label="Steer the session", after=READ))
register(Command("steer!", "End the running turn and give the same session your instruction as its next prompt.",
                 InterruptArgs, lambda ctx, a: _interrupt(ctx, a.target, a.text, a.skill, a.refs), spells="steer --interrupt",
                 targets=lambda ctx: Targets(_steered(ctx), "no target takes a steer: one read in parts by several scouts takes a "
                                             "standing order, or add a lead", LV.not_a_row),
                 label="Interrupt and steer", after="at once, or when its next session starts"))


class HandbackArgs(Args):
    target: str = Pos(help=_TARGET, metavar="target", min_length=1, of="row")
    note: str = Pos("", help="what its report should cover", rest=True)


def _handback(ctx: Ctx, a: HandbackArgs) -> str:
    return _live_cmd(ctx, {"cmd": "handback", "target": _one(a.target), **({"note": a.note} if a.note else {})})


register(Command("handback", "End the running turn and have the session report what it has and stop.", HandbackArgs, _handback,
                 requires=_with_workers, targets=lambda ctx: Targets.every(_handlers(ctx), IDLE), label="Ask for a hand-back"))


class BudgetArgs(Args):
    target: str = Pos(help=_TARGET, metavar="target", min_length=1, of="worker row")
    add: int = Pos(help="how many more tool calls", metavar="+N", ge=1, le=9999, label="Calls")

    @field_validator("add", mode="before")
    @classmethod
    def _plus(cls, v: Any) -> Any:
        if isinstance(v, str):
            m = _BUDGET_RE.fullmatch(v.strip())
            if not m:
                raise ValueError("expected +N (1-9999)")
            return int(m.group(1))
        return v


def _budget(ctx: Ctx, a: BudgetArgs) -> str:
    return _live_cmd(ctx, {"cmd": "budget", "target": _one(a.target), "add": a.add})


register(Command("budget", "Let the session at work make more tool calls before it has to stop.", BudgetArgs, _budget,
                 requires=_with_workers, targets=lambda ctx: Targets.every(ctx.workers, IDLE),
                 label="Add tool calls"))


class ItemArgs(Args):
    target: str = Pos(help="scope item", metavar="scope item", min_length=1, of="row")


register(Command("retire", "End the session at work; a fresh one goes on with the same work from what is recorded.", ItemArgs,
                 lambda ctx, a: _live_cmd(ctx, {"cmd": "retire", "target": _one(a.target)}), requires=_with_workers,
                 targets=lambda ctx: Targets.every(_handlers(ctx), IDLE), label="Replace the session"))
register(Command("hold", "End its session and start no other until you reopen it or set it aside; its jobs and shells keep "
                 "running.", ItemArgs, lambda ctx, a: _on_row(ctx, LV.HOLD, _one(a.target)),
                 targets=_row_targets(LV.HOLD, "every target is closed, set aside or on hold"),
                 label="Put the target on hold", after=PASS,
                 undo="reopen"))
register(Command("reopen", "Let a target on hold go on, or put a covered one or one set aside back to work, with the facets it "
                 "ran out of tries on.", ItemArgs,
                 lambda ctx, a: _on_row(ctx, LV.REOPEN, _one(a.target)) + _finish_stands(ctx),
                 targets=_row_targets(LV.REOPEN, "no target is on hold, set aside or covered"), label="Reopen the target",
                 after=PASS, undo="defer"))
register(Command("defer", "Start no more work on it; one that is closed stays as it closed. The planner may take it up again.",
                 ItemArgs, lambda ctx, a: _on_row(ctx, LV.DEFER, _one(a.target)),
                 targets=_row_targets(LV.DEFER, "every target is set aside already"), label="Set the target aside",
                 after=PASS, undo="reopen"))
register(Command("prioritise", "Work it before the other targets, until it closes; one that a model refused stays last.", ItemArgs,
                 lambda ctx, a: _on_row(ctx, LV.PRIORITISE, _one(a.target)),
                 targets=_row_targets(LV.PRIORITISE, "no target is open without a priority"), label="Prioritise the target",
                 after=PASS, undo="prioritise-clear"))
register(Command("prioritise-clear", "Work it in its usual place among the others again.", ItemArgs,
                 lambda ctx, a: _on_row(ctx, LV.UNPRIORITISE, _one(a.target)),
                 targets=_row_targets(LV.UNPRIORITISE, "no target is prioritised"), label="Withdraw the priority",
                 after=PASS, undo="prioritise"))


class CloseArgs(Args):
    target: str = Pos(help="scope item", metavar="scope item", min_length=1, of="row")
    verdict: Literal["finding", "clean", "exhausted_budget", "exhausted_transient"] = Pos(
        help="what the report says of it; once it has an accepted finding, only a finding is taken",
        metavar="finding|clean|exhausted_budget|exhausted_transient")
    reason: str = Pos(help="kept as the target's note", rest=True, min_length=1, label="Why")


def _close_no(st: dict, mp: Mapping, r: Mapping[str, Any]) -> str:
    """Why /close does not take row `r`, '' for an open row whose facets that count are all ruled out."""
    if LC.done(r):
        return f"it {LC.shut(r)}"
    kept = FC.keeps(st, r["scope_item"], mp)
    if kept.alone:
        return ""
    return (f"it still owes {FC.ids_words(kept.blocking)}: rule out what is left first" if kept.blocking else
            "the run closes it once its work is done: you close one whose facets are all ruled out")


def _close_targets(ctx: Ctx) -> Targets:
    with ctx.store.borrowed() as (st, mp):       # one read: every row is judged against one version of the ledger
        why = {r["scope_item"]: _close_no(st, mp, r) for r in st["coverage"]}
        return Targets({si: "" if any(not why[t] for t in on) else LV.on_no_row(si, [(t, why[t]) for t in on])
                        for si in why for on in (LV.fan_out(st, si),)}, "no target has all its facets ruled out", LV.not_a_row)


def _close(ctx: Ctx, a: CloseArgs) -> str:
    """Close the rows `target` stands for whose facets that count are all ruled out, which no other actor closes
    covered. The write checks the verdict: `finding` when an accepted finding is linked to the row, and only then."""
    with ctx.store.borrowed() as (st, mp):
        if coverage_row(st, a.target) is None:
            raise CommandError(LV.not_a_row(a.target))
        why = [(si, _close_no(st, mp, r)) for si in LV.fan_out(st, a.target) if (r := coverage_row(st, si)) is not None]
    if not (takes := [si for si, no in why if not no]):
        raise CommandError(f"/close {a.target}: {LV.on_no_row(a.target, why)}")
    return "; ".join(_requested(ctx, [{"kind": "coverage.close", "scope_item": si, "note": a.reason,
                                       "verdict": a.verdict}], f"/close {si}") for si in takes)


register(Command("close", "Close a target whose facets are all ruled out, with the verdict the report gives it.", CloseArgs,
                 _close, targets=_close_targets, label="Close the target", after=PASS, undo="reopen"))


class DeadEndArgs(Args):
    deadend: str = Pos(help="the dead end's id (DE-n)", metavar="DE-n", min_length=1, label="Dead end", of="dead-end")
    reason: str = Pos(help="why it is lifted (a harness, network or premise failure, not the target)", rest=True,
                      min_length=1, label="Why")


def _lift(ctx: Ctx, a: DeadEndArgs) -> str:
    ctx.store.apply(_event(DeadEndLift, id=a.deadend, lifted_by=a.reason), actor=ctx.actor)
    return f"{a.deadend} lifted — it is an open route again, no longer exhausted"


register(Command("deadend", "Open the route again: the tool, the network or a wrong premise failed, not the target.",
                 DeadEndArgs, _lift, label="Lift the dead end",
                 targets=lambda ctx: Targets({d["id"]: "it is an open route already" if d["status"] in DE.OPEN else ""
                                              for d in ctx.state["dead_ends"]}, "no dead end recorded", arg="deadend")))


class MetArgs(Args):
    deadend: str = Pos(help="the id (DE-n) of a dead end closed unless a condition is met", metavar="DE-n", min_length=1,
                       label="Dead end", of="dead-end")
    condition: int = Pos(help="the one that is met (its number, on a typed line)", ge=1, of="condition")
    finding: str | None = Opt(help="the finding or the lead (F-NNN) that meets it", label="Finding or lead", of="finding lead", free=True)
    on: str | None = Opt(help="or the map host or component whose fact meets it", label="Host or component", of="fact-holder",
                         free=True)
    fact: str | None = Opt(help="the fact recorded there that meets it, by its `what`", of="fact")
    cred: str | None = Opt(help="or the recorded credential that meets it, by its reference", label="Credential",
                           of="recorded-credential", free=True)


def _met_row(st: Mapping[str, Any], deadend: str, si: str) -> str:
    """What a met dead end does to its row `si`, '' when `si` is no row. The next pass of a run opens the revisit
    (`state/reactions.py`), never on a row that is set aside."""
    row = coverage_row(st, si)
    if row is None:
        return ""
    if any(g["cred"] == deadend for g in row.get("revisits", [])):
        return f"; {si} is reopened for a revisit"
    if is_container(st, si):
        return f"; {si} is worked by its audit surfaces and none of them is reopened: /reopen the one that works the route"
    if not LC.done(row):
        return f"; {si} was open already ({LC.state(row)}) and takes no new revisit"
    if LC.set_aside(row):
        return f"; {si} stays set aside: /reopen {si} puts it to work"
    return f"; {si} is reopened for a revisit by the next pass of a run"


def _met(ctx: Ctx, a: MetArgs) -> str:
    if a.cred and (no := unusable(ctx.store, a.cred)):
        raise CommandError(no)
    ctx.store.apply(_event(DeadendMeet, deadend=a.deadend, condition=a.condition, finding=a.finding, fact=a.fact,
                           on=a.on, cred=a.cred), actor=ctx.actor)
    d = next(d for d in ctx.state["dead_ends"] if d.get("id") == a.deadend)
    return f"{a.deadend} met by {DE.met_by(d)} — it is an open route again" + _met_row(ctx.state, a.deadend, d["target"])


register(Command("met", ("Open a dead end again because something recorded meets a condition it waited for. MAGI sees a right, an "
                         "open port and a host in scope itself."), MetArgs, _met,
                 targets=lambda ctx: Targets({d["id"]: "" if DE.conditional(d) else "it waits for no condition"
                                              for d in ctx.state["dead_ends"]},
                                             "no dead end closed unless a condition is met", arg="deadend"),
                 label="Mark a condition as met"))


def _limit(text: str) -> str:
    """`text`, a limit as a JSON object, once it reads as one."""
    Limit.model_validate_json(text)
    return text


class StageArgs(Args):
    target: str = Pos(help="the coverage row", metavar="scope item", min_length=1, of="row")
    stop: str | None = Opt(None, label="Stops when", help="what is to be done or known by the end of it")
    amend: bool = Opt(False, label="Add to the queued stage", help="your words are added to that stage, not put in its place")
    of: int | None = Opt(None, label="Answers record", help="the ledger position of the record whose default this answers (a card's)", ge=1,
                         by="card")
    skill: str | None = Opt(None, help="the skill its session works by", of="skill")
    refs: list[str] = Opt([], max_length=MEMORY_LIST_MAX, label="Pages", help=_REFS_HELP, of="reference")
    facets: Annotated[list[FacetId], COMMAS] = Opt([], help="the facets it works", of="facet")
    needs_port: ListenerPurpose | None = Opt(None, label="Listener", help="what is to call back to the pod")
    needs_gui: bool = Opt(False, label="Needs a screen", help="part of the work is done in a window")
    limits: list[Annotated[str, AfterValidator(_limit)]] = Opt([], max_length=LIMITS_MAX, columns="text source", help=(
        "what it must not do, each with its source: a standing order (O-1), a rule (§7) or scope"))
    text: str = Pos("", help="what its next session works", rest=True, metavar="objective", label="Objective")


def _stage_fields(a: StageArgs) -> dict[str, Any]:
    """The `coverage.stage` fields that `/stage` records. With `--stop` the text is the whole objective, else it holds
    the stop condition after its mark."""
    text, _, stop = (a.text, "", a.stop) if a.stop else a.text.partition(DR.STOP_MARK)
    text, stop = text.strip(), stop.strip() or None
    given: dict[str, Any] = {k: v for k, v in (("skill", a.skill), ("needs_port", a.needs_port), ("of", a.of),
                                              ("stop_condition", stop)) if v is not None}
    named = {"refs": list(a.refs), "facets": list(a.facets),
             "limits": [Limit.model_validate_json(x).model_dump() for x in a.limits]}
    if a.amend:
        return {"how": "amend", "note": text or None, **given, **named}
    if stop is None:
        raise CommandError(f"a stage names its stop condition after{DR.STOP_MARK}— usage: {_STAGE.usage()}", 400)
    return {"how": "replace", "objective": text, "needs_gui": a.needs_gui, **given, **named}


def _stage(ctx: Ctx, a: StageArgs) -> str:
    from magi.engagement import settings as S
    fields = _stage_fields(a)
    if a.limits and (why := DR.refuse_limits(ctx.store, {"row": a.target, "limits": fields["limits"]}, False,
                                             S.effective_in(ctx.store, ctx.cfg()).eng)):
        raise Refused(why)
    ctx.store.apply(_event(CoverageStage, scope_item=a.target, **fields), actor=ctx.actor)
    return (f"{a.target}: its next stage is yours: it runs once no session of the row runs, and only your record "
            "replaces it until a session starts it (/stage-clear puts back the stage a hand-back named, or derives "
            "the default again)")


def _stage_targets(ctx: Ctx) -> Targets:
    """The coverage rows that take a stage now, by the ledger's own rule."""
    st = ctx.state
    return Targets({si: f"it {why}" if (why := STG.refusal(st, si)) else "" for r in st["coverage"] for si in (r["scope_item"],)},
                   "no target is open without a session at work", LV.not_a_row)


def _stage_clear(ctx: Ctx, a: ItemArgs) -> str:
    named = SG.default_stage(SG.entry(ctx.state, a.target) or {}) is not None
    ctx.store.apply(_event(CoverageStage, scope_item=a.target, how="clear", facets=[]), actor=ctx.actor)
    return (f"{a.target}: its stage is cleared: "
            + ("the stage its hand-back named is its next again" if named else "its default is derived again"))


def _clear_targets(ctx: Ctx) -> Targets:
    """The rows whose queued stage the operator may clear, by the ledger's own rule."""
    st = ctx.state
    return Targets({si: STG.clear_refusal(SG.entry(st, si)) or "" for r in st["coverage"] for si in (r["scope_item"],)},
                   "no next stage is set", LV.not_a_row)


_STAGE = register(Command("stage", "Say what the target's next session works; the planner does not replace it.", StageArgs, _stage,
                          targets=_stage_targets, label="Set the next stage", after="once no session of the target runs",
                          undo="stage-clear"))
register(Command("stage-clear", "Take back the stage that is queued: what its last session proposed comes next, or the run works "
                                "a stage out.", ItemArgs, _stage_clear, targets=_clear_targets, label="Clear the next stage",
                 undo="stage"))


def _tracks_off(ctx: Ctx) -> str:
    """Why the engagement opens no audit surface, '' when it does: its `tracks` setting, or that it does not load."""
    from magi.engagement import settings as S
    try:
        eff = S.effective_in(ctx.store, ctx.cfg())
    except EngagementError as e:
        return str(e)
    return "" if eff.value("tracks") else "audit surfaces are off: turn on the setting tracks first"


class OpenSurfaceArgs(Args):
    target: str = Pos(help="a repository row", metavar="row", min_length=1, of="row")
    slug: str = Pos(help="a listed one, or a name of yours in lower case with dashes", metavar="slug",
                    pattern=f"^{SLUG_RE.pattern}$", max_length=SLUG_MAX, label="Surface", of="surface", free=True)
    refs: Annotated[list[str], COMMAS] = Opt(
        [], max_length=MEMORY_LIST_MAX, label="Pages", of="audit-reference",
        help="pages for its first session: the audit skill's, or another's as <skill>/<page>")
    reason: str = Pos(help="what its first session is to do", rest=True,
                      metavar="reason", min_length=3, max_length=SAID_MAX, label="Why")


def _surface_no(st: Mapping[str, Any], r: Mapping[str, Any]) -> str:
    """Why /open-surface opens no surface on row `r` now, '' when it may."""
    si = r["scope_item"]
    if why := name_refusal(st, r):
        return why
    if si in active(st):
        return "a session is at work on it: wait for its hand-back"
    return "" if room(st, si) else f"it has the {SURFACES_MAX} audit surfaces a repository holds at most"


def _surface_targets(ctx: Ctx) -> Targets:
    st, off = ctx.state, _tracks_off(ctx)   # one read: one version of the ledger for every row
    return Targets({r["scope_item"]: _surface_no(st, r) or off for r in st["coverage"]},
                   off or "no repository takes another audit surface now", LV.not_a_row)


def _open_surface(ctx: Ctx, a: OpenSurfaceArgs) -> str:
    """Open surface `a.slug` on row `a.target`, with the facets that the repository's newest landing gives it."""
    st = ctx.state
    row = coverage_row(st, a.target)
    if row is None:
        raise CommandError(LV.not_a_row(a.target))
    if why := _surface_no(st, row):
        raise CommandError(f"{a.target}: {why}")
    if coverage_row(st, track_key(a.target, a.slug)) is not None:
        raise CommandError(f"{a.target} holds {a.slug} already")
    return _requested(ctx, [surface_event(a.target, a.slug, a.reason, a.refs, scouted(ctx.store, a.target))],
                      f"/open-surface {a.target} {a.slug}")


register(Command("open-surface", "Give one part of the repository an audit of its own, with its own sessions.", OpenSurfaceArgs,
                 _open_surface, targets=_surface_targets, label="Open an audit surface", after=PASS, undo="defer"))


# ---------------------------------------------------------------- gates

class GateArgs(Args):
    target: str | None = Pos(None, help="the gate's scope item (optional with one pending gate)",
                             metavar="scope item", of="row")
    note: str = Pos("", help="for the session, with the decision", rest=True)
    step: str | None = Opt(None, label="Gate", help="which one, when the target waits on several", of="gate")
    opening: int | None = Opt(None, label="An earlier decision", help="in place of a gate, one of yours to turn round: on noise, "
                              "a build, cracking, a check, a credential or an object that stays (by its #seq on a line)", ge=1,
                              of="opening")


# Tool gates (engagement directory, handler, step) whose approval this process is relaying to the host agent: the gate
# stays pending until the install ends, and another decision on it from this process is refused meanwhile.
_RELAYING: set[tuple[str, str, str]] = set()
_RELAYING_LOCK = threading.Lock()


def _relaying_refusal(si: str) -> CommandError:
    return CommandError(f"the gate on {si} is being approved: its tool is installing through the host agent — wait for "
                        "the install to end")


# Why a gate decision whose card was made from another ledger decides nothing: that ledger's positions name other
# openings (an engagement deleted and made again under its name numbers its ledger anew).
OTHER_LEDGER = "its card was made from another ledger than this engagement's"


def _card_refusal(ctx: Ctx, si: str) -> str:
    """Why the card `ctx` runs may not decide the gate of `si`, '' when it may: it was made from another ledger, or it
    is a proposal bound to no opening."""
    if ctx.ledger is not None and ctx.ledger != ctx.store.ledger_id:
        return f"gate on {si}: {OTHER_LEDGER}"
    if ctx.opening is None and ctx.proposal is not None:
        return "this card names no gate opening: decide the gate in Needs you, or ask the planner to propose it again"
    return ""


def _requested(ctx: Ctx, events: list[dict[str, Any]], word: str, on: int | None = None, *,
               spawn: int | None = None) -> str:
    """Record a request for `events`, decided at ledger position `on`, and answer with the state it then has. With no
    run live it is admitted here, but a decision of an open gate waits for the next run."""
    return RQ.said(CM.request(ctx.store, events, word=word, on=on, spawn=spawn, actor=ctx.actor))


def _decide_event(si: str, step: str, status: Literal["approved", "denied"], note: str,
                  option: Mapping[str, Any] | None, **more: Any) -> dict[str, Any]:
    """The operator's `gate.decide` on the gate of `si` and `step`. It names no opening: its request's `on` does."""
    return {"kind": "gate.decide", "scope_item": si, "status": status, "next_step": step,
            **({"note": note} if note else {}), **({"choice": option["id"]} if option is not None else {}), **more}


def _of_status(g: Mapping[str, Any], status: Literal["approved", "denied"]) -> dict[str, Any]:
    """The one option of ask `g` that records `status`, which `approve` or `deny` picks. Refused when there are several
    or none, since `/answer` names one."""
    mine = GA.of_status(g, status)
    if len(mine) == 1:
        return mine[0]
    word = "approve" if status == "approved" else "deny"
    raise CommandError(f"the gate on {g['handler']} offers {len(g['options'])} options and {word} picks none of them: "
                       f"answer it with /answer {g['handler']} <option> [note] — {GA.options_line(g)}")


def _decision(ctx: Ctx, g: dict[str, Any], at: int, status: Literal["approved", "denied"], note: str,
              option: Mapping[str, Any] | None) -> str:
    """Record the operator's decision of gate `g`, pending since position `at`, after any install or command it runs.
    Those are the effect of that opening alone: a card made for another one runs neither, and its request lapses."""
    g = GK.as_it_declares(ctx.store, g, at)        # "recon complete" answers only the goals it still declares met
    si, step = GT.identity(g)
    on = _basis(ctx, at)
    if why := _card_refusal(ctx, si):              # before a tool gate's install and any write
        raise CommandError(why)
    if (str(ctx.d), si, step) in _RELAYING:
        raise _relaying_refusal(si)
    if status == "approved":
        _not_refused(ctx, g)
    if option is not None and option.get("note") and not note.strip():
        raise CommandError(f"the option {option['id']} of the gate on {si} needs your text: give it after the option")
    if status == "approved" and ctx.proposal is not None and GT.recorded(
            ctx.store, lambda h: GA.denial_stands(ctx.store.state, h, g)):
        raise CommandError(f"a card lifts no denial, and you denied something the gate on {si} names: decide it in Needs "
                           "you, or type the command yourself")
    if on == at and status == "approved" and ctx.installer is not None and GK.TOOL.of(g):
        return _approve_tool(ctx, g, at, note, ctx.installer, option)
    ran = _option_runs(ctx, g, at, option, note) if option is not None and on == at else ""
    said = _requested(ctx, [_decide_event(si, step, status, note, option)], f"/{_WORD[status]} {si}", on) + _covering(g)
    return f"{ran} — {said}" if ran else said


def _not_refused(ctx: Ctx, g: Mapping[str, Any]) -> None:
    """Refuse to approve the step of gate `g` where the engagement refuses its kind, by the settings the sessions go by."""
    held = recorded_settings(ctx.store).get("roe.refused") or ()
    if why := GA.refused({r["step"]: r["sentence"] for r in held}, g):
        raise CommandError(f"{why} — take it off roe.refused first (Settings, `magi set`)")


def _basis(ctx: Ctx, at: int) -> int:
    """The opening a decision is bound to: its card's, else `at`, the one the command read."""
    return at if ctx.opening is None else ctx.opening


_WORD = {"approved": "approve", "denied": "deny"}


def _option_runs(ctx: Ctx, g: Mapping[str, Any], at: int, option: Mapping[str, Any], note: str) -> str:
    """Run the command that option `option` of ask `g` names and give its outcome, '' when it runs none. It runs before
    the decision is recorded, so a refusal of it leaves the gate pending."""
    if why := GK.option_refusal(ctx.store, g, at, option["id"]):
        raise CommandError(f"the gate on {g['handler']}: {why}")
    run = GK.option_command(ctx.state, g, option["id"], note)
    if run is None:
        return ""
    cmd = get(run.name)
    ok, why = cmd.available(ctx)
    if not ok:
        # one that is not needed leaves the decision alone: a standstill's `stop` with no run live
        if run.needed:
            raise CommandError(f"the gate on {g['handler']}: {option['id']} runs /{cmd.name}, which is unavailable: "
                               f"{why}", 409)
        return ""
    return cmd.run(ctx, cmd.parse(dict(run.args)))


def _decide(status: Literal["approved", "denied"]) -> Callable[[Ctx, GateArgs], str]:
    """The run of `approve` or `deny`, on a pending gate or on a decision made. Only an explicit `--opening` turns a
    decision round, so the card of a gate decided since changes nothing."""
    def run(ctx: Ctx, a: GateArgs) -> str:
        opening = a.opening
        if opening is not None and (got := GT.recorded(ctx.store, lambda h: _decided_at(
                ctx.store.state, h, opening, status))) is not None:
            return _overrule(ctx, a, opening, status, *got)
        if opening is None and ctx.opening is None and a.target and not GT.of(
                ctx.state, a.target, status="pending") and (
                listed := GT.recorded(ctx.store, lambda h: _overruled(ctx.store.state, h, status, a.target))):
            raise CommandError(f"no pending gate for {a.target} — --opening=<n> names the {_REPLACED[status]} "
                               f"{_WORD[status]} ends: " + "; ".join(
                                   f"#{n} " + ", ".join(f"{name} {GA.SUBJECTS[name].shown(v)}"
                                                        for name, vs in turned.items() for v in vs)
                                   for n, _, turned in listed))
        if opening is not None:
            ctx.opening = opening
        g, at = pick_gate(GT.opened(ctx.store), a.target, a.step, ctx.opening)
        option = _of_status(g, status) if g.get("options") else None
        return _decision(ctx, g, at, status, a.note, option)
    return run


class AnswerArgs(Args):
    target: str = Pos(help="the ask's scope item", metavar="scope item", of="row")
    option: str = Pos(help="one of those the question offers", label="Answer", of="option")
    note: str = Pos("", help="your text, where the answer asks for it", rest=True)
    step: str | None = Opt(None, label="Question", help="which one, when the target waits on several", of="gate")


def _answer(ctx: Ctx, a: AnswerArgs) -> str:
    """Pick an option of a pending ask, which records the status that option has."""
    g, at = pick_gate(GT.opened(ctx.store), a.target, a.step, ctx.opening)
    if not g.get("options"):
        raise CommandError(f"the gate on {g['handler']} offers no options: approve or deny it")
    if (option := GA.option(g, a.option)) is None:
        raise CommandError(f"the gate on {g['handler']} offers no option {a.option!r}, or names several options by "
                           f"that label: name one by its id — {GA.options_line(g)}")
    return _decision(ctx, g, at, option["status"], a.note, option)


def _ask_targets(ctx: Ctx) -> Targets:
    return Targets.every((g["handler"] for g in GT.pending(ctx.state) if g.get("options")), "no question with answers waits")


def _steps(takes: Callable[[Mapping[str, Any]], bool], no: str) -> Callable[[Ctx, Given], Targets]:
    """The pending gates of the row given by their steps, those that `takes` accepts. `no` is why another is not
    taken."""
    return lambda ctx, given: Targets({g["next_step"]: "" if takes(g) else no for g in GT.pending(ctx.state)
                                       if g["handler"] == given.get("target")}, no, arg="step")


def _approve_tool(ctx: Ctx, g: dict[str, Any], at: int, note: str,
                  installer: Callable[[], ToolInstaller], option: Mapping[str, Any] | None = None) -> str:
    """Approve tool gate `g` from a front-end that reaches the host agent: the install runs first, blocking, then the
    decision is recorded with its outcome. The coordinator resumes the worker with it and never installs again."""
    si, step = GT.identity(g)
    gated = ctx.store.secret_gated()
    if gated:                       # recorded after the install: a note the secret gate refuses is refused before it
        secret_gate(ctx.state["engagement"]["owner"], "gate.decide.note", note)
    key = (str(ctx.d), si, step)
    with _RELAYING_LOCK:
        if key in _RELAYING:
            raise _relaying_refusal(si)
        _RELAYING.add(key)
    try:
        out = GK.relay_install(gated, g, installer, ctx.d)
        rest = [e.model_dump(exclude={"actor"}, exclude_none=True) for e in GK.not_installed(g, out.installed, out.note)]
        # the gate stayed pending meanwhile: a decision made elsewhere stands, and this request lapses
        said = _requested(ctx, [_decide_event(si, step, "approved", note, option, outcome=out.resume), *rest],
                          f"/approve {si}", at)
    finally:
        with _RELAYING_LOCK:
            _RELAYING.discard(key)
    ctx.incomplete = not out.installed
    return f"{out.note} — {said}{_covering(g)}"


def _covering(g: Mapping[str, Any]) -> str:
    """What the decision of gate `g` covers, as the end of the command's answer."""
    return f" ({line})" if (line := GA.shown_line(g)) else ""


def _turned(st: Mapping[str, Any], h: GT.History, g: Mapping[str, Any],
            status: Literal["approved", "denied"]) -> dict[str, list[str]]:
    """What `status` changes on gate `g`, decided the other way, by name: what `--opening` turns round and does not
    stand `status` already. `h` and `st` are read at one head."""
    out = dict[str, list[str]]()
    for (name, v), stands in GA.turns(st, g, GA.rulings(h, g)).items():
        if stands != status:
            out.setdefault(name, []).append(v)
    return out


_OTHER: Mapping[str, Literal["approved", "denied"]] = {"approved": "denied", "denied": "approved"}


def _overruled(st: Mapping[str, Any], h: GT.History, status: Literal["approved", "denied"],
               si: str | None = None) -> list[tuple[int, dict, dict[str, list[str]]]]:
    """The decisions, on row `si` or on all, that `status` would change, oldest first: the opening each was given under,
    its gate as decided and what changes."""
    return [(n, g, turned) for n, g in h.decisions(_OTHER[status], si) if (turned := _turned(st, h, g, status))]


# What the status `approve` or `deny` records replaces, in words.
_REPLACED = {"approved": "standing noise, build, crack, check, credential or unremovable-object denial",
             "denied": "standing noise, build, crack, check, credential or unremovable-object approval"}


def _decide_targets(status: Literal["approved", "denied"]) -> Callable[[Ctx], Targets]:
    """The rows `approve` or `deny` takes: those with a pending gate, and those with a decision it can turn round."""
    def targets(ctx: Ctx) -> Targets:
        standing = GT.recorded(ctx.store, lambda h: [g["handler"] for _, g, _ in _overruled(ctx.store.state, h, status)])
        return Targets.every([*(g["handler"] for g in GT.pending(ctx.state)), *standing],
                             f"no pending gate and no {_REPLACED[status]}")
    return targets


@reads("opening")
def _openings(ctx: Ctx, given: Given) -> list[Candidate]:
    """The decisions on the row given that the other word would change, newest first, each by its opening."""
    st, si = ctx.state, given.get("target")
    held = GT.recorded(ctx.store, lambda h: [(n, status, turned) for status in _OTHER
                                             for n, _, turned in _overruled(st, h, cast(Any, status), si)]) if si else []
    return [Candidate(str(n), "; ".join(f"{name} {GA.SUBJECTS[name].shown(v)}" for name, vs in turned.items() for v in vs),
                      f"#{n}, {_OTHER[status]}") for n, status, turned in sorted(held, key=lambda x: -x[0])]


def _turnable(status: Literal["approved", "denied"]) -> Callable[[Ctx, Given], Targets]:
    """The decisions of `_openings` that `approve` or `deny` turns round."""
    def taken(ctx: Ctx, given: Given) -> Targets:
        ns = GT.recorded(ctx.store, lambda h: [n for n, _, _ in _overruled(ctx.state, h, status, given.get("target"))])
        return Targets.every(map(str, ns), f"it is {status} already", arg="opening")
    return taken


def _decided_at(st: Mapping[str, Any], h: GT.History, opening: int,
                status: Literal["approved", "denied"]) -> tuple[dict, dict[str, list[str]]] | None:
    """The gate opened at position `opening` and what `status` changes of it. None unless its last decision is the other
    one and it names something that `--opening` turns round."""
    g = h.decision(opening, _OTHER[status])
    return (g, _turned(st, h, g, status)) if g is not None and GA.turnable(g) else None


def _overrule(ctx: Ctx, a: GateArgs, opening: int, status: Literal["approved", "denied"], g: Mapping[str, Any],
              turned: dict[str, list[str]]) -> str:
    """Turn round what `turned` names of decided gate `g`, by a gate of its kind opened, decided and closed in one
    write, so that every reader finds it as the last decision. The planner's card lifts no denial."""
    si, word, was = str(g["handler"]), _WORD[status], _REPLACED[status].rpartition(" ")[2]
    if ctx.ledger is not None and ctx.ledger != ctx.store.ledger_id:
        raise CommandError(f"gate on {si}: {OTHER_LEDGER}")
    if status == "approved" and ctx.proposal is not None:
        raise CommandError(f"a card lifts no denial: type /{word} --opening={opening} {si}")
    if a.target and a.target != si:
        raise CommandError(f"#{opening} opened a gate of {si}, not of {a.target}")
    if not turned:
        raise CommandError(f"all that the {was} opened at #{opening} names is {status} already: nothing to change")
    if status == "approved":
        _not_refused(ctx, g)
    said = _requested(ctx, GA.overruling(g, opening, status, turned, a.note or None), f"/{word} --opening={opening} {si}")
    what = [words for name, vs in turned.items() for words in GA.SUBJECTS[name].says(vs, g)]
    return f"the end of the {was} opened at #{opening} on {si} ({'; '.join(what)}) — {said}"


def _gate_takes(status: Literal["approved", "denied"]) -> dict[str, Callable[[Ctx, Given], Targets]]:
    return {"step": _steps(lambda g: not g.get("options") or len(GA.of_status(g, status)) == 1,
                           "it offers several answers: answer the question"), "opening": _turnable(status)}


register(Command("approve", "Let the step that waits at a gate of the target go ahead, or allow again what you refused before.",
                 GateArgs, _decide("approved"), targets=_decide_targets("approved"), takes=_gate_takes("approved"),
                 label="Approve the step", after=PASS))
register(Command("answer", "Pick one of the answers a question on the target offers.", AnswerArgs, _answer, targets=_ask_targets,
                 takes={"step": _steps(lambda g: bool(g.get("options")), "it offers no answers: approve or deny it")},
                 confirm_for=lambda a: "confirm" if GA.option_key(a.option) == "finish" else "none",
                 label="Answer a question", after=PASS))
register(Command("deny", "Refuse the step that waits at a gate of the target, or end an approval of yours that still stands.",
                 GateArgs, _decide("denied"), targets=_decide_targets("denied"), takes=_gate_takes("denied"),
                 label="Deny the step", after=PASS))


# ---------------------------------------------------------------- scope

class ScopeRuleArgs(Args):
    action: Literal["allow", "deny", "remove"] = Pos(
        help="allow → scope.in, deny → scope.out, remove drops the rule: of a host closed when it or a neighbour began to "
             "refuse us with those of its whole group, and ctf adds no host again whose allow was removed",
        metavar="allow|deny|remove")
    host: str = Pos(help="hostname, *.suffix, IP or CIDR", metavar="destination", min_length=1)
    note: str = Pos("", help="why (e.g. 'program FAQ lists it')", rest=True)


def scope_entries_covering(doc: dict, host: str) -> list[tuple[str, str]]:
    """The host, network and domain entries of engagement.yaml that cover `host`, as (section, `kind:value`), scope.out
    first: what stays in force once the rule on `host` is removed."""
    from magi.exec.scope import ScopeCheck
    try:
        scope_entry_for(host, "")
    except ValueError:
        return []
    scope = doc.get("scope") or {}
    out: list[tuple[str, str]] = []
    for section in ("out", "in"):
        for raw in scope.get(section) or []:
            try:
                e = ScopeEntry.model_validate(raw)
            except ValidationError:
                continue
            if e.kind in ("host", "cidr", *NAMES_UNDER) and ScopeCheck.from_entries([e]).classify(host) == "in":
                out.append((section, f"{e.kind}:{e.value}"))
    return out


def _kept_by_file(doc: dict, host: str) -> str:
    """What engagement.yaml still lists that covers `host` once its rule is removed, with how to lift it, '' for
    nothing."""
    covering = scope_entries_covering(doc, host)
    out = []
    for section, how in (("out", "lift the refusal"), ("in", "revoke it")):
        entries = [e for s, e in covering if s == section]
        if entries:
            many = len(entries) > 1
            out.append(f"{', '.join(entries)} {'are' if many else 'is'} still in scope.{section} of engagement.yaml; "
                       f"remove {'those entries' if many else 'that entry'} too to {how}")
    return "; ".join(out)


def _scope_rule(ctx: Ctx, a: ScopeRuleArgs) -> str:
    from magi.state import closures as CL
    host = hostname(a.host)
    if a.action == "remove" and (group := next((g for g in CL.closed(ctx.store.log) if host in g.hosts), None)) is not None:
        ctx.store.apply_many([_event(ScopeRuleRemove, host=h, note=a.note) for h in group.hosts], actor=ctx.actor)
        return f"{len(group.hosts)} host(s) closed since {group.ts} opened again ({group.why}): {', '.join(group.hosts)}"
    if a.action == "remove":
        ctx.store.apply(_event(ScopeRuleRemove, host=host, note=a.note), actor=ctx.actor)
        kept = _kept_by_file(read_doc(ctx.d), host)
        return f"scope rule removed: {host}" + (f"; {kept}" if kept else "")
    _deltas, outcome = record_scope_rule(ctx.d, ctx.store, a.host, a.action, cfg=ctx.cfg(), note=a.note,
                                         source="operator", actor=ctx.actor)
    return f"scope rule: {a.action} {host}; engagement.yaml: {outcome}"


register(Command("scope rule", "Allow or refuse one destination outside the declared scope, or withdraw such a rule.", ScopeRuleArgs,
                 _scope_rule, label="Rule on a destination", undo="scope rule"))


@reads("scope-entry")
def _scope_entries(ctx: Ctx, given: Given) -> list[Candidate]:
    return [Candidate(entry_id(x), str(x.get("value")), f"{x.get('kind')}{f', {n}' if (n := x.get('note')) else ''}")
            for x in _entries(_doc(ctx), str(given.get("section") or "in"))]


@reads("scope-value")
def _scope_values(ctx: Ctx, _given: Given) -> list[Candidate]:
    """The values of scope.in that are targets."""
    none = tuple(f"{kind}:" for kind in NO_TARGET)
    return [replace(c, value=c.label) for c in _scope_entries(ctx, {}) if not c.value.startswith(none)]


@reads("scope-kind")
def _scope_kinds(ctx: Ctx, given: Given) -> list[Candidate]:
    """The kinds of a scope entry. scope.in takes only those of the engagement's kind of work."""
    kinds = get_args(ScopeKind)
    takes = load_work(_doc(ctx)["work"]).scope_kinds if given.get("section") == "in" else kinds
    return [Candidate(k, k, why="" if k in takes else "this kind of work takes none in scope") for k in kinds]


class ScopeSectionArgs(Args):
    section: Literal["in", "out"] = Pos(help="scope.in (in scope) or scope.out (excluded)", metavar="in|out")


class ScopeEntryArgs(ScopeSectionArgs):
    entry: str = Pos(help="the entry, as KIND:VALUE or its bare value", metavar="entry", min_length=1, of="scope-entry")


class ScopeAddArgs(ScopeSectionArgs):
    entry: str = Pos(help="KIND:VALUE (host, cidr, domain, ad_domain, url, repo, local_instance, asn) or a bare value "
                          "(a dotted name is that host only, *.x a domain with its subdomains; ad_domain:corp.example.com"
                          " an Active Directory domain, which covers the names under it and makes none of them a target; "
                          "a repo's @<sha or tag> pins its commit, anew when it is listed already, and without one it follows "
                          "its default branch; AS64496 an autonomous system, which covers nothing until `scope expand`)",
                     metavar="entry", min_length=1)
    note: str = Pos("", help="why (kept on the entry)", rest=True)
    kind: ScopeKind | None = Opt(None, help="the entry's kind (default: KIND: prefix, else inferred)", of="scope-kind")
    first: bool = Opt(False, label="The client named it first", help="the client named it first: its hosts stand at the top of the list of hosts; an entry "
                                  "scope.in holds already takes the mark")


def _entries(doc: dict, section: str) -> list[dict]:
    return list((doc.get("scope") or {}).get(section) or [])


ADMITTED = ("admitted by a scope gate, which declares no target to look at first: /scope remove takes it out, then add it "
            "again with --first")


def _admitted(st: Mapping) -> set[str]:
    """The ids of the scope.in entries that name no host of the surface (`inventory.SURFACE`)."""
    return {x["id"] for x in st.get("scope") or () if x["section"] == "in" and x["source"] not in IV.SURFACE}


def _scope_add(ctx: Ctx, a: ScopeAddArgs) -> str:
    try:
        line = ("first " if a.first else "") + (f"{a.kind} {a.entry.strip()}" if a.kind else a.entry)
        entry = ScopeEntry.model_validate(parse_scope_line(line) | ({"note": a.note} if a.note else {}))
    except ValueError as e:
        why = str(e.errors()[0]["msg"]).removeprefix("Value error, ") if isinstance(e, ValidationError) else str(e)
        raise CommandError(f"{a.entry}: not a scope entry ({why[:160]})", 400) from None
    with edit_engagement(ctx.d, ctx.store, cfg=ctx.cfg(), source="operator", actor=ctx.actor) as ed:
        try:
            [outcome] = add_scope_entries(ed.doc, [entry], a.section, work=ed.work, repin=True, admitted=_admitted(ctx.state))
        except EngagementError as e:
            raise CommandError(str(e), 400) from None
        if outcome == "admitted":
            raise CommandError(f"{entry.kind}:{entry.value} was {ADMITTED}")
        if outcome == "login-only":
            raise CommandError(f"{entry.kind}:{entry.value} is a login-only host (scope.login_only): remove it from "
                               "scope.login_only to make it a target", 400)
        if outcome not in ("added", "repinned", "marked"):
            section = a.section if outcome == "present" else "out" if a.section == "in" else "in"
            raise CommandError(f"{entry.kind}:{entry.value} is already in scope.{section}"
                               + ("" if section == a.section else f" (/scope remove {section} {entry.kind}:{entry.value} first)"))
    hint = host_name_hint(entry.kind, entry.value)
    return ("\n".join(ed.deltas) or f"scope.{a.section}: {entry.kind}:{entry.value} added") + (f"\n{hint}" if hint else "")


def _scope_remove(ctx: Ctx, a: ScopeEntryArgs) -> str:
    want = a.entry.strip()
    try:
        ent = parse_scope_line(want)
    except ValueError as e:
        raise CommandError(str(e), 400) from None
    with edit_engagement(ctx.d, ctx.store, cfg=ctx.cfg(), source="operator", actor=ctx.actor) as ed:
        cur = _entries(ed.doc, a.section)
        ids = [entry_id(x) for x in cur]
        hit = {entry_id(ent)} & set(ids)
        if not hit:                     # a bare value names the entry whatever its kind
            hit = {sid for x, sid in zip(cur, ids, strict=True)
                   if sid == entry_id({**x, "value": entry_value(want, x.get("kind"))})}
        if not hit:
            raise CommandError(f"{want} is not in scope.{a.section} ({', '.join(ids) or 'empty'})", 404)
        if len(hit) > 1:
            raise CommandError(f"{want} matches {', '.join(sorted(hit))}: name it as KIND:VALUE", 400)
        [removed] = hit
        ed.doc["scope"][a.section] = [x for x, sid in zip(cur, ids, strict=True) if sid != removed]
    return "\n".join(ed.deltas) or f"scope.{a.section}: {removed} removed"


LIST_HELP = ("a plain list, one host, address or URL a line, or a CSV whose first line names its columns "
             f"({HL.LIST_MAX // 1_000_000} MB max); the file is not kept")
COLUMN_HELP = (f"the CSV column that holds the hosts (default: the first of {', '.join(HL.COLUMNS)} whose cells do); no "
               "other column is read")


class ScopeImportArgs(Args):
    file: Upload = Pos(help=LIST_HELP, metavar="file", cap=HL.LIST_MAX)
    column: str = Opt("", help=COLUMN_HELP)
    out: bool = Opt(False, label="Exclude them", help="exclude the hosts: entries of scope.out")
    first: bool = Opt(False, label="The client named them first", help="the client named these hosts first: they stand at the top of the list of hosts; one "
                                  "scope.in holds already takes the mark")


# what `add_scope_entries` answers for a host of a list that did not join, as the reply says it
NOT_JOINED = {"excluded": "in scope.out", "listed in scope.in": "in scope.in, which /scope remove takes it out of",
              "login-only": "a login-only host (scope.login_only)", "admitted": ADMITTED}


def _take_list(ctx: Ctx, doc: dict, up: Upload, column: str, section: Literal["in", "out"], work: str, *,
               first: bool, admitted: Collection[str] = ()) -> str:
    """Join the hosts of list `up` to `doc`'s scope.<section> and count what became of its lines. Refused whole when no
    line names a host, incomplete when some line was refused."""
    got = HL.read(up.data, column)
    outcomes = add_scope_entries(doc, [ScopeEntry(kind="host", value=h, first=first) for h in got.hosts], section, work=work,
                                 admitted=admitted)
    lines: dict[str, list[int]] = {}            # refused lines go by number alone, since the reply is audited
    for line, why in sorted([*got.refused, *((line, NOT_JOINED[o]) for line, o in
                                            zip(got.hosts.values(), outcomes, strict=True) if o in NOT_JOINED)]):
        lines.setdefault(why, []).append(line)
    refused = sum(map(len, lines.values()))
    said = "\n".join([f"scope.{section}: {outcomes.count('added')} hosts added from {up.name}"
                      + (f" (column {got.column})" if got.column else "")
                      + (f" and marked first, {outcomes.count('marked')} listed already now marked first" if first else "")
                      + f", {got.duplicates + outcomes.count('present')} duplicates, {refused} lines refused",
                      *(f"{why}: line {', '.join(map(str, at))}" for why, at in lines.items())])
    if not got.hosts:
        raise CommandError(said, 400)
    ctx.incomplete = refused > 0
    return said


def _scope_import(ctx: Ctx, a: ScopeImportArgs) -> str:
    if a.first and a.out:
        raise CommandError("--first marks hosts of scope.in, and --out excludes them: name one of the two", 400)
    with edit_engagement(ctx.d, ctx.store, cfg=ctx.cfg(), source="operator", actor=ctx.actor) as ed:
        return _take_list(ctx, ed.doc, a.file, a.column, "out" if a.out else "in", ed.work, first=a.first,
                          admitted=_admitted(ctx.state))


register(Command("scope import", "Add every host of a file to the scope, or exclude them.", ScopeImportArgs, _scope_import,
                 label="Import a list of hosts", undo="scope remove"))
register(Command("scope add", "Put a host, a network, a domain or a repository in scope, or exclude it.", ScopeAddArgs, _scope_add,
                 label="Add to the scope", undo="scope remove"))
register(Command("scope remove", "Take an entry out of the scope, or out of what is excluded.", ScopeEntryArgs, _scope_remove,
                 confirm_for=lambda a: "confirm" if a.section == "in" else "none", label="Remove from the scope",
                 undo="scope add"))


class ScopeExpandArgs(Args):
    asn: str = Pos(help="an asn entry of the declared scope", metavar="AS<number>", min_length=1)
    prefix: list[str] = Opt([], help="an announced prefix to record, as a cidr entry of the system's section; repeatable")
    all: bool = Opt(False, help="record every new prefix this run read as registered to the organisation the system "
                                "is registered to")


def _on_the_host(ctx: Ctx) -> tuple[bool, str]:
    """The Internet registries are asked from the process that runs the command: the operator's CLI, never magi-web."""
    return ctx.source == "cli", ("it asks RIPEstat and RDAP for an autonomous system's prefixes, which only the host's "
                                 "CLI does: run `magi scope expand <AS>` on the host")


def _scope_expand(ctx: Ctx, a: ScopeExpandArgs) -> str:
    """Survey the prefixes system `a.asn` announces and record the chosen ones in the section of its `asn` entry. One
    not announced, or listed in the other section, refuses them all. No recorded prefix is ever removed."""
    from magi.pods.pins.upstream import FetchError

    from . import expansion as EX
    asn = a.asn.strip().upper()
    eng = engagement_in(ctx.store)
    section = asn_section(eng.model_dump(by_alias=True, mode="json", include={"scope"}), asn)
    if section is None:
        raise CommandError(f"{asn} is no asn entry of the declared scope (/scope add in asn:{asn} declares it)", 404)
    named: dict[str, str] = {}
    for raw in a.prefix:
        if (net := network(raw)) is None:
            raise CommandError(f"{raw}: not a prefix", 400)
        named[str(net)] = raw
    try:
        sv = EX.survey(asn, expanded(eng.scope, ctx.state, asn, section), named)
    except FetchError as e:
        raise CommandError(f"the announced prefixes of {asn} could not be read ({str(e)[:300]})") from None
    announced = {p.net: p for p in sv.prefixes if p.state != "withdrawn"}
    if stray := [raw for net, raw in named.items() if net not in announced]:
        raise CommandError(f"{', '.join(stray)}: not announced by {asn} now; nothing was recorded")
    if a.all and sv.org is None:
        raise CommandError(f"--all matches nothing: the registry names no organisation {asn} is registered to, or did "
                           "not answer; name each prefix with --prefix")
    chosen = {net: p.holder for net, p in announced.items() if net in named or (a.all and p.same)}
    outcomes = (record_expansion(ctx.d, ctx.store, asn, section, chosen, cfg=ctx.cfg(), actor=ctx.actor)
                if chosen else {})
    return EX.report(sv, section, outcomes)


register(Command("scope expand", "List the networks an autonomous system announces, who holds each and what changed, and add "
                 "those you name to the scope; on the host's command line only.", ScopeExpandArgs,
                 _scope_expand, requires=_on_the_host, confirm_for=lambda a: "confirm" if a.prefix or a.all else "none",
                 label="Expand an autonomous system", undo="scope remove"))


class PromoteArgs(Args):
    name: str = Pos(help="an in-scope hostname, typically a vhost of an existing target", metavar="hostname", min_length=1,
                    of="vhost", free=True)
    note: str = Pos("", help="why it is a separate application", rest=True)


def _as_filed(ctx: Ctx) -> Engagement:
    """The engagement as engagement.yaml holds it, recorded first where the ledger differs: a promotion is judged by the
    recorded depth, and with no run live no pass has read the file before."""
    sync_ledger(ctx.d, ctx.store, cfg=ctx.cfg(), actor=ctx.actor)
    return engagement_in(ctx.store)


def _promote(ctx: Ctx, a: PromoteArgs) -> str:
    from magi.coordinator.targets import promotion
    return _requested(ctx, [promotion(ctx.store, _as_filed(ctx), a.name, a.note)], f"/scope promote {a.name}")


register(Command("scope promote", "Give a virtual host sessions of its own, apart from the target it was found on.", PromoteArgs,
                 _promote, label="Make it its own target", after=PASS, undo="defer"))


# ---------------------------------------------------------------- inventory

# the hosts `inventory promote` offers as values of its argument, the first of the list. A wide scope holds tens of
# thousands, which no choice offers usefully; the command takes any of them by name.
CHOICES_MAX = 200


def _unpromoted(ctx: Ctx) -> list[str]:
    """The hosts no target goes by, in the order of the list, those of a seed still open included."""
    named = RW.own_names(ctx.state)
    return [h.host for h in ctx.store.ranking().hosts if h.host not in named]


def _awaiting(ctx: Ctx) -> tuple[bool, str]:
    """Whether a host is left to promote. What awaits a promotion (`rank.waiting`) leaves out the hosts that a cluster's
    first one stands for and those of an open seed, which the operator may still promote by name."""
    if HD.recon(ctx.state):
        return False, HD.WORDS[HD.RECON]
    if not (left := len(_unpromoted(ctx))):
        return False, "no host of the list awaits a promotion"
    waits = len(RK.waiting(ctx.store, ctx.state))
    return True, (f"{waits} host(s) or cluster(s) of the list await a promotion"
                  + (f"; {left - waits} more host(s) may be promoted by name" if left > waits else ""))


def _promote_hosts(ctx: Ctx, hosts: Sequence[str], note: str) -> str:
    """Ask in one request that `hosts` become targets. Refused when none may, incomplete when some may not."""
    from magi.coordinator.targets import promotions
    if (why := IV.over_cap(len(hosts))) is not None:
        raise CommandError(why)
    events, refused = promotions(ctx.store, _as_filed(ctx), hosts, note)
    if not events:
        raise CommandError("; ".join(refused.values()))
    ctx.incomplete = bool(refused)
    said = _requested(ctx, events, f"/inventory promote {','.join(e['scope_item'] for e in events)}") + _finish_stands(ctx)
    return "\n".join([said, *(f"not promoted: {why}" for why in refused.values())])


@reads("asset")
def _assets(ctx: Ctx, _given: Given) -> list[Candidate]:
    return [Candidate(h, h) for h in _unpromoted(ctx)[:CHOICES_MAX]]


class PromoteInventoryArgs(Args):
    asset: Annotated[list[str], COMMAS] = Pos(
        help="a host of the list that no target goes by yet, by its name, its address or its asset of the "
             "inventory, or a cluster of it by its key (`ext:…`, `int:…`: its first host becomes the "
             "target); several separated by commas", metavar="asset[,asset…]", min_length=1, label="Hosts", of="asset", free=True)
    note: str = Pos("", help="why they become targets", rest=True)


def _inventory_promote(ctx: Ctx, a: PromoteInventoryArgs) -> str:
    """Make targets of the hosts named, by themselves or by an asset of theirs. A cluster's key names its first host."""
    from magi.coordinator.targets import cluster_host
    named, ranked = RW.own_names(ctx.state), ctx.store.ranking()
    hosts: list[str] = []
    for word in a.asset:
        if IV.is_cluster(word):
            try:
                hosts.append(cluster_host(ctx.store, word))
            except Refused as e:
                raise CommandError(str(e), 404) from None
            continue
        said = "" if (found := IV.keyed(word)) is None else IV.host(found[0])
        host = ranked.get(said)
        if host is None or named & {said, host.host}:
            raise CommandError(f"{word}: no host of the list that awaits a promotion", 404)
        hosts.append(host.host)
    return _promote_hosts(ctx, list(dict.fromkeys(hosts)), a.note)


register(Command("inventory promote", "Turn hosts of the list into targets with sessions of their own; one the scope does not "
                 "cover is refused.", PromoteInventoryArgs, _inventory_promote, requires=_awaiting, offers=("asset",),
                 label="Make hosts targets", after=PASS, undo="defer"))


# ---------------------------------------------------------------- cleanup

def _owed(ctx: Ctx) -> list[str]:
    return [x["id"] for x in owed_cleanup(ctx.state)]


@reads("cleanup")
def _cleanup(ctx: Ctx, _given: Given) -> list[Candidate]:
    return [Candidate(x["id"], x["what"], x.get("where") or "") for x in owed_cleanup(ctx.state)]


class CleanupWaiveArgs(Args):
    note: str = Pos(help="why the cleanup is waived (recorded with the waiver)", rest=True, metavar="note", min_length=1,
                    label="Why")
    id: list[str] = Opt([], help="a cleanup item to waive; repeatable (none: every item still owed)", label="Items",
                        of="cleanup")


def _cleanup_waive(ctx: Ctx, a: CleanupWaiveArgs) -> str:
    ids = list(dict.fromkeys(a.id)) or _owed(ctx)
    ctx.store.apply(_event(CleanupWaive, ids=ids, note=a.note), actor=ctx.actor)
    them = "it" if len(ids) == 1 else "them"
    return f"cleanup waived: {', '.join(ids)} — owed no more, and no stage starts to remove {them}"


register(Command("cleanup waive", "Record that what a session left behind need not be removed; nothing starts to remove it.",
                 CleanupWaiveArgs, _cleanup_waive, label="Waive the cleanup",
                 targets=lambda ctx: Targets.every(_owed(ctx), "no cleanup is owed", arg="id"), confirm="confirm"))


# ---------------------------------------------------------------- goals

def _goal_ids(ctx: Ctx, keep: Callable[[dict], bool], none: str) -> Targets:
    return Targets.every([g["id"] for g in GL.goals(ctx.state) if keep(g)], none, arg="id")


def _goal_room(ctx: Ctx) -> tuple[bool, str]:
    n = sum(g["status"] != "withdrawn" for g in GL.goals(ctx.state))
    return (n < GOALS_MAX, "" if n < GOALS_MAX else f"{GOALS_MAX} goals stand: withdraw one first")


class GoalAddArgs(Args):
    text: str = Pos(help="the goal in one sentence", rest=True, metavar="text", min_length=GOAL_TEXT_MIN,
                    max_length=GOAL_TEXT_MAX, label="Goal")
    kind: Literal["result", "coverage"] = Opt("result", help="a result something recorded shows, or every target covered")
    row: list[str] = Opt([], help="the targets it is about (none: the whole engagement)", label="Targets", of="row")


def _goal_add(ctx: Ctx, a: GoalAddArgs) -> str:
    ctx.store.apply(_event(GoalSet, goal_kind=a.kind, text=a.text, rows=list(a.row)), actor=ctx.actor)
    return f"goal {GL.goals(ctx.store.state)[-1]['id']} recorded as yours, in force" + _finish_stands(ctx)


register(Command("goal add", "State what the engagement is to reach; the goal is yours and in force.", GoalAddArgs, _goal_add,
                 requires=_goal_room, label="Add a goal", undo="goal withdraw"))


class GoalEditArgs(Args):
    id: str = Pos(help="the goal (G-n)", metavar="id", min_length=1, label="Goal", of="goal")
    text: str = Pos(help="its new sentence", rest=True, metavar="text", min_length=GOAL_TEXT_MIN, max_length=GOAL_TEXT_MAX)


def _goal_edit(ctx: Ctx, a: GoalEditArgs) -> str:
    ctx.store.apply(_event(GoalSet, id=a.id, text=a.text), actor=ctx.actor)
    return f"goal {a.id} reworded as yours: the planner changes it no more"


register(Command("goal edit", "Change a goal's sentence; it is then yours and the planner changes it no more.", GoalEditArgs,
                 _goal_edit, targets=lambda ctx: _goal_ids(ctx, lambda g: g["status"] != "withdrawn", "no goal stands"),
                 label="Reword the goal", undo="goal edit"))


class GoalReasonArgs(Args):
    id: str = Pos(help="the goal (G-n)", metavar="id", min_length=1, label="Goal", of="goal")
    reason: str = Pos(help="why", rest=True, metavar="reason", min_length=1)


def _goal_withdraw(ctx: Ctx, a: GoalReasonArgs) -> str:
    ctx.store.apply(_event(GoalSet, id=a.id, status="withdrawn", reason=a.reason), actor=ctx.actor)
    return f"goal {a.id} withdrawn"


register(Command("goal withdraw", "Take a goal out of force; the run works toward it no more.", GoalReasonArgs, _goal_withdraw,
                 targets=lambda ctx: _goal_ids(ctx, lambda g: g["status"] != "withdrawn", "no goal stands"),
                 confirm="confirm", label="Withdraw the goal", undo="goal reopen"))


def _goal_reopen(ctx: Ctx, a: GoalReasonArgs) -> str:
    ctx.store.apply(_event(GoalSet, id=a.id, status="open", reason=a.reason), actor=ctx.actor)
    return f"goal {a.id} open again" + _finish_stands(ctx)


register(Command("goal reopen", "Put a goal that is met or withdrawn back in force.", GoalReasonArgs, _goal_reopen,
                 targets=lambda ctx: _goal_ids(ctx, lambda g: g["status"] == "withdrawn"
                                               or GL.declared(ctx.state, g) is not None,
                                               "no goal is met or withdrawn"), label="Reopen the goal", undo="goal withdraw"))


class GoalMetArgs(Args):
    id: str = Pos(help="the result goal (G-n)", metavar="id", min_length=1, label="Goal", of="goal")
    note: str = Pos(help="what shows it met, on your word", rest=True, metavar="note", min_length=1)


def _goal_met(ctx: Ctx, a: GoalMetArgs) -> str:
    """Declare a result met on the operator's word. Its evidence facets left open or waiting, which would hold the
    planner's, only stand in the receipt."""
    ctx.store.apply(_event(GoalMet, id=a.id, note=a.note), actor=ctx.actor)
    with ctx.store.borrowed() as (st, mp):
        owed = GL.evidence(st, a.id, mp=mp)
    left = f"; its evidence left open: {', '.join(f'{x['id']} on {si}' for si, x in owed)}" if owed else ""
    return f"goal {a.id} met on your word" + left


register(Command("goal met", "Declare a goal reached on your word, with a note of what shows it.", GoalMetArgs, _goal_met,
                 targets=lambda ctx: _goal_ids(ctx, lambda g: g in GL.unmet(ctx.state) and g["kind"] == "result",
                                               "no result goal in force is unmet"), confirm="confirm",
                 label="Mark the goal as met", undo="goal reopen"))


class GoalConfirmArgs(Args):
    id: list[str] = Opt([], help="a goal to confirm; repeatable (none: every unconfirmed goal)", label="Goals", of="goal")


def _unconfirmed(ctx: Ctx) -> list[str]:
    return [g["id"] for g in GL.goals(ctx.state) if not g.get("confirmed") and g["status"] != "withdrawn"]


def _goal_confirm(ctx: Ctx, a: GoalConfirmArgs) -> str:
    ids = list(dict.fromkeys(a.id)) or _unconfirmed(ctx)
    ctx.store.apply(_event(GoalConfirm, ids=ids), actor=ctx.actor)
    told = (f"{g['id']} from {r}" if (r := GL.record(g)) else g["id"] for g in GL.goals(ctx.store.state) if g["id"] in ids)
    return f"goals confirmed: {', '.join(told)} — in force"


register(Command("goal confirm", "Put the goals the planner or the kind of work proposed in force.", GoalConfirmArgs,
                 _goal_confirm, label="Confirm the goal", undo="goal withdraw",
                 targets=lambda ctx: Targets.every(_unconfirmed(ctx), "no goal waits for confirmation", arg="id")))


# ---------------------------------------------------------------- the operator's finish

def _finish_stands(ctx: Ctx) -> str:
    """What the receipt of a command that changes what a run would work adds while the operator's finish stands."""
    return ("; a finish stands: nothing starts until you withdraw it (finish-withdraw)"
            if GL.finish(ctx.store.state) is not None else "")


def _finishable(ctx: Ctx) -> tuple[bool, str]:
    if GL.finish(ctx.state) is not None:
        return False, "a finish stands already (finish-withdraw takes it back)"
    if not ctx.state["coverage"]:
        return False, "the engagement has no coverage row yet"
    return True, ""


class FinishArgs(Args):
    note: str = Pos("", help="why the engagement is over as it stands", rest=True)


def _finish(ctx: Ctx, a: FinishArgs) -> str:
    ctx.store.apply(_event(Finish, note=a.note), actor=ctx.actor)
    unmet = [f"{g['id']} ({g['text'][:80]})" for g in GL.unmet(ctx.store.state)]
    left = f"; goals not met yet: {', '.join(unmet)}" if unmet else ""
    if ctx.alive:
        CM.nudge(ctx.d, CM.FINISH)
        return (f"finish recorded: the running coordinator ({ctx.live_run}) asks its sessions to hand back and closes "
                f"out{left}")
    return f"finish recorded: no run is live, the next run closes out and contacts no target{left}"


register(Command("finish", "Close out as things stand: sessions hand back, the report is written and no later run starts new work.",
                 FinishArgs, _finish, requires=_finishable, confirm="confirm", label="Finish the engagement",
                 undo="finish-withdraw"))


class FinishWithdrawArgs(Args):
    reason: str = Pos(help="why the engagement goes on", rest=True, metavar="reason", min_length=1)


def _finish_withdraw(ctx: Ctx, a: FinishWithdrawArgs) -> str:
    ctx.store.apply(_event(FinishWithdraw, reason=a.reason), actor=ctx.actor)
    return "finish withdrawn: the next pass, or the next run, works again"


def _finished(ctx: Ctx) -> tuple[bool, str]:
    return (True, "") if GL.finish(ctx.state) is not None else (False, "no finish stands")


register(Command("finish-withdraw", "Let the run work again after you finished the engagement.", FinishWithdrawArgs,
                 _finish_withdraw, requires=_finished, label="Withdraw the finish",
                 after="at the run's next pass, or when the next run starts", undo="finish"))


# ---------------------------------------------------------------- findings of another engagement

class FindingsImportArgs(Args):
    engagement: str = Pos(help="the engagement whose accepted findings are imported: OWNER/SLUG, or OWNER/SLUG@STAMP for "
                               "an archived one (as `magi ls --archived` lists it)", metavar="OWNER/SLUG", min_length=1,
                          of="engagement archive")


def _other_engagement(ctx: Ctx, name: str) -> Path:
    """The directory of the engagement `name`, archived or not, under the same root. It is never this engagement."""
    t, _, s = name.strip().strip("/").partition("/")
    try:
        d = engagement_dir(ctx.root, t, s, archived=True) if archive_ref(s) else find_engagement(ctx.root, t, s)
    except NotAnEngagement:
        raise CommandError(f"no engagement {name!r} here: findings import takes OWNER/SLUG, or OWNER/SLUG@STAMP for an "
                           "archived one (see `magi ls --archived`)", 404) from None
    if d.resolve() == ctx.d.resolve():
        raise CommandError(f"{ctx.ref} is this engagement: findings are imported from another one", 400)
    return d


def _closed_rows(st: Mapping[str, Any], rows: Sequence[str]) -> list[str]:
    """Those of `rows` no session of which works a lead placed there (`fold/coverage.py::shut_to_leads`)."""
    return [si for si in dict.fromkeys(rows) if shut_to_leads(st, si)]


def _imported(new: Sequence[Mapping[str, Any]], ref: str, accepted: int) -> str:
    """The first sentence of an import's reply. `accepted` counts the accepted findings of engagement `ref`."""
    if not new:
        return f"imported no lead from {ref} ({accepted} accepted finding(s) there)"
    listed = ", ".join(f"{f['id']} ({f['lead_from'].rpartition(' ')[2]} there) on {f['scope_item']}" for f in new)
    return (f"imported {len(new)} lead(s) from {ref}: {listed} — each owes a proof in this run and counts for nothing "
            "until it has one")


def _findings_import(ctx: Ctx, a: FindingsImportArgs) -> str:
    """Record the accepted findings of another engagement as leads, in one write. The other ledger is opened read-only,
    and no file of that engagement is copied."""
    src = _other_engagement(ctx, a.engagement)
    ref = eng_ref(src)
    with EventStore(src, readonly=True) as other:
        theirs = other.state
    with ctx.store.borrowed() as (st, mp):
        plan = LD.plan(theirs, st, mp, ref)
    if plan.events:
        ctx.store.apply_many(plan.events, actor=ctx.actor)
    st = ctx.state
    froms = {e["lead_from"] for e in plan.events}
    new = [f for f in leads(st) if f.get("lead_from") in froms]
    said = [_imported(new, ref, plan.accepted)]
    if plan.known:
        said.append(f"recorded here already: {', '.join(plan.known)}")
    if plan.left:
        said.append("not imported: " + "; ".join(f"{fid} ({why})" for fid, why in plan.left))
    if closed := _closed_rows(st, [f["scope_item"] for f in new]):
        said.append(f"closed here, /reopen to have its leads worked: {', '.join(closed)}")
    return ". ".join(said)


register(Command("findings import", "Bring the accepted findings of another engagement in as leads; each owes a proof here before "
                                    "it is a finding.", FindingsImportArgs, _findings_import, confirm="confirm",
                 label="Import findings"))


# ---------------------------------------------------------------- the operator's word on an accepted finding
# No later review of the same version changes the operator's severity (`coordinator/reviews.py::Reviews._rated`). A
# finding he sends back is worked by its row's revise stage, like one a reviewer sent back.

FINDING_REASON_MAX = SAID_MAX - 40        # with the words before it, a review note's bound (`fold.findings.review_note`)


class FindingArgs(Args):
    finding: str = Pos(help="the accepted finding", metavar="F-NNN", min_length=1, of="finding")
    reason: str = Pos(help="what is to be worked again, for the session that takes the draft up", rest=True,
                      metavar="reason", min_length=1, max_length=FINDING_REASON_MAX)


class FindingRateArgs(Args):
    finding: str = Pos(help="the accepted finding, or an instance or entry point of one that its review holds",
                       metavar="F-NNN", min_length=1, of="finding", free=True)
    severity: Severity = Pos(help="its severity from now on")
    reason: str = Pos(help="why", rest=True, metavar="reason", min_length=1, max_length=FINDING_REASON_MAX)


def _finding_no(f: dict, inst: dict | None) -> str:
    """Why the operator's word is not taken on finding `f`, or on its instance or entry point `inst`, '' when it is."""
    if inst is not None:
        return "" if inst["status"] == HOLDS else f"{inst['id']} is {inst['status']}: no review holds it"
    if is_lead(f):
        return f"{f['id']} is a lead: no review accepted it"
    return "" if accepted(f) else f"{f['id']} is not accepted: its review says {f.get('review')}"


def _finding_targets(own: bool) -> Callable[[Ctx], Targets]:
    """The accepted findings, by id. An instance or an entry point is answered as it is named, and taken unless
    `own`."""
    def targets(ctx: Ctx) -> Targets:
        def other(fid: str) -> str:
            if (hit := FD.resolve(ctx.state, fid, ctx.store.instances)) is None:
                return f"no finding {fid}"
            if own and hit[1] is not None:
                return f"{fid} is held or detached by its review and never sent back: send back {hit[0]['id']}"
            return _finding_no(*hit)
        return Targets({f["id"]: _finding_no(f, None) for f in findings(ctx.state)}, "no accepted finding", other, "finding")
    return targets


def _judged(ctx: Ctx, fid: str, own: bool) -> tuple[dict, dict | None, dict[str, Any]]:
    """The finding `fid` names, its instance or entry point when it names one, and the version its review accepted, in
    the fields of a `finding.review`."""
    if why := _finding_targets(own)(ctx).why(fid):
        raise CommandError(why)
    hit = FD.resolve(ctx.state, fid, ctx.store.instances)
    assert hit is not None, "a finding the command takes is in the ledger"
    f, inst = hit
    rec = inst or f
    sha = (FD.draft_row(ctx.state, FD.finding_key(rec)) or {}).get("accepted")
    return f, inst, {"id": rec["id"], **({"draft": rec["draft"], "draft_sha": sha} if sha else {})}


def _overtaken(ctx: Ctx, f: Mapping[str, Any], text: Callable[[str], str] | None, rec: Mapping[str, Any]) -> str:
    """Rewrite or mark as not current the files that report `f`, and say which for the receipt. A close-out at work
    marks by itself what it writes later (`closeout._overtake`)."""
    work = load_work(ctx.state["engagement"]["work"])
    docs = naming(work, (*promoted(work, ctx.d), DEBRIEF_FILE), {f["id"]})
    own, _ = finding_files(rec)
    changed, failed = rewrite(ctx.d, {own: text or overtaken, **dict.fromkeys(docs, overtaken)})
    ctx.incomplete = bool(failed)
    said = [own] if text is not None and own in changed else []
    left = [n for n in changed if n not in said]
    return ((f"; {own} states it" if said else "")
            + (f"; marked as not current until a close-out writes them again: {', '.join(left)}" if left else "")
            + (f"; NOT marked, and out of date: {', '.join(failed)}" if failed else ""))


def _finding_rate(ctx: Ctx, a: FindingRateArgs) -> str:
    """Accept the reviewed version again at the operator's severity, on the proof read here. The first reviewer stays
    named, so a confirmation is still held outside that reviewer's family."""
    from magi.engagement import settings as S
    f, inst, version = _judged(ctx, a.finding, own=False)
    rec = inst or f
    floor = S.effective_in(ctx.store, ctx.cfg()).value("roe.proof_floor")
    if PC.floor_covers(floor, a.severity) and rec.get("proof_state") != "checked":
        raise CommandError(f"a {a.severity} finding needs a checked proof on this engagement (proof floor: {floor}) and that "
                           f"of {rec['id']} is {rec.get('proof_state') or 'none'}: send the finding back for one")
    was = inst["severity"] if inst is not None else own_severity(f)
    ctx.store.apply(_event(FindingReviewEv, **version, verdict="accept", severity=a.severity, reviewer=rec.get("reviewer"),
                           proof_sha=FD.proof_binding(rec), note=f"rated {a.severity} by the operator: {a.reason}"),
                    actor=ctx.actor)
    now = next(x for x in findings(ctx.state) if x["id"] == f["id"])
    whole = (f"; {f['id']} is {now['severity']}, the highest of its own draft and what it holds"
             if inst is not None or now["severity"] != a.severity else "")
    owes = "; it owes its second review, which keeps your severity" if inst is None and unconfirmed(now) else ""
    return (f"{rec['id']} is rated {a.severity} (it was {was}), whatever a review of this version says{whole}{owes}"
            + _overtaken(ctx, f, lambda text: FD.rerated(text, a.severity), rec))


def _worked_when(ctx: Ctx, si: str) -> str:
    """When a session works what row `si` owes, for the receipt of a word that made it owe a stage."""
    row = coverage_row(ctx.state, si)
    assert row is not None, "its caller read the row"
    if LC.row_held(ctx.state, row) is not None or LC.done(row) and OW.waived(ctx.store, si):
        return (f"once you reopen it (/reopen {si}), and nothing starts there before: a gate holds it, or you set aside what "
                "it owed")
    if not ctx.alive:
        return "in the next run"
    return ("in the next run, since this one is ending" if ctx.hb.get("phase") in ("draining", "closing")
            else "in this run, at its turn among the row's stages")


def _finding_send_back(ctx: Ctx, a: FindingArgs) -> str:
    """Revise the version its review accepted. A picked host's row has no handler, so it opens again for a scout."""
    f, _, version = _judged(ctx, a.finding, own=True)
    if not f.get("draft") or (row := coverage_row(ctx.state, f.get("scope_item") or "")) is None:
        raise CommandError(f"{f['id']} has no draft on a row of this engagement: no session can work it again")
    ctx.store.apply(_event(FindingReviewEv, **version, verdict="revise", note=f"sent back by the operator: {a.reason}"),
                    actor=ctx.actor)
    si = row["scope_item"]
    if hostless(ctx.state, si) and LC.done(row):
        _requested(ctx, [LC.reopen_event(si, f"the operator sent {f['id']} back: its scout looks again", facets=False)],
                   f"/finding send-back {f['id']}")
    return (f"{f['id']} is sent back and accepted no more: a session of {si} works its draft with your note "
            f"{_worked_when(ctx, si)}, then a reviewer judges it again{_finish_stands(ctx)}" + _overtaken(ctx, f, None, f))


register(Command("finding rate", "Give an accepted finding your severity; no later review of this version changes it.",
                 FindingRateArgs, _finding_rate, targets=_finding_targets(own=False), label="Change the severity",
                 undo="finding rate"))
register(Command("finding send-back", "Have a session work an accepted finding again with your note; a reviewer then judges it "
                                      "again.", FindingArgs, _finding_send_back, targets=_finding_targets(own=True),
                 label="Send the finding back"))


# ---------------------------------------------------------------- a cut of the ledger, rendered

class ReportRenderArgs(Args):
    min_severity: Severity | None = Opt(None, label="Lowest severity",
                                        help="the lowest severity included (default: every accepted finding)")
    min_grade: ProofShows | None = Opt(None, label="Lowest proof grade",
                                       help="the lowest proof grade included; effect: the demonstrated findings "
                                            "only (default: every one, a finding without a checked proof too)")
    group: Literal["pattern", "instance"] = Opt("pattern", label="One entry per",
                                                help="one entry per root cause (pattern) or per occurrence (instance)")
    audience: Literal["client", "internal"] = Opt("client", label="For",
                                                  help="the client's executive summary and technical report, or the "
                                                       "internal ledger document")


def render_name(doc: RD.Rendered, selection: RD.Selection) -> str:
    """The file name of a rendered cut under RENDERS_DIR: its view, then the selection's tag when it has one."""
    return f"{doc.view}{'-' + selection.tag if selection.tag else ''}.md"


CUT_MODE = 0o644        # a rendered cut: the operator's to hand on, world-readable


def _cut_paths(d: Path, names: Sequence[str]) -> list[Path]:
    """Where the cuts `names` go under RENDERS_DIR of `d`, made when missing. A symlink or an odd file there refuses
    them all: a cut is never written through a link to another place."""
    out = d / RENDERS_DIR
    if out.is_symlink() or (out.exists() and not out.is_dir()):
        raise CommandError(f"nothing written: {RENDERS_DIR}/ is a symlink or not a directory: remove it first")
    paths = [out / name for name in names]
    if odd := [p.name for p in paths if p.is_symlink() or (p.exists() and not p.is_file())]:
        raise CommandError(f"nothing written: {', '.join(f'{RENDERS_DIR}/{n}' for n in odd)} is a symlink or not a "
                           "file: remove it first")
    out.mkdir(exist_ok=True)
    return paths


def _report_render(ctx: Ctx, a: ReportRenderArgs) -> str:
    """Render one selection of the ledger into RENDERS_DIR, whether or not a run is live. Nothing is written when one of
    its documents is refused or an audited one holds a secret."""
    if archive_ref(ctx.s) is not None:
        raise CommandError(f"{ctx.ref} is archived, and an archived engagement is read-only: restore it first")
    from magi.exec import gateway_report as GR
    selection = RD.Selection(a.min_severity, a.min_grade, a.group, a.audience)
    unread: tuple[str, ...] = ()
    with EventStore(ctx.d, readonly=True) as st:
        docs = RD.render(st, selection, GR.network(ctx.d))
        if refused := [d for d in docs if d.refused]:
            raise CommandError("nothing written: " + " | ".join(
                f"{render_name(d, selection)} holds what a client's document may not ({d.why})" for d in refused)
                + " — the internal document (--audience internal) holds each under the same number")
        if audited(a.audience, st):
            eng = load_engagement(ctx.d)
            values = credential_values(eng.roe.provided_credentials, ctx.d, st.state, partial(
                files_given, lambda: ExecService(pod_container(eng.slug), client=ctx.docker()), limit=EVIDENCE_MAX_BYTES))
            # with no pod to read them from, the recorded credentials are not compared, and the answer names them
            unread = (*values.unread, *values.lost, *values.opaque, *values.unsearched)
            for d in docs:
                if (found := leak(d.text, st, values)) is not None:
                    raise CommandError(f"nothing written: {found.what if found.ref else 'a secret-looking value'} in "
                                       f"{render_name(d, selection)} ({found.ref or found.what})")
    for path, d in zip(_cut_paths(ctx.d, [render_name(d, selection) for d in docs]), docs, strict=True):
        write_atomic(path, d.text, mode=CUT_MODE)
    entries = len({rid for d in docs for rid in d.ids if "." not in rid})
    notes = [f"report text missing: {'; '.join(dict.fromkeys(o for d in docs for o in d.owed))}"
             if any(d.owed for d in docs) else "",
             f"not printed for the client: {'; '.join(dict.fromkeys(str(h) for d in docs for h in d.withheld))}"
             if any(d.withheld for d in docs) else "",
             f"not compared with the value of {RD.some(unread)}, whose file could not be read" if unread else ""]
    return (f"rendered {', '.join(f'{RENDERS_DIR}/{render_name(d, selection)}' for d in docs)}: {entries} "
            f"finding{'' if entries == 1 else 's'} ({selection.words})" + "".join(f" — {n}" for n in notes if n))


register(Command("report render", "Write another version of the report, by severity, by proof, by root cause or occurrence, for "
                                  "the client or internal, into renders/.", ReportRenderArgs, _report_render,
                 label="Make another version of the report", undo=""))


# ---------------------------------------------------------------- the planner's standing orders and picture

class OrderArgs(Args):
    rows: list[str] = Opt([], max_length=ORDER_ROWS_MAX, label="Targets", of="row",
                          help="the targets it binds (none: the whole engagement)")
    text: str = Pos(help="what must hold until you withdraw it", rest=True, metavar="text", min_length=1, label="Order")


class OrderWithdrawArgs(Args):
    order: str = Pos(help="the id of an active standing order", rest=True, metavar="O-n", min_length=1, of="order")

    @field_validator("order")
    @classmethod
    def _an_id(cls, v: str) -> str:
        if not SD.ORDER_ID.fullmatch(v):
            raise ValueError("an order's id is O-<n>; an order whose text begins with 'withdraw' is recorded with "
                             "magi order '<text>' or the web's command form")
        return v


def _order_targets(ctx: Ctx) -> Targets:
    return Targets.every((o["id"] for o in SD.active(ctx.state)), "no active standing order", arg="order")


def bounded_order(text: str) -> str:
    """`text`, refused past ORDER_MAX characters. The bound is on the text as it is recorded, any secret redacted."""
    if len(text) > ORDER_MAX:
        raise CommandError(f"the order is {len(text)} characters as it is recorded, past {ORDER_MAX}: shorten it", 400)
    return text


def _order(ctx: Ctx, a: OrderArgs) -> str:
    """Record a standing order of the operator's, one approved from the planner's card included."""
    text, n = SD.redacted(a.text, ctx.store.secret_gated())
    rows = list(dict.fromkeys(a.rows))
    ctx.store.apply(_event(OrderAdd, text=bounded_order(text), rows=rows), actor=ctx.actor)
    st = ctx.state
    oid = st["orders"][-1]["id"]
    mine = sum(SD.author(o) == SD.OPERATOR for o in SD.active(st))
    whom = f"the sessions of {', '.join(rows)}" if rows else "every session"
    return (f"standing order {oid} recorded: it binds the planner and {whom} until /order-withdraw {oid} "
            f"({mine} of {SD.ORDERS_MAX} of yours active)"
            + (f"; {n} value(s) that read as a secret redacted" if n else ""))


def _order_withdraw(ctx: Ctx, a: OrderWithdrawArgs) -> str:
    ctx.store.apply(_event(OrderWithdraw, id=a.order), actor=ctx.actor)
    return f"standing order {a.order} withdrawn ({len(SD.active(ctx.state))} of {SD.ORDERS_MAX} active)"


def _resettable(ctx: Ctx) -> tuple[bool, str]:
    """The planner has a picture to empty or a session to close."""
    if SD.picture(ctx.state) is not None or W.position(ctx.store).session_id is not None:
        return True, ""
    return False, "the planner has no picture and no session"


def _picture_reset(ctx: Ctx, _a: Args) -> str:
    ctx.store.apply(_event(PictureReset), actor=ctx.actor)
    return ("the planner's picture is empty and its session closed: its next turn is a fresh session from the frame, "
            "the standing orders and the ledger")


def _renderable(ctx: Ctx) -> tuple[bool, str]:
    """Whether there is a standing order or a picture to write out, one that a reset emptied included."""
    st = ctx.state
    if st.get("orders") or SD.picture(st) is not None or ctx.store.log.last(W.RESET) is not None:
        return True, ""
    return False, "no standing order and no picture recorded"


def _picture_render(ctx: Ctx, _a: Args) -> str:
    """Write the planner's view of the ledger to a private file of the engagement directory, never under RENDERS_DIR,
    whose files are the operator's to hand on."""
    if archive_ref(ctx.s) is not None:
        raise CommandError(f"{ctx.ref} is archived, and an archived engagement is read-only: restore it first")
    with EventStore(ctx.d, readonly=True) as st:
        text, at = RD.planner.view(st)
    write_atomic(ctx.d / RD.planner.VIEW_FILE, text)
    return f"rendered {RD.planner.VIEW_FILE} as of ledger position #{at}: internal, private, no deliverable"


register(Command("order", "Bind the planner and every session, or those of the targets it names, until you withdraw it.", OrderArgs,
                 _order, label="Give a standing order", undo="order-withdraw",
                 after="at once for the planner, and for a session when it starts or takes its next stage"))
register(Command("order-withdraw", "End a standing order, yours or the planner's.", OrderWithdrawArgs, _order_withdraw,
                 targets=_order_targets, label="Withdraw a standing order", undo="order"))
register(Command("picture-reset", "Empty the planner's own notes on the engagement and close its session; its next turn starts "
                                  "fresh.", Args, _picture_reset, requires=_resettable, label="Reset the planner's picture"))
register(Command("picture-render", "Write the standing orders and the planner's notes to a private file of the engagement.", Args,
                 _picture_render, requires=_renderable, label="Write out the planner's picture", undo=""))


# ---------------------------------------------------------------- a row's facets: the operator's lead and rulings
# The operator's ruling goes over the planner's. The ledger refuses one that a facet in its state does not take
# (`state/fold/facets.py::_rule_admit`).

# the reason a `facet reopen-ruled` gives each facet it reopens
REOPEN_RULED = "reopened by the operator over the planner's ruling"


def _facet_rows(ctx: Ctx, keep: Callable[[dict, str], bool], none: str) -> Targets:
    """The coverage rows holding a facet that `keep` (the facet, its state: `facets.states`) takes."""
    return Targets.every((si for si, fs in ctx.facets.items() if any(keep(f, s) for f, s in fs)), none)


def _ruled(states: Collection[str], none: str) -> dict[str, Any]:
    """What a ruling on one facet takes: the rows holding a facet in one of `states`, and those facets of the row
    given."""
    def ids(ctx: Ctx, given: Given) -> Targets:
        return Targets({f["id"]: "" if s in states else f"it is {FC.WORDS[s]}"
                        for f, s in ctx.facets.get(given.get("target") or "", ())}, none, arg="id")
    return {"targets": lambda ctx: _facet_rows(ctx, lambda f, s: s in states, none), "takes": {"id": ids}}


def _planners_ruled_out(f: dict, s: str) -> bool:
    return s == FC.RULED_OUT == f.get("state") and f["ruling"]["by"] == "planner"


def _rule(ctx: Ctx, row: str, **ruling: Any) -> str:
    return ctx.store.apply(_event(FacetRule, scope_item=row, **ruling), actor=ctx.actor)


class LeadAddArgs(Args):
    target: str = Pos(help="the coverage row the lead goes to", metavar="scope item", min_length=1, of="row")
    claim: str = Pos(help="what you think is there or would work, in one sentence", rest=True, metavar="claim",
                     min_length=10, max_length=SAID_MAX)
    name: str | None = Opt(None, label="Short name", help="a few words to know it by in the lists")
    topic: str | None = Opt(None, of="topic", help="what it is about: its session is given the pages on that")
    site: str | None = Opt(None, label="Place", help="where the flaw is, without spaces: path:function, or a route, or host:port of a service")
    saw: str = Opt("stated by the operator", label="What you saw", help="what you read that makes you think so")


def _lead_add(ctx: Ctx, a: LeadAddArgs) -> str:
    if a.topic is not None:
        from magi.skills import topics
        with ctx.store.borrowed() as (st, _):
            if why := topics.refusal(a.topic, kind_of(st, a.target).leads_home):
                raise CommandError(why, 400)
    ctx.store.apply(_event(LeadAdd, scope_item=a.target, claim=a.claim, name=a.name, saw=a.saw, topic=a.topic, site=a.site),
                    actor=ctx.actor)
    lid = ctx.state["findings"][-1]["id"]
    return (f"lead {lid} recorded for {a.target}: the row that owes it, on a host one the run opens for it, owes an answer "
            f"before it closes covered (/facet rule-out <that row> {lid} <reason> rules it out)")


register(Command("lead add", "Record something you think is there or would work; the target does not close as covered before a "
                             "session has answered it.", LeadAddArgs, _lead_add, label="Add a lead", undo="facet rule-out",
                 targets=lambda ctx: Targets.every((r["scope_item"] for r in ctx.state["coverage"]), "there is no target yet")))


class LeadSettleArgs(Args):
    lead: str = Pos(help="the lead, by its id; with =<asset> the host of the inventory to look at, for one that names "
                         "several or none, or that a scout looked at on another; the host's other open leads come with it",
                     metavar="lead[=asset]", pattern=r"^[Ff]-\d{3,}(=\S+)?$", of="lead", free=True)


def _settles(ctx: Ctx) -> tuple[bool, str]:
    if why := PK.idle(ctx.state):
        return False, why
    n = len(PK.pickable(ctx.state))
    again = any((f.get("lead_by") or {}).get("picked") for f in ctx.state["findings"])
    return bool(n) or again, (f"{n} lead(s) nobody settled" if n else "no lead waits for a scout"
                              + (": one you picked may be looked at on another host" if again else ""))


def _lead_settle(ctx: Ctx, a: LeadSettleArgs) -> str:
    """Pick the host of a lead, with every open lead of that host. A lead picked before for other hosts only stays
    theirs: its claim becomes a new lead of this host, picked in the same write."""
    from magi.coordinator.targets import no_scout
    fid, _, word = a.lead.partition("=")
    fid = fid.upper()
    host = PK.host_for(ctx.state, fid, word)
    if why := no_scout(ctx.store, _as_filed(ctx), fid, host):
        raise CommandError(why)
    held = [e["asset"] for e in ctx.store.inventory.by_host(host)]
    asset = next((x for x in held if x in (word, host)), held[0])
    first, looked = PK.looked(ctx.store.log, fid)
    made = ""
    if looked and host not in looked:
        saw = cut(f"on {first.get('host') or first['scope_item']}: {first['saw']}", SAID_MAX)
        at = ctx.store.apply_many([_event(LeadAdd, scope_item=host, claim=first["claim"], name=first.get("name"), saw=saw,
                                          topic=first.get("topic"), site=first.get("site"), basis=[fid], asset=asset)],
                                  actor=ctx.actor).positions
        [new] = ctx.store.log.recorded_at(at)
        made, fid = f"{fid} stays with {', '.join(looked)}; {new['id']} is the same claim on {host}. ", new["id"]
    else:
        fid = looked.get(host, fid)
        ctx.store.apply(_event(LeadPick, lead=fid, asset=asset), actor=ctx.actor)
    pick = ctx.store.log.last("lead.pick") or {}
    others = f", with {', '.join(pick['leads'])} of that host" if pick.get("leads") else ""
    return (f"{made}{fid} is picked for {host}{others}: one scout works that host whole from the run's next pass, or the one at work "
            "there takes it too, and ends each lead with a finding, a dead end or what it waits for. The host does not become a "
            "target")


register(Command("lead settle", "Send one scout to look at the lead's host, which settles every open lead on it; the host becomes "
                 "no target and no scan starts.", LeadSettleArgs, _lead_settle, requires=_settles, offers=("lead",),
                 takes={"lead": lambda ctx, _given: Targets.every((f["id"] for f in PK.pickable(ctx.state)),
                                                                  "it is answered, picked already or a target's", arg="lead")},
                 label="Settle the lead", after=PASS))


class FacetAcceptArgs(Args):
    target: str = Pos(help="the coverage row", metavar="scope item", min_length=1, of="row")
    id: list[str] = Opt([], help="a waiting facet; repeatable (none: every waiting facet of the row)", label="Facets", of="facet")


def _facet_accept(ctx: Ctx, a: FacetAcceptArgs) -> str:
    with ctx.store.borrowed() as (st, mp):
        ids = list(dict.fromkeys(a.id)) or [f["id"] for f, s in FC.states(st, a.target, mp) if s == FC.WAITING]
    return _rule(ctx, a.target, accept=ids)


class FacetNoteArgs(Args):
    target: str = Pos(help="the coverage row", metavar="scope item", min_length=1, of="row")
    id: str = Pos(help="the facet (FT-n, F-NNN)", metavar="facet", min_length=1, label="Facet", of="facet")
    reason: str = Pos(help="for the session and the planner", rest=True, metavar="reason", min_length=FACET_REASON_MIN,
                      max_length=SAID_MAX, label="Why")


class FacetRuleOutArgs(FacetNoteArgs):
    why: WaiveKind = Opt("other", help="the kind of reason", label="Kind")


def _facet_refuse(ctx: Ctx, a: FacetNoteArgs) -> str:
    return _rule(ctx, a.target, refuse=[{"id": a.id, "reason": a.reason}])


def _facet_rule_out(ctx: Ctx, a: FacetRuleOutArgs) -> str:
    return _rule(ctx, a.target, rule_out=[{"id": a.id, "reason": a.reason, "why": a.why}])


def _facet_reopen(ctx: Ctx, a: FacetNoteArgs) -> str:
    with ctx.store.borrowed() as (st, mp):
        row, fid = FC.reopened_on(st, mp, a.target, a.id)
    return _rule(ctx, row, reopen=[{"id": fid, "reason": a.reason}])


def _facet_reopen_ruled(ctx: Ctx, a: ItemArgs) -> str:
    with ctx.store.borrowed() as (st, mp):
        ids = [f["id"] for f, s in FC.states(st, a.target, mp) if _planners_ruled_out(f, s)]
    if not ids:
        raise CommandError(f"{a.target} holds no facet the planner ruled out")
    return _rule(ctx, a.target, reopen=[{"id": i, "reason": REOPEN_RULED} for i in ids])


def _rank_stands(ctx: Ctx) -> tuple[bool, str]:
    held = bool(FC.ranked(ctx.state, planner=True))
    return held, "" if held else "no rank of the planner's stands"


def _facet_rank_clear(ctx: Ctx, _a: Args) -> str:
    ctx.store.apply(_event(FacetRank, ids=[]), actor=ctx.actor)
    return "the planner's rank cleared: the open facets follow in the order recorded until it ranks them again"


register(Command("facet accept", "Accept that the facet does not apply; it is ruled out for the reason its session gave.",
                 FacetAcceptArgs, _facet_accept, **_ruled((FC.WAITING,), "no facet waits for a ruling"),
                 label="Accept that it does not apply", undo="facet reopen"))
register(Command("facet refuse", "Open the facet again with your note, although its session said it does not apply.", FacetNoteArgs,
                 _facet_refuse, **_ruled((FC.WAITING,), "no facet waits for a ruling"), label="Say that it applies",
                 undo="facet rule-out"))
register(Command("facet rule-out", "Say that nothing more is to be done on the facet; the target can close without it.",
                 FacetRuleOutArgs, _facet_rule_out, **_ruled(FC.OWES, "no facet is open or waiting"), label="Rule out the facet",
                 undo="facet reopen"))
register(Command("facet reopen", "Put the facet back to work; only what is recorded from now on closes it.", FacetNoteArgs,
                 _facet_reopen, **_ruled((FC.CLOSED, FC.RULED_OUT), "no facet is closed or ruled out"),
                 label="Reopen the facet", undo="facet rule-out"))
register(Command("facet reopen-ruled", "Put every facet of the target that the planner ruled out back to work.", ItemArgs,
                 _facet_reopen_ruled, label="Reopen what the planner ruled out", undo="facet rule-out",
                 targets=lambda ctx: _facet_rows(ctx, _planners_ruled_out, "the planner ruled out no facet of it")))
register(Command("facet rank-clear", "Let the open facets follow in the order they were recorded until the planner ranks them "
                                     "again.", Args, _facet_rank_clear, requires=_rank_stands,
                 label="Clear the planner's order of facets"))


# ---------------------------------------------------------------- journal entries and settings

class NoteArgs(Args):
    text: str = Pos(help="the journal entry's text", rest=True, metavar="text", min_length=1)


def _note(ctx: Ctx, a: NoteArgs) -> str:
    ctx.store.apply(_event(Journal, category="operator", text=a.text), actor=ctx.actor)
    return "note recorded"


register(Command("note", "Write an entry of yours into the journal.", NoteArgs, _note, label="Add a note"))


class SetArgs(Args):
    key: str = Pos("", help="setting key (mode, budgets.<knob>, roles.<role>.binding, roe.*, pod.*, …) or KEY=VALUE "
                   "pairs", metavar="key|key=value …", label="Setting", of="setting", free=True)
    value: str = Pos("", help="the new value (lists: a, b or [a, b]; [] empties); with pairs, the further pairs",
                     rest=True, metavar="value")
    reset: Annotated[list[str], COMMAS] = Opt([], help="keys to reset to their default in the same write", of="setting")


# a --reset at the end of a console line, which the free text of the value takes
_TRAILING_RESET = re.compile(r"(?:^|\s)--reset=(\S*)\s*$")


def set_changes(a: SetArgs) -> tuple[dict[str, str], list[str]]:
    """The values and the resets a `set` names. A pair's value runs to the next `<setting key>=`, so a list keeps its
    commas."""
    from magi.engagement import settings as S
    value, extra = a.value, ""
    m = _TRAILING_RESET.search(value)
    if m:
        value, extra = value[:m.start()], m.group(1)
    resets = list(dict.fromkeys([*a.reset, *(k.strip() for k in extra.split(",") if k.strip())]))
    key = a.key.strip()
    if "=" not in key:
        if not key:
            if not resets:
                raise CommandError(f"name a setting — usage: {_SET.usage()}", 400)
            return {}, resets
        if not value.strip():
            raise CommandError(f"{key}: no value (lists: [] empties; /reset returns to the default) — usage: "
                               f"{_SET.usage()}", 400)
        values = {key: value}
    else:
        line = f"{key} {value}".strip()
        keys = "|".join(re.escape(k) for k in sorted(S.SETTING_KEYS, key=len, reverse=True))
        marks = list(re.finditer(rf"(?:^|\s)({keys})=", line))
        if not marks or marks[0].start() != 0:
            try:
                S.spec(line.split("=", 1)[0])                       # an unknown key: the resolver's message
            except S.SettingError as e:
                raise CommandError(str(e), 400) from None
            raise CommandError(f"expected KEY=VALUE pairs, got {line[:60]!r}", 400)
        values = {}
        for m, nxt in zip(marks, [*marks[1:], None], strict=True):
            k = m.group(1)
            if k in values:
                raise CommandError(f"{k} is named twice", 400)
            values[k] = line[m.end():nxt.start() if nxt else len(line)].strip()
    both = sorted(set(values) & set(resets))
    if both:
        raise CommandError(f"{', '.join(both)}: both set and reset", 400)
    return values, resets


def _set(ctx: Ctx, a: SetArgs) -> str:
    from magi.engagement import settings as S
    values, resets = set_changes(a)
    deltas = S.change_settings(ctx.d, ctx.store, values, resets, actor=ctx.actor, source=ctx.source, cfg=ctx.cfg())
    return "\n".join(deltas) or f"{', '.join([*values, *resets])}: unchanged"


def _set_level(a: SetArgs) -> Literal["none", "confirm"]:
    values, resets = set_changes(a)
    return "confirm" if "mode" in values or "mode" in resets else "none"


_SET = register(Command("set", "Change settings of the engagement: one KEY VALUE, or KEY=VALUE pairs and --reset keys in one write.",
                        SetArgs, _set, confirm_for=_set_level, offers=("key",), label="Change the settings", after=PASS,
                        undo="reset"))


class ResetArgs(Args):
    key: str = Pos(help="setting key", metavar="key", min_length=1, label="Setting", of="setting")


def _reset(ctx: Ctx, a: ResetArgs) -> str:
    from magi.engagement import settings as S
    return S.reset_setting(ctx.d, ctx.store, a.key, actor=ctx.actor, source=ctx.source, cfg=ctx.cfg())


register(Command("reset", "Return one setting to its default: the target owner's, the kind of work's or harness.yaml's.", ResetArgs,
                 _reset, confirm_for=lambda a: "confirm" if a.key == "mode" else "none", offers=("key",),
                 label="Return a setting to its default", after=PASS, undo="set"))


# the types whose secret fits a line: an ssh-key or a certificate is added in engagement.yaml
LineSecret = Literal["password", "token", "api-key", "hash", "ticket"]
FORM_CRED_TYPES = get_args(LineSecret)


def parse_creds(text: str) -> list[ProvidedSecret]:
    """The `[type] label:secret` lines of `text`, a password where no type is named. A line splits at its first colon: a
    secret may hold colons, a label may not. No refusal quotes a secret."""
    out = []
    for ln in text.splitlines():
        if not ln.strip():
            continue
        head, _, rest = ln.lstrip().partition(" ")
        type_, body = (head, rest) if head in FORM_CRED_TYPES else ("password", ln)
        if head in ("ssh-key", "certificate"):
            raise CommandError(f"provided credentials: a {head} spans lines — add it in engagement.yaml "
                               "(roe.provided_credentials)", 400)
        label, sep, secret = body.partition(":")
        if not sep or not label.strip() or not secret:
            raise CommandError("provided credentials: one [type] label:secret per line", 400)
        out.append(ProvidedSecret(type_, label.strip(), secret))
    return out


class CredAddArgs(Args):
    creds: str = Pos("", help="`[type] label:secret` — type: " + ", ".join(FORM_CRED_TYPES)
                     + " (default password, whose label is the username)", rest=True, metavar="[type] label:secret",
                     secret=True, by="line")
    type: LineSecret = Opt("password", help=(
        "a key or a certificate, whose secret spans lines, is added in engagement.yaml"))
    username: str = Opt("", by="form", label="User name", help="of a token, a key or a ticket, the name it goes by")
    secret: str = Opt("", by="form", secret=True, help="kept in a private file of the engagement and shown nowhere")
    role: Annotated[str, AfterValidator(role_slug)] | None = Opt(None, help="what the account is to the application: buyer, admin")
    sharing: Sharing | None = Opt(None, help="how targets share the account (default: the target owner's)")
    targets: list[str] = Opt([], help="where it is used, and nowhere else (none: everywhere in scope)", of="scope-value")


def _cred_add(ctx: Ctx, a: CredAddArgs) -> str:
    one = [ProvidedSecret(a.type, a.username, a.secret)] if a.username and a.secret else []
    said = {k: getattr(a, k) or "" for k in ("role", "sharing", "targets") if k in a.model_fields_set}
    creds = [replace(c, **said) for c in [*parse_creds(a.creds), *one]]
    if not creds or bool(a.username) != bool(a.secret):
        raise CommandError("an account is a user name and its secret", 400)
    with edit_engagement(ctx.d, ctx.store, source="operator", actor=ctx.actor, cfg=ctx.cfg(), via=ctx.source,
                         strict=True) as ed:
        ed.secrets = provide(ed.doc, creds)
    saved = [", ".join([f"{_cred_label(e)} ({e['type']})", *(f"{k} {e[k] if isinstance(e[k], str) else ' '.join(e[k])}"
                                                           for k in ("role", "sharing", "targets") if e.get(k))])
             for e in _provided(ed.doc) if e.get("secret_file") in ed.secrets]
    return (f"provided credential(s) saved: {'; '.join(saved)} — a new account comes in "
            "at the next pass of a live run, else at the next start: installed in the pod, recorded in the ledger and, where "
            "roe.login_check covers it, logged in. Where that login gives no verdict or the testing window is closed, it stays out of use "
            "until the next start or a question for accounts you approve, and the run's journal says why. The secret of an account the ledger holds is replaced at the next start, or "
            "once you approve the ask that says it is not logged in")


register(Command("cred add", "Give the run accounts or secrets it may use, or replace one; each secret stays in a private file.",
                 CredAddArgs, _cred_add, label="Add an account", after="at the run's next pass, or when the next run starts",
                 undo="cred remove"))


class CredRemoveArgs(Args):
    label: str = Pos(help="the credential's username (password) or name (any other type)", metavar="label", min_length=1,
                     label="Credential", of="credential")
    type: CredType | None = Opt(None, help="its type, when one label has several")


def _provided(doc: dict) -> list[dict]:
    return list((doc.get("roe") or {}).get("provided_credentials") or [])


def _doc(ctx: Ctx) -> dict:
    return read_doc(ctx.d)


def _cred_label(e: dict) -> str:
    return str(e.get("name") or e.get("username") or "")


def _cred_remove(ctx: Ctx, a: CredRemoveArgs) -> str:
    with edit_engagement(ctx.d, ctx.store, cfg=ctx.cfg(), source="operator", actor=ctx.actor) as ed:
        cur = _provided(ed.doc)
        hit = [e for e in cur if _cred_label(e) == a.label and (a.type is None or e.get("type", "password") == a.type)]
        if not hit:
            raise CommandError(f"no provided credential {a.label}{f' ({a.type})' if a.type else ''} in engagement.yaml", 404)
        if len(hit) > 1:
            raise CommandError(f"{a.label} names {len(hit)} credentials: add --type "
                               f"({', '.join(str(e.get('type', 'password')) for e in hit)})", 400)
        gone = hit[0]
        ed.doc["roe"]["provided_credentials"] = [e for e in cur if e is not gone]
    kind, rel = gone.get("type", "password"), str(gone.get("secret_file") or "")
    secret = (ctx.d / rel).resolve()
    note = ""
    if (rel and secret.is_relative_to((ctx.d / "creds").resolve()) and secret.is_file()
            and not any(e.get("secret_file") == rel for e in _provided(ed.doc))):
        secret.unlink()
        note = f"; {rel} deleted"
    return (f"provided credential {a.label} ({kind}) removed from engagement.yaml{note}; the ledger keeps what earlier "
            "runs recorded, and an existing pod keeps its copy until it is recreated")


@reads("credential")
def _credentials(ctx: Ctx, _given: Given) -> list[Candidate]:
    """The provided credentials, each by its label with the file its secret stands in, never the secret."""
    held: dict[str, list[str]] = {}
    for e in _provided(_doc(ctx)):
        held.setdefault(_cred_label(e), []).append(f"{e.get('type', 'password')}, {e.get('secret_file')}")
    return [Candidate(label, label, "; ".join(refs)) for label, refs in held.items()]


register(Command("cred remove", "Take a credential back and delete its secret file; what earlier runs recorded stays.",
                 CredRemoveArgs, _cred_remove, confirm="confirm", offers=("label",), label="Remove a credential",
                 undo="cred add"))


# ---------------------------------------------------------------- pod

class PodUpArgs(Args):
    no_wait: bool = Opt(False, help="return without waiting for the container")


def _pod_state(ctx: Ctx) -> str:
    return str(ctx.pod.get("status") or "unknown")


def _pod_action_ok(action: PodAction, refused: Callable[[Mapping[str, Any]], bool], why: str) -> Callable[[Ctx], tuple[bool, str]]:
    """Pod `action`'s availability: refused while another command is at work on the engagement, with `why` when `refused`
    holds of the pod, and while the backend blocks it."""
    def ok(ctx: Ctx) -> tuple[bool, str]:
        if busy := lock_busy(ctx.d):
            return False, busy
        st = _pod_state(ctx)
        if refused(ctx.pod):
            return False, why
        blocked = ctx.pods.blocked(action, st) if ctx.pods is not None else ""
        return (False, blocked) if blocked else (True, f"pod {st}")
    return ok


def _whole(pod: Mapping[str, Any]) -> bool:
    """Whether `pod` runs and its status shows nothing for `pod up` to mend: its way out, its memory limit, or its side
    container, which the host's status alone holds."""
    from magi.exec.side import APART
    from magi.pods.gateway import LOST
    return (pod.get("status") == "running" and pod.get("way_out") not in LOST
            and not pod.get("memory_due") and pod.get("side_container") in (None, APART))


register(Command("pod up", "Create or start the engagement's container, or give a running one what it lacks and a changed "
                 "pod.memory.", PodUpArgs,
                 lambda ctx, a: ctx.pods.up(no_wait=a.no_wait),
                 requires=_pod_action_ok("up", _whole, "the pod is running"), ledger=False, label="Start the pod",
                 undo="pod down"))


def _pod_down_ok(ctx: Ctx) -> tuple[bool, str]:
    """Stopping needs a running pod that no other command is at work on."""
    if busy := lock_busy(ctx.d):
        return False, busy
    st = _pod_state(ctx)
    if st == "absent":
        return False, "no pod"
    return (True, f"pod {st}") if st == "running" else (False, f"pod {st}")


_pod_remove_ok = _pod_action_ok("remove", lambda pod: pod.get("status") == "absent", "no pod")


# A live run's workers execute in the pod. `/pod down` and `/pod remove` are refused while one is live and hold the
# coordinator's lock as they act, so none starts meanwhile. The forced ones take a reason and no lock.
class ForceArgs(Args):
    reason: str = Pos(help="why the live run's pod is stopped or removed (the audit line records it)", rest=True,
                      metavar="reason", min_length=3, max_length=300)


def _pod_guarded(check: Callable[[Ctx], tuple[bool, str]], verb: str, forced: str) -> Callable[[Ctx], tuple[bool, str]]:
    """`check`'s availability, refused while a run is live."""
    idle = _idle(verb, forced)

    def ok(ctx: Ctx) -> tuple[bool, str]:
        got = check(ctx)
        if not got[0]:
            return got
        free, why = idle(ctx)
        return got if free else (False, why)
    return ok


def _pod_unforced(act: Callable[[Ctx], str], verb: str, forced: str) -> Callable[[Ctx, Args], str]:
    """`act`, refused when a run took the engagement's coordinator lock after availability was read."""
    def run(ctx: Ctx, _a: Args) -> str:
        try:
            return act(ctx)
        except CoordinatorLocked as e:
            holder = f"pid {e.holder.get('pid', '?')} on {e.holder.get('host', '?')}"
            raise CommandError(_running(holder, verb, forced), 409) from None
    return run


def _pod_forced(check: Callable[[Ctx], tuple[bool, str]], plain: str) -> Callable[[Ctx], tuple[bool, str]]:
    """`check`'s availability, only while a run is live: with none, the command `plain` does it without a reason."""
    def ok(ctx: Ctx) -> tuple[bool, str]:
        got = check(ctx)
        if not got[0]:
            return got
        live, why = _live(ctx)
        return (True, f"{got[1]}; {why}") if live else (False, f"{why}: /{plain} takes no reason")
    return ok


def _past_run(ctx: Ctx, done: str) -> str:
    return f"{done} (forced while a coordinator is running: {ctx.live_run})"


register(Command("pod down", "Stop the engagement's container; its workspace stays.", Args,
                 _pod_unforced(lambda ctx: ctx.pods.stop(), "taking the pod down", "pod down!"), ledger=False,
                 requires=_pod_guarded(_pod_down_ok, "taking the pod down", "pod down!"), label="Stop the pod", undo="pod up"))
register(Command("pod down!", "Stop the engagement's container although a run works in it, with your reason.", ForceArgs,
                 lambda ctx, a: _past_run(ctx, ctx.pods.stop(reason=a.reason)),
                 requires=_pod_forced(_pod_down_ok, "pod down"), ledger=False, label="Stop the pod under the run", undo="pod up"))
register(Command("pod remove", "Delete the engagement's container and its workspace.",
                 Args, _pod_unforced(lambda ctx: ctx.pods.remove(), "removing the pod", "pod remove!"),
                 confirm="confirm", ledger=False, label="Remove the pod",
                 requires=_pod_guarded(_pod_remove_ok, "removing the pod", "pod remove!")))
register(Command("pod remove!", "Delete the engagement's container and its workspace although a run works in it, with your reason.",
                 ForceArgs, lambda ctx, a: _past_run(ctx, ctx.pods.remove(reason=a.reason)), confirm="confirm",
                 requires=_pod_forced(_pod_remove_ok, "pod remove"), ledger=False, label="Remove the pod under the run"))


class VpnArgs(Args):
    config: Upload | None = Pos(None, help="VPN config: OpenVPN .ovpn or WireGuard .conf (console: a file in vpn/)",
                                metavar="config", files="vpn")
    auth: Upload | None = Opt(None, help="OpenVPN auth file: username on line 1, password on line 2 (console: a file in vpn/)",
                              files="vpn")


VPN_EXT = (".ovpn", ".conf")


def save_vpn(d: Path, up: Upload, *, auth: bool = False) -> str:
    """Store `up` as a private file under vpn/ and give its path relative to the engagement directory. An OpenVPN config
    gains the DNS hook lines that the Exegol wrapper requires."""
    from magi.pods.manager import PodManager
    if not auth and Path(up.name).suffix.lower() not in VPN_EXT:
        raise CommandError(f"VPN config must be .ovpn or .conf (got {up.name})", 400)
    p = private_dir(d / "vpn") / up.name
    write_private(p, up.data)
    PodManager.normalize_ovpn(p)
    return f"vpn/{up.name}"


def _vpn(ctx: Ctx, a: VpnArgs) -> str:
    from magi.engagement import settings as S
    from magi.exec import gateway
    if a.config is None and a.auth is None:
        raise CommandError(f"no file given — usage: {_VPN.usage()}", 400)
    values = {k: save_vpn(ctx.d, up, auth=k == "pod.vpn_auth") for k, up in (("pod.vpn", a.config), ("pod.vpn_auth", a.auth))
              if up is not None}
    deltas = S.change_settings(ctx.d, ctx.store, values, actor=ctx.actor, source=ctx.source, cfg=ctx.cfg())
    if not gateway.follows(ctx.d, S.get_effective(ctx.d, ctx.cfg()).eng.pod):
        when = "it applies when the pod is (re)created"
    elif deltas:
        when = "the pod's gateway changes over to it within seconds"
    else:
        when = ("under the name it had, so the pod's gateway keeps its tunnel and reads the new file once that ends; store it "
                "under another name to change over within seconds")
    return "\n".join([*deltas, f"VPN config saved — {when}"])


_VPN = register(Command("pod vpn", "Store the VPN configuration the pod connects with, and its login file.", VpnArgs, _vpn,
                        label="Set the pod's VPN", after="when the pod is next created, or within seconds where the pod's gateway carries it", undo="pod vpn"))


def _gateway_keep(ctx: Ctx, _a: Args) -> str:
    from magi.exec import gateway
    gateway.keep(ctx.root, lambda why: print(why, file=sys.stderr, flush=True))


register(Command("gateway keep", "Keep the rules file of every engagement whose pod has a gateway in step with its ledger and "
                 "settings, until it is stopped; magi-core runs it.", Args, _gateway_keep, root=True, label="Keep the gateways' rules",
                 requires=lambda ctx: (ctx.source == "cli", "magi-core keeps the gateways' rules by itself")))


class GatewayReportArgs(Args):
    since: str = Opt("", help="only what came after this time, UTC: `09:00`, the last time it was nine, or "
                              "`2026-01-31T09:00:00Z` (default: the whole record)")
    rows: bool = Opt(False, help="print instead the names a pipeline or an install contacted and nobody listed, as the rows "
                                 "to add to the file each goes to")


def _since(text: str, now: datetime) -> float:
    """The time `text` names, a stamp or the last such clock time before `now`, in UTC when it names no zone. 0 for
    none."""
    if not text:
        return 0.0
    if (at := parse_stamp(text)) is None:
        try:
            clock = Clock.fromisoformat(text)
        except ValueError:
            raise CommandError(f"--since takes a time as 09:00 or 2026-01-31T09:00:00Z, got {text!r}", 400) from None
        at = datetime.combine(now.date(), clock, clock.tzinfo or UTC)
        at -= timedelta(days=at > now)
    return at.timestamp()


def _gateway_report(ctx: Ctx, a: GatewayReportArgs) -> str:
    from magi.commands import audit as AU
    from magi.exec import gateway_report as GR
    now = datetime.now(UTC)
    since, at = _since(a.since, now), now.timestamp()
    if not a.rows:
        return GR.report(ctx.store, since, at)
    lines = AU.read_page(ctx.root / AU.AUDIT_FILE, engagement=ctx.ref, action=AU.INSTALL, per_page=sys.maxsize).rows
    installs = [GR.install(ended.timestamp(), x["seconds"], ", ".join(x.get("packages") or x.get("requirements") or ()))
                for x in lines if "seconds" in x and (ended := parse_stamp(x["ts"])) is not None]
    return GR.rows(ctx.store, ctx.cfg(), installs, since, at)


def _gateway_recorded(ctx: Ctx) -> tuple[bool, str]:
    from magi.exec import gateway
    return gateway.recorded(ctx.d), "no gateway recorded anything for this engagement: `pod.gateway` sets one up"


register(Command("gateway report", "List what the pod's gateway refused, or would refuse once it enforces, and which command "
                 "sent it.", GatewayReportArgs, _gateway_report, requires=_gateway_recorded, ledger=False,
                 label="Show the gateway's record", undo=""))


# ---------------------------------------------------------------- lifecycle

class ListArgs(Args):
    """`new`'s list of hosts, a base of its own: beside a field named `list`, no annotation reads the builtin."""
    list: Upload | None = Opt(None, help=f"hosts of scope.in, one host entry each: {LIST_HELP}", cap=HL.LIST_MAX)
    column: str = Opt("", help=COLUMN_HELP)
    list_first: bool = Opt(False, help="the client named the hosts of the list first: they stand at the top of the list "
                                       "of hosts")


class NewArgs(ListArgs):
    slug: str = Pos(help="kebab-case name", metavar="slug", min_length=1)
    work: Work = Opt(..., help="the kind of work: what the engagement is for")
    owner: Owner = Opt(..., help="whose target it is: how careful the harness is with it")
    mode: Mode | None = Opt(None, help="supervised, auto or ctf (default: the owner's default)")
    depth: Depth | None = Opt(None, help="recon (the run looks, starts no handler and makes no target) or testing "
                                         "(default: the kind of work's for the owner, recon for an "
                                         "external surface on a client's or a program's target, else testing)")
    platform: Platform | None = Opt(None, help="report platform (bug-bounty only): generic (default), hackerone, "
                                               "yeswehack or bugcrowd")
    ineligible: list[str] = Opt([], help="finding classes the programme does not pay for (bug-bounty only); repeatable, "
                                         "one per line on the web")
    scope: list[str] = Opt([], help="scope.in entries: 'host 10.0.0.5', 'cidr:10.0.0.0/24' or a bare value (a dotted "
                                    "name is that host only; 'domain x' or '*.x' covers subdomains; 'ad_domain x' an "
                                    "Active Directory domain, the names under it covered and none a target); `first` "
                                    "before one marks what the client named first ('first host 10.0.0.5'); "
                                    "repeatable, one per line on the web")
    network: Literal["docker", "nat", "host"] | None = Opt(None, help="the pod's network: docker (default), nat "
                                                                      "(needs Exegol Pro) or host")
    desktop: bool = Opt(False, help="the pod's desktop (noVNC)")
    brief: str = Opt("", help="brief.md (default: the template)")
    creds: str = Opt("", help="provided credentials, `[type] label:secret` per line (as /cred add)", secret=True)
    vpn: Upload | None = Opt(None, help="VPN config: OpenVPN .ovpn or WireGuard .conf")
    vpn_auth: Upload | None = Opt(None, help="OpenVPN auth file")
    up: bool = Opt(False, help="also create the Exegol container now")


def _new(ctx: Ctx, a: NewArgs) -> str:
    """Create an engagement and fill it in. A refusal after the scaffold removes the directory again. The optional pod
    comes last, and its failure never undoes the engagement."""
    import shutil

    from magi.engagement import settings as S
    for opt, given in (("--platform", a.platform), ("--ineligible", a.ineligible)):
        if given and load_work(a.work).per_finding is None:
            raise CommandError(per_finding_only(opt, a.work), 400)
    try:
        entries = [parse_scope_line(x) for x in a.scope]
    except ValueError as e:
        raise CommandError(str(e), 400) from None
    doc = {"scope": {"in": [*entries]}}
    if a.list_first and not a.list:
        raise CommandError("--list-first marks the hosts of --list: name the list, or write `first` before a scope line", 400)
    listed = _take_list(ctx, doc, a.list, a.column, "in", a.work, first=a.list_first) if a.list else ""
    creds = parse_creds(a.creds)
    work, owner = load_work(a.work), load_owner(a.owner)
    ungated = gateway_unfit(work, a.network) if owner.gateway else ""
    home = owner.directory
    ref = f"{home}/{a.slug}"
    d = scaffold(ctx.root / ref, a.slug, a.work, a.owner, a.mode, scope=doc["scope"]["in"], depth=a.depth,
                 cfg=ctx.cfg())
    try:
        vpn = {k: save_vpn(d, up, auth=k == "vpn_auth") for k, up in (("vpn", a.vpn), ("vpn_auth", a.vpn_auth)) if up}
        with EventStore(d) as st:
            with edit_engagement(d, st, source="operator", actor=ctx.actor, cfg=ctx.cfg(), via=ctx.source) as ed:
                if pod := {**({"network": a.network} if a.network else {}), **({"desktop": True} if a.desktop else {}),
                           **({"gateway": owner.gateway} if owner.gateway and not ungated else {}), **vpn}:
                    ed.doc["pod"] = pod
                if creds:
                    save_provided_creds(d, ed.doc, creds)
            settings = {**({"deliverable.platform": a.platform} if a.platform else {}),
                        **({"roe.ineligible": a.ineligible} if a.ineligible else {})}
            if settings:
                S.change_settings(d, st, settings, actor=ctx.actor, source=ctx.source, cfg=ctx.cfg())
        if a.brief.strip():
            write_private(d / BRIEF_FILE, a.brief.rstrip("\n") + "\n")
        *_, problems = validate_engagement(d, ctx.cfg())
    except BaseException:
        shutil.rmtree(d, ignore_errors=True)
        raise
    ctx.subject, ctx.redirect = ref, Redirect(engagement=(home, a.slug), tab="settings")
    added = scope_added(entries)
    msg = f"created {ref}" + (f" — {added}" if added else "") + (f" — fix: {'; '.join(problems)[:200]}" if problems else "")
    if a.up:
        try:
            if problems:
                raise CommandError("fix engagement.yaml first, then Pod up")
            msg += "; " + (ctx.pods_for(d).up(no_wait=False) if ctx.pods_for else "no pod backend here")
        except (CommandError, EngagementError) as e:
            ctx.incomplete = True
            msg += f"; pod NOT created: {e}"
    return "\n".join(filter(None, (msg, listed, ungated and f"no gateway stands before its pod: {ungated}")))


register(Command("new", "Create an engagement with its scope, its brief and, when asked, its pod.", NewArgs, _new, root=True,
                 label="Create an engagement", undo="delete"))


class ArchiveArgs(Args):
    purge_evidence: bool = Opt(False, help="first remove the pod with its workspace and drop evidence/, attachments/, "
                                          "artifacts/ (the bulk tool output kept whole), gateway/ (what the pod sent and was answered), transcripts/, threads/ and "
                                          "the run logs (coordinator.log, coordinator.out, planner.out, chat.jsonl); the ledger, findings and deliverables stay")


def _archive(ctx: Ctx, a: ArchiveArgs) -> str:
    from magi.commands import lifecycle as L
    dst, note = L.archive(ctx.root, ctx.t, ctx.s, cfg=ctx.cfg(), docker_client=ctx.docker,
                          purge_evidence=a.purge_evidence, wrapper_remove=ctx.wrapper_remove, procs=ctx.procs)
    ctx.redirect = Redirect()
    return f"archived {ctx.ref} → {dst.relative_to(ctx.root)}{note}"


register(Command("archive", "Move the engagement to the archive, where it is read-only, and delete its sessions with the models.",
                 ArchiveArgs, _archive, requires=_idle("archiving"), confirm="confirm", label="Archive the engagement",
                 undo="restore",
                 confirm_for=lambda a: "typed" if a.purge_evidence else "confirm", typed=lambda ctx, _a: ctx.s))


class DeleteArgs(Args):
    remove_pod: bool = Opt(True, help="also remove the pod and its workspace first")


def _delete(ctx: Ctx, a: DeleteArgs) -> str:
    from magi.commands import lifecycle as L
    note = L.delete(ctx.root, ctx.t, ctx.s, cfg=ctx.cfg(), docker_client=ctx.docker, remove_pod=a.remove_pod,
                    wrapper_remove=ctx.wrapper_remove, procs=ctx.procs)
    ctx.redirect = Redirect()
    return f"deleted {ctx.ref}{note}"


register(Command("delete", "Delete the engagement for good: its records, findings and deliverables.", DeleteArgs, _delete,
                 requires=_idle("deleting"), confirm="typed", typed=lambda ctx, _a: ctx.s, label="Delete the engagement"))


class ArchivedArgs(Args):
    name: str = Pos(help="an archived engagement as `magi ls --archived` lists it", metavar="OWNER/SLUG@STAMP", min_length=1,
                    label="Engagement", of="archive")


def _archived_ref(cmd: str, name: str) -> tuple[str, str, str]:
    """The directory, the archived name and the slug of an OWNER/SLUG@STAMP argument, whether or not it exists."""
    t, _, n = name.strip().strip("/").partition("/")
    ref = archive_ref(n)
    if not t or "/" in n or ref is None:
        raise CommandError(f"{cmd} takes OWNER/SLUG@STAMP (see `magi ls --archived`), got {name!r}", 400)
    return t, n, ref[0]


def _restore(ctx: Ctx, a: ArchivedArgs) -> str:
    from magi.commands import lifecycle as L
    t, n, _slug = _archived_ref("restore", a.name)
    dst, note = L.restore(ctx.root, t, n)
    ctx.redirect = Redirect(engagement=(t, dst.name))
    ctx.subject = f"{t}/{dst.name}"
    return f"restored {t}/{n} → {dst.relative_to(ctx.root)}{note}"


register(Command("restore", "Move an archived engagement back; its next run starts fresh sessions.", ArchivedArgs, _restore,
                 root=True, label="Restore the engagement", undo="archive"))


def _delete_archived(ctx: Ctx, a: ArchivedArgs) -> str:
    from magi.commands import lifecycle as L
    t, n, _slug = _archived_ref("delete-archived", a.name)
    ctx.subject = f"{t}/{n}"
    note = L.delete_archived(ctx.root, t, n, cfg=ctx.cfg(), docker_client=ctx.docker, wrapper_remove=ctx.wrapper_remove)
    ctx.redirect = Redirect("/archive")
    return f"deleted {t}/{n}{note}"


register(Command("delete-archived", "Delete an archived engagement for good, and its pod unless a live engagement uses the same.",
                 ArchivedArgs, _delete_archived, confirm="typed", typed=lambda _ctx, a: _archived_ref("delete-archived", a.name)[2],
                 root=True, label="Delete the archived engagement"))
