"""Handler stages: which rows start in a pass, what a start comes to, and what the end of its session charges the row.

What a row runs next is decided in `owed.py`, from the ledger at each start. Only a stage that a hand-back, the
planner or the operator named is stored ahead of it.

`start` decides and records nothing. `_record` writes the decided start in one piece, and `compare` opens its session
from that record, so a kill between the two loses no start. A session that was cut gives its start back (`withdraw`)
and leaves the stage in course. One that ended by itself is settled in one write with all it charges (`_ended`). A row
closes without a handler slot (`close_settled`).

docs/architecture/stages.md tells the steps, the checks of a start and the holds, and docs/architecture/tracks.md the
ranking, the places on a host and the account leases."""
from __future__ import annotations

import asyncio
import posixpath
import time
from collections.abc import Callable, Collection, Container, Iterable, Iterator, Mapping, Sequence
from dataclasses import replace
from datetime import UTC, datetime
from functools import partial
from typing import TYPE_CHECKING, Any, Literal

from magi.clock import seconds_since
from magi.engagement.profile import StepKind
from magi.exec.service import POD_FAILURES
from magi.pods import provisioning as PV
from magi.redaction import secret_place
from magi.runtime import context_budget as CB
from magi.runtime.base import Usage
from magi.runtime.ending import (
    LIMIT_CAUSE,
    STOPPED_SUMMARY,
    Ending,
    Limiter,
    WorkResult,
    kept_text,
    limiter_tag,
    outcome,
    provider_cause,
    ran,
    stopped_work,
)
from magi.runtime.request import HandlerPart, Resume, SessionRequest
from magi.runtime.worker_run import new_worker_id
from magi.skills import topics as LT
from magi.state import access as AC
from magi.state import changes as CH
from magi.state import db
from magi.state import dead_ends as DE
from magi.state import facets as FC
from magi.state import findings as F
from magi.state import gate_ask as GA
from magi.state import gates as GT
from magi.state import goals as GL
from magi.state import holds as HD
from magi.state import inbox as IB
from magi.state import kinds as K
from magi.state import leases as LS
from magi.state import lifecycle as LC
from magi.state import listeners as L
from magi.state import obligations as OB
from magi.state import reach as RC
from magi.state import rows as RW
from magi.state import staged as SG
from magi.state import steers as SR
from magi.state import supports as SU
from magi.state import tracks as TR
from magi.state import triggers as TRG
from magi.state.allocation import queue_room, rank
from magi.state.attempts import attempt_ceiling
from magi.state.cve import POC_DIR
from magi.state.fold.coverage import carry_refusal, close_hold, close_verdict
from magi.state.fold.findings import root_cause
from magi.state.fold.handlers import SESSIONS, aside_kind, keeps_state, starts_spent
from magi.state.fold.leases import DERIVED
from magi.state.models import (
    HELPER_ROLES,
    MEMORY_LIST_MAX,
    MEMORY_TEXT_MAX,
    Cause,
    Hold,
    ReviseNote,
    SetAside,
)
from magi.state.runs import INTERRUPTED, WORKING
from magi.state.secret_gate import shown_cred
from magi.state.text import on_lines
from magi.state.views import spawn as SV
from magi.state.views.lease import lease_brief
from magi.state.views.plan import first_read, start_data

from . import admission as AD
from . import directives as DR
from . import driver as DV
from . import gate_kinds as GK
from . import helpers as H
from . import installs as IN
from . import launch as LN
from . import ordering as OR
from . import owed as OW
from . import passes as PS
from . import policy as P
from . import reach as RP
from . import repairs as RE
from . import targets as TG
from . import tracking as TK
from .chain import ChainWalk, PassedOver, carried, fallback_event, passed_over
from .memory import (
    STAGE_STOP,
    Launch,
    TargetMemory,
    class_reason,
    kept_stage,
    starts_again,
)
from .reconcile import HANDLER, REAP, Work, failure

if TYPE_CHECKING:
    from magi.state import EventStore

    from .loop import Coordinator


STALL_STAGES = 3          # a row's own stages in a row with no progress before the `stall` gate holds it
GATE_WAKE_S = 30.0        # how long a row with a decided gate waits for its other gates, so one session reads them together
PORT_LOOK_S = 30.0        # between two looks at the pod while a support is used or a row waits for a port
JOB_CALLS = ("job_start", "job_wait", "job_kill", "reap")     # the recorded calls after which the pod's jobs are others
# the records after which a support has other users, or a port another holder
POD_RECORDS = ("listener.alloc", "handler.return", "helper.return", "coverage.set", "coverage.close", "pipeline.run", "support.end")
PARKED_LEASE_S = 900.0    # how long a parked row keeps its account lease: the life of an emailed OTP or an mfaToken

# It states no cause, since a decision, a steer or an unfinished session may have made the row due.
CONTINUE_PROMPT = "The assignment continues. Pick up where you left off, and call handback when done."

# The handler has no gui tools and keeps its own chain. The screen helper's chain holds the models that see images.
NEEDS_GUI_BRIEF = ("This stage needs a screen (RDP/VNC/kiosk/thick client). You have no gui tools: delegate the screen "
                   "part to spawn_helper(role=\"screen\", surface=\"<the RDP/VNC host>\", task=…) with what it should do and "
                   "report, and work from what it hands back.")


def checked_skill(c: Coordinator, si: str, skill: str | None, refs: Sequence[str] | None,
                  source: str) -> tuple[str | None, list[str]]:
    """`skill` and those of `refs` it can open. An unknown skill goes with all its refs, and each drop is logged once a
    run under `source`, who named it."""
    drop = c.telemetry.log_once

    refs = list(refs or [])
    if not skill:
        if refs:
            drop(f"  {si}: {source} named refs {', '.join(refs)} without a skill — dropped")
        return None, []
    skills = c.rt.skills
    if not skills.has(skill):
        drop(f"  {si}: {source} named unknown skill '{skill}' — dropped")
        return None, []
    unknown = set(skills.opens(skill, refs)[1])
    for r in refs:
        if r in unknown:
            drop(f"  {si}: {source} named unknown ref '{r}' of skill '{skill}' — dropped (its refs: "
                 f"{', '.join(skills.refs(skill)) or 'none'}; no skill of that name either)")
    return skill, [r for r in refs if r not in unknown and r.removesuffix(".md") != skill]


def stage_refs(c: Coordinator, si: str, launch: Launch, aside: SetAside | None) -> list[str]:
    """The references a session of `launch` is given. A repository row gets those of its surface and of its map's
    languages on every stage but a stage aside, even when a hand-back named others."""
    refs = list(launch.refs)
    st = c.store.state
    if aside is None and TR.row_kind(st, si) == TR.REPOSITORY:
        skills = c.rt.skills
        named = set(skills.opens(launch.skill, refs)[0])
        with c.store.borrowed() as (now, mp):
            audit = TR.audit_refs((TR.coverage_row(now, si) or {}).get("track"), RW.languages(now, mp, si))
        for r in audit:
            if not (o := skills.opens(launch.skill, [r])[0]) or o[0] not in named:
                refs.append(r)
    return list(dict.fromkeys(refs))


def handler_row(st: dict, si: str) -> dict:
    return RW.find(st["handlers"], "scope_item", si) or {}


def _binding_view(c: Coordinator, si: str, cls: str, avoided: Collection[str]) -> LN.BindingView:
    """What the binding pick and the resume rule read of row `si`, for a stage of class `cls`."""
    mem = c.memory.m(si)
    session = c.memory.session(si)
    return LN.BindingView(
        primary=P.primary(c.cfg, "handler", cls),
        unfit=c.capacity.unfit(),
        stuck=bool(mem.kept.stuck),
        stuck_hops=sum(h["hop"] == "stuck-escalation" and h.get("scope_item") == si
                       for h in c.store.state.get("hops") or ()),
        escalation=tuple(P.escalation(c.cfg, "handler")),
        session_id=session.id,
        session_binding=session.binding,
        session_retired=session.retired,
        session_usage=Usage(context_used=session.context_used, context_size=session.context_size),
        line=CB.line(c.cfg, "handler", fixed=session.fixed_prompt),
        session_ended=session.ended,
        passed_over=frozenset({*avoided, *P.refused_bindings(c.cfg, c.store.state, si), *c.capacity.cooling_bindings()}
                              | ({session.binding} - {*P.binding_chain(c.cfg, "handler", cls),
                                                      *P.escalation(c.cfg, "handler")} if session.binding else set())),
    )


def start_launch(c: Coordinator, si: str, launch: Launch, asker: HD.Asker) -> bool:
    """Start `launch` on row `si`, or open the ask that holds the row in its place. Whether the start was recorded. With
    neither the row stays as it is and is due again at the next pass."""
    at = c.store.head()
    decided = start(c, si, launch, asker)
    if isinstance(decided, LN.Start):
        if _record(c, si, decided, at):
            compare(c, c.store.state)
            return True
    elif decided is not None:
        GK.hold(c, decided)
    return False


def start(c: Coordinator, si: str, launch: Launch, asker: HD.Asker) -> LN.Start | dict[str, Any] | None:
    """The start `launch` comes to on row `si`, the `gate.open` that holds the row in its place, or None for now. The
    first check that stops it answers, in the order the code has them. Nothing is written to the ledger."""
    if (no := AD.refusal(c, AD.Start(asker, si))) is not None:
        c.telemetry.log_once(f"  {si}: no handler session starts — {no}")
        return None
    assert launch.kind is not None                 # its step's, or the one it was made with
    mem, hrow, kind = c.memory.m(si), handler_row(c.store.state, si), OW.KINDS[launch.kind]
    in_course = kind.goes_on and kind.aside is None
    aside = SR.aside(hrow) if in_course else kind.aside
    course, passed = c.memory.course(si, hrow), PassedOver()
    # the same stage keeps its skill and avoids the bindings its sessions failed on; any other has the whole chain
    if kind.goes_on or starts_again(launch.objective, launch.authored, course):
        passed = passed_over(c.store, si)
        if launch.skill is None:
            launch = replace(launch, skill=c.memory.stage_start(hrow).get("skill"))
    cls = P.row_stage_class(c.cfg, c.store.state, si, launch.skill, class_reason(aside), "handler")
    view = _binding_view(c, si, cls, passed.avoided)
    choice, escalate = None, False
    if (binding := LN.wake_binding(view, kind)) is None:
        escalate = LN.escalation_owed(view)
        walk = handler_walk(c, si, passed, cls)      # a needs_gui stage keeps the handler chain: its screen helper sees images
        if (choice := walk.pick(stuck=escalate)) is None:
            return _no_binding(c, si, passed.cause, walk, cls, stuck=escalate)
        binding = choice.name
    if binding in c.capacity.unavailable():
        return None
    how = LN.resume(view, kind, binding)
    fresh = isinstance(how, LN.Fresh)
    # a stage in course that would need a fresh session gives way to the stage queued after it
    if fresh and in_course and aside is None and (queued := mem.queued) is not None:
        return start(c, si, replace(queued, read=launch.read), asker_of(c, si, queued))
    s = LN.Start(launch, TargetMemory.carry(launch, course) if fresh and in_course else launch, kind, aside, binding,
                 cls, None if fresh else view.session_id, how.why, how.note if fresh else "", choice, escalate,
                 passed.avoided)
    if not s.goes_on:
        if c.spawns_spent():
            c.telemetry.log_once("  the run's spawn allowance is spent: no stage begins and no fresh handler session "
                                 "opens")
            return None
        if (ask := brake(c, si, aside)) is not None:
            return ask
    leases = account_leases(c, si) if aside != "repair" else []      # what the row's own stage waits for is no repair's
    return None if leases is None else replace(s, leases=tuple(leases))


def _record(c: Coordinator, si: str, s: LN.Start, at: CH.Cursor) -> bool:
    """Write start `s`, decided at head `at`, in one decision with all that goes with it. False when the ledger refused
    it, or when a record since `at` touched one of its rows, which leaves the row due."""
    launch, run, aside, binding = s.launch, s.run, s.aside, s.binding
    hrow, resume = handler_row(c.store.state, si), s.session is not None
    gui, purpose = c.memory.needs(si, launch, goes_on=s.kind.goes_on)
    was = c.memory.stage_start(hrow) if s.kind.goes_on and aside is None else {}
    producer = (aside or "course" if not s.begins else "cleanup" if launch.cleanup else
                "again" if starts_again(launch.objective, launch.authored, TargetMemory.course(hrow)) else
                s.kind.producer or _stage_author(c, launch))
    revises = ([n.model_dump() for n in launch.revises] or (c.memory.aside_spawn(si) or {}).get("revises") or ()
               if aside == "revise" else ())
    escalated = s.choice is not None and s.choice.kind == "stuck-escalation"
    superseded = None if resume else c.memory.session(si).id
    worker = (c.store.runs.session_for(s.session) or {}).get("worker_id") if s.session else None
    spawn = LN.spawn_event(
        si, run.objective, run.stop, worker_id=f"worker:{worker or new_worker_id(c.store, 'handler')}", binding=binding,
        session_id=s.session, set_aside=aside,
        staged=run.authored if s.begins and run.authored != hrow.get("authored") else None, authored=run.authored,
        unwritten=s.begins and run.authored is None, producer=producer, why=s.why,
        read=launch.read if s.begins else None, facets=run.facets, skill=launch.skill,
        refs=stage_refs(c, si, launch, aside), cleanup=launch.cleanup or was.get("cleanup") or (),
        limits=launch.limits or was.get("limits") or (), revises=revises, needs_gui=gui, needs_port=purpose)
    done = c.decide([
        *s.leases,
        *(listener_for(c, si, purpose) if purpose and not resume else ()),
        spawn,
        *_hops(c, si, s, escalated=escalated, superseded=superseded),
        *(c.memory.changes(si, TargetMemory.escalated) if escalated or (s.choice and not s.escalate) else ())], at)
    if done is None:                    # refused for its content, so it would be refused again at every pass
        fault(c, si, "harness", "the ledger refused its session's start, for the reason coordinator.log gives")
    if done is None or done.returned:
        return False
    c.memory.resumes += not s.counts
    if superseded is not None:
        _log_dropped(c, si, superseded, f"{s.said or s.why}: a fresh session supersedes it")
    tag = (f" [resume:{s.why}]" if resume
           else f" [fresh:{s.why}{': ' + s.said if s.said else ''}]" if s.why != "first" else "")
    picked = "; ".join(x for x in (s.choice.reason if s.choice else None, P.class_note(c.cfg, "handler", s.cls)) if x)
    c.log(f"→ handler {si} on {binding} ({picked}) <{producer}>" + tag + f": {run.objective[:90]}")
    if gui:
        c.log(f"  {si}: stage needs a screen — the handler on {binding} delegates it to a screen helper")
    if s.escalate and not escalated:
        c.log(f"  {si}: stuck escalation waiting — no binding of {', '.join(P.escalation(c.cfg, 'handler'))} is "
              f"usable now (full, cooling, failed conform or refused); this session runs on {binding}")
    return True


def started(c: Coordinator, st: Mapping[str, Any]) -> set[str]:
    """The rows with a handler started. A start whose session has not opened counts: while its runner is down it keeps
    its slot and its accounts."""
    return {*c.running, *TR.active(st)}


def compare(c: Coordinator, st: dict) -> None:
    """Settle, open or give back each recorded start that nothing runs here, one a kill left included. A start whose
    runner is down stays recorded and waits."""
    for si in TR.active(st):
        if si in c.running or settle(c, si):
            continue
        start, row = c.store.log.scoped(si, ("handler.spawn",)) or {}, TR.coverage_row(st, si) or {}
        if (held := LC.row_held(st, row)) is not None:
            withdraw(c, si, f"the row is held: {held['next_step'][:120]}", cause="operator")
        elif LC.done(row) and not keeps_state(bool(start.get("revise")), start.get("reason")):
            withdraw(c, si, "the row was taken out of work", cause="operator")
        elif (no := AD.refusal(c, AD.Start(asker_of(c, si), si))) is not None:
            withdraw(c, si, str(no))
        elif start["binding"] not in c.capacity.unavailable():
            _open(c, si, start)


def withdraw(c: Coordinator, si: str, why: str, r: WorkResult | None = None, *, cause: Cause = "harness") -> None:
    """Give back row `si`'s start, whose session never opened or was cut: `r` is what it came to, if anything. The stage
    stays in course, and goes on in the same session only when that session was told the stage (`_told`)."""
    at, start = c.store.head(), c.store.log.scoped(si, ("handler.spawn",)) or {}
    ending = Ending.CANCELLED if r is None or r.status is Ending.NOT_STARTED else r.status
    told, sid, evs = _told(c, start), None, list[dict]()
    if not start.get("resume"):
        sid = (c.store.runs.session_for_worker(start["worker_id"].removeprefix("worker:")) or {}).get("session_id") \
            if told else None
    elif ending is Ending.RESUME_FAILED:
        gone = "resume failed: the stored backend session is gone"
        _log_dropped(c, si, start["session_id"], gone)
        c.store.runs.retire(start["session_id"], gone)
        evs.append({"kind": "journal", "category": "session", "scope_item": si,
                    "text": f"resume failed {si}: {why[:200]} — next spawn starts fresh from the ledger"})
    elif not told:
        c.store.runs.retire(start["session_id"], f"never told the stage it was resumed for: {why}")
    with c.memory.drafting(si):
        _taken_over(c, si, start)
        if r is not None and ending is Ending.ERROR:
            evs += _uncharged(c, si, r)
        c.memory.record(si, [
            {"kind": "handler.return", "scope_item": si, "status": "idle", "ending": ending.value,
             "cause": cause if r is None else r.cause, "work_calls": r.work_calls if r is not None else 0,
             **({"session_id": sid} if sid else {})}, *evs, *_leases_back(c, si)], at)
    c.log(f"  {si}: its start is given back — {why}")


def _told(c: Coordinator, start: Mapping[str, Any]) -> bool:
    """Whether the session of recorded `start` knows its stage: from before, on a resume that goes on with it, or
    because its backend took the first prompt."""
    return start.get("why") == "course" and bool(start.get("resume")) or first_read(c.store.log, start) is not None


def _taken_over(c: Coordinator, si: str, start: Mapping[str, Any]) -> None:
    """Drop the stopped session's calls from row `si`'s open memory draft once the fresh session of `start` was told
    them. A session that never opened leaves them for the next."""
    if not start["resume"] and _told(c, start):
        c.memory.m(si).took_over()


def _open(c: Coordinator, si: str, start: Mapping[str, Any]) -> None:
    """Open the session of row `si`'s recorded `start`, its brief composed from what the ledger holds at this moment.
    The steers and decisions in the brief count as told only once the backend took the first prompt."""
    mem, worker, binding = c.memory.m(si), start["worker_id"], start["binding"]
    aside, resume, purpose = aside_kind(start), bool(start["resume"]), start.get("needs_port")
    course = start.get("why") == "course"
    if not resume:
        RP.probe(c, si)
    brief = c.inbox.brief(si, worker, blocks=resume and (course or aside == "revise"), aside=aside is not None)
    inbox = "\n".join(x for x in (brief.text, brief.decisions) if x)
    if not resume:
        extra = carried(_stage_parts(c, si, start, inbox), mem.kept.stopped_work)
    elif course or aside == "revise":
        extra = _resume_brief(c, si, inbox)
    else:
        extra = _stage_brief(c, si, start, inbox)
    if screen := H.screen_brief(c, si):
        extra = f"{extra}\n\n{screen}" if extra else screen
    # which continuation a resumed session is sent (`runtime.prompt`)
    kind = "continue" if course else "revise" if aside == "revise" else "aside" if aside else "stage"
    port = next(iter(L.held(c.store.state, si, purpose)), None) if purpose and not resume else None
    avoided = passed_over(c.store, si).avoided
    note = f"empty turns on {', '.join(sorted(avoided))} this stage: it runs on {binding}" if avoided else None
    part = HandlerPart(spawn=start["seq"], worker_id=worker.removeprefix("worker:"),
                       resume=Resume(session_id=start["session_id"], kind=kind) if resume else None,
                       producer=start.get("producer"), facets=start.get("facets") or (), port=port,
                       first_sent=lambda wid, sent: c.inbox.brief_sent(si, wid, sent, brief),
                       steer_claim=c.inbox.poll(si), no_helper=lambda role: H.refusal(c, si, role),
                       planner_reads=c.planner_reads, gate_answer=lambda gate, wid: c.gate_answer(si, gate, wid),
                       takes_over=lambda wid: earlier_handlers(c, si, wid),
                       takes_jobs=RE.takes(c, si) if aside == "repair" else ((), ()))
    request = SessionRequest(part=part, objective=start["objective"], stop_condition=start["stop_condition"],
                             scope_item=si, skill=start.get("skill"), skill_refs=start.get("refs") or (),
                             assignment_extra=extra, on_event=c.telemetry.sink(f"handler:{si}"))
    c.effects.start(Work(HANDLER + si, lambda: c.run_worker(request, binding, reserved=True, note=note), slot=binding,
                         settle=lambda work: on_handler_ended(c, si, work)))


def _drop_cleanup(c: Coordinator, si: str) -> None:
    """Take out the stage queued for row `si` when it only removes cleanup items and none of them is owed any more."""
    if (queued := c.memory.m(si).queued) is None or not queued.cleanup:
        return
    if named := LN.removed(c.store.state.get("cleanup") or (), queued.cleanup):
        items = ", ".join(f"{x['id']} {x.get('status')}" for x in named)
        c.journal("target", f"cleanup stage on {si} not started: none of its items is owed any more ({items})",
                  scope_item=si)
        c.memory.queue(si, None)


def _no_binding(c: Coordinator, si: str, cause: Cause | None, walk: ChainWalk, cls: str, *,
                stuck: bool) -> dict[str, Any]:
    """The ask of a row whose handler chain has no binding left. When refusals alone spend the chain it is `blocked`,
    else a `fault` for the cause of the ending that spent it, or the harness's when no ending did."""
    refused = P.refused_bindings(c.cfg, c.store.state, si)
    if refused and P.pick_binding(c.cfg, "handler", tried=refused, cls=cls) is None:
        return GK.blocked_gate(si)
    passed = f" ({', '.join(walk.passed_over())} passed over)" if walk.passed_over() else ""
    return GK.fault_gate(si, cause or "harness", f"no binding left in the handler chain{passed}{walk.exhausted(stuck=stuck)}")


def brake(c: Coordinator, si: str, aside: SetAside | None) -> dict[str, Any] | None:
    """The ask of the first limit row `si` reached, None when it reached none. The stages aside in `launch.KEEPS` settle
    work the row already did, so they meet none of the limits."""
    if aside in LN.KEEPS:
        return None
    kept = c.memory.m(si).kept
    with c.store.borrowed() as (st, _):
        tried = attempt_ceiling(st, TR.coverage_row(st, si) or {"scope_item": si})
        grant = st["control"]["per_target_attempt_cap"]
        # the count, its limit (None: it has none), the ask
        table: tuple[tuple[int, int | None, Callable[[], dict[str, Any]]], ...] = (
            (tried.used, tried.cap, lambda: GK.attempt_ceiling_gate(si, tried.used, tried.cap, grant)),
            (kept.fresh_no_progress, P.SPAWN_CAP, lambda: GK.spawn_budget_gate(si, kept.fresh_no_progress, P.SPAWN_CAP)),
            (kept.stall_stages, STALL_STAGES if aside is None else None,
             lambda: GK.stall_gate(si, kept.stall_objectives, STALL_STAGES)))
        return next((ask() for count, limit, ask in table if limit is not None and count >= limit), None)


def asker_of(c: Coordinator, si: str, stage: Launch | None = None) -> HD.Asker:
    """`owed.asker` of row `si` at the ledger's head."""
    with c.store.borrowed() as (st, mp):
        return OW.asker(read_of(c, st, mp), si, c.work.order, stage)


COURSE = Launch(CONTINUE_PROMPT, STAGE_STOP)   # goes on with the stage in course


def due(c: Coordinator, si: str, st: dict, lasting: Collection[Hold]) -> bool:
    """Whether row `si`'s stage in course has a decided gate or another message to read, no session of it runs, and the
    `lasting` holds of the run allow that stage."""
    h = handler_row(st, si)             # tested first, so a row with nothing in course costs no read of the inbox
    aside = SR.aside(h) is not None
    if si in c.running or not h or h.get("status") == "active" or not (aside or SR.in_course(st, si)):
        return False
    with c.store.pinned():
        if not IB.due(c.store.state, c.store, si, lasting, aside):
            return False
    return not lasting or HD.refuses(lasting, asker_of(c, si)) is None


def goes_past(c: Coordinator, si: str, st: dict) -> bool:
    """Whether row `si` goes on although a gate of it is still pending: the oldest decision it has not read is
    `GATE_WAKE_S` old. Until then it waits, so that one session reads the decisions together."""
    if not GT.of(st, si, status=GT.DECIDED) or not due(c, si, st, HD.lasting(st)):
        return False
    h = handler_row(st, si)
    with c.store.pinned():
        told = IB.gates(c.store.state, c.store.projected(GT.HISTORY), si, h.get("worker_id"), SR.aside(h) is not None)
        made = c.store.log.recorded_at([min(at for _, at in told)]) if told else []
    waited = seconds_since(made[0]["ts"]) if made else None
    return waited is not None and waited >= GATE_WAKE_S


def _hops(c: Coordinator, si: str, s: LN.Start, *, escalated: bool, superseded: str | None) -> list[dict]:
    """The hops start `s` records: a session retired at its context line, a stuck escalation, or work that leaves its
    last binding by a fallback pick or because that binding's family refused the row."""
    hops: list[dict] = []
    if superseded is not None and s.why == "line":
        hops.append({"kind": "hop", "hop": "retired", "scope_item": si, "reason": s.note})
    if s.choice is None:
        return hops
    if escalated:
        return [*hops, {"kind": "hop", "hop": "stuck-escalation", "scope_item": si, "binding": s.binding,
                        "reason": c.memory.m(si).kept.stuck or ""}]
    last = c.memory.last_binding(si)
    refused = last in P.refused_bindings(c.cfg, c.store.state, si)
    if last and last != s.binding and (s.choice.kind == "fallback" or refused):
        why = Ending.REFUSAL.value if refused else s.choice.reason
        hops.append(fallback_event("handler", last, s.binding, why, scope_item=si))
    return hops


def _resume_brief(c: Coordinator, si: str, steers: str) -> str:
    """What a session that goes on is told: its unread `steers`, its account lease and its ports, which may have
    changed."""
    return "\n".join(x for x in (steers, *(x.strip() for x in lease_brief(c.store.state, si)), *_port_brief(c, si)) if x)


def _port_brief(c: Coordinator, si: str) -> list[str]:
    """The ports row `si` holds now, for a resumed session of a row that booked one by its number, since such a port may
    have gone back while no session of the row ran (`looked`); no line for any other row."""
    booked = c.store.log.newest(("listener.alloc",), limit=L.RELEASES_READ)
    if not any(e["handler"] == si and not e.get("purpose") for e in booked):
        return []
    held = ", ".join(map(str, L.held(c.store.state, si))) or "none"
    return [f"Listener ports booked for you now: {held}. Book any other again with listener_request before you bind it."]


def _log_dropped(c: Coordinator, si: str, sid: str, why: str) -> None:
    if wid := (c.store.runs.session_for(sid) or {}).get("worker_id"):
        c.log(f"  {si}: dropping session {sid[:16]}… ({why}) — {wid}'s pod work stays for the row's next session")


def _stage_brief(c: Coordinator, si: str, start: Mapping[str, Any], steers: str) -> str:
    """What a resumed session that begins a stage or runs one aside is told besides the stage: above all, what the
    ledger recorded for the row since the session's last turn."""
    begins, facets = aside_kind(start) is None, start.get("facets") or ()
    last = c.store.log.scoped(si, ("handler.return",))       # the session's last turn ended at the row's hand-back
    after = last["seq"] if last else 0
    since = sorted([*c.store.log.tail(after, K.tagged(K.SINCE_ROW), scope_item=si),
                    *c.store.log.tail(after, K.tagged(K.SINCE_GOAL))], key=lambda e: e["seq"])
    counted = (FC.stages_on(e for e in c.store.log.tail(0, FC.STAGE_KINDS, scope_item=si) if e["seq"] < start["seq"])[0]
               if begins and facets else {})
    with c.store.borrowed() as (st, mp):
        ended = SV.ended_lines(st, si) if begins else []
        named = (SV.stage_facet_lines(st, mp, si, facets, counted, planner=c.planner_reads() is None)
                 if begins else [])
        lease = lease_brief(st, si)
        ids = [f["id"] for f in FC.subjects(st, si) if f.get("id")]
    parts = [*ended, *named, *SV.since_lines(since, si, start["worker_id"], ids), *(x.strip() for x in lease),
             *_port_brief(c, si)]
    return "\n\n".join(x for x in (on_lines(parts), _stage_parts(c, si, start, steers)) if x)


def _stage_parts(c: Coordinator, si: str, start: Mapping[str, Any], steers: str) -> str:
    """The parts a session that starts the stage of `start` is told, fresh or resumed. `steers` is what its inbox holds,
    review feedback and shared intel included."""
    st, parts = c.store.state, [SV.stage_limits(start.get("limits") or ()), steers]
    if (start.get("producer") in ("first", "replacement") and P.row_unit(st, c.work, si) == "host"
            and (reach := RP.reach_of(c, si)).state != RC.DIRECT):
        parts.append(P.pivot_form(si, reach))
    if start.get("needs_gui"):
        parts.append(NEEDS_GUI_BRIEF)
    if aside_kind(start) == "consolidation":
        parts.append(consolidation_brief(st, si))
    if held := OR.held(c, si):
        parts.append(OR.ORDER_HELD_BRIEF.format(rows=", ".join(held)))
    return "\n\n".join(x for x in parts if x)


def _stage_author(c: Coordinator, launch: Launch) -> Literal["handback", "planner", "operator"] | None:
    """Who wrote the stage of `launch`, None for a stage no record wrote."""
    # `authored` is the position before the record that wrote the stage
    rec = next(iter(c.store.log.recorded_at([launch.authored + 1])), {}) if launch.authored is not None else {}
    return "handback" if rec.get("kind") == "handler.return" else rec["actor"] if rec else None


def handler_walk(c: Coordinator, si: str, passed: PassedOver, cls: str | None = None) -> ChainWalk:
    """The walk of `si`'s next pick along the handler chain. `cls` defaults to the class of the row's stage in
    course."""
    mem, h = c.memory.m(si), handler_row(c.store.state, si)
    return ChainWalk(c.capacity, "handler", c.apply, scope_item=si, refused=P.refused_bindings(c.cfg, c.store.state, si),
                     avoided=set(passed.avoided), stopped=mem.kept.stopped_work,
                     cls=cls or P.row_stage_class(c.cfg, c.store.state, si, c.memory.stage_start(h).get("skill"),
                                                  class_reason(SR.aside(h)), "handler"))


def earlier_handlers(c: Coordinator, si: str, worker_id: str) -> list[str]:
    """The row's other handler sessions, whose pod work session `worker_id` takes over. They are read from the runtime's
    sessions table, never from a worker's word. One still working is another process's and keeps its work."""
    return [s["worker_id"] for s in c.store.runs.sessions()
            if s["role"] == "handler" and s["scope_item"] == si and s["status"] != WORKING and s["worker_id"] != worker_id]


def row_sessions(c: Coordinator, si: str) -> list[dict]:
    """The sessions of row `si`'s handlers and of their helpers, without its reviewers' or the reporter's."""
    return [s for s in c.store.runs.sessions()
            if s["scope_item"] == si and (s["role"] == "handler" or s["role"] in HELPER_ROLES)]


def ended_sessions(c: Coordinator, si: str) -> list[dict] | None:
    """`row_sessions` once all of them have ended, None while the row's handler is started or one of them runs."""
    mine = row_sessions(c, si)
    at_work = si in c.running or TR.session_runs(c.store.state, si) or any(s["status"] == WORKING for s in mine)
    return None if at_work else mine


def listener_for(c: Coordinator, si: str, purpose: str) -> list[dict]:
    """The `listener.alloc` that books row `si` a callback port, nothing when the row holds one for `purpose` already or
    when no port is free. The handler then runs without one."""
    st = c.store.state
    if L.held(st, si, purpose):
        return []
    published, pools = L.restricted_to(c.pod_as_created), L.pools_from(c.cfg)
    if (port := L.allocate(st, pools, purpose, published, L.released(c.store.log))) is None:
        c.log(f"  {si}: {L.exhausted_text(pools, purpose, published)}; handler runs without one")
        return []
    return [{"kind": "listener.alloc", "port": port, "handler": si, "purpose": purpose}]


def account_leases(c: Coordinator, si: str) -> list[dict[str, Any]] | None:
    """The `account.lease` events row `si` starts with, or the `listener.alloc` events of the ports it waited for; None
    while its wait stands. Only a row that waited for accounts or a port gets any, all it needs at once, so that no
    session starts just to ask again. It never takes a login turn."""
    st = c.store.state
    if (wait := LS.waits(st).get(si)) is None:
        return []
    if wait.kind == "support":
        return None if c.store.read(lambda st, mp: SU.down(st, mp, si)) is not None else []
    if wait.kind != "account":
        return None if LS.unmet(st, si, wait) else [
            {"kind": "listener.alloc", "port": p, "handler": si} for p in wait.ports if p not in L.held(st, si)]
    if wait.accounts > LS.PER_ROW:
        c.telemetry.log_once(f"  {si}: it waited for {wait.accounts} test accounts and a row may hold {LS.PER_ROW}: "
                             "it starts with those")
    need = min(LS.needed(st, si, wait), LS.PER_ROW) - len(LS.held(st, si))
    if need <= 0:
        return []
    if len(free := LS.free_each(st, si)) < need:
        c.telemetry.log_once(f"  {si}: it starts once {need} test account(s) of its host are free")
        return None
    return [{"kind": "account.lease", "cred": x["cred"], "scope_item": si} for x in free[:need]]


def unmet_waits(c: Coordinator) -> list[str]:
    """One line per row whose wait keeps it from starting."""
    with c.store.borrowed() as (st, mp):
        waits = LS.standing_waits(st, SU.kept_back(st, mp))
        return [*(LS.wait_line(st, si, wait) for si, wait in waits.items()),
                *(f"{si} waits for a look at the pod: none since its last scan told whether the path of {su} stood"
                  for r in st["coverage"] if (si := r["scope_item"]) not in waits and si not in c.running
                  and LC.takes_work(st, r) and (su := DV.unlooked(c, si)) is not None)]


def journal_waits(c: Coordinator) -> None:
    """Name the waiting rows in the journal as the run pauses. No ask is open for their wait, so nothing else tells."""
    if lines := unmet_waits(c):
        text = (f"paused with {len(lines)} row(s) waiting: " + " | ".join(lines) + " — each starts by itself once its "
                "accounts, the session or the port it waits for are free, the gate it waits on is decided, its path is up "
                "again, or the pod can be asked")
        c.log(f"  {text}")
        c.journal("run", text)


async def sweep_drains(c: Coordinator) -> None:
    """Take each row off the drains that list it once its handlers and their helpers have ended and the pod runs no job
    of theirs. A terminal session left open holds nothing back (KL-3)."""
    rows: list[str] = []
    owner: dict[str, str] = {}
    for si in LS.drain_ended(c.store.state):
        if (mine := ended_sessions(c, si)) is None:
            continue
        rows.append(si)
        owner |= {s["worker_id"]: si for s in mine}
    if not rows:
        return
    try:
        held = await asyncio.to_thread(c.exec().work_of, *owner) if owner else []        # what runs apart uses no account
    except Exception as e:  # noqa: BLE001 - a pod that cannot be asked takes no row off a drain
        c.log(f"  drain: the pod could not be asked for the pod work of {', '.join(rows)} ({type(e).__name__}: "
              f"{str(e)[:160]}): every drain stays as it is")
        return
    kept: dict[str, list[str]] = {}
    for item, w in held:
        if w in owner and item.startswith("job "):
            kept.setdefault(owner[w], []).append(item)
    for si in rows:
        if si not in kept:
            c.apply_many([{"kind": "account.set", "cred": a["cred"], "drained": [si]}
                          for a in LS.drained_by(c.store.state, si)])
    _tell_kept(c, kept)


def shut(c: Coordinator) -> bool:
    """Whether the window of the rules of engagement is closed and no session is in flight any more."""
    return not (c.running or c.reviewing or c.effects.scouting) and c.roe_hold() is not None


def pod_at(c: Coordinator) -> tuple[int, int, bool]:
    """What a look at the pod follows: the last call that changed its jobs, the last of `POD_RECORDS`, and `shut`."""
    return c.store.runs.last_call(JOB_CALLS), c.store.log.last_position(POD_RECORDS), shut(c)


def look_due(c: Coordinator) -> bool:
    """Whether the pod is looked at now: once after each change of `pod_at`, and every `PORT_LOOK_S` seconds while a
    support is used, its job outlived a kill, or a row waits for a port."""
    at, when = c.looked
    return pod_at(c) != at or time.monotonic() - when >= PORT_LOOK_S and _looked_again(c)


def _looked_again(c: Coordinator) -> bool:
    st = c.store.state
    return (any(w.ports for w in LS.waits(st).values())
            or c.store.read(lambda st, mp: any(SU.users(st, mp, s) for s in SU.standing(st)))
            or any(s["job"] in c.effects.tried for s in st.get(SU.SECTION) or ()))


def look_comes(c: Coordinator) -> bool:
    """Whether a run with nothing else to do waits for a look at the pod: one is due, or the last ones failed, fewer than
    `driver.CUT_TRIES` in a row, and another comes."""
    return look_due(c) or 0 < c.effects.tried.get(REAP, (0, 0.0))[0] < DV.CUT_TRIES and _looked_again(c)


def idle_ports(c: Coordinator) -> dict[int, tuple[str, str]]:
    """Each port that goes back once nothing of the pod listens on it, with the row that holds it and the time of that
    row's last hand-back: no session of the row or of a helper of it is at work, and the row booked the port by its
    number or gave its pod work up."""
    st, over = c.store.state, GT.work_over(c.store.state)
    return {int(x["port"]): (x["handler"], str(handler_row(st, x["handler"]).get("last_handback_ts")))
            for x in st.get("listeners") or ()
            if (not x.get("purpose") or x["handler"] in over) and ended_sessions(c, x["handler"]) is not None}


def looked(c: Coordinator, seen: SU.Look, idle: Mapping[int, tuple[str, str]], at: int, since: int) -> None:
    """Record what a look at the pod that began at position `at` showed, the one before it at `since`: what carries rows
    (`state/supports.py`), with a steer to each session at work that a lost path concerns, the networks that no repair
    brought back, the end of each support whose job is gone while nothing uses it, and the release of each port idle as
    the look began (`idle`, `idle_ports`) that nothing of the pod listens on."""
    with c.store.borrowed() as (was, mp):
        sets = SU.seen(was, mp, seen, lambda w: _row_of(c, w), since)
        steers = RE.lost_steers(started(c, was), mp, was, SU.after(was, sets)) if sets else []
    if sets:
        c.apply_many([*(SU.changed(was, s) for s in sets), *steers])
    RE.let_go(c, at)
    now = idle_ports(c)                               # a session that began since the look may listen on one
    with c.store.borrowed() as (st, mp):
        events = [{"kind": "support.end", "id": s["id"]} for s in SU.standing(st)
                  if s["job"] not in seen.jobs and not SU.users(st, mp, s)]
    events += [{"kind": "listener.release", "port": p} for p, held in idle.items()
               if p not in seen.listening and now.get(p) == held]
    if events:
        c.apply_many(events)


def parted(c: Coordinator, seen: SU.Look | None, *, shut: bool) -> tuple[list[str], list[str]]:
    """(the jobs the harness keeps for the rows that work through them, none with `shut`; those no support keeps and whose
    kill is due), of the supports as `seen` shows them, None: as last recorded. Of `seen` only live jobs end, and never
    the operator's. The reap's thread asks it."""
    with c.store.borrowed() as (st, mp):
        if seen is not None:
            st = SU.after(st, SU.seen(st, mp, seen, lambda w: _row_of(c, w)))
        return [] if shut else SU.shared(st, mp), [
            j for j in SU.unkept(st, mp, shut=shut) if c.effects.due(j, DV.CUT_TRIES, DV.RECUT_S)
            and (seen is None or j in seen.jobs and seen.jobs[j].owner != "operator")]


def _row_of(c: Coordinator, worker: str) -> str | None:
    """The row of the session that pod work of `worker` came from, None for the operator's and the harness's."""
    return (c.store.runs.session_for_worker(worker) or {}).get("scope_item")


def _tell_kept(c: Coordinator, kept: Mapping[str, Sequence[str]]) -> None:
    """Tell the operator, once a run, of each row that only a running job keeps on a drain, and of the rows waiting for
    the accounts it blocks. `kept`: row -> its running jobs."""
    if not kept:
        return
    with c.store.borrowed() as (st, mp):
        waiting = LS.standing_waits(st, SU.kept_back(st, mp))
    for si, items in kept.items():
        accounts = LS.drained_by(st, si)
        if (told := (si, *sorted(x["cred"] for x in accounts))) in c.drain_told:
            continue
        c.drain_told.add(told)
        refs = {x["cred"] for x in accounts}
        lines = [LS.wait_line(st, w, wait) for w, wait in waiting.items()
                 if wait.kind == "account" and refs & {x["cred"] for x in LS.pool(st, w)}]
        text = (f"{si}: its handler sessions have ended and the pod still runs its {', '.join(items)}, so no row is "
                f"leased {', '.join(shown_cred(x)[0] for x in accounts)}, marked exclusive while it ran, until that "
                f"work ends (/cancel {si} ends it)" + ("; " + " | ".join(lines) if lines else ""))
        c.log(f"  {text}")
        c.journal("run", text, scope_item=si)


def _parked(c: Coordinator) -> set[str]:
    """The rows parked on a gate for less than `PARKED_LEASE_S`. They keep their accounts, because another row's login
    would end the challenge (an emailed OTP, an mfaToken) that the parked session has to answer."""
    with c.store.pinned():
        gates = [g for g in GT.of(c.store.state) if GT.parks(g)]
        if not gates:
            return set()
        ts = c.store.projected(GT.HISTORY).opened_ts(GT.identity(g) for g in gates)
        opened = [(g["handler"], ts.get(GT.identity(g))) for g in gates]
    now = datetime.now(UTC)
    return {si for si, ts in opened if (age := seconds_since(ts, now)) is not None and age < PARKED_LEASE_S}


def _leases_back(c: Coordinator, si: str) -> list[dict]:
    return [{"kind": "account.release", "cred": cred, "scope_item": si}
            for cred in LS.holders(c.store.state).get(si, [])]


def release_leases(c: Coordinator) -> None:
    """Give back the account leases of every row that has no live handler and is not parked (`_parked`)."""
    st = c.store.state
    active = set(TR.active(st))
    parked = _parked(c)
    for si in LS.holders(st):
        if si not in c.running and si not in active and si not in parked:
            for ev in _leases_back(c, si):
                c.apply(ev)


def on_handler_ended(c: Coordinator, si: str, work: Work) -> None:
    """Settle `si`'s ended work. A start whose session never opened is given back, but one whose runner is down stands
    and waits for that runner."""
    cut, r = work.task.cancelled(), None
    if not cut and (e := work.task.exception()) is not None:
        c.log(f"← handler {si} crashed: {e}")
        r = failure(si, "handler", c.memory.last_binding(si) or "?", e)
    elif not cut:
        r = work.task.result()
    if r is not None:
        c.unavailable(r)
    if not settle(c, si):
        if r is not None and r.status is Ending.UNAVAILABLE and r.cause == "runner":
            c.log(f"  {si}: its start stands until the runner of {c.memory.last_binding(si)} is back")
            return
        withdraw(c, si, "its session never opened" + (f": {r.error[:200]}" if r is not None and r.error else ""), r,
                 cause=work.cause)


def settle(c: Coordinator, si: str) -> bool:
    """Record what the session of row `si`'s start came to, read from its sessions row whether this process or a killed
    one ran it. False, with nothing recorded, when no session opened."""
    start = c.store.log.scoped(si, ("handler.spawn",)) or {}
    session, r = _session_of(c.store, start)
    if not session:
        return False
    if r is None:
        withdraw(c, si, "the coordinator restarted while its session was open", cause=LIMIT_CAUSE[Limiter.RESTART])
    elif session["status"] == INTERRUPTED:
        withdraw(c, si, "its session was cut" + limiter_tag(r.limiter), r)
    else:
        _ended(c, si, start, r)
    with c.memory.changing(si):         # its drafts become versions before another session of the row can change them
        c.reviews.sweep(si)
    return True


def _session_of(store: EventStore, start: Mapping[str, Any]) -> tuple[Mapping[str, Any], WorkResult | None]:
    """The sessions row of the session `start` opened, empty when it opened none, and what that session came to. That is
    None while it runs, or when its process died before it closed the row."""
    session = store.runs.session_for_worker(start["worker_id"].removeprefix("worker:")) or {}
    return (session, outcome(session)) if ran(session) == start["seq"] else ({}, None)


def returned(store: EventStore, si: str, r: WorkResult, *, aside: bool = False, live_held: bool = False) -> dict[str, Any]:
    """The `handler.return` of row `si`'s session `r`. One that ran a stage `aside` states no verdict and no wait. A
    next stage that needs a live target the scope order holds back (`live_held`) is marked `next_live`."""
    hb = r.handback or {}
    if hb.get("summary"):                       # the hand-back tool held it to its limit and gated it already
        summary = str(hb["summary"])
    else:
        said = (STOPPED_SUMMARY if r.status.stopped
                else f"retired ({r.retire_reason}): " + (kept_text(store, r.last_text, 300) or "")
                if r.status is Ending.RETIRED and not hb else r.last_text)
        summary = kept_text(store, said, None) or str(r.status)
    handed = r.status is Ending.HANDBACK
    ev = {"kind": "handler.return", "scope_item": si, "status": "idle", "drafts": len(hb.get("drafts_pending") or []),
          "guardrail_blocked": r.refused, "summary": summary, "session_id": r.session_id or None,
          "ending": r.status.value, "cause": r.cause, "work_calls": r.work_calls}
    if r.refused and r.binding:
        ev["refused_on"] = r.binding
    if r.notes_untouched:
        ev["notes_untouched"] = True
    if not aside and hb.get("coverage_verdict") in ("clean", "exhausted_budget", "exhausted_transient"):
        ev["coverage_verdict"] = hb["coverage_verdict"]
    if handed and hb.get("blocked_on"):
        ev["blocked_on"] = str(hb["blocked_on"])
        if hb.get("choices"):
            ev["choices"] = list(hb["choices"])
    if handed and not aside and hb.get("waiting_for"):
        ev["waiting_for"], ev["waiting_on"] = hb["waiting_for"], hb.get("waiting_on")
    if (w := r.wrapup) is not None:
        ev["wrapup"] = {"bound": w.bound, "calls": w.calls, "cut": sorted(w.cut), "kept_text": w.kept_text}
    if hb.get("notes"):
        ev["notes"] = str(hb["notes"])
    if hb.get("next_objective"):
        ev["next_objective"] = str(hb["next_objective"])
        ev["next_stop_condition"] = str(hb["next_stop_condition"]) if hb.get("next_stop_condition") else None
        if hb.get("next_skill"):
            ev["next_skill"] = str(hb["next_skill"])
        for k in ("next_refs", "next_cleanup", "next_facets"):
            ev[k] = [str(x) for x in hb.get(k) or () if x]
        ev["next_needs_gui"] = bool(hb.get("next_needs_gui"))
        ev["next_live"] = live_held and bool(hb.get("next_live"))
    return ev


# The note of the guardrail block a hand-back's own report records (a stopped session's is the provider's error text).
REPORTED_REFUSAL = "reported in the hand-back"


def _ended(c: Coordinator, si: str, start: Mapping[str, Any], r: WorkResult) -> None:
    """Record the end `r` of row `si`'s session in one decision with all it charges the row. A hand-back the ledger
    refuses for its content is recorded as an error of the harness's instead (`WorkResult.lost`)."""
    c.log(f"← handler {si} [{r.status}] turns={r.turns} in={r.usage.input_tokens} out={r.usage.output_tokens}"
          + (f" ctx={r.usage.context_used}/{r.usage.context_size}" if r.usage.context_used is not None else "")
          + limiter_tag(r.limiter)
          + (f" retired: {r.retire_reason}" if r.retired else "")
          + (" refusal reported" if r.refused and r.status is Ending.HANDBACK else "")
          + (f" err={r.error[:120]}" if r.error else ""))
    at, h = c.store.head(), handler_row(c.store.state, si)
    for came in (r, r.lost()):
        ev = returned(c.store, si, came, aside=aside_kind(start) is not None, live_held=bool(OR.held(c, si)))
        with c.memory.drafting(si):
            _taken_over(c, si, start)
            done = c.memory.record(si, [ev, *_charges(c, si, start, h, ev, came),
                                        *(() if si in _parked(c) else _leases_back(c, si))], at)
        if done is not None:
            break
    else:
        return
    if done.returned:
        return
    if came.session_id and (over := c.memory.session(si).ended) is not None:
        _log_dropped(c, si, came.session_id, over)


def _charges(c: Coordinator, si: str, start: Mapping[str, Any], h: dict, ev: Mapping[str, Any],
             r: WorkResult) -> list[dict]:
    """The events that the end `r` of row `si`'s session adds to its return `ev`, by its cause. The
    open memory draft changes with them. `h` is the handler row before the return."""
    if r.status.infrastructure:
        return []
    mem, evs = c.memory.m(si), []
    aside = SR.ran_aside(h)
    if r.cause == "work":
        mem.charged()
        if aside == "revise":
            mem.review.answered([ReviseNote(**n) for n in start.get("revises") or ()])
    if r.retired:
        evs.append({"kind": "hop", "hop": "retired", "scope_item": si, "reason": r.retire_reason or r.status.value})
    if mem.progressed(r, h, revision=aside is not None) and aside is None:
        _weigh_stuck(c, si, r)
    if r.status is Ending.HANDBACK:
        evs += _on_handback(c, si, r, aside)
    elif r.status is Ending.PARKED:
        return evs
    elif r.status.stopped:
        evs += _pass_on(c, si, r, note=r.error)
    elif r.status is Ending.RATE_LIMITED:         # temporary and run-wide, unlike a refusal
        evs.append({"kind": "hop", "hop": "rate-limited", "binding": r.binding,
                    "reason": "cooling down (fallback to the next binding)"})
        mem.kept.stopped_work = stopped_work(r.journal) or mem.kept.stopped_work
    elif r.cause != "work":
        evs += _uncharged(c, si, r, ev)
    elif r.status is Ending.RETIRED:
        mem.kept.errors = 0
    else:                                   # error / no_handback; a cancelled or max_turns stop counts the same way
        evs += _errored(c, si, r, aside)
    # a `revise` the session read is answered by a hand-back that names the draft; any other keeps its note
    named = {posixpath.basename(d) for d in (r.handback or {}).get("drafts_pending") or ()}
    for file in c.inbox.answered(si, h["worker_id"]) & named:
        mem.review.drop_revise(file)
    return evs


def _uncharged(c: Coordinator, si: str, r: WorkResult, back: Mapping[str, Any] | None = None) -> list[dict]:
    """The events of an ending that was not the work's doing. A binding that keeps failing is passed over for the stage,
    and the harness's own failures in a row hold the row. `back` is the return, None for a start given back."""
    k, evs = c.memory.m(si).kept, []
    if r.cause in ("provider", "runner"):
        if r.cause == "provider" and r.status is Ending.ERROR and provider_cause(r.status, r.error) is None:
            evs.append({"kind": "journal", "category": "infra", "scope_item": si,
                        "text": f"{si}: an error text no marker recognises, on {r.binding} (the provider's; no "
                                f"cool-down): {r.error or ''}"})
        if r.binding in passed_over(c.store, si, back).avoided:
            evs += _pass_on(c, si, r)
    elif r.cause == "harness":
        k.harness_streak += 1
        if P.retries_spent(k.harness_streak):
            why = f"{r.status}{limiter_tag(r.limiter)}" + (f": {' '.join(r.error.split())[:160]}" if r.error else "")
            evs += _fault_ask(c, si, "harness", f"its sessions ended for the harness's cause {k.harness_streak} times "
                                                f"in a row, the last {why}")
    return evs


def _fault_ask(c: Coordinator, si: str, cause: Cause, why: str) -> list[dict]:
    """The events that open row `si`'s `fault` gate, none when a gate holds the row already."""
    return [] if GT.hold_of(c.store.state, si) is not None else GK.asking(c, GK.fault_gate(si, cause, why), again=True)


def fault(c: Coordinator, si: str, cause: Cause, why: str) -> None:
    """Hold row `si`, finished or not, because its sessions cannot go on. It keeps its pod work, its listeners, its
    stored session and its stage."""
    GK.hold(c, GK.fault_gate(si, cause, why))


def _weigh_stuck(c: Coordinator, si: str, r: WorkResult) -> None:
    """Mark row `si` for escalation when it looks stuck, unless `r` ran on the escalation chain already. The mark goes
    once the row no longer looks stuck."""
    mem = c.memory.m(si)
    why = P.stuck_reason(c.store.state, si, handbacks_without_progress=mem.kept.no_progress)
    esc = P.escalation(c.cfg, "handler")
    mem.kept.stuck = why if why and esc and r.binding not in esc else None
    if mem.kept.stuck:
        c.log(f"  {si} looks stuck ({why}) — next spawn escalates")


def _on_handback(c: Coordinator, si: str, r: WorkResult, aside: SetAside | None) -> list[dict]:
    """What a hand-back records besides its return, which itself writes the next stage it names. One that reports a
    refusal passes its stage on to the next model family, and nothing it names is planned."""
    hb = r.handback or {}
    c.memory.m(si).handed_back(hb, r.binding)
    if r.refused:
        return _pass_on(c, si, replace(r, status=Ending.REFUSAL, journal=[]), note=REPORTED_REFUSAL)
    if aside == "owed":
        return []
    return [*(_consolidated(c, si) if aside == "consolidation" else ()), *_kept_for_live(c, si, hb)]


def _errored(c: Coordinator, si: str, r: WorkResult, aside: SetAside | None) -> list[dict]:
    """Count one more error in a row, and past the row's retries hold the row, unless the stage was a cleanup or a repair,
    which are tried so many times and no more. The stage stays in course."""
    mem = c.memory.m(si)
    mem.kept.errors += 1
    evs = _consolidated(c, si) if aside == "consolidation" else []
    if P.retries_spent(mem.kept.errors) and aside not in ("cleanup", "repair"):
        evs += _fault_ask(c, si, "work", f"its sessions failed {mem.kept.errors} times in a row, the last: "
                                         f"{' '.join((r.error or r.status).split())[:160]}")
    return evs


def _pass_on(c: Coordinator, si: str, r: WorkResult, *, note: str | None = None) -> list[dict]:
    """Move the stage to another binding, because the binding and not the work ended session `r`. A refusal is recorded
    as a guardrail block, which rules out the whole model family for this row: its models share the classifiers."""
    kept = c.memory.m(si).kept
    kept.stopped_work = stopped_work(r.journal) or kept.stopped_work
    if r.status is Ending.REFUSAL:
        return [{"kind": "guardrail.add", "agent": "handler", "model": c.cfg["bindings"][r.binding]["model"],
                 "task_class": "handler assignment", "scope_item": si, "note": kept_text(c.store, note, 200) or ""}]
    c.log(f"  {si}: {r.status} on {r.binding} — the stage starts fresh on the next binding of the chain")
    return []


def _kept_for_live(c: Coordinator, si: str, hb: Mapping[str, Any]) -> list[dict]:
    """Keep the next stage of `hb` for the live target the scope order still holds back, instead of running it here. One
    whose text looks like it holds a secret is dropped, and the journal names the place without the text."""
    objective = hb.get("next_objective")
    if not (objective and hb.get("next_live")) or not (held := OR.held(c, si)):
        return []
    kept, rows = kept_stage(objective, hb.get("next_stop_condition"), hb.get("blocked_on")), ", ".join(held)
    if c.store.secret_gated() and (place := next(filter(None, map(secret_place, (kept.stage, *kept.needs))), None)):
        text = (f"{si}: its next stage needs {rows}, which the scope order holds back — dropped: its text looks like it "
                f"holds a literal secret ({place}), so it is neither kept for that target nor run here")
    elif c.memory.m(si).keep_live(kept):
        text = (f"{si}: its next stage needs {rows}, which the scope order holds back — kept, not run "
                f"here: once the order lifts, that row lists it: {' '.join(objective.split())[:200]}")
    else:
        return []
    return [{"kind": "journal", "category": "target", "scope_item": si, "text": text}]


# The CVE stage names the CVE id as the facet of each attempt, so the per-facet attempt cap bounds the tries.
CVE_SKILL = "cve-research"
CVE_STOP = "every listed CVE exploited or its facet closed"
_CVE_HEAD = "CVE stage for {si}: the cve helper recorded exploit code for these CVEs and no closed facet carries their id yet:\n"
_CVE_STEPS = (
    "\nWork them one at a time, in this order. For each CVE: (1) spawn_helper(role=\"generator\", …) to build the exploit "
    "from a COPY of its quarantine file into builds/<CVE id>/ — never run, edit or build inside loot/pocs/; (2) "
    "gate_request(kind=\"state-change\", build=\"<CVE id>\") — kind=\"destructive\" when the vetting says the PoC "
    "deletes, overwrites, crashes or otherwise irreversibly changes the target — whose next_step quotes the vetting "
    "summary, and follow its reply (rules/core.md §2); (3) once approved, run the built artifact from builds/<CVE id>/ "
    "against {si}, never the quarantine file; (4) record every attempt with record_attempt(facet=\"<CVE id>\", "
    "cve=\"<CVE id>\", …), the facet being the CVE id itself and nothing else: outcome=\"achieved\" when the CVE is "
    "exploited (that closes the facet), "
    "outcome=\"structural\" when the target is not vulnerable (that closes it too), outcome=\"failed\" for a try that "
    "did not get there, with exhausted=true when the operator denies its gate; the per-facet attempt cap closes it "
    "too. The guards on builds/ and on running files are best effort: keep to these steps. Stop when every listed CVE "
    "is exploited or its facet is closed.")


def cve_stage_objective(si: str, found: Sequence[dict[str, str]]) -> str:
    """The CVE stage's objective. The vetting summaries are clipped to keep the text within MEMORY_TEXT_MAX."""
    head, steps = _CVE_HEAD.format(si=si), _CVE_STEPS.format(si=si)
    room = MEMORY_TEXT_MAX - len(head) - len(steps) - 100
    each = room // max(len(found), 1)
    out = []
    for f in found:
        poc = f"{POC_DIR}/{f['id']}/{f['poc']}" if f.get("poc") else "no file fetched"
        fixed = f"- {f['id']} [{f['exploit']}] range: {f['range'][:80]}; poc: {poc}; vetting: "
        vet = " ".join((f.get("vetting") or "none recorded").split())[:max(each - len(fixed) - 1, 40)]
        out.append(fixed + vet)
    return head + on_lines(out) + steps


def cve_stage(c: Coordinator, si: str) -> Launch:
    """The stage that lists every untried CVE of row `si`, read again at each start."""
    with c.store.borrowed() as (st, mp):
        found = read_of(c, st, mp).cves(si)
    skill, refs = _material(c, si, CVE_SKILL, (), "cve stage")
    return Launch(cve_stage_objective(si, found), CVE_STOP, skill=skill, refs=tuple(refs))


FACETS_STAGE_MAX = 12       # the facets of one stage; a lead, or a facet an attempt opened, is a stage alone
FACETS_STOP = "every listed facet closed, said not to apply, or tried with the attempt recorded"


def open_facets(c: Coordinator, st: dict, mp: Mapping, si: str) -> list[dict]:
    """The open facets of row `si` a stage is owed for, in the order the work takes them (`order.facets`)."""
    return FC.in_order(FC.to_work(st, si, mp), FC.ranked(st, planner=c.planner_on and DR.directs("rank", c.cfg)), c.work.order.facets)


def _lead_objective(si: str, f: Mapping[str, Any]) -> str:
    basis = "; ".join(str(b) for b in f.get("basis") or () if b)
    return on_lines([f"Pursue lead {f['id']} on {si}: {f['claim']}", *([f"Site: {f['site']}"] if f.get("site") else []),
                     *([f"Basis: {basis}"] if basis else [])])[:MEMORY_TEXT_MAX]


def _lead_stage(c: Coordinator, si: str, slug: str) -> Launch:
    """The first stage of lead row `si`: its lead, with the skill pages of the lead's topics, or the material of the
    host row's first stage when the topics have none. The page of the service at the lead's site replaces those of its
    own topic where that one asks for it."""
    host, lead = TR.host_of(si), FC.lead_of(c.store.state, {"track": slug})
    own, *others = map(LT.read, FC.lead_topics(c.store.state, lead))
    pages = own.by_service and _served(c, host, lead.get("fix_site") or "") or own.pages
    skill, refs = _material(c, host, *LT.joined((pages, *(t.pages for t in others))), "a lead's topic")
    return Launch(_lead_objective(host, FC.lead_facet(lead)), FACETS_STOP, skill=skill, refs=tuple(refs),
                  facets=(lead["id"],), kind="facets")


def facets_stage(c: Coordinator, si: str) -> Launch | None:
    """The stage for the open facet that comes first in the work's order, None when none is owed a stage. A declared
    facet brings the open ones of its skill and phase along."""
    with c.store.borrowed() as (st, mp):
        ordered = open_facets(c, st, mp, si)
    if not ordered:
        return None
    head = ordered[0]
    if FC.declared(head):
        decl = head.get("decl") or {}
        batch = [f for f in ordered if FC.declared(f) and (f.get("decl") or {}).get("skill") == decl.get("skill")
                 and (f.get("decl") or {}).get("phase") == decl.get("phase")][:FACETS_STAGE_MAX]
        lines = [f"- {f['id']}: {(f.get('decl') or {}).get('title') or f.get('name')}"
                 f"{_subject_words(f)} — {(f.get('decl') or {}).get('do') or ''}".rstrip(" —")
                 + (f" ({said})" if (said := FC.run_words(st, si, f)) else "") for f in batch]
        objective = (f"Settle these open facets of {si} ({decl.get('phase')}), each by recording what its closer takes "
                     "(record_answer, or the attempt, finding or dead end that names it):\n" + on_lines(lines))
        skill = decl.get("skill")
        refs = list(dict.fromkeys(r for f in batch if (r := (f.get("decl") or {}).get("ref"))))
    else:
        batch, skill, refs = [head], None, []
        objective = (_lead_objective(si, head) if FC.is_lead_facet(head)
                     else f"Work facet {head['id']} of {si}: {head.get('name')}")
    skill, refs = _material(c, si, skill, refs, "stage for open facets")
    return Launch(objective[:MEMORY_TEXT_MAX], FACETS_STOP, skill=skill, refs=tuple(refs),
                  facets=tuple(f["id"] for f in batch))


def _subject_words(f: Mapping[str, Any]) -> str:
    """Facet `f`'s subject in parentheses, '' for a facet about the row itself."""
    sub = f.get("subject") or {}
    words = sub.get("label") or sub.get("key")
    return f" ({words})" if words else ""


def owed_launch(si: str, left: list[OB.Owed]) -> Launch:
    """The stage that settles the records `left` of row `si`. It neither replaces nor plans the row's own stage."""
    objective = (f"Settle owed records for {si} before continuing to another stage or closing coverage.\n"
                 "Read the existing evidence and notes first; do not repeat proven exploitation. Record a finding "
                 "for each proven vulnerability, or explain why an achieved facet is not a finding. Complete each "
                 "foothold check still owed; record what it showed or why it does not apply. If a prerequisite "
                 "prevents a check, report it rather than inventing a result.\n"
                 f"{OB.words(left)}\n"
                 "This stage settles records only. The queued objective is preserved; do not plan another stage.")
    return Launch(objective, "every owed record answered in the ledger")


def stage_directed(c: Coordinator) -> bool:
    """Whether the settings let the planner write stages. Only then does a row wait for the planner's reading."""
    return DR.directs("stage", c.cfg)


# what spent a row's stage, in a journal entry's words
SPENT_LAST = "a gate's decision or a steer reached its last stage and the hand-back that followed named no next one"


def own_stage(c: Coordinator, si: str) -> Launch | None:
    """Row `si`'s last own stage begun anew, or its first stage when that one is spent or has nothing left to remove.
    The first stage is one nobody wrote, so no hand-back can spend it."""
    st = c.store.state
    h = handler_row(st, si)
    began = c.memory.stage_start(h, own=True)
    if starts_spent(h) or LN.removed(st.get("cleanup") or (), began.get("cleanup") or ()):
        return first_stage(c, si, worked=True)
    return TargetMemory.own_again(h, began)


def _again_words(c: Coordinator, si: str, kind: StepKind) -> str | None:
    """What the journal says of a start that repeats or replaces row `si`'s own stage, None when the row's last
    hand-back says it already."""
    if kind not in ("again", "retry"):
        return None
    if starts_spent(handler_row(c.store.state, si)):
        return (f"{si} starts on its first stage over what is recorded, without a plan: {SPENT_LAST}, so that stage is "
                "not run again")
    return None if kind == "again" else (
        f"{si} starts again on its last stage without a plan: its last session ended {_last_ending(c, si)} and the "
        "planner staged nothing for the row")


def _last_ending(c: Coordinator, si: str) -> str:
    last = next((s for s in reversed(c.store.runs.sessions()) if s["role"] == "handler" and s["scope_item"] == si),
                None)
    if last is None:
        return "unrecorded"
    return last["status"] + (f" (cut by {last['limiter']})" if last["limiter"] else "")


def carry_held(c: Coordinator) -> None:
    """Carry each verdict that open facets held back, once they are settled and nothing of the row runs or is queued.
    The row then closes under it as under one its hand-back carried."""
    with c.store.borrowed() as (st, mp):
        due = [(r["scope_item"], r["held_verdict"]) for r in st["coverage"]
               if r.get("held_verdict") and r["scope_item"] not in c.running
               and OW.plan_owed(None, handler_row(st, r["scope_item"]))
               and carry_refusal(st, mp, r["scope_item"], r["held_verdict"]) is None]
    for si, verdict in due:
        if c.apply({"kind": "coverage.carry", "scope_item": si, "verdict": verdict}) is not None:
            c.log(f"  {si}: its facets are settled — the {verdict} verdict its last hand-back stated is carried")


def held_words(c: Coordinator) -> list[tuple[str, str]]:
    """Each open, idle row whose facets keep it from closing, with the sentence that says so: facets still open or
    waiting, or nothing but ruled-out ones, which only the operator closes."""
    out = []
    with c.store.borrowed() as (st, mp):
        read = read_of(c, st, mp)
        for r in st["coverage"]:
            si = r["scope_item"]
            if si in c.running or not LC.takes_work(st, r):
                continue
            hold = close_hold(st, mp, si) if r.get("held_verdict") or OW.ended(read, si, c.work.order) else None
            if hold is None:
                continue
            if hold.left:
                verdict = r.get("held_verdict") or r.get("carried_verdict")
                out.append((si, (f"{si} holds {f'its {verdict} verdict' if verdict else 'its exhausted work'} while "
                                 f"{hold.left} are open or waiting: they are answered, attempted or ruled on")))
            elif hold.alone:
                out.append((si, f"{si}: every facet of it that counts is ruled out — the operator closes it (/close)"))
    return out


def close_settled(c: Coordinator) -> None:
    """The close pass: each open row that owes its verdict review or its close, and that no gate holds, takes it without
    a handler slot. A worked row that carries no verdict closes `exhausted_transient`."""
    st = c.store.state
    for e in list(st.get(SG.SECTION) or ()):         # a stage with nothing left to remove must hold no close back
        if e.get("cleanup") and e["scope_item"] not in c.running:
            _drop_cleanup(c, e["scope_item"])
    if any(r.get("held_verdict") for r in st["coverage"]):
        carry_held(c)
    with c.store.borrowed() as (st, mp):
        read, order = read_of(c, st, mp), c.work.order
        due = [(r, s.kind, c.store.projected(SESSIONS).last_carrying(si)) for si, r in read.rows.items()
               # a host's row no session worked has its first stage to begin: it is not read, so a tick costs the worked rows
               if (si in read.handlers or not TR.works_host(r)) and si not in read.gated and LC.takes_work(st, r)
               and (s := OW.ending(read, si, order)) is not None]
        why = {r["scope_item"]: OW.ended(read, r["scope_item"], order) for r, _, _ in due}
        ruled = {r["scope_item"] for r, _, _ in due if FC.ruled_out_alone(st, r["scope_item"], mp)}
    for r, kind, returned in due:
        si, verdict = r["scope_item"], r.get("carried_verdict")
        c.telemetry.log_once(f"  {si}: {why[si]}")
        if kind == "close":         # it names the hand-back whose verdict it judged, so a newer one refuses it
            left = ({} if verdict else {"verdict": "exhausted_transient"} if handler_row(st, si).get("objective") else
                    {"verdict": close_verdict(st, r, None) or ("exhausted_transient" if si in ruled else "clean"),
                     "note": why[si]})
            c.apply({"kind": "coverage.close", "scope_item": si, "returned": returned, **left})
        elif not LC.review_outstanding(r):
            c.log(f"  {si}: its {verdict} verdict waits for its verdict review")
            c.reviews.owe_review(si)


# One revise stage answers every pending note of its row, at most one per draft file. A finished row stays finished.
REVISE_STOP = "every named gap closed and each listed draft updated"


def owing(c: Coordinator) -> list[tuple[dict, OW.Step]]:
    """Each coverage row that owes a step this run can still start as it closes out, with that step."""
    with c.store.borrowed() as (st, mp):
        read, order = read_of(c, st, mp, closes_out=True), c.work.order
        return [(r, s) for si, r in read.rows.items()
                if LC.row_held(st, r) is None and si not in read.gated and not TK.no_handler(c, si, st)
                and (s := OW.step(read, si, order)) is not None]


def reviews_settling(c: Coordinator) -> bool:
    """Whether a review runs or is still to start. One that an author-family gate holds is left out, since close-out
    waits for that gate itself."""
    return bool(c.reviewing or set(c.reviews.owed()) - set(c.reviews.pending_gates()))


def consolidations_owed(c: Coordinator) -> list[str]:
    """The repository rows that owe their consolidation stage, those held or set aside included, for the debrief."""
    st = c.store.state
    return [si for r in st["coverage"] if P.consolidation_owed(st, si := r["scope_item"], c.store.instances)]


def revise_objective(si: str, notes: Sequence[ReviseNote]) -> str:
    """The objective of `si`'s revise stage. A resumed session reads nothing else of the stage, so it also says when to
    stop and how to hand back."""
    files = ", ".join(n.file for n in notes)
    return (f"Revise the finding drafts of {si} that the reviewer returned: {files} (in /workspace/findings/). The "
            "reviewer's gaps:\n" + on_lines(f"- {n.said}" for n in notes)
            + "\nClose each gap with the evidence it asks for, update the listed drafts in place and name them all in "
              "drafts_pending. This stage answers the reviewer and says nothing about the target's coverage: hand back "
              "with coverage_verdict n/a unless you found something new on the target. Stop when every named gap is "
              "closed and each listed draft is updated.")


# A consolidation stage says nothing about the row's coverage and leaves the row's state as it is.
CONSOLIDATION_OBJECTIVE = (
    "Consolidate this repository's accepted findings, listed below with their root cause and preconditions. Compose "
    "them into chains: record each hop with record_chainlink, each of its ends a finding or, with the repository's row as its `host`, "
    "what an attacker would hold in the application, naming in `finding` the accepted finding that makes it, and state the "
    "control that would stop each hop. For each precondition, establish who can create it. Draft each "
    "chain worth reporting as a finding of its own whose draft cites the links it rests on. Re-test each claimed dead "
    "end listed below and confirm it (record_deadend with `confirms`) or refute it (the finding that disproves it, "
    "naming it in `refutes`). For each dead end your brief lists as closed unless a judgement, look among the "
    "findings, the leads, the map facts and the credentials for a record that meets it, and record it with record_met.")
CONSOLIDATION_STOP = "every listed finding composed into a chain or set aside, every listed claim confirmed or refuted"
CONSOLIDATION_REFS = ("authz-mechanism-mapping", "dynamic-verification")


def consolidation_brief(st: dict, si: str) -> str:
    """The accepted findings and the claimed dead ends a consolidation stage of repository row `si` works on."""
    lines = ["Accepted findings (id [severity] title — root cause; preconditions):"]
    lines += [f"- {f['id']} [{f.get('severity')}] {f.get('title')} — {root_cause(f)}; "
              + ("; ".join(f.get("preconditions") or ()) or "no precondition")
              for f in F.repo_findings(st, si) if F.accepted(f)] or ["- none"]
    if claims := DE.shown(st, si, DE.CLAIMED):
        lines += ["Claimed dead ends (id target: objective):", *(f"- {d['id']} {d['target']}: {d['objective']}"
                                                                for d in claims)]
    return on_lines(lines)


def _consolidated(c: Coordinator, si: str) -> list[dict]:
    """Mark the evidence row `si` holds as consolidated, so that only evidence recorded later owes the stage again."""
    return [{"kind": "coverage.set", "scope_item": si,
             "consolidated": P.consolidation_evidence(c.store.state, si, c.store.instances)}]


def consolidation_stage(c: Coordinator, si: str) -> Launch:
    skill, refs = checked_skill(c, si, TR.AUDIT_SKILLS[0], CONSOLIDATION_REFS, "consolidation stage")
    return Launch(CONSOLIDATION_OBJECTIVE, CONSOLIDATION_STOP, skill=skill, refs=tuple(refs))


LANGUAGES_SHOWN = 8                # languages no toolchain lists that one journal entry names, then how many more
LANGUAGE_CHARS = 40                # characters of one of them it keeps


def ask_toolchains(c: Coordinator) -> None:
    """Ask the operator, once per repository and toolchain, for those its map calls for while it has a stage to come.
    One the pod already holds is journaled instead."""
    if not c.work.scout_toolchains:
        return
    st = c.store.state
    repos = [si for r in st["coverage"] if TR.is_repo(st, si := r["scope_item"]) and f"scout:{si}" not in c.workers
             and _stage_to_come(c, st, si)]
    if not repos or (known := _manifest(c)) is None:
        return
    said = c.gate_state.toolchains
    asks: list[tuple[str, PV.ToolSpec, dict]] = []
    for si in repos:
        with c.store.borrowed() as (now, mp):
            called = IN.toolchains(now, mp, si, known)
        _journal_unlisted(c, si, called.unknown)
        asks += [(si, known[tool], ev) for tool in called.ids if (si, tool) not in said
                 and not GA.asked(c.store, ev := GK.toolchain_gate(si, known[tool]))]
    held = _held(c, {spec.id: spec for _, spec, _ in asks}.values()) if asks else set()
    for si, spec, ev in asks:
        if spec.id in held:
            said.add((si, spec.id))
            c.journal("target", f"toolchain {spec.id} is already installed in the pod: the stages of {si} start with "
                                "no install asked for it", scope_item=si)
        else:
            GK.ask(c, ev)


def _stage_to_come(c: Coordinator, st: dict, repo: str) -> bool:
    """Whether a surface of repository `repo`, or the row itself when it has none, takes work, or the repository owes
    its consolidation stage."""
    rows = TR.track_rows(st, repo) or [r for r in (TR.coverage_row(st, repo),) if r]
    return any(LC.takes_work(st, r) for r in rows) or P.consolidation_owed(st, repo, c.store.instances)


def _repository(st: dict, si: str) -> str | None:
    """The repository row `si` is or is an audit surface of, None for any other row."""
    if TR.is_repo(st, si):
        return si
    parent = (TR.coverage_row(st, si) or {}).get("parent")
    return parent if parent and TR.is_repo(st, parent) else None


def waits_for_toolchain(st: dict, si: str) -> bool:
    """Whether a toolchain gate of row `si`'s repository is open, which its handler stages wait for."""
    return (repo := _repository(st, si)) is not None and repo in GK.toolchain_waits(st)


def _manifest(c: Coordinator) -> dict[str, PV.ToolSpec] | None:
    """The tool manifest, read once per run, so an edit is taken at the next run start. None while it cannot be read."""
    if c.gate_state.manifest is None:
        try:
            c.gate_state.manifest = PV.manifest()
        except (OSError, ValueError) as e:
            why = f"the tool manifest cannot be read ({str(e)[:200]}): no toolchain is asked for"
            if why != c.gate_state.manifest_fault:
                c.gate_state.manifest_fault = why
                c.journal("run", f"toolchains: {why}")
    return c.gate_state.manifest


def _held(c: Coordinator, specs: Iterable[PV.ToolSpec]) -> set[str]:
    """The ids of the toolchains `specs` the running pod holds, none when the pod cannot be asked."""
    try:
        return PV.held_in_pod(specs, c.exec().sh)
    except POD_FAILURES as e:
        c.log(f"  toolchains: the pod could not be asked which it holds ({type(e).__name__}: {str(e)[:160]}): each "
              "is asked for")
        return set()


def _journal_unlisted(c: Coordinator, repo: str, names: Sequence[str]) -> None:
    """Journal the languages `names` of `repo`'s map that no toolchain lists, each once a run."""
    told = c.gate_state.unlisted.setdefault(repo, set())
    if not (new := [n for n in names if n not in told]):
        return
    told.update(new)
    shown = ", ".join(n[:LANGUAGE_CHARS] for n in new[:LANGUAGES_SHOWN])
    more = f" and {len(new) - LANGUAGES_SHOWN} more" if len(new) > LANGUAGES_SHOWN else ""
    c.journal("target", f"{repo}: its map names {shown}{more}, which no toolchain of the tool manifest lists: nothing "
                        "is installed for them", scope_item=repo)


def consolidate(c: Coordinator) -> bool:
    """Start the consolidation stages the repositories owe, within the handler cap and the spawn allowance. True while
    one runs or waits for its runner or a toolchain, which close-out waits for."""
    ask_toolchains(c)
    st = c.store.state
    cap = int(st["control"]["max_concurrent_handlers"])
    waiting = bool(GK.toolchain_waits(st))
    for r, s in owing(c):
        if s.kind != "consolidation" or waits_for_toolchain(st, si := r["scope_item"]):
            continue
        if c.spawns_spent():
            break
        if len(started(c, c.store.state)) >= cap:
            return True
        start_step(c, si, s)
        waiting |= GT.hold_of(c.store.state, si) is None
    return waiting


def plan_stages(c: Coordinator, rows: Collection[str] | None = None) -> None:
    """Plan the saved next stage of each idle row, of `rows` alone when given. While no planner directs, a stage the
    planner wrote gives way to the one the row's hand-back named."""
    st = c.store.state
    for e in list(st.get(SG.SECTION) or ()):
        si = e["scope_item"]
        if rows is not None and si not in rows:
            continue
        if SR.since(st) == 0 and (d := SG.default_stage(e)) is not None and d["by"] == SG.PLANNER:
            c.memory.queue(si, Launch.from_entry(d["stage"]))
            c.log(f"  {si}: no planner directs: the stage its hand-back named is its next again")
        elif si in c.running:
            continue
        elif SG.planners(e):
            _plan(c, si, e, source=f"the {e['by']}'s stage", by=e["by"])
        elif SG.handed_back(e):
            _plan(c, si, e, source="the hand-back's stage")


def _plan(c: Coordinator, si: str, e: Mapping[str, Any], *, source: str,
          by: Literal["planner", "coordinator", "operator"] = "coordinator") -> None:
    """Write entry `e` of row `si` back with its skill and references checked. `by` stays the planner's or the
    operator's on a stage of theirs, because it decides who may replace the entry (`fold/stages.py::answer_refusal`)."""
    skill, refs = _material(c, si, e.get("skill"), e.get("refs"), source)
    c.memory.queue(si, replace(Launch.from_entry(e), skill=skill, refs=tuple(refs)), by)
    held = " once the row is released" if GT.hold_of(c.store.state, si) is not None else ""
    c.telemetry.log_once(f"  {si}: {source} is its next{held}: {e['objective'][:90]}")


def allocate(c: Coordinator) -> None:
    """Start what each row runs next, in the ranking's order, while the run has a place and the row's host has one. The
    places are counted before each start, over the starts recorded and the sessions not settled yet."""
    RE.hand_on(c)
    if (read := _allocation_state(c)) is None:
        return
    choices = _choices(c, *read)
    while True:
        st = c.store.state
        live = TR.live_by_host(st, c.running)
        if sum(map(len, live.values())) >= st["control"]["max_concurrent_handlers"] or (x := next(choices, None)) is None:
            return
        si, go = x
        if TR.admits(st, live, si) is None:
            go()


def terms_of(c: Coordinator) -> OW.Terms:
    return OW.Terms(
        directed=c.planner_on and stage_directed(c), by_card=DR.carded("stage", c.cfg, c.eng.mode) is not None,
        removes_cleanup=c.owner.cleanup_at_end == "remove", by_inventory=TG.by_inventory(c))


def read_of(c: Coordinator, st: dict, mp: RW.MapView, *, closes_out: bool = False) -> OW.Read:
    return OW.Read(c.store, st, mp, terms_of(c), datetime.now(UTC), c.began, lambda: DR.stage_cards(c.eng_dir), closes_out,
                   c.looked_from)


def awaiting(c: Coordinator) -> list[str]:
    """The rows that would start but for the planner's reading they wait for. A pass that starts nothing keeps ticking
    for them, so the run does not stop with work left."""
    if not (c.planner_on and stage_directed(c)):
        return []
    with c.store.borrowed() as (st, mp):
        if GL.phase(st) != GL.WORKING:
            return []
        read, starts = read_of(c, st, mp), {x["scope_item"] for x in c.ranking.of(st)[0]}
        return [si for si, r in read.rows.items() if si in starts and si not in c.running and LC.takes_work(st, r)
                and OW.awaited(read, si, c.work.order) is not None and (si not in read.gated or goes_past(c, si, st))]


def read_first(c: Coordinator, rows: Collection[str]) -> bool:
    """Whether one of `rows` that takes work begins nothing before the planner read what left it. A row with no place
    free for it now counts too: it gets one while the planner reads."""
    with c.store.borrowed() as (st, mp):
        read = read_of(c, st, mp)
        return any((r := read.rows.get(si)) is not None and LC.takes_work(st, r)
                   and OW.awaited(read, si, c.work.order) is not None for si in rows)


def running_starts(c: Coordinator) -> dict[str, dict[str, str]]:
    """Each row a handler session of this run works, with what its newest spawn says of the start, for the heartbeat."""
    out: dict[str, dict[str, str]] = {}
    for si in c.running:
        if (SR.handler(c.store.state, si).get("status") == "active"
                and (ev := c.store.log.scoped(si, ("handler.spawn",))) is not None):
            start = start_data(ev, c.store.log)
            out[si] = {k: start[k] for k in ("producer", "why", "read", "cause") if start[k]}
    return out


# a pass that only added observations keeps its ranking
RANKING = PS.Declared(frozenset({*db.SECTIONS, db.GATES, *db.SCALARS, AC.ACCESS, DERIVED}) - db.OBSERVED,
                      aside={db.HOSTS: "a name a host gains after a login on it orders its row at the next record that is no observation"})


class Ranking:
    """The ranking of the state the coordinator read last, `kept` per `queue` flag while nothing in `RANKING` moves. It keeps
    the rights it reads apart, until one of `access.MOVED_BY` did, and the rows a support keeps back (`follow`). `places`
    is the `order.facets` of the run's kind of work."""

    def __init__(self, places: Sequence[FC.FacetPlace]) -> None:
        self.places = places
        self.read: PS.Read | None = None
        self.held: dict[str, dict[str, None]] = {}
        self.held_at: CH.Cursor | None = None
        self.kept_back: dict[str, str] = {}
        self.kept: dict[bool, tuple[list[dict], list[tuple[str, str]]]] = {}

    def moved(self, read: PS.Read, _moved: CH.Changes) -> None:
        self.kept.clear()
        if read.store.changes(self.held_at).touches(AC.MOVED_BY):
            self.held = AC.by_name(read.st, read.mp, AC.held(read.st, read.mp))
        self.held_at = read.at

    def follow(self, read: PS.Read) -> None:
        """Rank `read` from now on. What a support keeps back is asked each time: an observation alone may place a name."""
        self.read = read
        if (now := SU.kept_back(read.st, read.mp)) != self.kept_back:
            self.kept_back = now
            self.kept.clear()

    def of(self, st: dict, *, queue: bool = True) -> tuple[list[dict], list[tuple[str, str]]]:
        """The ranking of `st`, kept only when `st` is the state read last. The result is shared, so the caller must not
        change it."""
        if self.read is None or st is not self.read.st:
            return rank(st, self.held, self.kept_back, queue=queue, places=self.places)
        if (kept := self.kept.get(queue)) is None:
            kept = self.kept[queue] = rank(st, self.held, self.kept_back, queue=queue, leases=self.read.ix, places=self.places)
        return kept


def leased_state(c: Coordinator) -> tuple[dict, LS.Index]:
    """The ledger state and its lease index at one head, since an index answers for its own head's state alone. The
    coordinator's `Ranking` follows this read."""
    with c.steps.reading() as read:
        c.steps.run(RANKING, c.ranking.moved)
        c.ranking.follow(read)
    return read.st, read.ix


def _allocation_state(c: Coordinator) -> tuple[dict, LS.Index] | None:
    """The state an allocation starts from, read after the dead leases went back and the toolchains were asked for. None
    while a hold of the run refuses even what settles a row, or a gate of the coordinator's waits for the operator."""
    release_leases(c)
    if AD.refusal(c, AD.Start(HD.Asker.SETTLING)) is not None:
        return None
    ask_toolchains(c)
    st, ix = leased_state(c)
    return None if P.coordinator_gate_pending(st) else (st, ix)


def _choices(c: Coordinator, st: dict, ix: LS.Index) -> Iterator[tuple[str, Callable[[], None]]]:
    """Each row allocation may start, with the call that starts it: the rows that owe a repair, the open rows by rank, then
    the finished rows that owe a step. The caller makes a start, or skips it, before it asks for the next."""
    for si, s in RE.due(c):
        yield si, partial(start_step, c, si, s)
        st, ix = leased_state(c)
    first, first_ix, room = st, ix, queue_room(st)
    cands, _ = c.ranking.of(st, queue=c.planner_on and (room is None or room > 0))     # no queue while none directs
    gated = OW.GatedRows(st)
    waiting = TK.pending(c)                       # rows that wait for their scout or their surfaces: no handler on them
    held_back = OR.waiting(c, st)                 # scope entries ordered after rows not finished yet
    tried, i = set[str](), 0
    while i < len(cands):
        x = cands[i]
        i += 1
        si = x["scope_item"]
        tried.add(si)
        if _passed_over(c, st, ix, gated, x, waiting, held_back):
            continue
        yield si, partial(_start_next, c, si)
        if si in c.running:                       # the accounts it leased count for the rows after it
            st, ix = leased_state(c)
            gated = OW.GatedRows(st)
        # the planner's queue lapses after so many spawns: the rows not tried yet are ranked again without it
        if room and st["control"]["spawns_used"] - first["control"]["spawns_used"] >= room:
            room = 0
            cands, i = [y for y in rank(first, c.ranking.held, c.ranking.kept_back, queue=False, leases=first_ix, places=c.ranking.places)[0]
                        if y["scope_item"] not in tried], 0
    with c.store.borrowed() as (st, mp):
        now, order = read_of(c, st, mp), c.work.order
        due = [(si, s) for si, r in now.rows.items() if LC.done(r) and (s := OW.step(now, si, order)) is not None]
    for si, s in due:
        if s.kind == "cleanup" or not waits_for_toolchain(c.store.state, si):
            yield si, partial(start_step, c, si, s)


def _passed_over(c: Coordinator, st: dict, ix: LS.Index, gated: Container[str], x: dict, waiting: Collection[str],
                 held_back: Collection[str]) -> bool:
    """Whether candidate `x` starts nothing now. `waiting` holds the rows that wait for a scout or for surfaces,
    `held_back` those the scope order holds, `gated` those with a pending gate a session parks on."""
    si = x["scope_item"]
    return bool(not AD.bound(c, si) or LC.row_held(st, x["row"]) or si in c.running or si in waiting or DV.holds(c, si)
                or TR.host_of(si) in held_back or waits_for_toolchain(st, si) or TK.no_handler(c, si, st)
                or (si in gated and not goes_past(c, si, st)) or LS.start_wait(st, si, c.ranking.kept_back, ix=ix))


def row_cleanup(st: Mapping[str, Any], si: str) -> tuple[dict, ...]:
    """The cleanup items row `si` still owes, without those whose owner is somebody else."""
    return OW.cleanup_by_row(st).get(si, ())


def _start_next(c: Coordinator, si: str) -> None:
    plan_stages(c, (si,))
    _drop_cleanup(c, si)
    with c.store.borrowed() as (st, mp):
        read, order = read_of(c, st, mp), c.work.order
        s = OW.step(read, si, order)
        rec = OW.awaited(read, si, order)
    if s is not None:
        start_step(c, si, s)
    elif rec is not None:
        c.telemetry.log_once(f"  {si}: waits for the planner's reading of #{rec['seq']} ({rec['kind']}) before it starts")


def revise_stage(c: Coordinator, si: str) -> Launch:
    """The stage that answers every note of the row's findings held `revise`. A note the row's memory lost is taken from
    the ledger."""
    with c.store.borrowed() as (st, mp):
        read = read_of(c, st, mp)
        files, lost = set(read.revising), OW.lost_revisions(read, si, c.work.order)
    with c.memory.changing(si) as mem:
        mem.review.keep_revise(files)
        for file, f in lost.items():
            mem.review.note_revise(file, f.get("note") or "the reviewer returned this draft for revision")
    for file, f in lost.items():
        c.log(f"  {si}: {f['id']} ({file}) still waits on its revision — its note is pending again")
    notes = c.memory.m(si).kept.revise_notes
    return Launch(revise_objective(si, notes), REVISE_STOP, revises=tuple(notes))


def cleanup_stage(c: Coordinator, si: str) -> Launch:
    """The row's queued stage when it removes an item still owed, else the one that lists them all."""
    items, queued = row_cleanup(c.store.state, si), c.memory.m(si).queued
    if queued is not None and not {str(x["id"]) for x in items}.isdisjoint(queued.cleanup):
        return queued
    c.telemetry.log_once(f"  {si}: the goals are met — a cleanup stage removes {', '.join(x['id'] for x in items)}")
    return cleanup_launch(si, items)


def start_step(c: Coordinator, si: str, s: OW.Step) -> None:
    make = OW.KINDS[s.kind].launch
    assert make is not None and s.asker is not None     # the close pass takes the others
    words = _again_words(c, si, s.kind)
    if ((launch := make(c, si)) is not None
            and start_launch(c, si, replace(launch, kind=launch.kind or s.kind, read=s.read), s.asker) and words):
        c.journal("target", words, scope_item=si)


CLEANUP_STOP = "each listed item removed, or recorded as left with why"


def cleanup_launch(si: str, items: Sequence[dict]) -> Launch:
    """The stage a settling run derives to remove `items`, what the engagement left on row `si`."""
    lines = on_lines(f"- {x['id']}: {x.get('what', '')}" + (f" at {x['where']}" if x.get("where") else "")
                     + (f" — remove: {x['removal']}" if x.get("removal") else "") for x in items)
    obj = (f"The engagement's goals are met. Remove what the engagement left on {si}, each item as its removal says, "
           f"and record each one as removed, or as left with why (record_cleanup):\n{lines}")
    return Launch(obj, CLEANUP_STOP, cleanup=tuple(x["id"] for x in items))


def _material(c: Coordinator, si: str, skill: str | None, refs: Sequence[str] | None,
              source: str) -> tuple[str | None, list[str]]:
    """The checked skill and references of a new stage. One without a known skill gets those of the row's first stage,
    never the stage before's. References named with an unknown skill are dropped."""
    if skill:
        named, kept = checked_skill(c, si, skill, refs, source)
        if named:
            return named, kept
        refs = ()
    first = first_stage(c, si, worked=True)
    return checked_skill(c, si, first.skill, list(dict.fromkeys((*_beside(c, first, refs or ()), *first.refs)))[:MEMORY_LIST_MAX],
                         source)


def _beside(c: Coordinator, first: Launch, refs: Sequence[str]) -> list[str]:
    """`refs`, named with no skill, as first stage `first` reads them: a bare name is a reference of its skill, else of a
    skill beside that one."""
    skills = c.rt.skills
    unknown = set(skills.opens(first.skill, refs)[1])
    held = {name: f"{s}/{name}" for s in reversed(first.refs) if skills.has(s) for name in skills.refs(s)}
    return [held.get(r.removesuffix(".md"), r) if r in unknown else r for r in refs]


def _served(c: Coordinator, si: str, site: str | None = None) -> list[str]:
    """The pages the harness's tables name for what the map holds of row `si`'s hosts, or of their open ports that a
    lead's `site` names; none for a repository."""
    with c.store.borrowed() as (st, mp):
        if TR.row_kind(st, si) != TR.LIVE:
            return []
        hosts = RW.machine(st, mp, si)
        return list(TRG.pages(si, hosts, TRG.row_facts(hosts, RW.components_of(st, mp, si)),
                              None if site is None else RW.ports_in(si, hosts, site)))


# a host's child row is a lead's, a repository's an audit surface's
_CHILD_STAGE: Mapping[str, Callable[[Coordinator, str, str], Launch]] = {TR.LIVE: _lead_stage,
                                                                         TR.REPOSITORY: TK.first_stage}


def first_stage(c: Coordinator, si: str, *, worked: bool = False) -> Launch:
    """Row `si`'s first stage, one no record wrote. It opens on the pages of what runs on the row, and its unit's own
    material follows them. After a helper session on the row, or when its own sessions `worked` it, the objective is the
    form that builds on what is recorded."""
    st = c.store.state
    if track := (TR.coverage_row(st, si) or {}).get("track"):
        return _CHILD_STAGE[TR.child_kind(track).name](c, si, track)
    unit = P.row_unit(st, c.work, si)
    obj, stop, skill, refs = P.default_objective(
        c.cfg, unit, si, scouted=worked or c.store.runs.helper_count(si) > 0,
        first=c.work.first_stage if unit == "host" and RW.container(si) is None else None)
    skill, refs = checked_skill(c, si, skill, refs, "default objective")
    if pages := _served(c, si):
        own = [skill, *(o.name for o in c.rt.skills.opens(skill, refs)[0])] if skill else []
        skill, refs = LT.joined((pages, own))
    return Launch(obj, stop, skill=skill, refs=tuple(refs))
