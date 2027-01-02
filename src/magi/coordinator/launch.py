"""The decisions of a handler stage's start over one frozen view of facts (`BindingView`): the binding a wake goes on
(`wake_binding`), whether a stuck escalation is owed (`escalation_owed`) and whether the stored session is resumed
(`resume`). docs/architecture/sessions.md (Resume) tells the resume rule and the record a start leaves (`spawn_event`).

`stages.start` builds the view and puts these decisions in their order. Nothing here reads the coordinator or starts
anything."""
from __future__ import annotations

from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from magi.runtime.health import skipped
from magi.state.fold.gates import owed_cleanup
from magi.state.models import BEGINS_STAGE

if TYPE_CHECKING:
    from magi.runtime.base import Usage
    from magi.runtime.context_budget import Line
    from magi.state.listeners import ListenerPurpose
    from magi.state.models import FreshWhy, Producer, ResumedWhy, SetAside, SpawnWhy, StageRead

    from .memory import Launch
    from .owed import Kind
    from .policy import BindingChoice

MAX_HOPS = 2     # the stuck-escalation hops a row takes
# the stages aside that keep their row's state, a finished row's too, and meet none of its brakes, each with how its
# spawn says so
KEEPS: Mapping[SetAside | None, Mapping[str, Any]] = {
    "repair": {"reason": "repair"}, "revise": {"revise": True}, "consolidation": {"reason": "consolidation"},
    "cleanup": {"reason": "cleanup"}}


@dataclass(frozen=True)
class BindingView:
    """The binding-step inputs of one launch, built once per start by `stages._binding_view`."""
    primary: str | None                # the handler's primary binding for the stage class (`policy.primary`)
    unfit: Mapping[str, str]            # bindings whose last full conform failed, with how (`Capacity.unfit`)
    stuck: bool                        # whether the row counts as stuck (`TargetMemoryKept.stuck`)
    stuck_hops: int                    # escalation hops the ledger records of the row (`hops`)
    escalation: tuple[str, ...]         # the handler's stuck-escalation chain (`policy.escalation`)
    session_id: str | None             # the stored session's id (`memory.stored_session`)
    session_binding: str | None        # the binding the stored session ran on
    session_retired: bool              # whether the stored session is retired
    session_usage: Usage               # the stored session's context gauge
    line: Line                         # the handler's retire line (`context_budget.line`)
    # what ended the row's last session for good, None when nothing did (`SessionRef.ended`)
    session_ended: str | None = None
    # the bindings the row's account has passed over: avoided this stage, of a family that refused the row, cooling,
    # or the stored session's when neither the stage class's chain nor the escalation names it
    passed_over: frozenset[str] = frozenset()


def removed(items: Collection[dict], ids: Collection[str]) -> tuple[dict, ...]:
    """The cleanup items `ids` names in `items`, the ledger's, when none of them is owed any more (`owed_cleanup`)."""
    return () if owed_cleanup({"cleanup": items}, ids) else tuple(x for x in items if x.get("id") in ids)


def escalation_owed(view: BindingView) -> bool:
    """Whether a stuck escalation is owed the walk: the row is stuck, has hops left under `MAX_HOPS` and
    the handler names an escalation chain."""
    return bool(view.stuck) and view.stuck_hops < MAX_HOPS and bool(view.escalation)


@dataclass(frozen=True)
class Resumed:
    """The stored session is resumed; `why` is the resume rule's answer (`models.ResumedWhy`)."""
    why: ResumedWhy


@dataclass(frozen=True)
class Fresh:
    """The start opens a fresh session; `why` is the resume rule's answer (`models.FreshWhy`), `note` its detail for the
    log (the binding change, the gauge against the line or the mark, the ending's cause)."""
    why: FreshWhy
    note: str = ""


type Resume = Resumed | Fresh


def resume(view: BindingView, kind: Kind, binding: str) -> Resume:
    """Whether a start on `binding` resumes the stored session. The conditions are asked in this order, and the first
    that holds gives the answer."""
    line, usage, on = view.line, view.session_usage, view.session_binding
    if view.session_retired:
        return Fresh("retired", "session retired")
    if not view.session_id:
        return Fresh("ending", view.session_ended) if view.session_ended else Fresh("first", "no session")
    if binding and on and binding != on:
        return Fresh("binding", f"binding changed {on} -> {binding}")
    if not kind.goes_on:
        if usage.context_used is None or line.line(usage.context_size) is None:
            return Fresh("mark", "the session's context gauge is unknown")
        if line.past(usage):
            return Fresh("mark", f"context {line.working(usage.context_used)} is past {line.mark:.0%} of its line")
        return Resumed("begins")
    if why := line.reached(usage):
        return Fresh("line", why)
    return Resumed("begins" if kind.aside else "course")


def wake_binding(view: BindingView, kind: Kind) -> str | None:
    """The stored session's binding, on which a start that goes on in what is in course runs without a pick. None when
    it begins something, or when the session is not live or the binding not usable for the row: the start then picks."""
    on = view.session_binding
    if (not kind.goes_on or not view.session_id or view.session_retired or on is None
            or on in view.passed_over or skipped(view.unfit.get(on), primary=on == view.primary)):
        return None
    return on


@dataclass(frozen=True)
class Start:
    """The start that `stages.start` decided on a row."""
    launch: Launch
    run: Launch                    # `launch` as the session runs it (`TargetMemory.carry`)
    kind: Kind                     # its row of the step table
    aside: SetAside | None         # the kind of the stage aside it runs: its `kind`'s, or the one in course
    binding: str
    cls: str                       # the stage class of the pick
    session: str | None            # the backend session it resumes; None: it opens a fresh one
    why: SpawnWhy                  # the resume rule's answer, with its detail in `note`
    note: str = ""
    choice: BindingChoice | None = None        # the chain's pick; None: it goes on, on its session's binding
    escalate: bool = False                     # whether a stuck escalation was owed the pick
    avoided: frozenset[str] = frozenset()      # the bindings its stage passes over
    leases: tuple[dict[str, Any], ...] = ()    # what it waited for: its `account.lease` or `listener.alloc` events

    @property
    def said(self) -> str:
        """`note` as the log says it."""
        return f"retire: {self.note}" if self.why == "line" else self.note

    @property
    def begins(self) -> bool:
        """Whether it begins a stage of the row's own, fresh or resumed: its spawn is that stage's marker."""
        return self.aside is None and not self.kind.goes_on

    @property
    def counts(self) -> bool:
        """Whether the run's spawn allowance counts it: a fresh session, or a stage begun in a resumed one."""
        return self.session is None or self.begins

    @property
    def goes_on(self) -> bool:
        """Whether it resumes its session in what is in course. Neither the run's spawn allowance nor the row's brakes
        hold such a start, and its session is told only what is new."""
        return self.session is not None and self.kind.goes_on


def spawn_event(scope_item: str, objective: str, stop_condition: str, *, worker_id: str, binding: str,
                session_id: str | None, set_aside: SetAside | None = None, staged: int | None = None,
                authored: int | None = None, unwritten: bool = False, producer: Producer | None = None,
                why: SpawnWhy | None = None, read: StageRead | None = None, facets: Sequence[str] = (),
                skill: str | None = None, refs: Sequence[str] = (), cleanup: Sequence[str] = (),
                limits: Sequence[Mapping[str, str]] = (), revises: Sequence[Mapping[str, str]] = (), needs_gui: bool = False,
                needs_port: ListenerPurpose | None = None) -> dict[str, Any]:
    """The `handler.spawn` that records a start, fresh or a resume of `session_id`. One that names neither who wrote its
    stage (`authored`), nor that nobody did (`unwritten`), nor a stage aside goes on with the stage in course."""
    if set_aside is not None:
        stage: dict[str, Any] = {"stage": "aside"}
    elif session_id and producer not in BEGINS_STAGE:
        stage = {}
    else:
        stage = {"authored": authored} if authored is not None else {"stage": "unwritten"} if unwritten else {}
    given = {"staged": staged, "producer": producer, "why": why, "read": read, "skill": skill, "needs_port": needs_port}
    lists = {"facets": facets if not session_id or producer in BEGINS_STAGE else (), "refs": refs, "cleanup": cleanup,
             "limits": limits, "revises": revises}
    return {"kind": "handler.spawn", "scope_item": scope_item, "objective": objective, "stop_condition": stop_condition,
            "worker_id": worker_id, "binding": binding, "session_id": session_id, "resume": bool(session_id),
            **KEEPS.get(set_aside, {}), **stage, **{k: v for k, v in given.items() if v is not None},
            **{k: list(v) for k, v in lists.items() if v},
            **({"needs_gui": True} if needs_gui else {})}
