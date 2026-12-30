"""The operator's commands on a running worker (`COMMANDS`: steer!, handback, budget, retire) and his words on a
coverage row (`RowWord`: hold, cancel, reopen, defer, prioritise and its clearing). Each is described once: why it does
not apply, what it asks for and what its giver is told. docs/architecture/operator.md (Live commands) tells what each
one does.

All of them are requests for ledger events, `budget` apart: it is a named ask, which the coordinator runs on the
worker's control (`loop.execute_live`).

Why a word does not apply to a row is said of the row without its name (`it is on hold already`), for a page about that
row. A refusal puts the name before it."""
from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from functools import partial
from typing import TYPE_CHECKING, Any

from magi.runtime.control import OPERATOR
from magi.state import gates as GT
from magi.state import interrupts as IR
from magi.state import inventory as IV
from magi.state import lifecycle as LC
from magi.state import rows as RW
from magi.state import tracks
from magi.state.fold.control import SETTINGS

if TYPE_CHECKING:
    from magi.runtime.control import WorkerControl
    from magi.state import EventStore

    from .loop import Coordinator

Row = Mapping[str, Any]
State = dict[str, Any]
Cmd = Mapping[str, Any]


def scope_item(target: str) -> str:
    """The coverage row a target names: a scope item, or its handler's worker key."""
    return target.removeprefix("handler:")


def fan_out(st: State, target: str) -> list[str]:
    """The rows a word on `target` acts on: a container's children, else the row and those of its lead rows that are
    open or set aside. A handler's worker key names its row alone."""
    si = scope_item(target)
    kids = tracks.track_rows(st, si) if si == target else ()
    if kids and tracks.is_container(st, si):
        return [r["scope_item"] for r in kids]
    return [si, *(r["scope_item"] for r in kids if not LC.done(r) or LC.set_aside(r))]


def steer_event(si: str, text: str, *, skill: str | None = None, refs: Sequence[str] = (),
                trigger: str | None = None) -> dict[str, Any]:
    """The steer's event with its skill material. `trigger` is what made the harness record it (`state/triggers.py`),
    None on a steer a person gives."""
    material = {**({"skill": skill} if skill is not None else {}), **({"refs": list(refs)} if refs else {}),
                **({"trigger": trigger} if trigger else {})}
    return {"kind": "steer", "scope_item": si, "text": text, **material}


def record_steer(store: EventStore, si: str, text: str, *, skill: str | None = None, refs: Sequence[str] = ()) -> str:
    """Record the operator's typed steer on row `si` (`steer_event`): its ledger line."""
    return store.apply_many([steer_event(si, text, skill=skill, refs=refs)], actor="operator").deltas[0]


# ---------------------------------------------------------------- refusals of more than one command

def not_a_row(si: str) -> str:
    return f"{si} is not a scope item"


def _no_session(target: str, workers: Iterable[str]) -> str:
    return f"{target} has no running session (workers: {', '.join(workers) or '-'})"


def read_in_parts(store: EventStore, si: str) -> str | None:
    """Why row `si` takes no steer, when several scouts read its hosts in parts: a steer is for none of them. None for
    any other row."""
    if RW.container_kind(store.state, si) is None or store.projected(SETTINGS).admission() != IV.BY_INVENTORY:
        return None
    return "it is read in parts by several scouts, which no steer reaches: give a standing order for it, or add a lead"


def on_no_row(si: str, refused: Sequence[tuple[str, str]]) -> str:
    """Why none of the rows a command naming `si` acts on takes it: its own reason, else those of the rows it stands
    for."""
    by: dict[str, list[str]] = {}
    for t, why in refused:
        if t == si:
            return why
        by.setdefault(why, []).append(t)
    return "; ".join(f"{', '.join(ts) if len(by) > 1 else 'each of its rows'}: {why}" for why, ts in by.items())


# ---------------------------------------------------------------- on a running worker

def _always(cmd: Cmd) -> str:
    return ""


@dataclass(frozen=True)
class WorkerCommand:
    """A live command on a running worker: a request for the event it `asks` for or, with none, a named ask, whose `act`
    the coordinator runs on the worker's control."""
    name: str
    asks: Callable[[str, Cmd], dict[str, Any]] | None = None
    act: Callable[[WorkerControl, Cmd], tuple[bool, str]] | None = None   # (taken, what it did)
    live_refusal: Callable[[Cmd], str] = _always   # why the coordinator does not `act`
    fans_out: bool = True                          # naming a container passes it on to each child row
    names_row: bool = False                        # the target must be a coverage row
    queued: Callable[[str], str] | None = None     # recorded on its row first: with no running session it waits there
                                                   # and this is submit's reply

    def refusal(self, target: str, row: Row | None, running: bool, workers: Iterable[str]) -> str:
        """Why `submit` does not take it, '' when it does. `running`: whether the target's worker runs. `workers`: those
        the heartbeat names."""
        if self.names_row and row is None:
            return f"{not_a_row(scope_item(target))} (/cancel stops other workers)"
        if not running and (row is None or self.queued is None):
            return _no_session(target, workers)
        return ""


def _amount(cmd: Cmd) -> int:
    return int(cmd.get("add") or 0)


def _budget(ctl: WorkerControl, cmd: Cmd) -> tuple[bool, str]:
    n = _amount(cmd)
    new = ctl.extend_budget(n)
    return not ctl.done, f"tool budget +{n}" + (f" (now {new})" if new is not None else " (the session has no tool budget)"
                                                if ctl.status().get("running") else " (applied when the session starts)")


def _end(how: str, default: str) -> Callable[[str, Cmd], dict[str, Any]]:
    """The `handler.end` a session's command asks for: `how`, with the operator's note as its reason (`default`
    without one)."""
    return lambda si, cmd: {"kind": "handler.end", "scope_item": si, "how": how,
                            "reason": str(cmd.get("note") or default)[:300]}


STEER = WorkerCommand(
    "steer!", names_row=True,
    asks=lambda si, cmd: steer_event(si, str(cmd["text"]), skill=cmd.get("skill"), refs=cmd.get("refs") or ())
    | {"interrupt": True},
    queued=lambda si: f"steer recorded — {si} has no running session: delivered at its next turn or resume")
HANDBACK = WorkerCommand("handback", names_row=True,
                         asks=_end("wrap_up", "the operator asks for your hand-back now"))
BUDGET = WorkerCommand(
    "budget", act=_budget, fans_out=False,
    live_refusal=lambda cmd: "" if _amount(cmd) > 0 else "no positive amount")
RETIRE = WorkerCommand("retire", names_row=True, asks=_end("retire", "retired by the operator"))


# the commands a running session of a row takes: bound to that session when one runs (`commands.command_event`), and
# a card of one to the session it was checked against (`commands/cards.py::check_proposal`)
ON_SESSION = frozenset({"steer!", "handback", "budget", "retire", "cancel"})


COMMANDS: dict[str, WorkerCommand] = {c.name: c for c in (STEER, HANDBACK, BUDGET, RETIRE)}


# ---------------------------------------------------------------- on a coverage row

@dataclass(frozen=True)
class RowWord:
    """A word of the operator's on a coverage row: why it does not apply there ('' when it does), and the events it asks
    for. On a row with child rows it acts on those that `fan_out` names."""
    name: str
    refusal: Callable[[State, Row], str]
    events: Callable[[State, Row], list[dict[str, Any]]]

    def targets(self, st: State) -> dict[str, str]:
        """Each row with why the word is not offered there, '' when one of the rows it acts on takes it."""
        rows = {r["scope_item"]: r for r in st["coverage"]}
        why = {si: self.refusal(st, r) for si, r in rows.items()}
        return {si: "" if any(not why[t] for t in on) else on_no_row(si, [(t, why[t]) for t in on])
                for si in rows for on in (fan_out(st, si),)}


def _hold_no(st: State, row: Row) -> str:
    if LC.done(row):
        return f"it {LC.shut(row)}"
    held = LC.row_held(st, row)
    return "it is on hold already" if held and GT.holds_host(held) else ""


def _cancel_no(st: State, row: Row) -> str:
    if LC.done(row):
        return f"it {LC.shut(row)}"
    if not any(h["scope_item"] == row["scope_item"] for h in st["handlers"]):
        return "no session has worked it: there is nothing to end"
    return "its session is cancelled already" if GT.ends_work(st, row["scope_item"]) else ""


def _reopen_no(st: State, row: Row) -> str:
    return "it is open and nothing holds it" if LC.takes_work(st, row) else ""


def _defer_no(st: State, row: Row) -> str:
    return "" if LC.row_held(st, row) or not LC.set_aside(row) else "it is set aside already"


def _prioritise_no(st: State, row: Row) -> str:
    return f"it {LC.shut(row)}" if LC.done(row) else "it is prioritised already" if LC.prioritised(row) else ""


def _unprioritise_no(st: State, row: Row) -> str:
    return "" if LC.prioritised(row) else "it is not prioritised"


def _hold_events(st: State, row: Row, *, ends_work: bool = False) -> list[dict[str, Any]]:
    """The operator's hold (`gates.hold_gate`), in place of the one that holds the row already."""
    si, held = row["scope_item"], LC.row_held(st, row)
    end = [{"kind": "gate.close", "scope_item": si, "next_step": held["next_step"]}] if held else []
    return [*end, GT.hold_gate(si, ends_work=ends_work)]


def _answer(held: Row, option: str) -> dict[str, Any]:
    """The operator's decision of `held`, the gate that holds a row, by one of its two options."""
    return {"kind": "gate.decide", "scope_item": held["handler"], "next_step": held["next_step"], "choice": option,
            "status": "approved" if option == GT.GO_ON else "denied"}


def _reopen_events(st: State, row: Row) -> list[dict[str, Any]]:
    if (held := LC.row_held(st, row)) is not None:
        return [_answer(held, GT.GO_ON)]
    return [LC.reopen_event(row["scope_item"], "reopened by the operator", facets=True)]


def _defer_events(st: State, row: Row) -> list[dict[str, Any]]:
    if (held := LC.row_held(st, row)) is not None:
        return [_answer(held, GT.SET_ASIDE)]
    si = row["scope_item"]
    return [LC.keep_closed_event(si) if LC.done(row) else LC.defer_event(si, "deferred by the operator")]


HOLD = RowWord("hold", _hold_no, _hold_events)
CANCEL = RowWord("cancel", _cancel_no, partial(_hold_events, ends_work=True))
REOPEN = RowWord("reopen", _reopen_no, _reopen_events)
DEFER = RowWord("defer", _defer_no, _defer_events)
PRIORITISE = RowWord("prioritise", _prioritise_no, lambda st, row: [LC.prioritise_event(row["scope_item"], True)])
UNPRIORITISE = RowWord("prioritise-clear", _unprioritise_no, lambda st, row: [LC.prioritise_event(row["scope_item"], False)])


# ---------------------------------------------------------------- the beat's interrupt

def interrupt_sessions(c: Coordinator) -> None:
    """Retire or interrupt each running handler session that has an unread urgent record. The record counts as read only
    once the control took it; one it does not take now is left for a later beat."""
    with c.store.pinned():                         # every session's read at one head, before a control acts on one
        read = [(key, ctl, c.inbox.urgent(si)) for key, ctl in c.controls.items()
                if (si := key.removeprefix("handler:")) != key and not ctl.done]
    for key, ctl, u in read:
        if u is None:
            continue
        by = IR.PLANNER if u.by == IR.PLANNER else OPERATOR
        if u.how == "retire":
            taken = ctl.retire(u.reason, by=by)
            u.settle(taken)
        else:
            taken = ctl.interrupt(u.text, "handback" if u.how == "handback" else "steer", by=by, settle=u.settle)
        if taken:
            c.log(f"  {by}: {u.how} {key}: {u.reason}")
