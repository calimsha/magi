"""The act guard: what a worker's command does at a target, as its tool's row tells it (`exec/extract/acts.py`), held to what
the engagement refuses, to what the target's owner asks and to what the session's row holds
(`docs/architecture/worker-tools.md`, "The act guard"). What exec does in the pod is no act, but for a step that destroys
outside the pod's scratch files (`deleteguard.razed`). What is done where nothing says, as in a line typed into a session,
counts as at a target, but for a deletion or a change that the pod's own shell is given at its prompt (`Shell.own`).
- An act of a kind of step that the engagement refuses is refused, whoever owns the target and whatever was approved, and no
  gate opens. A deletion or a change passes where fixtures registered on the row spell all that it names.
- An act that destroys, stops or floods waits for the operator where the target's owner asks it (`OwnerProfile.asks`), and no
  approval of another step stands for his. The gate of a text whose bulk deletes the delete guard holds names what else of it
  destroys, so this guard leaves that to it.
- Any other act but a flood needs an approval that the row's stage asked (`fixtures.approved`), where the policy does not
  approve its kind by itself (`WorkerContext.needs`) and no item registered on the row spells it as its removal. The guard
  opens no gate for it: only the worker can say what the change is.
Any other act passes, and so does what no row tells (`docs/security.md`, KL-1 and KL-5)."""
from __future__ import annotations

from collections.abc import Mapping
from typing import TYPE_CHECKING, NamedTuple

from magi.engagement.models import is_local_instance_host
from magi.exec.extract import unquote
from magi.exec.extract.acts import Act
from magi.exec.extract.specs import Class
from magi.exec.extract.walk import walk
from magi.state import fixtures as FX
from magi.state import gates as GT
from magi.state.fold.gates import opens

from . import once
from .deleteguard import PLAIN, objects

if TYPE_CHECKING:
    from .calltext import CallText

# The kind of step that each class of act is.
_KINDS: Mapping[Class, str] = {"destroyer": "destructive", "deleter": "destructive", "stopper": "state-change",
                               "changer": "state-change", "flooder": "noise"}
_BACK, _ON, _LEFT = "the exact command and why", "Go on with what does not need it", "say in your hand-back what it leaves untested"
_POD = "What you stop in the pod itself, stop through exec"
# The ask that each class of act which waits is put as, and how a session is told of it.
_ASKS: Mapping[Class, tuple[str, once.Words]] = {
    "destroyer": (GT.DESTROY, once.Words("step that destroys a store or a tree whole", _BACK, f"{_ON}; {PLAIN}", _LEFT)),
    "stopper": (GT.STOP, once.Words("stop of a machine or a service", _BACK, f"{_ON}. {_POD}", _LEFT)),
    "flooder": (GT.FLOOD, once.Words("flood of a target", _BACK, _ON, _LEFT))}
# What an act of each kind that needs an approval is called, and what its request names beside the step.
_STEPS: Mapping[str, tuple[str, str]] = {
    "state-change": ("change", "fixture=<its fx-N> for an object you registered with record_fixture"),
    "destructive": ("deletion", "cleanup=<its id> for an item you recorded with record_cleanup")}


class Reading(NamedTuple):
    """What the guard decides a text by."""
    refused: once.Placed | None = None              # an act of it that the engagement refuses
    bare: once.Placed | None = None                 # an act of it that needs an approval and has none
    asked: tuple[once.Question, ...] = ()           # what it asks of the operator


def read(ctx, text: CallText) -> Reading | None:
    """What the guard decides `text` by, None when it does nothing at a target that is held here."""
    refused: list[Class] = [c for c, kind in _KINDS.items() if ctx.refused({"kind": kind})]
    asks: dict[Class, tuple[str, once.Words]] = {c: ask for c, ask in _ASKS.items() if ask[0] in ctx.asks}
    needs: list[Class] = [c for c, kind in _KINDS.items() if kind in ctx.needs and c not in asks]
    if not (refused or asks or needs) or not (did := once.placed(text, (*refused, *asks, *needs))):
        return None
    for p in did:
        if p.act.kind in refused and (p.act.kind in _ASKS or not (_in_pod(ctx, text, p.act) or _undoes(ctx, p.act))):
            return Reading(refused=p)
    for p in did:
        if p.act.kind in needs and not _covered(ctx, text, p):
            return Reading(bare=p)
    asked: list[once.Question] = []
    for c, ask in asks.items():
        if (held := [p for p in did if p.act.kind == c]) and not (c == "destroyer" and text.bulk):
            asked.append(once.question(
                *ask, [(p.what, p.place) for p in held], statements=list(dict.fromkeys(p.what for p in held)),
                machine=list(dict.fromkeys(p.machine for p in held)), via=list(dict.fromkeys(p.via for p in held if p.via))))
    return Reading(asked=once.read(ctx, asked))


def _in_pod(ctx, text: CallText, a: Act) -> bool:
    """Whether act `a` is the run's own: a line typed at the prompt of the pod's own shell does it, or it reaches local instances
    alone in a work with no other live target. In any other a tunnel may lead from a loopback address to a target."""
    if ctx.remote_targets:
        return a.where is None and text.shell.own()
    return a.where != "remote" and all(map(is_local_instance_host, a.to))


def _covered(ctx, text: CallText, p: once.Placed) -> bool:
    """Whether act `p` needs no approval, or an approval of the row's stage covers it. It needs none in the pod, where it
    undoes what the row registered, and where it stands in a bulk delete or carries one, which the delete guard decides."""
    kind, row, said = _KINDS[p.act.kind], ctx.scope_item or ctx.worker_id, _words(once.say(p.act.said))
    return (not p.act.tool or _in_pod(ctx, text, p.act)              # no tool: what `razed` tells of the pod
            or kind == FX.GATE_KIND and any(said in _words(b.what) or f"`{p.what}`" in b.via for b in text.bulk)
            or _undoes(ctx, p.act, every=True)
            or opens(ctx.role, kind) and GT.recorded(ctx.store, lambda h: FX.approved(ctx.store.state, h, row, kind)))


def _words(statement: str) -> str:
    """The words of `statement`, each between blanks and without its quotes, which the two guards write differently."""
    return f" {' '.join(statement.translate(str.maketrans(';', ' ', '\"\'')).split())} "


def _undoes(ctx, a: Act, *, every: bool = False) -> bool:
    """Whether act `a` removes what the session's row registered: its fixtures, or with `every` any item whose removal is the
    row's own, spell all that it names. What deletes names the objects that its row places; any other act is spelled whole."""
    named = [a.said]
    if _KINDS[a.kind] == FX.GATE_KIND and ":" not in a.tool:         # no statement
        _kind, own, others = objects([w.text for w in walk(a.said).itself.commands[0].words])
        named = [unquote(w) for w in (*own, *(w for w in others if not w.startswith("-") or "=" in w))] if own else named
    return ctx.store.read(lambda st, mp: FX.removes(st, mp, ctx.scope_item or ctx.worker_id, named, undo=every))


def decided(ctx, got: Reading | None) -> once.Ruling:
    """Refuse a text that holds an act the engagement refuses, or one that needs an approval and has none; else what
    `once.decided` rules of what it asks."""
    if got is None or (p := got.refused or got.bare) is None:
        return once.decided(ctx, got and got.asked)
    kind = _KINDS[p.act.kind]
    undone = "registered on your row passes where its `removal`, or the note that record_cleanup gives it, spells what the command names."
    pod = "" if p.act.where is not None else " What you do in the pod itself, do through exec."
    if got.refused:
        own = "" if p.act.kind in _ASKS else f" The removal of a fixture {undone}"
        return once.Ruling(f"{ctx.refused({'kind': kind})} The step it refuses: {p.what} ({p.place}).{own}{pod}")
    step, names = _STEPS[kind]
    said, end = f"refused: {p.what} ({p.place}) is a {step} at a target, and", "Do not reshape it to get past this check."
    if not opens(ctx.role, kind):
        return once.Ruling(f"{said} a {ctx.role} session holds no {kind} gate — hand back {_BACK}. {end}")
    denied = "" if ctx.needs[kind] != "deny" else (
        " The gate policy here denies it, but for a fixture's under `roe.fixtures: own` and one whose `finding` names the high or "
        "critical path it serves, which may wait for the operator.")
    return once.Ruling(f"{said} no approval that your row asked in this stage covers one (rules/core.md §2). Ask first: "
                       f'gate_request(kind="{kind}", next_step=<the exact {step}>), with {names}. One approval serves your whole '
                       f"stage.{denied} The undoing of an item {undone}{pod} {_ON}. {end}")


record = once.record
