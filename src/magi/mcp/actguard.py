"""The act guard: what a worker's command does at a target, as its tool's row tells it (`exec/extract/acts.py`), held to what
the engagement refuses and to what the target's owner asks (`docs/architecture/worker-tools.md`, "The act guard"). What
exec does in the pod is no act, but for a step that destroys outside the pod's scratch files (`deleteguard.razed`); what is
done where nothing says, as in a line typed into a session, counts as at a target.
- An act of a kind of step that the engagement refuses is refused, whoever owns the target and whatever was approved, and no
  gate opens. A deletion or a change passes where fixtures registered on the row spell all that it names.
- An act that destroys, stops or floods waits for the operator where the target's owner asks it (`OwnerProfile.asks`), and no
  approval of another step stands for his. The gate of a text whose bulk deletes the delete guard holds names what else of it
  destroys, so this guard leaves that to it.
Any other act passes, and so does what no row tells (`docs/security.md`, KL-1 and KL-5)."""
from __future__ import annotations

from collections.abc import Mapping
from typing import TYPE_CHECKING, NamedTuple

from magi.exec.extract import unquote
from magi.exec.extract.acts import Act
from magi.exec.extract.specs import Class
from magi.exec.extract.walk import walk
from magi.state import fixtures as FX
from magi.state import gates as GT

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


class Reading(NamedTuple):
    """What the guard decides a text by."""
    refused: once.Placed | None = None              # an act of it that the engagement refuses
    asked: tuple[once.Question, ...] = ()           # what it asks of the operator


def read(ctx, text: CallText) -> Reading | None:
    """What the guard decides `text` by, None when it does nothing at a target that is refused or asked here."""
    refused: list[Class] = [c for c, kind in _KINDS.items() if ctx.refused({"kind": kind})]
    asks: dict[Class, tuple[str, once.Words]] = {c: ask for c, ask in _ASKS.items() if ask[0] in ctx.asks}
    if not (refused or asks) or not (did := once.placed(text, (*refused, *asks))):
        return None
    if (p := next((p for p in did if p.act.kind in refused and not _registered(ctx, p.act)), None)) is not None:
        return Reading(p)
    asked: list[once.Question] = []
    for c, ask in asks.items():
        if (held := [p for p in did if p.act.kind == c]) and not (c == "destroyer" and text.bulk):
            asked.append(once.question(
                *ask, [(p.what, p.place) for p in held], statements=list(dict.fromkeys(p.what for p in held)),
                machine=list(dict.fromkeys(p.machine for p in held)), via=list(dict.fromkeys(p.via for p in held if p.via))))
    return Reading(asked=once.read(ctx, asked))


def _registered(ctx, a: Act) -> bool:
    """Whether act `a` removes what the session's row registered: a deletion or a change whose fixtures spell all that it
    names. A deletion names the objects that its row places; any other act is spelled whole."""
    if a.kind not in ("deleter", "changer"):
        return False
    named = [a.said]
    if a.kind == "deleter" and ":" not in a.tool:                    # no statement
        _kind, own, others = objects([w.text for w in walk(a.said).itself.commands[0].words])
        named = [unquote(w) for w in (*own, *(w for w in others if not w.startswith("-") or "=" in w))] if own else named
    return ctx.store.read(lambda st, mp: FX.removes(st, mp, ctx.scope_item or ctx.worker_id, named))


def decided(ctx, got: Reading | None) -> once.Ruling:
    """Refuse a text that holds an act the engagement refuses; else what `once.decided` rules of what it asks."""
    if got is None or (p := got.refused) is None:
        return once.decided(ctx, got and got.asked)
    own = "" if p.act.kind in _ASKS else (" The removal of a fixture registered on your row passes where its `removal`, or the note that "
                                          "record_cleanup gives it, spells what the command names.")
    pod = "" if p.act.where is not None else " What you do in the pod itself, do through exec."
    return once.Ruling(f"{ctx.refused({'kind': _KINDS[p.act.kind]})} The step it refuses: {p.what} ({p.place}).{own}{pod}")


record = once.record
