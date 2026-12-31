"""The act guard: what a worker's command does at a target, as its tool's row tells it (`exec/extract/acts.py`), held to what
the engagement refuses, to the accounts its client reserves and to what the target's owner asks
(`docs/architecture/worker-tools.md`, "The act guard"). What exec does in the pod is no act, but for a step that destroys
outside the pod's scratch files (`deleteguard.razed`). What is done where nothing says, as in a line typed into a session,
counts as at a target. What is the run's own (`_own`) is held to nothing.
- An act of a kind of step that the engagement refuses is refused, whoever owns the target and whatever was approved, and no
  gate opens. A deletion or a change passes where fixtures registered on the row spell all that it names.
- An act on an account that the client reserves is refused so too, by the names the command shows (`acts.Act.on`), read as those
  of a login are (`access.reserved`): with no realm it is a host's own only where the row says that the tool acts on those.
- Any other act waits where the target's owner asks it (`OwnerProfile.asks`). One that destroys, stops or floods waits for the
  operator each time, and no approval of another step stands for his. A change or the deletion of one object needs an approval that
  the row's stage asked, or that of the build whose files show it (`fixtures.approved`), where the policy does not approve its kind
  by itself (`WorkerContext.on_change`) and no item registered on the row spells it as its removal. The guard opens no gate for it:
  only the worker can say what the change is.
- A text whose bulk deletes the delete guard holds meets that question alone: its gate names what else of the text destroys or
  deletes.
Any other act passes, and so does what no row tells (`docs/security.md`, KL-1 and KL-5)."""
from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from typing import TYPE_CHECKING, Any, NamedTuple

from magi.engagement.models import is_local_instance_host
from magi.exec.extract import unquote
from magi.exec.extract.acts import Act
from magi.exec.extract.specs import Class
from magi.exec.extract.walk import walk
from magi.state import access as AC
from magi.state import fixtures as FX
from magi.state import gates as GT
from magi.state.fold.gates import opens

from . import once
from .deleteguard import PLAIN, objects
from .loginguard import FINAL
from .logins import who

if TYPE_CHECKING:
    from .calltext import CallText

# Each class of act: the kind of step it is, and what the target's owner calls it (`OwnerProfile.asks`).
_KINDS: Mapping[Class, tuple[str, str]] = {
    "destroyer": (FX.GATE_KIND, GT.DESTROY), "stopper": ("state-change", GT.STOP), "flooder": ("noise", GT.FLOOD),
    "deleter": (FX.GATE_KIND, "delete"), "changer": ("state-change", "change")}
_BACK, _ON, _LEFT = "the exact command and why", "Go on with what does not need it", "say in your hand-back what it leaves untested"
_POD = "What you stop in the pod itself, stop through exec"
# Those that wait for the operator each time, and how a session is told of one.
_ONCE: Mapping[Class, once.Words] = {
    "destroyer": once.Words("step that destroys a store or a tree whole", _BACK, f"{_ON}; {PLAIN}", _LEFT),
    "stopper": once.Words("stop of a machine or a service", _BACK, f"{_ON}. {_POD}", _LEFT),
    "flooder": once.Words("flood of a target", _BACK, _ON, _LEFT)}
# Those that an approval of the row's stage covers: what one is called, and what one that names an item serves.
_STEPS: Mapping[Class, tuple[str, str]] = {
    "changer": ("change", "one with fixture=<its fx-N>, for an object you registered with record_fixture, does so while you owe it"),
    "deleter": ("deletion", "one with cleanup=<its id>, for an item you recorded with record_cleanup, serves that item's removal alone")}


class Reading(NamedTuple):
    """What the guard decides a text by."""
    refused: once.Placed | None = None              # an act of it that is refused for good
    reserved: str = ""                              # the entry of `roe.reserved_accounts` that refuses it; "": `roe.refused` does
    bare: once.Placed | None = None                 # an act of it that needs an approval and has none
    asked: tuple[once.Question, ...] = ()           # what it asks of the operator


def read(ctx, text: CallText) -> Reading | None:
    """What the guard decides `text` by, None when it does nothing at a target that is held here."""
    refused: list[Class] = [c for c, (kind, _key) in _KINDS.items() if ctx.refused({"kind": kind})]
    asks: list[Class] = [c for c, (_kind, key) in _KINDS.items() if key in ctx.asks]
    kept = ctx.roe.reserved_accounts if ctx.roe is not None else ()
    held: tuple[Class, ...] = (*refused, *asks, *_STEPS) if kept else (*refused, *asks)
    if not held or not (did := [p for p in once.placed(text, held) if not _own(ctx, text, p.act)]):
        return None
    for p in did:
        if p.act.kind in refused and not (p.act.kind in _STEPS and _undoes(ctx, p.act, FX.is_fixture)):
            return Reading(refused=p)
        if entry := _reserved(ctx, kept, p.act):
            return Reading(refused=p, reserved=entry)
    waits = [p for p in did if p.act.kind in asks and not (_KINDS[p.act.kind][0] == FX.GATE_KIND and text.bulk)]
    for p in waits:
        if p.act.kind in _STEPS and not _covered(ctx, p.act, text):
            return Reading(bare=p)
    asked = [once.question(_KINDS[c][1], words, [(p.what, p.place) for p in of], statements=list(dict.fromkeys(p.what for p in of)),
                           machine=list(dict.fromkeys(p.machine for p in of)), via=list(dict.fromkeys(p.via for p in of if p.via)))
             for c, words in _ONCE.items() if (of := [p for p in waits if p.act.kind == c])]
    return Reading(asked=once.read(ctx, asked))


def _own(ctx, text: CallText, a: Act) -> bool:
    """Whether act `a` is the run's own, at no target. In a work whose live targets are local instances alone it is what reaches no
    other machine. In any other, where a tunnel may lead from a loopback address to a target, it is a change or a deletion that a
    line typed at the prompt of the pod's own shell makes."""
    if ctx.remote_targets:
        return a.kind in _STEPS and a.where is None and text.shell.own()
    return a.where != "remote" and all(map(is_local_instance_host, a.to))


def _reserved(ctx, kept: Sequence[str], a: Act) -> str | None:
    """The entry of `kept` that act `a` is on. An account named without its realm may be of any that a login there may be of."""
    def entry(st: Mapping[str, Any], mp: Mapping[str, Any]) -> str | None:
        there = {name for to in a.to or (ctx.scope_item,) if to for r in AC.realms(st, mp, to, None, policy=False) for name in r.names}
        for realm, name in map(who, a.on):
            typed, of = (name, there) if realm in ("", ".") else (f"{realm}\\{name}", ())
            if (held := AC.reserved(st, mp, kept, typed, of, lost=AC.unplaced(st, mp, realm, a.to, own=False))) is not None:
                return held
        return None
    return ctx.store.read(entry) if kept and a.on else None


def _covered(ctx, a: Act, text: CallText) -> bool:
    """Whether change or deletion `a` of `text` needs no approval, or one covers it (`fixtures.approved`). It needs none where the
    policy approves its kind by itself and where it undoes what the row registered, as the ledger takes that."""
    kind, row, build = _KINDS[a.kind][0], ctx.scope_item or ctx.worker_id, next((t.build for t in text.around if t.build), "")
    return (ctx.on_change.get(kind) == "auto_log" or _undoes(ctx, a, lambda item: FX.removal_refusal(item) is None)
            or opens(ctx.role, kind) and GT.recorded(ctx.store, lambda h: FX.approved(ctx.store.state, h, row, kind, build)))


def _undoes(ctx, a: Act, of: Callable[[Mapping[str, Any]], bool]) -> bool:
    """Whether act `a` removes what the session's row registered: whether its items `of` spell all that it names. What deletes names
    the objects that its row places; a statement and a change are spelled whole."""
    named = [a.said]
    if a.kind == "deleter" and ":" not in a.tool:                   # no statement
        _kind, own, others = objects([w.text for w in walk(a.said).itself.commands[0].words])
        named = [unquote(w) for w in (*own, *(w for w in others if not w.startswith("-") or "=" in w))] if own else named
    return ctx.store.read(lambda st, mp: FX.removes(st, mp, ctx.scope_item or ctx.worker_id, named, of))


def decided(ctx, got: Reading | None) -> once.Ruling:
    """Refuse a text that holds an act refused for good, or one that needs an approval and has none; else what `once.decided` rules of
    what it asks."""
    if got is None or (p := got.refused or got.bare) is None:
        return once.decided(ctx, got and got.asked)
    if got.reserved:
        return once.Ruling(ctx.by_rule("roe.reserved_accounts", (
            f"refused: {p.what} ({p.place}) acts on an account the client reserves (roe.reserved_accounts: {got.reserved}): "
            f"nobody touches it, {FINAL}. Go on without it and {_LEFT}.")))
    kind, undone = _KINDS[p.act.kind][0], ("registered on your row passes where its `removal`, or the note that record_cleanup gives "
                                           "it, spells what the command names.")
    pod = "" if p.act.where is not None else " What you do in the pod itself, do through exec."
    if got.refused:
        own = f" The removal of a fixture {undone}" if p.act.kind in _STEPS else ""
        return once.Ruling(f"{ctx.refused({'kind': kind})} The step it refuses: {p.what} ({p.place}).{own}{pod}")
    step, item = _STEPS[p.act.kind]
    said, end = f"refused: {p.what} ({p.place}) is a {step} at a target, and", "Do not reshape it to get past this check."
    if not opens(ctx.role, kind):
        return once.Ruling(f"{said} a {ctx.role} session holds no {kind} gate — hand back {_BACK}. {end}")
    denied = "" if ctx.on_change.get(kind) != "deny" else (
        " The gate policy here denies it, but for a fixture's under `roe.fixtures: own` and one whose `finding` names the high or "
        "critical path it serves, which may wait for the operator.")
    return once.Ruling(f"{said} no approval that your row asked in this stage covers one (rules/core.md §2). Ask first: "
                       f'gate_request(kind="{kind}", next_step=<the exact {step}>). One approval serves your whole stage; '
                       f"{item}.{denied} The undoing of an item {undone}{pod} {_ON}. {end}")


record = once.record
