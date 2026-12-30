"""The brute-force guard: guessing passwords online waits for the row's foothold checks, and cracking a hash offline is the
operator's to approve in every mode, in his brief or at a gate. docs/architecture/worker-tools.md (The brute-force guard) tells
why.

The class that its tool's row gives a command decides (`Invoked.classed`), for a single run too:
- `online-guesser` is refused while the row owes a check of `BRUTE_CHECKS`. One known password tried for many users is reuse
  and passes, except with a tool whose row takes every run for guessing (`kerbrute passwordspray`).
- `cracker` needs an approved crack gate of the row for each hash or hash file it names, by its exact text and never by a
  base name, or guesses from word lists that the brief names alone (`roe.crack_lists`, ADR-0072). A command that names no hash
  (a restore, stdin) is refused, since no approval could cover it. Without an approval, a word list is refused for a hash
  whose account's password a system made and for one that the same list and rules were tried on (`cracks`).

The guard opens no gate: a handler asks for one with `gate_request(kind="crack")` (`crack_gate`). It stops a model that skips
the decision by mistake, not one that hides the command in a program, whose source is not read, or in an encoding."""
from __future__ import annotations

import logging
import shlex
from collections.abc import Collection, Mapping
from dataclasses import dataclass
from typing import TYPE_CHECKING, NamedTuple

from magi.exec.extract.resolve import row, slots
from magi.exec.extract.walk import Invoked, Line
from magi.exec.service import POD_FAILURES
from magi.state import gate_ask as GA
from magi.state import gates as GT
from magi.state import obligations as OB
from magi.state.fold.gates import opens

from . import cracks as CK
from .refusal import ToolRefused

if TYPE_CHECKING:
    from .calltext import CallText

log = logging.getLogger(__name__)

BRUTE_CHECKS = ("credential-stores", "services")    # the foothold checks a row settles before it guesses online


@dataclass(frozen=True)
class Found:
    """A command that guesses online or cracks offline."""
    kind: str                           # "online" or "crack"
    tool: str
    line: str
    targets: tuple[str, ...] = ()       # the hashes or hash files a crack names
    crack: CK.Named | None = None


def _pod_file(ctx, path: str) -> bool:
    """Whether `path` names a file in the pod; False when the pod cannot be asked."""
    if not path or path.startswith("-"):
        return False
    try:
        code, _, _ = ctx.exec.sh(f"test -f {shlex.quote(path)}")
    except POD_FAILURES as e:        # neither the value nor the error's text is logged: either may be a credential
        log.warning("brute-force guard: the pod could not be asked whether a -p/-H value names a file there (%s): "
                    "it reads as one credential", type(e).__name__)
        return False
    return code == 0


def _lists(ctx, i: Invoked) -> bool:
    """Whether an option that makes `i` a guesser when it has several values (nxc's `-p`, `-H`) names a file of the pod,
    which is a list. Any other single value is one known password or hash."""
    tool = row(i.invocation.name)
    options = {o for w in tool.under("online-guesser") for o in w.several} if tool is not None else set()
    return bool(options) and any(a.option in options and _pod_file(ctx, a.value or "")
                                 for a in slots(i.invocation.name, i.args))


def found(line: Line, ctx=None) -> list[Found]:
    """The online guessing and the offline cracks that `line` holds, each command once. Without `ctx` a value is never
    looked up among the pod's files (`_lists`)."""
    out: list[Found] = []
    for i in line.invocations():
        name, said = i.invocation.name, " ".join(i.words[i.invocation.word:i.invocation.end])
        if i.classed("online-guesser") or ctx is not None and _lists(ctx, i):
            out.append(Found("online", name, said))
        elif i.classed("cracker"):        # it may name no hash (a restore, stdin): the check refuses that one
            out.append(Found("crack", name, said, tuple(a.value or "" for a in slots(name, i.args)
                                                        if a.slot is not None and a.slot.part == "hash"), CK.named(i)))
    return list(dict.fromkeys(out))


# --- the check -----------------------------------------------------------------------------------------------------
def _row(ctx) -> str:
    return ctx.scope_item or ctx.worker_id


_STDIN = frozenset({"-", "/dev/stdin", "/dev/fd/0"})


class Reading(NamedTuple):
    """What the guard decides a text by; all but `found` is read at one head."""
    found: list[Found]
    owed: list[OB.Owed]                       # the checks of `BRUTE_CHECKS` the row owes
    decisions: Mapping[str, GA.Decision]      # by crack target, where one stands on the row
    pending: Collection[Found]                # the cracks a pending crack gate names a target of
    attacks: Mapping[Found, CK.Attack] = {}   # the cracks as the pod's files say them, where it answered
    repeats: Mapping[Found, CK.Repeat] = {}   # those that an earlier crack tried already
    barred: frozenset[str] = frozenset()              # the hashes of the inputs that the operator denied on the row (`cracks.Hash.key`)


@dataclass(frozen=True)
class Ruling:
    """The refusal of the first command that is refused, '' where the text passes, with the cracks it holds."""
    refusal: str = ""
    cracks: tuple[CK.Attack, ...] = ()

    @property
    def refused(self) -> bool:
        return bool(self.refusal)


def denied(ctx, target: str) -> bool:
    """Whether a denial of cracking `target`, by its exact text, stands on the session's row."""
    word = GT.recorded(ctx.store, lambda h: GA.stands(h, GT.CRACK, target, _row(ctx)))
    return word is not None and word.status == "denied"


def _denied(ctx) -> list[str]:
    """Every crack target whose denial stands on the session's row."""
    asked = GT.recorded(ctx.store, lambda h: h.rulings(handler=_row(ctx)))
    return [t for t in dict.fromkeys(GA.subject(r.gate) for r in asked if r.gate.get("ask") == GT.CRACK) if denied(ctx, t)]


def crack_gate(ctx, target: str, tried: str, step: str) -> dict:
    """The `gate.open` of a worker's request to crack `target`. It is refused without a target, without a word on what
    was tried first, and for a target the operator denied."""
    target, tried = " ".join(target.split()), " ".join(tried.split())
    if not target:
        raise ToolRefused('a crack gate names what it is for: gate_request(kind="crack", target=<the hash, or the hash '
                          "file, as it will stand in the command>, tried=<what you tried first>, next_step=<the exact "
                          "command and why>)")
    if not tried:
        raise ToolRefused("tried is empty: offline cracking is a last resort the operator decides, and the gate names "
                          "what you tried first — the local configuration files and binaries you read for the secret "
                          "(config, environment, history, source), the credential stores you checked, the credentials "
                          "already recorded that you reused. Do those first, then ask again with what each showed.")
    if denied(ctx, target):
        raise ToolRefused(f"the operator denied cracking {target} — a hard block, no gate opens again. Carry on with "
                          "other work and say so in your hand-back.")
    return GA.gate("operator", _row(ctx), f"offline crack of {target}: {' '.join(step.split())}",
                   ask=GT.CRACK, target=target, tried=tried)


def read(ctx, text: CallText) -> Reading | None:
    """What the guard decides `text` by, the pod asked before the pin; None when it holds no guessing or cracking."""
    if not (held := found(text.line, ctx)):
        return None
    row = _row(ctx)
    cracks = [f for f in held if f.kind == "crack" and f.targets and not any(t in _STDIN for t in f.targets)]
    attacks = {f: a for f in cracks if f.crack is not None and (a := CK.look(ctx, text, f.crack)) is not None}
    repeats = {f: r for f, a in attacks.items() if (r := CK.repeated(ctx, a)) is not None}
    barred = CK.look(ctx, text, CK.Named("", False, tuple(no), (), ())) if cracks and (no := _denied(ctx)) else None
    with ctx.store.pinned():
        owed = ([o for o in OB.owed_by(ctx.store, ctx.scope_item) if o.check in BRUTE_CHECKS]
                if ctx.scope_item and any(f.kind == "online" for f in held) else [])
        if not cracks:
            return Reading(held, owed, {}, ())
        history = ctx.store.projected(GT.HISTORY)
        return Reading(held, owed, {t: word.status for f in cracks for t in f.targets
                                    if (word := GA.stands(history, GT.CRACK, t, row)) is not None},
                       [f for f in cracks if GA.crack_pending(ctx.store.state, row, f.targets)], attacks, repeats,
                       frozenset(h.key for h in barred.hashes) if barred is not None else frozenset())


def decided(ctx, got: Reading | None) -> Ruling:
    if got is None:
        return Ruling()
    for f in got.found:
        why = _online_refusal(got, f) if f.kind == "online" else _crack_refusal(ctx, got, f)
        if why:
            return Ruling(why)
    return Ruling(cracks=tuple(got.attacks.values()))


def record(ctx, ruling: Ruling) -> str:
    """The refusal. The cracks of a text that passes are recorded once the job that runs them has its id (`cracks.install`)."""
    ctx.cracking.extend(ruling.cracks)
    return ruling.refusal


def _online_refusal(got: Reading, f: Found) -> str:
    if not got.owed:
        return ""
    return (f"refused: online brute force ({f.tool}) is a last resort — this row still owes foothold checks that may "
            f"hold the credential already:\n{OB.words(got.owed)}\nRead the local configuration files and binaries and "
            "the credential stores first, record those facts, then retry (the noise guard still applies). One known "
            "credential tried across many users is reuse and is not refused, but by a tool whose every run guesses (kerbrute "
            "passwordspray).")


_DENIED = ("refused: the operator denied cracking {} — a hard block, no gate opens again. Do not reshape it; carry on with "
           "other work and say so in your hand-back.")


def _crack_refusal(ctx, got: Reading, f: Found) -> str:
    if why := ctx.refused({"kind": "operator", "ask": GT.CRACK}):
        return why
    if not f.targets or any(t in _STDIN for t in f.targets):
        return (f"refused: offline cracking ({f.tool}) names no hash or hash file — an approval binds the exact input, "
                "so put the hashes in a file in the pod and name that file in the command; a restore, stdin or `-` "
                "identifies nothing and stays refused.")
    if any(got.decisions.get(t) == "denied" for t in f.targets):    # one input denied bars the command
        return _DENIED.format("/".join(f.targets))
    if all(got.decisions.get(t) == "approved" for t in f.targets):  # every input it names, exactly, was approved
        return ""
    if not opens(ctx.role, "operator"):
        return (f"refused: offline cracking ({f.tool}) is the operator's decision and a {ctx.role} session holds no "
                "gate — do not run it: hand back that exact step (the hash, why, and what you tried first) and stop.")
    lists = ctx.roe.crack_lists if ctx.roe is not None else []
    if (a := got.attacks.get(f)) is not None:
        if a.generated and a.named.by_list and not a.defaults:
            return CK.generated_refusal(a)
        if (r := got.repeats.get(f)) is not None:
            return CK.repeat_refusal(a, r)
        if a.defaults or a.of(lists):
            if not got.barred.isdisjoint(h.key for h in a.hashes):       # denied as another file or as the hash itself
                return _DENIED.format("/".join(f.targets))
            return "" if not a.absent else (
                f"refused: {a.absent} is no file of the pod yet, so nothing says whose hash it holds. Write it in a call of its own, "
                "then start the crack.")
    if f in got.pending:
        return (f"refused: offline cracking ({f.tool}) waits for the operator — a crack gate is open for it "
                "(rules/core.md §2).")
    return (f"refused: offline cracking ({f.tool}) is a last resort the operator decides in every mode. Read the local "
            "configuration files and binaries and the credential stores first; if that found nothing, ask: "
            f'gate_request(kind="crack", target="{f.targets[0]}", tried=<what you read and checked, and what it '
            "showed>, next_step=<the exact command and why>) and follow its reply (rules/core.md §2). An approval "
            "covers cracking that exact input; another needs its own gate. "
            + (f"Without a gate you may crack with the pod's own copy of {', '.join(lists)} alone, with any rule files: the brief "
               "names it. " if lists else "") + "Do not reshape the command to get past this check.")
