"""The rules of a card: which commands a model may propose (PROPOSABLE), and the check a proposed line passes before it
is stored (`check_proposal`).

A card that decides a gate is bound to the opening of that gate and to the ledger it was read in. A card of a command
that a session takes is bound to the session its row runs. What a card shows is rendered from its stored arguments, and
on a secret-gated engagement their free text is redacted first."""
from __future__ import annotations

import json
from collections.abc import Callable, Iterable, Mapping
from typing import Any

from magi.coordinator import live_commands as LV
from magi.engagement.intake import secret_gated
from magi.mcp.refusal import ToolRefused
from magi.redaction import redact_secret_text
from magi.state import EventStore
from magi.state import gate_ask as GA
from magi.state import gates as GT
from magi.state import requests as RQ

from . import console as CON
from .core import REGISTRY, Args, Command, CommandError, Ctx
from .ops import OrderArgs, bounded_order, pick_gate

# The commands a model may propose. The operator's alone are the reset of the planner's picture and his word over a
# record: a dead end's lift, a facet's ruling, an accepted finding's rating or its return to its author.
PROPOSABLE = ("steer", "steer!", "handback", "budget", "retire", "hold", "reopen", "approve", "deny", "note", "defer",
              "prioritise", "prioritise-clear", "open-surface", "stop", "cancel", "order", "order-withdraw",
              "inventory-promote", "lead-settle", "finish", "stage")
GATE_DECISIONS = ("approve", "deny", "answer")


def free_text_redacted(cmd: Command, args: Mapping[str, Any]) -> dict[str, Any]:
    """`args` with each free-text argument of `cmd` redacted: what a card stores on a secret-gated engagement."""
    return {**args, **{p.name: redact_secret_text(args[p.name]) for p in cmd.params
                       if p.rest and isinstance(args.get(p.name), str)}}


def _shown(cmd: Command, args: Mapping[str, Any]) -> Args:
    """The arguments a card's line shows: all but the step of a gate decision."""
    return cmd.parse({k: v for k, v in args.items() if k != "step"})


def card_line(cmd: Command, args: Mapping[str, Any]) -> str:
    return cmd.line(_shown(cmd, args))


def says(cmd: Command, line: str, args: Mapping[str, Any]) -> bool:
    """Whether a card's `line`, read as a typed one, gives the arguments `args`, but for a gate's step. CommandError
    when `args` do not parse."""
    shown = _shown(cmd, args)
    try:
        slug, raw, confirm = CON.parse(line)
        return (slug, cmd.parse(raw), confirm) == (cmd.slug, shown, None)
    except CommandError:
        return False


def card_text(p: Mapping[str, Any]) -> str:
    """The line of card `p`, '' when none renders. A gate posting's card is stored without one, so it is rendered from
    its arguments."""
    cmd = REGISTRY.get(str(p.get("slug")))
    if p.get("line") or cmd is None:
        return str(p.get("line") or "")
    try:
        return card_line(cmd, p.get("args") or {})
    except CommandError:
        return ""


def told(p: Mapping[str, Any]) -> list[dict[str, Any]]:
    """The arguments that card `p` shows, without those left at their default. [] when they do not parse."""
    cmd = REGISTRY.get(str(p.get("slug")))
    if cmd is None:
        return []
    try:
        args = _shown(cmd, p.get("args") or {})
    except CommandError:
        return []
    return [{"name": q.name, "label": q.label,
             "value": "[redacted]" if q.secret else [*map(json.loads, v)] if q.item is not None and q.item.fields else v}
            for q in cmd.params if (v := getattr(args, q.name)) not in (None, "", []) and v != q.default]


def unstorable(store: EventStore, cmd: Command, args: Mapping[str, Any], line: str,
               covers: Iterable[Mapping[str, str]]) -> str:
    """Why a secret-gated engagement neither stores nor runs a card, '' when it does: a text of it would change under
    the redaction. A masked step would decide no gate. `covers` is what a gate decision covers."""
    # a gate decision names its target, so its texts are read past the names of the ledger's targets
    # (`EventStore.redacts`)
    named = store.redacts(line) if cmd.slug in GATE_DECISIONS else redact_secret_text(line) != line
    if named or free_text_redacted(cmd, args) != dict(args):
        return "its text reads as holding a secret"
    for what, text in (("its gate's step", args.get("step")), *(("what its gate covers", c["value"]) for c in covers)):
        if isinstance(text, str) and store.redacts(text):
            return f"{what} reads as holding a secret"
    return ""


def check_proposal(c, line: str) -> dict[str, Any]:
    """The card that console line `line` makes in the engagement of `c`, with what it is bound to. ToolRefused with the
    reason when a model may not propose it, or when the command would not run now as it stands."""
    text = " ".join(str(line or "").split())
    if not text.startswith("/"):
        raise ToolRefused(f"{text!r}: a proposal is a console line, /<command> <arguments>")
    try:
        slug, raw, _confirm = CON.parse(text)
        cmd = REGISTRY.get(slug)
        if cmd is None or slug not in PROPOSABLE:
            raise ToolRefused(f"/{slug} is not a command you may propose (you may: "
                              f"{', '.join('/' + REGISTRY[p].name for p in PROPOSABLE)})")
        args = cmd.parse(raw)
        target = getattr(args, "target", None)
        if target == "*":
            raise ToolRefused("a proposal names one target, never *")
        ok, why, read = cmd.answer(c)
        if not ok:
            raise ToolRefused(f"/{cmd.name} is unavailable now: {why}")
        arg = read.arg if read is not None else "target"
        value = getattr(args, arg, None)
        takes = cmd.choices(c, read).get(arg)
        if value is not None and takes is not None and value not in takes:
            raise ToolRefused(f"/{cmd.name} does not take {value} now: "
                              + (cmd.why_not(c, value, read) or f"it takes {', '.join(takes[:20]) or 'no ' + arg}"))
        gated = secret_gated(c.d)
        out = free_text_redacted(cmd, raw) if gated else {**raw}
        bound: dict[str, Any] = {}
        if slug in LV.ON_SESSION and isinstance(target, str) and (
                spawn := RQ.running(c.store.log, LV.scope_item(target))):
            bound["spawn"] = spawn
        if slug in GATE_DECISIONS:
            g, bound["opening"] = pick_gate(GT.opened(c.store), target, getattr(args, "step", None))
            bound["ledger"] = c.store.ledger_id
            bound["covers"] = GA.shown(g)
            out |= {"target": g["handler"], "step": g["next_step"]}
        stored = cmd.parse(out)
        if isinstance(stored, OrderArgs):               # measured on the text the card stores, which is redacted
            bounded_order(stored.text)
        level = cmd.level(stored)
        if level == "typed":
            raise ToolRefused(f"/{cmd.name} needs a typed confirmation: the operator types it")
        shown = card_line(cmd, out)
        if gated and (why := unstorable(c.store, cmd, out, shown, bound.get("covers", ()))):
            raise ToolRefused(f"not a card on this secret-gated engagement: {why}; reword it, or leave the command to "
                              "the operator")
        return {"line": shown, "slug": slug, "args": out, "level": level, **bound}
    except CommandError as e:
        raise ToolRefused(f"{text}: {e}") from None


def checker(context: Callable[[], Ctx]) -> Callable[[str], dict[str, Any]]:
    """`check_proposal` over a context made anew for each call, so that each reads the state as it stands then."""
    def check(line: str) -> dict[str, Any]:
        c = context()
        try:
            return check_proposal(c, line)
        finally:
            c.close()
    return check
