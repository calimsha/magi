"""The table of the planner's directives (`TABLE`): for each the builder of the event it stands for, its card in
`supervised` mode, why it is refused in a turn, and what its result adds to the ledger's line.

`applies` and `carded` decide what a directive becomes under the settings of its turn: the planner's event, a card, or
a journal entry. docs/architecture/sessions.md ("The planner's session") tells that choice.

- An entry's refusal holds under every setting, before the settings decide (`refusal`); one that another directive
  clears holds only where that directive takes effect.
- A builder adds what the model never gives, such as a queue's `spawns` or a surface's facets.
- A directive that is not applied is still held to the store's admission, with nothing recorded (`admitted`). A card
  with a rule of its own is held to that rule instead.
- The approval of a card runs the operator's own command, and records nothing as the planner's."""
from __future__ import annotations

import re
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

from magi.clock import seconds_since
from magi.config import defaults as D
from magi.config.paths import content_dir
from magi.config.schema import directs as directs_in
from magi.engagement import threads as TH
from magi.engagement.models import Engagement
from magi.skills import checklists as CL
from magi.state import EventStore, Refused
from magi.state import gate_ask as GA
from magi.state import gates as GT
from magi.state import goal_records as GR
from magi.state import goals as GL
from magi.state import interrupts as IR
from magi.state import inventory as IV
from magi.state import kinds as K
from magi.state import landing as LD
from magi.state import models as M
from magi.state import picks as PK
from magi.state import rank as RK
from magi.state import requests as RQ
from magi.state import staged as SG
from magi.state import standing as SDG
from magi.state import tracks as TR
from magi.state import waits as WT
from magi.state import wakes as W
from magi.state.fold.control import promote_after
from magi.state.fold.leases import unusable
from magi.state.store import Head
from magi.state.text import json_word, on_lines, option_word

from . import gate_kinds as GK
from . import live_commands as LV
from . import ordering as OR
from . import targets as TG

if TYPE_CHECKING:
    from .loop import Coordinator


ACTOR = "planner"           # the actor of the planner's events
OPERATOR = "operator"       # the actor of the event a card's approval records: the registry runs it as the operator's
DIRECT = "direct"           # the `coordinator.planner_session` under which a directive the list names takes effect
SUPERVISED = "supervised"   # the engagement mode in which a directive with a card is that card

# (the tool's checked arguments, the store the turn writes through, the harness.yaml the turn runs under) -> the event
# the directive stands for
Builder = Callable[[Mapping[str, Any], EventStore, Mapping[str, Any]], dict[str, Any]]
# (the store the turn writes through, the tool's checked arguments, whether the turn holds a message of the operator's,
# the engagement) -> why the hook refuses the directive in that turn, None when it takes it
Refusal = Callable[[EventStore, Mapping[str, Any], bool, Engagement], str | None]
# (the tool's checked arguments, the snapshot after the directive was recorded, the engagement) -> the sentence the
# model reads after the store's delta, None when there is none
Note = Callable[[Mapping[str, Any], dict, Engagement], str | None]
RUN = "coordinator"         # the row of the session's question: the run
IN_WORDS = "the operator reads this turn: put your question in your answer"
# why a stage is refused that answers a default a later record replaced (`requests.answers`)
STALE = ("of #{of} is not the record whose default {row} answers to now: a later record ended a stage of {row}; "
         "answer the default of that record")


@dataclass(frozen=True)
class Card:
    """The card that `supervised` mode makes of a directive. `line` is the console line its approval runs, and `said`
    the directive's line in the turn's record."""
    line: Callable[[Mapping[str, Any]], str]
    said: Callable[[Mapping[str, Any]], str]
    key: Callable[[Mapping[str, Any]], Any]     # what of its arguments no second unsettled card may name
    slugs: tuple[str, ...] = ()                 # the commands whose cards `key` is held against; empty: its own
    # the directive's own rule against the ledger, which stands for the store's admission of its event
    rule: Callable[[dict, Mapping[str, Any]], str | None] | None = None
    event: Builder | None = None                # the event its approval records; None: the directive's
    only: Callable[[Mapping[str, Any]], bool] | None = None     # the arguments it stands for; None: all

    def takes(self, args: Mapping[str, Any] | None) -> bool:
        """Whether the card stands for the directive with arguments `args`. One it does not stand for is the planner's
        record in every mode."""
        return self.only is None or args is None or self.only(args)


@dataclass(frozen=True)
class Directive:
    """A directive's entry. `cleared_by` names the directive that clears `refusal`, None when none does. `note` adds to the
    ledger's line that the model reads, and `interrupts` marks a directive that interrupts a row's running session."""
    build: Builder
    card: Card | None = None
    refusal: Refusal | None = None
    cleared_by: D.PlannerDirective | None = None
    note: Note | None = None
    interrupts: bool = False


QUEUE_SPAWNS = 8          # the stages begun, in a fresh session or a resumed one, that a queue stands for
READING_WAIT_S = 300.0    # how long a row waits for the planner's reading of the record that calls for a directive


def build_queue(args: Mapping[str, Any], store: EventStore, cfg: Mapping[str, Any]) -> dict[str, Any]:
    """`queue(rows, reason)` as the planner's `coverage.queue`."""
    return {"kind": "coverage.queue", "rows": list(args["rows"]), "reason": args["reason"],
            "spawns": QUEUE_SPAWNS}


UNANSWERED = ("nothing is queued: the host of each row below gained something since the row's saved stage was written or "
              "last answered. Answer each with `stage` (keep, amend or replace) and send the queue again in this turn, "
              "or queue the other rows alone.")
STAGE_COMMAND = "stage"     # the registry command a stage's card runs


def stage_cards(eng_dir: Path) -> frozenset[str]:
    """The rows with a stage card on the planner's thread that no decision has settled."""
    return frozenset(str((p.get("args") or {}).get("target"))
                     for p in TH.unsettled(TH.records(eng_dir, TH.PLANNER), STAGE_COMMAND))


def refuse_queue(store: EventStore, args: Mapping[str, Any], said: bool, eng: Engagement) -> str | None:
    """Why a queue is refused: a saved stage of one of its rows went unanswered since the row's host gained something. A
    row whose stage takes no answer of the planner's now, or has one on a card, refuses none."""
    carded = stage_cards(store.dir)
    with store.pinned():
        old = {si: s for si, s in W.saved(store, args["rows"]).items()
               if s.gained and si not in carded and _takes_answer(store, si, s.of)}
    return on_lines([UNANSWERED, *(f"- {si}: {SG.WHOSE[s.entry['by']]}, {s.words()}" for si, s in old.items())]) if old else None


def _takes_answer(store: EventStore, row: str, of: int | None) -> bool:
    """Whether the store would take the planner's word on the stage of `row`, whose default record `of` left: the
    operator's stage takes none, nor does a row whose session runs."""
    try:
        admitted(TABLE["stage"], store, {"row": row, "how": "keep", "of": of}, {}, SUPERVISED)
    except Refused:
        return False
    return True


def build_lead(args: Mapping[str, Any], store: EventStore, cfg: Mapping[str, Any]) -> dict[str, Any]:
    """`lead(row, claim, basis[, name, topic, site, apart])` as the planner's `lead.add`. The first record of `basis` is its
    `source`, and `saw` is fixed words that name them all."""
    basis = list(args["basis"])
    return {"kind": "lead.add", "scope_item": args["row"], "claim": args["claim"], "source": basis[0],
            **({"basis": basis[1:]} if basis[1:] else {}),
            "saw": f"read by the planner in {', '.join(basis)}"[:M.SAID_MAX],
            **{k: args[k] for k in ("name", "topic", "site", "apart") if args.get(k)}}


def build_rule(args: Mapping[str, Any], store: EventStore, cfg: Mapping[str, Any]) -> dict[str, Any]:
    """`rule(row, accept, refuse, rule_out, reopen)` as the planner's `facet.rule`."""
    return {"kind": "facet.rule", "scope_item": args["row"],
            **{k: list(args[k]) for k in ("accept", "refuse", "rule_out", "reopen") if args.get(k)}}


def build_rank(args: Mapping[str, Any], store: EventStore, cfg: Mapping[str, Any]) -> dict[str, Any]:
    """`rank(ids, reason)` as the planner's `facet.rank`. It replaces the rank before it whole."""
    return {"kind": "facet.rank", "ids": list(args["ids"]), "reason": args["reason"]}


def build_condition(args: Mapping[str, Any], store: EventStore, cfg: Mapping[str, Any]) -> dict[str, Any]:
    """`condition(deadend, unless, awaits[, facet, severity])` as the planner's `deadend.condition`: the dead end stays
    closed only until a record meets the condition."""
    given = {k: args[k] for k in ("facet", "severity") if args.get(k) is not None}
    return {"kind": "deadend.condition", "deadend": args["deadend"], "unless": args["unless"], "awaits": args["awaits"], **given}


def refuse_condition(store: EventStore, args: Mapping[str, Any], said: bool, eng: Engagement) -> str | None:
    """Why the planner's `condition` is refused: the run holds what it waits for (`waits.refusal`)."""
    return WT.refusal(store, [args["awaits"]])


def build_meets(args: Mapping[str, Any], store: EventStore, cfg: Mapping[str, Any]) -> dict[str, Any]:
    """`meets(deadend, condition, finding | fact + on | cred, reason)` as the planner's `deadend.meet`: the dead end
    becomes an open route."""
    named = {k: args[k] for k in ("finding", "fact", "on", "cred") if args.get(k) is not None}
    return {"kind": "deadend.meet", "deadend": args["deadend"], "condition": int(args["condition"]), **named,
            "reason": args["reason"]}


def refuse_meets(store: EventStore, args: Mapping[str, Any], said: bool, eng: Engagement) -> str | None:
    """Why the planner's `meets` is refused: no row may use the credential it names (`leases.unusable`)."""
    return unusable(store, args["cred"]) if args.get("cred") else None


def build_steer(args: Mapping[str, Any], store: EventStore, cfg: Mapping[str, Any]) -> dict[str, Any]:
    """`steer(row, text[, skill, refs, limits])` as the planner's `steer`."""
    given = {k: args[k] for k in ("skill", "refs", "limits") if args.get(k)}
    return {"kind": "steer", "scope_item": args["row"], "text": args["text"], **given}


def build_interrupt(args: Mapping[str, Any], store: EventStore, cfg: Mapping[str, Any]) -> dict[str, Any]:
    """`interrupt(row, text)` as the planner's `steer` that also stops the turn of the row's running session and becomes
    its next prompt."""
    return {**build_steer(args, store, cfg), "interrupt": True}


def _ends(how: str) -> Builder:
    """The builder of `retire(row, reason)` or `wrap_up(row, reason)`, as `how` says: the planner's `handler.end`."""
    def build(args: Mapping[str, Any], store: EventStore, cfg: Mapping[str, Any]) -> dict[str, Any]:
        return {"kind": "handler.end", "scope_item": args["row"], "how": how, "reason": args["reason"]}
    return build


INTERRUPTION_COMMANDS = ("steer!", "retire", "handback")   # the operator's commands an interruption's card runs


def _interruption(name: str, line: Callable[[Mapping[str, Any]], str],
                  kept: Callable[[Mapping[str, Any]], str | None] = lambda args: None) -> Card:
    """The card of interruption `name`, one unsettled for a row among `INTERRUPTION_COMMANDS`. Its rule leaves the mode
    out, as the approval is the operator's. `kept` says why the command cannot hold all the directive says."""
    return Card(line, lambda args: f"{name} {args['row']}: a card waits for the operator",
                lambda card_args: str(card_args.get("target") or ""), INTERRUPTION_COMMANDS,
                lambda st, args: IR.refusal(st, args["row"], mode=False) or kept(args))


def _interrupt_text(args: Mapping[str, Any]) -> str:
    """The text of an interruption's `/steer!`: the planner's, then its limits as a session reads them, on the one line
    a card holds."""
    return " ".join([args["text"], *SDG.limit_lines(args.get("limits") or ())])


def _interrupt_line(args: Mapping[str, Any]) -> str:
    material = (f" --skill={args['skill']}" if args.get("skill") else "")
    material += "".join(f" --refs={r}" for r in args.get("refs") or ())
    return f"/steer! {args['row']}{material} {_interrupt_text(args)}"


def _limits_unkept(args: Mapping[str, Any]) -> str | None:
    """Why an interruption's card cannot hold its limits: its text with them is over a steer's bound."""
    if len(_interrupt_text(args)) > M.MEMORY_TEXT_MAX:
        return (f"its text with its limits is over the {M.MEMORY_TEXT_MAX} characters the operator's steer holds: "
                "shorten them")
    return None


INTERRUPT = _interruption("interrupt", _interrupt_line, _limits_unkept)
RETIRE = _interruption("retire", lambda args: f"/retire {args['row']}")     # no reason: the card's `why` holds it
WRAP_UP = _interruption("wrap_up", lambda args: f"/handback {args['row']} {args['reason']}")


STOP_MARK = " --stop "     # what parts a stage's objective, or an amendment's note, from its stop condition as typed


def build_stage(args: Mapping[str, Any], store: EventStore, cfg: Mapping[str, Any]) -> dict[str, Any]:
    """`stage(row, how, of, ...)` as the planner's `coverage.stage`, its answer to the default that record `of` left the
    row. It passes on every field given: the store's admission says which its `how` takes."""
    return {"kind": "coverage.stage", "scope_item": args["row"], "how": args["how"], "of": args["of"],
            **{field: args.get(k) for field, k in (("objective", "objective"), ("stop_condition", "stop"),
                                                   ("skill", "skill"), ("note", "note"), ("needs_port", "needs_port"))},
            **{k: list(args.get(k) or ()) for k in ("refs", "facets", "limits")},
            "needs_gui": bool(args.get("needs_gui"))}


def _stage_line(args: Mapping[str, Any]) -> str:
    """The operator's `/stage` line that a stage's card runs, bound by `--of` to the record it answers."""
    opts = [f"--of={args['of']}", *(["--amend"] if args["how"] == "amend" else []),
            *([f"--skill={args['skill']}"] if args.get("skill") else []),
            *(f"--refs={r}" for r in args.get("refs") or ()),
            *([f"--facets={','.join(args['facets'])}"] if args.get("facets") else []),
            *(f"--limits={json_word(x)}" for x in args.get("limits") or ()),
            *([f"--needs-port={args['needs_port']}"] if args.get("needs_port") else []),
            *(["--needs-gui"] if args.get("needs_gui") else []),
            *([f"--stop={option_word(args['stop'])}"] if args.get("stop") else [])]
    text = args.get("note" if args["how"] == "amend" else "objective") or ""
    return f"/stage {args['row']} {' '.join(opts)} {text}".rstrip()


# the card `supervised` mode makes the planner's amend or replace: the operator's own `/stage`, which records the stage
# as the operator's; one unsettled card per row; a keep is never a card
STAGE = Card(_stage_line, lambda args: f"stage {args['row']} ({args['how']}): a card waits for the operator",
             lambda card_args: str(card_args.get("target") or ""), only=lambda args: args.get("how") != "keep")


def scope_order(args: Mapping[str, Any], st: dict, eng: Engagement) -> str | None:
    """What the planner reads after the stage of a repository row whose live targets the scope order holds back."""
    held = OR.held_rows(eng, st, args["row"])
    return OR.ORDER_HELD_STAGE.format(rows=", ".join(held)) if held else None


def build_surface(args: Mapping[str, Any], store: EventStore, cfg: Mapping[str, Any]) -> dict[str, Any]:
    """`open_surface(row, slug, reason, refs)` as `coverage.tracks`, with the facets that the repository's newest
    landing gives a module's surface."""
    row = args["row"]
    return TR.surface_event(row, args["slug"], args["reason"], args.get("refs") or (), LD.scouted(store, row))


def refuse_surface(store: EventStore, args: Mapping[str, Any], said: bool, eng: Engagement) -> str | None:
    """Why the planner's surface is refused: only a repository's row takes one. The rest of what such a row refuses is
    the store's to say."""
    row = TR.coverage_row(store.state, args["row"])
    return f"{args['row']}: {why}" if row is not None and (why := TR.name_refusal(store.state, row)) else None


SURFACE_COMMAND = "open-surface"      # the registry command a surface's card runs (`commands/ops.py`)


def _surface_line(args: Mapping[str, Any]) -> str:
    refs = ",".join(args.get("refs") or ())
    return (f"/{SURFACE_COMMAND} {args['row']} {args['slug']}" + (f" --refs={refs}" if refs else "")
            + f" {args['reason']}")


def _surface_said(args: Mapping[str, Any]) -> str:
    return f"open_surface {args['row']} {args['slug']}: a card waits for the operator"


def _surface_key(card_args: Mapping[str, Any]) -> tuple[str, str]:
    return str(card_args.get("target") or ""), str(card_args.get("slug") or "")


OPEN_SURFACE = Card(_surface_line, _surface_said, _surface_key)


def build_ask(args: Mapping[str, Any], store: EventStore, cfg: Mapping[str, Any]) -> dict[str, Any]:
    """`ask(question)` as the planner's `gate.open`: its session's question on the run, which holds no row and no start.
    Its decision wakes nothing: a later turn reads it."""
    return GK.question_gate(RUN, args["question"], session=True)


def refuse_ask(store: EventStore, args: Mapping[str, Any], said: bool, eng: Engagement) -> str | None:
    """Why the session's question is refused: the turn holds a message of the operator's (`said`), another of its
    questions is pending, or it asked the same before."""
    if said:
        return IN_WORDS
    if pending := GT.session_question_pending(store.state):
        return f"your question {pending['next_step'][:160]!r} is pending: one at a time; a later turn reads its decision"
    if GA.asked(store, ev := build_ask(args, store, {})):
        return f"{ev['next_step'][:160]!r} was asked before, pending or decided: its decision stands in the ledger"
    return None


def build_promote(args: Mapping[str, Any], store: EventStore, cfg: Mapping[str, Any]) -> dict[str, Any]:
    """`promote(assets, reason)` as the planner's `gate.open`: one `promote` gate on the run for all the assets."""
    return GK.promote_gate(args["assets"], args["reason"])


def refuse_promote(store: EventStore, args: Mapping[str, Any], said: bool, eng: Engagement) -> str | None:
    """Why the planner's promotion is refused: its gate would not open, or a promotion would refuse one of its assets.
    The run's budget is held here, counted from the log, since the store's admission does not read it."""
    assets = args["assets"]
    named = (store.inventory.get_many(a for a in assets if isinstance(a, str) and not IV.is_cluster(a)).values()
             if isinstance(assets, list) else ())
    after = promote_after(store)
    if (why := IV.ask_refusal(store.state, assets, named, spent=IV.promoted_in_run(store.log), after=after)) is not None:
        return why
    if isinstance(assets, list) and (why := _gone_clusters(store, [a for a in assets if isinstance(a, str)])):
        return why
    _, refused = TG.promotions(store, eng, map(IV.host, args["assets"]))
    return "; ".join(refused.values()) or None


def _gone_clusters(store: EventStore, keys: Sequence[str]) -> str | None:
    """Why a cluster key among `keys` awaits no promotion. The store's admission cannot tell, as a cluster is derived
    from the map."""
    if not (clusters := [k for k in keys if IV.is_cluster(k)]):
        return None
    waiting = {w.key for w in RK.waiting(store)}
    if gone := [k for k in clusters if k not in waiting]:
        return (f"{', '.join(gone[:10])}: no cluster that awaits a promotion: its first host is a target already, its "
                "key is none of the list's, or its seed has not finished its census and detection")
    return None


PROMOTE_COMMAND = "inventory-promote"     # the registry command a promotion's card runs (`commands/ops.py`)


def _hosts(assets: Sequence[str]) -> list[str]:
    """The hosts that inventory `assets` name, each once."""
    return list(dict.fromkeys(map(IV.host, assets)))


def _promote_line(args: Mapping[str, Any]) -> str:
    return f"/inventory promote {','.join(_hosts(args['assets']))} {args['reason']}"


def _promote_said(args: Mapping[str, Any]) -> str:
    assets = args["assets"]
    return (f"promote {len(assets)} inventory asset(s) ({', '.join(assets[:3])}{', …' if len(assets) > 3 else ''}): "
            "a card waits for the operator")


def _promote_key(card_args: Mapping[str, Any]) -> frozenset[str]:
    return frozenset(str(card_args.get("asset") or "").split(","))


PROMOTE = Card(_promote_line, _promote_said, _promote_key)


def build_order(args: Mapping[str, Any], store: EventStore, cfg: Mapping[str, Any]) -> dict[str, Any]:
    """`order(text[, rows, source])` as the planner's `order.add`, for the engagement when it names no row. The store
    stamps its author."""
    return {"kind": "order.add", "text": args["text"], "rows": list(args.get("rows") or ()),
            **({"source": args["source"]} if args.get("source") else {})}


def _operators_order(args: Mapping[str, Any], store: EventStore, cfg: Mapping[str, Any]) -> dict[str, Any]:
    """The `order.add` the approval of an order's card records: the operator's, which names no source."""
    return {"kind": "order.add", "text": args["text"], "rows": list(args.get("rows") or ())}


def _order_line(args: Mapping[str, Any]) -> str:
    return "/order" + "".join(f" --rows={r}" for r in args.get("rows") or ()) + f" {args['text']}"


ORDER = Card(_order_line, lambda args: f"order {args['text'][:80]!r}: a card waits for the operator",
             lambda card_args: str(card_args.get("text") or ""), event=_operators_order)


def refuse_steer(store: EventStore, args: Mapping[str, Any], said: bool, eng: Engagement) -> str | None:
    """Why a steer or an interruption is refused: scouts read its row in parts, or one of its limits is refused."""
    if why := LV.read_in_parts(store, args["row"]):
        return f"{args['row']}: {why}"
    return refuse_limits(store, args, said, eng)


def refuse_limits(store: EventStore, args: Mapping[str, Any], said: bool, eng: Engagement) -> str | None:
    """Why a steer, an interruption or a stage is refused for its limits: the source of one does not resolve."""
    if not (limits := args.get("limits")):
        return None
    row = args["row"]
    denied = {g["next_step"] for g in GT.recorded(store, lambda h: h.denied(handler=row))}
    return SDG.limit_refusal(store.state, row, limits, sections=rule_sections(), roe=roe_keys(eng), denied=denied)


def rule_sections() -> frozenset[str]:
    """The numbers of the sections of rules/core.md (`## 7.`, `## 5b.`) in the content the run reads."""
    text = (content_dir() / "rules" / "core.md").read_text(encoding="utf-8")
    return frozenset(m.group(1) for m in re.finditer(r"^## ([0-9]+[a-z]?)\.", text, re.MULTILINE))


def roe_keys(eng: Engagement) -> frozenset[str]:
    """The keys the engagement's rules of engagement set, dotted under `roe.` (`roe.scan.default_credentials`)."""
    def walk(prefix: str, value: Any) -> Iterator[str]:
        if isinstance(value, Mapping):
            for k, v in value.items():
                yield from walk(f"{prefix}.{k}", v)
        elif value is not None:
            yield prefix
    return frozenset(walk("roe", eng.roe.model_dump(exclude_unset=True, exclude_none=True)))


def build_goal(args: Mapping[str, Any], store: EventStore, cfg: Mapping[str, Any]) -> dict[str, Any]:
    """`goal(text, record[, rows])` as the planner's new result goal, whose author and confirmation the store stamps, or
    `goal(withdraw, reason)` as the withdrawal of one."""
    if args.get("withdraw"):
        return {"kind": "goal.withdraw", "id": args["withdraw"], "reason": args["reason"]}
    return {"kind": "goal.set", "goal_kind": "result", "text": args["text"], "record": args["record"], "rows": list(args.get("rows") or ())}


def _unheld(store: EventStore, names: Sequence[str]) -> str | None:
    """Which of `names` name no record of the ledger for a goal, None when each does."""
    held = GR.said(store, names)
    gone = [r for r in names if r not in held]
    return f"{', '.join(gone)}: the ledger holds no such record: name {M.RECORD_NAMES}" if gone else None


def refuse_goal(store: EventStore, args: Mapping[str, Any], said: bool, eng: Engagement) -> str | None:
    """Why the planner's new goal is refused: the ledger does not hold the record it rests on, or as many of its goals as may
    be are open. A withdrawal is the store's to judge."""
    if not args.get("record"):
        return None
    if len(found := GL.found(store.state)) >= M.GOALS_FOUND_MAX:
        return (f"{', '.join(g['id'] for g in found)}, which you stated from what the run found, are open, and {M.GOALS_FOUND_MAX} "
                "are the most at once: state another once one of them is met or withdrawn")
    return _unheld(store, [args["record"]])


# The planner's events that are its request to the pass, as those of the control kinds are: the pass admits them as the
# ledger stands in the write that applies them.
ASKED_KINDS = frozenset({"goal.withdraw"})


def build_goal_met(args: Mapping[str, Any], store: EventStore, cfg: Mapping[str, Any]) -> dict[str, Any]:
    """`goal_met(goal, results)` as the planner's `goal.met`."""
    return {"kind": "goal.met", "id": args["goal"], "results": args["results"]}


def refuse_goal_met(store: EventStore, args: Mapping[str, Any], said: bool, eng: Engagement) -> str | None:
    """Why the planner's `goal_met` is refused: the checklist scan's next pass would open an evidence facet of the goal
    on a row whose result it names. What the ledger holds already is the store's to refuse, and is asked first."""
    from . import checklists as CK  # a cycle: the scan imports `tracking`, which imports this module

    try:
        live, repo = CL.in_force(content_dir(), eng.work, eng.checklists, CK.pipeline_facts())
    except CL.ChecklistFault as e:
        return f"content invalid: {e}"
    with store.borrowed() as (st, mp):
        store.admitted(st, mp, build_goal_met(args, store, {}), actor=ACTOR)
        owed = [f"{decl} opens an evidence facet of {args['goal']} on {si} at the scan's next pass"
                for si in dict.fromkeys(r["row"] for r in args["results"])
                for decl in CK.evidence_unopened(st, mp, si, args["goal"],
                                                 repo if TR.row_kind(st, si) == TR.REPOSITORY else live)]
    return f"{'; '.join(owed)}: the goal is met once what shows it is in evidence" if owed else None


def build_goal_records(args: Mapping[str, Any], store: EventStore, cfg: Mapping[str, Any]) -> dict[str, Any]:
    """`goal_records(answers, leads)` as the planner's `goal.records`."""
    return {**args, "kind": GR.KIND}


def refuse_goal_records(store: EventStore, args: Mapping[str, Any], said: bool, eng: Engagement) -> str | None:
    """Why the planner's `goal_records` is refused: the ledger does not hold a record it names, or no scout may settle
    one of its leads on that lead's host."""
    ev = M.GoalRecords.model_validate(args)
    if why := _unheld(store, list(dict.fromkeys(r for a in ev.answers for r in a.records))):
        return why
    return "; ".join(filter(None, (TG.no_scout(store, eng, x.lead, PK.host_for(store.state, x.lead, x.host or "")) for x in ev.leads))) or None


_BUILT: dict[D.PlannerDirective, Directive] = {
    "goal": Directive(build_goal, refusal=refuse_goal), "goal_met": Directive(build_goal_met, refusal=refuse_goal_met),
    "goal_records": Directive(build_goal_records, refusal=refuse_goal_records),
    "queue": Directive(build_queue, refusal=refuse_queue, cleared_by="stage"), "lead": Directive(build_lead),
    "rule": Directive(build_rule), "rank": Directive(build_rank),
    "condition": Directive(build_condition, refusal=refuse_condition), "meets": Directive(build_meets, refusal=refuse_meets),
    "steer": Directive(build_steer, refusal=refuse_steer), "order": Directive(build_order, ORDER),
    "ask": Directive(build_ask, refusal=refuse_ask),
    "stage": Directive(build_stage, STAGE, refusal=refuse_limits, note=scope_order),
    "open_surface": Directive(build_surface, OPEN_SURFACE, refusal=refuse_surface),
    "interrupt": Directive(build_interrupt, INTERRUPT, refusal=refuse_steer, interrupts=True),
    "retire": Directive(_ends("retire"), RETIRE, interrupts=True),
    "wrap_up": Directive(_ends("wrap_up"), WRAP_UP, interrupts=True),
    "promote": Directive(build_promote, PROMOTE, refusal=refuse_promote)}
TABLE: dict[str, Directive] = {**_BUILT}        # looked up by a called tool's name, a string that may be no directive
# what an event of the planner's did, by its kind; `did` tells those whose kind stands for several apart
_DID = {"coverage.queue": "queue", "coverage.tracks": "open_surface", "lead.add": "lead", "facet.rule": "rule", "facet.rank": "rank",
        "deadend.condition": "condition", "deadend.meet": "meets", "goal.set": "goal", "goal.withdraw": "goal", "goal.met": "goal_met",
        "goal.records": "goal_records", "order.add": "order"}
CARDED = "card"             # what a directive that became a card did: it waits for the operator
DID = tuple(dict.fromkeys((*_DID.values(), "steer", "interrupt", "keep", "amend", "replace", "retire", "wrap_up", "ask", IV.GATE_KIND, CARDED)))


def did(event: Mapping[str, Any]) -> str:
    """What the planner's `event` did, one of `DID`: the word the pages tell it by."""
    kind = event["kind"]
    if kind in ("coverage.stage", "handler.end"):
        return str(event["how"])
    if kind == "steer":
        return "interrupt" if event.get("interrupt") else "steer"
    if kind == "gate.open":
        return IV.GATE_KIND if event["gate_kind"] == IV.GATE_KIND else "ask"
    return _DID[kind]


ONE_PER_TURN = "this turn interrupted a running session already: one interruption per turn"


def refusal(name: str, store: EventStore, args: Mapping[str, Any], said: bool, eng: Engagement,
            cfg: Mapping[str, Any]) -> str | None:
    """Why directive `name` is refused, under every setting `cfg` that lets the planner clear the refusal. `said`: the
    turn holds a message of the operator's."""
    d = TABLE.get(name)
    if d is None or d.refusal is None or (d.cleared_by is not None and not directs(d.cleared_by, cfg)):
        return None
    return d.refusal(store, args, said, eng)


def directs(name: str, cfg: Mapping[str, Any]) -> bool:
    """Whether directive `name` takes effect: the session is on `direct` and `planner_directs` names it."""
    return directs_in(cfg, name)


def applies(name: str, cfg: Mapping[str, Any], mode: str, args: Mapping[str, Any] | None = None) -> Directive | None:
    """The entry of directive `name` when the turn records it as the planner's, None when it becomes a card or a journal
    entry."""
    d = TABLE.get(name)
    return (d if d is not None and directs(name, cfg)
            and not (d.card is not None and mode == SUPERVISED and d.card.takes(args)) else None)


def carded(name: str, cfg: Mapping[str, Any], mode: str, args: Mapping[str, Any] | None = None) -> Card | None:
    """The card that directive `name` becomes, None when the turn records or journals it."""
    d = TABLE.get(name)
    return (d.card if d is not None and d.card is not None and mode == SUPERVISED and directs(name, cfg)
            and d.card.takes(args) else None)


def admitted(d: Directive, store: EventStore, args: Mapping[str, Any], cfg: Mapping[str, Any], mode: str, *,
             st: dict | None = None) -> None:
    """Raises `Refused` when the store would not admit the event of `d` from who would record it. Nothing is applied. A
    card's own rule, asked of snapshot `st` or the store's, stands for that admission."""
    card = d.card if mode == SUPERVISED and d.card is not None and d.card.takes(args) else None
    if card is not None and card.rule is not None:
        if (why := card.rule(store.state if st is None else st, args)) is not None:
            raise Refused(why)
        return
    build = card.event if card is not None and card.event is not None else d.build
    event = build(args, store, cfg)
    with store.pinned():            # the write that records the stage judges this again
        if not RQ.answers(Head(store.log, store.projected), event):
            raise Refused(STALE.format(of=event["of"], row=event["scope_item"]))
    # a promotion's gate is no record of the operator's: his card stands for the planner's ask
    by = OPERATOR if card is not None and OPERATOR in K.KINDS[event["kind"]].writers else ACTOR
    store.admitted(*store.snapshot(), event, actor=by)


def awaits_reading(c: Coordinator, name: str, seq: int, since: str) -> bool:
    """Whether what the record at `seq` calls for waits for the planner, whose directive `name` would answer it: until a
    turn looked up to `seq`, and at most `READING_WAIT_S` from `since`, a UTC stamp."""
    if not directs(name, c.cfg) or not c.planner_on or W.position(c.store).seen_to >= seq:
        return False
    waited = seconds_since(since)       # a `since` that is no stamp waits for nothing
    return waited is not None and waited < READING_WAIT_S
