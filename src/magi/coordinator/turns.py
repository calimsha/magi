"""One turn of the planner's session. docs/architecture/sessions.md ("The planner's session") and operator.md ("The
planner's thread") tell why a turn starts, what it reads and what its directives do.

`turn` is the one way a turn runs, in a run or outside one. These rules hold over its steps:
- The turn lock is held from the claim to the end of the turn's thread record, so one turn runs at a time.
- The newest turn record in the ledger says what was read and which session to resume. A cut turn's wake stays owed.
- The thread alone says which messages a turn answered. A turn takes those that came while it runs, with the result of
  its session's next call, and each session it opens later reads all it holds in its prompt.
- Once the run's stop is read, no session starts. A turn that the stop ends before any session's backend opened
  leaves no ledger record, and its messages wait.
- A directive is recorded, made a card or journaled only while its call is live, checked last before the write.
- `turn` returns its control records unwritten: the holder of the coordinator's lock writes them."""
from __future__ import annotations

import asyncio
import json
import threading
import time
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

from magi.config import defaults as D
from magi.config.schema import no_binding
from magi.engagement import threads as TH
from magi.engagement.layout import coordinator_status, live_run_id
from magi.engagement.loader import EngagementError
from magi.engagement.settings import Effective, effective_in, get_effective
from magi.exec.service import CallStopped
from magi.mcp.budget import ToolBudget
from magi.mcp.refusal import ToolRefused
from magi.mcp.registry import TOOLS
from magi.mcp.results import unmarked
from magi.mcp.worker import Steers, WorkerContext, make_exec, planner_context
from magi.pods.manager import PodManager
from magi.redaction import redact_deep
from magi.runtime import context_budget as CB
from magi.runtime import worker_run as WR
from magi.runtime.base import NotStarted, ResumeFailed, SessionEvent, Usage
from magi.runtime.ending import Ending, non_answer
from magi.runtime.prompt import SESSION, build_system_prompt
from magi.state import EventStore, Refused, db
from magi.state import capability as CP
from magi.state import facets as FC
from magi.state import gates as GT
from magi.state import kinds as K
from magi.state import models as M
from magi.state import requests as RQ
from magi.state import staged as SG
from magi.state import standing as SD
from magi.state import steers as SR
from magi.state import tracks as TR
from magi.state import wakes as W
from magi.state.store import Superseded
from magi.state.text import fitted, on_lines
from magi.state.views import planner as PV
from magi.state.views import status as VS

from . import directives as DR
from . import frame as FR
from . import thread as PT
from .answer import Answer, joined
from .chain import ChainWalk, Failed
from .lock import TurnLock

if TYPE_CHECKING:
    from .capacity import Capacity
    from .planner import RefusedBindings

ROLE = "planner"
PICTURE = "picture"         # the planner's tool that writes its picture
CLASSIFY = "classify"       # the planner's tool that names the kind of an operator's message its turn answers
MESSAGE = "message"         # the kind of the operator's message's ledger record (`take`)
# The planner's directives: the tools a turn is served only when the run's coordinator runs it (`registry.Tool.runs`).
DIRECTIVES = frozenset(name for name, t in TOOLS.items() if t.runs)
SHADOWED = "recorded for the operator and applied to nothing: this directive takes no effect now"
ASKED = "the run applies it at its next pass while this run lasts; a refusal reaches you at your next turn"
KEPT = "recorded: it replaces your picture before it, and a later call replaces it"
JOURNAL_MAX = 1000          # characters of a directive's journal entry
PAGE = 32                   # waking records a turn's read renders at a time, until its digest is full (`_read`)
SETTLED_MAX = 2_000         # characters of the settled requests a turn reads
UNSHOWN = 8                 # the kinds of record that a turn's prompt counts because its digest does not show them
EMPTY = "say something (a question, or a line starting with / for a command)"
OUTSIDE: FR.Part = ("OUTSIDE THE RUN",
                    "No run answers the operator now: this turn runs outside one, and you hold no directive.")

Log = Callable[[str], None]
OnRecord = Callable[[dict[str, Any]], None]
# The registry's check of a proposed console line, passed in by whoever runs the turn (`commands.cards.checker`):
# the proposal to store (line, slug, args, level), or `mcp.refusal.ToolRefused` naming why the line is refused.
Check = Callable[[str], dict[str, Any]]
ANSWER_ONLY = "a card is proposed only in answer to the operator's message: this turn holds none"


@dataclass(frozen=True)
class Wake:
    """Why a turn runs: the `cause` of the oldest waking record not looked at. A gate's opening counts up to `judged`,
    the head that the gate pass judged; None: every one does."""
    cause: M.WakeCause
    judged: int | None = field(default=None, compare=False)


@dataclass(frozen=True)
class Said:
    """Why a turn runs: the operator's messages that wait in the thread, which the turn reads under its lock."""
    cause: M.WakeCause = W.SAID


@dataclass(frozen=True)
class Turned:
    """What the holder of the coordinator's lock records of a turn: `events`, its walk's hops then its record, in one
    write. `free` is False when another holder had the turn lock."""
    events: tuple[dict[str, Any], ...] = ()
    free: bool = True


@dataclass
class _Came:
    """What a turn's sessions came to, summed over them."""
    tool_calls: int = 0
    tool_refusals: int = 0
    directives: int = 0
    applied: int = 0                # of the directives, those recorded as the planner's
    refused_on: list[str] = field(default_factory=list)
    lost: bool = False              # the session to resume could not be loaded
    gauge: Usage | None = None      # the context of the session that answered, after its turn
    fixed: int = 0                  # that session's fixed prompt in tokens, as its first turn measured it; 0: not measured
    text: str = ""                  # the answer of the session that answered
    failed: dict[str, str] = field(default_factory=dict)   # why each binding that answered nothing did not
    asked: list[str] = field(default_factory=list)          # the bindings whose session the turn opened, in order
    opened: list[str] = field(default_factory=list)         # of those, each whose backend opened (`one_shot`)
    interrupted: bool = False       # a directive of the turn interrupts a running session (`directives.ONE_PER_TURN`)
    kinds: dict[str, M.MessageKind] = field(default_factory=dict)   # each operator's message it classified, by id
    held: threading.Lock = field(default_factory=threading.Lock)     # guards `interrupted` across the tools' threads


@dataclass
class _Held:
    """The operator's messages whose text a session of the turn has, oldest first: those that opened it and those a
    result brought (`_arrived`). `records` are the thread's others, as the last of them found it."""
    said: list[dict[str, Any]] = field(default_factory=list)
    records: list[dict[str, Any]] = field(default_factory=list)


@dataclass(frozen=True)
class _Read:
    """What a turn read under its lock before any session, the ledger at one head. `found` are the records rendered,
    and `digest` shows the first `shown` of them, up to position `through`. `held` alone changes as the turn runs."""
    upto: int                       # the ledger's head
    at: W.Position
    found: list[W.Record]
    digest: str
    shown: int
    through: int
    gates: list[int]
    questions: list[str] = field(default_factory=list)
    held: _Held = field(default_factory=_Held)
    last: str = ""                  # the id of the last record of the thread's file as the turn began, "" for none
    # what the rows the shown records touched gained since the position read (`_gained`), and the stages that wait on
    # their hosts
    reading: str = ""
    fp: str | None = None           # the fingerprint of what the plan rests on at `upto` (`wakes.fingerprint`)
    asked: str = ""                 # its own requests settled after the position read up to `through` (`_settled`)
    conditions: str = ""            # the dead ends that wait for a condition, when a record shown is an access or a credential
    unshown: str = ""               # the records from the position read up to `through` that the digest leaves out (`_unshown`)
    footholds: str = ""             # those that a record shown gave first (`views.planner.gained`)
    goals: str = ""                 # … and then the open goals read backwards


def effective(rt: Any, eng_dir: Path) -> dict[str, Any]:
    """harness.yaml with the engagement's role overrides, none from an engagement that does not load. The file is read
    again first when it changed, since no beat reloads it outside a run."""
    if (reload := getattr(rt, "reload_if_changed", None)) is not None:
        reload()
    try:
        return get_effective(eng_dir, cfg=rt.cfg).cfg
    except EngagementError:
        return rt.cfg


def refusal(rt: Any, eng_dir: Path) -> str | None:
    """Why a new message to the planner is refused: its role names no binding in the settings in force."""
    return no_binding(effective(rt, eng_dir), (ROLE,))


def pending(store: EventStore, *, idle: bool = False, judged: int | None = None,
            quiet: Callable[[EventStore, Mapping[str, Any] | None], bool] | None = W.quiet) -> Wake | None:
    """The wake the ledger owes the planner, if any. `idle` counts a standstill, and `judged` is that of `Wake`. While
    `quiet` holds of the newest turn, a cause in `wakes.QUIET` counts for nothing."""
    with store.pinned():
        turn = store.log.last(W.TURN)               # its `seen_to` is `wakes.position`'s, whatever a reset closed
        after = turn["seen_to"] if turn else 0
        got = W.first(store, after, idle=idle, judged=judged)
        if quiet is not None and got is not None and got[1] in W.QUIET and quiet(store, turn):
            got = W.first(store, after, idle=idle, judged=judged, causes=W.LOUD)
    return None if got is None else Wake(got[1], judged)


ORDERS_HEAD = "STANDING ORDERS (the operator's are the operator's word; yours are your limits, which only the operator lifts)"


def take(eng_dir: Path, text: str) -> dict[str, Any]:
    """The operator's message as the thread stored it. Its ledger record is written first, under the thread's lock, so a
    message whose record the ledger refuses stays out of the thread."""
    mid = TH.new_id()

    def admit() -> None:
        with EventStore(eng_dir) as store:
            store.apply(M.Message(thread=TH.PLANNER, id=mid, chars=len(text)), actor=W.OPERATOR)
    return TH.post(eng_dir, "operator", text, admit=admit, id=mid)


def _positions(store: EventStore, said: Sequence[Mapping[str, Any]]) -> dict[str, int]:
    """The ledger position of each message's `message` record, for those that have one. The search ends at the start of
    the newest turn that messages opened."""
    want, found, bound = {str(m["id"]) for m in said}, {}, 0
    for e in store.log.backward((MESSAGE, W.TURN)):
        if e["seq"] <= bound or len(found) == len(want):
            break
        if e["kind"] == W.TURN:
            if e.get("cause") == W.SAID and not bound:
                bound = e["started_at"]
        elif e.get("id") in want:
            found[e["id"]] = e["seq"]
    return found


def _memory(st: Mapping[str, Any]) -> list[FR.Part]:
    """What a fresh session reads of the active standing orders, of the planner's own picture and of its status."""
    parts = []
    if orders := SD.active(st):
        parts.append((ORDERS_HEAD, on_lines(SD.order_line(o) for o in orders)))
    if (pic := SD.picture(st)) is not None:
        parts.append((f"YOUR PICTURE (your own earlier reading, written {pic['ts']}: check it against the ledger)",
                      pic["text"]))
    if (told := SD.status(st)) is not None:
        parts.append((f"YOUR STATUS (what the operator reads of the run, written {told['ts']})",
                      on_lines(f"{k}: {told[k]}" for k in M.PlannerStatus.model_fields if told.get(k))))
    return parts


def _hooks(store: EventStore, eff: Effective, came: _Came, log: Log, said: Answer,
           check: Check | None, *, started_at: int, held: _Held
           ) -> tuple[Callable[..., str], Callable[[WorkerContext], None]]:
    """A session's two hooks: what a directive that passed its tool's checks becomes, and what is written of a refused
    one."""
    def entry(ctx: WorkerContext, text: str, **what: Any) -> None:
        ctx.live()
        line = text[:JOURNAL_MAX]
        store.apply(M.Journal(category="planner", text=line))
        said.add("directives", {"line": line, **what})

    def applied(ctx: WorkerContext, d: DR.Directive, args: dict[str, Any]) -> str:
        event = d.build(args, store, eff.cfg)
        did = DR.did(event)
        asked = K.KINDS[event["kind"]].cls == K.CONTROL or event["kind"] in DR.ASKED_KINDS
        if asked:
            event = RQ.request([event], run=live_run_id(store.dir, coordinator_status(store.dir)))
        ctx.live()
        try:
            [delta] = store.apply_many([event], actor=DR.ACTOR, basis=lambda head: RQ.answers(head, event)).deltas
        except Superseded:
            raise ToolRefused(DR.STALE.format(of=event["of"], row=event["scope_item"])) from None
        said.add("directives", {"line": delta, "did": did})
        note = ASKED if asked else d.note(args, store.state, eff.eng) if d.note is not None else None
        return f"{delta}\n{note}" if note else delta

    def carded(ctx: WorkerContext, name: str, card: DR.Card, args: dict[str, Any]) -> str:
        if check is None:
            raise ToolRefused("this session stores no card")
        d = DR.TABLE[name]
        bound: int | None = None            # an interruption's card: the spawn of the session its approval must find
        if card.rule is not None:           # the rule and the row's newest spawn are read of one snapshot
            st, bound = _spawned(store, str(args["row"]))
            DR.admitted(d, store, args, eff.cfg, eff.mode, st=st)
        made = check(card.line(args))
        if card.rule is None:
            DR.admitted(d, store, args, eff.cfg, eff.mode)
        if bound is not None:
            made = {**made, "spawn": bound}
        ctx.live()
        stored = _stored(said, made, str(args.get("reason") or ""), card)
        line = card.said(args)
        said.add("directives", {"line": line, "did": DR.CARDED})
        return f"{line}: the operator's approval runs {stored['line']}"

    def journaled(ctx: WorkerContext, name: str, args: dict[str, Any]) -> str:
        if (d := DR.TABLE.get(name)) is not None:
            DR.admitted(d, store, args, eff.cfg, eff.mode)
        given = redact_deep(args) if store.secret_gated() else args
        entry(ctx, f"shadow {name} {json.dumps(given, ensure_ascii=False)}", name=name, trial=True, args=given)
        return SHADOWED

    def directed(ctx: WorkerContext, name: str, args: dict[str, Any]) -> str:
        if name == PICTURE:
            ctx.live()
            store.apply(M.PictureSet(text=args["text"], status=args.get("status"), started_at=started_at), actor=DR.ACTOR)
            said.picture = True
            return KEPT
        if name == CLASSIFY:
            if all(args["message"] != m["id"] for m in held.said):
                raise ToolRefused(f"{args['message']} is no message of the operator's this turn answers: name each "
                                  "by the id its block gives")
            came.kinds[args["message"]] = args["kind"]
            return f"message {args['message']} classified {args['kind']}"
        if (why := DR.refusal(name, store, args, bool(held.said), eff.eng, eff.cfg)) is not None:
            raise ToolRefused(why)
        cuts = (entry := DR.TABLE.get(name)) is not None and entry.interrupts
        if cuts:
            with came.held:
                if came.interrupted:
                    raise ToolRefused(DR.ONE_PER_TURN)
                came.interrupted = True
        try:
            d = DR.applies(name, eff.cfg, eff.mode, args)
            card = None if d is not None else DR.carded(name, eff.cfg, eff.mode, args)
            got = (applied(ctx, d, args) if d is not None else carded(ctx, name, card, args) if card is not None
                   else journaled(ctx, name, args))
        except BaseException:
            if cuts:
                came.interrupted = False
            raise
        came.directives += 1
        came.applied += d is not None
        return got

    def refused(ctx: WorkerContext) -> None:
        name = (ctx.journal[-1] if ctx.journal else "").split("(", 1)[0]
        if name not in DIRECTIVES:
            return
        took = DR.applies(name, eff.cfg, eff.mode) or DR.carded(name, eff.cfg, eff.mode)
        try:
            entry(ctx, ("" if took else "shadow ") + f"refused {name}", name=name, refused=True, trial=not took)
        except CallStopped:
            return
        except Refused as e:
            log(f"  planner: a refused directive was not journaled: {e}")
    return directed, refused


def _openings(store: EventStore, shown: Sequence[Mapping[str, Any]]) -> list[int]:
    """The gate openings among the records `shown`, whoever decides the gate, each once by the position of the opening
    that left it pending, which a posting of it holds."""
    opened = [e for e in shown if e["kind"] == "gate.open"]
    if not opened:
        return []
    return GT.recorded(store, lambda h: list(dict.fromkeys(
        h.opening_at(e["scope_item"], e["next_step"], e["seq"]) or e["seq"] for e in opened)))


def _questions(shown: Sequence[Mapping[str, Any]]) -> list[str]:
    """The handlers' questions among the records `shown`, oldest first, each `<row>: <question>`."""
    return [f"{e['scope_item']}: {e['question']}" for e in shown if e["kind"] == "handler.ask"]


def _gained(store: EventStore, shown: Sequence[Mapping[str, Any]], after: int, through: int) -> dict[str, list[dict]]:
    """The rows that the shown records touched or made, each with its `kinds.GAINED` events after `after` up to
    `through`. One page of the log is read, from `through` back, so a longer gap keeps its newest records."""
    touched = W.toucher(store.state)
    out: dict[str, list[dict]] = {si: [] for e in shown
                                  for si in (*touched(e), *(W.rows_made(e) if e["kind"] in W.MADE else ()))}
    if out:
        for e in reversed(store.log.newest(K.tagged(K.GAINED), limit=db.TAIL_MAX, before=through + 1)):
            if e["seq"] > after:
                for si in touched(e):
                    if si in out:
                        out[si].append(e)
    return out


def _read(eng_dir: Path, store: EventStore, cause: Wake | Said, idle: bool, *, directs: bool = False) -> _Read | None:
    """What turn `cause` reads, None when nothing is left to read. The ledger is read at one head, a page at a time
    until the digest is full. The records past it are only counted, and follow with the next turn."""
    held, last = _Held(), ""
    with store.pinned():
        if isinstance(cause, Said):     # read after the head: the next turn finds the record of a message this one missed
            filed, pending = TH.read(eng_dir, TH.PLANNER)
            recs = filed if pending is None else [*filed, pending]
            if not (said := TH.waiting(recs)):
                return None
            ids = {m["id"] for m in said}
            held = _Held(said, [r for r in recs if r["id"] not in ids])
            last = filed[-1]["id"]                      # a message waits there, so the file holds a record
        else:
            last = TH.last(eng_dir, TH.PLANNER)
        # the snapshot and the position of one head: a reset up to it closes the session there, one after it the
        # turn's admission does (`started_at`)
        st, mp = store.snapshot()
        upto = int(st.get("last_seq") or 0)
        at = W.position(store)
        view = store.projected(W.WAKES)
        after = max(at.read_to, at.seen_to)
        if isinstance(cause, Wake) and W.first(store, after, idle=idle, judged=cause.judged) is None:
            return None
        unread = view.left(at.read_to, upto, idle=idle)
        waking: list[dict[str, Any]] = []
        found: list[W.Record] = []
        digest, shown, after = "", 0, at.read_to
        while shown == len(found) < unread and (page := W.waking(store, after, upto, idle=idle, limit=PAGE)):
            waking += page
            found += W.records(page, st, mp)
            digest, shown = W.digest(found, later=unread - len(found))
            after = page[-1]["seq"]
        gates = _openings(store, waking[:shown])
        through = upto if shown == unread else found[shown - 1].seq
        gained = _gained(store, waking[:shown], at.read_to, through)
        hosts, running = {TR.host_of(si) for si in gained}, TR.active(st)
        saved = W.saved(store, [si for e in st.get(SG.SECTION) or ()
                                if TR.host_of(si := e["scope_item"]) in hosts and si not in running])
        news = [g for e in waking[:shown] for g in e.get(W.GAINED) or ()]
        reading, fp, footholds, goals = store.read(lambda s, mp: (
            PV.reading(FC.with_proofs(store, CP.with_decisions(store, s)), mp, store.projected(GT.HISTORY), gained,
                       saved=saved, planner=directs, now=datetime.now(UTC)), W.fingerprint(s, mp),
            PV.gained(s, mp, news), PV.goals_back(s, mp) if news else ""))
        asked = _settled(store.projected(RQ.REQUESTS).settled(DR.ACTOR, at.read_to, through))
        conditions = PV.conditions(st) if any(r.cause in ("access", "foothold") or r.word == "cred" for r in found[:shown]) else ""
        unshown = _unshown(store, waking[:shown], at.read_to, through)
    return _Read(upto, at, found, digest, shown, through, gates, questions=_questions(waking[:shown]),
                 held=held, last=last, reading=reading, fp=fp, asked=asked, conditions=conditions, unshown=unshown,
                 footholds=footholds, goals=goals)


def _unshown(store: EventStore, shown: Sequence[Mapping[str, Any]], after: int, through: int) -> str:
    """The line that counts, by kind, what happened after `after` up to `through` and is not among the records `shown`: of
    the kinds a digest may show and those a row gains, none of the planner's own. A longer gap than a page of the log keeps
    its newest records."""
    told = {e["seq"] for e in shown}
    page = store.log.newest({*W.SHOWN, *K.tagged(K.GAINED)}, limit=db.TAIL_MAX, before=through + 1, after=after)
    left = Counter(e["kind"] for e in page if e["seq"] not in told and e["actor"] != ROLE)
    if not left:
        return ""
    kinds = [f"{n} {kind}" for kind, n in sorted(left.items(), key=lambda x: (-x[1], x[0]))]
    more = f" and {len(kinds) - UNSHOWN} more kinds" if len(kinds) > UNSHOWN else ""
    return f"since #{after}, not in the digest: {', '.join(kinds[:UNSHOWN])}{more}; ledger_events(kind=<kind>) reads one"


def _run_now(store: EventStore, eff: Effective, read: _Read, *, fresh: bool) -> FR.Part:
    """The part that opens the ledger's: where the run stands as the prompt is built, and what the digest does not show."""
    with store.borrowed() as (st, mp):
        marks = {h["scope_item"]: h.get("aside_at") or SR.course(h) for h in st.get("handlers") or () if h.get("status") == "active"}
        at = {e["seq"]: e["ts"] for e in store.log.recorded_at({n for n in marks.values() if n})}
        now = VS.run_now(st, mp, eff.work.order.facets, {si: at[n] for si, n in marks.items() if n in at}, fresh=fresh,
                         now=datetime.now(UTC))
    return "THE RUN NOW", now + (f"\n{read.unshown}" if read.unshown else "")


def _settled(rows: Sequence[RQ.Row]) -> str:
    """The planner's settled requests, one line each: what it asked, the state and, unless applied, why."""
    def line(r: RQ.Row) -> str:
        asked = ", ".join(f"{e['kind']} {e.get('scope_item') or ''}".rstrip() for e in r.events)
        return f"request #{r.at} ({asked}): {r.state}" + ("" if r.state == "applied" else f": {r.refusal or r.why}")
    return "\n".join(fitted([line(r) for r in rows], SETTLED_MAX,
                            lambda n: f'(+{n} later ones: ledger_events(kind="receipt") reads them)'))


def _woke(cause: Wake | Said, read: _Read) -> list[FR.Part]:
    """The prompt parts on the ledger: the digest, the footholds its records gave with the open goals, the rows they touched, the dead
    ends an access may open again, the planner's settled requests."""
    asked = [(f"YOUR REQUESTS SETTLED SINCE #{read.at.read_to}", read.asked)] if read.asked else []
    if not read.found:
        return asked
    span = f"THE LEDGER SINCE YOU LAST READ (#{read.at.read_to} to #{read.through})"
    held = [(head, text) for head, text in (
        ("FOOTHOLDS THESE RECORDS GAVE (the way there, the checklist steps open on the host, the credentials that got in elsewhere and nobody tried there)", read.footholds),
        ("THE OPEN GOALS, READ BACKWARDS (where the run stands on the hosts of each)", read.goals)) if text]
    rows = ([(f"THE ROWS THESE RECORDS TOUCHED (what each gained since #{read.at.read_to})", read.reading)]
            if read.reading else [])
    waits = ([("DEAD ENDS THAT WAIT FOR A CONDITION (`meets` records that a judgement is met, by a credential too)", read.conditions)]
             if read.conditions else [])
    return [(span if isinstance(cause, Said) else f"WOKEN BY {cause.cause}: {span}", read.digest), *held, *rows, *waits, *asked]


def _told(said: Sequence[Mapping[str, Any]]) -> str:
    """The operator's messages `said` as a session reads them, each under its id."""
    return "\n\n".join(f"[message {m['id']}]\n{m.get('text') or ''}" for m in said)


def _message(store: EventStore, held: _Held, *, resumed: bool, live: bool) -> list[FR.Part]:
    """What the prompt of a turn that holds messages of the operator's ends with."""
    since = FR.since_last(held.records) if resumed else ""
    parts: list[FR.Part] = [("SINCE YOUR LAST TURN", since)] if since else []
    if not live:
        parts.append(OUTSIDE)
    if mentions := FR.mentioned(store, "\n".join(str(m.get("text") or "") for m in held.said)):
        parts.append(("MENTIONED", mentions))
    head = "OPERATOR" if len(held.said) == 1 else f"OPERATOR ({len(held.said)} messages, oldest first)"
    return [*parts, (head + " (classify each by its message id)", _told(held.said))]


MESSAGE_CALLS = 12     # the counted tool calls a turn has left at least as the first of the operator's messages reaches it


def _budget(eff: Effective, cause: Wake | Said) -> ToolBudget:
    """The one tool-call budget that a turn's sessions share."""
    if isinstance(cause, Said):
        return ToolBudget(MESSAGE_CALLS, stall_window=0,
                          finish="answer the operator")
    return ToolBudget(D.limit(eff.cfg, ROLE, "max_tool_calls"), stall_window=0, finish="end your turn")


def _arrived(held: _Held, said: Answer, budget: ToolBudget, log: Log) -> Steers:
    """The operator's messages that came while the turn runs, as the text a result carries and its claim. The turn holds
    them once that result went back, and gives them back when it did not."""
    try:
        new, records = said.take()
    except OSError as e:
        log(f"  planner: the messages that wait were not taken ({e}): the session's next call takes them")
        return None
    if not new:
        return None
    if not held.said:                   # the first the turn holds: a later one adds no call
        budget.raise_cap(max(0, budget.calls + MESSAGE_CALLS - (budget.cap or 0)))

    def settle(sent: bool) -> None:
        if sent:
            held.said, held.records = [*held.said, *new], records
        else:
            said.release([m["id"] for m in new])
    return _told(new), settle


def _spawned(store: EventStore, row: str) -> tuple[dict, int]:
    """The ledger's snapshot and the position of row `row`'s newest spawn in it, 0 when it has none. Both are read again
    while the log holds a spawn newer than the snapshot."""
    while True:
        st = store.state
        spawn = store.log.scoped(row, ("handler.spawn",))
        if spawn is None or spawn["seq"] <= int(st.get("last_seq") or 0):
            return st, spawn["seq"] if spawn is not None else 0


# The commands a session may propose whose card a directive also makes, by slug: the proposal is that card (`_stored`).
PROPOSED_CARDS = {DR.SURFACE_COMMAND: DR.OPEN_SURFACE, DR.PROMOTE_COMMAND: DR.PROMOTE}


def _once(card: DR.Card, made: Mapping[str, Any]) -> Callable[[list[dict[str, Any]]], None]:
    """The check that keeps a card out while an unsettled one of its commands names the same (`directives.Card.key`)."""
    key, slugs = card.key(made["args"]), card.slugs or (made["slug"],)

    def admit(recs: list[dict[str, Any]]) -> None:
        if same := [p for p in TH.unsettled(recs, *slugs) if card.key(p.get("args") or {}) == key]:
            raise ToolRefused(f"the card {same[0].get('line')} waits for the operator already: "
                              + ("a row holds one card among /steer!, /retire and /handback" if card.slugs
                                 else "it is stored once"))
    return admit


def _stored(said: Answer, made: dict[str, Any], why: str, card: DR.Card | None) -> dict[str, Any]:
    """Card `made`, stored on the turn's pending record after the chip of the call that made it. `_once` is checked for
    a directive's `card` under the thread's lock, in the write that stores it."""
    said.flush()
    stored = TH.add_proposal(said.eng_dir, said.tid, said.mid, {**made, "why": TH.fit(said.eng_dir, why, M.SAID_MAX)},
                             if_pending=True, admit=None if card is None else _once(card, made))
    if stored is None:
        raise RuntimeError("the turn holding the proposal is gone or ended: its card is not stored")
    return stored


def _proposer(held: _Held, said: Answer, check: Check | None) -> Callable[[str, str], str]:
    """The hook of the session's `propose`. The call's chip is recorded before anything is refused, so a refused
    proposal shows in the thread too."""
    def proposed(line: str, why: str) -> str:
        said.chip_once("propose", line)
        if not held.said:
            raise ToolRefused(ANSWER_ONLY)
        if check is None:
            raise ToolRefused("this session proposes nothing")
        made = check(line)
        stored = _stored(said, made, str(why), PROPOSED_CARDS.get(made["slug"]))
        return f"proposed {stored['line']}: its card waits for the operator's decision"
    return proposed


# The guard of whoever runs a turn (`turn`): the harness.yaml the turn runs under when it may run, else None.
Admit = Callable[[], dict[str, Any] | None]


async def turn(rt: Any, eng_dir: Path, cause: Wake | Said, *, capacity: Capacity,
               refusals: RefusedBindings, log: Log, on_event: Callable[[SessionEvent], None] | None = None,
               on_record: OnRecord | None = None, live: bool = True, check: Check | None = None,
               admit: Admit | None = None, on: Callable[[], bool] | None = None, off_loop: bool = False,
               stopping: Callable[[], bool] | None = None) -> Turned:
    """One turn of the planner's session. It runs nothing when the turn lock is held, when `admit` or `on` says no, or
    when nothing is left to read. `live`: the run's coordinator runs it; `off_loop`: the claim runs in a thread."""
    async with TurnLock(eng_dir) as lock:
        if not lock.held:
            return Turned(free=False)
        stop = threading.Event()                    # set by a cancel during the claim (`_joined`)

        def claim() -> _Claim | None:
            # The lock is ours, so a record still pending lost its writer. It is ended first: the messages it took then
            # wait again for the guard and the reading below.
            try:
                TH.interrupt(eng_dir, TH.PLANNER, PT.INTERRUPTED)
            except OSError as e:
                log(f"  planner: a record a dead turn left pending was not ended ({e}): this turn goes on")
            cfg = rt.cfg if admit is None else admit()      # nothing is awaited between the guard and the claim
            if cfg is None:
                return None
            with EventStore(eng_dir) as st:
                return _claim(eng_dir, st, cause, cfg, live, log, stop, on)
        claimed = await _joined(eng_dir, claim, stop, log) if off_loop else claim()
        if claimed is not None:
            with EventStore(eng_dir) as store:
                return await _locked(rt, eng_dir, store, cause, claimed, capacity, refusals, log, on_event, on_record,
                                     live, check, stopping)
    return Turned()


@dataclass(frozen=True)
class _Claim:
    """What a turn claimed as it was admitted. `unbound` says why the operator's messages get no model, None when they
    do."""
    eff: Effective
    read: _Read
    said: Answer
    unbound: str | None


class _Withdrawn(Exception):
    """The claim withdrawn before its record is written. Its argument is the line to log, None for a cancel."""


def _claim(eng_dir: Path, store: EventStore, cause: Wake | Said, cfg: dict[str, Any], live: bool, log: Log,
           stop: threading.Event, on: Callable[[], bool] | None = None) -> _Claim | None:
    """The turn's settings, what it reads and its pending thread record. None leaves the messages waiting: nothing to
    read, a cancel, the session turned off, or a message's record that could not be written."""
    eff = effective_in(store, cfg)
    if (read := _read(eng_dir, store, cause, W.idle_wakes(eff.cfg), directs=DR.directs("rank", eff.cfg))) is None:
        return None

    def admitted() -> None:             # asked under the thread's lock, before the record is written
        if stop.is_set():
            raise _Withdrawn(None)
        if on is not None and not on():
            raise _Withdrawn("  planner: the session was turned off before the turn's record was written: no turn")
    unbound = no_binding(eff.cfg, (ROLE,)) if isinstance(cause, Said) else None
    new = [r.text for r in read.found[:read.shown] if r.seq > read.at.seen_to]
    try:
        said = PT.turn_record(eng_dir, cause.cause, [] if unbound else read.gates, read=[] if unbound else new,
                              said=[m["id"] for m in read.held.said], last=read.last, outside=not live,
                              questions=[] if unbound else read.questions, admit=admitted)
    except _Withdrawn as e:
        if e.args[0]:
            log(e.args[0])
        return None
    if isinstance(cause, Said) and not said.mid:
        log("  planner: the turn's record could not be written to its thread: the messages wait for the next turn")
        return None
    return _Claim(eff, read, said, unbound)


async def _joined(eng_dir: Path, claim: Callable[[], _Claim | None], stop: threading.Event,
                  log: Log) -> _Claim | None:
    """`claim` run in a worker thread and awaited to its end, a cancel raised only then, with the record it wrote ended.
    The future is no task, so the loop's end, which cancels every task, leaves the worker running."""
    worker = asyncio.get_running_loop().run_in_executor(None, claim)
    if not await joined(worker, stop.set):
        return worker.result()
    if worker.exception() is None and (claimed := worker.result()) is not None:
        try:
            TH.interrupt(eng_dir, TH.PLANNER, PT.INTERRUPTED, mid=claimed.said.mid)
        except OSError as e:
            log(f"  planner: the record of a turn cancelled as it claimed was not ended ({e})")
    raise asyncio.CancelledError


async def _locked(rt: Any, eng_dir: Path, store: EventStore, cause: Wake | Said, claimed: _Claim, capacity: Capacity,
                  refusals: RefusedBindings, log: Log, on_event: Callable[[SessionEvent], None] | None,
                  on_record: OnRecord | None, live: bool, check: Check | None,
                  stopping: Callable[[], bool] | None) -> Turned:
    eff, read, said, unbound = claimed.eff, claimed.read, claimed.said, claimed.unbound
    held = read.held
    if on_record is not None and (rec := TH.record(eng_dir, TH.PLANNER, said.mid)) is not None:
        on_record(rec)
    if unbound is not None:
        log(f"  planner: {unbound}: the operator's messages are answered with that, no model is asked")
        await said.end(state="error", binding=None, error=unbound, asked=[])
        return Turned()
    came = _Came()
    hops: list[dict[str, Any]] = []
    walk = ChainWalk(capacity, ROLE, hops.append, on=read.at.binding if read.at.session_id else None)
    late = ""
    got: tuple[str, str] | None = None
    try:
        woke = _woke(cause, read)
        frame: list[FR.Part] = []

        def prompt(*, resumed: bool) -> str:
            """What a session of the turn is opened with: a fresh one reads the frame too, the same at every attempt. No
            text of it, a record's or a file's, opens or closes a block of the harness."""
            if not resumed and not frame:
                facets = store.read(lambda s, mp: PV.open_facets(s, mp, planner=DR.directs("rank", eff.cfg)))
                frame.extend([*FR.brief_part(eng_dir),
                              ("SNAPSHOT", FR.snapshot(eng_dir, store, eff.max_cost_usd)),
                              *([("OPEN FACETS (in your rank, then as recorded)", facets)] if facets else []),
                              *_memory(store.state)])
            parts = [_run_now(store, eff, read, fresh=not resumed), *woke]
            if not resumed:
                thread = FR.summary(held.records)
                parts = [*frame, *([("THIS THREAD SO FAR (a summary of its earlier records)", thread)] if thread else []),
                         *parts]
            return unmarked(FR.joined([*parts, *(_message(store, held, resumed=resumed, live=live) if held.said else [])]))
        system = build_system_prompt(Path(rt.content_dir), ROLE, eff.eng, eff.work, eff.owner, rt.skills, planner=SESSION)
        ex = make_exec(store, PodManager.container_for(eff.eng),
                       soft_limit=float(eff.cfg["exec"]["soft_limit_seconds"]), client=getattr(rt, "client", None), gateway=eff.eng.pod.gateway)
        directed, refused = _hooks(store, eff, came, log, said, check, started_at=read.upto, held=held)
        budget = _budget(eff, cause)

        def events(e: SessionEvent) -> None:
            said.on_event(e)
            if on_event is not None:
                on_event(e)

        def halted() -> None:                   # the run's stop: while it holds no session of the turn starts
            if stopping is not None and stopping():
                raise NotStarted("the run is stopping: no session of the planner's turn starts")

        async def session(b: str, _reserved: bool) -> tuple[str, str] | Failed[tuple[str, str] | None]:
            came.asked.append(b)
            calls = came.tool_calls                             # before the binding's sessions

            async def one(resume: str | None):
                # a context serves one session: its hub stops it for good as the session ends
                ctx = planner_context(store, eng_dir, rt.skills, ex, budget=budget, in_run=live,
                                      on_directive=lambda name, args: directed(ctx, name, args),
                                      on_propose=_proposer(held, said, check),
                                      message_poll=lambda: _arrived(held, said, budget, log))
                if live:
                    ctx.on_refusal = lambda _text: refused(ctx)
                said.attempt()
                text = prompt(resumed=resume is not None)
                try:
                    return await rt.one_shot(eng_dir, binding_name=b, system_prompt=system,
                                             text=text, role=ROLE, ctx=ctx,
                                             resume_session_id=resume, on_event=events,
                                             usage_worker=W.usage_worker(cause.cause), stopping=stopping,
                                             on_start=lambda: came.opened.append(b))
                except Exception:
                    if b not in came.opened:    # it failed before its backend opened: under the stop, it is stopped
                        halted()
                    raise
                finally:
                    came.tool_calls += ctx.tally.calls
                    came.tool_refusals += sum(ctx.tally.refused.values())
            capacity.reserve(b)
            try:
                try:
                    sid, r = await one(read.at.session_id if b == read.at.binding and not came.lost else None)
                except ResumeFailed as e:
                    came.lost = True
                    log(f"  planner: its session could not be resumed ({e}): a fresh one reads the frame")
                    sid, r = await one(None)
            except NotStarted:                  # the run's stop: this session did not start, and none follows it
                came.asked.remove(b)
                raise
            except Exception as e:  # noqa: BLE001 - the chain's next binding is asked
                log(f"  planner: {e}")
                came.failed[b] = str(e)[:200]
                walk.capacity.provider_failed(b, Ending.ERROR, str(e)[:200])
                return Failed(Ending.ERROR, None, why=str(e)[:200])
            finally:
                capacity.release(b)
            if (unanswered := non_answer(ROLE, b, r)) is not None:
                status, why = unanswered
                came.failed[b] = why[:200]
                walk.capacity.provider_failed(b, status, why[:200])
                came.refused_on += [b] if status is Ending.REFUSAL else []
                return Failed(status, None, why=why[:200])
            # a message is answered by the words that follow it
            if not (said.words() if said.text else r.text).strip() and (held.said or came.tool_calls == calls):
                came.failed[b] = "an empty answer"
                return Failed(Ending.EMPTY_TURN, None)
            came.gauge, came.text = r.usage, said.text or r.text
            came.fixed = read.at.fixed_prompt if sid == read.at.session_id else r.fixed_prompt
            return b, sid

        number, passed = refusals.begin()
        walk.refused.update(passed)
        t0 = time.monotonic()
        try:
            got = (await asyncio.wait_for(walk.run(session, label="planner turn", log=log, sessions=2, refusal=halted),
                                          WR.PLANNER_TURN_S)).result
        except TimeoutError:
            if not came.opened:             # no backend opened by the deadline: under the stop, the turn is stopped
                halted()
            late = f"no answer within its {WR.PLANNER_TURN_S:.0f}s"
            log(f"  planner turn: {late}")
        except NotStarted:                  # once a session opened, the turn ends as that session's outcome makes it
            if not came.opened:
                raise
            log("  planner turn: the run is stopping: no further binding is asked")
        finally:
            refusals.end(number, walk.refused, got[0] if got else None, came.failed)
        record = _record(eff, cause, read, got, came, _positions(store, held.said) if got else {},
                         int((time.monotonic() - t0) * 1000), log)
    except BaseException as e:
        await said.end(**PT.cut_short(e, started=bool(came.opened)), asked=came.asked)
        if isinstance(e, NotStarted):           # the turn ends with no session: no record moves its cause
            return Turned()
        raise
    await said.end(**_ending(got, came, late))
    return Turned((*hops, record))


def _record(eff: Effective, cause: Wake | Said, read: _Read, got: tuple[str, str] | None, came: _Came,
            taken: Mapping[str, int], ms: int, log: Log) -> dict[str, Any]:
    """The turn's ledger record. It names no session to resume once this one reached its retire line."""
    binding, sid = got or ((None, None) if came.lost else (read.at.binding, read.at.session_id))
    fixed = came.fixed if got else read.at.fixed_prompt
    if got and (why := CB.line(eff.cfg, ROLE, fixed=fixed).reached(came.gauge or Usage())):
        log(f"  planner: its session ended the turn at its retire line ({why}): the next turn starts a fresh one")
        sid = None
    return {
        "kind": "planner.turn", "cause": cause.cause, "seen_to": read.through if got else read.upto,
        "read_to": read.through if got else read.at.read_to, "answered": got is not None, "session_id": sid, "fixed_prompt": fixed,
        "binding": binding, "records": read.shown, "ms": ms, "tool_calls": came.tool_calls,
        "tool_refusals": came.tool_refusals, "directives": came.directives, "applied": came.applied,
        "refused_on": came.refused_on, "started_at": read.upto,
        "messages": [{"at": taken[m["id"]], "kind": came.kinds.get(m["id"], "unclassified")}
                     for m in read.held.said if m["id"] in taken][:M.MESSAGES_MAX],
        "batch": _batch(read.found[:read.shown]), "fp": read.fp}


def _batch(shown: Sequence[W.Record]) -> dict[str, int]:
    """The waking records that a turn read, counted by cause. Those that wake nothing are left out."""
    out: dict[str, int] = {}
    for r in shown:
        if r.cause is not None:
            out[r.cause] = out.get(r.cause, 0) + 1
    return out


def _ending(got: tuple[str, str] | None, came: _Came, late: str) -> dict[str, Any]:
    """The last fields of a turn's thread record: the answer with its binding, or why there is none."""
    if got:
        note = (f"answered on {got[0]}; " + "; ".join(f"{b}: {w}" for b, w in came.failed.items())
                if came.failed else None)
        return {"state": "done", "text": came.text, "binding": got[0], "error": None, "note": note,
                "asked": came.asked}
    why = late or "; ".join(f"{b}: {w}" for b, w in came.failed.items()) or "no binding of its chain could take it"
    return {"state": "error", "binding": None, "error": f"no answer: {why}", "asked": came.asked}
