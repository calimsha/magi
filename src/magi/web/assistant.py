"""The planner's thread as the console shows and serves it: its lines, the operator's messages, the stream of a turn in
flight and the decisions on cards. The thread and the cards are told in docs/architecture/operator.md ("The planner's
thread", "Proposals").

The thread is the queue of the operator's messages. A message is written there first; then the live run is nudged to
answer it, or a `magi turns` process is started where no live run answers.

Approving a card sends only its identity. The card is claimed under the thread's lock, so it runs once, and its stored
arguments run unchanged through `execute`. The approval holds the engagement's approvals lock until the card is settled:
a card still `running` while none holds that lock is ended by the next read of its thread."""
from __future__ import annotations

import asyncio
import contextlib
import logging
import re
import time
from collections import Counter
from collections.abc import AsyncIterator
from dataclasses import dataclass, field
from itertools import groupby
from pathlib import Path
from typing import Any

from fastapi import HTTPException, Request
from starlette.concurrency import run_in_threadpool

from magi.commands import REGISTRY, CommandError
from magi.commands import cards as CA
from magi.commands.core import run_command
from magi.commands.runs import Answering
from magi.config.schema import HarnessConfigError, planner_session
from magi.coordinator import frame as FR
from magi.coordinator import thread as PT
from magi.coordinator import turns as TU
from magi.coordinator.commands import SAID, nudge
from magi.coordinator.gates import operator_waits
from magi.engagement import threads as TH
from magi.engagement.intake import secret_gated
from magi.engagement.layout import turn_live
from magi.state import EventStore
from magi.state import gate_ask as GA
from magi.state import gates as GT
from magi.state import receipts as RC
from magi.state import requests as RQ
from magi.state.lines import short
from magi.state.store import Head
from magi.state.text import short_name

from . import audit as AU
from .gates import pending_gates, yours
from .render import md
from .tabs import Reads, TabView
from .tabs.console import WAITS, WAITS_INPUTS

log = logging.getLogger(__name__)

MENTIONS_MAX = 50
LINES = 30                  # the lines the thread opens with, and the turns one line of the planner's work holds
NAMED = 200                 # characters a line keeps of a message, a command, its result, an order or a gate's step
_HEADING = re.compile(r"^#.*$", re.MULTILINE)
_ENDED = re.compile(r"^(?:no answer|interrupted|failed): ")        # what a turn's error opens with, before why it gave no answer
# why the thread takes no message: a sentence, and under it the setting that says so
PLANNER_OFF = ("The planner answers no messages, because its session is turned off.\n"
               "coordinator.planner_session in harness.yaml: shadow or direct turns it on")
POLL_S = 0.1                # how often a stream looks at its thread's files while the record it follows is in flight
KEEPALIVE_S = 15.0          # a stream's comment after this long without an event; its record's writer is asked then
FIRST_S = 20.0              # the answer route's wait for the record of the turn that takes the messages; the page asks again
DID_UNNAMED = "other"       # what a directive did whose record does not name it
OUTSIDE = "outside"         # who answers: a process outside a run
RUN = "run"                 # … or the live run
ASKED = Reads(WAITS, inputs=WAITS_INPUTS)       # what the ledger tells of the postings that no pass has settled (`_asked`)


def session_off(ctx) -> str:
    """Why the planner's thread takes no message now: its session is off, or this app has loaded no valid harness.yaml.
    Empty while it takes them."""
    try:
        cfg = ctx.loaded_cfg()
    except HarnessConfigError as e:
        return str(e)
    return PLANNER_OFF if planner_session(cfg) == "off" else ""


# ---------------------------------------------------------------- what the client reads

def thread_dir(ctx, t: str, s: str, tid: str) -> Path:
    """The directory of engagement `t/s` when `tid` names its thread, the planner's; 404 otherwise."""
    d = ctx.eng_dir(t, s)
    if tid != TH.PLANNER:
        raise HTTPException(404, f"no thread {tid}")
    return d


def proposal_model(p: dict[str, Any]) -> dict[str, Any]:
    """A proposal card as the client shows it. Stored arguments that its line does not show are left out: approving a
    card sends only its identity."""
    args = p.get("args") or {}
    gate, line, cmd = p.get("slug") in CA.GATE_DECISIONS, p.get("line") or "", REGISTRY.get(str(p.get("slug")))
    return {"label": cmd.label if cmd else line, "summary": cmd.summary if cmd else "", "after": cmd.after if cmd else "",
            "undo": cmd.undone if cmd else None, "says": CA.told(p),
            "id": p.get("id"), "line": line, "slug": p.get("slug") or "", "level": p.get("level") or "none",
            "state": p.get("state") or "open", "why": p.get("why") or "", "result": p.get("result") or "",
            "notice": p.get("notice") or "", "subject": GT.asked_text(str(args.get("target")), str(args.get("step") or "")) if gate else "",
            "covers": p.get("covers") or []}


def directing(ctx) -> bool:
    """Whether the planner directs under this app's harness.yaml."""
    return planner_session(ctx.cfg) == "direct"


def directives_of(rec: dict[str, Any], direct: bool) -> list[dict[str, Any]]:
    """The directives that the turn `rec` named. Those that were only journaled are left out where the planner
    directs."""
    return [x for x in rec.get("directives") or [] if not (direct and x.get("trial"))]


def directive_model(d: dict[str, Any]) -> dict[str, Any]:
    """A directive as the client shows it. `name` is that of one that took no effect, `did` what any other did."""
    return {"line": d["line"], "name": d.get("name") or "", "did": "" if d.get("name") else d.get("did") or DID_UNNAMED, "refused": bool(d.get("refused")), "trial": bool(d.get("trial")),
            "says": [{"name": k, "value": v} for k, v in (d.get("args") or {}).items() if v not in (None, "", [], False)]}


def message_model(rec: dict[str, Any], direct: bool = False) -> dict[str, Any]:
    """A thread record whole, as the client reads it. Its text is as stored, already redacted on a secret-gated
    engagement; the `html` of a planner's turn is sanitised, and the only markup the client shows. `parts`: a turn that took
    messages on its way, cut at each (`thread.parts`), [] for any other. `gate`: the pending gate of a posting, which the
    ledger holds (`_asked`)."""
    role, text = rec.get("role"), _text(rec)
    out: dict[str, Any] = {"id": rec.get("id") or "", "role": role, "ts": rec.get("ts"), "text": text}
    if role == "planner":
        out |= {"html": str(md(text)) if text else "", "state": rec.get("state") or "done", "binding": rec.get("binding"),
                "tools": [str(c) for c in rec.get("tools") or []], "proposals": [proposal_model(p) for p in _cards(rec)], "error": rec.get("error"),
                "note": rec.get("note"), "cause": rec.get("cause"), "read": [str(x) for x in rec.get("read") or []],
                "asked": [str(b) for b in rec.get("asked") or []],
                "directives": [directive_model(x) for x in directives_of(rec, direct)],
                "questions": [str(q) for q in rec.get("questions") or []],
                "said": [str(m) for m in rec.get("said") or []], "outside": bool(rec.get("outside")),
                "picture": bool(rec.get("picture")),
                "parts": [{**p, "html": str(md(p["text"])) if p["text"] else ""} for p in _parts(rec)]}
    elif role == "gate":
        out |= {"target": rec.get("target"), "kind": rec.get("kind"), "ask": rec.get("ask"),
                "covers": rec.get("covers") or [], "gate": rec.get("gate"), "decided": rec.get("decided")}
    elif role == "command":
        out["from_card"] = bool(rec.get("proposal"))
    elif role == "result":
        out["ok"] = bool(rec.get("ok"))
    return out


def _parts(rec: dict[str, Any]) -> list[dict[str, Any]]:
    """The parts of turn `rec` (`thread.parts`) once it took a message on its way, else []."""
    return PT.parts(rec) if rec.get("taken") else []


def _records(d: Path, tid: str) -> list[dict[str, Any]]:
    """Thread `tid`'s records, once the cards that a dead approval left `running` are ended. A thread that cannot be
    written is read as it stands."""
    recs = TH.records(d, tid)
    if any(p.get("state") == "running" for r in recs for p in _cards(r)):
        with contextlib.suppress(OSError):
            if TH.sweep(d, tid):
                recs = TH.records(d, tid)
    return recs


def _asked(ctx, t: str, s: str, d: Path, recs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """`recs`, each posting with the options its gate offered, and one that no pass has settled as the ledger has it now:
    with its pending `gate` as every page shows it, else `decided` as a pass would write it."""
    posted = [r for r in recs if r.get("role") == "gate"]
    if not posted:
        return recs
    with ctx.reading(t, s) as st:
        openings = {e["seq"]: e for e in st.log.events_at(r["seq"] for r in posted) if e["kind"] == "gate.open"}
        pending = {} if all(r.get("decided") for r in posted) else {
            g["opening"]: g for g in pending_gates(st, st.state, operator_waits(d, ctx.cfg, st))}

        def now(r: dict[str, Any]) -> dict[str, Any]:
            if (e := openings.get(r["seq"])) is None:
                return {"decided": r.get("decided") or PT.CLOSED}
            if r["seq"] in pending and not r.get("decided"):
                return {"gate": pending[r["seq"]]}
            return {"options": e.get("options")} | (
                {} if r.get("decided") else _settled(st, e["scope_item"], e["next_step"], r["seq"]))
        return [{**r, **now(r)} if r.get("role") == "gate" else r for r in recs]


def _settled(st: EventStore, target: str, step: str, seq: int) -> dict[str, Any]:
    """How the ledger settled the opening at `seq` of the gate of `target` and `step`, as a run would write it
    (`thread.settled`); {} while it is the pending one."""
    history = st.projected(GT.HISTORY)
    if history.bound(target, step, seq):
        return {}
    return PT.settled(history, list(st.log.tail(seq, GT.EVENTS, scope_item=target)), target, step, seq)


def _text(rec: dict[str, Any]) -> str:
    text = str(rec.get("text") or "")
    return GT.asked_text(str(rec.get("target")), text) if rec.get("role") == "gate" else text


def _cards(rec: dict[str, Any]) -> list[dict[str, Any]]:
    return [p for p in rec.get("proposals") or [] if isinstance(p, dict)]


def _asks(rec: dict[str, Any]) -> bool:
    """Whether `rec` waits for the operator. A posting does while its gate does (`_asked`)."""
    if rec.get("role") == "gate":
        return bool(rec.get("gate") and yours([rec["gate"]]))
    return not {p.get("state") for p in _cards(rec)}.isdisjoint(("open", "running"))


def _open(rec: dict[str, Any]) -> bool:
    """Whether `rec` still waits for the operator or for its writer."""
    return _asks(rec) or rec.get("state") == "pending" or (rec.get("role") == "gate" and not rec.get("decided"))


def _spoken(rec: dict[str, Any]) -> bool:
    """Whether `rec` is a message of the conversation: the operator's, the turn that answered him, or one that put a
    card to him."""
    return rec.get("role") == "operator" or (rec.get("role") == "planner" and (PT.answers(rec) or bool(_cards(rec))))


def _quiet(rec: dict[str, Any]) -> bool:
    """Whether `rec` is no message, a command the operator typed among them, and waits for nobody."""
    return not (_open(rec) or _spoken(rec) or (rec.get("role") == "command" and not rec.get("proposal")))


def _answer(rec: dict[str, Any]) -> str:
    """The operator's answer to posting `rec`: his text where the option takes one, else the option's label; "" where it
    offers none or he did not decide it."""
    if rec.get("decided") not in PT.BY_POLICY:
        return ""
    picked = GA.option(rec, rec.get("choice"))
    only = [picked] if picked else GA.of_status(rec, rec["decided"])
    if len(only) != 1:
        return ""
    return (rec.get("answered") if only[0].get("note") else None) or only[0]["label"]


def _turn_line(rec: dict[str, Any], text: str, direct: bool) -> dict[str, Any]:
    """A planner's turn as a line. `did` counts the directives that took effect or became a card, by what they did,
    `aside` those refused or only journaled."""
    named = directives_of(rec, direct)
    took = [x for x in named if not (x.get("refused") or x.get("trial"))]
    said = _HEADING.sub("", text).strip() or text or str(rec.get("error") or "") or next((x["line"] for x in took), "")
    return {"name": short_name(said), "cause": rec.get("cause"), "reads": len(rec.get("read") or []),
            "did": Counter(str(x.get("did") or DID_UNNAMED) for x in took), "aside": len(named) - len(took),
            "picture": bool(rec.get("picture")), "failed": bool(rec.get("error"))}


SENT = {"standing": "sent", "turn": ""}     # how a message of the operator's stands that no turn holds


def _standings(recs: list[dict[str, Any]]) -> dict[str, dict[str, str]]:
    """How each message of the operator's stands that a turn holds, by its id, with that `turn`: `seen`, `answering` once
    the turn wrote or called something after it, then `answered`, or `unanswered` where the turn ended without an
    answer, with `why`."""
    out: dict[str, dict[str, str]] = {}
    for r in (r for r in recs if r.get("role") == "planner" and r.get("said")):
        parts = PT.parts(r)
        for i, p in enumerate(parts):
            at_work = "answering" if any(x["text"] or x["tools"] for x in parts[i:]) else "seen"
            standing = {"pending": at_work, "error": "unanswered"}.get(str(r.get("state")), "answered")
            why = {"why": _ENDED.sub("", str(r.get("error") or ""))} if standing == "unanswered" else {}
            out |= {m: {"standing": standing, "turn": r["id"], **why} for m in p["said"]}
    return out


def _placed(recs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """`recs`, each turn of the planner before the first message of the operator's that came after it began and that it
    does not hold. The thread's file has a turn where it ended."""
    at = {"": -1} | {r["id"]: i for i, r in enumerate(recs)}

    def place(i: int, r: dict[str, Any]) -> tuple[int, bool]:
        if r.get("role") == "planner" and (began := at.get(r.get("last"))) is not None:
            held = r.get("said") or ()
            for j in range(began + 1, i):
                if recs[j].get("role") == "operator" and recs[j]["id"] not in held:
                    return j, False
        return i, True
    return [r for _, r in sorted(enumerate(recs), key=lambda x: place(*x))]


def _line(rec: dict[str, Any], *, whole: bool, standing: dict[str, str], direct: bool) -> dict[str, Any]:
    """A thread record as a line, with all of `message_model` when `whole` or a message of the conversation. `standing`:
    how a message of the operator's stands (`_standings`)."""
    role, text = rec.get("role"), _text(rec)
    out: dict[str, Any] = {"id": rec["id"], "role": role, "ts": rec.get("ts"), "whole": whole, "asks": _asks(rec), "name": short(text, NAMED)}
    if role == "planner":
        out |= _turn_line(rec, text, direct)
    elif role == "gate":
        out |= {k: rec.get(k) for k in ("target", "kind", "ask", "decided")} | {"answer": _answer(rec), "repeats": [], "read_by": []}
    elif role == "command":
        out["from_card"] = bool(rec.get("proposal"))
    elif role == "change":
        out["change"] = rec.get("change")
    elif role == "operator":
        out |= standing
    return message_model(rec, direct) | out if whole or _spoken(rec) else out


def _worked(lines: dict[int, dict[str, Any]], recs: list[dict[str, Any]]) -> dict[int, dict[str, Any]]:
    """`lines` with each run of turns that said nothing to the operator folded into one, under the id and the position of
    its first: when that began, how many turns it holds, how many failed, and the newest LINES of them."""
    out: dict[int, dict[str, Any]] = {}
    run: dict[str, Any] | None = None
    for i, line in sorted(lines.items()):
        if line["role"] != "planner" or line["whole"] or _spoken(recs[i]):
            run, out[i] = None, line
            continue
        if run is None:
            run = out[i] = {"id": line["id"], "role": "worked", "since": line["ts"], "whole": False, "asks": False, "name": "", "count": 0, "failures": 0, "turns": []}
        run["ts"], run["turns"] = line["ts"], [*run["turns"], line][-LINES:]
        run["count"] += 1
        run["failures"] += line["failed"]
    return out


def _folded(lines: dict[int, dict[str, Any]], recs: list[dict[str, Any]]) -> dict[int, dict[str, Any]]:
    """`lines` with each run of two or more that are no message and wait for nobody (`_quiet`) as one, which holds them,
    under the id and the position of its first."""
    out: dict[int, dict[str, Any]] = {}
    for quiet, run in groupby(lines.items(), lambda x: _quiet(recs[x[0]])):
        (at, first), *more = run
        out[at] = first
        if quiet and more:
            held = [first, *(line for _, line in more)]
            out[at] = {"id": first["id"], "role": "fold", "since": first.get("since", first["ts"]), "ts": held[-1]["ts"],
                       "whole": False, "asks": False, "name": "", "lines": held}
        else:
            out.update(more)
    return out


def _lines(recs: list[dict[str, Any]], direct: bool) -> dict[int, dict[str, Any]]:
    """The thread's records as lines, by the position of their record. A command's result and a rewritten picture get no
    line of their own, a decided ask folds the asks of the same step decided before it (`repeats`), the turns that said
    nothing to the operator fold into one line (`_worked`), and so does all that stands between two messages
    (`_folded`)."""
    standings = _standings(recs)
    pending = {r.get("seq"): i for i, r in enumerate(recs) if r.get("role") == "gate" and _open(r)}
    lines: dict[int, dict[str, Any]] = {}
    decided: dict[tuple[Any, ...], int] = {}
    read_by: list[tuple[int, str]] = []
    for i, r in enumerate(recs):
        role = r.get("role")
        if role == "result" and (ran := lines.get(i - 1, {})).get("role") == "command":
            ran |= {"ok": bool(r.get("ok")), "result": short(r.get("text"), NAMED)}
        elif role != "change" or r.get("change") != "picture":
            # a turn that read an ask still pending is shown whole: the operator's answer rests on that reading
            asks = [(pending[g], r["id"]) for g in r.get("gates") or [] if g in pending]
            read_by += asks
            lines[i] = _line(r, whole=_open(r) or bool(asks), standing=standings.get(r["id"], SENT), direct=direct)
            if role == "gate" and not lines[i]["whole"]:
                key = tuple(r.get(k) for k in ("target", "kind", "ask", "text"))
                if (before := decided.get(key)) is not None:
                    was = lines.pop(before)
                    lines[i]["repeats"] = [was, *was.pop("repeats")]
                decided[key] = i
    for at, mid in read_by:
        lines[at]["read_by"].append(mid)
    return _folded(_worked(lines, recs), recs)


def thread_version(ctx, t: str, s: str, tid: str) -> str:
    """A string that changes whenever something `thread_model` reads does."""
    d = thread_dir(ctx, t, s, tid)
    with ctx.reading(t, s) as st:
        asked = ASKED.version(TabView(ctx, t, s, d, st))
    return repr((TH.stamp(d, tid), session_off(ctx), directing(ctx), turn_live(d), asked))


def thread_model(ctx, t: str, s: str, tid: str, before: str = "", limit: int = 0) -> dict[str, Any]:
    """The thread as lines, oldest first, from the `limit` lines before the one that holds record `before`, or its newest
    LINES. `earlier_asks`: how many of the lines before these wait for the operator. `planner_asks`: how many questions of
    the planner do, in the whole thread. `owed`: a message waits and no turn is live. `running`: an approval runs, whose end
    the files may never tell."""
    d, why = thread_dir(ctx, t, s, tid), session_off(ctx)
    recs = _placed(_asked(ctx, t, s, d, _records(d, tid)))
    lines = _lines(recs, directing(ctx))
    at = next((i for i, r in enumerate(recs) if r["id"] == before), None)
    start = max(0, len(lines) - LINES if at is None else sum(i <= at for i in lines) - 1 - limit)
    shown = list(lines.values())
    return {"id": tid, "takes": not why, "why": why, "messages": shown[start:], "earlier": start,
            "earlier_asks": sum(x["asks"] for x in shown[:start]),
            "planner_asks": sum(x["asks"] and x["role"] == "gate" and x["gate"]["asker"] == "planner" for x in shown),
            "owed": bool(PT.owed(recs)) and not turn_live(d),
            "running": any(p.get("state") == "running" for r in recs for p in _cards(r))}


def record_model(ctx, t: str, s: str, tid: str, mid: str) -> dict[str, Any]:
    """Record `mid` of thread `tid` whole, a command's with its result after it; 404 when the thread holds none."""
    recs = _records(thread_dir(ctx, t, s, tid), tid)
    at = next((i for i, r in enumerate(recs) if r["id"] == mid), None)
    if at is None:
        raise HTTPException(404, f"no message {mid} in thread {tid}")
    ran = recs[at].get("role") == "command" and [r.get("role") for r in recs[at + 1:at + 2]] == ["result"]
    return {"messages": [message_model(r, directing(ctx)) for r in recs[at:at + 1 + ran]]}


def mention_model(ctx, t: str, s: str, q: str = "") -> list[dict[str, str]]:
    """The targets and findings a message may `@`-mention whose value or label holds `q`."""
    items = FR.mentionables(ctx.state(t, s))
    want = q.strip().lower()
    return [i for i in items if not want or want in i["value"].lower() or want in i["label"].lower()][:MENTIONS_MAX]


# ---------------------------------------------------------------- what the client does

@dataclass(frozen=True)
class Sent:
    """What a route has for the thread."""
    records: list[dict[str, Any]]       # the message taken, or the record of the turn that took those waiting
    by: str                             # who answers: OUTSIDE or RUN


async def send_message(ctx, t: str, s: str, tid: str, text: str) -> Sent | str:
    """Take the operator's `text` into the planner's thread and tell whoever answers it, else return why it is
    refused."""
    d = thread_dir(ctx, t, s, tid)
    if why := session_off(ctx):
        return why
    if not (text := text.strip()):
        return TU.EMPTY
    if why := await run_in_threadpool(TU.refusal, ctx, d):
        return why
    op = await run_in_threadpool(TU.take, d, text)
    asked = await run_in_threadpool(_ask, ctx, d)
    return Sent([op], RUN if asked is None else OUTSIDE)            # taken: the answer route says why no turn starts


async def answer_waiting(ctx, t: str, s: str) -> Sent | str:
    """Have the waiting messages of the planner's thread answered, such as those of a run that died before it did. Gives
    the record of the turn that takes them once there is one, or why no turn could start."""
    d = ctx.eng_dir(t, s)
    if why := session_off(ctx):
        return why
    owed = {m["id"] for m in PT.owed(await run_in_threadpool(TH.records, d, TH.PLANNER))}
    until = time.monotonic() + FIRST_S
    if not owed or turn_live(d):
        return Sent([], OUTSIDE)
    for _ in range(2):                          # one at work already may have looked for the last time before they came
        asked = await run_in_threadpool(_ask, ctx, d)
        if asked is None or isinstance(asked, str):
            return Sent([], RUN) if asked is None else asked
        if (rec := await _taken(d, owed, asked, until)) is not None:
            return Sent([rec], OUTSIDE)
        if not asked.ended.done():
            break
        if why := asked.refusal():
            return why
    return Sent([], OUTSIDE)


def _ask(ctx, d: Path) -> Answering | str | None:
    """Tell whoever answers the thread's waiting messages: None when a live run does, else the process that does, or why
    it could not be started."""
    run = ctx.runs.live(d)
    if run is not None and run.answers:
        nudge(d, SAID)
        return None
    try:
        return ctx.runs.answer(d)
    except Exception as e:
        log.exception("no process to answer the operator on %s", d)
        return f"no process could start in {ctx.runs.where}: {' '.join(str(e).split())[:300]}"


async def _taken(d: Path, owed: set[str], asked: Answering, until: float) -> dict[str, Any] | None:
    """The record of the turn that took one of the messages `owed`; None once `asked` ended without one, or at `until`.
    A pending record counts only while a turn is live."""
    def took() -> dict[str, Any] | None:
        live = turn_live(d)
        return next((r for r in reversed(TH.records(d, TH.PLANNER)) if owed & set(r.get("said") or ())
                     and (live or r.get("state") != "pending")), None)
    stamp: TH.Stamp | None = None
    while True:
        over = asked.ended.done() or time.monotonic() >= until         # before the look: an ended one's record is there
        if (now := TH.stamp(d, TH.PLANNER)) != stamp:
            stamp = now
            if (rec := await run_in_threadpool(took)) is not None:
                return rec
        if over:
            return None
        await asyncio.sleep(POLL_S)


def _record(d: Path, tid: str, mid: str) -> dict[str, Any] | None:
    """Record `mid` of thread `tid`, ended as interrupted first when it is pending and its writer is gone. A turn is
    written under the engagement's turn lock, which tells whether its writer lives."""
    live = turn_live(d)             # asked before the read: a writer that finishes in between is read as finished
    rec = TH.record(d, tid, mid)
    if rec is not None and not live and rec.get("state") == "pending":
        TH.interrupt(d, tid, PT.INTERRUPTED, mid=mid)
        rec = TH.record(d, tid, mid)
    return rec


@dataclass
class _Sent:
    """What a stream has sent of the record it follows."""
    text: str = ""
    tools: int = 0
    cards: int = 0
    directives: int = 0
    parts: list[dict[str, Any]] = field(default_factory=list)

    def news(self, rec: dict[str, Any]) -> list[tuple[str, Any]]:
        """The events that bring the stream to `rec`. A changed text is sent whole, and so are the changed parts of a turn
        that took a message on its way."""
        tools, named = [str(c) for c in rec.get("tools") or []], rec.get("directives") or []
        cards = _cards(rec)
        text = str(rec.get("text") or "")
        out: list[tuple[str, Any]] = [("tool", {"label": c}) for c in tools[self.tools:]]
        out += [("proposal", p) for p in cards[self.cards:]] + [("directive", x) for x in named[self.directives:]]
        if text != self.text:
            out.append(("text", text))
        if (parts := _parts(rec)) != self.parts:
            out.append(("parts", parts))
        self.text, self.tools, self.cards, self.directives, self.parts = text, len(tools), len(cards), len(named), parts
        return out


async def follow_message(d: Path, tid: str, mid: str) -> AsyncIterator[tuple[str, Any] | None]:
    """The events of a planner's turn, record `mid`, from its start to `done`, or `error` when it is gone; None where
    the stream owes a keepalive. A pending record whose writer is gone is ended, and with it the stream."""
    stamp = TH.stamp(d, tid)
    first = await run_in_threadpool(_record, d, tid, mid) if TH.valid_id(mid) else None
    if first is None:
        raise HTTPException(404, f"no message {mid} in thread {tid}")

    async def events(rec: dict[str, Any], stamp: TH.Stamp | None) -> AsyncIterator[tuple[str, Any] | None]:
        if rec.get("state") == "pending":
            sent, quiet = _Sent(), time.monotonic()
            while True:
                for ev in sent.news(rec):
                    quiet = time.monotonic()
                    yield ev
                if rec.get("state") != "pending":
                    break
                await asyncio.sleep(POLL_S)
                if (now := TH.stamp(d, tid)) != stamp:
                    stamp, got = now, await run_in_threadpool(TH.record, d, tid, mid)
                elif time.monotonic() - quiet >= KEEPALIVE_S:
                    quiet = time.monotonic()
                    yield None
                    got = await run_in_threadpool(_record, d, tid, mid)
                else:
                    continue
                if got is None:
                    yield ("error", "the message is gone")
                    return
                rec = got
        yield ("done", rec)
    return events(first, stamp)


@dataclass(frozen=True)
class Decision:
    """What deciding a card came to."""
    card: dict[str, Any]                                            # as it stands; `notice`: why nothing changed
    posted: list[dict[str, Any]] = field(default_factory=list)      # the records an approval put in the thread
    claimed: bool = False                                           # the card was open, and this approval took it


def card_as_it_stands(d: Path, tid: str, pid: str, notice: str) -> dict[str, Any]:
    hit = TH.find_proposal(TH.records(d, tid), pid)
    if hit is None:
        raise HTTPException(404, f"no proposal {pid} in thread {tid}")
    return {**hit[1], "notice": notice}


def dismiss_card(d: Path, tid: str, pid: str) -> dict[str, Any]:
    """Dismiss the open card `pid`. One that is not open comes back as it stands, with the notice."""
    try:
        _msg, p = TH.dismiss(d, tid, pid)
    except TH.NotOpen as e:
        p = card_as_it_stands(d, tid, pid, str(e))
    return p


def held_back(d: Path, p: dict[str, Any]) -> str:
    """Why approving card `p` runs nothing, '' when it runs: its line does not say its stored arguments, or a
    secret-gated engagement would redact it. Arguments that do not parse are left for `execute` to refuse."""
    cmd = REGISTRY.get(str(p.get("slug")))
    if cmd is None:
        return ""
    args, line = p.get("args") or {}, p["line"]
    try:
        if not CA.says(cmd, line, args):
            why = "its line is not what its arguments say"
        elif secret_gated(d):
            with EventStore(d, readonly=True) as st:
                why = CA.unstorable(st, cmd, args, line, p.get("covers") or ())
        else:
            why = ""
    except CommandError:
        return ""
    return f"refused: {why}; ask the planner to propose it again" if why else ""


def session_gone(d: Path, p: dict[str, Any]) -> str:
    """Why card `p` runs nothing once the session it is bound to (`spawn`) has ended, '' when it may run. The command's
    own availability knows only the row, so without this check the row's next session would take it."""
    if "spawn" not in p:
        return ""
    with EventStore(d, readonly=True) as st, st.pinned():
        ended = RQ.began(("session", int(p["spawn"])), Head(st.log, st.projected), None) is None
    return f"refused: {RC.REASONS['session-ended']}" if ended else ""


async def approve_card(ctx, request: Request, t: str, s: str, tid: str, pid: str, confirm: str | None) -> Decision:
    """Approve card `pid`: claim it, run its stored command with the confirmation `confirm`, settle it and post the
    result into the thread. The approvals lock is held from before the claim until the card is settled."""
    d = await run_in_threadpool(thread_dir, ctx, t, s, tid)
    with contextlib.ExitStack() as held:
        await run_in_threadpool(held.enter_context, TH.approving(d))
        return await _approved(ctx, request, d, t, s, tid, pid, confirm)


async def _approved(ctx, request: Request, d: Path, t: str, s: str, tid: str, pid: str,
                    confirm: str | None) -> Decision:
    try:
        msg, p = await run_in_threadpool(TH.claim, d, tid, pid)
    except TH.NotOpen as e:
        AU.note(request, "console.approve", f"proposal {tid}:{pid}: {e}", ok=False)   # nothing was claimed or run
        return Decision(await run_in_threadpool(card_as_it_stands, d, tid, pid, str(e)))
    provenance = f"{tid}:{msg['id']}:{pid}"
    ran = well = False
    if why := await run_in_threadpool(held_back, d, p) or await run_in_threadpool(session_gone, d, p):
        AU.note(request, "console.approve", f"proposal {provenance}: {why}", ok=False)   # nothing was run
        out = why
    else:
        c = ctx.cmd_ctx(request, t, s, "console")
        c.proposal = provenance
        c.spawn = p.get("spawn")
        c.opening = p.get("opening")
        c.ledger = p.get("ledger")
        done = await asyncio.to_thread(run_command, c, p["slug"], dict(p["args"]), confirm)
        out, ran, well = ctx.worded(done), done.ok, done.well
    settled = await run_in_threadpool(lambda: TH.settle(d, tid, pid, ok=ran, result=out))
    posted = await run_in_threadpool(lambda: TH.record_command(d, p["line"], out, ok=well, proposal=provenance))
    return Decision(settled or p, posted, True)
