"""What the Overview and a target's pane say of a run, and the typed `/`-line.

A card is read from one snapshot of the ledger and one coordinator status. The projection LINES places its lines and
those of the timeline, and only the events at those positions are read and rendered, in the pin the snapshot was read
in."""
from __future__ import annotations

import asyncio
import hashlib
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from itertools import groupby
from pathlib import Path
from typing import Any, get_args

from fastapi import HTTPException, Request
from starlette.concurrency import run_in_threadpool

from magi.clock import utc_stamp
from magi.commands import CommandError, get
from magi.commands import console as CON
from magi.commands.core import Outcome, Redirect, run_command
from magi.coordinator.gates import standing
from magi.engagement import threads as TH
from magi.engagement.layout import phase_shown, worker_lines, worker_rows
from magi.state import EventStore
from magi.state import facets as FC
from magi.state import findings as F
from magi.state import gate_ask as GA
from magi.state import gates as GT
from magi.state import goals as GL
from magi.state import lifecycle as LC
from magi.state import models as M
from magi.state import receipts as RC
from magi.state import requests as RQ
from magi.state.fold.gates import owed_cleanup
from magi.state.lines import LINES, lines_of, short
from magi.state.runs import WORKING
from magi.state.views.debrief import goal_data

from . import viewmodels as V
from .gates import hold_shown, yours

STATUS_WORDS = LC.WORDS["operator"]     # a status → the word a card's sentence says it with
LAST_LINES = 3                      # lines a card shows
HISTORY_LINES = 15                  # lines its expanded history holds
TIMELINE_LINES = 120                # the ledger's last lines the timeline is made of
TIMELINE_SHOWN = 6                  # its entries the Overview lists
ENDED = (*get_args(M.RunStatus), "continue")    # the statuses at rest of a run that recorded its `run.end`


# ---------------------------------------------------------------- the ledger's events as sentences

def _group(run: list[dict[str, Any]]) -> dict[str, Any]:
    names = Counter(i["routine"] for i in run)
    what = ", ".join(f"{name} ×{n}" if n > 1 else name for name, n in names.items())
    return {"kind": "group", "seq": run[0]["seq"], "ts": run[0]["ts"], "text": f"{len(run)} routine updates: {what}"}


def grouped(lines: Sequence[dict[str, Any]]) -> list[dict[str, Any]]:
    """`lines` with each run of two or more routine lines folded into one group entry {kind: "group", text}."""
    out: list[dict[str, Any]] = []
    for routine, run in groupby(lines, key=lambda i: bool(i["routine"])):
        items = list(run)
        out.extend([_group(items)] if routine and len(items) > 1 else items)
    return out


def timeline(store: EventStore, state: dict[str, Any]) -> list[dict[str, Any]]:
    """The timeline's last TIMELINE_SHOWN entries, newest last; `state` is the snapshot of the pin `store` is read
    in."""
    return grouped(lines_of(store.log.recorded_at(store.projected(LINES).window(TIMELINE_LINES)), state))[-TIMELINE_SHOWN:]


# ---------------------------------------------------------------- the target cards

def status_of(x: dict[str, Any], gates: Sequence[dict[str, Any]], alive: bool) -> str:
    """The status of target row `x`, whose pending gates are `gates`; the first that applies wins. "account": it waits
    for what the run itself frees, an account, a port, another row's decision or its path. "stuck": under a live coordinator no worker runs its active handler."""
    if x["held"]:
        return "held"
    if yours(gates):
        return "waiting"
    if x["workers"] or x["tracks_live"]:
        return "working"
    if x.get("waits"):
        return "account"
    state = LC.state(x["cov"])
    if LC.done(x["cov"]):
        return state
    if alive and (x["handler"] or {}).get("status") == "active":
        return "stuck"
    return state if state in (LC.UNTOUCHED, LC.REVISIT) else "idle"


def _worker_text(w: dict[str, Any], binding: str | None) -> str:
    kind = w["key"].split(":", 1)[0]
    bits = [kind + (f" on {binding}" if binding and kind == "handler" else "")]
    if w["known"]:
        bits.append(f"{w['calls']} of {w['budget']} tool calls" if w["budget"] else f"{w['calls']} tool calls")
        if w["streak"]:
            bits.append(f"refused ×{w['streak']} in a row")
    return ", ".join(bits)


def _held_by(x: dict[str, Any], gates: Sequence[dict[str, Any]]) -> str:
    """What follows the status of a held row: the gate that holds it, or which of its child rows are held."""
    if (g := hold_shown(x, gates)) is None:
        held = [k["track"] for k in x["tracks"] if k["held"]]
        more = f" and {len(held) - 3} more" if len(held) > 3 else ""
        live = x["tracks_live"] + bool(x["workers"])
        runs = f"; {live} run" if live else ""
        return f": {len(held)} of its {x['rollup']['rows']} rows ({', '.join(held[:3])}{more}){runs}."
    step = short(g["text"], 200)
    if yours([g]):
        return f" until you answer {' or '.join(o['label'] for o in g.get('options') or ())}: {step}"
    return f": its gate {_waits(g)}: {step}"


def _waits(g: dict[str, Any]) -> str:
    """Who pending gate `g` waits for, in the operator's words."""
    return GT.worded("pending", "operator", who=GT.waits_for(g["waits"], g["answered"]))


def _verdict(cov: Mapping[str, Any]) -> str:
    """The verdict row `cov` closed with, in words; '' for a row that closed with none."""
    return LC.VERDICTS["operator"][cov["verdict"]] if LC.ended(cov) else ""


def _others(gates: Sequence[dict[str, Any]]) -> str:
    """What becomes of the pending `gates` of a row that wait for no answer of the operator's, each in a sentence."""
    return "".join(f" Its {GA.name_of(g)} gate {_waits(g)}." for g in gates if not yours([g]))


def sentence(x: dict[str, Any], status: str, gates: Sequence[dict[str, Any]], alive: bool) -> str:
    """Target row `x` in words, `status` being `status_of`'s."""
    said = STATUS_WORDS[status].capitalize()
    if status == "held":
        return said + _held_by(x, gates)
    return _told(x, status, said, gates, alive) + _others(gates)


def _told(x: dict[str, Any], status: str, said: str, gates: Sequence[dict[str, Any]], alive: bool) -> str:
    """The sentence of a row that is not held, opened by its status in words (`said`), its other gates apart."""
    cov, h = x["cov"], x["handler"] or {}
    note = f": {short(cov['note'], 120)}" if cov.get("note") else ""
    if status == "waiting":
        asks = yours(gates)
        if len(asks) > 1:
            return f"{said} on {len(asks)} gates."
        return f"{said}: {GA.name_of(asks[0])} gate — {short(asks[0]['text'], 160)}"
    if status == "working":
        if x["workers"]:
            return f"{said}: {'; '.join(_worker_text(w, h.get('binding')) for w in x['workers'])}."
        return f"{said}: {x['tracks_live']} of its {x['rollup']['rows']} rows run."
    if status == "account":
        return f"{said}: {x['waits']}. It starts by itself once that wait is over."
    if status == "covered":
        return f"{said} ({verdict})." if (verdict := _verdict(cov)) else f"{said}."
    if status in ("deferred", "revisit"):
        return f"{said}{note}."
    if status == "stuck":
        return (f"{said}, though its session is recorded as working: the next run's first pass gives it back."
                if x["opened"] else
                f"{said} yet: its start is recorded, and the run opens its session once the runner answers.")
    away = "" if alive else " No live coordinator: the next run continues it."
    last = f" Last hand-back: {short(h['last_summary'], 160)}" if h.get("last_summary") else ""
    if x["rollup"]:
        return f"{x['rollup']['closed']} of {x['rollup']['rows']} rows closed." + last + away
    if status == "untouched":
        return f"{said}." + away
    return said + (" between stages." if h else ": in progress, and nothing runs on it.") + last + away


def _tens(seconds: float | None) -> str:
    """A worker's idle or turn time in steps of 15 s, so that a version made of it does not move every second."""
    return "-" if seconds is None else str(int(seconds // 15))


def run_version(co: dict[str, Any]) -> str:
    """The version of the run as the pages show it: it moves with what the run view and the commands' availability
    read."""
    shown = [[co.get(k) for k in ("alive", "status", "phase", "phase_why", "notices", "awaiting", "running", "workers")],
             [{**w, "idle_s": _tens(w["idle_s"]), "turn_s": _tens(w["turn_s"])} for w in worker_rows(co)]]
    return hashlib.blake2s(repr(shown).encode(), digest_size=8).hexdigest()


def session_open(store: EventStore, handler: Mapping[str, Any]) -> bool:
    """Whether the run tables of `store` hold the session of handler row `handler` as working."""
    worker = str(handler.get("worker_id")).removeprefix("worker:")
    return (store.runs.session_for_worker(worker) or {}).get("status") == WORKING


def _lines_on(store: EventStore, state: dict[str, Any], si: str) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """The last LAST_LINES lines about row `si` that are not routine, and the others of its last HISTORY_LINES. The
    lines about the findings filed on the row, its dead ends and the leads it owes are among them."""
    view, owed = store.projected(LINES), FC.leads_by_row(state).get(si, ())
    sent = dict.fromkeys((si, *(f["scope_item"] for f in owed)))        # a lead's address, which may be no row's name
    filed = ({f["id"] for f in F.findings(state) if f.get("scope_item") == si} | {f["id"] for f in owed}
             | {d["id"] for d in state["dead_ends"] if d["target"] == si})

    def last(limit: int, routine: bool | None) -> list[int]:
        # rows and findings are asked apart, since a row may be named like the id of a finding
        got = (view.of(sent, (), limit=limit, routine=routine), view.of((), filed, limit=limit, routine=routine))
        return sorted({seq for by in got for seqs in by.values() for seq in seqs})[-limit:]
    recent, history = last(LAST_LINES, False), last(HISTORY_LINES, None)
    line = {i["seq"]: i for i in lines_of(store.log.events_at({*recent, *history}), state)}
    return [line[seq] for seq in recent], [line[seq] for seq in history if seq not in recent]


def card(store: EventStore, x: dict[str, Any], state: dict[str, Any], co: dict[str, Any],
         gates: Sequence[dict[str, Any]]) -> dict[str, Any]:
    """What the pane of target row `x` says of it. `gates`: the row's pending ones; `state` is the snapshot of the pin
    `store` is read in, and `co` the coordinator's status."""
    si, alive = x["si"], co["alive"]
    status = status_of(x, gates, alive)
    if status == "stuck":
        x = {**x, "opened": session_open(store, x["handler"])}
    recent, older = _lines_on(store, state, si)
    return {"status": status, "sentence": sentence(x, status, gates, alive), "gates": gates,
            "last_gate": GT.recorded(store, GT.History.latest).get(si), "lines": recent, "history": older}


def at_work(state: dict[str, Any], co: dict[str, Any]) -> list[dict[str, Any]]:
    """The live workers, each with the coverage row it works; `row` is None for one that works none, such as the
    reviewer of a deliverable."""
    rows = {x["si"]: x for x in V.targets(state, {}, {}, [], co, kept_back={})}    # no spawn count, session label or wait is shown

    def line(w: dict[str, Any]) -> dict[str, Any]:
        x = rows.get(w["target"])
        h = (x and x["handler"]) or {}
        return {**w, "row": x and x["si"], "objective": h.get("objective"), "binding": h.get("binding")}
    return [line(w) for w in worker_rows(co)]


def run_view(state: dict[str, Any], co: dict[str, Any], end: Mapping[str, Any] | None) -> dict[str, Any]:
    """The run as the Overview tells it; `end`: the newest `run.end`. `ended` is None for a run that is live, was killed
    or never started. `cleanup` counts the cleanups owed."""
    phase, why = phase_shown(co, state)
    status = co.get("status") or "never run"
    return {"workers": at_work(state, co), "live": co["alive"], "co_status": status,
            "ended": end["why"] if end and not co["alive"] and status in ENDED else None,
            "notices": (co.get("notices") or []) if co["alive"] else [],
            "goals": [goal_data(state, g) for g in GL.goals(state)], "cleanup": len(owed_cleanup(state)),
            "phase": phase, "phase_why": why}


# ---------------------------------------------------------------- the typed line

def _recorded(d: Path, tid: str, line: str, result: str, ok: bool) -> list[dict[str, Any]]:
    """The two records of a typed command: written to the planner's thread when `tid` names it, else written nowhere."""
    if tid:
        return TH.record_command(d, line, result, ok=ok)
    now = utc_stamp()
    return [{"id": "", "role": "command", "ts": now, "text": line},
            {"id": "", "role": "result", "ts": now, "text": result, "ok": ok}]


@dataclass(frozen=True)
class Typed:
    """What a typed `/`-line came to."""
    message: str
    ok: bool                            # it did all it was asked
    recs: list[dict[str, Any]]          # its `command` and `result`; none when the command moved the engagement
    redirect: Redirect | None = None    # where the command sent the operator


def _status_text(ctx, d: Path) -> str:
    """The answer to `/status`: the live workers, the operator's requests and the open gates, as `magi status` words
    them."""
    workers = worker_lines(ctx.runs.status(d)) or ["no live worker"]
    with EventStore(d, readonly=True) as st:
        return "\n".join([*workers, *RC.answered_lines(st.projected(RQ.REQUESTS).answered(RC.ANSWERED)),
                          *standing(st, ctx.cfg)])


async def run_typed(ctx, request: Request, t: str, s: str, text: str, thread: str) -> Typed:
    """Run the `/`-line `text` and record it with its outcome, a refusal included, in the planner's thread when `thread`
    names it. With none named, or when the command moved the engagement, nothing is recorded."""
    d = ctx.eng_dir(t, s)
    line = text.strip()
    if not line.startswith("/"):
        raise HTTPException(400, "plain text is a message to the planner's thread (POST …/threads/planner/messages)")
    if thread and thread != TH.PLANNER:
        raise HTTPException(409, "a typed line is recorded in the planner's thread or nowhere")
    try:
        name, raw, confirm = CON.parse(line)
        if name == "status":
            done = Outcome(await asyncio.to_thread(_status_text, ctx, d))
        elif name == "help":
            done = Outcome(CON.help_text())
        else:
            c = ctx.cmd_ctx(request, t, s, "console", cmd=get(name))
            done = await asyncio.to_thread(run_command, c, name, raw, confirm)
    except CommandError as e:                       # a line that does not parse
        done = Outcome.refused(e)
    message = ctx.worded(done)
    if done.redirect:                               # the engagement moved or is gone (archive, delete)
        return Typed(message, done.well, [], done.redirect)
    # `redact`: of a command with a secret argument only the name is kept
    return Typed(message, done.well, await run_in_threadpool(_recorded, d, thread, CON.redact(line), message, done.well))
