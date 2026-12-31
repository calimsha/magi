"""What a turn of the planner's session reads of the engagement beside the digest, as prompt parts. A fresh session
reads the brief and a snapshot. A turn that answers the operator reads what his messages name with `@` and the
planner's thread: a summary of it in a fresh session, what happened since its last turn in a resumed one.

In the thread, a turn that answers the operator reads as the planner's own words to him, any other as what woke it and
its first words."""
from __future__ import annotations

import json
import re
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from magi.engagement import threads as TH
from magi.engagement.intake import current_brief
from magi.engagement.layout import THREADS_DIR, coordinator_status
from magi.state import EventStore, Refused
from magi.state import facets as FC
from magi.state import findings as F
from magi.state import gates as GT
from magi.state import lifecycle as LC
from magi.state.text import cut, fitted
from magi.state.views import viewed

from . import thread as PT

SNAPSHOT_MAX = 12_000          # characters of the live snapshot a fresh session reads
SUMMARY_MAX = 16_000           # characters of the thread summary a fresh session is primed with
SINCE_MAX = 4_000              # characters of what a resumed session reads of the thread since its last turn
BRIEF_MAX = 4_000
MENTIONS_MAX = 5               # the @-mentions a message resolves
MENTION_MAX = 4_000            # characters of one resolved mention
_MENTION = re.compile(r"(?<![\w@])@(\S+)")
_MENTION_TRIM = ".,;:!?)]}\"'"

Part = tuple[str, str]      # a prompt part: its heading and its text


def money(v: float) -> str:
    return f"${v:.2f}"


def _gate_line(g: dict[str, Any]) -> str:
    return (f"- [{g.get('status')}] {g.get('ask') or g.get('kind')} on {g.get('handler')}: step "
            f"{json.dumps(g.get('next_step'), ensure_ascii=False)}")


def _finding_lines(st: dict[str, Any]) -> list[str]:
    """The findings by title, then the leads that still owe an answer."""
    found = [f"- {f.get('id')} [{f.get('severity')}] review={f.get('review')} on {f.get('scope_item') or '-'}: "
             f"{f.get('title')}" for f in F.findings(st)]
    out = ["FINDINGS", *(found or ["- none"])]
    if owing := FC.unanswered(st):
        out += ["LEADS (each says where it comes from; no finding until a proof of this run)",
                *(f"- {F.fmt_lead(f)}" for f in owing)]
    return out


def snapshot(eng_dir: Path, store: EventStore, ceiling: float) -> str:
    """The engagement as it stands, a line each: what the slots, the gates or the operator bound first, then the rows and the
    findings. The ledger's state and the spend are read at one head. `ceiling` is the bound of the run's cost in USD, 0
    for none."""
    with store.borrowed() as (st, _mp):
        findings = _finding_lines(st)
        run, console = store.runs.cost_usd(), store.runs.cost_usd(console=True)
    e, co = st["engagement"], coordinator_status(eng_dir)
    handlers = {h["scope_item"]: h for h in st.get("handlers") or []}
    out = [f"engagement {e.get('slug')} work={e.get('work')} owner={e.get('owner')} mode={e.get('mode')}; run: "
           + (f"live ({co.get('status')})" if co["alive"] else f"not running ({co.get('status') or 'never run'})"),
           f"COST run {money(run)}" + (f" of the {money(ceiling)} ceiling" if ceiling else " (no ceiling)")
           + f"; console {money(console)}"]
    live = [f"- {k}: {json.dumps(v, default=str)}" for k, v in (co.get("worker_status") or {}).items()] if co["alive"] else []
    out += ["LIVE WORKERS (tool calls/budget, refusal streak, seconds since the last magi call, turn age)",
            *(live or ["- none"])]
    gates = GT.of(st)
    out += ["OPEN GATES", *([_gate_line(g) for g in gates] or ["- none"])]
    rows = []
    for r in st.get("coverage") or []:
        h = handlers.get(r["scope_item"]) or {}
        rows.append(f"- {r['scope_item']}: {r.get('state')} verdict={r.get('verdict')} attempts={r.get('attempts')}"
                    + (f" handler={h.get('status')} on {h.get('binding') or '-'}" if h else "")
                    + (" held" if LC.row_held(st, r) else ""))
    out += ["COVERAGE", *(rows or ["- (no row)"])]
    return "\n".join(fitted([*out, *findings], SNAPSHOT_MAX, lambda n: (
        f'(+{n} more lines: ledger_view(lens="planner-brief") reads the rows, ledger_view(lens="planner-chain", '
        'section="findings") the findings and the leads)')))


def mentionables(st: dict[str, Any]) -> list[dict[str, str]]:
    """What a message may `@`-mention: the coverage rows, each with its state, and the findings, each with its title."""
    return ([{"kind": "target", "value": r["scope_item"], "label": LC.state(r)}
             for r in st.get("coverage") or []]
            + [{"kind": "finding", "value": str(f["id"]), "label": str(f.get("title") or "")}
               for f in F.findings(st) if f.get("id")])


def mentioned(store: EventStore, text: str) -> str:
    """The brief of each target and the record of each finding that `text` names as `@value`, the first MENTIONS_MAX of
    them, each cut to MENTION_MAX."""
    st = store.state
    known = {m["value"]: m for m in mentionables(st)}
    found = {f["id"]: f for f in F.findings(st)}
    names = list(dict.fromkeys(v.rstrip(_MENTION_TRIM) for v in _MENTION.findall(text)))
    out = []
    for v in [n for n in names if n in known][:MENTIONS_MAX]:
        if known[v]["kind"] == "target":
            try:
                body = viewed(store, "spawn-brief", v, now=datetime.now(UTC))
            except Refused as e:
                body = str(e)
        else:
            body = json.dumps(found[v], ensure_ascii=False, default=str)
        out.append(f"@{v} ({known[v]['kind']}):\n{body[:MENTION_MAX]}")
    return "\n\n".join(out)


def _record_line(r: dict[str, Any], limit: int) -> str:
    told = "\n\n".join(p["text"] for p in PT.parts(r) if p["said"])     # a turn's words to the operator
    text = cut(told or str(r.get("text") or ""), limit)
    role = r["role"]
    if role == "operator":
        return f"OPERATOR: {text}"
    if role == "command":
        return f"COMMAND{' (approved proposal)' if r.get('proposal') else ''}: {text}"
    if role == "result":
        return f"RESULT ({'ok' if r.get('ok') else 'refused'}): {text}"
    if role == "gate":
        return f"GATE on {r.get('target')} ({r.get('kind')}): {text}" + (
            f" [{r['decided']}]" if r.get("decided") else "")
    if role == "change":
        return text
    who = "YOU" if PT.answers(r) else f"YOU (woken by {r.get('cause')})"
    cards = "; ".join(f"{p.get('line')} [{p.get('state')}{': ' + cut(str(p['result']), 200) if p.get('result') else ''}]"
                      for p in r.get("proposals") or [])
    return (f"{who}: {text or '(no answer: ' + cut(str(r.get('error') or '?'), 200) + ')'}"
            + (f" | proposed: {cards}" if cards else ""))


def _kept(r: dict[str, Any]) -> int:
    """How many characters of record `r`'s text its summary line keeps."""
    if r["role"] == "planner":
        return 800 if PT.answers(r) else 200
    return 600


def summary(records: list[dict[str, Any]]) -> str:
    """The thread so far, one line per record, oldest first. Past SUMMARY_MAX the oldest are counted."""
    return _newest([_record_line(r, _kept(r)) for r in records], SUMMARY_MAX)


def _newest(lines: Sequence[str], most: int) -> str:
    """The newest of the thread's `lines` that fit `most` characters, oldest first, under the count of those before."""
    return "\n".join(reversed(fitted(lines[::-1], most, lambda n: (
        f'(+{n} earlier: read_engagement_file("{THREADS_DIR}/{TH.PLANNER}.jsonl") holds the thread)'))))


def since_last(records: list[dict[str, Any]]) -> str:
    """What happened in the thread since the planner's last turn read it: the commands run with their results, and what
    became of that turn's proposals."""
    # A turn joins the thread as it ends, after the commands run meanwhile, so it names the last record before it (`last`).
    # One that names none was appended as it began.
    turn = max((i for i, r in enumerate(records) if r["role"] == "planner" and r.get("state") != "pending"), default=-1)
    named = records[turn].get("last", records[turn]["id"]) if turn >= 0 else ""
    read = next((i for i, r in enumerate(records) if r["id"] == named), -1)
    lines = [_record_line(r, 600) for r in records[read + 1:] if r["role"] in ("command", "result")]
    if turn >= 0:
        lines += [f"your proposal {p.get('line')}: {p.get('state')}"
                  + (f" ({cut(str(p['result']), 300)})" if p.get("result") else "")
                  for p in records[turn].get("proposals") or []]
    return _newest(lines, SINCE_MAX)


def brief_part(eng_dir: Path) -> list[Part]:
    """The brief as a fresh session reads it, up to BRIEF_MAX and whole lines where it can, with the call that reads on; no
    part when the engagement has none."""
    brief = current_brief(eng_dir).rstrip()
    if len(brief) <= BRIEF_MAX:
        return [("BRIEF (brief.md, the operator's words)", brief)] if brief else []
    shown = brief[:max(brief.rfind("\n", 0, BRIEF_MAX) + 1, 0) or BRIEF_MAX]
    return [(f"BRIEF (brief.md, the operator's words, cut here: read_engagement_file(\"brief.md\", offset={shown.count(chr(10)) + 1}) reads on)",
             shown.rstrip())]


def joined(parts: list[Part]) -> str:
    """Prompt parts as one text, each under its heading."""
    return "\n\n".join(f"## {head}\n{body}" for head, body in parts)
