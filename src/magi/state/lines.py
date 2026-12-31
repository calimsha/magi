"""The ledger's events as the console's lines: one sentence per event, read from the event alone. An event that says
nothing to the operator has none. A line is about the row its event names, and where it names none, about the row of its
finding, or of the dead end that was met, in the snapshot it is read with (`lines_of`).

The projection LINES (`fold/logged.py`) keeps a row per event that has a line: its position, whom it is about and
whether it is routine, never its text. A reader asks the view `Lines` for positions and renders the events at them
through `lines_of` with the snapshot of the same pin (`EventStore.pinned`), so no stored line can differ from what the
events say."""
from __future__ import annotations

import sqlite3
from collections.abc import Callable, Iterable
from typing import Any, NamedTuple

from . import queries as Q
from . import receipts as RC
from .fold import handlers as HD
from .models import HOP_LABEL
from .text import short_name

# the name a reader asks the store for the projection by (`EventStore.projected`)
LINES = "lines"


class Sentence(NamedTuple):
    """One event as a line. The timeline folds a run of routine lines into one."""
    kind: str                       # event | finding | gate | steer | planner
    text: str
    routine: str | None = None      # what a routine line is called where it is folded


def short(text: object, n: int) -> str:
    """One line of at most `n` characters: whitespace collapsed, cut with an ellipsis."""
    s = " ".join(str(text or "").split())
    return s if len(s) <= n else s[: n - 1].rstrip() + "…"


def _note(e: dict, n: int = 120) -> str:
    return f" — {short(e.get('note'), n)}" if e.get("note") else ""


def _spawn(e: dict) -> Sentence:
    si, on = e.get("scope_item") or "?", f" on {e['binding']}" if e.get("binding") else ""
    if e.get("revise"):
        return Sentence("event", f"{si}: the handler is revising after the review{on}")
    if e.get("resume"):
        return Sentence("event", f"{si}: the handler resumed{on}", "resume")
    if e.get("reason") == "consolidation":
        return Sentence("event", f"{si}: the consolidation stage started{on}")
    return Sentence("event", f"{si}: a handler started{on}: {short(e.get('objective'), 140)}")


def _return(e: dict) -> Sentence:
    verdict = f" ({e['coverage_verdict']})" if e.get("coverage_verdict") else ""
    if e.get("uncarried_verdict"):
        verdict = f" (stated {e['uncarried_verdict']}, not carried: {HD.uncarried_words(HD.recorded_uncarried(e))})"
    tail = f" — {short(e.get('summary'), 200)}" if e.get("summary") else ""
    return Sentence("event", f"{e.get('scope_item')}: the handler handed back{verdict}{tail}")


def _finding_add(e: dict) -> Sentence:
    return Sentence("finding", f"New finding {e.get('id')} ({e.get('severity')}) on {e.get('scope_item') or '-'}: "
                               f"{short(e.get('title'), 160)}")


def _finding_lead(e: dict) -> Sentence:
    return Sentence("finding", f"Lead {e.get('id')} imported on {e.get('scope_item') or '-'} from "
                               f"{e.get('lead_from')}: {short(e.get('title'), 160)}")


def _lead_add(e: dict) -> Sentence:
    return Sentence("finding", f"Lead {e.get('id')} for {e.get('scope_item') or '-'} by {e.get('by')}: "
                               f"{short_name(e.get('claim') or '', e.get('name'))}")


def _lead_pick(e: dict) -> Sentence:
    leads = [str(e.get("lead")), *e.get("leads", ())]
    return Sentence("finding", f"You picked {str(e.get('scope_item') or '-').partition('#')[0]} for one scout, by "
                               f"{'lead' if len(leads) == 1 else 'leads'} {', '.join(leads)}")


def _finding_review(e: dict) -> Sentence:
    return Sentence("finding", f"Finding {e.get('id')} reviewed: {e.get('verdict')}{_note(e)}")


def _finding_promote(e: dict) -> Sentence:
    return Sentence("finding", f"Finding {e.get('id')} promoted to the report")


def _finding_proof(e: dict) -> Sentence:
    return Sentence("finding", f"Finding {e.get('id')}: proof {e.get('state')}{_note(e)}")


def _coverage_review(e: dict) -> Sentence:
    said = "accepted" if e.get("verdict") == "accept" else "rejected"
    return Sentence("event", f"{e.get('scope_item')}: the reviewer {said} the row's coverage verdict{_note(e, 200)}")


def _deliverable_review(e: dict) -> Sentence:
    return Sentence("finding", f"Deliverable {e.get('artifact')} reviewed (round {e.get('round')}): "
                               f"{e.get('verdict')}{_note(e)}")


def _close(e: dict) -> Sentence:
    verdict = f" ({e['verdict']})" if e.get("verdict") else ""
    return Sentence("event", f"{e.get('scope_item')} closed as {e.get('state')}{verdict}")


def _coverage_set(e: dict) -> Sentence | None:
    if not e.get("state"):
        kept = e.get("by_operator")                              # the operator's /defer of a closed row
        return Sentence("event", f"{e.get('scope_item')} kept closed by the operator") if kept else None
    return Sentence("event", f"{e.get('scope_item')} is now {str(e['state']).replace('_', ' ')}{_note(e)}")


def _gate_open(e: dict) -> Sentence:
    si, step = e.get("scope_item"), short(e.get("next_step"), 300)
    if e.get("gate_kind") == "operator":
        return Sentence("gate", f"{si} asks you: {step}")
    return Sentence("gate", f"{si} needs your decision ({e.get('gate_kind')}): {step}")


def _gate_decide(e: dict) -> Sentence:
    who = "You" if e.get("actor") == "operator" else (e.get("actor") or "Someone")
    return Sentence("gate", f"{who} {e.get('status')} the gate on {e.get('scope_item')}{_note(e, 200)}")


def _gate_close(e: dict) -> Sentence:
    return Sentence("gate", f"{e.get('scope_item')}: gate closed, the handler resumes", "gate closed")


def _checkpoint(e: dict) -> Sentence:
    return Sentence("event", "Checkpoint acknowledged", "checkpoint")


def _guardrail(e: dict) -> Sentence:
    return Sentence("event", f"Refusal on {e.get('scope_item')}: {e.get('agent')} ({e.get('model')})")


def _deadend(e: dict) -> Sentence:
    return Sentence("event", f"Dead end on {e.get('target')}: {short_name(e.get('objective') or '', e.get('name'))} → "
                             f"{short(e.get('failure_signature'), 80)}")


_MET_BY = {"right": "a right on {}", "port": "the port it waits for, open on {}", "scope": "{} in scope"}


def _met(e: dict) -> Sentence | None:
    """The pass's own meeting. Who names the record that meets a condition says so elsewhere."""
    if e.get("wait") is None:
        return None
    return Sentence("event", f"{e['deadend']} is open again by itself: {_MET_BY[e['wait']].format(e['host'])}"
                             + (f" (record {e['login']})" if e.get("login") else ""))


def _cred(e: dict) -> Sentence:
    return Sentence("event", f"Credential {e.get('cred')} recorded")


def _steer(e: dict) -> Sentence:
    who = "You" if e.get("actor") == "operator" else e.get("actor")
    si = "every handler" if e.get("scope_item") == "*" else e.get("scope_item")
    return Sentence("steer", f"{who} steered {si}: {e.get('text')}")


def _hop(e: dict) -> Sentence:
    route = " → ".join(x for x in (e.get("from_binding"), e.get("binding")) if x)
    text = (HOP_LABEL[e["hop"]].capitalize() + (f" on {e['scope_item']}" if e.get("scope_item") else "")
            + (f" ({route})" if route else ""))
    return Sentence("planner", short(text + (f": {e['reason']}" if e.get("reason") else ""), 300))


def _journal(e: dict) -> Sentence | None:
    if e["category"] not in ("planner", "operator"):
        return None
    return Sentence("planner", short(Q.journal_line(e).text, 300))


def _receipt(e: dict) -> Sentence | None:
    """What a request came to, by its position. An applied one is routine: the events it wrote have lines of their
    own."""
    if e.get("of", "request") != "request":
        return None
    came = str(e.get("outcome") or "applied")
    return Sentence("event", short(f"Request #{e.get('act')} {RC.outcome_text(came, e.get('reason'), e.get('refusal'))}",
                                   300), "request applied" if came == "applied" else None)


_SENTENCES = {"handler.spawn": _spawn, "handler.return": _return, "finding.add": _finding_add,
              "finding.lead": _finding_lead, "lead.add": _lead_add, "lead.pick": _lead_pick,
              "finding.review": _finding_review, "finding.promote": _finding_promote, "finding.proof": _finding_proof,
              "deliverable.review": _deliverable_review, "coverage.review": _coverage_review, "coverage.close": _close,
              "coverage.set": _coverage_set, "gate.open": _gate_open,
              "gate.decide": _gate_decide, "gate.close": _gate_close, "checkpoint": _checkpoint,
              "guardrail.add": _guardrail, "deadend.add": _deadend, "deadend.meet": _met, "cred.set": _cred,
              "steer": _steer, "hop": _hop, "journal": _journal, "receipt": _receipt}

# the kinds of the events that may have a line
KINDS = frozenset(_SENTENCES)
# The version of LINES's rows. It is raised with any change of which events have a line, whom a line is about or which
# line is routine; a line's wording is not kept, so a change of wording raises nothing.
VERSION = 3


def _line(e: dict) -> Sentence | None:
    say = _SENTENCES.get(e["kind"])
    return say(e) if say else None


def _about(e: dict) -> tuple[str | None, str | None]:
    """Whom event `e`'s line is about, as (row, record): the row it names, else the id of a finding event's finding or of the dead
    end that was met. One of the two at least is None."""
    if e["kind"] == "deadend.add":
        return e.get("target"), None
    if e["kind"] == "deadend.meet":
        return None, e["deadend"]
    if e.get("scope_item"):
        return e["scope_item"], None
    fid = e.get("id")
    return None, (fid if isinstance(fid, str) and e["kind"].startswith("finding.") else None)


def lines_of(events: Iterable[dict], state: dict[str, Any]) -> list[dict[str, Any]]:
    """The lines of those `events` that have one, in their order. A line's `target` is the row it is about, read from
    snapshot `state` where the event names its finding or its dead end alone."""
    row_of = {x["id"]: x.get(at) for name, at in (("findings", "scope_item"), ("dead_ends", "target")) for x in state[name]}
    out = []
    for e in events:
        if (line := _line(e)) is not None:
            target, fid = _about(e)
            out.append({"seq": e["seq"], "ts": e["ts"], "kind": line.kind, "text": line.text,
                        "target": target if fid is None else row_of.get(fid), "routine": line.routine})
    return out


# ---------------------------------------------------------------- the projection LINES

Row = tuple[int, str | None, str | None, int]       # a row of `p_lines`: seq, target, finding, routine (1) or not (0)


def row(e: dict) -> Row | None:
    """Event `e`'s row of LINES, `e` as the log gives it back (`db.events`); None when it has no line."""
    if (line := _line(e)) is None:
        return None
    return (e["seq"], *_about(e), int(bool(line.routine)))


def rows(events: Iterable[dict]) -> list[Row]:
    """LINES's rows of `events`, in their order: over the whole log, what the projection must equal."""
    return [r for e in events if (r := row(e)) is not None]


def _last(seqs: list[int], limit: int) -> list[int]:
    return seqs[max(len(seqs) - limit, 0):]


class Lines:
    """The view of LINES at one head (`fold/projection.py`): it answers positions, never lines."""
    __slots__ = ("ask",)

    def __init__(self, ask: Callable[[Callable[[sqlite3.Connection], Any]], Any]) -> None:
        self.ask = ask

    def window(self, limit: int, before: int | None = None) -> list[int]:
        """The positions of the last `limit` lines, or of the last before position `before`, oldest first."""
        where, args = ("", (limit,)) if before is None else (" WHERE seq < ?", (before, limit))
        return self.ask(lambda conn: [seq for (seq,) in conn.execute(
            f"SELECT seq FROM p_lines{where} ORDER BY seq DESC LIMIT ?", args)][::-1])

    def of(self, targets: Iterable[str], findings: Iterable[str], *, limit: int,
           routine: bool | None = None) -> dict[str, list[int]]:
        """Per key, the positions of the last `limit` lines about that row or that finding, oldest first; a key given as
        both has the lines of either. `routine` keeps the routine lines alone (True) or the others alone (False)."""
        flag, args = ("", ()) if routine is None else (" AND routine = ?", (int(routine),))
        asked = (("target", tuple(targets)), ("finding", tuple(findings)))

        def question(conn: sqlite3.Connection) -> dict[str, list[int]]:
            out: dict[str, list[int]] = {}
            for column, keys in asked:
                sql = f"SELECT seq FROM p_lines WHERE {column} = ?{flag} ORDER BY seq DESC LIMIT ?"
                for k in keys:
                    got = [seq for (seq,) in conn.execute(sql, (k, *args, limit))]
                    out[k] = _last(sorted({*out.get(k, ()), *got}), limit)
            return out
        return self.ask(question)
