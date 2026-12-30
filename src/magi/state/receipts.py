"""What became of the operator's acts, as the surfaces show it. docs/architecture/operator.md (Receipts) tells how an
act is settled.

A request is settled by its one receipt. The settings and the scope are receipted by position: a run's receipt names
the newest record of them that it took. A running session decides by what its own read names (`session_reads`)."""
from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from datetime import datetime
from typing import Any, Final

from magi.clock import seconds_since

from . import db
from . import gates as GT
from . import models as M

# in words, each reason a receipt may carry
REASONS: Final[dict[str, str]] = {
    "run-ended": "its run ended",
    "session-ended": "the session it was taken for ended",
    "stage-ended": "its stage ended",
    "superseded": "the record it answered was superseded",
    "no-session": "no session of its target runs",
    "row-refuses": "its row does not take it now",
}
SETTING_KINDS: Final = ("setting.set", "scope.add", "scope.remove", "scope.rule", "scope.rule_remove")
ANSWERED = 5        # how many of the operator's settled requests the surfaces list


def outcome_text(outcome: str, reason: str | None, refusal: str | None) -> str:
    """What a request came to, in words."""
    why = refusal or (REASONS.get(reason, reason) if reason else None)
    return f"{outcome}: {why}" if why else outcome


def receipt(act: int, outcome: M.ActOutcome = "applied", reason: M.ReceiptReason | None = None, *,
            of: M.ActKind = "request", refusal: str | None = None) -> dict[str, Any]:
    """The `receipt` of act `act`. `refusal`: the sentence a request was refused with."""
    return {"kind": "receipt", "act": act, "of": of, "outcome": outcome,
            **({"reason": reason} if reason else {}), **({"refusal": refusal} if refusal else {})}


def gate_rows(st: Mapping[str, Any], history: GT.History,
              waits: Callable[[Mapping[str, Any]], bool] | None = None, *,
              row: str | None = None) -> list[dict[str, Any]]:
    """Each open gate, of those about `row` when given, as the surfaces show it. `waits` says whether a pending one
    waits for the operator, as all do without it; a decided one waits for the session that reads it."""
    from . import gate_ask as GA  # gate_ask imports gates
    out = []
    for g in GT.of(st):
        if row is not None and row not in GT.rows_of(g):
            continue
        standing = GT.standing(st, history, g)
        if standing == "pending":
            said, who = g["status"], GT.waits_for(waits is None or waits(g))
        else:
            picked = f" ({o['label']})" if (o := GA.chosen(g)) else ""
            said = f"{g['status']}{picked}, {GT.worded(standing, 'operator')}"
            who = "its delivery to the next session of its row"
        out.append({"handler": g["handler"], "step": g["next_step"], "kind": g.get("kind"), "ask": g.get("ask"),
                    "said": said, "waits": who, "covers": GA.shown(g)})
    return out


def age_text(seconds: float | None) -> str:
    """An age in its largest whole unit: `42s`, `5m`, `3h`, `2d`; `?` for None."""
    if seconds is None:
        return "?"
    s = max(0, int(seconds))
    for unit, size in (("d", 86400), ("h", 3600), ("m", 60)):
        if s >= size:
            return f"{s // size}{unit}"
    return f"{s}s"


def answered_lines(requests: Iterable[Any], now: datetime | None = None) -> list[str]:
    """A line for each of the operator's settled `requests` (`requests.Requests.answered`)."""
    return [f"REQUEST #{r.at}{' ' + r.word if r.word else ''} · {outcome_text(r.state, r.why, r.refusal)} · recorded "
            f"{age_text(seconds_since(r.ts, now))} ago" for r in requests]


def _part(label: str, value: str) -> str:
    """A part of what a gate's decision covers. A value of several lines stands further in than its label, so that no
    text in it reads as a gate or a label."""
    first, *more = value.split("\n")
    return "\n        ".join((f"    {label}:", first, *more)) if more else f"    {label}: {first}"


def standing_lines(st: Mapping[str, Any], history: GT.History,
                   waits: Callable[[Mapping[str, Any]], bool] | None = None, now: datetime | None = None, *,
                   requests: Iterable[Any] = ()) -> list[str]:
    """The open `requests` (`requests.Requests.open`) and the open gates, a line each, a gate's with what its decision
    covers beneath it."""
    out = [f"REQUEST #{r.at}{' ' + r.word if r.word else ''} · recorded {age_text(seconds_since(r.ts, now))} ago · "
           f"by {r.actor} · waits for the coordinator's next pass" for r in requests]
    for g in gate_rows(st, history, waits):
        out.append("\n".join((f"GATE [{g['said']}] {g['kind'] or ''} {g['handler']} {g['step']} · waits for {g['waits']}",
                              *(_part(**c) for c in g["covers"]))))
    return out


def row_decisions(log: Any, row: str, limit: int = 20) -> list[dict[str, Any]]:
    """The newest `limit` gate decisions on `row`, newest first. `delivered` is the worker whose session was told it:
    None while none was, or when that read is older than the newest `db.TAIL_MAX` of the row."""
    decided = log.newest(("gate.decide",), limit=limit, scope_item=row)
    if not decided:
        return []
    to = {at: r["worker_id"] for r in log.newest(("session.read",), limit=db.TAIL_MAX, scope_item=row)
          for at in r.get("told", {}).values()}
    return [{"at": e["seq"], "step": e.get("next_step"), "status": e.get("status"), "choice": e.get("choice"),
             "actor": e.get("actor"), "delivered": to.get(e["seq"])} for e in decided]


def session_reads(st: Mapping[str, Any], launched: Mapping[str, int]) -> dict[str, int]:
    """The position up to which each live session's calls read the scope and the settings: the one it was `launched`
    under, or a later one that its own `session.read` names. A session that records no read stays at the first."""
    terms = {r["worker_id"]: r.get("terms") or 0 for r in st.get("session_reads") or ()}
    return {w: max(at, terms.get(f"worker:{w}", 0)) for w, at in launched.items()}


def setting_marks(recorded_at: Mapping[str, int], applied: int, reads: Mapping[str, int],
                  live: Callable[[str], bool], taken: Callable[[str, bool], str]) -> dict[str, dict[str, Any]]:
    """The marks of each setting in `recorded_at` (key -> the position of its last record). `applied` is the position
    the run took the settings up to. A setting that running sessions decide by (`live`) says which of them read it."""
    out: dict[str, dict[str, Any]] = {}
    for key, at in recorded_at.items():
        mark: dict[str, Any] = {"at": at, "taken": taken(key, applied >= at)}
        if live(key):
            mark |= {"read": sorted(w for w, n in reads.items() if n >= at),
                     "unread": sorted(w for w, n in reads.items() if n < at)}
        out[key] = mark
    return out



def settings_applied(log: Any) -> int:
    """The position of the newest settings or scope record that a run took, 0 for none."""
    return log.receipted(SETTING_KINDS, "settings")[1]
