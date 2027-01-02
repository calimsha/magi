"""Queries over the snapshot and the map that several packages share, and the operator's notes.

A note line is a journal entry's, or one that a typed event renders. The lines are kept as they were rendered, in the
projection NOTES, and `noted` of the ledger's events is what that projection has to equal."""
from __future__ import annotations

import sqlite3
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Protocol

from . import gate_table as TB
from . import gates as GT
from . import rows as RW
from .cve import recorded_cve

if TYPE_CHECKING:
    from .store import EventStore


def map_host(mp: Mapping, si: str) -> dict | None:
    """The first map host of coverage row `si`, for a track its host row's."""
    return next(iter(RW.hosts_of(mp, si, limit=1)), None)


def map_component(st: Mapping, mp: Mapping, si: str) -> dict | None:
    """The first map component of coverage row `si`."""
    return next(iter(RW.components_of(st, mp, si)), None)


def latest_facts(facts: list[dict]) -> list[dict]:
    """The latest fact of each `what`, the most recent first. `facts` is a history, oldest first."""
    latest: dict[str, dict] = {}
    for f in facts:
        latest.pop(f["what"], None)
        latest[f["what"]] = f
    return list(latest.values())[::-1]


def cve_facts(st: dict, mp: Mapping, si: str) -> list[dict[str, str]]:
    """The latest CVE facts on the map host of coverage row `si`, on those of the addresses it holds and on its component,
    oldest first. Of two about one CVE the row's own host's stands."""
    hosts, comp = RW.machine(st, mp, si), map_component(st, mp, si)
    held = [h for h in hosts if not RW.is_map_host(h, si)]
    facts = latest_facts([f for h in (*held, *hosts[:1], comp or {}) for f in h.get("facts") or ()])
    return [x for f in reversed(facts) if (x := recorded_cve(f)) is not None]


# ---------------------------------------------------------------- the operator's note lines

@dataclass(frozen=True)
class NoteLine:
    """One line of the operator's notes."""
    ts: str
    text: str
    category: str | None = None     # a `models.JournalCategory`
    scope_item: str | None = None
    kind: str | None = None         # of the event it was read from, as `seq` is that one's position
    seq: int | None = None

    def __str__(self) -> str:
        return f"[{self.ts}] {self.text}"


# the event kinds the note lines are read from; not each event renders one
NOTE_KINDS = ("journal", "engagement.init", "setting.set", *GT.EVENTS, "account.set", "checkpoint", "handler.return",
              "deliverable.review", "coverage.set", "coverage.decompose", "cleanup.waive")
BUDGET_GATE = "budget-gate"      # the source a `setting.set` names when an approved gate raised the cost ceiling


class InForce(Protocol):
    """What the line of an event reads besides the event: the gates as the event found them, and the mode in force."""

    @property
    def gates(self) -> Mapping[str, Any]: ...

    @property
    def mode(self) -> str: ...


def journal_line(e: dict) -> NoteLine:
    """The line of a `journal` event."""
    return NoteLine(e["ts"], f"{e['category']}: {e['text']}", e["category"], e.get("scope_item"), "journal", e.get("seq"))


def _decided(row: dict, e: dict, mode: str) -> tuple[str, str | None]:
    """(category, line) of decision `e` on gate row `row`, as decided. The line is None where the gate's own events say
    it all."""
    status, ask, kind, step = row["status"], row.get("ask"), row.get("kind"), str(row["next_step"])
    policy = GT.by_policy(row, e.get("actor"))
    said = f"{ask or kind} gate on {row['handler']} " + GT.worded(
        "denied" if status == "denied" else "stands", "note", who=f"{GT.POLICY} ({mode})" if policy else GT.OPERATOR)
    if policy and (status == "approved" or kind != "out-of-scope"):
        return "run", f"{said}: {row.get('outcome') or step[:120]}"
    if TB.of(row).note_answers:
        note = " ".join(str(row.get("note") or "").split())
        return "operator", f"{said}: {step[:200]}" + (f" (operator: {note})" if note else "")
    if row.get("outcome"):
        return "operator", f"{said}: {row['outcome']}"
    if ask == "cost-ceiling" and status == "denied":
        return "operator", f"{said}: the run stops ({step})"
    return "operator", None


def mode_set(e: dict) -> str | None:
    """The mode event `e` puts in force, None for an event that sets none."""
    if e["kind"] == "engagement.init":
        return str(e.get("mode"))
    if e["kind"] == "setting.set" and e.get("key") == "mode":
        return str(e.get("value"))
    return None


def event_lines(e: dict, found: InForce, decided: Iterable[dict] = ()) -> list[NoteLine]:
    """The lines event `e` renders. `found` holds the mode that `e` itself puts in force, if it does, and `decided` the
    gates a decision names, as it left them. A gate's opening and its close render none."""
    k = e["kind"]
    if k == "journal":
        return [journal_line(e)]
    if k == "gate.decide":
        got = [_decided(x, e, found.mode) for x in decided]
    else:
        got = [fn(found, e)] if (fn := _TYPED.get(k)) else []
    return [NoteLine(e["ts"], text, cat, e.get("scope_item"), k, e.get("seq")) for cat, text in got if text]


class _Reader:
    """Renders the note lines of events read oldest first, and keeps the gates and the mode as each event finds them."""

    def __init__(self) -> None:
        self.gates = GT.replay(())
        self.mode = ""

    def lines(self, e: dict) -> list[NoteLine]:
        if e["kind"] in GT.EVENTS:
            GT.replay((e,), self.gates)
        elif (mode := mode_set(e)) is not None:
            self.mode = mode
        return event_lines(e, self, GT.named(self.gates, e) if e["kind"] == "gate.decide" else ())


def _cred(r: InForce, e: dict) -> tuple[str, str | None]:
    """A credential the coordinator approved for use without the operator."""
    auto = e.get("actor") == "coordinator" and e.get("status") == "approved"
    return "run", f"credential approved by the coordinator ({r.mode}): {e['cred']}" if auto else None


def _checkpoint(r: InForce, e: dict) -> tuple[str, str | None]:
    """A checkpoint that the gate policy acknowledged and no approved gate did."""
    gated = bool(GT.of(r.gates, "coordinator", kind="checkpoint", status="approved"))
    return "run", None if gated else f"checkpoint auto-acknowledged ({r.mode})"


def _cost_ceiling(r: InForce, e: dict) -> tuple[str, str | None]:
    """The cost ceiling an approved cost-ceiling gate raised."""
    if e.get("key") != "budgets.max_cost_usd" or e.get("source") != BUDGET_GATE:
        return "operator", None
    new = float(e.get("value") or 0)
    g = next((x for x in GT.of(r.gates, status="approved") if x.get("ask") == "cost-ceiling"), None)
    unit = (g.get("facts") or {}).get("amount") if g else None
    spent = f" (spent ${new - unit:.2f} + ${unit:.2f})" if isinstance(unit, int | float) else ""
    return "operator", (f"cost-ceiling gate on coordinator {GT.worded('stands', 'note', who=GT.OPERATOR)}: "
                        f"ceiling ${new:.2f}{spent}")


def _handed_back(r: InForce, e: dict) -> tuple[str, str | None]:
    summary = str(e.get("summary") or "")
    return "session", f"{e['scope_item']}: {summary[:300]}" if summary else None


def _deliverable(r: InForce, e: dict) -> tuple[str, str | None]:
    """A document of the deliverable that was promoted without a review."""
    if e.get("verdict") != "unreviewed":
        return "session", None
    return "session", (f"deliverable {e.get('artifact')} UNREVIEWED: {e.get('note') or ''} — promoted with an "
                       "UNREVIEWED banner, never accepted")


def _coverage(r: InForce, e: dict) -> tuple[str, str | None]:
    """A closed row that the operator keeps closed, or a review settled with a note."""
    si, note = e["scope_item"], e.get("note")
    if e.get("by_operator") and e.get("state") is None:
        return "target", f"{si} kept closed by the operator"
    return "session", f"{si}: review settled: {note}" if e.get("review") == "done" and note else None


def _decompose(r: InForce, e: dict) -> tuple[str, str | None]:
    return "target", f"decompose {e['scope_item']}: " + (e.get("note") or f"{len(e.get('hosts') or [])} host row(s)")


def _waived(r: InForce, e: dict) -> tuple[str, str | None]:
    return "operator", f"cleanup waived ({', '.join(e.get('ids') or [])}): {e.get('note')}"


_TYPED = {"account.set": _cred, "checkpoint": _checkpoint, "setting.set": _cost_ceiling, "handler.return": _handed_back,
          "deliverable.review": _deliverable, "coverage.set": _coverage, "coverage.decompose": _decompose,
          "cleanup.waive": _waived}
# The projection of the notes. Its rows hold each line as rendered, so its version is raised with any change of a line's
# text or category or of which events have one.
NOTES = "notes"
NOTES_VERSION = 4


def note_lines(store: EventStore) -> list[NoteLine]:
    """The operator's notes, oldest first."""
    with store.pinned():
        return store.projected(NOTES).all()


def noted(events: Iterable[dict]) -> tuple[list[NoteLine], str]:
    """The operator's notes that `events` give, oldest first, and the mode in force after them, "" for none: the
    reference of the projection NOTES."""
    r = _Reader()
    return [line for e in events for line in r.lines(e)], r.mode


_LINE = "ts, text, category, scope_item, kind, seq"         # in the order of `NoteLine`'s fields


class Notes:
    """The view of the projection NOTES. Its table holds a row a line, ordered by its event's position (`seq`) and the
    line's place among that event's lines (`n`)."""
    __slots__ = ("ask",)

    def __init__(self, ask: Callable[[Callable[[sqlite3.Connection], Any]], Any]) -> None:
        self.ask = ask

    def all(self) -> list[NoteLine]:
        """Every line, oldest first."""
        return self.ask(lambda conn: [NoteLine(*r) for r in conn.execute(
            f"SELECT {_LINE} FROM p_notes ORDER BY seq, n")])

    def count(self) -> int:
        return self.ask(lambda conn: conn.execute("SELECT COUNT(*) FROM p_notes").fetchone()[0])

    def page(self, limit: int, before: int | None = None) -> list[NoteLine]:
        """The newest `limit` lines of the events before position `before`, newest first. The oldest event they reach
        comes whole, so the `seq` of a page's last line is the `before` of the next; one under `limit` is the last."""
        older, at = ("1", ()) if before is None else ("seq < ?", (before,))

        def read(conn: sqlite3.Connection) -> list[NoteLine]:
            cut = conn.execute(f"SELECT seq FROM p_notes WHERE {older} ORDER BY seq DESC, n DESC LIMIT 1 OFFSET ?",
                               (*at, limit - 1)).fetchone()
            return [NoteLine(*r) for r in conn.execute(
                f"SELECT {_LINE} FROM p_notes WHERE {older} AND seq >= ? ORDER BY seq DESC, n DESC",
                (*at, 0 if cut is None else cut[0]))]
        return self.ask(read)
