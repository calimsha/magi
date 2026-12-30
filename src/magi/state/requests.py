"""A request, its table and whether it still stands. docs/architecture/ledger.md (Control and requests) tells who
records one and who applies it.

A request stands (`stands`) while every thing it names has begun and, when it was decided at a position (`on`), began
at or before that position. What it names (`names`) comes from its own events and its binding:
- the gate an event decides or closes: it began with the opening that leaves it pending;
- the stage of any other event's row, when `on` is set: with the newest record that ended a stage of the row;
- its session: with the spawn, until another spawn or a return of the row follows;
- its run: at 0, for the pass of that run alone, since a run has no ledger position;
- the planner, when it is the author: since when a planner directs.

One decided at a position never stands again once it stopped. One decided at none names a gate by whichever opening
leaves it pending."""
from __future__ import annotations

import json
import sqlite3
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from typing import TYPE_CHECKING, Any, NamedTuple

from . import gates as GT
from . import receipts as RC
from . import steers as SD
from . import wakes as W

if TYPE_CHECKING:
    from .store import Head

REQUESTS = "requests"                         # the projection, folded in `fold/control.py`
GATE_ACTS = ("gate.decide", "gate.close")     # the events that act on one gate, named by its row and step
SESSION_ENDS = ("handler.spawn", "handler.return")   # the records after which a session's spawn is no longer its row's


class Row(NamedTuple):
    """A request as its table holds it."""
    at: int                         # its position, which names it on every surface
    actor: str
    ts: str
    events: list[dict[str, Any]]
    on: int | None                  # the position it was decided at
    run: str | None                 # the run it is for
    spawn: int | None               # the session it is for, by the position of its `handler.spawn`
    word: str | None                # what the operator typed for it
    state: str                      # `recorded` until its receipt: `applied`, `refused` or `lapsed`
    why: str | None                 # the reason its receipt gives (`models.ReceiptReason`)
    refusal: str | None             # the sentence it was refused with
    settled: int | None             # the position of its receipt


_COLUMNS = "at, actor, ts, events, decided_at, run, spawn, word, state, why, refusal, settled"


def _row(r: Sequence[Any]) -> Row:
    return Row(r[0], r[1], r[2], json.loads(r[3]), *r[4:])


class Requests:
    """The view of `REQUESTS`."""
    __slots__ = ("_ask",)

    def __init__(self, ask: Callable[[Callable[[sqlite3.Connection], Any]], Any]) -> None:
        self._ask = ask

    def open(self) -> list[Row]:
        """The requests recorded and not settled, oldest first."""
        return [_row(r) for r in self._ask(lambda conn: conn.execute(
            f"SELECT {_COLUMNS} FROM p_requests WHERE state = 'recorded' ORDER BY at").fetchall())]

    def settled(self, actor: str, after: int, upto: int) -> list[Row]:
        """The requests of `actor` with a receipt after position `after` and at most `upto`, by their receipts."""
        return [_row(r) for r in self._ask(lambda conn: conn.execute(
            f"SELECT {_COLUMNS} FROM p_requests WHERE actor = ? AND settled > ? AND settled <= ? ORDER BY settled",
            (actor, after, upto)).fetchall())]

    def answered(self, limit: int) -> list[Row]:
        """The operator's last `limit` settled requests, in the order of their receipts."""
        return [_row(r) for r in self._ask(lambda conn: conn.execute(
            f"SELECT {_COLUMNS} FROM p_requests WHERE actor = 'operator' AND settled IS NOT NULL "
            "ORDER BY settled DESC LIMIT ?", (limit,)).fetchall())][::-1]

    def get(self, at: int) -> Row | None:
        got = self._ask(lambda conn: conn.execute(f"SELECT {_COLUMNS} FROM p_requests WHERE at = ?", (at,)).fetchone())
        return None if got is None else _row(got)


def waiting(store: Any) -> list[Row]:
    return store.ask(REQUESTS, lambda view: view.open())


def events_text(events: Iterable[Mapping[str, Any]]) -> str:
    """A request's events as its table stores them."""
    return json.dumps(list(events), sort_keys=True)


def rows(events: Iterable[Mapping[str, Any]]) -> dict[str, list[tuple]]:
    """The table as the ledger's `request` and `receipt` events give it, oldest first: the projection's reference."""
    out: dict[int, list[Any]] = {}
    for e in events:
        if e["kind"] == "request":
            out[e["seq"]] = [e["seq"], e["actor"], e["ts"], events_text(e.get("events") or ()), e.get("on"),
                             e.get("run"), e.get("spawn"), e.get("word"), "recorded", None, None, None]
        elif e.get("of") == "request" and (r := out.get(e["act"])) is not None:
            r[8:] = [e.get("outcome", "applied"), e.get("reason"), e.get("refusal"), e["seq"]]
    return {"p_requests": [tuple(r) for r in out.values()]}


def request(events: Iterable[Mapping[str, Any]], on: int | None = None, *, run: str | None = None,
            spawn: int | None = None, word: str | None = None) -> dict[str, Any]:
    """The record of a request for `events`. Without `run` and `spawn` it is bound to the engagement."""
    return {"kind": "request", "events": [dict(e) for e in events],
            **{k: v for k, v in (("on", on), ("run", run), ("spawn", spawn), ("word", word)) if v is not None}}


def authored(r: Row) -> list[dict[str, Any]]:
    """The events of request `r`, each as its author's."""
    return [{**e, "actor": r.actor} for e in r.events]


def decision(r: Row) -> dict[str, Any] | None:
    """The `gate.decide` that request `r` asks for."""
    return next((e for e in r.events if e["kind"] == "gate.decide"), None)


def _gate(e: Mapping[str, Any]) -> tuple[str, str] | None:
    """The gate that event `e` decides or closes, by its row and step."""
    return (str(e["scope_item"]), str(e["next_step"])) if e["kind"] in GATE_ACTS and e.get("next_step") else None


def said(r: Row) -> str:
    """What the asker of request `r` is answered once it is recorded: its position, its word and its state."""
    head = f"recorded #{r.at}{' ' + r.word if r.word else ''}: "
    if r.state == "recorded":
        return f"{head}recorded, the coordinator's next pass applies it"
    return head + RC.outcome_text(r.state, r.why, r.refusal)


def names(r: Row) -> Iterator[tuple[Any, ...]]:
    """What request `r` names (the module docstring), but for a gate that an event of its own opened before."""
    opened: set[tuple[str, str]] = set()
    for e in r.events:
        if (g := _gate(e)) is not None:
            if g not in opened:
                yield ("gate", *g)
        elif r.on is not None and e.get("scope_item"):
            yield ("stage", str(e["scope_item"]))
        if e["kind"] == "gate.open":
            opened.add((str(e["scope_item"]), str(e["next_step"])))
    if r.spawn is not None:
        yield ("session", r.spawn)
    if r.run is not None:
        yield ("run", r.run)
    if r.actor == "planner":
        yield ("planner", r.at)


def running(log: Any, row: str) -> int | None:
    """The position of the `handler.spawn` of the session that row `row` runs: its newest, while no return followed."""
    last = log.scoped(row, SESSION_ENDS)
    return int(last["seq"]) if last is not None and last["kind"] == "handler.spawn" else None


def began(thing: tuple[Any, ...], head: Head, run: str | None) -> int | None:
    """Where `thing`, as it is at `head`, began (the module docstring); None when it is over. `run`: the run of the pass
    that asks."""
    match thing:
        case ("gate", row, step):
            return head.projected(GT.HISTORY).opening(row, step)
        case ("stage", row):
            return next((e["seq"] for e in head.log.backward(W.ENDINGS, scope_item=row) if W.ends_stage(e)), 0)
        case ("session", spawn):
            begun = head.log.recorded_at([spawn])
            if not begun or begun[0]["kind"] != "handler.spawn":
                return None
            return spawn if running(head.log, begun[0]["scope_item"]) == spawn else None
        case ("run", asked):
            return 0 if asked == run else None
        case ("planner", at):
            from .fold.control import SETTINGS  # fold/control imports requests
            directs = head.projected(SETTINGS).directs()
            return None if SD.undirected(directs, "planner", at) else directs or 0
    raise ValueError(f"a request names no {thing[0]}")


def answers(head: Head, event: Mapping[str, Any]) -> bool:
    """Whether `event`, a stage that answers the default which the record at `of` left, still does: no record ended a
    stage of the row since. One without `of` answers nothing and holds."""
    return event.get("of") is None or (began(("stage", str(event["scope_item"])), head, None) or 0) <= int(event["of"])


def stands(head: Head, r: Row, run: str | None) -> bool:
    """Whether request `r` stands at `head` for a pass of run `run`, None for one outside a run."""
    return all((b := began(t, head, run)) is not None and (r.on is None or b <= r.on) for t in names(r))
