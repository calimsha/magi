"""The pending gates as every page shows them. A gate's card sends `opening` and `ledger` back with the answer, which
then decides that opening of that ledger alone."""
from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from typing import Any, Literal

from magi.state import EventStore
from magi.state import gate_ask as GA
from magi.state import gates as GT
from magi.state import requests as RQ
from magi.state.store import Head
from magi.state.text import short_name


def _asker(g: Mapping[str, Any], actor: str) -> Literal["planner", "worker", "run"]:
    """Who asks what gate `g`, opened by `actor`, asks. What a blocked hand-back lacks is asked by its worker."""
    if actor == "planner":
        return "planner"
    return "worker" if actor.startswith("worker:") or (GT.blocked_ask(g) and g["handler"] != "coordinator") else "run"


def _answered(store: EventStore, pending: Iterable[Mapping[str, Any]]) -> dict[tuple[str, str], str]:
    """By gate identity, the operator's decision that waits for a pass: his text where the answer takes one, else the
    answer's label. Of several requests that still stand the oldest counts: the next pass applies it, and the later ones
    lapse."""
    gates = {GT.identity(g): g for g in pending}
    head = Head(store.log, store.projected)
    out: dict[tuple[str, str], str] = {}
    for r in store.projected(RQ.REQUESTS).open():
        if (ev := RQ.decision(r)) is None or not RQ.stands(head, r, None):
            continue
        for kind, *of in RQ.names(r):
            if kind == "gate" and (g := gates.get((of[0], of[1]))) is not None:
                picked = GA.option(g, ev.get("choice")) or next(a for a in GA.answers(g) if a["status"] == ev["status"])
                out.setdefault(GT.identity(g), ev["note"] if picked.get("note") else picked["label"])
    return out


def pending_gates(store: EventStore, st: dict[str, Any],
                  waits: Callable[[Mapping[str, Any]], bool]) -> list[dict[str, Any]]:
    """The pending gates of `store`'s ledger; `st` is the snapshot their handler rows (`ctx`) are read from. `text`: the
    step as the operator reads it. `waits`: the operator decides it, not the gate policy. `answered`: his decision that
    waits for a pass, None for none."""
    with store.pinned():
        opened = GT.opened(store)
        if not opened:
            return []
        handlers = {h["scope_item"]: h for h in st["handlers"]}
        answered = _answered(store, [g for g, _ in opened])
        actors = {e["seq"]: e["actor"] for e in store.log.events_at(at for _, at in opened)}
        return [{**g, "text": (text := GT.asked_text(g["handler"], g["next_step"])), "name": short_name(text), "asker": _asker(g, actors[at]),
                 "opening": at, "ledger": store.ledger_id, "ctx": handlers.get(g["handler"]),
                 "waits": waits(g), "answered": answered.get(GT.identity(g)), "covers": GA.shown(g),
                 "answers": GA.answers(g)}
                for g, at in opened]


def yours(gates: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    """Those of `gates` that wait for an answer of the operator's: not the policy's, nor one he answered already."""
    return [g for g in gates if g["waits"] and not g["answered"]]


def by_row(gates: Iterable[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    """`gates` by each row they are about."""
    out: dict[str, list[dict[str, Any]]] = {}
    for g in gates:
        for si in GT.rows_of(g):
            out.setdefault(si, []).append(g)
    return out


def hold_shown(x: dict[str, Any], gates: Iterable[dict[str, Any]]) -> dict[str, Any] | None:
    """The gate that holds target row `x`, as `pending_gates` gives it among the row's `gates`; None for a row no gate
    holds."""
    if x["hold"] is None:
        return None
    return next(g for g in gates if GT.identity(g) == GT.identity(x["hold"]))
