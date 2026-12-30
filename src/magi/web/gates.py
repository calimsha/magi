"""The pending gates as every page shows them. A gate's card sends `opening` and `ledger` back with the answer, which
then decides that opening of that ledger alone."""
from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from typing import Any

from magi.state import EventStore
from magi.state import gate_ask as GA
from magi.state import gates as GT
from magi.state import requests as RQ
from magi.state.store import Head
from magi.state.text import short_name


def _answered(store: EventStore, pending: Iterable[Mapping[str, Any]]) -> dict[tuple[str, str], str]:
    """By gate identity, the operator's decision that waits for a pass: the option's label, else the status it records.
    Of several requests that still stand the oldest counts: the next pass applies it, and the later ones lapse."""
    gates = {GT.identity(g): g for g in pending}
    head = Head(store.log, store.projected)
    out: dict[tuple[str, str], str] = {}
    for r in store.projected(RQ.REQUESTS).open():
        if (ev := RQ.decision(r)) is None or not RQ.stands(head, r, None):
            continue
        for kind, *of in RQ.names(r):
            if kind == "gate" and (g := gates.get((of[0], of[1]))) is not None:
                picked = GA.option(g, ev.get("choice"))
                out.setdefault(GT.identity(g), picked["label"] if picked else str(ev["status"]))
    return out


def pending_gates(store: EventStore, st: dict[str, Any],
                  waits: Callable[[Mapping[str, Any]], bool]) -> list[dict[str, Any]]:
    """The pending gates of `store`'s ledger; `st` is the snapshot their handler rows (`ctx`) are read from. `waits`:
    the operator decides it, not the gate policy. `answered`: his decision that waits for a pass, None for none."""
    with store.pinned():
        opened = GT.opened(store)
        if not opened:
            return []
        handlers = {h["scope_item"]: h for h in st["handlers"]}
        answered = _answered(store, [g for g, _ in opened])
        return [{**g, "name": short_name(g["next_step"]), "opening": at, "ledger": store.ledger_id, "ctx": handlers.get(g["handler"]),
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
