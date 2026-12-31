"""Where each sentence of the brief went. `marked` gives the brief sentence by sentence, each with the settings and the
standing orders that the ledger records it for, or with what it names, where the reading found it to say nothing beyond that
(`intake.HELD`). It reads no meaning: a sentence with none of these in force is the planner's alone, whatever it says."""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from itertools import chain
from pathlib import Path
from typing import Any, Literal

from magi.state import EventStore
from magi.state import standing as SD
from magi.state.kinds import COORDINATOR

from .intake import HELD, goals_of, laid_out, listed_endpoints, named, to_read
from .models import Engagement
from .settings import READERS, Held, Readers, held_by

State = Literal["never", "changed", "read"]                 # whether the brief as it stands was read
Lapsed = Literal["changed", "back"]                         # what the operator did to it since


def marked(d: str | Path, eng: Engagement, store: EventStore, *, reading: bool = False) -> dict[str, Any]:
    """The headings and sentences of the brief of `eng` in `d`, in their order. `level` is a heading's, 0 for a sentence;
    `alone`: the planner alone reads it; `names`: the reading found it to say nothing beyond what it names; `count` tells both.
    A brief that was not read as it stands has no marks. `reading`: a run start has merged it and has yet to say so."""
    texts = to_read(d, eng)
    state: State = "read" if reading or not texts.fresh else "changed" if texts.marked.get("brief") else "never"
    laid = laid_out(d, eng, texts.brief)
    marks: list[list[dict[str, Any]]] = [[] for _ in laid.parts]
    if state == "read":
        held = [s for name, s in texts.marked.get("applied") or () if name == HELD]
        now = (eng, goals_of(store), listed_endpoints(d))
        for sentence, under, mark in (*_settings(store), *_orders(store), *((s, (), m) for s in held for m in _held(s, *now))):
            for i in chain(*laid.where(sentence, under)):
                marks[i].append(mark)
    lines = []
    for (level, text, _over), on in zip(laid.parts, marks, strict=True):
        kinds, says = {m["kind"] for m in on if m["lapsed"] != "back"}, state == "read" and not level
        lines.append({"level": level, "text": text, "marks": on, "alone": says and not kinds, "names": says and kinds == {"scope"}})
    return {"state": state, "due": texts.due, "count": _count(lines) if state == "read" else "", "lines": lines}


def _count(lines: Sequence[Mapping[str, Any]]) -> str:
    """How many sentences the planner alone reads and how many more only name something, '' of a brief without any."""
    n, alone, names = sum(not x["level"] for x in lines), sum(x["alone"] for x in lines), sum(x["names"] for x in lines)
    if not n:
        return ""
    more = f"; {names} {'more ' if alone else ''}only name{'s' if names == 1 else ''} a target, a login, a goal or an endpoint"
    return f"{alone} of {n} sentence{'s' if n > 1 else ''} {'is' if alone == 1 else 'are'} read by the planner alone{more if names else ''}"


def _mark(kind: Literal["setting", "order", "scope"], ident: str, value: Any, readers: Readers, lapsed: Lapsed | None,
          rows: Sequence[str] = (), held: Held | None = None) -> dict[str, Any]:
    return {"kind": kind, "id": ident, "value": value, "readers": readers, "rows": list(rows), "lapsed": lapsed, "held": held}


def _settings(store: EventStore) -> list[tuple[str, Sequence[str], dict[str, Any]]]:
    """Each sentence a setting came from, which uses no line over it, with the mark of that setting. A sentence holds in a list while an item it
    brought is there, and in any other setting while the value is the one it brought."""
    last: dict[str, dict[str, Any]] = {}
    brought: dict[tuple[str, str], Any] = {}            # by sentence and key
    for e in store.log.tail(0, ("setting.set",)):
        key, value = e["key"], e.get("value")
        for s, items in (e.get("sentences") or {}).items():
            brought[s, key] = [*brought.get((s, key), ()), *items] if isinstance(value, list) else value
        last[key] = e
    out = []
    for (s, key), value in brought.items():
        now, lapsed = last[key].get("value"), None
        if isinstance(value, list):
            kept = [x for x in value if x in (now or ())]
            lapsed = None if kept else "back"
            now = kept
        elif value != now:
            lapsed = "changed" if last[key]["origin"] == "engagement" else "back"
        out.append((s, (), _mark("setting", key, None if lapsed == "back" else _beside(now, s), READERS.get(key, "every"), lapsed, held=held_by(key))))
    return out


def _beside(value: Any, sentence: str) -> Any:
    """`value` as it is told beside `sentence`, without what repeats it; None when nothing is left."""
    if isinstance(value, list):
        return [x for x in (_beside(v, sentence) for v in value) if x is not None] or None
    if isinstance(value, Mapping):
        return {k: v for k, v in value.items() if k != "sentence"}
    return None if isinstance(value, str) and sentence.casefold() in value.casefold() else value


def _held(sentence: str, eng: Engagement, goals: list[str], endpoints: list[str]) -> list[dict[str, Any]]:
    """A mark for each target, account, goal or endpoint in force that `sentence` names, without a name where the sentence is it;
    when none is left, one that says so."""
    return [_mark("scope", "" if x == sentence else x, None, "every", None) for x in named(sentence, eng, goals, endpoints)] or [
        _mark("scope", "", None, "every", "back")]


def _orders(store: EventStore) -> list[tuple[str, Sequence[str], dict[str, Any]]]:
    """Each sentence a standing order came from, with the lines over it that the order uses and its mark. One that a changed
    brief withdrew has none: where the brief says the sentence again, it is an order of its own."""
    active = {o["id"] for o in SD.active(store.state)}
    ended = {e["id"] for e in store.log.tail(0, ("order.withdraw",)) if e["actor"] == COORDINATOR}
    return [(e["sentence"], e.get("under") or (), _mark("order", e["id"], _beside(e["text"], e["sentence"]), "rows" if e.get("rows") else "every",
                                  None if e["id"] in active else "back", e.get("rows") or (), "words"))
            for e in store.log.tail(0, ("order.add",)) if e.get("source") == SD.BRIEF and e["id"] not in ended]
