"""The change feed: per row key an event touched, the seq of its last touch (ADR-0034). `published` is the one
rule of what an event publishes, in a write and a replay. `docs/architecture/ledger.md`: The change feed.

| Part | Key | Published when |
|---|---|---|
| a snapshot section | the row key as `TOUCHES` names it, JSON-encoded | the fold declares the row |
| the same | `WHOLE` | the fold declares the section whole, or left `engagement` or `control` different |
| `KIND` | the event kind | every event |

The feed names a superset of what changed, a removed row's key included. It does not say which projections
moved: an answer derives them from the kinds. A cursor is never persisted: a process that starts has none."""
from __future__ import annotations

import json
from collections.abc import Collection, Iterable, Mapping
from dataclasses import dataclass, field, replace
from typing import Any, Self

from . import db
from .fold import projection as PR
from .kinds import KINDS


class Cursor(tuple):
    """A ledger key (id, last event sequence, generation) that compares equal to a plain tuple. `file` binds
    it to the ledger file by device and inode; a plain key carries no such binding."""
    file: tuple[int, int] | None = None

    def __new__(cls, key: tuple[str | None, int, str], file: tuple[int, int] | None = None) -> Self:
        self = super().__new__(cls, key)
        self.file = file
        return self

Pair = tuple[str, str]                  # (part, key) as `changes` stores them
KIND = "kind"
WHOLE = ""                              # the key of a part touched whole: no JSON text, so no row key encodes to it

if KIND in db.SECTIONS or KIND == db.GATES:
    raise ValueError(f"{KIND} names a snapshot section and a part of the change feed")


@dataclass(frozen=True)
class Changes:
    """What the ledger's events touched after a cursor. `at`: the head of the answer, the reader's next
    cursor. `whole`: the feed cannot answer for the span, and the three mappings are empty."""
    at: Cursor
    whole: bool = False
    # section -> each touched key (a composite one a tuple) -> the seq of its last touch; None: touched whole
    parts: Mapping[str, Mapping[Any, int] | None] = field(default_factory=dict)
    # each projection moved, and each event kind recorded -> the seq of the last
    projections: Mapping[str, int] = field(default_factory=dict)
    kinds: Mapping[str, int] = field(default_factory=dict)
    after: int = field(default=0, compare=False)            # the position the span starts after, once it holds an event

    def touches(self, names: Collection[str]) -> bool:
        """Whether the span may have moved one of the parts `names`: a section, a projection or an event kind."""
        return self.whole or any(not moved.keys().isdisjoint(names)
                                 for moved in (self.parts, self.projections, self.kinds))

    def then(self, later: Changes) -> Changes:
        """What this span and the one after it, `later`, touched between them. An event always names its kind, so a span
        that names none, nor a row owed again (`passes.Steps.again`), holds nothing."""
        if self.whole or later.whole:
            return Changes(later.at, whole=True)
        if not (self.kinds or self.parts):
            return later
        if not (later.kinds or later.parts):
            return replace(self, at=later.at)
        parts: dict[str, Mapping[Any, int] | None] = {**self.parts, **later.parts}
        for name in self.parts.keys() & later.parts.keys():
            was, now = self.parts[name], later.parts[name]
            parts[name] = None if was is None or now is None else {**was, **now}
        return Changes(later.at, False, parts, {**self.projections, **later.projections}, {**self.kinds, **later.kinds}, self.after)


def names() -> frozenset[str]:
    """What a reader may ask the feed by: a section, a projection or an event kind. A name two of them go by asks both."""
    return frozenset({*db.SECTIONS, db.GATES, "engagement", "control", *PR.PROJECTIONS, *KINDS})


def published(kind: str, touched: Mapping[str, Collection[Any] | None], scalars: Iterable[str]) -> list[Pair]:
    """The (part, key) pairs an event of `kind` publishes: `touched` what its kind declares it touches, read before
    its fold (`fold.touched`), `scalars` the scalar sections its fold left different."""
    out = [(KIND, kind), *((name, WHOLE) for name in scalars)]
    for name, keys in touched.items():
        if keys is None:
            out.append((name, WHOLE))
        else:
            out.extend((name, json.dumps(key, ensure_ascii=False)) for key in keys)
    return out


def _key(text: str) -> Any:
    key = json.loads(text)
    return tuple(key) if isinstance(key, list) else key


def last(asked: Collection[str], floor: int, rows: Iterable[tuple[str, str, int]]) -> dict[str, int]:
    """Where each name of `asked` was last touched, by the feed's `rows` (`db.changes_last`), `floor` for one it holds
    no touch of since the event it answers from."""
    at: dict[str, int] = {}
    for part, key, seq in rows:
        for name in (key, *(p.name for p in PR.moving(key))) if part == KIND else (part,):
            at[name] = max(seq, at.get(name, floor))
    return {name: at.get(name, floor) for name in asked}


def answered(at: Cursor, after: int, rows: Iterable[tuple[str, str, int]]) -> Changes:
    """The answer at head `at` from the feed's `rows` (part, key, seq) of the span after position `after`."""
    parts: dict[str, dict[Any, int] | None] = {}
    projections: dict[str, int] = {}
    kinds: dict[str, int] = {}
    for part, key, seq in rows:
        if part == KIND:
            kinds[key] = seq
            for p in PR.moving(key):
                projections[p.name] = max(seq, projections.get(p.name, 0))
        elif key == WHOLE:
            parts[part] = None
        elif (keys := parts.setdefault(part, {})) is not None:
            keys[_key(key)] = seq
    return Changes(at, False, parts, projections, kinds, after)
