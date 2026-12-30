"""The change feed held to the ledger. `unnamed` is the oracle: it compares two whole snapshots (`observed`) row by
row and reads no fold's declaration, so a change the feed leaves out shows. `pages` cuts the log into pages of PAGE
events, for a reader that follows the feed."""
from typing import Any

import pytest

from magi.state import EventStore, db
from magi.state.changes import Changes

SCALARS = ("engagement", "control")
PAGE = 3                                    # the events of a page of the log under `pages`


@pytest.fixture
def pages(monkeypatch) -> list[int]:
    """The log read in pages of PAGE events; the list gains the length of each page a bounded read was given."""
    monkeypatch.setattr(db, "TAIL_MAX", PAGE)
    got: list[int] = []
    real = db.events_after

    def counted(*args: Any, **kwargs: Any) -> list[dict]:
        out = real(*args, **kwargs)
        got.append(len(out))
        return out
    monkeypatch.setattr(db, "events_after", counted)
    return got


def observed(store: EventStore) -> tuple[dict, dict]:
    """The whole snapshot as the tables hold it, the observation sections included; inside a pin, the pin's."""
    return store._reading(lambda conn: db.snapshot(conn, observed=True))


def _rows(snapshot: tuple[dict, dict], name: str) -> dict[Any, dict]:
    s = db.spec(name)
    return {s.named(i, r): r for i, r in enumerate(db.section_rows(*snapshot, name))}


def unnamed(ch: Changes, before: tuple[dict, dict], after: tuple[dict, dict]) -> list[tuple[str, Any]]:
    """The (section, key) of every row that differs between `before` and `after` and that `ch`, the answer for the
    span between them, does not name. A row of a list with no key column goes by its position."""
    out: list[tuple[str, Any]] = []
    for name in (*db.SECTIONS, db.GATES):
        named = ch.parts.get(name, {})
        if named is None:
            continue
        was, now = _rows(before, name), _rows(after, name)
        out += [(name, k) for k in was.keys() | now.keys() if was.get(k) != now.get(k) and k not in named]
    out += [(name, None) for name in SCALARS if before[0][name] != after[0][name] and name not in ch.parts]
    return out


def fed(store: EventStore) -> tuple[list[tuple], tuple[int, str, int | None]]:
    """The feed as the ledger stores it: every (part, key, seq) row, sorted, and `db.changes_head`."""
    return store._reading(lambda conn: (sorted(db.changes_since(conn, -1)), db.changes_head(conn)))
