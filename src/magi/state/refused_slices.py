"""A coverage row's refused slices: the handler sessions whose work a model refused, and where that work went next.

Each is an entry of the row's `refusals`: `on` is the binding whose model refused, and `to` the binding of the row's
next fresh session, which takes up every open entry. An entry without `to` has not run again: its retry has not started,
or no family of the chain was left and the `blocked` gate asks the operator. Only bindings are kept, never what a model
said."""
from __future__ import annotations

from collections.abc import Mapping
from typing import Any

FIELD = "refusals"            # the coverage row's field, oldest entry first


def of(row: Mapping[str, Any]) -> list[dict[str, str]]:
    return list(row.get(FIELD) or ())


def pending(row: Mapping[str, Any]) -> bool:
    """Whether a refused slice of the row has not run again."""
    return any("to" not in x for x in of(row))


def record(row: dict[str, Any], binding: str) -> None:
    """Adds to `row` the slice that `binding` refused."""
    row.setdefault(FIELD, []).append({"on": binding})


def moved(row: dict[str, Any], binding: str) -> list[str]:
    """Marks every pending slice of `row` as run again on `binding`, and returns the bindings that had refused them."""
    left = [x for x in row.get(FIELD) or () if "to" not in x]
    for x in left:
        x["to"] = binding
    return [x["on"] for x in left]


def mark(row: Mapping[str, Any]) -> str:
    """The row's refused slices on one line."""
    return "; ".join(f"on {x['on']}, " + (f"run again on {x['to']}" if "to" in x else "not run again") for x in of(row))
