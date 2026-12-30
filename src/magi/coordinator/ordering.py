"""The coordinator's reading of the scope order, which `engagement/scope_order.py` decides.

It gives the rows no scout and no handler starts on yet (`waiting`), and the targets held back from a repository's or a
container's row (`held`), with the texts that tell a handler and the planner of them."""
from __future__ import annotations

from collections.abc import Mapping
from typing import TYPE_CHECKING

from magi.engagement.models import Engagement
from magi.engagement.scope_order import held_behind, open_predecessors

if TYPE_CHECKING:
    from .loop import Coordinator

_HELD = "The scope order holds {rows} back: "
ORDER_HELD_BRIEF = _HELD + ("what that means for this row's requests and for a next stage that needs it is "
                            "rules/core.md §7 (next_live).")
ORDER_HELD_STAGE = _HELD + "the next stage of this row reaches none of them, or there is none."


def waiting(c: Coordinator, st: dict | None = None) -> dict[str, list[str]]:
    """The rows nothing may start on yet, each with the scope entries it waits for. A scope with no order asks the
    ledger nothing."""
    if not any(e.after for e in c.eng.scope.in_):
        return {}
    return open_predecessors(c.eng, c.store.state if st is None else st)


def held(c: Coordinator, si: str) -> list[str]:
    return held_rows(c.eng, c.store.state, si)


def held_rows(eng: Engagement, st: dict, si: str) -> list[str]:
    """The targets the scope order holds back from row `si`."""
    return [e.value for e in held_behind(eng, st, si)]


def waiting_text(held_back: Mapping[str, list[str]]) -> str:
    return "; ".join(f"{si} waits for {', '.join(after)}" for si, after in held_back.items())
