"""What carries over from one planner session to the next: the standing orders, the planner's picture and its status for
the operator. All are ledger events, and no file holds any.

A standing order is a restriction meant to last, the operator's or the planner's, for the engagement or for the rows it
names. It binds the planner's directives and the worker sessions of those rows until the operator withdraws it. The
planner's own counts only while a planner directs, and an operator's order or steer outranks it. One the harness read from
the brief (`BRIEF`) is the operator's, and ends too once the brief no longer says it. No guard reads an order: it decides
no gate, approves nothing and changes no scope.

A limit is a restriction that a steer or a stage of the planner's carries, one sentence under the source it comes from,
and that source must resolve. The picture is the planner's reading of the engagement in one prose text, which each new
one replaces whole; the log keeps every version, and the operator can empty it. The status is what it tells the operator
of the run in plain words, written with a picture; it stands until a later picture brings another."""
from __future__ import annotations

import re
from collections.abc import Collection, Iterable, Mapping
from typing import TYPE_CHECKING, Any, get_args

from magi.redaction import REDACTED_SECRET, redact_secret_text

from .models import OrderStatus
from .text import cut
from .wakes import WAKES

if TYPE_CHECKING:
    from .store import EventStore

ORDERS_MAX = 30                 # the active standing orders one author may have
ACTIVE, WITHDRAWN = get_args(OrderStatus)
OPERATOR, PLANNER = "operator", "planner"
BRIEF = "brief"                 # the source of an order read from brief.md
SOURCE_SHOWN = 300              # characters of an order's source beside its text: a denied gate's holds its whole step
ORDER_ID = re.compile(r"O-[1-9][0-9]*")


def order_id(n: int) -> str:
    """The id of the `n`-th standing order recorded."""
    return f"O-{n}"


def active(st: Mapping[str, Any]) -> list[dict]:
    """The standing orders not withdrawn, oldest first."""
    return [o for o in st.get("orders") or () if o["status"] == ACTIVE]


def author(o: Mapping[str, Any]) -> str:
    """The row names only the planner; an order without an author is the operator's."""
    return PLANNER if o.get("by") == PLANNER else OPERATOR


def in_force(st: Mapping[str, Any], *, planner: bool) -> list[dict]:
    """The active standing orders that count, oldest first: the planner's only while a planner directs (`planner`)."""
    return [o for o in active(st) if planner or author(o) == OPERATOR]


def binds(o: Mapping[str, Any], si: str, parent: str | None = None) -> bool:
    """Whether standing order `o` binds the sessions of row `si`, whose parent row is `parent`. An order that names no
    row binds every one."""
    rows = o.get("rows") or ()
    return not rows or si in rows or (parent is not None and parent in rows)


def order_line(o: Mapping[str, Any]) -> str:
    """Standing order `o` as every text shows it."""
    read = o.get("source") == BRIEF
    who = "the planner's limit" if author(o) == PLANNER else "the operator's brief" if read else "the operator's word"
    on = f" on {', '.join(o['rows'])}" if o.get("rows") else ""
    src = f" (from {cut(o['source'], SOURCE_SHOWN)})" if o.get("source") and not read else ""
    return f"{o['id']} ({who}{on}{src}, {o['ts']}): {o['text']}"


def _parent(st: Mapping[str, Any], si: str) -> str | None:
    return next((r.get("parent") for r in st.get("coverage") or () if r.get("scope_item") == si), None)


def brief_lines(st: Mapping[str, Any], si: str, *, planner: bool) -> list[str]:
    """The standing orders in the first message of a worker session of row `si`."""
    parent = _parent(st, si)
    orders = [o for o in in_force(st, planner=planner) if binds(o, si, parent)]
    if not orders:
        return []
    return [ORDERS_HEAD, *(f"- {order_line(o)}" for o in orders)]


def resumed_lines(st: Mapping[str, Any], si: str, *, planner: bool) -> list[str]:
    """The standing orders a resumed session of row `si` reads, in place of those its earlier messages listed. When none is left of those that ever bound the row, a line says so."""
    if lines := brief_lines(st, si, planner=planner):
        return [ORDERS_NOW, *lines]
    parent = _parent(st, si)
    return [ORDERS_NOW, NO_ORDERS] if any(binds(o, si, parent) for o in st.get("orders") or ()) else []


ORDERS_HEAD = ("Standing orders (rules/core.md §10: the operator's are the operator's word; the planner's are its limits, "
               "which an operator's order or steer outranks):")
ORDERS_NOW = ("# Standing orders now\nThis list replaces the standing orders your earlier messages listed: an order "
              "listed there and not here is no longer in force.")
NO_ORDERS = "No standing order binds this row now."


def order_refusal(st: Mapping[str, Any], sources: Iterable[str]) -> str | None:
    """Why the limits under `sources` are refused: one names a standing order that is not active."""
    orders = {o["id"] for o in active(st)}
    if stray := [x for x in sources if x.startswith("O-") and x not in orders]:
        return f"{', '.join(stray)}: no active standing order"
    return None


def limit_refusal(st: Mapping[str, Any], si: str, limits: Iterable[Mapping[str, Any]], *, sections: Collection[str],
                  roe: Collection[str], denied: Collection[str]) -> str | None:
    """Why the source of a limit in a directive on row `si` does not resolve. `sections` are the numbers of
    rules/core.md, `roe` the keys that are set, `denied` the steps whose denial stands on the row."""
    limits = list(limits)
    if why := order_refusal(st, (str(x["source"]) for x in limits)):
        return why
    for x in limits:
        source = str(x["source"])
        if source.startswith("§") and source[1:] not in sections:
            return f"{source}: no section of the rules has that number"
        if source.startswith("roe.") and source not in roe:
            return f"{source}: the rules of engagement set no such key"
        if source.startswith("gate:") and source[5:] not in denied:
            return f"{source}: no denial of that step stands on {si}"
    return None


def limit_lines(limits: Iterable[Mapping[str, Any]]) -> list[str]:
    """The limits as a session reads them, each under its source."""
    return [f"- limit ({x['source']}): {x['text']}" for x in limits]


def picture(st: Mapping[str, Any]) -> dict | None:
    """The planner's picture, its `text` and its `ts`."""
    return next(iter(st.get("picture") or ()), None)


def status(st: Mapping[str, Any]) -> dict | None:
    """What the planner last told the operator of the run: `where` it is, what comes `next`, and where given `why` and
    what `holds` it up, with its `ts`."""
    return next(iter(st.get("planner_status") or ()), None)


def pictures(store: EventStore, upto: int) -> list[dict]:
    """Every `picture.set` record up to ledger position `upto`, newest first, those a reset emptied too."""
    with store.pinned():
        return store.log.events_at(store.projected(WAKES).pictures(upto))[::-1]


def redacted(text: str, gated: bool) -> tuple[str, int]:
    """`text` as it is recorded and how many values were redacted in it: none unless the engagement is `gated`."""
    if not gated:
        return text, 0
    out = redact_secret_text(text)
    return out, out.count(REDACTED_SECRET) - text.count(REDACTED_SECRET)
