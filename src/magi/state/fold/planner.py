"""The planner's records (`state/standing.py`): its turns, its picture and its status for the operator, the standing
orders, and the messages the operator writes to it.

A turn's record changes nothing but the queue, which it may lapse; the newest turn is read from the log. A
turn that started before the operator reset the picture keeps no session and records no picture, so the reset
stands and the next turn starts afresh. A message changes no state: a lead of the planner's may name one as
its basis, and its admission asks `MESSAGES` whether the ledger holds it."""
from __future__ import annotations

import sqlite3

from .. import db
from .. import models as M
from .. import rows as RW
from .. import standing as SD
from ..kinds import COORDINATOR
from ..refusal import Refused
from . import projection as PR
from . import queue as QU
from .registry import WHOLE, admit, fold, key
from .scope import names_row


def _reset_since(st, started_at: int) -> bool:
    """Whether the operator reset the picture after a turn started at ledger position `started_at`."""
    reset = next(iter(st.get("picture_reset") or ()), None)
    return reset is not None and reset["after_seq"] >= started_at


@admit("planner.turn")
def _turn_admit(st, mp, ev: M.PlannerTurn) -> M.PlannerTurn | None:
    return ev.model_copy(update={"session_id": None}) if _reset_since(st, ev.started_at) else None


@admit("picture.set")
def _picture_admit(st, mp, ev: M.PictureSet) -> None:
    if _reset_since(st, ev.started_at):
        raise Refused("the operator reset your picture after this turn began: nothing is recorded, and your next turn "
                      "starts a fresh one")


@fold("planner.turn", queue=WHOLE)
def _planner_turn(st, mp, ev: M.PlannerTurn, ts: str) -> str:
    how = f"answered on {ev.binding}" if ev.answered else "no answer"
    return (f"planner turn ({ev.cause}): {how}; {ev.records} record(s) up to #{ev.seen_to}, read up to #{ev.read_to}; "
            f"{ev.tool_calls} call(s), {ev.directives} directive(s)" + QU.turned(st, ev.started_at))


@fold("picture.set", picture=WHOLE, planner_status=lambda st, mp, ev: () if ev.status is None else WHOLE)
def _picture(st, mp, ev: M.PictureSet, ts: str) -> str:
    st["picture"] = [{"text": ev.text, "ts": ts}]
    if ev.status is not None:
        st["planner_status"] = [{**ev.status.model_dump(exclude_none=True), "ts": ts}]
    return f"the planner's picture rewritten ({len(ev.text)} characters)"


@admit("order.add")
def _order_admit(st, mp, ev: M.OrderAdd) -> M.OrderAdd:
    """The store stamps the id and the author. `rows` are labels the scope names (`scope.names_row`), which
    need no coverage row."""
    if ev.id is not None or ev.by is not None:
        raise Refused("an order's id and author are stamped by the store: omit `id` and `by`")
    if ev.source is not None and ev.actor == SD.OPERATOR:
        raise Refused("an order's source is the planner's: the operator's order is its own word")
    read = ev.actor == COORDINATOR
    if read != (ev.source == SD.BRIEF) or read != (ev.sentence is not None):
        raise Refused("an order with the source `brief` is the harness's reading of brief.md, and holds the sentence it read")
    if unknown := [r for r in ev.rows if not names_row(st, r)]:
        raise Refused(f"the scope names no {', '.join(unknown)}: an order names rows of the scope")
    by = SD.PLANNER if ev.actor == SD.PLANNER else SD.OPERATOR
    mine = [o for o in SD.active(st) if SD.author(o) == by]
    if len(mine) >= SD.ORDERS_MAX:
        raise Refused(f"{SD.ORDERS_MAX} standing orders of the {by}'s are active: the operator withdraws one "
                      "before another is recorded")
    return ev.model_copy(update={"id": SD.order_id(len(st.get("orders") or ()) + 1), "by": by})


@fold("order.add", orders=key("id"))
def _order(st, mp, ev: M.OrderAdd, ts: str) -> str:
    row = {"id": ev.id, "text": ev.text, "status": SD.ACTIVE, "ts": ts, **({"by": SD.PLANNER} if ev.by == SD.PLANNER
                                                                           else {})}
    if ev.rows:
        row["rows"] = list(ev.rows)
    if ev.source:
        row["source"] = ev.source
    st.setdefault("orders", []).append(row)
    return f"standing order {ev.id} ({'the planner' if ev.by == SD.PLANNER else 'the operator'}): {ev.text[:120]!r}"


@admit("order.withdraw")
def _withdraw_admit(st, mp, ev: M.OrderWithdraw) -> None:
    if (o := RW.find(SD.active(st), "id", ev.id)) is None:
        raise Refused(f"no active standing order {ev.id} (active: {', '.join(o['id'] for o in SD.active(st)) or 'none'})")
    if ev.actor == COORDINATOR and o.get("source") != SD.BRIEF:
        raise Refused(f"{ev.id} was not read from the brief: the operator alone withdraws it")


@fold("order.withdraw", orders=key("id"))
def _withdraw(st, mp, ev: M.OrderWithdraw, ts: str) -> str:
    row = RW.find(st.get("orders") or [], "id", ev.id)
    if row is not None:
        row["status"] = SD.WITHDRAWN
        row["lifted"] = ts
    return f"standing order {ev.id} withdrawn"


@fold("message")
def _message(st, mp, ev: M.Message, ts: str) -> str:
    """Changes no state: a turn's record lists the message."""
    return f"the operator's message {ev.id} to the {ev.thread} thread taken ({ev.chars} characters)"


MESSAGES = "messages"                   # the projection of the operator's messages' ids (`p_messages`)


class Messages:
    """The view of `MESSAGES`: which messages of the operator's the ledger records."""
    __slots__ = ("_ask",)

    def __init__(self, ask: PR.Ask) -> None:
        self._ask = ask

    def taken(self, mid: str) -> bool:
        """Whether a `message` record holds the id `mid`."""
        return self._ask(lambda conn: conn.execute("SELECT 1 FROM p_messages WHERE id = ?", (mid,)).fetchone()) is not None


def _messages_rows(conn: sqlite3.Connection) -> PR.Rows:
    return {"p_messages": [(mid,) for mid in {e["id"]: None for e in db.events(conn, kinds=("message",))}]}


def _messages_update(conn: sqlite3.Connection, d: PR.Delta) -> None:
    conn.execute("INSERT OR IGNORE INTO p_messages VALUES (?)", (d.ev.id,))


PR.table(MESSAGES, reads=(), kinds=("message",), version=1,
         ddl=("CREATE TABLE IF NOT EXISTS p_messages(id TEXT PRIMARY KEY) WITHOUT ROWID",),
         tables=(("p_messages", "id"),), rows=_messages_rows, update=_messages_update, view=Messages)


@fold("picture.reset", picture=WHOLE, planner_status=lambda st, mp, ev: WHOLE if st.get("planner_status") else (), picture_reset=WHOLE)
def _reset(st, mp, ev: M.PictureReset, ts: str) -> str:
    st.pop("picture", None)
    st.pop("planner_status", None)
    st["picture_reset"] = [{"after_seq": st["last_seq"]}]
    return "the planner's picture reset: its next turn is a fresh session"
