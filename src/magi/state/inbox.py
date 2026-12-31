"""What a session reads that others recorded: the items addressed to it (`addressed`) and the decisions of its gates
(`decisions`). docs/architecture/sessions.md (Steers) tells how they reach it.

A record's fold writes its item once, with its address and the stage it lives for (`item`), and the projection `INBOX`
keeps it. A session reads what lies past the higher of two positions: its cursor, and its stage's floor, from which a
fresh session reads again what the stage's earlier ones read. The cursor moves once the text that carried the items has
reached the session, so an item may be delivered twice.

An item is read only while what it lives for stands: a notice while its hold does, a command to a session while that
session runs, an item of a stage while that stage is in course, a word of the planner's while it directs. Nobody reads
an item of its own.

A decision is no item. It is read from its gate until one session was told it, even when the gate lapsed. While a hold
withholds decisions the caller shows none, and since a decision moves no cursor, none is passed over."""
from __future__ import annotations

import sqlite3
from collections.abc import Callable, Collection, Iterable, Mapping
from typing import TYPE_CHECKING, Any, NamedTuple

from . import access as AC
from . import gates as GT
from . import kinds as K
from . import models as M
from . import requests as RQ
from . import rows as RW
from . import steers as SD
from . import tracks as TR
from .intel import CHANGES, changed_on
from .tracks import coverage_row

if TYPE_CHECKING:
    from .store import EventStore

INBOX = "inbox"
# the kinds of item; a notice's kind is the hold it is about
STEER, FEEDBACK, INTEL, END = "steer", "feedback", "intel", "end"
OWN_NOTICES: tuple[M.Hold, ...] = ("run.stop", "finish")        # the holds whose record is itself the notice
NOTICES: tuple[M.Hold, ...] = (*OWN_NOTICES, "goals met", "roe")
# the addresses: one session, one row's sessions, a row and the rows made from it (`*`: every row), the rows of a realm,
# the rows of a host or a repository
SESSION, ROW, UNDER, REALM, TARGET = "session", "row", "under", "realm", "target"
# the addresses that a reader's row goes by, each with what tells whether a name is one of the row's; an item to one
# starts no session
_NAMED: Mapping[str, Callable[[Mapping, Mapping, str], Callable[[str], bool]]] = {
    REALM: lambda st, mp, row: AC.realm_names(st, mp, row).__contains__, TARGET: RW.same_target}
# the kinds of the records that are items
KINDS = ("steer", "finding.review", "coverage.review", "notice", *OWN_NOTICES, "handler.end",
         *sorted(K.tagged(K.INTEL)))


class Item(NamedTuple):
    """One item, as `item` writes it."""
    seq: int                    # the position of its record
    kind: str
    to: tuple[str, str]         # the kind of its address, and the worker, the row, the realm or the target it names
    ref: int                    # a steer's number, else its own position
    actor: str
    stage: int | None           # the stage of its row it lives for, None for no stage
    origin: str | None          # the row an intel record was recorded for


class Session(NamedTuple):
    """The session that reads."""
    worker: str | None          # None: one not started yet, which has no cursor
    stage: int | None           # `steers.marker`; None: a start that begins a stage
    floor: int


class Read(NamedTuple):
    """What a session reads at once."""
    items: list[Item]           # oldest first
    upto: int                   # where its cursor moves with them, 0 for none


class Inbox:
    """The view of `INBOX`."""
    __slots__ = ("_ask",)

    def __init__(self, ask: Callable[[Callable[[sqlite3.Connection], Any]], Any]) -> None:
        self._ask = ask

    def items(self, after: int, *, under: Collection[str] = (), row: str | None = None,
              session: str | None = None, named: bool = False) -> list[Item]:
        """The items past position `after` for any of these addresses, oldest first; `named`: every one to a realm or a
        target too."""
        marks = ", ".join("?" * len(under))
        rows = self._ask(lambda conn: conn.execute(
            "SELECT seq, kind, to_kind, to_name, ref, actor, stage, origin FROM p_inbox "
            f"WHERE seq > ? AND ((to_kind = '{UNDER}' AND to_name IN "
            f"({marks})) OR (to_kind = '{ROW}' AND to_name = ?) OR (to_kind = '{SESSION}' AND to_name = ?) "
            f"OR (to_kind IN ('{REALM}', '{TARGET}') AND ?)) "
            "ORDER BY seq", (after, *under, row, session, named)).fetchall())
        return [Item(seq, kind, (to, name), *rest) for seq, kind, to, name, *rest in rows]


def session(st: Mapping, row: str, worker: str | None) -> Session:
    """Session `worker` on `row`, reading for the row's newest stage."""
    return Session(worker, SD.marker(st, row), SD.floor(st, row))


def addressed(st: Mapping, store: EventStore, row: str, s: Session, held: Collection[M.Hold], *, named: bool = True) -> Read:
    """What session `s` on `row` reads (the module docstring), `held` being the holds in force; not `named`: without the
    items to a realm or a target. Called inside a pin of `store`, whose state `st` is."""
    parent = (coverage_row(st, row) or {}).get("parent")
    course = SD.in_course(st, row)
    names: dict[str, Callable[[str], bool]] = {}         # asked once each, and only with an item to such an address

    def stands(it: Item) -> bool:
        if (reads := _NAMED.get(it.to[0])) is not None:
            if it.to[0] not in names:
                names[it.to[0]] = reads(st, store.map, row)
            return names[it.to[0]](it.to[1])
        if it.kind in NOTICES:
            return it.kind in held
        if it.kind in (STEER, END) and SD.undirected(SD.since(st), it.actor, it.seq):
            return False
        if it.kind == END:
            return (RQ.running(store.log, row) or it.seq) < it.seq
        if it.kind == STEER and st["steers"][it.ref - 1].get("lapsed"):
            return False
        return it.stage is None or it.stage == s.stage == course
    after = max(SD.cursor(st, row, s.worker), s.floor)
    items = [it for it in store.projected(INBOX).items(after, under=(row, "*", *((parent,) if parent else ())),
                                                       row=row, session=s.worker, named=named)
             if it.actor != s.worker and stands(it)]
    return Read(items, items[-1].seq if items else 0)


def gates(st: Mapping, history: Any, row: str, worker: str | None,
          aside: bool | None = None) -> list[tuple[dict, int]]:
    """The `decisions` whose gate is still open: they make a row due and keep it from closing. One whose gate lapsed
    starts nothing and waits for a session that starts for another cause."""
    if not GT.of(st, row, status=GT.DECIDED):
        return []
    return [(g, at) for g, at in decisions(st, history, row, worker, aside) if GT.of(st, row, step=g["next_step"])]


def decisions(st: Mapping, history: Any, row: str, worker: str | None,
              aside: bool | None = None) -> list[tuple[dict, int]]:
    """The decisions for session `worker` that nobody was told, oldest first, each as its gate and its position. A gate
    asked by a session aside is that session's for good; any other is read by the sessions of the row's own stage."""
    # a review's author-family gate is the review's: no session reads it
    decided = [(g, at) for g, at in history.untold(row) if g.get("ask") != GT.REVIEW_FAMILY]
    if not decided:
        return []
    if aside is None:
        h = next((x for x in st.get("handlers") or () if x.get("scope_item") == row), {})
        aside = bool(h.get("aside")) and h.get("status") == "active" and h.get("worker_id") == worker
    asked = history.asked_aside(row)
    return [(g, at) for g, at in decided
            if (asked[g["next_step"]] == worker if g["next_step"] in asked else not aside)]


def due(st: Mapping, store: EventStore, row: str, held: Collection[M.Hold], aside: bool = False) -> bool:
    """Whether `row`'s stage in course (with `aside`, its stage aside) has no session running and its next one has
    something to read. Called inside a pin of `store`, whose state `st` is."""
    h = next((x for x in st.get("handlers") or () if x.get("scope_item") == row), None)
    if (h is None or h.get("status") == "active" or not (aside or SD.in_course(st, row))
            or TR.is_container(st, row)):
        return False
    worker = h.get("worker_id")
    # a decided gate counts under any hold, since the admission refuses the start; an item to a named address never does, nor
    # one to a session whose stage aside is done: another goes on with the row's own
    none = {*_NAMED, SESSION} if h.get("aside") and not h.get("aside_at") else _NAMED
    return (bool(gates(st, store.projected(GT.HISTORY), row, worker, aside))
            or any(it.to[0] not in none for it in addressed(st, store, row, session(st, row, worker), held).items))


def unfinished(h: Mapping | None) -> bool:
    """Whether the last session of handler row `h` left the row's own stage in course and not spent. A hand-back, a park
    and a return that names no ending leave nothing unfinished: a park waits for its gate's decision."""
    if h is None or h.get("status") == "active" or h.get("ending") in (None, M.ENDED_HANDBACK, M.ENDED_PARKED):
        return False
    return bool(SD.course(h)) and h.get("authored") not in (h.get("spent") or ())


# why a session started that goes on with its row's stage in course
DECISION, UNFINISHED = "decision", "unfinished"
CAUSES = (DECISION, STEER, UNFINISHED)


def cause(read: Mapping | None) -> str:
    """Why a session started that goes on with its row's stage in course, told by its first `session.read`: `STEER`
    stands for any item, and a session that read nothing took up unfinished work."""
    if read is None:
        return UNFINISHED
    return DECISION if read.get("told") else STEER if read.get("upto") else UNFINISHED


def untold(st: Mapping, store: EventStore, row: str, stage: int | None) -> list[Item]:
    """The items for `row`, without the notices, that none of its sessions was told and one of stage `stage` would
    read."""
    return addressed(st, store, row, Session(None, stage, SD.mark(st, row)), ()).items


def read_by(st: Mapping, inbox: Inbox, row: str, worker: str, kind: str) -> list[Item]:
    """The items of `kind` for session `worker` on `row` that its cursor has passed, oldest first."""
    upto = SD.cursor(st, row, worker)
    return [it for it in inbox.items(0, session=worker) if it.kind == kind and it.seq <= upto]


def item(e: Mapping, seq: int, n: int) -> tuple | None:
    """Record `e`, at position `seq`, as its row of `p_inbox` (`Item`), None when it is no item. `n` is the number it
    has if it is a steer."""
    kind, actor = e["kind"], e["actor"]
    if kind == "steer":
        staged = actor in SD.LAPSING and bool(e.get("for_stage"))
        return seq, STEER, ROW if staged else UNDER, e["scope_item"], n, actor, e["for_stage"] if staged else None, None
    if kind == "finding.review":
        return (seq, FEEDBACK, SESSION, e["worker_id"], seq, actor, None, None) if e.get("worker_id") else None
    if kind == "coverage.review":
        return (seq, FEEDBACK, ROW, e["scope_item"], seq, actor, None, None) if e.get("verdict") == "reject" else None
    if kind in OWN_NOTICES or kind == "notice":
        return seq, e.get("about", kind), UNDER, "*", seq, actor, None, None
    if kind == "handler.end":                    # a cancel is read by no session: it cuts the one it was recorded on
        return None if e["how"] == "cancel" else (seq, END, ROW, e["scope_item"], seq, actor, None, None)
    if kind not in K.tagged(K.INTEL):
        return None
    origin = (e.get("stamp") or {}).get("row") or e.get("scope_item") or e.get("found_on")
    if kind == "login.seen":
        hosts = {h for named in e["answers"].values() for h in named}      # with no realm the accounts are each host's own
        to = e.get("realm") or (hosts.pop() if len(hosts) == 1 else None)
        return (seq, INTEL, REALM, to, seq, actor, None, origin) if to else None
    if kind in CHANGES:
        return seq, INTEL, TARGET, changed_on(e), seq, actor, None, origin
    if kind == "lead.add":
        to = e.get("scope_item")
    else:
        host, track = TR.split(origin) if origin else (None, None)
        to = host if track else None
    return (seq, INTEL, UNDER, to, seq, actor, None, origin) if to else None


def recorded(events: Iterable[Mapping]) -> dict[str, list[tuple]]:
    """The table as `events`, those of a kind in `KINDS`, oldest first, give it: the projection's reference."""
    items: list[tuple] = []
    steers = 0
    for e in events:
        if (it := item(e, e["seq"], steers + 1)) is not None:
            items.append(it)
            steers += e["kind"] == "steer"
    return {"p_inbox": items}
