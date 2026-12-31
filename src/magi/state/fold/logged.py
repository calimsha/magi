"""The projections of what the log records and the snapshot does not hold (ADR-0034), so that no reader walks
the log for it.

- The notes (`queries.NOTES`): the operator's note lines as rendered, and the mode in force. Its rows hold
  rendered text, so its version is `queries.NOTES_VERSION`.
- The lines (`lines.LINES`): for each event with a console line, whom it is about and whether it is routine.
- The wakes (`wakes.WAKES`): the records a planner's turn reads, each with the cause it woke the planner for;
  the credentials named, and whether one was recorded as working; the record that opened each coverage row,
  and whether the row waits for its scout; the pictures the planner recorded."""
from __future__ import annotations

import sqlite3
from collections.abc import Iterable
from itertools import groupby
from typing import Any

from .. import db
from .. import gates as GT
from .. import lines as LN
from .. import models as M
from .. import queries as QR
from .. import wakes as W
from . import projection as PR


def _recorded(d: PR.Delta) -> dict[str, Any]:
    """Event `d` as the log gives it back (`db.events`): its position, time, kind and actor, then the fields the store
    records of it."""
    return {"seq": d.seq, "ts": d.ts, "kind": d.ev.kind, "actor": d.ev.actor, **M.payload(d.ev)}


def _note_rows(lines: Iterable[QR.NoteLine]) -> list[tuple]:
    """`lines`, oldest first, as `p_notes` holds them: each with its place among its event's lines."""
    return [(x.seq, n, x.ts, x.category, x.scope_item, x.kind, x.text)
            for _, of_event in groupby(lines, key=lambda x: x.seq) for n, x in enumerate(of_event)]


def _notes_rows(conn: sqlite3.Connection) -> PR.Rows:
    """The notes' reference: `queries.noted` of the ledger's NOTE_KINDS events."""
    lines, mode = QR.noted(db.events(conn, kinds=QR.NOTE_KINDS))
    return {"p_notes": _note_rows(lines), "p_notes_mode": [(mode,)]}


class _Written:
    """What an event's line reads besides the event (`queries.InForce`), as the write's transaction holds it.
    Each is read only when a line asks for it."""

    def __init__(self, conn: sqlite3.Connection) -> None:
        self._conn = conn

    @property
    def gates(self) -> dict[str, Any]:
        return {"gates": {"open": db.open_gates(self._conn)}}

    @property
    def mode(self) -> str:
        return self._conn.execute("SELECT mode FROM p_notes_mode").fetchone()[0]


def _notes_update(conn: sqlite3.Connection, d: PR.Delta) -> None:
    """The mode event `d` puts in force is written before its lines are rendered. A decision's line reads the
    gate rows its fold left (`d.after`)."""
    e = _recorded(d)
    if (mode := QR.mode_set(e)) is not None:
        conn.execute("UPDATE p_notes_mode SET mode = ?", (mode,))
    lines = QR.event_lines(e, _Written(conn), d.after.get(db.GATES, {}).values())
    conn.executemany("INSERT INTO p_notes VALUES (?, ?, ?, ?, ?, ?, ?)", _note_rows(lines))


PR.table(QR.NOTES, reads=(db.GATES,), kinds=QR.NOTE_KINDS, version=QR.NOTES_VERSION,
         ddl=(("CREATE TABLE IF NOT EXISTS p_notes(seq INTEGER NOT NULL, n INTEGER NOT NULL, ts TEXT NOT NULL, "
               "category TEXT NOT NULL, scope_item TEXT, kind TEXT NOT NULL, text TEXT NOT NULL, PRIMARY KEY(seq, n)) "
               "WITHOUT ROWID"),
              "CREATE TABLE IF NOT EXISTS p_notes_mode(mode TEXT NOT NULL)"),
         tables=(("p_notes", "seq, n"), ("p_notes_mode", "mode")), rows=_notes_rows, update=_notes_update,
         view=QR.Notes)


def _lines_rows(conn: sqlite3.Connection) -> PR.Rows:
    """The lines' reference: `lines.rows` of the ledger's events of `lines.KINDS`."""
    return {"p_lines": LN.rows(db.events(conn, kinds=LN.KINDS))}


def _lines_update(conn: sqlite3.Connection, d: PR.Delta) -> None:
    """The lines advanced by event `d`: its row, when it has a line (`lines.row`)."""
    if (row := LN.row(_recorded(d))) is not None:
        conn.execute("INSERT INTO p_lines VALUES (?, ?, ?, ?)", row)


_LINES_DDL = (
    "CREATE TABLE IF NOT EXISTS p_lines(seq INTEGER PRIMARY KEY, target TEXT, finding TEXT, routine INTEGER NOT NULL)",
    "CREATE INDEX IF NOT EXISTS p_lines_target ON p_lines(target, seq)",
    "CREATE INDEX IF NOT EXISTS p_lines_finding ON p_lines(finding, seq)",
)
PR.table(LN.LINES, reads=(), kinds=LN.KINDS, version=LN.VERSION, ddl=_LINES_DDL, tables=(("p_lines", "seq"),),
         rows=_lines_rows, update=_lines_update, view=LN.Lines)


def _wakes_rows(conn: sqlite3.Connection) -> PR.Rows:
    """The wakes' reference: `wakes.logged` of the ledger's events of `wakes.LOGGED`."""
    w = W.logged(db.events(conn, kinds=W.LOGGED))
    return {"p_wakes": list(w.records), "p_wakes_cred": list(w.creds.items()),
            "p_wakes_opened": [(si, *at, si in w.marked) for si, at in w.openings.items()],
            "p_wakes_picture": [(seq,) for seq in w.pictured]}


def _wakes_update(conn: sqlite3.Connection, d: PR.Delta) -> None:
    """One step of `wakes.logged`: `d` is read against the rows the events before it left. A scout's landing
    opens its row anew."""
    ev = d.ev
    if ev.kind == W.PICTURE:
        conn.execute("INSERT INTO p_wakes_picture VALUES (?)", (d.seq,))
        return
    e = _recorded(d)
    if ev.kind not in W.SHOWN:            # a gate's close, which moves the projection by the gates it changed
        return
    if ev.kind in W.MADE:
        conn.executemany("INSERT OR IGNORE INTO p_wakes_opened VALUES (?, ?, ?, ?, 0)",
                         [(si, d.seq, d.ts, ev.kind) for si in W.rows_made(e)])
    was = conn.execute("SELECT marked FROM p_wakes_opened WHERE scope_item = ?",
                       (ev.scope_item,)).fetchone() if ev.kind == W.MEMORY else None
    cred = conn.execute("SELECT working FROM p_wakes_cred WHERE cred = ?",
                        (ev.cred,)).fetchone() if ev.kind in ("cred.set", "login.seen") else None
    # `asks` reads the gates as the write found them: the decision's fold has changed them by now
    shown, cause = W.woken(e, named=lambda: cred is not None, working=lambda: bool(cred and cred[0]),
                           asks=lambda: any(GT.session_question(g) for g in d.before.get(db.GATES, {}).values()),
                           landed=lambda: W.lands(e, bool(was and was[0])))
    if was is not None and shown:
        conn.execute("UPDATE p_wakes_opened SET seq = ?, ts = ?, kind = ?, marked = 0 WHERE scope_item = ?",
                     (d.seq, d.ts, ev.kind, ev.scope_item))
    elif was is not None and bool(was[0]) != ev.rescout:
        conn.execute("UPDATE p_wakes_opened SET marked = ? WHERE scope_item = ?", (ev.rescout, ev.scope_item))
    if ev.kind == "cred.set":
        conn.execute("INSERT INTO p_wakes_cred VALUES (?, ?) ON CONFLICT(cred) DO UPDATE SET working = "
                     "working OR excluded.working", (ev.cred, bool(ev.valid_on)))
    elif ev.kind == "login.seen" and W.gives(e):
        conn.execute("UPDATE p_wakes_cred SET working = 1 WHERE cred = ?", (ev.cred,))
    if shown:
        conn.execute("INSERT INTO p_wakes VALUES (?, ?, ?, ?)", (d.seq, cause, ev.kind == "gate.open", ev.kind == W.IDLE))


_WAKES_DDL = (
    ("CREATE TABLE IF NOT EXISTS p_wakes(seq INTEGER PRIMARY KEY, cause TEXT, gate INTEGER NOT NULL, "
     "idle INTEGER NOT NULL)"),
    "CREATE TABLE IF NOT EXISTS p_wakes_cred(cred TEXT PRIMARY KEY, working INTEGER NOT NULL) WITHOUT ROWID",
    ("CREATE TABLE IF NOT EXISTS p_wakes_opened(scope_item TEXT PRIMARY KEY, seq INTEGER NOT NULL, ts TEXT NOT NULL, "
     "kind TEXT NOT NULL, marked INTEGER NOT NULL) WITHOUT ROWID"),
    "CREATE TABLE IF NOT EXISTS p_wakes_picture(seq INTEGER PRIMARY KEY)",
)
PR.table(W.WAKES, reads=(db.GATES,), before=(db.GATES,), kinds=W.LOGGED, version=W.WAKES_VERSION, ddl=_WAKES_DDL,
         tables=(("p_wakes", "seq"), ("p_wakes_cred", "cred"), ("p_wakes_opened", "scope_item"),
                 ("p_wakes_picture", "seq")),
         rows=_wakes_rows, update=_wakes_update, view=W.Wakes)
