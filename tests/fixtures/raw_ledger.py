"""Writes to a ledger file past the store, for what the store never does itself: an event it did not check, a
corrupted row, a file too old to open. `written_elsewhere` and `rebuilt_elsewhere` do use the store, from another
process."""
import json
import os
import sqlite3
import subprocess
import sys
from pathlib import Path

from fixtures.frozen import REPO

from magi.state import DB_NAME, EventStore, db, models


def _elsewhere(d, statement: str, *args: str) -> None:
    """Run `statement` on `s`, a writable store of the ledger of `d`, in a process of its own, as a coordinator in
    another container does: a store of this process learns of it only by reading the tables."""
    code = f"import json, sys\nfrom magi.state import EventStore\nwith EventStore(sys.argv[1]) as s:\n    {statement}\n"
    subprocess.run([sys.executable, "-c", code, str(d), *args], check=True,
                   env={**os.environ, "PYTHONPATH": str(REPO / "src")})


def written_elsewhere(d, *events: dict) -> None:
    _elsewhere(d, "s.apply_many(json.loads(sys.argv[2]))", json.dumps(events))


def rebuilt_elsewhere(d) -> None:
    _elsewhere(d, "s.rebuild()")


def recorded(s, kind, payload, *, actor="coordinator", ts="2026-10-09T00:00:00Z"):
    """Insert an event with none of the apply-time checks. The next `s.rebuild()` folds it."""
    with s._lock:
        db.insert_event(s._conn, ts, kind, actor, payload.get("scope_item"), payload)


def tamper(path, *sql):
    """Run `sql` on the ledger file at `path`, which no store may have open."""
    con = sqlite3.connect(path)
    try:
        for statement in sql:
            con.execute(statement)
        con.commit()
    finally:
        con.close()


def of_the_floor(d) -> None:
    """The ledger of `d` as the code of `db.SCHEMA_FLOOR` left it: its tables, its log and a row in every section
    (`ledger_<floor>.sql`, that code's own dump, never made from the present `db.SECTIONS`)."""
    con = sqlite3.connect(Path(d) / DB_NAME)
    try:
        con.executescript((Path(__file__).parent / f"ledger_{db.SCHEMA_FLOOR}.sql").read_text())
    finally:
        con.close()


def below_the_floor(d, *, schema: bool = False) -> str:
    """Make the ledger of `d` older than MAGI opens: its oldest event one version below the floor, or with `schema`
    its schema. No store may have it open. Returns the sentence it is refused with."""
    at = db.SCHEMA_FLOOR if schema else models.EVENT_FLOOR
    tamper(Path(d) / DB_NAME, f"UPDATE meta SET value='{at - 1}' WHERE key='schema_version'" if schema else
           f"UPDATE events SET v={at - 1} WHERE seq=(SELECT MIN(seq) FROM events)")
    holds, starts = (f"schema {at - 1}", f"schema {at}") if schema else (f"events at v{at - 1}", f"v{at}")
    return (f"magi.db is too old: it holds {holds} and this MAGI starts at {starts} — open it with the MAGI version that "
            "wrote it")


def sessions_ledger(d, rows: list[tuple]) -> Path:
    """A ledger in `d` whose sessions table holds `rows` that no event recorded: (worker_id, role, binding,
    session_id, status, scope_item) each."""
    d = Path(d)
    EventStore(d, create=True).close()
    con = sqlite3.connect(d / DB_NAME)
    try:
        con.executemany("INSERT INTO sessions(worker_id, role, binding, session_id, status, scope_item, started_ts) "
                        "VALUES(?,?,?,?,?,?, 't')", rows)
        con.commit()
    finally:
        con.close()
    return d
