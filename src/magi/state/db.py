"""The SQLite tables of one engagement's ledger, `magi.db`, and the snapshot written to and read from them.

The folds work on a dict snapshot. `SECTIONS` declares each section of it once: its tables are created from
the declaration, rows are checked against it before they are written (`check_shape`), and `persist` and
`snapshot` write and read by it. A write of only the rows an event touched leaves the tables as a write of the
whole snapshot would. The tables marked V3-only hold what the runtime and the exec service record, and are no
part of the snapshot.

docs/architecture/ledger.md tells the sections, the versions and floors, the projections and the change feed.
"""
from __future__ import annotations

import dataclasses
import json
import secrets
import sqlite3
from collections.abc import Callable, Collection, Iterable, Iterator, Mapping, Sequence
from contextlib import closing, contextmanager
from dataclasses import dataclass
from functools import cache
from pathlib import Path
from typing import Annotated, Any, Literal, NotRequired, TypedDict
from urllib.parse import quote

from pydantic import ConfigDict, Field, TypeAdapter, ValidationError, with_config

from magi.config.defaults import Knob

from . import chain_links as CL
from . import dead_ends as DE
from . import facets as FC
from . import findings as FN
from . import helpers as HS
from . import interrupts as IR
from . import lifecycle as LC
from . import models as M
from . import pipeline_runs as RN
from . import report as RP
from . import staged as ST
from . import supports as SU
from . import tracks as TR
from .kinds import KNOWLEDGE, OPERATIONS, TERMS
from .knobs import KNOBS
from .modes import DeadEndClaims, Mode, Owner, Pair, Work
from .refusal import Refused

SCHEMA_VERSION = 116
SCHEMA_FLOOR = 110             # the oldest schema this MAGI opens
LOCK_WAIT_S = 30.0             # how long a connection waits for another's lock on the file before it raises
# the most events one bounded read of the log returns: its reader keeps a cursor and asks again after a full
# page
TAIL_MAX = 2000


# the tables that are no section's, and the indexes the queries of a section's table read through
DDL = """
CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS events(seq INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL,
  kind TEXT NOT NULL, actor TEXT NOT NULL, scope_item TEXT, payload TEXT NOT NULL, v INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS events_kind ON events(kind);
CREATE INDEX IF NOT EXISTS events_scope ON events(scope_item);
CREATE INDEX IF NOT EXISTS events_v ON events(v);
CREATE INDEX IF NOT EXISTS finding_instances_id ON finding_instances(id);
CREATE INDEX IF NOT EXISTS finding_instances_row ON finding_instances(scope_item);
CREATE TABLE IF NOT EXISTS instance_drafts(draft_key TEXT NOT NULL, finding TEXT NOT NULL, id TEXT NOT NULL,
  PRIMARY KEY(draft_key, finding, id)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS instance_drafts_id ON instance_drafts(id);
CREATE INDEX IF NOT EXISTS host_facts_host ON host_facts(host);
CREATE INDEX IF NOT EXISTS component_facts_path ON component_facts(path);
CREATE TABLE IF NOT EXISTS host_names(name TEXT NOT NULL, host TEXT NOT NULL, PRIMARY KEY(name, host)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS host_names_host ON host_names(host);
-- one row per snapshot section an event ever touched: the seq of the last event that did. Derived from the log: a
-- replay gives it back, `EventStore.verify` compares it.
CREATE TABLE IF NOT EXISTS section_seq(name TEXT PRIMARY KEY, seq INTEGER NOT NULL);
-- one row per table projection a writer keeps (`fold/projection.py`): the version of its declaration that wrote its
-- rows, the seq of the last event they cover and the snapshot generation they were written in (`fences`).
CREATE TABLE IF NOT EXISTS projections(name TEXT PRIMARY KEY, version INTEGER NOT NULL, through INTEGER NOT NULL,
  gen TEXT NOT NULL);
-- the change feed (`changes.py`): one row per part and key an event touched since the feed's floor (`changes_floor`),
-- the seq of the last event that did. Derived from the log: `EventStore.verify` compares it with what a replay publishes.
CREATE TABLE IF NOT EXISTS changes(part TEXT NOT NULL, key TEXT NOT NULL, seq INTEGER NOT NULL,
  PRIMARY KEY(part, key)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS changes_seq ON changes(seq);
-- V3-only (not in the snapshot): written by the runtime and exec service.
CREATE TABLE IF NOT EXISTS sessions(worker_id TEXT PRIMARY KEY, role TEXT NOT NULL, binding TEXT NOT NULL,
  session_id TEXT, status TEXT NOT NULL, scope_item TEXT, started_ts TEXT NOT NULL, ended_ts TEXT,
  context_used INTEGER, context_size INTEGER, turns INTEGER, note TEXT, limiter TEXT, tool_results TEXT,
  review_kinds TEXT, fixed_prompt INTEGER, retired INTEGER, opened TEXT, cause TEXT, booking TEXT,
  reaped INTEGER NOT NULL DEFAULT 0, outcome TEXT);
CREATE TABLE IF NOT EXISTS usage(id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, worker_id TEXT NOT NULL,
  role TEXT NOT NULL, binding TEXT NOT NULL, input_tokens INTEGER NOT NULL DEFAULT 0,
  output_tokens INTEGER NOT NULL DEFAULT 0, cost_usd REAL, context_used INTEGER, context_size INTEGER,
  tokens_scope TEXT, cost_source TEXT, session_id TEXT, served_model TEXT,
  cache_read_tokens INTEGER NOT NULL DEFAULT 0, cache_write_tokens INTEGER NOT NULL DEFAULT 0,
  thought_tokens INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS transcripts(id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, worker_id TEXT NOT NULL,
  tool TEXT NOT NULL, summary TEXT NOT NULL DEFAULT '', path TEXT NOT NULL, exit_code INTEGER, duration_ms INTEGER,
  digest TEXT, command TEXT, started_ns INTEGER);
"""


class LedgerTooNew(RuntimeError):
    """The database (or an event in it) was written by a newer MAGI than this one."""


class LedgerTooOld(RuntimeError):
    """The database was written by an older MAGI than this one reads: its schema is below SCHEMA_FLOOR, or it holds an
    event recorded below `models.EVENT_FLOOR`."""


# what opening or reading a ledger, or replaying its gate events, raises when it does not read. TypeError and
# KeyError: a stored payload that is no JSON object, or lacks a field the replay reads
LEDGER_FAILURES = (sqlite3.Error, OSError, ValueError, LedgerTooNew, LedgerTooOld, TypeError, KeyError)


def _too_old(holds: str, starts: str) -> LedgerTooOld:
    return LedgerTooOld(f"magi.db is too old: it holds {holds} and this MAGI starts at {starts} — open it with the MAGI "
                        "version that wrote it")


def connect(path: Path, *, readonly: bool = False,
            factory: type[sqlite3.Connection] = sqlite3.Connection) -> sqlite3.Connection:
    # explicit BEGIN/COMMIT; the store serializes cross-thread use with its own lock
    if readonly:
        return _connect_ro(path, factory)
    conn = sqlite3.connect(path, isolation_level=None, check_same_thread=False, timeout=LOCK_WAIT_S, factory=factory)
    conn.row_factory = sqlite3.Row
    _functions(conn)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


@contextmanager
def no_wait(conn: sqlite3.Connection) -> Iterator[None]:
    """`conn` waits for no other connection's lock in the block: a lock another holds raises
    `sqlite3.OperationalError` (the database is locked) at once. It waits LOCK_WAIT_S again after."""
    conn.execute("PRAGMA busy_timeout = 0")
    try:
        yield
    finally:
        conn.execute(f"PRAGMA busy_timeout = {int(LOCK_WAIT_S * 1000)}")


def _functions(conn: sqlite3.Connection) -> None:
    """The SQL functions a statement of this module calls, on connection `conn`: `holds` (`_holds`)."""
    conn.create_function("holds", 6, _holds, deterministic=True)


def _connect_ro(path: Path, factory: type[sqlite3.Connection]) -> sqlite3.Connection:
    """A read-only connection, which sees other connections' commits. In a directory that cannot be written, a
    WAL database has no shared-memory file: it is opened `immutable`, unless a `-wal` holds commits."""
    def open_(query: str) -> sqlite3.Connection:
        conn = sqlite3.connect(f"file:{quote(str(path))}?{query}", uri=True, isolation_level=None, check_same_thread=False,
                               timeout=LOCK_WAIT_S, factory=factory)
        conn.row_factory = sqlite3.Row
        _functions(conn)
        conn.execute("PRAGMA query_only=1")
        conn.execute("SELECT COUNT(*) FROM sqlite_master").fetchone()
        return conn
    try:
        return open_("mode=ro")
    except sqlite3.OperationalError:
        if path.with_name(path.name + "-wal").exists():
            raise
        return open_("mode=ro&immutable=1")


def _columns(conn: sqlite3.Connection, table: str) -> set[str]:
    return {r[1] for r in conn.execute(f"PRAGMA table_info({table})")}


def meta(conn: sqlite3.Connection, key: str) -> str | None:
    if "key" not in _columns(conn, "meta"):
        return None
    r = conn.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
    return r[0] if r else None


_SET_META = "INSERT INTO meta(key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value"


def check_version(conn: sqlite3.Connection) -> None:
    """Refuse a database this MAGI does not read: a schema newer than its own (`LedgerTooNew`), or a schema or
    an event below the floor (`LedgerTooOld`). A database without a schema version is a new one."""
    stored = meta(conn, "schema_version")
    if stored is None:
        return
    if int(stored) > SCHEMA_VERSION:
        raise LedgerTooNew(f"magi.db schema version {stored} is newer than this MAGI's ({SCHEMA_VERSION}) — "
                           "open it with the MAGI version that wrote it, or upgrade")
    if int(stored) < SCHEMA_FLOOR:
        raise _too_old(f"schema {stored}", f"schema {SCHEMA_FLOOR}")
    oldest = conn.execute("SELECT MIN(v) FROM events").fetchone()[0]
    if oldest is not None and oldest < M.EVENT_FLOOR:
        raise _too_old(f"events at v{oldest}", f"v{M.EVENT_FLOOR}")


def _stamp(conn: sqlite3.Connection, project: Callable[[], None]) -> None:
    """Write the schema version and run `project()`, in one transaction: an open that dies midway leaves
    neither."""
    conn.execute("BEGIN IMMEDIATE")
    try:
        conn.execute("INSERT OR REPLACE INTO meta(key, value) VALUES ('schema_version', ?)", (str(SCHEMA_VERSION),))
        project()
        conn.execute("COMMIT")
    except BaseException:
        conn.execute("ROLLBACK")
        raise


def init_schema(conn: sqlite3.Connection, project: Callable[[], None]) -> None:
    """Create the tables a ledger does not have yet, then run `project()` (`EventStore._project`) in the
    transaction that writes the schema version."""
    check_version(conn)
    conn.executescript(SECTION_DDL + DDL)
    _stamp(conn, project)
    conn.execute("INSERT OR IGNORE INTO meta(key, value) VALUES ('ledger_id', ?)", (secrets.token_hex(8),))
    conn.execute("INSERT OR IGNORE INTO engagement(id) VALUES (1)")
    conn.execute("INSERT OR IGNORE INTO control(id) VALUES (1)")


def state_key(conn: sqlite3.Connection) -> tuple[int, str]:
    """(last event seq, snapshot generation): changes whenever any connection appends an event or rebuilds."""
    r = conn.execute("SELECT (SELECT MAX(seq) FROM events), "
                     "(SELECT value FROM meta WHERE key='snapshot_gen')").fetchone()
    return int(r[0] or 0), str(r[1] or "")


def write_head(conn: sqlite3.Connection) -> tuple[int, str, bool]:
    """`state_key` as a write's transaction starts, and whether the change feed covers the log up to that
    head. If not, the write must start the feed again (`reset_changes`)."""
    r = conn.execute("SELECT (SELECT MAX(seq) FROM events), (SELECT value FROM meta WHERE key='snapshot_gen'), "
                     "(SELECT value FROM meta WHERE key='changes_through')").fetchone()
    seq = int(r[0] or 0)
    return seq, str(r[1] or ""), int(r[2] or 0) == seq


def fences(conn: sqlite3.Connection) -> dict[str, tuple[int, int, str]]:
    """Per table projection kept: the version that wrote its rows, the last event they cover and the
    generation they were written in. They are trusted only while these match the declaration and the head."""
    return {r[0]: (r[1], r[2], r[3]) for r in conn.execute("SELECT name, version, through, gen FROM projections")}


def fence(conn: sqlite3.Connection, name: str, version: int, through: int, gen: str) -> None:
    """Record that the rows of table projection `name` were written by its `version`, cover the log through event
    `through` and were written in snapshot generation `gen`."""
    conn.execute("INSERT OR REPLACE INTO projections(name, version, through, gen) VALUES (?, ?, ?, ?)",
                 (name, version, through, gen))


def fenced(conn: sqlite3.Connection, names: Collection[str], seq: int) -> None:
    """Move the fence of table projections `names` to event `seq`, in the transaction of the write that
    advanced each of them. A projection it does not name stays behind the head, and so is trusted no more."""
    conn.execute("UPDATE projections SET through = ? WHERE name IN (SELECT value FROM json_each(?))",
                 (seq, json.dumps(sorted(names))))


def bump_generation(conn: sqlite3.Connection) -> None:
    conn.execute("INSERT INTO meta(key, value) VALUES ('snapshot_gen', '1') "
                 "ON CONFLICT(key) DO UPDATE SET value = CAST(value AS INTEGER) + 1")


def moved(touched: Mapping[str, Collection[Any] | None]) -> list[str]:
    """The sections an event changes, of those its kind declares: the ones it names whole or by at least one
    row. A write and a replay both decide by it which sections take the event's seq."""
    return [name for name, keys in touched.items() if keys is None or len(keys)]


def section_versions(conn: sqlite3.Connection, names: Collection[str] | None = None) -> dict[str, int]:
    """The seq of the last event that touched each snapshot section (`section_seq`), a section no event touched absent;
    only those of `names` when given."""
    if names is None:
        rows = conn.execute("SELECT name, seq FROM section_seq")
    else:
        rows = conn.execute("SELECT name, seq FROM section_seq WHERE name IN (SELECT value FROM json_each(?))",
                            (json.dumps(sorted(names)),))
    return {r[0]: r[1] for r in rows}


def section_key(conn: sqlite3.Connection, names: Collection[str]) -> tuple:
    """The key of what is derived from the sections `names` alone: the snapshot generation and each one's
    version, by sorted name. It moves only when an event touches one of them or the snapshot is rebuilt."""
    if unknown := sorted(set(names) - SECTIONS.keys() - {GATES}):
        raise ValueError(f"{unknown} are no snapshot sections: a scalar section is no part of a section key")
    held = section_versions(conn, names)
    return (state_key(conn)[1], *(held.get(n, 0) for n in sorted(names)))


def bump_sections(conn: sqlite3.Connection, names: Iterable[str], seq: int) -> None:
    """Give the sections `names` the seq of the event that touched them."""
    conn.executemany("INSERT INTO section_seq(name, seq) VALUES (?, ?) ON CONFLICT(name) DO UPDATE SET seq = excluded.seq",
                     [(n, seq) for n in names])


def write_versions(conn: sqlite3.Connection, versions: Mapping[str, int]) -> None:
    """Replace the section versions with those a replay of the log gives, in the transaction that replaces the
    rest."""
    conn.execute("DELETE FROM section_seq")
    conn.executemany("INSERT INTO section_seq(name, seq) VALUES (?, ?)", sorted(versions.items()))


def record_changes(conn: sqlite3.Connection, touched: Mapping[tuple[str, str], int], seq: int) -> None:
    """Give each (part, key) of `touched` the seq of the last event that touched it, and mark the change feed
    as covering the log through `seq`, the write's last event, in the transaction of those events."""
    conn.executemany("INSERT INTO changes(part, key, seq) VALUES (?, ?, ?) "
                     "ON CONFLICT(part, key) DO UPDATE SET seq = excluded.seq",
                     [(part, key, at) for (part, key), at in touched.items()])
    conn.execute(_SET_META, ("changes_through", str(seq)))


def reset_changes(conn: sqlite3.Connection, seq: int) -> None:
    """Empty the change feed and start it at event `seq`, the head in `conn`'s transaction: for a new ledger,
    a feed behind the head, or a rebuilt snapshot. It then answers only for a cursor at or above that seq."""
    conn.execute("DELETE FROM changes")
    conn.executemany(_SET_META, [("changes_floor", str(seq)), ("changes_through", str(seq))])


def changes_head(conn: sqlite3.Connection) -> tuple[int, str, int | None]:
    """`state_key`, and the seq the change feed answers from at that head: None for a feed that does not cover
    the log through its last event."""
    r = conn.execute("SELECT (SELECT MAX(seq) FROM events), (SELECT value FROM meta WHERE key='snapshot_gen'), "
                     "(SELECT value FROM meta WHERE key='changes_through'), "
                     "(SELECT value FROM meta WHERE key='changes_floor')").fetchone()
    seq = int(r[0] or 0)
    return seq, str(r[1] or ""), int(r[3]) if r[3] is not None and int(r[2] or 0) == seq else None


def changes_since(conn: sqlite3.Connection, seq: int) -> list[tuple[str, str, int]]:
    """The (part, key, seq) of the change feed last touched after event `seq`, in no order: a row per distinct
    key, however many events touched it."""
    return [tuple(r) for r in conn.execute("SELECT part, key, seq FROM changes WHERE seq > ?", (seq,))]


def changes_last(conn: sqlite3.Connection, parts: Collection[str], keyed: str) -> list[tuple[str, str, int]]:
    """The last seq of each of `parts` the change feed holds, under the key '', and every row of its part `keyed`."""
    return [tuple(r) for r in conn.execute(
        "SELECT part, '', MAX(seq) FROM changes WHERE part IN (SELECT value FROM json_each(?)) GROUP BY part "
        "UNION ALL SELECT part, key, seq FROM changes WHERE part = ?", (json.dumps(sorted(parts)), keyed))]


def insert_event(conn: sqlite3.Connection, ts: str, kind: str, actor: str, scope_item: str | None,
                 payload: dict) -> int:
    cur = conn.execute("INSERT INTO events(ts, kind, actor, scope_item, payload, v) VALUES (?,?,?,?,?,?)",
                       (ts, kind, actor, scope_item, json.dumps(payload, ensure_ascii=False), M.EVENT_VERSION))
    if cur.lastrowid is None:
        raise sqlite3.DatabaseError("event insert returned no rowid")
    return cur.lastrowid


_EVENT = "SELECT seq, ts, kind, actor, payload, v FROM events"


def _recorded(rows: list[Any]) -> list[dict]:
    """The stored events `rows` (`_EVENT`), each as recorded. One recorded at a version above EVENT_VERSION was written
    by a newer MAGI and raises LedgerTooNew."""
    if newer := next((r for r in rows if r["v"] > M.EVENT_VERSION), None):
        raise LedgerTooNew(f"event {newer['kind']} is version {newer['v']}, newer than this MAGI's "
                           f"({M.EVENT_VERSION}) — read this ledger with the MAGI version that wrote it, or upgrade")
    return [_event(r["seq"], r["ts"], r["kind"], r["actor"], r["payload"]) for r in rows]


def _event(seq: int, ts: str, kind: str, actor: str, payload: str) -> dict:
    """A stored event's columns as the event the log gives back."""
    # `scope_item` is an index column: the payload carries it for the kinds that have the field
    return {"seq": seq, "ts": ts, "kind": kind, "actor": actor, **json.loads(payload)}


def _holds(text: str, seq: int, ts: str, kind: str, actor: str, payload: str) -> bool:
    """Whether a stored event holds `text`: in its `scope_item`, or anywhere in its JSON, keys included, where
    a character outside ASCII stands as its escape. It is the SQL function `holds`."""
    e = _event(seq, ts, kind, actor, payload)
    return text in str(e.get("scope_item") or "") or text in json.dumps(e)


def _of(kinds: Collection[str] | None, scope_item: str | None, actor: str | None = None) -> tuple[str, tuple]:
    """The conditions, and their arguments, that keep the events of `kinds` (None: every kind) recorded on
    `scope_item` (None: wherever) by `actor` (None: whoever)."""
    q = ""
    args: tuple = ()
    if kinds is not None:
        q += f" AND kind IN ({','.join('?' * len(kinds))})"
        args += tuple(kinds)
    if scope_item is not None:
        q += " AND scope_item = ?"
        args += (scope_item,)
    if actor is not None:
        q += " AND actor = ?"
        args += (actor,)
    return q, args


def events(conn: sqlite3.Connection, after_seq: int = 0, kinds: Collection[str] | None = None,
           limit: int | None = None, *, scope_item: str | None = None,
           exclude: Collection[str] | None = None, holding: str | None = None, newest: bool = False,
           before: int | None = None) -> list[dict]:
    """Stored events of any span, oldest first, each as recorded, at most `limit`. `holding` keeps those that
    hold a text (`_holds`); `newest` turns the order, so `limit` keeps the last."""
    q = f"{_EVENT} WHERE seq > ?"
    args: tuple = (after_seq,)
    if exclude:
        q += f" AND kind NOT IN ({','.join('?' * len(exclude))})"
        args += tuple(exclude)
    narrowed, named = _of(kinds, scope_item)
    q, args = q + narrowed, args + named
    if before is not None:
        q += " AND seq < ?"
        args += (before,)
    if holding is not None:
        q += " AND holds(?, seq, ts, kind, actor, payload)"
        args += (holding,)
    q += " ORDER BY seq" + (" DESC" if newest else "") + (" LIMIT ?" if limit is not None else "")
    return _recorded(conn.execute(q, args + ((limit,) if limit is not None else ())).fetchall())


def _page(n: int) -> int:
    """`n` when it is a page of the log, 1 to TAIL_MAX events, else `ValueError`."""
    if not isinstance(n, int) or not 0 < n <= TAIL_MAX:
        raise ValueError(f"a bounded read of the log returns 1 to {TAIL_MAX} events, not {n!r}: read a page, keep the "
                         "position of its last event and ask again while a full page comes back")
    return n


def events_after(conn: sqlite3.Connection, after: int, kinds: Collection[str] | None, *, limit: int,
                 scope_item: str | None = None) -> list[dict]:
    """One page of the log after position `after`: the first `limit` stored events (`_page`), oldest first. A
    full page says the log may hold more after its last event."""
    narrowed, named = _of(kinds, scope_item)
    return _recorded(conn.execute(f"{_EVENT} WHERE seq > ?{narrowed} ORDER BY seq LIMIT ?",
                                  (after, *named, _page(limit))).fetchall())


def newest(conn: sqlite3.Connection, kinds: Collection[str] | None, *, limit: int, before: int | None = None,
           scope_item: str | None = None, actor: str | None = None, after: int = 0) -> list[dict]:
    """One page of the log from its end, or from before position `before`, down to position `after`: the last `limit`
    stored events (`_page`), newest first. A full page says the log may hold more before its last event."""
    narrowed, named = _of(kinds, scope_item, actor)
    q, args = (f"{_EVENT} WHERE seq > ?", (after,)) if before is None else (f"{_EVENT} WHERE seq > ? AND seq < ?", (after, before))
    return _recorded(conn.execute(f"{q}{narrowed} ORDER BY seq DESC LIMIT ?", (*args, *named, _page(limit))).fetchall())


def recorded_at(conn: sqlite3.Connection, seqs: Collection[int]) -> list[dict]:
    """The stored events at the positions `seqs`, oldest first, as `events` gives them: TAIL_MAX positions at most
    (`_page`), and a position the log does not hold gives none."""
    if not seqs:
        return []
    _page(len(seqs))
    return _recorded(conn.execute(f"{_EVENT} WHERE seq IN ({','.join('?' * len(seqs))}) ORDER BY seq",
                                  tuple(seqs)).fetchall())


def last_event(conn: sqlite3.Connection, kind: str) -> dict | None:
    """The newest stored event of `kind` as `events` gives one, None when the log holds none."""
    row = conn.execute("SELECT MAX(seq) FROM events WHERE kind = ?", (kind,)).fetchone()
    return None if row[0] is None else events(conn, row[0] - 1, (kind,))[0]


def last_position(conn: sqlite3.Connection, kinds: Collection[str]) -> int:
    """The position of the newest stored event of one of `kinds`, 0 when the log holds none: one row, read through
    the kind index."""
    row = conn.execute(f"SELECT MAX(seq) FROM events WHERE kind IN ({','.join('?' * len(kinds))})",
                       tuple(kinds)).fetchone()
    return int(row[0] or 0)


def receipted(conn: sqlite3.Connection, kinds: Collection[str], of: str) -> tuple[int, int]:
    """(`last_position` of `kinds`, the act the newest stored receipt of `of` names, 0 when the log holds none): one
    question, the receipts read back through the kind index to that one."""
    row = conn.execute(f"SELECT (SELECT MAX(seq) FROM events WHERE kind IN ({','.join('?' * len(kinds))})), "
                       "(SELECT json_extract(payload, '$.act') FROM events WHERE kind = 'receipt' "
                       "AND json_extract(payload, '$.of') = ? ORDER BY seq DESC LIMIT 1)", (*kinds, of)).fetchone()
    return int(row[0] or 0), int(row[1] or 0)


def scoped_event(conn: sqlite3.Connection, scope_item: str, kinds: Collection[str], *, newest: bool) -> dict | None:
    """The newest (`newest`) or the oldest stored event of one of `kinds` recorded on `scope_item`, None when
    the log holds none."""
    row = conn.execute(f"SELECT {'MAX' if newest else 'MIN'}(seq) FROM events WHERE scope_item = ? "
                       f"AND kind IN ({','.join('?' * len(kinds))})", (scope_item, *kinds)).fetchone()
    return None if row[0] is None else events(conn, row[0] - 1, kinds, 1)[0]


def event_span(conn: sqlite3.Connection) -> tuple[str | None, str | None]:
    """The `ts` of the first and of the last stored event, None for each when the log holds none."""
    first = conn.execute("SELECT ts FROM events ORDER BY seq LIMIT 1").fetchone()
    last = conn.execute("SELECT ts FROM events ORDER BY seq DESC LIMIT 1").fetchone()
    return (first[0] if first else None), (last[0] if last else None)


def event_kinds(conn: sqlite3.Connection) -> list[str]:
    """The distinct kinds of the stored events, sorted."""
    return [r[0] for r in conn.execute("SELECT DISTINCT kind FROM events ORDER BY kind")]


# ---------------------------------------------------------------- the snapshot's tables

# How a stored value reads back into a snapshot row. A codec returns ABSENT to leave the key out, which is how the
# snapshot stays sparse: a fold pops such a key rather than setting it to null or False.
ABSENT: Any = object()
Codec = Callable[[Any], Any]


def _opt(v: Any) -> Any:
    return ABSENT if v is None else v


def _opt_bool(v: Any) -> Any:
    return ABSENT if v is None else bool(v)


def _flag(v: Any) -> Any:
    return True if v else ABSENT


def _list(v: Any) -> list:
    return json.loads(v) if v else []


def _opt_json(v: Any) -> Any:
    return json.loads(v) if v else ABSENT


@dataclass(frozen=True)
class _Column:
    """One column: its SQL type, the type of the value a row holds (`holds`, checked by pydantic), how a
    stored value reads back (`codec`, None: as stored), and its `name` where it is not the row's key."""
    sql: str
    holds: Any
    codec: Codec | None = None
    null: bool = False
    default: str | None = None
    name: str | None = None

    @property
    def required(self) -> bool:
        """Whether every row carries the key: the column has no NULL, or one that reads back as None."""
        return not self.null or self.codec is None

    def of(self, holds: Any) -> _Column:
        return dataclasses.replace(self, holds=holds)

    def at(self, name: str) -> _Column:
        """This column stored under `name`: the row's key is an SQL word, or taken."""
        return dataclasses.replace(self, name=name)


def _starts(default: str) -> _Column:
    return _Column("TEXT", str, default=f"'{default}'")


def _one(*values: str) -> Any:
    """The closed set of the constants `values`."""
    literal: Any = Literal
    return literal[values]


# `…0`: SQL defaults to the empty value. `OPT_`: absent from a row when unset; FLAG: True or absent;
# NULL_TEXT: or None. NAME: a text not empty; POS: a log position or a tally from 0; COUNT: a number from 1.
TEXT = _Column("TEXT", str)
TEXT0 = _starts("")
NULL_TEXT = _Column("TEXT", str | None, null=True)
OPT_TEXT = _Column("TEXT", str, _opt, null=True)
NAME, OPT_NAME = TEXT.of(M.Filled), OPT_TEXT.of(M.Filled)
INT = _Column("INTEGER", int)
OPT_INT = _Column("INTEGER", int, _opt, null=True)
POS, OPT_POS = INT.of(M.Position), OPT_INT.of(M.Position)
POS0 = dataclasses.replace(POS, default="0")
COUNT, OPT_COUNT = INT.of(M.Count), OPT_INT.of(M.Count)
BOOL = _Column("INTEGER", bool, bool, default="0")
OPT_BOOL = _Column("INTEGER", bool, _opt_bool, null=True)
FLAG = _Column("INTEGER", M.Mark, _flag, null=True)
LIST = _Column("TEXT", list, _list)
LIST0 = _Column("TEXT", list, _list, default="'[]'")
OPT_LIST = _Column("TEXT", list, _opt_json, null=True)
TEXTS0, OPT_TEXTS = LIST0.of(list[str]), OPT_LIST.of(list[str])
NAMES, NAMES0, OPT_NAMES = (c.of(list[M.Filled]) for c in (LIST, LIST0, OPT_LIST))
MAP = _Column("TEXT", dict, _opt_json)
OPT_MAP = _Column("TEXT", dict, _opt_json, null=True)
POINTER = OPT_MAP.of(M.ArtifactPointer)
_SLUG = Annotated[str, Field(pattern=f"^{TR.SLUG_RE.pattern}$", max_length=TR.SLUG_MAX)]

Columns = Mapping[str, _Column]         # the row's key -> its column, in the order of the table


def _names(columns: Columns, keys: Iterable[str]) -> tuple[str, ...]:
    """The columns that hold the row keys `keys`."""
    return tuple(columns[k].name or k for k in keys)


@dataclass(frozen=True)
class _Children:
    """A list inside each row of a section, stored in its own table under the parent's key. It reads back in
    insertion order: a row whose keys change is a new table row, after every row that kept its keys."""
    field: str
    table: str
    keys: tuple[str, ...]           # empty: append-only (facts)
    columns: Columns
    sparse: bool = False            # the field is absent from a row without any
    parent: str | None = None       # the column of the parent's key, where it is not named as that key is
    # grows with what the run finds: no part of the snapshot, and a write changes it only for a row that
    # carries it
    observed: bool = False

    def pcol(self, key: str | None) -> str:
        """The column that holds the key of the parent row (`key`: the parent section's key)."""
        return self.parent or key or ""

    def keycols(self, pcol: str) -> tuple[str, ...]:
        """The table's key columns: the parent's key column `pcol`, then this list's keys."""
        return (pcol, *_names(self.columns, self.keys))

    def under(self, pcol: str) -> Columns:
        """The table's columns, the parent's key column `pcol` first."""
        return {pcol: TEXT, **self.columns}


@dataclass(frozen=True)
class _Section:
    """How one snapshot section is stored and read back. A row is named by its key, or by its position where
    `key` is None: such a section is append-only, or with `rewrite` its rows change in place."""
    table: str
    key: str | None
    columns: Columns
    layer: str = dataclasses.field(kw_only=True)    # the one layer (`kinds.py`) whose kinds fold into it
    children: tuple[_Children, ...] = ()
    in_map: bool = False
    order: str = "rowid"            # insertion order, or one of the row's keys
    sparse: bool = False            # the section is absent from the snapshot while empty
    blob: bool = False              # the fields beyond the key are one JSON column `data`
    rewrite: bool = False           # a write of the whole section replaces its table
    one: bool = False               # it holds one row at most
    # grows with what the run finds: no part of the snapshot, and a write loads and writes only the rows its
    # event names
    observed: bool = False
    key_rest: tuple[str, ...] = ()  # the further fields of a composite key
    identity: str = ""              # the unique index over the key, for a table with an `id` of its own

    @property
    def keys(self) -> tuple[str, ...]:
        return ((self.key,) if self.key else ()) + self.key_rest

    def named(self, position: int, row: dict) -> Any:
        """How `Touched` names a row: its key, a tuple when composite, or its position in a section with no
        key."""
        if self.key is None:
            return position
        return tuple(row.get(k) for k in self.keys) if self.key_rest else row.get(self.key)


# a fact of a map host or component
_FACT = {"what": TEXT, "value": TEXT, "method": TEXT, "confidence": TEXT.of(M.Confidence), "source": TEXT0,
         "timestamp": TEXT, "pointer": POINTER}
FINDINGS = "findings"
INSTANCES = "instances"         # the list of a finding row (`findings.instance_records`) kept in `finding_instances`

SECTIONS: dict[str, _Section] = {
    "handlers": _Section("handlers", "scope_item", {
        "scope_item": TEXT, "status": TEXT.of(M.HandlerStatus), "last_summary": TEXT0, "objective": OPT_TEXT,
        "stop_condition": OPT_TEXT, "worker_id": OPT_TEXT, "binding": OPT_TEXT, "session_id": OPT_TEXT,
        "last_handback_ts": OPT_TEXT, "next_objective": OPT_TEXT, "notes": OPT_TEXT, "offered_claims": OPT_TEXTS,
        "unconfirmed": OPT_TEXTS, "notes_untouched": FLAG, "waiting_accounts": OPT_COUNT, "waiting_session": FLAG,
        "waiting_on": OPT_MAP.of(M.WaitingOn),
        "asks": OPT_COUNT, "planner_cut": OPT_TEXT.of(_one(IR.CUT, IR.AFTER)), "asked_at": OPT_POS,
        "next_after": OPT_POS, "aside": OPT_TEXT.of(Literal[M.SetAside, "aside"]), "authored": OPT_POS, "woken": FLAG,
        "spent": OPT_LIST.of(M.Some[M.Position]), "stage_objective": OPT_TEXT, "stage_stop_condition": OPT_TEXT,
        "facets": OPT_LIST.of(M.Some[M.FacetId]), "marker": OPT_COUNT, "aside_at": OPT_COUNT, "ended": OPT_POS,
        "floor": OPT_POS, "ending": OPT_TEXT, "cancelled": FLAG}, layer=OPERATIONS),
    "coverage": _Section("coverage", "scope_item", {
        "scope_item": TEXT, "state": TEXT.of(LC.CovState), "verdict": TEXT.of(M.Verdict),
        "carried_verdict": OPT_TEXT.of(M.CarriedVerdict), "note": TEXT0,
        "note_ts": OPT_TEXT, "review": _starts("none").of(M.Review), "policy_blocked": OPT_BOOL, "parent": OPT_TEXT,
        "decomposed": FLAG, "track": OPT_TEXT.of(_SLUG), "consolidated": OPT_TEXTS,
        "prioritised": FLAG, "work_calls": OPT_COUNT, "refusals": OPT_LIST.of(M.Some[M.RefusedSlice]),
        "by_operator": FLAG, "by_inventory": FLAG, "origin": OPT_TEXT.of(M.Origin),
        "held_verdict": OPT_TEXT.of(M.CarriedVerdict),
        "tries_after": OPT_POS, "done_after": OPT_POS, "unplanned": OPT_COUNT}, children=(
        _Children("facets", "row_facets", ("id",), {
            "id": TEXT.of(M.FacetId), "name": TEXT, "origin": TEXT.of(M.FacetOrigin), "by": OPT_TEXT,
            "closes": OPT_MAP, "basis": OPT_LIST, "subject": OPT_MAP, "decl": OPT_MAP,
            "state": OPT_TEXT.of(_one(FC.RULED_OUT, FC.WITHDRAWN)), "was": OPT_TEXT.of(_one(FC.RULED_OUT)),
            "ruling": OPT_MAP, "refused": OPT_NAME, "pending": OPT_MAP, "superseded": OPT_MAP}, sparse=True),
        _Children("revisits", "revisits", ("cred",), {
            "cred": TEXT, "reason": TEXT.of(M.GrantReason), "budget": COUNT, "consumed": BOOL}, sparse=True)), layer=OPERATIONS),
    "findings": _Section("findings", "id", {
        "id": TEXT, "title": TEXT, "severity": TEXT, "review": TEXT.of(M.FindingReview), "container_artifact": TEXT,
        "promoted": BOOL, "note": OPT_TEXT, "revise_rounds": OPT_POS, "scope_item": OPT_TEXT,
        "affected": OPT_TEXT, "status": OPT_TEXT.of(M.FindingStatus), "draft": OPT_TEXT,
        "proof": OPT_MAP.of(M.KeptProof), "proof_state": OPT_TEXT.of(M.ProofState), "root_cause": OPT_TEXT,
        "preconditions": OPT_TEXTS, "draft_severity": OPT_TEXT, "instance_summary": OPT_MAP.of(M.InstanceSummary),
        "fix_site": OPT_TEXT, "reviewer": OPT_TEXT, "confirmer": OPT_TEXT,
        "confirmation": OPT_TEXT.of(_one(FN.CONFIRMED, FN.LOWERED)), "entry_points": OPT_LIST.of(list[M.EntryPoint]),
        "lead_from": OPT_TEXT, "report": OPT_MAP.of(M.ReportText), "lead_by": OPT_MAP.of(M.LeadOrigin),
        "hosts": OPT_TEXTS, "facets": OPT_LIST.of(list[M.SettledFacet])}, children=(
        _Children(INSTANCES, "finding_instances", ("id",), {
            "id": TEXT.of(M.InstanceId), "draft": TEXT, "artifact": TEXT, "severity": TEXT,
            "status": TEXT.of(M.InstanceStatus), "scope_item": OPT_TEXT, "proof": OPT_MAP.of(M.KeptProof),
            "proof_state": OPT_TEXT.of(M.ProofState), "reviewer": OPT_TEXT, "promoted": FLAG, "merged_from": OPT_TEXT, "site": OPT_TEXT,
            "path": OPT_TEXT, "entry_points": OPT_LIST.of(list[M.EntryPoint]), "hosts": OPT_TEXTS},
            sparse=True, parent="finding", observed=True),), layer=KNOWLEDGE),
    "attempts": _Section("attempts", "scope_item", {
        "scope_item": NAME, "facet": NAME, "attempts": POS0, "kind": OPT_TEXT.of(Literal["structural"]),
        "exhausted": OPT_POS, "achieved": FLAG, "achieved_after": OPT_POS, "advanced": OPT_COUNT, "note": OPT_TEXT,
        "settled": OPT_TEXT, "goal": OPT_TEXT, "access": OPT_TEXT, "accounts": OPT_LIST.of(list[M.AccountKept]),
        "cves": OPT_LIST.of(list[M.CveId]), "answer": OPT_MAP, "said": OPT_MAP},
        key_rest=("facet",), sparse=True, layer=KNOWLEDGE),
    "deliverable_reviews": _Section("deliverable_reviews", None, {
        "artifact": TEXT, "round": COUNT, "verdict": TEXT.of(M.DeliverableVerdict), "note": OPT_TEXT,
        "author": OPT_TEXT, "reviewer": OPT_TEXT, "ts": TEXT}, sparse=True, layer=KNOWLEDGE),
    "report_text": _Section("report_text", "field", {
        "field": TEXT.of(_one(RP.SUMMARY)), "text": TEXT}, order="field", sparse=True, layer=KNOWLEDGE),
    "dead_ends": _Section("dead_ends", "id", {
        "objective": TEXT, "failure_signature": TEXT, "target": TEXT, "generalizes": BOOL, "kind": TEXT.of(M.DeadKind),
        "why": TEXT0, "id": OPT_TEXT.at("de_id"), "status": _starts("standing").of(DE.DeadStatus),
        "created_by": OPT_TEXT, "refuted_by": OPT_TEXT, "lifted_by": OPT_TEXT, "unless": OPT_TEXTS, "facet": OPT_TEXT,
        "severity": OPT_TEXT, "met": OPT_INT, "met_by": OPT_TEXT, "facets": OPT_LIST.of(M.Some[M.FacetId]),
        "met_after": OPT_POS, "recorder_row": OPT_TEXT, "name": OPT_TEXT}, children=(
        # what each condition of `unless` waits for, by its number (`models.Wait`)
        _Children("awaits", "dead_end_awaits", ("condition",), {
            "condition": COUNT, "kind": TEXT.of(M.WaitKind), "host": OPT_TEXT, "realm": OPT_TEXT, "account": OPT_TEXT,
            "right": OPT_TEXT.of(M.RightAsked).at("right_"), "at": OPT_TEXT.of(M.LoginPlace).at("at_"), "service": OPT_TEXT,
            "port": OPT_INT.of(M.Port), "proto": OPT_TEXT.of(M.PortProto), "of": OPT_TEXT.of(M.JudgedBy).at("of_")},
            sparse=True, parent="dead_end"),),
        identity="dead_ends_de_id", layer=KNOWLEDGE),
    # what was observed of a credential (`cred.set`, `cred.use`); its approval and account rules are `accounts`
    "cred_approvals": _Section("creds", "cred", {
        "cred": TEXT, "type": TEXT.of(M.CredType), "username": NULL_TEXT, "identity": OPT_MAP.of(M.AccountKept),
        "found_on": TEXT0, "valid_on": TEXTS0, "suspected_on": TEXTS0, "use": TEXT0,
        "services": OPT_MAP.of(dict[str, list[str]]), "test_account": FLAG, "fixture": OPT_NAME,
        "used_by": OPT_LIST.of(M.Some[str]),
        "last_used": OPT_TEXT, "owner": OPT_NAME, "session_of": OPT_NAME,
        "session_by": OPT_NAME, "session_after": OPT_POS}, layer=KNOWLEDGE),
    # a credential's approval and account rules (`account.set`, `account.lease`, `account.release`), by its reference
    "accounts": _Section("accounts", "cred", {
        "cred": TEXT, "status": OPT_TEXT.of(M.CredStatus), "account": OPT_TEXT.of(M.GateStatus),
        "sharing": OPT_TEXT.of(M.Sharing), "retired": FLAG, "drain": OPT_LIST.of(M.Some[str]), "lease": OPT_NAME,
        "leased_after": OPT_POS}, layer=OPERATIONS),
    "attack_chain": _Section("attack_chain", "from", {
        "from": TEXT.at("from_"), "to": TEXT.at("to_"), "via": TEXT, "credential": NULL_TEXT,
        "status": OPT_TEXT.of(CL.LinkStatus), "finding": OPT_TEXT, "facets": OPT_LIST.of(list[M.SettledHop])},
        key_rest=("to", "via"), identity="attack_chain_identity", layer=KNOWLEDGE),
    # the targets that a link was last recorded to reach (`chainlink.reaches`), by the link
    "chain_reaches": _Section("chain_reaches", "from", {
        "from": TEXT.at("from_"), "to": TEXT.at("to_"), "via": TEXT, "reaches": NAMES},
        key_rest=("to", "via"), sparse=True, layer=KNOWLEDGE),
    # the two ends a link joins (`chainlink.start`, `chainlink.end`), by the link; `outside` is a start
    "chain_ends": _Section("chain_ends", "from", {
        "from": TEXT.at("from_"), "to": TEXT.at("to_"), "via": TEXT, "outside": FLAG, "start": OPT_MAP.of(M.End),
        "end": MAP.of(M.End)}, key_rest=("to", "via"), sparse=True, layer=KNOWLEDGE),
    "guardrail_blocks": _Section("guardrail_blocks", None, {
        "agent": TEXT, "model": TEXT, "task_class": TEXT, "scope_item": NULL_TEXT, "timestamp": TEXT,
        "operator_verdict": TEXT.of(M.GuardrailVerdict), "note": TEXT0, "released": FLAG}, sparse=True, rewrite=True, layer=OPERATIONS),
    "cleanup": _Section("cleanup", "id", {
        "id": TEXT, "what": TEXT, "where": TEXT0.at("where_"), "kind": TEXT.of(M.CleanupKind),
        "owner": TEXT.of(M.CleanupOwner), "removal": TEXT0, "status": TEXT.of(M.CleanupRowStatus), "note": TEXT0,
        "scope_item": OPT_TEXT, "created_by": OPT_TEXT, "removal_decision": OPT_TEXT.of(M.GateStatus),
        "capability": OPT_TEXT, "type": OPT_NAME}, children=(
        # the target it stands on where that is not its row's: one name at most
        _Children("elsewhere", "cleanup_elsewhere", ("host",), {"host": NAME}, sparse=True),
        # the name a fixture gives an address: one at most
        _Children("names", "fixture_names", ("name",), {"name": NAME, "address": NAME}, sparse=True)), sparse=True, layer=OPERATIONS),
    "listeners": _Section("listeners", "port", {
        "port": INT, "handler": TEXT, "purpose": TEXT0}, order="port", sparse=True, layer=OPERATIONS),
    "supports": _Section("supports", "id", {
        "id": TEXT.of(M.SupportId), "job": TEXT, "nets": MAP.of(dict[M.Filled, M.Carried]), "ports": LIST.of(list[M.Port]),
        "stands_on": NAMES, "by": OPT_TEXT, "state": TEXT.of(_one(SU.UP, SU.DOWN, SU.ENDED)),
        "lost": OPT_MAP.of(dict[M.Filled, M.Filled])}, sparse=True, layer=OPERATIONS),
    "scope_rules": _Section("scope_rules", "host", {
        "host": TEXT, "action": TEXT.of(M.RuleAction), "note": TEXT0}, order="host", sparse=True, layer=OPERATIONS),
    "scope": _Section("scope", "id", {
        "id": TEXT, "section": TEXT.of(M.ScopeSection), "kind": TEXT.of(M.ScopeKind), "value": NAME,
        "source": TEXT.of(M.ScopeSource), "name": OPT_TEXT, "commit": OPT_TEXT.at("commit_"), "note": OPT_TEXT,
        "vhost_of": OPT_TEXT, "code": OPT_TEXT, "parent": OPT_TEXT, "first": FLAG},
        sparse=True, layer=TERMS),
    "target_memory": _Section("target_memory", "scope_item", {
        "scope_item": TEXT, "data": MAP.of(M.MemoryKept)}, sparse=True, blob=True, layer=OPERATIONS),
    "drafts": _Section("drafts", "draft", {
        "draft": TEXT, "data": MAP.of(M.DraftVersions)}, sparse=True, blob=True, layer=KNOWLEDGE),
    "steers": _Section("steers", "n", {
        "n": COUNT, "scope_item": TEXT, "text": TEXT, "actor": TEXT, "ts": TEXT, "skill": OPT_NAME, "refs": OPT_NAMES,
        "trigger": OPT_NAME, "for_stage": OPT_POS, "limits": OPT_LIST.of(M.Some[M.Limit]), "at": OPT_COUNT,
        "lapsed": OPT_NAME},
        sparse=True, layer=OPERATIONS),
    "session_reads": _Section("session_reads", "scope_item", {
        "scope_item": TEXT, "worker_id": NAME, "upto": POS, "terms": OPT_COUNT},
        key_rest=("worker_id",), sparse=True, layer=OPERATIONS),
    "hops": _Section("hops", None, {
        "hop": TEXT.of(M.HopKind), "scope_item": OPT_TEXT, "binding": OPT_TEXT, "from_binding": OPT_TEXT,
        "reason": TEXT0, "ts": TEXT}, sparse=True, layer=OPERATIONS),
    "orders": _Section("orders", "id", {
        "id": TEXT, "text": NAME, "status": TEXT.of(M.OrderStatus), "ts": TEXT, "by": OPT_TEXT.of(_one(ST.PLANNER)),
        "rows": OPT_LIST.of(M.Some[M.Filled]), "source": OPT_NAME, "lifted": OPT_TEXT}, sparse=True, layer=TERMS),
    "picture": _Section("picture", None, {
        "text": NAME, "ts": TEXT}, sparse=True, rewrite=True, one=True, layer=KNOWLEDGE),
    "planner_status": _Section("planner_status", None, {
        "where": TEXT.at("where_"), "next": TEXT, "why": OPT_NAME, "holds": OPT_NAME, "ts": TEXT}, sparse=True, rewrite=True, one=True, layer=KNOWLEDGE),
    "picture_reset": _Section("picture_reset", None, {
        "after_seq": POS}, sparse=True, rewrite=True, one=True, layer=KNOWLEDGE),
    "finish": _Section("finish", None, {
        "note": TEXT, "ts": TEXT, "after_seq": POS}, sparse=True, rewrite=True, one=True, layer=OPERATIONS),
    "stop": _Section("stop", None, {
        "why": TEXT}, sparse=True, rewrite=True, one=True, layer=OPERATIONS),
    "queue": _Section("queue", None, {
        "rows": LIST.of(M.Some[M.Filled]), "reason": NAME, "spawns": COUNT, "after_seq": POS, "at_spawn": POS,
        "ts": TEXT},
        sparse=True, rewrite=True, one=True, layer=OPERATIONS),
    "facet_rank": _Section("facet_rank", None, {
        "ids": LIST.of(list[M.FacetId]), "reason": TEXT, "by": TEXT.of(M.DirectedBy), "ts": TEXT}, sparse=True, rewrite=True, one=True, layer=OPERATIONS),
    "goals": _Section("goals", "id", {
        "id": TEXT.of(M.GoalId), "kind": TEXT.of(M.GoalKind), "text": TEXT, "rows": NAMES, "by": TEXT.of(M.GoalBy),
        "status": TEXT.of(M.GoalStatus), "confirmed": OPT_TEXT.of(M.GoalConfirmed), "reopened_after": OPT_POS}, children=(
        _Children("rests_on", "goal_rests_on", ("record",), {"record": NAME}, sparse=True, parent="goal"),), sparse=True, layer=TERMS),
    "goals_met": _Section("goals_met", "id", {
        "id": TEXT.of(M.GoalId), "by": _Column("TEXT", M.DirectedBy, null=True), "row": OPT_TEXT, "facet": OPT_TEXT, "cites": OPT_POS,
        "note": OPT_TEXT, "ts": TEXT, "after_seq": POS}, children=(
        _Children("results", "goal_results", ("n",), {"n": COUNT, "row": NAME, "facet": NAME}, sparse=True, parent="goal"),),
        sparse=True, layer=OPERATIONS),
    "helpers": _Section("helpers", "id", {
        "id": NAME, "role": TEXT.of(M.HelperRole), "scope_item": NAME, "by": NAME, "asked": MAP,
        "status": TEXT.of(_one(HS.RUNNING, HS.RETURNED)), "after_seq": POS, "ts": TEXT, "ending": OPT_NAME,
        "cause": OPT_TEXT.of(M.Cause), "summary": OPT_TEXT, "blocked_on": OPT_TEXT, "researched": OPT_TEXTS,
        "recorded": OPT_MAP, "sessions": OPT_TEXTS, "ended_ts": OPT_TEXT},
        sparse=True, layer=OPERATIONS),
    "stages": _Section("stages", "scope_item", {
        "scope_item": NAME, "objective": TEXT, "stop_condition": TEXT, "skill": OPT_NAME, "refs": NAMES0,
        "needs_port": OPT_TEXT, "needs_gui": FLAG, "after_seq": POS, "ts": TEXT,
        "cleanup": OPT_LIST.of(M.Some[M.Filled]), "by": OPT_TEXT.of(M.StageBy), "at": OPT_POS,
        "facets": OPT_LIST.of(M.Some[M.FacetId]), "read": OPT_TEXT.of(M.EntryRead), "amended": OPT_POS,
        "default_stage": OPT_MAP.of(M.StageBeneath), "limits": OPT_LIST.of(M.Some[M.Limit])}, sparse=True, layer=OPERATIONS),
    "inventory": _Section("inventory", "asset", {
        "asset": NAME, "kind": TEXT.of(M.AssetKind), "resolves_to": NAMES0, "provider": OPT_TEXT, "asn_org": OPT_TEXT,
        "sources": NAMES0, "cls": TEXT.of(M.OwnershipClass), "evidence": TEXT0, "live": OPT_BOOL,
        "services": LIST0.of(list[M.ServiceClass]), "bucket": OPT_TEXT.of(M.RegisterBucket), "learned": NAMES0,
        "scope_item": OPT_TEXT, "confidence": TEXT.of(M.Confidence), "last_updated": TEXT, "pointer": POINTER,
        "mx": NAMES0},
        sparse=True, observed=True, layer=KNOWLEDGE),
    "artifacts": _Section("artifacts", "hash", {
        "hash": TEXT.of(M.Sha256), "kind": TEXT, "size": POS, "name": NAME, "source": NAME, "covers": NAMES0,
        "rules": COUNT, "count": POS, "counts": OPT_MAP.of(dict[M.StateWord, M.Position]), "scope_item": OPT_TEXT,
        "last_updated": TEXT}, sparse=True, layer=KNOWLEDGE),
    "known": _Section("known", "source", {
        "source": NAME, "tables": LIST.of(M.Some[M.KnownKept]), "ts": TEXT}, sparse=True, layer=KNOWLEDGE),
    "pipeline_runs": _Section("pipeline_runs", "row", {
        "row": NAME, "pipeline": NAME, "subject": TEXT0, "account": TEXT0, "seed": NAME,
        "status": TEXT.of(M.PipelineRunStatus), "job": OPT_NAME, "exit": OPT_INT, "seq": COUNT, "share": OPT_COUNT,
        "table": OPT_TEXT.of(M.Sha256).at("table_"), "path": OPT_NAME, "reason": OPT_NAME,
        "unreached": OPT_NAMES, "failed": OPT_POS, "ts": TEXT}, key_rest=RN.KEYS[1:], sparse=True, layer=KNOWLEDGE),
    "surface_notes": _Section("surface_notes", "host", {
        "host": TEXT, "notes": TEXT}, sparse=True, layer=KNOWLEDGE),
    "scope_counted": _Section("scope_counted", "host", {
        "host": TEXT, "by": TEXT}, sparse=True, layer=KNOWLEDGE),
    # the addresses each map host was recorded to hold beside its key, with who recorded each first (`placement`)
    "host_addresses": _Section("host_addresses", "host", {
        "host": NAME, "address": NAME, "by": NAME}, key_rest=("address",), sparse=True, layer=KNOWLEDGE),
    "directory": _Section("directory", "domain", {
        "domain": NAME, "netbios": OPT_TEXT, "sid": OPT_TEXT.of(M.SidForm), "hosts": TEXTS0, "source": OPT_TEXT,
        "confidence": TEXT.of(M.Confidence), "last_updated": TEXT, "counts": OPT_MAP.of(dict[str, M.Position])}, children=(
        _Children("users", "dir_users", ("key",), {
            "key": NAME, "name": NAME, "sid": OPT_TEXT.of(M.SidForm), "enabled": OPT_BOOL, "admincount": OPT_BOOL,
            "has_spn": OPT_BOOL, "no_preauth": OPT_BOOL, "pwd_never_expires": OPT_BOOL, "pwd_not_required": OPT_BOOL,
            "delegation": OPT_TEXT.of(M.DelegationKind), "last_logon": OPT_TEXT.of(M.Day), "pointer": POINTER}),
        _Children("groups", "dir_groups", ("key",), {
            "key": NAME, "name": NAME, "sid": OPT_TEXT.of(M.SidForm), "privileged": OPT_BOOL, "pointer": POINTER}),
        _Children("computers", "dir_computers", ("key",), {
            "key": NAME, "name": NAME, "sid": OPT_TEXT.of(M.SidForm), "dns_name": OPT_TEXT, "os": OPT_TEXT,
            "enabled": OPT_BOOL, "unconstrained": OPT_BOOL, "delegation": OPT_TEXT, "laps_readers": OPT_TEXTS,
            "pointer": POINTER}),
        _Children("memberships", "dir_memberships", ("member", "group"), {
            "member": NAME, "group": NAME.at("group_"), "pointer": POINTER}),
        _Children("cas", "dir_cas", ("key",), {
            "key": NAME, "name": NAME, "dns_name": OPT_TEXT, "web_enrollment": OPT_BOOL,
            "user_specified_san": OPT_BOOL, "vulnerabilities": OPT_LIST.of(list[M.EscForm]), "pointer": POINTER}, sparse=True),
        _Children("templates", "dir_templates", ("key",), {
            "key": NAME, "name": NAME, "enabled": OPT_BOOL, "client_auth": OPT_BOOL,
            "enrollee_supplies_subject": OPT_BOOL, "any_purpose": OPT_BOOL, "enrollment_agent": OPT_BOOL,
            "manager_approval": OPT_BOOL, "signatures_required": OPT_POS, "cas": OPT_TEXTS,
            "vulnerabilities": OPT_LIST.of(list[M.EscForm]), "pointer": POINTER}, sparse=True)), order="domain", sparse=True, layer=KNOWLEDGE),
    "shares": _Section("shares", "host", {
        "host": NAME, "domain": OPT_TEXT, "source": OPT_TEXT, "confidence": TEXT.of(M.Confidence), "last_updated": TEXT}, children=(
        _Children("shares", "host_shares", ("name",), {
            "name": NAME, "access": LIST0.of(list[M.AccessKept])}),), order="host", sparse=True, layer=KNOWLEDGE),
    "hosts": _Section("hosts", "host", {
        "host": TEXT, "hostnames": TEXTS0, "scope_item": NULL_TEXT, "tags": TEXTS0, "os": NULL_TEXT, "notes": TEXT0,
        "last_updated": TEXT}, children=(
        _Children("ports", "ports", ("port", "proto"), {
            "port": INT.of(M.Port), "proto": TEXT.of(M.PortProto), "state": TEXT.of(M.PortState), "service": NULL_TEXT,
            "product": NULL_TEXT, "version": NULL_TEXT, "notes": TEXT0, "source": TEXT0,
            "confidence": TEXT.of(M.Confidence)}),
        _Children("facts", "host_facts", (), _FACT)), in_map=True, observed=True, layer=KNOWLEDGE),
    "components": _Section("components", "path", {
        "path": TEXT, "language": NULL_TEXT, "kind": NULL_TEXT, "scope_item": NULL_TEXT, "tags": TEXTS0,
        "notes": TEXT0, "last_updated": TEXT}, children=(
        _Children("entrypoints", "entrypoints", ("name",), {
            "name": TEXT, "ref": TEXT0, "auth": NULL_TEXT, "notes": TEXT0, "source": TEXT0,
            "confidence": TEXT.of(M.Confidence)}),
        _Children("facts", "component_facts", (), _FACT)), in_map=True, observed=True, layer=KNOWLEDGE),
}
HOSTS = "hosts"                 # the map's hosts: a map host answers to every name `rows.host_names` gives it
# the observation sections (`_Section.observed`): kept in their tables, read by key or by query, never held whole
OBSERVED: frozenset[str] = frozenset(name for name, s in SECTIONS.items() if s.observed)
GATES = "gates"                 # st["gates"]["open"]
_GATES = _Section("gates", "handler", {
    "handler": TEXT, "kind": TEXT.of(M.GateKind), "next_step": TEXT, "status": TEXT.of(M.GateRowStatus),
    "host": OPT_TEXT, "note": OPT_TEXT, "outcome": OPT_TEXT, "address": OPT_TEXT, "ask": OPT_NAME,
    "facts": OPT_MAP.of(dict[str, M.GateFact]), "stage": OPT_POS, "options": OPT_LIST.of(M.GateOptions),
    "choice": OPT_NAME}, key_rest=("next_step",), identity="gates_identity", layer=OPERATIONS)
# The scalar sections, written with every write, and their layers. `st["control"]` holds two: the knobs in
# force (terms), the spawn and checkpoint counters (operations). `last_seq` is no layer's.
COUNTERS = "control.counters"
COUNTER_COLUMNS: tuple[str, ...] = ("spawns_used", "last_checkpoint_at")
SCALARS: dict[str, str] = {"engagement": TERMS, "control": TERMS, COUNTERS: OPERATIONS}


def _knob(kn: Knob) -> _Column:
    """A control knob's column, defaulted to the knob's start."""
    default = str(int(kn.start)) if kn.start == int(kn.start) else repr(kn.start)
    return _Column("REAL" if kn.kind is float else "INTEGER", Annotated[kn.kind, Field(ge=kn.min)], default=default)


# the columns of the engagement and of the control row, each the one row of its table
_ENGAGEMENT: Columns = {
    "slug": TEXT0, "container": TEXT0, "work": NULL_TEXT.of(Work | None), "owner": NULL_TEXT.of(Owner | None),
    "dir": TEXT0, "mode": _starts("supervised").of(Mode), "dead_end_claims": _starts("structural").of(DeadEndClaims),
    "directs": OPT_POS, "roe": OPT_MAP.of(M.RoeKept)}
_CONTROL: Columns = {**dict.fromkeys(COUNTER_COLUMNS, POS0), **{k: _knob(kn) for k, kn in KNOBS.items()}}
_SCALARS = (("engagement", _ENGAGEMENT), ("control", {**_CONTROL, "last_seq": POS0}))


def _column_sql(key: str, c: _Column) -> str:
    return (f"{c.name or key} {c.sql}" + ("" if c.null else " NOT NULL")
            + ("" if c.default is None else f" DEFAULT {c.default}"))


def _create(table: str, columns: Columns, keys: tuple[str, ...], identity: str = "") -> str:
    """The statement that creates a table. The key is its primary key; without one, or with the key held by
    the unique index `identity`, the rows are numbered by an `id`."""
    names = ", ".join(_names(columns, keys))
    if identity or not keys:
        defs = ["id INTEGER PRIMARY KEY AUTOINCREMENT", *(_column_sql(k, c) for k, c in columns.items())]
    elif len(keys) == 1:
        defs = [f"{names} {columns[keys[0]].sql} PRIMARY KEY",
                *(_column_sql(k, c) for k, c in columns.items() if k not in keys)]
    else:
        defs = [*(_column_sql(k, c) for k, c in columns.items()), f"PRIMARY KEY({names})"]
    index = f"CREATE UNIQUE INDEX IF NOT EXISTS {identity} ON {table}({names});\n" if identity else ""
    return f"CREATE TABLE IF NOT EXISTS {table}({', '.join(defs)});\n{index}"


def _tables() -> Iterator[tuple[str, Columns, tuple[str, ...], str]]:
    """The table of every section and of every list in one, as `_create` takes it."""
    for s in (*SECTIONS.values(), _GATES):
        yield s.table, s.columns, s.keys, s.identity
        for ch in s.children:
            pcol = ch.pcol(s.key)
            yield ch.table, ch.under(pcol), (pcol, *ch.keys) if ch.keys else (), ""


def _create_all() -> Iterator[str]:
    """The statements that create the table of every section, of every list in one and of the scalar sections."""
    for table, columns in _SCALARS:
        yield (f"CREATE TABLE IF NOT EXISTS {table}(id INTEGER PRIMARY KEY CHECK(id=1), "
               f"{', '.join(_column_sql(k, c) for k, c in columns.items())});\n")
    for t in _tables():
        yield _create(*t)


SECTION_DDL = "".join(_create_all())


def layer(name: str) -> str:
    """The layer of section `name`: a `SECTIONS` entry's, the gates' worklist's (`GATES`) or a scalar's (`SCALARS`)."""
    return SCALARS[name] if name in SCALARS else spec(name).layer


# section -> the rows it touched (`_Section.named`: their keys, or their positions in a section with no key) or None
# (the whole section). Absent sections are untouched.
Touched = Mapping[str, Collection[Any] | None]


def spec(name: str) -> _Section:
    """How section `name` is stored: a `SECTIONS` entry, or the gates' worklist (`GATES`)."""
    return _GATES if name == GATES else SECTIONS[name]


def section_rows(st: dict, mp: dict, name: str) -> list[dict]:
    if name == GATES:
        return st["gates"]["open"]
    return (mp if SECTIONS[name].in_map else st).get(name, [])


def touched_rows(st: dict, mp: dict, name: str, keys: Collection[Any] | None) -> list[dict]:
    """The rows of section `name` that `keys` name (`Touched`), all of them for None."""
    rows = section_rows(st, mp, name)
    if keys is None:
        return rows
    s = spec(name)
    return [r for i, r in enumerate(rows) if s.named(i, r) in keys]


def _shape(name: str, fields: Mapping[str, Any]) -> Any:
    """The type of a dict that holds `fields` and no other key."""
    make: Any = TypedDict
    return with_config(ConfigDict(extra="forbid"))(make(name, dict(fields)))


def _row_shape(columns: Columns) -> dict[str, Any]:
    return {k: c.holds if c.required else NotRequired[c.holds] for k, c in columns.items()}


def _rows_shape(name: str, s: _Section) -> Any:
    """The type of the rows of section `s`, the rows of their lists in them; a `blob` row's is its `data` column's."""
    if s.blob:
        kept = s.columns["data"].holds
        return list[kept]
    fields = _row_shape(s.columns)
    for ch in s.children:
        kids = list[_shape(f"{name}.{ch.field}", _row_shape(ch.columns))]
        fields[ch.field] = NotRequired[kids] if ch.sparse else kids
    rows = list[_shape(name, fields)]
    return Annotated[rows, Field(max_length=1)] if s.one else rows


@cache
def _documents() -> tuple[TypeAdapter, TypeAdapter]:
    """The types of the state and of the map, a section absent only where it is sparse."""
    state, mapped = ({n: NotRequired[_rows_shape(n, s)] if s.sparse else _rows_shape(n, s)
                      for n, s in SECTIONS.items() if s.in_map is in_map} for in_map in (False, True))
    state |= {"engagement": _shape("engagement", _row_shape(_ENGAGEMENT)), "last_seq": M.Position,
              "control": _shape("control", _row_shape(_CONTROL)),
              GATES: _shape(GATES, {"open": _rows_shape(GATES, _GATES)})}
    return TypeAdapter(_shape("state", state)), TypeAdapter(_shape("map", mapped))


def check_shape(st: dict, mp: dict, rows: Mapping[str, list[dict]] | None = None) -> None:
    """Refuse a snapshot that is not what its declarations say; with `rows`, the rows a write touched, only
    those are read. The refusal says where and what was expected, never the value."""
    for shape, doc, in_map in zip(_documents(), (st, mp), (False, True), strict=True):
        held = {**doc}
        for n, s in SECTIONS.items():       # a write's snapshot may lack an observation section
            if s.in_map is in_map and (n in doc or (rows is not None and s.observed)):
                held[n] = doc[n] if rows is None else rows.get(n, [])
        if rows is not None and not in_map:
            held["gates"] = {**st["gates"], "open": rows.get(GATES, [])}
        try:
            shape.validate_python(held, strict=True)
        except ValidationError as e:
            err = e.errors(include_url=False, include_context=False, include_input=False)[0]
            at = ".".join(x for x in err["loc"] if isinstance(x, str))
            raise Refused(f"{'map' if in_map else 'state'}{at and f' {at}'}: {err['msg']}") from None


def canonical(st: dict, mp: dict, names: Iterable[str]) -> None:
    """Give the named sections the shape `snapshot` reads them back in: sorted by their order key, absent while
    empty if sparse."""
    for name in names:
        if (s := SECTIONS.get(name)) is None:
            continue
        doc = mp if s.in_map else st
        if (rows := doc.get(name)) is None:
            continue
        if s.sparse and not rows:
            del doc[name]
        elif s.order != "rowid":
            rows.sort(key=lambda r, k=s.order: r[k])


# ---------------------------------------------------------------- snapshot (tables -> dict)

def _select(conn: sqlite3.Connection, table: str, order: str) -> list[Any]:
    return conn.execute(f"SELECT * FROM {table} ORDER BY {order}").fetchall()


def _decode(r: Any, columns: Columns) -> dict:
    out = {}
    for k, c in columns.items():
        v = r[c.name or k]
        if c.codec is not None and (v := c.codec(v)) is ABSENT:
            continue
        out[k] = v
    return out


def _has(conn: sqlite3.Connection, table: str) -> bool:
    """Whether the ledger holds `table`. A read-only open adds none, so a ledger of an older schema can lack one, which
    then reads empty."""
    return conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table,)).fetchone() is not None


def _read(conn: sqlite3.Connection, s: _Section, observed: bool = False) -> list[dict]:
    if not _has(conn, s.table):
        return []
    kept = [ch for ch in s.children if (observed or not ch.observed) and _has(conn, ch.table)]
    kids: dict[str, dict[Any, list]] = {}
    for ch in kept:
        by = kids[ch.field] = {}
        for r in _select(conn, ch.table, "rowid"):
            by.setdefault(r[ch.pcol(s.key)], []).append(_decode(r, ch.columns))
    rows, key = [], None if s.key is None else _names(s.columns, (s.key,))[0]
    for r in _select(conn, s.table, s.order):
        if s.blob:
            row = {s.key: r[s.key], **json.loads(r["data"])}
        else:
            row = _decode(r, s.columns)
        for ch in kept:
            got = kids[ch.field].get(r[key])
            if got or not ch.sparse:
                row[ch.field] = got or []
        rows.append(row)
    return rows


def instance_rows(conn: sqlite3.Connection, where: str = "", args: Sequence[Any] = (), *, order: str = "rowid",
                  limit: int | None = None, offset: int = 0) -> list[tuple[str, dict]]:
    """The instances that the SQL condition `where` on their table holds, decoded, each after the id of its
    finding, in the order recorded unless `order` names another, at most `limit` of them after `offset`."""
    ch = SECTIONS[FINDINGS].children[0]
    q = (f"SELECT * FROM {ch.table}" + (f" WHERE {where}" if where else "") + f" ORDER BY {order}"
         + (" LIMIT ? OFFSET ?" if limit is not None else ""))
    return [(r["finding"], _decode(r, ch.columns))
            for r in conn.execute(q, (*args, *((limit, offset) if limit is not None else ())))]


def instance_narrow(conn: sqlite3.Connection, cols: Sequence[str], where: str = "", args: Sequence[Any] = ()) -> list[tuple]:
    """The columns `cols` of the instances `where` holds, as stored, in the order recorded: for a few columns
    of many instances, where decoding whole rows costs several times as much."""
    ch = SECTIONS[FINDINGS].children[0]
    return [tuple(r) for r in conn.execute(f"SELECT {', '.join(cols)} FROM {ch.table}"
                                           + (f" WHERE {where}" if where else "") + " ORDER BY rowid", tuple(args))]


def snapshot(conn: sqlite3.Connection, *, observed: bool = False,
             sections: Collection[str] | None = None) -> tuple[dict, dict]:
    """The snapshot read back from the tables, the observation sections only with `observed`. With `sections`,
    only those named are read besides the scalar ones, for a reader that holds the others."""
    e, c = _select(conn, "engagement", "id")[0], _select(conn, "control", "id")[0]
    st: dict[str, Any] = {
        "engagement": {k: v for k, col in _ENGAGEMENT.items()
                       if (v := e[k] if col.codec is None else col.codec(e[k])) is not ABSENT},
        "control": {k: c[k] for k in COUNTER_COLUMNS} | {k: kn.kind(c[k]) for k, kn in KNOBS.items()},
    }
    if sections is None or GATES in sections:
        st["gates"] = {"open": _read(conn, _GATES)}
    st["last_seq"] = c["last_seq"]
    mp: dict[str, Any] = {}
    for name, s in SECTIONS.items():
        if (s.observed and not observed) or (sections is not None and name not in sections):
            continue
        rows = _read(conn, s, observed)
        if rows or not s.sparse:
            (mp if s.in_map else st)[name] = rows
    return st, mp


def open_gates(conn: sqlite3.Connection) -> list[dict]:
    """The snapshot's `gates.open`, read from the gates table alone."""
    return _read(conn, _GATES)


def pair(conn: sqlite3.Connection) -> Pair | None:
    """The engagement's kind of work and target owner, read from their table alone; None before `engagement.init`."""
    r = conn.execute("SELECT work, owner FROM engagement WHERE id=1").fetchone()
    return Pair.of(r) if r else None


def recorded_pair(path: Path) -> Pair | None:
    """`pair` of the ledger file at `path`; None when there is no file or it is not initialised. A ledger this
    MAGI does not read raises what every open of it raises."""
    if not path.is_file():
        return None
    with closing(connect(path, readonly=True)) as conn:
        check_version(conn)
        return pair(conn) if _columns(conn, "engagement") else None


def select(conn: sqlite3.Connection, name: str, where: str = "", args: Sequence[Any] = (), *, order: str | None = None,
           limit: int | None = None, offset: int = 0, lists: bool = True) -> list[dict]:
    """The rows of observation section `name` that the SQL condition `where` holds, decoded, in the section's
    order unless `order` names another. `lists` False leaves out their lists (a host's ports and facts)."""
    s = SECTIONS[name]
    if not s.observed or s.key is None:
        raise ValueError(f"{name} is no keyed observation section: read it through the snapshot")
    q = (f"SELECT * FROM {s.table}" + (f" WHERE {where}" if where else "") + f" ORDER BY {order or s.order}"
         + (" LIMIT ? OFFSET ?" if limit is not None else ""))
    found = conn.execute(q, (*args, *((limit, offset) if limit is not None else ()))).fetchall()
    rows = [(r[s.key], _decode(r, s.columns)) for r in found]
    if lists and s.children and rows:
        keys = json.dumps([k for k, _ in rows])
        for ch in s.children:
            by: dict[Any, list[dict]] = {}
            for r in conn.execute(f"SELECT * FROM {ch.table} WHERE {s.key} IN (SELECT value FROM json_each(?)) "
                                  "ORDER BY rowid", (keys,)):
                by.setdefault(r[s.key], []).append(_decode(r, ch.columns))
            for k, row in rows:
                if (got := by.get(k)) or not ch.sparse:
                    row[ch.field] = got or []
    return [row for _, row in rows]


def by_key(conn: sqlite3.Connection, name: str, keys: Iterable[Any], *, lists: bool = True,
           limit: int | None = None) -> list[dict]:
    """The rows of observation section `name` whose key is one of `keys`, in the section's order, at most `limit`, with
    their lists unless not `lists` (`select`)."""
    wanted = list(dict.fromkeys(keys))
    if not wanted:
        return []
    return select(conn, name, f"{SECTIONS[name].key} IN (SELECT value FROM json_each(?))", (json.dumps(wanted),),
                  limit=limit, lists=lists)


def count(conn: sqlite3.Connection, name: str) -> int:
    """How many rows observation section `name` holds."""
    return conn.execute(f"SELECT count(*) FROM {SECTIONS[name].table}").fetchone()[0]


def narrow(conn: sqlite3.Connection, name: str, cols: Sequence[str], *, order: str | None = None,
           keys: Iterable[Any] | None = None) -> list[tuple]:
    """The columns `cols` of the rows of observation section `name` (those of `keys` when given), as stored:
    for a few columns of many rows, where `select`'s decoding costs several times as much."""
    s = SECTIONS[name]
    by = order or s.order
    if keys is None:
        return [tuple(r) for r in conn.execute(f"SELECT {', '.join(cols)} FROM {s.table} ORDER BY {by}")]
    if not (wanted := list(dict.fromkeys(keys))):
        return []
    return [tuple(r) for r in conn.execute(
        f"SELECT {', '.join(cols)} FROM {s.table} WHERE {s.key} IN "
        f"(SELECT value FROM json_each(?)) ORDER BY {by}", (json.dumps(wanted),))]


def fact_values(conn: sqlite3.Connection, what: str, hosts: Collection[str] | None) -> list[tuple[str, str]]:
    """`rows.fact_values` of the ledger's tables."""
    among, args = ("", []) if hosts is None else (" AND host IN (SELECT value FROM json_each(?))", [json.dumps(list(hosts))])
    return conn.execute(f"SELECT host, value FROM host_facts WHERE what = ?{among} ORDER BY id", (what, *args)).fetchall()


def hosts_open(conn: sqlite3.Connection, port: int | None, service: str) -> set[str]:
    """`rows.hosts_open` of the ledger's tables."""
    ports = next(c.table for c in SECTIONS[HOSTS].children if c.field == "ports")
    return {r[0] for r in conn.execute(
        f"SELECT host FROM {ports} WHERE state = 'open' AND (? IS NULL OR port = ?) "
        "AND instr(lower(coalesce(service, '') || ' ' || coalesce(product, '')), ?) > 0", (port, port, service))}


# ---------------------------------------------------------------- persist (dict -> tables)

def _enc(v: Any) -> Any:
    if isinstance(v, bool):
        return int(v)
    if isinstance(v, (list, dict)):
        return json.dumps(v, ensure_ascii=False)
    return v


@cache
def _upsert_sql(table: str, keycols: tuple[str, ...], dbcols: tuple[str, ...]) -> str:
    sets = ",".join(f"{c}=excluded.{c}" for c in dbcols if c not in keycols)
    return (f"INSERT INTO {table}({','.join(dbcols)}) VALUES ({','.join('?' * len(dbcols))}) "
            f"ON CONFLICT({','.join(keycols)}) " + (f"DO UPDATE SET {sets}" if sets else "DO NOTHING"))


def _upsert(conn: sqlite3.Connection, table: str, keys: tuple[str, ...], columns: Columns,
            rows: Iterable[dict]) -> set[tuple]:
    """Upsert `rows` by their `keys`; returns the keys written."""
    sql = _upsert_sql(table, _names(columns, keys), _names(columns, columns))
    present: set[tuple] = set()
    vals = []
    for r in rows:
        vals.append([_enc(r.get(k)) for k in columns])
        present.add(tuple(r.get(k) for k in keys))
    conn.executemany(sql, vals)
    return present


def _delete_absent(conn: sqlite3.Connection, table: str, keycols: tuple[str, ...], present: set[tuple],
                   where: tuple[str, Any] | None = None) -> None:
    """Delete the rows (optionally only those with `where` column == value) whose key is not in `present`."""
    q = f"SELECT {','.join(keycols)} FROM {table}" + (f" WHERE {where[0]}=?" if where else "")
    gone = [tuple(ex) for ex in conn.execute(q, (where[1],) if where else ()).fetchall()]
    gone = [k for k in gone if k not in present]
    if gone:
        conn.executemany(f"DELETE FROM {table} WHERE " + " AND ".join(f"{c}=?" for c in keycols), gone)


def _sync_append(conn: sqlite3.Connection, table: str, columns: Columns, rows: list[dict],
                 where: tuple[str, Any] | None = None) -> None:
    """Append-only list: insert the rows beyond the current count (optionally scoped by a column)."""
    if where:
        n = conn.execute(f"SELECT COUNT(*) FROM {table} WHERE {where[0]}=?", (where[1],)).fetchone()[0]
    else:
        n = conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
    if len(rows) <= n:
        return
    dbcols = [*_names(columns, columns), *([where[0]] if where else [])]
    extra = [where[1]] if where else []
    conn.executemany(f"INSERT INTO {table}({','.join(dbcols)}) VALUES ({','.join('?' * len(dbcols))})",
                     [[_enc(r.get(k)) for k in columns] + extra for r in rows[n:]])


def _stored(s: _Section, rows: list[dict]) -> list[dict]:
    """`rows` as the columns of section `s` hold them."""
    if s.blob and s.key is not None:
        return [{s.key: r[s.key], "data": {k: v for k, v in r.items() if k != s.key}} for r in rows]
    return rows


def _write_positions(conn: sqlite3.Connection, s: _Section, rows: list[dict], only: Collection[int]) -> None:
    """Write the rows at positions `only` of a section with no key, whose table's rows lie in the section's
    order: those the table holds are updated in place, the ones beyond its last inserted."""
    dbcols = _names(s.columns, s.columns)
    held = conn.execute(f"SELECT COUNT(*) FROM {s.table}").fetchone()[0]
    update = (f"UPDATE {s.table} SET {','.join(f'{c}=?' for c in dbcols)} "
              f"WHERE rowid = (SELECT rowid FROM {s.table} ORDER BY rowid LIMIT 1 OFFSET ?)")
    insert = f"INSERT INTO {s.table}({','.join(dbcols)}) VALUES ({','.join('?' * len(dbcols))})"
    for at in sorted(only):
        vals = [_enc(rows[at].get(k)) for k in s.columns]
        if at < held:
            conn.execute(update, (*vals, at))
        else:
            conn.execute(insert, vals)


def _write_observed(conn: sqlite3.Connection, s: _Section, ch: _Children, row: dict) -> None:
    """Write the observed list `ch` of `row` to its table. A row carries it only while the store has loaded
    it; one that does not leaves the table as it is."""
    if ch.field not in row:
        return
    pcol, k = ch.pcol(s.key), row[s.key]
    kept = _upsert(conn, ch.table, (pcol, *ch.keys), ch.under(pcol), [dict(x, **{pcol: k}) for x in row[ch.field]])
    _delete_absent(conn, ch.table, ch.keycols(pcol), kept, where=(pcol, k))


def _write_section(conn: sqlite3.Connection, s: _Section, rows: list[dict], only: Collection[Any] | None) -> None:
    if s.key is None:
        if only is not None:
            _write_positions(conn, s, rows, only)
            return
        if s.rewrite:
            conn.execute(f"DELETE FROM {s.table}")
        _sync_append(conn, s.table, s.columns, rows)
        return
    keys = s.keys
    keycols = _names(s.columns, keys)
    if only is None:
        present = _upsert(conn, s.table, keys, s.columns, _stored(s, rows))
        _delete_absent(conn, s.table, keycols, present)
        for ch in s.children:
            pcol = ch.pcol(s.key)
            if ch.observed:
                conn.execute(f"DELETE FROM {ch.table} WHERE {pcol} NOT IN (SELECT {s.key} FROM {s.table})")
                for r in rows:
                    _write_observed(conn, s, ch, r)
            elif ch.keys:
                kids = [dict(x, **{pcol: r[s.key]}) for r in rows for x in r.get(ch.field, [])]
                written = _upsert(conn, ch.table, (pcol, *ch.keys), ch.under(pcol), kids)
                _delete_absent(conn, ch.table, ch.keycols(pcol), written)
            else:
                for r in rows:
                    _sync_append(conn, ch.table, ch.columns, r.get(ch.field, []), where=(pcol, r[s.key]))
        return
    sel = [r for i, r in enumerate(rows) if s.named(i, r) in only]     # section order: new rows keep their position
    present = _upsert(conn, s.table, keys, s.columns, _stored(s, sel))
    gone = [k for k in ((n if s.key_rest else (n,)) for n in only) if k not in present]
    if gone:
        conn.executemany(f"DELETE FROM {s.table} WHERE " + " AND ".join(f"{c}=?" for c in keycols), gone)
        for ch in s.children:
            if ch.keys:
                conn.executemany(f"DELETE FROM {ch.table} WHERE {ch.pcol(s.key)}=?", gone)
    for r in sel:
        k = r[s.key]
        for ch in s.children:
            pcol = ch.pcol(s.key)
            if ch.observed:
                _write_observed(conn, s, ch, r)
            elif ch.keys:
                kept = _upsert(conn, ch.table, (pcol, *ch.keys), ch.under(pcol),
                               [dict(x, **{pcol: k}) for x in r.get(ch.field, [])])
                _delete_absent(conn, ch.table, ch.keycols(pcol), kept, where=(pcol, k))
            else:
                _sync_append(conn, ch.table, ch.columns, r.get(ch.field, []), where=(pcol, k))


_ENGAGEMENT_UPDATE = f"UPDATE engagement SET {', '.join(f'{k}=?' for k in _ENGAGEMENT)} WHERE id=1"
_CONTROL_UPDATE = (f"UPDATE control SET {', '.join(f'{k}=?' for k in (*COUNTER_COLUMNS, *KNOBS))}, last_seq=? "
                   "WHERE id=1")


def persist(conn: sqlite3.Connection, st: dict, mp: dict, touched: Touched | None = None) -> None:
    """Write the snapshot: the scalar sections always, then every section (touched None) or only the touched
    sections/rows."""
    e, c = st["engagement"], st["control"]
    conn.execute(_ENGAGEMENT_UPDATE, tuple(_enc(e.get(k)) for k in _ENGAGEMENT))
    conn.execute(_CONTROL_UPDATE, (*(c[k] for k in COUNTER_COLUMNS), *(kn.kind(c[k]) for k, kn in KNOBS.items()),
                                   st.get("last_seq", 0)))
    for name, s in SECTIONS.items():
        if touched is None and s.observed and name not in (mp if s.in_map else st):
            continue        # an observation section is held only by a replay, or by a write for the rows it names
        if touched is None or name in touched:
            _write_section(conn, s, section_rows(st, mp, name), None if touched is None else touched[name])
    if touched is None or GATES in touched:
        _write_section(conn, _GATES, st["gates"]["open"], None if touched is None else touched[GATES])
