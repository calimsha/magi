"""The projections: data derived from the ledger that each write keeps up to date.
`docs/architecture/ledger.md` (Projections) tells what they are for.

Each is declared beside the folds, with the sections and kinds that move it, an `update` from one event and a
full computation, its reference, which the update must equal after every event. An update reads its delta, its
own rows, its `reads` sections and the views of its `uses`: no clock, file, setting or run table. It keeps no
row of its delta.

- A `Table` lives in the ledger file and is trusted at a head only when its fence says so (`held`). A write
  repairs the others before it folds, and a reader is answered from their reference.
- A `Memory` is lent to every reader as it is, so its value is immutable. It reads no observation section."""
from __future__ import annotations

import dataclasses
import sqlite3
import threading
from collections.abc import Callable, Collection, Iterable, Mapping
from dataclasses import dataclass
from typing import Any, TypeVar

from .. import db
from ..frozen import FrozenDict, FrozenList
from ..kinds import KINDS
from .registry import FOLD, NEEDS, TOUCHES, layers

_T = TypeVar("_T")
Rows = dict[str, list[tuple]]                                   # table -> its rows, each in the table's column order
Ask = Callable[[Callable[[sqlite3.Connection], Any]], Any]
Head = tuple[int, str]                          # a ledger head as a fence holds it: (last event seq, snapshot generation)


@dataclass(frozen=True)
class Delta:
    """What one event changed, as section -> key -> row, for the keys the event's kind declares in
    `TOUCHES`."""
    seq: int
    ts: str
    ev: Any
    after: Mapping[str, Mapping[Any, dict]]     # the sections in `reads`, as the fold left them
    before: Mapping[str, Mapping[Any, dict]]    # the sections in `before`, as they stood before it


@dataclass(frozen=True)
class Table:
    """A projection kept in tables of the ledger file."""
    name: str
    reads: frozenset[str]                           # the sections it derives from
    version: int                                    # raised when the rows a ledger gives change
    ddl: tuple[str, ...]
    tables: tuple[tuple[str, str], ...]             # each table with the `ORDER BY` that orders it whole
    rows: Callable[[sqlite3.Connection], Rows]      # the reference: every row, computed from the ledger
    update: Callable[[sqlite3.Connection, Delta], None]
    view: Callable[[Ask], Any]                      # its reader, which asks the projection's own tables alone
    kinds: frozenset[str] = frozenset()             # event kinds that move it whatever sections they touch
    before: frozenset[str] = frozenset()            # the sections whose old rows the update needs
    uses: tuple[str, ...] = ()                      # the projections its update reads, advanced before it


@dataclass(frozen=True)
class Memory:
    """A projection kept as a value in the shared cache."""
    name: str
    reads: frozenset[str]
    build: Callable[[Mapping, Mapping], Any]        # the reference, over a snapshot
    update: Callable[[Any, Delta], Any]             # returns a new value and never writes into the old one
    before: frozenset[str] = frozenset()
    uses: tuple[str, ...] = ()


Projection = Table | Memory
PROJECTIONS: dict[str, Projection] = {}
_ORDER: tuple[Projection, ...] = ()                 # every projection, each after those it uses
_MOVES: dict[str, tuple[Projection, ...]] = {}      # kind -> the projections it moves, in `_ORDER`
_sealed = False


def _declared(p: Projection) -> None:
    if p.name in PROJECTIONS:
        raise ValueError(f"projection {p.name} is declared twice")
    if unknown := sorted(p.reads - db.SECTIONS.keys() - {db.GATES}):
        raise ValueError(f"projection {p.name}: {unknown} are no snapshot sections")
    if extra := sorted(p.before - p.reads):
        raise ValueError(f"projection {p.name}: `before` names {extra}, which it does not read")
    PROJECTIONS[p.name] = p
    if _sealed:
        try:
            _index()
        except ValueError:
            del PROJECTIONS[p.name]
            _index()
            raise


def table(name: str, *, reads: Iterable[str], version: int, ddl: Iterable[str], tables: Iterable[tuple[str, str]],
          rows: Callable[[sqlite3.Connection], Rows], update: Callable[[sqlite3.Connection, Delta], None],
          view: Callable[[Ask], Any], kinds: Iterable[str] = (), before: Iterable[str] = (),
          uses: Iterable[str] = ()) -> Table:
    """Declare a table projection. Its tables are named `name` or `p_<name>...`."""
    named = tuple(tables)
    if wrong := sorted(t for t, _ in named if t != name and not t.startswith(f"p_{name}")):
        raise ValueError(f"projection {name}: its tables are named {name} or p_{name}..., not {wrong}")
    p = Table(name, frozenset(reads), version, tuple(ddl), named, rows, update, view, frozenset(kinds),
              frozenset(before), tuple(uses))
    _declared(p)
    return p


def memory(name: str, *, reads: Iterable[str], build: Callable[[Mapping, Mapping], Any],
           update: Callable[[Any, Delta], Any], before: Iterable[str] = (), uses: Iterable[str] = ()) -> Memory:
    """Declare a memory projection. Its value depends on the sections it reads alone and is kept by their
    versions, so only a kind that touches one of them moves it."""
    p = Memory(name, frozenset(reads), build, update, frozenset(before), tuple(uses))
    if observed := sorted(p.reads & db.OBSERVED):
        raise ValueError(f"projection {name}: {observed} are observation sections, which the lent snapshot does not "
                         "hold: a table projection reads them")
    _declared(p)
    return p


def unregister(name: str) -> None:
    """Take projection `name` out of the registry, for a test that declared its own."""
    del PROJECTIONS[name]
    if _sealed:
        _index()


def seal() -> None:
    """Check the declarations once every fold is registered, and compute which projections each kind moves. A
    projection declared later is checked as it is declared."""
    global _sealed
    _index()
    _sealed = True


def _index() -> None:
    global _ORDER, _MOVES
    order: list[Projection] = []
    placed: dict[str, bool] = {}                    # name -> placed (False: being placed)

    def place(p: Projection, path: tuple[str, ...]) -> None:
        if placed.get(p.name) is False:
            raise ValueError(f"projections use each other in a cycle: {' -> '.join((*path, p.name))}")
        if p.name in placed:
            return
        placed[p.name] = False
        for u in p.uses:
            if u not in PROJECTIONS:
                raise ValueError(f"projection {p.name} uses {u}, which is no projection")
            place(PROJECTIONS[u], (*path, p.name))
        placed[p.name] = True
        order.append(p)
    for p in PROJECTIONS.values():
        place(p, ())
    for p in order:
        if isinstance(p, Table) and (unknown := sorted(p.kinds - FOLD.keys())):
            raise ValueError(f"projection {p.name}: {unknown} are no event kinds")
    for kind, needs in NEEDS.items():
        if past := sorted(n for n in needs if n in PROJECTIONS and not _layers(PROJECTIONS[n]) <= set(layers(kind))):
            raise ValueError(f"the admission of {kind} needs {past}, which read a layer past {KINDS[kind].layer}")
    _ORDER = tuple(order)
    _MOVES = {kind: moved for kind, touches in TOUCHES.items()
              if (moved := tuple(p for p in order if touches.keys() & p.reads
                                 or (isinstance(p, Table) and kind in p.kinds)))}


def _layers(p: Projection) -> set[str]:
    """The layers of the sections `p` reads and of the kinds that move it."""
    return {*(db.layer(s) for s in p.reads), *(KINDS[k].layer for k in getattr(p, "kinds", ()))}


def moving(kind: str) -> tuple[Projection, ...]:
    """The projections an event of `kind` moves, each after those it uses."""
    return _MOVES.get(kind, ())


def tables() -> tuple[Table, ...]:
    """The table projections, each after those it uses."""
    return tuple(p for p in _ORDER if isinstance(p, Table))


# ---------------------------------------------------------------- table projections: storage and the fence

def held(conn: sqlite3.Connection, head: Head) -> frozenset[str]:
    """The table projections whose rows may be served at `head`: their fence holds the declared version, that
    head's last event and its snapshot generation."""
    fences = db.fences(conn)
    return frozenset(p.name for p in tables() if fences.get(p.name) == (p.version, *head))


def _load(conn: sqlite3.Connection, p: Table, rows: Rows) -> None:
    """Make `p`'s tables anew and fill them with `rows`."""
    for t, _ in p.tables:
        conn.execute(f"DROP TABLE IF EXISTS {t}")
    for statement in p.ddl:
        conn.execute(statement)
    for t, _ in p.tables:
        if got := rows.get(t):
            conn.executemany(f"INSERT INTO {t} VALUES ({', '.join('?' * len(got[0]))})", got)


def rebuild(conn: sqlite3.Connection, p: Table, head: Head) -> None:
    """Replace `p`'s rows with its reference, inside the transaction `conn` has open. `head` is the ledger's
    there."""
    _load(conn, p, p.rows(conn))
    db.fence(conn, p.name, p.version, *head)


def repair(conn: sqlite3.Connection, head: Head) -> None:
    """Rebuild every table projection not held at `head`, inside the transaction `conn` has open."""
    fences = db.fences(conn)
    for p in tables():
        if fences.get(p.name) != (p.version, *head):
            rebuild(conn, p, head)


def contents(conn: sqlite3.Connection, p: Table) -> Rows:
    """Every row of `p`'s tables, each table in its order."""
    return {t: [tuple(r) for r in conn.execute(f"SELECT * FROM {t} ORDER BY {order}")] for t, order in p.tables}


_READS = frozenset({sqlite3.SQLITE_SELECT, sqlite3.SQLITE_READ, sqlite3.SQLITE_FUNCTION, sqlite3.SQLITE_RECURSIVE})
_ROW_WRITES = frozenset({sqlite3.SQLITE_INSERT, sqlite3.SQLITE_UPDATE, sqlite3.SQLITE_DELETE})


def reads_alone(action: int, _arg1: str | None, _arg2: str | None, _schema: str | None, _trigger: str | None) -> int:
    """The authorizer that lets a reader's question only read on a connection that can write. Setting it
    expires the statements prepared before, so an older write is refused too."""
    return sqlite3.SQLITE_OK if action in _READS else sqlite3.SQLITE_DENY


def _reads_only(action: int, _arg1: str | None, _arg2: str | None, schema: str | None, _trigger: str | None) -> int:
    """The authorizer of a reference's own database. It passes a row write, which `query_only` then refuses,
    and refuses a pragma, so that no question switches `query_only` off."""
    return sqlite3.SQLITE_OK if action in _READS or (action in _ROW_WRITES and schema == "main") else sqlite3.SQLITE_DENY


class Reference:
    """A table projection's reference in a read-only database in memory. It answers a reader, one question at
    a time, while the ledger does not hold the projection at its head."""
    __slots__ = ("_conn", "_lock")

    def __init__(self, conn: sqlite3.Connection) -> None:
        self._conn = conn
        self._lock = threading.Lock()

    def ask(self, question: Callable[[sqlite3.Connection], _T]) -> _T:
        with self._lock:
            return question(self._conn)


def _lent(p: Table, rows: Rows) -> Reference:
    mem = sqlite3.connect(":memory:", isolation_level=None, check_same_thread=False)
    mem.row_factory = sqlite3.Row
    _load(mem, p, rows)
    mem.execute("PRAGMA query_only=1")
    mem.set_authorizer(_reads_only)
    return Reference(mem)


def reference(conn: sqlite3.Connection, p: Table) -> Reference:
    """`p`'s reference, computed from the ledger as `conn` reads it."""
    return _lent(p, p.rows(conn))


# a frozen dict or list holds only frozen values, so it is not walked
_ATOMS = frozenset({str, bytes, int, float, bool, type(None), FrozenDict, FrozenList})


def _immutable(value: Any) -> bool:
    kind = type(value)
    if kind in _ATOMS:
        return True
    if kind is tuple or kind is frozenset or (issubclass(kind, tuple) and hasattr(kind, "_fields")):
        return all(_immutable(v) for v in value)
    if dataclasses.is_dataclass(kind) and kind.__dataclass_params__.frozen:     # type: ignore[attr-defined]
        return all(_immutable(getattr(value, f.name)) for f in dataclasses.fields(kind))
    return False


def _checked(p: Memory, value: Any) -> Any:
    if not _immutable(value):
        raise TypeError(f"projection {p.name} made a {type(value).__name__} holding a container a reader could write "
                        "into: a memory value is lent to every reader as it is, so it is made of frozen containers "
                        "(frozen.freeze), tuples, frozensets, named tuples and frozen dataclasses of them, and atoms")
    return value


def built(p: Memory, st: Mapping, mp: Mapping) -> Any:
    """`p`'s value computed over the snapshot. `TypeError` when a reader could write into it."""
    return _checked(p, p.build(st, mp))


def advanced(p: Memory, value: Any, delta: Delta) -> Any:
    """`p`'s value advanced by `delta`. `TypeError` when a reader could write into the new one."""
    return _checked(p, p.update(value, delta))


def keyed(st: dict, mp: dict, name: str, keys: Collection[Any] | None) -> dict[Any, dict]:
    """The rows of section `name`, by key: those of `keys`, or every one for None."""
    s, out = db.spec(name), {}
    for i, r in enumerate(db.section_rows(st, mp, name)):
        k = s.named(i, r)
        if keys is None or k in keys:
            out[k] = r
    return out
