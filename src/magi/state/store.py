"""EventStore: the one write path for an engagement's events and the snapshot they fold into (`magi.db`).

docs/architecture/ledger.md tells the write path, admission, reading and the projections. What holds here:

- A write is one transaction: events, touched rows, projections and change feed commit together or not at all.
- The folded snapshot is cached per ledger file (not per path), shared by this process's stores, and frozen. A
  write folds onto copies (`_Fork`) and swaps them in after its commit: what a reader holds never changes.
- The snapshot holds no observation section (`db.OBSERVED`): a write loads the rows its events name.
- Questions are of one head only inside `pinned()`; outside it, a later one can raise `StaleRead`.
- A thread inside a read of its store cannot write: it decides in the block and writes after it.
"""
from __future__ import annotations

import copy
import json
import logging
import os
import pickle
import re
import sqlite3
import threading
import weakref
from collections import OrderedDict
from collections.abc import Callable, Collection, Hashable, Iterable, Iterator, Mapping, Sequence
from collections.abc import Set as AbstractSet
from contextlib import contextmanager, nullcontext
from dataclasses import replace
from pathlib import Path
from typing import Any, NamedTuple, Self, TypeVar

from magi.addresses import hostname
from magi.clock import utc_stamp
from magi.redaction import looks_like_secret, redact_secret_text, secret_place, shown_word

from . import access as AC
from . import changes as CH
from . import db, progress
from . import footholds as FH
from . import instances as IN
from . import inventory as IV
from . import leases as LS
from . import placement as PL
from . import rank as RK
from . import rows as RW
from . import scanned as SC
from . import steers as SD
from .fold import (
    ADMIT,
    ADMIT_PROJECTED,
    FOLD,
    FOLLOWS,
    NORMALISE,
    check_actor,
    hydrated,
    needed,
    observed_keys,
)
from .fold import map as FM
from .fold import projection as PR
from .fold import touched as touched_by
from .fold.findings import judged_as, named_targets
from .fold.leases import DERIVED
from .fold.registry import Projected, handed
from .frozen import FrozenDict, freeze
from .kinds import granted as granted_kinds
from .log import Log
from .models import (
    NO_GATE_KEYS,
    READ_BASES,
    REF_FIELDS,
    TARGET_NAME_KEYS,
    Stamp,
    parse_event,
    parse_recorded,
    payload,
)
from .modes import Pair
from .not_tested import Terms
from .refusal import Refused
from .rules import MAP_SKEL, STATE_SKEL, check_protocol
from .runs import Runs
from .secret_gate import ref_text, secret_gate
from .tracks import hostkey

_T = TypeVar("_T")

DB_NAME = "magi.db"

log = logging.getLogger(__name__)


class StaleRead(RuntimeError):
    """A lent map or a projection's view was asked after the ledger left the head it was lent at: an answer
    would mix two heads in one read. Ask inside `EventStore.pinned`, or borrow again."""


class Superseded(Exception):
    """A write's basis (`EventStore.apply_many(basis=)`) did not hold at the write head: nothing was admitted."""


class Head(NamedTuple):
    """The ledger at one head: its log and its projections by name. A write's basis is asked of the one the
    write's own transaction holds."""
    log: Log
    projected: Callable[[str], Any]


class _MapTables:
    """The map's hosts and components read from their tables, at the one head they were lent at (`_key`): a
    question at another raises `StaleRead`. The whole hosts, their placement and what `kept` builds stay in the cache."""
    __slots__ = ("_asking", "_cache", "_file", "_key", "_ledger_id", "_view")

    def __init__(self, asking: Callable[[Callable[[sqlite3.Connection, tuple], Any]], Any],
                 projected: Callable[[str], Any], cache: _Cache, ledger_id: str | None, file: tuple[int, int],
                 key: tuple | None = None) -> None:
        self._asking = asking
        self._view = projected
        self._cache = cache
        self._ledger_id = ledger_id
        self._file = file
        self._key = key

    def at(self, key: tuple | None) -> _MapTables:
        """These tables bound to the ledger head `key`, or with None to the head of their first question."""
        return _MapTables(self._asking, self._view, self._cache, self._ledger_id, self._file, key)

    def _ask(self, question: Callable[[sqlite3.Connection, tuple], _T]) -> _T:
        def asked(conn: sqlite3.Connection, now: tuple) -> _T:
            if self._key is None:
                self._key = now
            elif now != self._key:
                raise StaleRead(f"a map lent at ledger head {self._key} was asked at {now}: pin the read "
                                "(EventStore.pinned) or borrow the snapshot again")
            return question(conn, now)
        return self._asking(asked)

    def _hosts(self, conn: sqlite3.Connection, head: tuple) -> list[dict]:
        """Every map host, frozen, as the memo keeps it for the version of the section (`_memo_key`)."""
        key = _memo_key(conn, self._ledger_id, (db.HOSTS,))
        return self._cache.memo("hosts", key, lambda: db.select(conn, db.HOSTS), head=head, file=self._file)

    def hosts(self) -> list[dict]:
        return self._ask(self._hosts)

    def components(self) -> list[dict]:
        return self._ask(lambda conn, _: db.select(conn, "components"))

    def whole(self) -> tuple[list[dict], list[dict]]:
        """Both sections, hosts then components, in one question: one head."""
        return self._ask(lambda conn, head: (self._hosts(conn, head), db.select(conn, "components")))

    def counts(self) -> tuple[int, int]:
        return self._ask(lambda conn, _: (db.count(conn, db.HOSTS), db.count(conn, "components")))

    def _names(self) -> FM.HostNames:
        return self._view(FM.HOST_NAMES)

    def hosts_naming(self, names: frozenset[str], *, lists: bool, limit: int | None) -> list[dict]:
        return self._ask(lambda conn, _: db.by_key(conn, db.HOSTS, self._names().keys(names), lists=lists, limit=limit))

    def named(self, names: frozenset[str]) -> dict[str, list[str]]:
        return self._ask(lambda conn, _: self._names().named(names))

    def components_keyed(self, paths: frozenset[str]) -> list[dict]:
        return self._ask(lambda conn, _: db.by_key(conn, "components", paths))

    def page(self, name: str, offset: int, limit: int) -> list[dict]:
        return self._ask(lambda conn, _: db.select(conn, name, offset=offset, limit=limit))

    def hostnames(self) -> dict[str, list[str]]:
        return self._ask(lambda conn, _: {h: json.loads(names) for h, names in db.narrow(conn, db.HOSTS, ("host", "hostnames"))})

    def hosts_open(self, port: int | None, service: str) -> set[str]:
        return self._ask(lambda conn, _: db.hosts_open(conn, port, service))

    def fact_values(self, what: str, hosts: Collection[str] | None) -> list[tuple[str, str]]:
        return self._ask(lambda conn, _: db.fact_values(conn, what, hosts))

    def kept(self, name: str, of: Hashable, build: Callable[[], _T], reads: frozenset[str] = frozenset({db.HOSTS})) -> _T:
        """What `build` makes for `of` of `reads`, snapshot sections and event kinds, kept under `name` until one of them moves
        or it is asked for another."""
        kinds = sorted(reads - db.SECTIONS.keys())

        def asked(conn: sqlite3.Connection, head: tuple) -> _T:
            seq, _gen, floor = db.changes_head(conn) if kinds else (0, "", 0)
            at = dict.fromkeys(kinds, seq) if floor is None else CH.last(kinds, floor, db.changes_last(conn, (), CH.KIND)) if kinds else {}
            key = *_memo_key(conn, self._ledger_id, reads - {*kinds}), *(at[k] for k in kinds), of
            return self._cache.memo(name, key, build, head=head, file=self._file)
        return self._ask(asked)

    def _placement(self, conn: sqlite3.Connection, head: tuple) -> PL.Placement:
        """The whole map's placement but for the addresses, which the state holds."""
        def build() -> PL.Placement:
            hosts = [_narrow_host(*r) for r in db.narrow(conn, db.HOSTS, _NARROW)]
            return PL.placement(hosts, {}, self._view(FM.HOST_PLACE).routes())
        key = _memo_key(conn, self._ledger_id, (db.HOSTS,))
        return self._cache.memo("placement", key, build, head=head, file=self._file)

    def placement(self, st: Mapping) -> PL.Placement:
        return replace(self._ask(self._placement), own=PL.own(st))

    def placement_around(self, st: Mapping, seeds: frozenset[str], limit: int | None) -> PL.Placement | None:
        return self._ask(lambda conn, _: PL.component(
            st, seeds, _Around(conn, self._names(), self._view(FM.HOST_PLACE)), limit))

    def scanned(self, question: Callable[[Any], _T]) -> _T:
        """`question` of the projection `scanned`: what the scans recorded."""
        return self._ask(lambda _conn, _head: question(self._view(SC.SCANNED)))

    def access(self, question: Callable[[Any], _T]) -> _T:
        """`question` of the projection `access`: what came of the logins and of the uses of credentials."""
        return self._ask(lambda _conn, _head: question(self._view(AC.ACCESS)))

    def footholds(self, question: Callable[[Any], _T]) -> _T:
        """`question` of the projection `footholds`: each place and level a record gave."""
        return self._ask(lambda _conn, _head: question(self._view(FH.FOOTHOLDS)))

    def derived(self, creds: Collection[str]) -> dict[str, str]:
        """Credential -> what it was derived from, up the chains of `creds`."""
        return self._ask(lambda _conn, _head: self._view(DERIVED).links(*creds))


_NARROW = ("host", "hostnames", "scope_item")       # the columns of a map host a placement pass reads (`placement.narrow`)


def _narrow_host(host: str, names: str, si: str | None) -> dict:
    """A map host as a placement pass reads it (`placement.narrow`), from its `_NARROW` columns as stored."""
    return {"host": host, "hostnames": json.loads(names) if names != "[]" else [], "scope_item": si}


class _Around:
    """The lookups of a component (`placement.Around`), asked in the read transaction `conn` runs. A host's
    position is its rowid, which gives the section's order."""
    __slots__ = ("_conn", "_names", "_place")

    def __init__(self, conn: sqlite3.Connection, names: FM.HostNames, place: FM.HostPlace) -> None:
        self._conn, self._names, self._place = conn, names, place

    def keyed(self, keys: Collection[str]) -> list[tuple[int, dict]]:
        return [(pos, _narrow_host(*r)) for pos, *r in db.narrow(self._conn, db.HOSTS, ("rowid", *_NARROW), keys=keys)]

    def naming(self, values: Collection[str]) -> list[tuple[int, dict]]:
        wanted = frozenset(values)
        return [(pos, h) for pos, h in self.keyed(self._names.keys(wanted)) if not wanted.isdisjoint(RW.called(h))]

    def called(self, h: Mapping) -> list[str]:
        return RW.called(h)

    def ends(self, addresses: Collection[str]) -> list[str]:
        return self._place.ends(addresses)


_UNREAD_PROFILES: set[tuple[str, str, str]] = set()   # (name, what its engagements then do, cause) of each one logged


def _profile[P](load: Callable[[str], P], name: str, without: str) -> P | None:
    """The profile `name` that `load` reads, None when it fails for any reason. A profile is read for every
    event, so each cause is logged once, with what its engagements do `without` it."""
    try:
        return load(name)
    except Exception as e:  # noqa: BLE001
        if (key := (name, without, f"{type(e).__name__}: {e}")) not in _UNREAD_PROFILES:
            _UNREAD_PROFILES.add(key)
            log.warning("profile %r not read, so its engagements %s: %s", *key)
        return None


def owner_gates_secrets(owner: str | None) -> bool:
    """Whether the target owner's ledgers gate secrets. It fails closed: a ledger with no owner yet gates, and
    so does an owner whose file is missing or unreadable."""
    from magi.engagement.loader import load_owner  # lazy: the engagement package imports this module
    if owner is None:
        return True
    prof = _profile(load_owner, owner, "gate secrets")
    return True if prof is None else prof.secret_gate


# The words of a text that may be a target's name: what blanks and commas part (a row that is a URL or a repository),
# and in it each host-shaped run, a wildcard's `*.` included.
_WORDS = re.compile(r"[^\s,]+"), re.compile(r"(?:\*\.)?\w[\w.-]*")
# A host's name in normal form (`hostname`), a wildcard's `*.` included, whose last label has the form of a
# top-level domain: a bare token and a URL are none.
_HOST_NAME = re.compile(r"(?:\*\.)?(?:[a-z0-9-]{1,63}\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})")
_HOST_NAME_MAX = 253
# What follows the stem in the name of a target's pod file (`rows.file_stems`), up to that name's end: `-<what>.<suffix>`.
_FILE_REST = re.compile(r"-[\w.-]*\.[a-z][a-z0-9]{0,9}(?![\w-]|\.\w)", re.IGNORECASE)


def _file_stems(text: str) -> set[str]:
    """What may be a target's stem in each pod file's name `text` holds, normalised: every part of it that ends before a
    `-`."""
    out: set[str] = set()
    for word in set(_WORDS[1].findall(text)):
        if "-" in word and _FILE_REST.match(word, word.rindex("-")):
            part = word[:_HOST_NAME_MAX + 1]
            while "-" in part:
                part = part.rpartition("-")[0]
                out.add(hostname(part))
    return out


def _past_names(text: str, names: Collection[str]) -> str:
    """`text` with each of `names` that is a whole word of it or starts the name of a pod file, in any case, blanked to
    `h`s of its length, which the detector goes by in what is glued to it."""
    if not (known := sorted(filter(None, names), key=len, reverse=True)):
        return text
    return re.sub(rf"(?i)(?<![\w.-])(?:{'|'.join(map(re.escape, known))})(?:(?![\w-]|\.\w)|(?={_FILE_REST.pattern}))",
                  lambda name: re.sub(r"\w", "h", name[0]), text)


def strings(val: Any) -> Iterator[str]:
    """Every string in a payload value (`placed`)."""
    return (text for _at, text in placed(val))


def placed(val: Any, at: tuple[str | int, ...] = ()) -> Iterator[tuple[tuple[str | int, ...], str]]:
    """Every string in a payload value, each after its place: `at`, then the keys and list positions (from 1)
    to it. An `artifact` hash, an identifier the ledger joins on, and the keys of objects are left out."""
    if isinstance(val, str):
        yield at, val
    elif isinstance(val, dict):
        for k, v in val.items():
            if k != "artifact":
                yield from placed(v, (*at, k))
    elif isinstance(val, list):
        for n, v in enumerate(val, 1):
            yield from placed(v, (*at, n))


def _where(at: tuple[str | int, ...]) -> str:
    """Where a text of an event stands, as a refusal says it (`facts[2].value`); empty for the whole of a
    field. A key that is no word of prose shows as `…`, since it may hold a secret itself."""
    return "".join(f"[{x}]" if isinstance(x, int) else f".{shown_word(x)}" for x in at).lstrip(".") if len(at) > 1 else ""


class _Snap(NamedTuple):
    """One version of a ledger's snapshot, frozen: its head (`key`), the seq each section was last touched at
    (`versions`, None for a pinned read's own snapshot) and the file it was read from (`_identity`)."""
    st: dict
    mp: dict
    key: tuple | None
    versions: dict[str, int] | None
    file: tuple[int, int] | None


_UNREAD = _Snap(freeze({}), freeze({}), None, None, None)


def _lendable(made: Any) -> Any:
    """`made`, a value the cache lends to every reader. A dict or a list is frozen here; anything else is lent
    as it is, and its builder must let no reader reach a plain container in it."""
    return freeze(made) if type(made) is dict or type(made) is list else made


def _projected(name: str) -> str:
    """The name projection `name`'s value or reference is kept under with the shared cache (`_Cache.memo`)."""
    return f"projection:{name}"


_ABSENT: Any = object()


def _identity(path: Path) -> tuple[int, int]:
    """(device, inode) of the file at `path`: tells the ledger from a copy put in its place, unless the copy
    took the freed inode (`_Cache.follow`)."""
    st = os.stat(path)
    return st.st_dev, st.st_ino


class _Cache:
    """The snapshot of one ledger file and what is derived from it, shared by this process's stores on the
    file. All of it is frozen, and a write swaps its snapshot in whole, so a reader keeps one version."""
    __slots__ = ("__weakref__", "_build_lock", "_building", "_drops", "_memo_lock", "_memos", "lock", "moved", "snap")

    def __init__(self) -> None:
        # Lock order: a store's own lock, `lock`, the build lock, the memo lock. A thread never takes one it
        # does not hold already while it holds a later one.
        self.lock = threading.RLock()                   # a write takes it before its transaction, to the swap
        self.moved = threading.Condition(self.lock)     # notified at each install
        self._build_lock = threading.RLock()            # one memo is built at a time
        self._memo_lock = threading.RLock()             # guards the memos, never held while one is built
        # name -> (file read from, key, value, head it was built at). The file is named because a copy of a
        # ledger keeps its id, seqs and section versions, and then takes events of its own.
        self._memos: dict[str, tuple[tuple[int, int], tuple, Any, tuple]] = {}
        self._building: list[tuple[tuple[int, int], tuple]] = []   # (file, head) of each memo being built
        self._drops = 0             # how many times the memos were dropped: a build the count moved under is not kept
        self.snap = _UNREAD

    def install(self, st: dict, mp: dict, key: tuple, versions: dict[str, int], file: tuple[int, int]) -> None:
        """Make `st` and `mp`, frozen, the snapshot at `key`, and wake who waits for the head to move. Hold
        `lock`. The earlier dicts are not written, and readers that hold them keep them."""
        self.snap = _Snap(freeze(st), freeze(mp), key, versions, file)
        self.moved.notify_all()

    def drop(self) -> None:
        """Forget the snapshot and every memo: they are of another file, or of the ledger before a rewind or a
        rebuild. A memo being built now will not be kept. Hold `lock`."""
        self.snap = _UNREAD
        with self._memo_lock:
            self._memos.clear()
            self._drops += 1

    def follow(self, file: tuple[int, int], head: Callable[[], tuple]) -> None:
        """Check the cache as a store opens `file`, whose latest head `head()` reads, waiting for no build. A
        cached head past or beside it means a rewound ledger or a copy on the freed inode: all is dropped."""
        with self.lock, self._memo_lock:
            now = head()        # read under both locks: nothing of a later head is kept before the check
            heads = [at for of, _, _, at in self._memos.values() if of == file]
            heads += [at for of, at in self._building if of == file]
            if self.snap.key is not None and self.snap.file == file:
                heads.append(self.snap.key)
            if any(at != now and not _later(now, at) for at in heads):
                self.drop()

    def memo(self, name: str, key: tuple, build: Callable[[], _T], *, head: tuple, file: tuple[int, int]) -> _T:
        """What `build` made of ledger file `file` at `key`, kept under `name` until asked at another key or
        file, and lent as `_lendable` says. Take a snapshot `build` needs before, not under the build lock."""
        with self._build_lock:
            with self._memo_lock:
                held = self._memos.get(name)
                if held is not None and held[0] == file and held[1] == key:
                    return held[2]
                building, drops = (file, head), self._drops
                self._building.append(building)
            try:
                made: Any = _lendable(build())
            except BaseException:
                with self._memo_lock:
                    self._building.remove(building)
                raise
            with self._memo_lock:
                self._building.remove(building)
                held = self._memos.get(name)
                # not kept when the cache was dropped meanwhile, or by a pin behind the kept value's head
                if self._drops == drops and (held is None or held[0] != file or held[3][0] != head[0]
                                             or not _later(held[3], head)):
                    self._memos[name] = (file, key, made, head)
            return made

    def peek(self, name: str, key: tuple, file: tuple[int, int]) -> Any:
        """What `memo` keeps under `name` for ledger file `file` at `key`, `_ABSENT` when it keeps none there."""
        with self._memo_lock:
            held = self._memos.get(name)
            return held[2] if held is not None and held[0] == file and held[1] == key else _ABSENT

    def put(self, name: str, key: tuple, value: Any, head: tuple, file: tuple[int, int]) -> None:
        """Keep `value`, which a write made at `head`, as `memo` keeps what it builds. Hold `lock`, so that
        `head` is the file's latest. The value is lendable already (`projection.advanced`)."""
        with self._memo_lock:
            self._memos[name] = (file, key, value, head)


def _kept(ledger_id: str | None, gen: str, versions: Mapping[str, int], sections: Collection[str]) -> tuple:
    """`_memo_key` of `sections` from the generation and the section versions a write holds, asking the ledger
    nothing."""
    return (ledger_id, gen, *(versions.get(n, 0) for n in sorted(sections)))


def _memo_key(conn: sqlite3.Connection, ledger_id: str | None, sections: Collection[str] | None) -> tuple:
    """The key of data derived from the ledger as `conn`'s transaction holds it: the versions of `sections`,
    which an event that touches none of them leaves as they were, or with None the head."""
    return (ledger_id, *(db.state_key(conn) if sections is None else db.section_key(conn, sections)))


# A cache lives as long as a store holds it. `keep` leaves it in `_KEPT` for the next open: the KEPT_LEDGERS
# last opened, within KEPT_BYTES of their files, oldest dropped first, the last kept at any size.
KEPT_LEDGERS = 8
KEPT_BYTES = 256 * 1024 * 1024
_CACHES: weakref.WeakValueDictionary[Path, _Cache] = weakref.WeakValueDictionary()
_KEPT: OrderedDict[Path, tuple[_Cache, int]] = OrderedDict()   # path -> (its cache, its file's size)
_CACHES_LOCK = threading.Lock()


def _shared_cache(path: Path, keep: bool) -> _Cache:
    size = path.stat().st_size if keep else 0
    with _CACHES_LOCK:
        c = _CACHES.get(path)
        if c is None:
            c = _CACHES[path] = _Cache()
        if keep:
            _KEPT[path] = (c, size)
            _KEPT.move_to_end(path)
            held = sum(n for _c, n in _KEPT.values())
            while len(_KEPT) > 1 and (len(_KEPT) > KEPT_LEDGERS or held > KEPT_BYTES):
                _path, (_c, n) = _KEPT.popitem(last=False)
                held -= n
        return c


def _later(new: tuple, old: tuple) -> bool:
    """Whether ledger key `new` (ledger id, last event seq, snapshot generation) follows `old`: a later event or a later
    generation of the same ledger, or another ledger (the file was made anew)."""
    if new[0] != old[0]:
        return True
    return (int(new[2] or 0), new[1]) > (int(old[2] or 0), old[1])


class _Txn:
    """A read transaction of a store, with what was asked in it once: the head (`at`), the snapshot (`lent`)
    and the table projections held there (`held`). `asked`: a reader's question runs on it now."""
    __slots__ = ("asked", "at", "conn", "held", "lent", "owner")

    def __init__(self, conn: sqlite3.Connection) -> None:
        self.conn = conn
        # The id of the thread that runs the store's own transaction, set before it begins and cleared after
        # it ends: a thread that reads it without the store's lock finds its own id only while it runs it.
        self.owner: int | None = None
        self.at: tuple | None = None
        self.lent: _Snap | None = None
        self.held: frozenset[str] | None = None
        self.asked = False


READERS_KEPT = 4    # the read-only connections a writable store keeps open between pinned reads (`EventStore.pinned`)


class _Conn(sqlite3.Connection):
    """A connection that closes, as a read transaction ends, every cursor opened in it: a statement not run to
    its end would hold that transaction's head past the COMMIT, and the next read would see the old head."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        # those of `cursor` and `execute`: `executemany` and `executescript` leave no statement active
        self.cursors: weakref.WeakSet[sqlite3.Cursor] = weakref.WeakSet()

    def cursor(self, factory: Any = sqlite3.Cursor) -> Any:  # pyright: ignore[reportIncompatibleMethodOverride]
        cur = super().cursor(factory)
        self.cursors.add(cur)
        return cur

    def execute(self, sql: str, parameters: Any = (), /) -> sqlite3.Cursor:
        return self.cursor().execute(sql, parameters)

    def begin(self) -> None:
        """Begin a read transaction: the cursors `end` closes are those opened from here."""
        self.cursors.clear()
        self.execute("BEGIN")

    def end(self) -> None:
        """Close the cursors opened since `begin`, then end the transaction."""
        for cur in list(self.cursors):
            cur.close()
        self.cursors.clear()
        self.execute("COMMIT")


class _Conns:
    """The connections of a store: its own (`writer`) and the read-only ones of its pinned reads. `writer`
    closes last: only a connection that can write removes the `-wal` and `-shm` files as the last closes."""
    __slots__ = ("closed", "idle", "lock", "out", "shut", "shutting", "stranded", "writer")

    def __init__(self, writer: sqlite3.Connection) -> None:
        self.writer = writer
        self.idle: list[_Conn] = []        # readers no pin holds
        self.out = 0                       # how many pins run
        self.shutting = 0                  # how many readers are being closed
        self.stranded: list[_Conn] = []    # readers an interrupted close left open: the next close to end closes them
        self.closed = False
        self.shut = False           # `writer` closed, or claimed by the close that closes it
        self.lock = threading.Lock()

    def take(self) -> _Conn | None:
        """Count a pin in and hand it a kept connection, or None: it opens its own. Call `give` after it
        whatever happens. A closed store raises `sqlite3.ProgrammingError`, and counts nothing."""
        with self.lock:
            if self.closed:
                raise sqlite3.ProgrammingError("Cannot operate on a closed database.")
            self.out += 1
            return self.idle.pop() if self.idle else None

    def give(self, conn: _Conn | None, sound: bool) -> None:
        """Count a pin out. Its connection (None: it opened none) is kept for the next pin when its
        transaction ended as it should (`sound`), the store is open and there is room, else closed."""
        with self.lock:
            self.out -= 1
            if conn is not None and sound and not self.closed and len(self.idle) < READERS_KEPT:
                self.idle.append(conn)
                return
            closing, self.stranded = self.stranded, []
            if conn is not None:
                closing.append(conn)
            self.shutting += len(closing)
        self._shut(closing)

    def close(self) -> None:
        """Close every connection no pin holds. While a pin runs `writer` stays open, and the last pin closes
        it."""
        with self.lock:
            self.closed = True
            closing, self.idle, self.stranded = [*self.idle, *self.stranded], [], []
            self.shutting += len(closing)
        self._shut(closing)

    def _shut(self, readers: list[_Conn]) -> None:
        """Close `readers`, then `writer` when the store is closed and no reader is left: the close that ends
        last claims it under `lock`, once. An interrupted close leaves what it did not close in `stranded`."""
        done = 0
        try:
            for conn in readers:
                conn.close()
                done += 1
        finally:
            with self.lock:
                self.shutting -= len(readers)
                self.stranded += readers[done:]
                last = self.closed and not self.out and not self.shutting and not self.stranded and not self.shut
                self.shut = self.shut or last
            if last:
                self.writer.close()


class Glance(NamedTuple):
    """What a sweep across engagements asks of each ledger: its head, its pair and its open gates."""
    head: tuple[str | None, int, str]
    pair: Pair | None
    gates: list[dict[str, Any]]


class Leased(NamedTuple):
    """The ledger state and its lease index at one head (`at`, bound to the ledger file). The index holds
    positions in this state's `cred_approvals`, so it answers for this state alone."""
    st: dict
    ix: LS.Index
    at: CH.Cursor


@contextmanager
def _now(lock: threading.RLock) -> Iterator[None]:
    """`lock` held for the block when no other thread holds it now, else `sqlite3.OperationalError`: the write that
    waits for no other writer (`EventStore.apply_many`'s `wait`)."""
    if not lock.acquire(blocking=False):
        raise sqlite3.OperationalError("database is locked: another write of this process holds the ledger")
    try:
        yield
    finally:
        lock.release()


_SCALARS = ("engagement", "control")      # the sections no fold declares: a change is found by comparing


def _scalars(st: Mapping[str, Any]) -> dict[str, dict]:
    """The scalar sections of `st` copied before a fold, for what it publishes after it (`_published`)."""
    return {name: dict(st[name]) for name in _SCALARS}


def _published(kind: str, touched: Mapping[str, Collection[Any] | None], was: Mapping[str, dict],
               st: Mapping[str, Any]) -> list[CH.Pair]:
    """What an event of `kind` publishes to the change feed, in a write and in a replay. `touched` is read
    before its fold, `was` holds the scalar sections before it and `st` is the state it left."""
    return CH.published(kind, touched, [name for name in _SCALARS if st[name] != was[name]])


def _detach(value: Any) -> Any:
    """A plain deep copy of a row, for a write to change in place of the frozen one the cached snapshot
    shares."""
    return pickle.loads(pickle.dumps(value, pickle.HIGHEST_PROTOCOL))

class _Fork:
    """The (state, map) one write folds onto: new dicts that share every untouched section with the cached
    ones. A section and its touched rows are copied before they are written: the cache's never change."""
    __slots__ = ("mp", "own", "st")

    def __init__(self, st: Mapping[str, Any], mp: Mapping[str, Any]) -> None:
        self.st, self.mp = dict(st), dict(mp)
        self.own: set[int] = set()      # the id of each container copied here, which the write may change
        for name in _SCALARS:
            self.st[name] = dict(st[name])

    def section(self, doc: dict, name: str) -> list[dict] | None:
        """The list of section `name` in `doc` (the state or the map) as the write's own, a copy that replaces
        the cached one there. None when `doc` holds no such section."""
        rows = doc.get(name)
        if rows is None or id(rows) in self.own:
            return rows
        doc[name] = rows = list(rows)
        self.own.add(id(rows))
        return rows

    def detached(self, row: dict) -> dict:
        """`row` as the write's own: itself when it is, else a deep copy of it."""
        if id(row) in self.own:
            return row
        row = _detach(row)
        self.own.add(id(row))
        return row

    def touch(self, name: str, keys: Collection[Any] | None) -> None:
        """Make section `name` and the rows `keys` name (None: every one) the write's own, before the fold
        that declares them. An observation section holds only rows the write loaded, its own already."""
        if name == db.GATES:
            gates = self.st["gates"]
            if id(gates["open"]) not in self.own:
                self.st["gates"] = gates = {**gates, "open": list(gates["open"])}
                self.own.add(id(gates["open"]))
            rows: list[dict] | None = gates["open"]
        elif name in db.OBSERVED:
            return
        else:
            rows = self.section(self.mp if db.SECTIONS[name].in_map else self.st, name)
        if rows is None or (keys is not None and not keys):
            return
        s = db.spec(name)
        for i, r in enumerate(rows):
            if keys is None or s.named(i, r) in keys:
                rows[i] = self.detached(r)

    def finish(self, loaded: Collection[str]) -> None:
        """Drop the observation rows the write loaded and the instances it loaded into the findings `loaded`:
        the cached snapshot holds none."""
        for name in db.OBSERVED:
            (self.mp if db.SECTIONS[name].in_map else self.st).pop(name, None)
        for f in self.st["findings"]:
            if f["id"] in loaded and db.INSTANCES in f:
                del f[db.INSTANCES]


def _unobserved(st: dict, mp: dict) -> None:
    """Drop from the dicts of a replay the observation rows (`db.OBSERVED`) and the instances its findings carry
    (`db.INSTANCES`): the cached snapshot holds none."""
    for name in db.OBSERVED:
        (mp if db.SECTIONS[name].in_map else st).pop(name, None)
    for f in st.get("findings", ()):
        f.pop(db.INSTANCES, None)


def _before(st: dict, mp: dict, touched: Mapping[str, Collection[Any] | None],
            moving: Iterable[PR.Projection]) -> dict[str, dict[Any, dict]]:
    """The touched rows before the fold, in the sections a moved projection wants them of (`Delta.before`). A
    frozen row is lent as it is; one the write owns is copied, since the fold writes into it."""
    names = {n for p in moving for n in p.before} & touched.keys()
    return {n: {k: r if type(r) is FrozenDict else _detach(r) for k, r in PR.keyed(st, mp, n, touched[n]).items()}
            for n in names}


def _after(st: dict, mp: dict, touched: Mapping[str, Collection[Any] | None],
           moving: Iterable[PR.Projection]) -> dict[str, dict[Any, dict]]:
    """The touched rows as the fold left them, in the sections a moved projection reads
    (`projection.Delta.after`)."""
    names = {n for p in moving for n in p.reads} & touched.keys()
    return {n: PR.keyed(st, mp, n, touched[n]) for n in names}


def _advance(conn: sqlite3.Connection, moving: Iterable[PR.Projection], delta: PR.Delta, values: _Values) -> None:
    """Advance each projection `delta`'s event moves, in order: a table one on `conn`, in the event's transaction, a
    memory one in `values`, the write's own."""
    for p in moving:
        if isinstance(p, PR.Table):
            p.update(conn, delta)
        else:
            values[p.name] = PR.advanced(p, values[p.name], delta)


def _on(conn: sqlite3.Connection) -> Callable[[str], Any]:
    """The view of a table projection, by name, asked on `conn` as it stands. In a write it is right only
    after `projection.repair`."""
    def view(name: str) -> Any:
        p = PR.PROJECTIONS[name]
        assert isinstance(p, PR.Table)              # declared by `PR.table`
        return p.view(lambda question: question(conn))
    return view


class _Values(dict[str, Any]):
    """The memory projections of one write, by name, each as the last of its events that moved it left it. One that none
    moved yet stands as at the head the write starts from, where `start` reads it the first time it is wanted."""

    def __init__(self, start: Callable[[PR.Memory], Any]) -> None:
        super().__init__()
        self.start = start

    def __missing__(self, name: str) -> Any:
        p = PR.PROJECTIONS[name]
        assert isinstance(p, PR.Memory)             # a table one is asked by its view (`_batched`)
        value = self[name] = self.start(p)
        return value


def _batched(conn: sqlite3.Connection, values: _Values) -> Callable[[str], Any]:
    """What a write's admission asks a projection by name: a memory one's value as the events before it in the
    write left it (`values`), else the view of a table one on `conn`."""
    view = _on(conn)
    return lambda name: values[name] if isinstance(PR.PROJECTIONS[name], PR.Memory) else view(name)


def _over(st: Mapping, mp: Mapping, views: Callable[[str], Any]) -> Callable[[str], Any]:
    """What an admission outside a write asks a projection by name: a memory one built from the caller's
    snapshot, which may be of another head than the kept value, else the view of a table one."""
    def view(name: str) -> Any:
        p = PR.PROJECTIONS[name]
        return PR.built(p, st, mp) if isinstance(p, PR.Memory) else views(name)
    return view


class Grant:
    """The token a write carries to be admitted a control kind. It lives in the process that holds the
    coordinator's lock, is good on every store of that process on the ledger's file, and is never recorded."""
    __slots__ = ()


_GRANTS: dict[Any, Grant] = {}      # the grant in force per ledger file (`EventStore.grant`), in this process


class Written(NamedTuple):
    """What a write did: the delta and the position of each event it applied (the delta of what an event
    brought is joined to its own), and the events it returned unapplied, to be decided again."""
    deltas: list[str]
    positions: list[int]
    returned: list[Any]
    # the head a decider goes on from: the one this write left, or the one it decided at when others wrote
    # since
    at: CH.Cursor | tuple[str | None, int, str] | None = None


def _rows(ch: CH.Changes) -> dict[str, set[Any] | None] | None:
    """The rows the span of answer `ch` wrote: per section its keys, or None for the whole of it; None for
    every row, where the feed cannot answer for the span."""
    return None if ch.whole else {name: None if keys is None else set(keys) for name, keys in ch.parts.items()}


def _stale(moved: dict[str, set[Any] | None], touched: list[Mapping[str, Collection[Any] | None]]) -> bool:
    """Whether a decision whose events touch rows `touched` meets rows `moved`. If so its rows join `moved`:
    the decisions after it were taken with it applied."""
    if not any(name in moved and (keys is None or (rows := moved[name]) is None or not rows.isdisjoint(keys))
               for each in touched for name, keys in each.items()):
        return False
    for each in touched:
        for name, keys in each.items():
            rows = moved.get(name, set())
            moved[name] = None if keys is None or rows is None else rows | set(keys)
    return True


class EventStore:
    def __init__(self, engagement_dir: str | Path, *, create: bool = False, readonly: bool = False, keep: bool = False):
        if create and readonly:
            raise ValueError("a read-only EventStore cannot create a ledger")
        self.dir = Path(engagement_dir).resolve()
        self.path = self.dir / DB_NAME
        self.readonly = readonly
        if not self.path.exists() and not create:
            raise FileNotFoundError(f"no {DB_NAME} in {self.dir} (create=True to start one)")
        self._lock = threading.RLock()
        if readonly:
            self._conn = self._connect(readonly=True)
            db.check_version(self._conn)
        else:
            self.dir.mkdir(parents=True, exist_ok=True)
            self._conn = self._connect(readonly=False)
            db.init_schema(self._conn, self._project)
        self._ledger_id = db.meta(self._conn, "ledger_id")
        self._file = _identity(self.path)   # the file the connection opened: the cache's it reads (`_Cache.follow`)
        self._cache = _shared_cache(self.path, keep)
        self._cache.follow(self._file, lambda: self._key(self._conn))
        self._keep = keep
        self._main = _Txn(self._conn)       # the read transaction on the store's own connection (`_read`), under `_lock`
        self._pins = threading.local()      # `.txn`: the pinned read its thread is in, on a connection of its own
        self._conns = _Conns(self._conn)
        # closes the connections as the store is closed or collected unclosed: it holds them, not the store
        self._closing = weakref.finalize(self, _Conns.close, self._conns)
        self.runs = Runs(self._conn, self._lock, self._writing, self._use)
        self.log = Log(self._use)
        # the instances a write loads for its event (`_hydrate`): read in the write's own transaction
        self._write_instances = IN.Instances(lambda read: read(self._conn), _on(self._conn))
        self._tables = _MapTables(self._asking, self.projected, self._cache, self._ledger_id, self._file)

    def close(self) -> None:
        """Close the store: it pins and writes nothing any more. A pin that still runs ends as it would, and
        the store's own connection closes after the last one."""
        self._closing()
        if not self._keep:
            self._cache = _Cache()      # release the shared cache: the next open of this ledger reads the tables
            self._tables = _MapTables(self._asking, self.projected, self._cache, self._ledger_id, self._file)

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def _writable(self) -> None:
        if self.readonly:
            raise Refused(f"{self.path} is open read-only")

    def _pin(self) -> _Txn | None:
        """The pinned read this thread runs on a connection of its own (on a writable store), None for
        none."""
        return getattr(self._pins, "txn", None)

    def _in_read(self) -> bool:
        """Whether this thread is inside a read transaction of this store, pinned or on the store's
        connection."""
        return self._pin() is not None or self._main.owner == threading.get_ident()

    @contextmanager
    def _use(self) -> Iterator[sqlite3.Connection]:
        """The connection this thread reads the ledger on: its pinned read's, else the store's under the
        store's lock, where a statement is a transaction of its own unless one is open."""
        pin = self._pin()
        if pin is not None:
            yield pin.conn
        else:
            with self._lock:
                yield self._conn

    @contextmanager
    def _read(self) -> Iterator[_Txn]:
        """One read transaction: all read on its connection is of one committed state. It is the thread's open
        one (a pinned read, an outer block), else one on the store's connection under its lock."""
        pin = self._pin()
        if pin is not None:
            yield pin
            return
        with self._lock:
            txn = self._main
            if txn.owner is not None:           # under the lock: this thread's own, an outer block's
                yield txn
                return
            txn.owner = threading.get_ident()
            try:
                self._conn.begin()
                try:
                    yield txn
                finally:
                    self._conn.end()
            finally:
                txn.owner = txn.at = txn.lent = txn.held = None

    def _head(self, txn: _Txn) -> tuple:
        """The head of the ledger in `txn`, asked once: no other connection's write moves it there."""
        if txn.at is None:
            txn.at = self._key(txn.conn)
        return txn.at

    def _connect(self, *, readonly: bool) -> _Conn:
        conn = db.connect(self.path, readonly=readonly, factory=_Conn)
        assert isinstance(conn, _Conn)
        return conn

    def _reader(self) -> _Conn:
        """A read-only connection for one pinned read, to give back with `_Conns.give`. Raises
        `sqlite3.DatabaseError` when the file at the path is no longer the one this store opened."""
        conns = self._conns
        conn = conns.take()
        try:
            if conn is None:
                conn = self._connect(readonly=True)
            if _identity(self.path) != self._file or db.meta(conn, "ledger_id") != self._ledger_id:
                raise sqlite3.DatabaseError(f"{self.path} is not the file of ledger {self._ledger_id} this store "
                                            "opened: the file was replaced under it — open the store again")
        except BaseException:
            conns.give(conn, sound=False)
            raise
        return conn

    def wait_head(self, after: int, timeout: float) -> int:
        """The position the shared cache is at, once it is past `after` or `timeout` seconds passed. Another
        process's write moves it only once a read of this process brings the cache there."""
        c = self._cache

        def head() -> int:
            return 0 if c.snap.key is None else int(c.snap.key[1])
        with c.lock:
            c.moved.wait_for(lambda: head() > after, max(0.0, timeout))
            return head()

    @contextmanager
    def pinned(self) -> Iterator[CH.Cursor]:
        """One read transaction for the block, yielding its head: everything this thread reads of the ledger
        inside is of that version. The block writes nothing (`_writing`); a cursor it lets out is closed."""
        # A read-only store pins its one connection, under its own lock. A writable one pins a connection of
        # its own and holds no lock: writers go on meanwhile, but the WAL is not checkpointed past this head.
        if self.readonly or self._in_read():
            with self._read() as txn:
                yield self._cursor(self._head(txn))
            return
        conn, sound = self._reader(), False
        try:
            conn.begin()
            self._pins.txn = txn = _Txn(conn)
            try:
                yield self._cursor(self._head(txn))
            finally:
                self._pins.txn = None
                conn.end()
                sound = True
        finally:
            self._conns.give(conn, sound)

    def _cursor(self, key: tuple) -> CH.Cursor:
        return CH.Cursor(key, self._file)

    def head(self) -> CH.Cursor:
        """The ledger's `changes.Cursor`, whose key changes with every event and rebuild."""
        with self._use() as conn:
            return self._cursor(self._key(conn))

    def glance(self) -> Glance:
        """The ledger's head, pair and open gates, read from their tables alone, so that no snapshot is
        read."""
        with self._read() as txn:
            return Glance(self._head(txn), db.pair(txn.conn), db.open_gates(txn.conn))

    def _key(self, conn: sqlite3.Connection) -> tuple:
        return (self._ledger_id, *db.state_key(conn))

    def _lent(self, txn: _Txn) -> _Snap:
        """The snapshot at the head of `txn`, the same one for all of it: the shared cache's, brought up to
        that head when it is behind, or one of its own when the cache moved past it."""
        if txn.lent is not None:
            return txn.lent
        key, c = self._head(txn), self._cache
        snap = c.snap           # without the cache's lock: it is swapped in whole, and no read waits
        if snap.key == key and snap.file == self._file:
            txn.lent = snap
            return snap
        with c.lock:
            at = c.snap
            if at.key is None or at.file != self._file or at.key == key or _later(key, at.key):
                txn.lent = snap = self._fresh(txn.conn, key)
                return snap
        st, mp = db.snapshot(txn.conn)          # outside the cache's lock, and the cache keeps its later one
        txn.lent = snap = _Snap(freeze(st), freeze(mp), key, None, self._file)
        return snap

    def _fresh(self, conn: sqlite3.Connection, key: tuple) -> _Snap:
        """The shared cache's snapshot brought up to `key`, the head in `conn`'s transaction. Within a
        generation only the sections touched since are read again. Hold the cache's lock."""
        c = self._cache
        held = c.snap
        if held.key == key and held.file == self._file:
            return held
        # another file, or this one rewound behind the cache: no key or version it holds says what the ledger
        # holds now
        if held.key is not None and (held.file != self._file or not _later(key, held.key)):
            c.drop()
            held = c.snap
        versions = db.section_versions(conn)
        if (held.versions is not None and held.key is not None
                and held.key[0] == key[0] and held.key[2] == key[2]):
            st, mp = self._advanced(conn, held, {n for n, seq in versions.items() if seq > held.versions.get(n, 0)})
        else:
            st, mp = db.snapshot(conn)
        c.install(st, mp, key, versions, self._file)
        return c.snap

    @staticmethod
    def _advanced(conn: sqlite3.Connection, held: _Snap, moved: AbstractSet[str]) -> tuple[dict, dict]:
        """The cached (state, map) brought up to the tables, in new dicts: the `moved` sections are read
        again, and the scalar ones always, for they have no version. The others are shared."""
        new_st, new_mp = db.snapshot(conn, sections=moved)
        st, mp = dict(held.st), dict(held.mp)
        for name in ("engagement", "control", "last_seq"):
            st[name] = new_st[name]
        if db.GATES in moved:
            st[db.GATES] = new_st[db.GATES]
        for name in moved - db.OBSERVED - {db.GATES}:
            doc, new = (mp, new_mp) if db.SECTIONS[name].in_map else (st, new_st)
            if name in new:
                doc[name] = new[name]
            else:
                doc.pop(name, None)
        return st, mp

    # ---------------------------------------------------------------- reads

    @property
    def ledger_id(self) -> str | None:
        """The id the ledger was given when it was made: opens and rebuilds keep it, and so does a copy of the
        file. A ledger made anew under the engagement's name has another."""
        return self._ledger_id

    def snapshot(self) -> tuple[dict, RW.MapView]:
        """The folded (state, map), lent frozen: they keep their version however the ledger moves on. The map
        asks its tables at this head alone, else `StaleRead`: ask it inside `borrowed`."""
        with self._read() as txn:
            snap = self._lent(txn)
            return snap.st, RW.MapView(snap.mp, self._tables.at(snap.key))

    @contextmanager
    def borrowed(self) -> Iterator[tuple[dict, RW.MapView]]:
        """`snapshot()` inside `pinned()`: the state and every question the map is asked in the block are of
        one head."""
        with self.pinned():
            yield self.snapshot()

    def read(self, fn: Callable[[dict, RW.MapView], _T]) -> _T:
        """`fn(state, map)` of the snapshot, `borrowed` for the call: `fn` writes nothing."""
        with self.borrowed() as (st, mp):
            return fn(st, mp)

    @property
    def state(self) -> dict:
        """The folded state, lent read-only (`snapshot`)."""
        with self._read() as txn:
            return self._lent(txn).st

    @property
    def map(self) -> RW.MapView:
        """The folded map, lent alone. Its first question binds it to the head then, and a later one after the
        ledger moved on raises `StaleRead`: a read that asks several takes `borrowed`."""
        with self._read() as txn:
            return RW.MapView(self._lent(txn).mp, self._tables.at(None))

    def evidence(self, si: str | None = None, sections: AbstractSet[str] | None = None, *,
                 keys: Mapping[str, Collection[str]] | None = None) -> progress.Evidence:
        """`progress.evidence` of the ledger, or of target `si` or `sections` alone. `keys` (per section, the
        rows a record names) limits the inventory, the map and the rights, by host, to those rows."""
        with self._read() as txn:
            snap, conn = self._lent(txn), txn.conn
            st, mp = snap.st, snap.mp
            if sections is None or IV.SECTION in sections:
                rows = (db.by_key(conn, IV.SECTION, keys.get(IV.SECTION, ())) if keys is not None
                        else IV.recorded_by(conn, None if si is None else RW.names_of(si)))
                st = {**st, IV.SECTION: rows}
            if sections is None or "findings" in sections:
                st = {**st, progress.RECORDS: self.instances.ids(si)}
            if sections is None or AC.ACCESS in sections:
                view = RW.MapView(mp, self._tables.at(snap.key))
                rights = [AC.held(st, view, si)] if keys is None else AC.held_at(st, view, keys.get(AC.ACCESS, ())).values()
                st = {**st, progress.RIGHTS: [r for of in rights for r in of]}
            if keys is not None:
                named = self.projected(FM.HOST_NAMES).keys({hostname(k) for k in keys.get(db.HOSTS, ())})
                mp = {**mp, db.HOSTS: db.by_key(conn, db.HOSTS, named),
                      "components": db.by_key(conn, "components", keys.get("components", ()))}
            else:
                mp = RW.MapView(mp, self._tables.at(snap.key))     # inside this read transaction
            return progress.evidence(st, mp, si, sections)

    def memo(self, name: str, build: Callable[[PR.Ask, tuple], _T], *,
             sections: Collection[str] | None = None) -> _T:
        """What `build(reading, key)` made of the ledger, kept until the head moves, or one of `sections`, the
        only ones `build` may then read; a `name` always goes with the same ones (`_Cache.memo`)."""
        with self._read() as txn:
            key = _memo_key(txn.conn, self._ledger_id, sections)
            return self._cache.memo(name, key, lambda: build(self._reading, key), head=self._head(txn),
                                    file=self._file)

    def projected(self, name: str) -> Any:
        """What projection `name` holds at the ledger's head: a memory one's value, frozen, or a table one's
        view, which raises `StaleRead` once the ledger moved on: ask it inside a pin or by `ask`."""
        p = PR.PROJECTIONS[name]
        with self._read() as txn:
            head = self._head(txn)
            if isinstance(p, PR.Memory):
                return self._memory(p, txn, _memo_key(txn.conn, self._ledger_id, p.reads))
        return p.view(self._asker(p, head))

    def ask(self, name: str, question: Callable[[Any], _T]) -> _T:
        """`question` of what projection `name` holds, the view lent and asked in one read transaction, so
        that no write of another thread falls between the two."""
        with self._read():
            return question(self.projected(name))

    def _memory(self, p: PR.Memory, txn: _Txn, key: tuple) -> Any:
        """Memory projection `p`'s value at the head of `txn`: the one the shared cache keeps under `key`,
        else built from the snapshot lent in `txn` and kept."""
        snap = self._lent(txn)          # before the build lock, under which the cache's lock is never taken
        return self._cache.memo(_projected(p.name), key, lambda: PR.built(p, snap.st, snap.mp), head=self._head(txn),
                                file=self._file)

    def leased(self, handed: Leased | None = None) -> Leased:
        """The ledger state and its lease index at one head. A pair taken earlier (`handed`) is given back
        only at its own head and file, else `StaleRead`: no other head's credentials decide anything."""
        p = PR.PROJECTIONS[LS.INDEX]
        assert isinstance(p, PR.Memory)             # declared by `PR.memory` (`fold/leases.py`)
        with self._read() as txn:
            head = self._head(txn)
            if handed is not None:
                if handed.at != head or handed.at.file != self._file:
                    raise StaleRead(f"a lease pair of ledger head {handed.at} in file {handed.at.file} was handed to a "
                                    f"read at head {head} in file {self._file}: take the pair in the pin of the read "
                                    "that decides by it")
                return handed
            snap, held = self._lent(txn), db.section_key(txn.conn, p.reads)
            if snap.versions is not None and held[1:] != tuple(snap.versions.get(n, 0) for n in sorted(p.reads)):
                raise StaleRead(f"the snapshot lent at ledger head {head} was installed at another version of "
                                f"{sorted(p.reads)} than the ledger holds there: no lease index answers for it")
            return Leased(snap.st, self._memory(p, txn, (self._ledger_id, *held)), self._cursor(head))

    @contextmanager
    def _asked(self, txn: _Txn) -> Iterator[sqlite3.Connection]:
        """`txn`'s connection for one question of a reader, which can only read: a pinned read's and a
        read-only store's are opened so, and the store's own refuses the rest (`projection.reads_alone`)."""
        conn = txn.conn
        if self.readonly or txn is not self._main or txn.asked:
            yield conn
            return
        txn.asked = True
        conn.set_authorizer(PR.reads_alone)     # expires prepared statements: earlier ones are refused too
        try:
            yield conn
        finally:
            conn.set_authorizer(None)
            txn.asked = False

    def _asker(self, p: PR.Table, key: tuple) -> PR.Ask:
        """How a view of `p` lent at ledger head `key` asks a question: at that head or `StaleRead`, of the
        ledger's tables when it holds `p` there, else of `p`'s reference."""
        def ask(question: Callable[[sqlite3.Connection], _T]) -> _T:
            with self._read() as txn:
                now, conn = self._head(txn), txn.conn
                if now != key:
                    raise StaleRead(f"a view of projection {p.name} lent at ledger head {key} was asked at {now}: pin "
                                    "the read (EventStore.pinned) or ask the store again")
                if p.name in self._held(txn):
                    with self._asked(txn) as asked:
                        return question(asked)
                ref = self._cache.memo(_projected(p.name), now, lambda: self._reference(conn, p), head=now,
                                       file=self._file)
                return ref.ask(question)
        return ask

    def _reference(self, conn: sqlite3.Connection, p: PR.Table) -> PR.Reference:
        """`p`'s reference at the head of the read transaction `conn` runs, over the ledger's tables."""
        return PR.reference(conn, p)

    def _held(self, txn: _Txn) -> frozenset[str]:
        """The table projections the ledger holds at the head of `txn` (`projection.held`), asked once."""
        if txn.held is None:
            txn.held = PR.held(txn.conn, self._head(txn)[1:])
        return txn.held

    def changes(self, since: CH.Cursor | tuple[str | None, int, str] | None = None) -> CH.Changes:
        """What the ledger's events touched after cursor `since`, by the change feed in the caller's read
        transaction. `whole` where the feed cannot answer (`_feed`): the reader reads everything once."""
        with self._read() as txn:
            seq, gen, floor = db.changes_head(txn.conn)
            if txn.at is None:
                txn.at = (self._ledger_id, seq, gen)
            return self._feed(txn.conn, txn.at, floor, since)

    def _feed(self, conn: sqlite3.Connection, head: tuple, floor: int | None,
              since: CH.Cursor | tuple[str | None, int, str] | None) -> CH.Changes:
        """`changes(since)` on `conn` at `head`. The feed cannot answer when it does not cover the head (no
        `floor`), nor for a cursor of another ledger, file or generation, or outside floor and head."""
        at = self._cursor(head)
        if (since is None or floor is None or since[0] != at[0] or since[2] != at[2]
                or getattr(since, "file", None) not in (None, self._file) or not floor <= since[1] <= at[1]):
            return CH.Changes(at, whole=True)
        return CH.answered(at, since[1], db.changes_since(conn, since[1]) if since[1] < at[1] else ())

    def positions(self, names: Collection[str]) -> dict[str, int]:
        """The position each of `names` (`changes.names`) was last touched at, or the head's where the feed
        does not cover it. In one file and generation, a position that stands says nothing moved there."""
        with self._read() as txn:
            seq, _gen, floor = db.changes_head(txn.conn)
            if floor is None:
                return dict.fromkeys(names, seq)
            return CH.last(names, floor, db.changes_last(txn.conn, names, CH.KIND))

    def _reading(self, read: Callable[[sqlite3.Connection], _T]) -> _T:
        """`read(connection)` in one read transaction: how the table readers query. `read` can only read, and
        returns values, never a cursor: one still open is closed as the transaction ends."""
        with self._read() as txn, self._asked(txn) as conn:
            return read(conn)

    def _asking(self, read: Callable[[sqlite3.Connection, tuple], _T]) -> _T:
        """`read(connection, head)` in one read transaction: how a lent map asks its tables (`_MapTables`)."""
        with self._read() as txn:
            return read(txn.conn, self._head(txn))

    @property
    def inventory(self) -> IV.Inventory:
        """The inventory, read from its table (`inventory.Inventory`); the snapshot holds none of it."""
        return IV.Inventory(self._reading)

    @property
    def instances(self) -> IN.Instances:
        """The findings' instances, read from their table; the snapshot's findings hold only a summary of
        them."""
        return IN.Instances(self._reading, self.projected)

    @property
    def steers(self) -> SD.Steers:
        """The steers and what each row's sessions were told of them, read from their tables (`steers.Steers`)."""
        return SD.Steers(self._reading)

    def terms(self) -> Terms:
        """What the content calls what a ledger names (`engagement.loader.terms`)."""
        from magi.engagement.loader import terms  # lazy: it imports this module
        return terms()

    def ranking(self) -> RK.Ranking:
        """The one list of hosts in its order (`rank.ranking`)."""
        return RK.ranking(self)

    # ---------------------------------------------------------------- writes

    @staticmethod
    def _parse(event: Any, actor: str | None, stamp: Stamp | None = None) -> Any:
        try:
            ev = parse_event(event)
        except ValueError as e:
            raise Refused(str(e)) from None
        return ev.model_copy(update={"actor": actor, "stamp": stamp or ev.stamp}) if actor else ev

    def apply(self, event: Any, *, actor: str | None = None, stamp: Stamp | None = None, wait: bool = True,
              grant: Grant | None = None) -> str:
        return self.apply_many([event], actor=actor, stamp=stamp, wait=wait, grant=grant).deltas[0]

    def apply_many(self, events: Iterable[Any], *, actor: str | None = None, stamp: Stamp | None = None,
                   wait: bool = True, grant: Grant | None = None,
                   basis: Callable[[Head], bool] | None = None) -> Written:
        """Apply events in order in one transaction, each against the state the one before left: a refusal
        records none. `wait` False raises `sqlite3.OperationalError` at once when another writer holds it."""
        # `grant` admits the control kinds: a write of one with none is a programming fault. `basis` is asked
        # of the write's own transaction before the first admission: `Superseded` when it says no.
        return self._write(events, actor, wait, None, grant, basis, stamp)

    def apply_decided(self, decisions: Iterable[Any | Sequence[Any]], at: CH.Cursor | tuple[str | None, int, str], *,
                      actor: str | None = None, grant: Grant | None = None) -> Written:
        """Apply decisions a pass took at head `at`, as `apply_many`, but return unapplied each that touches a
        row written since. A decision is an event, or a list of events that apply or return together."""
        # Control has one writer: others wrote no control since `at`, so a decision whose rows none of it
        # touched still stands. Where the change feed cannot tell the rows, every decision is returned.
        whole = [list(d) if isinstance(d, list | tuple) else [d] for d in decisions]
        return self._write([e for d in whole for e in d], actor, True, at, grant, sizes=[len(d) for d in whole])

    def grant(self) -> Grant:
        """The pass's grant on this ledger, which alone admits a control kind, on any store of this process on
        the file. Only the holder of the coordinator lock may ask for it. A new grant voids the one before."""
        with self._lock:
            grant = _GRANTS[self._file] = Grant()
            return grant

    def revoke(self) -> None:
        """Void the pass's grant on this ledger (`grant`)."""
        with self._lock:
            _GRANTS.pop(self._file, None)

    def _write(self, events: Iterable[Any], actor: str | None, wait: bool,
               at: CH.Cursor | tuple[str | None, int, str] | None, grant: Grant | None,
               basis: Callable[[Head], bool] | None = None, stamp: Stamp | None = None,
               sizes: list[int] | None = None) -> Written:
        self._writing()
        evs = [self._parse(e, actor, stamp) for e in events]
        if not evs:
            return Written([], [], [])
        if grant is None and (control := sorted({ev.kind for ev in evs} & granted_kinds())):
            raise RuntimeError(f"a write of {', '.join(control)} with no grant: control is the pass's "
                               "(state/kinds.py), written under the grant of the coordinator lock's holder")
        if wait:
            with self._lock, self._cache.lock:
                return self._apply_locked(evs, at, grant, basis, sizes)
        with _now(self._lock), _now(self._cache.lock), db.no_wait(self._conn):
            return self._apply_locked(evs, at, grant, basis, sizes)

    def _writing(self) -> None:
        """Refuse a write, of a run table too, on a read-only or closed store or by a thread inside a read of
        this store. SQLite would report a transaction inside another as a busy ledger."""
        self._writable()
        self._unclosed()
        if self._in_read():
            raise RuntimeError("apply inside a pinned read: the block reads the ledger, and its caller writes what it "
                               "decided after the block")

    def _unclosed(self) -> None:
        """Refuse a write once the store's close has begun, though its connection stays open for the pins that
        run. A write asks again once it holds the store's lock, which the close does not wait for."""
        with self._conns.lock:
            if self._conns.closed:
                raise sqlite3.ProgrammingError("Cannot operate on a closed database.")

    def _apply_locked(self, evs: list[Any], at: CH.Cursor | tuple[str | None, int, str] | None,
                      grant: Grant | None, basis: Callable[[Head], bool] | None,
                      sizes: list[int] | None = None) -> Written:
        """Fold, validate and write `evs` in one transaction, onto copies the cache swaps in after the commit:
        a refusal leaves ledger and cache as they were. Decisions stale since head `at` are returned."""
        self._unclosed()
        c, conn = self._cache, self._conn
        granted = grant is not None and grant is _GRANTS.get(self._file)
        loaded: set[str] = set()
        versions: dict[str, int] = {}
        tables = PR.tables()
        returned: list[Any] = []
        conn.execute("BEGIN IMMEDIATE")
        try:
            last, gen, fed = db.write_head(conn)
            if not fed:         # it does not cover the log: it starts again, with no replay under the lock
                db.reset_changes(conn, last)
            moved = {} if at is None else _rows(self._feed(conn, (self._ledger_id, last, gen),
                                                           db.changes_head(conn)[2], at))
            if tables:          # before `basis` and the admissions ask them
                PR.repair(conn, (last, gen))
            snap = self._fresh(conn, (self._ledger_id, last, gen))
            held = snap.versions
            assert held is not None                     # the cache's snapshot (`_fresh`), never a pinned read's own
            values = _Values(lambda p: self._standing(p, snap, _kept(self._ledger_id, gen, held, p.reads)))
            projected = _batched(conn, values)
            if basis is not None and not basis(Head(Log(lambda: nullcontext(conn)), projected)):
                raise Superseded("what the write was decided on no longer holds")
            fork = _Fork(snap.st, snap.mp)
            st, mp = fork.st, fork.mp
            deltas, positions, seq = [], [], last
            feed: dict[CH.Pair, int] = {}

            def write(ev: Any, brought: bool = False) -> str:
                """Admit, fold, validate and record `ev`, then what its admitted form brings (`fold.FOLLOWS`),
                which needs no grant of the caller (`brought`); its delta, joined with theirs."""
                nonlocal seq
                ts = utc_stamp()
                ev = self._admit(conn, projected, st, mp, ev, loaded, fork, granted=granted or brought)
                if ev.kind == "engagement.init":
                    ev = ev.model_copy(update={"dir": str(self.dir)})
                then = ([self._parse(e, None) for e in FOLLOWS[ev.kind](*handed(ev.kind, st, mp), ev)]
                        if ev.kind in FOLLOWS else [])
                touched = touched_by(st, mp, ev)
                moving = PR.moving(ev.kind)
                before = _before(st, mp, touched, moving) if moving else {}
                for name, keys in touched.items():
                    fork.touch(name, keys)
                was = _scalars(st)
                delta = FOLD[ev.kind](st, mp, ev, ts)
                self._validate(st, mp, touched)
                seq = db.insert_event(conn, ts, ev.kind, ev.actor, getattr(ev, "scope_item", None), payload(ev))
                feed.update(dict.fromkeys(_published(ev.kind, touched, was, st), seq))
                st["last_seq"] = seq
                db.persist(conn, st, mp, touched)
                names = db.moved(touched)
                db.bump_sections(conn, names, seq)
                versions.update(dict.fromkeys(names, seq))
                if moving:
                    _advance(conn, moving, PR.Delta(seq, ts, ev, _after(st, mp, touched, moving), before), values)
                return "; ".join((delta, *(write(e, True) for e in then)))

            start = 0
            for n in sizes or [1] * len(evs):
                decision, start = evs[start:start + n], start + n
                if moved is None or (moved and _stale(moved, [touched_by(st, mp, ev) for ev in decision])):
                    returned.extend(decision)
                    continue
                for ev in decision:
                    positions.append(seq + 1)
                    deltas.append(write(ev))
            if not deltas:
                conn.execute("ROLLBACK")
                return Written([], [], returned, at)
            db.record_changes(conn, feed, seq)
            if tables:
                db.fenced(conn, [p.name for p in tables], seq)
            fork.finish(loaded)
            st, mp = freeze(st), freeze(mp)     # before the commit: what `freeze` refuses writes nothing
            conn.execute("COMMIT")
        except BaseException:
            conn.execute("ROLLBACK")
            raise
        head, now = (self._ledger_id, seq, gen), {**held, **versions}
        c.install(st, mp, head, now, self._file)
        for name, value in values.items():
            c.put(_projected(name), _kept(self._ledger_id, gen, now, PR.PROJECTIONS[name].reads), value, head,
                  self._file)
        return Written(deltas, positions, returned, self._cursor(head) if at is None or moved == {} else at)

    def _standing(self, p: PR.Memory, snap: _Snap, key: tuple) -> Any:
        """Memory projection `p`'s value at the head of `snap`, to a write that holds the locks: the one the cache keeps
        under `key`, else built."""
        value = self._cache.peek(_projected(p.name), key, self._file)
        return PR.built(p, snap.st, snap.mp) if value is _ABSENT else value

    def _admit(self, conn: sqlite3.Connection, projected: Projected, st: dict, mp: dict, ev: Any,
               loaded: set[str] | None = None, fork: _Fork | None = None, source: IN.Instances | None = None, *,
               granted: bool = False) -> Any:
        """The event as it will be recorded, or `Refused`. It writes into the dicts only the rows it loads for
        it: observation rows, and findings' instances, whose ids join `loaded` for the caller to drop."""
        names: FM.HostNames = projected(FM.HOST_NAMES)
        loaded = set() if loaded is None else loaded
        if not st["engagement"].get("slug") and ev.kind != "engagement.init":
            raise Refused("engagement not initialised — apply engagement.init first")
        if ev.kind in NORMALISE:
            self._observe(conn, names, st, mp, ev)
            ev = NORMALISE[ev.kind](*handed(ev.kind, st, mp), ev)
        self._observe(conn, names, st, mp, ev)          # again after a normalisation: it may name other rows
        self._hydrate(st, mp, ev, loaded, source, fork=fork)
        check_actor(st, mp, ev, self.runs.session_for_worker, granted=granted)
        self._gate_secrets(st, names, ev)
        if ev.kind in ADMIT:
            ev = ADMIT[ev.kind](*handed(ev.kind, st, mp), ev) or ev
        if ev.kind in ADMIT_PROJECTED:
            ev = ADMIT_PROJECTED[ev.kind](*handed(ev.kind, st, mp), ev, needed(ev.kind, projected)) or ev
        self._hydrate(st, mp, ev, loaded, source, fork=fork)
        return ev

    @staticmethod
    def _observe(conn: sqlite3.Connection, names: FM.HostNames, st: dict, mp: dict, ev: Any) -> None:
        """Load into the dicts the rows of each observation section `ev` names, in place of what they held. A
        map host is loaded by every name it goes by, so asking which host a name is finds it, and with the rest of its
        machine (`placement.machine`)."""
        for name, keys in observed_keys(st, mp, ev).items():
            if name == db.HOSTS:
                named = {hostname(str(k)) for k in keys}
                keys = PL.machine(st, (*named, *names.keys(named)))
            rows = db.by_key(conn, name, keys)
            doc = mp if db.SECTIONS[name].in_map else st
            if rows or not db.SECTIONS[name].sparse:
                doc[name] = rows
            else:
                doc.pop(name, None)

    def _hydrate(self, st: dict, mp: dict, ev: Any, loaded: set[str], source: IN.Instances | None = None, *,
                 fork: _Fork | None = None) -> None:
        """Load into `st["findings"]` the instances of the findings `ev` reads or changes, and add their ids
        to `loaded`. A `fork` copies the rows first; without one they must be the caller's own."""
        source = source or self._write_instances
        ids = hydrated(st, mp, ev, source.owners) - loaded
        if not ids:
            return
        loaded |= ids
        rows = [(i, f) for i, f in enumerate(st["findings"]) if f["id"] in ids and db.INSTANCES not in f]
        held = source.of(f["id"] for _, f in rows if f.get("instance_summary"))
        own = fork.section(st, "findings") if fork is not None and held else None
        for i, f in rows:
            if f["id"] in held:
                if own is not None and fork is not None:
                    f = own[i] = fork.detached(f)
                f[db.INSTANCES] = held[f["id"]]

    def admitted(self, st: dict, mp: Mapping, event: Any, *, actor: str | None = None, stamp: Stamp | None = None) -> Any:
        """`event` as `apply` would record it against `st` and `mp`, or `Refused`; a control kind is taken as
        granted. Neither dict is written. Take the snapshot in the same pin, to ask one head."""
        with self._read() as txn:
            conn = txn.conn
            fork = _Fork(st, mp)
            return self._admit(conn, _over(st, mp, self.projected), fork.st, fork.mp, self._parse(event, actor, stamp),
                               fork=fork, source=IN.Instances(lambda read: read(conn), self.projected), granted=True)

    def loaded(self, st: Mapping, event: Any) -> dict:
        """A copy of `st` with the instances of the findings that admitting `event` reads, so that a reader
        can put a check of the folds to its snapshot as the admission does. `st` is not written."""
        with self._use():
            out = {**st, "findings": [dict(f) for f in st["findings"]]}
            self._hydrate(out, {}, self._parse(event, "coordinator"), set(), self.instances)
            return out

    @staticmethod
    def _validate(st: dict, mp: dict, touched: dict[str, set | None]) -> None:
        """The declared shape over the scalar sections and the touched rows, then the protocol invariants over every
        handler and the touched coverage rows."""
        rows = {name: db.touched_rows(st, mp, name, keys) for name, keys in touched.items()}
        db.check_shape(st, mp, rows)
        check_protocol(st, coverage=rows.get("coverage", ()))

    @property
    def pair(self) -> Pair | None:
        """The engagement's kind of work and target owner, as the snapshot holds them; None before `engagement.init`."""
        return Pair.of(self.state["engagement"])

    def secret_gated(self) -> bool:
        """The engagement's target owner gates secrets (`owner_gates_secrets`)."""
        return owner_gates_secrets(self.state["engagement"]["owner"])

    def past_names(self, text: str, *, document: bool = False) -> str:
        """`text` with each target's name blanked, at the start of a pod file's name too: a host's name only, never a
        row or a URL that may hold a token. In a `document`, a host of scope.out counts too."""
        # The gate excuses every name this does, so a text a tool takes by it is one the ledger takes. No gate
        # reads a `document` after this.
        words = {n for n in {*map(hostname, _WORDS[1].findall(text)), *_file_stems(text)} if _HOST_NAME.fullmatch(n)}
        if not words:
            return text
        with self._read() as txn:
            st = self._lent(txn).st
            names = named_targets(st, words, self.projected(FM.HOST_NAMES).named(words).keys(), document=document)
        return _past_names(text, names)

    def literal_secret(self, text: str) -> str | None:
        """Where `text`, a whole document, first seems to hold a literal secret beside the targets' names, as
        a refusal says it; None when it holds none."""
        return looks_like_secret(text) and secret_place(text, self.past_names(text, document=True))

    def redacts(self, text: str) -> bool:
        """Whether the redaction (`redact_secret_text`) would change `text` beside the targets' names (`past_names`)."""
        return redact_secret_text(text) != text and redact_secret_text(past := self.past_names(text)) != past

    @staticmethod
    def _gate_secrets(st: dict, names: FM.HostNames, ev: Any) -> None:
        """Refuse a literal secret in a text of `ev`, identifiers apart (`NO_GATE_KEYS`), where the owner
        gates secrets. A target's name, known or declared (`own`), is excused, but never in `REF_FIELDS`."""
        owner = ev.owner if ev.kind == "engagement.init" else st["engagement"]["owner"]
        if not owner_gates_secrets(owner):
            return
        asked = ev.events if ev.kind == "request" else []
        own = {hostname(n) for si in (getattr(ev, "scope_item", None), *(e.get("scope_item") for e in asked)) if si
               for n in RW.names_of(str(si))}
        if ev.kind in ("scope.add", "scope.remove"):
            own.add(hostkey(ev.value))
        for key, val in ev.model_dump().items():
            if key in REF_FIELDS and isinstance(val, str):
                secret_gate(owner, f"{ev.kind}.{key}", ref_text(val))
            # the accounts a tool's line or database names are kept as identifiers and not checked (docs/security.md, C6)
            if key in NO_GATE_KEYS or (ev.kind == "login.seen" and ev.basis in READ_BASES and key in ("answers", "realm", "job")):
                continue
            for at, v in placed(val, (key,)):
                if looks_like_secret(v) is None:
                    continue
                words = {hostname(w) for rx in _WORDS for w in rx.findall(v)} | _file_stems(v)
                mapped = names.named(words).keys()
                if key in TARGET_NAME_KEYS and hostname(v) in mapped:
                    continue
                secret_gate(owner, f"{ev.kind}.{key}", v, _past_names(v, own | named_targets(st, words, mapped)),
                            _where(at))
        for at, v in placed([{k: e.get(k) for k in REF_FIELDS} for e in asked], ("events",)):
            secret_gate(owner, "request.events", v, at=_where(at))
        if ev.kind == "finding.add":
            secret_gate(owner, "finding.add.artifact", judged_as(ev))

    # ---------------------------------------------------------------- integrity

    @staticmethod
    def _replay(conn: sqlite3.Connection, versions: dict[str, int] | None = None,
                feed: dict[CH.Pair, int] | None = None,
                before: Callable[[dict, dict, dict], None] | None = None) -> tuple[dict, dict]:
        """Fold the log into fresh dicts; `ValueError` names an event that does not fold. `versions` and
        `feed` take what a write would keep of them; `before` sees each event and the dicts before it."""
        st, mp = copy.deepcopy(STATE_SKEL), copy.deepcopy(MAP_SKEL)
        log = db.events(conn)
        for n, e in enumerate(log, 1):
            if before is not None:
                before(e, st, mp)
            try:
                ev = parse_recorded(e)
                touched = touched_by(st, mp, ev) if versions is not None or feed is not None else {}
                was = _scalars(st) if feed is not None else {}
                FOLD[ev.kind](st, mp, ev, e["ts"])
            except ValueError as err:
                raise ValueError(f"event seq {e['seq']} ({e['kind']}, {n} of {len(log)}): {err}") from None
            st["last_seq"] = e["seq"]
            if versions is not None:
                versions.update({name: int(e["seq"]) for name in db.moved(touched)})
            if feed is not None:
                feed.update(dict.fromkeys(_published(ev.kind, touched, was, st), int(e["seq"])))
        return st, mp

    def replay(self, before: Callable[[dict, dict, dict], None] | None = None) -> tuple[dict, dict]:
        """Fold the whole log into fresh dicts, by the folds alone, without touching the tables; `before`,
        when given, reads what the ledger held at each event's position (`_replay`)."""
        with self._read() as txn:
            return self._replay(txn.conn, before=before)

    def verify(self) -> bool:
        """Whether all that is stored (snapshot, section versions, projections, change feed) equals a replay,
        read in one transaction. A table projection or a feed that does not cover the head is left out."""
        with self._read() as txn:
            conn = txn.conn
            a = json.dumps(db.snapshot(conn, observed=True), sort_keys=True)
            held = db.section_versions(conn)
            floor = db.changes_head(conn)[2]
            versions: dict[str, int] = {}
            feed: dict[CH.Pair, int] = {}
            b = json.dumps(self._replay(conn, versions, feed), sort_keys=True)
            fed = floor is None or ({(part, key): seq for part, key, seq in db.changes_since(conn, floor)}
                                    == {pair: seq for pair, seq in feed.items() if seq > floor})
            kept = all(PR.contents(conn, p) == PR.reference(conn, p).ask(lambda ref, p=p: PR.contents(ref, p))
                       for p in PR.tables() if p.name in self._held(txn))
            snap = self._lent(txn)
            valued = all(self.projected(p.name) == PR.built(p, snap.st, snap.mp)
                         for p in PR.PROJECTIONS.values() if isinstance(p, PR.Memory))
        return a == b and held == versions and kept and valued and fed

    def rebuild(self) -> None:
        """Replace the snapshot tables with a replay of the log (repairs tampering)."""
        self._writing()
        with self._lock, self._cache.lock:
            self._rebuild_locked()

    def _replace_snapshot(self) -> tuple[dict, dict, dict[str, int]]:
        """Replace the snapshot tables, section versions and table projections by a replay, in the caller's
        transaction, and return it. The generation moves and the change feed starts again from the head."""
        versions: dict[str, int] = {}
        st, mp = self._replay(self._conn, versions)
        db.check_shape(st, mp)
        check_protocol(st)
        tables = [t for s in db.SECTIONS.values() for t in (s.table, *(ch.table for ch in s.children))]
        for t in [*tables, "gates"]:
            self._conn.execute(f"DELETE FROM {t}")
        db.persist(self._conn, st, mp)
        db.write_versions(self._conn, versions)
        db.bump_generation(self._conn)
        head = db.state_key(self._conn)
        db.reset_changes(self._conn, head[0])
        for p in PR.tables():
            PR.rebuild(self._conn, p, head)
        return st, mp, versions

    def _project(self) -> None:
        """Build every table projection the ledger does not hold at its head, and start the change feed of a
        new ledger, in the transaction in which a writable open stamps the schema (`db.init_schema`)."""
        head = db.state_key(self._conn)
        if PR.tables():
            PR.repair(self._conn, head)
        if db.meta(self._conn, "changes_floor") is None:
            db.reset_changes(self._conn, head[0])

    def _rebuild_locked(self) -> None:
        """`rebuild` under the store's and the cache's locks. The replay is frozen before the commit, as a
        write's dicts are, and the cache drops all it held, memos included."""
        self._unclosed()
        c = self._cache
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            st, mp, versions = self._replace_snapshot()
            key = self._key(self._conn)
            _unobserved(st, mp)
            st, mp = freeze(st), freeze(mp)
            self._conn.execute("COMMIT")
        except BaseException:
            self._conn.execute("ROLLBACK")
            raise
        c.drop()
        c.install(st, mp, key, versions, self._file)
