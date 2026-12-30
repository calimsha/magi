"""The inventory: the assets a wide scope was found to hold, their keys, and what a promotion of them to targets needs.
docs/architecture/ledger.md (The inventory) tells what an entry is, and scope.md (Admission and promotion) what makes a
host a target.

An entry is no target. Whether it was promoted is read from the coverage rows each time and stored nowhere.

One promotion makes at most `PROMOTE_MAX` targets, whoever asks. A cluster of the list stands for the first of its
hosts, so it counts as one target, there and in the run's budget (`budgets.target_budget`). The budget bounds what the
planner may spend: the operator's command is not held to it, but the targets it makes count.

No snapshot holds the entries, since they grow with what the run finds. A write sees those its event names (`loaded`),
and every other reader asks the store's `Inventory`."""
from __future__ import annotations

import json
import re
import sqlite3
from collections.abc import Callable, Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass
from functools import lru_cache
from typing import TYPE_CHECKING, Final, NamedTuple, TypeVar
from urllib.parse import urlsplit

from magi.addresses import address, address_key, host_of, hostname, in_domain, network, special_network

from . import db
from . import gates as GT
from . import lifecycle as LC
from . import rows as RW
from . import tracks as TR

if TYPE_CHECKING:
    from .log import Log

SECTION = "inventory"       # the ledger section of the entries
GATE_KIND: Final = "promote"       # the gate by which the planner asks that assets become targets
ASSETS = "assets"           # that gate's fact: the keys of the assets and clusters it names
ADMISSION: Final = "admission"      # the setting that says what makes a host a target
BY_MAP: Final = "map"               # every live host a scout maps inside a container row
BY_INVENTORY: Final = "inventory"   # a host promoted, however the scope came to hold it
_LABEL = r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?"
_NAME_RE = re.compile(rf"(?=.{{1,253}}\Z){_LABEL}(?:\.{_LABEL})*")
FIRSTS: Final = "first_records"     # the projection of where each host was first recorded (`fold/inventory.py`)
READINGS: Final = "readings"        # the projection of the reading of each host (`fold/inventory.py`)
CLUSTER_KEY = re.compile(r"(?:ext|int):[0-9a-f]{12}")      # `rank.Cluster.key`


class Reading(NamedTuple):
    """The newest reading of a host: the position of its record, what it `says`, which is a model's text, and the worker
    that left it."""
    seq: int
    says: str
    by: str


def is_cluster(raw: str) -> bool:
    return CLUSTER_KEY.fullmatch(raw) is not None


def keyed_host(raw: str) -> str | None:
    """The key of `raw` as a host, an address or a DNS name in lower case without its trailing dot. None for any other
    text."""
    text = raw.strip()
    if (addr := address_key(text)) is not None:
        return addr
    name = hostname(text)
    return name if _NAME_RE.fullmatch(name) else None


def _keyed_url(raw: str) -> str | None:
    """The key of a URL: scheme, keyed host, port and path, a path of `/` left out. One with a user, a query or a
    fragment is no asset."""
    try:
        u = urlsplit(raw)
        port = u.port
    except ValueError:
        return None
    h = keyed_host(host_of(u.netloc) or "")
    if not u.scheme or h is None or u.username is not None or u.query or u.fragment or re.search(r"\s", raw):
        return None
    netloc = f"[{h}]" if ":" in h else h
    return f"{u.scheme}://{netloc}{'' if port is None else f':{port}'}{'' if u.path == '/' else u.path}"


def keyed(raw: str) -> tuple[str, str] | None:
    """The one key of asset `raw` however it is spelled, and its kind: `name`, `address` or `url`. None for what is no
    asset, such as a wildcard, a `host:port` or a network."""
    text = raw.strip()
    if "://" in text:
        return None if (url := _keyed_url(text)) is None else (url, "url")
    if (h := keyed_host(text)) is None:
        return None
    return h, "address" if address_key(h) is not None else "name"


def promotion_key(raw: str) -> str | None:
    """The key a promotion names `raw` by, a cluster's or an asset's. None for text that is neither."""
    text = raw.strip()
    if is_cluster(text):
        return text
    found = keyed(text)
    return None if found is None else found[0]


def host(asset: str) -> str:
    """The host a recorded asset names. An IPv6 host of a URL loses its brackets."""
    return (host_of(urlsplit(asset).netloc) or "") if "://" in asset else asset


def login_only(scope, asset: str) -> str | None:
    """Why `asset` may not be recorded, when its host is login-only in scope check `scope` (None: no check). The store
    cannot refuse it, since the ledger holds no `scope.login_only`, so a path that records entries asks this first."""
    found = keyed(asset)
    if scope is None or found is None or scope.classify(name := host(found[0])) != "login-only":
        return None
    return f"{name} is a login-only host (scope.login_only): reached to log in, never an asset of the inventory"


def recorded_admission(settings: Sequence[Mapping]) -> str:
    """The `admission` in force as the ledger has it, from its `setting.set` events, oldest first. BY_MAP while none is
    recorded: a write of engagement.yaml records any value that differs from the one read here."""
    return next((e["value"] for e in reversed(settings) if e["key"] == ADMISSION), BY_MAP)


def loaded(st: Mapping) -> list[dict]:
    """The entries the store loaded into `st`: for a write those its event names, for an evidence read those it covers.
    A snapshot holds none."""
    return st.get(SECTION) or []


def awaiting(st: Mapping, entries: Iterable[Mapping]) -> set[str]:
    """The assets of `entries` that await a promotion: no coverage row goes by their host."""
    named = RW.own_names(st)
    return {e["asset"] for e in entries if host(e["asset"]) not in named}


ALL_SEEDS: Final = "all_seeds"      # `promote_after`: the planner promotes once every seed has closed


def unfinished_seeds(st: Mapping) -> list[str]:
    """The container rows that have closed neither on their inventory (verdict `enumerated`) nor as covered. A run of a
    census or detection step of theirs may still be owed."""
    return [r["scope_item"] for r in st["coverage"]
            if r.get("verdict") != "enumerated" and LC.state(r) != LC.COVERED
            and RW.container_kind(st, r["scope_item"]) is not None]


# The sources whose scope.in entries name hosts of the surface. A `scope-gate` entry admits a destination and no more.
SURFACE: frozenset[str] = frozenset({"engagement.yaml", "intake", "operator", "asn", "new-host"})
NAMED = "a scope.in entry names it"                 # the evidence of an asset recorded because the scope names it
_NAMING = frozenset({"host", "url", "cidr"})        # the scope kinds an entry names one host by


@lru_cache(maxsize=16384)
def names_host(kind: str, value: str) -> bool:
    """Whether a scope entry names one host. A network of one address does."""
    return kind in _NAMING and RW.container(value) is None


@lru_cache(maxsize=16384)
def named_host(kind: str, value: str) -> str | None:
    """The key of the one host a scope entry names. None for any other entry and for a special address, which is no
    asset."""
    key = keyed_host(TR.hostkey(value)) if names_host(kind, value) else None
    return None if key is None or special_network(key) else key


def named_hosts(st: Mapping) -> dict[str, list[str]]:
    """The members of row `rows.HOSTS`: each host that scope.in names, with the values of the entries that name it. A
    name attached to a row as its vhost is left out."""
    out: dict[str, list[str]] = {}
    for x in st.get("scope") or ():
        if (x["section"] == "in" and x["source"] in SURFACE and not x.get("vhost_of")
                and (named := named_host(x["kind"], x["value"])) is not None):
            out.setdefault(named, []).append(x["value"])
    return out


def covers(st: Mapping, kind: str, si: str) -> Callable[[str], bool]:
    """The test of whether a host lies in container row `si` of kind `kind` (`rows.container_kind`)."""
    if kind == "hosts":
        return named_hosts(st).__contains__
    if kind == "domain":
        root = hostname(si.removeprefix("*."))
        return lambda named: in_domain(named, root)
    net = network(si)
    return lambda named: net is not None and (addr := address(named)) is not None and addr in net


def open_seeds(st: Mapping, after: str = "seed") -> Callable[[str], str | None]:
    """The unfinished seed that keeps the planner from promoting an asset, by `promote_after` (`after`): the seed's
    pipelines decide the place of its hosts, so they come first. The operator's own command is not held to it."""
    seeds = unfinished_seeds(st)
    if after == ALL_SEEDS:
        return lambda asset: next(iter(seeds), None)
    inside = [(si, covers(st, kind, si)) for si in seeds if (kind := RW.container_kind(st, si)) is not None]
    return lambda asset: next((si for si, holds in inside if holds(host(asset))), None)


PROMOTE_MAX = 30     # the targets one promotion makes, by the operator's command or the planner's ask


def over_cap(count: int) -> str | None:
    return None if count <= PROMOTE_MAX else (f"{count} assets named, and one promotion takes at most {PROMOTE_MAX}: "
                                              "name fewer")


def promoted_in_run(log: Log) -> int:
    """The targets that promotions made, whoever asked, since the end of the run before this one."""
    return sum(e.get("origin") == TR.INVENTORY for e in log.tail(log.last_position(("run.end",)), ("coverage.set",)))


def over_budget(st: Mapping, spent: int, count: int) -> str | None:
    """Why the planner's paths may not make `count` more targets in this run, which has `spent` already. None when the
    budget allows them."""
    budget = st["control"]["target_budget"]
    if spent + count <= budget:
        return None
    return (f"{spent} of this run's {budget} targets are promoted or asked for already (budgets.target_budget), and "
            f"this asks {count} more: " + ("none are left" if spent >= budget else f"name at most {budget - spent}"))


def ask_refusal(st: Mapping, assets: object, entries: Iterable[Mapping], *, spent: int | None = None,
                after: str = "seed") -> str | None:
    """Why no gate asking to promote `assets` opens, None when it does. The store's admission reads no log, so only a
    caller that passes `spent`, the targets this run made, has them held to the run's budget."""
    if not isinstance(assets, list) or not assets or len(set(assets)) != len(assets):
        return "a promotion names the inventory assets and clusters it asks for, each once"
    if (why := over_cap(len(assets))) is not None:
        return why
    waiting = awaiting(st, entries)
    if unknown := [a for a in assets if not is_cluster(str(a)) and a not in waiting]:
        return (f"{', '.join(map(str, unknown[:10]))}: no asset of the inventory that awaits a promotion (name each "
                "as the inventory lists it; an asset a target goes by is promoted already)")
    if after == ALL_SEEDS and (seeds := unfinished_seeds(st)):
        return (f"promotion waits for every seed to finish its census and detection (promote_after: all_seeds), and "
                f"{len(seeds)} have not: {', '.join(seeds[:8])}{' …' if len(seeds) > 8 else ''} (a seed closes "
                "`enumerated` once the runs of its steps are over; the operator's `facet rule-out` or "
                "`inventory promote` goes past it)")
    seed_of = open_seeds(st)
    if early := {a: si for a in assets if not is_cluster(str(a)) and (si := seed_of(str(a))) is not None}:
        seeds = sorted(set(early.values()))
        return (f"{', '.join(map(str, list(early)[:10]))}: under {', '.join(seeds[:5])}, which has not finished its "
                "census and detection (a seed closes `enumerated` once the runs of its steps are over): "
                "promote from a seed that has, and ask again for these once it does")
    # an open gate's assets count as spent: its approval makes them targets
    asked = {a for g in GT.of(st, kind=GATE_KIND) for a in (g.get("facts") or {}).get(ASSETS) or ()}
    if again := [a for a in assets if a in asked]:
        return f"{', '.join(again[:10])}: asked already, in a promotion whose gate is open"
    if spent is not None and (why := over_budget(st, spent + len(asked), len(assets))) is not None:
        return why
    return None


# ---------------------------------------------------------------- the table

@dataclass(frozen=True)
class Tally:
    """The inventory counted. `buckets` counts every entry by its register bucket, `unset` for one that has none."""
    total: int
    promoted: int
    buckets: Mapping[str, int]

    @property
    def awaiting(self) -> int:
        """The assets no target goes by, also those whose seed has not closed."""
        return self.total - self.promoted


_T = TypeVar("_T")
Reader = Callable[[Callable[[sqlite3.Connection], _T]], _T]


def _named(names: Collection[str]) -> str:
    return json.dumps(sorted(names))


def promoted(conn: sqlite3.Connection, named: Collection[str]) -> list[str]:
    """The assets whose host is one of `named` (`rows.own_names`). A name or an address is its own host, so only the
    entries `named` keys and the URLs are read."""
    rows = conn.execute(f"SELECT asset FROM {SECTION} WHERE asset IN (SELECT value FROM json_each(?)) "
                        "OR instr(asset, '://') > 0", (_named(named),)).fetchall()
    return [r[0] for r in rows if host(r[0]) in named]


def recorded_by(conn: sqlite3.Connection, names: Collection[str] | None) -> list[dict]:
    """The entries last recorded from a row in `names`, by asset. Every entry when `names` is None."""
    if names is None:
        return db.select(conn, SECTION, order="asset")
    return db.select(conn, SECTION, "scope_item IN (SELECT value FROM json_each(?))", (_named(names),), order="asset")


class Inventory:
    """The inventory of one ledger, each method one read of its table. `named` is `rows.own_names` of the state the
    caller holds, which says which entries are promoted."""

    def __init__(self, read: Reader) -> None:
        self._read = read

    def count(self) -> int:
        return self._read(lambda c: c.execute(f"SELECT COUNT(*) FROM {SECTION}").fetchone()[0])

    def get_many(self, assets: Iterable[str]) -> dict[str, dict]:
        """The entries of `assets`, by asset. One without an entry is absent."""
        return {e["asset"]: e for e in self._read(lambda c: db.by_key(c, SECTION, assets))}

    def holding(self, assets: Iterable[str]) -> set[str]:
        """Those of `assets` that have an entry."""
        return {r[0] for r in self._read(lambda c: db.narrow(c, SECTION, ("asset",), keys=assets))}

    def by_host(self, name: str) -> list[dict]:
        """The entries of host `name`: the name itself and the URLs on it."""
        rows = self._read(lambda c: db.select(c, SECTION, "asset = ? OR (instr(asset, '://') > 0 AND instr(asset, ?) > 0)",
                                              (name, name)))
        return [e for e in rows if host(e["asset"]) == name]

    def tally(self, named: Collection[str]) -> Tally:
        def read(c: sqlite3.Connection) -> Tally:
            buckets = {str(b): int(n) for b, n in c.execute(
                f"SELECT coalesce(bucket, 'unset'), COUNT(*) FROM {SECTION} GROUP BY 1").fetchall()}
            return Tally(sum(buckets.values()), len(promoted(c, named)), buckets)
        return self._read(read)

    def seen(self) -> list[tuple[str, bool]]:
        """The host of every entry, each with whether the entry is recorded live."""
        return [(host(asset), bool(live)) for asset, live in self._read(
            lambda c: db.narrow(c, SECTION, ("asset", "live")))]

    def hosts(self) -> set[str]:
        """The host of every entry, and what each entry resolves to."""
        return {h for asset, to in self._read(lambda c: db.narrow(c, SECTION, ("asset", "resolves_to")))
                for h in (host(asset), *json.loads(to or "[]"))}

    def entries(self) -> list[dict]:
        """Every entry, by asset. A wide scope has tens of thousands, too many for a page."""
        return self._read(lambda c: recorded_by(c, None))

    def names_under(self, domain: str) -> list[dict]:
        """The name entries of `domain` and of every name under it, by asset."""
        where = "kind = 'name' AND (asset = ? OR substr(asset, -(length(?) + 1)) = '.' || ?)"
        return self._read(lambda c: db.select(c, SECTION, where, (domain,) * 3, order="asset", lists=False))

    def names_ending(self, suffix: str) -> list[dict]:
        """The name entries whose asset ends with `suffix`, by asset."""
        return self._read(lambda c: db.select(c, SECTION, "kind = 'name' AND substr(asset, -length(?)) = ?",
                                              (suffix, suffix), order="asset", lists=False))

    def of_kind(self, kind: str) -> list[dict]:
        """The entries of `kind` (`name`, `address` or `url`), by asset."""
        return self._read(lambda c: db.select(c, SECTION, "kind = ?", (kind,), order="asset", lists=False))
