"""The list of hosts and its order, computed on read. The head of `content/rank.yaml` tells the order, and that file
holds its signals, sentences and numbers. ADR-0032 (One list orders the hosts) tells why the order is no score.

- The list holds the hosts of the inventory and of the map. An address that a name of the list resolves to stands apart
  only when the client's scope names it or a network that holds it. The name is read with its records (`evidence`).
- Only what a scan recorded shows a signal, a label or an answer. A session's record may add a host, and moves none.
- The client's mark on a scope entry is a signal of the host it names before any look. Under a marked domain or network
  it is one only of a host that a run recorded (`scanned.recorded`).
- Where records place a host, a look that has not reached it is shown beside its place and does not move it
  (`Host.missed`).
- Hosts that look alike form a cluster, which stands where its first host does and is promoted by that host."""
from __future__ import annotations

import hashlib
import re
import secrets
from collections import Counter
from collections.abc import Callable, Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass
from functools import cache, lru_cache
from pathlib import Path
from typing import TYPE_CHECKING, Annotated, Any, Final, Literal, NamedTuple
from urllib.parse import urlsplit

from pydantic import BeforeValidator, Field, model_validator

from magi.addresses import address, host_of, hostname
from magi.config import tables

from . import closures as CL
from . import db
from . import families as FAM
from . import inventory as IV
from . import labels as LB
from . import recon as RCN
from . import replies as RP
from . import rows as RW
from . import scanned as SC
from . import text as TX
from . import tracks as TR
from .fold.control import promote_after
from .frozen import freeze

if TYPE_CHECKING:
    from .fold.projection import Ask
    from .store import EventStore

FILE = "rank.yaml"              # under content/
# the bands with neither a signal nor a status, which the code places hosts in by id, and the band of the refusals
PORT, NOTHING, NOT_SEEN, FOUND = _PLACED = ("port", "nothing-answers", "not-seen", "found")
REFUSED: Final = "refused"
# the sections `recon` reads the seeds, their hosts and their runs from
LOOKS: Final = frozenset({IV.SECTION, "coverage", "scope", "pipeline_runs"})
SECTIONS: Final = LOOKS | {db.HOSTS}        # the sections the list is read from


# ---------------------------------------------------------------- the file

class _Row(FAM.Patterns):
    """A row of the file, whose head tells what each field means."""
    id: str = Field(pattern=r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
    band: str = ""
    floor: str = ""
    reported: tuple[str, ...] = ()
    says: str = ""
    families: tuple[str, ...] = ()
    scripts: int | None = Field(None, ge=1)
    reads: Literal["client", "odd"] | None = None
    statuses: tuple[Annotated[str, BeforeValidator(str), Field(pattern=r"^([1-9]\d\d|[1-9]?\*)$")], ...] = ()
    asks: str = ""
    skip: bool = False

    @model_validator(mode="after")
    def _one_kind(self) -> _Row:
        if sum(map(bool, (self.band, self.floor, self.reported, self.says))) != 1:
            raise ValueError(f"{self.id} is one of a band, the floor, the families reported alone and a signal (`says`)")
        shown = any((self.families, self.facts, self.replied, self.ports, self.scripts, self.reads))
        if shown != bool(self.says):
            raise ValueError(f"nothing can show {self.id}" if self.says else f"{self.id} is no signal, and none shows it")
        if (self.statuses or self.asks or self.skip) and not self.band:
            raise ValueError(f"{self.id} is no band, and one alone has `statuses`, `asks` and `skip`")
        return self


class Signal(NamedTuple):
    """A row of the file that a host can show."""
    id: str
    says: str
    band: str           # the id of its band


class Band(NamedTuple):
    """A heading of the list."""
    id: str
    says: str
    promotes: bool      # it stands above the floor
    asks: str = ""      # what the operator can do with its hosts
    skip: bool = False  # the scans stored nothing of its hosts that a scout could read


class File(NamedTuple):
    """The file as read, its rows in their order."""
    signals: tuple[tuple[Signal, _Row], ...]
    bands: Mapping[str, Band]
    placed: frozenset[str]          # the families a signal names or the report holds
    floor: str                      # the sentence of its floor
    closing: tuple[str, ...]        # the bands below the signals, which hold none
    statuses: Mapping[str, str]     # a status, a class of them or `*` -> its band

    def answer(self, status: int) -> str:
        """The band of a web reply of `status`: the narrower row goes before the wider."""
        s = self.statuses
        return s.get(str(status)) or s.get(f"{status // 100}*") or s["*"]


def load(content: Path) -> File:
    """The file of the content directory `content`. A wrong row raises a ValueError that names the file and the row."""
    held = tables.load(content / FILE, _Row, "id")
    try:
        return _file([*held.values()], FAM.load(content).keys())
    except _Wrong as e:
        raise ValueError(f"{content / FILE}: {e}") from None


class _Wrong(ValueError):
    """What is wrong with the rows taken together."""


def _file(rows: Sequence[_Row], families: Collection[str]) -> File:
    placed: dict[str, str] = {}
    for r in rows:
        for f in (*r.families, *r.reported):
            if f not in families:
                raise _Wrong(f"{r.id} names {f}, which is no family of {FAM.FILE}")
            if (first := placed.setdefault(f, r.id)) != r.id or (*r.families, *r.reported).count(f) > 1:
                raise _Wrong(f"{r.id} places the family {f}, which {first} places already")
    ordered = [r for r in rows if not r.reported]
    floors = [n for n, r in enumerate(ordered) if r.floor]
    if len(floors) != 1:
        raise _Wrong(f"it has one floor, not {len(floors)}" + "".join(f", {ordered[n].id}" for n in floors))
    signals: list[tuple[Signal, _Row]] = []
    bands: dict[str, Band] = {}
    closing: list[str] = []
    statuses: dict[str, str] = {}
    band = ""
    for n, r in enumerate(ordered):
        if r.band:
            band, bands[r.id] = r.id, Band(r.id, r.band, n < floors[0], r.asks, r.skip)
            if r.statuses or r.id in _PLACED:
                closing.append(r.id)
            elif closing:
                raise _Wrong(f"nothing can show the band {r.id}: it stands below {closing[0]} and has no `statuses`")
            for s in r.statuses:
                if (first := statuses.setdefault(s, r.id)) != r.id:
                    raise _Wrong(f"{r.id} places the status {s}, which {first} places already")
        elif r.floor:
            band = ""
        elif not band or closing:
            raise _Wrong(f"{r.id} is a signal of no band: a band's row stands above it, and none of those that close the list")
        else:
            signals.append((Signal(r.id, r.says, band), r))
    if missing := {*_PLACED, REFUSED} - {*closing}:
        raise _Wrong(f"it ends with the bands of what a host gave, and lacks {min(missing)}")
    if "*" not in statuses:
        raise _Wrong("no band is that of every other status (`*`)")
    if bands[closing[0]].promotes:
        raise _Wrong(f"{closing[0]} holds no signal and stands above the floor")
    if empty := bands.keys() - {s.band for s, _ in signals} - {*closing}:
        raise _Wrong(f"nothing can show the band {min(empty)}: no signal is of it")
    if skipped := next((b.id for b in bands.values() if b.skip and b.id not in closing), None):
        raise _Wrong(f"{skipped} holds a signal, and what shows one is read: it has no `skip`")
    return File(tuple(signals), bands, frozenset(placed), ordered[floors[0]].floor, tuple(closing), statuses)


def load_labels(content: Path) -> LB.File:
    return LB.load(content, {s.id for s, _ in load(content).signals})


_TABLE, _LABELS = tables.Table(FILE, load), tables.Table(LB.FILE, load_labels)


def table() -> File:
    """The file in force. ValueError when the first read of a process fails."""
    return _TABLE.read()


def labels() -> LB.File:
    """The labels in force, as `table`."""
    return _LABELS.read()


# ---------------------------------------------------------------- what the scans recorded of a host

class Recorded(NamedTuple):
    """What the scans recorded on the map host `at`."""
    at: str
    facts: Sequence[Mapping[str, Any]]
    ports: Sequence[Mapping[str, Any]]


def evidence(mp: Mapping, hosts: Collection[str] | None = None) -> dict[str, tuple[Recorded, ...]]:
    """Host -> what the scans recorded on it and on the addresses they resolved it to. A host or a place they recorded
    nothing on is absent."""
    at = SC.addresses(mp, hosts)
    on = _recorded(mp, None if hosts is None else {*hosts, *(a for found in at.values() for a in found)})
    found = {h: tuple(_on(h, at, on).values()) for h in (hosts if hosts is not None else dict.fromkeys((*on, *at)))}
    return {h: read for h, read in found.items() if read}


def _recorded(mp: Mapping, at: Collection[str] | None) -> dict[str, Recorded]:
    facts, ports = SC.facts(mp, at), SC.ports(mp, at)
    return {k: Recorded(k, facts.get(k, ()), ports.get(k, ())) for k in facts.keys() | ports.keys()}


def _on[T](host: str, at: Mapping[str, Sequence[str]], of: Mapping[str, T]) -> dict[str, T]:
    """What `of` holds of the places `host` is read at: itself first, then its addresses (`at`)."""
    return {k: of[k] for k in (host, *at.get(host, ())) if k in of}


@dataclass(slots=True)
class _Read:
    """What the records on one map host say."""
    run: str                                    # the run of its oldest fact
    shown: set[int]                             # the places of the rows they show, as `_Reader` counts them
    unplaced: set[str]                          # the families of a record that the file places nowhere
    webs: list[RP.Web]
    replied: dict[int, set[str]]                # a row's place -> the URLs a record of its `replied` names
    tcp: frozenset[int]
    answers: bool
    beside: bool                                # a port is open that serves no web
    certificates: list[tuple[str, ...]]         # the names each certificate lists
    issuers: dict[int, str]
    os: str
    signing: str


class _Reader:
    """Reads the scans' records, a map host again only once a scan recorded something new on it. The labels' places
    follow the signals'. It has no lock of its own: the memo's build lock lets one build at a time use it."""

    def __init__(self, file: File, families: Mapping[str, FAM.Family], labels: LB.File) -> None:
        self._file, self._families, self._labels = file, families, labels    # held: the memo goes by their identity
        signals = [r for _, r in file.signals]
        rows: list[FAM.Patterns] = [*signals, *(r for _, r in labels.labels)]
        self._signals = len(signals)
        self._family = {f: n for n, r in enumerate(signals) for f in r.families}
        self._facts = [(n, FAM.Openings(r.facts)) for n, r in enumerate(rows) if r.facts]
        # a cheap first test: most facts are named by no row and no family
        self._known = FAM.Openings((FAM.TEMPLATE, *(x for of in (families.values(), rows) for r in of for x in r.facts)))
        self._replied = [(n, FAM.Openings(r.replied)) for n, r in enumerate(rows) if r.replied]
        self._ports = [(n, frozenset(r.ports)) for n, r in enumerate(rows) if r.ports]
        self._scripts = [(n, r.scripts) for n, r in enumerate(signals) if r.scripts]
        self._version = {n for n, (_, r) in enumerate(labels.labels, len(signals)) if r.reads == "version"}
        self._kept: dict[str, tuple[int, _Read]] = {}       # by map host, with the position of its newest record

    def read(self, mp: Mapping) -> dict[str, _Read]:
        """Map host -> what the records on it say, for every host the scans recorded a fact or a port on."""
        newest, kept, shows = SC.newest(mp), self._kept, cache(self._shows)        # each distinct fact read once
        for host, on in _recorded(mp, [h for h, at in newest.items() if h not in kept or kept[h][0] != at]).items():
            kept[host] = newest[host], self._host(on, shows)
        return {h: kept[h][1] for h in newest}

    def _shows(self, what: str, value: str) -> tuple[Collection[int], str]:
        """The places of the first signal the fact shows and of every label it shows, and its family when it shows no
        signal and the file does not place that family."""
        if not self._known(what, value):
            return (), ""
        fam = FAM.holding(self._families, what, value)
        found = {n for n, holds in self._facts if holds(what, value)}
        if fam is not None and (of := self._family.get(fam.id)) is not None:
            found.add(of)
        signals = {n for n in found if n < self._signals}
        return (found - signals | {min(signals)} if signals else found,
                fam.id if fam is not None and not signals and fam.id not in self._file.placed else "")

    def _host(self, on: Recorded, shows: Callable[[str, str], tuple[Collection[int], str]]) -> _Read:
        opened = [p for p in on.ports if p["state"] == "open"]
        numbers = {p["port"] for p in opened}
        out = _Read(next((f["run"] for f in on.facts), ""), {n for n, ports in self._ports if not numbers.isdisjoint(ports)}, set(), [], {},
                    frozenset(p["port"] for p in opened if p["proto"] == "tcp"), bool(opened),
                    not all(map(TR.is_web, opened)), [], {}, "", "")
        for f in on.facts:
            what, value = f["what"], f["value"]
            # the endpoint a template matched at tells nothing of what matched
            places, family = shows(what.partition(" ")[0] if what.startswith(FAM.TEMPLATE) else what, value)
            out.shown.update(places)
            if family:
                out.unplaced.add(family)
            self._take(out, what, value)
        if (any(p["product"] and p["version"] for p in opened)
                or any(RP.version_named(t) for w in out.webs for t in (*w.tech, w.server))):
            out.shown |= self._version
        return out

    def _take(self, out: _Read, what: str, value: str) -> None:
        if "://" in what:
            for n, holds in self._replied:
                if holds(what, value):
                    out.replied.setdefault(n, set()).add(RP.decoded(what))
            if (web := RP.web(what, value)) is not None:
                out.webs.append(web)
                out.answers = True
                out.certificates += [web.san] if web.san else []
        elif what.startswith("tls:") and (port := what.removeprefix("tls:")).isdigit():
            said = RP.fact_parts("tlsx", value)
            out.issuers[int(port)] = said.get("issuer", "")
            out.certificates += [RP.listed(RP.parts(value, RP.TLS).get("san"))]
        elif what == "scripts":
            made = RP.parts(value, frozenset({"requests"})).get("requests", "").partition(",")[0]
            out.shown.update(n for n, least in self._scripts if made.isdigit() and int(made) >= least)
        elif what == "os":
            out.os = value
        elif what == "os-guess":
            out.os = out.os or value
        elif what == "smb-signing":
            out.signing = value.strip().lower()


def _worded(w: RP.Web) -> str:
    """Reply `w` on one line. A target wrote its texts, so an unprintable character becomes a blank."""
    shown = (str(w.status), f"to {TX.cut(w.redirect.partition('?')[0], 60)}" if w.redirect else "",
             f'title "{TX.cut(w.title, 60)}"' if w.title else "", TX.cut(w.server, 40))
    return "".join(c if c.isprintable() else " " for c in " · ".join(filter(None, shown)))


def _answered(urls: Collection[str], webs: Sequence[RP.Web]) -> bool:
    """Whether a reply at one of `urls` is a 2xx, was led to no other address and is not what the host gives at a path
    outside `urls` too: a site that gives one page for every path holds none of them."""
    looks = {(w.status, w.type, w.length) for w in webs if w.url not in urls}
    return any(w.url in urls and 200 <= w.status < 300 and w.final in ("", w.url)
               and (w.status, w.type, w.length) not in looks for w in webs)


# ---------------------------------------------------------------- the cluster of a host

_WINDOWS = re.compile(r"windows(?: server)?\s*(?:\d{4}(?:\s*r2)?|\d+(?:\.\d+)?)?", re.IGNORECASE)
_BUILD = re.compile(r"build\s*(\d+)", re.IGNORECASE)
_BUILD_BARE = re.compile(r"\b\d{4,5}\b")
_ARCH = re.compile(r"\s*\((?:[^)]*)\)|\s+x(?:64|86)\b|\s+\d\d-bit", re.IGNORECASE)


def _key(kind: str, *parts: str) -> str:
    return f"{kind}:{hashlib.sha256(chr(31).join(parts).encode()).hexdigest()[:12]}"


def _redirect(w: RP.Web, own: Collection[str]) -> str:
    """Where `w` redirects: another host by its name alone, a target on the host itself by its path."""
    if not w.redirect:
        return ""
    try:
        u = urlsplit(w.redirect)
    except ValueError:
        return w.redirect
    if not u.netloc:
        return f"rel:{u.path}"
    host = host_of(u.netloc) or ""
    return f"self:{u.path}" if host in own else host


@lru_cache(maxsize=8192)
def _template(favicon: str, title: str, tech: tuple[str, ...], server: str, issuer: str, target: str) -> tuple[str, str]:
    """(key, label) of the hosts whose primary reply has these parts. The key takes the favicon's hash, else the title
    with digits as `#`, the technologies without versions, the server's product, the issuer and where it redirects."""
    norm = re.sub(r"\d+", "#", " ".join(title.lower().split()))
    look = f"favicon {favicon}" if favicon else (f"title {norm}" if norm else "")
    names = sorted({n for t in tech if (n := RP.tech_name(t))})
    family = re.split(r"[/ (]", server.lower(), maxsplit=1)[0]
    quoted = f'title "{title[:40]}{"…" if len(title) > 40 else ""}"'
    shown = (quoted if title and not favicon else look, "+".join(names[:3]), "" if family in names else family, issuer,
             f"→ {target}" if target else "")
    return _key("ext", look, ",".join(names), family, issuer.lower(), target), " · ".join(filter(None, shown))


@lru_cache(maxsize=4096)
def _os_family(os: str) -> tuple[str, str]:
    """(key, label) of an OS: the Windows release and its build, else the text without its architecture."""
    s = " ".join(os.split())
    if (m := _WINDOWS.match(s)) is None:
        base = _ARCH.sub("", s)[:40]
        return base.lower(), base
    family = re.sub(r"(\d+)\.0\b", r"\1", " ".join(m.group(0).split()))
    build = b.group(1) if (b := _BUILD.search(s)) else b.group(0) if (b := _BUILD_BARE.search(s, m.end())) else ""
    return f"{family.lower()} {build}".strip(), f"{family.title()} {build}".strip()


@lru_cache(maxsize=8192)
def _fleet(os: str, ports: tuple[int, ...], signing: str) -> tuple[str, str]:
    """(key, label) of the hosts with no web reply that share this OS and build, these open TCP ports and this SMB
    signing. A host with none of the three is in no cluster."""
    if not (os or ports or signing):
        return "", ""
    key, label = _os_family(os)
    shown = (label, ",".join(map(str, ports[:12])) + ("…" if len(ports) > 12 else ""), signing and f"smb signing {signing}")
    return _key("int", key, ",".join(map(str, ports)), signing), " · ".join(filter(None, shown))


def _best(file: File, own: Collection[str], webs: Iterable[RP.Web]) -> tuple[int, RP.Web] | None:
    """The best answer among `webs`: its band's place in `File.closing` and the reply that stands for that band.
    A redirect to the host itself, which goes by the names `own`, is no answer."""
    by: dict[int, list[RP.Web]] = {}
    for w in webs:
        if not (300 <= w.status < 400 and _redirect(w, own).startswith(("self:", "rel:"))):
            by.setdefault(file.closing.index(file.answer(w.status)), []).append(w)
    return (best := min(by), _primary(by[best])) if by else None


def _gave(file: File, band: Band, best: int, by: RP.Web) -> Gave:
    of = file.bands[file.closing[best]]
    return Gave(of.id, "" if best == 0 or of == band else of.says, _worded(by))


def _primary(webs: Sequence[RP.Web]) -> RP.Web:
    """The reply that stands for `webs`: https before http, a 2xx before another, then the lowest port."""
    return min(webs, key=lambda w: (w.scheme != "https", not 200 <= w.status < 300, w.port, w.url))


def _cluster(own: Collection[str], webs: Sequence[RP.Web], reads: Sequence[_Read]) -> tuple[str, str]:
    """(key, label) of the cluster of the host that goes by the names `own`, both "" for none."""
    if not webs:
        return _fleet(next((r.os for r in reads if r.os), ""), tuple(sorted(frozenset().union(*(r.tcp for r in reads)))),
                      next((r.signing for r in reads if r.signing), ""))
    w = _primary(webs)
    issuer = w.issuer or next((i for r in reads if (i := r.issuers.get(w.port))), "")
    return _template(w.favicon, w.title, w.tech, w.server, issuer, _redirect(w, own))


# ---------------------------------------------------------------- the list

class Gave(NamedTuple):
    """The best answer of a host's web servers."""
    band: str
    says: str       # the band's words, "" where the host stands in that band or the answer is a page, the best there is
    by: str         # the reply that stands for it, which holds texts a target wrote


class Found(NamedTuple):
    """Where a host that no entry of the scope covers was found."""
    run: str        # the pipeline run that recorded it first, "" where that was no run
    on: str         # a host whose certificate names it, "" for none
    by: str = ""    # who recorded it where no run did: a session or the harness

    def said(self) -> str:
        on = f"on the certificate of {self.on}" if self.on else ""
        return ", ".join(filter(None, (f"found by {self.run or self.by}", on)))


@dataclass(frozen=True, slots=True)
class Host:
    """A host of the list."""
    host: str
    band: Band
    signals: tuple[Signal, ...]         # in the order of the file
    missed: tuple[str, ...]             # the pipelines whose look has not reached it
    cluster: str                        # its cluster's key, "" for none
    place: int                          # 1 for the first
    labels: tuple[LB.Label, ...] = ()   # in the order of their file
    gave: Gave | None = None            # None when no web reply counts as an answer
    found: Found | None = None          # set only in the band of the hosts found on the way

    @property
    def refused(self) -> bool:
        """Whether its web turned away every page asked of it. A signal may still place it in another band."""
        return self.gave is not None and self.gave.band == REFUSED

    @property
    def fileless(self) -> bool:
        """Whether no file is asked of it: it refused every page, or its name is a key store's, which serves none."""
        return self.refused or any(x.id == LB.KEYS for x in self.labels)

    @property
    def said(self) -> str:
        """Why it stands where it does, in one line."""
        return "; ".join(s.says for s in self.signals) or self.band.says

    @property
    def stands(self) -> str:
        """Its band, its signals and what its web gave, in the words of the file: it holds no text a target wrote."""
        stands = f"{self.band.says}: {self.said}" if self.signals else self.band.says
        return stands if self.gave is None or not self.gave.says else f"{stands}. {self.gave.says}"

    @property
    def told(self) -> str:
        return self.stands if self.found is None else f"{self.stands}; {self.found.said()}"


@dataclass(frozen=True, slots=True)
class Cluster:
    """Hosts that look alike."""
    key: str
    label: str                  # holds texts a target wrote
    members: tuple[str, ...]    # in the order of the list; the first stands for them


class Unplaced(NamedTuple):
    """A family that the file places nowhere and that a record is of."""
    family: str
    says: str
    hosts: int                  # how many hosts have such a record


@dataclass(frozen=True)
class Ranking:
    """The list, lent to every reader by `EventStore.memo`, so its containers are frozen."""
    hosts: list[Host]
    clusters: list[Cluster]             # in the order of their first hosts
    unplaced: tuple[Unplaced, ...]
    _by_name: Mapping[str, Host]        # its hosts, and the addresses that are no host apart
    _by_key: Mapping[str, Cluster]
    _assets: Mapping[str, str]          # a host of the list the inventory holds -> the asset a promotion names it by
    _tables: tuple[File, Mapping[str, FAM.Family], LB.File]     # held for their identity (`ranking`)

    def get(self, host: str) -> Host | None:
        """The host `host`. For an address that is no host apart, the first host of the list that resolves to it."""
        return self._by_name.get(host) or self._by_name.get(hostname(host))

    def cluster(self, key: str) -> Cluster | None:
        return self._by_key.get(key)

    def asset(self, host: str) -> str | None:
        """The asset a promotion names `host` by, None for a host the inventory does not hold."""
        return self._assets.get(host)

    def key(self, host: str) -> str:
        """The key a promotion names `host` by: its cluster's if it is the first there, else its asset, else itself."""
        h = self._by_name.get(host)
        c = self.cluster(h.cluster) if h is not None else None
        return c.key if c is not None and c.members[0] == host else self._assets.get(host, host)


@dataclass(slots=True)
class _Seen:
    """What the records of a host show, before the list is in order."""
    shown: set[int]                         # the places of its signals in their file
    labels: set[int]                        # the places of its labels in theirs
    answers: bool
    cluster: tuple[str, str]                # (key, label)
    certificates: list[tuple[str, ...]]
    unplaced: set[str]
    gave: tuple[int, RP.Web] | None         # `_best` of the web replies that speak for it
    beside: bool


def _seen(file: File, own: Collection[str], host: str, on: Mapping[str, _Read]) -> _Seen:
    """What the records at each place `host` is read `on` say together. The web replies on an address may be another
    name's: they give its cluster and its answer only when it has none of its own."""
    reads = [*on.values()]
    webs = [w for r in reads for w in r.webs]
    shown = set().union(*(r.shown for r in reads))
    for n in {n for r in reads for n in r.replied} - shown:
        if _answered(set().union(*(r.replied.get(n, ()) for r in reads)), webs):
            shown.add(n)
    mine = (on[host].webs if host in on else ()) or webs
    signals = {n for n in shown if n < len(file.signals)}
    return _Seen(signals, {n - len(file.signals) for n in shown - signals}, any(r.answers for r in reads), _cluster(own, mine, reads),
                 [c for r in reads for c in r.certificates], set().union(*(r.unplaced for r in reads)),
                 _best(file, own, mine), any(r.beside for r in reads))


def _odd(host: str, seen: Mapping[str, _Seen]) -> bool:
    """Whether a certificate of `host` names at least two other clustered hosts of the list, all in one cluster and
    `host` in another. A certificate with a wildcard says nothing of the hosts that share it."""
    for listed in seen[host].certificates:
        names = {hostname(n) for n in listed} - {host}
        if any(n.startswith("*") for n in names):
            continue
        kinds = [seen[n].cluster[0] for n in names if n in seen and seen[n].cluster[0]]
        if len(kinds) > 1 and len(set(kinds)) == 1 and seen[host].cluster[0] not in ("", kinds[0]):
            return True
    return False


def _covered(st: Mapping, entries: Iterable[Mapping]) -> tuple[Collection[str], Callable[[str], bool]]:
    """The hosts the scope `entries` name, and whether a domain or a network among them holds a host."""
    named: set[str] = set()
    inside: list[Callable[[str], bool]] = []
    for x in entries:
        if (host := IV.named_host(x["kind"], x["value"])) is not None:
            named.add(host)
        elif (kind := "domain" if x["kind"] == "domain" else RW.container(x["value"])) in ("domain", "cidr"):
            inside.append(IV.covers(st, kind, x["value"]))
    return named, lambda host: any(holds(host) for holds in inside)


class _Looks(NamedTuple):
    missed: Mapping[str, tuple[str, ...]]       # host -> the pipelines whose look has not reached it
    reached: frozenset[str]                     # the hosts any look reached


def _looks(seeds: Iterable[RCN.Seed]) -> _Looks:
    """What the looks of `seeds` reached. A host that lies in two seeds is not missed by a pipeline that reached it for
    one of them."""
    missed: dict[str, dict[str, None]] = {}
    reached: dict[str, set[str]] = {}
    for seed in seeds:
        for step in seed.steps:
            unseen = frozenset(step.unseen)
            for h in seed.hosts:
                if h in unseen:
                    missed.setdefault(h, {})[step.pipeline] = None
                else:
                    reached.setdefault(h, set()).add(step.pipeline)
    left = {h: tuple(p for p in ps if p not in reached.get(h, ())) for h, ps in missed.items()}
    return _Looks({h: ps for h, ps in left.items() if ps}, frozenset(reached))


def _found(names: set[str], seen: Mapping[str, _Seen], firsts: Mapping[str, tuple[str, str]], reads: Mapping[str, _Read]
           ) -> dict[str, Found]:
    """Where each of `names` was found: by its first record in the inventory (`firsts`), else by its oldest fact on the
    map. A host that only the map holds and no run recorded is a session's."""
    on: dict[str, str] = {}
    for h, s in seen.items() if names else ():
        for n in names.intersection(hostname(n) for listed in s.certificates for n in listed):
            on.setdefault(n, h)
    return {n: Found(run or (reads[n].run if n in reads else ""), on.get(n, ""), "a session" if by.startswith("worker:") else "the harness")
            for n in names for run, by in (firsts.get(n, ("", "worker:")),)}


def _ranked(files: tuple[File, Mapping[str, FAM.Family], LB.File], st: Mapping, assets: Sequence[str], mapped: Iterable[str],
            at: Mapping[str, Sequence[str]], reads: Mapping[str, _Read], recorded: Collection[str], looks: _Looks,
            firsts: Callable[[Collection[str]], Mapping[str, tuple[str, str]]]) -> Ranking:
    file, families, labels = files
    held: dict[str, str] = {}
    for a in assets:                                    # the host itself before a URL on it
        if (h := IV.host(a)) not in held or a == h:
            held[h] = a
    surface = [x for x in st.get("scope") or () if x["section"] == "in" and x["source"] in IV.SURFACE]
    names_at: dict[str, list[str]] = {}
    for name in at.keys() & held.keys():
        for a in at[name] if address(name) is None else ():
            names_at.setdefault(a, []).append(name)
    apart, within = _covered(st, surface)
    hosts = dict.fromkeys(h for h in (*held, *mapped) if h not in names_at or h in apart or within(h))
    seen = {h: _seen(file, {h, *at.get(h, ()), *names_at.get(h, ())}, h, _on(h, at, reads)) for h in hosts}
    named = {r.reads: n for n, (_, r) in enumerate(file.signals) if r.reads}
    if (odd := named.get("odd")) is not None:
        for h, s in seen.items():
            if s.certificates and _odd(h, seen):
                s.shown.add(odd)
    if (client := named.get("client")) is not None:
        marked, under = _covered(st, (x for x in surface if x.get("first")))
        for h, s in seen.items():
            places = (h, *at.get(h, ()))
            if any(p in marked for p in places) or (h in recorded and any(map(under, places))):
                s.shown.add(client)
    signals = [s for s, _ in file.signals]
    closing = {b: n for n, b in enumerate(file.closing)}
    placed: list[tuple[int, int, str]] = []
    for h, s in seen.items():
        gave = [s.gave[0]] if s.gave is not None else []
        if s.beside or (s.answers and not gave):
            gave.append(closing[PORT])
        if not (s.shown or gave):
            gave = [closing[NOTHING if h in looks.reached and h not in looks.missed
                            else NOT_SEEN if h in apart or within(h) else FOUND]]
        placed.append((min(s.shown) if s.shown else len(signals) + min(gave), -len(s.shown), h))
    names = {h for best, _, h in placed if best == len(signals) + closing[FOUND]}
    found = _found(names, seen, firsts(names) if names else {}, reads)
    by_signal = [(n, {i for i, s in enumerate(signals) if s.id in r.signals}) for n, (_, r) in enumerate(labels.labels) if r.signals]
    out: list[Host] = []
    members: dict[str, list[str]] = {}
    for n, (best, _, h) in enumerate(sorted(placed), 1):
        s = seen[h]
        band = file.bands[signals[best].band if best < len(signals) else file.closing[best - len(signals)]]
        has = s.labels | labels.named(h) | {i for i, of in by_signal if not of.isdisjoint(s.shown)}
        out.append(Host(h, band, tuple(signals[i] for i in sorted(s.shown)), looks.missed.get(h, ()), s.cluster[0], n,
                        tuple(labels.labels[i][0] for i in sorted(has)),
                        _gave(file, band, *s.gave) if s.gave is not None else None, found.get(h)))
        if s.cluster[0]:
            members.setdefault(s.cluster[0], []).append(h)
    clusters = [Cluster(k, seen[ms[0]].cluster[1], tuple(ms)) for k, ms in members.items()]
    by_name = {t.host: t for t in out}
    for t in out:
        for a in at.get(t.host, ()):
            by_name.setdefault(a, t)
    count = Counter(f for s in seen.values() for f in s.unplaced)
    return Ranking(freeze(out), freeze(clusters),
                   tuple(Unplaced(f, families[f].says, count[f]) for f in families if f in count),
                   freeze(by_name), freeze({c.key: c for c in clusters}), freeze({h: a for h, a in held.items() if h in hosts}),
                   files)


def ranking(store: EventStore) -> Ranking:
    """The list of `store`'s ledger, kept with the store's shared cache until a section it reads or one of its three
    tables changes."""
    files = table(), FAM.table(), labels()
    # both memos' names hold the tables' identity, so a table read anew gets a list of its own. What each keeps holds the
    # tables, so no other table takes their identity meanwhile
    read_with = " ".join(str(id(f)) for f in files)
    with store.pinned():
        st, mp = store.snapshot()       # before the memo, whose build may take no other lock of the cache

        def build(reading: Ask, _key: tuple) -> Ranking:
            assets, mapped = reading(lambda conn: (
                [r[0] for r in db.narrow(conn, IV.SECTION, ("asset",), order="asset")],
                [r[0] for r in db.narrow(conn, db.HOSTS, ("host",), order="host")]))
            reader = store.memo(f"rank reads {read_with}", lambda _ask, _key: _Reader(*files), sections=())
            looks = store.memo("rank looks", lambda _ask, _key: _looks(RCN.recon(store)), sections=LOOKS)
            return _ranked(files, st, assets, mapped, SC.addresses(mp), reader.read(mp), SC.recorded(mp), looks,
                           store.projected(IV.FIRSTS).who)
        return store.memo(f"rank {read_with}", build, sections=SECTIONS)


# ---------------------------------------------------------------- what is left to read

DUE: Final = "due"                      # a host whose reading is owed


def standings(store: EventStore) -> Mapping[str, str]:
    """Each host of the list that the inventory holds -> a field of `recon.Account`, or DUE, which counts as `left`.
    A reading holds until a scan records a fact or a port on the host or on an address of it."""
    file = table()
    with store.pinned():
        (st, mp), ranked = store.snapshot(), ranking(store)

        def build(_ask: Ask, _key: tuple) -> dict[str, str]:
            newest, at, readings, blocked = SC.newest(mp), SC.addresses(mp), store.projected(IV.READINGS).all(), CL.excluded(st)

            def of(h: Host) -> str:
                places, reading = (h.host, *at.get(h.host, ())), readings.get(h.host)
                if reading is not None and all(reading.seq > newest.get(p, 0) for p in places):
                    return "read"
                if any(map(blocked, places)):
                    return "blocked"
                if h.refused:
                    return REFUSED
                return DUE if not h.band.skip else "left" if h.band.id == NOT_SEEN else "bare"
            return {h.host: of(h) for h in ranked.hosts if ranked.asset(h.host) is not None}
        return store.memo(f"rank standings {id(file)}", build, sections=SECTIONS | {"scope_rules"})


class PartRead(NamedTuple):
    """What a scout said of its part."""
    hosts: tuple[str, ...]      # the hosts of the part
    said: str                   # its hand-back's summary, else its last words


def parts_read(store: EventStore) -> list[PartRead]:
    """What each scout said of its part, oldest first, even when it left no reading. One that said nothing is absent."""
    return [PartRead(tuple(x["hosts"]), said) for x in store.runs.parts()
            if (said := (x.get("handback") or {}).get("summary") or x.get("last_text") or "")]


def readings(store: EventStore) -> list[tuple[Host, str]]:
    """Each host of the list that has a reading, with its text. A scan may have recorded more since (`standings`)."""
    with store.pinned():
        held = store.projected(IV.READINGS).all()
        return [(h, held[h.host].says) for h in ranking(store).hosts if h.host in held]


def due(store: EventStore, si: str) -> list[Host]:
    """The hosts of container row `si` that are due a reading, in the order of the list, even when the row is closed."""
    with store.pinned():
        st, stands = store.state, standings(store)
        inside = IV.covers(st, RW.container(si) or RW.container_kind(st, si) or "", si)
        return [h for h in ranking(store).hosts if stands.get(h.host) == DUE and inside(h.host)]


def recon(store: EventStore) -> tuple[RCN.Seed, ...]:
    """The recon of every seed, with the account of its hosts and the groups of them that stand closed."""
    def account(hosts: Iterable[str]) -> RCN.Account:
        by: dict[str, list[str]] = {}
        for h in hosts:
            by.setdefault(stands.get(h, "bare"), []).append(h)
        return RCN.Account(tuple(by.get("read", ())), tuple(by.get("blocked", ())), tuple(by.get(REFUSED, ())),
                           tuple(by.get("bare", ())), tuple(sorted((*by.get("left", ()), *by.get(DUE, ())))))

    def closed(si: str) -> tuple[CL.Group, ...]:
        """The part of each group that lies in seed `si`. It may name a host the inventory does not hold."""
        inside = IV.covers(st, RW.container_kind(st, si) or "", si)
        return tuple(g._replace(hosts=its) for g in groups if (its := tuple(filter(inside, g.hosts))))
    with store.pinned():
        stands, groups, st = standings(store), CL.closed(store.log), store.state
        return tuple(s._replace(account=account(s.hosts), closed=closed(s.row)) for s in RCN.recon(store))


def asks(store: EventStore) -> list[str]:
    """What the operator can do with the hosts of each band that has `asks`, one sentence a band."""
    held: dict[Band, list[str]] = {}
    for h in ranking(store).hosts:
        if h.band.asks:
            held.setdefault(h.band, []).append(h.host)
    return [f"{b.says} ({len(hosts)} host(s): {RCN.named_first(hosts, RCN.HOSTS_SAID)}): {b.asks}." for b, hosts in held.items()]


def refusing() -> tuple[int, ...]:
    """The statuses that say a request was refused: those of the band `REFUSED` without 503, which a server that is down
    or busy gives too."""
    return tuple(s for s in range(400, 600) if s != 503 and table().answer(s) == REFUSED)


def answered(mp: Mapping, hosts: Collection[str]) -> dict[str, str]:
    """Each of `hosts` whose own web gave the scans an answer that is no refusal -> the URL that gave it, as a request
    asks for it again."""
    file, out = table(), {}
    for host, facts in SC.facts(mp, hosts).items():
        named = {w.url: (w, url) for f in facts if (url := RP.asked(f["what"]))
                 and (w := RP.web(f["what"], f["value"])) is not None and w.host == host}
        best = _best(file, {host}, [w for w, _ in named.values()])
        if best is not None and file.closing[best[0]] != REFUSED:
            out[host] = named[best[1].url][1]
    return out


_LETTERS: Final = "bcdfgjklmnpqrtvwxz"       # no vowel, to spell no file's name; no h, since Apache has a rule on `.ht`
_MADE_UP = re.compile(rf"/\.[{_LETTERS}]{{12}}")


def dot_name() -> str:
    """A made-up path that begins with a dot and that nobody has a rule for: where it is refused, every such name is."""
    return "/." + "".join(secrets.choice(_LETTERS) for _ in range(12))


def turned_away(store: EventStore, pages: Collection[str]) -> Callable[[str], str]:
    """Of a host, a URL with a path of `pages` that a firewall refused for its name, on the host or on one that shares
    its CDN or an address; "" for none. The newest reply at a URL counts, whoever recorded it."""
    with store.pinned():
        mp, ranked, codes = store.map, store.ranking(), refusing()
        of = SC.fronts(mp)
        newest = {w.url: w for h in RW.hosts(mp) for f in h.get("facts") or () if (w := RP.web(f["what"], f["value"])) is not None}
        ruled = {(w.scheme, w.host, w.port) for w in newest.values() if _MADE_UP.fullmatch(w.path) and w.status in codes}
        # a host that refuses every page, or every name with a dot, did not refuse this one for its name
        held = [(of(w.host), w.url) for w in newest.values() if w.path in pages and w.status in codes
                and not ("/." in w.path and (w.scheme, w.host, w.port) in ruled)
                and not ((h := ranked.get(w.host)) is not None and h.refused)]
    return lambda host: next((url for front, url in held if not front.isdisjoint(of(host))), "")


class Waiting(NamedTuple):
    """What awaits a promotion."""
    key: str                    # what names it: a cluster's key, else its host's asset
    first: Host                 # the host the promotion makes a target
    members: tuple[str, ...]    # every host it stands for


def waiting(store: EventStore, st: Mapping | None = None) -> list[Waiting]:
    """The clusters and the single hosts of the inventory that await a promotion, in the order of the list: no row goes
    by the first host and no open seed holds it back. `st` is a snapshot the caller read in its own pin."""
    with store.pinned():
        st = store.state if st is None else st
        ranked, after = ranking(store), promote_after(store)
    rows, seed_of = RW.own_names(st), IV.open_seeds(st, after)
    out: list[Waiting] = []
    for h in ranked.hosts:
        c = ranked.cluster(h.cluster)
        if c is None and ranked.asset(h.host) is None:
            continue
        members = c.members if c is not None else (h.host,)
        if members[0] == h.host and h.host not in rows and seed_of(h.host) is None:
            out.append(Waiting(ranked.key(h.host), h, members))
    return out
