"""The files MAGI and a pod's gateway leave each other under `<engagement>/gateway/` (docs/architecture/scope.md, "The
gateway's rules"). The gateway is a container of its own, a pod's only way out; it holds no ledger. `in/rules.json`
tells it what the scope admits, and one process writes it, `keep`, from the ledger and the settings. `out/` is the
gateway's own: its state, the names it resolved and its contacts, read here alone.

The rules are of the pod and not of a session: what any session may reach is in them, a target the scope order holds
back from one row and the advisory hosts of a cve session among it. They hold what the entries and the rules name. What
a name in scope resolves to is the gateway's to find, since the pod resolves through it."""
from __future__ import annotations

import contextlib
import functools
import hashlib
import json
import re
import sys
import time
import zlib
from collections.abc import Callable, Collection, Iterable, Iterator, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final, NamedTuple, NoReturn

from magi.addresses import PRIVATE_NETS, address, in_domain, network, registered
from magi.config import defaults as D
from magi.config import paths
from magi.config.schema import HarnessFile
from magi.engagement import layout
from magi.engagement.loader import EngagementError, engagement_in, load_owner, load_work, read_doc
from magi.engagement.models import Engagement, Pod, has_gateway
from magi.engagement.profile import OwnerProfile, tooling_hosts, unknown_hosts_in_force
from magi.engagement.settings import recorded_engagement
from magi.fileio import PRIVATE_DIR, poll_until, private_dir, write_atomic
from magi.state import EventStore
from magi.state import directory as DIR
from magi.state import listeners as L
from magi.state import pipeline_runs as RN
from magi.state import reactions as RX
from magi.state import rows as RW
from magi.state import scanned as SC
from magi.state.db import LEDGER_FAILURES
from magi.state.fold.control import recorded_settings
from magi.state.modes import undeclared, withdrawn

from . import pipelines as PL
from .extract.tables import LAB_TLDS
from .scope import ScopeCheck, auto_scopable, lab_name, patterns

STEP_S = 1.0             # seconds between two looks at the engagements
REWRITE_S = 20.0         # the age at which a file nothing moved is written again, so its reader knows the writer lives
STALE_S = 10.0           # the age past which the gateway's state says nothing
VERSION: Final = 1
OPEN: Final = "open"            # the verdicts of a contact and of a line of `web.log`; the third is `would refuse`
REFUSED: Final = "refused"
VERDICTS: Final = (OPEN, "would refuse", REFUSED)
HOWS: Final = ("bump", "plain", "splice")       # how the gateway carried a line of `web.log`: read inside, in the clear, closed
UNPACKED = 8_000_000     # the bytes a body is undone to
_ID = re.compile(r"[0-9]+-[0-9]+")
WEB_LOGS: Final = ("web.log", *(f"web.log.{n}" for n in range(1, 5)))      # newest first: rotated by rename
KINDS: Final[Mapping[str, RX.RefusalKind]] = {     # the gateway's reasons (docker/gateway/keeper.py); any other is `kept`
    "shared address, not the web": "shared", "not in scope": "unlisted", "name not admitted": "unlisted",
    "no way but the VPN": "unrouted", "rules older than a minute": "closed", "no rules": "closed"}
NOTED_S = 5.0            # seconds within which the record holds what the gateway refused or passed on
SHOWN = 10               # the refusals a session is told one by one
NAMED = 3                # the names told of each
DOWN: Final = "gateway down"
_RULES: Final = "start magi-core, which writes the gateway's rules"


def _reverse_zones() -> Iterator[str]:
    """The zones that hold the names of the private addresses, cut where a label of such a name ends."""
    for net in PRIVATE_NETS:
        bits = 8 if net.version == 4 else 4
        for part in net.subnets(new_prefix=-(-net.prefixlen // bits) * bits):
            yield part.network_address.reverse_pointer.split(".", (net.max_prefixlen - part.prefixlen) // bits)[-1]


ALWAYS_INSIDE: Final = tuple(f"*.{zone}" for zone in (*sorted(LAB_TLDS), *_reverse_zones()))
# a name as DNS and the gateway take one, dotted: a fact may hold a longer one, and one of a single label is the inside's as it is
_DOMAIN = re.compile(r"(?=.{1,253}\Z)([a-z0-9_-]{1,63}\.)+[a-z0-9_-]{1,63}")


def _in(d: Path) -> Path:
    return Path(d) / layout.GATEWAY_DIR / "in" / "rules.json"


def _out(d: Path, name: str) -> Path:
    return Path(d) / layout.GATEWAY_DIR / "out" / name


# ---------------------------------------------------------------- the rules

def _in_force(store: EventStore) -> Engagement:
    """The engagement as a session's call decides by it: engagement.yaml, with the scope and the settings the ledger
    recorded."""
    scope, settings = (store.log.last_position(kinds) > 0 for kinds in (("scope.add", "scope.remove"), ("setting.set",)))
    return recorded_engagement(engagement_in(store), store.state, recorded_settings(store), scope=scope, settings=settings)


def _nets(nets: Iterable[Any]) -> list[str]:
    return [str(n.network_address) if n.num_addresses == 1 else str(n) for n in sorted(set(nets), key=lambda n: (n.version, n))]


def destinations(check: ScopeCheck, counted: Collection[str] = (), shared: Iterable[str] = ()) -> dict[str, Any]:
    """The fields of the rules that say which destinations are open. A name of the scope is `whole`, one of `shared` has
    a narrower `web` entry of its own, any other is `web`. `counted`: the hosts allowed that no rule names yet."""
    (out_nets, *out), (nets, *scope), (_, *beside) = check.opened(counted)

    def within(name: str, hosts: Collection[str], suffixes: Iterable[str]) -> bool:
        return name in hosts or any(in_domain(name, s) for s in suffixes)
    names = {p: "web" for p in patterns(*beside) if not within(p, *scope)}
    names |= dict.fromkeys(patterns(*scope), "whole")
    names |= {h: "web" for h in shared if within(h, *scope) and not within(h, *out)}
    return {"deny": _nets(out_nets), "deny_names": patterns(*out), "whole": _nets(nets), "names": dict(sorted(names.items()))}


def _vpn_file(d: Path, value: str | None) -> str | None:
    return str((d / value).resolve().relative_to((d / "vpn").resolve())) if value else None


def _pods(cfg: Mapping[str, Any]) -> dict[str, Any]:
    """The `pods` section of harness.yaml `cfg`. No command names a pipeline's third parties, and the gateway sees them
    asked: here they stand with the incidental hosts."""
    pods = dict(cfg.get("pods") or {})
    return {**pods, "incidental_hosts": [*(pods.get("incidental_hosts") or ()), *(h for p in PL.load_pipelines().values() for h in p.reaches)]}


def beside(eng: Engagement, owner: OwnerProfile, cfg: Mapping[str, Any]) -> frozenset[str]:
    """The hosts the rules open that are none of the scope's."""
    return frozenset(tooling_hosts(eng, owner, _pods(cfg)))


def asked(store: EventStore, eng: Engagement) -> dict[str, Any]:
    """The fields of the rules that say who is asked for a name (ADR-0071), all empty without a VPN. A known domain that
    is itself a registered one is the world's as well: `both`."""
    if not eng.pod.vpn:
        return {"resolvers": [], "inside": [], "both": []}
    known = DIR.known_domains(store.state, (value for _, value in RW.fact_values(store.map, "domain")),
                              (e.value for e in eng.scope.in_ if e.kind == "ad_domain"))
    if eng.scope.names == "internal":
        known |= ScopeCheck.from_engagement(eng).scope_names
    known = {d for d in known if _DOMAIN.fullmatch(d)}
    both = {d for d in known if registered(d) == d and not lab_name(d)}
    return {"resolvers": PL.RESOLVERS.split(","), "inside": [*ALWAYS_INSIDE, *(f"*.{d}" for d in sorted(known - both))],
            "both": [f"*.{d}" for d in sorted(both)]}


def rules(store: EventStore, cfg: Mapping[str, Any]) -> dict[str, Any]:
    """What `rules.json` says but its `time`, all of it at one position of the ledger; `cfg`: harness.yaml. A kind of
    work with no scope check opens its tooling and the pipelines' hosts alone."""
    with store.pinned():
        st, eng, pods = store.state, _in_force(store), _pods(cfg)
        owner = load_owner(eng.owner)
        policy, gone = unknown_hosts_in_force(eng, owner), withdrawn(store.log)
        advisory = [h for key in ("advisory_hosts", "advisory_read_hosts") for h in D.pick(pods, D.PODS, key)]
        check = ScopeCheck.from_engagement(eng, owner, load_work(eng.work).contact, pods, advisory=advisory, rules=st)
        if check is None:
            denies = {"scope_rules": [r for r in st.get("scope_rules") or () if r["action"] == "deny"]}
            check = ScopeCheck((), eng.scope.out, tooling_hosts(eng, owner, pods), (), denies)
        # what ctf took in for a call and the pass has yet to rule on, as the pass will (`coordinator/loop.py`)
        counted = [r["host"] for r in RX.scopes(
            st, lambda h: undeclared(policy, h, gone, lab_host=auto_scopable(h)) == "add")]
        shared = SC.shared(store.map)
        paths_of: dict[str, list[str]] = {}
        for entry in eng.roe.forbidden_paths:
            host, _, path = entry.partition("/")
            paths_of.setdefault(host, []).append(f"/{path}")
        return {"v": VERSION, "position": st["last_seq"], "mode": eng.pod.gateway, "policy": policy,
                **destinations(check, counted, shared), "shared": sorted(h for h in shared if address(h) is not None), "paths": paths_of,
                "bump": eng.pod.gateway_tls == "all", "unopened": sorted(eng.pod.gateway_unopened),
                "listeners": sorted({int(x["port"]) for x in st.get("listeners") or ()}),
                "ports": [list(p) for p in L.spread(eng.pod.ports)],
                "vpn": _vpn_file(store.dir, eng.pod.vpn), "vpn_auth": _vpn_file(store.dir, eng.pod.vpn_auth), **asked(store, eng)}


# ---------------------------------------------------------------- the keeper

def _date(p: Path) -> int:
    try:
        return p.stat().st_mtime_ns
    except OSError:
        return 0


@dataclass
class _Kept:
    """What the keeper knows of one engagement: engagement.yaml's date as it was read and whether it sets `pod.gateway`,
    what the rules were computed from (`seen`), the rules and when their file was written."""
    dated: int = -1
    gated: bool = False
    seen: tuple[Any, ...] = ()
    rules: dict[str, Any] = field(default_factory=dict)
    written: float = float("-inf")


class Keeper:
    """The one writer of `rules.json`, for every engagement under `root` that sets `pod.gateway`. An engagement that
    does not load keeps the file it has, which then ages, and `say` is told why once."""

    def __init__(self, root: Path, say: Callable[[str], None]) -> None:
        self.root, self.say = Path(root), say
        self.harness = HarnessFile(paths.harness_path())
        self._content: tuple[int, ...] = ()
        self._kept: dict[Path, _Kept] = {}
        self._said: dict[object, str] = {}

    def step(self, now: float) -> None:
        """One look at every engagement, at time `now`."""
        self._read_content()
        for t, s, d in layout.engagements(self.root):
            try:
                self._keep(d, self._kept.setdefault(d, _Kept()), now)
                self._tell(d, None)
            except (EngagementError, *LEDGER_FAILURES) as e:
                self._tell(d, f"{t}/{s}: the gateway's rules stay as they were: {e or type(e).__name__}")

    def _tell(self, about: object, why: str | None) -> None:
        """Say `why` of `about` unless it was the last thing said of it; None: nothing is wrong with it."""
        if why is None:
            self._said.pop(about, None)
        elif self._said.get(about) != why:
            self._said[about] = why
            self.say(why)

    def _read_content(self) -> None:
        """Read harness.yaml, the owners' files and the pipelines again once the date of one moved."""
        self.harness.reload_if_changed()
        self._tell("harness", f"harness.yaml: {self.harness.error}" if self.harness.error else None)
        content = paths.content_dir()
        files = [*sorted((content / "owners").glob("*.yaml")), *sorted((content / "pipelines").glob("*.yaml"))]
        dates = (_date(paths.harness_source(self.harness.path)), *map(_date, files))
        if dates != self._content:
            self._content = dates
            load_owner.cache_clear()
            PL.reread()

    def _keep(self, d: Path, k: _Kept, now: float) -> None:
        if (dated := _date(d / layout.ENGAGEMENT_FILE)) != k.dated:
            k.gated = has_gateway(D.value_at(read_doc(d), ("pod", "gateway")))
            k.dated = dated
        if not k.gated:
            return
        with EventStore(d, readonly=True) as store:
            moved = k.seen != (seen := (store.head(), dated, self._content))
            found = rules(store, self.harness.current()) if moved else k.rules
        if found != k.rules or not 0 <= now - k.written < REWRITE_S:
            file = _in(d)
            for home in (file.parent.parent, file.parent):       # never the engagement's own directory, which may have just gone
                home.mkdir(mode=PRIVATE_DIR, exist_ok=True)
            write_atomic(file, json.dumps({"time": now, **found}))
            k.written = now
        k.rules, k.seen = found, seen


def keep(root: Path, say: Callable[[str], None]) -> NoReturn:
    """Keep the rules of every engagement under `root` for as long as the process lives."""
    keeper = Keeper(root, say)
    while True:
        keeper.step(time.time())
        time.sleep(STEP_S)


# ---------------------------------------------------------------- what the gateway says

def _object(p: Path) -> dict[str, Any] | None:
    try:
        doc = json.loads(p.read_bytes())
    except (OSError, ValueError):
        return None
    return doc if isinstance(doc, dict) else None


def recorded(d: Path) -> bool:
    """Whether a gateway ever wrote for this engagement."""
    return _out(d, "").is_dir()


def last_state(d: Path) -> dict[str, Any] | None:
    """The gateway's state as it last wrote it, however old; None when there is none or it does not read."""
    return _object(_out(d, "state.json"))


def state(d: Path) -> dict[str, Any] | None:
    """The gateway's state while it lives; None when there is none, it does not read or it is older than `STALE_S`."""
    doc = last_state(d)
    return doc if doc is not None and time.time() - float(doc.get("time") or 0) <= STALE_S else None


def follows(d: Path, pod: Pod) -> bool:
    """Whether a gateway stands for `pod` as its settings ask, which takes over a change of what it goes by
    (`settings.GATEWAY`) within seconds."""
    return has_gateway(pod.gateway) and state(d) is not None


def _addresses(said: Mapping[str, Any]) -> tuple[str | None, str | None]:
    """The outer address of a gateway whose state is `said`, which it names first, and its tunnel's while the VPN is
    up."""
    outer, *tunnel = [a for a in said.get("addresses") or () if ":" not in a] or [None]
    return outer, tunnel[0] if tunnel and (said.get("vpn") or {}).get("state") == "up" else None


def callback(said: Mapping[str, Any]) -> str | None:
    """The address a target calls back to: the tunnel's, else the outer one."""
    outer, tunnel = _addresses(said)
    return tunnel or outer


def source(said: Mapping[str, Any], to: str) -> str | None:
    """The address the gateway leaves from toward address `to`, by its narrowest route there; None for an IPv6 one,
    which it routes nowhere."""
    if (ip := address(to)) is None or ip.version == 6:
        return None
    outer, tunnel = _addresses(said)
    _, dev = max(((net.prefixlen, dev) for text, dev in said.get("routes") or () if (net := network(text)) is not None
                  and net.version == 4 and ip in net), default=(0, None))
    return tunnel if tunnel and dev == said["vpn"].get("dev") else outer


class Fault(NamedTuple):
    """What keeps a gateway from carrying its pod's traffic: the `part` of it, `why`, and what the operator can do."""
    part: str
    why: str
    remedy: str

    def __str__(self) -> str:
        return f"{self.why}: {self.remedy}"


def faults(d: Path, pod: Pod) -> list[Fault]:
    """Why the gateway of engagement directory `d` does not carry the traffic of `pod` as its settings ask, the first in
    the way first; [] when it does."""
    if not has_gateway(pod.gateway):
        return [Fault("mode", "the pod stands behind a gateway its engagement no longer asks for", "magi pod remove, then magi pod up")]
    if (said := state(d)) is None:
        return [Fault("state", DOWN, "magi pod up")]
    if said["applied"] is None:
        return [Fault("rules", "the gateway has no rules", _RULES)]
    out = [Fault("closed", f"the gateway is closed: {said['closed']}", _RULES)] if said["closed"] else []
    if said["mode"] != pod.gateway:
        out.append(Fault("mode", f"the gateway follows `{said['mode']}` rules, and pod.gateway is `{pod.gateway}`", _RULES))
    parts = [Fault(part, f"the gateway's {what} is down", "it is started again by itself; the log of the gateway's container says why")
             for part, what in (("resolver", "resolver"), ("squid", "proxy")) if said[part] != "up"]
    out += parts or ([] if said["ready"] else [Fault("names", "the gateway is not ready yet", "it is asking for the names of its rules")])
    if pod.vpn and said["vpn"]["state"] != "up":
        out.append(Fault("vpn", f"the gateway's VPN is {said['vpn']['state']}", "check the files pod.vpn and pod.vpn_auth name"))
    return out


def enforces(d: Path) -> bool:
    """Whether a gateway stands before the pod and refuses what its rules do not open."""
    return (state(d) or {}).get("mode") == "enforce"


def refuses(d: Path | None, enforce: object) -> bool:
    """Whether the gateway of engagement directory `d` (None: there is none) is to refuse anything: with `enforce` what
    its rules do not open, and in either mode a private address its VPN does not lead to."""
    return bool(enforce) or (d is not None and bool((_object(_in(d)) or {}).get("vpn")))


def wait_applied(d: Path, position: int, timeout: float = 10.0) -> bool:
    """Whether the gateway applied the rules of ledger position `position`, or of a later one, within `timeout`
    seconds."""
    return poll_until(lambda: True if (state(d) or {}).get("applied", -1) >= position else None, timeout) is True


def _records(lines: Iterable[str]) -> Iterator[dict[str, Any]]:
    """What each of `lines` holds; one half written is left out."""
    for text in lines:
        try:
            yield json.loads(text)
        except ValueError:
            continue


def contacts(d: Path, since: float, until: float) -> list[dict[str, Any]]:
    """The contacts the gateway recorded from time `since` to time `until`, oldest first; a line half written is left
    out."""
    def newest_first() -> Iterator[dict[str, Any]]:
        for c in _records(layout.log_lines_backwards(_out(d, "contacts.jsonl"), sys.maxsize)):
            if c["t"] < since:
                return
            yield c
    return [c for c in newest_first() if c["t"] <= until][::-1]


def web(d: Path, since: float, until: float, holding: str = "") -> Iterator[dict[str, Any]]:
    """The lines of `web.log` from time `since` to time `until`, the last written first. A line is written as its
    request ends, so its time may lie before that of the line above it. `holding`: a text each line has to hold."""
    for name in WEB_LOGS:
        try:
            st = (file := _out(d, name)).stat()
        except FileNotFoundError:
            continue
        if st.st_mtime < since:
            return
        for w in _records(x for x in layout.lines_backwards(file, [st.st_size]) if holding in x):
            if w["t"] + w["ms"] / 1000 < since - NOTED_S:           # it ended before then, and so did every line above it
                return
            if since <= w["t"] <= until:
                yield w


def refusals(d: Path, since: float, until: float) -> list[RX.Refusal]:
    """What the gateway refused from time `since` to time `until`, oldest first: contacts, and the sessions and requests
    it refused by their name or path."""
    rows = [*((c["t"], c["reason"], c["dst"], c["port"], c["names"]) for c in contacts(d, since, until) if c["verdict"] == REFUSED),
            *((w["t"], w["reason"], w["addr"], w["port"], [w["name"]] if w["name"] else [])
              for w in web(d, since, until) if w["verdict"] == REFUSED)]
    return [RX.Refusal(KINDS.get(reason, "kept"), reason, dst, port, tuple(names))
            for _, reason, dst, port, names in sorted(rows, key=lambda r: r[0])]


class Span(NamedTuple):
    """What the gateway `refused` while something ran, oldest first, and whether its record holds all of that
    (`whole`)."""
    refused: list[RX.Refusal]
    whole: bool

    @property
    def line(self) -> str:
        """What a session is told of it: each refusal once, the first `SHOWN` of them; "" for nothing."""
        refused = list(dict.fromkeys(
            f"{f'[{r.dst}]' if ':' in r.dst else r.dst}:{r.port} ({'; '.join(filter(None, (r.reason, ', '.join(r.names[:NAMED]))))})"
            for r in self.refused))
        more = f" and {len(refused) - SHOWN} more" if len(refused) > SHOWN else ""
        return "; ".join(filter(None, (
            f"refused by the gateway, not by the target: {', '.join(refused[:SHOWN])}{more}" if refused else "",
            "" if self.whole else f"{RN.GONE}: what did not answer then says nothing of the target")))


def during(d: Path, began: float, ended: float, *, enforce: bool, timeout: float = 10.0) -> Span:
    """What the gateway refused from time `began` to time `ended`, read once its record holds the end, `timeout` seconds
    at most. `enforce`: the engagement asks for one that refuses (`refuses`), so that its silence is no answer."""
    said = state(d)
    whole = said is not None or not enforce
    if said is not None and (enforce or said["mode"] == "enforce"):
        # the gateway dates the file by its last reading of the kernel, whether or not it wrote a line
        noted = poll_until(lambda: _date(_out(d, "contacts.jsonl")) > ended * 1e9 or None, timeout)
        said = state(d)
        whole = noted is not None and said is not None and said["started"] <= began
    return Span(refusals(d, began, ended + timeout), whole)


# ---------------------------------------------------------------- the exchanges

@dataclass(frozen=True)
class Message:
    """A request or an answer as it passed, with as much of its body as is kept. `length` and `sha256` are of the body
    as far as it came, `whole` whether to its end. `t`: when a request went out, or when an answer had ended."""
    t: float
    head: bytes
    body: bytes
    length: int
    sha256: str
    whole: bool

    def header(self, name: str) -> str:
        """The value of header `name`, those of one given more than once joined; "" for none."""
        return ", ".join(v for k, v in self.headers() if k.casefold() == name)

    def headers(self) -> Iterator[tuple[str, str]]:
        for line in self.head.decode("latin-1").split("\r\n")[1:]:
            name, colon, value = line.partition(":")
            if colon:
                yield name, value.strip()

    @functools.cached_property
    def read(self) -> bytes | None:
        """The body as its reader is given it, gzip and deflate undone up to `UNPACKED`; None in an encoding nobody here
        undoes."""
        coding = self.header("content-encoding").casefold()
        if coding in ("", "identity"):
            return self.body
        if coding not in ("gzip", "x-gzip", "deflate"):
            return None
        for form in (47, -15):                  # gzip or zlib by its first bytes, then a deflate without either's
            with contextlib.suppress(zlib.error):
                return zlib.decompressobj(form).decompress(self.body, UNPACKED)
        return None

    @property
    def lacks(self) -> str:
        """What of the body `read` does not hold, "" for nothing."""
        if self.read is None:
            return "its body is in an encoding nobody here undoes"
        if len(self.body) < self.length:
            return f"of the {self.length} bytes of its body {f'the first {len(self.body)} are' if self.body else 'none is'} kept"
        if len(self.read) >= UNPACKED:
            return f"its body is read to {UNPACKED} bytes"
        return "" if self.whole else "its body was cut short on its way"


@dataclass(frozen=True)
class Exchange:
    """A request of the pod's and its answer, None where none came. `raw`: the file they were read from."""
    id: str
    asked: Message
    answer: Message | None
    raw: bytes

    @property
    def address(self) -> str:
        return self.asked.head.split(b" ", 2)[1].decode("latin-1")


def _messages(raw: bytes) -> Iterator[Message]:
    while raw:
        line, _, raw = raw.partition(b"\n")
        said = json.loads(line)
        head, body = said["head"], said["head"] + said["kept"]
        yield Message(said["t"], raw[:head], raw[head:body], said["length"], said["sha256"], said["whole"])
        raw = raw[body + 1:]


def _held(d: Path, ident: str) -> Path:
    return Path(d) / layout.GATEWAY_DIR / "kept" / ident


def exchange(d: Path, ident: str) -> Exchange | None:
    """The exchange of the line of id `ident`, from the copy `hold` made where there is one; None when none is kept."""
    if not _ID.fullmatch(ident):
        return None
    for file in (_held(d, ident), _out(d, "web") / ident.replace("-", "/")):
        with contextlib.suppress(FileNotFoundError, ValueError, KeyError):
            raw = file.read_bytes()
            asked, *answers = _messages(raw)
            return Exchange(ident, asked, answers[0] if answers else None, raw)
    return None


def hold(d: Path, found: Exchange) -> str:
    """Keep a copy of `found` where neither the pod nor the gateway writes, for as long as the engagement's evidence:
    the sha256 of it."""
    file = _held(d, found.id)
    private_dir(file.parent)
    if not file.exists():
        write_atomic(file, found.raw)
    return hashlib.sha256(found.raw).hexdigest()


def held_digest(d: Path, ident: str) -> str | None:
    """The sha256 of the copy `hold` made of exchange `ident`; None when it is gone."""
    try:
        return hashlib.sha256(_held(d, ident).read_bytes()).hexdigest()
    except FileNotFoundError:
        return None


def kept_from(d: Path) -> float:
    """The time before which lines may be gone, 0.0 for none: that of the oldest line of a log that has all its
    generations, the last of which each rotation drops."""
    def oldest(name: str) -> float:
        try:
            with _out(d, name).open(errors="replace") as fh:
                return next((float(x["t"]) for x in _records([fh.readline()])), 0.0)
        except FileNotFoundError:
            return 0.0
    return max(map(oldest, ("contacts.jsonl.1", WEB_LOGS[-1])))


class Proxied(NamedTuple):
    """The addresses on whose web ports the gateway's proxy takes a connection before it asks the target; `every` of
    them where it reads all the web."""
    some: frozenset[str]
    every: bool

    def __contains__(self, host: object) -> bool:
        return self.every or host in self.some


def proxied(d: Path | None) -> Proxied:
    """Where the proxy of the gateway of engagement directory `d` answers, by the rules it was given and the names it
    resolved; nowhere with no gateway (None)."""
    if d is None:
        return Proxied(frozenset(), False)
    given, names = _object(_in(d)) or {}, _object(_out(d, "names.json")) or {}
    return Proxied(frozenset((*given.get("shared", ()), *(h for h in given.get("paths", ()) if address(h) is not None),
                              *(a for a, said in names.items() if said.get("read")))), bool(given.get("bump")))


def inside_domains(d: Path) -> tuple[list[str], list[str]] | None:
    """The domains found or given whose names the gateway of engagement directory `d` asks at the client's server alone,
    and those it asks there first; None where its rules name no VPN."""
    given = _object(_in(d)) or {}
    if not given.get("resolvers"):
        return None
    alone, first = ([p.removeprefix("*.") for p in given[key] if p not in ALWAYS_INSIDE] for key in ("inside", "both"))
    return alone, first


def behind(attrs: Mapping[str, Any], slug: str) -> bool:
    """Whether the container of inspect `attrs` stands behind the gateway of engagement `slug`: the gateway's inner
    network is its only one."""
    return set((attrs.get("NetworkSettings") or {}).get("Networks") or ()) == {f"magi-in-{slug}"}
