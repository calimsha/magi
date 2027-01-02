"""What a condition of a dead end waits for (`models.Wait`), and what shows that it is met: the one reading of such an entry.

A right is asked of `access`, a port of the map, a host of the scope's entries and rules. The names of a host and of a realm
are tied when it is asked, so an entry that uses one name is met by a record under another. These the coordinator's pass meets
(`due`). No reading shows a judgement: the record that meets one is named (`deadend.meet`)."""
from __future__ import annotations

from collections.abc import Callable, Collection, Iterable, Mapping, Sequence
from functools import cache, partial
from typing import TYPE_CHECKING, Any, Final, NamedTuple

from magi.addresses import hostname

from . import access as AC
from . import closures as CL
from . import dead_ends as DE
from . import placement as PL
from . import rows as RW
from .secret_gate import shown_cred

if TYPE_CHECKING:
    from .changes import Changes
    from .store import EventStore

Entry = Mapping[str, Any]           # a `models.Wait`, as an event or a dead end holds it
# the parts of the change feed (`changes.py`) that move what `due` answers
MOVED_BY: Final = AC.MOVED_BY | {"dead_ends", "scope_rules"}


class Shown(NamedTuple):
    """What shows that an entry is met: in words, the host as the ledger names it there, and for a right the position of its
    record (`access.Witness`)."""
    words: str
    host: str
    login: int = 0


class Waiting(NamedTuple):
    """A condition that a record can meet: its dead end, its number there and what it waits for."""
    deadend: str
    condition: int
    entry: Entry


def met(st: Mapping, mp: Mapping, entries: Collection[Entry], hosts: Collection[str] | None = None) -> list[Shown | None]:
    """What shows that each of `entries` is met, None for one that is not. Each kind is asked once for all of them. A right counts
    on a session's word and in doubt too. `hosts`: where alone the account of a realm with no host is looked for."""
    of: dict[str, list[Entry]] = {}
    for w in entries:
        of.setdefault(w["kind"], []).append(w)
    asked = {"right": partial(_rights, hosts=hosts), "port": _ports, "scope": _scopes}
    shows = {kind: asked[kind](st, mp, waits) for kind, waits in of.items() if kind in asked}
    return [shows[w["kind"]](w) if w["kind"] in shows else None for w in entries]


def asks(w: Entry, strength: int, account: str, place: str, service: str) -> bool:
    """Whether a right of `strength` that `account` has at `place`, and at `service` where that is one, is what `w` says."""
    return (strength >= AC.STRENGTH[w["right"]] and w.get("at") in (None, place) and w.get("service") in (None, service)
            and (w.get("account") or account).casefold() == account.casefold())


def _called(mp: Mapping, hosts: Collection[str], *, lists: bool = False) -> dict[str, list[dict]]:
    """Each of `hosts` with the map hosts that are called so. One that was only recorded for its row is another host."""
    out: dict[str, list[dict]] = {n: [] for n in hosts}
    for h in RW.hosts_naming(mp, out, lists=lists):
        for n in out.keys() & {*RW.called(h)}:
            out[n].append(h)
    return out


def _names(mp: Mapping, hosts: Collection[str]) -> dict[str, list[str]]:
    """Each of `hosts` with every name it goes by."""
    return {n: sorted({n, *(name for h in of for name in RW.called(h))}) for n, of in _called(mp, hosts).items()}


def _rights(st: Mapping, mp: Mapping, waits: Collection[Entry], hosts: Collection[str] | None) -> Callable[[Entry], Shown | None]:
    """The oldest right that is what a wait says. With no host it is one of the realm's accounts on any host, or of the host's
    own where the realm is a host."""
    domain, names = cache(lambda realm: AC.domain_of(st, realm)), cache(lambda host: AC.machines(st, mp, (host,))[host].called)
    on = AC.held_at(st, mp, {w.get("host") or w["realm"] for w in waits})
    within = {d: AC.held(st, mp, d, at=AC.DIRECTORY, hosts=hosts) for d in {domain(w["realm"]) for w in waits if not w.get("host")}}

    def shows(w: Entry) -> Shown | None:
        realm = w.get("realm")
        for r in (*(() if w.get("host") else within[domain(realm)]), *on[w.get("host") or w["realm"]]):
            if asks(w, r.strength, r.account, r.place, r.service) and (
                    not realm or r.realm == domain(realm) or r.realm == r.host and realm in names(r.host)):
                who = AC.account_label(r._asdict()) if r.account else shown_cred({"cred": r.creds[0]})[0]
                return Shown(f"{who} holds {AC.right_text(r) if r.host else AC.strength_text(r)}", r.by.host, r.by.seq)
        return None
    return shows


def opens(h: Mapping, w: Entry) -> bool:
    """Whether the port of `w` is open on map host `h`."""
    return any((p["port"], p.get("proto") or "tcp") == (w["port"], w["proto"]) for p in RW.open_ports([h]))


def _ports(_st: Mapping, mp: Mapping, waits: Collection[Entry]) -> Callable[[Entry], Shown | None]:
    on = _called(mp, {w["host"] for w in waits}, lists=True)

    def shows(w: Entry) -> Shown | None:
        h = next((h for h in on[w["host"]] if opens(h, w)), None)
        return None if h is None else Shown(f"{w['port']}/{w['proto']} is open on {h['host']}", h["host"])
    return shows


def _scopes(st: Mapping, mp: Mapping, waits: Collection[Entry]) -> Callable[[Entry], Shown | None]:
    """The scope holds a host by any of its names, while nothing excludes it by another."""
    named, inside, outside = _names(mp, {w["host"] for w in waits}), CL.covered(st, "in", "allow"), CL.excluded(st)

    def shows(w: Entry) -> Shown | None:
        name = next(filter(inside, named[w["host"]]), None)
        return None if name is None or any(map(outside, named[w["host"]])) else Shown(f"{name} is in scope", name)
    return shows


def stands(st: Mapping, mp: Mapping, w: Entry, host: str, login: int, ways: Callable[[Collection[str]], Iterable[AC.Row]]) -> bool:
    """Whether the ledger a meeting is written in bears out what `met` read of `w` on `host`: the port open there, the right that
    the record at `login` gave there (`ways`: the rows of a host), a host no scope.out entry excludes. An approval, a review and
    the operator's rules are operations, which the write of a fact does not see."""
    key = hostname(host)
    names = AC.machines(st, mp, (key,))[key].called if w["kind"] == "right" else _names(mp, (key,))[key]
    if w.get("host") and w["host"] not in names:
        return False
    if w["kind"] == "port":
        return (h := RW.host_keyed(mp, host)) is not None and opens(h, w)
    if w["kind"] == "scope":
        return not CL.excluded(st)(host)
    return any(asks(w, AC.gave(r, login), r["account"], r["place"], r["service"] if r["place"] == AC.SERVICE else "") for r in ways((host,)))


def due(st: Mapping, mp: RW.MapView, ch: Changes, log: Callable[[int, Collection[str]], Iterable[Mapping]]) -> list[dict[str, Any]]:
    """The meetings to record of the dead ends that change set `ch` can have opened, each by its first condition that is met.
    `log`: as `access.moved` takes it."""
    waits = mp.tables.kept("waits", None, lambda: tuple(
        Waiting(d["id"], n, w) for d in st.get("dead_ends") or () if DE.conditional(d)
        for n, _, w in DE.conditions(d) if w["kind"] != DE.JUDGEMENT), frozenset({"dead_ends"}))
    waits, hosts = _concerned(st, mp, ch, log, waits) if waits else ((), None)
    out: dict[str, dict[str, Any]] = {}
    for w, by in zip(waits, met(st, mp, [w.entry for w in waits], hosts), strict=True):
        if by is not None:
            out.setdefault(w.deadend, {"kind": "deadend.meet", "deadend": w.deadend, "condition": w.condition,
                                       "wait": w.entry["kind"], "host": by.host, **({"login": by.login} if by.login else {})})
    return [*out.values()]


def _concerned(st: Mapping, mp: RW.MapView, ch: Changes, log: Callable[[int, Collection[str]], Iterable[Mapping]],
               waits: Sequence[Waiting]) -> tuple[Sequence[Waiting], Collection[str] | None]:
    """Those of `waits` that change set `ch` can have met: a new one; one whose host was mapped anew; a right where a way moved
    (`access.moved`), or of a domain whose names did; and a scope that an entry or a rule of the set covers. With them the hosts
    the ways that moved are on, where nothing else can have met one of an older condition; None for any host."""
    ends, mapped, domains, *scope = (ch.parts.get(part, ()) for part in ("dead_ends", "hosts", "directory", "scope", "scope_rules"))
    ways = AC.moved(st, mp, ch, log)
    if ways is None or ends is None or mapped is None or domains is None or None in scope:
        return waits, None
    on = [w.entry.get("host") or w.entry["realm"] for w in waits]
    asked, mapped = {*on, *(host for host, _ in ways)}, {*map(hostname, mapped)}
    keyed = mp.tables.named(frozenset(asked))           # the index alone: a wait's host is asked for its keys, never its row
    at = {n: {*map(hostname, PL.machine(st, (n, *keyed.get(n, ()))))} for n in asked}
    there = {k for host, _ in ways for k in at[host]}
    realms = {n for _, realm in ways if realm for n in (realm, AC.domain_of(st, realm))}
    named = _names(mp, {w.entry["host"] for w in waits if w.entry["kind"] == "scope"} if any(scope) else ())
    covers = CL.moved(ch)

    def concerned(w: Waiting, host: str) -> bool:
        keys, realm = at[host], w.entry.get("realm")
        if w.deadend in ends or not keys.isdisjoint(mapped):
            return True
        if w.entry["kind"] != "right":
            return any(map(covers, named.get(w.entry["host"], ())))
        domain = AC.domain_of(st, realm) if realm else ""
        return (not there.isdisjoint(keys) or domain in domains
                or not w.entry.get("host") and not realms.isdisjoint(AC.domain_names(st, domain)))
    return [w for w, host in zip(waits, on, strict=True) if concerned(w, host)], None if ends or domains else {host for host, _ in ways}


def refusal(store: EventStore, entries: Collection[Entry]) -> str | None:
    """Why no condition of a dead end may wait for `entries`: the run holds what one of them waits for."""
    found = zip(entries, store.read(lambda st, mp: met(st, mp, entries)), strict=True)
    held = "; ".join(f"`{DE.wait_words(w)}` ({by.words})" for w, by in found if by is not None)
    return (f"the run holds what a condition waits for: {held}. Work the route, or name what is still missing; where that was "
            "seen to be otherwise, it is recorded first") if held else None
