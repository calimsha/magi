"""Whether what a condition of a dead end waits for is there: the one reading of its entry (`models.Wait`).

A right is asked of `access`, a port of the map, a host of the scope's entries and rules. The names of a host and of a realm
are tied when it is asked, so an entry that uses one name is met by a record under another. No reading shows a judgement: the
record that meets one is named (`deadend.meet`)."""
from __future__ import annotations

from collections.abc import Collection, Mapping
from typing import TYPE_CHECKING, Any

from . import access as AC
from . import closures as CL
from . import dead_ends as DE
from . import rows as RW
from .secret_gate import shown_cred

if TYPE_CHECKING:
    from .store import EventStore

Entry = Mapping[str, Any]           # a `models.Wait`, as an event or a dead end holds it


def met(st: Mapping, mp: Mapping, entries: Collection[Entry]) -> list[str]:
    """What shows that each of `entries` is met, "" for one that is not. A right counts on a session's word and in doubt too."""
    def shows(w: Entry) -> str:
        if w["kind"] == "right":
            return _right(st, mp, w)
        if w["kind"] == "port":
            return _port(mp, w)
        return _scope(st, mp, w) if w["kind"] == "scope" else ""
    return [shows(w) for w in entries]


def _right(st: Mapping, mp: Mapping, w: Entry) -> str:
    """The oldest right that is what `w` says: at least as strong, at its place, and of its account, realm and service where it
    names them. With no host it is one of the realm's accounts on any host, or of the host's own where the realm is a host."""
    account, realm, service, at = (w.get(k) for k in ("account", "realm", "service", "at"))
    domain = AC.domain_of(st, realm) if realm else ""
    of_realm = () if w.get("host") else AC.held(st, mp, domain, at=AC.DIRECTORY)
    for r in (*of_realm, *AC.held_at(st, mp, [w.get("host") or w["realm"]])):
        if (r.strength < AC.STRENGTH[w["right"]] or at not in (None, r.place) or service not in (None, r.service)
                or account and account.casefold() != r.account.casefold()):
            continue
        if not realm or r.realm == domain or r.realm == r.host and realm in RW.row_names(mp, r.host):
            who = AC.account_label(r._asdict()) if r.account else shown_cred({"cred": r.creds[0]})[0]
            return f"{who} holds {AC.right_text(r) if r.host else AC.strength_text(r)}"
    return ""


def _port(mp: Mapping, w: Entry) -> str:
    for h in RW.hosts_of(mp, w["host"]):
        if any((p["port"], p.get("proto") or "tcp") == (w["port"], w["proto"]) for p in RW.open_ports([h])):
            return f"{w['port']}/{w['proto']} is open on {h['host']}"
    return ""


def _scope(st: Mapping, mp: Mapping, w: Entry) -> str:
    """The scope holds a host by any of its names, while nothing excludes it by another."""
    names = sorted(RW.row_names(mp, w["host"]))
    inside = next(filter(CL.covered(st, "in", "allow"), names), None)
    return f"{inside} is in scope" if inside is not None and not any(map(CL.excluded(st), names)) else ""


def refusal(store: EventStore, entries: Collection[Entry]) -> str | None:
    """Why no condition of a dead end may wait for `entries`: the run holds what one of them waits for."""
    found = zip(entries, store.read(lambda st, mp: met(st, mp, entries)), strict=True)
    held = "; ".join(f"`{DE.wait_words(w)}` ({by})" for w, by in found if by)
    return (f"the run holds what a condition waits for: {held}. Work the route, or name what is still missing; where that was "
            "seen to be otherwise, it is recorded first") if held else None
