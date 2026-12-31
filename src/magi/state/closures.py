"""The hosts closed because one of them began to refuse us. The pass writes a deny (`scope.rule`) for the host
a scout handed back as blocked, or a pipeline's run recorded as refusing, and for each host of the list that
shares its CDN, its WAF or one of its addresses; the `group` of each rule is the host that refused. They stay
closed until the operator removes the rule of one, which opens the group. The groups are read from the rules'
records in the log."""
from __future__ import annotations

from collections.abc import Callable, Collection, Iterable, Mapping
from typing import TYPE_CHECKING, Any, Final, NamedTuple

from magi.addresses import covers, entry_term, pattern_term
from magi.redaction import redact_secret_text

from . import scanned as SC
from .tracks import hostkey

if TYPE_CHECKING:
    from magi.addresses import Term

    from .changes import Changes
    from .log import Log
    from .store import EventStore


OPENS: Final = "magi scope rule remove"
KINDS: Final = ("scope.rule", "scope.rule_remove")      # the records the groups are read from
RECORDS: Final = (*KINDS, "pipeline.run")      # and those `owed` is


class Group(NamedTuple):
    """The `hosts` closed because `host` began to refuse us: `why` says so, with the sign that was seen, at `ts`, the last
    time it did."""
    host: str
    why: str
    ts: str
    hosts: tuple[str, ...]

    @property
    def opens(self) -> str:
        """What the operator types to open the group: the rule of the host that refused may be his own since."""
        return f"{OPENS} {self.host if self.host in self.hosts else self.hosts[0]}"


def closed(log: Log) -> tuple[Group, ...]:
    """The groups that stand closed, oldest first, each with those of its hosts whose rule is still the pass's."""
    held: dict[str, Mapping[str, Any]] = {}
    for e in log.tail(0, KINDS):
        held.pop(e["host"], None)
        if e.get("group"):
            held[e["host"]] = e
    groups: dict[str, list[Mapping[str, Any]]] = {}
    for e in held.values():
        groups.setdefault(e["group"], []).append(e)
    return tuple(Group(g, es[-1]["note"], es[-1]["ts"], tuple(e["host"] for e in es)) for g, es in groups.items())


def shut(groups: Iterable[Group]) -> frozenset[str]:
    """Every host of `groups`."""
    return frozenset(h for g in groups for h in g.hosts)


def _entry(kind: str, value: str) -> Term | None:
    """What an entry of the scope covers, a url its host."""
    return entry_term("host", hostkey(value)) if kind == "url" else entry_term(kind, value)


def _any(terms: Collection[Term | None]) -> Callable[[str], bool]:
    return lambda host: any(covers(t, host) for t in terms)


def covered(st: Mapping[str, Any], section: str, action: str) -> Callable[[str], bool]:
    """Whether an entry of scope `section` or an `action` rule of state `st` covers a host or an address."""
    return _any([*(_entry(x["kind"], x["value"]) for x in st.get("scope") or () if x["section"] == section),
                 *(pattern_term(r["host"]) for r in st.get("scope_rules") or () if r["action"] == action)])


def moved(ch: Changes) -> Callable[[str], bool]:
    """Whether an entry or a rule that change set `ch` made or took back covers a host or an address."""
    return _any([*(_entry(*key.split(":", 1)) for key in ch.parts.get("scope") or ()), *map(pattern_term, ch.parts.get("scope_rules") or ())])


def excluded(st: Mapping[str, Any]) -> Callable[[str], bool]:
    """Whether scope.out or a deny rule of state `st` covers a host or an address."""
    return covered(st, "out", "deny")


def owed(log: Log) -> list[tuple[str, str, str]]:
    """(host, sign, row) of each host a run recorded as refusing (`models.Silent`: `turned`) that no rule was made for or taken
    from since: the groups the pass has still to close (`closing`)."""
    held: dict[str, tuple[str, str]] = {}
    for e in log.tail(0, RECORDS):
        if e["kind"] in KINDS:
            held.pop(e["host"], None)
        else:
            held.update((h, (e["pipeline"], e["scope_item"])) for g in e.get("silent") or () if g["cause"] == "turned" for h in g["hosts"])
    return [(h, f"after {pipeline} ran it refused the page it had answered with before", row) for h, (pipeline, row) in held.items()]


def closing(store: EventStore, host: str, sign: str, scope_item: str) -> list[dict[str, Any]]:
    """The records that close `host`, which began to refuse us by `sign`, and the hosts `scanned.sharing`
    gives with it, to be applied together. A host excluded already is left as it is; [] when `host` is one."""
    with store.pinned():
        out = excluded(store.state)
        hosts = [h for h in SC.sharing(store.map, host, [h.host for h in store.ranking().hosts]) if not out(h)]
    if host not in hosts:
        return []
    why = f"{host} began to refuse us: {redact_secret_text(' '.join(sign.split()))}"
    return [*({"kind": "scope.rule", "host": h, "action": "deny", "note": why, "group": host} for h in hosts),
            {"kind": "journal", "category": "operator", "scope_item": scope_item,
             "text": f"{len(hosts)} host(s) closed until you run `{OPENS} {host}`: {why}. They are that host and those that share "
                     "its CDN or an address with it. The other hosts go on, and so does a scan that had started. "
                     f"Closed: {', '.join(hosts)}"}]
