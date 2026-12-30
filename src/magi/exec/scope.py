"""The scope check: what decides a call before it runs, from the destinations `magi.exec.extract` reads in it. The order
of a decision is told in docs/architecture/scope.md ("Decision order"), what it guarantees in docs/security.md (S1, S2).

- An exclusion (scope.out, an operator's deny) comes before all that admits; only an `implicit` destination passes it.
- A contact with a link-local address, or a range that holds one, is admitted by scope.in or an operator's rule alone. It
  is never taken for the pod's own: an address is compared without its interface, so on another link it is a neighbour's.
- An address examples are written with (`magi.addresses.documentation`) is a destination only where an entry, an operator's
  rule or a record of a host holds it.
- Only a name scope.in covers derives: its public addresses and its canonical name are in scope. A tooling, login-only,
  advisory or excluded name, and one only a rule allows, derive nothing.
- A name whose lookup the pod did not answer is unread, which is not a name that resolves to nothing: it derives
  nothing, and what can be compared only through it is refused under every policy.
- A name the run made for the pod is the pod (`_is_pod`): what a fixture says of it counts only while the pod bears the
  address and resolves the name to nothing else. It enters no scope and derives nothing.
- Names resolve in the pod or not at all, never on the host."""
from __future__ import annotations

import ipaddress
import threading
import time
from collections.abc import Callable, Collection, Iterable, Iterator, Mapping, Sequence
from copy import copy
from dataclasses import dataclass, field, replace
from fnmatch import fnmatchcase
from functools import cache, cached_property
from itertools import chain
from typing import TYPE_CHECKING, Any, Literal, overload

from magi.addresses import (
    PRIVATE_NETS,
    Name,
    Term,
    address,
    address_key,
    covers,
    documentation,
    entry_term,
    hostname,
    in_domain,
    less_link_local,
    link_local,
    network,
    pattern_term,
    private,
    special,
    unicast,
)
from magi.engagement.models import (
    Engagement,
    Names,
    ProvidedCredential,
    ScopeEntry,
    is_login_only,
    names_default,
)
from magi.engagement.profile import OwnerProfile, tooling_hosts
from magi.exec.extract import (
    IPV4,
    KNOWN_TLDS,
    Env,
    destination,
    destinations,
    placeholder,
)
from magi.exec.extract.assembly import Found, Named, found
from magi.exec.extract.tables import LAB_TLDS, Reader
from magi.exec.extract.walk import walk
from magi.state import closures as CL
from magi.state import fixtures as FX
from magi.state import rows as RW

if TYPE_CHECKING:
    from magi.exec.service import Route
    from magi.state import EventStore
    from magi.state.modes import Contact


# Why the scope refuses a destination. `unread`: the pod did not answer a lookup its comparison with an exclusion or a
# held target needs; `link-local`: undeclared too, and only the operator declares one (`magi.addresses.link_local`).
type Class = Literal["excluded", "held", "random", "unread", "link-local", "undeclared"]
# The order of a decision's refusals: the lowest comes first, among equals the first found.
RANK: Mapping[Class, int] = {"excluded": 0, "held": 0, "random": 1, "unread": 2, "link-local": 3, "undeclared": 3}


@dataclass(frozen=True)
class Verdict:
    reason: str
    host: str              # the offending destination token (ip, cidr or hostname)
    kind: Class
    # of a merely undeclared verdict: every destination of the decision the scope does not declare, each once, this one
    # first (`mcp/worker.py::_enforce`: ctf auto-scope's per-call cap, the vendor hosts under `allow`)
    undeclared: tuple[Verdict, ...] = field(default=(), compare=False)
    # of a held verdict: the scope.in entry of the target that covers `host` (`ScopeCheck.held`)
    held: ScopeEntry | None = field(default=None, compare=False)

    @property
    def explicit(self) -> bool:
        """Whether no role and no unknown-host policy lets `host` through."""
        return TABLE["reached"][self.kind] == "refuse"

    @property
    def unread(self) -> bool:
        return self.kind == "unread"

    @property
    def link_local(self) -> bool:
        return self.kind == "link-local"


def first(rows: Iterable[Verdict]) -> Verdict | None:
    """The refusal among `rows` that comes first (`RANK`), no row asked for past one that nothing precedes; a merely
    undeclared one lists every such row."""
    lead, undeclared = None, dict[str, Verdict]()
    for v in rows:
        if RANK[v.kind] == 0:
            return v
        if not v.explicit:
            undeclared.setdefault(v.host, v)
        if lead is None or RANK[v.kind] < RANK[lead.kind]:
            lead = v
    return lead if lead is None or lead.explicit else replace(lead, undeclared=tuple(undeclared.values()))


def patterns(hosts: Iterable[str], suffixes: Collection[str]) -> list[str]:
    """The names of an index as a file holds them: `*.<name>` for one that covers what lies under it."""
    return sorted(f"*.{h}" if h in suffixes else h for h in hosts)


Addresses = list[tuple[str, ipaddress.IPv4Network | ipaddress.IPv6Network]]


def implicit(tok: str, net: ipaddress.IPv4Network | ipaddress.IPv6Network | None = None) -> bool:
    """A destination every command may name: `localhost` (`net` None: a name), or a single address (`tok` no CIDR)
    that is `special` and not link-local (`link_local`)."""
    if net is None:
        return tok == "localhost"
    return "/" not in tok and special(net.network_address) and not link_local(net)


def explicit(ips: Iterable[tuple[str, Any]], hosts: Iterable[str]) -> list[str]:
    """The destinations of `ips` and `hosts` but those every command may name (`implicit`), in this order."""
    return [*(t for t, n in ips if not implicit(t, n)), *(h for h in hosts if not implicit(h))]


HELD = "held back by the scope order"     # how a verdict's reason names a target `ScopeCheck.held` holds
# ADR-0040's table: what a destination comes to by where it stands (the tiers of `Found`) and why the scope refuses it.
# `policy`: refused unless the session's role and the unknown-host policy let it through; a pair not here passes unsaid.
TABLE: Mapping[str, Mapping[Class, Literal["refuse", "policy", "note"]]] = {
    "reached": {"excluded": "refuse", "held": "refuse", "random": "refuse", "unread": "refuse", "link-local": "policy",
                "undeclared": "policy"},
    "named": {"excluded": "refuse", "held": "refuse", "unread": "refuse", "link-local": "note", "undeclared": "note"},
    "linked": {"excluded": "note", "held": "note", "link-local": "note", "undeclared": "note"},
    "aside": {"excluded": "note", "held": "note"},
}
# The sentences of a note, in their order: the classes each is of, what it says of them and of a command that reaches one.
_NOTED: tuple[tuple[tuple[Class, ...], str, str], ...] = (
    (("held",), f"{HELD} from this row", "refused"),
    (("excluded",), "excluded from the scope", "refused"),
    (("link-local", "undeclared"), "outside the declared scope", "checked as usual"))


@dataclass(frozen=True)
class Assessment:
    """What one command line names, by its tiers (`extract.assembly.Found`), and what `TABLE` makes of each against the
    scope as it is when asked: the operator's rules are read live, so a caller that adds one asks again."""
    scope: ScopeCheck | None
    random: str = ""       # `<tool> <option>` of a tool told to pick its targets at random (`nmap -iR`), or ""
    reached: Named = ([], [])
    named: Named = ([], [])
    linked: Named = ([], [])
    aside: Named = ([], [])

    @property
    def contacts(self) -> bool:
        """Whether the line contacts any destination that is not implicit."""
        ips, hosts = self.reached
        return bool(self.random) or any(not implicit(t, n) for t, n in ips) or any(not implicit(h) for h in hosts)

    def verdict(self, allowed: Collection[str] = (), *, held: bool = True) -> Verdict | None:
        """The refusal of the line that comes first (`first`), or None. The mentions are decided apart from the contacts
        and after them: neither derives anything for the other. `allowed` and `held`: as `ScopeCheck.rows`."""
        if (sc := self.scope) is None:
            return None
        rows = (v for tier, (ips, hosts) in (("reached", self.reached), ("named", self.named))
                for v in sc.rows(ips, hosts, allowed, held=held) if TABLE[tier][v.kind] != "note")
        picked = [Verdict(f"{self.random} picks random targets: never in scope", self.random, "random")] if self.random else []
        return first(chain(rows, picked))

    def note(self, allowed: Collection[str] = ()) -> str:
        """`NOTE: …` naming what the line only mentions that a command could not reach as it is, or "": each destination
        beside all the line names, one only unread left out. `allowed`: as `ScopeCheck.rows`."""
        if (sc := self.scope) is None:
            return ""
        apart = {"named": self.named, "linked": self.linked, "aside": self.aside}
        each = [(tier, t) for tier, (ips, _) in apart.items() for t, _ in ips]
        each += [(tier, h) for tier, (_, hosts) in apart.items() for h in hosts]
        named = (self.reached, *apart.values())
        refused = sc.each([d for ips, _ in named for d in ips], [h for _, hosts in named for h in hosts], allowed) if each else {}
        found = [v for tier, at in each if (v := refused.get(at)) is not None and v.kind in TABLE[tier]]
        notes: list[str] = []
        for kinds, why, then in _NOTED:
            if said := [v.host for v in found if v.kind in kinds]:
                notes.append(f"NOTE: {', '.join(said)} mentioned, not contacted — {why}; a command that reaches "
                             f"{'it' if len(said) == 1 else 'them'} is {then}.")
        return "\n".join(notes)


def assess(read: Found, scope: ScopeCheck | None = None) -> Assessment:
    """What a line names (`read`: `extract.assembly.found` of its product), against `scope` (None: there is none)."""
    return Assessment(scope, read.random, read.reached, read.named, read.linked, read.aside)


def _resolves_nothing(host: str) -> tuple[set[str], str]:
    return set(), ""


# ctf auto-scope: destinations a ctf engagement may add to scope on first contact
AUTO_SCOPE_PREFIX = {4: 16, 6: 48}                  # the widest network of each version one contact may add
# A cloud provider's metadata service or a cluster's API server, which the pod's own platform answers: the names under a
# lab TLD (`fnmatch` patterns, `*` spanning labels) and the addresses in an auto-scope network.
METADATA_NAMES = ("metadata.google.internal", "metadata.azure.internal", "instance-data.ec2.internal",
                  "instance-data.*.compute.internal", "kubernetes.default.svc.*")
METADATA_ADDRESSES = tuple(ipaddress.ip_address(a) for a in ("fd00:ec2::254", "fd20:ce::254", "fd00:c1::a9fe:a9fe", "100.100.100.200"))
# The rule in the words a refusal carries.
AUTO_SCOPE_TEXT = (f"a private address ({', '.join(map(str, PRIVATE_NETS))}) or a dotted lab-TLD name "
                   f"({', '.join('.' + t for t in sorted(LAB_TLDS))}), never a cloud metadata service's or a "
                   f"cluster API's name or address ({', '.join(METADATA_NAMES + tuple(map(str, METADATA_ADDRESSES)))})")


def lab_name(host: str) -> bool:
    """Whether the name `host` ends in a suffix no public name has (`LAB_TLDS`)."""
    return host.rpartition(".")[2] in LAB_TLDS


def auto_scopable(host: str) -> bool:
    """Whether a self-scoping mode may take `host` in at all (which it does by itself: `exec/takein.py`): a private
    network of `AUTO_SCOPE_PREFIX` at the widest or a dotted lab name, but no placeholder and no metadata service."""
    if (net := network(host)) is None:
        return ("." in host and lab_name(host) and not placeholder(host)
                and not any(fnmatchcase(host.lower(), m) for m in METADATA_NAMES))
    if net.prefixlen < AUTO_SCOPE_PREFIX[net.version] or any(a in net for a in METADATA_ADDRESSES):
        return False
    return private(net)


# Networks a derived address may never land in besides the special ones: private, CGNAT, ULA (where docker networks
# and their gateways live) and "this network".
NOT_DERIVABLE_NETS = PRIVATE_NETS + (ipaddress.ip_network("0.0.0.0/8"),)


def _inside(net, nets: Iterable) -> bool:
    """Whether network `net` lies inside one of `nets` of its address family: the test of inclusion."""
    return any(net.subnet_of(n) for n in nets if n.version == net.version)


def _overlapping(net, nets: Iterable) -> list:
    """The networks of `nets` of `net`'s address family that it overlaps, one holding the other: the test of
    exclusion, which a range meets when it holds an excluded address."""
    return [n for n in nets if n.version == net.version and net.overlaps(n)]


def _sized(nets: list) -> tuple[frozenset, list]:
    """(those of `nets` of one address, the wider ones): a wide scope's thousands of addresses are found by a lookup."""
    return frozenset(n for n in nets if n.num_addresses == 1), [n for n in nets if n.num_addresses > 1]


def _holds(tok: str, parts: list, how: str) -> str:
    """Why range `tok` is refused for the excluded `parts` it holds: they are named and the range is to be split."""
    names = [str(p.network_address) if p.num_addresses == 1 else str(p) for p in parts]
    listed = names[0] if len(names) == 1 else ", ".join(names[:-1]) + " and " + names[-1]
    return (f"{tok} holds {listed}, {'which is' if len(names) == 1 else 'which are'} {how}: split the range to leave "
            f"{'it' if len(names) == 1 else 'them'} out")


UNREAD = "the pod could not be asked what {name} resolves to"     # how a verdict's reason names an unread lookup
# A held target's entry with the networks, names and wildcard domains it covers (`ScopeCheck._add`).
type Held = tuple[ScopeEntry, list, set[str], set[str]]
# Networks, names and wildcard domains, as `ScopeCheck._index` fills them.
type Index = tuple[list, set[str], set[str]]


# Where a check reads the operator's scope rules (the ledger's `scope_rules`): a store, as its ledger holds them at each
# decision; a ledger state, as that snapshot holds them; None: there are none.
type RuleSource = EventStore | Mapping[str, Any] | None


class ScopeCheck:
    """The scope that destinations are decided against: its entries are fixed when it is built, the operator's rules
    read at each decision (`_rules`)."""

    def __init__(self, in_entries: Iterable[ScopeEntry], out_entries: Iterable[ScopeEntry], extras: Iterable[str],
                 advisory: Iterable[str], rules: RuleSource, login_only: Iterable[str] = (),
                 held: Iterable[ScopeEntry] = (), names: Names | None = None):
        self.rules = rules                        # the operator's decisions, read once per decision (`_rules`)
        self._names: Names | None = names                       # `scope.names` as the engagement sets it (`names`)
        # `scope.login_only`: never `in` (`classify`); a worker's check also has them among its extras
        self.login_only: tuple[str, ...] = tuple(login_only)
        # (addresses, canonical name) of a hostname, asked per name while no `resolve_many` is set: none
        self.resolver: Callable[[str], tuple[set[str], str]] = _resolves_nothing
        # a lookup is kept `resolve_ttl`, or `resolve_retry` when it answered no address and no canonical name or the
        # pod did not answer it
        self.resolve_ttl, self.resolve_retry = 600.0, 15.0
        # names -> {name: (addresses, canonical name)} in one call, the pod's resolver once bound (`bind_pod`): a name
        # its answer lacks is unread (`resolved`)
        self.resolve_many: Callable[[list[str]], dict[str, tuple[set[str], str]]] | None = None
        # name -> (time looked up, for expiry alone; the number of its batch, which says which of two lookups is later;
        # the answer, None: unread); written under `_dns_lock`: a session's tool calls decide on their own threads
        self._dns: dict[str, tuple[float, int, tuple[set[str], str] | None]] = {}
        self._dns_lock = threading.Lock()
        self._batches = 0                         # the batches of names asked so far, each numbered as it starts
        # () -> the pod's own interface addresses; refreshed after `self_ttl`, or `self_retry` when an address misses
        self.self_source: Callable[[], set[str]] | None = None
        self.self_ttl, self.self_retry = 300.0, 15.0
        self._self: tuple[float, frozenset[str]] | None = None
        # () -> the pod's routes, None when it could not be asked (`takein.py`)
        self.route_source: Callable[[], Sequence[Route] | None] | None = None
        self.nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
        self.hosts: set[str] = set()
        self.suffixes: set[str] = set()          # wildcard domains: *.example.com → example.com
        self.out_nets: list = []
        self.out_hosts: set[str] = set()
        self.out_suffixes: set[str] = set()
        for e in in_entries:
            self._add(e, self.nets, self.hosts, self.suffixes)
        # scope.in's own, before any extra joins them: derivation's names, and the only networks a link-local lies in
        self.scope_hosts, self.scope_suffixes, self.scope_nets = set(self.hosts), set(self.suffixes), list(self.nets)
        self.scope_names = {h for h in self.scope_hosts if not IPV4.fullmatch(h)}
        self.scope_single, self.scope_wide = _sized(self.scope_nets)
        for e in out_entries:
            self._add(e, self.out_nets, self.out_hosts, self.out_suffixes)
        # the plausible TLDs of free text, scope.in's among them; scope.out adds its dotted names whole and no TLD, or a
        # denied misreading (`j.doe.ext`) would make every name under its last label a destination
        self.tlds = set(KNOWN_TLDS)
        for h in list(self.hosts) + list(self.suffixes):
            if "." in h:
                self.tlds.add(h.rsplit(".", 1)[-1])
        self.tlds |= {h for h in self.out_hosts if "." in h} | {"." + s for s in self.out_suffixes}
        for x in extras:
            x = hostname(str(x))
            if (term := pattern_term(x)) is None:
                continue
            self._index(term, self.nets, self.hosts, self.suffixes)
            if not isinstance(term, ipaddress.IPv4Network | ipaddress.IPv6Network) and "." in x:
                self.tlds.add(x.rsplit(".", 1)[-1])
        self.single, self.wide = _sized(self.nets)
        # a cve session's advisory hosts: exact names a command may reach once no exclusion names them; never scope
        # (`classify`), never resolved, and nothing is derived from them
        self.advisory: frozenset[str] = frozenset(h for h in (hostname(str(x)) for x in advisory) if h)
        self.tlds |= {h.rsplit(".", 1)[-1] for h in self.advisory if "." in h}
        # the targets the scope order holds back from the session's row (`from_engagement`'s `held`), each with what it
        # covers; they are scope.in entries too
        self.held: list[Held] = []
        for e in held:
            nets, hosts, suffixes = [], set(), set()
            self._add(e, nets, hosts, suffixes)
            self.held.append((e, nets, hosts, suffixes))

    @staticmethod
    def _index(term: Term, nets: list, hosts: set, suffixes: set) -> None:
        """Hold what `term` (`magi.addresses.entry_term`) covers in the lookups `_host_in` and `_inside` read: a network
        in `nets`, a name in `hosts`, and in `suffixes` too when the names under it are covered."""
        if isinstance(term, Name):
            hosts.add(term.name)
            if term.subdomains:
                suffixes.add(term.name)
        else:
            nets.append(term)

    @staticmethod
    def _add(e: ScopeEntry, nets: list, hosts: set, suffixes: set) -> None:
        if (m := e.matcher) is None:
            return
        if (term := entry_term(*m)) is None:
            if e.kind == "cidr":
                raise ValueError(f"{e.value.strip()!r} does not appear to be an IPv4 or IPv6 network")
            return
        ScopeCheck._index(term, nets, hosts, suffixes)

    @overload
    @classmethod
    def from_engagement(cls, eng: Engagement, *, rules: RuleSource = None) -> ScopeCheck: ...
    @overload
    @classmethod
    def from_engagement(cls, eng: Engagement, owner: OwnerProfile, contact: Contact, pods_cfg: dict | None = None, *,
                        advisory: Iterable[str] = (), rules: RuleSource = None,
                        held: Iterable[ScopeEntry] = ()) -> ScopeCheck | None: ...
    @classmethod
    def from_engagement(cls, eng: Engagement, owner: OwnerProfile | None = None, contact: Contact | None = None,
                        pods_cfg: dict | None = None, *, advisory: Iterable[str] = (), rules: RuleSource = None,
                        held: Iterable[ScopeEntry] = ()) -> ScopeCheck | None:
        """`eng`'s declared scope alone, or with `owner` a worker session's: also the hosts its commands reach beside
        the scope, `advisory` and `held`. None where `contact` is `none`: the gates stand in for the check there."""
        if owner is None:
            return cls(eng.scope.in_, eng.scope.out, (), (), rules, eng.scope.login_only, names=eng.scope.names)
        if contact == "none":
            return None
        return cls(eng.scope.in_, eng.scope.out, tooling_hosts(eng, owner, pods_cfg or {}), advisory, rules,
                   eng.scope.login_only, held, eng.scope.names)

    @classmethod
    def from_entries(cls, in_entries: Iterable[ScopeEntry], out_entries: Iterable[ScopeEntry] = (), *,
                     rules: RuleSource = None, names: Names | None = None) -> ScopeCheck:
        """A check over the scope entries given, `names` as `scope.names`: no tooling, advisory or login-only host."""
        return cls(in_entries, out_entries, (), (), rules, names=names)

    def bind_pod(self, pod) -> None:
        """Resolve names in `pod`, let a command name the pod's own addresses and read its routes. Each is asked of the
        pod only once a decision needs it."""
        self.resolve_many = pod.resolve_many
        self.self_source = pod.self_addresses
        self.route_source = pod.routes
        self.refresh()

    def refresh(self) -> None:
        """Forget cached resolutions and pod addresses (a VPN reconnect, a pod recreate)."""
        self._dns.clear()
        self._self = None

    # ---------------------------------------------------------------- matching

    @cached_property
    def names(self) -> Names:
        """Whether the scope's names are public or the inside's: as the engagement says, else `names_default`."""
        return self._names or names_default(self.scope_nets)

    def internal(self, host: str) -> bool:
        """Whether `host` is a name of the client's inside network, which nobody outside is told (ADR-0068). Read of the
        scope alone: a look-up would tell it."""
        return address_key(host) is None and (self.names == "internal" or lab_name(host))

    def exclusions(self, rules: list[dict] | None = None) -> tuple[list, set[str], set[str]]:
        """The networks, the names and the wildcard domains excluded: scope.out's and those the scope rules deny
        (`rules`, a decision's own; None: as they are now)."""
        nets, hosts, suffixes = list(self.out_nets), set(self.out_hosts), set(self.out_suffixes)
        for r in self._rules() if rules is None else rules:
            if r.get("action") == "deny" and (term := pattern_term(str(r.get("host", "")))) is not None:
                self._index(term, nets, hosts, suffixes)
        return nets, hosts, suffixes

    def opened(self, allowed: Collection[str] = ()) -> tuple[Index, Index, Index]:
        """What `decide` admits for some session with nothing resolved: the excluded, which stands above the others;
        what scope.in and the allow rules cover and the tooling networks; tooling, login-only and advisory names."""
        rules = self._rules(allowed)
        nets, hosts, suffixes = self._declared(rules)
        # the tooling networks, which admit no link-local address
        nets += [n for net in self.nets[len(self.scope_nets):] for n in less_link_local(net)]
        return self.exclusions(rules), (nets, hosts, suffixes), ([], self.hosts | self.advisory, self.suffixes)

    def _declared(self, rules: list[dict]) -> Index:
        """What scope.in and the allow rules among `rules` cover."""
        nets, hosts, suffixes = list(self.scope_nets), set(self.scope_hosts), set(self.scope_suffixes)
        for r in rules:
            if r.get("action") == "allow" and (term := pattern_term(str(r.get("host", "")))) is not None:
                self._index(term, nets, hosts, suffixes)
        return nets, hosts, suffixes

    def followed(self) -> tuple[Index, Index]:
        """Where a page of a target may lead a tool of the harness, with nothing resolved: what it may not (excluded,
        login-only or held back), which stands above the other, and what is of the scope (`holds`)."""
        rules = self._rules()
        nets, hosts, suffixes = self.exclusions(rules)
        for term in filter(None, map(pattern_term, self.login_only)):
            self._index(term, nets, hosts, suffixes)
        for _, held, names, under in self.held:
            nets, hosts, suffixes = [*nets, *held], hosts | names, suffixes | under
        return (nets, hosts, suffixes), self._declared(rules)

    def reader(self, store: EventStore) -> ScopeCheck:
        """This check as a reader of what is stored asks it (`holds`), the denies of the closed groups left out: a
        closure (`state/closures.py`) refuses calls and hides nothing."""
        shut, out = CL.shut(CL.closed(store.log)), copy(self)
        out.rules = {"scope_rules": [r for r in self._rules() if r["host"] not in shut]}
        return out

    def _host_in(self, host: str, hosts: set, suffixes: set) -> bool:
        return host in hosts or any(in_domain(host, s) for s in suffixes)

    def self_addresses(self, max_age: float | None = None) -> frozenset[str]:
        """The pod's own addresses, re-read when the cached set is older than `max_age` (default `self_ttl`): none
        of them link-local, though the source lists one."""
        if self.self_source is None:
            return frozenset()
        now = time.monotonic()
        if self._self is not None and now - self._self[0] < (self.self_ttl if max_age is None else max_age):
            return self._self[1]
        found = frozenset(str(a) for a in (address(str(x)) for x in self.self_source()) if a is not None
                          and unicast(a))
        self._self = (now, found)
        return found

    def is_self(self, tok: str) -> bool:
        """Whether `tok` is one of the pod's own interface addresses."""
        return self.self_source is not None and (tok in self.self_addresses()
                                                 or tok in self.self_addresses(self.self_retry))

    def routes(self) -> Sequence[Route] | None:
        """The pod's routes as they are now (a foothold's tunnel adds one), None when the pod could not be asked."""
        return () if self.route_source is None else self.route_source()

    # ---------------------------------------------------------------- derived scope + operator rules

    def resolved(self, hosts: Iterable[str], before: Mapping[str, tuple[set[str], str] | None] | None = None
                  ) -> dict[str, tuple[set[str], str]]:
        """{name: (addresses, canonical name)} of those of `hosts` whose lookup was read, a kept one or one asked here;
        a name left out is unread. `before`: what this decision read of other names (None: unread), not asked again."""
        now = time.monotonic()
        read: dict[str, tuple[set[str], str] | None] = dict(before or {})
        stale: list[str] = []
        for h in dict.fromkeys(hosts):
            if h in read:
                continue
            hit = self._dns.get(h)
            if hit and now - hit[0] < (self.resolve_ttl if hit[2] and any(hit[2]) else self.resolve_retry):
                read[h] = hit[2]
            else:
                stale.append(h)
        if stale:
            with self._dns_lock:
                self._batches += 1
                batch = self._batches
            fresh = self.resolve_many(stale) if self.resolve_many else {h: self.resolver(h) for h in stale}
            with self._dns_lock:
                for h in stale:
                    got = fresh.get(h)
                    # an answer that comes back late replaces nothing newer, an unread one included
                    if (hit := self._dns.get(h)) is None or hit[1] < batch:
                        self._dns[h] = (now, batch, None if got is None else (set(got[0]), got[1]))
                # as kept by now: what another decision learnt while this one waited on the pod decides this one too
                for h in (*read, *stale):
                    if (hit := self._dns.get(h)) is not None:         # none: forgotten meanwhile (`refresh`)
                        read[h] = hit[2]
        return {h: got for h, got in read.items() if got is not None}

    def _derivation_names(self, in_hosts: Iterable[str]) -> list[str]:
        """The names derivation resolves: scope.in's own and the command's that a scope.in entry covers (`in_hosts`:
        a wildcard's members count once seen). What an extra, tooling or login-only, resolves to is not in scope."""
        return sorted(self.scope_names.union(h for h in in_hosts if not IPV4.fullmatch(h)))

    @staticmethod
    def _derived(found: Mapping[str, tuple[set[str], str]], sources: Iterable[str]) -> tuple[set[str], set[str]]:
        """The addresses and canonical names derived from what lookup `found` answered for `sources`. Special addresses
        and those in NOT_DERIVABLE_NETS are dropped, and an unread name derives nothing."""
        ips: set[str] = set()
        names: set[str] = set()
        for a, c in (found[h] for h in sources if h in found):
            ips |= {str(x) for x in map(address, a) if x is not None and not special(x)
                    and not any(x in n for n in NOT_DERIVABLE_NETS if n.version == x.version)}
            if c:
                names.add(c)
        return ips, names

    @staticmethod
    def _resolves(name: str, addrs: Iterable[str],
                  refuse: Callable[[str, ipaddress.IPv4Network | ipaddress.IPv6Network], Verdict | None]
                  ) -> Verdict | None:
        """The verdict refusing `name`, which the scope admits, for the first of its addresses `addrs` that `refuse`
        refuses, or None: an exclusion or a held target holds however its address is named."""
        for x in sorted({x for x in map(address, addrs) if x is not None}, key=str):
            if (v := refuse(str(x), ipaddress.ip_network(x))) is not None:
                return replace(v, reason=f"{name} resolves to {x}: {v.reason}", host=name)
        return None

    def _held_reach(self, found: Mapping[str, tuple[set[str], str]], sources: Iterable[str]) -> list[Held]:
        """`held`, each target also covering the addresses but special ones and the canonical name that lookup `found`
        answered for those of derivation's `sources` it covers (`_held_unread`: the first it did not answer for)."""
        out: list[Held] = []
        for e, nets, hosts, suffixes in self.held:
            for a, c in (found[h] for h in sources if h in found and self._host_in(h, hosts, suffixes)):
                nets = [*nets, *(ipaddress.ip_network(x) for x in map(address, sorted(a)) if x is not None and not special(x))]
                hosts = hosts | {c} if c else hosts
            out.append((e, nets, hosts, suffixes))
        return out

    def _held_unread(self, found: Mapping[str, tuple[set[str], str]], sources: Iterable[str]) -> str | None:
        """The first of derivation's `sources` a held target covers that lookup `found` holds no answer for, or None:
        while there is one, the addresses that target covers are not all known."""
        return next((h for h in sources if h not in found
                     and any(self._host_in(h, hosts, suffixes) for _e, _nets, hosts, suffixes in self.held)), None)

    @staticmethod
    def _unread(tok: str, name: str, against: str) -> Verdict:
        """The verdict refusing destination `tok` as unread: it cannot be compared with `against` because the pod did
        not answer the lookup of `name` (`tok` itself, or a held target's name)."""
        why = UNREAD.format(name="it" if name == tok else name)
        return Verdict(f"{tok} cannot be compared with {against}: {why}", tok, "unread")

    def _excludes_addresses(self, rules: list[dict]) -> bool:
        """Whether an exclusion can hold an address: scope.out holds an address or a network, or a deny in `rules` names
        one. A name's exclusion never matches an address, so without one nothing a name resolves to refuses it."""
        return bool(self.out_nets) or any(r.get("action") == "deny" and network(str(r.get("host", ""))) is not None
                                          for r in rules)

    def _admits_alone(self, name: str, rules: list[dict]) -> bool:
        """Whether `decide` admits `name` with nothing derived: a scope.in, tooling or login-only host, or a name an
        allow rule in `rules` covers that is no advisory host (one is reached as named, never resolved)."""
        return self._host_in(name, self.hosts, self.suffixes) \
            or name not in self.advisory and self._rule_for(name, rules) == "allow"

    def _rules(self, allowed: Collection[str] = ()) -> list[dict]:
        """The operator's scope rules as they are now, then an allow for each of `allowed` (none for a check that reads
        no rules): read once per decision."""
        if self.rules is None:
            return []
        held = (self.rules if isinstance(self.rules, Mapping) else self.rules.state).get("scope_rules") or []
        return [*held, *({"host": h, "action": "allow"} for h in allowed)] if allowed else held

    def _recorded(self) -> set[str] | None:
        """The names and addresses the ledger's map and inventory hold hosts by; None where the check reads a state, which has
        neither."""
        if self.rules is None or isinstance(self.rules, Mapping):
            return set() if self.rules is None else None
        with self.rules.borrowed() as (_st, mp):
            placed = RW.placement(mp)
            return {*(n for h in placed.hosts for n in RW.called(h)), *chain.from_iterable(placed.own.values()),
                    *self.rules.inventory.hosts()}

    def nobodys(self, net: ipaddress.IPv4Network | ipaddress.IPv6Network, rules: list[dict] | None = None) -> bool:
        """Whether `net`, which no exclusion covers, is of addresses examples are written with, and neither scope.in, an allow
        rule (`rules`: a decision's own; None: as they are now) nor a record holds one of them."""
        return (documentation(net) and not _overlapping(net, self._declared(self._rules() if rules is None else rules)[0])
                and (held := self._recorded()) is not None and not any(covers(net, h) for h in held))

    def _made(self) -> dict[str, str]:
        """The names the run's own fixtures give an address of the pod, each under its two spellings: in full, and its first
        label alone."""
        if self.rules is None or isinstance(self.rules, Mapping):
            return {}
        made = [name for name, at in FX.names(self.rules.log, self.rules.state) if self.is_self(at)]
        return {name.partition(".")[0]: name for name in made} | {name: name for name in made}

    def _is_pod(self, h: str, name: str, rules: list[dict]) -> bool:
        """Whether spelling `h` of `name` (`_made`) is the pod: the pod resolves both to nothing else, and where `h` is a label
        no exclusion covers `name` and no other host that the scope, a rule or a record names bears it."""
        got = self.resolved((h, name))
        if any(n not in got or not all(self.is_self(str(address(a))) for a in got[n][0]) for n in (h, name)):
            return False
        return h == name or self._exclusion(name, None, rules) is None and all(
            o == name or o.partition(".")[0] != h
            for o in (*self.hosts, *self._declared(rules)[1], *self.exclusions(rules)[1], *(self._recorded() or ())))

    @staticmethod
    def _rule_hits(tok: str, rules: list[dict]) -> tuple[str | None, bool]:
        """(the host of the first deny rule that matches `tok`, whether an allow rule matches it). A network matches an
        allow rule it lies inside and a deny rule it overlaps, so a range that holds a denied address is denied."""
        net = network(tok)
        denied: str | None = None
        allowed = False
        for r in rules:
            h, action = str(r.get("host", "")).lower(), str(r.get("action"))
            if not h:
                continue
            if net is not None:
                if (other := network(h)) is None:
                    continue            # not a CIDR rule: keep scanning the remaining rules
                hit = bool(_overlapping(net, [other])) if action == "deny" else _inside(net, [other])
            else:
                hit = covers(pattern_term(h), tok)
            if hit and action == "deny":
                denied = denied or h
            elif hit and action == "allow":
                allowed = True
        return denied, allowed

    @classmethod
    def _rule_for(cls, tok: str, rules: list[dict]) -> str | None:
        """allow | deny | None from the operator's scope rules `rules`: a deny that matches wins over every allow."""
        denied, allowed = cls._rule_hits(tok, rules)
        return "deny" if denied is not None else "allow" if allowed else None

    def _covered(self, tok: str, net: ipaddress.IPv4Network | ipaddress.IPv6Network | None, nets: list,
                 hosts: set[str], suffixes: set[str], how: str) -> str | None:
        """Why destination `tok` (`net`: its network, None for a hostname) is `how`: `hosts`, `suffixes` or `nets`
        covers it, or it is a range that holds one of `nets`; None when neither."""
        if net is None:
            return f"{tok} is {how}" if self._host_in(tok, hosts, suffixes) else None
        if parts := _overlapping(net, nets):
            return f"{tok} is {how}" if _inside(net, parts) else _holds(tok, parts, how)
        return None

    def _exclusion(self, tok: str, net: ipaddress.IPv4Network | ipaddress.IPv6Network | None,
                   rules: list[dict]) -> str | None:
        """Why destination `tok` (`net`: its network, None for a hostname) is excluded, or None. No scope.in entry,
        derived address, pod address or allow rule overrides it, and a range that holds an excluded part is excluded."""
        if (why := self._covered(tok, net, self.out_nets, self.out_hosts, self.out_suffixes,
                                 "explicitly out of scope")) is not None:
            return why
        denied, _allowed = self._rule_hits(tok, rules)
        if denied is None:
            return None
        if net is not None and (part := network(denied)) is not None and not _inside(net, [part]):
            return _holds(tok, [part], "denied by the operator")
        return f"{tok} was denied by the operator"

    def _excluded(self, tok: str, net: ipaddress.IPv4Network | ipaddress.IPv6Network | None,
                  rules: list[dict]) -> Verdict | None:
        """The verdict refusing destination `tok` (`net`: its network, None for a hostname) for its exclusion
        (`_exclusion`), or None."""
        return Verdict(why, tok, "excluded") if (why := self._exclusion(tok, net, rules)) is not None else None

    def _held_by(self, tok: str, net: ipaddress.IPv4Network | ipaddress.IPv6Network | None,
                 held: list[Held]) -> Verdict | None:
        """The verdict refusing destination `tok` (`net`: its network, None for a hostname) for the first of `held`
        (`_held_reach`) that covers it, or None."""
        for e, nets, hosts, suffixes in held:
            if (why := self._covered(tok, net, nets, hosts, suffixes, HELD)) is not None:
                return Verdict(why, tok, "held", held=e)
        return None

    def classify(self, host: str) -> str:
        """For one IP, CIDR or hostname: 'excluded', else 'login-only' (never a target, whatever entry or allow rule
        covers it), else 'in', else 'tooling' (a host only a session's commands reach), else 'unknown'."""
        h = hostname(host)
        net = network(h)
        tok = str(net) if net else h
        rules = self._rules()
        if self._exclusion(tok, net, rules) is not None:
            return "excluded"
        if self.login_only and (net is None or net.num_addresses == 1) \
                and is_login_only(str(net.network_address) if net else h, self.login_only):
            return "login-only"
        if (net in self.scope_single or _inside(net, self.scope_wide) if net
                else self._host_in(h, self.scope_hosts, self.scope_suffixes)) or self._rule_for(tok, rules) == "allow":
            return "in"
        if net in self.single or _inside(net, self.wide) if net else self._host_in(h, self.hosts, self.suffixes):
            return "tooling"
        return "unknown"

    def holds(self, host: str) -> bool:
        """Whether `host` (an address, a network or a name) is of the scope (`classify`: `in`). Whether a command may go
        there is `decide`'s."""
        return self.classify(host) == "in"

    def nothing_outside(self, name: str) -> bool:
        """Whether every address the pod resolves `name` to is in scope or a tooling host's, none included; False when
        the pod did not answer (`resolved`)."""
        got = self.resolved([name]).get(name)
        return got is not None and all(self.classify(a) in ("in", "tooling") for a in got[0])

    def entry_for(self, host: str) -> str | None:
        """The `scope.in` entry that covers `host` (a name or an address), as the check holds it: the network, the host
        name, or the longest domain it lies under. None when none does: an operator's allow is no entry."""
        h = hostname(host)
        if (a := address(h)) is not None:
            return next((str(n) for n in self.scope_nets if a.version == n.version and a in n), None)
        if h in self.scope_hosts:
            return h
        return max((d for d in self.scope_suffixes if in_domain(h, d)), key=len, default=None)

    def verdict(self, command: str, reader: Reader = Reader.CONTENT, env: Env | None = None) -> Verdict | None:
        """The first destination `command` may not reach, or None: `assess(…).verdict()` of its walk as `reader` reads
        it, its variables traced on top of `env`."""
        return assess(found(walk(command), reader, env, self.tlds), self).verdict()

    def destinations(self, text: str) -> tuple[Addresses, list[str]]:
        """The destinations `text` names (`extract.destinations`, this check's plausible TLDs), the implicit ones left
        out."""
        ips, hosts = destinations(text, self.tlds)
        return [(t, n) for t, n in ips if not implicit(t, n)], [h for h in hosts if not implicit(h)]

    def destination_verdict(self, host: str, allowed: Collection[str] = ()) -> Verdict | None:
        """The verdict for one bare host argument (gui_rdp/gui_vnc), canonicalised by `extract.destination`;
        ValueError when it is not a single host name or address. `allowed`: as `decide`."""
        return self.decide(*destination(host), allowed)

    def held_named(self, text: str, hosts: Iterable[str] = ()) -> Verdict | None:
        """The verdict refusing the first destination a gate request names, by `hosts` or in `text`, that a held target
        covers, whatever exclusion covers it too, or None. An unread one passes: a request contacts nothing."""
        if not self.held:
            return None
        named: list[tuple[Addresses, list[str]]] = []
        for h in filter(None, (h.strip() for h in hosts)):
            try:
                named.append(destination(h))
            except ValueError:
                named.append(self.destinations(h))
        named.append(self.destinations(text))
        each = [([d], []) for ips, _ in named for d in ips] + [([], [n]) for _, names in named for n in names]
        return next((v for d in each for v in self.rows(*d) if v.kind == "held"), None)

    def decide(self, ips: Addresses, hosts: list[str], allowed: Collection[str] = (), *,
               held: bool = True) -> Verdict | None:
        """The refusal of these destinations that comes first (`first`), or None; the arguments: as `rows`."""
        return first(self.rows(ips, hosts, allowed, held=held))

    def each(self, ips: Addresses, hosts: list[str], allowed: Collection[str] = ()) -> dict[str, Verdict]:
        """Of these destinations, decided together, each the scope refuses with the refusal of it that comes first
        (`RANK`); the arguments: as `rows`."""
        out: dict[str, Verdict] = {}
        for v in sorted(self.rows(ips, hosts, allowed), key=lambda v: RANK[v.kind]):
            out.setdefault(v.host, v)
        return out

    def rows(self, ips: Addresses, hosts: list[str], allowed: Collection[str] = (), *, held: bool = True) -> Iterator[Verdict]:
        """Why the scope refuses each of these destinations: all against the exclusions and what is declared, then, with
        `held`, against the targets held back. `allowed`: decided as operator allows after the ledger's rules."""
        ips = [(t, n) for t, n in ips if not implicit(t, n)]
        hosts = [h for h in hosts if not implicit(h)]
        if not ips and not hosts:
            return
        rules = self._rules(allowed)
        sources = self._derivation_names(h for h in hosts if self._host_in(h, self.scope_hosts, self.scope_suffixes))
        made = cache(self._made)
        alone = [h for h in hosts if self._admits_alone(h, rules) or h in made() and self._is_pod(h, made()[h], rules)]
        excludes = self._excludes_addresses(rules)
        # The names of the first lookup: derivation's, with those admitted alone when an exclusion or a held target can
        # hold an address. The second (`found`) is of the canonical names admitted, and answers the first ones as kept then.
        asked = [*sources, *(alone if excludes or self.held else ())]
        looked = cache(lambda: self.resolved(asked))

        @cache
        def derived() -> tuple[set[str], set[str]]:       # (addresses, canonical names); an excluded name derives nothing
            _, out, under = self.exclusions(rules)
            return self._derived(looked(), [h for h in sources if not self._host_in(h, out, under)])
        found = cache(lambda: self.resolved(
            [h for h in hosts if h not in alone and h in derived()[1] and h not in self.advisory],
            {h: looked().get(h) for h in asked}))

        def advisory_only(h: str) -> bool:            # reached as named, never resolved
            return h in self.advisory and not self._host_in(h, self.hosts, self.suffixes)

        for tok, net in ips:                  # scope.out and operator denies first: nothing in scope overrides them
            if (v := self._excluded(tok, net, rules)) is not None:
                yield v
                continue
            link = link_local(net)
            if _inside(net, self.scope_nets) if link else net in self.single or _inside(net, self.wide):
                continue
            if "/" not in tok and self.is_self(tok):
                continue                      # the pod's own address: a listener, a callback (LHOST)
            if "/" not in tok and tok in derived()[0]:
                continue                      # what a scope.in name resolves to (CDN edge, load balancer)
            if self._rule_for(tok, rules) == "allow" or self.nobodys(net, rules):
                continue
            why = (f": it {'holds link-local addresses' if '/' in tok else 'is a link-local address'}, which only "
                   "scope.in or an operator's scope rule admits") if link else ""
            yield Verdict(f"{tok} is not in scope{why}", tok, "link-local" if link else "undeclared")
        for h in hosts:
            if (v := self._excluded(h, None, rules)) is not None:
                yield v
            elif advisory_only(h):
                continue
            elif h not in alone and h not in derived()[1]:
                yield Verdict(f"{h} is not in scope", h, "undeclared")
            elif not excludes:
                continue
            elif (got := found().get(h)) is None:
                yield self._unread(h, h, "scope.out and the operator's denies")
            elif (v := self._resolves(h, got[0], lambda t, n: self._excluded(t, n, rules))) is not None:
                yield v                       # what it resolves to is excluded, however it is admitted
        if not held or not self.held:
            return
        reach = cache(lambda: self._held_reach(found(), sources))
        blind = cache(lambda: self._held_unread(found(), sources))        # a held target's name the pod did not answer for
        targets = f"the targets {HELD}"
        for tok, net in ips:
            if (v := self._held_by(tok, net, reach())) is not None:
                yield v
            elif (name := blind()) is not None:
                yield self._unread(tok, name, targets)
        for h in hosts:
            if advisory_only(h) or h not in alone and h not in derived()[1]:
                continue
            if (v := self._held_by(h, None, reach())) is not None:
                yield v
            elif (got := found().get(h)) is None:
                yield self._unread(h, h, targets)
            elif (v := self._resolves(h, got[0], lambda t, n: self._held_by(t, n, reach()))) is not None:
                yield v
            elif got[0] and (name := blind()) is not None:
                yield self._unread(h, name, targets)


def login_scope(eng: Engagement, pc: ProvidedCredential) -> ScopeCheck | None:
    """What provided login `pc` is for: the `scope.in` entries its `targets` name. None where it names none: the whole
    scope."""
    return ScopeCheck.from_entries(e for e in eng.scope.in_ if e.value in pc.targets) if pc.targets else None
