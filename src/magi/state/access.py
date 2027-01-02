"""What the run holds, where and how strongly, and what came of each use of a credential: the one reader of the
projection `access` (`fold/leases.py`). `docs/architecture/ledger.md` tells which records it holds (Credentials and
accounts).

A right is an account at a place with a strength. Its ways are the credentials and services it was shown with, and it is
as strong as the strongest way that stands (`held`). The projection keeps a row for each account, realm, host, service,
credential and place under the names the record used (`KEY`). The names are tied when asked (`_Tied`), a host by the machine
that holds its address (`machines`), and so is whether a way stands, since the map, the directory, an approval and a review
may come later. A row holds what the ledger said of the credential at its records: a username corrected later makes new ones.
What a record does not say is "": the service, or the host of a use whose command did not spell it. The realm is the
account's domain, else the host, whose own account it then is. A use on a range is a try of the range, and of no host in it.

It is the one count of an account's tries too (`counted`): those reserved before they were sent (`login.try`) and the
refused logins read since. What a login counts for and what guards it go by the names of its own host (`_names`), so a record
that joins an address to a host moves no count."""
from __future__ import annotations

import json
import re
from collections.abc import Callable, Collection, Iterable, Iterator, Mapping, Sequence
from datetime import datetime, timedelta
from functools import cache, cached_property, reduce
from operator import itemgetter
from types import MappingProxyType
from typing import TYPE_CHECKING, Any, Final, NamedTuple, TypedDict

from magi.addresses import address, host_matches, hostname, network
from magi.clock import parse_stamp, utc_stamp
from magi.redaction import looks_like_secret

from . import accounts as AC
from . import chain_links as CL
from . import directory as D
from . import facets as FC
from . import facts as FT
from . import leases as LS
from . import models as M
from . import placement as PL
from . import rows as RW
from . import tracks as TR
from .secret_gate import shown_cred
from .text import cut

if TYPE_CHECKING:
    from .changes import Changes

ACCESS: Final = "access"
KINDS: Final = ("cred.set", "cred.use", "login.seen", "login.try")
UNSEEN, OPENED, RUNS, ADMIN, REFUSED = "unseen", "opened", "runs", "admin", "refused"
RIGHTS: Final = ("", OPENED, RUNS, ADMIN)       # what a login gave, the weakest first: a strength is a place in it
LOGS_IN, RUNS_COMMANDS, ADMINISTERS = 1, 2, 3
STRENGTH: Final[Mapping[M.RightAsked, int]] = {"logs-in": LOGS_IN, "runs": RUNS_COMMANDS, "administers": ADMINISTERS}
HOST, SERVICE, DIRECTORY = "host", "service", "directory"       # where a right stands; the first two are `LoginSeen.place`
WORD, DATABASE = "word", "database"
WITHHELD: Final = "account withheld"            # an account whose name reads as a secret, where a view names it
KEY: Final = ("account", "realm", "host", "service", "cred", "place")
SHOWN: Final = ("opened_at", "runs_at", "admin_at")     # by strength, where a tool, the check or a database last showed it
COLUMNS: Final = (*KEY, "answer", "basis", "count", "first_seq", "first_ts", "last_seq", "last_ts", "best", *SHOWN,
                  "said", "said_at", "finding", "link", "doubted_at", "ended_at", "word_at")
USE: Final = ("seq", "worker", "cred", "account", "realm", "host", "ts", "settled")
# the parts of the change feed (`changes.py`) that move what `held` answers. `account.set` alone writes an approval, and a
# `cred.set` what a credential derives from
MOVED_BY: Final = frozenset({"login.seen", "cred.set", "account.set", "findings", "directory", "scope", "hosts", PL.ADDRESSES,
                                  "attack_chain"})
# the position of what no record said, of what a database says without a time, and one after every record
NEVER, UNDATED, LATER = -1, 0, 1 << 62

Row = dict[str, Any]


# ---------------------------------------------------------------- what a record says of a way

def right(answer: str) -> int:
    """The place of `answer` in `RIGHTS`, 0 for one that says nothing of a login's right."""
    return RIGHTS.index(answer) if answer in RIGHTS else 0


def host_key(target: str | None) -> str:
    """The host `target` names as a row keeps it: a network as its CIDR, any other as hosts compare
    (`tracks.hostkey`), "" where it names none."""
    t = (target or "").strip()
    if any(ch.isspace() for ch in t):
        return ""
    net = network(t)
    return str(net) if net is not None and net.num_addresses > 1 else TR.hostkey(t)


def account_of(c: Mapping) -> tuple[str, str]:
    """(account, realm) credential row `c` names, the account as recorded: its typed identity, else its username where
    that is one account, else the username whole; "" for what it does not say, and for the realm of a local account,
    whose realm is its host whatever was typed beside it."""
    username = (c.get("username") or "").strip()
    who = AC.Account.model_validate(c["identity"]) if c.get("identity") else AC.named(username)
    return (username, "") if who is None else (who.name, "" if who.kind == "local" else hostname(who.realm or ""))


def whose(st: Mapping, cred: str, derived: Any) -> tuple[str, str]:
    """(account, realm) that credential `cred` is a way to: its own, else that of the nearest one up its derivation, which `derived`, the
    view of that projection, tells; "" for a way to several, and where none names one."""
    rows = (RW.find(st["cred_approvals"], "cred", ref) for ref in (cred, *derived.chain(cred)))
    c = next((c for c in rows if c is not None and (c.get("identity") or (c.get("username") or "").strip())), None)
    return ("", "") if c is None or not c.get("identity") and AC.named(c["username"]) is None else account_of(c)


def observed(ev: M.LoginSeen) -> list[tuple[tuple[str, ...], str]]:
    """The ways record `ev` speaks of, each once as (its `KEY`, the answer)."""
    return [((account, ev.realm or host, host, ev.service, ev.cred, ev.place), answer)
            for answer, hosts in ev.answers.items() for host, names in hosts.items() for account in names or ("",)]


def answer_row(pair: tuple[str, ...], answer: str, ev: M.LoginSeen, seq: int, ts: str) -> Row:
    """The row of way `pair` that record `ev` alone gives with `answer`. A database keeps no time, so what it relates is no
    attempt and stands behind every answer that has one."""
    basis, strength = ev.basis, right(answer)
    dated, word, refused = basis != DATABASE, basis == WORD, answer == REFUSED
    said, at = word and strength, seq if dated else UNDATED
    return dict(zip(COLUMNS, (
        *pair, answer, basis, int(dated), seq, ts if dated else "", seq, ts if dated else "", strength,
        *(at if strength == n and not word else NEVER for n in range(1, len(RIGHTS))),
        said or 0, seq if said else NEVER, ev.finding or "" if said else "", CL.key_of(ev.link) if said and ev.link else "",
        seq if refused and not word else NEVER, seq if refused and word else NEVER, seq if word else NEVER), strict=True))


def _newness(r: Row) -> tuple[bool, int]:
    """The order of rows by their newest answer: one that has a time first, and of two a database related the stronger."""
    return r["count"] > 0, r["last_seq"] if r["count"] else r["best"]


def joined(a: Row, b: Row) -> Row:
    """The row of two rows of one way, of which `b` holds no older record than `a`, or stands under other names. What a session
    said last replaces what it said before. `fold/leases.py` (`_JOIN`) says the same in SQL."""
    new, word = b if _newness(b) > _newness(a) else a, b if b["said_at"] > a["said_at"] else a
    old = min(a, b, key=lambda r: (not r["count"], r["first_seq"]))
    return {**new, "count": a["count"] + b["count"], "first_seq": old["first_seq"], "first_ts": old["first_ts"],
            "said": word["said"], "said_at": word["said_at"], "finding": word["finding"], "link": word["link"],
            **{k: max(a[k], b[k]) for k in ("best", *SHOWN, "doubted_at", "ended_at", "word_at")}}


def reader(ev: M.LoginSeen) -> str:
    """The session whose own job showed the answers of `ev`, "" for none."""
    who = ev.actor.removeprefix("worker:")
    return who if ev.job and who != ev.actor else ""


def uses_of(ev: M.CredUse | M.LoginSeen, c: Mapping) -> list[tuple[str, ...]]:
    """What record `ev` leaves its session to answer for, as (worker, cred, account, realm, host): a use of a credential,
    `c` its row, and each login below an administrator's that a tool showed with no recorded credential."""
    if isinstance(ev, M.CredUse):
        account, realm = account_of(c)
        host = host_key(ev.target)
        return [(ev.worker, ev.cred, account, realm or host, host)]
    if ev.cred or not (worker := reader(ev)):
        return []
    return [(worker, "", account, ev.realm or host, host) for answer in (OPENED, RUNS)
            for host, names in ev.answers.get(answer, {}).items() for account in names]


def settles(ev: M.LoginSeen, span: str) -> bool:
    """Whether the answers of `ev` show a host of `span`, the range a command of the same session used the credential on."""
    return any(host_matches(host, span) for hosts in ev.answers.values() for host in hosts)


# ---------------------------------------------------------------- the names, tied as the ledger ties them when asked

def domain_of(st: Mapping, realm: str) -> str:
    """The DNS name of the domain realm `realm` names, by the directory's record of its names, else `realm`."""
    return D.dns_name(st, realm) or next(
        (d["domain"] for d in st.get("directory") or () if D.same_domain(realm, d["domain"])), realm)


class _Who(NamedTuple):
    """The identity of an account: its name in any case with its domain, or with what it is local to, its host or at a
    service that service of it. A credential that names no account stands for itself, as its `realm`."""
    account: str
    realm: str
    host: str = ""
    service: str = ""


class Machine(NamedTuple):
    """A host as the rights name it: one machine, whichever of its names and addresses a record used."""
    key: str                # the map host so called, by the address the map keys it by, else the first; or the one that holds it
    keys: frozenset[str]    # the name asked about, the map hosts so called, and every address of theirs (`placement.machine`)
    hosts: tuple[dict, ...]     # the map hosts under `keys`, without their ports and facts

    @property
    def called(self) -> set[str]:
        """Every name of it."""
        return {*self.keys, *(n for h in self.hosts for n in RW.called(h))}


def machines(st: Mapping, mp: Mapping, hosts: Iterable[str]) -> dict[str, Machine]:
    """The machine of each of `hosts`, as a record names it. Only the map's rows of these are read."""
    asked = {*hosts} - {""}
    on: dict[str, list[str]] = {n: [] for n in asked}
    found: dict[str, dict] = {}
    for h in RW.hosts_naming(mp, asked, lists=False):
        for n in asked.intersection(RW.called(h)):
            on[n].append(h["host"])
            found[h["host"]] = h
    keys = {n: PL.machine(st, (n, *of)) for n, of in on.items()}
    if more := set().union(*keys.values()) - found.keys() - asked:
        found.update((h["host"], h) for h in RW.hosts_naming(mp, {*map(hostname, more)}, lists=False) if h["host"] in more)

    def key(n: str) -> str:
        first = min(on[n], key=lambda k: (address(k) is None, hostname(k) != n), default=n)
        return hostname(PL.holder(st, first) or first)
    return {n: Machine(key(n), frozenset(map(hostname, of)), tuple(found[k] for k in sorted(of) if k in found)) for n, of in keys.items()}


class _Tied:
    """What the hosts and realms of rows stand for: a host by its machine (`machines`), a domain under every name the
    directory has for it, and `domain`, the one asked about, under every name of it (`domain_names`) though the directory
    does not hold it yet."""

    def __init__(self, st: Mapping, mp: Mapping, hosts: Iterable[str], domain: str | None = None) -> None:
        self._st = st
        self._domain: dict[str, str] = dict.fromkeys(domain_names(st, domain), domain) if domain is not None else {}
        self._domains = {*self._domain.values(), *(d["domain"] for d in st.get("directory") or ())}
        self._hosts = {n: (m.key, m.called) for n, m in machines(st, mp, hosts).items()}

    def host(self, host: str) -> str:
        return self._hosts[host][0] if host in self._hosts else host

    def called(self, host: str) -> set[str]:
        """Every name of the host asked about as `host`."""
        return self._hosts[host][1] if host in self._hosts else {host}

    def _of(self, r: Mapping) -> tuple[str, bool]:
        """The realm of row `r`, and whether it is its host."""
        realm, at = r["realm"], self.host(r["host"])
        if realm in ("", r["host"]):
            return at, True
        if (domain := self._domain.get(realm)) is None:
            domain = self._domain[realm] = domain_of(self._st, realm)
        return (at, True) if domain not in self._domains and realm in self.called(r["host"]) else (domain, False)

    def realm(self, r: Mapping) -> str:
        return self._of(r)[0]

    def who(self, r: Mapping) -> _Who:
        if not r["account"]:
            return _Who("", r["cred"])
        realm, local = self._of(r)
        return _Who(r["account"].casefold(), realm, *((realm, r["service"] if r["place"] == SERVICE else "") if local else ()))


# ---------------------------------------------------------------- the ways, and the rights they give

class Witness(NamedTuple):
    """The newest record that shows a right at its strength, and the host as that record wrote it."""
    seq: int                # 0 where a database relates the right beside answers that have a time
    host: str


class Way(TypedDict):
    """One credential and service an account was tried with on a host, over every name of each, or its uses that no outcome
    answers. The account is spelled as its newest record did."""
    account: str
    realm: str              # the domain's name, or `host` for an account of the host's own
    host: str
    service: str
    cred: str
    place: str
    answer: str             # the newest
    basis: str              # who gave it (`LoginSeen.basis`), "" for a use
    count: int              # its answers that have a time
    first_seq: int
    first_ts: str
    last_seq: int
    last_ts: str
    best: int               # the strongest right it ever gave, a place in `RIGHTS`
    shown: int              # the right that stands by what a tool, the check or a database showed, 0 for none
    said: int               # the one that stands by what a session said
    doubt: int              # the position of the tool's refusal that puts it in doubt, 0 for none
    settled_at: int         # the newest position by which a use before it is answered
    by: Witness             # of the right that stands


class Right(NamedTuple):
    """An account at a place with a strength."""
    account: str
    realm: str              # the domain's name, or `host` for an account local to the place
    host: str               # "" at a directory
    place: str              # HOST, SERVICE or DIRECTORY
    service: str            # the service it stands at, "" elsewhere
    strength: int           # LOGS_IN, RUNS_COMMANDS or ADMINISTERS
    creds: tuple[str, ...]  # the credentials it stands by, the oldest first
    shown: int              # the strongest a tool, the check or a database showed; a session says the rest
    refusal: tuple[str, str] | None     # the tool's refusal since that puts every way of this strength in doubt: its
    #                                     service, and its time while no later answer hides it
    by: Witness

    @property
    def claimed(self) -> bool:
        """Whether a session says more than a tool showed."""
        return self.strength > self.shown

    @property
    def doubt(self) -> bool:
        return self.refusal is not None


class Use(NamedTuple):
    """A use of a credential on a destination, or with `cred` "" a login a tool showed with no recorded credential."""
    seq: int
    worker: str
    cred: str
    account: str
    realm: str
    host: str               # as the command named it
    ts: str
    doubts: tuple[Way, ...]     # the ways of the credential on the host that a tool's refusal puts in doubt


def _asked(mp: Mapping, question: Callable[[Any], list[Row]]) -> list[Row]:
    """The rows `question` of the projection gives; none for a plain map, which holds no projection."""
    return mp.tables.access(question) if isinstance(mp, RW.MapView) else []


def own_names(si: str) -> set[str]:
    """The names row `si` goes by itself, as a record names a host."""
    return (RW.names_with(si, ()) | {host_key(si)}) - {""}


def _names(st: Mapping, mp: Mapping, si: str) -> set[str]:
    """The names the host of row `si` goes by in a row (`rows.row_names`); a container's own alone, since a host in it is
    not it."""
    held = RW.container_kind(st, TR.host_of(si)) is not None
    return own_names(si) if held else own_names(si) | RW.row_names(mp, si) - {""}


def _machine(st: Mapping, mp: Mapping, si: str) -> set[str]:
    """`_names`, with every name and address of the machine that the host of row `si` is, whether that address has a row of its
    own or not."""
    names = _names(st, mp, si)
    if not st.get(PL.ADDRESSES) or RW.container_kind(st, TR.host_of(si)) is not None:
        return names
    keys = {*own_names(si), *(hostname(h["host"]) for h in RW.hosts_of(mp, si, lists=False))}
    return names.union(*(m.called for m in machines(st, mp, keys).values()))


def names_on(st: Mapping, mp: Mapping, hosts: Collection[str]) -> dict[str, set[str]]:
    """Each of `hosts`, as a way names it, with every name by which a row is on it (`own_names`): `_machine` for all rows,
    asked in one question."""
    within = {hostname(x["value"]) for x in RW.rows_by(st.get("scope") or (), "kind", "domain") if x["section"] == "in"}
    return {n: {n, *(x for x in (*m.keys, *(x for h in m.hosts for x in RW.host_names(h))) if x not in within and RW.container(x) is None)}
            for n, m in machines(st, mp, hosts).items()}


def denied(st: Mapping, mp: Mapping, creds: Collection[str]) -> set[str]:
    """Those of `creds` that are denied, or derive from one that is."""
    rows = {ref: c for ref in creds if (c := RW.find(st["cred_approvals"], "cred", ref)) is not None}
    links = mp.tables.derived(rows) if rows and isinstance(mp, RW.MapView) else {}
    return {ref for ref, c in rows.items() if LS.denied(st, c) or LS.revoked_source(st, links, ref) is not None}


def _rejected(st: Mapping, rows: Collection[Row]) -> set[str]:
    """What the words of `rows` rest on and does not stand: the findings a review rejected, the links taken back."""
    return {f for f in {r["finding"] for r in rows} - {""} if (RW.find(st["findings"], "id", f) or {}).get("review") == "reject"}.union(
        CL.taken_back(st, {r["link"] for r in rows} - {""}))


def gave(r: Row, seq: int) -> int:
    """The strongest right that the record at position `seq` last gave row `r`, 0 for none. What databases alone related stands
    at the position of the strongest relation."""
    if not r["count"]:
        return r["best"] if seq in (UNDATED, r["last_seq"]) else 0
    return max(r["said"] if r["said_at"] == seq else 0, *(n for n, k in enumerate(SHOWN, 1) if r[k] == seq), 0)


def _way(who: _Who, tied: _Tied, of: Sequence[Row], *, barred: bool, rejected: frozenset[str] | set[str]) -> Way:
    """The way of account `who` whose rows are `of`, one under each name. Nothing from before a session's refusal counts, no word
    whose finding was rejected or whose link was taken back does, and a way of a `barred` credential does not stand."""
    r = reduce(joined, of)
    ended, shown_at, shown, given, stands = r["ended_at"], [r[k] for k in SHOWN], 0, LATER, (0, NEVER)
    if not barred:
        standing = [(at, n) for n, at in enumerate(shown_at, 1) if at > ended]
        if standing:
            shown, given, stands = standing[-1][1], max(standing)[0], standing[-1][::-1]
    says = not barred and r["said_at"] > ended and rejected.isdisjoint((r["finding"], r["link"]))
    if says:
        given, stands = max(r["said_at"], given if shown else NEVER), max(stands, (r["said"], r["said_at"]))
    doubt = r["doubted_at"] if r["doubted_at"] > given else 0
    # a word settles every use before it. An answer read settles that of a credential, but for the refusal that puts the way
    # in doubt, which the session confirms
    settled_at = r["word_at"]
    if r["cred"]:
        settled_at = max(settled_at, *shown_at, NEVER if doubt == r["last_seq"] else r["last_seq"])
    x = r if len(of) == 1 else next((x for x in of if gave(x, stands[1]) == stands[0]), r)
    return Way(account=r["account"], realm=who.realm if who.account else tied.realm(r), host=tied.host(r["host"]), service=r["service"], cred=r["cred"],
               place=r["place"], answer=r["answer"], basis=r["basis"], count=r["count"], first_seq=r["first_seq"],
               first_ts=r["first_ts"], last_seq=r["last_seq"], last_ts=r["last_ts"], best=r["best"], shown=shown,
               said=r["said"] if says else 0, doubt=doubt, settled_at=settled_at,
               by=Witness(x["last_seq"] if stands[1] == UNDATED and not x["count"] else max(stands[1], 0), x["host"]))


def _ways(st: Mapping, mp: Mapping, tied: _Tied, rows: list[Row],
          fallen: tuple[set[str], set[str]] | None = None) -> list[tuple[_Who, Way]]:
    """The ways of `rows`, each with the identity of its account. `fallen`: the barred credentials and the rejected findings of
    `rows`, for a caller that asked them of more rows."""
    same: dict[tuple, list[Row]] = {}
    for r in rows:
        same.setdefault((tied.who(r), tied.host(r["host"]), r["place"], r["service"], r["cred"]), []).append(r)
    barred, rejected = fallen or (denied(st, mp, {r["cred"] for r in rows}), _rejected(st, rows))
    return [(who, _way(who, tied, of, barred=cred in barred, rejected=rejected)) for (who, *_, cred), of in same.items()]


def _open(tied: _Tied, uses: list[Row], ways: Iterable[Way]) -> dict[tuple, list[Row]]:
    """Those of `uses` that no outcome answers, the oldest first, by what they are a use of. A later record of the credential
    on the host answers one, and the job's own answer from a host of a range one of the range (`settled`). A login with no
    credential is answered once a way of the account there names one, or by a session's later word."""
    def of(cred: str, account: str, realm: str, host: str) -> tuple:
        return (cred, host) if cred else (account.casefold(), realm, host)
    at: dict[tuple, int] = {}
    for w in ways:
        key = of(w["cred"], w["account"], w["realm"], w["host"])
        at[key] = max(w["settled_at"], at.get(key, NEVER))
        if w["cred"]:
            at[of("", w["account"], w["realm"], w["host"])] = LATER
    out: dict[tuple, list[Row]] = {}
    for u in uses:
        key = of(u["cred"], u["account"], tied.realm(u), tied.host(u["host"]))
        if not u["settled"] and at.get(key, NEVER) < u["seq"]:
            out.setdefault(key, []).append(u)
    return out


def held(st: Mapping, mp: Mapping, where: str | None = None, *, at: str | None = None, least: int = LOGS_IN,
         hosts: Collection[str] | None = None) -> list[Right]:
    """The rights the run holds of strength `least` or more, the oldest first: on the host of row `where` under every name
    of it, at the place `at` (None: anywhere on it), or with DIRECTORY the accounts of domain `where` that hold one
    anywhere, or on one of `hosts` alone. No `where` asks everywhere."""
    if at != DIRECTORY:
        got = _every(st, mp) if where is None else rights(_on(st, mp, _machine(st, mp, where)))
        got = [r for r in got if at in (None, r.place)]
    else:
        domains = {where} if where is not None else {d["domain"] for d in st.get("directory") or ()}
        names = None if hosts is None else set().union(*_spelled(st, mp, hosts).values())
        rows = _asked(mp, lambda view: view.rows(names, realms={n for d in domains for n in domain_names(st, d)}))
        of: dict[_Who, list[Way]] = {}
        for who, w in sorted(_ways(st, mp, _Tied(st, mp, (r["host"] for r in rows), where), rows), key=lambda x: x[1]["first_seq"]):
            if _gives(w) and who.account and not who.host and who.realm in domains:
                of.setdefault(who, []).append(w)
        got = [_right(ways, who.realm, "", DIRECTORY, "") for who, ways in of.items()]
    return [r for r in got if r.strength >= least]


def _every(st: Mapping, mp: Mapping) -> tuple[Right, ...]:
    """Every right on a host, kept while nothing in `MOVED_BY` moves: the ranking, the owed records and a scan of all rows ask
    it in one pass."""
    return mp.tables.kept("rights", None, lambda: tuple(rights(_on(st, mp, None))), MOVED_BY) if isinstance(mp, RW.MapView) else ()


class Held:
    """What the run holds, for a reader of many rows: on the hosts of the rows `among` (None: of every row) and in each
    domain, each asked in one question when first read, and grouped by the row that asks."""

    def __init__(self, st: Mapping, mp: Mapping, among: Collection[str] | None = None) -> None:
        self._st, self._mp, self._among = st, mp, among
        self._domains: dict[str, list[Right]] = {}
        self._rows: dict[str, list[Right]] = {}

    @cached_property
    def _by_name(self) -> Mapping[str, tuple[tuple[int, Right], ...]]:
        """The rights on each host with their place among all, the oldest first, by every name a row on it goes by. Those of
        every row are kept as `_every` keeps them."""
        st, mp = self._st, self._mp

        def read() -> Mapping[str, tuple[tuple[int, Right], ...]]:
            got = _every(st, mp) if self._among is None else rights(_on(st, mp, set().union(*(_machine(st, mp, si) for si in self._among))))
            on: dict[str, list[tuple[int, Right]]] = {}
            for n, r in enumerate(got):
                on.setdefault(r.host, []).append((n, r))
            out: dict[str, list[tuple[int, Right]]] = {}
            for host, names in names_on(st, mp, on).items():
                for name in names:
                    out.setdefault(name, []).extend(on[host])
            return MappingProxyType({name: tuple(held_) for name, held_ in out.items()})
        return mp.tables.kept("rights by name", None, read, MOVED_BY) if self._among is None and isinstance(mp, RW.MapView) else read()

    def on(self, si: str, at: str | None = None, least: int = LOGS_IN) -> list[Right]:
        """`held` on the host of row `si`."""
        if (got := self._rows.get(si)) is None:
            found = {n: r for name in own_names(si) for n, r in self._by_name.get(name, ())}
            got = self._rows[si] = [r for _, r in sorted(found.items())]
        return [r for r in got if at in (None, r.place) and r.strength >= least]

    def of(self, domain: str, least: int = LOGS_IN) -> list[Right]:
        """`held` in `domain`."""
        if (got := self._domains.get(domain)) is None:
            got = self._domains[domain] = held(self._st, self._mp, domain, at=DIRECTORY)
        return [r for r in got if r.strength >= least]


def places(st: Mapping, mp: Mapping, creds: Collection[str], findings: Collection[str], links: Collection[str]) -> set[tuple[str, str]]:
    """The (host, realm), as recorded, of each way that rests on one of `creds`, or on one that derives from it, or on one of
    `findings` or of the chain `links` (`chain_links.key_of`)."""
    if creds and isinstance(mp, RW.MapView):
        sources, creds = mp.tables.derived([c["cred"] for c in st["cred_approvals"]]), {*creds}
        while below := {c for c, source in sources.items() if source in creds} - creds:
            creds |= below
    asked = creds or findings or links
    return {(host, realm) for host, realm in _asked(mp, lambda view: view.places(creds, findings, links))} if asked else set()


def moved(st: Mapping, mp: Mapping, ch: Changes, log: Callable[[int, Collection[str]], Iterable[Mapping]]) -> set[tuple[str, str]] | None:
    """The (host, realm), as recorded, of each way that change set `ch` can have moved: by a login of its span, which `log` reads
    after a position, by its credential's approval or source, or by the finding or the link its word rests on. None for any way."""
    if ch.whole or any(ch.parts.get(part, ()) is None for part in ("findings", "attack_chain", "cred_approvals", "accounts")):
        return None
    creds = {key for kind, part in (("account.set", "accounts"), ("cred.set", "cred_approvals")) if kind in ch.kinds
             for key in ch.parts.get(part) or ()}
    logins = log(ch.after, ("login.seen",)) if "login.seen" in ch.kinds else ()
    return places(st, mp, creds, ch.parts.get("findings") or (), {*map(CL.key_of, ch.parts.get("attack_chain") or ())}) | {
        (host, e.get("realm") or "") for e in logins for hosts in e["answers"].values() for host in hosts}


def _spelled(st: Mapping, mp: Mapping, hosts: Collection[str]) -> dict[str, set[str]]:
    """Each of `hosts`, as a record names it, with every name the map gives it."""
    tied = _Tied(st, mp, hosts)
    return {h: tied.called(h) for h in hosts if h}


def held_at(st: Mapping, mp: Mapping, hosts: Iterable[str]) -> dict[str, list[Right]]:
    """The rights on each of `hosts`, asked in one question."""
    named = {h: host_key(h) for h in hosts}
    called = _spelled(st, mp, {*named.values()})
    on: dict[str, list[Row]] = {}
    for r in (rows := _asked(mp, lambda view: view.rows(set().union(*called.values())))):
        on.setdefault(r["host"], []).append(r)
    tied, fallen = _Tied(st, mp, on), (denied(st, mp, {r["cred"] for r in rows}), _rejected(st, rows))
    return {h: rights(w for _, w in _ways(st, mp, tied, [r for n in called.get(key, ()) for r in on.get(n, ())], fallen))
            for h, key in named.items()}


def by_name(st: Mapping, mp: Mapping, rights_: Iterable[Right]) -> dict[str, dict[str, None]]:
    """The credentials that the `rights_` on each host stand by, under every name a row on it goes by (`own_names`): none
    where each is a right with no recorded credential."""
    on: dict[str, dict[str, None]] = {}
    for r in rights_:
        on.setdefault(r.host, {}).update(dict.fromkeys(r.creds))
    out: dict[str, dict[str, None]] = {}
    for host, names in names_on(st, mp, on).items():
        for n in names:
            out.setdefault(n, {}).update(on[host])
    return out


def _on(st: Mapping, mp: Mapping, names: Collection[str] | None) -> Iterator[Way]:
    """The ways on the hosts of `names`, every one with None."""
    rows = _asked(mp, lambda view: view.rows(names))
    return (w for _, w in _ways(st, mp, _Tied(st, mp, (r["host"] for r in rows)), rows))


def _gives(w: Way) -> bool:
    """Whether way `w` gives a right: it stands and names a credential, or a session said it, or a tool showed that it
    administers."""
    return bool(w["said"] or w["shown"] and w["cred"]) or w["shown"] == ADMINISTERS


def rights(ways: Iterable[Way]) -> list[Right]:
    """What `ways` give together: each account at each place once, the oldest first."""
    of: dict[tuple, list[Way]] = {}
    for w in sorted((w for w in ways if _gives(w)), key=itemgetter("first_seq")):
        who = (w["account"].casefold(), w["realm"]) if w["account"] else ("", w["cred"])
        of.setdefault((*who, w["host"], w["place"], w["service"] if w["place"] == SERVICE else ""), []).append(w)
    return [_right(same, same[0]["realm"] if account else host, host, place, service)
            for (account, _, host, place, service), same in of.items()]


def by_cred(ways: Iterable[Way]) -> dict[str, list[Right]]:
    """What stands by each credential of `ways` (`rights`); none of one that no way stands by, nor of an empty reference."""
    of: dict[str, list[Way]] = {}
    for w in ways:
        if w["cred"] and _gives(w):
            of.setdefault(w["cred"], []).append(w)
    return {cred: rights(same) for cred, same in of.items()}


def _right(ways: list[Way], realm: str, host: str, place: str, service: str) -> Right:
    strength = max(max(w["shown"], w["said"]) for w in ways)
    best = [w for w in ways if strength in (w["shown"], w["said"])]
    last = max(best, key=itemgetter("doubt"))
    return Right(ways[0]["account"], realm, host, place, service, strength, tuple(dict.fromkeys(w["cred"] for w in ways if w["cred"])),
                 shown=max(w["shown"] for w in ways),
                 refusal=(last["service"], last["last_ts"] if last["last_seq"] == last["doubt"] else "") if all(w["doubt"] for w in best) else None,
                 by=max(w["by"] for w in best))


def tried(st: Mapping, mp: Mapping, where: str | None = None, cred: Collection[str] | str | None = None) -> list[Way]:
    """Every way, standing or not, with its newest answer, and every use that no outcome answers, the newest first: all of
    them, or those on the host of row `where` and of `cred` alone, one credential or several."""
    hosts = None if where is None else _machine(st, mp, where)
    rows, uses = (_asked(mp, q) for q in (lambda view: view.rows(hosts, cred), lambda view: view.uses(hosts, cred)))
    tied = _Tied(st, mp, (r["host"] for r in (*rows, *uses)))
    ways = [w for _, w in _ways(st, mp, tied, rows)]
    ways += [Way(account=u["account"], realm=tied.realm(u), host=tied.host(u["host"]), service="", cred=u["cred"], place=HOST,
                 answer=UNSEEN, basis="", count=len(of), first_seq=of[0]["seq"], first_ts=of[0]["ts"], last_seq=u["seq"],
                 last_ts=u["ts"], best=0, shown=0, said=0, doubt=0, settled_at=NEVER, by=Witness(0, u["host"]))
             for of in _open(tied, [u for u in uses if u["cred"]], ways).values() for u in of[-1:]]
    return sorted(ways, key=lambda w: (-w["last_seq"], *(w[k] for k in ("host", "service", "account", "realm", "cred", "place"))))


def untried(st: Mapping, mp: Mapping, ways: Collection[Way], hosts: Mapping[str, Collection[str]]) -> dict[str, list[str]]:
    """What nobody tried: each recorded credential that a right stands by, with those of `hosts`, each given with the names it goes by,
    on which it was neither tried nor suspected under any name of the machine. `ways`: every way of the run (`tried`)."""
    works = {w["cred"] for w in ways if _gives(w)}
    on = {c["cred"]: {*map(host_key, c.get("suspected_on") or ())} - {""} for c in st["cred_approvals"] if c["cred"] in works}
    for w in ways:
        if w["cred"] in on and w["host"]:
            on[w["cred"]].add(w["host"])
    names = names_on(st, mp, set().union(*on.values()))
    return {cred: [h for h, called in hosts.items() if all(names[x].isdisjoint(called) for x in at)] for cred, at in on.items()}


def unanswered(st: Mapping, mp: Mapping, *, worker: str | None = None, where: str | None = None,
               ways: Iterable[Way] | None = None) -> list[Use]:
    """The uses that no outcome answers, of session `worker` and on the host of row `where` alone when given, the oldest
    first: one a session for a credential on a host, or for an account that logged in there with none. One whose command
    spelled no destination owes nothing. `ways`: what `tried` gave of the same hosts, for a caller that holds it."""
    hosts = None if where is None else _machine(st, mp, where)
    uses = [u for u in _asked(mp, lambda view: view.uses(hosts, worker=worker)) if u["host"]]
    if not uses:
        return []
    tied = _Tied(st, mp, (u["host"] for u in uses))
    if ways is None:
        rows, who = dict[tuple, Row](), {u["account"].casefold() for u in uses if not u["cred"]}
        for creds in ({u["cred"] for u in uses} - {""}, None):    # a use asks its credentials alone, a login its account
            if at := {n for u in uses if bool(u["cred"]) == (creds is not None) for n in tied.called(u["host"])}:
                rows |= {tuple(r[k] for k in KEY): r for r in _asked(mp, lambda view, at=at, creds=creds: view.rows(at, creds))
                         if creds is not None or r["account"].casefold() in who}
        tied = _Tied(st, mp, (r["host"] for r in (*uses, *rows.values())))
        ways = (w for _, w in _ways(st, mp, tied, [*rows.values()]))
    answered, doubts = [w for w in ways if w["basis"]], dict[tuple, list[Way]]()
    for w in answered:
        if w["cred"] and w["doubt"]:
            doubts.setdefault((w["cred"], w["host"]), []).append(w)
    newest = {(u["worker"], key): (u, doubts.get(key, ())) for key, same in _open(tied, uses, answered).items() for u in same}
    return [Use(*(u[k] for k in Use._fields[:-1]), doubts=(*of,)) for u, of in sorted(newest.values(), key=lambda x: x[0]["seq"])]


def nameable(name: str, text: str) -> bool:
    """Whether a record can name account `name` by `text`: it reads back as that account, and as no secret."""
    return (who := AC.named(text)) is not None and who.name == name and looks_like_secret(text) is None


# ---------------------------------------------------------------- what the lists ask of the rows as recorded

def credentials(st: Mapping, mp: Mapping, si: str) -> list[dict]:
    """The credential rows a session on row `si` is told of: in ledger order those tried on its host or suspected there,
    then those by which an account holds a right in a domain the host is in."""
    names, here = _machine(st, mp, si), {w["cred"] for w in tried(st, mp, si)}
    recorded = {c["cred"]: c for c in st["cred_approvals"]}
    found = {ref: c for ref, c in recorded.items() if ref in here or not names.isdisjoint(map(host_key, c.get("suspected_on") or ()))}
    hosts = RW.machine(st, mp, si)
    for domain in D.domains_of(st, RW.names_with(si, hosts), hosts):
        for ref in (ref for r in held(st, mp, domain, at=DIRECTORY) for ref in r.creds if ref in recorded):
            found.setdefault(ref, recorded[ref])
    return [*found.values()]


def domain_names(st: Mapping, domain: str) -> set[str]:
    """The names a login's record gives domain `domain`: its DNS name, that name's first label, its recorded NetBIOS name."""
    netbios = (RW.find(st.get("directory") or (), "domain", domain) or {}).get("netbios")
    return {domain, domain.split(".", 1)[0], *((hostname(netbios),) if netbios else ())}


def realm_names(st: Mapping, mp: Mapping, si: str) -> set[str]:
    """The host's local realms and its domain's DNS, first-label and recorded NetBIOS names."""
    names = _names(st, mp, si)
    for domain in D.domains_of(st, names, RW.hosts_of(mp, si)):
        names |= domain_names(st, domain)
    return names


def refusals(mp: Mapping, realm: str, since: str = "") -> list[dict[str, Any]]:
    """Every recorded refusal in `realm` at or after observation time `since`, oldest first.
    Times say when the harness read the output, not when NetExec sent the login."""
    if not isinstance(mp, RW.MapView):
        return []
    return mp.tables.access(lambda view: view.refusals(hostname(realm), since))


# ---------------------------------------------------------------- the refused logins against a lockout policy

POLICY: Final = "password-policy"       # the map fact that gives a policy, its numbers as nxc prints them (`ingest/nxc.py`)
SEEN_NOTE: Final = "timed when the harness read the answer, not when the login was sent; it does not see every login"
_THRESHOLD = re.compile(r"(?:^|,) *lockout-threshold (none|off|\d{1,5}) *(?:,|$)")
_WINDOW = re.compile(r"(?:^|,) *lockout-window (?:(\d{1,5}) days?)? ?(?:(\d{1,5}) hours?)? ?(?:(\d{1,5}) minutes?)? *(?:,|$)")

class _Realm(NamedTuple):
    name: str
    names: frozenset[str]
    hosts: list[dict]               # the map hosts that tell its policy
    own: bool = False               # it holds a host's own accounts


class Refused(NamedTuple):
    """One account's refused logins in a row, over every service, host, credential and name of the realm: a directory
    forgets them only once a whole window has passed since the last."""
    account: str                    # as the newest recorded it; accounts compare in any case
    n: int
    last: str                       # when the harness read the newest


class Lockout(NamedTuple):
    """A realm's lockout policy as the ledger knows it, and the refused logins the harness saw in its window."""
    realm: str                      # the domain's DNS name, or the key of the host whose own accounts it holds
    names: frozenset[str]           # every name a login's record gives this realm, none of another's
    threshold: int | None           # the refused logins that lock an account; 0: lockout is off; None: not known
    window: int                     # the minutes they count for; 0 where nothing locks or nothing is known
    refused: tuple[Refused, ...]    # the most first, none with no window

    @property
    def near(self) -> tuple[Refused, ...]:
        """The accounts seen one refusal short of the recorded threshold, or past it."""
        return tuple(r for r in self.refused if r.n >= self.threshold - 1) if self.threshold else ()


def _told(policy: str) -> tuple[int, int] | None:
    """(threshold, window in minutes) as the value of a `POLICY` fact gives them, (0, 0) for a lockout that is off; None
    for a text that does not say."""
    text = policy.lower()
    if (limit := _THRESHOLD.search(text)) is None:
        return None
    if not (threshold := int(limit[1]) if limit[1].isdecimal() else 0):
        return 0, 0
    span = _WINDOW.search(text)
    days, hours, minutes = (int(n or 0) for n in span.groups()) if span is not None else (0, 0, 0)
    window = (days * 24 + hours) * 60 + minutes
    return (threshold, window) if window else None


def _policy(hosts: Iterable[Mapping]) -> tuple[int, int] | None:
    """What the newest `POLICY` fact of map hosts `hosts` that says it says (`_told`), so a later `not answered` hides no
    policy; of two recorded in one second, the later in map order."""
    found: tuple[str, tuple[int, int]] | None = None
    for f in (f for h in hosts for f in h.get("facts") or () if FT.key(f.get("what") or "") == POLICY):
        at = f.get("timestamp") or ""
        if (found is None or at >= found[0]) and (told := _told(f.get("value") or "")) is not None:
            found = at, told
    return None if found is None else found[1]


def _domain_realm(st: Mapping, mp: Mapping, domain: str) -> _Realm:
    """Domain `domain`'s realm. The hosts that served its directory tell its policy: a member tells that of its own accounts."""
    served = (RW.find(st.get("directory") or (), "domain", domain) or {}).get("hosts") or ()
    return _Realm(domain, frozenset(domain_names(st, domain)), RW.hosts_naming(mp, [hostname(h) for h in served]))


def _realms(st: Mapping, mp: Mapping, si: str) -> Iterator[_Realm]:
    """The realms a login on the host of row or destination `si` may be of: its own, where it is one host,
    then each domain it is in. A domain's name is no name of its own realm, so no login counts for both."""
    names, hosts = _names(st, mp, si), RW.hosts_of(mp, si)
    domains = [_domain_realm(st, mp, d) for d in D.domains_of(st, names, hosts)]
    own = names.difference(*(d.names for d in domains))
    if own and (host := RW.own_host(st, si)) is not None:
        keys = (*(hostname(h["host"]) for h in hosts), host)
        yield _Realm(next((k for k in keys if k in own), min(own)), frozenset(own), hosts, own=True)
    yield from domains


def _every_realm(st: Mapping, mp: Mapping) -> Iterator[_Realm]:
    """The directory's domains, then the realms of each host a refused login as one of its own accounts is recorded of."""
    domains = [_domain_realm(st, mp, d["domain"]) for d in st.get("directory") or ()]
    yield from domains
    if isinstance(mp, RW.MapView):
        refused: set[str] = mp.tables.access(lambda view: view.refused_realms())
        for h in RW.hosts_naming(mp, refused.difference(*(d.names for d in domains)), lists=False):
            yield from _realms(st, mp, h["host"])


def _in_a_row(events: Iterable[tuple[str, int]], limit: M.TryLimit, now: datetime) -> tuple[int, str]:
    """(how many tries the `events` of one account come to in the window of `limit` at `now`, when the last of them was),
    each (when, how many logins were reserved, 0 for a refused one that was read) in ledger order. A refusal is the outcome
    of a try before it, and a try itself only where none before it is open."""
    span, n, unanswered, last = timedelta(minutes=limit.minutes), 0, 0, ""
    for at, many in events:
        if limit.quiet and last and _apart(last, at) > span:
            n = unanswered = 0
        n, unanswered = (n + many, unanswered + many) if many else (n + (not unanswered), max(0, unanswered - 1))
        last = at
    return (n, last) if last and _apart(last, utc_stamp(now)) <= span else (0, "")


def _refused(mp: Mapping, names: Iterable[str], now: datetime, threshold: int, window: int) -> tuple[Refused, ...]:
    """The refused logins in a row of each account of the realm `names`, the newest within `window` minutes of
    `now`. At most `threshold` count, so none older than as many windows (a year at most) is read."""
    limit = M.TryLimit(tries=threshold, minutes=window, quiet=True)
    of: dict[str, list[dict[str, Any]]] = {}
    for r in sorted((r for name in names for r in refusals(mp, name, _since(limit, now))), key=itemgetter("seq")):
        of.setdefault(r["account"].casefold(), []).append(r)
    seen = (Refused(same[-1]["account"], *_in_a_row(((r["ts"], 0) for r in same), limit, now)) for same in of.values())
    return tuple(sorted((x for x in seen if x.n), key=lambda r: (-r.n, r.account.casefold())))


def _since(limit: M.TryLimit, now: datetime) -> str:
    """The time before which no try counts against `limit` at `now`: of those in a row, as many windows as it takes tries, a
    year at most."""
    span = timedelta(minutes=limit.minutes)
    return utc_stamp(now - (min(span * max(limit.tries, 1), timedelta(days=365)) if limit.quiet else span))


def _apart(a: str, b: str) -> timedelta:
    """The time from stamp `a` to stamp `b`; none where one does not read, which counts towards the stop."""
    start, end = parse_stamp(a), parse_stamp(b)
    return end - start if start is not None and end is not None else timedelta()


def lockouts(st: Mapping, mp: Mapping, si: str | None, now: datetime) -> list[Lockout]:
    """The recorded policy and refusals seen in its window at `now`, for the host's local and domain realms.
    With no `si`, read the run's realms. Observation times are not send times."""
    out: dict[str, Lockout] = {}
    for r in _realms(st, mp, si) if si is not None else _every_realm(st, mp):
        if r.name not in out:
            told = _policy(r.hosts)
            threshold, window = told or (None, 0)
            out[r.name] = Lockout(r.name, r.names, threshold, window,
                                  _refused(mp, r.names, now, threshold, window) if threshold and window else ())
    return [*out.values()]


def _lockout_line(x: Lockout, r: Refused | None) -> str:
    if not x.threshold:
        return f"{x.realm}: lockout is off"
    if r is None:
        return f"{x.realm}: 0 refused logins seen in the last {x.window} minutes; policy threshold {x.threshold}"
    # its realm is told beside it, so the account reads alone, withheld where it looks like a secret
    who = account_label({'account': r.account, 'realm': '', 'host': ''})
    return (f"{x.realm}\\{who}: {r.n} refused logins seen, each within {x.window} minutes of the one before, the last at "
            f"{r.last}; policy threshold {x.threshold}")


def lockout_lines(locks: Iterable[Lockout], limit: int | None = None) -> list[str]:
    """A line for each account with a refused login in the window, the nearest to its lockout first, then for
    each realm of known policy with none; at most `limit`. The text that shows them says `SEEN_NOTE` too."""
    known = [x for x in locks if x.threshold is not None]
    seen = sorted(((x, r) for x in known for r in x.refused), key=lambda p: (p[0].threshold or 0) - p[1].n)
    lines = [_lockout_line(x, r) for x, r in (*seen, *((x, None) for x in known if not x.refused))]
    more = len(lines) - limit if limit is not None else 0
    return [*lines[:limit], *([f"(+{more} more)"] if more > 0 else [])]


# ---------------------------------------------------------------- the tries of an account, and the limit that holds

ANY: Final = "any account"              # of a login that does not tell its account: its tries count for each of the realm
UNNAMED: Final = "an unnamed account"   # … of one that names none


class Realm(NamedTuple):
    """A realm a login may be of, with the limit that holds for each account of it."""
    name: str                       # a domain's DNS name, the key of the host whose own accounts it holds, or a range of those
    names: frozenset[str]           # every name a record gives it (`called`)
    limit: M.TryLimit | None
    own: bool = False               # it holds a host's own accounts


def called(st: Mapping, mp: Mapping, realm: str) -> frozenset[str]:
    """Every name a record gives `realm`, a domain, a host or a range: none of another's."""
    known = {d["domain"]: domain_names(st, d["domain"]) for d in st.get("directory") or ()}
    if (domain := next((d for d, names in known.items() if realm in names), None)) is not None:
        return frozenset(known[domain])
    hosts = RW.hosts_naming(mp, (realm,), lists=False)
    names = {realm, *(n for h in hosts for n in RW.called(h))} if hosts or network(realm) is not None else domain_names(st, realm)
    return frozenset(names.difference(*known.values()))


def stricter(*limits: M.TryLimit | None) -> M.TryLimit | None:
    """What holds where each of `limits` does: the fewest tries, over the longest window."""
    held_ = [x for x in limits if x is not None]
    return M.TryLimit(tries=min(x.tries for x in held_), minutes=max(x.minutes for x in held_),
                      quiet=any(x.quiet for x in held_)) if held_ else None


def _limit(hosts: Iterable[Mapping]) -> M.TryLimit | None:
    """What the lockout policy that map hosts `hosts` tell leaves: one try short of its threshold."""
    threshold, window = _policy(hosts) or (0, 0)
    return M.TryLimit(tries=threshold - 1, minutes=window, quiet=True) if threshold else None


def realms(st: Mapping, mp: Mapping, to: str, said: M.TryLimit | None, *, policy: bool) -> list[Realm]:
    """The realms a login at `to`, a host or a range, may be of, its own first, each with the stricter of what the engagement
    says (`said`) and, with `policy`, its recorded lockout policy."""
    found, at = [*_realms(st, mp, to)], host_key(to)
    if not any(r.own or at in r.names for r in found):             # a range, or the host that a domain of the scope is too
        found.insert(0, _Realm(at, frozenset({at}), RW.hosts_of(mp, to), own=True))
    return [Realm(r.name, called(st, mp, r.name) | r.names, stricter(said, _limit(r.hosts) if policy else None), r.own) for r in found]


def realm_named(st: Mapping, mp: Mapping, text: str, said: M.TryLimit | None, *, policy: bool) -> Realm:
    """The realm that an account's own name gives as `text`, as `realms` gives those of a destination."""
    domain = domain_of(st, hostname(text))
    known = RW.find(st.get("directory") or (), "domain", domain) is not None
    return Realm(domain, called(st, mp, domain), stricter(said, _limit(_domain_realm(st, mp, domain).hosts) if policy and known else None))


def meet(names: Collection[str], others: Collection[str]) -> bool:
    """Whether two realms, or places, each by its names, are one, or one is a range that holds an address of the other."""
    if not frozenset(names).isdisjoint(others):
        return True
    ours, theirs = ([net for n in x if (net := network(n)) is not None] for x in (names, others))
    return any(a.version == b.version and a.overlaps(b) for a in ours for b in theirs)


def counted(access: Any, names: Collection[str], accounts: Collection[str], limit: M.TryLimit, now: datetime) -> dict[str, tuple[int, str]]:
    """By each of `accounts`, by their keys, of the realm called `names`: (how many tries it took in the window of `limit` at `now`,
    when the last was), asked of the projection by the accounts; for `ANY` those of the account with the most."""
    of, same = dict[str, list[tuple[int, str, int]]](), cache(lambda realm: meet(names, (realm,)))
    for seq, who, realm, at, n in access.tries(accounts, _since(limit, now)):
        if same(realm):
            of.setdefault(who, []).append((seq, at, n))
    each = of.pop(ANY, [])                   # a login that did not tell its account counts for each
    count = lambda rows: _in_a_row(((at, n) for _, at, n in sorted([*rows, *each])), limit, now)
    return {a: max(map(count, ([], *of.values()))) if a == ANY else count(of.get(a, [])) for a in accounts}


def proven(st: Mapping, mp: Mapping, realm: Realm, account: str, creds: Collection[str]) -> set[str]:
    """Those of `creds` that the record shows logged `account`, by its key, in to `realm`, with no word since that one was
    refused there: such a login is no try. An outcome that names no account is of the credential's own."""
    domains = {n for d in st.get("directory") or () for n in domain_names(st, d["domain"])}
    own = {c["cred"]: account_of(c)[0] for cred in creds if (c := RW.find(st["cred_approvals"], "cred", cred)) is not None}
    of: dict[str, list[dict[str, Any]]] = {}
    for r in _asked(mp, lambda view: view.newest(creds, realm.names)) if creds else ():
        if (subject_key(r["account"] or own.get(r["cred"], "")) or UNNAMED) == account and (
                r["realm"] in realm.names or realm.own and r["realm"] not in domains):
            of.setdefault(r["cred"], []).append(r)
    barred = denied(st, mp, of)
    return {cred for cred, same in of.items() if cred not in barred and max(r["opened"] for r in same) > max(r["refused"] for r in same)
            and not _rejected(st, [{"finding": f, "link": link} for r in same for f, link in json.loads(r["rests"])])}


def _names_domain(st: Mapping, realm: str) -> bool:
    return any(realm in domain_names(st, d["domain"]) for d in st.get("directory") or ())


def knows(st: Mapping, mp: Mapping, realm: str) -> bool:
    """Whether `realm` is a name of a domain or of a host that the ledger holds."""
    return _names_domain(st, realm) or bool(RW.hosts_naming(mp, (realm,), lists=False))


def unplaced(st: Mapping, mp: Mapping, realm: str, hosts: Iterable[str], *, own: bool) -> bool:
    """Whether an account given with `realm` may be of a realm under a name that the ledger lacks: any may but one that a host the
    ledger knows keeps itself. Without a realm it is one of `hosts` where `own` says so, and with `.` always."""
    at = [host_key(h) for h in (hosts if realm in ("", ".") else (realm,))]
    return not (at and (own or realm) and all(
        not _names_domain(st, h) and ((net := network(h)) is None or net.num_addresses == 1) and knows(st, mp, h) for h in at))


def reserved(st: Mapping, mp: Mapping, entries: Iterable[str], name: str, names: Collection[str], *, lost: bool = False) -> str | None:
    """The one of `entries`, the accounts the client reserves as he names them, that a login as `name` is of: by its name alone
    where the entry gives no realm, else where the login gives the same or may be of it (`names`: the realms it may be of). One that
    is `lost` (`unplaced`) may be of any realm that the ledger does not know."""
    who = AC.named(name)
    account, realm = (name, "") if who is None else (who.name, hostname(who.realm or ""))
    for text in entries:
        if (kept := AC.named(text)) is not None and kept.name.casefold() == account.casefold() and (
                not (of := hostname(kept.realm or "")) or lost and not knows(st, mp, of)
                or meet(called(st, mp, of), {realm, *called(st, mp, realm), *names} - {""})):
            return text
    return None


def _user(c: Mapping) -> str | None:
    """The account credential row `c` names, None for none and for one that looks like a secret."""
    name = c.get("username") or account_of(c)[0]
    return name if name and looks_like_secret(name) is None else None


def account_key(r: Right) -> tuple[str, str]:
    """What tells the account of right `r` from every other of its place, as (what stands before its name, its name in lower
    case): `<domain>/` for a directory's, `<service>/` for one of a service's own, "" for one of the host's own. A credential
    that names no account goes by its reference."""
    if not (name := r.account.casefold()):
        return "", r.creds[0]
    return (f"{r.realm}/" if r.realm != r.host else f"{r.service}/" if r.place == SERVICE else ""), name


def key_named(st: Mapping, names: Collection[str], text: str) -> str:
    """The `account_key`, in lower case, that the account a session writes as `text` has on a host that goes by `names`; `text`
    itself where it is no account."""
    if (who := AC.named(text)) is None:
        return text.casefold()
    name, realm = who.name.casefold(), domain_of(st, hostname(who.realm or ""))
    local = not realm or realm in names and RW.find(st.get("directory") or (), "domain", realm) is None
    return name if local else f"{realm}/{name}"


def account_text(pair: Mapping) -> str:
    """The recorded account of a way, qualified by its realm unless it is local to the host."""
    user = pair["account"]
    return f"{pair['realm']}\\{user}" if user and pair["realm"] != pair["host"] else user


def subject_key(text: str) -> str:
    """A stable case-insensitive subject identifier, kept as a step's subject is (`facets.subject_key`)."""
    return FC.subject_key(text.lower(), text)


def service_label(service: str) -> str:
    """A service as a text names it. It can be a session's word, so it is cut, and withheld where it still reads as a secret in
    the lower case it is kept in."""
    return (cut(service, M.LOGIN_SERVICE_MAX) or "service not recorded") if looks_like_secret(service) is None else "service withheld"


def place_text(host: str, place: str, service: str) -> str:
    """The place a right stands on: `host`, or `service` of it alone."""
    return f"{host} {service_label(service)} alone" if place == SERVICE else host


def strength_text(r: Right) -> str:
    """How strongly right `r` stands: what a session claims beyond what a tool showed is marked, and so is a doubt."""
    out = RIGHTS[r.strength]
    if r.claimed:
        out += ", session says" + (f" (a tool showed {RIGHTS[r.shown]})" if r.shown else "")
    if r.refusal is not None:
        service, ts = r.refusal
        out += f", in doubt: refused at {r.host} {service_label(service)}" + (f", read {ts[:16].replace('T', ' ')}" if ts else "")
    return out


def right_text(r: Right) -> str:
    return f"{place_text(r.host, r.place, r.service)}: {strength_text(r)}"


def account_label(pair: Mapping) -> str:
    """The recorded account for a neutral label, withheld when it reads as a secret."""
    return _user({"username": account_text(pair)}) or WITHHELD


def use_lines(uses: Iterable[Use], names: Callable[[list[str]], str] = ", ".join) -> list[str]:
    """`uses` by the entry of `record_outcome` that answers them, a line each with its hosts: a credential, apart each way of
    it in doubt, which a session's refusal ends by its own account and service alone; then the accounts with no credential.
    `names` joins the names of a line."""
    on, bare = dict[tuple[str, str], dict[str, None]](), dict[str, dict[str, None]]()
    for u in uses:
        if not u.cred:
            bare.setdefault(u.host, {})[account_label(u._asdict())] = None
            continue
        ref = f"cred {shown_cred({'cred': u.cred})[0]}"
        for w in u.doubts:
            who = f", accounts {account_label(w)}" if w["account"] else ""
            entry = f"{ref}{who}, service {service_label(w['service'])}, place {w['place']}", strength_text(rights([w])[0])
            on.setdefault(entry, {})[u.host] = None
        if not u.doubts:
            on.setdefault((ref, ""), {})[u.host] = None
    same: dict[tuple[str, ...], list[str]] = {}
    for host, accounts in bare.items():
        same.setdefault((*sorted(accounts),), []).append(host)
    return [*(f"- {entry}: {names([*hosts])}" + (f" ({doubt})" if doubt else "") for (entry, doubt), hosts in on.items()),
            *(f"- no cred, accounts {names([*accounts])}: {names(hosts)}" for accounts, hosts in same.items())]


class CredName(NamedTuple):
    """A recorded credential as a page of the web names it (`secret_gate.shown_cred`)."""
    id: str                 # its reference, or its place in the ledger where that is withheld
    ref: str
    user: str | None


def cred_names(st: Mapping) -> dict[str, CredName]:
    """Each recorded credential's name on the web's pages, by its reference as recorded."""
    def name(n: int, c: Mapping) -> CredName:
        ref, user = shown_cred(c)
        return CredName(ref if ref == c["cred"] else f"withheld {n}", ref,
                        c.get("username") and (user.removeprefix(", user ") or WITHHELD))
    return {c["cred"]: name(n, c) for n, c in enumerate(st.get("cred_approvals") or (), 1)}
