"""Which account was tried on which host, and with what answer: the one reader of the projection `access`
(`fold/leases.py`), and the accounts the ledger associates with each host. `docs/architecture/ledger.md` tells
which records it holds (Credentials and accounts).

A pair is an account, its realm, a host, a service and a credential's reference (`KEY`). Its newest record
gives the answer, so a use after a confirmation is unseen again; the strongest right it ever gave stays apart
(`confirmed`). A pair holds what the ledger said of the credential at its records: a username corrected later
makes new pairs. What a record does not say is "": the service of an allowed use, the host a command did not
spell. The realm is the account's domain, else the host, whose own account it then is. A use on a range is a
try of the range, and of no host in it."""
from __future__ import annotations

import hashlib
import re
from collections.abc import Collection, Iterable, Iterator, Mapping
from datetime import datetime, timedelta
from operator import itemgetter
from typing import Any, Final, NamedTuple

from magi.addresses import hostname, network
from magi.clock import parse_stamp, utc_stamp
from magi.redaction import looks_like_secret

from . import accounts as AC
from . import chain_links as CL
from . import directory as D
from . import facts as FT
from . import models as M
from . import neutral as N
from . import obligations as OB
from . import rows as RW
from . import tracks as TR
from .secret_gate import shown_cred

ACCESS: Final = "access"
KINDS: Final = ("cred.set", "cred.use", "login.seen")
UNSEEN, OPENED, ADMIN = "unseen", "opened", "admin"
RIGHTS: Final = ("", OPENED, ADMIN)             # what a login gave, the weakest first: a pair's `confirmed` is a place in it
WITHHELD: Final = "account withheld"            # an account whose name reads as a secret, where a view names it
KEY: Final = ("account", "realm", "host", "service", "cred")
COLUMNS: Final = (*KEY, "answer", "count", "first_seq", "first_ts", "last_seq", "last_ts", "confirmed")

Held = dict[str, dict[str, tuple[list[str], list[int], list[str]]]]    # host → account → credentials, hops, rights


# ---------------------------------------------------------------- what a record says of a pair

def right(answer: str) -> int:
    """The place of `answer` in `RIGHTS`, 0 for one that says nothing of a login's right."""
    return RIGHTS.index(answer) if answer in RIGHTS else 0


def host_key(target: str | None) -> str:
    """The host `target` names as a pair keeps it: a network as its CIDR, any other as hosts compare
    (`tracks.hostkey`), "" where it names none."""
    t = (target or "").strip()
    if any(ch.isspace() for ch in t):
        return ""
    net = network(t)
    return str(net) if net is not None and net.num_addresses > 1 else TR.hostkey(t)


def service_key(text: str) -> str:
    """A service as a pair keeps it, lower case and each run of blanks one: a worker's words, as `cred_target` took them."""
    return " ".join(text.split()).lower()


def account_of(c: Mapping) -> tuple[str, str]:
    """(account, realm) credential row `c` names, the account as recorded: its typed identity, else its username where
    that is one account, else the username whole; "" for what it does not say, and for the realm of a local account,
    whose realm is its host whatever was typed beside it."""
    username = (c.get("username") or "").strip()
    who = AC.Account.model_validate(c["identity"]) if c.get("identity") else AC.named(username)
    return (username, "") if who is None else (who.name, "" if who.kind == "local" else hostname(who.realm or ""))


def _service(c: Mapping, host: str) -> str:
    """The one service credential row `c` is recorded for on `host`, "" for none or several."""
    named = {service_key(s) for t, services in (c.get("services") or {}).items() if host and host_key(t) == host
             for s in services}
    return named.pop() if len(named) == 1 else ""


def observed(ev: M.CredSet | M.CredUse | M.LoginSeen, c: Mapping) -> list[tuple[tuple[str, ...], str]]:
    """The pairs record `ev` names, each once as (its `KEY`, the answer), `c` the credential's row as the record leaves
    it. A confirmation names a pair for each service it gives there."""
    if isinstance(ev, M.LoginSeen):
        return [((account, ev.realm, host, ev.service, ev.cred), answer)
                for answer, hosts in ev.answers.items() for host, names in hosts.items() for account in names]
    account, realm = account_of(c)
    if isinstance(ev, M.CredUse):
        host = host_key(ev.target)
        said = [(host, "", UNSEEN)]       # cred.use records no protocol; a credential's service is not this command's
    else:
        said = [(host, service_key(s), OPENED) for t in ev.valid_on if (host := host_key(t))
                for s in ev.services.get(t) or ("",)]
    return [((account, realm or at, at, service, ev.cred), answer) for at, service, answer in dict.fromkeys(said)]


# ---------------------------------------------------------------- the pairs

def _confirmed(st: Mapping) -> Iterator[dict[str, Any]]:
    """The pairs of a plain map, which keeps no log: where each credential is confirmed, once, at no position or time."""
    for c in st["cred_approvals"]:
        account, realm = account_of(c)
        for host in dict.fromkeys(h for t in c.get("valid_on") or () if (h := host_key(t))):
            yield dict(zip(COLUMNS, (account, realm or host, host, _service(c, host), c["cred"], OPENED, 1, 0, "", 0, "", 1),
                           strict=True))


def _recorded(st: Mapping, mp: Mapping, hosts: Collection[str] | None = None, cred: str | None = None
              ) -> list[dict[str, Any]]:
    """The pairs, of `hosts` and of credential `cred` alone when given, the newest answer first."""
    if isinstance(mp, RW.MapView):
        return mp.tables.access(lambda view: view.rows(hosts, cred))
    return [p for p in _confirmed(st) if (hosts is None or p["host"] in hosts) and (cred is None or p["cred"] == cred)]


def _names(st: Mapping, mp: Mapping, si: str) -> set[str]:
    """The names the host of row `si` goes by in a pair (`rows.row_names`); a container's own alone, since a host in it is
    not it."""
    held = RW.container_kind(st, TR.host_of(si)) is not None
    return ((RW.names_with(si, ()) if held else RW.row_names(mp, si)) | {host_key(si)}) - {""}


def pairs(st: Mapping, mp: Mapping, si: str | None = None) -> list[dict[str, Any]]:
    """The recorded pairs, each a dict of `COLUMNS`, the newest answer first: every one, or those of the host of row
    `si` by any of its names."""
    return _recorded(st, mp, None if si is None else _names(st, mp, si))


def not_tried(st: Mapping, mp: Mapping, cred: Mapping, rows: Iterable[str], service: str | None = None) -> list[str]:
    """Those of `rows`, in their order, on whose host credential row `cred` is neither valid nor suspected and has no
    pair, by any name of the host. With `service`, a record of another service, or of one it does not name, says nothing."""
    asked = None if service is None else service_key(service)
    told = cred.get("services") or {}
    linked = {t for f in ("valid_on", "suspected_on") for t in cred.get(f) or ()
              if asked is None or asked in map(service_key, told.get(t) or ())}
    at = {n for t in linked for n in (hostname(t), host_key(t))}
    at |= {p["host"] for p in _recorded(st, mp, cred=cred["cred"]) if asked is None or p["service"] == asked}
    at.discard("")
    known = set(at)
    for h in RW.hosts_naming(mp, at, lists=False):
        if not at.isdisjoint(RW.called(h)):
            si = h.get("scope_item")
            known.update(RW.called(h) if si and RW.container_kind(st, si) else RW.host_names(h))
    known.discard("")
    return [si for si in rows if known.isdisjoint((*RW.names_with(si, ()), host_key(si)))]


def credentials(st: Mapping, mp: Mapping, si: str) -> list[dict]:
    """The credential rows a session on row `si` is told of: in ledger order those valid or suspected on a name of its host
    or with a pair there, then those that gave an account a right in a domain the host is in (`held_in`)."""
    names = _names(st, mp, si)
    tried = {p["cred"] for p in _recorded(st, mp, names)}
    recorded = {c["cred"]: c for c in st["cred_approvals"]}
    found = {ref: c for ref, c in recorded.items() if ref in tried or any(
        not names.isdisjoint((hostname(t), host_key(t))) for f in ("valid_on", "suspected_on") for t in c.get(f) or ())}
    hosts = RW.hosts_of(mp, si)
    for domain in D.domains_of(st, RW.names_with(si, hosts), hosts):
        for ref in (p["cred"] for p in held_in(st, mp, domain) if p["cred"] in recorded):
            found.setdefault(ref, recorded[ref])
    return [*found.values()]


def _domain_names(st: Mapping, domain: str) -> set[str]:
    """The names a login's record gives domain `domain`: its DNS name, that name's first label, its recorded NetBIOS name."""
    netbios = (RW.find(st.get("directory") or (), "domain", domain) or {}).get("netbios")
    return {domain, domain.split(".", 1)[0], *((hostname(netbios),) if netbios else ())}


def held_in(st: Mapping, mp: Mapping, domain: str) -> list[dict[str, Any]]:
    """The pairs that gave a named account a right under any name of domain `domain`, the first recorded first."""
    realms = _domain_names(st, domain)
    held = (mp.tables.access(lambda view: view.held(realms)) if isinstance(mp, RW.MapView)
            else [p for p in _confirmed(st) if p["realm"] in realms])
    return [p for p in held if p["account"]]


def realm_names(st: Mapping, mp: Mapping, si: str) -> set[str]:
    """The host's local realms and its domain's DNS, first-label and recorded NetBIOS names."""
    names = _names(st, mp, si)
    for domain in D.domains_of(st, names, RW.hosts_of(mp, si)):
        names |= _domain_names(st, domain)
    return names


def administrative(st: Mapping, mp: Mapping, si: str) -> list[dict[str, Any]]:
    """The account-host pairs that gave administrative rights, even without a credential reference."""
    return [p for p in pairs(st, mp, si) if p["confirmed"] == right(ADMIN)]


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

_Realm = tuple[str, frozenset[str], list[dict]]         # a realm's key, its names, the map hosts that tell its policy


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
    return domain, frozenset(_domain_names(st, domain)), RW.hosts_naming(mp, [hostname(h) for h in served])


def _realms(st: Mapping, mp: Mapping, si: str) -> Iterator[_Realm]:
    """The realms a login on the host of row or destination `si` may be of: its own, where it is one host,
    then each domain it is in. A domain's name is no name of its own realm, so no login counts for both."""
    names, hosts = _names(st, mp, si), RW.hosts_of(mp, si)
    domains = [_domain_realm(st, mp, d) for d in D.domains_of(st, names, hosts)]
    own = names.difference(*(called for _, called, _ in domains))
    if own and (host := RW.own_host(st, si)) is not None:
        keys = (*(hostname(h["host"]) for h in hosts), host)
        yield next((k for k in keys if k in own), min(own)), frozenset(own), hosts
    yield from domains


def _every_realm(st: Mapping, mp: Mapping) -> Iterator[_Realm]:
    """The directory's domains, then the realms of each host a refused login as one of its own accounts is recorded of."""
    domains = [_domain_realm(st, mp, d["domain"]) for d in st.get("directory") or ()]
    yield from domains
    if isinstance(mp, RW.MapView):
        refused: set[str] = mp.tables.access(lambda view: view.refused_realms())
        for h in RW.hosts_naming(mp, refused.difference(*(called for _, called, _ in domains)), lists=False):
            yield from _realms(st, mp, h["host"])


def _refused(mp: Mapping, names: Iterable[str], now: datetime, threshold: int, window: int) -> tuple[Refused, ...]:
    """The refused logins in a row of each account of the realm `names`, the newest within `window` minutes of
    `now`. At most `threshold` count, so none older than as many windows (a year at most) is read."""
    span = timedelta(minutes=window)
    since = utc_stamp(now - min(span * threshold, timedelta(days=365)))
    seen: dict[str, Refused] = {}
    for r in sorted((r for name in names for r in refusals(mp, name, since)), key=itemgetter("seq")):
        was = seen.get(key := r["account"].casefold())
        goes_on = was is not None and _apart(was.last, r["ts"]) <= span
        seen[key] = Refused(r["account"], r["n"] + (was.n if was is not None and goes_on else 0), r["ts"])
    return tuple(sorted((x for x in seen.values() if _apart(x.last, utc_stamp(now)) <= span),
                        key=lambda r: (-r.n, r.account.casefold())))


def _apart(a: str, b: str) -> timedelta:
    """The time from stamp `a` to stamp `b`; none where one does not read, which counts towards the stop."""
    start, end = parse_stamp(a), parse_stamp(b)
    return end - start if start is not None and end is not None else timedelta()


def lockouts(st: Mapping, mp: Mapping, si: str | None, now: datetime) -> list[Lockout]:
    """The recorded policy and refusals seen in its window at `now`, for the host's local and domain realms.
    With no `si`, read the run's realms. Observation times are not send times."""
    out: dict[str, Lockout] = {}
    for realm, names, hosts in _realms(st, mp, si) if si is not None else _every_realm(st, mp):
        if realm not in out:
            told = _policy(hosts)
            threshold, window = told or (None, 0)
            out[realm] = Lockout(realm, names, threshold, window, _refused(mp, names, now, threshold, window) if threshold and window else ())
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


# ---------------------------------------------------------------- the accounts associated with each host

def _associate(held: Held, host: str | None, name: str | None, *, cred: str | None = None,
               hop: int | None = None, cap: str | None = None) -> None:
    """Associate account `name` (as the ledger shows it) with `host`, by credential `cred`, by hop number `hop` and by
    `cap`, the right a pair's answer gives or the capability that hop states; nothing where no `host` is named."""
    if host is None:
        return
    entry: tuple[list, list, list] = held.setdefault(host, {}).setdefault(name or "", ([], [], []))
    for items, value in zip(entry, (cred, hop, cap), strict=True):
        if value is not None and value not in items:
            items.append(value)


def _user(c: Mapping) -> str | None:
    """The account credential row `c` names, None for none and for one that looks like a secret."""
    name = c.get("username") or account_of(c)[0]
    return name if name and looks_like_secret(name) is None else None


def account_text(pair: Mapping) -> str:
    """The pair's recorded account, qualified by its realm unless it is local to the host."""
    user = pair["account"]
    return f"{pair['realm']}\\{user}" if user and pair["realm"] != pair["host"] else user


def subject_key(text: str) -> str:
    """A stable case-insensitive subject identifier, digest-labelled instead of secret-looking text, which the text as
    written shows and its lower case may not."""
    key = text.lower()
    plain = looks_like_secret(text) is None and looks_like_secret(key) is None
    return key if plain else "sha256:" + hashlib.sha256(key.encode()).hexdigest()


def account_label(pair: Mapping) -> str:
    """The recorded account for a neutral label, withheld when it reads as a secret."""
    return _user({"username": account_text(pair)}) or WITHHELD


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


def _credential_access(st: Mapping, mp: Mapping, names: Mapping[str, str], held: Held) -> None:
    """The right a pair gave belongs to the account of its record, and a later use whose answer nobody saw leaves it."""
    for p in pairs(st, mp):
        if p["confirmed"]:
            _associate(held, names.get(p["host"]), _user({"username": account_text(p)}),
                       cred=shown_cred({"cred": p["cred"]})[0] if p["cred"] else None, cap=RIGHTS[p["confirmed"]])


def _achieved_access(st: Mapping, names: Mapping[str, str], held: Held) -> None:
    """Associate with a live row's host each typed account its achieved attempts named (`obligations.identities`)."""
    for si in dict.fromkeys(a["scope_item"] for a in st.get("attempts") or () if a.get("accounts")):
        if TR.row_kind(st, si) == TR.LIVE:
            for who in OB.identities(st, si).values():
                _associate(held, names.get(TR.hostkey(si)), who if looks_like_secret(who) is None else None)


def _hop_access(st: Mapping, names: Mapping[str, str], accounts: Mapping[str, str], held: Held) -> None:
    """Associate with a host the account each standing link (`chain_links.standing`) that arrives at it names there (with
    the capability the link states) and that of each that leaves it as a named account."""
    for n, hop in CL.standing(st):
        for end, arrived in ((hop["from"], False), (hop["to"], True)):
            host, user = N.end_parts(end, names, accounts)
            if user or arrived:
                _associate(held, host, user, hop=n, cap=N.capability(hop["to"]) if arrived else None)


def associations(st: Mapping, mp: Mapping, names: Mapping[str, str], accounts: Mapping[str, str]) -> Held:
    """The accounts the ledger associates with each host of `names` (a normalised name → the host shown);
    `accounts`: `neutral.account_key` → the account shown. No right is inferred from an account's name."""
    held: Held = {}
    _credential_access(st, mp, names, held)
    _achieved_access(st, names, held)
    _hop_access(st, names, accounts, held)
    return held
