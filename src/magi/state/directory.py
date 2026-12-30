"""Directory objects and SMB shares as the ledger reads them: the well-known privileged groups, an object's
key, a domain's names and the credentials of its accounts, the domains and shares a coverage row's host
serves, and the flags and counts a summary shows. A domain's AD CS objects (`PKI_KINDS`) are keyed by
lower-case name.

A flag is a fixed predicate over recorded attributes: an attribute never recorded (unknown) never raises
one."""
from __future__ import annotations

from collections.abc import Callable, Collection, Iterable, Mapping

from magi.addresses import hostname, in_domain

from . import facts as FT
from . import rows as RW
from .models import canonical_sid, directory_domain

# The well-known privileged groups: the AdminSDHolder protected groups, Group Policy Creator Owners and DnsAdmins, by
# their RID under a domain SID, their builtin SID and their default name (DnsAdmins has no fixed RID).
_DOMAIN_RIDS = {"512": "domain admins", "516": "domain controllers", "518": "schema admins", "519": "enterprise admins",
                "520": "group policy creator owners", "521": "read-only domain controllers", "526": "key admins",
                "527": "enterprise key admins"}
_BUILTIN_SIDS = {"S-1-5-32-544": "administrators", "S-1-5-32-548": "account operators",
                 "S-1-5-32-549": "server operators", "S-1-5-32-550": "print operators",
                 "S-1-5-32-551": "backup operators", "S-1-5-32-552": "replicator"}
_PRIVILEGED_NAMES = frozenset({*_DOMAIN_RIDS.values(), *_BUILTIN_SIDS.values(), "dnsadmins"})

OBJECT_KINDS = ("users", "groups", "computers")
PKI_KINDS = ("cas", "templates")         # a domain row's AD CS objects, each list absent until a record names one
# share access identities that are no credential: the null session, the guest account, an account the ledger holds no
# credential for; any other identity is a credential reference
PLAIN_IDENTITIES = frozenset({"anonymous", "guest", "authenticated"})


def privileged_group(sid: str | None, name: str | None) -> bool:
    """A group the table names: by its SID (a builtin SID, or a domain SID's well-known RID) or its default name."""
    s = (sid or "").strip().upper()
    parts = s.split("-")
    if s in _BUILTIN_SIDS or (len(parts) == 8 and parts[3] == "21" and parts[7] in _DOMAIN_RIDS):
        return True
    return (name or "").strip().lower() in _PRIVILEGED_NAMES


def object_key(sid: str | None, name: str) -> str:
    """An object's key: its SID when known, else its name in lower case (a computer keeps its trailing `$`)."""
    return sid or name.strip().lower()


def ref_key(ref: str) -> str:
    """The key a membership end names as written: a SID in its canonical form, else the name in lower case."""
    try:
        return canonical_sid(ref)
    except ValueError:
        return ref.strip().lower()


# ---------------------------------------------------------------- a domain's names and its accounts

def same_domain(a: str, b: str) -> bool:
    """Two domain names name one domain: equal case-insensitively, or one a NetBIOS name (no dot) that is the first
    label of the other, a DNS name. Nothing else matches."""
    a, b = a.casefold(), b.casefold()
    netbios, dns = (b, a) if "." in a else (a, b)
    return a == b or ("." not in netbios and "." in dns and dns.split(".", 1)[0] == netbios)


def dns_name(st: Mapping, value: str) -> str | None:
    """The DNS name of the domain that the first word of a `domain` fact's value names: the directory row's
    that goes by it (DNS or NetBIOS), else the word itself where it is a dotted DNS name."""
    n = hostname(next(iter(value.split()), "").rstrip(",;:"))
    for d in st.get("directory") or ():
        if n in (d["domain"], (d.get("netbios") or d["domain"]).lower()):
            return d["domain"]
    try:
        return directory_domain(n) if "." in n else None
    except ValueError:
        return None


def known_domains(st: Mapping, announced: Iterable[str], given: Iterable[str]) -> set[str]:
    """The Windows domains known, by DNS name: those of the directory rows, those a host's `domain` fact names
    (`announced`: the facts' values) and those the scope gives as `ad_domain` (`given`)."""
    return {d["domain"] for d in st.get("directory") or ()} | {dom for v in announced if (dom := dns_name(st, v))} | {*given}


def accounts_of(st: Mapping, domain: str) -> list[dict]:
    """The credentials of domain `domain`'s accounts that work somewhere, in ledger order, by the realm of the
    recorded identity: a local account and one recorded without a realm are none."""
    netbios = ((RW.find(st.get("directory") or (), "domain", domain) or {}).get("netbios") or "").casefold()

    def of(who: Mapping) -> bool:
        realm = who.get("realm")
        return bool(realm) and who.get("kind") != "local" and (same_domain(realm, domain) or realm.casefold() == netbios)
    return [c for c in st.get("cred_approvals") or () if c.get("valid_on") and of(c.get("identity") or {})]


# ---------------------------------------------------------------- what a coverage row's host is in and serves

def domains_of(st: Mapping, names: Collection[str], hosts: Iterable[Mapping]) -> list[str]:
    """The domains the row that goes by `names`, with map hosts `hosts`, is in, as a member or a controller.
    Where no directory record or `domain` fact ties it to one: the closest known domain over its names."""
    tied = {d["domain"] for d in st.get("directory") or () if any(hostname(h) in names for h in d["hosts"])}
    tied |= {dom for h in hosts for f in h.get("facts") or () if FT.key(f.get("what") or "") == "domain"
             and (dom := dns_name(st, f.get("value") or ""))}
    if not tied:
        known = known_domains(st, (), (x["value"] for x in st.get("scope") or () if x["section"] == "in" and x["kind"] == "ad_domain"))
        over = sorted(d for d in known if any(in_domain(n, d) for n in names))
        tied = {max(over, key=len)} if over else set()
    return sorted(tied)


def served_domains(st: dict, mp: Mapping, si: str) -> list[dict]:
    """The directory rows row `si` serves: one of its names (`rows.row_names`) is the domain's or one of the hosts that
    served it."""
    names = RW.row_names(mp, si)
    return [d for d in st.get("directory") or [] if names & {hostname(d["domain"]), *map(hostname, d["hosts"])}]


def held_shares(st: dict, mp: Mapping, si: str) -> list[dict]:
    """The share rows of the hosts row `si` goes by (`rows.row_names`)."""
    names = RW.row_names(mp, si)
    return [r for r in st.get("shares") or [] if hostname(r["host"]) in names]


# ---------------------------------------------------------------- flags and counts

PRIVILEGED = "privileged-group members"
_USER_TESTS: dict[str, Callable[[dict], bool]] = {
    "enabled": lambda u: u.get("enabled") is True,
    "spn": lambda u: u.get("has_spn") is True,
    "no-preauth": lambda u: u.get("no_preauth") is True,
    "pwd-not-required": lambda u: u.get("pwd_not_required") is True,
    "pwd-never-expires": lambda u: u.get("pwd_never_expires") is True,
    "delegation": lambda u: u.get("delegation") is not None,
}
# the user flags a summary counts, in its order, and those whose accounts a handler's spawn brief names
USER_FLAGS = ("enabled", PRIVILEGED, "spn", "no-preauth", "pwd-not-required", "pwd-never-expires", "delegation")
NAMED_FLAGS = ("spn", "no-preauth", "pwd-not-required", PRIVILEGED, "delegation")


def privileged_members(d: dict) -> set[str]:
    """The keys of domain row `d`'s objects in a privileged group, directly or through the groups nested in one."""
    members: dict[str, set[str]] = {}
    for m in d["memberships"]:
        members.setdefault(m["group"], set()).add(m["member"])
    todo = [g["key"] for g in d["groups"] if g.get("privileged")]
    seen, out = set(todo), set()
    while todo:
        for k in members.get(todo.pop(), ()):
            out.add(k)
            if k not in seen:
                seen.add(k)
                todo.append(k)
    return out


def flagged_users(d: dict) -> dict[str, list[dict]]:
    """Per user flag (`USER_FLAGS`), the users of domain row `d` that carry it, in the row's order."""
    priv = privileged_members(d)
    out = {flag: [u for u in d["users"] if test(u)] for flag, test in _USER_TESTS.items()}
    out[PRIVILEGED] = [u for u in d["users"] if u["key"] in priv]
    return {flag: out[flag] for flag in USER_FLAGS}


def pki_rows(d: dict, kind: str) -> list[dict]:
    """Domain row `d`'s AD CS objects of `kind` (`PKI_KINDS`), [] when none is recorded."""
    return d.get(kind) or []


def escalations(d: dict) -> list[tuple[str, str, list[str]]]:
    """Domain row `d`'s AD CS objects with an escalation the tool found: (`CA` or `template`, its name, its ids), CAs
    first, each in the row's order; a template recorded disabled is left out."""
    return [(label, o["name"], o["vulnerabilities"]) for kind, label in (("cas", "CA"), ("templates", "template"))
            for o in pki_rows(d, kind) if o.get("vulnerabilities") and o.get("enabled") is not False]


def _readable(share: dict, identities: Callable[[str], bool]) -> bool:
    return any(a.get("read") is True and identities(a["identity"]) for a in share["access"])


def share_counts(shares: Iterable[dict]) -> dict[str, int]:
    """Of one host's share rows: how many there are, readable by the null session, by the guest account, by an
    authenticated account or credential, and writable by any identity."""
    rows = list(shares)
    return {"shares": len(rows),
            "anonymous read": sum(1 for s in rows if _readable(s, lambda i: i == "anonymous")),
            "guest read": sum(1 for s in rows if _readable(s, lambda i: i == "guest")),
            "read with a credential": sum(1 for s in rows if _readable(s, lambda i: i not in ("anonymous", "guest"))),
            "write": sum(1 for s in rows if any(a.get("write") is True for a in s["access"]))}
