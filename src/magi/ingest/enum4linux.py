"""enum4linux-ng JSON (`-oJ`) read into a `directory.upsert` of the domain the target is in and a `shares.upsert` of the
target's shares, with the access the run saw. A file that is not its JSON is refused whole (ValueError).

Whose an account is follows from how it is named. RID cycling writes `DOMAIN\\name`, which is the domain's when the
prefix is its NetBIOS name. A plain name and a `BUILTIN\\name` are the domain's only where the target's own SAM is, as
on a domain controller (`_domain_sam`). A name of another domain records nothing, neither as an account nor as a member.

No free text and no secret may be read: the file also holds the run's password and NT hash, descriptions, full names and
comments."""
from __future__ import annotations

from magi.state import models as M

from .directory import Directory, Domain, Shares, host, json_doc, run_identity, sid, text, user_identity

_BUILTIN_SID = "S-1-5-32"
_PLAIN, _DOMAIN, _BUILTIN = "plain", "domain", "builtin"     # how an account is named (`_account`)
# SAMR account control bits (MS-SAMR 2.2.1.12)
_ACB_DISABLED, _ACB_PWNOTREQ, _ACB_PWNOEXP = 0x1, 0x4, 0x200
_ACB_TRUSTED_FOR_DELEGATION, _ACB_DONT_REQUIRE_PREAUTH, _ACB_TRUSTED_TO_AUTH = 0x2000, 0x10000, 0x40000


def parse_enum4linux_ng_json(text_: str, *, source: str = "", confidence: M.Confidence = "high",
                             identity: str | None = None) -> list[dict]:
    doc = _document(text_)
    target = host(doc["target"]["host"])
    smb, rpc = _section(doc, "smb_domain_info"), _section(doc, "rpc_domain_info")
    directory = Directory()
    domain = directory.domain(smb.get("DNS domain")) or directory.domain(doc.get("long_domain"))
    if domain is not None:
        domain.served_by(target)
        domain.netbios = text(rpc.get("Domain")) or text(smb.get("NetBIOS domain name"))
        domain.sid = sid(rpc.get("Domain SID"))
        users, groups = _section(doc, "users"), _section(doc, "groups")
        _accounts(domain, users, groups, _section(doc, "machines"), sam=_domain_sam(users, groups))
    shares = Shares()
    who = _identity(doc) or run_identity(identity)
    for name, share in _section(doc, "shares").items():
        access = share.get("access") if isinstance(share, dict) else None
        # `write` stays unknown: enum4linux-ng never checks it
        shares.add(target, name, domain=domain.name if domain else None,
                   identity=who if isinstance(access, dict) else None,
                   read=_read(access) if isinstance(access, dict) else None)
    return [*directory.events(source=source, confidence=confidence),
            *shares.events(source=source, confidence=confidence)]


def _domain_sam(users: dict, groups: dict) -> bool:
    """Whether the SAM the target listed is the domain's: a domain controller's holds krbtgt (user RID 502) or Domain
    Admins (group RID 512) by plain name, a member server's does not."""
    listed = ((users.get("502"), "username"), (groups.get("512"), "groupname"))
    return any(isinstance(e, dict) and isinstance(e.get(field), str) and "\\" not in e[field] for e, field in listed)


def _accounts(domain: Domain, users: dict, groups: dict, machines: dict, *, sam: bool) -> None:
    """Records the domain's users, groups and machine accounts, then the groups' members. `sam`: the target's SAM is the
    domain's."""
    keys: dict[str, str] = {}                                    # lower-case account name -> object key
    for entries, kind, field in ((users, "users", "username"), (groups, "groups", "groupname"),
                                 (machines, "computers", "machine")):
        for rid, entry in entries.items():
            if isinstance(entry, dict) and (recorded := _add(domain, kind, rid, entry, field, sam=sam)):
                keys[recorded[0]] = recorded[1]
    for entry in groups.values():
        group = _account(entry.get("groupname"), domain.netbios) if isinstance(entry, dict) else None
        group_key = keys.get(group[0].strip().lower()) if group else None
        members = entry.get("members") if group_key else None
        for member in members.split(",") if isinstance(members, str) else ():
            account = _account(member, domain.netbios)
            if account and (account[1] == _DOMAIN or sam) and (name := text(account[0])):
                domain.member(keys.get(name.lower(), name.lower()), group_key)


def _add(domain: Domain, kind: str, rid: str, entry: dict, field: str, *, sam: bool) -> tuple[str, str] | None:
    """(lower-case account name, object key) of the account an entry lists, None when it is not the domain's or its name
    is left out. A user whose name ends in `$` is a machine account, recorded as a computer."""
    account = _account(entry.get(field), domain.netbios)
    if account is None or (account[1] != _DOMAIN and not sam):
        return None
    name, scope = account
    builtin = scope == _BUILTIN or (scope == _PLAIN and kind == "groups" and entry.get("type") == "builtin")
    attrs = _acb(entry.get("acb")) if kind == "users" else {}
    if kind == "users" and name.endswith("$"):
        kind, attrs = "computers", {k: v for k, v in attrs.items() if k == "enabled"}
    base = _BUILTIN_SID if builtin else domain.sid
    key = domain.add(kind, name, sid(f"{base}-{rid}") if base and rid.isascii() and rid.isdigit() else None, **attrs)
    return (name.strip().lower(), key) if key else None


def _account(raw: object, netbios: str | None) -> tuple[str, str] | None:
    """(account name, how it is named) of a name as enum4linux-ng writes it, None for one of another domain."""
    if not isinstance(raw, str):
        return None
    prefix, backslash, name = raw.strip().rpartition("\\")
    if not backslash:
        return name, _PLAIN
    if prefix.upper() == "BUILTIN":
        return name, _BUILTIN
    return (name, _DOMAIN) if netbios and prefix.upper() == netbios.upper() else None


def _acb(raw: object) -> dict:
    try:
        acb = int(raw.strip(), 16) if isinstance(raw, str) else None
    except ValueError:
        acb = None
    if acb is None:
        return {}
    return {"enabled": not acb & _ACB_DISABLED, "pwd_not_required": bool(acb & _ACB_PWNOTREQ),
            "pwd_never_expires": bool(acb & _ACB_PWNOEXP), "no_preauth": bool(acb & _ACB_DONT_REQUIRE_PREAUTH),
            "delegation": ("unconstrained" if acb & _ACB_TRUSTED_FOR_DELEGATION else
                           "constrained" if acb & _ACB_TRUSTED_TO_AUTH else None)}


def _identity(doc: dict) -> str | None:
    """The identity the file's credentials name, None when they name no user."""
    creds = _section(doc, "credentials")
    if creds.get("auth_method") == "null":
        return "anonymous"
    user = creds.get("user")
    return user_identity(user, creds.get("domain")) if isinstance(user, str) and user.strip() else None


def _read(access: dict) -> bool | None:
    mapping, listing = access.get("mapping"), access.get("listing")
    if not isinstance(mapping, str) or not isinstance(listing, str):
        return None
    return mapping.lower() == "ok" and listing.lower() == "ok"


def _document(text_: str) -> dict:
    doc = json_doc(text_, "enum4linux-ng JSON")
    target = doc.get("target") if isinstance(doc, dict) else None
    if not isinstance(target, dict) or host(target.get("host")) is None:
        raise ValueError("not enum4linux-ng JSON: expected the object `enum4linux-ng -oJ` writes, naming its "
                         "`target.host`")
    return doc


def _section(doc: dict, key: str) -> dict:
    v = doc.get(key)
    if v is None:
        return {}
    if not isinstance(v, dict):
        raise ValueError(f"not enum4linux-ng JSON: `{key}` is no object")  # noqa: TRY004 - a malformed file is the ingest contract's ValueError
    return v
