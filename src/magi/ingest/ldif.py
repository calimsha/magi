"""LDIF of an Active Directory, as ldapsearch writes it, read into `directory.upsert` events: for each domain (the `DC=`
parts of an entry's DN) its users, groups and computers, and the memberships between objects of the file. A text that is
not LDIF is refused whole (ValueError).

No free-text or password attribute may be read (description, info, comment, userPassword, unicodePwd, ms-Mcs-AdmPwd).

`parse_ldap_anonymous` reads what the pipeline `int-ldap` keeps of a directory's answers to a bind with an empty name
and password: a record for each naming context it was asked for, or one record when it named none, without a `result`
where no answer came whole. Each directory gives one fact of its host, `directory:<port>`. No line of that file names an
entry."""
from __future__ import annotations

import base64
import binascii
import re
from collections.abc import Iterator

from magi.addresses import host_of
from magi.state import models as M

from . import web as W
from .directory import Directory, Domain, binary_sid, filetime_date, sid, text

_LINE = re.compile(r"([A-Za-z][A-Za-z0-9-]*|\d+(?:\.\d+)*)(?:;[A-Za-z0-9=*.-]+)*(::|:<|:) *(.*)")
_NOT_ENTRIES = frozenset({"search", "result", "ref"})      # what opens a record ldapsearch writes beside the entries
_RDN_SEP = re.compile(r"(?<!\\),")
_INTEGER = re.compile(r"-?[0-9]+")
_MANAGED_ACCOUNTS = frozenset({"msds-groupmanagedserviceaccount", "msds-managedserviceaccount"})
_DOMAIN_CLASSES = frozenset({"domain", "domaindns"})
# userAccountControl flags (MS-ADTS 2.2.16)
_ACCOUNTDISABLE, _PASSWD_NOTREQD, _DONT_EXPIRE_PASSWORD = 0x2, 0x20, 0x10000
_TRUSTED_FOR_DELEGATION, _DONT_REQ_PREAUTH, _TRUSTED_TO_AUTH_FOR_DELEGATION = 0x80000, 0x400000, 0x1000000
_CLASS = re.compile(r"[A-Za-z][A-Za-z0-9-]*|\d+(?:\.\d+)+")     # a schema's name or OID: any other text is not kept
_CODE = re.compile(r"[0-9]{1,5}(?= |$)")
_CUT = frozenset({"3", "4", "11"})      # LDAP's time, size and administrative limits: it holds more than it gave
_LISTED = 20                            # the most classes a fact names

Entry = dict[str, list[str | bytes]]


def parse_ldif(text_: str, *, source: str = "", confidence: M.Confidence = "high") -> list[dict]:
    directory = Directory()
    objects: dict[str, tuple[Domain, str, str]] = {}      # DN key -> (domain, kind, object key)
    links: list[tuple[str, str]] = []                     # (member DN key, group DN key)
    entries = 0
    for dn, entry in _entries(text_):
        entries += 1
        dn_key, labels = _dn(dn)
        domain = directory.domain(".".join(labels))
        recorded = None if domain is None else _record(domain, entry, own_dn=dn_key == _domain_dn(labels))
        if domain is None or recorded is None:
            continue
        objects[dn_key] = (domain, *recorded)
        links += [(_dn(m)[0], dn_key) for m in _strings(entry, "member")]
        links += [(dn_key, _dn(g)[0]) for g in _strings(entry, "memberof")]
    if not entries:
        raise ValueError("not LDIF: no `dn:` record")
    for member, group in links:
        if member in objects and group in objects and objects[group][1] == "groups":
            domain, _, group_key = objects[group]
            domain.member(objects[member][2], group_key)
    return directory.events(source=source, confidence=confidence)


def parse_ldap_anonymous(text_: str, *, source: str = "", confidence: M.Confidence = "high") -> list[dict]:
    asked: dict[tuple[str, int], list[Entry]] = {}
    for n, record in _records(text_):
        entry: Entry = {}
        for attr, value in record:
            entry.setdefault(attr, []).append(value or "")
        at = _first(entry, "directory") or ""
        name, port = host_of(at), at.rpartition(":")[2]
        if record[0][0] != "directory" or name is None or not (port.isascii() and port.isdigit()):
            raise ValueError(f"not ldapsearch's anonymous answers: the record at line {n} names no directory")
        asked.setdefault((W.map_host(name), int(port)), []).append(entry)
    facts: dict[str, list[M.FactSpec]] = {}
    for (name, port), entries in asked.items():
        # the name must not open with `ldap-`, which marks a domain's controller (`state/triggers.py`)
        facts.setdefault(name, []).append(M.FactSpec(what=f"directory:{port}", value=_given(entries), method="ldapsearch"))
    return [M.MapUpsertHost(host=name, facts=[*its], source=source, confidence=confidence
                            ).model_dump(exclude={"actor"}, exclude_none=True) for name, its in facts.items()]


def _given(answers: list[Entry]) -> str:
    """What a directory gave without a login. `answers` holds one for each naming context it was asked for."""
    results = [next((m[0] for r in _strings(a, "result") if (m := _CODE.match(r))), "") for a in answers]
    classes = [{c for c in _strings(a, "objectclass") if _CLASS.fullmatch(c)} for a in answers]
    # an answer cut before its `numEntries` counts one entry when it named a class
    counts = [n if (n := _integer(a, "numentries")) is not None else int(bool(c)) for a, c in zip(answers, classes, strict=True)]
    if any(counts):
        more = " or more" if any(n and (r in _CUT or not r) for n, r in zip(counts, results, strict=True)) else ""
        listed = {"class": sorted(set().union(*classes))[:_LISTED],
                  "context": [c for a, n in zip(answers, counts, strict=True) if n for c in _strings(a, "namingcontexts")]}
        return ", ".join([f"read, entries {sum(counts)}{more}", *(f"{k} {W.list_text(v)}" for k, v in listed.items() if v)])
    if not all(results):
        return "not answered"
    return f"nothing given, result {';'.join(dict.fromkeys(results))}"      # 0 is an answer without an entry


def _record(domain: Domain, entry: Entry, *, own_dn: bool) -> tuple[str, str] | None:
    """(kind, object key) of the object `entry` records in `domain`, None for an entry that records none. The domain's
    own entry gives the domain its SID."""
    classes = {c.lower() for c in _strings(entry, "objectclass")}
    if own_dn and classes & _DOMAIN_CLASSES:
        domain.sid = _sid(entry) or domain.sid
        return None
    if classes & _MANAGED_ACCOUNTS or ("user" in classes and "computer" not in classes):
        kind = "users"                  # a managed service account too, as BloodHound counts it
    elif "computer" in classes:
        kind = "computers"
    elif "group" in classes:
        kind = "groups"
    else:
        return None
    key = domain.add(kind, _first(entry, "samaccountname"), _sid(entry), **_attributes(kind, entry))
    return (kind, key) if key else None


def _attributes(kind: str, entry: Entry) -> dict[str, object]:
    uac = _integer(entry, "useraccountcontrol")
    flags: dict[str, object] = {} if uac is None else {"enabled": not uac & _ACCOUNTDISABLE}
    if kind == "computers":
        if uac is not None:
            flags["unconstrained"] = bool(uac & _TRUSTED_FOR_DELEGATION)
        return {**flags, "dns_name": (dns.lower() if (dns := text(_first(entry, "dnshostname"))) else None),
                "os": text(_first(entry, "operatingsystem"))}
    if kind == "groups":
        return {}
    if uac is not None:
        flags.update(pwd_not_required=bool(uac & _PASSWD_NOTREQD), pwd_never_expires=bool(uac & _DONT_EXPIRE_PASSWORD),
                     no_preauth=bool(uac & _DONT_REQ_PREAUTH),
                     delegation=("unconstrained" if uac & _TRUSTED_FOR_DELEGATION else
                                 "constrained" if uac & _TRUSTED_TO_AUTH_FOR_DELEGATION else None))
    admin, logon = _integer(entry, "admincount"), _integer(entry, "lastlogontimestamp")
    return {**flags, "admincount": None if admin is None else admin != 0,
            "has_spn": True if entry.get("serviceprincipalname") else None,
            "last_logon": None if logon is None else filetime_date(logon)}


def _first(entry: Entry, attr: str) -> str | None:
    """The first value of `attr` that is text."""
    return next(iter(_strings(entry, attr)), None)


def _strings(entry: Entry, attr: str) -> list[str]:
    """The values of `attr` that are text."""
    return [s for v in entry.get(attr, ()) if (s := _decoded(v)) is not None]


def _decoded(value: str | bytes) -> str | None:
    """A value as text, None for base64 that is not UTF-8."""
    if isinstance(value, str):
        return value
    try:
        return value.decode()
    except UnicodeDecodeError:
        return None


def _integer(entry: Entry, attr: str) -> int | None:
    v = (_first(entry, attr) or "").strip()
    return int(v) if _INTEGER.fullmatch(v) else None


def _sid(entry: Entry) -> str | None:
    raw = next(iter(entry.get("objectsid", ())), None)
    return binary_sid(raw) if isinstance(raw, bytes) else sid(raw)


def _dn(dn: str) -> tuple[str, list[str]]:
    """(the DN as a key, in lower case; its `DC=` labels in order)."""
    rdns = [(t.strip().lower(), v.strip().lower()) for t, _, v in (r.partition("=") for r in _RDN_SEP.split(dn))]
    return ",".join(f"{t}={v}" for t, v in rdns), [v for t, v in rdns if t == "dc"]


def _domain_dn(labels: list[str]) -> str:
    return ",".join(f"dc={v}" for v in labels)


def _entries(text_: str) -> Iterator[tuple[str, Entry]]:
    """(DN, attributes by lower-case name without options) of every entry record."""
    for n, record in _records(text_):
        if record[0][0] == "version":
            record = record[1:]
        if not record or record[0][0] in _NOT_ENTRIES:
            continue
        if record[0][0] != "dn":
            raise ValueError(f"not LDIF: the record at line {n} starts with {record[0][0]}, not dn")
        dn = _decoded(record[0][1]) if record[0][1] is not None else None
        if dn is None:
            raise ValueError(f"not LDIF: the DN at line {n} is no text")
        entry: Entry = {}
        for attr, value in record[1:]:
            if value is not None:
                entry.setdefault(attr, []).append(value)
        yield dn, entry


def _records(text_: str) -> Iterator[tuple[int, list[tuple[str, str | bytes | None]]]]:
    """(first line number, [(attribute, value)]) of every record. A value is text, the bytes base64 stood for, or None
    when it stands in a file of its own (`attr:< url`), which is never read."""
    record: list[tuple[str, str | bytes | None]] = []
    start = 0
    for n, line in _lines(text_):
        if line is None:
            if record:
                yield start, record
            record = []
            continue
        m = _LINE.fullmatch(line)
        if m is None:
            raise ValueError(f"not LDIF: line {n} is no `attribute: value`")
        if not record:
            start = n
        record.append((m.group(1).lower(), _value(n, m.group(2), m.group(3))))
    if record:
        yield start, record


def _value(n: int, sep: str, raw: str) -> str | bytes | None:
    if sep == ":<":
        return None
    if sep == ":":
        return raw
    try:
        return base64.b64decode(raw.replace(" ", ""), validate=True)
    except (binascii.Error, ValueError):
        raise ValueError(f"not LDIF: line {n} holds malformed base64") from None


def _lines(text_: str) -> Iterator[tuple[int, str | None]]:
    """(line number, line) of every logical line, folded lines joined and comments skipped. A blank line, which ends a
    record, is None."""
    current: tuple[int, str] | None = None
    comment = False
    for n, line in enumerate(re.split(r"\r?\n", text_), 1):
        if line.startswith(" "):
            if comment:
                continue
            if current is None:
                raise ValueError(f"not LDIF: line {n} continues no line")
            current = (current[0], current[1] + line[1:])
            continue
        if current is not None:
            yield current
            current = None
        comment = line.startswith("#")
        if comment:
            continue
        if line:
            current = (n, line)
        else:
            yield n, None
    if current is not None:
        yield current
