"""What the parsers of directory and SMB tools share: the readers of one value, and the collectors that merge what a
parse observed into a `directory.upsert` for each domain (`Directory`) and a `shares.upsert` for each host (`Shares`).

No free text reaches either event, since passwords are often found in it. A string passes `text`, or `host`,
`domain_name` or `sid`, which rest on it, and is left out where they return None. An object or a share whose name is
left out is dropped whole. An object is keyed as the ledger keys it (`state.directory.object_key`).

The identity a run used is `anonymous`, `guest` or `user:<name>`, the name qualified `<domain>\\<name>` when the file
names its domain. The apply step turns the last into a credential reference or `authenticated`."""
from __future__ import annotations

import json
import re
from datetime import UTC, datetime
from typing import Any

from magi.redaction import looks_like_secret
from magi.state import models as M
from magi.state.directory import object_key

TEXT_MAX = 256
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_UNIX_EPOCH_FILETIME = 116_444_736_000_000_000      # 1970-01-01 in 100 ns intervals since 1601-01-01
_MODELS = {"users": M.DirectoryUser, "groups": M.DirectoryGroup, "computers": M.DirectoryComputer}
_PKI_MODELS = {"cas": M.DirectoryCA, "templates": M.DirectoryTemplate}


def unbom(text_: str) -> str:
    """`text_` without the byte-order mark a Windows tool writes first."""
    return text_.removeprefix("\ufeff")


def json_doc(text_: str, what: str) -> Any:
    """`text_` decoded as JSON; ValueError, `not <what>: <why>`, for a text that is none."""
    try:
        return json.loads(text_)
    except (ValueError, RecursionError) as e:
        raise ValueError(f"not {what}: {e}") from None


def text(raw: object) -> str | None:
    """`raw` stripped, when it is a short string without a control character that looks like no secret; else None."""
    if not isinstance(raw, str):
        return None
    v = raw.strip()
    if not v or len(v) > TEXT_MAX or _CONTROL.search(v) or looks_like_secret(v):
        return None
    return v


def host(raw: object) -> str | None:
    """`raw` as a map host, an IP address in canonical form or a lower-case hostname; else None, as for a network."""
    v = text(raw)
    try:
        h = M.gate_host(v, dotted=False) if v else None
    except ValueError:
        return None
    return h if h and "/" not in h else None


def domain_name(raw: object) -> str | None:
    """`raw` as a directory domain, a dotted DNS name in lower case; None for a single label, a NetBIOS or host name."""
    v = text(raw)
    try:
        d = M.directory_domain(v) if v else None
    except ValueError:
        return None
    return d if d and "." in d else None


def sid(raw: object) -> str | None:
    """`raw` as a canonical SID (`S-1-…`), else None."""
    v = text(raw)
    try:
        return M.canonical_sid(v) if v else None
    except ValueError:
        return None


def binary_sid(raw: bytes) -> str | None:
    """A binary SID in canonical form, None for other bytes. MS-DTYP 2.4.2.2: revision 1, the number of sub-authorities,
    a 48-bit big-endian authority, 32-bit little-endian sub-authorities."""
    if len(raw) < 8 or raw[0] != 1 or len(raw) != 8 + 4 * raw[1]:
        return None
    subs = (int.from_bytes(raw[i:i + 4], "little") for i in range(8, len(raw), 4))
    return sid("-".join(["S-1", str(int.from_bytes(raw[2:8], "big")), *map(str, subs)]))


def unix_date(seconds: object) -> str | None:
    """A Unix time in seconds as its UTC date `YYYY-MM-DD`; else None, as for zero or less, which stands for never."""
    if not isinstance(seconds, int) or isinstance(seconds, bool) or seconds <= 0:
        return None
    try:
        return datetime.fromtimestamp(seconds, UTC).date().isoformat()
    except (OverflowError, OSError, ValueError):
        return None


def filetime_date(ticks: int) -> str | None:
    """A Windows FILETIME (100 ns intervals since 1601-01-01 UTC) as its date. None for 0 and for a time past the
    calendar (`0x7FFFFFFFFFFFFFFF`), which both stand for never."""
    return unix_date((ticks - _UNIX_EPOCH_FILETIME) // 10_000_000)


def run_identity(raw: str | None) -> str | None:
    """The identity as a caller names it, None when unknown or when `text` drops the name; ValueError for the rest."""
    if raw is None or raw in ("anonymous", "guest"):
        return raw
    if raw.startswith("user:"):
        name = text(raw[5:])
        return f"user:{name}" if name else None
    raise ValueError(f"identity {raw[:80]!r} is not anonymous, guest or user:<name>")


def user_identity(username: object, domain: object = None) -> str | None:
    """The identity of the account a run logged in as: a blank name is the null session. None when `text` drops the
    name. A name that is qualified already keeps its own domain."""
    if username is None or (isinstance(username, str) and not username.strip()):
        return "anonymous"
    if isinstance(username, str) and username.strip().lower() == "guest":
        return "guest"
    name, qualifier = text(username), text(domain)
    if name and qualifier and not any(c in name for c in "\\/@"):
        name = text(f"{qualifier}\\{name}")
    return f"user:{name}" if name else None


class Domain:
    """What one parse observed of a domain, each kind in the order first seen."""

    def __init__(self, name: str) -> None:
        self.name = name
        self.netbios: str | None = None
        self.sid: str | None = None
        self.hosts: list[str] = []
        self._objects: dict[str, dict[str, dict]] = {kind: {} for kind in _MODELS}
        self._memberships: dict[tuple[str, str], None] = {}
        self._pki: dict[str, dict[str, dict]] = {kind: {} for kind in _PKI_MODELS}

    def served_by(self, raw: object) -> None:
        """Records `raw` as a host that served this domain's data."""
        if (h := host(raw)) and h not in self.hosts:
            self.hosts.append(h)

    def add(self, kind: str, name: object, object_sid: str | None = None, **attrs: object) -> str | None:
        """Records an object of `kind` and returns its key, None when `text` drops its name. Of an object recorded twice
        the later value of an attribute wins; None is unknown and changes nothing."""
        n = text(name)
        if n is None:
            return None
        key = object_key(object_sid, n)
        row = self._objects[kind].setdefault(key, {})
        row["name"] = n
        if object_sid:
            row["sid"] = object_sid
        row.update((a, v) for a, v in attrs.items() if v is not None)
        return key

    def member(self, member: str | None, group: str | None) -> None:
        """Records a membership by the keys of both ends."""
        if member and group and member != group:
            self._memberships[member, group] = None

    def pki(self, kind: str, name: object, **attrs: object) -> None:
        """Records an AD CS object of `kind` (cas, templates), merged by its name as `add` merges one."""
        if (n := text(name)) is None:
            return
        row = self._pki[kind].setdefault(n.lower(), {})
        row["name"] = n
        row.update((a, v) for a, v in attrs.items() if v is not None)

    def event(self, *, source: str, confidence: M.Confidence) -> dict | None:
        """The domain's `directory.upsert`, None when nothing was observed of it."""
        if not (self.netbios or self.sid or self.hosts or self._memberships or any(self._objects.values())
                or any(self._pki.values())):
            return None
        return M.DirectoryUpsert(
            domain=self.name, netbios=self.netbios, sid=self.sid, hosts=self.hosts, source=source,
            confidence=confidence,
            users=[M.DirectoryUser(**row) for row in self._objects["users"].values()],
            groups=[M.DirectoryGroup(**row) for row in self._objects["groups"].values()],
            computers=[M.DirectoryComputer(**row) for row in self._objects["computers"].values()],
            memberships=[M.DirectoryMembership(member=m, group=g) for m, g in self._memberships],
            cas=[M.DirectoryCA(**row) for row in self._pki["cas"].values()],
            templates=[M.DirectoryTemplate(**row) for row in self._pki["templates"].values()],
        ).model_dump(exclude={"actor"}, exclude_none=True)


class Directory:
    """The domains one parse observed, in the order first seen."""

    def __init__(self) -> None:
        self._domains: dict[str, Domain] = {}

    def domain(self, raw: object) -> Domain | None:
        """The domain `raw` names, created on first sight; None when `raw` is no domain."""
        name = domain_name(raw)
        if name is None:
            return None
        if name not in self._domains:
            self._domains[name] = Domain(name)
        return self._domains[name]

    def events(self, *, source: str, confidence: M.Confidence) -> list[dict]:
        return [ev for d in self._domains.values() if (ev := d.event(source=source, confidence=confidence))]


class Shares:
    """The shares one parse observed, per host, each with the access of each identity."""

    def __init__(self) -> None:
        self._hosts: dict[str, dict] = {}

    def add(self, raw_host: object, name: object, *, domain: str | None = None, identity: str | None = None,
            read: bool | None = None, write: bool | None = None) -> None:
        """Records share `name` of `raw_host`, and what `identity` could do there. None is unknown: a `read` or `write`
        of None leaves what was recorded, and without an identity the share stands by its name alone."""
        h, n = host(raw_host), text(name)
        if not h or not n:
            return
        row = self._hosts.setdefault(h, {"domain": None, "shares": {}})
        row["domain"] = domain or row["domain"]
        share = row["shares"].setdefault(n.lower(), {"name": n, "access": {}})
        if identity is None:
            return
        access = share["access"].setdefault(identity, {"identity": identity})
        access.update((k, v) for k, v in (("read", read), ("write", write)) if v is not None)

    def events(self, *, source: str, confidence: M.Confidence) -> list[dict]:
        """One `shares.upsert` for each host, in the order first seen."""
        return [{"kind": "shares.upsert", "host": h, **({"domain": row["domain"]} if row["domain"] else {}),
                 "source": source, "confidence": confidence,
                 "shares": [{"name": s["name"], "access": [*s["access"].values()]} for s in row["shares"].values()]}
                for h, row in self._hosts.items()]
