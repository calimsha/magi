"""The `bloodhound-zip` artifact kind (ADR-0033): a BloodHound collection, a zip of collector files or one such file, of
version 5 (legacy) or 6 (CE). Per domain `select` records what drives the work: the privileged groups with their
effective members, the accounts and computers a flag or a LAPS right marks, and the AD CS objects.

No free text and no secret of the file reaches an event. Only what `_ENTRY`, `_PROPERTIES` and `_TEXT_LISTS` name is
kept, a string passes one of the readers of `directory.py`, and a right or a type is one of a fixed list. A refusal
quotes nothing of the file but a collector file's name, a place, an index or a version number.

What the file holds is a target's, so what a read keeps is bounded: the text goes through a window (`_Text`). Past the
limit on zip members, inflated bytes or values, a collection is refused whole (ValueError). Past the limit on domains,
selected objects, list entries or a pointer's length, the rest is counted in `dropped` and stays in the artifact."""
from __future__ import annotations

import codecs
import io
import json
import re
import zipfile
import zlib
from collections import deque
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from heapq import nsmallest
from itertools import groupby
from operator import attrgetter, itemgetter
from types import MappingProxyType
from typing import IO, Any

from pydantic import ValidationError

from magi.engagement import artifacts as AF
from magi.state import models as M
from magi.state.directory import object_key, privileged_group

from .artifacts import Context, Kind, Page, Query, QueryError, Selection
from .directory import domain_name, sid, text, unbom, unix_date

RULES_VERSION = 4
NO_QUERY = ("a BloodHound collection answers no artifact_query: load it into this pod's BloodHound CE instance with "
            "bloodhound_load and read it with bloodhound_query")
ZIP_INFLATED_MAX = 256 << 20     # the bytes a collection's .json members inflate to, all of them together
ZIP_MEMBERS_MAX = 1024           # the members of a collection zip, its directory entries counted before it is read
WINDOW = 1 << 20                 # the characters of a collector file held decoded past the read's cursor
NESTING_MAX = 8                  # how deep the read walks into values the window does not hold whole
WALKS_MAX = ZIP_INFLATED_MAX >> 8    # the values a read walks, one per 256 bytes of the largest collection
DOMAINS_MAX = 64                 # the domains a read keeps of a collection: those its reader asks for first, then those read first
DOMAINS_SEEN_MAX = 4096          # the distinct domains a read asks its reader of and names, those read first
SELECTED_CAP = 50_000            # of each kind, what a collection's selection holds, all its domains together
TEXTS_MAX = 16                   # the strings an entry keeps of a list property, the first listed
LAPS_RIGHT = "ReadLAPSPassword"
# the ACE rights a collector writes, by SharpHound's edge names, each mapped to itself so that its edges share one
# string. An ACE of any other right is no edge
_RIGHTS = {r: r for r in (
    "GenericAll", "GenericWrite", "WriteDacl", "WriteOwner", "Owns", "AllExtendedRights", "ForceChangePassword",
    "AddMember", "AddAllowedToAct", "AddKeyCredentialLink", LAPS_RIGHT, "ReadGMSAPassword", "AddSelf", "GetChanges",
    "GetChangesAll", "GetChangesInFilteredSet", "WriteSPN", "WriteAccountRestrictions", "WriteGPLink",
    "WriteAltSecurityIdentities", "WritePublicInformation", "WritePKIEnrollmentFlag", "WritePKINameFlag", "ManageCA",
    "ManageCertificates", "Enroll")}
_ZIP_MAGIC = b"PK\x03\x04"
_ZIP_ENTRY = b"PK\x01\x02"       # what every entry of a zip's directory starts with
_ZIP_ERRORS = (zipfile.BadZipFile, zipfile.LargeZipFile, NotImplementedError, EOFError, OSError, RuntimeError, zlib.error)
_COLLECTOR = re.compile(r'\{\s*"data"\s*:')
_COLLECTOR_NAME = re.compile(r"\d{1,20}_([a-z]+)\.json")
# a well-known SID as BloodHound writes it, behind its domain: ACME.LAB-S-1-5-32-544
_PREFIXED_SID = re.compile(r".+-(S-1-\d+(?:-\d+)+)", re.IGNORECASE)
# the `meta.type` values of SharpHound and bloodhound-python, AD CS files included. A file of another type is not kept
_TYPES = frozenset({"users", "groups", "computers", "gpos", "ous", "containers", "domains", "certtemplates", "certservices",
                    "cas", "rootcas", "aiacas", "ntauthstores", "enterprisecas", "issuancepolicies", "sites", "siteservers",
                    "sitesubnets"})
_SPACE = re.compile(r"[ \t\n\r]*")
_DECODE = json.JSONDecoder().raw_decode
_LARGE = object()                # `_Text.small`: the value at the cursor is not one the window holds whole
_KEY = attrgetter("key")
_NO_PROPERTIES: Mapping[str, Any] = MappingProxyType({})     # what every entry that keeps no property shares
_ACCOUNTS = ("users", "groups", "computers")
_CHAIN_CUT = "memberships on a privileged chain cut by the selection cap"
_TEXTS_CUT = f"certificate authorities past the {TEXTS_MAX} an entry keeps"
_JOINED = "\n"                   # joins the strings kept of a list, none of which holds one (`directory.text`)
_DEMOTED = "privileged groups not the domain's own, not ranked first"


def sniff(head: bytes) -> bool:
    """Whether a file's first bytes `head` open a zip whose first member is a `.json` file, or a collector file."""
    if head.startswith(_ZIP_MAGIC):                   # a local file header: the name's length at 26, the name at 30
        first = head[30:30 + int.from_bytes(head[26:28], "little")]
        return first.lower().endswith(b".json")
    head_text = head.decode("utf-8", "replace").lstrip("\ufeff \t\r\n")
    return bool(_COLLECTOR.match(head_text)) and ('"meta"' in head_text or '"ObjectIdentifier"' in head_text)


@dataclass(slots=True)
class _Obj:
    """One entry of a collector file, as the selection rules read it."""
    key: str                        # its object key
    kind: str                       # the meta type: users, groups, computers, gpos, ous, certtemplates, ...
    file: str                       # the collector file it sits in, as `_label` names it
    sid: str | None
    name: str | None
    props: Mapping[str, Any]        # the properties `_PROPERTIES` keeps of it
    members: Sequence[str]          # a group's `Members`: their keys (SIDs)
    aces: Sequence[tuple[str, str]]     # its `Aces`: (the principal's key, the right)
    sessions: Sequence[str]         # a computer's `Sessions`: the users' keys


@dataclass
class _Domain:
    """What the collection holds of one domain."""
    name: str
    sid: str | None = None
    objects: dict[str, _Obj] = field(default_factory=dict)          # by object key: the last entry of that key
    entries: list[_Obj] = field(default_factory=list)               # every entry of a key, in the order read
    counts: dict[str, int] = field(default_factory=dict)
    cut: int = 0                    # the strings of its entries' list properties past `TEXTS_MAX`

    def held(self) -> int:
        """How many objects, edges (ACEs) and sessions the collection holds of it."""
        return len(self.objects) + sum(len(o.aces) + len(o.sessions) for o in self.entries)


# ---------------------------------------------------------------- the read

def _files(artifact: AF.Artifact) -> Iterator[tuple[str, Iterator[bytes]]]:
    """(label, bytes in order) of each collector file: a zip's `.json` members in name order, or the one file."""
    if artifact.head(len(_ZIP_MAGIC)) == _ZIP_MAGIC:
        yield from _zip_members(artifact.read())
    else:
        yield "the file", artifact.chunks()


def _zip_members(data: bytes) -> Iterator[tuple[str, Iterator[bytes]]]:
    """(label, inflated bytes in order) of each `.json` member of zip `data`, in name order."""
    # every check stands before the first member is inflated, this one before zipfile builds an object per entry
    if data.count(_ZIP_ENTRY) > ZIP_MEMBERS_MAX:
        raise ValueError(f"not a BloodHound zip: it holds more than {ZIP_MEMBERS_MAX} members")
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            infos = zf.infolist()
            if any(i.flag_bits & 0x1 for i in infos):
                raise ValueError("not a BloodHound zip: it holds an encrypted member")
            # zipfile inflates these two alone a bounded piece at a time
            if any(i.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED) for i in infos):
                raise ValueError("not a BloodHound zip: it holds a member compressed otherwise than stored or deflated")
            members = sorted((i for i in infos if not i.is_dir() and i.filename.lower().endswith(".json")),
                             key=lambda i: i.filename)
            if not members:
                raise ValueError("not a BloodHound zip: it holds no .json file")
            # the declared sizes suffice: zipfile inflates a member no further than the size its entry declares
            if sum(i.file_size for i in members) > ZIP_INFLATED_MAX:
                raise ValueError(f"not a BloodHound zip: its .json files inflate past {ZIP_INFLATED_MAX >> 20} MiB")
            for n, info in enumerate(members, 1):
                with zf.open(info) as f:
                    yield _label(info.filename, n), _inflated(f)
    except _ZIP_ERRORS as e:
        raise _unread(e) from None


def _inflated(f: IO[bytes]) -> Iterator[bytes]:
    """The bytes of open zip member `f`, inflated a chunk at a time."""
    try:
        while chunk := f.read(AF.CHUNK):
            yield chunk
    except _ZIP_ERRORS as e:
        raise _unread(e) from None


def _unread(e: Exception) -> ValueError:
    """The refusal of a zip that zipfile does not read. It leaves out the error's message, which quotes member names."""
    return ValueError(f"not a BloodHound zip: it does not read ({type(e).__name__})")


def _label(name: str, n: int) -> str:
    """What a pointer and a refusal call the `n`th `.json` member: its name when that is a collector's, else its place,
    since any other name is free text of the file."""
    m = _COLLECTOR_NAME.fullmatch(name)
    return name if m and m.group(1) in _TYPES else f"member {n}"


def _decoded(chunks: Iterable[bytes], label: str) -> Iterator[str]:
    """The UTF-8 text of `chunks`, piece by piece, without the byte-order marks a Windows tool writes first."""
    decode, first = codecs.getincrementaldecoder("utf-8-sig")().decode, True
    try:
        for chunk in chunks:
            if piece := decode(chunk):
                yield unbom(piece) if first else piece
                first = False
        yield decode(b"", True)
    except UnicodeDecodeError:
        raise ValueError(f"not BloodHound JSON: {label}: not UTF-8") from None


class _Text:
    """A JSON text read through a window, which holds at most `WINDOW` characters past the cursor and one chunk. A
    larger object or array is walked a value at a time. Text that is no JSON is a ValueError, which never quotes it."""

    def __init__(self, chunks: Iterable[str], what: str, walks: int):
        self._chunks: Iterator[str] | None = iter(chunks)
        self._what = what
        self.walks = walks                               # how many more values the read may walk
        self._buf, self._pos, self._base, self._depth = "", 0, 0, 0

    def bad(self, why: str) -> ValueError:
        return ValueError(f"not BloodHound JSON: {self._what}: {why}")

    def peek(self) -> str:
        """Moves the cursor past white space, fills the window and gives the next character, `''` at the text's end."""
        while True:
            self._pos = _SPACE.match(self._buf, self._pos).end()  # type: ignore[union-attr]  # it matches the empty string
            if len(self._buf) - self._pos >= WINDOW or self._chunks is None:
                return self._buf[self._pos:self._pos + 1]
            if (chunk := next(self._chunks, None)) is None:
                self._chunks = None
            else:
                self._base += self._pos
                self._buf, self._pos = self._buf[self._pos:] + chunk, 0

    def small(self) -> Any:
        """The value at the cursor, decoded, and the cursor moved past it. `_LARGE`, the cursor not moved, for an object
        or array larger than the window or malformed: its walk tells which."""
        opening = self.peek()
        try:
            value, end = _DECODE(self._buf, self._pos)
        except (ValueError, RecursionError) as e:
            if opening and opening in "{[":
                return _LARGE
            raise self.bad(e.msg if isinstance(e, json.JSONDecodeError) else "a value that does not decode") from None
        if end == len(self._buf) and self._chunks is not None and opening not in '{["':
            raise self.bad("a number longer than the window")
        self._pos = end
        return value

    def names(self) -> Iterator[str]:
        """Each key of the object at the cursor, the cursor then on its value. A value the caller leaves is skipped."""
        return self._walk("{", "}")

    def elements(self) -> Iterator[int]:
        """Each index of the array at the cursor, the cursor then on the element. One the caller leaves is skipped."""
        return self._walk("[", "]")

    def _walk(self, opening: str, closing: str) -> Iterator[Any]:
        if self.peek() != opening:
            raise self.bad(f"expected '{opening}'")
        if self._depth == NESTING_MAX:
            raise self.bad(f"values larger than the read's window nest more than {NESTING_MAX} deep")
        self._depth += 1
        self._pos += 1
        n = 0
        while self.peek() != closing or n:
            if not self.walks:
                raise self.bad(f"the collection holds more than {WALKS_MAX} entries")
            self.walks -= 1
            key: Any = n
            if opening == "{":
                if self.peek() != '"':
                    raise self.bad("expected a property name")
                key = self.small()
                if self.peek() != ":":
                    raise self.bad("expected ':'")
                self._pos += 1
            self.peek()
            at = self._base + self._pos
            yield key
            if self._base + self._pos == at:
                self.skip()
            n += 1
            if (after := self.peek()) == closing:
                break
            if after != ",":
                raise self.bad(f"expected ',' or '{closing}'")
            self._pos += 1
        self._pos += 1
        self._depth -= 1

    def skip(self) -> None:
        """Moves past the value at the cursor and keeps nothing of it."""
        if self.small() is _LARGE:
            for _ in self.names() if self.peek() == "{" else self.elements():
                pass

    def end(self) -> None:
        if self.peek():
            raise self.bad("Extra data")


def _sid(raw: object) -> str | None:
    if isinstance(raw, str) and (m := _PREFIXED_SID.fullmatch(raw)):
        raw = m.group(1)
    return sid(raw)


def _flag(raw: object) -> bool | None:
    return raw if isinstance(raw, bool) else None


def _texts(raw: object) -> tuple[str, int] | None:
    """(the first `TEXTS_MAX` strings of list `raw` that `directory.text` takes, joined by `_JOINED`; how many more it
    takes). None for no list."""
    if not isinstance(raw, list):
        return None
    kept: list[str] = []
    cut = 0
    for x in raw:
        if t := text(x):
            if len(kept) < TEXTS_MAX:
                kept.append(t)
            else:
                cut += 1
    return _JOINED.join(kept), cut


def _listed_texts(kept: str | None) -> list[str] | None:
    """The strings `_texts` joined; None for no list."""
    return None if kept is None else kept.split(_JOINED) if kept else []


def _member(raw: object) -> str | None:
    return _sid(raw.get("ObjectIdentifier")) if isinstance(raw, dict) else None


def _ace(raw: object) -> tuple[str, str] | None:
    if isinstance(raw, dict) and (principal := _sid(raw.get("PrincipalSID"))) \
            and isinstance(right := raw.get("RightName"), str) and (right := _RIGHTS.get(right.strip())):
        return principal, right
    return None


def _session(raw: object) -> str | None:
    return _sid(raw.get("UserSID")) if isinstance(raw, dict) else None


# what is read of an entry: a part whole (None), a list by what is kept of each element, an object by its parts
_ENTRY: dict[str, Any] = {"ObjectIdentifier": None, "IsDeleted": None, "Properties": None, "Members": _member,
                          "Aces": _ace, "Sessions": {"Results": _session}}
# the properties kept of an entry, each through its reader. A free-text or password attribute (description,
# userpassword, unixpassword, unicodepassword, sfupassword) must never be one
_PROPERTIES: dict[str, Callable[[object], Any]] = {
    **dict.fromkeys(("enabled", "admincount", "hasspn", "dontreqpreauth", "pwdneverexpires", "passwordnotreqd",
                     "unconstraineddelegation", "trustedtoauth", "haslaps", "webenrollment", "userspecifiedsan",
                     "clientauth", "enrolleesuppliessubject", "anypurpose", "enrollmentagent", "managerapproval"), _flag),
    **dict.fromkeys(("name", "operatingsystem", "dnsname", "dnshostname"), text),
    "lastlogontimestamp": unix_date, "domainsid": _sid}
_TEXT_LISTS = ("certificateauthorities",)   # the list properties kept of an entry, each through `_texts`


def _kept(value: object, spec: Any) -> Any:
    """What `spec` (a value of `_ENTRY`) keeps of a decoded `value`."""
    if spec is None:
        return value
    if callable(spec):
        return [k for x in value if (k := spec(x)) is not None] if isinstance(value, list) else []
    return {key: _kept(value[key], sub) for key, sub in spec.items() if key in value} if isinstance(value, dict) else {}


def _part(r: _Text, spec: Any) -> Any:
    """What `spec` keeps of the value at the cursor of `r`, which is walked where the window does not hold it whole."""
    if (value := r.small()) is not _LARGE:
        return _kept(value, spec)
    if spec is None:
        r.skip()                        # a malformed value is refused here, as malformed and not as too large
        raise r.bad("a value the rules read whole is larger than the window")
    if callable(spec):
        # an element larger than the window is left out
        return [k for _ in r.elements() if (x := r.small()) is not _LARGE and (k := spec(x)) is not None] \
            if r.peek() == "[" else []
    return {key: _part(r, spec[key]) for key in r.names() if key in spec} if r.peek() == "{" else {}


def _entry(r: _Text, i: int) -> tuple | None:
    """Entry `i` of a collector file's `data` as `_model` files it, None for one deleted or of no domain. The file's
    type may stand after its data, so the account name is kept as a user has it and as a computer has it."""
    if r.peek() != "{":
        raise r.bad(f"data[{i}] is no object")
    e = _part(r, _ENTRY)
    props = e.get("Properties")
    props = props if isinstance(props, dict) else {}
    if e.get("IsDeleted") is True or (domain := domain_name(props.get("domain"))) is None:
        return None
    kept = {key: v for key, read in _PROPERTIES.items() if (v := read(props.get(key))) is not None}
    cut = 0
    for key in _TEXT_LISTS:
        if (listed := _texts(props.get(key))) is not None:
            kept[key], n = listed
            cut += n
    return (domain, _sid(e.get("ObjectIdentifier")), *_accounts(props), kept or _NO_PROPERTIES,
            e.get("Members") or (), e.get("Aces") or (), (e.get("Sessions") or {}).get("Results") or (), cut)


def _accounts(props: dict) -> tuple[str | None, str | None]:
    """The account name as a user or a group has it and as a computer has it: `samaccountname`, else what `name` holds
    (`J.DOE@ACME.LAB`, `WS01.ACME.LAB`)."""
    sam, name = props.get("samaccountname"), props.get("name")
    if isinstance(sam, str) and sam.strip():
        return (account := text(sam)), account
    if not isinstance(name, str):
        return None, None
    head, at, _ = name.rpartition("@")
    return text(head if at else name), text(f"{name.split('.', 1)[0]}$")


def _collector_file(r: _Text) -> tuple[str, list[tuple]]:
    """(type, the entries `_entry` keeps) of the collector file `r` reads; ValueError for any other text."""
    meta: object = None
    entries: list[tuple] | None = None
    if r.peek() == "{":
        for key in r.names():
            if key == "meta":
                meta = r.small()
            elif key == "data":
                entries = [e for i in r.elements() if (e := _entry(r, i)) is not None] if r.peek() == "[" else None
    else:
        r.skip()
    r.end()
    if not isinstance(meta, dict) or entries is None or not isinstance(meta.get("type"), str):
        raise r.bad("expected a collector file, an object with a `data` list and a `meta` object naming its `type`")
    if (version := meta.get("version")) not in (5, 6):
        shown = version if type(version) is int and 0 <= version < 1000 else "unreadable"
        raise r.bad(f"meta version {shown}, expected 5 (legacy) or 6 (CE)")
    return meta["type"].lower(), entries


def _model(artifact: AF.Artifact, wanted: Callable[[str], bool]
           ) -> tuple[dict[str, _Domain], set[str], int, int]:
    """(the domains kept, by DNS name; the names of the others; how many objects, edges and sessions stand in domains
    past `DOMAINS_SEEN_MAX`, which are never named; how many in every domain not kept, those included)."""
    model: dict[str, _Domain] = {}
    past: set[str] = set()
    past_held = unnamed = 0
    unwanted: list[str] = []                         # those of `model` that `wanted` does not take, in the order read
    walks = WALKS_MAX
    with _refusing():
        for label, chunks in _files(artifact):
            r = _Text(_decoded(chunks, label), label, walks)
            kind, entries = _collector_file(r)
            walks = r.walks
            if kind not in _TYPES:
                continue
            computer, group = kind == "computers", kind == "groups"
            entries.reverse()
            while entries:                                   # popped, so that each is freed once it is filed
                domain, object_sid, as_account, as_computer, props, members, aces, sessions, cut = entries.pop()
                if (d := model.get(domain)) is None and domain not in past:
                    if len(model) + len(past) == DOMAINS_SEEN_MAX:
                        n = 1 + len(aces) + (len(sessions) if computer else 0)
                        unnamed += n
                        past_held += n
                        continue
                    want = wanted(domain)
                    # one that `wanted` takes gets the place of the last read of those it does not take
                    if len(model) == DOMAINS_MAX and want and unwanted:
                        evicted = unwanted.pop()
                        past.add(evicted)
                        past_held += model.pop(evicted).held()
                    if len(model) < DOMAINS_MAX:
                        d = model[domain] = _Domain(domain)
                        if not want:
                            unwanted.append(domain)
                    else:
                        past.add(domain)
                if d is None:
                    past_held += 1 + len(aces) + (len(sessions) if computer else 0)
                    continue
                d.counts[kind] = d.counts.get(kind, 0) + 1
                d.cut += cut
                account = as_computer if computer else as_account
                key = object_key(object_sid, account) if account else object_sid
                if key is None:
                    continue
                d.objects[key] = o = _Obj(key, kind, label, object_sid, account, props, members if group else (), aces,
                                          sessions if computer else ())
                d.entries.append(o)
                if kind == "domains":
                    d.sid = object_sid or props.get("domainsid") or d.sid
    return model, past, unnamed, past_held


@contextmanager
def _refusing() -> Iterator[None]:
    """Turns an allocation that fails and a value the ledger's model refuses into a refusal of the collection. It quotes
    nothing of the file, where pydantic's own error quotes the value."""
    try:
        yield
    except MemoryError:                 # an address-space limit (`RLIMIT_AS`) raises it, a cgroup's kills the process
        raise ValueError("not a BloodHound collection: the harness has not the memory to read it") from None
    except ValidationError:
        raise ValueError("not a BloodHound collection: a value the ledger's model refuses") from None


def _at(*parts: str) -> str | None:
    """A pointer's locator, its parts joined by `#`. None for one longer than the ledger's model takes: the caller
    leaves out what it would point at, and counts it."""
    at = "#".join(parts)
    return at if len(at) <= M.POINTER_AT_MAX else None


def _object_at(o: _Obj) -> str | None:
    return _at(o.file, o.sid or o.name or o.key)


def _account(o: _Obj) -> bool:
    """Whether `o` is a user, group or computer of the domain."""
    return o.kind in _ACCOUNTS and _domain_account(o.sid, group=o.kind == "groups")


def _domain_account(object_sid: str | None, *, group: bool = False) -> bool:
    """Whether an object of this SID is the domain's, not a well-known principal BloodHound lists beside its accounts
    (NT AUTHORITY, Everyone, Authenticated Users). A group of BUILTIN is, and so is an object without a SID."""
    return object_sid is None or object_sid.startswith("S-1-5-21-") or (group and object_sid.startswith("S-1-5-32-"))


def _delegation(props: Mapping[str, Any]) -> M.DelegationKind | None:
    return ("unconstrained" if props.get("unconstraineddelegation") is True else
            "constrained" if props.get("trustedtoauth") is True else None)


def _user(o: _Obj, name: str, pointer: M.ArtifactPointer) -> M.DirectoryUser:
    return M.DirectoryUser(sid=o.sid, name=name, pointer=pointer, enabled=o.props.get("enabled"),
                           admincount=o.props.get("admincount"), has_spn=o.props.get("hasspn"),
                           no_preauth=o.props.get("dontreqpreauth"), pwd_never_expires=o.props.get("pwdneverexpires"),
                           pwd_not_required=o.props.get("passwordnotreqd"), delegation=_delegation(o.props),
                           last_logon=o.props.get("lastlogontimestamp"))


def _computer(o: _Obj, name: str, pointer: M.ArtifactPointer,
              laps_readers: list[str] | None = None) -> M.DirectoryComputer:
    dns = o.props.get("name")
    return M.DirectoryComputer(sid=o.sid, name=name, pointer=pointer,
                               dns_name=dns.lower() if dns and "." in dns else None,
                               os=o.props.get("operatingsystem"), enabled=o.props.get("enabled"),
                               unconstrained=o.props.get("unconstraineddelegation"), delegation=_delegation(o.props),
                               laps_readers=laps_readers)


# ---------------------------------------------------------------- the selection rules

def select(artifact: AF.Artifact, ctx: Context) -> Selection:
    """One `directory.upsert` for each domain the ledger takes. `dropped` names the domains it refuses, with why, and
    counts what a limit left out."""
    out = Selection()
    model, past, unnamed, past_held = _model(artifact, lambda name: ctx.domain_refusal(name) is None)
    out.count = sum(d.held() for d in model.values()) + past_held
    if past:
        out.dropped.append((f"domains past the {DOMAINS_MAX} a collection holds", ", ".join(nsmallest(5, past)),
                            len(past)))
    if unnamed:
        out.dropped.append((f"objects, edges and sessions of the domains past the {DOMAINS_SEEN_MAX} a read names",
                            "not named", unnamed))
    refused = {name: why for name in model if (why := ctx.domain_refusal(name)) is not None}
    held = {name: model[name] for name in sorted(model) if name not in refused}
    with _refusing():
        events, over = _events(ctx, held)
    for name in sorted(model):
        if name in refused:
            out.dropped.append(("refused domain", f"{name}: {refused[name]}", 1))
            continue
        out.covers.append(ctx.cover_of(name))
        out.events.append(events[name])
        out.dropped += [(why, name, n) for why, n in sorted(over.get(name, {}).items())]
    return out


@dataclass
class _Pick:
    """What a selection takes of one domain: what the rules select (`_selected`), then what the budget keeps of it."""
    d: _Domain
    selected: dict[str, int]
    laps: dict[str, set[str]]
    at: dict[str, tuple[str, str]] = field(default_factory=dict)  # the objects held: each its name and pointer's locator
    readers: dict[str, list[str]] = field(default_factory=dict)   # the LAPS readers held, by computer
    memberships: list[M.DirectoryMembership] = field(default_factory=list)
    cas: list[M.DirectoryCA] = field(default_factory=list)
    templates: list[M.DirectoryTemplate] = field(default_factory=list)

    def cut(self, key: str) -> bool:
        """Whether the budget left out selected object `key`, not its want of a name or its pointer's length."""
        o = self.d.objects[key]
        return key not in self.at and o.name is not None and _account(o) and _object_at(o) is not None


def _count(over: dict[str, dict[str, int]], domain: str, why: str, n: int = 1) -> None:
    per = over.setdefault(domain, {})
    per[why] = per.get(why, 0) + n


def _budget(why: str | Callable[[tuple], str], items: Iterable[tuple[tuple, str, Any]],
            over: dict[str, dict[str, int]]) -> list[tuple[tuple, str, Any]]:
    """The `SELECTED_CAP` least of `items`, each (its order, its domain, what is kept of it), least first. The rest are
    counted in `over` by domain and `why`, and never held all at once."""
    reason = why if callable(why) else lambda _order: why
    seen: dict[tuple[str, str], int] = {}

    def each() -> Iterator[tuple[tuple, str, Any]]:
        for item in items:
            k = (item[1], reason(item[0]))
            seen[k] = seen.get(k, 0) + 1
            yield item

    kept = nsmallest(SELECTED_CAP, each(), key=itemgetter(0))
    for item in kept:
        seen[(item[1], reason(item[0]))] -= 1
    for (domain, said), n in seen.items():
        if n:
            _count(over, domain, said, n)
    return kept


def _membership_cut(order: tuple) -> str:
    """Why the budget left out a membership of `order` (`_memberships`), which opens with its group's rule."""
    return _CHAIN_CUT if order[0] <= 1 else "memberships over the selection cap"


def _events(ctx: Context, domains: dict[str, _Domain]) -> tuple[dict[str, dict], dict[str, dict[str, int]]]:
    """(each domain's `directory.upsert`; how much was left out of each domain, by why). All the domains share one
    budget, `SELECTED_CAP` of each kind, so that a kind never takes another's room."""
    over: dict[str, dict[str, int]] = {}
    for name, d in domains.items():
        if d.cut:
            _count(over, name, _TEXTS_CUT, d.cut)
    picks = {}
    for name, d in domains.items():
        d.sid = ctx.domain_sid(name) or d.sid
        privileged, demoted = _privileged(d, d.sid or _shared_sid(d))
        if demoted:
            _count(over, name, _DEMOTED, demoted)
        picks[name] = _Pick(d, *_selected(d, privileged))
    for kind in _ACCOUNTS:
        for (_, name, key), _, held in _budget(f"{kind} over the selection cap", _objects(picks, kind, over), over):
            picks[name].at[key] = held
    for (_, name, computer, reader), _, _ in _budget("laps readers over the selection cap", _laps_readers(picks), over):
        picks[name].readers.setdefault(computer, []).append(reader)

    def pointer(at: str) -> M.ArtifactPointer:
        return M.ArtifactPointer(artifact=ctx.artifact, at=at)

    for (*_, name, group, member), _, at in _budget(_membership_cut, _memberships(picks, over), over):
        picks[name].memberships.append(M.DirectoryMembership(member=member, group=group, pointer=pointer(at)))
    for (name, _), _, (o, at) in _budget("cas over the selection cap",
                                         _ad_cs(picks, ("certservices", "cas"), "cas", over), over):
        picks[name].cas.append(M.DirectoryCA(name=o.name, pointer=pointer(at),
                                             dns_name=o.props.get("dnsname") or o.props.get("dnshostname"),
                                             web_enrollment=o.props.get("webenrollment"),
                                             user_specified_san=o.props.get("userspecifiedsan")))
    left = SELECTED_CAP                                 # the CA names the templates' `cas` may still hold
    for (name, _), _, (o, at) in _budget("templates over the selection cap",
                                         _ad_cs(picks, ("certtemplates",), "templates", over), over):
        if (cas := _listed_texts(o.props.get("certificateauthorities"))) is not None and len(cas) > left:
            _count(over, name, "template cas over the selection cap", len(cas) - left)
            cas = cas[:left]
        left -= len(cas or ())
        picks[name].templates.append(M.DirectoryTemplate(
            name=o.name, pointer=pointer(at), enabled=o.props.get("enabled"), client_auth=o.props.get("clientauth"),
            enrollee_supplies_subject=o.props.get("enrolleesuppliessubject"), any_purpose=o.props.get("anypurpose"),
            enrollment_agent=o.props.get("enrollmentagent"), manager_approval=o.props.get("managerapproval"),
            cas=cas))
    events = {}
    for name, p in picks.items():
        users, groups, computers = [], [], []
        for key in sorted(p.at):
            o, (account, at) = p.d.objects[key], p.at[key]
            if o.kind == "users":
                users.append(_user(o, account, pointer(at)))
            elif o.kind == "groups":
                groups.append(M.DirectoryGroup(sid=o.sid, name=account, pointer=pointer(at)))
            else:
                computers.append(_computer(o, account, pointer(at), p.readers.get(key)))
        events[name] = M.DirectoryUpsert(domain=name, sid=p.d.sid, source=ctx.source, confidence="high", users=users,
                                         groups=groups, computers=computers, memberships=p.memberships, cas=p.cas,
                                         templates=p.templates, counts=dict(sorted(p.d.counts.items()))
                                         ).model_dump(exclude={"actor"}, exclude_none=True)
    return events, over


def _objects(picks: dict[str, _Pick], kind: str, over: dict[str, dict[str, int]]
             ) -> Iterator[tuple[tuple, str, tuple[str, str]]]:
    """The users, groups or computers (`kind`) the rules select, as items of `_budget` that keep (name, locator)."""
    for name, p in picks.items():
        for key, rank in p.selected.items():
            o = p.d.objects[key]
            if o.kind != kind or o.name is None or not _account(o):
                continue
            if (at := _object_at(o)) is None:
                _count(over, name, f"{kind} past the pointer limit")
            else:
                yield (rank, name, key), name, (o.name, at)


def _laps_readers(picks: dict[str, _Pick]) -> Iterator[tuple[tuple, str, None]]:
    """The LAPS readers of each computer the budget kept, as items of `_budget`."""
    for name, p in picks.items():
        for computer, readers in p.laps.items():
            if computer in p.at:
                rank = p.selected[computer]
                for reader in readers:
                    yield (rank, name, computer, reader), name, None


def _memberships(picks: dict[str, _Pick], over: dict[str, dict[str, int]]) -> Iterator[tuple[tuple, str, str]]:
    """The memberships the rules select, each pair once, as items of `_budget`: every one on a chain into a privileged
    group, and of another selected group those whose member is selected or a LAPS reader."""
    for name, p in picks.items():
        objects, selected, cut = p.d.objects, p.selected, p.cut
        readers = {r for rs in p.readers.values() for r in rs}
        for key, same in groupby(sorted((e for e in p.d.entries if e.members), key=_KEY), key=_KEY):
            if (rank := selected.get(key)) is None:
                continue
            chain, group_cut = rank <= 1, cut(key)
            if group_cut and not chain:
                continue
            seen: set[str] = set()
            for g in same:
                at = _at(g.file, g.sid or g.key, "Members")
                for member in g.members:
                    if member in seen:
                        continue
                    seen.add(member)
                    if member in objects:
                        if (member_rank := selected.get(member)) is None:
                            continue
                        left_out = cut(member)
                    elif chain or member in readers:        # a foreign principal: the domain lists no object of it
                        member_rank, left_out = (1 if chain else 2), False
                    else:
                        continue
                    if group_cut or left_out:
                        if chain:
                            _count(over, name, _CHAIN_CUT)
                    elif at is None:
                        _count(over, name, "memberships past the pointer limit")
                    else:
                        yield (rank, member_rank, name, key, member), name, at


def _ad_cs(picks: dict[str, _Pick], kinds: tuple[str, ...], label: str, over: dict[str, dict[str, int]]
           ) -> Iterator[tuple[tuple, str, tuple[_Obj, str]]]:
    """The AD CS objects of `kinds`, as items of `_budget` that keep (object, locator)."""
    for name, p in picks.items():
        for key, o in p.d.objects.items():
            if o.kind in kinds and o.name:
                if (at := _object_at(o)) is None:
                    _count(over, name, f"{label} past the pointer limit")
                else:
                    yield (name, key), name, (o, at)


def _selected(d: _Domain, privileged: set[str]) -> tuple[dict[str, int], dict[str, set[str]]]:
    """(the first rule that selects each object, by key; the LAPS readers of each selected computer). Rule 0 takes the
    privileged groups, 1 their effective members, 2 what a flag or a LAPS right marks, the LAPS readers included."""
    members: dict[str, list[str]] = {}                  # by group
    readers: dict[str, set[str]] = {}                   # by the object a `ReadLAPSPassword` ACE sits on
    for e in d.entries:
        if e.members:
            members.setdefault(e.key, []).extend(e.members)
        for principal, right in e.aces:
            if right == LAPS_RIGHT:
                readers.setdefault(e.key, set()).add(principal)
    selected = dict.fromkeys(privileged, 0)
    # the effective members: those of the groups nested in a privileged one too
    todo = deque(privileged)
    while todo:
        for member in members.get(todo.popleft(), ()):
            if member not in selected and (o := d.objects.get(member)) is not None:
                selected[member] = 1
                if o.kind == "groups":
                    todo.append(member)
    laps: dict[str, set[str]] = {}
    for key, o in d.objects.items():
        if o.kind == "users" and _domain_account(o.sid):
            if o.props.get("hasspn") or o.props.get("dontreqpreauth") or _delegation(o.props):
                selected.setdefault(key, 2)
        elif o.kind == "computers" and _domain_account(o.sid) \
                and (_delegation(o.props) or (o.props.get("haslaps") and key in readers)):
            selected.setdefault(key, 2)
            if key in readers:
                laps[key] = readers[key]
                for reader in readers[key]:
                    if reader in d.objects:
                        selected.setdefault(reader, 2)
    return selected, laps


def _shared_sid(d: _Domain) -> str | None:
    """The domain SID that more than half of the domain's accounts sit under, None without one: a few entries under
    another domain's SID do not make it the domain's own. The vote takes two passes and holds nothing per account."""
    def prefixes() -> Iterator[str]:
        return (o.sid.rpartition("-")[0] for o in d.objects.values()
                if o.kind in _ACCOUNTS and o.sid and o.sid.startswith("S-1-5-21-"))
    candidate, lead = None, 0
    for prefix in prefixes():
        if not lead:
            candidate, lead = prefix, 1
        else:
            lead += 1 if prefix == candidate else -1
    if candidate is None:
        return None
    votes = total = 0
    for prefix in prefixes():
        total += 1
        votes += prefix == candidate
    return candidate if 2 * votes > total else None


def _privileged(d: _Domain, own: str | None) -> tuple[set[str], int]:
    """(keys of the domain's own privileged groups, how many others `privileged_group` names). By SID its own are those
    of BUILTIN and under `own`, by name alone one a name, so that no collection ranks any number of groups first."""
    groups = [o for o in d.objects.values() if o.kind == "groups"]
    out: set[str] = set()
    by_name: dict[str, str] = {}
    listed = 0
    for o in groups:
        listed += privileged_group(o.sid, o.name)
        under = o.sid is not None and o.sid.rpartition("-")[0] == own
        if o.sid is not None and privileged_group(o.sid, None):
            if under or o.sid.startswith("S-1-5-32-"):
                out.add(o.key)
        elif o.name and privileged_group(None, o.name) and (o.sid is None or under):    # as DnsAdmins, of no fixed RID
            name = o.name.lower()
            if name not in by_name or o.key < by_name[name]:
                by_name[name] = o.key
    out |= set(by_name.values())
    return out, listed - len(out)


# ---------------------------------------------------------------- no query

def query(_artifact: AF.Artifact, _q: Query) -> Page:
    """Always refused: the BloodHound in the pod answers instead (ADR-0033)."""
    raise QueryError(NO_QUERY)


KIND = Kind("bloodhound-zip", RULES_VERSION,
            "a BloodHound collection (a zip of collector files or one collector file): kept whole, the privileged "
            "groups with their effective members, the roastable, no-preauth and delegated accounts, the LAPS readers, "
            "the AD CS objects and the per-domain counts selected into the ledger with a pointer into it",
            sniff, select, query)
