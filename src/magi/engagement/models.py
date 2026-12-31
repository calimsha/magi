"""engagement.yaml as typed models: its scope, its rules of engagement, its pod and the engagement itself. What an
operator reads of these fields is told in docs/engagement-files.md, and what each kind of scope entry covers in
docs/architecture/scope.md (Scope data).

Scope is data, not prose: every entry has a kind and a validated value, so code enforces it with no language model in
between. A key that no model names is refused.

The described fields of `Budgets` and of the sections `settings._SECTIONS` names are live settings, and the description
is the help the operator reads.
"""
from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath
from typing import TYPE_CHECKING, Annotated, Any, Literal, cast, get_args
from urllib.parse import urlsplit

from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    Field,
    create_model,
    field_validator,
    model_validator,
)
from pydantic.config import JsonDict
from pydantic.fields import FieldInfo

from magi.addresses import (
    NAMES_UNDER,
    Name,
    address,
    address_key,
    covers,
    entry_term,
    host_of,
    hostname,
    in_domain,
    is_network,
    network,
    overlaps,
    pattern_term,
    private,
)
from magi.config import schema
from magi.config.defaults import YAML_OFF
from magi.config.paths import content_dir
from magi.config.schema import budget_fields
from magi.redaction import secret_place
from magi.state import access as AC
from magi.state import leases as LS
from magi.state.accounts import named
from magi.state.models import NO_TARGET, CredType, ProofFloor, ScopeKind, Severity, Sharing
from magi.state.modes import (
    AUTO_APPROVABLE,
    DeadEndClaims,
    Mode,
    Owner,
    Pair,
    Refusable,
    Refusals,
    RoeFixtures,
    UnknownHosts,
    Work,
)
from magi.wrapperflags import POD_CAPS

if TYPE_CHECKING:
    from .profile import OwnerProfile

_DOMAIN_RE = re.compile(r"^(\*\.)?([a-z0-9-]+\.)+[a-z0-9-]+$", re.IGNORECASE)
# an autonomous system: `AS` and its number, in either case
ASN = re.compile(r"AS\d{1,10}", re.IGNORECASE)
# a repository: a git URL (http(s), ssh or git, or `git@host:org/name`) or a bare `host.tld/org/name`
REPO_URL = re.compile(r"^(?:(?:https?|ssh|git)://[^\s/]+/\S+|git@[^\s:/]+:\S+)$")
# a size of memory as Docker takes one: a number, of bytes or of the unit after it
_MEMORY = re.compile(r"([0-9]{1,15}(?:\.[0-9]{1,15})?) ?(?:([kmgt])(?:i?b)?|b)?", re.IGNORECASE)
MEMORY_MIN = 512 << 20      # bytes a pod starts in, its desktop included
NO_LIMIT = 1 << 61          # bytes of a limit no machine reaches: what Docker holds a pod to once its limit was lifted
REPO_PATH = re.compile(r"^[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+/[^/\s]+/\S+$")
# a source tree already in the pod, audited in place and never cloned
REPO_POD = re.compile(r"^/workspace/\S+$")
_REF_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,199}$")
# the addresses beside loopback a `local_instance` entry may name; fixed, so that a file validates the same everywhere
LOCAL_INSTANCE_NETWORK = ipaddress.ip_network("10.77.0.0/16")
# the platforms a per-finding report is written for (`deliverable.platform`)
Platform = Literal["generic", "hackerone", "yeswehack", "bugcrowd"]
# in a field's `json_schema_extra`: it shapes per-finding reports, so only a kind of work that writes them takes it
PER_FINDING: JsonDict = {"per_finding": True}


def is_per_finding(f: FieldInfo) -> bool:
    return isinstance(f.json_schema_extra, dict) and bool(f.json_schema_extra.get("per_finding"))


def per_finding_only(name: str, work: str) -> str:
    """Why the per-finding report setting `name` is refused on kind of work `work`."""
    return f"{name} applies to per-finding reports only: a {work} engagement writes none"


def per_finding_fields(model: type[BaseModel]) -> set[str]:
    """The fields of a settings model marked PER_FINDING."""
    return {name for name, f in model.model_fields.items() if is_per_finding(f)}


def is_local_instance_host(host: str) -> bool:
    """Whether a `local_instance` entry may name `host`: loopback, or an address on `LOCAL_INSTANCE_NETWORK`."""
    if host.lower() == "localhost":
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return ip.is_loopback or ip in LOCAL_INSTANCE_NETWORK


class StrictModel(BaseModel):
    """A model of a YAML mapping: a key it does not name is refused."""
    model_config = ConfigDict(extra="forbid")


def entry_value(value: str, kind: str | None = None) -> str:
    """The value of a scope entry of `kind` as the scope holds it. With no `kind` it is another field's reference to an
    entry, and an http(s) URL is read as a `url`."""
    v = value.strip()
    if kind == "ad_domain":
        return v.lower()
    if kind == "asn":
        return v.upper()
    # a fragment is no part of a request, and a `#` in a row's name reads as a track's (`state/tracks.py::split`)
    url = kind in ("url", "local_instance") if kind else v.startswith(("http://", "https://"))
    return v.partition("#")[0] if url else v


class ScopeEntry(StrictModel):
    kind: ScopeKind
    value: str = Field(min_length=1)
    name: str | None = None
    commit: str | None = None          # repo: the sha or tag audited; unset: the default branch's head
    note: str | None = None
    # scope.in only: the scope.in values whose work must be finished before this entry is touched (`scope_order.py`)
    after: list[str] | None = None
    # scope.in only, not on a repo: the scope.in repo with this target's source code. A live finding with the root cause
    # of an audited one is filed as its instance (`tracks.finding_host`)
    code: str | None = None
    # scope.in only: the client named it first, so its hosts stand at the top of the list; it holds back nothing
    first: bool = Field(default=False, strict=True)

    @field_validator("after")
    @classmethod
    def _after_values(cls, v: list[str] | None) -> list[str] | None:
        return None if v is None else [entry_value(a) for a in v]

    @model_validator(mode="after")
    def _check(self) -> ScopeEntry:
        self.value = v = entry_value(self.value, self.kind)
        if self.kind == "host":
            if v.startswith("*."):
                # it would cover nothing at run time (`addresses.entry_term`)
                raise ValueError(f"host {v!r}: a host entry names one host; write a wildcard as `domain: {v}`")
            if address_key(v) is None and not _DOMAIN_RE.match(v):
                raise ValueError(f"host {v!r}: not an IP address or hostname")
        elif self.kind == "cidr":
            if not is_network(v):
                raise ValueError(f"{v!r} does not appear to be an IPv4 or IPv6 network")
        elif self.kind == "domain":
            if not _DOMAIN_RE.match(v):
                raise ValueError(f"domain {v!r}: expected example.com or *.example.com")
        elif self.kind == "ad_domain":
            if v.startswith("*.") or is_network(v) or not _DOMAIN_RE.match(v):
                raise ValueError(f"ad_domain {v!r}: expected the domain's DNS name, as in corp.example.com (it covers "
                                 "every name under it)")
        elif self.kind == "url":
            if not re.match(r"^https?://[^\s/]+", v):
                raise ValueError(f"url {v!r}: expected http(s)://host[/prefix]")
            if (named := host_of(v)) is None:
                raise ValueError(f"url {v!r}: names no host")
            if "*" in named:
                raise ValueError(f"url {v!r}: a url names one host, not a wildcard; write `domain: *.example.com`")
        elif self.kind == "repo":
            if not (REPO_URL.match(v) or REPO_PATH.match(v) or is_pod_repo(v)):
                raise ValueError(f"repo {v!r}: expected host/org/name, a git URL or a /workspace path in the pod")
            if self.commit is not None and (not _REF_RE.match(self.commit) or ".." in self.commit):
                raise ValueError(f"repo {v!r}: commit {self.commit!r} is not a commit sha or tag")
        elif self.kind == "local_instance" and not is_local_instance_host(host_of(v) or ""):
            raise ValueError(f"local_instance {v!r}: must be loopback or an address on {LOCAL_INSTANCE_NETWORK}")
        elif self.kind == "asn" and not ASN.fullmatch(v):
            raise ValueError(f"asn {v!r}: expected AS and its number, as in AS64496")
        return self

    @property
    def matcher(self) -> tuple[str, str] | None:
        """The kind and value `addresses.entry_term` reads this entry by: a url or a local_instance goes as its host.
        None for a repo or an asn, which cover no host."""
        if self.kind == "cidr" or self.kind in NAMES_UNDER:
            return self.kind, self.value
        return ("host", self.host or "") if self.host is not None else None

    @property
    def host(self) -> str | None:
        """The host, network or domain name the entry names, an IPv6 literal without its brackets. None for a repo or an
        asn."""
        if self.kind in ("host", "cidr"):
            return self.value
        if self.kind in ("url", "local_instance"):
            return host_of(self.value) or ""
        if self.kind in NAMES_UNDER:
            return self.value.lstrip("*.")
        return None


Names = Literal["public", "internal"]     # whose the scope's names are: nobody outside is told an internal one


def names_default(nets: Iterable[ipaddress.IPv4Network | ipaddress.IPv6Network]) -> Names:
    """`Scope.names` where the file does not say it: `internal` when any of the scope's `nets` is private."""
    return "internal" if any(map(private, nets)) else "public"


class Scope(StrictModel):
    in_: list[ScopeEntry] = Field(default_factory=list, alias="in")
    out: list[ScopeEntry] = Field(default_factory=list)
    # what a destination in neither list gets; absent: the mode's or the owner's (`profile.unknown_hosts_in_force`)
    unknown_hosts: UnknownHosts | None = None
    # hosts reached to log in and never tested, such as an identity provider: a hostname, an address or `*.suffix`.
    # scope.out wins where both name a host
    login_only: list[str] = Field(default_factory=list)
    names: Names | None = None           # absent: `names_default`
    model_config = ConfigDict(extra="forbid", populate_by_name=True)

    @property
    def nets(self) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
        """The networks and addresses scope.in names."""
        terms = (entry_term(*m) for e in self.in_ if (m := e.matcher) is not None)
        return [t for t in terms if t is not None and not isinstance(t, Name)]

    @field_validator("login_only")
    @classmethod
    def _login_only_shape(cls, v: list[str]) -> list[str]:
        names = [str(a) if (a := address(x)) is not None else hostname(x) for x in v]
        for x in names:
            if address(x) is None and not _DOMAIN_RE.match(x):
                raise ValueError(f"login_only {x!r}: not an IP address, hostname or *.suffix")
        return names

    @model_validator(mode="after")
    def _login_only_not_in_scope(self) -> Scope:
        for v in self.login_only:
            if (e := next((e for e in self.in_ if _covers(e, v)), None)) is not None:
                raise ValueError(f"login_only {v} is in scope.in ({e.value}): a host in scope for testing is an "
                                 "ordinary target")
        return self


def _covers(e: ScopeEntry, v: str) -> bool:
    """Whether scope entry `e` and the `login_only` value `v` have a host in common."""
    return (m := e.matcher) is not None and overlaps(entry_term(*m), pattern_term(v))


def is_login_only(host: str, login_only: Iterable[str]) -> bool:
    """Whether `host`, a name or an address, is one of the `scope.login_only` values or a name under a `*.suffix` of
    them."""
    return any(covers(pattern_term(v), host) for v in login_only)


class Window(StrictModel):
    """A time span of the rules of engagement; a time without a zone is UTC. An open end is unbounded."""
    start: datetime | None = None
    end: datetime | None = None

    @field_validator("start", "end")
    @classmethod
    def _utc(cls, v: datetime | None) -> datetime | None:
        return v.replace(tzinfo=UTC) if v is not None and v.tzinfo is None else v

    @model_validator(mode="after")
    def _ordered(self) -> Window:
        if self.start and self.end and self.start >= self.end:
            raise ValueError(f"window start {self.start.isoformat()} is not before its end {self.end.isoformat()}")
        return self


GATEWAY_CA = "MAGI gateway CA"           # the issuer CN of the certificates a pod's gateway mints, none a target's
PROVIDED_EVIDENCE_DIR = "evidence/provided"


def role_slug(v: str) -> str:
    if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,31}", v):
        raise ValueError(f"{v!r} is no role: a word of small letters, digits, `-` and `_`, 32 at most")
    return v


def provided_cred_name(label: str, type_: str) -> str:
    """The file name of a provided credential, under PROVIDED_EVIDENCE_DIR in the pod and under `creds/` where the
    harness stores the secret."""
    return f"{re.sub(r'[^A-Za-z0-9._-]', '_', label)}.{type_}"


# secrets that are files, whose final newline or bytes matter to the tool that reads them; any other is a value
FILE_SHAPED = frozenset({"ssh-key", "ticket", "certificate"})


class SecretUnreadable(ValueError):
    """A provided credential's secret file cannot be read, or is not the UTF-8 text it must be. It carries no
    content."""


class ProvidedCredential(StrictModel):
    """A credential the client supplies up front. The secret stays in its file on the operator's side: engagement.yaml
    names that file, and the ledger holds `ref`, the path of the copy in the pod."""
    name: str | None = Field(default=None, min_length=1)         # labels a secret that has no account (`api-prod`)
    username: str | None = Field(default=None, min_length=1)
    type: CredType = "password"
    secret_file: str = Field(min_length=1)               # relative to the engagement directory
    use: str | None = None               # how to present it (`Authorization: Bearer`): ledger text, so never the secret
    role: Annotated[str, AfterValidator(role_slug)] | None = None      # what the account is to the application (buyer)
    targets: list[str] = Field(default_factory=list)   # scope.in values it is used on alone (empty: every one)
    # how rows share the account, read for a password or a hash only (docs/engagement-files.md, "Test accounts and
    # login-only hosts"); unset: the target owner's (`sharing_on`)
    sharing: Sharing | None = None
    login_check: bool = True            # false: roe.login_check leaves this account out

    @field_validator("targets")
    @classmethod
    def _target_values(cls, v: list[str]) -> list[str]:
        return [entry_value(t) for t in v]

    @field_validator("secret_file")
    @classmethod
    def _relative(cls, v: str) -> str:
        p = PurePosixPath(v)
        if p.is_absolute() or ".." in p.parts:
            raise ValueError(f"secret_file {v!r} must be a path inside the engagement directory")
        return v

    @field_validator("use")
    @classmethod
    def _use_is_not_the_secret(cls, v: str | None) -> str | None:
        if (place := secret_place(v)) is not None:
            raise ValueError(f"use looks like it holds the secret itself ({place}); say how to present it, the value stays in secret_file")
        return v

    @model_validator(mode="after")
    def _labelled(self) -> ProvidedCredential:
        if not (self.name or self.username):
            raise ValueError("a provided credential needs a name or a username")
        return self

    @property
    def label(self) -> str:
        return self.name or self.username or ""

    @property
    def ref(self) -> str:
        return f"{PROVIDED_EVIDENCE_DIR}/{provided_cred_name(self.label, self.type)}"

    @property
    def file_shaped(self) -> bool:
        return self.type in FILE_SHAPED

    def secret(self, eng_dir: Path) -> bytes:
        """The exact bytes of the secret's file under `eng_dir`; `SecretUnreadable` when it cannot be read."""
        try:
            return (eng_dir / self.secret_file).read_bytes()
        except OSError as e:
            raise SecretUnreadable(f"secret_file {self.secret_file} cannot be read ({type(e).__name__})") from None

    def install_bytes(self, eng_dir: Path) -> bytes:
        """What the pod gets: a file-shaped secret byte for byte, a value as its text without the blanks around it.
        `SecretUnreadable` when a value is not UTF-8."""
        raw = self.secret(eng_dir)
        if self.file_shaped:
            return raw
        return self._text(raw).strip().encode()

    def value(self, eng_dir: Path) -> str | None:
        """The secret as the text the leak checks look for. None for a file-shaped one that is not text, which no such
        check can find; `SecretUnreadable` when a value is not UTF-8."""
        raw = self.secret(eng_dir)
        try:
            return raw.decode().strip()
        except UnicodeDecodeError:
            if self.file_shaped:
                return None
            raise SecretUnreadable(f"secret_file {self.secret_file} is not UTF-8 text") from None

    def _text(self, raw: bytes) -> str:
        try:
            return raw.decode()
        except UnicodeDecodeError:
            raise SecretUnreadable(f"secret_file {self.secret_file} is not UTF-8 text") from None

    def sharing_on(self, owner: OwnerProfile) -> Sharing:
        return self.sharing or owner.provided_sharing


@dataclass(frozen=True)
class ProvidedSecret:
    """A provided credential with its value, on its way to `creds/<label>.<type>` and a roe.provided_credentials
    entry."""
    type: str
    label: str              # the username of a password, the name of anything else
    secret: str
    # of the fields below, None leaves what an existing entry says and an empty value takes it away
    use: str | None = None
    targets: Sequence[str] | None = None
    role: str | None = None
    sharing: Sharing | Literal[""] | None = None


# no userinfo: a password in it would be a secret in engagement.yaml
_LOGIN_URL = re.compile(r"https?://[^\s/?#@]+(?:[/?#]\S*)?", re.IGNORECASE)
# posted as `name=value`: no `=`, `@`, `&` or blank
_FORM_FIELD = re.compile(r"[A-Za-z0-9_.\[\]:-]{1,64}")


class LoginCheck(StrictModel):
    """How `coordinator/preflight.py` logs a provided account in: one form POST to `url`, whose status line, headers and
    body are searched for `success` without regard to case. The values reach the ledger, so none may hold a secret."""
    url: str = Field(json_schema_extra={"label": "Address of the login form"}, description="http(s), on a host in scope")
    username_field: str = Field(default="username", json_schema_extra={"label": "Form field of the user name"},
                                description="left empty: username")
    password_field: str = Field(default="password", json_schema_extra={"label": "Form field of the password"},
                                description="left empty: password")
    success: str = Field(min_length=1, max_length=200, json_schema_extra={"label": "What a successful answer holds"},
                         description="an extended regular expression")

    @field_validator("url")
    @classmethod
    def _form_url(cls, v: str) -> str:
        if not _LOGIN_URL.fullmatch(v):
            raise ValueError(f"url {v!r}: expected http(s)://host[/path], with no user or password in it")
        return v

    @field_validator("username_field", "password_field")
    @classmethod
    def _field_name(cls, v: str) -> str:
        if not _FORM_FIELD.fullmatch(v):
            raise ValueError(f"{v!r} is not a form field name (letters, digits and _ . [ ] : - only)")
        return v

    @field_validator("success")
    @classmethod
    def _one_line(cls, v: str) -> str:
        if not v.strip() or any(ch in v for ch in "\n\r\0"):
            raise ValueError("success is one line of text: the pattern a successful login's answer holds")
        return v

    @model_validator(mode="after")
    def _holds_no_secret(self) -> LoginCheck:
        for name in ("url", "success"):
            if place := secret_place(getattr(self, name)):
                raise ValueError(f"{name} looks like it holds a secret ({place}): the check reads each account's "
                                 "secret from its own file, never from here")
        return self

    @property
    def host(self) -> str:
        return host_of(self.url) or ""

    @property
    def port(self) -> int:
        at = urlsplit(self.url)
        return at.port or (443 if at.scheme.lower() == "https" else 80)


def egress_net(value: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network:
    """One `roe.egress_allow` entry as a network, an address as the network of itself; ValueError when it is neither."""
    if (n := network(value.strip())) is None:
        raise ValueError(f"{value!r} is not an IP address or a CIDR")
    return n


BruteForce = Literal["off", "curated", "permutations"]
DefaultCredentials = Literal["off", "gated"]
# the inputs that get test values: none, those read with GET, those and the POSTs, or every method. The comparison of
# accounts sends GET alone at each level but `off`
Probe = Literal["off", "safe", "forms", "all"]
Installs = Literal["gate", "auto"]     # a tool request waits at the operator's gate, or the policy approves it


def _user_agent(v: str) -> str:
    if not (name := v.strip()) or not name.isprintable():
        raise ValueError("a browser's name is one line of printable characters")
    return name


UserAgent = Annotated[str, AfterValidator(_user_agent)]

_HEADER = re.compile(r"([!#$%&'*+.^_`|~0-9A-Za-z-]+)\s*:\s*(\S.*)")
# what the harness, the browser's name and a session give a request by themselves
_NOT_IDENTIFYING = frozenset({"cookie", "authorization", "host", "user-agent"})


def _header(v: str) -> str:
    m = _HEADER.fullmatch(line := v.strip())
    if m is None or not line.isascii() or not line.isprintable() or " #" in m[2]:      # nuclei and katana cut a value at ` #`
        raise ValueError(f"{v!r} is no header: `Name: value`, one line of printable ASCII with no blank before a `#`")
    if m[1].lower() in _NOT_IDENTIFYING:
        raise ValueError(f"{m[1]} is no header that identifies the tester: Cookie, Authorization, Host and User-Agent are not set here")
    return f"{m[1]}: {m[2]}"


def _once_each(v: list[str] | None) -> list[str] | None:
    names = [x.partition(":")[0].lower() for x in v or ()]
    if twice := next((n for n in names if names.count(n) > 1), None):
        raise ValueError(f"the header {twice} is given twice")
    return v


Headers = Annotated[list[Annotated[str, AfterValidator(_header)]], AfterValidator(_once_each)]


def _pipeline(v: str) -> str:
    if v not in (known := sorted(p.stem for p in (content_dir() / "pipelines").glob("*.yaml"))):
        raise ValueError(f"{v!r} is no pipeline (pipelines: {', '.join(known)})")
    return v


PipelineName = Annotated[str, AfterValidator(_pipeline)]


class ScanPolicy(StrictModel):
    """What the harness's pipelines run at and may run (ADR-0032): the target owner's, under each field `roe.scan` sets
    (`profile.scan_in_force`). A field's label and description are those of the setting `roe.scan.<field>`."""
    # the four rates are per second
    tcp_pps: int = Field(default=500, gt=0, json_schema_extra={"label": "Port sweep rate"}, description="for a pipeline's port sweep")
    dns_qps: int = Field(default=100, gt=0, json_schema_extra={"label": "DNS rate"},
                         description="for a pipeline's resolution or name brute force")
    http_rps: float = Field(default=10.0, gt=0, json_schema_extra={"label": "Web scan rate"},
                            description="for a pipeline's web census or detection")
    login_rps: int = Field(default=2, gt=0, json_schema_extra={"label": "Default login rate"},
                           description="for a pipeline that tries default credentials, whatever the web scan rate is")
    # curated: the pipelines' own word list; permutations: that list and variants of the names already found
    brute_force: Annotated[BruteForce, YAML_OFF] = Field(
        default="off", json_schema_extra={"label": "Name guessing"}, description="the names a discovery pipeline guesses under a domain")
    # gated: such a pipeline runs once its gate is approved
    default_credentials: Annotated[DefaultCredentials, YAML_OFF] = Field(
        default="off", json_schema_extra={"label": "Default logins"},
        description="whether the default logins of the products found are tried")
    probe: Annotated[Probe, YAML_OFF] = Field(
        default="off", json_schema_extra={"label": "Values sent to inputs"},
        description="which inputs of a target a pipeline sends test values to, one a class, to see which answers change; forms and all "
                    "send POSTs, which may create objects at the target (an order, an account): the session names in its hand-back what may be left")
    verify_leaks: bool = Field(
        default=False, json_schema_extra={"label": "Test the secrets found"},
        description="ext-leaks and ext-js verify the secrets they find against their providers' APIs, an active use of a found "
                    "credential — false: they scan without verifying and record each match as unverified; true: they verify")
    crawl_depth: int = Field(default=2, ge=1, le=5, json_schema_extra={"label": "Crawl depth"},
                             description="how many links deep a crawl of a web port goes")
    crawl_seconds: int = Field(default=180, ge=10, le=3600, json_schema_extra={"label": "Crawl time"},
                               description="how long a crawl of a web port runs, and as long again the browser of a listing")
    never: list[PipelineName] = Field(
        default=[], json_schema_extra={"label": "Scans that never run", "of": "pipeline"},
        description="the pipelines that do not start on this engagement, whoever asks, each by its name; a list of your own stands in "
                    "place of the default, an empty one too")
    # None: the one `browsers.pick` gives the engagement, which the policy in force holds
    user_agent: UserAgent | None = Field(
        default=None, json_schema_extra={"label": "Browser name sent", "unset": "the target owner's, else the browser of "
                                         "content/browsers.yaml the engagement's name gives it"},
        description="the browser's name (User-Agent) the harness's scans send, and curl, httpx and the other tools of the pod that "
                    "read one from their configuration file; any other sends its own unless its command passes $UA; one line")
    headers: Headers = Field(
        default=[], json_schema_extra={"label": "Headers that identify the tester"},
        description="sent with each request that carries the browser's name, as a bounty programme asks for it: `Name: value`, one a line. "
                    "A tool sends them to every host it asks, a redirect's too, so none holds a secret; what the harness itself asks of an advisory "
                    "site, a web archive or Microsoft goes without them")


# `roe.scan`: ScanPolicy with every field optional (None: the owner's)
RoeScan = create_model("RoeScan", __base__=StrictModel,
                       **cast(Any, {name: (Annotated[f.annotation | None, f], None) for name, f in ScanPolicy.model_fields.items()}))


# a GitHub organization or user name, at most 39 characters
GITHUB_ORG = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9]|-(?=[A-Za-z0-9])){0,38}$")


class RoeSources(StrictModel):
    """`roe.sources`: the third-party platforms the client authorizes the testing to look at."""
    github_orgs: list[str] = Field(
        default_factory=list, json_schema_extra={"label": "GitHub organizations of the client"},
        description="the organizations whose public repositories ext-leaks may scan and whose names it may search; none listed, "
                    "no GitHub source runs")

    @field_validator("github_orgs")
    @classmethod
    def _orgs(cls, v: list[str]) -> list[str]:
        bad = [o for o in v if not GITHUB_ORG.fullmatch(o)]
        if bad:
            raise ValueError(f"github_orgs: {bad[0]!r} is no GitHub organization name (letters, digits and single hyphens)")
        return list(dict.fromkeys(o.lower() for o in v))


Depth = Literal["recon", "testing"]


class RefusedStep(StrictModel):
    """An entry of `roe.refused`."""
    step: Refusable = Field(json_schema_extra={"label": "Kind of step"})
    sentence: str = Field(default="", description="the sentence of the brief that forbids it")


class LoginLimit(StrictModel):
    """`roe.logins`."""
    tries: int = Field(ge=1, json_schema_extra={"label": "Logins an account at most"})
    minutes: int = Field(ge=1, json_schema_extra={"label": "In any"})


class Roe(StrictModel):
    """Rules of engagement as data; free text belongs in brief.md."""
    depth: Depth | None = Field(
        default=None, json_schema_extra={"label": "How far a run goes",
                                         "unset": "the kind of work's for the target's owner, else testing"},
        description="what a run does to its targets")
    window: Window | None = Field(
        default=None, json_schema_extra={"label": "Testing window"},
        description="when the testing may run, in UTC (an open end is unbounded)")
    blackout: list[Window] = Field(default_factory=list, json_schema_extra={"label": "Blackout periods"},
                                   description="when it may not, in UTC")
    rate_limit_rps: float | None = Field(
        default=None, gt=0, json_schema_extra={"label": "Rate limit"},
        description="what the workers' contacting tools may send")
    allowed: list[str] = Field(default_factory=list, description="what is permitted: technique classes, or sentences of the brief")
    prohibited: list[str] = Field(default_factory=list, description="what is forbidden: technique classes, or sentences of the brief")
    refused: list[RefusedStep] = Field(
        default_factory=list, json_schema_extra={"label": "Steps always refused"},
        description="the kinds of step no worker takes and nobody is asked for, in every mode, whoever approves and whatever was "
                    "approved before. Each stands for itself: to forbid every change, name state-change and destructive")
    crack_lists: list[str] = Field(
        default_factory=list, json_schema_extra={"label": "Word lists for cracking"},
        description="the word lists a worker may crack a hash with offline without asking you, with any rule files and for as long "
                    "as it takes, each by its file name as in rockyou.txt: the pod's own copy, wherever it keeps it, with or without "
                    "extension and compression. Any other guess asks you first")
    logins: LoginLimit | None = Field(
        default=None, json_schema_extra={"label": "Login tries", "unset": "no limit but that of a recorded lockout policy"},
        description="how often one account may be logged in to, over every worker, tool and scan: a login past it, or one that cannot "
                    "be counted, waits for you. A lockout policy on record holds beside it where it allows less")
    reserved_accounts: list[str] = Field(
        default_factory=list, json_schema_extra={"label": "Accounts nobody touches"},
        description="the accounts the client keeps to himself, each as he names it: a name, name@realm or REALM\\name, the realm a "
                    "domain, a host or an address. A name alone stands for every account called so, and with a realm that the run has "
                    "not met for each but those that a host the run knows keeps itself. No command and no scan logs in as one, and no "
                    "command that names one changes or deletes it, in every mode, whoever approves and whatever was approved before. "
                    "Reading its hash and cracking it offline are neither")
    ineligible: list[str] = Field(
        default_factory=list, json_schema_extra={**PER_FINDING, "label": "Findings the programme does not pay for"},
        description="finding classes listed in the index appendix with their reason, with no report of their own")
    proof_floor: ProofFloor | None = Field(
        default=None, json_schema_extra={"label": "Proof needed from severity", "unset": "the kind of work's"},
        description="lowest severity whose finding needs a checked proof to be recorded, from a worker's next session on (off: none)")
    auto_approve: list[str] = Field(
        default_factory=list, json_schema_extra={"choices": [*AUTO_APPROVABLE], "label": "Approved in advance", "group": "mode"},
        description="what an auto-mode run approves and logs where it would deny it because nobody answers. No effect in the other modes")
    installs: Installs | None = Field(
        default=None, json_schema_extra={"label": "Tools a worker asks for", "unset": "the target owner's"},
        description="what becomes of a request for a tool, Debian packages or a repository's Python environment")
    fixtures: Annotated[RoeFixtures, YAML_OFF] = Field(
        default="off", json_schema_extra={"label": "Changes to a worker's own test objects"},
        description="what becomes of a handler's change to an object it registered on its own target, its creation and, for a "
                    "test account, its use included")
    provided_credentials: list[ProvidedCredential] = Field(default_factory=list)
    roles: list[str] = Field(
        default_factory=list, json_schema_extra={"label": "Application roles to compare"},
        description="the roles of the application whose access control is tested (buyer, seller): each with fewer than two "
                    "accounts on a host with a login is asked for")
    login_check: LoginCheck | None = Field(
        default=None,
        description="how each run start checks that the provided accounts log in from the pod, one request per "
                    "account, and the next pass one given while a run goes; an account that does not log in stays out of use until a later check logs it in")
    egress_allow: list[str] = Field(
        default_factory=list, json_schema_extra={"label": "Source addresses expected"},
        description="source addresses or CIDRs the testing is expected to come from; each run start compares the "
                    "pod's own source address toward the targets with them, per address family (not compared: an empty list, or "
                    "a private address with public ones alone)")
    contacts: list[str] = Field(default_factory=list, description="whom to call on the client's side")
    about: list[str] = Field(
        default_factory=list, max_length=2, json_schema_extra={"label": "What the engagement is"},
        description="whose system it is and what the test is for, in two sentences at most, which every session reads")
    rating: list[str] = Field(
        default_factory=list, json_schema_extra={"label": "How findings are rated"},
        description="the client's own scale, and what he knows of or accepts already, in sentences the reviewer and the reporter read")
    delivery: list[str] = Field(
        default_factory=list, json_schema_extra={"label": "What is delivered"},
        description="the language, the form, the date and the readers of the report, in sentences the reporter and the reviewer of a document read")
    forbidden_paths: list[str] = Field(
        default_factory=list, json_schema_extra={"label": "Forbidden paths"},
        description="pages no request may ask for, each host/pattern as in shop.example.com/checkout/*, `*` the only wildcard; "
                    "the pod's gateway refuses them, so no run starts on one unless pod.gateway is enforce")
    scan: RoeScan = Field(default_factory=RoeScan)     # type: ignore[valid-type]
    sources: RoeSources = Field(default_factory=RoeSources)

    @field_validator("refused")
    @classmethod
    def _one_a_kind(cls, v: list[RefusedStep]) -> list[RefusedStep]:
        return [r for n, r in enumerate(v) if r.step not in {x.step for x in v[:n]}]

    @field_validator("crack_lists")
    @classmethod
    def _file_names(cls, v: list[str]) -> list[str]:
        names = [x.strip().rsplit("/", 1)[-1] for x in v]
        if bad := next((x for x, name in zip(v, names, strict=True) if not re.fullmatch(r"[\w.+@-]*\w[\w.+@-]*", name)), None):
            raise ValueError(f"{bad!r} is no file name of a word list, as in rockyou.txt")
        return list(dict.fromkeys(names))

    @field_validator("reserved_accounts")
    @classmethod
    def _accounts(cls, v: list[str]) -> list[str]:
        if (bad := next((x for x in v if named(x) is None), None)) is not None:
            raise ValueError(f"{bad!r} is no account: a name, name@realm or REALM\\name, the realm a domain, a host or an address")
        return list(dict.fromkeys(map(str.strip, v)))

    @property
    def refusals(self) -> Refusals:
        return {r.step: r.sentence for r in self.refused}

    @field_validator("provided_credentials")
    @classmethod
    def _distinct(cls, v: list[ProvidedCredential]) -> list[ProvidedCredential]:
        """One entry per reference, and one password or hash entry per username: the ledger refuses a second row of one
        account (`leases.recorded_as`)."""
        refs = [c.ref for c in v]
        dup = sorted({r for r in refs if refs.count(r) > 1})
        if dup:
            raise ValueError(f"provided credentials collide on {', '.join(dup)}: one entry per name (or username) and type")
        rows: list[dict[str, Any]] = []
        for c in v:
            row = {"cred": c.ref, "type": c.type, "username": c.username, "found_on": LS.PROVIDED_FOUND_ON}
            if (other := LS.recorded_as({"cred_approvals": rows}, row)) is not None:
                raise ValueError(f"provided credentials {other['cred']} and {c.ref} are one account, {c.username}: one "
                                 "password or hash entry per username")
            rows.append(row)
        return v

    @field_validator("roles")
    @classmethod
    def _roles(cls, v: list[str]) -> list[str]:
        return list(dict.fromkeys(map(role_slug, v)))

    @field_validator("egress_allow")
    @classmethod
    def _addresses(cls, v: list[str]) -> list[str]:
        for x in v:
            egress_net(x)
        return [x.strip() for x in v]

    @field_validator("forbidden_paths")
    @classmethod
    def _host_and_pattern(cls, v: list[str]) -> list[str]:
        out: dict[str, None] = {}
        for x in map(str.strip, v):
            host, slash, path = x.partition("/")
            if not slash or address(host) is None and (host.startswith("*") or not _DOMAIN_RE.match(host)):
                raise ValueError(f"{x!r}: expected host/pattern, as in shop.example.com/checkout/*, the host one name or address")
            if re.search(r"[\s?#]", path):
                raise ValueError(f"{x!r}: the pattern is of a path alone, with no blank, `?` or `#` in it")
            out[f"{address_key(host) or hostname(host)}/{path}"] = None
        return list(out)

    @field_validator("auto_approve")
    @classmethod
    def _approvable(cls, v: list[str]) -> list[str]:
        bad = sorted(set(v) - set(AUTO_APPROVABLE))
        if bad:
            raise ValueError(f"{', '.join(bad)} cannot be approved unattended (auto_approve takes: "
                             f"{', '.join(AUTO_APPROVABLE)})")
        return v

    @model_validator(mode="after")
    def _provides_none_it_reserves(self) -> Roe:
        for c in self.provided_credentials:
            if c.username and (entry := AC.reserved({}, {}, self.reserved_accounts, c.username, [host_of(t) or t for t in c.targets])):
                raise ValueError(f"the provided account {c.username} is one the client reserves (roe.reserved_accounts: {entry}): nobody "
                                 "logs in to it, so take it off one of the two")
        return self


# the engagement subdirectory `pod.workspace` must be or sit below: the pod writes there, and no file of the harness's
# is reachable from it
POD_WORKSPACE_DIR = "workspace"


GatewayMode = Literal["record", "enforce"]


def has_gateway(value: object) -> bool:
    """Whether `value` of `pod.gateway`, as a file or a model holds it, asks for a gateway: `off` and none do not."""
    return value in get_args(GatewayMode)


class Pod(StrictModel):
    """The engagement's Exegol container and the gateway before it; docs/architecture/pods.md tells how each is made.
    A value that would open the host to the pod is refused by `pods/hostsafe.py`, not here."""
    mode: Literal["wrapper"] = "wrapper"      # who makes the container: a file may say it, and nothing reads it
    # docker: Docker's default bridge; nat: the wrapper's NAT bridge per container (Exegol Pro only); host: the host's
    # own stack, for work on its segment
    network: Literal["docker", "nat", "host"] = Field(
        default="docker", description="what the pod is connected to (applies when the pod is created)")
    # the container that is the pod's only way out; absent: the pod has none, and nobody said so
    gateway: Annotated[Literal[GatewayMode, "off"] | None, YAML_OFF] = Field(
        default=None, json_schema_extra={"label": "Gateway"},
        description="a container of its own the pod's traffic leaves by: `record` notes what the scope would refuse and lets "
                    "it through, `enforce` refuses it, `off` goes without one on purpose; with a VPN both refuse a private "
                    "address no tunnel leads to (not with network host; a pod gets one when it is created, and one that stands "
                    "follows a change between the two within seconds)")
    gateway_tls: Literal["paths", "all"] = Field(
        default="paths", json_schema_extra={"label": "TLS the gateway opens"},
        description="the HTTPS the gateway reads inside: that of the hosts roe.forbidden_paths names, or all of it. With all, the "
                    "contents of every request and answer stay on this machine as they passed, sign-ins, cookies and personal data "
                    "among them: up to 5 GB, until the evidence is purged")
    gateway_unopened: list[str] = Field(
        default_factory=list, json_schema_extra={"label": "Hosts whose TLS stays closed"},
        description="names, or *.domain, whose HTTPS the gateway never reads inside, whatever the setting above: a host that asks "
                    "for a client certificate answers no other way")
    image: str | None = Field(default=None, json_schema_extra={"unset": "the host's, MAGI_EXEGOL_IMAGE in .env, else free"},
                              description="the pod's Exegol image (applies when the pod is created)")
    # the VPN runs in the gateway where there is one, else in the pod (wrapper --vpn)
    vpn: str | None = Field(
        default=None, json_schema_extra={"label": "VPN config"},
        description="VPN config under <engagement>/vpn/, relative to the engagement directory (applies when the pod is created; a "
                    "gateway that stands takes another file over within seconds). Behind a gateway it is the only way to a private "
                    "address, so a run then reaches no target on your own local network")
    vpn_auth: str | None = Field(
        default=None, json_schema_extra={"label": "VPN auth file"},
        description="OpenVPN auth file under <engagement>/vpn/, relative to the engagement directory")
    # on the docker or nat network without a VPN, a listener is booked only on a port published under its own number
    # (`listeners.restricted_to`)
    ports: list[str] = Field(default_factory=list, json_schema_extra={"label": "Published ports"},
                             description="wrapper -p specs, no host interface; behind a gateway with a VPN a published port "
                                         "answers no caller with a private address, this machine among them, since the answer has "
                                         "no way but the VPN")
    caps: list[str] = Field(
        default_factory=list, json_schema_extra={"choices": [*sorted(POD_CAPS)], "label": "Container capabilities"},
        description="what the pod may do beyond a plain container (wrapper --cap)")
    workspace: str | None = Field(
        default=None, json_schema_extra={"label": "Workspace directory", "unset": "the wrapper's private workspace"},
        description="directory at or below <engagement>/workspace, relative to it (wrapper -w)")
    wrapper_args: list[str] = Field(
        default_factory=list, json_schema_extra={"label": "More wrapper arguments"},
        description="extra `exegol exec` arguments at creation (allowlisted flags only)")
    # the workers' screen tools drive this display too, so the operator can watch and take over
    desktop: bool = Field(default=False, description="a noVNC desktop in the pod")
    memory: str | None = Field(
        default=None, json_schema_extra={"label": "Memory limit", "unset": "no limit"},
        description="the most memory all processes of the pod take together, as in 16g or 512m: past it the kernel ends the one that "
                    "holds most, and the pod goes on (applies at the next Pod up, to a pod that runs too)")
    extra_allow: list[str] = Field(
        default_factory=list, json_schema_extra={"label": "Tooling hosts allowed", "group": "scope"},
        description="hosts or CIDRs of tooling the scope check accepts beyond scope.in")

    @field_validator("memory", mode="before")
    @classmethod
    def _size(cls, v: Any) -> str | None:
        if v is not None and memory_bytes(str(v)) is None:
            raise ValueError(f"{v!r}: expected a size from 512m on, as Docker takes it: a number and its unit, as in 16g or 512m")
        return None if v is None else str(v).strip()

    @field_validator("gateway_unopened")
    @classmethod
    def _names(cls, v: list[str]) -> list[str]:
        for x in v:
            if address_key(x) is not None or not _DOMAIN_RE.match(x.strip()):
                raise ValueError(f"{x!r}: expected a name, as in mtls.example.com or *.corp.example.com")
        return list(dict.fromkeys(hostname(x) for x in v))

    @model_validator(mode="after")
    def _gateway_has_a_network(self) -> Pod:
        if has_gateway(self.gateway) and self.network == "host":
            raise ValueError("gateway needs a network of the pod's own: network host shares the host's, which no gateway stands in "
                             "front of; set network to docker or nat, or gateway to off")
        return self


def memory_bytes(size: str) -> int | None:
    """The bytes `size` names, None where it is no size Docker takes or one no pod starts in."""
    m = _MEMORY.fullmatch(size.strip())
    n = int(float(m[1]) * 1024 ** (" kmgt".index((m[2] or " ").lower()))) if m else 0
    return n if MEMORY_MIN <= n < NO_LIMIT else None


def pod_container(slug: str) -> str:
    """The one source of the name of engagement `slug`'s pod container; it must match
    `config.containers.POD_CONTAINER`."""
    return f"exegol-{slug}"


def side_container(slug: str) -> str:
    """The one source of the name of engagement `slug`'s side container (`exec/side.py`), never an `exegol-*` one."""
    return f"magi-side-{slug}"


# this engagement's overrides of harness.yaml `budgets:`, and `cost_unit_usd`, in US dollars
Budgets = create_model("Budgets", __base__=StrictModel, **budget_fields(),
                       cost_unit_usd=(float | None, Field(
                           default=None, gt=0, json_schema_extra={"label": "Added to the ceiling by an approval",
                                                                  "unset": "the ceiling again"},
                           description="what your yes at the ceiling adds to it")))


class RoleOverride(StrictModel):
    """This engagement's binding and fallback chain for one role (harness.yaml's otherwise)."""
    binding: str | None = None
    fallback: list[str] | None = None


_ROLE_FIELDS: dict[str, Any] = {r: (RoleOverride | None, None) for r in schema.roles("chain")}
RoleOverrides = create_model("RoleOverrides", __base__=StrictModel, **_ROLE_FIELDS)


class Deliverable(StrictModel):
    """How the per-finding reports are written."""
    platform: Platform = Field(
        default="generic", json_schema_extra={**PER_FINDING, "label": "Report platform"},
        description="platform the per-finding reports target")
    min_severity: Severity = Field(
        default="low", json_schema_extra={**PER_FINDING, "label": "Report of its own from severity"},
        description="lowest severity that gets a report of its own (the rest, unrated included, go in the index "
                    "appendix)")


# what makes a host a target: being mapped alive, or being promoted from the inventory (docs/architecture/scope.md,
# "Admission and promotion")
Admission = Literal["map", "inventory"]
PromoteAfter = Literal["seed", "all_seeds"]    # the planner may promote a host once its seed closed, or once all did


class Engagement(StrictModel):
    version: Literal[1] = 1
    slug: str = Field(pattern=r"^[a-z0-9][a-z0-9-]*$")
    # the ledger's pair stands over these two once it is initialised (`loader.with_pair`)
    work: Work
    owner: Owner
    mode: Mode = "supervised"            # absent from the file: the owner's default_mode (`loader.with_pair`)
    pod: Pod = Field(default_factory=Pod)
    scope: Scope = Field(default_factory=Scope)
    roe: Roe = Field(default_factory=Roe)
    roles: RoleOverrides = Field(default_factory=RoleOverrides)    # type: ignore[valid-type]
    budgets: Budgets = Field(default_factory=Budgets)     # type: ignore[valid-type]
    tracks: bool | None = None           # a repository row is cut into audit surfaces; absent: the work file's
    promote_after: PromoteAfter | None = None   # absent: `seed`
    admission: Admission | None = None   # absent: `profile.admission_default`
    dead_end_claims: DeadEndClaims | None = None   # which dead ends are claims; absent: the work file's
    deliverable: Deliverable = Field(default_factory=Deliverable)
    # the checklists in force on every row in place of those the work names; [] none, absent the work's
    checklists: list[str] | None = None

    @model_validator(mode="after")
    def _forbidden_paths_are_read(self) -> Engagement:
        """No host is both kept closed and given forbidden paths, which only reading inside its TLS could hold."""
        both = sorted({host for x in self.roe.forbidden_paths for host in [x.partition("/")[0]]
                       if any(in_domain(host, name.removeprefix("*.")) if name.startswith("*.") else host == name
                              for name in self.pod.gateway_unopened)})
        if both:
            raise ValueError(f"{', '.join(both)}: in roe.forbidden_paths and in pod.gateway_unopened, so nothing would hold those paths: "
                             "take the host off one of them (roe.prohibited tells the workers what not to request)")
        return self

    @property
    def pair(self) -> Pair:
        return Pair(self.work, self.owner)


def is_pod_repo(value: str) -> bool:
    """Whether a repo entry names a source tree already in the pod, by a path without a `..` segment."""
    v = value.strip()
    return bool(REPO_POD.match(v)) and ".." not in v.split("/")


# for each kind that is no target, the entries worked in its place, where an `after`, a `code` or a `first` belongs
WORKED_FOR: dict[str, str] = {"ad_domain": "the entries of its domain controllers",
                               "asn": "the cidr entries `magi scope expand` records from it"}


def order_problems(eng: Engagement) -> list[str]:
    """Why the scope entries' `after`, `code` and `first` cannot stand. Beside plain mistakes, an `after` that nothing
    could ever satisfy is refused: a cycle, or an entry that is no target (`NO_TARGET`) and so never closes."""
    problems = [f"scope.out entry {e.value}: `{k}` applies to scope.in entries only" for e in eng.scope.out
                for k in ("after", "code", "first") if getattr(e, k)]
    listed = eng.scope.in_
    inscope = {e.value for e in listed}
    repos = {e.value for e in listed if e.kind == "repo"}
    targets = {e.value for e in listed if e.kind not in NO_TARGET}
    never = {e.value: e.kind for e in listed if e.value not in targets}
    deps: dict[str, set[str]] = {}
    for e in listed:
        v, after = e.value, set(e.after or ())
        if e.kind in NO_TARGET:
            problems += [f"scope entry {v}: `{k}` does not apply to an {e.kind} entry, which is no target: set it on "
                         f"{WORKED_FOR[e.kind]}" for k in ("after", "code", "first") if getattr(e, k)]
            continue
        if e.code and (e.kind == "repo" or e.code not in repos):
            problems.append(f"scope entry {v}: code {e.code} — "
                            + ("a repo has no source of its own" if e.kind == "repo" else "not a scope.in repo value"))
        if bad := sorted(a for a in after if a not in inscope or a == v):
            problems.append(f"scope entry {v}: after {', '.join(bad)} — not another scope.in value")
        problems += [f"scope entry {v}: after {a} — an {never[a]} entry is no target and never closes: name "
                     f"{WORKED_FOR[never[a]]}" for a in sorted(after & never.keys())]
        deps.setdefault(v, set()).update(after)      # entries of several kinds may hold one value
    seen: set[str] = set()

    def cycle(v: str, path: tuple[str, ...]) -> tuple[str, ...] | None:
        if v in path:
            return path[path.index(v):] + (v,)
        if v in seen:
            return None
        seen.add(v)
        return next((c for a in sorted(deps.get(v, ())) if (c := cycle(a, path + (v,)))), None)

    for v in deps:
        if c := cycle(v, ()):
            problems.append(f"scope `after` cycle: {' → '.join(c)}")
            break
    return problems
