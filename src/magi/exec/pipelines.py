"""Pipelines (ADR-0032): the batch jobs the harness runs on a target or a large range, each a file of `content/pipelines/` that holds a few
command templates, which name the programs of `exec/programs/` by their stems. This module says what such a file may hold (`Pipeline`),
whether one may start (`gate_refusal`, `outside_refusal`), what its input is (`run_input`) and what its job runs (`plan`).
`docs/architecture/scope.md` tells what a run contacts, `worker-tools.md` who starts one.

- What a run reads of the ledger stands in files the harness writes. Each host it may contact passed the scope verdict a worker's command
  gets; an input that goes to resolvers alone holds the names of closed hosts too.
- Steps leave under `{out}` what the auto-ingest reads. Under `{work}` stands what they pass on, such as a brute force's answers before their
  wildcard filter, and what the end of the run reads by name (`mcp/run_left.py`).
- **Resolvers.** httpx, katana and tlsx name whom they ask (`{resolvers}`). nuclei asks the pod's own by its settings file and gets `-nh`, since it
  looks for a bare name's scheme by public ones: a list for its web templates holds whole addresses.
- **Logins.** A nuclei scan no gate holds runs from a copy of the pod's templates, less those `sends_login` says send a login or cannot be
  judged, so what was read is what runs. No exclusion flag does it: nuclei takes a list it cannot read for none, in silence.
- **Default logins.** `ext-detect` records which endpoints are of a product whose default login may be tried, read of the pod's templates, and
  the checks ask those alone. One service is sent no more logins of one account name than the target's owner allows
  (`OwnerProfile.account_logins`), nor more than its gate showed, whatever names it is listed under, and one run alone tries it. Under a limit
  on logins a host is sent no more of one name than that leaves it, and no login goes to an account that the client reserves (`Built.rooms`,
  `Built.nobody`, which `mcp/loginguard.py` decides).
- **Name.** Requests carry the engagement's browser name and the headers that identify the tester (`engagement/browsers.py`), from a file in the
  pod's home or an option of the step (`{user_agent}{tester}`, `{shown}`). The nuclei templates that send a name of their own run apart, with
  another header on the line, which stands in the place of the file's, and the tester's again. A service that is no target is asked under
  the name alone."""
from __future__ import annotations

import ipaddress
import json
import math
import re
import secrets
import shlex
import string
from collections import Counter
from collections.abc import Callable, Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from functools import cache
from graphlib import CycleError, TopologicalSorter
from pathlib import Path
from types import MappingProxyType
from typing import Annotated, Any, Final, Literal, NamedTuple, get_args
from urllib.parse import quote, unquote, unquote_plus, unquote_to_bytes, urlsplit

from pydantic import Field, PrivateAttr, ValidationError, field_validator, model_validator

from magi import yamlio
from magi.addresses import (
    address,
    address_key,
    host_of,
    hostname,
    in_domain,
    network,
    private,
    registered,
    special,
)
from magi.clock import utc_compact
from magi.config import paths
from magi.engagement import artifacts as AF
from magi.engagement.browsers import RESOLVERS_FILE, quoted
from magi.engagement.endpoints import (
    LINE,
    PARAMETER,
    PLACED,
    URL_SECRET,
    as_sent,
    compact,
    json_body,
    operation,
)
from magi.engagement.loader import fmt_errors
from magi.engagement.models import Engagement, Probe, ScanPolicy, StrictModel, Window
from magi.engagement.profile import (
    ACCOUNT_LOGINS,
    DEFAULT_LOGIN,
    NUCLEI_DETECTION,
    NUCLEI_EXCLUDED,
    NUCLEI_TAG,
    OwnerProfile,
    nuclei_tags,
    scan_in_force,
)
from magi.exec.extract import destination
from magi.exec.extract.walk import split_text
from magi.exec.ratebucket import flag_rate, pipeline_share
from magi.exec.scope import UNREAD, ScopeCheck, Verdict, implicit, patterns
from magi.state import artifacts as SA
from magi.state import closures as CL
from magi.state import families
from magi.state import holds as HD
from magi.state import inventory as IV
from magi.state import leases as LS
from magi.state import pipeline_runs as RN
from magi.state import rank as RK
from magi.state import replies as RP
from magi.state import rows as RW
from magi.state import scanned as SC
from magi.state import tracks as TR
from magi.state.fold.leases import DERIVED
from magi.state.replies import asked as url_asked
from magi.state.replies import matched_tags, port_names, web_tech

from .fetchers import FETCHERS
from .programs import PROGRAMS
from .programs.sends_login import MUTATION

Stage = Literal["discovery", "census", "detection", "row"]
Range = Literal["external", "internal", "any"]
# whom a run contacts or tells its input's names: hosts of the scope, a service that is none, or resolvers alone
Contacts = Literal["target", "third-party", "resolvers"]
# what a pipeline reads: a row of `INPUTS` each, which says what it is
InputKind = Literal["seed", "searched", "names", "named", "hostnames", "addresses", "cidrs", "web", "tls", "services", "ssh", "archived", "mail", "mx",
                    "products", "fingerprinted", "ldap", "fingerprints", "answering", "subject", "table"]
Gate = Literal["none", "brute_force", "default_credentials", "probe"]     # each but `none` a field of `ScanPolicy`
Rate = Literal["tcp_pps", "dns_qps", "http_rps", "login_rps"]
Runs = Literal["pod", "harness"]
SeedKind = Literal["domain", "name", "cidr", "address", "hosts"]

RESOLVERS = "1.1.1.1,1.0.0.1,8.8.8.8,8.8.4.4"     # Cloudflare and Google: a default list's resolvers refuse some networks
POD_RESOLVERS = f'"$(paste -sd, {RESOLVERS_FILE})"'        # the pod's own, as one shell word the step expands
RECON = "/workspace/recon"                         # what the auto-ingest reads
WORK = "/workspace/pipelines"                      # what a pipeline passes between steps
# the variables that are files the harness writes into the run's work directory, by the name each has there
FILES = {"input": "input.txt", "exclude": "exclude.txt", "seed_re": "seed.re", "exclude_re": "exclude.re",
         "wordlist": "wordlist.txt", "groups": "groups.tsv", "requests": "requests.curl", "order": "order.tsv",
         "described": "described.txt", "replies": "reply-shapes.jsonl", "listed": "listed.tsv", "own": "own.yaml",
         "urls": "urls.txt", "answering": "answering.txt", "zones": "zones.tsv", "fronts": "fronts.jsonl",
         "again": "again.txt", "reach": "reach.json", "names": "names.txt", "services": "services.tsv",
         "asked": "asked.json"}
# the fields of a pipeline that name a file of the content directory, each with the variables that are made of it
FIELDS = {**{v: (v,) for v in ("wordlist", "described", "listed", "own")}, "probes": ("requests", "order")}
# under `{work}`, a line each: the hosts of its input a scan by a list of names did not ask, the endpoints whose server refuses
# every name that begins with a dot, and the pages of the rows it did not ask these for
UNSEEN, RULED, DOT_NAMES = "unseen.txt", "ruled.txt", "dot-names.txt"
WITHHELD = "withheld.tsv"        # under `{work}`, a line each login the run left out: the cause (`models.SILENT`), where and the account
# under `{out}`, as httpx writes them: the replies of the hosts that refuse the page they had answered with, and a probe that
# `failed` for each page a last look that failed was to ask
AGAIN = "refused-again.json"
VARIABLES = frozenset({"out", "work", "rate", "refusing", "threads", "resolvers", "tags", "tag_condition", "exclude_tags", "logins",
                       "logins_each", "seed", "org", "verify", "dot_name", "crawl_depth", "crawl_seconds", "session", "headers",
                       "user_agent", "tester", "shown", "script_args", "leaves", "side", *FILES, *PROGRAMS})
# `{headers}`: the option that gives `curl` the headers of the session file, with the blank before it; nothing as nobody
# `{tester}`: an `-H` option for each header of `roe.scan.headers`, each with the blank before it; `{shown}`: the browser's name
# and those headers, a line each, for a program of ours
# `{side}`: `inside` where the run holds an internal name (`tells_inside`), else `outside`
# `{leaves}`: the paths and queries that sign a session out, of which no pipeline asks, as `re`, grep -P and katana read it
LEAVES = r"(?i)(^|[/?&=])(log|sign)[-_]?(out|off)([/.?&=]|$)"
# what `{verify}` is, from `scan.verify_leaks`: a secret scanner tests what it finds against the provider's API (an active
# use of a found credential) only when the rules of engagement say so; otherwise it records every match unverified
VERIFY_ON, VERIFY_OFF = "--results=verified,unknown", "--no-verification"
THREADS_MAX = 100          # a tool's concurrent connections: a tenth of the rate, at most this many
PROBED_MAX = 200           # the inputs one run of a probe pipeline sends
PROBED_NAMES = 50          # the parameters of an input a probe pipeline sends
PROBED_CHARS = 2000        # the characters of such an input's path, query, body and parameter names
CANARY_EVERY = 20          # the requests of a probe pipeline between two repeats of an input that answered 200
REPLY_BYTES = 1024 * 1024  # the most a comparison reads of one reply: a longer one is not compared
NOBODY = "nobody"          # who asks with no session, in a comparison's table
PROBE_SECONDS = 15         # the longest one request of a probe pipeline waits for its answer
# the methods a probe pipeline sends under each level of `roe.scan.probe`; None: every one
_SENDS: Final[Mapping[Probe, frozenset[str] | None]] = {
    "off": frozenset(), "safe": frozenset({"GET"}), "forms": frozenset({"GET", "POST"}), "all": None}
# the states of an inputs table's lines that are sent at no level, by nobody and by no account, and why
_NEVER: Final[Mapping[str, str]] = {SA.UPLOAD: "uploads a file", SA.SOCKET: "a socket"}
_TOKEN = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+")      # the name of a cookie or a header
DOMAINS_MAX = 2            # the domains of a host a list of names is asked under
NAMES_MAX = 50             # the names of the map asked beside that list
DKIM = "_domainkey"        # the label under a domain its DKIM keys are published at
_LDAP_PORTS = frozenset({389, 636, 3268, 3269})


class PipelineError(ValueError):
    """A pipeline that cannot be loaded, or a start that cannot go on: the reason, as a scout reads it."""


class NoInput(PipelineError):
    """A pipeline that needs input has none on `seed`: its run is recorded empty, with what was `built`."""

    def __init__(self, seed: Seed, built: Built, why: str) -> None:
        super().__init__(why)
        self.seed, self.built = seed, built


class Step(StrictModel):
    """One command of a pipeline."""
    run: str = Field(min_length=1)                                 # a template over `VARIABLES`, braces doubled for a literal one
    brute: Literal["curated", "permutations"] | None = None        # runs only while the policy's `brute_force` is at least this
    posts: bool = False                                            # sends a POST, so it runs only while `probe` is not `off`
    only: Literal["nobody", "account"] | None = None               # of steps two pipelines share (`Pipeline.steps_of`): as whom it runs
    login: str = ""                                                # the account it logs in as, once at each host of the input
    tolerate: bool = False                                         # its failure does not stop the steps after it

    @field_validator("run")
    @classmethod
    def _variables(cls, v: str) -> str:
        try:
            parsed = list(string.Formatter().parse(v))
        except ValueError as e:
            raise ValueError(f"run: {e}") from None
        for _, field_name, spec, conv in parsed:
            if field_name is None:
                continue
            if field_name not in VARIABLES or spec or conv:
                raise ValueError(f"run names {{{field_name}{':' + spec if spec else ''}}}, which is no variable "
                                 f"(variables: {', '.join(sorted(VARIABLES))})")
        return v

    @property
    def uses(self) -> frozenset[str]:
        return frozenset(f for _, f, _, _ in string.Formatter().parse(self.run) if f)


class Pipeline(StrictModel):
    """One file of `content/pipelines/`. A field of `FIELDS` names a file beside it."""
    name: str = Field(pattern=r"^[a-z][a-z0-9-]*$")
    description: str = Field(min_length=20)                        # what a session chooses by
    words: str = Field(default="", max_length=80)                  # what its run is called to a reader who knows no pipeline
    stage: Stage
    range: Range
    contacts: Contacts
    input: InputKind
    gate: Gate = "none"
    rate: Rate
    runs: Runs = "pod"
    fetcher: str | None = None                  # the keyed source magi-core asks itself, before any step; the key never reaches the pod
    steps: list[Step] = Field(default_factory=list)
    steps_of: str | None = None                 # the pipeline whose file holds the steps, in the place of `steps`
    wordlist: str | None = None
    probes: str | None = None                   # the values a probe sends, one a class (`load_probes`)
    compares: str | None = None                 # the listing, one of `reads`, whose runs as each account of the row it compares
    first: list[str] = Field(default_factory=list)       # words of an input's `seen`, in the order a probe sends; one not named goes last
    described: str | None = None                # the paths a listing asks each origin for an API description at
    empty_ok: bool = False                      # it runs with an empty input
    after: list[str] = Field(default_factory=list)       # the pipelines of the row it waits for, however their runs come out
    # those of `after` whose run must have settled first: with no input this one would be recorded empty, which settles it for good
    needs: list[str] = Field(default_factory=list)
    # the file under `{out}` that holds its result, kept as an artifact, under a line of column names. The columns `answered` and
    # `unanswered` say which third parties gave a line's host a full answer: a host none did counts as one the run did not reach
    table: str | None = Field(default=None, pattern=r"^[a-z][a-z0-9-]*\.tsv$")
    reads: list[str] = Field(default_factory=list)       # the pipelines whose tables a `table` input is
    listed: str | None = None                   # the only templates a scan runs, a row each: its id, the pages it asks for and why
    own: str | None = None                      # the harness's own templates among them
    # it starts only while `roe.depth` is `testing`, as every one that works a target does
    depth: Literal["testing"] | None = Field(default_factory=lambda given: "testing" if given.get("stage") == "row" else None)
    aside: bool = False                         # no session of the row waits for its run, which is slow
    session: bool = False                       # it runs as an account, whose session file a step presents by path; the harness never reads it
    # the third-party hosts its tools contact, which the pod's gateway lets through
    reaches: list[Annotated[str, Field(pattern=r"^(\*\.)?([a-z0-9-]+\.)+[a-z][a-z0-9-]*$")]] = Field(default_factory=list)
    _lends: bool = PrivateAttr(default=False)       # whether its file holds what only a pipeline that takes its steps runs

    @model_validator(mode="after")
    def _consistent(self) -> Pipeline:
        held, runs = self.steps, "account" if self.session else "nobody"
        self.steps = [s for s in held if s.only in (None, runs)]
        self._lends = self.steps_of is None and (len(self.steps) < len(held) or (not self.session and "headers" in self.uses))
        if self.runs == "pod" and (self.fetcher is not None or not self.steps):
            raise ValueError("a pipeline that runs in the pod has steps and no fetcher; a keyed source is `runs: harness`")
        if self.runs == "harness" and self.fetcher not in FETCHERS:
            raise ValueError(f"`runs: harness` names a fetcher ({', '.join(FETCHERS)}), not {self.fetcher!r}")
        for name, files in FIELDS.items():
            if name == "probes" and self.compares is not None:
                continue
            if self.uses.isdisjoint(files) != (getattr(self, name) is None):
                raise ValueError(f"`{name}` names a file exactly when a step uses {' or '.join(f'{{{v}}}' for v in files)}")
        if self.table is not None and not any(f"{{out}}/{self.table}" in s.run for s in self.steps):
            raise ValueError(f"`table` names a file a step writes, and none writes {{out}}/{self.table}")
        if INPUTS[self.input].tables != bool(self.reads):
            raise ValueError("`reads` names the pipelines whose tables the input is exactly when the input is `table`")
        if bad := [n for n in self.needs if n not in self.after]:
            raise ValueError(f"`needs` is a part of `after`, which does not name {', '.join(bad)}")
        if self.reads and not set(self.reads) & set(self.needs):
            raise ValueError("a pipeline needs one of those whose tables it reads: name one of `reads` in `needs`")
        if any(s.brute for s in self.steps) != (self.gate == "brute_force"):
            raise ValueError("a brute-force pipeline's steps name the `brute` level that runs them, and no other's do: set gate: brute_force")
        for name, gate in (("wordlist", "brute_force"), ("probes", "probe"), ("compares", "probe")):
            if getattr(self, name) is not None and self.gate != gate:
                raise ValueError(f"`{name}` is of the pipelines of one gate: set gate: {gate}")
        if self.compares is not None and not (self.session and self.probes is None and self.compares in self.needs
                                              and self.compares in self.reads and self.uses >= {"requests", "order"}):
            raise ValueError("`compares` names a listing of `needs` and `reads` that a pipeline of `session: true` with no "
                             "`probes` compares, by {requests} and {order}")
        if "answering" in self.uses and not INPUTS[self.input].told:
            raise ValueError("{answering} is of a `hostnames` input; the input `answering` is those endpoints themselves")
        if self.first and self.probes is None:
            raise ValueError("`first` says which inputs a probe pipeline sends first: it goes with `probes`")
        if self.session and not (self.stage == "row" and self.uses & {"session", "headers", "requests"}):
            raise ValueError("`session: true` is a pipeline of stage row one of whose steps presents the session file, in "
                             "{session}, {headers} or {requests}")
        if "session" in self.uses and not self.session:
            raise ValueError("a step that uses {session} runs as an account: set session: true")
        return self

    @property
    def uses(self) -> frozenset[str]:
        return frozenset().union(*(s.uses for s in self.steps))

    @property
    def starter(self) -> Literal["scout", "handler", "harness"]:
        """Who starts it on a row none of whose declared steps names it. One that a step names is the harness's alone."""
        return "handler" if self.session else "harness" if self.stage == "row" else "scout"

    @property
    def surveys(self) -> bool:
        """Whether a step about a seed may name it: it is not of a host's row."""
        return self.stage != "row"

    @property
    def asks_outside(self) -> bool:
        """Whether a run may tell a third party what it is given."""
        return self.contacts == "third-party"

    @property
    def seeds(self) -> tuple[SeedKind, ...]:
        """The kinds of seed it is built from: its input's, but no list of hosts where a step uses `{seed}`, one name."""
        return tuple(k for k in INPUTS[self.input].seeds if k != "hosts" or "seed" not in self.uses)

    def whole(self, kind: SeedKind) -> bool:
        """Whether a run on a seed of `kind` misses no host recorded after it started, as it reads none recorded before."""
        return INPUTS[self.input].whole and kind != "hosts"

    @property
    def shares_rate(self) -> bool:
        """Whether a run holds a part of the share of `roe.rate_limit_rps`: resolvers' queries contact no target."""
        return self.rate != "dns_qps"

    @property
    def alone(self) -> bool:
        """Whether a run takes the whole share or none, as no rate flag of its steps would hold it to a part."""
        return "rate" not in self.uses


def pipelines_dir() -> Path:
    return paths.content_dir() / "pipelines"


def load_pipeline(path: Path) -> Pipeline:
    """The pipeline the file `path` holds. PipelineError for an invalid one, or one whose name is not its file's."""
    given = yamlio.load(path.read_text())
    if isinstance(given, dict) and (name := given.get("steps_of")) is not None:
        lender = path.with_name(f"{name}.yaml")
        if "steps" in given or not (steps := lender.is_file() and yamlio.load(lender.read_text()).get("steps")):
            raise PipelineError(f"{path.name}: `steps_of`, in the place of `steps`, names a pipeline that holds its own, not {name}")
        given["steps"] = steps
    try:
        p = Pipeline.model_validate(given)
    except ValidationError as e:
        raise PipelineError(f"{path.name}: {fmt_errors(e)}") from None
    if p.name != path.stem:
        raise PipelineError(f"{path.name}: name {p.name!r} is not the file's")
    for name in FIELDS:
        if (named := getattr(p, name)) is not None and not (path.parent / named).is_file():
            raise PipelineError(f"{path.name}: {name} {named!r} is not a file beside it")
    if p.probes is not None:
        load_probes(path.parent / p.probes)
    return p


_PROBE = re.compile(r"(?!(?:base|canary)\t)([a-z][a-z-]*)\t(.+)")     # `base` and `canary` are the harness's own classes


def load_probes(path: Path) -> tuple[tuple[str, str], ...]:
    """The (class, value) pairs of the list `path`, one `class<TAB>value` a line. PipelineError when a line is none."""
    found = [_PROBE.fullmatch(line) for line in path.read_text().splitlines()]
    if not found or None in found:
        raise PipelineError(f"{path.name}: not a file of `class<TAB>value` lines")
    return tuple((m[1], m[2]) for m in found if m is not None)


@cache
def _load(root: Path) -> dict[str, Pipeline]:
    loaded = {p.name: p for p in map(load_pipeline, sorted(root.glob("*.yaml")))}
    taken = {(p.steps_of, p.session) for p in loaded.values()}
    for p in loaded.values():
        if p._lends and (p.name, not p.session) not in taken:
            raise PipelineError(f"{p.name}.yaml: a step is for {'nobody' if p.session else 'an account'}, and no run so takes it")
        if bad := [a for a in p.after if a not in loaded or a == p.name]:
            raise PipelineError(f"{p.name}.yaml: after names {', '.join(bad)}, which is no other pipeline of this directory")
        if bad := [r for r in p.reads if r not in loaded or loaded[r].table is None]:
            raise PipelineError(f"{p.name}.yaml: reads names {', '.join(bad)}, which is no pipeline of this directory that "
                                "leaves a table")
        if p.compares and not loaded[p.compares].session:
            raise PipelineError(f"{p.name}.yaml: compares names {p.compares}, which does not run as an account")
    try:
        TopologicalSorter({p.name: p.after for p in loaded.values()}).prepare()
    except CycleError as e:
        raise PipelineError(f"after names pipelines that wait for each other: {', '.join(e.args[1])}") from None
    return loaded


def load_pipelines(root: Path | None = None) -> dict[str, Pipeline]:
    """Every pipeline of `root` (default: `pipelines_dir`) by name, in the order of the file names."""
    return dict(_load(root or pipelines_dir()))


def reread() -> None:
    """Forget the files read, for a process that outlives an edit of them."""
    _load.cache_clear()


def listed_pages(root: Path | None = None) -> frozenset[str]:
    """The pages the lists of `root` (`Pipeline.listed`) ask for, each a path a firewall may refuse for its name."""
    here = root or pipelines_dir()
    return frozenset(page for p in load_pipelines(here).values() if p.listed for line in (here / p.listed).read_text().splitlines()
                     if not line.startswith("#") for page in line.split("\t")[1].split(","))


def flags_given(tool: str) -> tuple[str, ...]:
    """The options the pipelines' steps give the program `tool`, each once, as they write it."""
    return tuple(sorted({word.partition("=")[0] for p in load_pipelines().values() for step in p.steps
                         for c in split_text(step.run).commands if c.name == tool
                         for word in c.argv[c.word + 1:] if word.startswith("-") and word != "-"}))


# ---------------------------------------------------------------------------------------------------- policy

@dataclass(frozen=True)
class Policy:
    """What the engagement lets a pipeline run at and with."""
    scan: ScanPolicy = field(default_factory=ScanPolicy)
    tags: tuple[str, ...] = NUCLEI_DETECTION                                 # the nuclei tags run and excluded
    excluded: tuple[str, ...] = (*NUCLEI_EXCLUDED, DEFAULT_LOGIN)
    rate_limit_rps: float | None = None
    account_logins: float = ACCOUNT_LOGINS                                   # `OwnerProfile.account_logins`, `inf` for no bound
    forbidden: tuple[str, ...] = ()      # `roe.forbidden_paths`
    window: Window | None = None         # `roe.window` and `roe.blackout`
    blackout: tuple[Window, ...] = ()
    part: int | None = None              # the part of the rate's share a start took for its run (`ratebucket`)

    @property
    def never(self) -> tuple[str, ...]:
        """The tags of the templates a run gets only under an approval of default credentials, or never."""
        return tuple(dict.fromkeys((*self.excluded, DEFAULT_LOGIN)))

    def rate(self, which: Rate) -> int:
        """The rate of `which` as the whole number a tool takes, at least 1. All but resolvers' queries stay under the
        `part` a start took or, before one is taken, under the whole share of `roe.rate_limit_rps`."""
        n = max(1, int(getattr(self.scan, which)))
        if which != "dns_qps":
            if self.part is not None:
                n = min(n, self.part)
            elif self.rate_limit_rps is not None:
                n = min(n, flag_rate(pipeline_share(self.rate_limit_rps) or self.rate_limit_rps))
        return n


def policy_in_force(eng: Engagement, owner: OwnerProfile, tags: Iterable[str]) -> Policy:
    """The `Policy` of an engagement whose kind of work runs the nuclei `tags`."""
    run, excluded = nuclei_tags(eng, owner, tags)
    return Policy(scan_in_force(eng, owner), tuple(run), tuple(excluded), eng.roe.rate_limit_rps,
                  math.inf if owner.account_logins == "unbounded" else owner.account_logins,
                  forbidden=tuple(eng.roe.forbidden_paths), window=eng.roe.window, blackout=tuple(eng.roe.blackout))


def never_runs(p: Pipeline, policy: Policy) -> str | None:
    """That `scan.never` lists `p`, in the words of every refusal and record of it; None when it does not."""
    return (f"`roe.scan.never` of this engagement lists {p.name}: it never starts here, so go on with the rest and ask nobody "
            "for it") if p.name in policy.scan.never else None


def gate_refusal(p: Pipeline, policy: Policy, recon: bool, decision: Literal["approved", "denied"] | None = None) -> str | None:
    """Why `p` may not start under `policy`, None when it may. `recon`: the ledger's depth. `decision`: the operator's on the gate
    for default credentials of the seed, an approval no run has spent or a denial."""
    if (never := never_runs(p, policy)) is not None:
        return never
    if p.depth and recon:
        return f"pipeline {p.name} {RN.LOOKS}"
    if p.gate != "none" and getattr(policy.scan, p.gate) == "off":
        return (f"pipeline {p.name} runs only where the scan policy allows it, and this engagement's has {p.gate}: off "
                f"(`roe.scan.{p.gate}`, or the target owner's): that is the operator's to change. Hand back "
                f"'{p.name}' as the gated step you stopped at; a pipeline with no gate still runs")
    if p.gate == "default_credentials":
        if decision == "denied":
            return (f"pipeline {p.name} on this seed was denied by the operator: the denial is final, so it never runs "
                    "here. Do not ask again; carry on with the rest of the seed")
        if decision is None:
            return (f"pipeline {p.name} tries default credentials: it runs once the operator approves its gate for this "
                    "seed, and each approval covers one run. Hand back this step as the one that waits for its gate")
    return None


# ----------------------------------------------------------------------------------------------------- seeds

@dataclass(frozen=True)
class Seed:
    """What a pipeline runs on: a `scope.in` entry, a host of the coverage, or `hosts`, those scope.in names one by one."""
    kind: SeedKind
    text: str                                    # a domain without its `*.`; for `hosts` the key of their row
    net: ipaddress.IPv4Network | ipaddress.IPv6Network | None = None
    members: frozenset[str] = frozenset()        # the hosts of a seed that lists them, each as an asset is keyed
    internal: frozenset[str] = frozenset()       # its names nobody outside is told, a domain's own among them

    @property
    def names(self) -> list[str]:
        """The names among its `members`."""
        return sorted(m for m in self.members if address_key(m) is None)

    @property
    def hushed(self) -> bool:
        """Whether it has names and every one is internal."""
        return bool(self.internal) and self.internal.issuperset(self.names)

    @property
    def outside(self) -> Seed:
        """What a third party may be told of it: the seed less its internal names."""
        return replace(self, members=self.members - self.internal, internal=frozenset())

    @property
    def slug(self) -> str:
        """The seed as a path component, a network or an address with no dots, so that no path of a run reads as one."""
        return re.sub(r"[^a-z0-9]+" if self.net is not None else r"[^a-z0-9.]+", "-", self.text.lower()).strip("-")

    @property
    def listed(self) -> str:
        """The seed as `seeds` lists it, under which a run on it is recorded."""
        return RW.listed_seed(self.text, domain=self.kind == "domain")


def seeds(scope: ScopeCheck) -> list[str]:
    """The entries of scope.in as a session names them, a wildcard as `*.name`."""
    return sorted({*(str(n) for n in scope.scope_nets), *scope.scope_hosts - scope.scope_suffixes,
                   *(f"*.{s}" for s in scope.scope_suffixes)})


def _host(scope: ScopeCheck, host: str) -> Seed:
    net, members = network(host), frozenset({host})
    return (Seed("name", host, None, members, frozenset(filter(scope.internal, members))) if net is None else
            Seed("address", str(net.network_address), net, members))


def resolve_seed(scope: ScopeCheck, raw: str, hosts: Collection[str] = ()) -> Seed:
    """The seed `raw` names: one of `hosts`, targets of the run by their host key, or an entry of scope.in.
    PipelineError for anything else: a pipeline runs on no other destination."""
    text = hostname(raw)
    net = network(text)
    if net is not None:
        one = str(net.network_address) if net.num_addresses == 1 else None
        if net in scope.scope_nets or one in hosts:
            return Seed("cidr", str(net), net) if one is None else _host(scope, one)
    elif text in hosts:
        return _host(scope, text)
    elif (bare := text.removeprefix("*.")) in scope.scope_suffixes:
        return Seed("domain", bare, internal=frozenset(filter(scope.internal, (bare,))))
    elif text in scope.scope_hosts:
        return _host(scope, text)
    listed = [*hosts, *seeds(scope)]
    raise PipelineError(f"{raw!r} is no scope.in entry: a pipeline runs on one of the seeds "
                        f"({', '.join(listed[:20]) or 'none declared'}{'…' if len(listed) > 20 else ''})")


def seed_of_row(scope: ScopeCheck, st: Mapping[str, Any], si: str) -> Seed:
    """The seed of coverage row `si`, a lead's row being its host's. PipelineError for a row that has none, such as a
    repository's."""
    if (host := RW.own_host(st, si)) is not None:
        return _host(scope, host)
    if (row := TR.host_of(si)) == RW.HOSTS:
        members = frozenset(IV.named_hosts(st))
        return Seed("hosts", row, members=members, internal=frozenset(filter(scope.internal, members)))
    return resolve_seed(scope, row)


def built_from(p: Pipeline, seed: Seed) -> bool:
    return seed.kind in p.seeds


def outside_refusal(p: Pipeline, seed: Seed) -> str | None:
    """Why `p` may not run on `seed`: it would tell a third party internal names alone. None when it may."""
    if not (p.asks_outside and seed.hushed):
        return None
    return (f"pipeline {p.name} tells a third party what it is given, and the names of {seed.listed} are of the client's inside "
            "network (`scope.names`, the operator's to change): nobody outside is told them. The pod's own resolver answers "
            "for them, as `lookup` asks it")


def tells_inside(seed: Seed, scope: ScopeCheck, items: Iterable[str]) -> bool:
    """Whether a run on `seed` holds an internal name: one of the seed's or one its input `items` name a host by."""
    return bool(seed.internal) or any(scope.internal(h) for i in items if (h := host_of(i)) is not None)


def fits(seed: Seed) -> Callable[[Pipeline], bool]:
    """Whether a pipeline is one the harness runs on `seed`. Its range `internal` is of a seed that holds private addresses and
    internal names alone, `external` of any other and of an internal domain too, since the scans built from a domain are external."""
    held = [seed.net] if seed.net is not None else [net for m in seed.members if (net := network(m)) is not None]
    domain = seed.kind == "domain"
    inside = seed.hushed if domain else all(map(private, held)) and seed.internal.issuperset(seed.names)
    ranges = {"any", *(["internal"] if inside else []), *(["external"] if domain or not inside else [])}
    return lambda p: (p.surveys and p.range in ranges
                      and outside_refusal(p, seed) is None
                      and built_from(p, seed)
                      and (seed.kind not in ("domain", "name") or not INPUTS[p.input].network))


def unsettled(runs: Mapping[str, Any], p: Pipeline, seed: Seed) -> list[str]:
    """The pipelines among the `needs` of `p` that could run on `seed` and of which no run in `runs` settled."""
    known = load_pipelines()
    return [n for n in p.needs if built_from(known[n], seed) and ((r := runs.get(n)) is None or not r.settles)]


# ------------------------------------------------------------------------------------------------------ input

@dataclass(frozen=True)
class Built:
    """A pipeline's input, and what was left out of it."""
    items: tuple[str, ...]                      # the lines of the input file
    dropped: int = 0                            # the candidates the scope refused, or whose text no input line may hold
    skipped: int = 0                            # those that are no target: a provider's own host, a special address
    # (item, `http` or `tcp`, the template tags of what it is called, or the products whose default login it is sent)
    fingerprints: tuple[tuple[str, str, tuple[str, ...]], ...] = ()
    rows: tuple[Mapping[str, str], ...] = ()    # the lines of the tables its items are of, by column
    urls: tuple[str, ...] = ()                  # its items by the whole addresses that answered (`_urls`)
    answering: tuple[str, ...] = ()             # the endpoints of its hosts a page may be asked of
    # host -> (what it stands behind, the address refused there before for its name)
    fronts: Mapping[str, tuple[frozenset[str], str]] = field(default_factory=dict)
    again: tuple[str, ...] = ()                 # the pages asked once more when the steps are over (`_LAST_LOOK`)
    names: tuple[str, ...] = ()                 # `host_names` of its host
    untried: tuple[str, ...] = ()               # the endpoints left out as no default login is left to try there
    services: Mapping[str, tuple[str, ...]] = field(default_factory=dict)       # item -> the services it is an endpoint of
    logins: int = 0                             # the most default logins one item is sent
    of_account: int = 0                         # the most of one account name one service is sent
    held: tuple[str, ...] = ()                  # the seed's hosts left out as closed or held back
    accounts: tuple[str, ...] = ()              # the sessions a comparison presents
    rooms: Mapping[str, int] = field(default_factory=dict)      # host -> the most logins of one account name a limit leaves it, where one holds
    nobody: Mapping[str, tuple[str, ...]] = field(default_factory=dict)         # item -> the names no login may be of there, in lower case
    withheld: Mapping[str, str] = field(default_factory=dict)   # `Step.login` of each step left out -> the cause

    @property
    def asked(self) -> tuple[str, ...]:
        """What a check for default logins asks, as its gate names it."""
        return tuple(f"{item} ({', '.join(names)})" for item, _, names in self.fingerprints)


def _minus(net: ipaddress.IPv4Network | ipaddress.IPv6Network, outs: Iterable[Any]) -> list[Any]:
    """`net` less the networks `outs`, as the networks that remain."""
    pieces = [net]
    for o in outs:
        left: list[Any] = []
        for p in pieces:
            if p.version != o.version or not p.overlaps(o):
                left.append(p)
            elif not p.subnet_of(o):
                left.extend(p.address_exclude(o))
        pieces = left
    return sorted(pieces, key=lambda n: int(n.network_address))


def _token(net: ipaddress.IPv4Network | ipaddress.IPv6Network) -> str:
    return str(net.network_address) if net.num_addresses == 1 else str(net)


def _admitted(scope: ScopeCheck, found: Sequence[tuple[str, str]]) -> tuple[list[str], int]:
    """(the lines of the (line, host) pairs `found` the scope admits, how many it refused). A line paired with several hosts
    is kept only when every one is admitted."""
    refused = _refused(scope, [h for _, h in found])
    out = {line for line, h in found if h in refused}
    return list(dict.fromkeys(line for line, _ in found if line not in out)), len(out)


def _held_back(store: Any, scope: ScopeCheck, seed: Seed) -> tuple[str, ...]:
    """The hosts of `seed` a run on it leaves out because the scope order holds them back or because they stand closed."""
    shut = CL.shut(CL.closed(store.log))
    if not scope.held and not shut:
        return ()
    hosts = seed.members or {h for h, _ in store.inventory.seen() if _in_seed(seed, h)}
    held = _refused(scope, hosts) if scope.held else {}
    return tuple(sorted(shut.intersection(hosts).union(h for h, v in held.items() if v is not None and v.held is not None)))


def _refused(scope: ScopeCheck, found: Iterable[str]) -> dict[str, Verdict | None]:
    """The hosts of `found` the scope refuses, each with the verdict the exec tools reach, or None where it names no destination.
    All are decided at once, so an address a held target covers is held under every other name among them too."""
    hosts = list(dict.fromkeys(found))
    refused: dict[str, Verdict | None] = {}
    ips: list[tuple[str, Any]] = []
    names: list[str] = []
    for h in hosts:
        try:
            if "/" in h:
                net = network(h)
                if net is None:
                    raise ValueError(h)
                ips.append((_token(net), net))
                continue
            got_ips, got_names = destination(h)
            if not got_ips and not got_names:
                raise ValueError(h)
        except ValueError:
            refused[h] = None
            continue
        ips += got_ips
        names += got_names
    first = scope.each(ips, names)
    out = {h: v for h, v in first.items() if not v.unread}
    # the rest again without the refused, so what one of these resolves to admits none and an unread one keeps none out
    refused |= out | scope.each([(t, n) for t, n in ips if t not in out], [n for n in names if n not in out])
    # a host given to the check canonicalised is refused under its canonical token, so it is matched by that too
    return {h: refused[k] for h in hosts for k in (h if h in refused else _canonical(h),) if k in refused}


def _canonical(host: str) -> str:
    try:
        ips, names = destination(host)
    except ValueError:
        return host
    return ips[0][0] if ips else (names[0] if names else host)


def _is_edge(entry: Mapping) -> bool:
    """Whether the addresses of an inventory entry are a provider's: a CDN or hoster in front of it, or its own host."""
    return bool(entry.get("provider")) or entry.get("cls") == "third-party"


def _resolved(entry: Mapping) -> bool:
    """Whether a name resolved: it has addresses or CNAME targets, or dnsx or the mail census saw it, whose parsers record NOERROR
    alone."""
    return bool(entry.get("resolves_to")) or not {"dnsx", "mail-records"}.isdisjoint(entry.get("sources") or ())


def _names(seed: Seed, entries: Iterable[Mapping]) -> tuple[list[str], int]:
    """(the names to look at, how many were skipped): those a seed lists, or a domain's that resolved, less a provider's own
    hosts and those at special addresses alone. A name behind a CDN is probed by name, as its address is no target."""
    if seed.kind != "domain":
        return seed.names, 0
    names: set[str] = set()
    skipped = 0
    for e in entries:
        if e["kind"] != "name" or not _in_seed(seed, e["asset"]) or not _resolved(e):
            continue
        addrs = [a for v in e.get("resolves_to") or () if (a := address_key(v)) is not None]
        if e.get("cls") == "third-party" or (addrs and all(special(a) for a in addrs)):
            skipped += 1
        else:
            names.add(e["asset"])
    return sorted(names), skipped


def _in_seed(seed: Seed, token: str) -> bool:
    if seed.kind == "domain":
        return in_domain(token, seed.text)
    if seed.net is None:
        return token in seed.members
    a = address(token)
    return a is not None and a in seed.net


def _names_of(seed: Seed, h: Mapping) -> list[str]:
    """The names of map host `h` that lie under the seed; none under a network."""
    return [n for n in dict.fromkeys(hostname(x) for x in [h.get("host") or "", *(h.get("hostnames") or ())])
            if n and address_key(n) is None and _in_seed(seed, n)]


def _seed_hosts(seed: Seed, hosts: Iterable[Mapping]) -> list[Mapping]:
    """The map hosts at an address of the seed or with a name under it."""
    return [h for h in hosts if _in_seed(seed, hostname(h.get("host") or "")) or _names_of(seed, h)]


def _open(h: Mapping) -> list[Mapping]:
    return [p for p in h.get("ports") or () if p.get("state") == "open" and (p.get("proto") or "tcp") == "tcp"]


def _ssh(p: Mapping) -> bool:
    svc, prod = (p.get("service") or "").lower(), (p.get("product") or "").lower()
    return svc == "ssh" or "ssh" in prod or (p["port"] == 22 and not svc)


def _ldap(p: Mapping) -> bool:
    svc = (p.get("service") or "").lower()
    return p["port"] in _LDAP_PORTS or "ldap" in svc or svc.startswith("globalcat")


def _port_endpoints(seed: Seed, h: Mapping, p: Mapping) -> list[tuple[str, str]]:
    """The (`host:port`, host) pairs open port `p` of map host `h` is reached by: its names under the seed, and its address
    where the seed holds it. A default port is written out too, as what is recorded is that port's."""
    a = address_key(h.get("host") or "")
    return [(_endpoint(n, p["port"]), n) for n in (*_names_of(seed, h), *([a] if a and _in_seed(seed, a) else ()))]


def _endpoint(host: str, port: int) -> str:
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


def _resolving(entries: Iterable[Mapping]) -> tuple[dict[str, list[str]], int]:
    """(address -> the names of `entries` that resolve to it, how many addresses were skipped as a provider's or special)."""
    found: dict[str, list[str]] = {}
    skipped = 0
    for e in entries:
        if address_key(e["asset"]) is not None:
            continue
        for a in filter(None, map(address_key, e.get("resolves_to") or ())):
            if _is_edge(e) or special(a):
                skipped += 1
            else:
                found.setdefault(a, []).append(e["asset"])
    return found, skipped


def _addresses(g: Given) -> Found:
    """The addresses of the seed: what its names resolve to, and those of the inventory and of its map hosts."""
    resolving, skipped = _resolving(g.entries)
    held = [e["asset"] for e in g.entries if address_key(e["asset"]) is not None and _in_seed(g.seed, e["asset"])]
    held += filter(None, (address_key(h.get("host") or "") for h in _seed_hosts(g.seed, g.hosts)))
    found = {*resolving, *(a for a in held if not special(a))}
    return _themselves(sorted(found, key=_sort_key), skipped + sum(map(special, held)))


def _sort_key(token: str) -> tuple[int, int | str]:
    a = address(token)
    return (0, int(a)) if a is not None else (1, token)


ARCHIVE_METHOD = "archive"        # the `method` of a fact a url-list artifact's selection records (`ingest/urllist.py`)
# what a recorded URL that is not the whole one holds: words in a secret's place, or the end `ingest.web.what_text` cuts it with
_NOT_WHOLE = re.compile(rf"{re.escape(URL_SECRET)}|\.\.\.[0-9a-f]{{8}}\Z")


def _url_hosts(url: str, host: str) -> list[tuple[str, str]]:
    """The (URL, host) pairs the scope decides a URL by: the map host it is recorded on and the host its netloc names ("" for
    none), so that it is written only when both are admitted."""
    return [(url, host), (url, host_of(url) or "")]


def _special_url(url: str) -> bool:
    return (h := host_of(url)) is not None and _special_host(h)


def _archived(g: Given) -> Found:
    """The archived URLs the scans recorded on the seed's hosts. One with a redacted token, or that is not the whole URL, is
    skipped, as no request can be made of it."""
    found: list[tuple[str, str]] = []
    skipped = 0
    for h in _seed_hosts(g.seed, g.hosts):
        host = h["host"]
        for f in h.get("facts") or ():
            if f.get("method") != ARCHIVE_METHOD or not f["what"].startswith(("http://", "https://")):
                continue
            url = url_asked(f["what"])
            if "token-in-query" in f["value"] or _NOT_WHOLE.search(url) or _special_url(url):
                skipped += 1
                continue
            found += _url_hosts(url, host)
    return Found(sorted(dict.fromkeys(found)), skipped)


HTTPX_METHOD = "httpx"            # the `method` of a fact an httpx run records of each endpoint that answered (`ingest/httpx.py`)
NUCLEI_METHOD = "nuclei"          # the `method` of a template's match (`ingest/nuclei.py`)
# the scan whose matches say what an endpoint is; those of another nuclei scan say what is wrong with it
SIGN_IN = "ext-auth-surface"
_NAMES: Final = {HTTPX_METHOD: web_tech, NUCLEI_METHOD: matched_tags}     # what a fact's value calls its endpoint, by its method


_REDIRECT = re.compile(r"status 3[0-9]{2}\b")      # a fact's value starts with the reply's status (`ingest/httpx.py`)
_WEB_PORTS: Final = {"https": 443, "http": 80}     # each scheme's default port


def _replied(fact: Mapping) -> str:
    """The URL a scan's fact says answered: the one httpx probed, or a template of the sign-in scan matched at; "" for any
    other fact."""
    method, what = fact.get("method"), fact["what"]
    if method == NUCLEI_METHOD and fact.get("run") == SIGN_IN:
        what = what.partition(" ")[2]
    elif method != HTTPX_METHOD:
        return ""
    return what if what.startswith(("http://", "https://")) else ""


def _urls(items: Iterable[str], hosts: Iterable[Mapping]) -> tuple[str, ...]:
    """The `items`, each `host[:port]`, by every whole address of theirs that answered the scans, a name with no port being
    both its default ports. One of which none did stays as it is: the step looks for its scheme."""
    replied = [urlsplit(what) for h in hosts for f in h.get("facts") or () if (what := _replied(f))]
    answered = {(u.scheme, u.hostname, u.port or _WEB_PORTS[u.scheme]) for u in replied}
    out: list[str] = []
    for item in items:
        at = urlsplit(f"//{item}")
        out += [f"{scheme}://{item}" for scheme, port in _WEB_PORTS.items()
                if (scheme, at.hostname, at.port or port) in answered] or [item]
    return tuple(out)


def _replies(seed: Seed, hosts: Sequence[Mapping]) -> tuple[dict[tuple[str, str], list[Mapping]], int]:
    """The facts of each (origin, map host) that answered the scans on the seed's hosts, and how many were skipped. The path a
    probe followed to is left out, as a scan asks each server, and the scheme is the one that answered."""
    replies: dict[tuple[str, str], list[Mapping]] = {}
    skipped = 0
    for h in _seed_hosts(seed, hosts):
        host = h["host"]
        for f in h.get("facts") or ():
            if not (what := _replied(f)):
                continue
            if not (url := url_asked(what)) or _special_url(url):       # "": a probe under another `Host` header, a name's
                skipped += 1
                continue
            u = urlsplit(url)
            replies.setdefault((f"{u.scheme}://{u.netloc}", host), []).append(f)
    secure = {urlsplit(origin).hostname for origin, _ in replies if origin.startswith("https://")
              and urlsplit(origin).port in (None, 443)}
    found: dict[tuple[str, str], list[Mapping]] = {}
    for (origin, host), facts in replies.items():
        u = urlsplit(origin)
        # a plain port that only redirects to the secure one: every template would read its redirect
        if (u.scheme == "http" and u.port in (None, 80) and u.hostname in secure
                and {_REDIRECT.match(f["value"]) is not None for f in facts if f["method"] == HTTPX_METHOD} == {True}):
            skipped += 1
            continue
        found[origin, host] = facts
    return found, skipped


def _services(g: Given) -> Callable[[str, str], frozenset[str]]:
    """A reader of the services an endpoint of a map host may be, each `address:port`: its port at every address the map or
    the inventory gives either name, at the name itself where neither gives one."""
    at: dict[str, set[str]] = {}
    for name, held in [*((e["asset"], a) for e in g.entries for a in e.get("resolves_to") or ()),
                       *((hostname(n), h["host"]) for h in g.hosts for n in h.get("hostnames") or ())]:
        if (a := address_key(held)) is not None:
            at.setdefault(name, set()).add(a)

    def of(host: str, endpoint: str) -> frozenset[str]:
        u = urlsplit(endpoint if "://" in endpoint else f"//{endpoint}")
        return frozenset(f"{a}:{u.port or _WEB_PORTS.get(u.scheme)}" for name in {host, host_of(endpoint) or host}
                         for a in at.get(name) or (address_key(name) or name,))
    return of


def _fingerprints(g: Given) -> Found:
    """Every endpoint the scans call something, by the template tags of what they call it: a web endpoint that answered
    (`http`), or any other open TCP port (`tcp`) by its service and product."""
    replies, skipped = _replies(g.seed, g.hosts)
    ports = {(h["host"], p["port"]): p for h, p in g.open}
    out: list[tuple[str, str, str, tuple[str, ...]]] = []
    for (origin, host), facts in replies.items():
        u = urlsplit(origin)
        port = ports.get((host, u.port or _WEB_PORTS[u.scheme]))
        called = {n for f in facts for n in _NAMES[f["method"]](f["value"])}
        names = tuple(sorted(called.union(port_names(port) if port is not None else ())))
        if names:
            out.append((origin, host, "http", names))
    for h, p in g.open:
        if not TR.is_web(p) and (names := port_names(p)):
            out += [(line, host, "tcp", names) for line, host in _port_endpoints(g.seed, h, p)]
    out.sort()
    of, services = _services(g), dict[str, frozenset[str]]()
    for line, host, _, _ in out:
        services[line] = services.get(line, frozenset()) | of(host, line)
    return Found([pair for line, host, proto, _ in out for pair in (_url_hosts(line, host) if proto == "http" else [(line, host)])],
                 skipped, {line: (proto, template_tags(names)) for line, _, proto, names in out}, services=services)


def _to_try(proto: Literal["http", "tcp"]) -> Callable[[Given], Found]:
    """The endpoints of `proto` that `ext-detect` recorded as of a product whose default login may be tried, by the products they
    are still called by. One of a service a run began to try, under any name, is `untried`, whatever was recorded since."""
    def make(g: Given) -> Found:
        every, at = _fingerprints(g), _services(g)
        of = {line: names for line, (kind, names) in every.called.items() if kind == proto}
        said = [(h["host"], s) for h in g.hosts for f in h.get("facts") or ()
                if f["method"] == NUCLEI_METHOD and (s := RP.shipped(f["what"], f["value"])) is not None]
        spent = {service for host, s in said if s.tried for service in at(host, s.endpoint)}
        may = {s.endpoint: s for _, s in said if s.to_try and s.endpoint in of and spent.isdisjoint(every.services[s.endpoint])}
        called = {line: (proto, names) for line, s in may.items() if (names := tuple(n for n in s.to_try if n in of[line]))}
        return Found([pair for pair in every.pairs if pair[0] in called], every.skipped, called,
                     [pair for pair in every.pairs if pair[0] in of.keys() - called.keys()],
                     every.services, {line: (may[line].logins, may[line].of_account or ACCOUNT_LOGINS) for line in called})
    return make


# nuclei's tags for a service, by the name nmap gives it
_TAG_ALIASES = {"ms-wbt-server": ("rdp",), "microsoft-ds": ("smb",), "netbios-ssn": ("smb",), "ms-sql-s": ("mssql",),
                "postgresql": ("postgres",), "domain": ("dns",), "mongod": ("mongodb",), "ms-sql": ("mssql",),
                "microsoft asp.net": ("aspx", "iis")}
# names that pick no template, as they name no product: they would pick those of a whole protocol or kind of flaw. A tag stands here
# once five templates that ext-detect may run carry it; a maker's or a technology's name never does
_GENERIC_NAME = re.compile(r"""(?:ssl/)?https?(?:[-/].*)?|ssl|tls|tcp|udp|unknown|web|www|tcpwrapped|cve\d*|v?kev
    |admin|agent|ai|automation|backup|c2|cache|camera|cicd|cloud|cms|config|console|dashboard|detect|devops|discovery|edb
    |email|ems|energy|exposure|filemanager|firewall|gateway|hmi|ics|installer|iot|ir|llm|login|mail|manager|misconfig|ml
    |mlops|monitoring|network|oauth|observability|oos|osint|oss|ot|pam|panel|printer|proxy|rag|router|scada|selfhosted
    |server|setup|solar|sso|storage|tech|tokens?|ui|unauth|utm|voip|vpn|vuln|webmail|webserver""", re.VERBOSE)


def template_tags(names: Iterable[str]) -> tuple[str, ...]:
    """The nuclei tags the `names` of an endpoint stand for, sorted: each as it is, hyphenated and joined, and its aliases. One
    not spelled as a tag is dropped, as a target may have written it and the tags stand on a command line."""
    found: dict[str, None] = {}
    for name in names:
        if _GENERIC_NAME.fullmatch(name):
            continue
        for tag in (name, name.replace(" ", "-"), name.replace(" ", ""), *_TAG_ALIASES.get(name, ())):
            if tag and NUCLEI_TAG.fullmatch(tag):
                found[tag] = None
    return tuple(sorted(found))


def _dkim_suffix(seed: Seed) -> str:
    """What the DKIM selector names of a domain seed end with."""
    return f".{DKIM}.{seed.text}"


def _mail(g: Given) -> Found:
    """What a mail census asks of: the domain and the DKIM selector names the inventory holds under it."""
    suffix = _dkim_suffix(g.seed)
    selectors = sorted({e["asset"] for e in g.entries if e["kind"] == "name" and e["asset"].endswith(suffix)})
    return _themselves([g.seed.text, *selectors])


def _special_host(host: str) -> bool:
    """Whether `host` names a special address by itself: `localhost`, or such an address in any spelling a tool reads."""
    try:
        ips, names = destination(host)
    except ValueError:
        return False
    return any(special(net.network_address) for _, net in ips) or any(implicit(n) for n in names)


def _mx(g: Given) -> Found:
    """The MX hosts the inventory records in the domain seed's own entry."""
    hosts = next((e.get("mx") or [] for e in g.entries if e["asset"] == g.seed.text), [])
    found = [h for h in hosts if not _special_host(h)]
    return _themselves(found, len(hosts) - len(found))


def _about(g: Given) -> Found:
    """What a step of the row is about: the row's own name or address where `subject` is "", else the endpoints of its open
    port `N/proto`, or that port of an address its host holds (`rows.port_key`)."""
    if not g.subject:
        return _themselves([g.seed.text])
    at, name = RW.port_at(g.subject)
    return Found([pair for h in _subject_hosts(g.seed, g.hosts, at) for p in h.get("ports") or ()
                  if p.get("state") == "open" and RW.port_name(p) == name
                  for pair in (_port_endpoints(g.seed, h, p) if at is None else [(_endpoint(at, p["port"]), at)])])


def _subject_hosts(seed: Seed, hosts: Iterable[Mapping], at: str | None) -> list[Mapping]:
    """The map hosts of the seed, or the one of the held address `at` that a step is about."""
    return _seed_hosts(seed, hosts) if at is None else [h for h in hosts if h.get("host") == at]


_DOTTED = re.compile(r"[a-z0-9-]+(?:\.[a-z0-9-]+)+")


def host_names(hosts: Iterable[Mapping]) -> tuple[str, ...]:
    """What a list of names is asked under, `*.<domain>` for the first `DOMAINS_MAX` domains of the `hosts` of one row, then the
    names known there. None behind a CDN or a firewall, which answers there for every site behind it."""
    hosts, found = list(hosts), dict[str, None]()
    if any(RP.edge(f["value"]) for h in hosts for f in h.get("facts") or () if f.get("method") == HTTPX_METHOD):
        return ()
    for h in hosts:
        found |= dict.fromkeys(hostname(n) for n in (h.get("host") or "", *(h.get("hostnames") or ())))
    for h in hosts:
        found |= dict.fromkeys(hostname(n).removeprefix("*.") for f in h.get("facts") or () for n in RP.names(f["what"], f["value"]))
    names = [n for n in found if _DOTTED.fullmatch(n) and address_key(n) is None]
    domains = own_domains(names)[:DOMAINS_MAX]
    under = [n for n in dict.fromkeys((*domains, *names)) if any(in_domain(n, d) for d in domains)]
    return (*(f"*.{d}" for d in domains), *under[:NAMES_MAX])


def _asked(rows: Iterable[Mapping[str, str]]) -> list[tuple[str, str, Mapping[str, str]]]:
    """The (URL, host, line) of each table line of `rows` whose origin, and the URL that makes with its path, name its own `host`:
    the host the scope decides is the one asked. A line with a character that is not printable could open a line of a file: it goes."""
    out = []
    for r in rows:
        origin, host = r.get("origin", ""), host_of(r.get("host", ""))
        url = origin + as_sent(r.get("path", ""))
        if host is not None and host_of(origin) == host == host_of(url) and all(v.isprintable() for v in r.values()):
            out.append((url, host, r))
    return out


class Found(NamedTuple):
    """What an input holds for a seed before the scope verdict."""
    pairs: list[tuple[str, str]]                # (line, host)
    skipped: int = 0
    called: Mapping[str, tuple[str, tuple[str, ...]]] = MappingProxyType({})        # line -> (protocol, the tags of what it is called)
    untried: Sequence[tuple[str, str]] = ()     # `Built.untried`, as pairs
    services: Mapping[str, frozenset[str]] = MappingProxyType({})
    logins: Mapping[str, tuple[int, int]] = MappingProxyType({})      # line -> (the most logins it is sent, the most of one account name)


class Given(NamedTuple):
    """What an input is made of."""
    seed: Seed
    scope: ScopeCheck
    entries: Sequence[Mapping] = ()             # of the inventory
    hosts: Sequence[Mapping] = ()               # of the map
    subject: str = ""
    asked: Sequence[tuple[str, str, Mapping[str, str]]] = ()

    @property
    def open(self) -> list[tuple[Mapping, Mapping]]:
        """The open TCP ports of the seed's map hosts, as (host, port)."""
        return [(h, p) for h in _seed_hosts(self.seed, self.hosts) for p in _open(h)]


def _themselves(names: Iterable[str], skipped: int = 0) -> Found:
    return Found([(n, n) for n in names], skipped)


def _cidrs(g: Given) -> Found:
    assert g.seed.net is not None
    outs = [*g.scope.exclusions()[0], *_held_nets(g.scope), *map(ipaddress.ip_network, _named_out(g.scope, g.seed))]
    return _themselves(map(_token, _minus(g.seed.net, outs)))


def _hostnames(g: Given) -> Found:
    """The names of the seed; a network's are those of its map hosts and those the inventory resolves to an address in it."""
    listed = ([e["asset"] for e in g.entries] if g.seed.kind == "domain" else g.seed.names if g.seed.net is None else
              [*(hostname(n) for h in _seed_hosts(g.seed, g.hosts) for n in h.get("hostnames") or ()),
               *(n for a, names in _resolving(g.entries)[0].items() if _in_seed(g.seed, a) for n in names)])
    return _themselves(sorted({*listed}))


def _endpoints(on: Callable[[Mapping], bool]) -> Callable[[Given], Found]:
    """The seed's names, by which their default ports are probed, and each other port that is `on`, by its number."""
    def make(g: Given) -> Found:
        names, skipped = _names(g.seed, g.entries)
        ports = [(e, n) for h, p in g.open if on(p) for e, n in _port_endpoints(g.seed, h, p)
                 if p["port"] not in (80, 443) or address_key(n) is not None]
        return Found(sorted({*((n, n) for n in names), *ports}), skipped)
    return make


def _ports(on: Callable[[Mapping], bool]) -> Callable[[Given], Found]:
    """Each open port that is `on`, as `address:port`."""
    return lambda g: Found(sorted({(_endpoint(a, p["port"]), a) for h, p in g.open if on(p) and (a := address_key(h.get("host") or ""))}),
                           _names(g.seed, g.entries)[1])


def _answering(g: Given) -> Found:
    replies, skipped = _replies(g.seed, g.hosts)
    return Found([pair for line, host in sorted(replies) for pair in _url_hosts(line, host)], skipped)


def _table(g: Given) -> Found:
    found = [(url, host) for url, host, _ in g.asked if not _special_host(host)]
    return Found(found, len(g.asked) - len(found))


def run_input(store: Any, scope: ScopeCheck, p: Pipeline, seed: Seed, row: str, subject: str = "", account: str = "") -> Built:
    """The input of a run of `p` on `seed`, that of `row`, about `subject` ("": the row) as `account` ("": nobody). PipelineError
    for a kind of seed `p` is not built from, and where a table or the account of a session it reads is not known."""
    accounts, held = _accounts(store, p, row, account), _held_back(store, scope, seed)
    kind = INPUTS[p.input]
    given = Given(seed, scope, list(kind.entries(store.inventory, seed)), kind.hosts(store, p.uses), subject)
    rows = _compared(store, p, row, accounts) if accounts else _tables(store, p, row, subject, account) if kind.tables else []
    built = _by_name(store, p, _build(p, given, rows, scope.reader(store)))
    return replace(_asked_again(store, p, scope, built), held=held, accounts=accounts)


def _build(p: Pipeline, given: Given, rows: Sequence[Mapping[str, str]], reader: ScopeCheck) -> Built:
    """The input of `p` from what is `given` and the table `rows`, every item held to the scope verdict, one that goes to the
    resolvers alone (`Input.told`) to that of `reader`. An item with a character that is not printable is dropped before it."""
    seed, scope, entries, hosts, *_ = given
    if not built_from(p, seed):
        raise PipelineError(f"input {p.input} of {p.name} is built from a {' or '.join(p.seeds)} seed, and "
                            f"{seed.text} is a {seed.kind} seed")
    row, refused = INPUTS[p.input], 0
    if row.network and seed.net is None:
        # a name the scope refuses is excluded, whatever its address is: nothing it resolves to is an input
        names = dict.fromkeys([*(e["asset"] for e in entries), *(n for h in hosts for n in _names_of(seed, h))])
        kept, refused = _admitted(scope, [(n, n) for n in names])
        ok = set(kept)
        entries = [e for e in entries if e["asset"] in ok]
        hosts = [h for h in hosts if ok.issuperset(_names_of(seed, h))]
    # a port scan maps addresses alone: the names the inventory resolves to one are the map host's too
    resolving, _ = _resolving(entries)
    hosts = [h if (own := resolving.get(address_key(h.get("host") or "") or "")) is None
             else {**h, "hostnames": [*(h.get("hostnames") or ()), *own]} for h in hosts]
    # another host's line stands in the table of a page that asked it: no session goes there
    asked = [x for x in _asked(rows) if not p.session or _in_seed(seed, x[1])]
    found = row.make(given._replace(entries=entries, hosts=hosts, asked=asked))
    broken = {line for line, _ in found.pairs if not line.isprintable()}
    items, dropped = _admitted(reader if row.told else scope, [(line, h) for line, h in found.pairs if line not in broken])
    kept = set(items)
    pages = _answering(Given(seed, scope, hosts=hosts)).pairs if "answering" in p.uses else ()
    whole = _admitted(scope, [pair for pair in found.pairs if pair[0] in kept])[0] if "urls" in p.uses else ()
    names = host_names(_subject_hosts(seed, hosts, RW.port_at(given.subject)[0])) if "names" in p.uses else ()
    sent = [found.logins[i] for i in items if i in found.logins]
    if "names" in p.uses and not names:
        items = []
    return Built(tuple(items), dropped + refused + len(broken) + len(rows) - len(asked), found.skipped,
                 tuple((i, *found.called[i]) for i in items if i in found.called),
                 tuple(r for url, _, r in asked if url in kept), _urls(whole, hosts),
                 tuple(_admitted(scope, [pair for pair in pages if host_of(pair[0]) in kept])[0]), names=names,
                 untried=tuple(_admitted(scope, found.untried)[0]),
                 services={i: tuple(sorted(found.services[i])) for i in items if i in found.called},
                 logins=max((n for n, _ in sent), default=0), of_account=max((n for _, n in sent), default=0))


def _by_name(store: Any, p: Pipeline, built: Built) -> Built:
    """`built` less each page of a list of names (`listed_pages`) on a host where a firewall refused one for its name, there or on
    a host behind the same front; with its `fronts` where `p` names them. The lines of tables stay."""
    pages = listed_pages()
    asked = set() if built.rows else {i for i in built.items if "://" in i and urlsplit(i).path in pages}
    if not asked and "fronts" not in p.uses:
        return built
    with store.pinned():
        refused, of = RK.turned_away(store, pages), SC.fronts(store.map)
    left = tuple(i for i in built.items if i not in asked or not refused(host_of(i) or ""))
    return replace(built, items=left, skipped=built.skipped + len(built.items) - len(left), fronts={
        h: (of(h), refused(h)) for h in filter(None, map(host_of, left))} if "fronts" in p.uses else {})


def _asked_again(store: Any, p: Pipeline, scope: ScopeCheck, built: Built) -> Built:
    """`built` with the page of the best answer of each host it asks, for the last look; none for a pipeline that surveys no
    seed's web."""
    if not (p.surveys and p.rate == "http_rps"):
        return built
    asked = built.answering if "answering" in p.uses else built.items
    pages = RK.answered(store.map, {*filter(None, map(host_of, asked))})
    found = [pair for h, url in pages.items() if url.isprintable() and not _NOT_WHOLE.search(url) for pair in _url_hosts(url, h)]
    return replace(built, again=tuple(_admitted(scope, found)[0]))


def _fronts(built: Built) -> str:
    return _lines(json.dumps({"url": i, "host": h, "front": sorted(front), "known": known}) for i in built.items
                  if (h := host_of(i)) for front, known in [built.fronts.get(h, ({h}, ""))])


def _key(line: Mapping[str, str]) -> tuple[str, str, str, str, frozenset[str]]:
    """What tells one input of a table from another. The parameters of the path and the headers are no part of it: a path that names
    a parameter and one a crawl saw are one input, and so are a request with a header and the same one without."""
    own = {*(m[1] for m in PARAMETER.finditer(line["path"])), *_headers(line)}
    return line["origin"], line["method"], as_sent(line["path"]), operation(line), frozenset(_words(line["params"])) - own


def _headers(line: Mapping[str, str]) -> set[str]:
    return {word for word in _words(line["params"]) if word.startswith("header:")}


def _merged(line: dict[str, str], other: dict[str, str]) -> dict[str, str]:
    """Two lines of one input as one. What keeps either from being sent (`_NEVER`) keeps both; a column with no rule of its own
    is the first that is not empty."""
    named = line if PARAMETER.search(line["path"]) else other
    return {**{c: line[c] or other[c] for c in LINE}, "path": named["path"],
            "params": ",".join(sorted({*_words(named["params"]), *_headers(line), *_headers(other)})),
            "state": other["state"] if other["state"] in _NEVER else line["state"],
            "seen": ",".join(sorted({*_words(line["seen"]), *_words(other["seen"])}))}


def _read(store: Any, p: Pipeline, a: Mapping[str, Any] | None) -> list[dict[str, str]]:
    """The lines of table artifact `a`, by the columns of `LINE` and its own. PipelineError where its file is gone."""
    table = None if a is None else AF.open_artifact(store.dir, a["hash"], a["kind"], a["name"])
    if table is None:
        raise PipelineError(f"{p.name} reads a table whose file is not in the engagement directory")
    return [{**dict.fromkeys(LINE, ""), **line} for _, line in table.rows()]


def _tables(store: Any, p: Pipeline, row: str, subject: str, account: str) -> list[dict[str, str]]:
    """The lines a `table` input of `p` reads as `account` ("": nobody), one an input (`_key`): of the tables its own and nobody's
    runs left on `row` about `subject`, never another account's, then of the known tables of the row's host."""
    with store.pinned():
        runs = sorted((run for run in RN.of(store.state, row).values()
                       if run.ran and run.table and run.pipeline in p.reads and run.account in ("", account)
                       and subject in ("", run.subject)),
                      key=lambda run: (run.account != account, p.reads.index(run.pipeline)))
        held = [(run.account, SA.find(store.state, run.table or "")) for run in runs]
        at, name = RW.port_at(subject)
        about = name.partition("/")[0]
        known = [k.row for k in SA.known(store.state, at or TR.hostkey(row)) if about in ("", k.port) or k.port == SA.ANY]

    listed = [(by, line) for by, a in held for line in _read(store, p, a)]
    origins = tuple(dict.fromkeys(line["origin"] for _, line in listed))       # a known line with no origin is one for each of these
    named = [{**line, "origin": origin} for a in known for line in _read(store, p, a) if line["state"] in SA.READ
             for origin in ([line["origin"]] if line["origin"] else origins)]
    lines: dict[tuple, dict[str, str]] = {}
    answered: dict[str, set[tuple]] = {account: set(), "": set()}
    for by, line in [*listed, *(("", line) for line in named)]:
        key = _key(line)
        lines[key] = _merged(lines[key], line) if key in lines else line
        if line["status"] == "200":
            answered[by].add(key)
    own = answered[account] - answered[""]      # what the account read and nobody could: it tells whether its session still holds

    # a run's bound leaves out what stands last: `own` goes first, then by `Pipeline.first`, and of each way what has a parameter
    def place(key: tuple) -> tuple[bool, int, bool]:
        ways = [p.first.index(w) for w in _words(lines[key]["seen"]) if w in p.first]
        return key not in own, min(ways, default=len(p.first)), not lines[key]["params"]
    return [lines[key] for key in sorted(lines, key=place)]


def _same(st: Mapping, ref: str, other: str) -> bool:
    """Whether the ledger says the sessions `ref` and `other` are of one account."""
    a, b = LS.account_of(st, ref), LS.account_of(st, other)
    return a is not None and b is not None and LS.same_account(st, a["cred"], b["cred"])


def _listed_as(st: Mapping, p: Pipeline, row: str, account: str) -> list[str]:
    """Session `account`, then of each other account the session its newest listing of `row` was made with. A listing under a
    session of no recorded account is left out."""
    out = [account]
    for run in reversed(RN.of(st, row).values()):
        if (run.pipeline == p.compares and run.ran and run.table and LS.account_of(st, run.account) is not None
                and not any(_same(st, run.account, ref) for ref in out)):
            out.append(run.account)
    return out


def _accounts(store: Any, p: Pipeline, row: str, account: str) -> tuple[str, ...]:
    """The sessions comparison `p` presents on `row`: `account`, then those of `_listed_as` still in use. PipelineError where the
    ledger does not say whose `account` is, since two sessions of one account would be compared as two."""
    if p.compares is None:
        return ()
    with store.pinned():
        st = store.state
        if LS.account_of(st, account) is None:
            raise PipelineError(f"{p.name} compares accounts, and the ledger does not say which one this session is of: "
                                "record it again with record_cred, `derived_from` its account")
        _, *others = _listed_as(st, p, row, account)
        derived = store.projected(DERIVED).links(*others)
        return account, *(ref for ref in others if LS.session_in_use(st, derived, ref))


Request = tuple[str, str, str, str]          # an origin, a method, a path as sent and a query


def _places(asked: Iterable[Request]) -> dict[Request, str]:
    """The place of each request: its path and query, with `*` for the one segment or value in which it differs from others. Only
    one with a digit is a record's: `/manage/orders` and `/manage/users` are two places."""
    def masks(asks: Request) -> Iterable[Request]:
        origin, method, path, query = asks
        segments, pairs = path.split("/"), query.split("&")
        for i in (i for i, text in enumerate(segments) if re.search(r"\d", text)):
            yield origin, method, "/".join([*segments[:i], "*", *segments[i + 1:]]), query
        for i in (i for i, text in enumerate(pairs) if re.search(r"\d", text.partition("=")[2])):
            yield origin, method, path, "&".join([*pairs[:i], pairs[i].partition("=")[0] + "=*", *pairs[i + 1:]])
    every = {asks: tuple(masks(asks)) for asks in asked}
    alike = Counter(mask for found in every.values() for mask in found)

    def place(asks: Request) -> str:
        *_, path, query = max((m for m in reversed(every[asks]) if alike[m] > 1), key=alike.__getitem__, default=asks)
        return f"{path}?{query}" if query else path
    return {asks: place(asks) for asks in every}


def _compared(store: Any, p: Pipeline, row: str, accounts: Sequence[str]) -> list[dict[str, str]]:
    """The lines comparison `p` asks on `row`, with `ask`, what each is for, and `by`, the account it is asked for. A listing under
    an older session of an account is that account's; one whose account is not recorded is not read."""
    def asks(line: Mapping[str, str]) -> Request:
        return line["origin"], line["method"], as_sent(line["path"]), line["query"]

    def linked(line: Mapping[str, str]) -> bool:
        return not {"link", "form", "browser"}.isdisjoint(_words(line["seen"]))
    with store.pinned():
        st = store.state
        every = _listed_as(st, p, row, accounts[0])
        runs = [run for run in reversed(RN.of(st, row).values()) if run.ran and run.table and run.pipeline in p.reads]
        held = [(by, SA.find(st, run.table or "")) for by in ("", *every) for run in runs
                if (_same(st, run.account, by) if by and run.account else run.account == by)]
    listed: dict[str, dict[Request, dict[str, str]]] = {by: {} for by in ("", *every)}
    for by, a in held:
        for line in _read(store, p, a):
            if (key := asks(line)) not in listed[by] or linked(line) > linked(listed[by][key]):
                listed[by][key] = line
    holders = Counter(key for lines in listed.values() for key in lines)
    places = _places(holders)
    # `own`: a request one account's pages gave, and no other identity's listing holds in any way
    own = [{**line, "ask": "own", "by": by, "place": places[key]}
           for by in accounts for key, line in listed[by].items() if linked(line) and holders[key] == 1]
    refused = {by: tuple(f"{origin}{path.rstrip('/')}/" for (origin, _, path, _), line in listed[by].items()
                         if line["status"] in ("401", "403") and path.strip("/")) for by in accounts}
    named = {key: line for lines in listed.values() for key, line in lines.items() if key[1] == "GET"
             and "baseline" not in _words(line["seen"]) and (linked(line) or not (PARAMETER.search(line["path"]) or line["query"]))}
    owned = {asks(line) for line in own}
    # `below`: a request some listing names whole, below a path that refused the account, which its own pages do not link
    below = [{**line, "ask": "below", "by": by, "place": places[key]} for by in accounts for key, line in named.items()
             if f"{key[0]}{key[2]}".startswith(refused[by]) and key not in owned
             and not (key in listed[by] and linked(listed[by][key]))]
    if not (asked := [*own, *below]):
        return []
    read = {key for key, line in listed[""].items() if line["status"] == "200"}
    # `check`: a page the account read and nobody could, by which its session is seen to hold; `gone`: the path that does not exist;
    # `out`: an account listed here and no longer in use, for which nothing is asked
    checks = [next(({**line, "ask": "check", "by": by} for key, line in listed[by].items()
                    if line["status"] == "200" and key not in read and not _unsent(line, "safe")), None) for by in accounts]
    gone = {line["origin"]: {**line, "ask": "gone", "by": ""} for lines in listed.values() for line in lines.values()
            if "baseline" in _words(line["seen"])}
    out = ({**asked[0], "ask": "out", "by": by} for by in every if by not in accounts)
    return [*asked, *out, *filter(None, checks), *(gone[o] for o in dict.fromkeys(line["origin"] for line in asked) if o in gone)]


def _listed(kind: str = "") -> Callable[[IV.Inventory, Seed], Iterable[dict]]:
    """A reader of the inventory's entries under a domain seed or of the hosts a seed lists; for a network every entry of `kind`,
    none where no kind is said."""
    return lambda held, seed: (held.names_under(seed.text) if seed.kind == "domain" else held.get_many(seed.members).values()
                               if seed.net is None else held.of_kind(kind) if kind else ())


def _every_name(held: IV.Inventory, seed: Seed) -> list[dict]:
    """Every name of the inventory, whatever seed it lies under: `_services` tells one service from another by them."""
    return held.of_kind("name")


def _mapped(store: Any, uses: Collection[str]) -> list[dict]:
    """The map's hosts, whoever recorded them: without a session's port a run would be recorded empty, which settles its step
    with nobody told. For `{urls}` they have the facts of the scans alone."""
    hosts = RW.hosts(store.map)
    if "urls" not in uses:
        return hosts
    said = SC.facts(store.map, None, tuple(_NAMES))
    return [{**h, "facts": said.get(h["host"], [])} for h in hosts]


def _scanned(*methods: str, giving: bool = False) -> Callable[[Any, Collection[str]], list[dict]]:
    """The map's hosts as the scans alone recorded them, with their facts of `methods`; `giving`: without the facts of the hosts
    no file is asked of (`rank.Host.fileless`)."""
    def read(store: Any, uses: Collection[str]) -> list[dict]:
        with store.pinned():
            found = SC.hosts(mp := store.map, RW.hosts(mp), methods)
            ranked = store.ranking() if giving else {}
        return [h if (at := ranked.get(h["host"])) is None or not at.fileless else {**h, "facts": []} for h in found]
    return read


class Input(NamedTuple):
    """One kind of input: how its candidates are made, the seeds it is built from and what it reads of the ledger."""
    make: Callable[[Given], Found]
    seeds: tuple[SeedKind, ...] = get_args(SeedKind)
    entries: Callable[[IV.Inventory, Seed], Iterable[dict]] = lambda held, seed: ()
    hosts: Callable[[Any, Collection[str]], list[dict]] = lambda store, uses: _mapped(store, uses) if "urls" in uses else []
    tables: bool = False          # it reads the tables earlier runs left
    network: bool = False         # it is read from networks: a domain or a name owes no run of it, and what a refused name resolves to is not in it
    whole: bool = False           # it is the seed itself or names to look for more by, so no host recorded later was missed by its run
    told: bool = False            # it goes to the resolvers alone, so the names of hosts that stand closed are in it


INPUTS: Final[Mapping[InputKind, Input]] = {
    # the seed itself
    "seed": Input(lambda g: _themselves([g.seed.text]), ("domain", "name"), whole=True),
    # what a third party is asked for by name: a domain seed as `*.<domain>`, all under it, else each name of the seed
    "searched": Input(lambda g: Found([(g.seed.listed, g.seed.text)]) if g.seed.kind == "domain" else _themselves(g.seed.names),
                      ("domain", "name", "hosts"), whole=True),
    # the names that resolved under a domain seed, or those a seed lists (`_names`): what reads them looks for further ones
    "names": Input(lambda g: _themselves(*_names(g.seed, g.entries)), ("domain", "name", "hosts"), _listed(), whole=True),
    # the names among the hosts of a `hosts` seed
    "named": Input(lambda g: _themselves(g.seed.names), ("hosts",)),
    # every name of the seed, one that never resolved among them, since its nameservers may be what fails
    "hostnames": Input(_hostnames, entries=_listed("name"), hosts=_scanned(*_NAMES, giving=True), told=True),
    # the addresses of the seed
    "addresses": Input(_addresses, entries=_listed("address"), hosts=_mapped, network=True),
    # the seed's network less scope.out
    "cidrs": Input(_cidrs, ("cidr", "address"), network=True, whole=True),
    # the web endpoints: names, and `host:port` of the map's http ports
    "web": Input(_endpoints(TR.is_web), entries=_listed(), hosts=_mapped),
    # the TLS endpoints, the same way
    "tls": Input(_endpoints(TR.is_tls), entries=_listed(), hosts=_mapped),
    # every open TCP port, as `address:port`
    "services": Input(_ports(lambda p: True), entries=_listed(), hosts=_mapped, network=True),
    # the SSH ports, as `address:port`
    "ssh": Input(_ports(_ssh), entries=_listed(), hosts=_mapped, network=True),
    # the archived URLs recorded on the seed's hosts, whole
    "archived": Input(_archived, ("domain", "name", "hosts"), hosts=_scanned(ARCHIVE_METHOD, giving=True)),
    # a domain and its DKIM selectors' names
    "mail": Input(_mail, ("domain",), lambda held, seed: held.names_ending(_dkim_suffix(seed)), whole=True),
    # a domain's MX hosts
    "mx": Input(_mx, ("domain",), lambda held, seed: held.get_many([seed.text]).values(), whole=True),
    # the web endpoints of a product whose default login may be tried
    "products": Input(_to_try("http"), entries=_every_name, hosts=_scanned(*_NAMES)),
    # the other open TCP ports of one, the same way
    "fingerprinted": Input(_to_try("tcp"), entries=_every_name, hosts=_scanned(*_NAMES)),
    # the LDAP ports, one the port scan names so among them, as `address:port`
    "ldap": Input(_ports(_ldap), entries=_listed(), hosts=_mapped, network=True),
    # the web endpoints that answered the scans, as `scheme://host[:port]`, and every other open TCP port, as `host:port`, that are
    # called something
    "fingerprints": Input(_fingerprints, entries=_every_name, hosts=_scanned(*_NAMES)),
    # those web endpoints alone, called something or not
    "answering": Input(_answering, hosts=_scanned(*_NAMES, giving=True)),
    # what a step of a host's row is about: the row's own name or address, or its one port as `host:port`
    "subject": Input(_about, ("name", "address"), hosts=_mapped),
    # the lines of the tables the runs of `Pipeline.reads` left on the row, and of its host's known tables, as URLs
    "table": Input(_table, ("name", "address"), tables=True),
}


# --------------------------------------------------------------------------------------------------- rendering

def _re_name(name: str, *, below: bool) -> str:
    """An extended regular expression for the host name `name`, and with `below` for every name under it."""
    esc = name.replace(".", r"\.")
    return rf"(.*\.)?{esc}" if below else esc


def seed_re(seed: Seed) -> str:
    """The lines of `{seed_re}`, by which a step keeps to the seed the names it derives itself (`grep -E -x -f`)."""
    if seed.kind == "domain":
        return _re_name(seed.text, below=True) + "\n"
    return "".join(f"{_re_name(n, below=False)}\n" for n in seed.names)


def exclude_re(scope: ScopeCheck) -> str:
    """The lines of `{exclude_re}`: the names scope.out and the scope rules exclude."""
    _, hosts, suffixes = scope.exclusions()
    lines = [*(_re_name(h, below=False) for h in sorted(hosts)), *(_re_name(s, below=True) for s in sorted(suffixes))]
    return "".join(f"{x}\n" for x in lines)


def _held_nets(scope: ScopeCheck) -> list[Any]:
    """The networks of the targets the scope order holds back."""
    return [n for _, nets, _, _ in scope.held for n in nets]


def _named_out(scope: ScopeCheck, seed: Seed) -> list[str]:
    """The addresses inside network `seed` that the pod resolves the excluded and held-back names to. PipelineError while the
    pod does not answer for one."""
    if seed.kind != "cidr":
        return []
    out = scope.exclusions()[1].union(*(hosts for _, _, hosts, _ in scope.held))
    found = scope.resolved(out)
    if unread := sorted(out - found.keys()):
        raise PipelineError(f"{seed.text} cannot be scanned less the hosts the scope excludes or its order holds back: "
                            f"{UNREAD.format(name=unread[0])}. Nothing was started: start it again in a moment")
    return sorted({a for addrs, _ in found.values() for a in addrs if _in_seed(seed, a)}, key=_sort_key)


def exclude_list(scope: ScopeCheck, seed: Seed) -> str:
    """The lines of `{exclude}`: the addresses and networks excluded or held back and, on a network, those of their names. Never a
    name: a port scanner looks each one up and ends on the first with no address."""
    return "".join(f"{x}\n" for x in [*map(_token, (*scope.exclusions()[0], *_held_nets(scope))), *_named_out(scope, seed)])


def resolvers(p: Pipeline, seed: Seed, scope: ScopeCheck, inside: bool) -> str:
    """The resolvers of a run of `p` on `seed`, as one shell word: the pod's for a name of the `inside` (`tells_inside`), else the
    public ones for a survey of names and for a host or a network at public addresses alone, else the pod's."""
    if inside:
        return POD_RESOLVERS
    if p.surveys and seed.net is None:
        return RESOLVERS
    found = [seed.net] if seed.net is not None else [
        ipaddress.ip_network(a) for a in scope.resolved([seed.text]).get(seed.text, ((), ""))[0]]
    public = bool(found) and not any(special(n.network_address) or private(n) for n in found)
    return RESOLVERS if public else POD_RESOLVERS


def _words(field: str) -> list[str]:
    return [word for word in field.split(",") if word]


_REPLY = ("response_code", "size_download", "time_total", "exitcode")     # what `curl` writes of each reply


def _argued(row: Mapping[str, str], name: str, value: str) -> Mapping[str, str]:
    """Input `row`, a GraphQL operation, with `value` in its argument `name` (`variables.<argument>`), or as it stands for no name."""
    def given(held: Mapping[str, Any]) -> dict[str, Any]:
        return {**held, name.partition(".")[2]: value} if name else {**held}
    query = "&".join(f"variables={quote(compact(given(json_body(unquote_plus(text)) or {})), safe='')}" if key == "variables" else piece
                     for piece in row["query"].split("&") for key, _, text in [piece.partition("=")])
    body = json_body(row["data"])
    return {**row, "params": "", "query": query,
            "data": row["data"] if body is None else compact({**body, "variables": given(body.get("variables") or {})})}


def _request(row: Mapping[str, str], said: str, session: str | None, agent: str, name: str = "", value: str = "", *,
             headers: Sequence[str] = (), body_too: bool = False) -> str:
    """One request of a `curl` config file: input `row` as its line has it, or with `value` in its parameter `name`. `curl` writes
    `said` of the reply, with `body_too` after its body. Nothing of the row can end a line of the file or name another host."""
    if operation(row) and all(word.startswith("variables.") for word in _words(row["params"])):
        row, name = _argued(row, name, value), ""
    placed = PLACED.fullmatch(name)
    wanted = unquote_to_bytes(name) if name and placed is None else None

    def sent(pieces: Iterable[str]) -> str:
        return "&".join(f"{key}={quote(value, safe='')}" if unquote_to_bytes(key) == wanted else piece
                        for piece in pieces for key in [piece.partition("=")[0]])

    get, members = row["method"] == "GET", json_body(row["data"])
    query, fields = (text.split("&") if text else [] for text in (row["query"], row["data"] if members is None else ""))
    known = {*(unquote_to_bytes(piece.partition("=")[0]) for piece in (*query, *fields)),
             *(m[1].encode() for m in PARAMETER.finditer(row["path"])), *(key.encode(errors="replace") for key in members or ())}
    # a parameter the line gives no value goes empty to the query of a GET and to the body of any other method
    form = [f"{quote(key, safe='')}=" for word in _words(row["params"]) if not PLACED.fullmatch(word)
            for key in [unquote_to_bytes(word)] if key not in known]
    path = PARAMETER.sub(lambda m: quote(value, safe="") if m[1].encode() == wanted else m[2], row["path"])
    asked = sent([*query, *(form if get else ())])
    body = sent([*fields, *(() if get else form)]) if members is None else compact(
        {key: value if key.encode(errors="replace") == wanted else held for key, held in members.items()})
    url = f"{row['origin']}{path}{'?' if asked else ''}{asked}"
    # `insecure`: the tools that listed the input check no certificate either. A session's own user agent goes before `agent`
    options = [("url", quote(url, safe=string.punctuation)), ("request", quote(row["method"], safe="")), ("globoff", None),
               ("path-as-is", None), ("insecure", None), ("proto", "=http,https"), ("max-time", str(PROBE_SECONDS)),
               ("max-filesize", str(REPLY_BYTES)) if body_too else ("output", "/dev/null"), ("user-agent", agent),
               *(("header", h) for h in headers),
               *([("data-raw", body)] if body or not get else ()),
               *([("header", f"Cookie: {unquote(placed[2])}={value}" if placed[1] == "cookie" else f"{unquote(placed[2])}: {value}")]
                 if placed else ()), *([("header", f"@{session}")] if session else ()),
               *([("header", "Content-Type: application/json")] if members is not None else ()),
               ("write-out", said)]
    return "".join(f"{k}\n" if v is None else f"{k} = {quoted(v)}\n" for k, v in options)


def _unsent(row: Mapping[str, str], probe: Probe, session: str | None = None) -> str:
    """Why input `row` is not sent under the policy `probe`, with the headers of the file `session`; "" when it may be."""
    if why := _NEVER.get(row.get("state", "")):
        return why
    placed = [m for word in _words(row["params"]) if (m := PLACED.fullmatch(word))]
    if session is not None and any(m[1] == "cookie" for m in placed):
        return "stands in the session"
    text, path, methods = row["path"] + row["query"] + row["data"] + row["params"], as_sent(row["path"]), _SENDS[probe]
    if len(_words(row["params"])) > PROBED_NAMES or len(text) > PROBED_CHARS:
        return "over the bound"
    if methods is not None and (row["method"] not in methods or MUTATION.search(unquote_plus(f"{row['query']}\n{row['data']}"))):
        return "changes state"
    if (not path.startswith("/") or not {"{", "}"}.isdisjoint(path) or not text.isprintable()
            or not all(_TOKEN.fullmatch(unquote(m[2])) for m in placed)
            or (row["data"].startswith("{") and json_body(row["data"]) is None)):
        return "unreadable"
    if re.search(LEAVES, f"{path}?{row['query']}"):
        return "ends a session"
    return ""


def requests_file(rows: Iterable[Mapping[str, str]], probes: Iterable[tuple[str, str]], probe: Probe,
                  session: str | None, pod: str, agent: str, headers: Sequence[str] = ()) -> tuple[str, str]:
    """(the `curl` config file, the order file) of a probe: the values of `probes` in each parameter of the inputs `rows`, `POD` in
    one being the pod's own address. The first `PROBED_MAX` inputs that may be sent are; the order file says why another is not."""
    values = [(cls, value.replace("POD", pod)) for cls, value in probes]
    inputs: list[tuple[int, Mapping[str, str], str]] = []
    left = PROBED_MAX
    for n, row in enumerate((r for r in rows if r["seen"] != "baseline"), 1):
        why = _unsent(row, probe, session) or ("" if left else "over the bound")
        left -= not why
        inputs.append((n, row, why))
    asked: list[str] = []

    def one(n: int, row: Mapping[str, str], cls: str, i: int = 0, name: str = "", value: str = "") -> str:
        said = "\\t".join((str(n), cls, str(i), *(f"%{{{v}}}" for v in _REPLY), str(len(value.encode())))) + "\\n"
        return _request(row, said, session, agent, name, value, headers=headers)
    for n, row, why in inputs:
        if not why:
            asked += [one(n, row, "base")] * 2          # twice, so that what changes by itself shows
            asked += [one(n, row, cls, i, name, value)
                      for i, name in enumerate(_words(row["params"]), 1) for cls, value in values]
    # asked again along the way: it shows an address that stopped answering, or a session that ended
    canary = next(([one(n, row, "canary")] for n, row, why in inputs
                   if not why and row["method"] == "GET" and row["status"] == "200"), [])
    blocks = [b for k, request in enumerate(asked, 1) for b in [request, *(canary if k % CANARY_EVERY == 0 else ())]]
    order = "".join("\t".join(map(SA.field, (str(n), row["host"], row["origin"], row["method"],
                                             row["path"] + (f"#{named}" if (named := operation(row).partition(" ")[2]) else ""),
                                             row["params"], why, row["seen"]))) + "\n" for n, row, why in inputs)
    return "next\n".join(blocks), order


def comparison_file(rows: Iterable[Mapping[str, str]], accounts: Sequence[str], mark: str, agent: str,
                    headers: Sequence[str] = ()) -> tuple[str, str]:
    """(the `curl` config file, the order file) of a comparison of `rows` (`_compared`): the first of `accounts`, whose run it is,
    against each other one and nobody, both ways. At every level of the policy it goes by GET, as `app_access.jq` reads it."""
    rows, askers = list(rows), (NOBODY, *accounts)
    of = lambda ask: [row for row in rows if row["ask"] == ask]
    gone, checks = {row["origin"]: row for row in of("gone")}, {row["by"]: row for row in of("check")}
    places: dict[tuple[str, ...], list[Mapping[str, str]]] = {}
    for row in (*of("own"), *of("below")):
        places.setdefault((row["ask"], row["by"], row["origin"], row["method"], row["place"], _unsent(row, "safe")), []).append(row)
    chosen: list[tuple[int, Mapping[str, str], str]] = []
    left = PROBED_MAX
    for (*_, unsent), held in places.items():
        for row in (held[0], *held[1:][-1:]):           # two of a place: the first and the last
            why = unsent or ("" if left else "over the bound")
            left -= not why
            chosen.append((len(chosen) + 1, row, why))
    sent = [(n, row) for n, row, why in chosen if not why]
    origins = {origin: at for at, origin in enumerate(dict.fromkeys(row["origin"] for _, row, _ in chosen))}
    blocks, asked = list[str](), Counter[str]()

    def add(row: Mapping[str, str], cls: str, n: int, by: str) -> None:
        said = f"\\n{mark} {cls} {n} {askers.index(by)} %{{response_code}} %{{size_download}} %{{exitcode}}\\n"
        blocks.append(_request(row, said, None if by == NOBODY else RW.pod_path(by), agent, headers=headers, body_too=True))

    def ask(row: Mapping[str, str], cls: str, n: int, by: str) -> None:
        add(row, cls, n, by)
        asked[by] += 1
        if by in checks and asked[by] % CANARY_EVERY == 0:
            add(checks[by], "check", 0, by)

    def others(row: Mapping[str, str]) -> tuple[str, ...]:
        by = row["by"]
        return NOBODY, *((by,) if row["ask"] == "below" else accounts[1:] if by == accounts[0] else accounts[:1])
    for origin in dict.fromkeys(row["origin"] for _, row in sent):
        for by in askers if origin in gone else ():
            ask(gone[origin], "gone", origins[origin], by)
    for n, row in sent * 2:
        if row["ask"] == "own":
            ask(row, "own", n, row["by"])
    for n, row in sent:
        for by in others(row):
            ask(row, "asked", n, by)
    for by in (by for by in checks if asked[by] % CANARY_EVERY):
        add(checks[by], "check", 0, by)

    def line(n: int, row: Mapping[str, str], by: str, why: str) -> str:
        owner = row["by"] if row["ask"] == "own" else ""
        return "\t".join(map(SA.field, (
            str(n), str(origins[row["origin"]]), str(askers.index(owner)) if owner else "", str(askers.index(by)) if by in askers else "", why, row["host"],
            row["origin"], row["method"], as_sent(row["path"]), row["query"], row["place"], owner, by))) + "\n"
    absent = [(row["by"], "account not in use") for row in of("out")] or [("", "one account")] * (len(accounts) == 1)
    order = [line(n, row, by, why) for n, row, unsent in chosen for by, why in (
        [("", unsent)] if unsent else
        [*((by, "") for by in others(row)), *(absent if row["ask"] == "own" and row["by"] == accounts[0] else ())])]
    return "next\n".join(blocks), "".join([f"{mark}\n", *order])


def _lines(items: Iterable[str]) -> str:
    return "".join(f"{i}\n" for i in items)


def _clouds() -> set[str]:
    """The domains under which clouds register their customers' names (`content/labels.yaml`)."""
    return {registered(n) for _, row in RK.labels().labels for n in row.names}


def own_domains(names: Iterable[str]) -> list[str]:
    """The domains `names` were registered under, less a cloud's own."""
    clouds = _clouds()
    return [d for d in dict.fromkeys(map(registered, names)) if d not in clouds]


def _zones(items: Iterable[str]) -> str:
    clouds = _clouds()
    return _lines(f"{i}\t{'' if (zone := registered(i)) in clouds else zone}" for i in items)


def _reach(scope: ScopeCheck, policy: Policy, now: datetime) -> str:
    """The file of `{reach}`: where a page may lead the browser (`nets`, `names`) and where not (`deny`, `deny_names`, which stand
    above), the forbidden `paths` by host and when the testing window closes (`until`)."""
    (out, *never), (nets, *names) = scope.followed()
    paths_of: dict[str, list[str]] = {}
    for entry in policy.forbidden:
        host, _, path = entry.partition("/")
        paths_of.setdefault(host, []).append(f"/{path}")
    until = HD.closes(policy.window, policy.blackout, now)
    return json.dumps({"nets": [*map(str, nets)], "names": patterns(*names), "deny": [*map(str, out), *sorted(scope.self_addresses())], "deny_names": patterns(*never),
                       "paths": paths_of, "until": until and until.timestamp()})


def _pod_address(scope: ScopeCheck) -> str:
    """The pod's own address as a URL's host, IPv4 first; "" while the scope check knows none."""
    own = min(scope.self_addresses(), key=lambda a: (":" in a, a), default="")
    return f"[{own}]" if ":" in own else own


@dataclass(frozen=True)
class Plan:
    """What starting a pipeline does. A step runs only once every one before it ended 0, and the job ends with the exit code of the
    first that failed, a `tolerate` step's counting as none. The last look runs after them however they ended."""
    pipeline: Pipeline
    seed: Seed
    out: str
    work: str
    files: dict[str, str]         # pod path -> content
    steps: tuple[str, ...]
    command: str
    rate: int
    built: Built


# A host may begin to refuse a scan that goes on, which finds nothing and does not tell: each host that had answered before is asked once
# more for the page of its best answer, but where a reply the steps kept shows that very page refused. What refuses it goes to `AGAIN`
_LAST_LOOK = """cat {out}/*.json {out}/*.jsonl 2> /dev/null | jq -Rc --rawfile pages {again} --argjson codes [{refusing}] '
  fromjson? | objects | (.url // (.request | objects | .endpoint) // "" | tostring | rtrimstr("/")) as $at
  | (.status_code // (.response | objects | .status_code) // 0) as $code | select(any($codes[]; . == $code)) | $pages / "\\n" | .[] | select(. != "" and rtrimstr("/") == $at)
  | {{url: ., input: ., status_code: $code, failed: false}}' | sort -u > {work}/shown.json
jq -r .url {work}/shown.json | grep -vxFf - {again} > {work}/left-again.txt
test ! -s {work}/left-again.txt || httpx -l {work}/left-again.txt -r {resolvers} -mc {refusing} -fhr -rl {rate} -json -silent -o {work}/asked.json > /dev/null ||
jq -Rc '{{url: ., input: ., status_code: 0, failed: true}}' {work}/left-again.txt > {work}/unlooked.json
cat {work}/shown.json {work}/unlooked.json {work}/asked.json 2> /dev/null | jq -Rc 'fromjson? | objects' > {out}/""" + AGAIN


def logins_asked(built: Built, *, tried: bool = False) -> str:
    """The lines of format `nuclei-default-logins` that name the products each endpoint of `built` is asked for, as `tried` or not."""
    return _lines(compact({"default-logins": names, "endpoint": item, **({"tried": names} if tried else {})})
                  for item, _, names in built.fingerprints)


def _served(built: Built) -> Iterable[str]:
    """A line each endpoint: its services and, as `host=n`, the hosts of those in `rooms`; then each name that no login may be of."""
    for line, places in built.services.items():
        hosts = dict.fromkeys(place.rpartition(":")[0] for place in places)
        yield "\t".join((line, ",".join((*places, *(f"{h}={built.rooms[h]}" for h in hosts if h in built.rooms))), *built.nobody.get(line, ())))


def steps_for(p: Pipeline, scan: ScanPolicy, withheld: Collection[str] = ()) -> list[Step]:
    """The steps of `p` that run under scan policy `scan`, less those that log in as one of `withheld`."""
    rank = {"off": 0, "curated": 1, "permutations": 2}
    return [s for s in p.steps if (s.brute is None or rank[scan.brute_force] >= rank[s.brute])
            and not (s.posts and scan.probe == "off") and s.login not in withheld]


def plan(p: Pipeline, seed: Seed, built: Built, scope: ScopeCheck, policy: Policy, *, root: Path | None = None,
         now: datetime | None = None, orgs: Sequence[str] = (), session: str | None = None) -> Plan:
    """The `Plan` of `p` on `seed`, as the account whose headers the pod file `session` holds (None: nobody); the caller asked
    `gate_refusal`. PipelineError when it would run with no tags, no input (`NoInput`), no organization or an exclusion not known."""
    if not built.items and not p.empty_ok:
        raise NoInput(seed, built, f"{p.name} has no input on {seed.text}: nothing in scope is known there yet "
                                   f"({built.dropped} dropped by the scope check, {built.skipped} skipped as no target); "
                                   "run the stage before it (discovery, then census) first")
    # digits, since a path that ends in letters and digits mixed can read as a secret and be redacted
    run = f"{p.name}-{seed.slug}-{utc_compact(now)}-{secrets.randbelow(10**8):08d}"
    out, work = f"{RECON}/{run}", f"{WORK}/{run}"
    # a pipeline that is not gated on default credentials never runs the default-login templates
    tags = tuple(t for t in policy.tags if t != DEFAULT_LOGIN) if p.gate != "default_credentials" else policy.tags
    excluded = policy.never if p.gate != "default_credentials" else tuple(t for t in policy.excluded if t != DEFAULT_LOGIN)
    # a scan that picks its templates by what an endpoint is (`{groups}`) takes the work's tags as the categories it may run, less
    # `tech`, since httpx names the technologies already
    categories = tuple(t for t in tags if t != "tech") if "groups" in p.uses else tags
    if ("tags" in p.uses and not tags) or ("tag_condition" in p.uses and not categories):
        raise PipelineError(f"{p.name} runs nuclei by tag and this kind of work names none (`nuclei_tags`)")
    rate = policy.rate(p.rate)
    groups: dict[tuple[str, str], list[str]] = {}
    for line, proto, names in built.fingerprints:
        if names:
            groups.setdefault((proto, ",".join(names)), []).append(line)
    here, agent, headers = Path(root or pipelines_dir()), policy.scan.user_agent or "", policy.scan.headers
    requests, order = "", ""
    if p.probes:
        requests, order = requests_file(built.rows, load_probes(here / p.probes), policy.scan.probe, session,
                                        _pod_address(scope), agent, headers)
    elif built.accounts:
        requests, order = comparison_file(built.rows, built.accounts, f"{secrets.randbelow(10**18):018d}", agent, headers)
    # how each of FILES is made, for a step that names it
    made: dict[str, Callable[[], str]] = {
        "input": lambda: _lines(built.items),
        "exclude": lambda: exclude_list(scope, seed),
        "seed_re": lambda: seed_re(seed),
        "exclude_re": lambda: exclude_re(scope),
        "requests": lambda: requests,
        "order": lambda: order,
        "urls": lambda: _lines(built.urls),
        "answering": lambda: _lines(built.answering),
        "zones": lambda: _zones(built.items),
        "fronts": lambda: _fronts(built),
        "again": lambda: _lines(built.again),
        "names": lambda: _lines(built.names),
        "services": lambda: _lines(_served(built)),
        "replies": lambda: _lines(json.dumps([f.id, shape]) for f in families.table().values() for shape in f.reply),
        "asked": lambda: logins_asked(built),
        "reach": lambda: _reach(scope, policy, now or datetime.now(UTC)),
        "groups": lambda: _lines(f"{proto}\t{tag_list}\t{work}/group-{n}.txt" for n, (proto, tag_list) in enumerate(groups)),
        **{v: (here / getattr(p, v)).read_text for v in FIELDS if v in p.uses}}
    files = {f"{work}/{name}": made[v]() for v, name in FILES.items() if v in p.uses or (v == "again" and built.again)}
    files |= {f"{work}/{path.name}": path.read_text() for v, path in PROGRAMS.items() if v in p.uses}
    if "groups" in p.uses:
        files |= {f"{work}/group-{n}.txt": _lines(lines) for n, lines in enumerate(groups.values())}
    if built.withheld:
        files[f"{work}/{WITHHELD}"] = _lines(f"{cause}\t{item}\t{name}" for name, cause in built.withheld.items() for item in built.items)
    values = {"out": out, "work": work, "rate": str(rate), "threads": str(max(1, min(THREADS_MAX, rate // 10))),
              "refusing": ",".join(map(str, RK.refusing())), "dot_name": RK.dot_name(),
              "tags": ",".join(tags),
              "tag_condition": " || ".join(f'contains(tags,"{t}")' for t in categories),
              "exclude_tags": ",".join(excluded), "seed": seed.text,
              "logins": str(min(policy.account_logins, built.of_account or math.inf)), "logins_each": str(built.logins or math.inf),
              "verify": VERIFY_ON if policy.scan.verify_leaks else VERIFY_OFF,
              "crawl_depth": str(policy.scan.crawl_depth), "crawl_seconds": str(policy.scan.crawl_seconds),
              "session": session or "", "leaves": LEAVES, "user_agent": agent, "shown": "\n".join((agent, *headers)),
              "script_args": f"http.useragent={quoted(agent)}", **{v: f"{work}/{name}" for v, name in FILES.items()},
              **{v: f"{work}/{path.name}" for v, path in PROGRAMS.items()}}
    words = {k: shlex.quote(v) for k, v in values.items()}
    words["headers"] = f" -H @{words['session']}" if session else ""
    words["tester"] = "".join(f" -H {shlex.quote(h)}" for h in headers)
    inside = tells_inside(seed, scope, built.items)
    words["resolvers"], words["side"] = resolvers(p, seed, scope, inside), "inside" if inside else "outside"
    rendered: list[str] = []
    for s in steps_for(p, policy.scan, built.withheld):
        if "org" in s.uses and not orgs:
            raise PipelineError(f"{p.name} reads the GitHub organizations of the rules of engagement and "
                                "`roe.sources.github_orgs` lists none")
        for org in orgs if "org" in s.uses else (None,):
            given = words if org is None else {**words, "org": shlex.quote(org)}
            rendered.append(string.Formatter().vformat(s.run, (), given) + (" || true" if s.tolerate else ""))
    steps = tuple(rendered)
    command = (f"mkdir -p {words['out']} {words['work']} &&\n" + " &&\n".join(f"{{ {s}\n}}" for s in steps)
               if steps else "")
    if built.again:
        command = f"( {command}\n)\ncode=$?\n{{ {_LAST_LOOK.format_map(words)}\n}}\nexit $code"
    return Plan(p, seed, out, work, files, steps, command, rate, built)


def run_dirs(out: str | None) -> tuple[str, ...]:
    """The output and work directory of the run whose output directory is `out`; none for a run that has none."""
    return () if out is None else (out, f"{WORK}/{out.rpartition('/')[2]}")


def listing(policy: Policy, recon: bool, pipelines: Mapping[str, Pipeline] | None = None,
            unavailable: Callable[[Pipeline], str | None] | None = None) -> str:
    """One line per pipeline for a session to choose from, with whether it is refused here and why `unavailable` says it cannot
    run now."""
    rows = []
    for p in (pipelines if pipelines is not None else load_pipelines()).values():
        why = never_runs(p, policy) or ("" if gate_refusal(p, policy, recon) is None else "refused here")
        gate = ("" if p.gate == "none" else f" gate={p.gate}") + (f" ({why})" if why else "")
        down = unavailable(p) if unavailable is not None else None
        rate = f"{p.rate} {policy.rate(p.rate)}" if p.steps else ""
        runs = ", ".join(x for x in (f"harness {p.fetcher}" if p.fetcher else "", rate) if x)
        gate += f" after {', '.join(p.after)}" if p.after else ""
        rows.append(f"- {p.name} [{p.stage}, {p.range}, input {p.input}, {runs}{gate}]"
                    + (f" UNAVAILABLE: {down}." if down else "") + f" {p.description.strip()}")
    return "\n".join(rows)
