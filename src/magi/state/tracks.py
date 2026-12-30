"""A row's child rows, the catalogue of audit surfaces, and which handlers may work on one host at once.
docs/architecture/tracks.md tells what a host's lead rows and a repository's surfaces are for.

A child row is a coverage row `<parent>#<slug>` that carries `track`, the slug. The hosts that a range or a wildcard was
split into name it as their `parent` too and are no child rows. `ROW_KINDS` holds what the children of each kind of row
are and what they leave their parent. The kind is read from the scope, a child row's from its slug: a repository keeps
its surfaces though its entry left the scope.

The state and the verdict of a row with children are computed from its parts whenever they are read, never stored."""
from __future__ import annotations

import re
from collections.abc import Callable, Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Final

from magi.addresses import host_of as host_named

from . import lifecycle as LC
from .frozen import rows_by
from .text import one_line

SEP = "#"
SLUG_RE = re.compile(r"[a-z][a-z0-9]*(?:-[a-z0-9]+)*")     # lower-case words joined by dashes
SLUG_MAX = 48
LEAD_RE = re.compile(r"f-\d{3,}")      # a lead row's slug: its lead's id (`F-NNN`) in lower case
SURFACE_STOP = "every code path of this surface audited"
AUDIT_SKILLS = ("code-audit-methodology",)
LANGUAGE_SKILL = "code-audit-languages"    # the skill of the audit's language references
PRECONDITION = "precondition"          # the first word of a precondition's audit surface slug
MODULE = "module"                      # the first word of a business module's audit surface slug
MODULE_REFS = ("authz-mechanism-mapping", "business-logic-invariants")    # what a module surface's stage is given
INVENTORY: Final = "inventory"         # the origin of a row that a promotion from the inventory made


@dataclass(frozen=True)
class Track:
    slug: str
    families: tuple[str, ...]      # skill names
    objective: str                 # `{item}`: the track row, `{host}`: its host row
    stop: str
    refs: tuple[str, ...] = ()     # the stage's references: `<skill>/<name>`, or a bare name of its first family


C_CPP = f"{LANGUAGE_SKILL}/lang-c-cpp"      # the memory-safety surfaces' language reference


def _surface(slug: str, objective: str, *refs: str) -> Track:
    return Track(slug, AUDIT_SKILLS, objective, SURFACE_STOP, refs)


SURFACES: dict[str, Track] = {t.slug: t for t in (
    _surface("http-request-parsing", "Audit {host}'s HTTP request parsing: the code that parses request lines, "
             "headers, bodies, multipart and chunked encodings from a remote client, and the limits it enforces.",
             "entrypoints-async-operational", C_CPP, "taint-triage", "resource-exhaustion"),
    _surface("rpc-deserializer", "Audit {host}'s RPC and message decoders: the code that decodes remote frames "
             "(gRPC/protobuf, Thrift, JSON-RPC, a custom binary protocol) and how their fields reach the handlers.",
             "entrypoints-rpc-realtime", C_CPP),
    _surface("auth-session", "Audit {host}'s authentication and sessions: login, credential and token checks, "
             "session creation, binding and expiry, and every path that skips them.",
             "authz-mechanism-mapping", "session-csrf-review"),
    _surface("file-acl", "Audit {host}'s file and object access control: the checks that decide which caller may "
             "read, write or list a stored file or object, and the paths around them.",
             "authz-mechanism-mapping", "upload-pipelines"),
    _surface("sparql-injection", "Audit {host}'s SPARQL and graph queries: every query built from remote input "
             "and the escaping or binding it gets.",
             "taint-triage", "framework-modeling"),
    _surface("sql-injection-sinks", "Audit {host}'s SQL sinks: every query, raw ORM call or stored-procedure call "
             "built from remote input, and the parameterisation it gets.",
             "taint-triage", "framework-modeling"),
    _surface("xml-parser", "Audit {host}'s XML parsing: every parser fed a remote document and its entity, DTD, "
             "XInclude and resolver settings.",
             "taint-triage"),
    _surface("deserialization", "Audit {host}'s object deserialisation: native, YAML, pickle-like or polymorphic "
             "JSON decoders fed remote input, and the types they may instantiate.",
             "taint-triage", "framework-modeling"),
    _surface("crypto", "Audit {host}'s cryptography: key and nonce handling, algorithm and mode choices, signature "
             "and MAC verification, randomness and constant-time comparison.",
             "crypto-token-validation", "dynamic-verification"),
    _surface("memory-safety-remote-input", "Audit {host}'s memory safety on remote input: bounds, lengths, integer "
             "arithmetic and lifetimes in the native code that parses or copies what a remote peer sends.",
             C_CPP, "dynamic-verification"),
    _surface("path-handling", "Audit {host}'s path handling: every file-system path built from remote input "
             "(traversal, symbolic links, archive extraction, canonicalisation).",
             "taint-triage", "dynamic-verification", "upload-pipelines"),
    _surface("ssrf-redirect", "Audit {host}'s outbound requests and redirects: every URL or host the server fetches "
             "or redirects to under remote control, and the allow-lists that guard them.",
             "taint-triage", "dynamic-verification"),
    _surface("config-disclosure", "Audit {host}'s configuration and disclosure: insecure defaults, debug and admin "
             "endpoints, error output, and the secrets or internals a remote caller can read.",
             "framework-modeling", "secrets-history", "error-handling-logging"),
    _surface("privilege-escalation", "Audit {host}'s privilege boundaries: role and permission checks, tenant "
             "separation, and the operations that let a lower-privileged caller act as a higher one.",
             "authz-mechanism-mapping"),
    _surface("ci-configuration", "Audit {host}'s CI/CD configuration: workflow and pipeline definitions, the events "
             "and inputs they trust, the secrets and tokens they reach, runner and deployment trust, and the "
             "infrastructure as code they apply.",
             "cicd-methodology/github-actions", "cicd-methodology/gitlab-azdo", "cicd-methodology/gitops-iac",
             "cicd-methodology/scm-secret-scanning-build-context"),
    _surface("smart-contracts", "Audit {host}'s smart contracts: access control and upgrade paths, reentrancy and "
             "oracle use, signature and transaction handling, each finding checked on a local chain.",
             "web3-methodology/evm-access-upgrade", "web3-methodology/logic-reentrancy-oracle",
             "web3-methodology/signatures-transactions", "web3-methodology/local-validation"),
    _surface("agent-skill-packages", "Audit {host}'s agent skill packages: what each package's code and metadata let "
             "an agent do, the isolation between skills, and where what they install comes from.",
             "llm-testing-agent-skills/malicious-supplychain", "llm-testing-agent-skills/metadata-isolation",
             "llm-testing-agent-skills/provenance-verification"),
    _surface("ml-supply-chain", "Audit {host}'s ML supply chain: the model and dataset loading that deserialises "
             "files it does not control, the dependencies and CI that build it, and the notebooks and pipelines that "
             "run its models.",
             "llm-testing-supply-chain/deserialization", "llm-testing-supply-chain/dependency-cicd",
             "llm-testing-supply-chain/notebook-pipeline-trust"),
)}

# The language reference of `LANGUAGE_SKILL` for each name a map component may give its language, in lower case. A
# language with no entry has none.
LANGUAGE_REFS: dict[str, str] = {name: ref for ref, names in (
    ("classic-asp-vbscript", ("asp", "classic asp", "vbscript")),
    ("lang-c-cpp", ("c", "c++", "cpp", "objective-c")),
    ("lang-dotnet", ("c#", "csharp", ".net", "dotnet", "vb.net", "f#")),
    ("lang-go", ("go", "golang")),
    ("lang-java-jvm", ("java", "kotlin", "scala", "groovy")),
    ("lang-node-ts", ("javascript", "typescript", "js", "ts", "node", "nodejs")),
    ("lang-php", ("php",)),
    ("lang-python", ("python", "py")),
    ("lang-ruby", ("ruby", "rb")),
    ("lang-rust", ("rust",)),
) for name in names}


def audit_refs(slug: str | None, languages: Iterable[str]) -> tuple[str, ...]:
    """The references each stage of a repository row is given: its surface's own, then those of its languages. All are
    `<skill>/<name>`, since the stage may run another skill."""
    t = track_of(slug)
    own = (r if "/" in r else f"{AUDIT_SKILLS[0]}/{r}" for r in (t.refs if t else ()))
    langs = (f"{LANGUAGE_SKILL}/{LANGUAGE_REFS[n]}" for n in languages if n in LANGUAGE_REFS)
    return tuple(dict.fromkeys((*own, *langs)))


# ---------------------------------------------------------------- keys

def is_slug(slug: str) -> bool:
    return len(slug) <= SLUG_MAX and SLUG_RE.fullmatch(slug) is not None


def is_surface(slug: str | None) -> bool:
    """Whether `slug` names an audit surface: one of `SURFACES`, a module's or a free hypothesis, never a lead's row."""
    return slug is not None and is_slug(slug) and not is_lead_slug(slug)


def lead_slug(fid: str) -> str:
    return fid.lower()


def is_lead_slug(slug: str) -> bool:
    return LEAD_RE.fullmatch(slug) is not None


def lead_id(slug: str) -> str:
    return slug.upper()


# The kinds of row a session works on: a live row is on a target that the pod reaches, a repository's on code in it.
LIVE, REPOSITORY = "live", "repository"
SURFACES_MAX = 48     # the audit surfaces one repository may hold


@dataclass(frozen=True)
class RowKind:
    """What the child rows of a row of this kind are, and what they leave their parent."""
    name: str
    child: Callable[[str], bool]   # whether a child row may go by this slug
    takes: str                     # those slugs, as a refusal names them
    container: bool                # a parent with children takes no work: it is stored `deferred`, its state is
                                   # its children's, and it gains none while its own handler runs
    host_cap: bool                 # its rows' sessions count against `control.max_handlers_per_host`
    bounded: bool                  # it holds `SURFACES_MAX` children at most
    leads_home: bool               # a lead that any row of it records is the parent row's, and names no class


ROW_KINDS: Final[Mapping[str, RowKind]] = {
    LIVE: RowKind(LIVE, is_lead_slug, "a host's child rows are its leads', each named by its lead's id",
                  container=False, host_cap=True, bounded=False, leads_home=True),
    REPOSITORY: RowKind(REPOSITORY, is_surface, "a repo row's audit surfaces: a catalogue one or a free hypothesis slug "
                        "of lower-case words and dashes",
                        container=True, host_cap=False, bounded=True, leads_home=False),
}


def track_key(host_si: str, slug: str) -> str:
    return f"{host_si}{SEP}{slug}"


def split(si: str) -> tuple[str, str | None]:
    """(host scope item, track slug) of a track key; (si, None) for any other scope item."""
    host, sep, slug = si.rpartition(SEP)
    if sep and host and is_slug(slug):
        return host, slug
    return si, None


def host_of(si: str) -> str:
    """The parent row of a track, any other scope item itself."""
    return split(si)[0]


def hostkey(value: str) -> str:
    """The host that a scope item, a track key, a URL, `user@host` or `host:port` names, in the one spelling hosts
    compare by; "" for none."""
    return host_named(value) or ""


# ---------------------------------------------------------------- catalogue

def track_of(slug: str | None) -> Track | None:
    """The audit surface a slug names: a catalogue entry, a business module or a free hypothesis; None for no surface's
    slug."""
    if not slug:
        return None
    t = SURFACES.get(slug)
    if t is None and is_module(slug):
        t = _surface(slug, f"Audit {{host}}'s business module `{slug[len(MODULE) + 1:]}` end to end: each of its "
                     "entry points, the authorization it enforces before it reads or writes, and the state its "
                     "writes change.", *MODULE_REFS)
    elif t is None and is_surface(slug):
        t = _surface(slug, f"Audit {{host}} for the hypothesis `{slug}`.")
    return t


def is_repo(st: Mapping, si: str) -> bool:
    """Whether `si` is a scope.in `repo` entry."""
    return any(x["section"] == "in" and x["kind"] == "repo" for x in rows_by(st.get("scope") or [], "value", si))


def row_kind(st: Mapping, si: str) -> str:
    """`REPOSITORY` for a repo row and its audit surfaces, `LIVE` for any other, a target whose source code is in scope
    too. The whole name is asked first: a repo's own may hold a `#`."""
    return REPOSITORY if is_repo(st, si) or is_repo(st, host_of(si)) else LIVE


def child_kind(slug: str) -> RowKind:
    """The kind of the parent whose child row goes by `slug`, whether or not the parent's entry is still in scope."""
    return ROW_KINDS[LIVE if is_lead_slug(slug) else REPOSITORY]


def kind_of(st: Mapping, si: str) -> RowKind:
    """The kind of row `si`; a child row's is its parent's."""
    slug = split(si)[1]
    return ROW_KINDS[row_kind(st, si)] if slug is None else child_kind(slug)


def code_of(st: Mapping, si: str) -> str | None:
    """The scope.in repo with the source code of row `si`'s host: the `code` of the row's own entry, or, for a row that
    no entry is written as, of the first entry for the same host."""
    host, scope = host_of(si), st.get("scope") or []
    own = [x for x in rows_by(scope, "value", host) if x["section"] == "in"]
    return next((x["code"] for x in own or scope if x["section"] == "in" and x.get("code")
                 and (own or hostkey(x["value"]) == hostkey(host))), None)


def finding_host(st: Mapping, si: str) -> str:
    """The host on which findings of row `si` share a root cause: the repo of its source code when it has one, so that a
    live reproduction of an audited flaw is an instance of that finding (ADR-0016)."""
    return code_of(st, si) or handler_host(st, si)


def repository(st: Mapping, si: str) -> str | None:
    """The scope.in repo with the code that a finding on row `si` speaks of; None when its host has no code in scope."""
    host = finding_host(st, si)
    return host if is_repo(st, host) else None


def takes(st: Mapping, si: str, slug: str) -> bool:
    """Whether a child row of row `si` may go by `slug`."""
    return kind_of(st, si).child(slug)


def room(st: Mapping, si: str) -> int | None:
    """How many more child rows row `si` may take; None for no limit."""
    return max(0, SURFACES_MAX - len(track_rows(st, si))) if kind_of(st, si).bounded else None


def name_refusal(st: Mapping, row: Mapping) -> str:
    """Why the planner or the operator may not open a surface on coverage row `row`, '' when they may: only a
    repository's row takes one."""
    if is_track(row) or LC.decomposed(row):
        return "a part of a target, or one split into its hosts, has no audit surfaces of its own"
    if not is_repo(st, row["scope_item"]):
        return "a host has no audit surfaces: set its next stage for work of another class"
    return ""


def families(slug: str, skill_names: Collection[str]) -> list[str]:
    """The skills of a track that are among `skill_names`."""
    t = track_of(slug)
    return [f for f in t.families if f in skill_names] if t is not None else []


# who gave a surface's reason, by the actor of its `coverage.tracks`: the census records as the coordinator
_GIVERS = {"coordinator": "The gate census's reason", "planner": "The planner's reason",
           "operator": "The operator's reason"}


def objective(slug: str, item: str, why: str | None = None, by: str | None = None) -> tuple[str, str]:
    """(objective, stop condition) of the first stage of track row `item`. An audit surface's objective carries the
    reason it was opened for (`why`), recorded by the actor `by`."""
    host = host_of(item)
    t = track_of(slug)
    if t is None:
        return f"Work the {item} track of {host}.", SURFACE_STOP
    giver = _GIVERS.get(by or "", "The reason recorded")
    reason = f" {giver} for this surface: {why}" if why and is_surface(slug) else ""
    return t.objective.format(item=item, host=host) + one_line(reason), t.stop


# ---------------------------------------------------------------- what serves the web, and what speaks TLS

# A service says web by any of these words, a product only by a server's: "Microsoft Windows RPC over HTTP" is none.
# The ports count while no product is named.
_WEB_SERVERS = frozenset({"nginx", "apache", "httpd", "iis", "lighttpd", "tomcat", "jetty", "caddy", "gunicorn", "uvicorn",
                          "werkzeug", "express", "kestrel"})
_WEB_WORDS = _WEB_SERVERS | {"http", "https", "www", "webcache"}
_WEB_PORTS = frozenset({80, 81, 443, 444, 591, 3000, 5000, 8000, 8001, 8008, 8080, 8081, 8088, 8443, 8444, 8888, 9000,
                        9090, 9443})
# the ports that speak TLS from the first byte, and the words by which a service or a product says that it does
_TLS_PORTS = frozenset({443, 465, 563, 636, 853, 989, 990, 992, 993, 995, 2376, 3269, 5061, 5986, 6697, 8443, 8883, 9443})
_TLS_WORDS = ("ssl", "tls", "https", "imaps", "pop3s", "smtps", "ldaps")


def _tokens(text: str | None) -> frozenset[str]:
    """The words of a service or a product. `http-rpc` stays one word: RPC carried in HTTP (port 593) is no web."""
    return frozenset(re.split(r"[/ ]|-(?!rpc)", (text or "").strip().lower()))


def _tcp(port: Mapping) -> bool:
    return (port.get("proto") or "tcp") == "tcp"


def is_web(port: Mapping) -> bool:
    """Whether a mapped port serves the web. A web port with no product counts under any service name, since that is
    often a guess from the number. UDP never does: what serves HTTP/3 serves its site over TCP too."""
    return _tcp(port) and bool(_tokens(port.get("service")) & _WEB_WORDS or _tokens(port.get("product")) & _WEB_SERVERS
                or (not port.get("product") and port.get("port") in _WEB_PORTS))


def is_tls(port: Mapping) -> bool:
    """Whether a mapped TCP port speaks TLS. A TLS port counts under any service name, which seldom says that TLS wraps
    it."""
    named = f"{port.get('service') or ''} {port.get('product') or ''}".lower()
    return _tcp(port) and (port.get("port") in _TLS_PORTS or any(w in named for w in _TLS_WORDS))


# ---------------------------------------------------------------- rows

def is_track(row: Mapping) -> bool:
    """Whether `row` is a child row. A host split from a range has a `parent` and is none."""
    return bool(row.get("track"))


def coverage_row(st: Mapping, si: str) -> dict | None:
    return next(iter(rows_by(st["coverage"], "scope_item", si)), None)


def from_inventory(row: Mapping) -> bool:
    """Whether a promotion from the inventory made `row`. A row with no origin was declared, placed or split from its
    container."""
    return row.get("origin") == INVENTORY


def track_rows(st: Mapping, host_si: str) -> list[dict]:
    """The child rows of `host_si`, in creation order."""
    return [r for r in rows_by(st["coverage"], "parent", host_si) if is_track(r)]


def lead_row(st: Mapping, host_si: str, fid: str) -> dict | None:
    """The row of lead `fid` of host `host_si`, done or not."""
    row = coverage_row(st, track_key(host_si, lead_slug(fid)))
    return row if row is not None and is_track(row) else None


def hostless(st: Mapping, si: str) -> bool:
    """Whether `si` is a picked host's row: a lead's whose host has no row, worked by a scout alone. Once the host has a
    row, it is a lead's row like any other."""
    host, slug = split(si)
    return slug is not None and is_lead_slug(slug) and coverage_row(st, host) is None


def awaits_scout(st: Mapping, si: str) -> bool:
    """Whether `si` is a picked host's row that is open: its scout runs or is still to come."""
    return hostless(st, si) and not LC.done(coverage_row(st, si) or {})


def host_rows(st: Mapping, host_si: str) -> list[dict]:
    return [*rows_by(st["coverage"], "scope_item", host_si), *track_rows(st, host_si)]


def containers(st: Mapping) -> set[str]:
    """The rows that take no work of their own, since their children hold it."""
    return {r["parent"] for r in st["coverage"] if is_track(r) and child_kind(r["track"]).container}


def is_container(st: Mapping, si: str) -> bool:
    return any(child_kind(r["track"]).container for r in track_rows(st, si))


def members(st: Mapping, si: str) -> list[dict]:
    """The rows that the work of row `si` is on: a container's children, else the row itself and its children."""
    return track_rows(st, si) if is_container(st, si) else host_rows(st, si)


def session_rows(st: Mapping, si: str) -> list[str]:
    """The rows whose sessions a command that names row `si` is for: a container's children, since it runs none itself.
    What is recorded on a row reaches the sessions of its child rows without this (`state/inbox.py`)."""
    return [r["scope_item"] for r in track_rows(st, si)] if is_container(st, si) else [si]


def works_host(row: Mapping) -> bool:
    """Whether `row` holds the steps about its host: every row but a lead's."""
    return not is_track(row) or child_kind(row["track"]).container


def parts(st: Mapping) -> dict[str, list[dict]]:
    """Each row with child rows -> its `members`, in one walk of the coverage."""
    own: dict[str, dict] = {}
    kids: dict[str, list[dict]] = {}
    for r in st["coverage"]:
        if not is_track(r):
            own[r["scope_item"]] = r
        elif r.get("parent"):
            kids.setdefault(r["parent"], []).append(r)
    return {p: ks if p not in own or child_kind(ks[0]["track"]).container else [own[p], *ks] for p, ks in kids.items()}


def surface_event(row: str, slug: str, reason: str, refs: Sequence[str] = (),
                  landing: Mapping | None = None) -> dict[str, Any]:
    """The event that opens audit surface `slug` on repository row `row`. `landing`, the repository's newest
    `coverage.scouted`, has the facets that a module's surface opens with. Admission refuses what may not open."""
    ev: dict[str, Any] = {"kind": "coverage.tracks", "scope_item": row, "tracks": [slug], "added": {slug: reason}}
    if facets := ((landing or {}).get("facets") or {}).get(slug):
        ev["facets"] = {slug: list(facets)}
    if refs:
        ev["refs"] = {slug: list(refs)}
    return ev


_VERDICT_ORDER = ("not_reached", "exhausted_budget", "exhausted_transient", "clean")      # the least conclusive first


def rollup(st: Mapping, rows: Sequence[Mapping]) -> dict:
    """What the parts of one row come to. One finding makes the verdict `finding`, at once; any other verdict waits
    until every part is done and is then the least conclusive of theirs."""
    held = any(LC.row_held(st, r) for r in rows)
    closed = [r for r in rows if LC.done(r)]
    verdicts = {r.get("verdict") or "not_reached" for r in rows}
    done = bool(rows) and len(closed) == len(rows)
    if "finding" in verdicts:
        verdict = "finding"
    elif done:
        verdict = next((v for v in _VERDICT_ORDER if v in verdicts), "not_reached")
    else:
        verdict = "not_reached"
    if done:
        state = LC.COVERED
    elif any(LC.state(r) != LC.UNTOUCHED for r in rows):
        state = LC.IN_PROGRESS
    else:
        state = LC.UNTOUCHED
    return {"state": state, "verdict": verdict, "held": held, "rows": len(rows), "closed": len(closed)}


def with_rollup(st: Mapping) -> list[dict]:
    """Every coverage row, one with child rows carrying the state and verdict of its rollup."""
    of = parts(st)
    out = []
    for r in st["coverage"]:
        if rows := of.get(r["scope_item"]):
            ru = rollup(st, rows)
            r = {**r, "state": ru["state"], "verdict": ru["verdict"]}
        out.append(r)
    return out


def units(st: Mapping) -> list[dict]:
    """The targets: the coverage rows with their rollups, child rows left out."""
    return [r for r in with_rollup(st) if not is_track(r)]


def tally(rows: Iterable[Mapping]) -> dict[str, int]:
    """How many of `rows`, which carry their rollups, are in each state, child rows left out."""
    out = dict.fromkeys(LC.STATES, 0)
    for r in rows:
        if not is_track(r):
            out[LC.state(r)] = out.get(LC.state(r), 0) + 1
    return out


def reported(st: Mapping) -> list[dict]:
    """The coverage rows that the report counts: a container's children in its place, and a host with its rollup in
    place of its lead rows."""
    boxes = containers(st)
    return [r for r in with_rollup(st) if r["scope_item"] not in boxes and (not is_track(r) or r["parent"] in boxes)]


# ---------------------------------------------------------------- concurrency on one host

def handler_host(st: Mapping, si: str) -> str:
    """The host that a handler on row `si` is on for the per-host rules. A repository is one of its own: two on one git
    server are two."""
    return host_of(si) if row_kind(st, si) == REPOSITORY else hostkey(si)


def active(st: Mapping) -> list[str]:
    return [h["scope_item"] for h in rows_by(st["handlers"], "status", "active")]


def session_runs(st: Mapping, si: str) -> bool:
    return si in active(st)


def live_by_host(st: Mapping, extra: Iterable[str] = ()) -> dict[str, list[str]]:
    """`handler_host` -> the scope items with a live handler on it. `extra`: sessions started whose spawn is not
    recorded yet."""
    out: dict[str, list[str]] = {}
    for si in dict.fromkeys((*active(st), *extra)):
        out.setdefault(handler_host(st, si), []).append(si)
    return out


def admits(st: Mapping, live: Mapping[str, Sequence[str]], si: str) -> str | None:
    """Why one more handler on `si` would break the per-host cap beside those of `live` (`live_by_host`). A repository
    is no real host, so only the cap of the whole run bounds its surfaces."""
    others = [x for x in live.get(handler_host(st, si), ()) if x != si]
    cap = st["control"]["max_handlers_per_host"]
    return f"host at max_handlers_per_host={cap}" if len(others) >= cap and kind_of(st, si).host_cap else None


def is_precondition(slug: str | None) -> bool:
    """Whether `slug` is a precondition's audit surface, which is worked after every other."""
    return slug is not None and (slug == PRECONDITION or slug.startswith(PRECONDITION + "-"))


def module_slug(module: str) -> str:
    """The audit surface of business module `module`, a directory or a route prefix: `module-` and the last of its words
    that fit, `module-root` for a name with none. Two modules that give one slug share the surface."""
    words: list[str] = []
    for word in reversed(re.findall(r"[a-z0-9]+", module.lower())):
        if len(MODULE) + sum(len(w) + 1 for w in words) + 1 + len(word) > SLUG_MAX:
            break
        words.insert(0, word)
    return "-".join([MODULE, *(words or ["root"])])


def is_module(slug: str | None) -> bool:
    return slug is not None and slug.startswith(MODULE + "-") and is_surface(slug)


def core_placed(st: Mapping, si: str) -> bool:
    """Whether every surface of repo row `si` but the preconditions' was started or closed: only then may a precondition
    take one."""
    return all(LC.state(r) != LC.UNTOUCHED for r in track_rows(st, si) if not is_precondition(r.get("track")))
