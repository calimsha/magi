"""The `url-list` artifact kind (ADR-0033): URLs one per line, as `gau`, `waybackurls` and `katana -silent` write
them. Of the URLs of a host in scope the ledger keeps those with at least one of `_REASONS`, as facts of the host, and
beside them a count of the rest. A name in scope that the inventory lacks becomes an asset of it, never a target.

An archive shows that a URL existed once, not that it answers. So the confidence is low and no port is recorded.

Of a query value that looks like a secret, only the parameter it stands under is recorded: the value stays in the
artifact. On a secret-gated engagement a URL that the detector still flags is dropped and counted, never its host."""
from __future__ import annotations

import heapq
import re
from urllib.parse import unquote, unquote_plus, urlsplit

from magi.addresses import address_key, host_matches, host_of
from magi.engagement.artifacts import Artifact
from magi.engagement.endpoints import SECRET
from magi.redaction import looks_like_secret
from magi.state import facts as FT
from magi.state import inventory as IV
from magi.state import models as M

from . import web as W
from .artifacts import Context, Entry, Kind, Page, Query, Selection, matcher

RULES_VERSION = 1       # a change of what `select` returns bumps it
HOST_CAP = 50           # the URLs kept of one host
JS_CAP = 10             # of them, those kept as a script alone
NAMES_CAP = 5000        # the names one selection offers the inventory
URL_MAX = 2000          # the characters of a line; a longer one is read as no URL
SNIFF_SHARE = 0.9       # the lines of a sniffed head that are a URL, at least
REDACTED = "REDACTED"
METHOD = "archive"
SOURCE = "archive"
# best first: a host over its cap lets go of the worst
_REASONS = ("sensitive-extension", "token-in-query", "api-doc", "admin-debug", "interesting-parameter", "api-surface",
            "js-file")
_SENSITIVE = re.compile(r"\.(?:env|bak|old|sql|zip|tar|tgz|gz|7z|rar|log|conf|config|ini|ya?ml|swp|pem|key|kdbx)\Z")
_API_DOC = re.compile(r"swagger|openapi|api-docs|graphql|graphiql|wsdl|\.asmx(?:/|\Z)")
_API_SURFACE = re.compile(r"/api/v\d+(?:/|\Z)")
# alone or before a `.`: `phpinfo.php` counts and `admin-ajax.php` does not
_ADMIN = re.compile(r"(?:\A|/)(?:admin|manager|console|debug|phpinfo|actuator|server-status)(?:[/.]|\Z)")
_PARAMETERS = frozenset({"redirect", "url", "next", "return", "file", "path", "template", "callback", "dest", "uri",
                         "page", "include", "load", "doc"})
_URL_LINE = re.compile(r"https?://[^\s/?#]+\S*\Z", re.IGNORECASE)


def sniff(head: bytes) -> bool:
    lines = head.decode("utf-8", "replace").lstrip("\ufeff").split("\n")
    if len(lines) > 1 and lines[-1]:              # the last line is cut: it is no evidence
        lines = lines[:-1]
    held = [s for line in lines if (s := line.strip())]
    return bool(held) and sum(_URL_LINE.match(s) is not None for s in held) >= SNIFF_SHARE * len(held)


class _Item:
    """One kept URL, sorted by the rank of its best reason and then by its line."""
    __slots__ = ("key", "line", "reasons", "what")

    def __init__(self, what: str, rank: int, line: int, reasons: tuple[str, ...]):
        self.what, self.key, self.line, self.reasons = what, (rank, line), line, reasons

    def __lt__(self, other: _Item) -> bool:      # heapq is a min-heap: the worst item is the smallest, so it is popped
        return self.key > other.key


class _Host:
    """What the artifact holds of one host in scope: `seen` URLs, the best `kept` in a heap, `js` of these for `js-file`
    alone."""
    __slots__ = ("js", "kept", "seen", "whats")

    def __init__(self) -> None:
        self.seen, self.kept, self.whats, self.js = 0, [], set(), 0

    def keep(self, item: _Item) -> None:
        js_only = item.reasons == ("js-file",)
        if item.what in self.whats or (js_only and self.js >= JS_CAP):
            return
        heapq.heappush(self.kept, item)
        self.whats.add(item.what)
        self.js += js_only
        if len(self.kept) > HOST_CAP:
            worst = heapq.heappop(self.kept)
            self.whats.discard(worst.what)
            self.js -= worst.reasons == ("js-file",)


def _reasons(path: str, names: set[str], flagged: bool) -> tuple[str, ...]:
    """The reasons to keep a URL, best first. `path` and the parameter `names` are in lower case."""
    last = path.rsplit("/", 1)[-1]
    found = {
        "sensitive-extension": bool(_SENSITIVE.search(last)) or last == ".env" or last.startswith(".env.")
        or last == ".ds_store" or "/.git/" in path + "/" or "/.svn/" in path + "/",
        "token-in-query": flagged, "api-doc": _API_DOC.search(path) is not None,
        "admin-debug": _ADMIN.search(path) is not None, "interesting-parameter": not names.isdisjoint(_PARAMETERS),
        "api-surface": _API_SURFACE.search(path) is not None, "js-file": last.endswith((".js", ".mjs"))}
    return tuple(r for r in _REASONS if found[r])


def _url(line: str, gated: bool) -> tuple[str, str, tuple[str, ...]] | None:
    """(map host, the fact's `what`, its reasons) of the URL on `line`, None where it holds none or a security.txt. The
    `what` has no userinfo, no fragment, no query value that looks like a secret and, if `gated`, no such path part."""
    s = line.strip()
    if not s or len(s) > URL_MAX:
        return None
    try:
        u = urlsplit(s)
        _port = u.port              # raises for a port that is none
    except ValueError:
        return None
    if u.scheme.lower() not in W.SCHEMES or (named := host_of(u.netloc)) is None:
        return None
    try:
        host = W.map_host(named)
    except ValueError:
        return None
    path = u.path or "/"
    if path.lower().endswith("/.well-known/security.txt"):
        return None
    pairs, names, flagged = [], set(), False
    for part in u.query.split("&") if u.query else ():
        name, eq, value = part.partition("=")
        names.add(unquote_plus(name).lower())
        if eq and looks_like_secret(unquote_plus(value)) is not None:
            flagged, value = True, REDACTED
        pairs.append(f"{name}{eq}{value}")
    shown = "/".join(SECRET if gated and looks_like_secret(unquote(seg)) else seg for seg in path.split("/"))
    netloc = u.netloc.rpartition("@")[2]
    url = f"{u.scheme.lower()}://{netloc}{shown}" + (f"?{'&'.join(pairs)}" if u.query else "")
    return host, W.what_text(url), _reasons(unquote(path).lower(), names, flagged)


def select(artifact: Artifact, ctx: Context) -> Selection:
    hosts: dict[str, _Host] = {}
    scope: dict[str, bool] = {}
    names: dict[str, int] = {}                  # an in-scope name -> the first line it is seen on
    out = Selection()
    held = 0
    out_of_scope: dict[str, int] = {}           # a host the scope refuses -> its URLs
    secretish: dict[str, int] = {}              # a host -> its URLs whose text the secret gate would refuse
    for n, line in artifact.lines():
        if (got := _url(line, ctx.gated)) is None:
            continue
        host, what, reasons = got
        held += 1
        if host not in scope:
            scope[host] = ctx.in_scope(host)
        if not scope[host]:
            out_of_scope[host] = out_of_scope.get(host, 0) + 1
            continue
        h = hosts.setdefault(host, _Host())
        h.seen += 1
        if address_key(host) is None and len(names) < NAMES_CAP:
            names.setdefault(host, n)
        if not reasons:
            continue
        if ctx.gated and looks_like_secret(what) is not None:
            secretish[host] = secretish.get(host, 0) + 1
            continue
        h.keep(_Item(what, _REASONS.index(reasons[0]), n, reasons))
    out.count = held
    out.events = [_host_event(ctx, host, h) for host, h in sorted(hosts.items()) if h.kept]
    out.events += _name_events(ctx, names)
    out.covers = sorted({ctx.cover_of(host) for host in hosts})[:M.ARTIFACT_COVERS_MAX]
    for why, per_host in (("out-of-scope host", out_of_scope), ("secret-looking url", secretish)):
        if per_host:
            out.dropped.append((why, ", ".join(sorted(per_host)[:5]), sum(per_host.values())))
    return out


def _host_event(ctx: Context, host: str, h: _Host) -> dict:
    kept = sorted(h.kept, key=lambda i: i.key)
    facts: list[str | M.FactSpec] = [M.FactSpec(what=i.what, value="archived " + ", ".join(i.reasons), method=METHOD,
                        pointer=M.ArtifactPointer(artifact=ctx.artifact, at=f"line {i.line}")) for i in kept]
    facts.append(M.FactSpec(what=FT.key("archived urls"), value=f"{h.seen} in the artifact, {len(kept)} kept, "
                                                        f"{h.seen - len(kept)} not kept", method=METHOD,
                            pointer=M.ArtifactPointer(artifact=ctx.artifact, at=f"host {host}")))
    return M.MapUpsertHost(host=host, facts=facts, source=ctx.source, confidence="low").model_dump(
        exclude={"actor"}, exclude_none=True)


def _name_events(ctx: Context, names: dict[str, int]) -> list[dict]:
    keyed = {k: n for name, n in names.items() if (k := IV.keyed_host(name)) is not None}
    held = ctx.known_names(keyed)
    return [M.InventoryUpsert(asset=k, sources=[SOURCE], confidence="low",
                              pointer=M.ArtifactPointer(artifact=ctx.artifact, at=f"line {n}")).model_dump(
        exclude={"actor"}, exclude_none=True) for k, n in sorted(keyed.items()) if k not in held]


def query(artifact: Artifact, q: Query) -> Page:
    match = matcher(q.text, regex=q.regex)
    entries: list[Entry] = []
    matched = withheld = 0
    for n, line in artifact.lines():
        try:
            host = W.endpoint(line.strip())[0]
        except ValueError:
            continue
        if not host_matches(host, q.host) or not match(line):
            continue
        if not q.allowed(host):
            withheld += 1
            continue
        matched += 1
        if matched <= q.offset:
            continue
        if len(entries) == q.limit:
            return Page(entries, True, withheld, matched)
        entries.append(Entry(host, f"line {n}", line.strip()))
    return Page(entries, False, withheld, matched)


KIND = Kind("url-list", RULES_VERSION,
            "one URL per line (gau, waybackurls, katana -silent): kept whole, the URLs worth a look selected into the ledger",
            sniff, select, query)
