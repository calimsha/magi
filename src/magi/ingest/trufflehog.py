"""The `trufflehog-json` artifact kind (ADR-0033): a secret scan of an organization's public repositories
(`ext-leaks`) or of the responses a crawl stored (`ext-js`), a JSON object a result. `ext-js` adds the `url` a
response was served at, and opens its file with a cut line for each host of which it removed responses before the
scan: `{"cut":"ext-js","dir":"<host>[_<port>]","responses":N}`.

Each result is a fact `leaked secret` of its repository, a map component, or of the host of its response, and one that
names neither is dropped and counted. The tag of the row says whether one of its secrets is verified, which means that
the provider confirmed it is live. A verified secret is recorded with high confidence and any other with low.

The value of a secret is never recorded. A result whose location holds it, or on a secret-gated engagement looks like
a secret, is dropped and counted. A query does show the value, but does not match its text against it."""
from __future__ import annotations

import json
from collections import Counter
from collections.abc import Callable, Iterator
from typing import Any
from urllib.parse import unquote, urlsplit

from magi.addresses import host_matches, host_of
from magi.engagement.artifacts import Artifact
from magi.redaction import looks_like_secret
from magi.state import models as M

from . import web as W
from .artifacts import Context, Entry, Kind, Page, Query, Selection, matcher

RULES_VERSION = 6            # a change of what `select` returns bumps it
FACTS_CAP = 50               # the facts one repository or host keeps, the verified first
METHOD = "trufflehog"
UNVERIFIED = "leaked-secret-unverified"     # the tag of a map row none of whose matches is known to be live
VALUE_SHOWN = 2000           # the characters of a secret's value a query entry keeps
SECRET_MIN = 6               # a value shorter than this is no evidence of being quoted in a text
SNIFF_PREFIX = '{"SourceMetadata"'
CUT_PREFIX = '{"cut":"ext-js"'
NOT_SCANNED = "stored responses not scanned, past the host's cap"
# the platforms `ext-leaks` scans. They are no hosts of the scope, so a query does not ask the scope check of a
# repository on one, as it does of one on a client's own git server
PLATFORMS = frozenset({"github.com"})


def sniff(head: bytes) -> bool:
    return head.decode("utf-8", "replace").lstrip("\ufeff \t\r\n").startswith((SNIFF_PREFIX, CUT_PREFIX))


class _Result:
    """One result of the file: a scan of repositories gives a `repository`, one of stored responses a `script_host`."""
    __slots__ = ("commit", "detector", "file", "line", "repository", "script", "script_host", "secrets", "url", "value",
                 "verified")

    def __init__(self, raw: dict[str, Any]):
        meta = raw["SourceMetadata"].get("Data") if isinstance(raw["SourceMetadata"], dict) else None
        place = next((v for v in meta.values() if isinstance(v, dict)), {}) if isinstance(meta, dict) else {}
        self.detector = _text(raw.get("DetectorName"), 60) or "unknown"
        self.verified = raw.get("Verified") is True
        self.repository = str(place.get("repository") or "")
        self.file = _text(place.get("file"), 300)
        self.script_host, self.script = _script(self.file) if not self.repository else (None, "")
        self.line = place.get("line") if isinstance(place.get("line"), int) else 0
        self.commit = _text(place.get("commit"), 64)
        values = [v for v in (raw.get("Raw"), raw.get("RawV2")) if isinstance(v, str) and v]
        self.secrets = tuple(values)
        self.value = _text(values[0], VALUE_SHOWN) if values else ""
        self.url = raw.get("url")

    def location(self, text: Callable[[str], str] = str) -> str:
        """Where it was found, each name of the file as `text` writes it."""
        if self.script_host is not None:
            return f"script {text(self.script[:12])} line {self.line}"
        return f"{text(self.file)}:{self.line} commit {text(self.commit[:12])}"


def _script(path: str) -> tuple[str | None, str]:
    """(map host, file stem) of a response as katana's `-srd` stores it, `.../responses/<host>[_<port>]/<sha>.txt`;
    (None, "") for any other path."""
    parts = path.split("/")
    if len(parts) < 3 or parts[-3] != "responses" or not (name := parts[-1].rsplit(".", 1)[0]):
        return None, ""
    host = host_dir(parts[-2])
    return (host, name) if host is not None else (None, "")


def host_dir(name: str) -> str | None:
    """The map host of a directory that katana names `<host>[_<port>]`, None for a name that is no host."""
    host, _, port = name.rpartition("_")
    try:
        return W.map_host(host if host and port.isdigit() else name)
    except ValueError:
        return None


def _cut(line: str) -> tuple[str, int] | None:
    """(the directory, the responses removed) of a cut line, None for any other line."""
    try:
        raw = json.loads(line)
    except ValueError:
        return None
    if not isinstance(raw, dict) or raw.get("cut") != "ext-js":
        return None
    d, n = raw.get("dir"), raw.get("responses")
    if not isinstance(d, str) or not d or type(n) is not int or n < 1:
        return None
    return d, n


def _text(value: Any, cap: int) -> str:
    return " ".join(str(value or "").split())[:cap]


def _result(line: str) -> _Result | None:
    try:
        raw = json.loads(line)
    except ValueError:
        return None
    if not isinstance(raw, dict) or "DetectorName" not in raw or "SourceMetadata" not in raw:
        return None
    return _Result(raw)


def _repository(url: str) -> tuple[str, str] | None:
    """(host, `<owner>/<repo>`) of a repository's URL, None for a text that is no such URL."""
    try:
        u = urlsplit(url)
        parts = [p for p in u.path.split("/") if p]
        host = W.map_host(named) if (named := host_of(u.netloc)) else ""
    except ValueError:
        return None
    if u.scheme not in ("http", "https") or not host or len(parts) < 2:
        return None
    return host, W.what_text(f"{parts[0]}/{parts[1].removesuffix('.git')}")


def _told(found: list[tuple[bool, M.FactSpec]]) -> Iterator[dict[str, Any]]:
    """What the events say that record the matches `found` of one repository or host, as many as it keeps: one event for
    the verified, then one for the others, since the facts of an event share its confidence."""
    kept = sorted(found, key=lambda x: not x[0])[:FACTS_CAP]                    # the sort is stable
    tags = ["leaked-secret" if kept[0][0] else UNVERIFIED]
    for verified in (True, False):
        if facts := [f for v, f in kept if v is verified]:
            yield {"tags": tags, "facts": facts, "confidence": "high" if verified else "low"}


def select(artifact: Artifact, ctx: Context) -> Selection:
    out = Selection()
    repos: dict[str, list[tuple[bool, M.FactSpec]]] = {}
    scripts: dict[str, list[tuple[bool, M.FactSpec]]] = {}      # a host's matches in the responses ext-js stored
    unplaced: Counter[str] = Counter()
    secretish: Counter[str] = Counter()
    not_scanned: Counter[str] = Counter()
    for n, line in artifact.lines():
        if (r := _result(line)) is None:
            if (cut := _cut(line)) is not None:
                if (host := host_dir(cut[0])) is None:
                    unplaced["cut line"] += cut[1]
                else:
                    not_scanned[host] += cut[1]
            continue
        out.count += 1
        placed = _repository(r.repository)
        if placed is None and r.script_host is None:
            unplaced[r.detector] += 1
            continue
        component = f"{placed[0]}/{placed[1]}" if placed is not None else str(r.script_host)
        state = "verified" if r.verified else "unverified"
        shown = f"{state} {r.detector}: {r.location()}"
        value = f"{state} {W.value_text(r.detector)}: {r.location(W.value_text)}"
        if any(len(s) >= SECRET_MIN and s in shown for s in r.secrets) or (ctx.gated and looks_like_secret(shown) is not None):
            secretish[component] += 1
            continue
        # a URL that holds the value is left out of the fact, which stays
        if not any(len(s) >= SECRET_MIN and s in text for s in r.secrets for text in (str(r.url), unquote(str(r.url)))):
            value += W.place_text(r.url)
        (repos if placed is not None else scripts).setdefault(component, []).append((r.verified, M.FactSpec(
            what="leaked secret", value=value, method=METHOD, pointer=M.ArtifactPointer(artifact=ctx.artifact, at=f"line {n}"))))
    over = Counter({at: len(found) - FACTS_CAP for at, found in (repos | scripts).items()})
    events = [*(M.MapUpsertComponent(component=component, component_kind="repository", source=ctx.source, **told)
                for component, found in sorted(repos.items()) for told in _told(found)),
              *(M.MapUpsertHost(host=host, source=ctx.source, **told)
                for host, found in sorted(scripts.items()) for told in _told(found))]
    out.events = [e.model_dump(exclude={"actor"}, exclude_none=True) for e in events]
    out.covers = sorted({"/".join(c.split("/")[:2]) for c in repos} | set(scripts) | set(not_scanned)
                        )[:M.ARTIFACT_COVERS_MAX]
    for why, counted in (("result with no repository or script host", unplaced), ("secret-looking location", secretish),
                         ("over the repository's or host's fact cap", over)):
        if counted := +counted:
            out.dropped.append((why, ", ".join(sorted(counted)[:5]), sum(counted.values())))
    out.dropped += [(NOT_SCANNED, host, k) for host, k in sorted(not_scanned.items())]
    return out


def query(artifact: Artifact, q: Query) -> Page:
    """An entry for each result, verified or not, and for each cut line. `q.text` is matched against all of an entry but
    the secret's value."""
    match = matcher(q.text, regex=q.regex)
    entries: list[Entry] = []
    matched = withheld = 0
    for n, line in artifact.lines():
        if (r := _result(line)) is not None:
            placed = _repository(r.repository)
            host = placed[0] if placed else (r.script_host or "")
            meta = f"{r.detector} {'verified' if r.verified else 'unverified'} {r.repository or r.script_host} {r.location()}"
            shown = meta if not r.value else f"{meta} value: {r.value}"
        elif (cut := _cut(line)) is not None:
            placed, host, meta = None, host_dir(cut[0]) or "", f"not scanned: {cut[1]} stored responses"
            shown = meta
        else:
            continue
        if not host or not host_matches(host, q.host) or not match(meta):
            continue
        if (placed is None or host not in PLATFORMS) and not q.allowed(host):
            withheld += 1
            continue
        matched += 1
        if matched <= q.offset:
            continue
        if len(entries) == q.limit:
            return Page(entries, True, withheld, matched)
        entries.append(Entry(host, f"line {n}", shown))
    return Page(entries, False, withheld, matched)


KIND = Kind("trufflehog-json", RULES_VERSION,
            "trufflehog --json results (a secret scan of public repositories or of stored responses): kept whole, each "
            "repository and host with a secret, verified or not, selected into the ledger without its value",
            sniff, select, query)
