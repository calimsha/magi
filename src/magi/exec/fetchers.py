"""Harness-side fetchers: the keyed third-party sources a pipeline of `runs: harness` names, and NVD, which the worker
tool `advisory_fetch` asks (`nvd`). A pipeline's fetcher returns the bytes of an artifact and what it asked and found
(`Fetched`). None records anything or contacts a host of the client.

- A key is read from magi-core's environment as a fetch starts and goes to the one API it belongs to. It reaches no
  worker, pod, record, artifact, log or tool result.
- A failure is told by its status or its exception's class (`FetchError`), never in the service's words or the
  library's, whose message may carry the request URL and with it the key.
- `search-engine` sends the dorks of `content/pipelines/dorks.txt` to one service and writes a `url-list`. The titles
  and snippets, third-party text, stand on `#` lines, which no rule of that kind reads.
- `github-code` searches GitHub's code for the seed's domains and names and looks up each organization the RoE lists. It
  writes `github-code-search`: JSON lines, a header, then a hit each."""
from __future__ import annotations

import json
import logging
import os
import re
import threading
import time
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final
from urllib.parse import urlsplit

import httpx

from magi.config import paths

GITHUB_URL = "https://api.github.com"
QUERIES_MAX = 200                # the queries one run of the dorks sends
PAGES_MAX = 10                   # the pages every service gives of a query
SEARCH_PAUSE = 1.0               # seconds before a query: a service may take one a second
SITES_MAX = 8                    # the names one search query asks about, and
SITES_CHARS = 200                # their characters together: a service refuses a query that is too long
TERMS_MAX = 20                   # the code searches of one fetch
PAUSE = 6.5                      # seconds before a code search (ten a minute)
TIMEOUT = 20.0
URL_MAX = 2000
TEXT_MAX = 300                   # characters of a result's title and snippet kept
FRAGMENTS_MAX = 5                # fragments kept of a code-search hit
FRAGMENT_MAX = 400
HITS_PER_TERM = 30
DORKS_FILE = "dorks.txt"
NVD_HOST = "services.nvd.nist.gov"
NVD_KEY = "MAGI_NVD_KEY"

_URL = re.compile(r"https?://[^\s/?#]+\S*\Z", re.IGNORECASE)
_CONTROL = re.compile(r"[\x00-\x1f\x7f]+")


class FetchError(Exception):
    """A fetch that was refused or failed: why, in words that hold no key."""


@dataclass(frozen=True)
class Service:
    """A search service. `ask` gives what a request for page `page`, from 0, of query `q` holds, as `httpx` takes it.
    The results stand at the path `results`, the address of each at `link`; `unknown`: operators it documents nowhere."""
    name: str
    env: tuple[str, ...]
    url: str
    ask: Callable[..., dict[str, Any]]
    results: tuple[str, ...]
    link: str = "link"
    text: str = "snippet"
    unknown: tuple[str, ...] = ()


# the first whose key is set is asked
SERVICES: Final = (
    Service("SerpApi", ("MAGI_SERPAPI_KEY",), "https://serpapi.com/search.json",
            lambda q, page, key: {"params": {"engine": "google", "q": q, "start": page * 10, "api_key": key}}, ("organic_results",)),
    Service("Serper", ("MAGI_SERPER_KEY",), "https://google.serper.dev/search",
            lambda q, page, key: {"headers": {"X-API-KEY": key}, "json": {"q": q, "page": page + 1}}, ("organic",)),
    Service("Brave", ("MAGI_BRAVE_KEY",), "https://api.search.brave.com/res/v1/web/search",
            lambda q, page, key: {"headers": {"X-Subscription-Token": key},
                                  "params": {"q": q, "count": 20, "offset": page, "text_decorations": "false"}},
            ("web", "results"), link="url", text="description", unknown=("inurl:",)))


class _NoKey(logging.Filter):
    """Drops the `httpx` records that name a request to one of `SERVICES`: the URL of some carries the key."""
    hosts = tuple(urlsplit(s.url).netloc for s in SERVICES)

    def filter(self, record: logging.LogRecord) -> bool:
        said = record.getMessage()
        return not any(host in said for host in self.hosts)


logging.getLogger("httpx").addFilter(_NoKey())


def http_client() -> httpx.Client:
    """The client a fetch sends its requests with: no redirect followed, a bounded wait."""
    return httpx.Client(timeout=TIMEOUT, follow_redirects=False)


@dataclass(frozen=True)
class Job:
    """What a fetch is given: a `seed`, its `names` in scope (`*.<domain>` for a domain with all under it), the
    `domains` they stand under. `live` raises once the session that asked has ended; `sleep` paces the requests."""
    seed: str
    names: Sequence[str] = ()
    domains: Sequence[str] = ()
    orgs: Sequence[str] = ()
    now: datetime = field(default_factory=lambda: datetime.now(UTC))
    live: Callable[[], None] = lambda: None
    sleep: Callable[[float], None] = time.sleep


@dataclass
class Fetched:
    """A fetch's result: the artifact's `chunks`, the `source` its record carries and a one-line `summary` of what it
    found. `note`: why the fetch stopped early and what it did not ask, "" when it did not stop."""
    chunks: list[bytes]
    source: str
    summary: str
    note: str = ""


@dataclass(frozen=True)
class Fetcher:
    name: str
    kind: str                                  # the artifact kind it writes
    env: tuple[tuple[str, ...], ...]           # the variables of magi-core's environment it needs, all of one of these
    run: Callable[[Job], Fetched]
    needs_orgs: bool = False                   # it reads the RoE's `sources.github_orgs`
    lock: threading.Lock = field(default_factory=threading.Lock)    # one fetch at a time: the source counts its key's rate over all


# --------------------------------------------------------------------------------------------------- availability

def _set(names: Iterable[str]) -> bool:
    """Whether each of the variables `names` of the environment holds a value."""
    return all(os.environ.get(v, "").strip() for v in names)


def sources(orgs: Sequence[str]) -> frozenset[str]:
    """The fetchers the operator asked for: GitHub's by an organization he lists (`orgs`), another by its key. A token
    that is missing for a source asked for is its run's to say."""
    return frozenset(f.name for f in FETCHERS.values() if (orgs if f.needs_orgs else any(map(_set, f.env))))


def unavailable(f: Fetcher, *, orgs: Sequence[str]) -> str | None:
    """Why `f` cannot run now, None when it can: no variable of a key set (each named, never a value), or no GitHub
    organization in the RoE."""
    if not any(map(_set, f.env)):
        return f"pipeline source {f.name} needs {', or '.join(map(' and '.join, f.env))} in magi-core's environment (.env)"
    if f.needs_orgs and not orgs:
        return ("roe.sources.github_orgs lists no organization: the client authorizes the GitHub organizations "
                "this source may read (engagement.yaml), and none is listed")
    return None


# ------------------------------------------------------------------------------------------------------- helpers

def _env(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        raise FetchError(f"{name} is not set in magi-core's environment")
    return value


def _one_line(text: Any, limit: int = TEXT_MAX) -> str:
    return _CONTROL.sub(" ", str(text or "")).strip()[:limit]


def _json(r: httpx.Response) -> dict:
    """The JSON object of answer `r`, empty when its body is none."""
    try:
        body = r.json()
    except ValueError:
        return {}
    return body if isinstance(body, dict) else {}


def _send(client: httpx.Client, who: str, url: str, *, read: Callable[[httpx.Response], object] = httpx.Response.read,
          **kw: Any) -> httpx.Response:
    """GET `url`, or POST the `json` given, and take the body by `read`; a transport failure is a `FetchError` that names
    the exception class and nothing of the request."""
    try:
        with client.stream("POST" if "json" in kw else "GET", url, **kw) as r:
            read(r)
            return r
    except httpx.HTTPError as e:
        raise FetchError(f"{who} could not be reached ({type(e).__name__})") from None


# ------------------------------------------------------------------------------------------------------ the dorks

@dataclass(frozen=True)
class Dork:
    query: str                                 # with `{d}` for the names
    pages: int


def load_dorks(path: Path | None = None) -> tuple[int, list[Dork]]:
    """(version, dorks) of the curated set: `# version: N`, then a dork a line, `<pages> <query with {d}>`; a line that
    starts with `#` is a comment. FetchError for a set that holds none, a line with no page count or no `{d}`."""
    text = (path or paths.content_dir() / "pipelines" / DORKS_FILE).read_text()
    version, dorks = 0, []
    for n, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if m := re.fullmatch(r"#\s*version:\s*(\d+)", line):
            version = int(m.group(1))
            continue
        if not line or line.startswith("#"):
            continue
        pages, _, query = line.partition(" ")
        if not pages.isdigit() or not 1 <= int(pages) <= PAGES_MAX or "{d}" not in query:
            raise FetchError(f"{DORKS_FILE} line {n}: expected `<pages 1-{PAGES_MAX}> <query with {{d}}>`")
        dorks.append(Dork(query.strip(), int(pages)))
    if not dorks or not version:
        raise FetchError(f"{DORKS_FILE} holds no version or no dork")
    return version, dorks


# ------------------------------------------------------------------------------------------------------- search

def _sites(names: Iterable[str]) -> list[list[str]]:
    """`names` in the groups a query each asks about: `SITES_MAX`, fewer where they are long."""
    groups: list[list[str]] = []
    for name in (n.removeprefix("*.") for n in names):
        if groups and len(groups[-1]) < SITES_MAX and len(name) + sum(map(len, groups[-1])) <= SITES_CHARS:
            groups[-1].append(name)
        else:
            groups.append([name])
    return groups


def _results(client: httpx.Client, service: Service, keys: Sequence[str], q: str, page: int) -> list[dict]:
    """The results `service` gives on page `page` of query `q`; a `FetchError` for an answer that is none."""
    r = _send(client, service.name, service.url, **service.ask(q, page, *keys))
    if r.status_code != 200:
        raise FetchError(f"{service.name} answered {r.status_code}")
    found: Any = _json(r)
    for key in service.results:
        found = found.get(key) if isinstance(found, dict) else None
    return [x for x in found if isinstance(x, dict)] if isinstance(found, list) else []


def search_engine(job: Job) -> Fetched:
    """The curated dorks over the names, asked of the first service whose key is set. A failure past the first query
    keeps what was found, and `note` counts the names left."""
    service = next(s for s in SERVICES if _set(s.env))
    keys = [_env(v) for v in service.env]
    version, dorks = load_dorks()
    known = [d for d in dorks if not any(op in d.query for op in service.unknown)]
    groups, lines, seen, sent, note = _sites(job.names), list[str](), set[str](), 0, ""

    def ask(group: Sequence[str], dork: Dork) -> None:
        nonlocal sent
        sites = " OR ".join(f"site:{n}" for n in group)
        q = dork.query.replace("{d}", sites if len(group) == 1 else f"({sites})")
        for page in range(dork.pages):
            if sent == QUERIES_MAX:
                raise FetchError(f"{QUERIES_MAX} queries are the most of one run")
            job.sleep(SEARCH_PAUSE)
            job.live()
            found = _results(client, service, keys, q, page)
            sent += 1
            for item in found:
                link = item.get(service.link)
                if isinstance(link, str) and len(link) <= URL_MAX and _URL.match(link) and link not in seen:
                    seen.add(link)
                    lines.extend((link, f"# {_one_line(item.get('title'))} | {_one_line(item.get(service.text))}"))
            if not found:
                break

    with http_client() as client:
        for n, group in enumerate(groups):
            try:
                for dork in known:
                    ask(group, dork)
            except FetchError as e:
                if not sent:
                    raise
                left = [name for g in groups[n:] for name in g]
                note = f"{e}; {len(left)} of {len(job.names)} name(s) not asked about in full, from {left[0]} on"
                break
    said = f"{service.name} queries={sent} dorks=v{version}"
    text = "\n".join([f"# ext-dork {job.now:%Y-%m-%dT%H:%M:%SZ} {job.seed} {said}", *lines]) + "\n"
    return Fetched([text.encode()], f"ext-dork {job.now:%Y-%m-%d} {job.seed} {said}",
                   f"{sent} quer{'y' if sent == 1 else 'ies'} sent to {service.name}, {len(seen)} distinct result URL(s)"
                   + (f"; {len(dorks) - len(known)} of {len(dorks)} dorks not sent, which use {' or '.join(service.unknown)}"
                      if len(known) < len(dorks) else ""), note)


# ------------------------------------------------------------------------------------------------------- github

def _terms(job: Job) -> list[str]:
    return [*(t for d in job.domains for t in (f'"{d}"', f'"@{d}"')), *(f'"{n}"' for n in job.names if n not in job.domains)]


def github_code(job: Job) -> Fetched:
    """The organization checks, then the code searches, `TERMS_MAX` at most. A spent rate limit ends them and keeps what
    was found."""
    token = _env("MAGI_GITHUB_TOKEN")
    headers = {"Authorization": f"Bearer {token}", "Accept": "application/vnd.github.text-match+json",
               "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "magi"}
    hits: dict[tuple[str, str], dict] = {}
    orgs: list[str] = []
    terms, searches, note, skipped = _terms(job), 0, "", list[int]()
    with http_client() as client:
        for org in job.orgs:
            job.live()
            r = _send(client, "GitHub", f"{GITHUB_URL}/orgs/{org}", headers=headers)
            if r.status_code == 200:
                orgs.append(f"{org} ({int(_json(r).get('public_repos') or 0)} public repositories)")
            elif r.status_code == 404:
                orgs.append(f"{org} (not found)")
            elif r.status_code == 401:
                raise FetchError("GitHub refused MAGI_GITHUB_TOKEN (401)")
            else:
                orgs.append(f"{org} (GitHub answered {r.status_code})")
        for term in terms[:TERMS_MAX]:
            job.sleep(PAUSE)
            job.live()
            r = _send(client, "GitHub", f"{GITHUB_URL}/search/code", headers=headers,
                     params={"q": term, "per_page": HITS_PER_TERM})
            if r.status_code == 401:
                raise FetchError("GitHub refused MAGI_GITHUB_TOKEN (401)")
            if r.status_code in (403, 429):
                note = f"GitHub answered {r.status_code}: its rate limit is spent, the remaining terms were not searched"
                break
            if r.status_code != 200:
                skipped.append(r.status_code)
                continue
            searches += 1
            for item in _json(r).get("items") or []:
                if not isinstance(item, dict):
                    continue
                repo = item["repository"].get("full_name") if isinstance(item.get("repository"), dict) else None
                path, url = item.get("path"), item.get("html_url")
                if not (isinstance(repo, str) and isinstance(path, str) and isinstance(url, str) and repo and path
                        and _URL.match(url)):
                    continue
                hit = hits.setdefault((repo, path), {"repo": repo, "path": path, "url": url, "terms": [], "fragments": []})
                if term not in hit["terms"]:
                    hit["terms"].append(term)
                for m in item.get("text_matches") or []:
                    frag = m.get("fragment") if isinstance(m, dict) else None
                    if isinstance(frag, str) and len(hit["fragments"]) < FRAGMENTS_MAX:
                        hit["fragments"].append(frag[:FRAGMENT_MAX])
    missed = f"{len(skipped)} skipped (GitHub answered {', '.join(map(str, sorted({*skipped})))})" if skipped else ""
    if searches == 0 and (why := "; ".join(filter(None, (missed and f"terms: {missed}", note)))):
        raise FetchError(why)
    header = {"fetch": "github-code-search", "at": f"{job.now:%Y-%m-%dT%H:%M:%SZ}",
              "seed": job.seed, "searches": searches}
    body = "\n".join(json.dumps(x, ensure_ascii=False, separators=(",", ":")) for x in (header, *hits.values())) + "\n"
    return Fetched([body.encode()], f"ext-leaks {job.now:%Y-%m-%d} {job.seed} searches={searches}",
                   f"{searches} code search(es) of {len(terms)} term(s), {missed and f'{missed}, '}{len(hits)} distinct "
                   f"file(s); organizations: {', '.join(orgs) or 'none'}", note)


# ---------------------------------------------------------------------------------------------------------- nvd

def nvd(url: str, *, max_bytes: int, seconds: float) -> tuple[int, str, bytes] | None:
    """(status, the redirect's target or "", body) of a GET of `url` with the operator's key; None, and nothing sent,
    when `url` is not on NVD's API or no key is set. The caller has checked `url`: https, in the scope check."""
    if urlsplit(url).hostname != NVD_HOST or not _set((NVD_KEY,)):
        return None
    body, ends = bytearray(), time.monotonic() + seconds

    def read(r: httpx.Response) -> None:
        for chunk in r.iter_bytes():
            body.extend(chunk)
            if len(body) > max_bytes:
                raise FetchError(f"NVD's answer is larger than {max_bytes} bytes: ask for less of it")
            if time.monotonic() > ends:
                raise FetchError(f"NVD's answer took longer than {seconds} seconds")

    with http_client() as client:
        r = _send(client, "NVD", url, read=read, timeout=seconds,
                  headers={"apiKey": _env(NVD_KEY).encode(), "User-Agent": "magi", "Accept-Encoding": "identity"})
    if r.headers.get("message", "").lower().startswith("invalid apikey"):      # its status is 404, as of a CVE NVD does not hold
        raise FetchError(f"NVD refused {NVD_KEY}: the operator has to correct it in .env. This says nothing of the CVE")
    return r.status_code, str(r.next_request.url) if r.next_request else "", bytes(body)


FETCHERS: dict[str, Fetcher] = {f.name: f for f in (
    Fetcher("search-engine", "url-list", tuple(s.env for s in SERVICES), search_engine),
    Fetcher("github-code", "github-code-search", (("MAGI_GITHUB_TOKEN",),), github_code, needs_orgs=True),
)}
