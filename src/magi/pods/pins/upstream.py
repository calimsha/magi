"""The one request to a tool's upstream (`fetch`) and the readers of its release listings (`Source.releases`).

A request goes to https URLs on the hosts its caller allows, redirects included, and its answer is bounded in size. The
one credential it may send is the environment's GitHub token, to api.github.com alone, and no error text holds it."""
from __future__ import annotations

import json
import os
import re
import time
from collections.abc import Callable, Collection, Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import quote, urljoin, urlsplit

import httpx

from magi.addresses import host_of

FETCH_TIMEOUT = 30.0                  # seconds a connect, a read or a write may wait
LISTING_MAX = 32 * 2**20              # bytes of a release listing or a checksum file, as read
REDIRECTS_MAX = 5
LISTING_HOSTS = {"github": "api.github.com", "pypi": "pypi.org", "npm": "registry.npmjs.org",
                 "rubygems": "rubygems.org"}          # a url upstream's listing host is its URL's
TRANSPORT: httpx.BaseTransport | None = None          # what `fetch` sends through; None is the network
GITHUB_TOKEN_VARS = ("GITHUB_TOKEN", "GH_TOKEN")      # the first that is set gives the token
TAG_HOPS = 3                          # tag objects between a tag's ref and its commit, at most
LIMIT_BODY_MAX = 4096                 # bytes of a GitHub 403's body read for the secondary rate limit's message
_TOKEN_RE = re.compile(r"[\x21-\x7e]+")              # a token as a header may carry it: printable ASCII, no space

Get = Callable[[str], bytes]          # a URL's body


class FetchError(Exception):
    """A request that brought no usable answer, or was refused here. `status` is the HTTP status when that was the
    reason, else 0."""

    def __init__(self, text: str, status: int = 0):
        super().__init__(text)
        self.status = status


class RateLimited(FetchError):
    """api.github.com's answer that the rate limit of the address, or of the token that was sent, is spent."""


# ---------------------------------------------------------------- fetching

def fetch(url: str, hosts: Collection[str], limit: int = LISTING_MAX) -> bytes:
    """The body of an https GET of `url`, whichever URL answered."""
    return fetch_from(url, hosts, limit)[1]


def fetch_from(url: str, hosts: Collection[str], limit: int = LISTING_MAX) -> tuple[str, bytes]:
    """(the URL that answered, the body) of an https GET of `url`, `limit` bytes at most. Each redirect has to stay on
    `hosts`. FetchError for any other answer than a 200. The environment's proxy variables apply."""
    token = _github_token()
    with httpx.Client(transport=TRANSPORT, timeout=FETCH_TIMEOUT, follow_redirects=False,
                      headers={"User-Agent": "magi", "Accept-Encoding": "identity"}) as client:
        for _ in range(REDIRECTS_MAX + 1):
            _allowed(url, hosts)
            github = host_of(urlsplit(url).netloc) == LISTING_HOSTS["github"]       # asked for each hop of a redirect
            sent = token if github else None
            failed: str | None = None
            try:
                with client.stream("GET", url, headers={"Authorization": f"Bearer {sent[1]}"} if sent else None) as r:
                    if github and _rate_limited(r):
                        raise RateLimited(_rate_limit_text(r, sent), r.status_code)
                    if not r.is_redirect:
                        return url, _body(r, url, limit)
                    url = urljoin(url, r.headers.get("location", ""))
            except (httpx.HTTPError, httpx.InvalidURL) as e:
                failed = type(e).__name__ if sent else str(e) or type(e).__name__       # its text could hold the token
            if failed is not None:      # raised out here, so that no context keeps the exception
                raise FetchError(f"{url}: {failed}")
    raise FetchError(f"{url}: more than {REDIRECTS_MAX} redirects")


def _github_token() -> tuple[str, str] | None:
    """(the variable, the token) of the first of GITHUB_TOKEN_VARS that is set, None when none is. A FetchError for an
    unusable token names the variable alone."""
    for var in GITHUB_TOKEN_VARS:
        token = os.environ.get(var, "")
        if token:
            if not _TOKEN_RE.fullmatch(token):
                raise FetchError(f"{var} holds no usable GitHub token: a token is printable ASCII with no whitespace "
                                 "or control character")
            return var, token
    return None


def _rate_limited(r: httpx.Response) -> bool:
    """Whether api.github.com's answer `r` says that a rate limit is spent. A 403 says it by a header, or by the message
    of a short JSON body."""
    if r.status_code == 429:
        return True
    if r.status_code != 403:
        return False
    if r.headers.get("x-ratelimit-remaining") == "0" or "retry-after" in r.headers:
        return True
    if r.headers.get("content-encoding", "").strip().lower() not in ("", "identity"):
        return False
    body = b""
    for chunk in r.iter_bytes():
        body += chunk
        if len(body) > LIMIT_BODY_MAX:
            return False
    try:
        doc = json.loads(body)
    except ValueError:
        return False
    message = doc.get("message") if isinstance(doc, dict) else None
    return isinstance(message, str) and "secondary rate limit" in message.lower()


def _rate_limit_text(r: httpx.Response, sent: tuple[str, str] | None) -> str:
    """What a RateLimited says: whose limit is spent, how long, and without a token which variable to set."""
    retry, reset = r.headers.get("retry-after", "").strip(), r.headers.get("x-ratelimit-reset", "").strip()
    until = (f", retry after {retry} s" if retry.isdigit() else
             f", until {time.strftime('%H:%M UTC', time.gmtime(int(reset)))}"
             if reset.isdigit() and r.headers.get("x-ratelimit-remaining") == "0" else "")
    if sent:
        return f"{LISTING_HOSTS['github']} rate limit of the token in {sent[0]} is spent (HTTP {r.status_code}{until})"
    return (f"{LISTING_HOSTS['github']} rate limit without a token is spent (HTTP {r.status_code}{until}): set "
            f"{GITHUB_TOKEN_VARS[0]} (or {GITHUB_TOKEN_VARS[1]}) to a GitHub token in the environment")


def _allowed(url: str, hosts: Collection[str]) -> None:
    parts = urlsplit(url)
    if parts.scheme != "https":
        raise FetchError(f"{url}: not https")
    host = host_of(parts.netloc) or ""
    if host not in hosts or parts.netloc.lower() not in (host, f"{host}:443"):
        raise FetchError(f"{url}: {host or 'no host'} is none of the hosts this request may reach "
                         f"({', '.join(sorted(hosts))})")


def _body(r: httpx.Response, url: str, limit: int) -> bytes:
    if r.status_code != 200:
        raise FetchError(f"{url}: HTTP {r.status_code}", r.status_code)
    encoding = r.headers.get("content-encoding", "").strip().lower()
    if encoding not in ("", "identity"):
        raise FetchError(f"{url}: answered with Content-Encoding {encoding[:40]}, not the identity it was asked for")
    declared = r.headers.get("content-length", "")
    if declared.isdigit() and int(declared) > limit:
        raise FetchError(f"{url}: {declared} bytes, more than the {limit} it may have")
    chunks: list[bytes] = []
    size = 0
    for chunk in r.iter_raw():
        size += len(chunk)
        if size > limit:
            raise FetchError(f"{url}: more than the {limit} bytes it may have")
        chunks.append(chunk)
    return b"".join(chunks)


# ---------------------------------------------------------------- versions and releases

_NUMBERED_RE = re.compile(r"(?P<release>\d+(?:\.\d+)*)(?P<rest>.*)")
_POST_RE = re.compile(r"[-_.]?(?:post|rev|r)[-_.]?(?P<n>\d*)|-(?P<m>\d+)", re.IGNORECASE)


def version_key(version: str, *, pep440: bool = False) -> tuple[tuple[int, ...], int, int] | None:
    """The place of `version` in order: (its numbers, 1 for a final release and 0 for a pre-release, a post-release's
    number). Without `pep440` any text after the numbers marks a pre-release. None: it starts with no number."""
    m = _NUMBERED_RE.fullmatch(version)
    if m is None:
        return None
    nums = [int(n) for n in m["release"].split(".")]
    while len(nums) > 1 and nums[-1] == 0:      # 1.13 is 1.13.0
        nums.pop()
    post = _POST_RE.fullmatch(m["rest"]) if pep440 and m["rest"] else None
    if post is not None:
        return tuple(nums), 1, int(post["n"] or post["m"] or 0)
    return tuple(nums), 0 if m["rest"] else 1, 0


def stable(version: str, *, pep440: bool = False) -> bool:
    """Whether `version` is a release number with no pre-release part."""
    key = version_key(version, pep440=pep440)
    return key is not None and key[1] == 1


@dataclass(frozen=True)
class Digest:
    """A digest a listing publishes for a file."""
    algo: str
    hexed: str | None   # in lower case; None: the published value is malformed
    published: str      # the value as published


def _digest(algo: str, value: Any, length: int, prefix: str = "") -> Digest | None:
    """The Digest of a listing's `value`, None when the listing publishes none. Well-formed are `length` hex digits
    after `prefix`."""
    if value is None or value == "":
        return None
    return Digest(algo, _hex(value, length, prefix), str(value))


@dataclass(frozen=True)
class Release:
    """A release an upstream lists."""
    version: str                                                    # as a pin writes it
    stable: bool                                                    # no pre-release, draft or yanked release
    digests: Mapping[str, Digest] = field(default_factory=dict)     # by file name
    published: str = ""     # when, as ISO 8601 in UTC, which sorts as text; "" where the listing does not say


@dataclass(frozen=True)
class Source:
    """Where an entry's releases are read."""
    kind: str           # as `Upstream.kind`
    value: str          # as `Upstream.value`
    prefix: str = "v"   # what GitHub's tags have before the version: `v`, `codeql-bundle-v`

    @property
    def host(self) -> str:
        """The host of the listing."""
        return LISTING_HOSTS.get(self.kind) or host_of(urlsplit(self.value).netloc) or ""

    @property
    def pep440(self) -> bool:
        return self.kind == "pypi"

    def releases(self, get: Get, version: str | None = None) -> list[Release]:
        """The releases the upstream lists, or with `version` that one alone, [] when it lists none. FetchError when the
        listing cannot be read."""
        return _READERS[self.kind](self, get, version)

    def latest(self, releases: Iterable[Release]) -> Release | None:
        """The newest stable release, None when none is stable: the last published where all are dated, else the
        highest. An old tag can outrank every later one by value, such as `v1.14` of 2023 beside `v1.1.35`."""
        keyed = [(k, r) for r in releases if r.stable and (k := version_key(r.version, pep440=self.pep440))]
        if not keyed:
            return None
        dated = all(r.published for _, r in keyed)
        return max(keyed, key=lambda kr: (kr[1].published if dated else "", kr[0]))[1]

    def commit(self, get: Get, version: str) -> str:
        """The commit that GitHub's tag `<prefix><version>` names, through at most TAG_HOPS tag objects. FetchError when
        it leads to none."""
        api = f"https://{LISTING_HOSTS['github']}/repos/{self.value}/git"
        tag = self.prefix + version
        doc = _json(get, f"{api}/ref/tags/{quote(tag, safe='')}")
        for hop in range(TAG_HOPS + 1):
            target = doc.get("object") if isinstance(doc, dict) else None
            kind, sha = (target.get("type"), target.get("sha")) if isinstance(target, dict) else (None, None)
            if not isinstance(sha, str) or not re.fullmatch(r"[0-9a-f]{40}", sha):
                raise FetchError(f"github {self.value}: the tag {tag} leads to no object GitHub names by its sha")
            if kind == "commit":
                return sha
            if kind != "tag":
                raise FetchError(f"github {self.value}: the tag {tag} leads to a {str(kind)[:20]!r} object, not a "
                                 "commit")
            if hop == TAG_HOPS:
                break
            doc = _json(get, f"{api}/tags/{sha}")
        raise FetchError(f"github {self.value}: the tag {tag} goes through more than {TAG_HOPS} tag objects")


def _json(get: Get, url: str) -> Any:
    try:
        return json.loads(get(url))
    except ValueError:
        raise FetchError(f"{url}: not a JSON listing") from None


def _dicts(value: Any) -> list[dict]:
    return [v for v in value if isinstance(v, dict)] if isinstance(value, list) else []


def _one(read: Callable[[], Any]) -> list[dict]:
    """The object `read` brings, in a list; [] when the upstream answers 404, as it lists no such release."""
    try:
        doc = read()
    except FetchError as e:
        if e.status == 404:
            return []
        raise
    return [doc] if isinstance(doc, dict) else []


def _github(src: Source, get: Get, version: str | None) -> list[Release]:
    """The hundred newest releases of a repository, or the one tagged `<prefix><version>`."""
    api = f"https://{LISTING_HOSTS['github']}/repos/{src.value}/releases"
    if version is None:
        items = _dicts(_json(get, f"{api}?per_page=100"))
    else:
        items = _one(lambda: _json(get, f"{api}/tags/{quote(src.prefix + version, safe='')}"))
    found = [_github_release(src, item) for item in items]
    return [r for r in found if r is not None and version in (None, r.version)]


def _github_release(src: Source, item: dict) -> Release | None:
    tag = str(item.get("tag_name") or "")
    if not tag.startswith(src.prefix):
        return None
    version = tag[len(src.prefix):]
    digests = {str(a.get("name")): d for a in _dicts(item.get("assets"))
               if (d := _digest("sha256", a.get("digest"), 64, "sha256:"))}
    stable_ = not item.get("draft") and not item.get("prerelease") and stable(version)
    return Release(version, stable_, digests, str(item.get("published_at") or ""))


def _pypi(src: Source, get: Get, version: str | None) -> list[Release]:
    """A project's releases. One is stable when it is final by PEP 440 and has a file that is not yanked."""
    doc = _json(get, f"https://{LISTING_HOSTS['pypi']}/pypi/{quote(src.value, safe='')}/json")
    listed = doc.get("releases") if isinstance(doc, dict) else None
    if not isinstance(listed, dict):
        raise FetchError(f"PyPI lists no releases of {src.value}")
    return [Release(v, stable(v, pep440=True) and any(not f.get("yanked") for f in _dicts(files)))
            for v, files in listed.items() if version in (None, v)]


def _npm(src: Source, get: Get, version: str | None) -> list[Release]:
    """The release a package's `latest` tag names, or the version asked for when the registry has it."""
    base, name = f"https://{LISTING_HOSTS['npm']}", quote(src.value, safe="@")
    if version is None:
        tags = _json(get, f"{base}/-/package/{name}/dist-tags")
        latest = tags.get("latest") if isinstance(tags, dict) else None
        return [Release(latest, stable(latest))] if isinstance(latest, str) else []
    docs = _one(lambda: _json(get, f"{base}/{name}/{quote(version, safe='')}"))
    return [Release(version, stable(version)) for doc in docs if doc.get("version") == version]


def _rubygems(src: Source, get: Get, version: str | None) -> list[Release]:
    """A gem's releases for the `ruby` platform."""
    url = f"https://{LISTING_HOSTS['rubygems']}/api/v1/versions/{quote(src.value, safe='')}.json"
    out = []
    for item in _dicts(_json(get, url)):
        number, sha = str(item.get("number") or ""), _digest("sha256", item.get("sha"), 64)
        if item.get("platform", "ruby") != "ruby" or version not in (None, number):
            continue
        digests = {f"{src.value}-{number}.gem": sha} if sha else {}
        out.append(Release(number, not item.get("prerelease") and stable(number), digests))
    return out


def _gcloud(src: Source, get: Get, version: str | None) -> list[Release]:
    """The one Cloud SDK version that a release channel names."""
    doc = _json(get, src.value)
    current = doc.get("version") if isinstance(doc, dict) else None
    if not isinstance(current, str):
        raise FetchError(f"{src.value} names no version")
    return [Release(current, stable(current))] if version in (None, current) else []


def _dotnet(src: Source, get: Get, version: str | None) -> list[Release]:
    """The SDKs that a .NET channel's `releases.json` lists."""
    doc = _json(get, src.value)
    found: dict[str, Release] = {}
    for rel in _dicts(doc.get("releases") if isinstance(doc, dict) else None):
        for sdk in _dicts(rel.get("sdks")) or _dicts([rel.get("sdk")]):
            v = str(sdk.get("version") or "")
            if v and version in (None, v):
                found[v] = Release(v, stable(v), _sha512s(sdk))
    return list(found.values())


def _sha512s(sdk: dict) -> dict[str, Digest]:
    """The sha512 of each file of an SDK that is listed with one, by file name."""
    return {_file(str(f.get("url"))): d for f in _dicts(sdk.get("files"))
            if (d := _digest("sha512", f.get("hash"), 128))}


_MIRROR_DIR_RE = re.compile(r'href="(?:\./)?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.]+)?)/"')


def _openshift(src: Source, get: Get, version: str | None) -> list[Release]:
    """The client versions that the OpenShift mirror lists as directories."""
    listed = dict.fromkeys(_MIRROR_DIR_RE.findall(get(src.value).decode("utf-8", "replace")))
    if not listed:
        raise FetchError(f"{src.value} lists no version directory")
    return [Release(v, stable(v)) for v in listed if version in (None, v)]


_READERS: dict[str, Callable[[Source, Get, str | None], list[Release]]] = {
    "github": _github, "pypi": _pypi, "npm": _npm, "rubygems": _rubygems,
    "gcloud": _gcloud, "dotnet": _dotnet, "openshift": _openshift}


def _file(url: str) -> str:
    return url.rsplit("/", 1)[-1]


def _hex(value: Any, length: int, prefix: str = "") -> str | None:
    """The `length` hex digits of `value` after `prefix`, in lower case; None when it is not of that form."""
    text = str(value or "").lower()
    hexed = text[len(prefix):] if text.startswith(prefix) else ""
    return hexed if re.fullmatch(rf"[0-9a-f]{{{length}}}", hexed) else None
