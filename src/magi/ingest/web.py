"""What the parsers of scanner output share: a request URL as the map host, port and fact `what` it stands for, a
typed field of a result, a JSON-lines file, and the encoding that keeps a file's text inside one field of a fact.

A text taken from a file reaches a fact through `value_text` or `what_text`, percent-encoded to printable ASCII
without `|`, a `what` without `=` too. It cannot split into another `what`, `value` or `method`
(`state/fold/map.py::fact_row` cuts at the first `=` and `|`), and no control character reaches a brief. The userinfo
of a URL in it is dropped, and only its first TEXT_CAP characters are kept.

The name of a host, an account or a share is an identifier, so its own readers take it whole or not at all:
`map_host`, `names.name_key` and `directory.text`."""
from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Container, Iterable
from typing import Any
from urllib.parse import quote, urlsplit, urlunsplit

from magi.addresses import address_key, host_of, hostname
from magi.redaction import redact_secret_text
from magi.state import models as M

SCHEMES = {"http": 80, "https": 443}
_NAME = re.compile(r"[a-z0-9_-]+(?:\.[a-z0-9_-]+)*")                  # a host that is a name (as `hostname` reads it)
VALUE_SAFE = "".join(map(chr, range(0x20, 0x7F))).replace("|", "")     # what `quote` leaves as it is in a fact's value
WHAT_SAFE = VALUE_SAFE.replace("=", "").replace(" ", "")                # ... and in its what
TEXT_CAP = 200          # the characters a fact keeps of one text: a title, a banner, a redirect, one name of a list
_USERINFO = re.compile(r"(^|:)//[^\s/?#]*@")     # of a URL, at a text's start or after its scheme
_MISSING = object()


def _kept(s: str) -> str:
    """At most TEXT_CAP characters of `s`. The secrets of a longer text are redacted before the cut, which could leave a
    part of one that no detector knows."""
    return s if len(s) <= TEXT_CAP else redact_secret_text(s)[:TEXT_CAP]


def value_text(s: str) -> str:
    """`s` as a fact's value keeps it."""
    return quote(_kept(_USERINFO.sub(r"\1//", s)), safe=VALUE_SAFE)


def list_text(items: Iterable[str]) -> str:
    """`items` as one `;`-separated list of a fact's value. A `;` inside an item is encoded too."""
    return ";".join(value_text(x).replace(";", "%3B") for x in items)


def what_text(s: str, safe: str = WHAT_SAFE) -> str:
    """`s` as a fact's `what` keeps it, the characters `safe` not encoded. A cut one ends with a digest of the whole, so
    that two texts that open alike stay two facts."""
    s = _USERINFO.sub(r"\1//", s)
    mark = f"...{hashlib.sha256(s.encode()).hexdigest()[:8]}" if len(s) > TEXT_CAP else ""
    return quote(_kept(s), safe=safe) + mark


def at_proxy(host: str, port: int, proto: str, proxied: Container[str | None]) -> bool:
    """Whether an open port of `host` is that of the gateway's proxy, which takes a connection before it asks the host.
    `proxied` holds the addresses it stands before."""
    return proto == "tcp" and port in SCHEMES.values() and address_key(host) in proxied


def not_read(port: int, method: str) -> M.FactSpec:
    """The fact that stands for a port `at_proxy`, which is not listed open."""
    return M.FactSpec(what=f"port:{port}", value="not read: the gateway's proxy answers there", method=method)


def is_web_url(s: str) -> bool:
    """Whether `s` is an http(s) URL with a host. Its port is not judged."""
    u = urlsplit(s)
    return u.scheme in SCHEMES and host_of(u.netloc) is not None


def endpoint(url: str, sent: str | None = None) -> tuple[str, M.PortSpec, str]:
    """(map host, port, fact `what`) of a request URL and the Host header `sent` with it. ValueError for a URL that is
    not http(s) with a host and a valid port."""
    try:
        u = urlsplit(url)
        port = u.port
    except ValueError as e:
        raise ValueError(f"url: {e}") from None
    host = host_of(u.netloc)
    if u.scheme not in SCHEMES or host is None:
        raise ValueError("url is not an http(s) URL with a host")
    netloc = u.netloc.rpartition("@")[2]
    if netloc != u.netloc:                                            # userinfo: never recorded
        url = urlunsplit(u._replace(netloc=netloc))
    what = what_text(url)
    if sent and sent.lower() != netloc.lower():
        what += f" (Host: {what_text(sent)})"
    spec = M.PortSpec(port=SCHEMES[u.scheme] if port is None else port, state="open", service=u.scheme)
    return map_host(host), spec, what


def place_text(url: Any) -> str:
    """`, at <url>`, the end of a fact's value that says where a thing stands; "" for a value that is no URL."""
    try:
        return f", at {endpoint(url)[2]}" if isinstance(url, str) else ""
    except ValueError:
        return ""


def map_host(name: str) -> str:
    """`name`, an address or a hostname, as the map keys its host. ValueError for what is neither."""
    if (key := address_key(name)) is not None:
        return key
    name = hostname(name)
    if not _NAME.fullmatch(name):
        raise ValueError(f"host {name[:80]!r} is neither an IP address nor a hostname")
    return name


def field(result: dict[str, Any], key: str, kind: type, *, required: bool = False, nullable: bool = False) -> Any:
    """Field `key` of a result, None when absent, or null and `nullable`. ValueError for a `required` one that is absent
    and for another type: a null is one, and so is a boolean where an integer is asked for."""
    v = result.get(key, _MISSING)
    if v is _MISSING:
        if required:
            raise ValueError(f"{key} missing")
        return None
    if v is None and nullable:
        return None
    if not isinstance(v, kind) or isinstance(v, bool):
        raise ValueError(f"{key} is not {_KIND.get(kind, kind.__name__)}")  # noqa: TRY004 - a malformed file is the ingest contract's ValueError
    return v


_KIND = {int: "an integer", str: "a string", list: "a list", dict: "an object"}


def strings(result: dict[str, Any], key: str, *, nullable: bool = False) -> list[str]:
    """Field `key` as a list of strings, [] where `field` gives None. ValueError for another type."""
    v = field(result, key, list, nullable=nullable) or []
    if not all(isinstance(x, str) for x in v):
        raise ValueError(f"{key} is not a list of strings")
    return v


def status_text(status: int) -> str:
    if not 100 <= status <= 999:
        raise ValueError(f"status {status} is no HTTP status")
    return f"status {status}"


def size_text(key: str, n: int) -> str:
    if n < 0:
        raise ValueError(f"{key} {n} is below 0")
    return f"{key} {n}"


def json_lines(text: str, what: str) -> list[dict[str, Any]]:
    """The objects of a JSON-lines file, blank lines skipped. ValueError for a line that is no JSON object, a cut last
    line included. `what` names the format in the refusal."""
    out: list[dict[str, Any]] = []
    for n, line in enumerate(text.removeprefix("\ufeff").split("\n"), 1):
        if not line.strip():
            continue
        try:
            obj = json.loads(line)
        except (ValueError, RecursionError) as e:
            raise ValueError(f"not {what}: line {n}: {e}") from None
        if not isinstance(obj, dict):
            raise ValueError(f"not {what}: line {n}: a line is one JSON object")  # noqa: TRY004 - a malformed file is the ingest contract's ValueError
        out.append(obj)
    return out
