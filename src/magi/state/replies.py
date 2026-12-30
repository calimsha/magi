"""The value of a scan's fact, read as the parsers of `ingest/` write it: parts of `label text` joined by `, `, each
text percent-encoded, a list of values joined by `;`. What a value is worth is decided in `rank.py`."""
from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from functools import lru_cache
from typing import Final, NamedTuple
from urllib.parse import unquote, urlsplit

from magi.addresses import host_of

WEB: Final = frozenset({"status", "length", "words", "lines", "content-type", "title", "server", "redirect", "final-url",
                        "tech", "favicon", "cert-issuer", "cert-san", "cdn", "cloud"})
# the clouds of cdncheck v1.4.0 (`cloud` in its sources_data.json)
CLOUDS: Final = frozenset({"arvancloud", "aws", "azure", "gabia", "google", "hostway", "ktcloud", "navercloud", "nhncloud",
                           "office365", "oracle", "zscaler"})
NUCLEI: Final = frozenset({"severity", "name", "matchers", "cve", "cwe", "class", "tags"})
SHIPS: Final = frozenset({"product", "to-try", "logins", "of-account"})      # of a fact about default logins
TLS: Final = frozenset({"issuer", "subject-cn", "san", "not-after", "version"})
TLS_FLAGS: Final = frozenset({"self-signed", "expired", "mismatched"})      # what tlsx says of a certificate, after its labels
_VERSIONED = re.compile(r"[:/]\s*v?\d+(?:\.\d+)+|:\s*\d")


def parts(value: str, labels: frozenset[str]) -> dict[str, str]:
    """The parts of `value` by label, not decoded. A piece that starts with no label or repeats one goes on the text
    before it, so a title with a `, ` in it stays whole."""
    out: dict[str, str] = {}
    last = ""
    for piece in value.split(", "):
        label, _, rest = piece.partition(" ")
        if label in labels and label not in out:
            out[label] = rest
            last = label
        elif last:
            out[last] += f", {piece}"
    return out


def listed(raw: str | None) -> tuple[str, ...]:
    """A `;` joined list of encoded values, decoded."""
    return tuple(x for x in map(decoded, raw.split(";")) if x) if raw else ()


def fact_parts(method: str, value: str) -> dict[str, str]:
    """The parts of a fact's `value` as the parser of `method` writes them, decoded."""
    labels = {"httpx": WEB, "nuclei": NUCLEI, "tlsx": TLS | TLS_FLAGS}.get(method, frozenset())
    return {label: decoded(text) for label, text in parts(value, labels).items()}


def asked(what: str) -> str:
    """The URL to ask for the fact named `what`, the `=` and `|` that its parser escaped restored. "" for an answer to
    another Host header, noted after a blank: asked by the URL alone, the server answers for another site."""
    return "" if " " in what else what.replace("%3D", "=").replace("%7C", "|")


def certificate(what: str, value: str) -> tuple[int, tuple[str, ...]] | None:
    """The port whose certificate a fact tells of, from a `tls:<port>` fact or a web reply, and the names it holds, its
    subject's first in a `tls:` fact."""
    if (port := what.removeprefix("tls:")) != what and port.isdigit():
        said = parts(value, TLS)
        return (int(port), listed(";".join(filter(None, (said.get("subject-cn"), said.get("san")))))) if said else None
    w = web(what, value)
    return (w.port, w.san) if w is not None and (w.san or w.issuer) else None


def names(what: str, value: str) -> tuple[str, ...]:
    """The names that a fact gives its host: those of its certificate and the host that a web port redirects to."""
    held = certificate(what, value)
    w = web(what, value)
    led = (decoded(value),) if what.startswith("redirect:") else (w.redirect, w.final) if w is not None else ()
    return (*(held[1] if held else ()), *(h for url in led if "//" in url and (h := host_of(url)) is not None))


def edge(value: str) -> str:
    """The CDN or WAF that an `httpx` reply names in front of its endpoint, lower case. A provider that is a cloud too
    counts as none: each address of it is a customer's own."""
    name = decoded(parts(value, WEB).get("cdn", "")).lower()
    return "" if name in CLOUDS else name


def tech_name(tech: str) -> str:
    """The product a technology names, lower case without its version: `nginx` for `Nginx:1.18.0`."""
    return tech.split(":", 1)[0].strip().lower()


def web_tech(value: str) -> tuple[str, ...]:
    """The products among the technologies of an `httpx` reply, each once, in httpx's order."""
    return tuple(dict.fromkeys(n for t in listed(parts(value, WEB).get("tech")) if (n := tech_name(t))))


def matched_tags(value: str) -> tuple[str, ...]:
    """The tags of the template that a `nuclei` match names, lower case, each once."""
    return tuple(dict.fromkeys(tag.lower() for tag in listed(parts(value, NUCLEI).get("tags"))))


_SHIPS = "default-login "


def ships(endpoint: str) -> str:
    """The name of the fact that says which products of `endpoint` ship a default login."""
    return f"{_SHIPS}{endpoint}"


class Shipped(NamedTuple):
    """What a fact named by `ships` says of its endpoint. A count that the fact does not give is 0."""
    endpoint: str
    to_try: tuple[str, ...]     # the products whose default login may be tried
    logins: int                 # how many logins that sends
    of_account: int             # the most of them that one service is sent for one account name
    tried: bool                 # a check for default logins ran on it


def shipped(what: str, value: str) -> Shipped | None:
    if not what.startswith(_SHIPS):
        return None
    said = parts(value, SHIPS)
    logins, of_account = (int(n) if (n := said.get(label, "")).isdigit() else 0 for label in ("logins", "of-account"))
    return Shipped(what.removeprefix(_SHIPS), listed(said.get("to-try")), logins, of_account, value.startswith("tried once"))


def port_names(port: Mapping) -> tuple[str, ...]:
    """What the `service` and the `product` of an open port call it, lower case, each once."""
    return tuple(dict.fromkeys(n for k in ("service", "product") if (n := str(port.get(k) or "").strip().lower())))


@lru_cache(maxsize=4096)
def version_named(text: str) -> bool:
    """Whether a technology or a server header names a version (`nginx:1.18.0`, `Apache/2.4.41`)."""
    return _VERSIONED.search(text) is not None


@dataclass(frozen=True, slots=True)
class Web:
    """The reply `httpx` recorded for one endpoint."""
    scheme: str
    port: int
    status: int
    title: str
    server: str
    redirect: str
    final: str
    url: str
    host: str
    path: str
    tech: tuple[str, ...]
    favicon: str
    issuer: str
    type: str
    length: str
    san: tuple[str, ...]            # the names its certificate lists


def decoded(text: str) -> str:
    """`text` percent-decoded and stripped."""
    return (unquote(text) if "%" in text else text).strip()


def _address(url: str) -> tuple[str, str, int, str] | None:
    """(scheme, host, port, path) of a web reply's URL, None when no port can be read from it. Only a URL with userinfo
    or an IPv6 literal needs `urlsplit`."""
    scheme, _, rest = url.partition("://")
    netloc, slash, path = rest.partition("/")
    if "@" in netloc or "[" in netloc:
        try:
            u = urlsplit(url)
            return u.scheme, host_of(u.netloc) or "", u.port or (443 if u.scheme == "https" else 80), u.path
        except ValueError:
            return None
    _, colon, port = netloc.partition(":")
    if colon and not (port.isascii() and port.isdigit() and int(port) <= 65535):
        return None
    return (scheme, host_of(netloc) or "", int(port) if colon else (443 if scheme == "https" else 80),
            slash + path.partition("?")[0].partition("#")[0])


def web(what: str, value: str) -> Web | None:
    """The `httpx` reply that a fact records: it is named by the endpoint's URL and its value starts with `status`."""
    if not (what.startswith(("http://", "https://")) and value.startswith("status ")):
        return None
    url = unquote(what) if "%" in what else what
    if (at := _address(url)) is None:
        return None
    p = parts(value, WEB)
    status = p.get("status", "")
    return Web(at[0], at[2], int(status) if status.isdigit() else 0, decoded(p.get("title", "")), decoded(p.get("server", "")),
                decoded(p.get("redirect", "")), decoded(p.get("final-url", "")), url, at[1], at[3], listed(p.get("tech")),
                p.get("favicon", "").strip(), decoded(p.get("cert-issuer", "")), decoded(p.get("content-type", "")),
                p.get("length", ""), listed(p.get("cert-san")))


def web_names(what: str, value: str) -> tuple[int, tuple[str, ...]] | None:
    """The port of the `httpx` reply that a fact records, and the names in it: title, server header and technologies."""
    w = web(what, value)
    return None if w is None else (w.port, tuple(n for n in (w.title, w.server, *w.tech) if n))
