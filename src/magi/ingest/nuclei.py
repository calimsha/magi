"""nuclei's results, as JSON lines (`-jsonl`, `-jle`) or one array (`-je`), read into one `map.upsert_host` a host,
with a fact for each template that matched at an endpoint. A match is a lead to verify, so its confidence is low.

Never read are `extracted-results`, `request`, `response`, `curl-command`, `matched-line`, `meta` and `interaction`:
they hold what the target answered and what a template sent, an extracted token among them.

A template may ask an address of its own, or be led to one. A match at another host than the one nuclei was given is a
fact of the given host that names the address, and `placed` moves it to that other host where its caller holds it.

`nuclei-default-logins` is no result of a scan. It says of an endpoint which of its products ship a default login and
which may be tried or were (`exec/pipelines.py`, "Default logins")."""
from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import PurePosixPath
from typing import Any
from urllib.parse import urlsplit

from magi.addresses import host_of
from magi.state import models as M
from magi.state import replies as RP

from . import web as W
from .directory import json_doc

_METHOD = "nuclei"
_PORTS = {**W.SCHEMES, "ws": 80, "wss": 443}
_NO_HOST = frozenset({"file"})       # the result types that scan the pod's own files


@dataclass
class _Match:
    """One template's matches on one endpoint, which are one fact: its value's parts before and after the matchers."""
    head: list[str]
    tail: list[str]
    matchers: set[str] = field(default_factory=set)

    def value(self) -> str:
        mid = ["matchers " + _listed(sorted(self.matchers))] if self.matchers else []
        return ", ".join(self.head + mid + self.tail) or "matched"


def parse_nuclei_jsonl(text: str, *, source: str = "", confidence: M.Confidence = "low") -> list[dict]:
    ports: dict[str, dict[int, M.PortSpec]] = {}
    matches: dict[str, dict[str, _Match]] = {}
    for n, result in enumerate(_results(text), 1):
        try:
            seen = _observed(result)
        except ValueError as e:
            raise ValueError(f"not nuclei JSON: result {n}: {e}") from None
        if seen is None:
            continue
        host, port, what, described, matcher = seen
        hp = ports.setdefault(host, {})
        if port is not None and (port.port not in hp or (hp[port.port].service is None and port.service)):
            hp[port.port] = port
        m = matches.setdefault(host, {}).setdefault(what, _Match(*described))
        if matcher:
            m.matchers.add(matcher)
    return [M.MapUpsertHost(host=host, ports=[*ports[host].values()], source=source, confidence=confidence,
                            facts=[M.FactSpec(what=what, value=m.value(), method=_METHOD) for what, m in ms.items()]
                            ).model_dump(exclude={"actor"}, exclude_none=True)
            for host, ms in matches.items()]


def placed(events: Iterable[dict], holds: Callable[[str], bool]) -> list[dict]:
    """`events` with each match at another host than its record's moved to the record of that host, with the port it was
    at, where `holds` is true of that host."""
    out: list[dict] = []
    moved: dict[str, tuple[dict, dict[int, dict], dict[str, None]]] = {}        # host -> a record it came of, its ports, its facts
    for ev in events:
        facts, kept = (ev.get("facts") or ()) if ev["kind"] == "map.upsert_host" else (), []
        for f in facts:
            ours = isinstance(f, str) and f.endswith(f"|{_METHOD}")         # `FactSpec.spec`, as every parser's
            at = _elsewhere(ev["host"], f.partition("=")[0].partition(" ")[2]) if ours else None
            if at is None or not holds(at[0]):
                kept.append(f)
                continue
            _, ports, matches = moved.setdefault(at[0], (ev, {}, {}))
            ports[at[1].port] = at[1].model_dump(exclude_none=True)
            matches[f] = None
        if len(kept) == len(facts):
            out.append(ev)
        elif kept:
            out.append({**ev, "facts": kept})
    for host, (ev, ports, matches) in moved.items():
        own = next((n for n, x in enumerate(out) if x.get("host") == host), None)
        if own is None:
            out.append({**ev, "host": host, "ports": [*ports.values()], "facts": [*matches]})
        else:
            out[own] = {**out[own], "ports": [*out[own]["ports"], *ports.values()],
                        "facts": [*dict.fromkeys((*out[own]["facts"], *matches))]}
    return out


def parse_default_logins(text: str, *, source: str = "", confidence: M.Confidence = "low") -> list[dict]:
    hosts: dict[str, dict[str, str]] = {}
    for n, line in enumerate(W.json_lines(text, "default logins"), 1):
        try:
            host, _, endpoint = _target({"host": line.get("endpoint")})
            if not (products := W.strings(line, "default-logins")):
                raise ValueError("no product")
            trying, tried, logins = W.strings(line, "to-try"), W.strings(line, "tried"), W.field(line, "logins", int)
            of_account = W.field(line, "of-account", int)       # the most logins of one account name a service is sent
        except ValueError as e:
            raise ValueError(f"not default logins: result {n}: {e}") from None
        # the last line of an endpoint counts: a check's file says `none tried` of each first, then what each scan tries
        hosts.setdefault(host, {})[RP.ships(endpoint)] = (
            f"tried once, asked {_listed(tried)}" if tried else
            f"none tried, product {_listed(products)}"
            + (f", to-try {_listed(trying)}{f', logins {logins}' if logins else ''}{f', of-account {of_account}' if of_account else ''}" if trying else ""))
    return [M.MapUpsertHost(host=host, source=source, confidence=confidence,
                            facts=[M.FactSpec(what=what, value=value, method=_METHOD) for what, value in facts.items()]
                            ).model_dump(exclude={"actor"}, exclude_none=True)
            for host, facts in hosts.items()]


def _results(text: str) -> list[dict[str, Any]]:
    if text.removeprefix("\ufeff").lstrip().startswith("["):
        doc = json_doc(text.removeprefix("\ufeff"), "nuclei JSON")
        if not isinstance(doc, list) or not all(isinstance(r, dict) for r in doc):
            raise ValueError("not nuclei JSON: an export is one array of result objects")
        return doc
    return W.json_lines(text, "nuclei JSON")


def _observed(r: dict[str, Any]) -> tuple[str, M.PortSpec | None, str, tuple[list[str], list[str]], str | None] | None:
    """(map host, port, fact `what`, the value's parts, matcher name) of one result. None for one that matched nothing,
    which `-ms` writes too, and for one that scanned the pod's own files."""
    status = r.get("matcher-status")
    if status is not None and not isinstance(status, bool):
        raise ValueError("matcher-status is not a boolean")
    kind = W.field(r, "type", str)
    if status is False or kind in _NO_HOST:
        return None
    template = W.field(r, "template-id", str, required=True)
    if not template.strip():
        raise ValueError("template-id is empty")
    described = _described(W.field(r, "info", dict) or {}, W.field(r, "template", str) or "")
    host, port, endpoint = _target(r)
    # a result that names no target given, as a self-contained template's, stays at the host it matched at
    if (at := r.get("matched-at")) and (r.get("host") or r.get("url")):
        given, _, _ = _target({k: v for k, v in r.items() if k != "matched-at"})
        if _elsewhere(given, at) is not None:
            host, port, endpoint = given, None, W.what_text(at)
    # `nuclei:` first, so that a template named for a CVE is not read as a CVE fact (`state/cve.py`)
    return host, port, f"nuclei:{W.what_text(template)} {endpoint}", described, W.field(r, "matcher-name", str)


def _elsewhere(host: str, address: str) -> tuple[str, M.PortSpec] | None:
    """(map host, port) of the `address` a match was at, None when that is on `host`, and for a text that names no port,
    such as the question of a dns template: that is no address that was asked."""
    try:
        u = urlsplit(address if "://" in address else f"//{address}")
        name, port = host_of(u.netloc), u.port or _PORTS.get(u.scheme)
        at = None if name is None or port is None else W.map_host(name)
    except ValueError:
        return None
    if at is None or port is None or at == host:
        return None
    return at, M.PortSpec(port=port, state="open", service=u.scheme if u.scheme in W.SCHEMES else None)


def _target(r: dict[str, Any]) -> tuple[str, M.PortSpec | None, str]:
    """(map host, port, encoded endpoint) of a result's target. The resolved address (`ip`) is never the host."""
    at, url = W.field(r, "matched-at", str), W.field(r, "url", str)
    for cand in (at, url):
        if cand and W.is_web_url(cand):
            return W.endpoint(cand)
    raw = W.field(r, "host", str) or at or url
    if not raw:
        raise ValueError("no host: matched-at, url and host are missing")
    if W.is_web_url(raw):
        return W.endpoint(raw)
    host, port = _host_port(raw)
    if (p := _port(r.get("port"))) is not None:
        port = p
    spec = None if port is None else M.PortSpec(port=port, state="open")
    return host, spec, W.what_text(at or url or _joined(host, port))


def _host_port(raw: str) -> tuple[str, int | None]:
    """(map host, port) of `host`, `host:port` or `[v6]:port`."""
    try:
        return W.map_host(raw), None
    except ValueError:
        pass
    try:
        u = urlsplit("//" + raw)
        port = u.port
    except ValueError as e:
        raise ValueError(f"host: {e}") from None
    host = host_of(u.netloc)
    if host is None or u.path or u.query or u.fragment or "@" in u.netloc:
        raise ValueError(f"host {raw[:80]!r} is no host or host:port")
    return W.map_host(host), port


def _port(raw: Any) -> int | None:
    """A result's `port` field, which nuclei writes as a string of digits; None when absent or empty."""
    if raw is None or raw == "":
        return None
    if isinstance(raw, str) and raw.isdigit():
        raw = int(raw)
    if isinstance(raw, int) and not isinstance(raw, bool) and 0 <= raw <= 65535:
        return raw
    raise ValueError(f"port {str(raw)[:20]!r} is no port")


def _joined(host: str, port: int | None) -> str:
    if port is None:
        return host
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


def _described(info: dict[str, Any], template: str) -> tuple[list[str], list[str]]:
    """The parts of a fact's value that a template's `info` and its file `template` give, those before the matchers and
    those after."""
    head = [f"{label} {W.value_text(s)}" for label in ("severity", "name") if (s := W.field(info, label, str))]
    cls = W.field(info, "classification", dict, nullable=True) or {}
    tail = [f"{label} {_listed([x.upper() for x in ids])}" for label, key in (("cve", "cve-id"), ("cwe", "cwe-id"))
            if (ids := _texts(cls.get(key), "a classification id"))]
    tail += [f"class {W.value_text(d)}"] if (d := _directory(template)) else []
    tail += [f"tags {_listed(tags)}"] if (tags := _texts(info.get("tags"), "a tag")) else []
    return head, tail


def _directory(template: str) -> str:
    """The directory of a template's file under nuclei's own templates, '' for one that lies outside them."""
    parts = PurePosixPath(template).parts[:-1]
    return "" if template.startswith("/") or ".." in parts else "/".join(parts)


def _texts(raw: Any, what: str) -> list[str]:
    """The texts of a field that holds one string, a list of them or null. `what` names one in the refusal."""
    if raw is None:
        return []
    items = [raw] if isinstance(raw, str) else raw
    if not isinstance(items, list) or not all(isinstance(x, str) for x in items):
        raise ValueError(f"{what} is not a string")
    return [x.strip() for x in items if x.strip()]


def _listed(items: list[str]) -> str:
    return W.list_text(items)
