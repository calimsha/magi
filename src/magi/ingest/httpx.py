"""httpx JSON lines (`httpx -json`) read into one `map.upsert_host` a host, with the port each probe answered on and a
fact for each reply of an endpoint. The host is the one the probed URL names, never one of a redirect, of the final
URL or of a resolved address.

Not read are the run's input, the resolved addresses, the headers, the bodies and any hash but the favicon's. Of a
certificate the fact names the issuer and the alternative names, as `tlsx` reads them, and nothing when the pod's
gateway minted it. A malformed line refuses the whole file (ValueError)."""
from __future__ import annotations

import re
from typing import Any

from magi.state import models as M

from . import tlsx as TX
from . import web as W

TECH_MAX = 20           # the technologies a fact names
_HASH = re.compile(r"-?[0-9]{1,19}")     # an mmh3 hash, as httpx writes it


def parse_httpx_json(text: str, *, source: str = "", confidence: M.Confidence = "medium") -> list[dict]:
    ports: dict[str, dict[int, M.PortSpec]] = {}
    facts: dict[str, dict[tuple[str, str], M.FactSpec]] = {}
    for n, probe in enumerate(W.json_lines(text, "httpx JSON"), 1):
        try:
            seen = _observed(probe)
        except ValueError as e:
            raise ValueError(f"not httpx JSON: probe {n}: {e}") from None
        if seen is None:
            continue
        host, port, fact = seen
        ports.setdefault(host, {}).setdefault(port.port, port)
        facts.setdefault(host, {}).setdefault((fact.what, fact.value), fact)
    return [M.MapUpsertHost(host=host, ports=[*ports[host].values()], facts=[*facts[host].values()], source=source,
                            confidence=confidence).model_dump(exclude={"actor"}, exclude_none=True)
            for host in ports]


def _observed(probe: dict[str, Any]) -> tuple[str, M.PortSpec, M.FactSpec] | None:
    """(map host, port, fact) of one probe; None for a probe that failed."""
    failed = probe.get("failed", False)
    if not isinstance(failed, bool):
        raise ValueError("failed is not a boolean")  # noqa: TRY004 - a malformed file is the ingest contract's ValueError
    if failed:
        return None
    host, port, what = W.endpoint(W.field(probe, "url", str, required=True))
    return host, port, M.FactSpec(what=what, value=_reply(probe), method="httpx")


def _reply(probe: dict[str, Any]) -> str:
    parts = [W.status_text(W.field(probe, "status_code", int, required=True))]
    for label, key in (("length", "content_length"), ("words", "words"), ("lines", "lines")):
        if (n := W.field(probe, key, int)) is not None:
            parts.append(W.size_text(label, n))
    for label, key in (("content-type", "content_type"), ("title", "title"), ("server", "webserver"),
                       ("redirect", "location"), ("final-url", "final_url")):
        if s := W.field(probe, key, str):
            parts.append(f"{label} {W.value_text(s)}")
    if tech := W.strings(probe, "tech"):
        parts.append("tech " + W.list_text(tech[:TECH_MAX]))
    if (icon := _favicon(probe)) is not None:
        parts.append(f"favicon {icon}")
    if cert := W.field(probe, "tls", dict, nullable=True):
        try:
            issuer, san = (None, None) if TX.minted(cert) else (TX.issuer_text(cert), TX.san_text(cert))
        except ValueError as e:
            raise ValueError(f"tls: {e}") from None
        parts += [f"{label} {text}" for label, text in (("cert-issuer", issuer), ("cert-san", san)) if text]
    if provider := W.field(probe, "cdn_name", str):     # of type `cdn`, `waf` or `cloud`: a WAF is written `cdn` too
        parts.append(f"{'cloud' if W.field(probe, 'cdn_type', str) == 'cloud' else 'cdn'} {W.value_text(provider)}")
    return ", ".join(parts)


def _favicon(probe: dict[str, Any]) -> str | None:
    """The favicon's mmh3 hash, None when there is none. httpx writes it as a string, and an integer is read too."""
    v = probe.get("favicon")
    if v is None or v == "":
        return None
    if isinstance(v, str) and _HASH.fullmatch(v):
        return str(int(v))
    if isinstance(v, int) and not isinstance(v, bool):
        return str(v)
    raise ValueError("favicon is not an integer hash")
