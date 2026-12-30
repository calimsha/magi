"""katana JSON lines (`katana -jsonl -o <file>`) read into one `map.upsert_host` a host, with the port each fetched
URL answered on and a fact for each reply of an endpoint. The host is the one the crawled URL names, never one of a
redirect or of the page that linked it.

Never read are the `raw` text of the request and the response and the response's `body`, which hold what was sent and
what the target answered, nor any header but the content type and the redirect. A malformed line refuses the whole
file (ValueError)."""
from __future__ import annotations

from typing import Any

from magi.state import models as M

from . import web as W


def parse_katana_jsonl(text: str, *, source: str = "", confidence: M.Confidence = "medium") -> list[dict]:
    ports: dict[str, dict[int, M.PortSpec]] = {}
    facts: dict[str, dict[tuple[str, str], M.FactSpec]] = {}
    for n, line in enumerate(W.json_lines(text, "katana JSON"), 1):
        try:
            host, port, fact = _observed(line)
        except ValueError as e:
            raise ValueError(f"not katana JSON: line {n}: {e}") from None
        held = ports.setdefault(host, {})
        if port is not None:
            held.setdefault(port.port, port)
        facts.setdefault(host, {}).setdefault((fact.what, fact.value), fact)
    return [M.MapUpsertHost(host=host, ports=[*ports[host].values()], facts=[*facts[host].values()], source=source,
                            confidence=confidence).model_dump(exclude={"actor"}, exclude_none=True)
            for host in ports]


def _observed(line: dict[str, Any]) -> tuple[str, M.PortSpec | None, M.FactSpec]:
    """(map host, port, fact) of one crawled URL. One that katana did not fetch has no port: nothing showed it open, and
    another tool may have recorded it closed."""
    request = W.field(line, "request", dict, required=True)
    host, port, what = W.endpoint(W.field(request, "endpoint", str, required=True))
    response = W.field(line, "response", dict)
    fetched = response is not None and W.field(response, "status_code", int) is not None
    return host, port if fetched else None, M.FactSpec(what=what, value=_reply(response), method="katana")


def _reply(response: dict[str, Any] | None) -> str:
    if response is None or (status := W.field(response, "status_code", int)) is None:
        return "not fetched"
    parts = [W.status_text(status)]
    if (n := W.field(response, "content_length", int)) is not None:
        parts.append(W.size_text("length", n))
    headers = {k.lower(): v for k, v in (W.field(response, "headers", dict) or {}).items()}
    for label, key in (("content-type", "content-type"), ("redirect", "location")):
        if s := W.field(headers, key, str):
            parts.append(f"{label} {W.value_text(s)}")
    return ", ".join(parts)
