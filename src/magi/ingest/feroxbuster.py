"""feroxbuster JSON lines (`feroxbuster --json -o <file>`) read into one `map.upsert_host` a host, with the port each
response came on and a fact for each reply of an endpoint. The host is the one the URL names, never one of a redirect.

Not read are the run's configuration (its wordlist, proxy, headers and client certificate) and any response header but
the content type and the redirect. A malformed line refuses the whole file (ValueError)."""
from __future__ import annotations

from typing import Any

from magi.state import models as M

from . import web as W


def parse_feroxbuster_json(text: str, *, source: str = "", confidence: M.Confidence = "medium") -> list[dict]:
    ports: dict[str, dict[int, M.PortSpec]] = {}
    facts: dict[str, dict[tuple[str, str], M.FactSpec]] = {}
    for n, line in enumerate(W.json_lines(text, "feroxbuster JSON"), 1):
        try:
            seen = _observed(line)
        except ValueError as e:
            raise ValueError(f"not feroxbuster JSON: line {n}: {e}") from None
        if seen is None:
            continue
        host, port, fact = seen
        ports.setdefault(host, {}).setdefault(port.port, port)
        facts.setdefault(host, {}).setdefault((fact.what, fact.value), fact)
    return [M.MapUpsertHost(host=host, ports=[*ports[host].values()], facts=[*facts[host].values()], source=source,
                            confidence=confidence).model_dump(exclude={"actor"}, exclude_none=True)
            for host in ports]


def _observed(line: dict[str, Any]) -> tuple[str, M.PortSpec, M.FactSpec] | None:
    """(map host, port, fact) of a `response` line, None for any other line."""
    if W.field(line, "type", str, required=True) != "response":
        return None
    wildcard = line.get("wildcard", False)
    if not isinstance(wildcard, bool):
        raise ValueError("wildcard is not a boolean")  # noqa: TRY004 - a malformed file is the ingest contract's ValueError
    if wildcard:                        # the server's answer to any path, so no endpoint
        return None
    host, port, what = W.endpoint(W.field(line, "url", str, required=True))
    return host, port, M.FactSpec(what=what, value=_reply(line), method="feroxbuster")


def _reply(line: dict[str, Any]) -> str:
    parts = [W.status_text(W.field(line, "status", int, required=True))]
    for label, key in (("length", "content_length"), ("words", "word_count"), ("lines", "line_count")):
        if (n := W.field(line, key, int)) is not None:
            parts.append(W.size_text(label, n))
    headers = {k.lower(): v for k, v in (W.field(line, "headers", dict) or {}).items()}
    for label, key in (("content-type", "content-type"), ("redirect", "location")):
        if s := W.field(headers, key, str):
            parts.append(f"{label} {W.value_text(s)}")
    return ", ".join(parts)
