"""ffuf JSON (`ffuf -of json`, or `-of ejson`) read into one `map.upsert_host` a host, with the port each result was
fetched on and a fact for each reply of an endpoint. The host is the one the request went to: a redirect or a Host
header names none, though a fact names the Host header sent where it is not the URL's.

Not read are the run's `commandline` and `config` and a result's `input` (headers, cookies and the words tried). A
malformed result refuses the whole file (ValueError)."""
from __future__ import annotations

from typing import Any

from magi.state import models as M

from . import web as W
from .directory import json_doc


def parse_ffuf_json(text: str, *, source: str = "", confidence: M.Confidence = "medium") -> list[dict]:
    doc = json_doc(text, "ffuf JSON")
    results = doc.get("results") if isinstance(doc, dict) else None
    if not isinstance(results, list):
        raise ValueError("not ffuf JSON: expected the object `ffuf -of json` writes, with a `results` list")  # noqa: TRY004 - a malformed file is the ingest contract's ValueError
    ports: dict[str, dict[int, M.PortSpec]] = {}
    facts: dict[str, dict[tuple[str, str], M.FactSpec]] = {}
    for i, result in enumerate(results):
        try:
            host, port, fact = _observed(result)
        except ValueError as e:
            raise ValueError(f"not ffuf JSON: results[{i}]: {e}") from None
        ports.setdefault(host, {}).setdefault(port.port, port)
        facts.setdefault(host, {}).setdefault((fact.what, fact.value), fact)
    return [M.MapUpsertHost(host=host, ports=[*ports[host].values()], facts=[*facts[host].values()], source=source,
                            confidence=confidence).model_dump(exclude={"actor"}, exclude_none=True)
            for host in ports]


def _observed(result: Any) -> tuple[str, M.PortSpec, M.FactSpec]:
    if not isinstance(result, dict):
        raise ValueError("a result is an object")  # noqa: TRY004 - a malformed file is the ingest contract's ValueError
    host, port, what = W.endpoint(W.field(result, "url", str, required=True), W.field(result, "host", str))
    return host, port, M.FactSpec(what=what, value=_reply(result), method="ffuf")


def _reply(result: dict[str, Any]) -> str:
    parts = [W.status_text(W.field(result, "status", int, required=True))]
    for key in ("length", "words", "lines"):
        n: int | None = W.field(result, key, int, required=key == "length")
        if n is not None:
            parts.append(W.size_text(key, n))
    for label, key in (("content-type", "content-type"), ("redirect", "redirectlocation")):
        if s := W.field(result, key, str):
            parts.append(f"{label} {W.value_text(s)}")
    return ", ".join(parts)
