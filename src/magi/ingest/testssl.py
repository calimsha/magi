"""testssl.sh flat JSON (`testssl --jsonfile`, `-oj`) read into one `map.upsert_host` a host, with a fact
`testssl:<port> <id>` for each entry of a severity in `KEPT`. An entry is an observation, never a finding of the
ledger. The host is the name testssl was given where `ip` holds one (`<name>/<address>`), else the address.

Nothing is recorded of a host and port whose certificate the pod's gateway issued, since testssl tested the gateway's
TLS. The nested form of `--json-pretty` and a malformed entry refuse the whole file (ValueError)."""
from __future__ import annotations

import json
from typing import Any

from magi.engagement.models import GATEWAY_CA
from magi.state import models as M

from . import web as W

KEPT = frozenset({"LOW", "MEDIUM", "HIGH", "CRITICAL"})     # the severities that are observations


def parse_testssl_json(text: str, *, source: str = "", confidence: M.Confidence = "medium") -> list[dict]:
    try:
        entries = json.loads(text.removeprefix("\ufeff"))
    except (ValueError, RecursionError) as e:
        raise ValueError(f"not testssl JSON: {e}") from None
    if not isinstance(entries, list) or not all(isinstance(e, dict) for e in entries):
        raise ValueError("not testssl JSON: the file is one array of objects")
    ports: dict[str, dict[int, M.PortSpec]] = {}
    minted = [(e.get("ip"), e.get("port")) for e in entries if str(e.get("id")).split(" ")[0] == "cert_caIssuers"
              and str(e.get("finding")).partition(" (")[0] == GATEWAY_CA]           # `<CN> (<O> from <C>)`
    facts: dict[str, dict[tuple[str, str], M.FactSpec]] = {}
    for n, entry in enumerate(entries, 1):
        try:
            seen = _observed(entry)
        except ValueError as e:
            raise ValueError(f"not testssl JSON: entry {n}: {e}") from None
        if seen is None or (entry["ip"], entry["port"]) in minted:
            continue
        host, port, fact = seen
        ports.setdefault(host, {}).setdefault(port.port, port)
        facts.setdefault(host, {}).setdefault((fact.what, fact.value), fact)
    return [M.MapUpsertHost(host=host, ports=[*ports[host].values()], facts=[*facts[host].values()], source=source,
                            confidence=confidence).model_dump(exclude={"actor"}, exclude_none=True)
            for host in ports]


def _observed(entry: dict[str, Any]) -> tuple[str, M.PortSpec, M.FactSpec] | None:
    """(map host, port, fact) of one entry, None for one whose severity is not kept."""
    severity = W.field(entry, "severity", str, required=True).upper()
    if severity not in KEPT:
        return None
    if not (check := W.field(entry, "id", str, required=True)):
        raise ValueError("id is empty")
    finding = W.field(entry, "finding", str, required=True)
    name, _, address = W.field(entry, "ip", str, required=True).partition("/")
    host = W.map_host((name or address).strip())
    raw = entry.get("port")             # testssl writes a string
    if isinstance(raw, str) and raw.isascii() and raw.isdigit():
        raw = int(raw)
    if not isinstance(raw, int) or isinstance(raw, bool) or not 0 <= raw <= 65535:
        raise ValueError("port is not a port number in range")
    what = f"testssl:{raw} {W.what_text(check)}"
    value = f"{severity.lower()} {W.value_text(finding)}"
    return host, M.PortSpec(port=raw, state="open"), M.FactSpec(what=what, value=value, method="testssl")
