"""naabu JSON lines (`naabu -json -o <file>`) read into one `map.upsert_host` an address, with the ports found open on
it and the names it was scanned by. naabu names no service, so none is recorded.

A port that the gateway's proxy answers on (`proxied`) is not recorded open: a fact says that it was not read. A
malformed line refuses the whole file (ValueError)."""
from __future__ import annotations

from collections.abc import Container
from typing import Any

from magi.addresses import address_key
from magi.state import models as M

from . import web as W


def parse_naabu_json(text: str, *, source: str = "", confidence: M.Confidence = "high", proxied: Container[str | None] = ()) -> list[dict]:
    ports: dict[str, dict[tuple[int, str], M.PortSpec]] = {}
    names: dict[str, set[str]] = {}
    unread: dict[str, dict[int, M.FactSpec]] = {}
    for n, line in enumerate(W.json_lines(text, "naabu JSON"), 1):
        try:
            ip, port, name = _observed(line)
        except ValueError as e:
            raise ValueError(f"not naabu JSON: line {n}: {e}") from None
        found = ports.setdefault(ip, {})
        if W.at_proxy(ip, port.port, port.proto, proxied):
            unread.setdefault(ip, {})[port.port] = W.not_read(port.port, "naabu")
        else:
            found.setdefault((port.port, port.proto), port)
        if name:
            names.setdefault(ip, set()).add(name)
    return [M.MapUpsertHost(host=ip, hostnames=sorted(names.get(ip, ())), ports=[*ports[ip].values()],
                            facts=[*unread.get(ip, {}).values()], source=source,
                            confidence=confidence).model_dump(exclude={"actor"}, exclude_none=True)
            for ip in ports]


def _observed(line: dict[str, Any]) -> tuple[str, M.PortSpec, str | None]:
    """(address, port, the name it was scanned by) of one open port; no name where naabu was given the address."""
    raw = W.field(line, "ip", str, required=True)
    if (ip := address_key(raw)) is None:
        raise ValueError(f"ip {raw[:80]!r} is no address")
    port = W.field(line, "port", int, required=True)
    if not 0 <= port <= 65535:
        raise ValueError(f"port {port} is out of range")
    proto = (W.field(line, "protocol", str) or "tcp").lower()
    if proto not in ("tcp", "udp"):
        raise ValueError(f"protocol {proto[:20]!r} is neither tcp nor udp")
    name = W.field(line, "host", str)
    host = W.map_host(name) if name else None
    spec = M.PortSpec(port=port, proto="udp" if proto == "udp" else "tcp", state="open")
    return ip, spec, host if host and address_key(host) is None else None
