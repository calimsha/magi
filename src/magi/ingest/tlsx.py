"""tlsx JSON lines (`tlsx -json`) read into one `map.upsert_host` a host that completed a handshake, with a fact
`tls:<port>` of its certificate, and one `inventory.upsert` for each name the certificates list. The host is the one
tlsx was given, not the address it resolved to, since names that share an address have certificates of their own.

A listed name is an asset of the inventory, never a target: a shared certificate lists other customers' names too
(ADR-0031). A certificate that the pod's gateway minted is none of the host's, so its line records nothing.

Not read are the resolved address, the chain, the fingerprints, the PEM and the JARM and JA3 hashes. A malformed line
refuses the whole file (ValueError)."""
from __future__ import annotations

from typing import Any

from magi.engagement.models import GATEWAY_CA
from magi.state import models as M

from . import web as W
from .names import name_key

SOURCE = "tlsx"
SAN_MAX = 20            # the subject alternative names a fact names
ASSET_MAX = 100         # the names of one certificate that become inventory entries
_NOT_SET = "0001-"      # the zero time tlsx writes for a certificate it has no validity for
_FLAGS = (("self-signed", "self_signed"), ("expired", "expired"), ("mismatched", "mismatched"))


def parse_tlsx_json(text: str, *, source: str = "", confidence: M.Confidence | None = None) -> list[dict]:
    ports: dict[str, dict[int, M.PortSpec]] = {}
    facts: dict[str, dict[str, M.FactSpec]] = {}
    names: dict[str, None] = {}
    for n, line in enumerate(W.json_lines(text, "tlsx JSON"), 1):
        try:
            seen = _observed(line)
        except ValueError as e:
            raise ValueError(f"not tlsx JSON: line {n}: {e}") from None
        if seen is None:
            continue
        host, port, fact, listed = seen
        ports.setdefault(host, {}).setdefault(port.port, port)
        if fact is not None:
            facts.setdefault(host, {}).setdefault(fact.what, fact)
        names.update(dict.fromkeys(listed))
    out = [M.MapUpsertHost(host=host, ports=[*ports[host].values()], facts=[*facts.get(host, {}).values()],
                           source=source, confidence=confidence or "high").model_dump(
        exclude={"actor"}, exclude_none=True) for host in ports]
    out += [M.InventoryUpsert(asset=name, sources=[SOURCE], confidence=confidence or "medium").model_dump(
        exclude={"actor"}, exclude_none=True) for name in names]
    return out


def _observed(line: dict[str, Any]) -> tuple[str, M.PortSpec, M.FactSpec | None, list[str]] | None:
    """(map host, port, its fact if the line says anything, the names for the inventory) of one line. None for a
    handshake that failed or that the gateway answered."""
    if not _flag(line, "probe_status", default=True) or minted(line):
        return None
    host = W.map_host(W.field(line, "host", str, required=True))
    port = _port(line)
    parts = cert_parts(line)
    if (version := W.field(line, "tls_version", str)) is not None:
        parts.append(f"version {W.value_text(version)}")
    parts += [label for label, key in _FLAGS if _flag(line, key)]
    fact = M.FactSpec(what=f"tls:{port}", value=", ".join(parts), method="tlsx") if parts else None
    listed = [name for raw in W.strings(line, "subject_an", nullable=True) if (name := name_key(raw)) is not None]
    return host, M.PortSpec(port=port, state="open"), fact, listed[:ASSET_MAX]


def minted(cert: dict[str, Any]) -> bool:
    """Whether the pod's gateway minted certificate `cert`, which is then no certificate of the host."""
    return W.field(cert, "issuer_cn", str) == GATEWAY_CA


def cert_parts(cert: dict[str, Any]) -> list[str]:
    """The parts of a fact's value that certificate `cert` gives, by the field names of tlsx. None of one the gateway
    minted."""
    parts: list[str] = []
    if minted(cert):
        return parts
    if (issuer := issuer_text(cert)) is not None:
        parts.append(f"issuer {issuer}")
    if cn := W.field(cert, "subject_cn", str):
        parts.append(f"subject-cn {W.value_text(cn)}")
    if (san := san_text(cert)) is not None:
        parts.append(f"san {san}")
    if (after := W.field(cert, "not_after", str)) and not after.startswith(_NOT_SET):
        parts.append(f"not-after {W.value_text(after)}")
    return parts


def issuer_text(cert: dict[str, Any]) -> str | None:
    """The issuer that `cert`, a tlsx result or the `tls` of an httpx one, names, as a fact's value keeps it."""
    for key in ("issuer_cn", "issuer_dn"):
        if s := W.field(cert, key, str):
            return W.value_text(s)
    orgs = W.strings(cert, "issuer_org", nullable=True)
    return W.value_text(orgs[0]) if orgs else None


def san_text(cert: dict[str, Any]) -> str | None:
    sans = W.strings(cert, "subject_an", nullable=True)
    return W.list_text(sans[:SAN_MAX]) or None


def _port(line: dict[str, Any]) -> int:
    """The port of a line, which tlsx writes as a string. An integer is read as well."""
    raw = line.get("port")
    if isinstance(raw, str) and raw.isascii() and raw.isdigit():
        raw = int(raw)
    if not isinstance(raw, int) or isinstance(raw, bool):
        raise ValueError("port is not a port number")  # noqa: TRY004 - a malformed file is the ingest contract's ValueError
    if not 0 <= raw <= 65535:
        raise ValueError(f"port {raw} is out of range")
    return raw


def _flag(obj: dict[str, Any], key: str, *, default: bool = False) -> bool:
    v = obj.get(key, default)
    if not isinstance(v, bool):
        raise ValueError(f"{key} is not a boolean")  # noqa: TRY004 - a malformed file is the ingest contract's ValueError
    return v
