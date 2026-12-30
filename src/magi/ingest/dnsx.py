"""dnsx JSON lines (`dnsx -json`) read into one `inventory.upsert` a host that exists: the addresses and CNAME targets
it resolved to and the hosts its MX records name. They are recorded of that host, and none becomes an asset itself.

Nothing is recorded of the NS and TXT records, which stay in the file. What a domain's TXT records say of its mail is
read by `mail.py`. A malformed line refuses the whole file (ValueError). `source` is taken because every parser takes it, and not read."""
from __future__ import annotations

from typing import Any

from magi.addresses import address_key
from magi.state import inventory as IV
from magi.state import models as M

from . import web as W
from .names import name_key

SOURCE = "dnsx"
RESOLVES_MAX = 64       # the addresses and CNAME targets an entry takes (`InventoryUpsert.resolves_to`)
MX_MAX = 64             # the MX hosts an entry takes (`InventoryUpsert.mx`)
EXISTS = "NOERROR"      # the response code of a name that exists; a line without one is dnsx's default: a resolved name


def parse_dnsx_json(text: str, *, source: str = "", confidence: M.Confidence = "high") -> list[dict]:
    resolved: dict[str, dict[str, None]] = {}
    mail: dict[str, dict[str, None]] = {}
    for n, line in enumerate(W.json_lines(text, "dnsx JSON"), 1):
        try:
            found = _observed(line)
        except ValueError as e:
            raise ValueError(f"not dnsx JSON: line {n}: {e}") from None
        if found is not None:
            host, targets, mx = found
            resolved.setdefault(host, {}).update(dict.fromkeys(targets))
            mail.setdefault(host, {}).update(dict.fromkeys(mx))
    return [M.InventoryUpsert(asset=host, resolves_to=[*targets][:RESOLVES_MAX], mx=[*mail[host]][:MX_MAX],
                              sources=[SOURCE], confidence=confidence).model_dump(exclude={"actor"}, exclude_none=True)
            for host, targets in resolved.items()]


def _observed(line: dict[str, Any]) -> tuple[str, list[str], list[str]] | None:
    """(host, its addresses and then its CNAME targets, its MX hosts) of one line; None when the response code says that
    the name does not exist or was not answered."""
    raw = W.field(line, "host", str, required=True)
    if (host := IV.keyed_host(raw)) is None:
        raise ValueError(f"host {raw[:80]!r} is neither an IP address nor a hostname")
    if W.field(line, "status_code", str) not in (None, EXISTS):
        return None
    targets: list[str] = []
    for key in ("a", "aaaa"):
        for value in W.strings(line, key, nullable=True):
            if (addr := address_key(value)) is None:
                raise ValueError(f"{key} value {value[:80]!r} is no address")
            targets.append(addr)
    for value in W.strings(line, "cname", nullable=True):
        if (name := name_key(value)) is None:
            raise ValueError(f"cname value {value[:80]!r} is no hostname")
        targets.append(name)
    mx: list[str] = []
    for value in W.strings(line, "mx", nullable=True):
        if not value.strip("."):             # the null MX of a domain that takes no mail (RFC 7505)
            continue
        if (name := name_key(value)) is None:
            raise ValueError(f"mx value {value[:80]!r} is no hostname")
        mx.append(name)
    # the nameservers and TXT strings are read for their shape alone
    for value in W.strings(line, "ns", nullable=True):
        if name_key(value) is None:
            raise ValueError(f"ns value {value[:80]!r} is no hostname")
    W.strings(line, "txt", nullable=True)
    return host, targets, mx
