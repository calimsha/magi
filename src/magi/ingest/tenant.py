"""`tenant-answers`: what the pipeline `ext-tenant` was told of the Microsoft tenant of each domain, a JSON object a
line. A domain gets the fact `tenant:microsoft` with the parts of its tenant, or `none` when it has none. One that
nobody answered for gets nothing. The server a federated domain hands its sign-in to gets the fact `tenant:federation`,
and an inventory entry without an ownership class, since nobody said whose it is.

A part is kept only where it is the identifier or one of the words its place takes, so no other text of an answer
reaches a fact. A line of another shape refuses the file (ValueError)."""
from __future__ import annotations

import re
from typing import Any

from magi.addresses import host_of
from magi.state import models as M

from . import web as W
from .names import name_key

METHOD = "tenant"
_ID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
_SIGN_IN = frozenset({"managed", "federated"})
_REGIONS = frozenset({"AF", "AS", "EU", "ME", "NA", "OC", "SA", "USG", "USGov", "WW"})
# the endings Microsoft gives a tenant's own names, by the part they stand in
_OWN = {"name": ".onmicrosoft.com", "sharepoint": ".sharepoint.com", "mail": ".onmicrosoft.com"}
_UNTOLD = frozenset({"no answer", "not asked"})


def parse_tenant_answers(text: str, *, source: str = "", confidence: M.Confidence = "high") -> list[dict]:
    told: dict[str, dict[str, str]] = {}
    handed: dict[str, list[str]] = {}               # a server sign-in is handed to -> the domains that do
    for n, line in enumerate(W.json_lines(text, "tenant answers"), 1):
        try:
            domain, state = _name(line, "tenant-of"), W.field(line, "state", str, required=True)
            if domain is None:
                raise ValueError("tenant-of is no hostname")
            if state not in {"tenant", "no tenant", *_UNTOLD}:
                raise ValueError("state is none of a tenant's")
            parts = _parts(line) if state == "tenant" else {}
        except ValueError as e:
            raise ValueError(f"not tenant answers: line {n}: {e}") from None
        if state not in _UNTOLD:
            told[domain] = parts
        if "federation" in parts:
            handed.setdefault(parts["federation"], []).append(domain)
    facts = [(domain, "tenant:microsoft", ", ".join(f"{label} {text}" for label, text in parts.items()) or "none")
             for domain, parts in told.items()]
    facts += [(server, "tenant:federation", f"of {W.list_text(domains)}") for server, domains in handed.items()]
    events = [M.MapUpsertHost(host=host, source=source, confidence=confidence, facts=[M.FactSpec(what=what, value=value, method=METHOD)])
              for host, what, value in facts]
    return [e.model_dump(exclude={"actor"}, exclude_none=True)
            for e in (*events, *(M.InventoryUpsert(asset=server, sources=[METHOD]) for server in handed))]


def _parts(line: dict[str, Any]) -> dict[str, str]:
    """The parts of a tenant's fact, each text by its label. An id or a sign-in that is not known says `not told`."""
    tid, sign_in, region, url = (W.field(line, key, str, nullable=True) or "" for key in ("id", "sign_in", "region", "auth_url"))
    parts = {"id": tid if _ID.fullmatch(tid) else "not told", "sign-in": sign_in if sign_in in _SIGN_IN else "not told",
             "federation": name_key(host_of(url) or "") if sign_in == "federated" else None,
             "cloud": _name(line, "cloud"), "region": region if region in _REGIONS else None,
             **{key: W.list_text(n for x in W.strings(line, key, nullable=True) if (n := name_key(x)) and n.endswith(end))
                for key, end in _OWN.items()}, "autodiscover": _name(line, "autodiscover")}
    return {label: text for label, text in parts.items() if text}


def _name(line: dict[str, Any], key: str) -> str | None:
    return name_key(W.field(line, key, str, nullable=True) or "")
