"""ssh-audit JSON (`ssh-audit -j`, `-jj`) read into one `map.upsert_host` a host whose SSH server was audited, with
its port, the software its banner names and a fact `ssh-audit:<port>`: the banner, how many algorithms carry a note of
level `fail` and of level `warn`, and the CVE names. Of a target audited twice the first document's fact stands.

Not read are the fingerprints, the recommendations and the texts of the notes. A malformed document refuses the whole
file (ValueError)."""
from __future__ import annotations

import json
import re
from typing import Any

from magi.state import models as M

from . import web as W

SOURCE = "ssh-audit"
CVE_MAX = 20            # the CVE names a fact names
_ALGORITHMS = ("kex", "key", "enc", "mac")
_SOFTWARE = re.compile(r"([^_\s-]+)[_-]([0-9]\S*)")     # `OpenSSH_9.6p1`, `dropbear_2022.83`, `Cisco-1.25`


def parse_ssh_audit_json(text: str, *, source: str = "", confidence: M.Confidence = "high") -> list[dict]:
    ports: dict[str, dict[int, M.PortSpec]] = {}
    facts: dict[str, dict[str, M.FactSpec]] = {}
    for n, doc in enumerate(_documents(text), 1):
        try:
            seen = _observed(doc)
        except ValueError as e:
            raise ValueError(f"not ssh-audit JSON: document {n}: {e}") from None
        if seen is None:
            continue
        host, port, fact = seen
        ports.setdefault(host, {}).setdefault(port.port, port)
        facts.setdefault(host, {}).setdefault(fact.what, fact)
    return [M.MapUpsertHost(host=host, ports=[*ports[host].values()], facts=[*facts[host].values()], source=source,
                            confidence=confidence).model_dump(exclude={"actor"}, exclude_none=True)
            for host in ports]


def _documents(text: str) -> list[dict[str, Any]]:
    """The JSON objects that `text` holds one after the other: an audit of several targets writes one for each."""
    docs: list[dict[str, Any]] = []
    text = text.removeprefix("\ufeff")
    decoder, at, end = json.JSONDecoder(), 0, len(text)
    while True:
        while at < end and text[at].isspace():
            at += 1
        if at >= end:
            return docs
        try:
            doc, at = decoder.raw_decode(text, at)
        except (ValueError, RecursionError) as e:
            raise ValueError(f"not ssh-audit JSON: {e}") from None
        if not isinstance(doc, dict):
            raise ValueError("not ssh-audit JSON: a document is one JSON object")  # noqa: TRY004 - a malformed file is the ingest contract's ValueError
        docs.append(doc)


def _observed(doc: dict[str, Any]) -> tuple[str, M.PortSpec, M.FactSpec] | None:
    """(map host, port, fact) of one document, None for one that audits a client and so names no target."""
    raw = W.field(doc, "target", str)
    if raw is None:
        return None
    name, _, number = raw.rpartition(":")
    if not number.isascii() or not number.isdigit() or not 0 <= int(number) <= 65535:
        raise ValueError(f"target {raw[:80]!r} is not host:port")
    host, port = W.map_host(name), int(number)
    banner = W.field(doc, "banner", dict, required=True)
    software = W.field(banner, "software", str, nullable=True)
    product, version = _split(software) if software else (None, None)
    spec = M.PortSpec(port=port, state="open", service="ssh", product=product, version=version)
    parts = []
    if line := W.field(banner, "raw", str, nullable=True):
        parts.append(f"banner {W.value_text(line)}")
    if any(key in doc for key in _ALGORITHMS):
        counts = _counts(doc)
        parts += [f"fail {counts['fail']}", f"warn {counts['warn']}"]
    cves = [c for c in _cves(doc) if c]
    if cves:
        parts.append("cve " + W.list_text(cves[:CVE_MAX]))
    return host, spec, M.FactSpec(what=f"{SOURCE}:{port}", value=", ".join(parts), method=SOURCE)


def _split(software: str) -> tuple[str, str | None]:
    """(product, version) of a banner's software, the version None when it names none."""
    m = _SOFTWARE.fullmatch(software.strip())
    product, version = (m.group(1), m.group(2)) if m else (software.strip(), None)
    return W.value_text(product), None if version is None else W.value_text(version)


def _counts(doc: dict[str, Any]) -> dict[str, int]:
    counts = {"fail": 0, "warn": 0}
    for key in _ALGORITHMS:
        for entry in _list(doc, key):
            notes = W.field(entry, "notes", dict, nullable=True) or {}
            for level in counts:
                if W.strings(notes, level, nullable=True):
                    counts[level] += 1
    return counts


def _cves(doc: dict[str, Any]) -> list[str]:
    return [W.field(entry, "name", str, required=True) for entry in _list(doc, "cves")]


def _list(doc: dict[str, Any], key: str) -> list[dict[str, Any]]:
    v = W.field(doc, key, list, nullable=True) or []
    if not all(isinstance(x, dict) for x in v):
        raise ValueError(f"{key} is not a list of objects")
    return v
