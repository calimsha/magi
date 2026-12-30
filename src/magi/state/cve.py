"""CVE facts. A CVE fact is a `record_map` fact (host or component) whose `what` is the CVE id and whose value follows
one convention: `range: <affected versions>; exploit: none|poc|weaponized[; poc: <file>; sha256: <hex>][; vetting:
<note>]`. The record's `source` is the advisory URL and its `confidence` how surely the advisory's range covers the
fingerprinted version. The shape keeps the fact clear of the secret gate on gated engagements, which refuses a run of 24+
`[A-Za-z0-9+/=_-]` characters that looks random: `range` comes first and short (`<CVE id>=range` stays under 24 with
a seven-digit id), keys end in `: ` (a `sha256=<hex>` run would be one), and `poc` names the fetched file inside its
quarantine directory `loot/pocs/<CVE id>/` rather than the full path. `vetting` comes last and runs to the end (what
the PoC contacts, deletes, downloads and runs; it may hold `;`, never `|`, which starts the fact's method). Checked
when recorded (the map ADMIT hooks), never on replay."""
from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

from .refusal import Refused
from .secret_gate import is_pod_ref

CVE_ID_RE = re.compile(r"CVE-\d{4}-\d{4,7}")
CVE_EXPLOIT = ("none", "poc", "weaponized")
POC_DIR = "loot/pocs"
CVE_FACT_SHAPE = ("<CVE id>=range: <affected versions>; exploit: none|poc|weaponized[; poc: <file in loot/pocs/<CVE "
                  "id>/>; sha256: <hex>; vetting: <what it contacts, deletes, downloads, runs>]")
_CVE_KEYS = ("range", "exploit", "poc", "sha256", "vetting")
_SHA256_RE = re.compile(r"[0-9a-fA-F]{64}")
_URL_RE = re.compile(r"https?://[A-Za-z0-9.-]+(?::\d+)?(?:[/?#]\S*)?")


def is_cve_fact(what: str) -> bool:
    """A fact whose `what` names a CVE (or is the bare word `cve`): its value follows the CVE fact convention."""
    w = what.strip().upper()
    return w == "CVE" or w.startswith("CVE-")


def _bad(cve: str, why: str) -> Refused:
    """The refusal of CVE fact `cve` that does not fit the convention, saying `why`."""
    return Refused(f"bad CVE fact {cve!r}: {why}. A CVE fact is {CVE_FACT_SHAPE} (`range` first, `vetting` last, "
                   "no `|`), recorded with the advisory URL as `source`")


def _cve_fields(cve: str, value: str) -> dict[str, str]:
    """The `key: value` fields of CVE fact `cve`'s `value` in their order, `vetting` running to the end."""
    fields: dict[str, str] = {}
    parts = value.split(";")
    for i, part in enumerate(parts):
        key, colon, val = part.partition(":")
        key = key.strip().lower()
        if key == "vetting" and colon:
            fields[key] = ";".join([val, *parts[i + 1:]]).strip()
            break
        if not part.strip():
            continue
        if not colon or key not in _CVE_KEYS:
            raise _bad(cve, f"{part.strip()[:60]!r} is none of {', '.join(f'`{k}: `' for k in _CVE_KEYS)}")
        if key in fields:
            raise _bad(cve, f"{key} given twice")
        fields[key] = val.strip()
    return fields


def _check_structure(cve: str, fields: dict[str, str]) -> None:
    """`range` comes first and is not empty; `exploit` is one of `CVE_EXPLOIT`."""
    if not fields.get("range") or next(iter(fields)) != "range":
        raise _bad(cve, "`range: ` comes first and names the affected versions")
    if fields.get("exploit") not in CVE_EXPLOIT:
        raise _bad(cve, f"`exploit: ` is one of {', '.join(CVE_EXPLOIT)}")


def _check_poc(cve: str, fields: dict[str, str]) -> None:
    """`poc` and `sha256` go together; a fetched PoC is an exploit, names a file in its quarantine directory, carries
    its sha256 and is vetted."""
    poc, digest = fields.get("poc"), fields.get("sha256")
    if (poc is None) != (digest is None):
        raise _bad(cve, "`poc: ` and `sha256: ` go together: the quarantined file and its sha256")
    if poc is None:
        return
    if fields["exploit"] == "none":
        raise _bad(cve, "a fetched PoC is `exploit: poc` or `exploit: weaponized`")
    if poc.startswith(f"{POC_DIR}/") or not is_pod_ref(f"{POC_DIR}/{cve}/{poc}"):
        raise _bad(cve, f"`poc: ` is the fetched file's path inside {POC_DIR}/{cve}/ (letters, digits and ._@+=,- "
                        "only, no `..`)")
    if not _SHA256_RE.fullmatch(digest or ""):
        raise _bad(cve, "`sha256: ` is the quarantined file's sha256sum (64 hex digits)")
    if not fields.get("vetting"):
        raise _bad(cve, "`vetting: ` says what the fetched PoC contacts, deletes, downloads and runs")


def _check_vetting_source(cve: str, fields: dict[str, str], source: str | None) -> None:
    """A `vetting` given is not empty; `source` is the advisory URL."""
    if "vetting" in fields and not fields["vetting"]:
        raise _bad(cve, "`vetting: ` is empty")
    if not _URL_RE.fullmatch((source or "").strip()):
        raise _bad(cve, "`source` is the advisory URL (http/https)")


def check_cve_fact(what: str, value: str, source: str | None) -> dict[str, str]:
    """The fields of CVE fact `what=value` recorded with `source`; Refused naming what does not fit the convention."""
    cve = what.strip()
    if not CVE_ID_RE.fullmatch(cve):
        raise _bad(cve, "`what` is the CVE id itself, CVE-YYYY-NNNN")
    fields = _cve_fields(cve, value)
    _check_structure(cve, fields)
    _check_poc(cve, fields)
    _check_vetting_source(cve, fields, source)
    return fields


def recorded_cve(f: Mapping[str, Any]) -> dict[str, str] | None:
    """Recorded fact `f` (`what`, `value`, `source`) as a CVE fact: its fields (`check_cve_fact`) after its `id`; None
    for a fact named by no CVE id and for one that does not follow the convention."""
    if not CVE_ID_RE.fullmatch(f["what"]):
        return None
    try:
        return {"id": f["what"], **check_cve_fact(f["what"], f["value"], f.get("source"))}
    except Refused:
        return None
