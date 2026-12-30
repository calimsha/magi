"""certipy JSON (`certipy find -json`) read into one `directory.upsert`: the forest's certificate authorities and
templates, with the ids of the escalations certipy found. Those hold for the account certipy ran as, and another may
have others.

Names pass `directory.text`. Of the permissions a principal is read only for the domain that qualifies it, and is never
recorded, nor is a vulnerability's text or a remark. A value of another type than certipy writes is unknown (absent). A
file that is not certipy's object, or that names no domain, refuses the parse (ValueError)."""
from __future__ import annotations

import re
from typing import Any

from magi.state import models as M

from .directory import Directory, domain_name, host, json_doc, text, unbom

_CAS, _TEMPLATES = "Certificate Authorities", "Certificate Templates"
_VULNS = "[!] Vulnerabilities"
_ESC = re.compile(r"ESC[0-9]{1,2}", re.IGNORECASE)
_DC = re.compile(r"(?i)(?:^|,)\s*DC=([^,]+)")
_TEMPLATE_FLAGS = {"enabled": "Enabled", "client_auth": "Client Authentication",
                   "enrollee_supplies_subject": "Enrollee Supplies Subject", "any_purpose": "Any Purpose",
                   "enrollment_agent": "Enrollment Agent", "manager_approval": "Requires Manager Approval"}


def parse_certipy_json(text_: str, *, source: str = "", confidence: M.Confidence = "high") -> list[dict]:
    doc = json_doc(unbom(text_), "certipy JSON")
    if not isinstance(doc, dict) or not (_CAS in doc or _TEMPLATES in doc):
        raise ValueError(f"not certipy JSON: expected the object `certipy find -json` writes, with `{_CAS}` or "
                         f"`{_TEMPLATES}`")
    cas, templates = _entries(doc, _CAS), _entries(doc, _TEMPLATES)
    if not cas and not templates:
        return []
    directory = Directory()
    dom = directory.domain(_forest(cas, templates))
    if dom is None:
        raise ValueError("certipy JSON names no domain: no CA's certificate subject or DNS name, and no enrollment "
                         "right qualified with one")
    for ca in cas:
        dom.pki("cas", ca.get("CA Name"), dns_name=host(ca.get("DNS Name")),
                web_enrollment=_web_enrollment(ca.get("Web Enrollment")),
                user_specified_san=_flag(ca.get("User Specified SAN")), vulnerabilities=_escalations(ca))
    for t in templates:
        dom.pki("templates", t.get("Template Name"), **{k: _flag(t.get(v)) for k, v in _TEMPLATE_FLAGS.items()},
                signatures_required=_count(t.get("Authorized Signatures Required")),
                cas=_names(t.get(_CAS)), vulnerabilities=_escalations(t))
    return directory.events(source=source, confidence=confidence)


def _entries(doc: dict, key: str) -> list[dict[str, Any]]:
    """The entries of section `key`, for which certipy writes a string when it found none."""
    v = doc.get(key)
    if v is None or isinstance(v, str):
        return []
    if not isinstance(v, dict):
        raise ValueError(f"not certipy JSON: `{key}` is neither an object of entries nor certipy's word for none")  # noqa: TRY004 - a malformed file is the ingest contract's ValueError
    return [e for e in v.values() if isinstance(e, dict)]


def _forest(cas: list[dict], templates: list[dict]) -> str | None:
    """The domain of the forest, whose configuration partition holds the AD CS objects; None when no entry names it."""
    for ca in cas:
        subject = ca.get("Certificate Subject")
        if isinstance(subject, str) and (dcs := _DC.findall(subject)) and (d := domain_name(".".join(dcs))):
            return d
    for ca in cas:
        dns = host(ca.get("DNS Name"))
        if dns and "." in dns and (d := domain_name(dns.split(".", 1)[1])):
            return d
    for t in templates:
        for principal in _enrollment_rights(t):                 # CORP.LOCAL\Domain Users
            if "\\" in principal and (d := domain_name(principal.split("\\", 1)[0])):
                return d
    return None


def _enrollment_rights(t: dict) -> list[str]:
    perms = t.get("Permissions")
    enrol = perms.get("Enrollment Permissions") if isinstance(perms, dict) else None
    rights = enrol.get("Enrollment Rights") if isinstance(enrol, dict) else None
    return [p for p in rights if isinstance(p, str)] if isinstance(rights, list) else []


def _flag(v: Any) -> bool | None:
    """A yes or no as certipy writes it, None for anything else."""
    if isinstance(v, bool):
        return v
    if isinstance(v, str):
        return {"enabled": True, "true": True, "disabled": False, "false": False}.get(v.strip().lower())
    return None


def _web_enrollment(v: Any) -> bool | None:
    """Whether web enrollment is enabled over HTTP or HTTPS, None when unknown. certipy 5 writes
    `{http: {enabled}, https: {enabled}}`, certipy 4 one word."""
    if not isinstance(v, dict):
        return _flag(v)
    seen = [_flag(p.get("enabled")) for p in (v.get("http"), v.get("https")) if isinstance(p, dict)]
    if True in seen:
        return True
    return False if seen and all(s is False for s in seen) else None


def _count(v: Any) -> int | None:
    return v if isinstance(v, int) and not isinstance(v, bool) and v >= 0 else None


def _names(v: Any) -> list[str] | None:
    """The names of a list or of one string; None for anything else, which is unknown."""
    items = [v] if isinstance(v, str) else v if isinstance(v, list) else None
    return None if items is None else [n for x in items if (n := text(x))]


def _escalations(entry: dict) -> list[str] | None:
    """The escalation ids of an entry, by number. An absent field is none found ([]), one of another type unknown."""
    v = entry.get(_VULNS)
    if v is None:
        return []
    if not isinstance(v, dict):
        return None
    ids = {k.strip().upper() for k in v if isinstance(k, str) and _ESC.fullmatch(k.strip())}
    return sorted(ids, key=lambda e: int(e[3:]))
