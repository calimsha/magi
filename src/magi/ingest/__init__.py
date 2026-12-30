"""Tool output files read into observations (ADR-0011, `docs/architecture/worker-tools.md`). `FORMATS` names the parser
of each format and `ingest` is the only way in, for the `ingest_file` tool as for the auto-ingest. A bulk format, such
as a BloodHound collection, is an artifact kind instead (`artifacts.py`).

A parser is a pure function `parse(data, *, source, confidence)` that returns events. It may also take `identity` or
`proxied`, which `ingest` gives to those that name them. An event that is no observation (`state.kinds.OBSERVATION`),
such as a finding, a credential or a gate, refuses the whole parse before anything is recorded."""
from __future__ import annotations

import inspect
from collections.abc import Callable, Container
from functools import partial

from magi.state import kinds as K
from magi.state import models as M

from .certipy import parse_certipy_json
from .dnsx import parse_dnsx_json
from .enum4linux import parse_enum4linux_ng_json
from .feroxbuster import parse_feroxbuster_json
from .ffuf import parse_ffuf_json
from .httpx import parse_httpx_json
from .jsluice import parse_jsluice_secrets, parse_script_requests
from .katana import parse_katana_jsonl
from .ldif import parse_ldap_anonymous, parse_ldif
from .mail import parse_mail_answers
from .naabu import parse_naabu_json
from .names import parse_names
from .nmap import parse_nmap_xml
from .nuclei import parse_default_logins, parse_nuclei_jsonl
from .nxc import parse_nxc_anonymous, parse_nxc_db, parse_nxc_logins
from .replies import parse_crawl_replies
from .smbmap import parse_smbmap_csv
from .sshaudit import parse_ssh_audit_json
from .tenant import parse_tenant_answers
from .testssl import parse_testssl_json
from .tlsx import parse_tlsx_json

FORMATS: dict[str, Callable[..., list[dict]]] = {
    "nmap-xml": parse_nmap_xml, "naabu-json": parse_naabu_json, "ffuf-json": parse_ffuf_json,
    "feroxbuster-json": parse_feroxbuster_json, "katana-jsonl": parse_katana_jsonl, "httpx-json": parse_httpx_json,
    "nuclei-jsonl": parse_nuclei_jsonl, "nuclei-default-logins": parse_default_logins, "ldif": parse_ldif,
    "enum4linux-ng-json": parse_enum4linux_ng_json, "certipy-json": parse_certipy_json, "smbmap-csv": parse_smbmap_csv,
    "nxc-db": parse_nxc_db, "nxc-anonymous": parse_nxc_anonymous, "nxc-logins": parse_nxc_logins,
    "ldap-anonymous": parse_ldap_anonymous,
    "dnsx-json": parse_dnsx_json, "subfinder": partial(parse_names, tool="subfinder"),
    "amass": partial(parse_names, tool="amass"), "tlsx-json": parse_tlsx_json,
    "ssh-audit-json": parse_ssh_audit_json, "testssl-json": parse_testssl_json,
    "jsluice-secrets": parse_jsluice_secrets, "script-requests": parse_script_requests,
    "crawl-replies": parse_crawl_replies, "tenant-answers": parse_tenant_answers,
    "mail-answers": parse_mail_answers}


def ingest(data: str, fmt: str, *, source: str = "", confidence: M.Confidence | None = None,
           identity: str | None = None, proxied: Container[str | None] = ()) -> list[dict]:
    """`data` parsed as `fmt`, ValueError when it is not of that format. `identity` is whom the run logged in as
    (`directory.run_identity`), `proxied` the addresses whose web ports the pod's gateway answers itself."""
    if fmt not in FORMATS:
        raise ValueError(f"unknown format {fmt!r}; one of {', '.join(FORMATS)}")
    parse = FORMATS[fmt]
    kw: dict[str, object] = {"source": source}
    if confidence is not None:
        kw["confidence"] = confidence
    takes = inspect.signature(parse).parameters
    if identity is not None and "identity" in takes:
        kw["identity"] = identity
    if "proxied" in takes:
        kw["proxied"] = proxied
    events = parse(data, **kw)
    if other := sorted({str(e.get("kind")) for e in events} - K.tagged(K.OBSERVATION)):
        raise ValueError(f"{fmt} parsed into {', '.join(other)}: an ingest records observations only "
                         f"({', '.join(sorted(K.tagged(K.OBSERVATION)))}); nothing was recorded")
    return events


