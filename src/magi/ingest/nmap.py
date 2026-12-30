"""nmap XML read into one `map.upsert_host` a host, with its open ports. `open|filtered`, a UDP port that did not
answer, is not open.

What the default scripts read of a port is a fact: `tls:<port>`, the certificate as `tlsx` writes one, and
`redirect:<port>`, the address the start page sends on to. The `os` is what a service said of the system. What nmap
took from its own tables and read of nothing is told apart (`guessed`): a service it named by the port's number, and
the system it guesses from packets (`-O`).

Text that may come from the target (names, products, versions, the system) is kept and encoded as `web` does. A port
that the gateway's proxy answers on (`proxied`) is not recorded open: a fact says that it was not read."""
from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from collections.abc import Container, Iterator

from magi.state import models as M
from magi.state.triggers import WINDOWS_BUILD

from . import tlsx as TX
from . import web as W

_DISTRIBUTION = re.compile(r"\b(?:Ubuntu|Debian|CentOS|Red Hat|Fedora|SUSE|Alpine|FreeBSD|OpenBSD|NetBSD)\b")
_LISTED = re.compile(r"\bDNS:([^,\s]+)")
_SERVICE_PACK = re.compile(r"\s+Service Pack \d+$")


def parse_nmap_xml(text: str, *, source: str = "", confidence: M.Confidence = "high", proxied: Container[str | None] = ()) -> list[dict]:
    try:
        root = ET.fromstring(text)
    except ET.ParseError as e:
        raise ValueError(f"not nmap XML: {e}") from None
    events: list[dict] = []
    for host in root.iter("host"):
        status = host.find("status")
        if status is not None and status.get("state") not in (None, "up"):
            continue
        addr = next((a.get("addr") for a in host.findall("address") if a.get("addrtype") in ("ipv4", "ipv6")), None)
        if not addr:
            continue
        hostnames = sorted({W.what_text(n) for h in host.iter("hostname") if (n := h.get("name"))})
        opened = [p for p in host.iter("port") if (st := p.find("state")) is not None and st.get("state") == "open"]
        unread = [p for p in opened if W.at_proxy(addr, int(p.get("portid") or 0), p.get("protocol", "tcp"), proxied)]
        opened = [p for p in opened if p not in unread]
        ports: list[str] = []
        guessed: dict[str, str] = {}
        for p in opened:
            svc = p.find("service")
            name = (svc.get("name") if svc is not None else "") or ""
            product = (svc.get("product") if svc is not None else "") or ""
            version = (svc.get("version") if svc is not None else "") or ""
            spec = f"{p.get('portid')}/{p.get('protocol', 'tcp')}"
            if svc is not None and svc.get("method") == "table":        # no probe read it
                guessed[spec], name = W.value_text(name), ""
            if name or product or version:
                spec += f":{_c(name)}:{_c(product)}:{_c(version)}"
            ports.append(spec)
        ev: dict = {"kind": "map.upsert_host", "host": addr, "hostnames": hostnames, "ports": ports,
                    "source": source, "confidence": confidence}
        system, build = _system(host, opened)
        if system:
            ev["os"] = W.value_text(system)
        # where the proxy answers, some of the packets nmap guesses from are the proxy's
        if (guess := host.find("os/osmatch")) is not None and not unread:
            guessed["os"] = W.value_text(guess.get("name") or "")
        if guessed:
            ev["guessed"] = guessed
        # a service tells no update revision, so its build is no `os-build`
        facts = [*([("windows-build", build)] if build else ()), *(f for p in opened for f in _read(p))]
        if facts or unread:
            ev["facts"] = [*(M.FactSpec(what=what, value=value, method="nmap").spec() for what, value in facts),
                           *(W.not_read(int(p.get("portid") or 0), "nmap").spec() for p in unread)]
        events.append(ev)
    return events


def _c(s: str) -> str:
    """`s` as a part of a compact port spec, in which a colon ends a part."""
    return W.value_text(s).replace(":", " ").strip()


def _said(script: ET.Element, *path: str) -> str:
    """The text a script gives under the keys `path`, those of its tables and then of an element; "" for none."""
    *tables, key = path
    return script.findtext("".join(f"table[@key='{t}']/" for t in tables) + f"elem[@key='{key}']") or ""


def _read(port: ET.Element) -> Iterator[tuple[str, str]]:
    """(what, value) of each fact the scripts read of `port`."""
    for script in port.findall("script"):
        if script.get("id") == "ssl-cert":
            names = next((e.findtext("elem[@key='value']") or "" for e in script.findall("table[@key='extensions']/table")
                          if e.findtext("elem[@key='name']") == "X509v3 Subject Alternative Name"), "")
            parts = TX.cert_parts({"issuer_cn": _said(script, "issuer", "commonName"),
                                   "issuer_org": list(filter(None, [_said(script, "issuer", "organizationName")])),
                                   "subject_cn": _said(script, "subject", "commonName"), "subject_an": _LISTED.findall(names),
                                   "not_after": _said(script, "validity", "notAfter")})
            if parts:
                yield f"tls:{port.get('portid')}", ", ".join(parts)
        elif script.get("id") == "http-title" and (url := _said(script, "redirect_url")):
            yield f"redirect:{port.get('portid')}", W.value_text(url)


def _system(host: ET.Element, opened: list[ET.Element]) -> tuple[str, str]:
    """(the system, the Windows build) that `host` and its ports `opened` tell, "" for what none says: SMB or a Windows
    sign-in first, then SSH, then any other port, each by the distribution it names, else by the family."""
    scripts = [*(s for p in opened for s in p.findall("script")), *host.findall("hostscript/script")]
    smb = next((s for s in scripts if s.get("id") == "smb-os-discovery"), None)
    # Samba gives the name of a Windows it is not
    named = _said(smb, "os") if smb is not None and "samba" not in _said(smb, "lanmanager").lower() else ""
    told = [_said(s, "Product_Version") for s in scripts if (s.get("id") or "").endswith("-ntlm-info")]
    builds = [m for x in (*told, _SERVICE_PACK.sub("", named)) if (m := WINDOWS_BUILD.fullmatch(x)) is not None]
    build = builds[0]["key"] if builds else ""
    if named or build:
        return named or "Windows", build
    services = sorted((s for p in opened if (s := p.find("service")) is not None), key=lambda s: s.get("name") != "ssh")
    for svc in services:
        if (m := _DISTRIBUTION.search(" ".join(svc.get(k) or "" for k in ("version", "extrainfo")))) is not None:
            return m[0], ""
        if (family := svc.get("ostype") or "Unix") != "Unix":
            return family, ""
    return "", ""
