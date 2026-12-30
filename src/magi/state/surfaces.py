"""Screen surfaces: which of a host's mapped ports offer a remote screen, and the host that a screen helper works, which
one helper has at a time."""
from __future__ import annotations

import re

# (label, ports, service and product names)
GUI_PORTS: tuple[tuple[str, tuple[int, ...], tuple[str, ...]], ...] = (
    ("RDP",          (3389, 3390),  ("ms-wbt-server", "msrdp", "rdp")),
    ("VNC",          tuple(range(5900, 5921)), ("rfb", "vnc")),
    ("VNC (HTTP)",   tuple(range(5800, 5811)), ("vnc-http",)),
    ("X11",          tuple(range(6000, 6064)), ()),
    ("Citrix ICA",   (1494, 2598),  ("ica", "ica-broker", "citrix")),
    ("Guacamole",    (),            ("guacamole",)),
    ("noVNC",        (),            ("novnc",)),
    ("NX",           (),            ("nx",)),
    ("SPICE",        (),            ("spice",)),
)
_GUI_PORT_LABELS = {port: label for label, ports, _names in GUI_PORTS for port in ports}


def _gui_name_hit(name: str, text: str) -> bool:
    """Whether `name` stands in `text` whole or as a word of it: `nx` is in `nx-server` and not in `nginx`."""
    return text == name or any(tok == name for tok in re.split(r"[-/ ]", text))


def gui_surface(ports: list[dict]) -> list[str]:
    """One label for each open port that offers a screen, by its service or product name. A port number alone counts
    only where no name is known, and its label says `(port-only)`."""
    out: list[str] = []
    for p in ports:
        if (p.get("state") or "open") != "open":
            continue
        port = p.get("port")
        service = (p.get("service") or "").strip().lower()
        product = (p.get("product") or "").strip().lower()
        named = service or product
        label: str | None = None
        port_only = False
        for lbl, _ports, names in GUI_PORTS:
            if any(_gui_name_hit(n, service) or _gui_name_hit(n, product) for n in names):
                label = lbl
                break
        if label is None and not named and port in _GUI_PORT_LABELS:
            label = _GUI_PORT_LABELS[port]
            port_only = True
        if label:
            out.append(f"{label} on {p.get('proto', 'tcp')}/{port}" + (" (port-only)" if port_only else ""))
    return out


def surface_host(role: str, raw: str) -> str:
    """The host a screen helper connects to, normalised so that two spellings compare equal; '' for any other role. A
    `ValueError` holds the words of the refusal."""
    host = (raw or "").strip().lower()
    if role != "screen":
        if host:
            raise ValueError(f"`surface` belongs to screen helpers only; a {role} helper takes none")
        return ""
    if not host:
        raise ValueError("a screen helper needs `surface`: the host its screen session connects to (the RDP/VNC host, "
                         "e.g. surface=\"10.0.0.5\")")
    if re.search(r"\s|/", host) or host.count(":") == 1:
        raise ValueError(f"`surface` is a host alone, without a port, path or spaces (got {raw.strip()!r})")
    return host
