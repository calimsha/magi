"""Deterministic GUI-surface detection (state/surfaces.gui_surface) and its views."""

import pytest
from fixtures.ledger_seed import mk, on_a_line, seed

from magi.state.surfaces import gui_surface
from magi.state.views import viewed


def _p(port, service=None, product=None, proto="tcp"):
    return {"port": port, "proto": proto, "state": "open", "service": service, "product": product, "version": None}


@pytest.mark.parametrize(("ports", "expected"), [
    # a service name is always trusted; a product names a web console
    ([_p(3389, "ms-wbt-server", "Microsoft Terminal Services")], ["RDP on tcp/3389"]),
    ([_p(3389, "msrdp")], ["RDP on tcp/3389"]),
    ([_p(5432, "vnc")], ["VNC on tcp/5432"]),
    ([_p(443, "https", "Guacamole web console")], ["Guacamole on tcp/443"]),
    ([_p(1494, "ica-broker")], ["Citrix ICA on tcp/1494"]),
    # a port counts alone only when no service is named
    ([_p(5900)], ["VNC on tcp/5900 (port-only)"]),
    ([_p(3389)], ["RDP on tcp/3389 (port-only)"]),
    ([_p(6001, product=None)], ["X11 on tcp/6001 (port-only)"]),
    ([_p(2598)], ["Citrix ICA on tcp/2598 (port-only)"]),
    # nothing: an unrelated service on a GUI port, a named row of another service, no ports
    ([_p(443, "https")], []),
    ([_p(5432, "postgres")], []),
    ([_p(5900, "https", "nginx")], []),
    ([], []),
    # only open ports are labelled
    ([{**_p(3389, "ms-wbt-server"), "state": "closed"}, {**_p(5900), "state": "filtered"}], []),
    ([{**_p(3389, "ms-wbt-server"), "state": "closed"}, _p(5901, "vnc")], ["VNC on tcp/5901"]),
])
def test_gui_surface(ports, expected):
    """The screen services of a host's ports: named by their service (or product) and, with no service named, by their
    well-known port; a closed or filtered port is none."""
    assert gui_surface(ports) == expected


# ---------------------------------------------------------------- views

def _scouted_ledger(tmp_path, *ports, rows=("10.0.0.5",)):
    """A lab ledger with `rows` seeded and the scout's `ports` mapped on 10.0.0.5."""
    s = mk(tmp_path, mode="supervised", container="")
    seed(s, *rows)
    s.apply({"kind": "map.upsert_host", "host": "10.0.0.5", "ports": list(ports), "source": "scout"})
    return s


def test_spawn_brief_renders_the_screen_surface_line(tmp_path):
    s = _scouted_ledger(tmp_path, "22/tcp:ssh", "3389/tcp:ms-wbt-server")
    assert on_a_line(viewed(s, "spawn-brief", "10.0.0.5"), "RDP on tcp/3389", "§5b")


def test_seed_summary_names_mapped_services_and_screens(tmp_path):
    sm = viewed(_scouted_ledger(tmp_path, "22/tcp:ssh", "5900/tcp:vnc", rows=("10.0.0.5", "web01.corp.example")), "seed-summary")
    assert on_a_line(sm, "10.0.0.5", "22/tcp:ssh", "5900/tcp:vnc", "VNC on tcp/5900")
    assert on_a_line(sm, "web01.corp.example") and not on_a_line(sm, "web01.corp.example", "/tcp")   # nothing mapped: no service
