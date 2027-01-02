"""The coordinator's reach probe: whether the pod reaches a row's host, asked as a host row's fresh session is opened.

One bounded exec in the pod reads the route to the host's address and tries one TCP connect to a port the map lists as
open. What it shows is recorded on the row's map host, as its `reach` and `route` facts, only when it changes one. The
states of a reach are `state/reach.py`'s.

The probe contacts an in-scope host's address alone, and never a special one (`magi.addresses.special`). One that
cannot run is logged and changes nothing: the session starts on the reach the ledger holds."""
from __future__ import annotations

import ipaddress
from typing import TYPE_CHECKING

from magi.addresses import special
from magi.exec.scope import ScopeCheck
from magi.exec.service import ExecError
from magi.state import reach as R
from magi.state import rows as RW
from magi.state import tracks as TR
from magi.state.queries import map_host
from magi.state.tracks import hostkey

from . import policy as P

if TYPE_CHECKING:
    from magi.exec.service import ExecService

    from .loop import Coordinator


def reach_of(c: Coordinator, si: str) -> R.Reach:
    """Row `si`'s reach as the ledger records it."""
    return c.store.read(lambda st, mp: R.current(st, mp, map_host(mp, si), si))


def probe(c: Coordinator, si: str) -> R.Reach:
    """Row `si`'s reach, probed from the pod first where that can change it: on a host row not reached directly."""
    now = reach_of(c, si)
    if P.row_unit(c.store.state, c.work, si) != "host" or now.state == R.DIRECT or RW.container(TR.host_of(si)):
        return now
    try:
        _record(c, si, *_run(c, si))
    except Exception as e:  # noqa: BLE001 - a probe that cannot run holds no spawn
        c.log(f"  {si}: reach probe failed ({e}); spawning on the recorded reach ({now.text})")
        return now
    return reach_of(c, si)


def resolved(ex: ExecService, name: str) -> list[str]:
    """The addresses the pod resolves `name` to that a probe may go to; none when the lookup cannot run."""
    return routable(ex.resolve_many([name]).get(name, (set(), ""))[0])


def routable(ips: set[str]) -> list[str]:
    """Those of `ips` that a probe may go to, none of them special: IPv4 before IPv6, lowest first."""
    return sorted((a for a in ips if R.address(a) and not special(a)),
                  key=lambda a: (ipaddress.ip_address(a).version, ipaddress.ip_address(a)))


def look(ex: ExecService, sc: ScopeCheck, name: str, addr: str, port: int | None) -> R.Probe:
    """What one probe from the pod shows of `addr`, an address of host `name`: the route and, with `port`, one TCP
    connect. Nothing is sent to an address that is special or out of scope. ExecError when the probe showed nothing."""
    if special(addr):
        return R.Probe(None, "", None, f"{addr} is a special address: not probed")
    if sc.classify(name) != "in" or sc.classify(addr) in ("excluded", "login-only"):
        return R.Probe(None, "", None, f"{addr} is not in scope: not probed")
    code, out, err = ex.sh(R.PROBE_SCRIPT, args=[addr, str(port or ""), str(R.PROBE_SECONDS)])
    if code != 0:           # the script itself always ends 0
        raise ExecError(f"the reach probe exited {code}: {err.strip()[-200:]}")
    return R.read_probe(out, addr, port)


def _run(c: Coordinator, si: str) -> tuple[str, R.Probe]:
    """The map host key that row `si`'s facts go on, and what the probe of its address showed."""
    st = c.store.state
    h = map_host(c.store.map, si)
    key, name = (h["host"] if h else hostkey(si)), hostkey(si)
    ex = c.exec()
    addr = R.address(key) or R.address(name) or next(iter(resolved(ex, name)), None)
    if addr is None:
        return key, R.Probe(None, "", None, f"{name} does not resolve in the pod")
    return key, look(ex, ScopeCheck.from_engagement(c.eng, rules=st), name, addr, R.open_port(h))


def _record(c: Coordinator, si: str, key: str, seen: R.Probe) -> None:
    """Record on map host `key` what probe `seen` changed of the row's reach and route. A row whose reach nothing has
    shown yet records `unknown`."""
    with c.store.borrowed() as (st, mp):
        h = map_host(mp, si)
        before, via = R.current(st, mp, h, si), R.tunnel(st, mp, si)
    after = R.advance(before, R.observe(seen, via)) or before
    facts = []
    if after != R.recorded(h):
        facts.append(f"{R.FACT}={after.text}|coordinator reach probe: {seen.why}")
    route = seen.route if seen.routed else "none" if seen.routed is False else None
    if route is not None and route != R.recorded_route(h):
        facts.append(f"{R.ROUTE_FACT}={route}|ip route get from the pod")
    if facts:
        c.apply({"kind": "map.upsert_host", "host": key, "facts": facts, "source": "coordinator: reach probe",
                 "confidence": "high"})
    c.log(f"  {si}: reach {after.text} ({seen.why})")
