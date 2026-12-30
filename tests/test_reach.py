"""Reach (state/reach.py, coordinator/reach.py): the four states and their transitions, the bounded pod probe as a
handler session opens, and what the spawn brief tells of the result."""
import os
import shutil
import subprocess

import pytest
from fixtures.coordinator import (
    FakeRuntime,
    decide,
    handback,
    lab,
    run_coordinator,
)
from fixtures.pod_net import NO_ROUTE, TUN_ROUTE, TUN_SOURCE, ReachPod

from magi.coordinator import policy as P
from magi.exec.service import ExecError
from magi.runtime.prompt import SCOUT_LIST, SCOUT_REPOSITORY
from magi.state import EventStore
from magi.state import reach as R
from magi.state.queries import map_host
from magi.state.views import viewed


def _probe(output: str, port: int | None = 80) -> R.Probe:
    return R.read_probe(output, "10.0.0.5", port)


# ---------------------------------------------------------------- the states


@pytest.mark.parametrize("connect", ["connect 124", "connect 1"])
def test_a_route_entry_without_a_connect_is_unknown_never_direct_or_unrouted(connect):
    seen = _probe(f"route {TUN_ROUTE}\n{connect}\n")
    assert (seen.routed, seen.route, seen.connected) == (True, "via 10.10.14.1 dev tun0", False)
    assert R.observe(seen, None) == R.Reach(R.UNKNOWN)
    assert R.observe(_probe(f"route {TUN_ROUTE}\n", port=None), None) == R.Reach(R.UNKNOWN)   # no port known open


def test_a_probe_reads_the_source_address_its_route_selects_in_either_family():
    """The address the pod leaves from toward the probed one is the route's `src`: an IPv4 or an IPv6 address (its
    zone dropped), none when the lookup shows no route or names no source."""
    v6 = "2001:db8::10 from :: via fe80::1 dev eth0 proto ra src 2001:db8:1::2%eth0 metric 100 pref medium"
    assert _probe(f"route {TUN_ROUTE}\nconnect 0\n").source == TUN_SOURCE
    assert R.read_probe(f"route {v6}\n", "2001:db8::10", None).source == "2001:db8:1::2"
    assert _probe(f"route {NO_ROUTE}\n", port=None).source == ""
    assert _probe("route 10.0.0.5 dev eth0 scope link\n", port=None).source == ""


def test_no_route_entry_is_unrouted_and_a_lookup_that_says_nothing_is_inconclusive():
    assert R.observe(_probe(f"route {NO_ROUTE}\nconnect 124\n"), None) == R.Reach(R.UNROUTED)
    assert R.observe(_probe("route RTNETLINK answers: No route to host\n", port=None), None) == R.Reach(R.UNROUTED)
    assert R.observe(_probe("route sh: 1: ip: not found\nconnect 127\n"), None) is None
    assert R.observe(_probe("no-timeout\n"), None) is None


def test_a_successful_connect_is_direct_and_overwrites_unknown_and_unrouted_never_the_reverse():
    direct, via = R.Reach(R.DIRECT), R.Reach(R.VIA, "10.0.0.9 (chain hop 1, pod relay listener 8443)")
    unknown, unrouted = R.Reach(R.UNKNOWN), R.Reach(R.UNROUTED)
    assert R.observe(_probe(f"route {TUN_ROUTE}\nconnect 0\n"), None) == direct
    assert R.observe(_probe(f"route {NO_ROUTE}\nconnect 0\n"), via) == direct
    assert R.advance(unknown, direct) == direct and R.advance(unrouted, direct) == direct
    assert R.advance(via, direct) == direct
    assert R.advance(direct, unknown) == direct and R.advance(direct, unrouted) == direct and R.advance(direct, via) == direct
    assert R.advance(via, unknown) == via and R.advance(via, unrouted) == via
    assert R.advance(unknown, unrouted) == unrouted and R.advance(unrouted, unknown) == unknown
    assert R.advance(unknown, None) == unknown and R.advance(None, None) is None


HOP = {"from": "10.0.0.9 (contractor shell)", "to": "user@10.13.37.1:22", "via": "ligolo relay", "credential": None}
RELAY = {"port": 11601, "handler": "10.0.0.9", "purpose": R.RELAY_PURPOSE}


def _ledger(listeners: list[dict], hops: list[dict]) -> dict:
    return {"coverage": [{"scope_item": "10.0.0.9"}, {"scope_item": "10.13.37.1"}, {"scope_item": "10.13.37.1#infra"}],
            "listeners": listeners, "attack_chain": hops}


def test_a_booked_relay_listener_plus_a_chain_hop_into_the_host_is_via():
    hop, relay = HOP, RELAY
    st = _ledger([relay], [hop])
    via = R.tunnel(st, "10.13.37.1")
    assert via is not None and via.state == R.VIA and "10.0.0.9" in via.proxy and "11601" in via.proxy
    assert R.tunnel(st, "10.13.37.1#infra") == via                                  # a track's host is the row's
    assert R.current(st, None, "10.13.37.1") == via
    assert R.observe(_probe(f"route {TUN_ROUTE}\nconnect 124\n"), via) == via
    assert R.tunnel(_ledger([relay], []), "10.13.37.1") is None                       # no hop: no tunnel
    assert R.tunnel(_ledger([{**relay, "purpose": "shell"}], [hop]), "10.13.37.1") is None   # a shell listener is no relay
    assert R.tunnel(_ledger([relay], [{**hop, "to": "10.0.0.9 (own sshd)"}]), "10.0.0.9") is None   # a hop on one host
    on_target = {**relay, "handler": "10.13.37.1#infra"}                              # booked by the target's own row
    assert R.tunnel(_ledger([on_target], [hop]), "10.13.37.1") == via


def test_a_hypothesis_or_failed_chain_link_is_never_a_route():
    """A link recorded without a status stands, as a `confirmed` one does. A newer link that does not stand hides no
    older one, which keeps its number in the chain."""
    hop, relay = HOP, RELAY
    for status in ("hypothesis", "failed"):
        assert R.tunnel(_ledger([relay], [{**hop, "status": status}]), "10.13.37.1") is None, status
        assert R.current(_ledger([relay], [{**hop, "status": status}]), None, "10.13.37.1").state == R.UNKNOWN
    for link in ({**hop, "status": "confirmed"}, hop):
        via = R.tunnel(_ledger([relay], [link]), "10.13.37.1")
        assert via is not None and via.state == R.VIA and "chain hop 1" in via.proxy
    newer = {**hop, "via": "chisel", "status": "hypothesis"}
    via = R.tunnel(_ledger([relay], [{**hop, "status": "confirmed"}, newer]), "10.13.37.1")
    assert via is not None and "chain hop 1" in via.proxy


def test_the_recorded_reach_is_the_newest_fact_that_names_a_state():
    h = {"facts": [{"what": "reach", "value": "unknown"}, {"what": "route", "value": "via 10.10.14.1 dev tun0"},
                   {"what": "reach", "value": "via socks5 127.0.0.1:1080 (chisel through 10.0.0.9)"},
                   {"what": "reach", "value": "only from the wifi side"}]}
    assert R.recorded(h) == R.Reach(R.VIA, "socks5 127.0.0.1:1080 (chisel through 10.0.0.9)")
    assert R.recorded_route(h) == "via 10.10.14.1 dev tun0"
    assert R.parse("Direct") == R.Reach(R.DIRECT) and R.parse("reachable") is None


def test_the_probe_bounds_every_network_step_and_ends_while_a_connect_hangs(tmp_path):
    """The pod probe as the pod runs it (`ExecService.sh`'s argv), with an `ip` that prints a route and a `bash` whose
    connect never returns: `timeout` ends the connect at the bound and the probe reads it as timed out."""
    if not shutil.which("timeout"):
        pytest.skip("no coreutils timeout")
    (tmp_path / "ip").write_text(f"#!/bin/sh\necho '{TUN_ROUTE}'\n")
    (tmp_path / "bash").write_text("#!/bin/sh\nexec sleep 30\n")
    for f in ("ip", "bash"):
        (tmp_path / f).chmod(0o755)
    env = {**os.environ, "PATH": f"{tmp_path}:{os.environ['PATH']}"}
    out = subprocess.run(["sh", "-c", R.PROBE_SCRIPT, "sh", "10.0.0.5", "80", "0.2"], env=env, capture_output=True,
                         text=True, timeout=20, check=True).stdout
    seen = R.read_probe(out, "10.0.0.5", 80, seconds=1)
    assert (seen.routed, seen.connected) == (True, False) and "connect 124" in out.splitlines()   # `timeout` ended it
    no_port = subprocess.run(["sh", "-c", R.PROBE_SCRIPT, "sh", "10.0.0.5", "", "0.2"], env=env, capture_output=True,
                             text=True, timeout=20, check=True).stdout
    assert no_port == f"route {TUN_ROUTE}\n"                                          # no port: no connect at all


def _told(brief: str, state: str) -> bool:
    """Whether a spawn brief carries what the worker is told of reach `state`."""
    return R.annotation(R.Reach(state)) in brief


# ---------------------------------------------------------------- objectives


def test_a_repositorys_scout_alone_is_asked_for_the_business_object_types():
    """None is asked how the pod reaches a host: the coordinator's probe records it as a handler's session opens."""
    of = {a: P.scout_objective({}, u, i, a)[0] for a, u, i in (
        (SCOUT_REPOSITORY, "component", "src/app"), (SCOUT_LIST, "host", "10.0.0.0/24"))}
    assert [a for a, obj in of.items() if "object:" in obj] == [SCOUT_REPOSITORY]
    assert not any(f"{R.FACT}=" in obj for obj in of.values())

# ---------------------------------------------------------------- the coordinator's probe


def _seed_port(d, host="10.0.0.5", port="80/tcp:http"):
    EventStore(d).apply({"kind": "map.upsert_host", "host": host, "ports": [port], "source": "scout"})


def _run_stages(tmp_path, pod, n=1, port=True, approved=False):
    """Runs a lab until `n` handler sessions started, each naming a next stage: its dir, their calls and briefs.
    `approved`: a first start stops at the preflight's gate, which the operator approves."""
    d = lab(tmp_path)
    if port:
        _seed_port(d)
    briefs: list[str] = []

    def script(role, call):
        briefs.append(viewed(EventStore(d), "spawn-brief", call["scope_item"]))
        return handback("worked", next_objective="Work the next entry point", next_stop_condition="entry point worked")

    rt = FakeRuntime(script)
    if approved:
        assert run_coordinator(d, rt, pod=pod, max_spawns=n, wait_for_operator=False) == "paused"
        decide(d, "coordinator", "approved")
    run_coordinator(d, rt, pod=pod, max_spawns=n)
    return d, [x for x in rt.calls if x["role"] == "handler"], briefs


def _host(d, host="10.0.0.5") -> dict | None:
    return map_host(EventStore(d).map, host)


def test_a_later_successful_connect_makes_an_unknown_row_direct_and_ends_the_probing(tmp_path):
    pod = ReachPod({"10.0.0.5": TUN_ROUTE}, {"10.0.0.5": [124, 124, 0]})
    d, calls, briefs = _run_stages(tmp_path, pod, n=3)
    assert len(calls) == 3 and len(pod.probes) == 3                 # the preflight's, then two: direct, the third start probes nothing
    h = _host(d)
    assert [f["value"] for f in (h or {})["facts"] if f["what"] == "reach"] == ["unknown", "direct"]
    assert R.recorded(h) == R.Reach(R.DIRECT)
    assert _told(briefs[0], R.UNKNOWN)
    assert all(_told(brief, R.DIRECT) for brief in briefs[1:])


def test_a_probe_that_fails_never_holds_the_spawn(tmp_path):
    """A pod whose probes fail: the operator approves going on past the preflight's failed routes check, and the
    session starts on the recorded reach."""
    down = ReachPod({}, probe_error=ExecError("pod container exegol-e not found"))
    d, calls, briefs = _run_stages(tmp_path, down, approved=True)
    assert len(calls) == 1                                                            # the session started anyway
    assert R.recorded(_host(d)) is None                                               # nothing recorded on a failed probe
    assert not any(_told(briefs[0], state) for state in (R.DIRECT, R.UNROUTED, R.UNKNOWN))
