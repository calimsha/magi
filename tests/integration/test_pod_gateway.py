"""A real Exegol pod behind its gateway (docs/architecture/pods.md, "Behind a gateway"): Docker, the Exegol
wrapper, the gateway's image and the internet; run by hand on the operator's machine. A `Keeper` of the
test's over a root of its own keeps the rules, so no stack is needed. `nat` needs Exegol Pro."""
import shutil
import subprocess
import threading
import time
from collections.abc import Callable, Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from ipaddress import ip_address

import pytest
from fixtures.engyaml import amend_engagement, new_engagement, set_scope

from magi.addresses import PRIVATE_NETS
from magi.commands.pods import HostPods
from magi.config.paths import harness_cfg
from magi.engagement.models import pod_container
from magi.exec import gateway as GW
from magi.exec.dockerapi import by_name
from magi.exec.gateway import Keeper
from magi.exec.service import ExecRefused, ExecService
from magi.pods import gateway as G

SLUG = "gw-itest"
POD = pod_container(SLUG)
SITE = "example.com"


@pytest.fixture
def made(tmp_path, exegol_image) -> Iterator[Callable[..., HostPods]]:
    """The host's pod backend of an engagement on SITE whose pod has a gateway, set by `make`; removed at the end."""
    if shutil.which("exegol") is None:
        pytest.skip("the Exegol wrapper is not installed")
    root = tmp_path / "engagements"
    d = new_engagement(root / "labs" / SLUG, SLUG, "lab", scope=[{"kind": "host", "value": SITE}])
    keeper, over = Keeper(root, print), threading.Event()

    def keep() -> None:
        while not over.wait(1):
            keeper.step(time.time())
    t = threading.Thread(target=keep, daemon=True)
    t.start()
    ops = HostPods(d, harness_cfg)

    def make(**pod) -> HostPods:
        amend_engagement(d, pod={"gateway": "record", "image": exegol_image.rpartition(":")[2], **pod})
        if pod.get("vpn"):
            (d / "vpn").mkdir(exist_ok=True)
            (d / pod["vpn"]).write_text("client\ndev tun\nremote 192.0.2.1 1194\n")
        return ops
    try:
        yield make
    finally:
        ops.remove(reason="the test is over")
        over.set()
        t.join()


def _in_pod(docker_client, *argv: str) -> int | None:
    return by_name(docker_client, POD).exec_run(list(argv)).exit_code


@pytest.mark.timeout(1500)            # the image's first setup alone takes minutes
@pytest.mark.parametrize("network", ["docker", "nat"])
def test_a_pod_reaches_out_through_its_gateway_and_by_no_other_way(made, docker_client, network):
    pods = made(network=network)

    def out() -> bool:
        return _in_pod(docker_client, "curl", "-s", "-m", "10", "-o", "/dev/null", f"http://{SITE}/") == 0
    said = pods.up(no_wait=False)
    assert G.RECORDING in said, said
    assert out()

    subprocess.run(["docker", "restart", POD], capture_output=True, timeout=120, check=True)
    assert pods.status()["way_out"] == G.NO_ROUTE and not out()
    assert G.RECORDING in pods.up(no_wait=True) and out()

    pods.stop()
    subprocess.run(["exegol", "start", SLUG], stdin=subprocess.DEVNULL, capture_output=True, timeout=120, check=False)
    assert (pods.status()["status"], pods.status()["way_out"]) == ("running", G.NO_ROUTE) and not out()
    assert G.RECORDING in pods.up(no_wait=True) and out()

    pods.remove()
    left = subprocess.run(["docker", "network", "ls", "--format", "{{.Name}}"], capture_output=True, text=True, timeout=60,
                          check=True).stdout.split()
    assert not {f"magi-in-{SLUG}", f"magi-out-{SLUG}", POD} & set(left)


@pytest.mark.timeout(1500)
def test_under_enforce_a_computed_address_is_refused_as_the_gateways_doing_and_a_pod_beside_it_runs_nothing(made, docker_client):
    pods = made(gateway="enforce")
    assert G.ENFORCING in pods.up(no_wait=False)
    ex = ExecService(POD, client=docker_client, gateway=pods.d, enforce=SLUG)
    assert ex.run(f"curl -s -m 10 -o /dev/null http://{SITE}/", timeout=30).exit_code == 0
    r = ex.run("curl -s -m 10 http://$(printf '192.0.2.%s' 9):8080/", timeout=30)
    # another program of the pod may be refused in the same second: Burp calls home from a fresh one
    said = r.note.rpartition("refused by the gateway, not by the target: ")[2]
    assert r.exit_code == 7 and "192.0.2.9:8080 (not in scope)" in said.split(", ")
    assert any(c.dst == "192.0.2.9" for c in GW.refusals(pods.d, 0, time.time()))

    beside = f"{SLUG}-beside"           # internal: docker joins a container with a default route to no network that brings one
    subprocess.run(["docker", "network", "create", "--internal", beside], capture_output=True, timeout=60, check=True)
    try:
        subprocess.run(["docker", "network", "connect", beside, POD], capture_output=True, timeout=60, check=True)
        with pytest.raises(ExecRefused, match="not behind its gateway"):
            ExecService(POD, client=docker_client, gateway=pods.d, enforce=SLUG).run("true")
    finally:
        subprocess.run(["docker", "network", "disconnect", "-f", beside, POD], capture_output=True, timeout=60, check=False)
        subprocess.run(["docker", "network", "rm", beside], capture_output=True, timeout=60, check=False)


class _Page(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        self.send_response(204)
        self.end_headers()


@pytest.mark.timeout(900)
@pytest.mark.parametrize("vpn", [None, "vpn/lab.ovpn"], ids=["no-vpn", "vpn-down"])
def test_a_private_address_of_the_network_it_sits_in_is_reached_directly_without_a_vpn_and_never_with_one(made, docker_client, vpn):
    """The operator may sit in the client's own network. With a VPN set, a private address is the client's behind it, so while
    the tunnel is down a machine of the operator's network is refused, under `record` too. Here it is this machine."""
    address = docker_client.networks.get("bridge").attrs["IPAM"]["Config"][0]["Gateway"]
    assert any(ip_address(address) in net for net in PRIVATE_NETS)
    pods = made(**({"vpn": vpn} if vpn else {}))
    pods.up(no_wait=False)
    set_scope(pods.d, SITE, address)
    with ThreadingHTTPServer((address, 0), _Page) as site:
        threading.Thread(target=site.serve_forever, daemon=True).start()
        r = ExecService(POD, client=docker_client, gateway=pods.d).run(
            f"curl -s -m 10 -o /dev/null -w '%{{http_code}}' http://{address}:{site.server_port}/", timeout=60)
        site.shutdown()
    refused = {c.reason for c in GW.refusals(pods.d, 0, time.time()) if c.dst == address}
    print(f"\n{vpn or 'no VPN'}: {address}, exit {r.exit_code}, answer {r.text().strip()[:40]}; the gateway: {refused or 'let it through'}")
    if vpn is None:
        assert r.exit_code == 0 and not refused
    else:
        assert r.exit_code == 7 and refused == {"no way but the VPN"} and "no way but the VPN" in r.note


@pytest.mark.timeout(900)
def test_a_pod_whose_vpn_its_gateway_holds_can_still_make_a_tunnel_of_its_own(made, docker_client):
    made(vpn="vpn/lab.ovpn").up(no_wait=False)
    assert _in_pod(docker_client, "ip", "tuntap", "add", "dev", "tun9", "mode", "tun") == 0
