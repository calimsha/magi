"""A run on an engagement whose pod stands behind a gateway (`exec/gateway.py`): the pod's addresses, routes and
callback address are read from the gateway's state, the preflight fails with the reason where the gateway cannot
carry the run, and what the gateway answers itself is never recorded as the target's."""
import json
import re
import shutil
import ssl
import subprocess
import threading
import time

import pytest
from fixtures.coordinator import SI, FakeRuntime, _clean_handler, lab, run_to_end
from fixtures.engyaml import amend_engagement, text_of
from fixtures.gateway_keeper import FAULTS, told
from fixtures.ledger_seed import journal_of, on_a_line
from fixtures.pod import MemoryPod, local_pod, scripted_exec
from fixtures.pod_net import INNER_ROUTE, TUN_ROUTE, GatedPod, LoginPod, gateway_says
from fixtures.scope import scope_check
from fixtures.tuned import tuned
from fixtures.worker import caller, gave, mcp_over, refused_text, text_caller, tool_text, worker_ctx
from test_scout_requests import HOST, Scout, Target, ask
from typer.testing import CliRunner

from magi.cli.main import app
from magi.engagement.loader import load_engagement
from magi.exec import gateway as GW
from magi.exec import takein
from magi.exec.service import ROUTES_PROBE, SELF_PROBE, ExecService
from magi.ingest import ingest
from magi.state import EventStore
from magi.state import gates as GT
from magi.state import rows as RW

TUNNEL, OUTER = "10.10.14.7", "172.30.0.2"
CA = "MAGI gateway CA"


# ---------------------------------------------------------------- the two readers


def _exec(d) -> ExecService:
    """The exec service of a pod alone on the inner network, behind the gateway of `d` (None: behind none)."""
    said = {SELF_PROBE: "2: eth0    inet 10.213.0.3/24 scope global eth0\n__MAGI_GW__\ndefault via 10.213.0.2 dev eth0\n",
            ROUTES_PROBE: "default via 10.213.0.2 dev eth0\n10.213.0.0/24 dev eth0 scope link\n10.66.0.0/24 dev tun0\n"}
    return scripted_exec(lambda script, **_kw: (0, said[script], ""), gateway=d)


def test_the_pod_is_known_by_its_gateways_addresses_too_and_only_while_the_gateway_says_them(tmp_path):
    d = gateway_says(tmp_path)
    assert _exec(d).own_addresses() == {"10.213.0.3", OUTER, TUNNEL} == _exec(d).self_addresses()
    sc = scope_check(f"host {SI}")
    sc.bind_pod(_exec(d))
    assert sc.is_self(TUNNEL) and sc.verdict(f"msfvenom -p x LHOST={TUNNEL} LPORT=8443") is None
    for without in (_exec(None), _exec(gateway_says(tmp_path, time=time.time() - 60))):
        assert without.self_addresses() == {"10.213.0.3"} and [str(r.net) for r in without.routes() or ()] == ["10.213.0.0/24", "10.66.0.0/24"]
        sc.bind_pod(without)
        assert not sc.is_self(TUNNEL) and sc.verdict(f"msfvenom -p x LHOST={TUNNEL} LPORT=8443") is not None


def test_a_neighbour_on_the_gateways_link_is_beside_the_target_and_a_network_behind_a_tunnel_of_the_pods_is_not(tmp_path):
    """The gateway routes 10.0.0.0/8 by its tun0. The pod's own tun0, a foothold's, is another link of the same name."""
    ctx = worker_ctx(tmp_path / "e", "handler", row=SI)
    gave(ctx.store, SI, "10.1.0.9", "10.66.0.9")
    sc = scope_check(f"host {SI}")

    def read(d, host):
        sc.bind_pod(_exec(d))
        return takein.read(sc, ctx.store, host)
    d = gateway_says(tmp_path)
    near = read(d, "10.1.0.9")
    assert not near.taken and f"beside {SI}" in near.why and "tun0" in near.why
    assert read(d, "10.66.0.9").taken and read(None, "10.1.0.9").taken


def test_the_address_a_target_sees_is_the_tunnels_by_the_vpns_routes_and_the_outer_one_by_any_other():
    said = {"addresses": [OUTER, TUNNEL], "vpn": {"state": "up", "dev": "tun0"},
            "routes": [["10.0.0.0/8", "tun0"], ["10.9.0.0/16", "eth0"], ["dead:beef::/64", "tun0"]]}
    assert [GW.source(said, a) for a in (SI, "10.9.0.1", "203.0.113.9", "dead:beef::1")] == [TUNNEL, OUTER, OUTER, None]
    assert GW.callback(said) == TUNNEL
    for vpn in (None, {"state": "down", "dev": "tun0"}):
        assert GW.callback({**said, "vpn": vpn}) == OUTER == GW.source({**said, "vpn": vpn}, SI)


@pytest.mark.skipif(not shutil.which("tmux"), reason="needs tmux")
def test_a_command_and_a_session_behind_a_gateway_trust_the_pods_system_bundle(tmp_path, monkeypatch):
    pod = local_pod(monkeypatch, tmp_path)
    show = 'echo "$REQUESTS_CA_BUNDLE|$SSL_CERT_FILE|$NODE_EXTRA_CA_CERTS."'
    bundle = "|".join(["/etc/ssl/certs/ca-certificates.crt"] * 3) + "."
    for name in ("REQUESTS_CA_BUNDLE", "SSL_CERT_FILE", "NODE_EXTRA_CA_CERTS"):
        monkeypatch.delenv(name, raising=False)
    try:
        ex = pod.adopt(ExecService("local-pod", gateway=tmp_path))
        assert ex.run(show, timeout=10).stdout.strip() == bundle
        ex.session_open("s")
        ex.session_send("s", show)
        assert ex.session_wait("s", re.escape(bundle[-30:]), 10)[0]
        assert pod.adopt(ExecService("local-pod")).run(show, timeout=10).stdout.strip() == "||."
    finally:
        pod.close()


# ---------------------------------------------------------------- the booking


def test_a_booking_answers_once_the_gateway_took_it_and_names_the_callback_address(tmp_path):
    ctx = worker_ctx(tmp_path, "handler")
    pod = MemoryPod()
    call = caller(mcp_over(ctx, pod))
    assert "callback address" not in tool_text(call("listener_request", purpose="http"))        # behind none: at once
    d = pod.gateway = gateway_says(tmp_path / "gw", applied=ctx.store.state["last_seq"])
    booked: list[int] = []

    def follow():
        booked.append(ctx.store.log.events(kinds=["listener.alloc"])[-1]["port"])
        gateway_says(d, applied=ctx.store.state["last_seq"])
    follower = threading.Timer(0.4, follow)
    follower.start()
    t0 = time.monotonic()
    said = tool_text(call("listener_request", purpose="shell"))
    follower.join()
    assert time.monotonic() - t0 >= 0.4 and booked == [443]
    again = tool_text(call("listener_request", port=443))
    assert all(on_a_line(x, "443", "booked for h1", "ports you hold: 443, 8000", TUNNEL) for x in (said, again)) and "already" in again


def test_a_booking_the_gateway_does_not_take_is_refused_and_asked_again_by_its_number(tmp_path):
    """The row keeps the port, which the pass alone gives back, and no answer calls it booked while the gateway lags."""
    tuned("mcp.tools_ledger.GATEWAY_S", 0.05)
    ctx = worker_ctx(tmp_path, "handler")
    pod = MemoryPod()
    call = caller(mcp_over(ctx, pod))
    d = pod.gateway = gateway_says(tmp_path / "gw", applied=ctx.store.state["last_seq"])
    for asked in ({"purpose": "shell"}, {"port": 443}):
        why = refused_text(call("listener_request", **asked))
        assert "listener_request(port=443)" in why
        assert [(x["port"], x["handler"]) for x in ctx.store.state["listeners"]] == [(443, "h1")]
    gateway_says(d, applied=ctx.store.state["last_seq"])
    assert f"callback address {TUNNEL}" in tool_text(call("listener_request", port=443))


# ---------------------------------------------------------------- the preflight


def _start(tmp_path, *, hosts=(SI,), pod=None, roe=None, say=None, mode="record") -> tuple[str, list[str]]:
    """A run start behind a gateway whose state holds `say` in place of a healthy one's (False: no state), with `pod` set on
    the pod: what its one gate asks ("" for none) and the lines of the run's journal."""
    d = lab(tmp_path, hosts=hosts, mode="supervised", pod={"gateway": mode, "vpn": "lab.ovpn"})
    amend_engagement(d, roe=lambda was: {**was, **(roe or {})})
    if say is not False:
        gateway_says(d, **{"mode": mode, **(say or {})})
    gated = GatedPod(d, dict.fromkeys(hosts, INNER_ROUTE))
    for name, value in (pod or {}).items():
        setattr(gated, name, value)
    run_to_end(d, FakeRuntime(_clean_handler), pod=gated, wait_for_operator=False, max_spawns=0)
    asked = [g["next_step"] for g in GT.pending(EventStore(d).state)]
    assert len(asked) <= 1
    return "".join(asked), [e["text"] for e in journal_of(d, "run") if e["text"].startswith("preflight: ")]


def test_a_healthy_gateway_fails_nothing_and_the_journal_says_what_recording_changes(tmp_path):
    asked, lines = _start(tmp_path, roe={"egress_allow": [TUNNEL]})
    assert asked == ""
    (line,) = [x for x in lines if "records and refuses nothing" in x]
    assert all(x in line for x in ("no IPv6", "the gateway's resolver", f"{OUTER}, {TUNNEL}", "proxy", "the ports that lead in",
                                 "a private address is reached by the VPN or not at all"))


@pytest.mark.parametrize(("why", "case"), [
    ("gateway down", {"say": False}),
    ("the pod does not stand behind its gateway", {"pod": {"networks": ("bridge",)}}),
    ("the pod does not stand behind its gateway", {"pod": {"networks": ("magi-in-e", "bridge")}}),
    ("no route: the pod has no default route", {"pod": {"default": ""}}),
    ("the scope holds 2001:db8::7, and nothing routes IPv6", {"hosts": (SI, "2001:db8::7")}),
    ("the scope holds 2001:db8:1::/64, and nothing routes IPv6", {"hosts": (SI, "2001:db8:1::/64")})])
def test_what_keeps_the_gateway_from_carrying_the_run_is_one_failed_check_with_its_remedy(tmp_path, why, case):
    asked, _lines = _start(tmp_path, **case)
    assert "1 check(s) failed" in asked and why in asked and ("magi pod up" in asked or "IPv6" in why)


def test_under_enforce_a_healthy_gateway_fails_nothing_and_leaves_no_line(tmp_path):
    asked, lines = _start(tmp_path, mode="enforce")
    assert asked == "" and not any("refuses nothing" in x for x in lines)


@pytest.mark.parametrize("fault", FAULTS)
def test_a_gateway_that_does_not_carry_the_pods_traffic_is_one_failed_check_that_says_what_helps(tmp_path, fault):
    said, why, remedy = FAULTS[fault]
    asked, _ = _start(tmp_path, mode="enforce", say=told(**{"mode": "enforce", **said}))
    assert "1 check(s) failed" in asked and why in asked and remedy in asked


def test_the_source_address_compared_is_the_gateways_and_never_the_pods_inner_one(tmp_path):
    asked, lines = _start(tmp_path, roe={"egress_allow": ["10.213.0.0/24"]})
    assert "1 check(s)" in asked and on_a_line(asked, SI, TUNNEL, "roe.egress_allow")
    assert not any("from 10.213.0.3" in x or "10.213.0.3 toward" in x for x in lines)
    asked, _ = _start(tmp_path / "other", say={"routes": []}, roe={"egress_allow": [TUNNEL]})
    assert f"from {OUTER} (IPv4)" in asked


@pytest.mark.security
@pytest.mark.parametrize(("type_", "pod", "told"), [
    ("client", {}, True), ("bug-bounty/program", {}, True), ("client", {"network": "host"}, True), ("client", {"gateway": "off"}, False),
    ("pentest/lab", {}, False), ("pentest/own", {}, False), ("code-audit/client", {}, False)])
def test_s6_a_run_start_says_once_that_no_gateway_stands_where_the_owner_asks_for_one_and_the_file_is_silent(tmp_path, type_, pod, told):
    """S6, KL-7: the engagement stays as it is and its run goes on. The line names two commands, one that sets a gateway up
    and one that ends the line, and both do."""
    d = lab(tmp_path, type_=type_, mode="supervised", pod=pod)
    if type_ == "code-audit/client":
        amend_engagement(d, scope={"in": [{"kind": "local_instance", "value": "http://127.0.0.1:8080"}]})
    was, log = text_of(d), []
    run_to_end(d, FakeRuntime(_clean_handler), pod=LoginPod({SI: TUN_ROUTE}), wait_for_operator=False, max_spawns=0, log=log.append)
    lines = [e["text"] for e in journal_of(d, "run") if "no gateway stands" in e["text"]]
    assert len(lines) == told and [x.strip() for x in log if x.strip().startswith("preflight: no gateway stands")] == lines and text_of(d) == was
    assert not any("gateway" in g["next_step"] for g in GT.pending(EventStore(d).state))
    if told:
        up, off = re.findall(r"`magi (set [^`]+)`", lines[0])
        for words, value in ((up, "enforce"), (off, "off")):
            done = CliRunner().invoke(app, [*words.split(), "--dir", str(d)])
            assert done.exit_code == 0 and load_engagement(d).pod.gateway == value, done.output


# ---------------------------------------------------------------- the proxy's readings


def _nmap(*ports: int, issuer: str = "R11", more: str = "") -> str:
    cert = (f'<script id="ssl-cert" output=""><table key="subject"><elem key="commonName">a.test</elem></table><table key="issuer">'
            f'<elem key="commonName">{issuer}</elem></table></script>')
    return ('<nmaprun><host><status state="up"/><address addr="198.51.100.8" addrtype="ipv4"/><ports>' + "".join(
        f'<port protocol="tcp" portid="{p}"><state state="open"/><service name="http" product="squid"/>{cert}</port>' for p in ports)
        + f"</ports>{more}</host></nmaprun>")


def _testssl(host: str, port: str, issuer: str) -> list[dict]:
    at = {"ip": f"{host}/198.51.100.8", "port": port}
    return [{"id": "TLS1", **at, "severity": "LOW", "finding": "offered"},
            {"id": "cert_caIssuers <hostCert#1>", **at, "severity": "INFO", "finding": issuer}]


def _lines(*objs: dict) -> str:
    return "".join(json.dumps(o) + "\n" for o in objs)


CERTS = {
    "tlsx-json": lambda issuer: _lines({"host": "a.test", "port": "443", "probe_status": True, "tls_version": "tls13",
                                        "subject_cn": "a.test", "subject_an": ["a.test", "b.test"], "issuer_cn": issuer}),
    "httpx-json": lambda issuer: _lines({"url": "https://a.test/", "status_code": 200,
                                         "tls": {"issuer_cn": issuer, "subject_an": ["b.test"]}}),
    "nmap-xml": lambda issuer: _nmap(8443, issuer=issuer),
    "testssl-json": lambda issuer: json.dumps(_testssl("a.test", "443", f"{issuer} (Org from FR)"))}


@pytest.mark.parametrize("fmt", CERTS)
def test_a_certificate_the_gateway_minted_is_recorded_by_no_parser(fmt):
    own, theirs = (json.dumps(ingest(CERTS[fmt](issuer), fmt)) for issuer in (CA, "R11"))
    assert CA not in own and "b.test" not in own and "tls:" not in own and "testssl:" not in own
    assert "R11" in theirs or "testssl:443 TLS1=low offered" in theirs
    assert ("status 200" in own) == (fmt == "httpx-json")                      # the page is the host's all the same


def test_what_testssl_says_of_another_port_stands_beside_the_gateways():
    both = json.dumps(_testssl("a.test", "443", CA) + _testssl("a.test", "8443", "R11"))
    assert [e["facts"] for e in ingest(both, "testssl-json")] == [["testssl:8443 TLS1=low offered|testssl"]]


@pytest.mark.parametrize(("fmt", "text"), [
    ("naabu-json", _lines(*({"ip": "198.51.100.8", "port": p, "protocol": "tcp"} for p in (80, 443, 8443, 443)))),
    ("nmap-xml", _nmap(80, 443, 8443, more='<os><osmatch name="Linux 5.0"/></os>'))])
def test_a_web_port_the_gateways_proxy_answers_is_not_recorded_open_and_the_host_says_why(tmp_path, fmt, text):
    ctx = worker_ctx(tmp_path, "handler")
    pod = MemoryPod({"recon/scan": text})
    pod.gateway = tmp_path
    out = tmp_path / "gateway" / "out"
    out.mkdir(parents=True)
    (out / "names.json").write_text(json.dumps({"198.51.100.8": {"names": ["a.test"], "read": True}}))
    assert not text_caller(mcp_over(ctx, pod))("ingest_file", path="recon/scan", format=fmt).startswith("REFUSED")
    (host,) = [h for h in RW.hosts(ctx.store.map) if h["host"] == "198.51.100.8"]
    assert [p["port"] for p in host["ports"]] == [8443] and not host.get("os") and "guessed" not in ingest(text, fmt, proxied=["198.51.100.8"])[0]
    said = {f["what"]: f["value"] for f in host["facts"] if f["what"].startswith("port:")}
    assert said.keys() == {"port:80", "port:443"} and all("gateway" in x for x in said.values())
    for proxied in ((), ["198.51.100.9"]):
        (seen,) = ingest(text, fmt, proxied=proxied)
        assert len(seen["ports"]) == 3 and "port:" not in json.dumps(seen.get("facts") or [])


@pytest.mark.skipif(not shutil.which("curl") or not shutil.which("openssl"), reason="needs curl and openssl")
@pytest.mark.parametrize("issuer", [CA, "Lab CA"])
def test_a_request_keeps_no_certificate_the_gateway_minted(tmp_path, monkeypatch, issuer):
    def openssl(*args: str) -> None:
        subprocess.run(["openssl", *args], check=True, capture_output=True, cwd=tmp_path)
    openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "ca.key", "-out", "ca.pem", "-days", "9", "-subj", f"/O=X/CN={issuer}")
    openssl("req", "-newkey", "rsa:2048", "-nodes", "-keyout", "k.pem", "-out", "r.pem", "-subj", "/CN=shown.acme.test")
    openssl("x509", "-req", "-in", "r.pem", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial", "-out", "c.pem", "-days", "9")
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(tmp_path / "c.pem", tmp_path / "k.pem")
    scout = Scout(tmp_path, monkeypatch, Target(tls))
    said = scout.sends(ask(host=HOST))
    kept = [p.suffix for p in (scout.w.ws / "evidence" / "requests").rglob("1.*")]
    assert "200, 14 bytes" in said and ("shown.acme.test" in said) == (issuer != CA) == (".pem" in kept)
    assert ("# certificate: not read, the gateway shows its own there" in said) == (issuer == CA)
