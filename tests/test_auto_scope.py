"""What enters the scope and what becomes a target (`docs/security.md` S3, I2). A ctf lab takes in what a record of a
host in scope names and no guess: no range, no neighbour of the target, not the pod's own address (`exec/takein.py`).
The hosts a call reached on the unknown-host policy `add` are the session's fact (`scope.counted`), and the
`scope.rule` that allows them is the coordinator pass's reaction (`state/reactions.py`). What a worker records of a
host is no scope and no target."""
from typing import Any

import pytest
from fixtures.autoingest import nmap_xml
from fixtures.coordinator import coordinator, decide, idle_runtime, open_gates, run_coordinator, scope_values
from fixtures.engyaml import amend_engagement
from fixtures.gate_rig import SI
from fixtures.pod import DirPod, FakePod, MemoryPod, stub_pod_network
from fixtures.scope_rig import operator
from fixtures.tuned import tuned
from fixtures.worker import (
    caller,
    context_of,
    gave,
    mcp_over,
    ran,
    scaffolded,
    scope_ctx,
    text_caller,
    tool_text,
)

from magi.mcp.worker import AUTO_SCOPE_MAX
from magi.state import EventStore, Refused
from magi.state import gate_ask as GA
from magi.state import lifecycle as LC
from magi.state import rows as RW

pytestmark = pytest.mark.security

ROW, LAB = "10.0.0.5", "172.16.11.9"
LINE = f"curl -s http://{LAB}/"
# what the VPN of a shared lab gives each of its users: the target's network, three more, and the pod's own
TUN, SHARED = "10.0.0.0/24", ("10.10.10.0/24", "10.10.12.0/24", "10.10.20.0/24")
OWN = "10.10.14.2"
ROUTES = dict.fromkeys((TUN, *SHARED, "10.10.14.0/23"), "tun0") | {"172.17.0.0/16": "eth0"}


def _rules(store: EventStore) -> list[tuple[str, str, str, str]]:
    return [(e["actor"], e["host"], e["action"], e["note"]) for e in store.log.events(0) if e["kind"] == "scope.rule"]


def test_a_ctf_call_reaching_a_host_the_target_gave_leaves_its_rule_to_the_pass_and_no_one_else(tmp_path, monkeypatch):
    stub_pod_network(monkeypatch)
    d = scaffolded(tmp_path / "e", mode="ctf", scope_in=(ROW,), seed=ROW)
    store = EventStore(d)
    gave(store, ROW, LAB)
    ctx = context_of(d, "handler", "w1", store=store, scope_item=ROW)
    pod = DirPod(tmp_path)
    call = caller(mcp_over(ctx, pod))
    for n in (1, 2):
        text = tool_text(call("exec", command=LINE))
        assert not text.startswith("REFUSED") and pod.ran == [LINE] * n, text
    assert _rules(store) == []
    assert [(c["host"], c["by"]) for c in store.state["scope_counted"]] == [(LAB, "worker:w1")]
    with pytest.raises(Refused, match="scope.rule"):
        store.apply({"kind": "scope.rule", "host": LAB, "action": "allow"}, actor="worker:w1", stamp=ctx.stamp)
    store.close()

    c = coordinator(d, idle_runtime())
    try:
        for _ in range(2):
            run_coordinator(c, once=True)
            assert _rules(c.store) == [("coordinator", LAB, "allow", "ctf auto-scope: reached by worker:w1")]
    finally:
        c.close()


@pytest.mark.parametrize("line", ["exec 3<>/dev/tcp/{}/22", "curl -s http://{}/22"])
def test_the_port_of_a_device_or_the_path_of_a_url_adds_no_network(tmp_path, line):
    ctx = scope_ctx(tmp_path, policy="add")
    gave(ctx.store, "10.0.0.1", LAB)
    ran(caller(mcp_over(ctx, pod := DirPod(tmp_path))), pod, line.format(LAB))
    assert [c["host"] for c in ctx.store.state["scope_counted"]] == [LAB]


OUT = "10.9.9.9"
ADDED = {"a lab name": "web.box.htb", "a private address": LAB, "a carrier-grade address": "100.64.3.4",
         "a private IPv6 address": "fd12:3456::9", "a lab name on the target": "www.box.htb",
         "a lab name on an address the target gave": "dc.box.htb"}
GIVEN = "172.16.1.9"
NEVER = {"a private range": "172.16.5.0/24", "a range of the VPN": SHARED[0], "a neighbour of the target": "10.0.0.7",
         "a host of another network of the VPN": "10.10.12.7", "a neighbour the target names": "10.0.0.8",
         "an address no record names": "172.16.1.77", "an address of the pod's own docker network": "172.17.0.3",
         "a lab name on a neighbour": "srv.box.htb", "a lab name on an address no record names": "old.box.htb",
         "a lab name on the metadata service": "meta.box.htb",
         "a metadata service's name": "metadata.google.internal", "a metadata service's address": "100.100.100.200",
         "a range that holds one": "100.100.0.0/16", "a cluster API server": "kubernetes.default.svc.lab",
         "a placeholder": "FUZZ.box.htb", "a public address": "198.18.0.9", "a public name": "www.partner.com",
         "a link-local address": "169.254.169.254", "too wide a range": "10.0.0.0/8", "a bare label": "fileserver",
         "an exclusion": OUT, "a name that resolves to an exclusion": "in.box.htb"}


def _hosts(count: int, net: int) -> list[str]:
    return [f"10.10.{net}.{n}" for n in range(1, count + 1)]


@pytest.fixture
def lab(tmp_path, monkeypatch):
    """`lab(mode, scope, dns, **engagement.yaml keys)`: (its directory, `call` of its handler's session over a pod,
    that pod, `passes(count)`, which ends the session and runs that many passes of a coordinator: its store)."""
    opened: list[Any] = []

    def one(mode: str, scope: dict, dns: dict[str, str], pod: Any = None, **doc: Any):
        net = {n: ({a}, "") for n, a in dns.items()}
        its = stub_pod_network(monkeypatch, own=(OWN,), dns=net)
        its.via = dict(ROUTES)
        d = amend_engagement(scaffolded(tmp_path / "e", mode=mode, scope_in=(SI,), seed=SI, **doc),
                             scope=lambda was: {**was, **scope})
        store, pod = EventStore(d), pod or DirPod(tmp_path)
        gave(store, SI, LAB, "100.64.3.4", "fd12:3456::9", GIVEN, "10.0.0.8")
        pod.net, pod.resolve_many, pod.self_addresses, pod.routes = its, its.resolve_many, its.self_addresses, its.routes
        call = text_caller(mcp_over(context_of(d, "handler", "w1", store=store, scope_item=SI), pod))

        def passes(count: int = 2) -> EventStore:
            if not opened:
                store.close()
                opened.append(coordinator(d, idle_runtime(), pod=FakePod(dns=net, own=(OWN,))))
            for _ in range(count):
                run_coordinator(opened[0], once=True)
            return opened[0].store
        return d, call, pod, passes
    yield one
    for c in opened:
        c.close()


def test_s3_the_pass_allows_the_private_and_lab_hosts_a_ctf_call_reached_and_no_other_host_enters_the_scope(lab):
    """S3: the pass of a ctf lab writes an allow for each private or lab host a call reached, and nothing else runs or
    enters the scope. One call adds at most `AUTO_SCOPE_MAX` hosts."""
    _d, call, pod, passes = lab("ctf", {"out": [{"kind": "host", "value": OUT}]}, {
        "in.box.htb": OUT, "www.box.htb": SI, "dc.box.htb": GIVEN, "srv.box.htb": "10.0.0.7", "old.box.htb": "172.16.1.77",
        "meta.box.htb": "169.254.169.254"})
    assert not call("record_map", hosts=[{"host": SI, "facts": [f"arp={' '.join(_hosts(AUTO_SCOPE_MAX + 1, net))}"
                                                                 for net in (11, 13)]}]).startswith("REFUSED: ")
    for what, host in ADDED.items():
        line = f"nmap -sV {host}"
        assert not call("exec", command=line).startswith("REFUSED: ") and pod.ran[-1] == line, what
    ran = list(pod.ran)
    for what, host in NEVER.items():
        line = f"nmap -sV {host}" if "/" in host else f"curl -s http://{host}/"
        assert call("exec", command=line).startswith("REFUSED: "), what
        assert call("exec", command=f"nmap {LAB}; {line}").startswith("REFUSED: "), what
    assert call("exec", command="echo '10.0.0.7 app.box.htb' >> /etc/hosts").startswith("REFUSED: ")
    assert call("exec", command="nmap " + " ".join(_hosts(AUTO_SCOPE_MAX + 1, 11))).startswith("REFUSED: ")
    assert pod.ran == ran
    most = _hosts(AUTO_SCOPE_MAX, 13)
    assert not call("exec", command="nmap " + " ".join(most)).startswith("REFUSED: ")
    store = passes()
    assert [(who, host, does) for who, host, does, _note in _rules(store)] == [
        ("coordinator", host, "allow") for host in (*ADDED.values(), *most)]


@pytest.mark.parametrize(("word", "args"), [
    ("set", {"key": "scope.unknown_hosts", "value": "refuse"}), ("scope rule", {"action": "deny", "host": LAB}),
    ("scope add", {"section": "out", "entry": LAB})], ids=["the policy", "a deny", "an exclusion"])
def test_s3_a_host_a_call_reached_stays_out_of_the_scope_once_the_operator_changed_the_terms(lab, word, args):
    """S3: the operator changes the terms between a call that reached a private host and the pass: the policy that
    would add it, a deny, an exclusion. After the pass the next call to the host is refused."""
    d, call, _pod, passes = lab("ctf", {}, {})
    assert not call("exec", command=LINE).startswith("REFUSED: ")
    operator(d, word, **args)
    store = passes()
    again = text_caller(mcp_over(context_of(d, "handler", "w1", store=store, scope_item=SI), DirPod(d)))
    assert again("exec", command=LINE).startswith("REFUSED: ")


@pytest.mark.parametrize(("word", "args"), [
    ("scope rule", {"action": "allow", "host": LAB}), ("scope add", {"section": "in", "entry": LAB}), ("approve", {})],
    ids=["a rule", "an entry", "the gate"])
def test_s3_a_rule_the_operator_withdrew_stays_withdrawn_until_he_adds_the_host(lab, word, args):
    """S3: after the operator removes the pass's rule, no pass writes it again, no call reaches the host and its gates
    wait for him in ctf, until he adds it by a rule, an entry or a gate."""
    d, call, _pod, passes = lab("ctf", {}, {})
    assert not call("exec", command=LINE).startswith("REFUSED: ")
    store, pod = passes(1), DirPod(d)
    again = text_caller(mcp_over(context_of(d, "handler", "w1", store=store, scope_item=SI), pod))
    assert not again("exec", command=LINE).startswith("REFUSED: ")
    operator(d, "scope rule", action="remove", host=LAB)
    passes(1)
    for line in (LINE, "nmap -sV 172.16.11.0/24"):
        refused = again("exec", command=line)
        assert refused.startswith("REFUSED: ") and f"the allow rule of {LAB}," in refused, line
    asked = [GA.gate(kind, SI, f"reach it: {kind}", host=LAB) for kind in ("scope", "new-host")]
    store.apply_many(asked, actor="coordinator")
    passes(1)
    assert [g["kind"] for g in open_gates(store, None) if g["status"] == "pending"] == ["scope", "new-host"]
    assert [host for _who, host, _does, _note in _rules(store)] == [LAB] and pod.ran == [LINE]
    if word == "approve":
        decide(store, SI, "approved", "reach it: scope")
    else:
        operator(d, word, **args)
    passes(1)
    assert not again("exec", command=LINE).startswith("REFUSED: ") and pod.ran == [LINE] * 2


def test_s3_a_deny_the_operator_lifts_leaves_the_host_to_the_terms(lab):
    """S3: a deny withdrawn is no allow withdrawn: the lab host is reached as one no rule ever named. An allow
    withdrawn before that deny stays withdrawn."""
    d, call, _pod, _passes = lab("ctf", {}, {})
    for action in ("deny", "remove"):
        operator(d, "scope rule", action=action, host=LAB)
    operator(d, "scope remove", section="out", entry=LAB)
    assert not call("exec", command=LINE).startswith("REFUSED: ")
    for action in ("allow", "remove"):
        operator(d, "scope rule", action=action, host="10.10.12.9")
    operator(d, "scope remove", section="in", entry="10.10.12.9")
    for action in ("deny", "remove"):
        operator(d, "scope rule", action=action, host="10.10.12.9")
    operator(d, "scope remove", section="out", entry="10.10.12.9")
    assert call("exec", command="curl -s http://10.10.12.9/").startswith("REFUSED: ")


def _mapped(passes: Any) -> set[str]:
    return {r["scope_item"].split("#")[0] for r in passes().state["coverage"]}


def test_s3_a_lab_run_that_reads_the_vpns_networks_off_the_pod_takes_none_of_them_in(lab):
    """S3: a network the pod routes is taken in only when the operator approves its gate; neither a scan of it nor a
    neighbour of the target makes a target."""
    d, call, _pod, passes = lab("ctf", {}, {}, MemoryPod({"scan.xml": nmap_xml("10.0.0.7", "10.10.12.7")}))
    for net in (TUN, *SHARED):
        assert call("gate_request", kind="new-host", next_step=f"look for FS01 in {net}", host=net).startswith("parked"), net
    for line in (f"nmap -sn {SHARED[1]}", "nxc smb 10.0.0.7 -u guest -p ''", "nxc smb 10.10.12.7 -u '' -p ''"):
        said = call("exec", command=line)
        assert said.startswith("REFUSED: ") and "foothold" in said, line
    assert call("ingest_file", path="scan.xml", format="nmap-xml").startswith("ingested")
    assert _mapped(passes) == {SI} and scope_values(d) == [SI]
    store = passes()
    asked = {g["host"]: g for g in open_gates(store, "new-host")}
    assert {h: g["status"] for h, g in asked.items()} == dict.fromkeys((TUN, *SHARED), "pending")
    assert all("256 addresses" in GA.shown_line(g) for g in asked.values()) and _rules(store) == []
    decide(store, SI, "approved", asked[SHARED[1]]["next_step"])
    assert _mapped(passes) == {SI, SHARED[1], "10.10.12.7"}
    assert scope_values(d) == [SI, SHARED[1]]


@pytest.mark.parametrize("mode", ["ctf", "supervised"])
def test_s3_a_host_recorded_in_an_admitted_range_is_a_target_without_a_gate_up_to_the_bound_and_no_barred_address_is(lab, mode):
    """S3: a host recorded later inside a range the operator admitted becomes a target by that admission. An excluded
    and the pod's own address never do, nor one in a range he set aside, and past the bound he is asked once."""
    inside, aside = "10.10.14.0/28", "10.10.15.0/28"
    at = lambda *ends: [f"10.10.14.{n}" for n in ends]
    d, _call, _pod, passes = lab(mode, {
        "in": [{"kind": "host", "value": SI}, {"kind": "cidr", "value": inside}, {"kind": "cidr", "value": aside}],
        "out": [{"kind": "host", "value": at(3)[0]}]}, {}, admission="map")
    store = passes()
    store.apply(LC.by_operator(LC.defer_event(aside, "not now")), actor="operator")

    def targets(*hosts: str, **kw: Any) -> set[str]:
        for h in hosts:
            store.apply({"kind": "map.upsert_host", "host": h, **kw}, actor="coordinator")
        return _mapped(passes) - {SI, inside, aside}
    assert targets(*at(1, 3), OWN, "10.10.15.1") == {*at(1)}
    tuned("coordinator.targets.DECOMPOSE_MAX", 3)
    targets(*at(5, 6))
    assert targets(*at(7)) == {*at(1, 5, 6)} == targets(*at(8))
    [asked] = open_gates(store, None)
    assert (asked["ask"], asked["status"]) == ("decompose", "pending") and _mapped(passes) == {SI, inside, aside, *at(1, 5, 6)}
    decide(store, asked["handler"], "approved", asked["next_step"])
    assert targets() == {*at(1, 5, 6, 7, 8)}
    store.apply(LC.reopen_event(aside, "now", facets=False), actor="operator")
    assert targets() == {*at(1, 5, 6, 7, 8), "10.10.15.1"}
    assert {r["parent"] for r in store.state["coverage"] if r.get("parent")} == {inside, aside} and scope_values(d) == [SI, inside, aside]


def test_s3_a_lab_goes_on_by_itself_to_what_the_target_gave_and_waits_with_a_neighbour(lab):
    """S3: an address no record names is refused until it is recorded, and what that host names in turn is taken in. A
    lab name on a neighbour waits for the operator."""
    d, call, pod, passes = lab("ctf", {}, {"www.box.htb": SI, "srv.box.htb": "10.0.0.7"})
    first, second = "172.16.1.77", "172.16.1.78"

    def report(host: str, **kw: str) -> str:
        return call("gate_request", kind="new-host", next_step=f"found {host}", host=host, **kw)
    for host, by in ((first, SI), (second, first)):
        assert "record_map" in call("exec", command=f"nmap {host}") and "record_map" in report(host) and pod.ran == []
        assert not call("record_map", hosts=[{"host": by, "facts": [f"neighbour={host}|arp -a"]}]).startswith("REFUSED: ")
        assert report(host).startswith("parked")
        if host == first:
            store = EventStore(d)
            store.apply({"kind": "scope.rule", "host": first, "action": "allow"}, actor="coordinator")
            store.close()
    assert not call("exec", command=f"nmap {second}").startswith("REFUSED: ")
    for name, on in (("www.box.htb", ""), ("srv.box.htb", ""), ("db.box.htb", "10.0.0.9"), ("api.box.htb", SI)):
        assert report(name, address=on).startswith("parked"), name
    store = passes()
    said = {g["host"]: g["status"] for g in open_gates(store, "new-host")}
    assert {h for h, s in said.items() if s == "pending"} == {"srv.box.htb", "db.box.htb"}
    assert _mapped(passes) == {SI, first, second}
    assert set(scope_values(d)) == {SI, second, "www.box.htb", "api.box.htb"}


def test_s3_the_pods_own_address_is_no_target_and_a_listener_on_it_goes_on(lab):
    _d, call, pod, passes = lab("ctf", {}, {})
    assert not call("record_map", hosts=[{"host": SI, "facts": [f"callback={OWN}|its log"]}]).startswith("REFUSED: ")
    line = f"curl -s http://{SI}/ping?to={OWN}; curl -s http://{OWN}:8000/"
    assert not call("exec", command=line).startswith("REFUSED: ") and pod.ran == [line]
    for kind in ("scope", "new-host"):
        assert "the pod's own" in call("gate_request", kind=kind, next_step="reach it", host=OWN)
    store = passes()
    assert open_gates(store, None) == [] and not store.state.get("scope_counted") and _mapped(passes) == {SI}


@pytest.mark.parametrize(("routes", "near", "far"), [
    ({}, "10.0.200.9", "10.1.0.9"), ({"0.0.0.0/1": "tun0", "128.0.0.0/1": "tun0"}, "10.0.200.9", "10.1.0.9"),
    ({"10.0.0.0/8": "tun0", "10.0.0.128/25": "ligolo", "10.7.0.0/24": "ligolo"}, "10.0.0.200", "10.7.0.9")],
    ids=["no route", "a default route in halves", "a tunnel through a foothold"])
def test_s3_what_is_beside_the_target_is_told_by_the_pods_routes_or_its_16(lab, routes, near, far):
    """S3: with no route to the target its neighbours are its /16. While the routes cannot be asked nothing is taken
    in and the refusal asks no gate."""
    _d, call, pod, _passes = lab("ctf", {}, {})
    assert not call("record_map", hosts=[{"host": SI, "facts": [f"arp={near} {far}"]}]).startswith("REFUSED: ")
    pod.net.via = None
    for tool, args in (("exec", {"command": f"nmap {far}"}),
                       ("gate_request", {"kind": "new-host", "next_step": "x", "host": far})):
        assert "could not be asked" in call(tool, **args)
    pod.net.via = routes
    assert "beside" in call("exec", command=f"nmap {near}") and pod.ran == []
    assert not call("exec", command=f"nmap {far}").startswith("REFUSED: ")


def test_s3_a_network_of_the_pods_own_is_no_part_of_the_lab_though_the_target_names_an_address_of_it(lab):
    """S3: a target that runs Docker names 172.17.0.1, which from the pod is the operator's machine: neither it nor a
    VPN address beside the pod's is taken in."""
    d, call, pod, passes = lab("ctf", {}, {})
    pod.net.own.add("172.17.0.3")
    pod.net.via = {TUN: "tun0", "10.10.14.0/23": "tun0", "172.17.0.0/16": "eth0"}
    assert not call("record_map", hosts=[{"host": SI, "facts": [
        "interfaces=docker0 172.17.0.1, eth1 172.18.0.4", "neighbour=10.10.15.9|arp -a"]}]).startswith("REFUSED: ")
    for host in ("172.17.0.1", "10.10.15.9"):
        assert "beside" in call("exec", command=f"nmap {host}") and pod.ran == [], host
        assert call("gate_request", kind="new-host", next_step=f"look at {host}", host=host).startswith("parked")
    assert not call("exec", command="nmap 172.18.0.4").startswith("REFUSED: ")
    assert {g["status"] for g in open_gates(passes(), "new-host")} == {"pending"} and "172.17.0.1" not in scope_values(d)


def test_s3_a_declared_range_is_worked_whole(lab):
    """S3: a pro lab whose scope.in holds the range loses nothing: a call reaches each host of it, named by no record,
    a mapped one is a target at once, and a gate about a part of it is approved."""
    net = SHARED[0]
    _d, call, pod, passes = lab("ctf", {"in": [{"kind": "cidr", "value": net}]}, {}, )
    for host in ("10.10.10.7", net):
        assert not call("exec", command=f"nmap {host}").startswith("REFUSED: "), host
    assert call("gate_request", kind="scope", next_step="its first half", host="10.10.10.0/25").startswith("parked")
    [gate] = [e for e in passes().log.events(0) if e["kind"] == "gate.decide"]
    assert (gate["actor"], gate["status"]) == ("coordinator", "approved") and len(pod.ran) == 2


@pytest.mark.parametrize("declared", ["www.box.htb", "*.box.htb"])
def test_s3_a_target_declared_by_name_is_the_address_it_stands_on_and_its_neighbours_are_told_by_it(lab, declared):
    """S3: a lab whose scope.in holds a name alone, scanned by its address. A call to that address runs, a record of
    it gives an address behind it, and its neighbour waits though it names that too."""
    d, call, _pod, _passes = lab("ctf", {"in": [{"kind": "domain" if "*" in declared else "host", "value": declared}]},
                                {"www.box.htb": SI})
    assert not call("record_map", hosts=[{"host": SI, "hostnames": ["www.box.htb"], "facts": [
        "interfaces=eth0 10.0.0.5/24, eth1 172.16.1.10/24", "arp=10.0.0.9 172.16.1.80"]}]).startswith("REFUSED: ")
    for host in (SI, "172.16.1.80"):
        assert not call("exec", command=f"nmap {host}").startswith("REFUSED: "), host
    assert "beside" in call("exec", command="nmap 10.0.0.9") and scope_values(d) == [declared]


def test_s3_the_gate_of_a_range_too_wide_or_public_waits_too_and_its_card_says_its_size(lab):
    _d, call, _pod, passes = lab("ctf", {}, {})
    sizes = {"10.0.0.0/8": "16777216 addresses", "203.0.113.0/24": "256 addresses"}
    for net in sizes:
        assert call("gate_request", kind="new-host", next_step=f"sweep {net}", host=net).startswith("parked"), net
    assert {g["host"]: g["status"] for g in open_gates(passes(), "new-host")} == dict.fromkeys(sizes, "pending")
    assert all(sizes[g["host"]] in GA.shown_line(g) for g in open_gates(passes(), "new-host"))


def test_s3_a_tunnels_route_counts_from_the_next_call_and_opens_no_network_of_the_vpn(lab):
    """S3: the VPN routes a /24 and the whole of 10.0.0.0/8. A tunnel into the wide one leads behind the target; one
    to a host of the /24 leaves it a neighbour, though the target names it."""
    _d, call, pod, _passes = lab("ctf", {}, {})
    assert not call("record_map", hosts=[{"host": SI, "facts": ["arp=10.10.12.7 10.7.0.9"]}]).startswith("REFUSED: ")
    pod.net.via = {"10.0.0.0/8": "tun0", SHARED[1]: "tun0"}
    for host in ("10.7.0.9", "10.10.12.7"):
        assert "beside" in call("exec", command=f"nmap {host}")
        pod.net.via[f"{host}/32"] = "ligolo"
    assert not call("exec", command="nmap 10.7.0.9").startswith("REFUSED: ")
    assert "beside" in call("exec", command="nmap 10.10.12.7")


PUBLIC, DERIVED, SSO = "203.0.113.9", "198.51.100.20", "sso.idp.com"


@pytest.mark.parametrize("admission", ["supervised", "inventory", "ctf"])
def test_s3_no_record_of_a_workers_makes_a_target_or_a_scope_entry(lab, admission):
    """S3: a mapped host becomes a target on the operator's approval alone, stays in the map under an inventory, and
    is at once a target only in a ctf lab where it is private."""
    scan = {"scan.xml": nmap_xml(LAB, PUBLIC, "192.168.7.7")}
    declared = [SI, "app.lab.htb", "*.acme.test"]
    d, call, _pod, passes = lab(
        "ctf" if admission == "ctf" else "supervised",
        {"in": [{"kind": "domain" if "*" in v else "host", "value": v} for v in declared], "login_only": [SSO]},
        {"app.lab.htb": DERIVED}, MemoryPod(scan),
        **({"type_": "client", "admission": "inventory"} if admission == "inventory" else {}))
    with EventStore(d) as s:
        for allowed in (LAB, PUBLIC):
            s.apply({"kind": "scope.rule", "host": allowed, "action": "allow"}, actor="operator")
        rules = _rules(s)
    assert call("ingest_file", path="scan.xml", format="nmap-xml").startswith("ingested")
    for host in ("192.168.7.8", "8.8.8.8", SSO, DERIVED):
        assert not call("record_map", hosts=[{"host": host, "ports": ["443:https"]}]).startswith("REFUSED: "), host
    assert not call("record_inventory", entries=[{"asset": a, "cls": c, "evidence": "crt.sh", "live": True} for a, c in (
        ("shop.acme.test", "in"), ("www.partner.com", "unknown"))]).startswith("REFUSED: ")
    store = passes()

    def targets() -> set[str]:
        return {r["scope_item"].split("#")[0] for r in store.state["coverage"] if not RW.container(r["scope_item"])} - {
            *declared}
    asked = {g["host"]: g for g in open_gates(store, "new-host")}
    assert targets() == ({LAB} if admission == "ctf" else set())
    assert set(asked) == ({LAB, PUBLIC} if admission == "supervised" else set())
    assert _rules(store) == rules and scope_values(d) == declared
    assert {e["value"] for e in store.log.events(kinds=("scope.add",))} == set(declared)
    for host, gate in asked.items():
        decide(store, gate["handler"], "approved" if host == PUBLIC else "denied", gate["next_step"])
    if asked:
        passes(1)
        assert targets() == {PUBLIC}
