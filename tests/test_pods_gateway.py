"""A pod behind its gateway (docs/architecture/pods.md, "Behind a gateway"): `pod up`, a start, the states and the
removal, over a host whose docker and wrapper are stand-ins."""
import random
import re
import time
from pathlib import Path
from typing import Any, cast

import pytest
from fixtures.agent import FakeAgent
from fixtures.engyaml import acme_engagement, amend_engagement, new_engagement
from fixtures.fake_docker import ExecResult, FakeContainer, docker_from_env, options
from fixtures.frozen import frozen_cfg
from fixtures.gateway_keeper import FAULTS, told
from fixtures.ledger_seed import on_a_line
from fixtures.pod_host import Host, host_at
from fixtures.pod_net import gateway_says

from magi.commands.pods import HostPods, pod_action, pod_status
from magi.exec.gateway import behind
from magi.pods import gateway as G
from magi.pods.manager import SETUP, PodError, PodManager
from magi.web.pods import AgentPods

CFG = frozen_cfg()


@pytest.fixture
def host(tmp_path, monkeypatch) -> Host:
    return host_at(tmp_path, monkeypatch)


@pytest.fixture
def box(tmp_path, monkeypatch, host) -> Path:
    """The directory of engagement `box`, its pod to be made with a gateway: the stack is up, and the gateway answers
    as soon as it starts."""
    context = tmp_path / "checkout" / "docker" / "gateway"
    context.mkdir(parents=True)
    (context / "Dockerfile").write_text("FROM scratch\n")
    monkeypatch.setattr(G, "repo_root", lambda: tmp_path / "checkout")
    monkeypatch.setattr(G, "RULES_S", 0)
    monkeypatch.setattr(G, "READY_S", 0)
    docker_from_env(monkeypatch, host.docker)
    d = amend_engagement(new_engagement(tmp_path / "engagements/osints/box", "box", "osint"), pod={"gateway": "record"})
    for sub in ("in", "out"):
        (d / "gateway" / sub).mkdir(parents=True)
    (d / "gateway/in/rules.json").write_text("{}")
    (d / "gateway/out/ca.pem").write_text("-----BEGIN CERTIFICATE-----\n")
    monkeypatch.setattr(host.docker, "cli", answering(host, d))
    return d


def answering(host: Host, d: Path, **say: Any):
    """The docker command of a host whose gateway, once started, says `say` of itself (`told`)."""
    cli = type(host.docker).cli.__get__(host.docker)

    def ran(cmd):
        out = cli(cmd)
        if cmd == ["docker", "start", "magi-gw-box"]:
            gateway_says(d, **told(**say))
        return out
    return ran


def up(d: Path) -> str:
    return HostPods(d, lambda: CFG).up(no_wait=True)


def acts(host: Host) -> list[str]:
    """What reached docker and the wrapper, in order: docker commands by their first words, execs by what they do."""
    out = []
    for e in host.docker.log:
        text = " ".join(map(str, e[2])) if e[0] == "exec" else " ".join(e)
        named = [w for w in ("> /etc/resolv.conf", "update-ca-certificates", SETUP) if w in text]
        if e[0] == "docker":
            out.append(" ".join(e[1:3] if e[1] == "network" else e[1:2]) + f" {e[-1]}" * (e[1] in ("network", "start", "rm")))
        elif e[0] == "exec" and named:
            out.append(named[0])
    return out


SETTLE = ["run", "> /etc/resolv.conf", "update-ca-certificates"]


def test_pod_up_does_its_acts_in_order_and_sets_the_pod_up_only_once_it_is_settled(box, host):
    said = up(box)
    assert acts(host) == [
        "network create magi-in-box", "network create magi-out-box", "build", "create", "network connect magi-gw-box",
        "start magi-gw-box", "network connect exegol-box", "network disconnect exegol-box", *SETTLE, SETUP]
    assert on_a_line(said, "way out: ", "recording") and "gateway:" not in said
    pod, gw = host.docker.by_name["exegol-box"], host.docker.by_name["magi-gw-box"]
    assert pod.attrs["NetworkSettings"]["Networks"] == {"magi-in-box": {"IPAddress": "198.18.0.3"}}
    assert gw.attrs["NetworkSettings"]["Networks"] == {"magi-out-box": {}, "magi-in-box": {"IPAddress": "198.18.0.2"}}
    [route] = [e for e in host.docker.log if e[:2] == ("docker", "run")]
    assert route[-5:] == ("route", "replace", "default", "via", "198.18.0.2") and "container:exegol-box" in route
    [resolver] = [e[2] for e in host.docker.log if e[0] == "exec" and "> /etc/resolv.conf" in e[2][2]]
    assert resolver[-1] == "198.18.0.2"


@pytest.mark.parametrize("made", [{"internal": False, "driver": "macvlan"}, {"internal": True}, {}])
def test_an_inner_network_that_is_not_closed_stops_pod_up_before_a_gateway_or_a_pod_exists(box, host, made):
    host.docker.network("magi-in-box", "198.18.0.0/29", **made)
    with pytest.raises(Exception, match="not an internal macvlan"):
        up(box)
    assert acts(host) == [] and host.commands == [] and host.docker.by_name == {}


def test_an_inner_network_takes_the_first_29_no_network_of_the_host_overlaps(box, host):
    host.docker.network("magi-in-other", "198.18.0.0/29", internal=True, driver="macvlan")
    up(box)
    [made] = [e for e in host.docker.log if e[1:3] == ("network", "create") and e[-1] == "magi-in-box"]
    assert options(list(made), "--subnet") == ["198.18.0.8/29"] and "--internal" in made and options(list(made), "-d") == ["macvlan"]
    assert host.docker.by_name["exegol-box"].attrs["NetworkSettings"]["Networks"]["magi-in-box"]["IPAddress"] == "198.18.0.11"


@pytest.mark.security
def test_a_gateway_is_made_with_the_same_options_whatever_the_pods_settings_but_its_ports(tmp_path, host, box):
    """B4: over generated pod settings only `-p` differs, which says `pod.ports` and the loopback's port of a desktop. The
    gateway's name is no pod's."""
    (box / "vpn").mkdir()
    (box / "vpn/lab.ovpn").write_text("client\n")
    rng, lines = random.Random(5), set()
    one: dict[str, list[Any]] = {
        "network": ["docker", "nat"], "caps": [[], ["NET_ADMIN"], ["SYS_PTRACE", "NET_RAW"]], "desktop": [True, False],
        "vpn": [None, "vpn/lab.ovpn"], "image": [None, "full", "x/y:1"], "workspace": [None, "workspace"],
        "wrapper_args": [[], ["--hostname", "magi-out-acme"], ["-e", "GW_POD=1.2.3.4"]], "gateway_tls": ["paths", "all"],
        "extra_allow": [[], ["203.0.113.9"]], "ports": [[], ["8443"], ["7000-7002:9000-9002:udp", "80:8080"]]}
    for _ in range(40):
        pod = {k: rng.choice(v) for k, v in one.items()}
        host.docker.by_name.clear()
        host.docker.networks.by_name.clear()
        host.docker.log.clear()
        PodManager(CFG["pods"], client=cast(Any, host.docker)).create(
            acme_engagement(gateway="record", **pod), box, wait_ready=False)
        [made] = [list(e) for e in host.docker.log if e[:2] == ("docker", "create")]
        assert options(made, "-p") == {0: [], 1: ["8443:8443/tcp"], 2: ["7000-7002:7000-7002/udp", "80:80/tcp"]}[len(pod["ports"])] + (
            ["127.0.0.1:16384:16384/tcp"] if pod["desktop"] else [])
        if pod["desktop"]:
            at = made.index("GW_DESKTOP=16384")
            del made[at - 1:at + 1]
        lines.add(tuple(a for i, a in enumerate(made) if not {a, made[i - 1]} & {"-p", "--label"}))
    [line] = lines
    argv = list(line)
    assert options(argv, "--name") == ["magi-gw-acme"] and options(argv, "--network") == ["magi-out-acme"]
    assert options(argv, "--cap-drop") == ["ALL"] and "--privileged" not in argv
    assert options(argv, "--cap-add") == ["NET_ADMIN", "NET_RAW", "NET_BIND_SERVICE", "SETUID", "SETGID", "CHOWN", "KILL"]
    assert options(argv, "--device") == ["/dev/net/tun"] and options(argv, "--restart") == ["unless-stopped"]
    assert options(argv, "-v") == [f"{box}/gateway/in:/gw/in:ro", f"{box}/gateway/out:/gw/out", f"{box}/vpn:/gw/vpn:ro"]
    assert options(argv, "--sysctl") == ["net.ipv4.ip_forward=1", "net.ipv4.conf.all.src_valid_mark=1", "net.ipv4.icmp_ratemask=6160"]
    assert {e.split("=")[0] for e in options(argv, "-e")} == {"GW_INNER", "GW_POD", "GW_UID", "GW_GID"}


def test_the_wrapper_gets_neither_the_vpn_nor_a_port_behind_a_gateway_but_what_a_tunnel_needs(tmp_path, host):
    (tmp_path / "vpn").mkdir()
    lab = tmp_path / "vpn/lab.ovpn"
    lab.write_text("client\n")
    (tmp_path / "vpn/auth.txt").write_text("u\np\n")
    pm = PodManager(CFG["pods"], client=cast(Any, host.docker))

    def line(**pod: Any) -> list[str]:
        return pm.wrapper_command(acme_engagement(gateway="record", ports=["8443:8443"], **pod), tmp_path, {})
    with_vpn = line(vpn="vpn/lab.ovpn", vpn_auth="vpn/auth.txt")
    for cmd in (line(), with_vpn):
        assert not {"--vpn", "--vpn-auth", "-p"} & set(cmd)
    assert options(with_vpn, "--cap") == ["NET_ADMIN"] and options(with_vpn, "-d") == ["/dev/net/tun"]
    assert "-d" not in line() and "--cap" not in line()
    assert options(line(vpn="vpn/lab.ovpn", caps=["NET_ADMIN"]), "--cap") == ["NET_ADMIN"]
    for default, args in ((["-p", "80:80"], []), ([], ["--port=80:80"])):
        with pytest.raises(PodError, match=r"pod\.ports"):
            PodManager({**CFG["pods"], "wrapper_default_args": default}, client=cast(Any, host.docker)).wrapper_command(
                acme_engagement(gateway="record", wrapper_args=args), tmp_path, {})


def test_a_start_settles_the_pod_and_makes_no_new_one(box, host):
    """Also through the web, by the host agent's `/pod/up` and never docker, for a pod started past MAGI."""
    from magi.engagement.loader import load_engagement
    up(box)
    pod, eng = host.docker.by_name["exegol-box"], load_engagement(box)
    for begin in (pod.stop, pod.restart):
        begin()
        host.docker.log.clear()
        pod_action(eng, box, CFG, lambda: host.docker, "start")
        assert acts(host) == SETTLE and pod.status == "running" and len(host.commands) == 1
        assert pod_status(eng, box, CFG, lambda: host.docker)["way_out"] == G.RECORDING
    pod_action(eng, box, CFG, lambda: host.docker, "start")
    assert acts(host) == SETTLE                                                        # settled already: nothing to do

    agent = FakeAgent()
    web = AgentPods(box, lambda: CFG, lambda: host.docker, agent)
    for begin in (pod.stop, pod.restart):
        begin()
        host.docker.log.clear()
        assert "j-up" in web.up(no_wait=True) and host.docker.log == []
    assert [c[0] for c in agent.calls] == ["up", "up"]
    agent.token = ""
    assert "MAGI_AGENT_TOKEN" in web.blocked("up", "exited")


def test_pod_up_is_offered_for_a_running_pod_that_lost_its_way_out(box, host):
    from typer.testing import CliRunner

    from magi.cli.main import app
    up(box)
    again = CliRunner().invoke(app, ["pod", "up", "-d", str(box), "--no-wait"])
    assert again.exit_code != 0 and "the pod is running" in again.output
    host.docker.by_name["exegol-box"].restart()
    mended = CliRunner().invoke(app, ["pod", "up", "-d", str(box), "--no-wait"])
    assert mended.exit_code == 0 and G.RECORDING in mended.output, mended.output


def test_a_gateway_of_another_image_is_replaced_and_the_pod_kept(box, host, tmp_path):
    up(box)
    pod, old = host.docker.by_name["exegol-box"], host.docker.by_name["magi-gw-box"]
    (tmp_path / "checkout/docker/gateway/Dockerfile").write_text("FROM scratch\nUSER 0\n")
    host.docker.log.clear()
    up(box)
    assert acts(host)[:5] == ["build", "rm magi-gw-box", "create", "network connect magi-gw-box", "start magi-gw-box"]
    assert host.docker.by_name["exegol-box"] is pod and old.removed and host.docker.by_name["magi-gw-box"] is not old


def test_a_gateway_follows_the_published_ports_and_is_kept_while_nothing_changed(box, host):
    up(box)
    first = host.docker.by_name["magi-gw-box"]
    up(box)
    assert host.docker.by_name["magi-gw-box"] is first
    amend_engagement(box, pod={"gateway": "record", "ports": ["8443"]})
    host.docker.log.clear()
    up(box)
    [made] = [list(e) for e in host.docker.log if e[:2] == ("docker", "create")]
    assert options(made, "-p") == ["8443:8443/tcp"] and first.removed


def test_the_memory_limit_is_the_pods_and_neither_its_gateways_nor_a_reason_to_make_one_anew(box, host):
    up(box)
    stood = dict(host.docker.by_name)
    amend_engagement(box, pod={"gateway": "record", "memory": "2g"})
    host.docker.log.clear()
    assert "memory: 2g at most" in up(box)
    assert [e[-1] for e in host.docker.log if e[:2] == ("docker", "update")] == ["exegol-box"]
    assert host.docker.by_name == stood and "Memory" not in stood["magi-gw-box"].attrs["HostConfig"]


@pytest.mark.parametrize("running", (True, False))
def test_a_pod_whose_engagement_no_longer_asks_for_its_gateway_is_refused_and_says_what_to_do(box, host, running):
    from magi.engagement.loader import load_engagement
    up(box)
    amend_engagement(box, pod={"gateway": None})
    if not running:
        host.docker.by_name["exegol-box"].stop()
        with pytest.raises(Exception, match="no longer asks for.*pod remove"):
            pod_action(load_engagement(box), box, CFG, lambda: host.docker, "start")
    with pytest.raises(Exception, match="no longer asks for.*pod remove"):
        up(box)


def test_a_pod_made_without_its_gateway_is_refused_and_no_gateway_made_for_it(box, host):
    pod = host.docker.add("exegol-box", "running")
    pod.attrs["NetworkSettings"]["Networks"] = {"bridge": {}}
    with pytest.raises(Exception, match="not behind its gateway"):
        up(box)
    assert acts(host) == [] and set(host.docker.by_name) == {"exegol-box"}


def test_pod_up_says_when_magi_core_wrote_no_rules_and_when_the_gateway_says_nothing(box, host, monkeypatch):
    monkeypatch.setattr(host.docker, "cli", answering(host, box, position=None))
    (box / "gateway/in/rules.json").unlink()
    said = up(box)
    assert said.count("start magi-core") == 2              # `up`'s own word and the way out
    monkeypatch.setattr(host.docker, "cli", type(host.docker).cli.__get__(host.docker))
    (box / "gateway/out/state.json").unlink()
    assert "gateway: gateway down: magi pod up" in up(box)


@pytest.mark.parametrize("fault", ["down", *FAULTS])
def test_under_enforce_pod_up_makes_no_pod_where_the_gateway_would_refuse_the_setup_and_says_what_the_status_does(box, host, monkeypatch, fault):
    """A VPN that is down keeps no pod from being made: the setup's downloads do not go by it."""
    (box / "vpn").mkdir(exist_ok=True)
    (box / "vpn/lab.ovpn").write_text("client\n")
    amend_engagement(box, pod={"gateway": "enforce", "vpn": "vpn/lab.ovpn"})
    say, why, remedy = FAULTS.get(fault, ({}, G.DOWN, "magi pod up"))
    monkeypatch.setattr(host.docker, "cli", answering(host, box, **{"mode": "enforce", **say}))
    if fault == "down":
        monkeypatch.setattr(host.docker, "cli", type(host.docker).cli.__get__(host.docker))
    if fault == "no VPN":
        said = up(box)
        assert f"gateway: {why}: {remedy}" in said and f"way out: {why}: {remedy}" in said
        return
    with pytest.raises(Exception, match=re.escape(f"gateway: {why}: {remedy}")) as refused:
        up(box)
    assert "`magi set pod.gateway off`" in str(refused.value)
    assert "exegol-box" not in host.docker.by_name and SETUP not in acts(host)
    monkeypatch.setattr(host.docker, "cli", answering(host, box, mode="enforce"))
    gateway_says(box, mode="enforce")
    assert f"way out: {G.ENFORCING}" in up(box)


def test_each_state_is_read_from_the_pods_inspect_and_the_gateways_files(tmp_path):
    d, now = tmp_path, {"State": {"StartedAt": "t1"}}
    inner = {**now, "NetworkSettings": {"Networks": {"magi-in-acme": {}}}}
    both = {**now, "NetworkSettings": {"Networks": {"magi-in-acme": {}, "bridge": {}}}}
    bare, gated = acme_engagement(), acme_engagement(gateway="record")
    assert behind(inner, "acme") and not behind(both, "acme") and not behind(inner, "other")
    assert G.way_out(bare, {"HostConfig": {"NetworkMode": "bridge"}}, d) == "not filtered"
    assert G.way_out(bare, {"HostConfig": {"NetworkMode": "host"}}, d) == "not filtered (host network)"
    assert G.way_out(gated, both, d) == "not behind its gateway"
    assert G.way_out(gated, inner, d) == "no route"
    (d / "gateway/out").mkdir(parents=True)
    (d / "gateway/settled").write_text("t0")
    assert G.way_out(gated, inner, d) == "no route"                                   # settled before its last start
    (d / "gateway/settled").write_text("t1")
    assert G.way_out(gated, inner, d) == "gateway down"
    gateway_says(d, time=time.time() - 60)
    assert G.way_out(gated, inner, d) == "gateway down"
    gateway_says(d)
    assert G.way_out(gated, inner, d) == "behind its gateway, recording"
    gated.pod.gateway, gated.pod.vpn = "enforce", "lab.ovpn"
    for say, why, remedy in FAULTS.values():
        gateway_says(d, **told(**{"mode": "enforce", **say}))
        assert G.way_out(gated, inner, d).startswith(f"{why}: {remedy}")
    gateway_says(d, mode="enforce")
    assert G.way_out(gated, inner, d) == "behind its gateway, enforcing"
    for none in (bare, acme_engagement(gateway="off")):
        assert G.way_out(none, inner, d).endswith("magi pod remove, then magi pod up") and G.way_out(none, both, d) == "not filtered"


def test_a_pod_behind_its_gateway_shows_the_gateways_ports_and_its_desktops_link(box, host):
    """The link is the gateway's, not the one the wrapper wrote down, and it outlives a stop and a gateway made anew."""
    amend_engagement(box, pod={"gateway": "record", "desktop": True, "ports": ["7000:9000", "53:53:udp"]})
    assert "desktop:" not in up(box)
    st = HostPods(box, lambda: CFG).status()
    assert (st["ports"], st["desktop_url"], st["network"]) == (["9000/tcp->7000", "53/udp->53"], "http://127.0.0.1:16384", "magi-in-box")
    [wrapped] = host.commands
    assert options(wrapped, "-e") == ["EXEGOL_DESKTOP_HOST=198.18.0.3"] and wrapped[-2:] == ["box", "true"]
    done = [" ".join(map(str, e)) for e in host.docker.log]
    moved, ready, shown = (next(i for i, line in enumerate(done) if words in line)
                           for words in ("network disconnect", "logs exegol-box", "desktop-restart"))
    assert moved < ready < shown                                                        # the image's own start is over by then

    host.docker.by_name["exegol-box"].stop()
    amend_engagement(box, pod={"gateway": "record", "desktop": True})
    host.docker.log.clear()
    up(box)
    [made] = [list(e) for e in host.docker.log if e[:2] == ("docker", "create")]
    assert options(made, "-p") == ["127.0.0.1:16384:16384/tcp"] and "GW_DESKTOP=16384" in options(made, "-e")
    assert HostPods(box, lambda: CFG).status()["desktop_url"] == "http://127.0.0.1:16384"
    assert not any("desktop-restart" in str(e) for e in host.docker.log)


def test_each_pods_desktop_has_a_port_of_its_own_below_those_a_system_hands_out():
    ports = {G.desktop_port(str(net[3])) for net in G.POOL.subnets(new_prefix=29)}
    assert len(ports) == 2 ** 14 and (min(ports), max(ports)) == (16384, 32767)


def test_a_pod_made_before_its_desktop_had_a_link_shows_none(box, host):
    amend_engagement(box, pod={"gateway": "record", "desktop": True})
    up(box)
    host.docker.by_name["exegol-box"].attrs["Config"]["Env"] = []
    assert HostPods(box, lambda: CFG).status()["desktop_url"] is None


def test_a_desktop_that_does_not_start_leaves_the_pod_and_says_so(box, host, monkeypatch):
    amend_engagement(box, pod={"gateway": "record", "desktop": True})
    ran = FakeContainer.exec_run

    def fails(self, cmd, *a, **kw):
        out = ran(self, cmd, *a, **kw)
        return ExecResult(1, b"") if "desktop-restart" in str(cmd) else out
    monkeypatch.setattr(FakeContainer, "exec_run", fails)
    said = up(box)
    assert "desktop: noVNC did not start" in said and on_a_line(said, "way out: ", "recording")


def test_a_certificate_that_is_a_link_is_not_followed_into_the_pod(box, host, tmp_path):
    """The gateway writes in the directory the host reads its certificate from."""
    secret = tmp_path / "secret"
    secret.write_text("the host's own")
    (box / "gateway/out/ca.pem").unlink()
    (box / "gateway/out/ca.pem").symlink_to(secret)
    with pytest.raises(Exception, match="certificate"):
        up(box)
    assert not any("the host's own" in str(e) for e in host.docker.log)


@pytest.mark.parametrize("network", ["docker", "nat"])
def test_remove_takes_the_pod_then_the_gateway_the_inner_network_and_the_wrappers_bridge(box, host, network):
    amend_engagement(box, pod={"gateway": "record", "network": network})
    up(box)
    left = {"exegol-box"} if network == "nat" else set()                                # docker starts no pod without its first network
    assert set(host.docker.networks.by_name) == {"magi-in-box", "magi-out-box"} | left
    host.docker.log.clear()
    HostPods(box, lambda: CFG).remove()
    assert host.docker.by_name == {} and set(host.docker.networks.by_name) == set()
    assert next(e for e in host.docker.log if e[0] in ("wrapper", "docker")) == ("wrapper", "remove")
    host.docker.network("exegol-box", "172.30.0.0/16")                                  # not the wrapper's: not touched
    HostPods(box, lambda: CFG).remove()
    assert "exegol-box" in host.docker.networks.by_name
