"""The stack's proxies (no Docker). The docker socket proxies: who mounts each one's socket, what core's and web's
rules allow and refuse, the names the console asks Docker for. The runner's: its networks and what it lets through."""
import ipaddress
import re
from pathlib import PurePosixPath
from typing import Any, cast

import pytest
from fixtures.dockerproxy import (
    CONTAINER_OPS,
    FULL_ID,
    compose,
    core_proxy,
    listeners,
    misjudged,
    rules,
    web_proxy,
)
from fixtures.frozen import REPO, frozen_cfg


# -------------------------------------------------------- docker socket proxies (compose.yaml, core.cfg, web.cfg)
@pytest.mark.security
def test_each_docker_proxy_listens_on_a_socket_only_its_consumer_mounts():
    """Only the two proxies mount the Docker socket, and neither has a network or a port: each listens on a unix
    socket in a volume that it shares with its one consumer alone."""
    doc = compose()
    services = doc["services"]
    mounts = {n: [str(v).split(":") for v in s.get("volumes", [])] for n, s in services.items()}
    consumers = {"docker-proxy": ("core.cfg", "magi-core"), "docker-proxy-web": ("web.cfg", "magi-web")}
    assert {n for n, held in mounts.items() if any(PurePosixPath(m[0]).name == "docker.sock" for m in held)} == set(consumers)
    assert {n for n, s in services.items() if "DOCKER_HOST" in (s.get("environment") or {})} == {"magi-core", "magi-web"}
    shared = set()
    for proxy, (cfg, consumer) in consumers.items():
        assert services[proxy]["network_mode"] == "none", proxy
        assert not {"networks", "ports", "expose"} & services[proxy].keys(), proxy
        [[word, address, *params]] = listeners(proxy, cfg)
        assert word == "bind" and re.fullmatch(r"/[\w./-]+", address), address       # one path: no port, no abstract name
        assert params[0] == "mode" and int(params[1], 8) & 0o002, params             # the consumer's uid is not haproxy's
        path = PurePosixPath(address)
        [volume] = [m[0] for m in mounts[proxy] if m[1] == str(path.parent)]
        assert doc["volumes"][volume] in (None, {}), volume                          # the project's own, not external
        assert {n for n, held in mounts.items() if any(m[0] == volume for m in held)} == {proxy, consumer}
        [[_, at, *opts]] = [m for m in mounts[consumer] if m[0] == volume]
        assert opts == ["ro"], consumer
        assert services[consumer]["environment"]["DOCKER_HOST"] == f"unix://{at}/{path.name}"
        shared.add(volume)
    assert len(shared) == len(consumers)


def test_each_docker_proxy_runs_its_own_allowlist_and_no_section_switch():
    """The image's own config, driven by section switches, never runs: each proxy's command names the file mounted
    into it."""
    services = compose()["services"]
    for proxy, cfg in (("docker-proxy", "core.cfg"), ("docker-proxy-web", "web.cfg")):
        assert rules(proxy, cfg) and services[proxy]["environment"] == {"LOG_LEVEL": "warning"}, proxy


def test_only_magi_web_is_published_and_on_loopback():
    published = {n: s["ports"] for n, s in compose()["services"].items() if s.get("ports")}
    assert list(published) == ["magi-web"]
    assert all(str(p).startswith("127.0.0.1:") for p in published["magi-web"])


def test_magi_core_holds_the_host_agent_s_install_token_alone_and_magi_web_the_shared_one():
    """The shared token opens every endpoint of the host agent. The install token, which magi-core gets because
    web-started runs live there, is answered on `/pod/install` alone."""
    services = compose()["services"]
    holds = {n: sorted(k for k in (s.get("environment") or {}) if k in ("MAGI_AGENT_TOKEN", "MAGI_AGENT_INSTALL_TOKEN"))
             for n, s in services.items()}
    assert {n: v for n, v in holds.items() if v} == {"magi-core": ["MAGI_AGENT_INSTALL_TOKEN"],
                                                    "magi-web": ["MAGI_AGENT_TOKEN"]}
    assert services["magi-core"]["environment"]["MAGI_AGENT_INSTALL_TOKEN"] == "${MAGI_AGENT_INSTALL_TOKEN:-}"


@pytest.mark.security
def test_the_runner_reaches_magi_core_and_its_proxy_alone():
    """The runner's one network has no route out, only its proxy goes out, and the docker proxies let nobody into the
    proxy's container."""
    doc = compose()
    services, networks = doc["services"], doc["networks"]
    runner, out = services["runner-pi"], services["runner-proxy"]
    on = {net: {n for n, s in services.items() if net in s.get("networks", [])} for net in networks}
    assert runner["networks"] == ["magi-runners"] and networks["magi-runners"] == {"internal": True}
    assert on["magi-runners"] == {"runner-pi", "magi-core", "runner-proxy"}
    assert set(out["networks"]) == {"magi-runners", "magi-egress"} and on["magi-egress"] == {"runner-proxy"}
    assert not (networks["magi-egress"] or {}).get("external") and not {"volumes", "env_file"} & out.keys()
    assert out["environment"] == {"MAGI_LOCAL_MODEL": "${MAGI_LOCAL_MODEL:-}"}       # no key
    [[_, port]] = [ln for ln in _squid() if ln[0] == "http_port"]                    # no option: it opens no TLS
    assert runner["environment"]["HTTPS_PROXY"] == runner["environment"]["HTTP_PROXY"] == f"http://runner-proxy:{port}"
    assert runner["environment"]["NO_PROXY"] == services["magi-core"]["environment"]["MAGI_HUB_ADVERTISE"]
    assert not any(allowed(m, f"/containers/{out['container_name']}/{op}")
                   for allowed in (core_proxy(), web_proxy()) for m, op in CONTAINER_OPS)


def _squid() -> list[list[str]]:
    """The directives of the runner's proxy (docker/runner-proxy/squid.conf), each as its words."""
    lines = (REPO / "docker" / "runner-proxy" / "squid.conf").read_text().splitlines()
    return [ln.split() for ln in lines if ln and not ln.startswith("#")]


def _tunnelled(method: str, host: str, port: int, at: str) -> tuple[bool, bool]:
    """(whether the runner's proxy lets `method` to `host`:`port` through, whether it looked `host` up to decide):
    `http_access` rules in file order, the first whose acls all hold deciding; `at` is what `host` resolves to."""
    looked_up = False

    def holds(name: str) -> bool:
        nonlocal looked_up
        if name in ("CONNECT", "all"):                                               # Squid's own
            return name == "all" or method == "CONNECT"
        found = False
        for _, _, kind, *values in (ln for ln in _squid() if ln[:2] == ["acl", name]):
            if kind == "port":
                found |= str(port) in values
            elif kind == "dst":
                looked_up = True
                found |= any(ipaddress.ip_address(at) in ipaddress.ip_network(v) for v in values)
            else:
                assert kind == "dstdom_regex" and values[:2] == ["-n", "-i"], (name, kind)
                found |= any(re.search(v, host, re.IGNORECASE) for v in values[2:])
        return found
    for _, action, *names in (ln for ln in _squid() if ln[0] == "http_access"):
        if all(holds(n.lstrip("!")) != n.startswith("!") for n in names):
            return action == "allow", looked_up
    raise AssertionError("no rule decides")


@pytest.mark.security
def test_the_runner_s_proxy_tunnels_to_port_443_of_a_public_name_alone():
    """Another method or port and an address given for a name are refused without a lookup; a name that resolves to
    this host or to a private or link-local address is refused too."""
    public = "93.184.215.14"
    for name in ("api.anthropic.com", "registry.npmjs.org", "3com.com", "0xdead.example"):
        assert _tunnelled("CONNECT", name, 443, public) == (True, True), name
        assert _tunnelled("CONNECT", name, 443, "2606:4700::1111") == (True, True), name
    for method, host, port in (("GET", "example.org", 443), ("GET", "example.org", 80), ("CONNECT", "example.org", 80),
                               ("CONNECT", "example.org", 8443), ("CONNECT", public, 443), ("CONNECT", "1.1.1.1.", 443),
                               ("CONNECT", "2130706433", 443), ("CONNECT", "0x7F000001", 443), ("CONNECT", "127.1", 443),
                               ("CONNECT", "[::1]", 443), ("CONNECT", "2606:4700::1111", 443)):
        assert _tunnelled(method, host, port, public) == (False, False), (method, host, port)
    for at in ("127.0.0.1", "0.0.0.0", "10.1.2.3", "172.19.0.1", "192.168.1.20", "169.254.169.254", "100.64.0.1", "::1",
               "::", "fd00::1", "fe80::1"):
        assert _tunnelled("CONNECT", "magi-web", 443, at) == (False, True), at


@pytest.mark.security
def test_the_build_context_leaves_the_agent_socket_and_the_env_out():
    """`.magi` holds the agent socket and the install lock."""
    built = [s["build"] for s in compose()["services"].values() if "build" in s]
    roots = [b["context"] for b in built if isinstance(b, dict) and b["context"] == "."]
    assert roots, "no service builds from the repository root"
    ignored = {ln.strip() for ln in (REPO / ".dockerignore").read_text().splitlines()}
    assert {".magi", ".env", "engagements"} <= ignored


def test_neither_proxy_reads_an_exec_body():
    """An allowlist line names a method and a path only: a POST exec on an allowed container passes whatever user or
    privilege its body asks."""
    for cfg in ("core.cfg", "web.cfg"):
        lines = (REPO / "docker" / "docker-proxy" / cfg).read_text().splitlines()
        code = "\n".join(ln for ln in lines if not ln.lstrip().startswith("#"))
        assert not re.search(r"body|payload|content-type|req\.|hdr", code, re.IGNORECASE), cfg
    assert core_proxy()("POST", "/v1.47/containers/exegol-box1/exec")
    assert web_proxy()("POST", "/v1.47/containers/exegol-box1/exec")


def test_each_proxy_ends_its_rules_with_the_one_deny_that_refuses_what_no_allow_names():
    """haproxy sends a request no rule decides on to the Docker socket, so the last rule must be a deny without a
    condition."""
    for service, cfg, allowed in (("docker-proxy", "core.cfg", core_proxy()),
                                  ("docker-proxy-web", "web.cfg", web_proxy())):
        decide = rules(service, cfg)
        assert [i for i, (_action, cond) in enumerate(decide) if cond is None] == [len(decide) - 1], cfg
        assert decide[-1][0] == "deny", cfg
        assert not allowed("POST", "/v1.47/containers/create") and not allowed("GET", "/v1.47/info"), cfg


@pytest.mark.security
def test_core_proxy_reaches_a_pod_or_a_runner_by_name_only_and_creates_nothing():
    """Names match case-sensitively, as docker resolves them. An id is refused, full or short: every call the stack
    makes names its container."""
    allowed = core_proxy()
    full = FULL_ID
    ops = (("GET", "json"), ("POST", "exec"), ("PUT", "archive"))
    for name in ("exegol-box1", "exegol-a.b_c-d", "magi-runner-pi", "magi-side-box1"):
        for method, op in ops:
            for v in ("", "/v1.47"):
                assert allowed(method, f"{v}/containers/{name}/{op}"), (method, name, op)
    for name in ("kali-lab", "magi-poubelle", "magi-core", "magi-web", "magi-docker-proxy", "magi-docker-proxy-web",
                 "postgres", "MAGI-CORE", "EXEGOL-box1", "Magi-Runner-pi", "exegol-", "magi-runner-", "box1",
                 "abc123", "0123456789ab", "a", full, f"{full}0"):   # neither a full id nor a short prefix
        for method, op in ops:
            assert not allowed(method, f"/v1.47/containers/{name}/{op}"), (method, name, op)
    for method, path in (("HEAD", "/_ping"), ("GET", "/v1.47/version"), ("POST", f"/v1.47/exec/{full}/start"),
                         ("POST", f"/exec/{full}/resize"), ("GET", f"/v1.47/exec/{full}/json"),
                         ("PUT", "/v1.47/containers/exegol-box1/archive?path=/workspace")):
        assert allowed(method, path), (method, path)
    for method, path in (("POST", "/v1.47/containers/create"), ("POST", f"/containers/{full}/start"),
                         ("POST", "/containers/exegol-box1/stop"), ("DELETE", f"/containers/{full}"),
                         ("POST", f"/containers/{full}/attach"), ("POST", f"/containers/{full}/update"),
                         ("GET", "/containers/json"), ("GET", f"/containers/{full}/archive"),
                         ("PUT", f"/containers/{full}/exec"), ("POST", "/networks/create"), ("POST", "/volumes/create"),
                         ("POST", "/images/create"), ("POST", "/build"), ("GET", "/info"), ("GET", "/events"),
                         ("POST", "/containers/%2e%2e/exec"), ("POST", "/containers/x/../create"),
                         ("POST", "/containers/exegol-x/../magi-core/exec"), ("POST", "/containers/exegol-a%2Fb/exec"),
                         ("POST", "/containers/a%2Fb/exec"), ("POST", "/exec/abc/start")):
        assert not allowed(method, path), (method, path)
    # every endpoint by every method on every sample name: only inspect, exec and archive PUT, of a pod or a runner
    assert misjudged(allowed, {"json": ({"GET", "HEAD"}, {"pod", "runner"}), "exec": ({"POST"}, {"pod", "runner"}),
                               "archive": ({"PUT"}, {"pod", "runner"})}) == []


def test_web_proxy_allows_what_the_console_asks_docker_for():
    allowed = web_proxy()
    full = FULL_ID
    for method, path in (("HEAD", "/_ping"), ("GET", "/v1.47/_ping"), ("GET", "/version"), ("GET", "/v1.47/version"),
                         ("GET", "/v1.47/containers/exegol-box1/json"), ("GET", "/containers/exegol-a.b_c-d/json"),
                         ("GET", "/containers/magi-runner-pi/json"), ("GET", "/v1.47/containers/magi-core/json"),
                         ("POST", "/v1.47/containers/exegol-box1/exec"), ("POST", "/containers/magi-runner-pi/exec"),
                         ("POST", "/containers/magi-core/exec"),
                         ("POST", f"/v1.47/exec/{full}/start"), ("POST", f"/exec/{full}/resize?h=24&w=80"),
                         ("GET", f"/v1.47/exec/{full}/json"),
                         ("GET", "/v1.47/containers/magi-core/top?ps_args=-eo+pid%2Cetimes%2Cargs"),
                         ("GET", "/containers/magi-core/top"), ("GET", "/containers/magi-runner-pi/top"),
                         ("PUT", "/v1.47/containers/magi-runner-pi/archive?path=/"),
                         ("PUT", "/containers/magi-runner-pi/archive?path=/home/runner/work/w1"),
                         ("POST", "/v1.47/containers/exegol-box1/start"), ("POST", "/containers/exegol-box1/stop?t=10"),
                         ("POST", "/containers/magi-runner-lab/start"), ("POST", "/containers/magi-runner-pi/stop?t=10"),
                         ("POST", "/v1.47/containers/magi-runner-pi/restart?t=10")):
        assert allowed(method, path), (method, path)


@pytest.mark.security
def test_web_proxy_refuses_create_delete_listing_the_stack_and_any_id_or_name_outside_an_operations_names():
    allowed = web_proxy()
    full = FULL_ID
    infra = ("magi-web", "magi-docker-proxy", "magi-docker-proxy-web")
    every = CONTAINER_OPS
    refused = [
        ("POST", "/v1.47/containers/create"), ("POST", "/containers/create?name=exegol-x"),
        ("DELETE", "/containers/exegol-box1"), ("DELETE", f"/containers/{full}?force=1"),
        ("DELETE", "/containers/magi-runner-pi"), ("POST", "/containers/exegol-box1/kill"),
        ("POST", f"/containers/{full}/kill"), ("POST", "/containers/magi-runner-pi/update"),
        ("POST", "/containers/exegol-box1/attach"), ("GET", f"/containers/{full}/attach/ws"),
        ("GET", "/containers/exegol-box1/logs"), ("GET", "/containers/json"), ("GET", "/v1.47/containers/json?all=1"),
        ("GET", "/images/json"), ("GET", f"/images/{full}/json"), ("POST", "/images/create"),
        ("GET", "/networks"), ("POST", "/networks/create"), ("POST", "/networks/magi_magi/connect"),
        ("GET", "/volumes"), ("POST", "/volumes/create"), ("GET", "/info"), ("GET", "/events"), ("GET", "/system/df"),
        ("POST", "/build"), ("POST", "/commit?container=exegol-box1"), ("POST", "/swarm/init"),
        *[(m, f"/containers/{name}/{op}") for name in infra for m, op in every],      # the stack's own containers
        *[(m, f"/containers/{name}/{op}") for name in ("abc123", "0123456789ab") for m, op in every],   # short hex
        *[(m, f"{v}/containers/{full}/{op}") for v in ("", "/v1.47") for m, op in every],    # a full id
        ("POST", "/containers/magi-core/start"), ("POST", "/containers/magi-core/stop"),
        ("POST", "/containers/magi-core/restart"), ("PUT", "/containers/magi-core/archive?path=/"),
        ("POST", "/containers/exegol-box1/restart"), ("PUT", "/containers/exegol-box1/archive?path=/workspace"),
        ("GET", "/containers/exegol-box1/top"),
        *[(m, f"/containers/kali-lab/{op}") for m, op in every],                      # no pod or runner name
        ("GET", "/containers/EXEGOL-box1/json"), ("POST", "/containers/Magi-Runner-pi/restart"),
        ("GET", "/containers/exegol-/json"), ("POST", "/containers/magi-runner-/restart"),
        ("POST", "/containers/%2e%2e/exec"), ("POST", "/containers/exegol-x/../create"),
        ("POST", "/containers/exegol-x/../magi-docker-proxy/exec"), ("GET", "/containers/exegol-a%2Fb/json"),
        ("POST", "/containers/exegol-a%2F..%2Fmagi-core/start"), ("POST", "/containers/magi-runner-x%2F..%2F..%2Fcreate"),
        ("GET", "/containers/magi-runner-pi/archive?path=/"), ("HEAD", "/containers/magi-runner-pi/archive"),
        ("POST", "/containers/magi-runner-pi/archive"), ("PUT", "/containers/exegol-box1/exec"),
        ("GET", "/containers/exegol-box1/start"), ("POST", "/containers/exegol-box1/json"),
        ("POST", "/exec/abc/start"), ("GET", f"/exec/{full}/json/x"), ("POST", f"/exec/{full}/kill"),
        ("GET", "//containers/exegol-box1/json"), ("GET", "/v1.47/v1.47/containers/exegol-box1/json"),
        ("GET", "/V1.47/containers/exegol-box1/json")]
    for method, path in refused:
        assert not allowed(method, path), (method, path)
    # every container endpoint by every method, on every sample name: no kill, logs, attach or update of a pod, a
    # runner or magi-core, and each operation only by its own method on its own containers
    stack, pods_runners = {"pod", "runner", "core"}, {"pod", "runner"}
    assert misjudged(allowed, {"json": ({"GET", "HEAD"}, stack), "exec": ({"POST"}, stack),
                               "top": ({"GET", "HEAD"}, {"runner", "core"}), "archive": ({"PUT"}, {"runner"}),
                               "start": ({"POST"}, pods_runners), "stop": ({"POST"}, pods_runners),
                               "restart": ({"POST"}, {"runner"})}) == []


def test_web_proxy_names_are_the_pod_and_runner_container_rules():
    """web.cfg and MAGI's own rules for a pod's and a runner's name give every sample name the same verdict, and no
    name is both."""
    from urllib.parse import quote

    from magi.config.schema import problems
    from magi.pods.hostsafe import container_refused
    allowed = web_proxy()
    samples = ("exegol-box1", "exegol-a.b_c-d", "exegol-0", "exegol-a..b", "magi-runner-pi", "magi-runner-2",
               "magi-runner-lab_x.y", "magi-core", "magi-web", "magi-docker-proxy", "magi-docker-proxy-web", "kali-lab",
               "box1", "exegol-", "exegol-.x", "exegol-_x", "exegol--x", "exegol-Box", "EXEGOL-box", "magi-runner-",
               "magi-runner-Pi", "magi-runnerx", "xexegol-box", "exegol-a/b", "exegol-a b", "magi-runner-pi\n",
               FULL_ID, "abc123")
    verdicts = []
    for name in samples:
        cfg = frozen_cfg()
        cfg["runtime"]["runners"]["pi"]["container"] = name
        pod, runner, core = container_refused(name) is None, problems(cfg) == [], name == "magi-core"
        at = f"/v1.47/containers/{quote(name, safe='')}"
        want = {"json": pod or runner or core, "exec": pod or runner or core, "top": runner or core,
                "archive": runner, "start": pod or runner, "stop": pod or runner, "restart": runner}
        assert {op: allowed(m, f"{at}/{op}") for m, op in CONTAINER_OPS} == want, name
        verdicts.append((pod, runner))
    assert (verdicts.count((False, True)), verdicts.count((True, False)), verdicts.count((True, True))) == (3, 4, 0)


def test_web_proxy_is_asked_for_a_container_by_its_name_in_every_call():
    """A `NamedContainer` names its container in every call it makes; an exec's start and inspect take docker's exec
    id."""
    from types import SimpleNamespace

    from magi.exec.dockerapi import by_name
    calls: list[tuple[str, str]] = []
    exec_id = "e" * 64

    def record(op: str, answer: Any = None):
        def call(ref, *_a, **_kw):
            calls.append((op, ref))
            return answer
        return call
    api = SimpleNamespace(exec_create=record("exec_create", {"Id": exec_id}), exec_start=record("exec_start", b"ok"),
                          exec_inspect=record("exec_inspect", {"ExitCode": 0}), top=record("top", {}),
                          put_archive=record("put_archive", True), logs=record("logs", b""), start=record("start"),
                          stop=record("stop"), restart=record("restart"))
    client = SimpleNamespace(api=api, containers=SimpleNamespace(get=record("get", SimpleNamespace(id=FULL_ID))))
    c = by_name(cast(Any, client), "magi-runner-pi")
    c.reload()
    assert c.exec_run(["true"], user="root") == (0, b"ok") and c.exec_create(["sh"], stdin=True) == exec_id
    assert c.top(ps_args="-ef") == {} and c.put_archive("/", b"") and c.logs(tail=5) == b""
    c.start()
    c.stop(timeout=10)
    c.restart()
    assert [ref for op, ref in calls if op not in ("exec_start", "exec_inspect")] == ["magi-runner-pi"] * 10
    assert {ref for op, ref in calls if op in ("exec_start", "exec_inspect")} == {exec_id}


def test_web_proxy_callers_reach_every_container_through_by_name():
    """docker-py's `Container` addresses its calls by id, which web.cfg refuses: no source outside exec/dockerapi.py
    makes one or gives a container to the low-level API."""
    import ast

    from fixtures.content import SRC
    by_exec_id = {"exec_start", "exec_inspect", "exec_resize"}
    bad = []
    for path in sorted(SRC.rglob("*.py")):
        if path == SRC / "exec" / "dockerapi.py":
            continue
        text = path.read_text()
        if "containers" not in text and "api" not in text:         # no container call to find
            continue
        for node in ast.walk(ast.parse(text)):
            if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)):
                continue
            on = node.func.value
            on = on.attr if isinstance(on, ast.Attribute) else getattr(on, "id", None)
            if on == "containers" or (on == "api" and node.func.attr not in by_exec_id):
                bad.append(f"{path.relative_to(REPO)}:{node.lineno}: {ast.unparse(node.func)}(…)")
    assert not bad, "a container reached outside exec.dockerapi.by_name, by the id web.cfg refuses:\n" + "\n".join(bad)
