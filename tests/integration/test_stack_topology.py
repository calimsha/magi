"""Stack topology invariants (needs Docker; skips cleanly when the magi stack is not up).

Each docker socket proxy has no network and listens on a unix socket in a volume that it and its one consumer alone
mount, so a runner, a pod or the other consumer has no way to the unauthenticated Docker API it serves. The runner's
network has no route out: it reaches magi-core, and public hosts through its proxy.
"""
import pytest

# the proxy, its one consumer, the volume that holds its socket
STACK = (("magi-docker-proxy", "magi-core", "magi_core-docker-socket"),
         ("magi-docker-proxy-web", "magi-web", "magi_web-docker-socket"))


@pytest.fixture(scope="module", params=STACK, ids=[proxy for proxy, _, _ in STACK])
def served(request, docker_client):
    """(proxy, consumer, volume name) of one proxy of the running stack, the first two as containers."""
    from docker.errors import NotFound
    proxy, consumer, volume = request.param
    try:
        return docker_client.containers.get(proxy), docker_client.containers.get(consumer), volume
    except NotFound:
        pytest.skip(f"the magi stack ({proxy}, {consumer}) is not up")


def test_a_docker_proxy_has_no_network_and_no_port(served):
    proxy, _, _ = served
    assert proxy.attrs["HostConfig"]["NetworkMode"] == "none"
    assert set(proxy.attrs["NetworkSettings"]["Networks"]) == {"none"}
    assert not proxy.attrs["HostConfig"]["PortBindings"]


def test_a_docker_proxy_s_socket_is_mounted_by_its_consumer_alone(served, docker_client):
    """A container of any project that mounts the volume drives the daemon through this proxy."""
    proxy, consumer, volume = served
    mounts = {c.name: [m for m in c.attrs["Mounts"] if m.get("Name") == volume]
              for c in docker_client.containers.list(all=True)}
    assert {name for name, held in mounts.items() if held} == {proxy.name, consumer.name}
    [held] = mounts[consumer.name]
    assert held["RW"] is False
    assert f"DOCKER_HOST=unix://{held['Destination']}/docker.sock" in consumer.attrs["Config"]["Env"]


def test_a_consumer_reaches_docker_through_its_proxy_s_socket_as_its_own_user(served):
    """The docker CLI in the consumer, as the user it runs as, gets the daemon's version and no container list."""
    _, consumer, _ = served
    code, out = consumer.exec_run(["docker", "version", "--format", "{{.Server.Version}}"])
    assert code == 0, out
    assert consumer.exec_run(["docker", "ps"]).exit_code != 0


@pytest.fixture(scope="module")
def runner(docker_client):
    """`curl` in the running stack's runner, by its arguments: (its exit code, what `-w` printed)."""
    from docker.errors import NotFound
    try:
        c = docker_client.containers.get("magi-runner-pi")
        docker_client.containers.get("magi-egress-proxy")
    except NotFound:
        pytest.skip("the magi stack (magi-runner-pi, magi-egress-proxy) is not up")

    def curl(*args: str) -> tuple[int, str]:
        code, out = c.exec_run(["curl", "-s", "-m", "15", "-o", "/dev/null", *args])
        return code, out.decode()
    return curl


# what a hub does in magi-core: listen on every address, on a port the system picks, which it prints; for one request
LISTEN = ("import http.server as h; s = h.HTTPServer(('0.0.0.0', 0), h.SimpleHTTPRequestHandler); s.timeout = 30; "
          "print(s.server_port, flush=True); s.handle_request()")


def test_the_runner_reaches_a_port_of_magi_core(runner, docker_client):
    core = docker_client.containers.get("magi-core")
    port = int(next(core.exec_run(["python", "-c", LISTEN], workdir="/tmp", stream=True).output))
    assert runner("-w", "%{http_code}", f"http://magi-core:{port}/") == (0, "200")


def test_the_runner_has_no_route_past_its_proxy(runner, docker_client):
    """curl's 6 is a name without an address, its 7 no connection; a timeout would be neither."""
    web = docker_client.containers.get("magi-web").attrs["NetworkSettings"]["Networks"]["magi_magi"]["IPAddress"]
    for url in ("https://example.org", "https://1.1.1.1", "http://magi-web:8781/healthz", f"http://{web}:8781/healthz"):
        code, _ = runner("--noproxy", "*", url)
        assert code in (6, 7), url


def test_the_runner_s_proxy_connects_to_a_public_name_and_to_nothing_of_the_stack(runner):
    assert runner("-w", "%{http_connect}", "https://registry.npmjs.org/") == (0, "200")
    for url in ("https://runner-proxy/", "https://1.1.1.1/", "https://registry.npmjs.org:8443/"):
        assert runner("-w", "%{http_connect}", url)[1] == "403", url
