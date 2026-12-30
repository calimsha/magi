"""Runner container access (`runtime/runner_access.py`): a missing or unreachable container, one archive PUT, a file
placed as the container user, a docker or proxy failure inside `in_runner`."""
import asyncio
import os
import re
import tarfile
import threading
from typing import Any, cast

import pytest
import requests
from docker.errors import APIError
from docker.utils.socket import SocketError
from fixtures.fake_docker import Client, FakeDocker, MemoryRunner, Unreachable
from fixtures.runtime import bare_runtime

from magi.runtime import health as H
from magi.runtime.base import DriverError, RunnerUnavailable
from magi.runtime.runner_access import get_container, in_runner, place_file, running_container


@pytest.mark.parametrize("gateway", ["172.19.0.1", ""])
def test_a_hub_on_the_host_listens_on_the_runners_bridge_whether_or_not_its_network_has_a_route_out(gateway):
    """An internal network's container settings name no gateway,
    so the bridge's address comes from the network's IPAM pool."""
    class Net:
        def __init__(self, *pools):
            self.attrs = {"IPAM": {"Config": list(pools)}}
    nets = {"magi_magi-runners": Net({"Subnet": "fd00::/64", "Gateway": "fd00::1"},
                                     {"Subnet": "172.19.0.0/16", "Gateway": "172.19.0.1"}), "none": Net()}
    runner = MemoryRunner()
    runner.attrs = {**runner.attrs, "NetworkSettings": {"Networks": {"none": {}, "magi_magi-runners": {"Gateway": gateway}}}}
    client: Any = Client({"magi-runner-pi": runner})
    client.networks = nets
    rt = bare_runtime()
    rt.client = client
    assert rt.hub_endpoint({"container": "magi-runner-pi"}) == ("172.19.0.1", "172.19.0.1")
    del runner.attrs["NetworkSettings"]["Networks"]["magi_magi-runners"]
    with pytest.raises(RunnerUnavailable, match="no network of runner magi-runner-pi"):
        rt.hub_endpoint({"container": "magi-runner-pi"})


def test_a_missing_or_unreachable_container_is_runner_unavailable():
    """RunnerUnavailable is the infrastructure's DriverError, never a failure charged to the worker."""
    with pytest.raises(RunnerUnavailable, match="not found"):
        get_container(cast(Any, Client({})), "magi-runner-pi")
    with pytest.raises(RunnerUnavailable, match="unreachable"):
        get_container(cast(Any, Unreachable(requests.exceptions.ConnectionError("proxy down"))),
                      "magi-runner-pi")
    with pytest.raises(RunnerUnavailable, match="unreachable"):
        get_container(cast(Any, Unreachable(APIError("500"))), "magi-runner-pi")
    assert issubclass(RunnerUnavailable, DriverError)


def test_runner_access_writes_one_archive_and_places_a_file_as_the_container_user(tmp_path):
    """The runner's record is one archive PUT renamed into place; `place_file` makes the directory and writes as the
    container's user."""
    c = MemoryRunner()
    assert H._swap(c, {"conform": {}}, None)                          # in place of no record
    ((dest, members),) = c.puts
    (d, f) = members
    assert dest == "/" and d == ("var/lib/magi", tarfile.DIRTYPE, 0o755, 0, 0, None)
    assert re.fullmatch(r"var/lib/magi/runner-state\.json\.[0-9a-f]{16}\.new", f[0])
    assert f[1:] == (tarfile.REGTYPE, 0o644, 0, 0, b'{"conform": {}}')
    assert c.files == {H.RUNNER_STATE: b'{"conform": {}}'}         # renamed over the record: no reader sees a part
    assert H._swap(c, {}, b'{"conform": {}}')                         # in place of the record it read
    assert c.puts[1][1][1][0] != f[0]                                 # each write its own name: none renames another's
    with pytest.raises(RunnerUnavailable, match=r"^could not write /var/lib/magi/runner-state\.json\.[0-9a-f]{16}\.new$"):
        H._swap(MemoryRunner(take=False), {}, None)
    runner = FakeDocker().runner()
    d = tmp_path / "work" / "w1"
    place_file(runner, str(d), "SYSTEM-x.md", b"rules\x00\xff")
    assert (d / "SYSTEM-x.md").read_bytes() == b"rules\x00\xff"
    assert runner.archives == [[("SYSTEM-x.md", 0o644, os.getuid(), os.getgid())]]
    (tmp_path / "f").write_text("a file where the directory belongs")
    with pytest.raises(RunnerUnavailable, match="^mkdir: "):
        place_file(runner, str(tmp_path / "f" / "w1"), "SYSTEM-x.md", b"rules")


def test_runner_access_failures_inside_in_runner_are_runner_unavailable():
    """Inside `in_runner` a docker or proxy error, a dropped or timed-out socket, a container that is gone or stopped
    and no answer within the timeout are RunnerUnavailable naming what failed; a result passes through."""
    for exc in (APIError("500 Server Error"), requests.exceptions.ConnectionError("proxy down"),
                SocketError("Unexpected EOF"), TimeoutError("timed out")):
        def fail(exc=exc):
            raise exc
        with pytest.raises(RunnerUnavailable, match=f"^reading x: {exc}$"):
            asyncio.run(in_runner("reading x", 5, fail))
    dk = FakeDocker()
    with pytest.raises(RunnerUnavailable, match="^reading x: container magi-runner-pi not found$"):
        asyncio.run(in_runner("reading x", 5, lambda: running_container(cast(Any, dk), "magi-runner-pi")))
    dk.runner(status="exited")
    with pytest.raises(RunnerUnavailable, match="^reading x: container magi-runner-pi is exited$"):
        asyncio.run(in_runner("reading x", 5, lambda: running_container(cast(Any, dk), "magi-runner-pi")))
    gate = threading.Event()

    async def stalled():
        try:
            return await in_runner("reading x", 0.2, gate.wait)
        finally:
            gate.set()
    with pytest.raises(RunnerUnavailable, match=r"^reading x: no answer within 0.2s$"):
        asyncio.run(stalled())
    assert asyncio.run(in_runner("reading x", 5, lambda: 7)) == 7


def test_every_runner_read_asks_the_one_liveness_check_and_each_reports_what_it_found_its_own_way():
    """An unreachable docker API is no stopped runner: the process table raises it,
    since its guard must not take an unknown state for an idle one."""
    from magi.runtime import updates as U
    from magi.runtime.runner_access import NotRunning
    rcfg = {"container": "magi-runner-pi", "command": ["pi", "-e", "/opt/pi-ext/x.js"]}
    absent, stopped = cast(Any, Client({})), FakeDocker()
    stopped.runner(status="exited")
    for client, status in ((absent, "absent"), (cast(Any, stopped), "exited")):
        with pytest.raises(NotRunning) as e:
            running_container(client, "magi-runner-pi")
        assert e.value.status == status
        assert U.installed_version(client, rcfg, "pi").status == status
        assert U.absent_paths(client, rcfg) == [] and U._top(client, "magi-runner-pi", "-eo pid,args") is None
        assert H.runner_conform(client, {}, "pi", rcfg) is None
        with pytest.raises(RunnerUnavailable, match="magi-runner-pi"):
            U.update_component(client, rcfg, "pi", "1.2.3")
    assert U.installed_version(absent, rcfg, "pi").error is not None
    assert U.installed_version(cast(Any, stopped), rcfg, "pi").error is None
    down = cast(Any, Unreachable(requests.exceptions.ConnectionError("proxy down")))
    with pytest.raises(RunnerUnavailable, match="unreachable") as e:
        U._top(down, "magi-runner-pi", "-eo pid,args")
    assert not isinstance(e.value, NotRunning)
