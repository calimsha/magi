"""The programs of the pod's gateway (`docker/gateway/keeper.py`, `recorder.py`) as modules, since they are in no
package, and the states a keeper writes of itself when it is up and when something is wrong with it (`FAULTS`)."""
import dataclasses
import importlib.util
import json
import time
from pathlib import Path
from unittest import mock


def _program(name: str):
    spec = importlib.util.spec_from_file_location(f"gateway_{name}", Path(__file__).parents[2] / f"docker/gateway/{name}.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


keeper, recorder = _program("keeper"), _program("recorder")


def told(*, mode="record", position: int | None = 0, until=float("inf"), running=tuple(keeper.RESOLVERS), listens=True, asked=True, vpn="up") -> dict:
    """The state a keeper writes when it is up with its VPN and has loaded the rules of ledger position `position`.
    The keeper's own code writes it; only what it would measure is given."""
    k, said = object.__new__(keeper.Keeper), {}
    k.table = keeper.Table(dataclasses.replace(keeper.no_rules(mode), position=position))
    k.net, k.where = keeper.Net("10.213.0.3", "10.213.0.2", "eth0", "eth1"), (["172.30.0.2", "10.10.14.7"], [["10.0.0.0/8", "tun0"]])
    k.vpn, k.record, k.history = {"state": vpn, "dev": "tun0", "dns": ["10.10.10.2"]}, keeper.Record(), None
    k.started, k.until, k.running, k.asked = 0.0, until, dict.fromkeys(running), asked
    k.write = lambda _name, text: said.update(json.loads(text))
    with mock.patch.object(keeper, "listening", lambda _port: listens):
        k.tell()
    return said | {"time": time.time() + 300}                          # fresh for the test's length


RULES, AGAIN = "start magi-core", "it is started again by itself"
# what a gateway that is to enforce with a VPN says (`told`), then why it does not carry the pod's traffic and what helps
FAULTS = {
    "no rules": ({"position": None}, "the gateway has no rules", RULES),
    "old rules": ({"until": 0.0}, "the gateway is closed: rules older than a minute", RULES),
    "rules of another mode": ({"mode": "record"}, "the gateway follows `record` rules, and pod.gateway is `enforce`", RULES),
    "no resolver": ({"running": (keeper.PUBLIC,)}, "the gateway's resolver is down", AGAIN),
    "no proxy": ({"listens": False}, "the gateway's proxy is down", AGAIN),
    "names unasked": ({"asked": False}, "the gateway is not ready yet", "it is asking for the names of its rules"),
    "no VPN": ({"vpn": "down"}, "the gateway's VPN is down", "check the files pod.vpn and pod.vpn_auth name")}
