"""Pods for coordinator scenarios whose network side answers: the reach probe from a route table, the preflight's login
check as a login form would. `TUN_ROUTE`, `NO_ROUTE` and `INNER_ROUTE` are first lines `ip route get` prints."""
import json
from collections.abc import Iterable
from pathlib import Path

from fixtures.gateway_keeper import told
from fixtures.pod import FakePod

from magi.coordinator import preflight as PF
from magi.state import reach as R

TUN_SOURCE = "10.10.15.31"
TUN_ROUTE = f"10.0.0.5 via 10.10.14.1 dev tun0 src {TUN_SOURCE} uid 0"
NO_ROUTE = "RTNETLINK answers: Network is unreachable"


class ReachPod(FakePod):
    """Per address, `routes` is the first line `ip route get` prints and `connects` the exit statuses of its
    successive connects. `probe_error` is what every pod script raises, as an exec into an absent container does."""

    def __init__(self, routes: dict[str, str], connects: dict[str, list[int]] | None = None,
                 dns: dict[str, tuple[tuple[str, ...], str]] | None = None, probe_error: Exception | None = None,
                 own: tuple[str, ...] = (), files: dict[str, str] | None = None):
        super().__init__(files, dns=dns, own=own)
        self.routed, self.connects, self.probe_error = routes, connects or {}, probe_error
        self.probes: list[tuple[str, ...]] = []

    def lookup(self, names):
        if self.probe_error is not None:
            raise self.probe_error
        return super().lookup(names)

    def sh(self, script: str, *, args: Iterable[str] = (), stdin: bytes | None = None) -> tuple[int, str, str]:
        if self.probe_error is not None:
            raise self.probe_error
        if script != R.PROBE_SCRIPT:
            return super().sh(script, args=args, stdin=stdin)
        addr, port, seconds = tuple(args)
        self.probes.append((addr, port, seconds))
        out = f"route {self.routed.get(addr, '')}\n"
        if port:
            out += f"connect {self.connects[addr].pop(0)}\n"
        return 0, out, ""


class LoginPod(ReachPod):
    """A `ReachPod` with the login form the preflight posts to: an account of `accounts` is answered 302, any other
    200 without the success pattern. `curl_exit` is curl's exit status on a form that does not answer."""

    def __init__(self, routes: dict[str, str] | None = None, *, accounts: dict[str, str] | None = None,
                 curl_exit: int | None = None, **pod):
        super().__init__(routes or {}, **pod)
        self.accounts, self.curl_exit = dict(accounts or {}), curl_exit
        self.logins: list[tuple[str, ...]] = []
        self.sent: list[str] = []

    def sh(self, script, *, args=(), stdin=None):
        if script != PF.LOGIN_SCRIPT:
            return super().sh(script, args=args, stdin=stdin)
        _url, _user_field, user, _password_field, path, _success, _seconds = args
        self.logins.append(tuple(args))
        if path not in self.files:
            return 0, "no-secret\n", ""
        self.sent.append(self.files[path].rstrip("\r\n"))
        if self.curl_exit is not None:
            return 0, f"http 000\ncurl {self.curl_exit}\nmatch 1\n", ""
        if self.accounts.get(user) == self.sent[-1]:
            return 0, "http 302\ncurl 0\nmatch 0\n", ""
        return 0, "http 200\ncurl 0\nmatch 1\n", ""


INNER_ROUTE = "10.0.0.5 via 10.213.0.2 dev eth0 src 10.213.0.3 uid 0"


def gateway_says(d: Path, **over) -> Path:
    """The state file of `d`'s gateway as one that is up with its VPN writes it, `over` in place of its fields."""
    home = d / "gateway" / "out"
    home.mkdir(parents=True, exist_ok=True)
    (home / "state.json").write_text(json.dumps(told() | over))
    return d


class GatedPod(LoginPod):
    """A `LoginPod` alone on the inner network of the gateway of engagement `d`. `networks` are those its inspect
    names, `default` its default route as printed."""

    def __init__(self, d: Path, routes: dict[str, str], **pod):
        super().__init__(routes, own=("10.213.0.3",), **pod)
        self.gateway, self.networks, self.default = d, ("magi-in-e",), "default via 10.213.0.2 dev eth0 \n"

    def inspected(self):
        return {"NetworkSettings": {"Networks": {n: {} for n in self.networks}}}

    def sh(self, script, *, args=(), stdin=None):
        return (0, self.default, "") if script == PF.DEFAULT_ROUTE else super().sh(script, args=args, stdin=stdin)
