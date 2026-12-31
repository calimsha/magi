"""A pod's gateway: the container that is the only way out of a pod whose engagement sets `pod.gateway`, and the inner
network on which the two are alone (docs/architecture/pods.md, "Behind a gateway"). `Gateway` works on the host alone.
`way_out` is the one reading of where a pod's traffic leaves. It asks nothing of the gateway's container, since
magi-web, whose Docker proxy names no gateway, asks it too."""
from __future__ import annotations

import hashlib
import ipaddress
import os
from collections.abc import Callable, Iterable, Mapping, Sequence
from functools import cached_property
from pathlib import Path
from typing import Any, cast

from docker.errors import NotFound

import docker
from magi.config.paths import repo_root
from magi.engagement.layout import GATEWAY_DIR
from magi.engagement.models import Engagement, Pod, has_gateway, pod_container
from magi.exec.dockerapi import NamedContainer, bridge, by_name
from magi.exec.gateway import DOWN, behind, faults
from magi.fileio import PRIVATE_DIR, poll_until, write_atomic
from magi.wrapperflags import PORT_SPEC, ports_refused

from .dockercli import PodError, docker_run

POOL = ipaddress.IPv4Network("198.18.0.0/15")    # each network takes a /29; no client's network uses it (RFC 2544)
DESKTOP_PORTS = 16384     # the first port of the desktops' links: one for each /29 of POOL, below those a system hands out itself
DESKTOP_HOST = "EXEGOL_DESKTOP_HOST"             # the address the image's noVNC listens on, in the pod's environment
DESKTOP = 6080                                   # and its port
_CAPS = ("NET_ADMIN", "NET_RAW", "NET_BIND_SERVICE", "SETUID", "SETGID", "CHOWN", "KILL")
# The last takes "unreachable" out of the kernel's rate limit of about one a second, so that the pod sees every refusal.
_SYSCTLS = ("net.ipv4.ip_forward=1", "net.ipv4.conf.all.src_valid_mark=1", "net.ipv4.icmp_ratemask=6160")
RULES_S = 5.0                                    # seconds magi-core may take to write the first rules
READY_S = 30.0                                   # seconds a gateway may take to apply them
BUILD_S = 1800                                   # seconds the image's build may take
MADE = "magi.made"                               # the label with the hash of the options a gateway was made with
_CA = "/usr/local/share/ca-certificates/magi-gateway.crt"

OPEN, ON_HOST, STRAY = "not filtered", "not filtered (host network)", "not behind its gateway"
RECORDING, ENFORCING = "behind its gateway, recording", "behind its gateway, enforcing"
NO_ROUTE = "no route"
WAYS = (OPEN, ON_HOST, RECORDING, ENFORCING, STRAY, NO_ROUTE, DOWN)       # else what keeps the gateway from it (`Fault`)
LOST = frozenset({NO_ROUTE, DOWN})               # what `magi pod up` mends in a running pod


def _found[T](get: Callable[[], T]) -> T | None:
    try:
        return get()
    except NotFound:
        return None


def _started(attrs: Mapping[str, Any]) -> str:
    return str((attrs.get("State") or {}).get("StartedAt") or "")


def settled(attrs: Mapping[str, Any], d: Path) -> bool:
    """Whether the pod of inspect `attrs` was settled since it last started: Docker takes its route and its resolver
    away at every start."""
    try:
        return (Path(d) / GATEWAY_DIR / "settled").read_text() == _started(attrs) != ""
    except OSError:
        return False


def way_out(eng: Engagement, attrs: Mapping[str, Any], d: Path) -> str:
    """Where the traffic of the pod of inspect `attrs` leaves, in the operator's words. `d`: the engagement's
    directory."""
    if not behind(attrs, eng.slug):
        if has_gateway(eng.pod.gateway):
            return STRAY
        return ON_HOST if (attrs.get("HostConfig") or {}).get("NetworkMode") == "host" else OPEN
    if not settled(attrs, d):
        return NO_ROUTE
    if found := faults(d, eng.pod):
        return DOWN if found[0].why == DOWN else str(found[0])
    return ENFORCING if eng.pod.gateway == "enforce" else RECORDING


def image_tag(context: Path) -> str:
    """The name of the gateway's image, tagged with a hash of the files of `context`."""
    h = hashlib.sha256()
    files = sorted(p for p in context.rglob("*") if p.is_file() and "__pycache__" not in p.parts)
    if not files:
        raise PodError(f"no gateway image to build: {context} holds no file")
    for p in files:
        data = p.read_bytes()
        h.update(f"{p.relative_to(context)}\0{os.access(p, os.X_OK)}\0{len(data)}\0".encode() + data)
    return f"magi-gateway:{h.hexdigest()[:16]}"


def _published(ports: Sequence[str]) -> list[str]:
    """The options of `docker create` for `pod.ports`. The gateway listens on the host's port, and its rules say which
    port of the pod stands behind it."""
    if bad := ports_refused(ports):
        raise PodError(f"pod.ports: not allowed: {bad}")
    out: list[str] = []
    for m in filter(None, map(PORT_SPEC.fullmatch, ports)):
        outer = m["h0"] + (f"-{m['h1']}" if m["h1"] else "")
        out += ["-p", f"{outer}:{outer}/{m['proto'] or 'tcp'}"]
    return out


def desktop_port(pod: str) -> int:
    """The port of the host's loopback that leads to the desktop of the pod with the inner address `pod`."""
    return DESKTOP_PORTS + (int(ipaddress.IPv4Address(pod)) - int(POOL.network_address)) // 8


def desktop_url(env: Iterable[str]) -> str | None:
    """The link to the desktop of a pod behind its gateway, by the pod's environment `env`. None for a pod that was not
    told where its noVNC listens."""
    at = next((value for name, _, value in (e.partition("=") for e in env) if name == DESKTOP_HOST), None)
    return f"http://127.0.0.1:{desktop_port(at)}" if at else None


class Gateway:
    """The gateway of engagement `slug`, whose directory is `d`, and its two networks: `inner`, where the pod is, and
    `outer`, a bridge that no other container is on."""

    def __init__(self, client: docker.DockerClient, slug: str, d: Path):
        self.client, self.d = client, Path(d).resolve()
        self.files = self.d / GATEWAY_DIR
        self.pod, self.name = pod_container(slug), f"magi-gw-{slug}"
        self.inner, self.outer = f"magi-in-{slug}", f"magi-out-{slug}"
        self.slug = slug

    @cached_property
    def tag(self) -> str:
        return image_tag(repo_root() / "docker" / "gateway")

    def _addresses(self) -> tuple[str, str]:
        """The gateway's address on the inner network, and the pod's."""
        if (found := bridge(self.client, self.inner)) is None:
            raise PodError(f"network {self.inner} has no IPv4 subnet: remove it and run `magi pod up` again")
        net = ipaddress.ip_network(found[1])
        return str(net[2]), str(net[3])

    def _container(self, name: str) -> NamedContainer | None:
        return _found(lambda: by_name(self.client, name))

    def _network(self, name: str) -> dict[str, Any] | None:
        return _found(lambda: self.client.networks.get(name).attrs)

    # ---------------------------------------------------------------- before the pod

    def stand(self, pod: Pod) -> str:
        """Make or mend the gateway and start it. Returns what still keeps it from carrying the pod's traffic, else ''.
        Under `enforce` that raises, the VPN apart: the gateway would refuse the first setup's downloads."""
        self._inner_network()
        self._make(self.outer)
        if _found(lambda: self.client.images.get(self.tag)) is None:
            docker_run("build", "-t", self.tag, str(repo_root() / "docker" / "gateway"), timeout=BUILD_S)
        self._run(pod)
        if poll_until(lambda: (self.files / "in" / "rules.json").is_file() or None, RULES_S):
            poll_until(lambda: not faults(self.d, pod) or None, READY_S)
        left = faults(self.d, pod)
        said = "gateway: " + "; ".join(map(str, left)) if left else ""
        if pod.gateway == "enforce" and any(f.part != "vpn" for f in left):
            raise PodError(said)
        return said

    def _make(self, name: str, *kind: str) -> None:
        """Make network `name` with Docker's options `kind`, unless it is there, on the first free /29 of POOL."""
        if self._network(name) is not None:
            return
        taken = [ipaddress.ip_network(found[1]) for n in self.client.networks.list()
                 if (found := bridge(self.client, str(n.id))) is not None]
        net = next((n for n in POOL.subnets(new_prefix=29) if not any(n.overlaps(t) for t in taken)), None)
        if net is None:
            raise PodError(f"no /29 of {POOL} is free for {name}")
        docker_run("network", "create", *kind, "--subnet", str(net), "--gateway", str(net[1]), name)

    def _inner_network(self) -> None:
        """The inner network, which the host is not on. It is read back, whoever made it."""
        # No bridge: where `br_netfilter` is loaded its packets pass the host's filter, and Docker's rules for an
        # internal network drop what goes to an address outside it, which is every packet the gateway has to carry on.
        self._make(self.inner, "-d", "macvlan", "--internal")
        attrs = self._network(self.inner) or {}
        if (attrs.get("Driver"), attrs.get("Internal")) != ("macvlan", True):
            raise PodError(f"network {self.inner} is not an internal macvlan: no gateway is made on it; remove it and run "
                           "`magi pod up` again")

    def _run(self, pod: Pod) -> None:
        """Have the gateway's container run. One made with other options (another image, other ports) is replaced, and
        so is one that is not on the inner network."""
        gw, at = self._addresses()
        link = desktop_port(at)
        argv = ["--restart", "unless-stopped", "--network", self.outer, "--cap-drop", "ALL",
                *(a for cap in _CAPS for a in ("--cap-add", cap)), "--device", "/dev/net/tun",
                *(a for s in _SYSCTLS for a in ("--sysctl", s)),
                "-v", f"{self.files}/in:/gw/in:ro", "-v", f"{self.files}/out:/gw/out", "-v", f"{self.d}/vpn:/gw/vpn:ro",
                "-e", f"GW_INNER={gw}", "-e", f"GW_POD={at}", "-e", f"GW_UID={os.getuid()}", "-e", f"GW_GID={os.getgid()}",
                *_published(pod.ports),
                *(("-p", f"127.0.0.1:{link}:{link}/tcp", "-e", f"GW_DESKTOP={link}") if pod.desktop else ()), self.tag]
        made = hashlib.sha256("\0".join(argv).encode()).hexdigest()[:16]
        have = self._container(self.name)
        if have is not None and ((have.attrs["Config"].get("Labels") or {}).get(MADE) != made
                                 or self.inner not in have.attrs["NetworkSettings"]["Networks"]):
            docker_run("rm", "-f", self.name)
            have = None
        if have is not None and have.status == "running":
            return
        for sub in (self.files, self.files / "in", self.files / "out", self.d / "vpn"):  # Docker would make them root's
            sub.mkdir(mode=PRIVATE_DIR, exist_ok=True)
        (self.files / "out" / "state.json").unlink(missing_ok=True)      # an earlier container's says nothing of this one
        if have is None:
            docker_run("create", "--name", self.name, "--label", f"{MADE}={made}", *argv)
            docker_run("network", "connect", "--ip", gw, self.inner, self.name)
        docker_run("start", self.name)

    # ---------------------------------------------------------------- the pod

    def desktop_args(self) -> list[str]:
        """The wrapper's arguments by which the pod's noVNC listens on the inner address, at every start of the pod."""
        return ["-e", f"{DESKTOP_HOST}={self._addresses()[1]}"]

    def show_desktop(self) -> str:
        """Start the desktop of the new pod again, whose first start came before the pod had the inner address. Returns
        what went wrong, else ''."""
        script = 'desktop-restart >> ~/.vnc/startup.log 2>&1; ss -Hltn "src $1" | grep -q .'
        code, _ = by_name(self.client, self.pod).exec_run(["sh", "-c", script, "sh", f"{self._addresses()[1]}:{DESKTOP}"], user="root")
        return "" if code == 0 else ("desktop: noVNC did not start, so its link leads nowhere; /root/.vnc/startup.log in the pod says "
                                     "why, and `magi pod down`, then `magi pod up`, starts it again")

    def check(self) -> None:
        """PodError unless the pod stands behind this gateway alone."""
        if not behind(by_name(self.client, self.pod).attrs, self.slug):
            raise PodError(f"{self.pod} is not behind its gateway, which a pod gets when it is created: `magi pod remove` it, then "
                           "`magi pod up`")

    def move(self) -> None:
        """Take the pod from the network the wrapper gave it to the inner one."""
        docker_run("network", "connect", "--ip", self._addresses()[1], self.inner, self.pod)
        for net in by_name(self.client, self.pod).attrs["NetworkSettings"]["Networks"]:
            if net != self.inner:
                docker_run("network", "disconnect", net, self.pod)
        self.check()

    def _drop_bridge(self) -> None:
        """Remove the bridge the wrapper made for the pod (`network: nat`), once nothing is on it. This comes after the
        pod, which Docker does not start without the network it was created on."""
        net = self._network(self.pod)
        if net is not None and (net.get("Labels") or {}).get("source") == "exegol" and not net.get("Containers"):
            docker_run("network", "rm", self.pod)

    def settle(self) -> None:
        """Give the running pod its route and its resolver, which Docker takes away at every start, and the gateway's
        certificate. It counts as settled once all three are there."""
        gw, pod = self._addresses()[0], by_name(self.client, self.pod)
        docker_run("run", "--rm", "--network", f"container:{self.pod}", "--cap-add", "NET_ADMIN", "--entrypoint", "ip", self.tag,
                "route", "replace", "default", "via", gw)
        self._in_pod(pod, 'printf "nameserver %s\\n" "$1" > /etc/resolv.conf', gw)
        if (pem := self._certificate()) is not None:
            self._in_pod(pod, f'printf %s "$1" > {_CA} && update-ca-certificates', pem)
            write_atomic(self.files / "settled", _started(pod.attrs))

    def _in_pod(self, pod: NamedContainer, script: str, arg: str) -> None:
        code, out = cast(tuple[int | None, bytes], pod.exec_run(["sh", "-c", script, "sh", arg], user="root"))
        if code != 0:
            raise PodError(f"{self.pod} could not be settled behind its gateway (exit {code}): {out.decode(errors='replace')[-300:]}")

    def _certificate(self) -> str | None:
        """The gateway's certificate, None before it made one. A link is not followed: the gateway writes in this
        directory."""
        try:
            fd = os.open(self.files / "out" / "ca.pem", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except FileNotFoundError:
            return None
        except OSError as e:
            raise PodError(f"the gateway's certificate does not read: {e}") from None
        with os.fdopen(fd, "rb") as f:
            return f.read(65536).decode(errors="replace")

    # ---------------------------------------------------------------- after the pod

    def remove(self) -> None:
        """Remove what stood around a pod that is gone: the gateway, its two networks and the bridge the wrapper
        left."""
        if self._container(self.name) is not None:
            docker_run("rm", "-f", self.name)
        self._drop_bridge()
        for net in (self.inner, self.outer):
            if self._network(net) is not None:
                docker_run("network", "rm", net)
