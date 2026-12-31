"""The engagement's pod: an Exegol container that the Exegol wrapper creates, so `exegol start` opens it like any other
(docs/architecture/pods.md). The directories pods share are mounted read-only. The network enforces no scope unless the
engagement sets `pod.gateway`; the scope is checked on each command before it runs."""
from __future__ import annotations

import shutil
import subprocess
import time
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Self, cast

from docker.errors import NotFound

import docker
from magi.config import defaults as D
from magi.config import exegol as host_exegol
from magi.engagement.loader import load_work
from magi.engagement.models import NO_LIMIT, Engagement, has_gateway, memory_bytes, pod_container
from magi.exec.dockerapi import DOCKER_FAILURES, EnvClient, NamedContainer, by_name
from magi.exec.gateway import behind
from magi.exec.side import stands
from magi.exec.side import state as side_state
from magi.pods.dockercli import PodError, docker_run
from magi.pods.gateway import OPEN, Gateway, desktop_url, settled, way_out
from magi.pods.hostsafe import vpn_path, vpn_refused, workspace_dir
from magi.pods.provisioning import POD_MOUNT
from magi.pods.side import Side
from magi.state.listeners import spread
from magi.wrapperflags import default_args_refused

# the wrapper's flags that leave out its own, writable mounts of the directories pods share
NO_MY_RESOURCES = "--no-my-resources"
NO_EXEGOL_RESOURCES = "--no-exegol-resources"
# the image's setup of a new container from My-Resources; its lines for the operator open with SETUP_SAYS
SETUP = "/.exegol/load_supported_setups.sh"
SETUP_SAYS = "[EXEGOL]"


def _vpn_file(value: str, eng_dir: Path, key: str, what: str) -> Path:
    """The regular file under `<engagement>/vpn/` that setting `key` names. PodError for any other path."""
    if why := vpn_refused(value, eng_dir):
        raise PodError(f"{key}: {why}")
    path = vpn_path(value, eng_dir)
    if not path.is_file():
        raise PodError(f"{what} not found: {path}")
    return path


def _memory(attrs: Mapping[str, Any], setting: str | None) -> tuple[int, int]:
    """(the bytes of memory Docker holds the container of inspect `attrs` to, those `pod.memory` asks for), 0 for no
    limit."""
    held = int((attrs.get("HostConfig") or {}).get("Memory") or 0)
    return held if held < NO_LIMIT else 0, memory_bytes(setting or "") or 0


@dataclass
class PodInfo:
    slug: str
    container: str
    network: str | None = None    # its network mode, or behind a gateway the name of the inner network
    exegol_ip: str | None = None
    status: str = "unknown"
    workspace: str | None = None  # host path mounted at /workspace, when it is a bind mount
    ports: list[str] = field(default_factory=list)
    desktop_url: str | None = None  # wrapper --desktop: the noVNC (http) or VNC endpoint on the host
    setup: str | None = None      # what the creation said of the gateway, the image's setup and the side container
    way_out: str = OPEN           # where its traffic leaves (`pods.gateway.way_out`)
    side_container: str | None = None    # its state, which only the host can read
    memory: str | None = None     # the most its processes take together, None: no limit
    memory_due: str | None = None    # what the next `magi pod up` makes of that, None: it is as `pod.memory` says


class PodManager:
    """Creates, starts, stops and removes pods. `cfg` is the `pods` section of harness.yaml."""

    def __init__(self, cfg: dict, client: docker.DockerClient | None = None):
        self.cfg = cfg
        self._docker = EnvClient(client)
        self.wrapper_bin = host_exegol.wrapper_bin()

    @property
    def client(self) -> docker.DockerClient:
        """The Docker client: the one given, else one made at first use."""
        return self._docker()

    def close(self) -> None:
        """Close the Docker client this manager made. A given one is its giver's to close."""
        self._docker.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    # ---------------------------------------------------------------- naming

    @staticmethod
    def container_for(eng: Engagement) -> str:
        return pod_container(eng.slug)

    @staticmethod
    def wrapper_tag(eng: Engagement) -> str:
        """The name the wrapper knows the container by: without its `exegol-`."""
        return PodManager.container_for(eng).removeprefix("exegol-")

    def wrapper_available(self) -> str | None:
        return shutil.which(self.wrapper_bin)

    # ---------------------------------------------------------------- create / remove

    def shared_directories(self, eng: Engagement) -> dict[str, Path]:
        """The host directories pods share, by their place in the pod: each unless a wrapper argument leaves it out or
        the host does not have it."""
        args = [*(self.cfg.get("wrapper_default_args") or []), *eng.pod.wrapper_args]
        return {at: d.absolute() for opt_out, at, d in (
                    (NO_MY_RESOURCES, POD_MOUNT, host_exegol.my_resources()),
                    (NO_EXEGOL_RESOURCES, host_exegol.RESOURCES_DIR, host_exegol.exegol_resources()))
                if opt_out not in args and d is not None and d.is_dir()}

    def wrapper_command(self, eng: Engagement, eng_dir: Path, shared: Mapping[str, Path]) -> list[str]:
        """The wrapper command that creates the pod; the image is answered on stdin. PodError when an argument of
        harness.yaml would reach the host, a VPN file is not one, or a port would be published past the gateway."""
        extra = [str(a) for a in self.cfg.get("wrapper_default_args") or []]
        if bad := default_args_refused(extra):
            raise PodError(f"pods.wrapper_default_args: not allowed: {bad}")
        p = eng.pod
        vpn = ["--vpn", str(_vpn_file(p.vpn, eng_dir, "pod.vpn", "vpn config"))] if p.vpn else []
        if p.vpn_auth:
            vpn += ["--vpn-auth", str(_vpn_file(p.vpn_auth, eng_dir, "pod.vpn_auth", "vpn auth file"))]
        cmd = [self.wrapper_bin, "exec", "--accept-eula", "-b", "--network", p.network]
        for c in p.caps:
            cmd += ["--cap", c]
        # behind a gateway the VPN and the ports are the gateway's, and the pod keeps what a tunnel of its own needs
        if not has_gateway(p.gateway):
            for port in p.ports:
                cmd += ["-p", port]
            cmd += vpn
        elif any(str(a).partition("=")[0] in ("-p", "--port") for a in (*extra, *p.wrapper_args)):
            raise PodError("pod.wrapper_args, pods.wrapper_default_args: -p publishes a port of the pod, which stands behind its "
                           "gateway: name the port in pod.ports")
        elif p.vpn:
            cmd += [*([] if "NET_ADMIN" in p.caps else ["--cap", "NET_ADMIN"]), "-d", "/dev/net/tun"]
        if p.workspace:
            cmd += ["-w", str(workspace_dir(p.workspace, eng_dir))]
        if p.desktop:
            cmd += ["--desktop", "--desktop-config", "http:127.0.0.1"]     # the wrapper picks a free port
        cmd += [NO_MY_RESOURCES, NO_EXEGOL_RESOURCES]
        for at, host in shared.items():
            cmd += ["-V", f"{host}:{at}:ro"]
        cmd += extra
        cmd += list(p.wrapper_args)
        cmd += [self.wrapper_tag(eng), "true"]
        return cmd

    @staticmethod
    def desktop_url_from(labels: dict) -> str | None:
        """The desktop's address, from a label the wrapper writes: `…desktop` = `proto:host:port`."""
        for k, v in (labels or {}).items():
            if "desktop" in k.lower() and isinstance(v, str) and v.count(":") == 2:
                proto, host, port = v.split(":")
                return f"{'http' if proto == 'http' else 'vnc'}://{host}:{port}"
        return None

    @staticmethod
    def normalize_ovpn(path: Path) -> bool:
        """Add to an `.ovpn` file the DNS hook lines without which the Exegol wrapper stops at a prompt. Returns whether
        the file was changed."""
        if path.suffix.lower() != ".ovpn" or not path.exists():
            return False
        text = path.read_text(errors="replace")
        lines = [ln.strip() for ln in text.splitlines()]
        want = ["script-security 2", "up /etc/openvpn/update-resolv-conf", "down /etc/openvpn/update-resolv-conf"]
        missing = [w for w in want if not any(ln.split("#")[0].strip() == w for ln in lines)]
        if not missing:
            return False
        path.write_text(text.rstrip("\n") + "\n# added by magi: dynamic DNS through the VPN (the Exegol wrapper requires these)\n"
                        + "\n".join(missing) + "\n")
        return True

    def image(self, eng: Engagement) -> str:
        """The image the engagement's pod is created from: `pod.image`, else the host's."""
        return eng.pod.image or host_exegol.default_image()

    def create(self, eng: Engagement, eng_dir: Path, *, wait_ready: bool = True) -> PodInfo:
        """The engagement's pod, created when it is not there and started when it is stopped. With `pod.gateway` its
        gateway stands first, and the setup from My-Resources waits until the pod is behind it and settled."""
        name = self.container_for(eng)
        gateway = Gateway(self.client, eng.slug, eng_dir) if has_gateway(eng.pod.gateway) else None
        said: list[str] = []
        bound = int(D.pick(self.cfg, D.PODS, "ready_timeout_seconds"))
        try:
            c = by_name(self.client, name)
        except NotFound:
            c = None
        shared: dict[str, Path] = {}                          # what the container made here mounts
        if c is None:
            if not self.wrapper_available():
                raise PodError(f"Exegol wrapper {self.wrapper_bin!r} not found: run `magi pod up` on the host "
                               "(magi-core has no wrapper)")
            image = self.image(eng)
            shared = self.shared_directories(eng)
            cmd = self.wrapper_command(eng, eng_dir, shared)  # it may refuse, so it comes before anything is made
            Side(self.client, eng.slug).remove()              # one that is left holds the tree of an earlier pod
            if gateway is not None:
                try:
                    said.append(gateway.stand(eng.pod))
                except PodError as e:
                    raise PodError(f"no pod was made, since its gateway does not stand: {e}. Mend that (`docker logs {gateway.name}` "
                                   "tells more once its container was made) and run `magi pod up` again, or go without one: "
                                   "`magi set pod.gateway off`") from None
                if eng.pod.desktop:
                    cmd[-2:-2] = gateway.desktop_args()       # the pod's inner address is settled only now
            elif eng.pod.vpn:
                self.normalize_ovpn(vpn_path(eng.pod.vpn, eng_dir))
            try:
                # the image's name twice: a prompt the wrapper may show before it asks for the image takes the first
                # line
                proc = subprocess.run(cmd, input=f"{image}\n{image}\n", capture_output=True, text=True,
                                      timeout=int(D.pick(self.cfg, D.PODS, "wrapper_timeout_seconds")), check=False)
            except subprocess.TimeoutExpired:
                raise PodError("exegol exec timed out creating the container") from None
            try:
                c = by_name(self.client, name)
            except NotFound:
                tail = (proc.stdout + proc.stderr).strip().splitlines()[-12:]
                raise PodError(f"the wrapper did not create {name} (exit {proc.returncode}):\n  " + "\n  ".join(tail)) from None
            if gateway is not None:
                gateway.move()
                if eng.pod.desktop:
                    self._wait_ready(c, bound)                # the image's own start of the desktop is over
                    said.append(gateway.show_desktop())
        elif behind(c.attrs, eng.slug) != (gateway is not None):
            raise PodError(f"{name} is {'not behind its gateway' if gateway else 'behind a gateway the engagement no longer asks for'}, "
                           "which is settled when a pod is created: `magi pod remove` it, then `magi pod up`")
        elif gateway is not None:
            said.append(gateway.stand(eng.pod))
        if c.status != "running":
            c.start()
        if gateway is not None:
            gateway.settle()
        if POD_MOUNT in shared:
            said.append(self._set_up(name, bound))
        self._limit_memory(c, eng.pod.memory)
        if stands(load_work(eng.work).contact):
            said.append(Side(self.client, eng.slug).stand())
        if wait_ready:
            self._wait_ready(c, bound)
        info = self.info_for(eng, eng_dir)
        if info is None:
            raise PodError(f"{name} was removed while it was made ready")
        info.setup = "\n  ".join(filter(None, said)) or None
        return info

    @staticmethod
    def _limit_memory(c: NamedContainer, setting: str | None) -> None:
        """Have Docker hold the pod to `pod.memory`, swap included, or to nothing. A pod already held so is left alone."""
        held, want = _memory(c.attrs, setting)
        if held != want:
            # Docker takes 0 for no change and leaves the swap of a running container alone at -1, so a limit is lifted by
            # one that is never reached
            most, with_swap = (want, want) if want else (NO_LIMIT, 2 * NO_LIMIT)
            docker_run("update", "--memory", str(most), "--memory-swap", str(with_swap), c.name)

    def _set_up(self, name: str, bound: int) -> str:
        """Run the image's setup in the new container `name`, for `bound` seconds at most, and say how it went. The
        image itself runs it only with the wrapper's own mount. A setup that fails leaves the pod."""
        try:
            code, out = cast(tuple[int | None, bytes], by_name(self._docker.long(), name).exec_run(
                ["timeout", "-k", "10", str(bound), SETUP]))
        except DOCKER_FAILURES as e:
            return f"My-Resources setup: not seen to its end ({type(e).__name__}: {str(e)[:200]}); the pod is kept"
        lines = [ln.strip() for ln in out.decode(errors="replace").splitlines() if ln.strip()]
        if code == 0:
            return "\n    ".join(["My-Resources setup: done",
                                  *(ln.removeprefix(SETUP_SAYS).strip() for ln in lines if ln.startswith(SETUP_SAYS))])
        how = f"timed out after {bound}s" if code in (124, 137) else f"failed (exit {code})"
        return "\n    ".join([f"My-Resources setup: {how}; the pod is kept, its last lines:", *lines[-12:]])

    def shell_command(self, eng: Engagement) -> list[str]:
        """How the operator enters the container: through the wrapper where it is installed, else through `docker
        exec`."""
        if self.wrapper_available():
            return [self.wrapper_bin, "start", self.wrapper_tag(eng)]
        return ["docker", "exec", "-it", self.container_for(eng), "/.exegol/spawn.sh"]

    def stop(self, eng: Engagement) -> None:
        try:
            by_name(self.client, self.container_for(eng)).stop(timeout=10)
        except NotFound:
            pass

    def start(self, eng: Engagement, eng_dir: Path) -> None:
        """Start the engagement's existing container. One behind a gateway goes through `create`, since Docker's own
        start leaves it no route."""
        name = self.container_for(eng)
        try:
            c = by_name(self.client, name)
        except NotFound:
            raise PodError(f"no container {name} — `magi pod up` creates it") from None
        if has_gateway(eng.pod.gateway) or behind(c.attrs, eng.slug):
            if c.status != "running" or not settled(c.attrs, eng_dir):
                self.create(eng, eng_dir, wait_ready=False)
        elif c.status != "running":
            c.start()

    def purge(self, eng: Engagement, eng_dir: Path) -> str:
        """`remove`, told in words. The private workspace goes with the container; a `pod.workspace` directory is the
        operator's and stays."""
        name = self.container_for(eng)
        if not self.remove(eng, eng_dir):
            return f"no container {name}"
        kept = f"; workspace {eng.pod.workspace} is the operator's directory and stays" if eng.pod.workspace else ""
        return f"{name} removed through the Exegol wrapper with its private workspace{kept}"

    def remove(self, eng: Engagement, eng_dir: Path) -> bool:
        """Remove the side container, the pod through the wrapper, and the gateway. False when there is no pod. PodError
        when the wrapper is missing or fails: a plain `docker rm` would leave the network and the workspace behind."""
        name = self.container_for(eng)
        gateway = Gateway(self.client, eng.slug, eng_dir)     # whatever the setting says: the pod may have one
        if self.wrapper_available():                          # it writes in the workspace the wrapper deletes
            Side(self.client, eng.slug).remove()
        try:
            by_name(self.client, name)
        except NotFound:
            if self.wrapper_available():                      # on the host: a creation that failed may have left one
                gateway.remove()
            return False
        if not self.wrapper_available():
            raise PodError(f"Exegol wrapper {self.wrapper_bin!r} not found here: only the wrapper removes {name} with its "
                           "network and private workspace — run this on the host (or through the host agent)")
        try:
            # `-F` skips one question alone; the wrapper still asks about its logs of the pod and the private workspace
            proc = subprocess.run([self.wrapper_bin, "remove", "-F", self.wrapper_tag(eng)], check=False,
                                  input="y\ny\n", capture_output=True, text=True, timeout=300)
        except subprocess.TimeoutExpired:
            raise PodError(f"exegol remove did not finish within 300s; {name} left as the wrapper left it") from None
        try:
            by_name(self.client, name)
        except NotFound:
            gateway.remove()
            return True
        tail = (proc.stdout + proc.stderr).strip().splitlines()[-6:]
        raise PodError(f"exegol remove left {name} in place (exit {proc.returncode}): " + " | ".join(tail))

    def info_for(self, eng: Engagement, eng_dir: Path) -> PodInfo | None:
        """The status of the engagement's container, None while there is none. Behind a gateway its ports and
        the link to its desktop are those the gateway publishes."""
        name = self.container_for(eng)
        try:
            c = by_name(self.client, name)
        except NotFound:
            return None
        labels = c.attrs.get("Config", {}).get("Labels") or {}
        hc = c.attrs.get("HostConfig", {})
        nets = c.attrs.get("NetworkSettings", {}).get("Networks") or {}
        ip = next((n.get("IPAddress") for n in nets.values() if n.get("IPAddress")), None)
        ws = next((m.get("Source") for m in c.attrs.get("Mounts", []) if m.get("Destination") == "/workspace" and m.get("Type") == "bind"), None)
        held, want = _memory(c.attrs, eng.pod.memory)
        info = PodInfo(slug=eng.slug, container=name, status=c.status, network=hc.get("NetworkMode"), exegol_ip=ip,
                       workspace=ws, way_out=way_out(eng, c.attrs, eng_dir),
                       memory=(eng.pod.memory if held == want else f"{held / 2**30:g}g") if held else None,
                       memory_due=None if held == want else eng.pod.memory or "no limit")
        if behind(c.attrs, eng.slug):
            info.network, info.ports = next(iter(nets)), [f"{pod}/{proto}->{host}" for host, pod, proto in spread(eng.pod.ports)]
            info.desktop_url = desktop_url(c.attrs["Config"].get("Env") or ()) if eng.pod.desktop else None
        else:
            info.ports = [f"{k}->{v[0]['HostPort']}" for k, v in (hc.get("PortBindings") or {}).items() if v]
            info.desktop_url = self.desktop_url_from(labels)
        return info

    def side_of(self, eng: Engagement, workspace: str | None) -> str | None:
        """The state of the engagement's side container, None for a kind of work that has none."""
        return side_state(self.client, eng.slug, workspace) if stands(load_work(eng.work).contact) else None

    # ---------------------------------------------------------------- helpers

    @staticmethod
    def _wait_ready(container, timeout: int) -> None:
        t0 = time.time()
        while time.time() - t0 < timeout:
            logs = container.logs(tail=5).decode(errors="replace")
            if "READY" in logs:
                return
            container.reload()
            if container.status != "running":
                raise PodError(f"{container.name} exited during setup: {container.logs(tail=20).decode(errors='replace')[-800:]}")
            time.sleep(2)
        raise PodError(f"{container.name} did not print READY within {timeout}s")
