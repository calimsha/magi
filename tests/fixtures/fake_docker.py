"""Stand-ins for the docker client and the containers it serves.

`FakeDocker` is a whole daemon for the pod's lifecycle: containers, networks and images, asked through the client or
the docker command, every act appended to `log`. `Client`, `stack` and `Unreachable` serve code that only looks a
container up by name. A container is a `FakeContainer`; `HostRunner` works on this host's files, `MemoryRunner` on a
file map, `ProcessRunner` and `MagiCore` list a process table.

A removed container raises NotFound through any object still holding it, as a stale id does. Calls by container name
go through `ByName`, so they reach the same stand-ins; an `ExecApi` models docker's exec API. `HostRunner` and
`LocalDockerApi` run real processes and refuse to be built outside `scripts/sandbox.sh`."""
from __future__ import annotations

import contextlib
import hashlib
import io
import ipaddress
import itertools
import os
import secrets
import socket as sk
import subprocess
import tarfile
import threading
from collections import namedtuple
from collections.abc import Callable, Mapping
from typing import Any, cast

from docker.errors import APIError, NotFound
from fixtures.sandbox import require

import docker
from magi.engagement.browsers import RESOLVERS_FILE

ExecResult = namedtuple("ExecResult", "exit_code output")     # docker's own: unpacks as (code, output) too


_STARTS = itertools.count(1)
Member = tuple[str, bytes, int, int, int, bytes | None]       # an archive member: (name, type, mode, uid, gid, content)


def unpack(data: bytes, into: str | None = None) -> list[Member]:
    """The members of the tar archive `data`; with `into` also extracted there as docker's archive PUT is
    (`filter="data"`: no absolute name, no link out)."""
    with tarfile.open(fileobj=io.BytesIO(data)) as tf:
        members = [(m.name, m.type, m.mode, m.uid, m.gid, f.read() if (f := tf.extractfile(m)) else None)
                   for m in tf.getmembers()]
        if into is not None:
            tf.extractall(into, filter="data")
    return members


class FakeContainer:
    """A container docker has by name; built without a client it has one of its own. Its `exec_run` knows only the
    shell-environment read and answers anything else with nothing, exit 0."""

    def __init__(self, dk: FakeDocker | None = None, name: str = "container", status: str = "exited",
                 env: list[str] | None = None, zsh_path: str = "/usr/bin"):
        self.dk, self.name, self.status, self.id = dk if dk is not None else FakeDocker(), name, status, secrets.token_hex(6)
        self.zsh_path = zsh_path
        self.removed = False
        self.attrs: dict[str, Any] = {"Config": {"Env": list(env or []), "Labels": {}}, "NetworkSettings": {"Networks": {}},
                                      "HostConfig": {}, "Mounts": [], "State": {}}
        if status == "running":
            self._begins()

    def _begins(self) -> None:
        """Each start has a time of its own, as docker stamps it."""
        self.attrs.setdefault("State", {}).update(StartedAt=f"2026-01-01T00:00:00.{next(_STARTS):09d}Z", Running=True)

    def _alive(self) -> None:
        if self.removed:
            raise NotFound(f"No such container: {self.id}")

    def start(self) -> None:
        self._alive()
        self.dk.log.append(("start", self.name))
        self.status = "running"
        self._begins()

    def stop(self, timeout: int | None = 10) -> None:
        self._alive()
        self.dk.log.append(("stop", self.name))
        self.status = "exited"
        self.attrs["State"]["Running"] = False

    def restart(self, timeout: int | None = 10) -> None:
        self._alive()
        self.dk.log.append(("restart", self.name))
        self._begins()

    def reload(self) -> None:
        self._alive()

    def remove(self, force: bool = False) -> None:
        self._alive()
        self.dk.log.append(("remove", self.name))
        self.removed = True
        self.dk.by_name.pop(self.name, None)

    def top(self, ps_args: str | None = None) -> dict[str, Any]:
        raise NotImplementedError(f"{type(self).__name__} lists no process table")

    def _top(self, ps_args: str | None, table: dict[str, Any]) -> dict[str, Any]:
        self._alive()
        self.dk.log.append(("top", self.name, ps_args))
        return table

    def exec_run(self, cmd, demux: bool = False, user: str | None = "", workdir: str | None = None) -> ExecResult:
        self._alive()
        self.dk.log.append(("exec", self.name, list(cmd)))
        out = f"\0__MAGI_ENV__\0PATH={self.zsh_path}\0".encode() if cmd[0] == "zsh" else b""
        return ExecResult(0, (out, b"") if demux else out)

    def put_archive(self, path: str, data: bytes) -> bool:
        self._alive()
        self.dk.log.append(("put_archive", self.name, path))
        return self._take(path, data)

    def _take(self, path: str, data: bytes) -> bool:
        return True


class Bound(FakeContainer):
    """A container over directories of this host (`mounts`: its place in the container → the host's and whether it is
    writable). A mount that is a link is followed once, when the container is made, as docker does."""

    def __init__(self, dk: FakeDocker, name: str, mounts: Mapping[str, tuple[str, bool]], status: str = "created"):
        super().__init__(dk, name, status)
        self.bound = {at: os.path.realpath(host) for at, (host, _rw) in mounts.items()}
        self.attrs["Mounts"] = [{"Type": "bind", "Source": host, "Destination": at, "RW": rw} for at, (host, rw) in mounts.items()]

    def exec_run(self, cmd, demux: bool = False, user: str | None = "", workdir: str | None = None) -> ExecResult:
        ran = super().exec_run(cmd, demux, user, workdir)
        script = cmd[2] if list(cmd[:2]) == ["sh", "-c"] else ""
        if script.startswith("stat -c '%d %i' "):
            st = os.stat(self.bound[script.split()[-1]])
            return ExecResult(0, f"{st.st_dev} {st.st_ino}\n".encode())
        if script.startswith("mkdir -p "):
            for path in script.partition(" && ")[0].split()[2:]:
                at = next(at for at in self.bound if path.startswith(at + "/"))
                os.makedirs(self.bound[at] + path.removeprefix(at), exist_ok=True)
        return ran


class HostRunner(FakeContainer):
    """A runner whose filesystem is this host's. As docker does, it refuses an exec while not running (409) and a PUT
    into no directory (404). `hold` cleared stalls every exec."""

    def __init__(self, dk: FakeDocker, name: str, status: str = "running"):
        require("HostRunner")
        super().__init__(dk, name, status, [], "/usr/bin")
        self.hold = threading.Event()
        self.hold.set()
        self.archives: list[list[tuple[str, int, int, int]]] = []

    def exec_run(self, cmd, demux: bool = False, user: str | None = "", workdir: str | None = None) -> ExecResult:
        self._alive()
        self.dk.log.append(("exec", self.name, list(cmd)))
        if self.status != "running":
            raise APIError(f"409 Client Error: Conflict (container {self.id} is not running)")
        self.hold.wait()
        r = subprocess.run(list(cmd), cwd=workdir or "/", capture_output=True, check=False)
        return ExecResult(r.returncode, (r.stdout, r.stderr) if demux else r.stdout + r.stderr)

    def _take(self, path: str, data: bytes) -> bool:
        if not os.path.isdir(path):
            raise NotFound(f"Could not find the file {path} in container {self.name}")
        self.archives.append([(n, mode, uid, gid) for n, _kind, mode, uid, gid, _content in unpack(data, path)])
        return True


def top_table(procs: list[tuple[int, int, str]]) -> dict[str, Any]:
    """magi-core's `docker top -eo pid,etimes,args`: its own processes, then `procs`, each (host pid, seconds up,
    command line)."""
    loop = "sh -c while :; do magi gateway keep; sleep 2; done"
    rows = [(4100, 3000, f"/sbin/docker-init -- {loop}"), (4101, 3000, loop),
            (4102, 3000, "/magi/.venv/bin/python /usr/local/bin/magi gateway keep"), *procs]
    return {"Titles": ["PID", "ELAPSED", "COMMAND"], "Processes": [[str(p), str(a), c] for p, a, c in rows]}


class MagiCore(FakeContainer):
    """magi-core as `docker top` reads it; `procs` are the processes beside its own (`top_table`)."""

    def __init__(self, dk: FakeDocker, procs: list[tuple[int, int, str]], status: str = "running"):
        super().__init__(dk, "magi-core", status, [], "/usr/bin")
        self.procs = list(procs)

    def top(self, ps_args: str | None = None) -> dict[str, Any]:
        return self._top(ps_args, top_table(self.procs))


LINGERING_RUN = (1973007, 2211, "/magi/.venv/bin/python /usr/local/bin/magi run -d /magi/engagements/labs/box1")


class ExecApi:
    """docker's exec API of one container. What an exec does when started is the subclass's."""

    def __init__(self) -> None:
        self.execs: dict[str, tuple[list[str], dict[str, Any]]] = {}

    def exec_create(self, container: str, cmd, **kw) -> dict[str, str]:
        eid = secrets.token_hex(32)
        self.execs[eid] = (list(cmd), kw)
        return {"Id": eid}


class ExecRun(ExecApi):
    """The exec API over a container that models only `exec_run`: an exec runs when started and its inspect reads
    done."""

    def __init__(self, container: Any) -> None:
        super().__init__()
        self.container = container
        self.codes: dict[str, int | None] = {}

    def exec_create(self, container: str, cmd, **kw) -> dict[str, str]:
        return super().exec_create(container, cmd, **{k: kw[k] for k in ("user", "workdir") if kw.get(k)})

    def exec_start(self, eid: str, **kw) -> Any:
        demux = kw.pop("demux", False)
        assert not kw, f"{kw}: only a container that models docker's exec API attaches or detaches an exec"
        cmd, named = self.execs[eid]
        self.codes[eid], out = self.container.exec_run(cmd, demux=demux, **named)
        return out

    def exec_inspect(self, eid: str) -> dict[str, Any]:
        return {"Running": False, "ExitCode": self.codes[eid], "ContainerID": getattr(self.container, "id", None)}


def _echo(peer: sk.socket) -> None:
    with contextlib.suppress(OSError):
        for chunk in iter(lambda: peer.recv(4096), b""):
            peer.sendall(chunk)
    peer.close()


class EchoPod(ExecApi):
    """A container in memory whose attached shell echoes what it is typed. `test` exits 1, so the web's terminal finds
    no spawn script; every other command exits 0."""
    id = "0123456789ab"

    def __init__(self) -> None:
        super().__init__()
        self.shells: list[str] = []

    def exec_start(self, eid: str, tty=False, socket=False, demux=False) -> Any:
        if not socket:
            return b""
        ours, theirs = sk.socketpair()
        self.shells.append(eid)
        threading.Thread(target=_echo, args=(theirs,), daemon=True).start()
        return ours

    def exec_inspect(self, eid: str) -> dict[str, Any]:
        cmd, _kw = self.execs[eid]
        return {"Running": eid in self.shells, "ExitCode": 1 if cmd[0] == "test" else 0}


class LocalDockerApi(ExecApi):
    """The exec API with real processes, the pod's /tmp at `tmp` and its nameservers' file there. An attached exec's output
    is framed like docker's multiplexed stream, all of it as stdout."""

    def __init__(self, tmp: str):
        require("LocalDockerApi")
        super().__init__()
        self.tmp = tmp
        self.cmds: dict[str, list[str]] = {}
        self.procs: dict[str, Any] = {}

    def exec_create(self, container: str, cmd, **kw) -> dict[str, str]:
        made = super().exec_create(container, cmd, **kw)
        self.cmds[made["Id"]] = [a.replace("/tmp/", self.tmp + "/").replace(RESOLVERS_FILE, self.tmp + RESOLVERS_FILE.removeprefix("/etc"))
                                 for a in cmd]
        return made

    def exec_start(self, eid: str, socket=False, demux=False) -> Any:
        if demux:
            self.procs[eid] = p = subprocess.Popen(self.cmds[eid], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                                   stderr=subprocess.PIPE)
            return p.communicate()
        ours, theirs = sk.socketpair()
        p = subprocess.Popen(self.cmds[eid], stdin=theirs.fileno(), stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        self.procs[eid] = p

        def pump():
            assert p.stdout is not None
            fd = p.stdout.fileno()
            for chunk in iter(lambda: os.read(fd, 4096), b""):
                theirs.sendall(b"\x01\0\0\0" + len(chunk).to_bytes(4, "big") + chunk)
            p.wait()
            p.stdout.close()
            theirs.close()
        threading.Thread(target=pump, daemon=True).start()
        return ours

    def exec_inspect(self, eid: str) -> dict[str, Any]:
        return {"ExitCode": self.procs[eid].wait()}


class ByName:
    """docker's low-level `client.api` for calls by container name, each sent to the stand-in `get` serves; an id is
    no name here. A container that does not model the exec API gets an `ExecRun`."""

    def __init__(self, get: Callable[[str], Any]):
        self._get = get
        self._execs: dict[str, Any] = {}            # exec id → the exec API that made it

    def exec_create(self, container: str, cmd, **kw) -> dict[str, str]:
        c = self._get(container)
        api = c if hasattr(c, "exec_create") else ExecRun(c)
        made = api.exec_create(container, cmd, **kw)
        self._execs[made["Id"]] = api
        return made

    def exec_start(self, exec_id: str, **kw) -> Any:
        return self._execs[exec_id].exec_start(exec_id, **kw)

    def exec_inspect(self, exec_id: str) -> dict[str, Any]:
        return self._execs[exec_id].exec_inspect(exec_id)

    def top(self, container: str, ps_args: str | None = None) -> Any:
        return self._get(container).top(ps_args=ps_args)

    def put_archive(self, container: str, path: str, data: bytes) -> bool:
        return self._get(container).put_archive(path, data)

    def logs(self, container: str, **kw) -> Any:
        return self._get(container).logs(**kw)

    def start(self, container: str) -> None:
        self._get(container).start()

    def stop(self, container: str, timeout: int | None = None) -> None:
        self._get(container).stop(timeout=timeout)

    def restart(self, container: str, timeout: int | None = None) -> None:
        self._get(container).restart(timeout=timeout)


class _Containers:
    def __init__(self, dk: FakeDocker):
        self.dk = dk

    def get(self, name: str) -> FakeContainer:
        if name not in self.dk.by_name:
            raise NotFound(f"No such container: {name}")
        return self.dk.by_name[name]


class FakeNetwork:
    """A docker network; its inspect reads who is on it from the containers' own."""

    def __init__(self, dk: FakeDocker, name: str, attrs: dict[str, Any]):
        self.dk, self.name, self.id, self._attrs = dk, name, secrets.token_hex(32), attrs

    @property
    def attrs(self) -> dict[str, Any]:
        on = {c.id: {} for c in self.dk.by_name.values() if self.name in c.attrs["NetworkSettings"]["Networks"]}
        return {"Name": self.name, **self._attrs, "Containers": on}


class _Networks:
    def __init__(self):
        self.by_name: dict[str, FakeNetwork] = {}

    def list(self) -> list[FakeNetwork]:
        return list(self.by_name.values())

    def get(self, ref: str) -> FakeNetwork:
        for n in self.by_name.values():
            if ref in (n.name, n.id):
                return n
        raise NotFound(f"network {ref} not found")


class _Images:
    def __init__(self):
        self.tags: set[str] = set()

    def get(self, tag: str) -> str:
        if tag not in self.tags:
            raise NotFound(f"No such image: {tag}")
        return tag


def options(argv: list[str], flag: str) -> list[str]:
    """The values `flag` has in the command line `argv`, in order."""
    return [argv[i + 1] for i, a in enumerate(argv) if a == flag]


class FakeDocker:
    """The docker daemon of a test, asked through a client's attributes or through the docker command (`cli`)."""

    def __init__(self):
        self.log: list[tuple] = []
        self.by_name: dict[str, FakeContainer] = {}
        self.networks, self.images = _Networks(), _Images()
        self.containers = _Containers(self)
        self.api = ByName(self.containers.get)

    def close(self) -> None:
        """A client's `close`: nothing to release."""

    def network(self, name: str, subnet: str, *, internal: bool = False, driver: str = "bridge", options: dict[str, str] | None = None,
                labels: dict[str, str] | None = None) -> FakeNetwork:
        """A network docker has; its gateway is the subnet's first address."""
        pool = {"Subnet": subnet, "Gateway": str(ipaddress.ip_network(subnet)[1])}
        n = self.networks.by_name[name] = FakeNetwork(self, name, {
            "Driver": driver, "Internal": internal, "Options": options or {}, "Labels": labels or {}, "IPAM": {"Config": [pool]}})
        return n

    def cli(self, cmd: list[str]) -> subprocess.CompletedProcess[str]:
        """Carries out the docker command `cmd`: one that names what docker lacks exits 1, and a subcommand outside a
        pod's life fails the test."""
        self.log.append(tuple(cmd))
        try:
            self._carry_out(cmd[1:])
        except NotFound as e:
            return subprocess.CompletedProcess(cmd, 1, "", str(e))
        return subprocess.CompletedProcess(cmd, 0, "", "")

    def _carry_out(self, argv: list[str]) -> None:
        match argv:
            case ["network", "create", *rest]:
                self.network(rest[-1], *(options(rest, "--subnet") or ["172.31.0.0/16"]), internal="--internal" in rest,
                             driver=(options(rest, "-d") or ["bridge"])[0], options=dict(o.split("=", 1) for o in options(rest, "-o")))
            case ["network", "connect", "--ip", ip, net, name]:
                self.networks.get(net)
                on = self.containers.get(name).attrs["NetworkSettings"]
                on["Networks"] = {**on["Networks"], net: {"IPAddress": ip}}
            case ["network", "disconnect", net, name]:
                on = self.containers.get(name).attrs["NetworkSettings"]
                on["Networks"] = {n: at for n, at in on["Networks"].items() if n != net}
            case ["network", "rm", net]:
                del self.networks.by_name[self.networks.get(net).name]
            case ["build", "-t", tag, _context]:
                self.images.tags.add(tag)
            case ["create", *rest]:
                name, binds = options(rest, "--name")[0], [v.split(":") for v in options(rest, "-v")]
                c = self.by_name[name] = Bound(self, name, {at: (src, rw != ["ro"]) for src, at, *rw in binds})
                c.attrs["Config"]["Image"] = self.images.get(rest[-2] if "--entrypoint" in rest else rest[-1])
                c.attrs["HostConfig"] = {
                    "NetworkMode": options(rest, "--network")[0], "CapDrop": options(rest, "--cap-drop"),
                    "CapAdd": options(rest, "--cap-add"), "SecurityOpt": options(rest, "--security-opt"),
                    "Devices": options(rest, "--device"), "PidsLimit": int((options(rest, "--pids-limit") or ["0"])[0])}
                c.attrs["Config"]["Labels"] = dict(v.split("=", 1) for k, v in itertools.pairwise(rest) if k == "--label")
                c.attrs["NetworkSettings"]["Networks"][options(rest, "--network")[0]] = {}
            case ["start", name]:
                self.containers.get(name).start()
            case ["update", "--memory", most, "--memory-swap", with_swap, name]:
                held = self.containers.get(name).attrs["HostConfig"]
                held.update({k: int(v) for k, v in (("Memory", most), ("MemorySwap", with_swap)) if int(v)})    # 0: no change
            case ["rm", "-f", name]:
                self.containers.get(name).remove(force=True)
            case ["run", "--rm", "--network", on, *_rest]:
                self.containers.get(on.removeprefix("container:"))
            case _:
                raise AssertionError(f"no docker command a pod's life asks for: {argv}")

    def add(self, name: str, status: str = "exited", env: list[str] | None = None, zsh_path: str = "/usr/bin") -> FakeContainer:
        c = FakeContainer(self, name, status, list(env or []), zsh_path)
        self.by_name[name] = c
        return c

    def runner(self, name: str = "magi-runner-pi", status: str = "running") -> HostRunner:
        c = HostRunner(self, name, status)
        self.by_name[name] = c
        return c

    def core(self, *procs: tuple[int, int, str], status: str = "running") -> MagiCore:
        c = MagiCore(self, list(procs), status)
        self.by_name[c.name] = c
        return c


class Client:
    """A docker client for code that only looks containers up: `served` maps each name to its container, or is a
    function of the name."""

    def __init__(self, served: Mapping[str, Any] | Callable[[str], Any], *, api: Any = None):
        self.containers = self
        self._served = served
        self.api = ByName(self.get) if api is None else api

    def close(self) -> None:
        """A client's `close`: nothing to release."""

    def get(self, name: str) -> Any:
        if callable(self._served):
            return self._served(name)
        if name not in self._served:
            raise NotFound(f"No such container: {name}")
        return self._served[name]


def stack(runner: Any, core: Any = None) -> Client:
    """Every container name is `runner`, except magi-core: absent unless `core` is given."""
    def served(name: str) -> Any:
        if name != "magi-core":
            return runner
        if core is None:
            raise NotFound("No such container: magi-core")
        return core
    return Client(served)


class Unreachable:
    """A docker client whose every call raises `exc`: the daemon or its proxy is down."""

    def __init__(self, exc: Exception | None = None):
        self._exc = exc or RuntimeError("docker: connection refused")

    def close(self) -> None:
        """Closing works even with the daemon down."""

    def __getattr__(self, name: str) -> Any:
        if name.startswith("__"):
            raise AttributeError(name)
        raise self._exc


class MemoryRunner(FakeContainer):
    """A runner over a file map. `answer(argv, user)` is asked first; where it gives None, `cat`, `ls -A` and the update
    record's locked swap (`health._SWAP`) work on `files`, and anything else exits 0. `take` false refuses a PUT."""

    def __init__(self, answer: Callable[[list[str], str | None], tuple[int, bytes] | None] | None = None, *,
                 files: Mapping[str, bytes] | None = None, status: str = "running", take: bool = True):
        super().__init__(None, "runner", status, [], "/usr/bin")
        self.answer, self.take = answer, take
        self.files: dict[str, bytes] = dict(files or {})
        self.execs: list[tuple[list[str], str | None]] = []
        self.puts: list[tuple[str, list[tuple[str, bytes, int, int, int, bytes | None]]]] = []

    def _take(self, path: str, data: bytes) -> bool:
        members = unpack(data)
        self.puts.append((path, members))
        for name, kind, _mode, _uid, _gid, content in members:
            if kind == tarfile.REGTYPE and content is not None:
                self.files[f"{path.rstrip('/')}/{name}"] = content
        return self.take

    def exec_run(self, cmd, demux: bool = False, user: str | None = None, workdir: str | None = None) -> ExecResult:
        argv = list(cmd)
        self.execs.append((argv, user))
        answered = self.answer(argv, user) if self.answer else None
        if answered is None and argv[0] == "cat" and len(argv) == 2:
            answered = (0, self.files[argv[1]]) if argv[1] in self.files else (1, b"cat: nothing there")
        if answered is None and argv[:2] == ["ls", "-A"]:
            under = argv[2].rstrip("/") + "/"
            held = {f.removeprefix(under).split("/")[0] for f in self.files if f.startswith(under)}
            answered = (0, "\n".join(sorted(held)).encode()) if held or under == "/" else (2, b"ls: nothing there")
        if answered is None and argv[0] == "flock" and argv[2:4] == ["sh", "-c"] and len(argv) == 9:
            path, seen, new = argv[6:9]
            held = self.files.get(path)
            if seen == ("absent" if held is None else hashlib.sha256(held).hexdigest()):
                self.files[path] = self.files.pop(new)
                answered = (0, b"")
            else:
                self.files.pop(new, None)
                answered = (75, b"")
        code, out = answered if answered is not None else (0, b"")
        return ExecResult(code, (out, b"") if demux else out)


PI_SESSION = [["205", "50", "pi --mode rpc -ne"], ["206", "205", "node mcp-server"]]    # a pi session's process and its child


class ProcessRunner(FakeContainer):
    """A runner's process table as `docker top` lists it: docker-init (host pid 100), `sleep infinity`, then `execd`,
    rows of [pid, ppid, command]."""

    def __init__(self, execd=(), status="running"):
        super().__init__(None, "runner", status, [], "/usr/bin")
        self.attrs = {"State": {"Pid": 100}}
        self.procs = [["100", "90", "/sbin/docker-init -- sleep infinity"], ["101", "100", "sleep infinity"], *execd]

    @property
    def calls(self) -> list[str]:
        return [e[0] for e in self.dk.log if e[0] in ("restart", "stop", "start")]

    def top(self, ps_args=None):
        return self._top(ps_args, {"Titles": ["PID", "PPID", "COMMAND"], "Processes": self.procs})


def docker_from_env(monkeypatch, client: Any) -> Any:
    """`docker.from_env()` answers `client`."""
    monkeypatch.setattr(docker, "from_env", lambda *_a, **_k: client)
    return client


def no_client() -> Any:
    """A docker client the code under test must not reach: any call on it raises AttributeError."""
    return cast(Any, object())
