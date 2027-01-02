"""The host agent: a small HTTP service on the host for what the containers cannot do themselves, and its client.

It runs only commands it composes itself from names it has checked, as argument lists. A pod must never reach it, not
even one on the host's network, which shares the host's addresses. So TCP is bound on the gateway of the stack's network
alone, where a source that is not allowed is refused before its token is read, and callers on the host use a unix
socket, which a pod cannot open because it has a filesystem of its own.

`docs/architecture/host-agent.md` tells the endpoints, the tokens, who may call and what an install does."""
from __future__ import annotations

import asyncio
import contextlib
import errno
import ipaddress
import json
import logging
import math
import os
import re
import secrets
import signal
import socket
import stat
import subprocess
import threading
import time
import uuid
from collections.abc import Callable, Iterator, Sequence
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Literal

import httpx
from docker.errors import NotFound
from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict
from starlette.types import ASGIApp, Receive, Scope, Send

from magi.commands import audit as AU
from magi.config.exegol import my_resources, wrapper_bin
from magi.config.paths import magi_argv, repo_root
from magi.engagement.layout import NotAnEngagement, eng_ref, from_path
from magi.engagement.models import Engagement, pod_container
from magi.exec.dockerapi import EnvClient, bridge, by_name
from magi.fileio import PRIVATE_FILE, private_dir
from magi.pods import provisioning as PV
from magi.pods import requirements as RQ
from magi.runtime import maintenance as M
from magi.runtime.updates import sync_arg_pins
from magi.throttle import FailureThrottle

REPO = repo_root()
PORT = 8790
MAGI_NETWORK = "magi_magi"           # compose project `magi`, network `magi`: the network magi-web reaches the host on
MAGI_WEB_CONTAINER = "magi-web"      # its address reaches every endpoint, unless MAGI_AGENT_ALLOW names other sources
MAGI_CORE_CONTAINER = "magi-core"    # where web-started runs live: answered on INSTALL_ONLY alone, whatever its token
INSTALL_TOKEN_ENV = "MAGI_AGENT_INSTALL_TOKEN"   # magi-core's token, which reaches INSTALL_ONLY alone
INSTALL_ONLY = frozenset({"/pod/install"})       # what magi-core's address and the install token reach
INSTALL_ONLY_TEXT = f"this caller reaches {', '.join(sorted(INSTALL_ONLY))} only"   # the 403 they get elsewhere
WATCH_SECONDS = 10.0                 # how often the bind set and source allowlist follow that network (it can be recreated)
SOCKET = Path(".magi") / "agent.sock"   # under the repo: the host-side listener, never to be mounted into a container
Network = ipaddress.IPv4Network | ipaddress.IPv6Network
Grant = Literal["agent", "install"]  # what a source or a token reaches: every endpoint, or INSTALL_ONLY
LOOPBACK_NETS: tuple[Network, ...] = (ipaddress.ip_network("127.0.0.0/8"), ipaddress.ip_network("::1/128"))
INSTALL_WAIT = 2 * PV.INSTALL_TIMEOUT + 4 * PV.INSTALL_KILL_GRACE   # the client's wait: the lock, then the install
CALL_TIMEOUT = 15.0                  # seconds the client waits to connect and then for each part of an answer (a job start, a read)
COMPOSE_PS_TIMEOUT = 10.0            # seconds `docker compose ps` may take: less than CALL_TIMEOUT
VERSION_TIMEOUT = 10.0               # seconds each version command of `GET /health` may take, all at once: less than CALL_TIMEOUT
POD_INSTALL_TIMEOUT = 600.0          # seconds one pod install (apt-get update, then apt-get install) may run
PROJECT_INSTALL_TIMEOUT = 1200.0     # seconds one project venv install (the venv, then pip install) may run
APT_LIST = Path("setup") / "apt" / "packages.list"   # under My-Resources: what Exegol's apt installs in a new pod
APT_LIST_MAX = 1 << 20               # characters of that list read before queueing more: a bigger one is refused

log = logging.getLogger("magi.agent")


class Job:
    def __init__(self, cmd: list[str], cwd: Path, stdin: str | None = None):
        self.id = uuid.uuid4().hex[:8]
        self.cmd, self.cwd, self.stdin = cmd, cwd, stdin
        self.started = time.time()
        self.ended: float | None = None
        self.code: int | None = None
        self.output = ""
        self._t = threading.Thread(target=self._run, daemon=True)
        self._t.start()

    def _run(self) -> None:
        try:
            p = subprocess.run(self.cmd, cwd=self.cwd, input=self.stdin, capture_output=True, text=True, timeout=3600, check=False)
            self.output, self.code = (p.stdout + p.stderr)[-20000:], p.returncode
        except Exception as e:  # noqa: BLE001
            self.output, self.code = f"{type(e).__name__}: {e}", 1
        self.ended = time.time()

    def view(self) -> dict[str, Any]:
        return {"id": self.id, "cmd": " ".join(self.cmd), "running": self.code is None, "code": self.code,
                "started": self.started, "ended": self.ended, "output": self.output[-6000:]}


class PodReq(BaseModel):
    dir: str
    reason: str = ""                  # /pod/remove: a forced removal's (`magi pod remove!`, past a live run)


class PodInstallReq(BaseModel):
    """Exactly one form: `packages`, Debian names; `tool`, the id of an `apt` entry of the manifest; or `project`, a
    requirement file of the audited checkout, with the PyPI `requirements` read from it."""
    model_config = ConfigDict(extra="forbid")
    dir: str                          # an engagement directory, as /pod/up takes it
    packages: list[str] | None = None
    tool: str | None = None
    project: str | None = None
    requirements: list[str] | None = None

    def plan(self) -> tuple[list[str] | RQ.ProjectVenv, str | None]:
        """What to install, and why nothing is (None: it installs)."""
        if self.project is None and self.requirements is None:
            return PV.apt_names(self.packages, self.tool)
        if self.project is None or self.requirements is None or self.packages is not None or self.tool is not None:
            return [], "name one form: packages, an apt entry of the tool manifest, or a project with its requirements"
        venv, why = RQ.project_venv(self.project, self.requirements)
        return (venv, None) if venv is not None else ([], why)


JOBS_SHOWN = 30                      # /jobs lists the newest jobs; running ones are kept until they end


class ComposeReq(BaseModel):
    action: str                       # build | up | restart | pull | down
    services: list[str] = []
    force: bool = False               # run a `maintenance.COMPOSE_STOPS_RUNS` action even while coordinators are live


class ToolReq(BaseModel):
    model_config = ConfigDict(extra="forbid")
    tool: str                         # an id of content/tools.yaml, nothing else


def engagement_dir(raw: str, root: Path) -> Path:
    """The engagement directory `raw` names under `root`, resolved. The rule is applied to the resolved path, so a link
    out of `root` is refused."""
    if not raw or "\x00" in raw or not Path(raw).is_absolute():
        raise HTTPException(400, "dir must be an absolute engagement directory path")
    try:
        return from_path(root, raw)
    except NotAnEngagement as e:
        if e.reason == "outside":
            raise HTTPException(403, f"{raw} is not an engagement directory under {root}") from None
        raise HTTPException(404, f"no engagement at {raw}") from None


def pod_engagement(raw: str, root: Path) -> tuple[Path, Engagement]:
    """`engagement_dir` and its engagement, refused when a setting of its pod would let the pod reach the host."""
    d = engagement_dir(raw, root)
    from magi.engagement.loader import EngagementError, load_engagement
    from magi.pods.hostsafe import refusal_text
    try:
        eng = load_engagement(d)
    except EngagementError as e:
        raise HTTPException(400, f"engagement.yaml: {e}") from None
    if why := refusal_text(eng.pod, d):
        raise HTTPException(400, why)
    return d, eng


def pod_apt(container: str, *apt: str) -> list[str]:
    """The Docker command that runs `apt-get <apt>` in pod `container` over Debian's source alone: a gateway refuses the
    image's others, and apt fails whole for one. `timeout` bounds it inside the pod as well, since ending `docker exec`
    leaves what it started running there."""
    return ["docker", "exec", "--env", "DEBIAN_FRONTEND=noninteractive", container, "timeout", "--kill-after",
            f"{PV.INSTALL_KILL_GRACE:.0f}", f"{POD_INSTALL_TIMEOUT:.0f}", "apt-get",
            "-o", "Dir::Etc::sourcelist=/etc/apt/sources.list.d/debian.sources", "-o", "Dir::Etc::sourceparts=-", *apt]


def pod_python(container: str, argv: Sequence[str]) -> list[str]:
    """The Docker command that runs `argv` in pod `container`, bounded inside the pod as `pod_apt` is. pip reads no
    configuration file of the pod."""
    return ["docker", "exec", "--env", "PIP_CONFIG_FILE=/dev/null", "--workdir", "/", container, "timeout",
            "--kill-after", f"{PV.INSTALL_KILL_GRACE:.0f}", f"{PROJECT_INSTALL_TIMEOUT:.0f}", *argv]


def queue_packages(mine: Path, packages: Sequence[str]) -> str:
    """Add `packages` to the list a new pod installs at its first start; '' once they are queued, else why not."""
    # A container that mounts My-Resources writable writes below `mine` as root, so no link there is followed: each part
    # is opened from its parent's descriptor.
    try:
        fd = os.open(mine, os.O_RDONLY | os.O_DIRECTORY)
    except OSError as e:
        return f"My-Resources {mine}: {e.strerror or e}"
    part = ""
    try:
        for part in APT_LIST.parts[:-1]:
            with contextlib.suppress(FileExistsError):
                os.mkdir(part, 0o755, dir_fd=fd)
            sub = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = sub
        part = APT_LIST.name
        f = _open_regular(fd, part)
    except OSError as e:
        return f"{part} in My-Resources: {e.strerror or e} (a link or a device there is never opened)"
    finally:
        os.close(fd)
    with os.fdopen(f, "r+", encoding="utf-8", errors="replace") as fh:
        text = fh.read(APT_LIST_MAX + 1)
        if len(text) > APT_LIST_MAX:
            return f"{APT_LIST} in My-Resources is over {APT_LIST_MAX} characters"
        listed = {ln.strip() for ln in text.splitlines()}
        if new := [p for p in packages if p not in listed]:
            fh.write(("\n" if text and not text.endswith("\n") else "") + "".join(f"{p}\n" for p in new))
    return ""


def _open_regular(fd: int, name: str) -> int:
    """`name` in directory `fd` opened to read and append, created when absent. An existing one is looked at first
    (O_PATH) and opened only when it is a regular file, since opening a device can act."""
    with contextlib.suppress(FileExistsError):
        return os.open(name, os.O_RDWR | os.O_APPEND | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644, dir_fd=fd)
    seen = os.open(name, os.O_PATH | os.O_NOFOLLOW, dir_fd=fd)
    try:
        if not stat.S_ISREG(os.fstat(seen).st_mode):
            raise OSError(errno.EINVAL, "not a regular file")
        return os.open(f"/proc/self/fd/{seen}", os.O_RDWR | os.O_APPEND)
    finally:
        os.close(seen)


def compose_services(repo: Path) -> list[dict[str, str]]:
    """The compose project's containers, stopped ones included: [{service, name, status, image}]. RuntimeError with
    compose's output when it fails."""
    p = subprocess.run(["docker", "compose", "ps", "--all", "--format", "json"], cwd=repo, stdin=subprocess.DEVNULL,
                       capture_output=True, text=True, timeout=COMPOSE_PS_TIMEOUT, check=False)
    if p.returncode != 0:
        raise RuntimeError(f"exit {p.returncode}: {(p.stderr or p.stdout).strip()[-300:]}")
    out = p.stdout.strip()   # one JSON object per line, or one JSON array (compose before 2.21)
    rows = json.loads(out) if out.startswith("[") else [json.loads(line) for line in out.splitlines() if line.strip()]
    return [{"service": str(r.get("Service") or "?"), "name": str(r.get("Name") or "?"),
             "status": str(r.get("State") or "?"), "image": str(r.get("Image") or "?")}
            for r in rows if isinstance(r, dict)]


class SourceGate:
    """The front of the TCP listeners: a source that `grant` refuses gets its 403 before a token is read or a failure
    counted. The unix socket has no such front, since its file mode is its gate."""

    def __init__(self, app: ASGIApp, grant: Callable[[str], Grant | None]):
        self.app, self.grant = app, grant

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "lifespan":
            source = (scope.get("client") or ("",))[0]
            grant = self.grant(source)
            if grant is None or (grant == "install" and scope.get("path") not in INSTALL_ONLY):
                why = "source not allowed" if grant is None else INSTALL_ONLY_TEXT
                log.warning("refused request from %s to %s (%s)", source or "?", scope.get("path"), why)
                await JSONResponse({"detail": why}, status_code=403)(scope, receive, send)
                return
        await self.app(scope, receive, send)


def create_app(*, token: str, install_token: str | None = None, repo: Path = REPO, engagements: Path | None = None,
               docker: Callable[[], Any] | None = None) -> FastAPI:
    """The agent's app: `token` reaches every endpoint, `install_token` INSTALL_ONLY alone. It checks no source itself,
    so on TCP it must be served behind `SourceGate`."""
    if install_token is not None and (not install_token or install_token == token):
        raise ValueError(f"{INSTALL_TOKEN_ENV} must be set apart from MAGI_AGENT_TOKEN: it reaches /pod/install only")
    clients = EnvClient()               # makes its client at first use, so none when `docker` is given

    @contextlib.asynccontextmanager
    async def lifespan(_app: FastAPI):
        try:
            yield
        finally:
            clients.close()
    app = FastAPI(title="MAGI host agent (magi agent)", docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)
    host = Host(repo, (engagements or repo / "engagements").resolve(), docker or clients)
    throttle = FailureThrottle()
    app.state.auth_throttle = throttle
    credential, auth = token_check(token, install_token, throttle)
    for routes in (health_routes, pod_routes, compose_routes, wrapper_routes, job_routes):
        routes(app, host, auth)
    install_routes(app, host, credential, auth)
    return app


class Host:
    """What the routes share: the checkout `repo` that jobs run in, the engagements `root` that the pod endpoints
    accept, and the jobs started."""

    def __init__(self, repo: Path, root: Path, docker: Callable[[], Any]):
        self.repo, self.root, self._docker = repo, root, docker
        self.exegol = wrapper_bin()
        self.jobs: dict[str, Job] = {}

    def docker_factory(self) -> Callable[[], Any]:
        return self._docker

    def spawn(self, cmd: list[str]) -> dict[str, Any]:
        j = Job(cmd, self.repo)
        jobs = self.jobs
        jobs[j.id] = j
        if len(jobs) > JOBS_SHOWN:                   # a finished job /jobs no longer lists is forgotten
            shown = set(sorted(jobs, key=lambda k: -jobs[k].started)[:JOBS_SHOWN])
            for k in [k for k, x in jobs.items() if x.code is not None and k not in shown]:
                del jobs[k]
        return j.view()

    def install_audit(self, request: Request, path: str, engagement: str | None = None) -> PV.Audit:
        """The writer of the audit line of one install request to `path`."""
        source = request.client.host if request.client else "unix socket"
        return AU.install_audit(self.root, method="POST", path=path, engagement=engagement, client=source,
                                ua="magi agent")


def token_check(token: str, install_token: str | None, throttle: FailureThrottle
                ) -> tuple[Callable[..., Grant], Callable[..., None]]:
    """The two dependencies a route takes one of: `credential` lets either token in and says what it reaches, `auth` the
    shared token only."""

    def credential(request: Request, x_magi_token: str | None = Header(default=None)) -> Grant:
        source = request.client.host if request.client else "unix socket"
        wait = throttle.retry_after(source)
        if wait:
            # refused before the token is compared: a right guess during the lock proves nothing
            raise HTTPException(429, f"too many failed attempts; retry in {math.ceil(wait)}s",
                                headers={"Retry-After": str(math.ceil(wait))})
        given = (x_magi_token or "").encode()
        grant: Grant | None = None
        if given and secrets.compare_digest(given, token.encode()):
            grant = "agent"
        elif given and install_token and secrets.compare_digest(given, install_token.encode()):
            grant = "install"
        if grant is None:
            n, lock = throttle.fail(source)
            log.warning("bad token from %s (failure %d, lock %.0fs)", source, n, lock)
            raise HTTPException(401, "bad token")
        throttle.ok(source)
        return grant

    def auth(grant: Grant = Depends(credential)) -> None:
        """For every endpoint outside INSTALL_ONLY."""
        if grant != "agent":
            raise HTTPException(403, INSTALL_ONLY_TEXT)

    return credential, auth


def health_routes(app: FastAPI, host: Host, auth: Callable[..., None]) -> None:
    """`GET /health`: the versions of the wrapper, Docker and compose, and how many jobs run."""

    @app.get("/health")
    def health(_: None = Depends(auth)) -> dict[str, Any]:
        def ver(cmd: list[str]) -> str | None:
            try:
                lines = subprocess.run(cmd, capture_output=True, text=True, timeout=VERSION_TIMEOUT,
                                       check=False).stdout.strip().splitlines()
                hit = next((ln for ln in lines if "version" in ln.lower()), lines[-1] if lines else "")
                return hit.replace("[*] ", "")[:80] or None
            except (OSError, subprocess.SubprocessError, ValueError) as e:
                log.debug("version probe %s failed: %s", cmd, e)
                return None
        asked = {"wrapper": [host.exegol, "version"], "docker": ["docker", "--version"], "compose": ["docker", "compose", "version"]}
        with ThreadPoolExecutor(len(asked)) as pool:
            versions = dict(zip(asked, pool.map(ver, asked.values())))
        return {"ok": True, "repo": str(host.repo), **versions,
                "jobs_running": sum(1 for j in host.jobs.values() if j.code is None)}


def pod_routes(app: FastAPI, host: Host, auth: Callable[..., None]) -> None:
    """`POST /pod/up` and `POST /pod/remove`: `magi pod` as a job."""

    @app.post("/pod/up")
    def pod_up(req: PodReq, _: None = Depends(auth)) -> dict[str, Any]:
        d, _eng = pod_engagement(req.dir, host.root)
        return host.spawn([*magi_argv(host.repo), "pod", "up", "-d", str(d)])

    @app.post("/pod/remove")
    def pod_remove(req: PodReq, _: None = Depends(auth)) -> dict[str, Any]:
        """With a reason, the forced removal, past a live run. The caller has asked the operator to confirm it."""
        # the pod's settings are not judged, so that a pod they would refuse can still be removed
        d = engagement_dir(req.dir, host.root)
        reason = req.reason.strip()          # one argument after `--`, so never an option
        tail = ["remove!", "-d", str(d), "--yes", "--", reason] if reason else ["remove", "-d", str(d), "--yes"]
        return host.spawn([*magi_argv(host.repo), "pod", *tail])


def compose_routes(app: FastAPI, host: Host, auth: Callable[..., None]) -> None:
    """`POST /compose`, a job that is refused while it would stop a live run unless forced, and `GET /compose/ps`."""

    @app.post("/compose")
    def compose(req: ComposeReq, _: None = Depends(auth)) -> dict[str, Any]:
        if req.action not in ("build", "up", "restart", "pull", "down"):
            raise HTTPException(400, req.action)
        bad = [s for s in req.services if not re.fullmatch(r"[a-z0-9][a-z0-9_.-]*", s)]
        if bad:
            # compose parses argv: a token starting with "-" would be a flag (-f other.yaml, --profile)
            raise HTTPException(400, f"service names only: {bad[:3]!r}")
        try:
            M.Stack(host.docker_factory(), host.root).check_compose(req.action, force=req.force)
        except M.Refused as e:
            raise HTTPException(409, e.advice(f"compose {req.action}", "pass force")) from None
        if req.action == "build":          # in-process: the agent runs in the repo dir; docker/ is host-side only
            try:
                sync_arg_pins(host.repo / "harness.yaml")
            except Exception as e:
                raise HTTPException(500, f"runner image pins would not match harness.yaml: {e}") from e
        return host.spawn(compose_command(req))

    @app.get("/compose/ps")
    def compose_ps(_: None = Depends(auth)) -> list[dict[str, str]]:
        try:
            return compose_services(host.repo)
        except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired) as e:
            raise HTTPException(502, f"docker compose ps: {str(e)[:300]}") from None


def compose_command(req: ComposeReq) -> list[str]:
    cmd = ["docker", "compose", req.action]
    if req.action == "up":
        cmd += ["-d"]
    if req.action == "build":
        cmd += ["--pull"]
    cmd += req.services
    return cmd


def wrapper_routes(app: FastAPI, host: Host, auth: Callable[..., None]) -> None:
    """`POST /wrapper/upgrade`, a job."""

    @app.post("/wrapper/upgrade")
    def wrapper_upgrade(_: None = Depends(auth)) -> dict[str, Any]:
        return host.spawn(["pipx", "upgrade", "exegol"])


def job_routes(app: FastAPI, host: Host, auth: Callable[..., None]) -> None:
    """`GET /jobs`: the newest JOBS_SHOWN jobs, newest first."""

    @app.get("/jobs")
    def list_jobs(_: None = Depends(auth)) -> list[dict[str, Any]]:
        return [j.view() for j in sorted(host.jobs.values(), key=lambda j: -j.started)][:JOBS_SHOWN]


def install_routes(app: FastAPI, host: Host, credential: Callable[..., Grant], auth: Callable[..., None]) -> None:
    """`POST /tool/install`, for the shared token alone, and `POST /pod/install`, for either token."""

    @app.post("/tool/install")
    def tool_install(req: ToolReq, request: Request, _: None = Depends(auth)) -> dict[str, Any]:
        """Install a manifest entry and wait for it: {tool, code (None: it timed out), tail, seconds, timed_out}."""
        try:
            r = PV.install_tools(host.repo, [req.tool], host.install_audit(request, "/tool/install"))
        except PV.InstallRefused as e:
            raise HTTPException(e.status, e.detail) from None
        how = "timed out" if r["timed_out"] else f"exit {r['code']}"
        log.info("tool install %s: %s in %.0fs", req.tool, how, r["seconds"])
        return {"tool": req.tool, **r}

    @app.post("/pod/install")
    def pod_install(req: PodInstallReq, request: Request, _: Grant = Depends(credential)) -> dict[str, Any]:
        return install_in_pod(host, req, request)


def install_in_pod(host: Host, req: PodInstallReq, request: Request) -> dict[str, Any]:
    """Install into the running pod of `req.dir` and wait for it: {code (None: it timed out), tail, seconds, timed_out}
    and what was installed. Every refusal leaves its audit line."""
    try:
        d, eng = pod_engagement(req.dir, host.root)
    except HTTPException as e:
        host.install_audit(request, "/pod/install")("refused", str(e.detail), e.status_code)
        raise
    audit = host.install_audit(request, "/pod/install", eng_ref(d))
    plan, why = req.plan()
    if why:
        audit("refused", why, 400, **({"tool": req.tool} if req.tool else {}))
        raise HTTPException(400, why)
    fields: dict[str, Any] = ({"project": plan.project, "requirements": list(plan.requirements)}
                              if isinstance(plan, RQ.ProjectVenv) else {"packages": plan})
    container = pod_container(eng.slug)
    try:
        status = by_name(host.docker_factory()(), container).status
    except NotFound:
        status = "absent"
    except Exception as e:  # noqa: BLE001 - docker cannot say: nothing installs
        audit("error", f"{container}: docker: {type(e).__name__}", 503, **fields)
        raise HTTPException(503, f"docker cannot be asked about the pod {container}: {str(e)[:200]}") from None
    if status != "running":
        audit("refused", f"{container}: the pod is {status}, not running", 409, **fields)
        raise HTTPException(409, f"the pod {container} is {status}: it installs only while it runs")
    if isinstance(plan, RQ.ProjectVenv):
        argvs, limit = [pod_python(container, argv) for argv in RQ.project_commands(plan)], PROJECT_INSTALL_TIMEOUT
    else:
        argvs = [pod_apt(container, "update"), pod_apt(container, "install", "-y", "--no-install-recommends", "--",
                                                       *plan)]
        limit = POD_INSTALL_TIMEOUT
    try:
        r = PV.install(host.repo, argvs, audit, subject=container, timeout=limit, **fields)
    except PV.InstallRefused as e:
        raise HTTPException(e.status, e.detail) from None
    how = "timed out" if r["timed_out"] else f"exit {r['code']}"
    if isinstance(plan, RQ.ProjectVenv):
        log.info("project install %s (%d requirements) in %s: %s in %.0fs", plan.project, len(plan.requirements),
                 container, how, r["seconds"])
        return {"project": plan.project, "venv": plan.venv, "requirements": list(plan.requirements), **r}
    # `unqueued`: why new pods will not have the packages, '' when they will
    unqueued = queue_packages(my_resources(), plan) if r["code"] == 0 else "not installed"
    log.info("pod install %s in %s: %s in %.0fs%s", " ".join(plan), container, how, r["seconds"],
             f"; not queued: {unqueued}" if r["code"] == 0 and unqueued else "")
    return {"packages": plan, **r, "unqueued": unqueued}


# ---------------------------------------------------------------- reach: listeners and source allowlist

def magi_network(client: Any) -> tuple[str, str] | None:
    """The gateway and subnet of the stack's network; None while it does not exist or Docker cannot say."""
    with contextlib.suppress(Exception):
        return bridge(client, MAGI_NETWORK)
    return None


def bind_hosts(host: str | None, gateway: str | None) -> list[str]:
    """The addresses to bind on TCP: the gateway of the stack's network, or none while it does not exist. An explicit
    `host` must be that gateway, since a pod can reach every other address, loopback included."""
    if host is None:
        return [gateway] if gateway else []
    if host == gateway:
        return [host]
    raise SystemExit(f"magi agent: refusing to bind {host}: only the magi network gateway "
                     f"({gateway or f'{MAGI_NETWORK} not found'}) — host-side callers use the unix socket, and any other "
                     "address is reachable from the pods")


def container_address(client: Any, name: str) -> str | None:
    """Container `name`'s IPv4 address on the stack's network, which a recreate changes; None while it has none."""
    with contextlib.suppress(Exception):
        nets = by_name(client, name).attrs["NetworkSettings"]["Networks"]
        ip = (nets.get(MAGI_NETWORK) or {}).get("IPAddress")
        if ip and ipaddress.ip_address(ip).version == 4:
            return ip
    return None


def allowed_networks(web_ip: str | None, extra: Sequence[str] = ()) -> list[Network]:
    """The sources that reach every endpoint: the CIDRs of `extra`, else magi-web's address alone and never its subnet.
    ValueError for one that is no CIDR or covers loopback."""
    if not extra:
        return [ipaddress.ip_network(web_ip)] if web_ip else []
    nets = [ipaddress.ip_network(x.strip(), strict=False) for x in extra if x.strip()]
    if bad := [str(n) for n in nets if any(n.version == lo.version and n.overlaps(lo) for lo in LOOPBACK_NETS)]:
        raise ValueError(f"{', '.join(bad)} covers loopback: host-side callers use the unix socket")
    return nets


def host_address(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Whether `ip` is an address of this host, tried by binding it; any doubt counts as yes. A connection from one can
    come from a pod on the host's network."""
    with socket.socket(socket.AF_INET6 if ip.version == 6 else socket.AF_INET, socket.SOCK_STREAM) as s:
        try:
            s.bind((str(ip), 0))
        except OSError as e:
            return e.errno != errno.EADDRNOTAVAIL
    return True


def source_allowed(source: str, nets: Sequence[Network]) -> bool:
    """Whether `source` is in `nets` and is neither loopback nor an address of this host."""
    try:
        ip = ipaddress.ip_address(source)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return any(ip in n for n in nets) and not ip.is_loopback and not host_address(ip)


class Reach:
    """The live source allowlist, which `refresh` brings in step with the stack's network."""

    def __init__(self, extra: Sequence[str] = ()):
        self.extra = list(extra)
        self.nets = allowed_networks(None, self.extra)
        self.core: list[Network] = []

    def refresh(self, client: Any) -> str | None:
        """Update the allowlist and return the gateway of the stack's network, None while that does not exist."""
        net = magi_network(client)
        self.nets = allowed_networks(container_address(client, MAGI_WEB_CONTAINER) if net else None, self.extra)
        core = container_address(client, MAGI_CORE_CONTAINER) if net else None
        self.core = [ipaddress.ip_network(core)] if core else []
        return net[0] if net else None

    def grant(self, source: str) -> Grant | None:
        """What `source` reaches on TCP, None for nothing. magi-core comes first, so that a CIDR of MAGI_AGENT_ALLOW
        that holds its address opens nothing more to it."""
        if source_allowed(source, self.core):
            return "install"
        return "agent" if source_allowed(source, self.nets) else None


def socket_path(repo: Path = REPO) -> Path:
    return repo / SOCKET


def unix_listener(path: Path) -> socket.socket:
    """The host-side listener on `path`, private to this user. A stale socket is replaced; one that another agent
    answers on, or any other file, refuses the start."""
    if len(os.fsencode(path)) > 107:
        raise SystemExit(f"magi agent: socket path {path} is longer than a unix socket path may be (107 bytes)")
    private_dir(path.parent)
    if path.is_symlink() or path.exists():
        if path.is_symlink() or not path.is_socket():
            raise SystemExit(f"magi agent: {path} exists and is not a socket; remove it")
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as probe:
            if probe.connect_ex(str(path)) == 0:
                raise SystemExit(f"magi agent: another agent answers on {path}")
        path.unlink()
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.bind(str(path))
    path.chmod(PRIVATE_FILE)
    return s


class _Server:
    """A uvicorn server that leaves signals to `run`, since servers come and go while the process lives. It serves
    `host`:`port`, or the listening socket `sock`."""

    def __init__(self, app: Any, *, host: str = "", port: int = PORT, sock: socket.socket | None = None):
        import uvicorn

        class Quiet(uvicorn.Server):
            @contextlib.contextmanager
            def capture_signals(self) -> Iterator[None]:
                yield

        # no proxy headers: the source a gate reads is the peer address, never a header
        self.server = Quiet(uvicorn.Config(app, host=host, port=port, log_level="warning", proxy_headers=False))
        self.task = asyncio.ensure_future(self.server.serve(sockets=[sock] if sock else None))

    def stop(self) -> None:
        self.server.should_exit = True


def run(host: str | None = None, port: int = PORT, token: str | None = None, allow: Sequence[str] | None = None) -> None:
    """Serve until SIGINT or SIGTERM. The network, and with it the TCP listener and the allowlist, is looked at every
    WATCH_SECONDS, since `compose up` can give it another subnet. `allow` holds CIDRs in place of magi-web's address."""
    tok = token or os.environ.get("MAGI_AGENT_TOKEN")
    if not tok:
        raise SystemExit("magi agent: set MAGI_AGENT_TOKEN (shared with magi-web) — refusing to start without a token")
    install_tok = os.environ.get(INSTALL_TOKEN_ENV) or None
    if install_tok == tok:
        raise SystemExit(f"magi agent: {INSTALL_TOKEN_ENV} equals MAGI_AGENT_TOKEN — it reaches /pod/install only, so it "
                         "must be a token of its own (openssl rand -hex 24)")
    extra = list(allow) if allow is not None else [x for x in os.environ.get("MAGI_AGENT_ALLOW", "").split(",") if x.strip()]
    try:
        allowed_networks(None, extra)
    except ValueError as e:
        raise SystemExit(f"magi agent: bad source allowlist (--allow / MAGI_AGENT_ALLOW): {e}") from None
    clients = EnvClient()
    client = clients()
    reach = Reach(extra)
    app = create_app(token=tok, install_token=install_tok, docker=clients)
    gated = SourceGate(app, reach.grant)
    net = magi_network(client)
    fixed = bind_hosts(host, net[0] if net else None) if host is not None else None
    path = socket_path()
    sock = unix_listener(path)

    async def serve() -> None:
        stop = asyncio.Event()
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGINT, signal.SIGTERM):
            loop.add_signal_handler(sig, stop.set)
        local = _Server(app, sock=sock)
        print(f"magi agent listening on unix:{path}", flush=True)
        servers: dict[str, _Server] = {}
        shown: tuple[list[Network], list[Network]] | None = None
        while not stop.is_set() and not local.task.done():
            gateway = await asyncio.to_thread(reach.refresh, client)
            if (reach.nets, reach.core) != shown:
                shown = (reach.nets, reach.core)
                print(f"magi agent sources: {', '.join(map(str, reach.nets)) or 'none (magi-web not attached)'}; "
                      f"{', '.join(map(str, reach.core)) or 'magi-core not attached'} on /pod/install only"
                      + ("" if install_tok else f"; {INSTALL_TOKEN_ENV} unset"), flush=True)
            want = fixed or bind_hosts(None, gateway)
            for h in [h for h, s in servers.items() if h not in want or s.task.done()]:
                servers.pop(h).stop()
            for h in want:
                if h not in servers:
                    servers[h] = _Server(gated, host=h, port=port)
                    print(f"magi agent listening on {h}:{port}", flush=True)
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(stop.wait(), WATCH_SECONDS)
        for s in (local, *servers.values()):
            s.stop()
        await asyncio.gather(local.task, *(s.task for s in servers.values()), return_exceptions=True)
        if not stop.is_set():
            raise SystemExit(f"magi agent: the unix socket listener on {path} stopped")

    try:
        asyncio.run(serve())
    finally:
        clients.close()
        sock.close()
        path.unlink(missing_ok=True)


def default_agent_url(dockerenv: Path = Path("/.dockerenv"), routes: Path = Path("/proc/net/route")) -> str:
    """Where the agent answers: in a container the default route's gateway, on the host the unix socket."""
    # only in a container: the host's own default route is a LAN router, and the token travels in the request
    if dockerenv.exists():
        with contextlib.suppress(OSError, ValueError):
            for line in routes.read_text().splitlines()[1:]:
                f = line.split()
                if len(f) > 2 and f[1] == "00000000" and f[2] != "00000000":
                    return f"http://{ipaddress.IPv4Address(bytes.fromhex(f[2])[::-1])}:{PORT}"
    return f"unix:{socket_path()}"


def answered(r: httpx.Response) -> Any:
    """The JSON the host agent answered with. `AgentError` for an error, in the agent's own words where it gave any, and
    for what is no answer of the agent's, such as a redirect or a body that is no JSON."""
    try:
        body = r.json()
    except ValueError:
        body = None
    if r.is_success and body is not None:
        return body
    texts = (body.get(k) for k in ("detail", "error")) if isinstance(body, dict) else ()
    raise M.AgentError(next((t.strip() for t in texts if isinstance(t, str) and t.strip()), f"HTTP {r.status_code}"),
                       r.status_code if r.is_error else None)


class AgentClient:
    """The host agent's client. `url` is `http://host:port` or `unix:<socket path>`. A call that is refused or not
    answered raises `AgentError`, except `health`, whose answer then says so."""

    def __init__(self, url: str | None = None, token: str | None = None):
        self.url = (url or os.environ.get("MAGI_AGENT_URL") or default_agent_url()).rstrip("/")
        shared = token or os.environ.get("MAGI_AGENT_TOKEN")
        self.token = shared or os.environ.get(INSTALL_TOKEN_ENV) or ""
        self.grant: Grant = "agent" if shared or not self.token else "install"

    def _req(self, method: str, path: str, json: dict | None = None, *, timeout: float | None = None) -> Any:
        """One request; `timeout` bounds each wait of it, not the whole (default CALL_TIMEOUT)."""
        timeout = CALL_TIMEOUT if timeout is None else timeout
        uds = self.url.removeprefix("unix:") if self.url.startswith("unix:") else None
        try:
            with httpx.Client(transport=httpx.HTTPTransport(uds=uds) if uds else None, timeout=timeout) as c:
                r = c.request(method, ("http://magi-agent" if uds else self.url) + path, json=json,
                              headers={"X-Magi-Token": self.token})
        except (httpx.HTTPError, httpx.InvalidURL, OSError, ValueError) as e:
            raise M.AgentError(str(e) or type(e).__name__) from None
        return answered(r)

    def health(self) -> dict[str, Any]:
        try:
            return self._req("GET", "/health")
        except M.AgentError as e:
            return {"ok": False, "error": str(e), "url": self.url}

    def pod_up(self, eng_dir: str) -> dict[str, Any]:
        return self._req("POST", "/pod/up", {"dir": eng_dir})

    def pod_remove(self, eng_dir: str, *, reason: str = "") -> dict[str, Any]:
        return self._req("POST", "/pod/remove", {"dir": eng_dir, "reason": reason})

    def compose(self, action: str, services: list[str], *, force: bool = False) -> dict[str, Any]:
        return self._req("POST", "/compose", {"action": action, "services": services, "force": force})

    def compose_ps(self) -> list[dict[str, str]]:
        """[{service, name, status, image}]"""
        return self._req("GET", "/compose/ps")

    def wrapper_upgrade(self) -> dict[str, Any]:
        return self._req("POST", "/wrapper/upgrade")

    def jobs(self) -> list[dict[str, Any]]:
        return self._req("GET", "/jobs")

    def install_tool(self, tool: str) -> dict[str, Any]:
        """Install manifest entry `tool` into My-Resources and wait for it: {tool, code (None: it timed out), tail,
        seconds, timed_out}. It takes the shared token."""
        return self._install("/tool/install", {"tool": tool})

    def install_packages(self, eng_dir: str, packages: list[str] | None = None, *, tool: str | None = None
                         ) -> dict[str, Any]:
        """Install Debian `packages`, or those of apt manifest entry `tool`, in the running pod of `eng_dir`, a path as
        the host sees it, and wait: {packages, code (None: it timed out), tail, seconds, timed_out, unqueued}."""
        body = {"dir": eng_dir, "packages": packages} if tool is None else {"dir": eng_dir, "tool": tool}
        return self._install("/pod/install", body)

    def install_project(self, eng_dir: str, project: str, requirements: list[str]) -> dict[str, Any]:
        """Install the PyPI `requirements` of file `project` into its checkout's venv in the pod, as `install_packages`
        does: {project, venv, requirements, code, tail, seconds, timed_out}."""
        return self._install("/pod/install", {"dir": eng_dir, "project": project, "requirements": requirements})

    def _install(self, path: str, body: dict[str, Any]) -> dict[str, Any]:
        """POST an install and wait for it. Nothing is sent that the agent would refuse for its token: a failed attempt
        counts towards the throttle."""
        if not self.token:
            raise M.AgentError("MAGI_AGENT_TOKEN is not set where this runs")
        if self.grant == "install" and path not in INSTALL_ONLY:
            raise M.AgentError(f"MAGI_AGENT_TOKEN is not set where this runs, and {INSTALL_TOKEN_ENV} reaches "
                               f"{', '.join(sorted(INSTALL_ONLY))} only")
        return self._req("POST", path, body, timeout=INSTALL_WAIT)
