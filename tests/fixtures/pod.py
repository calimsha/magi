"""Stand-ins for the pod, by who asks it.

`LocalPod` and `host_exec` run the exec service's own scripts as processes of this host, over a workspace under
tmp_path. `LocalPod` has a private tmux server and a plain `sh` for a login shell, so the caller's tmux and rc files
are never reached. `MemoryPod` and its kin answer a worker's tools from a file map with no job and no tmux; `DirPod`
does so over a local directory, its lines run with no network client on PATH. `FakeExec` and `FakePod` are the pod as
the coordinator asks it, `GuiPod` as `exec.gui.GuiService` does. `PodNet` is the network side they share.

`LocalPod`, `host_exec` and `DirPod` refuse to be built outside `scripts/sandbox.sh` (`fixtures.sandbox`). A test
hands a stand-in to the code as `ctx.exec = cast(ExecService, pod)`. The real thing: `docs/architecture/pods.md`."""
from __future__ import annotations

import base64
import contextlib
import hashlib
import ipaddress
import itertools
import json
import os
import posixpath
import re
import shlex
import shutil
import signal
import subprocess
import tempfile
import threading
import time
import unicodedata
import weakref
from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast

import pytest
from fixtures.fake_docker import Client, LocalDockerApi
from fixtures.sandbox import require

from magi.engagement.browsers import RESOLVERS_FILE
from magi.exec import service as S
from magi.exec.gui import BOUNDED, OWN_DISPLAYS, GuiService
from magi.exec.service import ExecError, ExecResult, ExecService, FileSlice, NoFile
from magi.mcp import datarefresh as DRF
from magi.mcp import panes
from magi.pods import provisioning as PV
from magi.state.reach import PROBE_SCRIPT
from magi.state.supports import Job, Look

OWNER_PROBE = S._OWNER_READ     # the pod script that reads an owner marker (its path the first argument)


def run_sh(argv: list[str], *, stdin: bytes | None = None, env: dict[str, str] | None = None,
           cwd: str | None = None) -> tuple[int, str, str]:
    """(exit code, stdout, stderr) of `argv` run on this host; bytes that are no UTF-8 are replaced."""
    r = subprocess.run(argv, input=stdin, env=env, cwd=cwd, capture_output=True, timeout=60, check=False)
    return r.returncode, r.stdout.decode(errors="replace"), r.stderr.decode(errors="replace")


def write_tree(root: Path, files: Mapping[str, str | bytes]) -> None:
    """`files` maps a path under `root` to its content."""
    for name, content in files.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_bytes(content.encode() if isinstance(content, str) else content)


def git_checkout(path: Path, files: Mapping[str, str | bytes], *, origin: str | None = None) -> Path:
    """A git checkout at `path` holding `files` as one commit, its remote `origin` where one is given."""
    def git(*args: str) -> None:
        subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false",
                        *args], cwd=path, check=True, capture_output=True)
    path.mkdir(parents=True)
    git("init", "-q")
    write_tree(path, files)
    git("add", "-A")
    git("commit", "-q", "-m", "the audited commit")
    if origin:
        git("remote", "add", "origin", origin)
    return path


def host_stream(cmd: list[str], *, cut: int | None = None, fail: Exception | None = None
                ) -> tuple[Iterator[tuple[bytes | None, bytes | None]], Callable[[], int | None]]:
    """`ExecService._exec_stream` on this host, all of stdout before stderr. `cut`: after that many bytes the stream
    ends with no exit code, as a dropped connection leaves it, or raises `fail`."""
    S.stop_point()
    proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    cut_short = False

    def frames() -> Iterator[tuple[bytes | None, bytes | None]]:
        nonlocal cut_short
        sent = 0
        try:
            while chunk := proc.stdout.read(65536):             # type: ignore[union-attr]
                if cut is not None and sent + len(chunk) >= cut:
                    cut_short = True
                    yield chunk[:cut - sent], None
                    if fail is not None:
                        raise fail
                    return
                sent += len(chunk)
                yield chunk, None
            yield None, proc.stderr.read()                      # type: ignore[union-attr]
            proc.wait()
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
            for pipe in (proc.stdout, proc.stderr):
                if pipe is not None:
                    pipe.close()
    return frames(), lambda: None if cut_short else proc.returncode


def host_exec(workspace: str | Path, *, sh: Callable[..., tuple[int, str, str]] | None = None,
              stream: Callable[[list[str]], object] | None = None) -> ExecService:
    """A real `ExecService` over a workspace of this host, without tmux. `stream` sees each streamed exec's argv
    before it runs, and may raise as a failing pod call does."""
    require("host_exec")
    svc = ExecService("host-pod")
    svc.workspace = str(workspace)
    svc.sh = sh or (lambda script, *, args=(), stdin=None: run_sh(  # type: ignore[method-assign]
        ["sh", "-c", script, *(["sh", *args] if args else [])], stdin=stdin))
    svc._raw = lambda cmd, *, stdin=None, user=None: run_sh(cmd if isinstance(cmd, list) else ["sh", "-c", cmd],  # type: ignore[method-assign]
                                                             stdin=stdin if stdin is not None else b"")

    def streamed(cmd: list[str]):
        if stream is not None:
            stream(cmd)
        return host_stream(cmd)
    svc._exec_stream = streamed                         # type: ignore[method-assign]
    return svc


@dataclass
class LocalPod:
    workspace: str              # the exec service's workspace; jobs/ and transcripts/ are in it
    jobs: Path                  # exec.service.JOBS_DIR
    transcripts: Path           # exec.service.SESSION_LOG_DIR
    tmux_bin: Path              # the tmux on PATH: the real one on the private socket
    etc: Path                   # holds the pod's /etc/resolv.conf and `browsers.RESOLVERS_FILE`
    cut: int | None = None      # `exec_stream` sends this many bytes of stdout and ends the stream (None: all of it)
    fail: Exception | None = None   # ... and then raises this, as a connection that drops does

    def __post_init__(self) -> None:
        require("LocalPod")

    @property
    def id(self) -> str:
        return self.workspace

    def sh(self, script: str, *, args: Iterable[str] = (), stdin: bytes | None = None) -> tuple[int, str, str]:
        """A stopped tool call starts nothing here either (`stop_point`)."""
        S.stop_point()
        args = list(args)
        for path in ("/etc/resolv.conf", RESOLVERS_FILE):
            script = script.replace(path, str(self.etc / Path(path).name))
        return run_sh(["sh", "-c", script, *(["sh", *args] if args else [])], stdin=stdin)

    def adopt(self, svc: ExecService) -> ExecService:
        """`svc`, built as the harness builds it (its record callback kept), driving this pod."""
        svc.sh = self.sh                                   # type: ignore[method-assign]
        svc.shell_env_prelude = lambda: ""                 # type: ignore[method-assign]
        svc.workspace = self.workspace
        svc._exec_stream = self.exec_stream                  # type: ignore[method-assign]
        svc._raw = self.raw                                  # type: ignore[method-assign]
        svc._c = self                                      # the container whose id the tmux probe keeps
        return svc

    def raw(self, cmd: list[str] | str, *, stdin: bytes | None = None, user: str | None = None) -> tuple[int, str, str]:
        S.stop_point()
        assert isinstance(cmd, list)
        return run_sh(cmd, stdin=stdin if stdin is not None else b"")

    def exec_stream(self, cmd: list[str]) -> tuple[Iterator[tuple[bytes | None, bytes | None]], Callable[[], int | None]]:
        return host_stream(cmd, cut=self.cut, fail=self.fail)

    def exec(self, **kw) -> ExecService:
        return self.adopt(ExecService("local-pod", **kw))

    def tmux(self, *args: str, check: bool = True) -> subprocess.CompletedProcess:
        return subprocess.run([str(self.tmux_bin), *args], capture_output=True, text=True, check=check)

    def has_session(self, name: str) -> bool:
        return self.tmux("has-session", "-t", ExecService.session_target(name), check=False).returncode == 0

    def job_running(self, jid: str) -> bool:
        """Whether job `jid` has no exit file and its process group is alive."""
        if (self.jobs / f"{jid}.exit").exists():
            return False
        try:
            os.killpg(int((self.jobs / f"{jid}.pid").read_text().strip()), 0)
        except (OSError, ValueError):
            return False
        return True

    def owner(self, path: Path) -> str:
        return path.read_text().strip() if path.exists() else ""

    def close(self) -> None:
        """Kill the private tmux server and the process group of every job without an exit file."""
        self.tmux("kill-server", check=False)
        for pid in self.jobs.glob("*.pid"):
            if not pid.with_suffix(".exit").exists():
                with contextlib.suppress(OSError, ValueError):
                    os.killpg(int(pid.read_text().strip()), signal.SIGKILL)


def stub_programs(monkeypatch, tmp_path: Path, programs: Mapping[str, str]) -> Path:
    """`programs` (name → the body of its `sh` script) first on PATH, in the directory returned."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for name, body in programs.items():
        tool = bin_dir / name
        tool.write_text(f"#!/bin/sh\n{body}\n")
        tool.chmod(0o700)
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ['PATH']}")
    return bin_dir


def local_pod(monkeypatch, tmp_path: Path) -> LocalPod:
    real = shutil.which("tmux")
    assert real, "needs tmux"
    bin_dir = stub_programs(monkeypatch, tmp_path, {
        "tmux": f'exec {shlex.quote(real)} -S {shlex.quote(str(tmp_path / "tmux.sock"))} "$@"',
        # the pod's login shell, a plain sh, which has no zsh option
        "zsh": '[ "$1 $2" != "-o interactivecomments" ] || shift 2\nexec /bin/sh "$@"'})
    monkeypatch.delenv("TMUX", raising=False)
    monkeypatch.delenv("TMUX_TMPDIR", raising=False)
    monkeypatch.setenv("SHELL", "/bin/sh")
    workspace = tmp_path / "workspace"
    jobs, transcripts, etc = workspace / "jobs", workspace / "transcripts", tmp_path / "etc"
    jobs.mkdir(parents=True)
    transcripts.mkdir()
    etc.mkdir()
    (etc / "resolv.conf").write_text("nameserver 10.53.0.1\n")
    monkeypatch.setattr(S, "JOBS_DIR", str(jobs))
    monkeypatch.setattr(S, "SESSION_LOG_DIR", str(transcripts))
    return LocalPod(str(workspace), jobs, transcripts, bin_dir / "tmux", etc)


def needs(*tools: str):
    """A skip marker for a test that needs every one of `tools` on this host's PATH."""
    named = tools[0] if len(tools) == 1 else ", ".join(tools[:-1]) + " and " + tools[-1]
    return pytest.mark.skipif(not all(shutil.which(t) for t in tools), reason=f"needs {named}")


def at(path: str) -> str:
    """`path` as the pod holds it: a relative path is under /workspace/."""
    return path if path.startswith("/") else "/workspace/" + path


class PodNet:
    """The pod's network as the scope check and the reach probe ask it. `dns` maps a name to its addresses and canonical
    name; a name it lacks resolves to nothing. `calls` records "self" and each batch of names."""

    def __init__(self, own: Iterable[str] = (), dns: Mapping[str, tuple[Iterable[str], str]] | None = None) -> None:
        self.own: set[str] = set(own)
        self.dns: dict[str, tuple[Iterable[str], str]] = dict(dns or {})
        self.calls: list = []
        self.silent = False                                 # answers no name, as a pod whose lookup failed
        self.unanswered: frozenset[str] = frozenset()       # the names its answer leaves out
        self.via: dict[str, str] | None = {}                # {network: link}, no default route; None: not to be asked

    gateway: Path | None = None                             # the pod stands behind none (`ExecService.gateway`)
    enforce: str = ""

    def self_addresses(self) -> set[str]:
        self.calls.append("self")
        return set(self.own)

    def resolve_many(self, names: Iterable[str]) -> dict[str, tuple[set[str], str]]:
        names = list(names)
        self.calls.append(tuple(names))
        if self.silent:
            return {}
        return {n: (set(self.dns.get(n, ((), ""))[0]), self.dns.get(n, ((), ""))[1]) for n in names
                if n not in self.unanswered}

    def lookup(self, names: Iterable[str]) -> dict[str, tuple[set[str], str]]:
        return self.resolve_many(names)

    def routes(self) -> list[S.Route] | None:
        return None if self.via is None else [S.Route(ipaddress.ip_network(net), dev) for net, dev in self.via.items()]


def stub_pod_network(monkeypatch, own: Iterable[str] = ("10.10.14.2",), dns=None) -> PodNet:
    """Every `ExecService` answers about its network as the returned `PodNet` does, so a scope check reaches no
    Docker."""
    net = PodNet(own, dns)
    monkeypatch.setattr(ExecService, "self_addresses", lambda self: net.self_addresses())
    monkeypatch.setattr(ExecService, "resolve_many", lambda self, names: net.resolve_many(names))
    monkeypatch.setattr(ExecService, "routes", lambda self: net.routes())
    return net


class Panes:
    """A pod's panes as the worker tools see them. What was typed since the last Enter is the line: no editing key is
    applied, which `ShellPane` and `EditorPane` do."""
    OPEN = ("s", "a-b", "x_" + "y" * 38)                    # open and empty; any other is not, until opened
    gateway: Path | None = None                             # the pod stands behind none (`ExecService.gateway`)
    enforce: str = ""

    @property
    def container_name(self) -> str:
        return self._container

    @container_name.setter
    def container_name(self, name: str) -> None:
        self._container = name                              # keys the panes' state for the whole process: one a pod
        for session in self.OPEN:
            panes.opened(self, session)

    def session_open(self, name: str, *, cwd: str | None = None, worker_id: str = "operator") -> tuple[str, bool]:
        return f"magi-{name}", True

    def __init__(self, name: str) -> None:
        self.container_name = name
        self.sent: list[tuple[str, str, bool]] = []
        self.closed: list[str] = []
        self.fg = "zsh"
        self.path: str | None = "/workspace"

    def session_send(self, name: str, text: str, *, enter: bool = True, worker_id: str = "operator") -> None:
        self.sent.append((name, text, enter))

    def session_close(self, name: str, *, worker_id: str = "operator") -> None:
        self.closed.append(name)

    def session_line(self, name: str) -> str:
        line = ""
        for pane, text, enter in self.sent:
            if pane == name:
                line = "" if enter else line + text
        return "$ " + line

    def session_command(self, name: str) -> str:
        return self.fg

    def session_shell(self, name: str) -> str:
        return self.fg if self.fg == "zsh" else ""

    def session_path(self, name: str) -> str:
        if self.path is None:
            raise S.ExecError(f"session_path failed: can't find pane: {name}")
        return self.path


_POD_SEQ = itertools.count()
_RUN_FILE = re.compile(r"__MAGI_RUN_FILE_[0-9a-f]+__")
_CHDIR = re.compile(r"__MAGI_CHDIR_[0-9a-f]+__")


class MemoryPod(Panes):
    """The exec service in memory, with no job and no tmux. `sh` answers `reply(script, args)`; without a `reply` it
    knows only the run-file and the directory read of `linecheck`, over `files` and `IMAGE`."""

    IMAGE: Mapping[str, str] = {"/bin/sh": "\x7fELF\0"}

    def __init__(self, files: dict[str, str] | None = None, *, name: str | None = None,
                 reply: Callable[[str, list[str]], tuple[int, str, str]] | None = None) -> None:
        super().__init__(name or f"memory-pod-{next(_POD_SEQ)}")
        self.files = {self._p(path): text for path, text in (files or {}).items()}
        self.reply = reply
        self.calls: list[tuple[str, list[str]]] = []
        self.prelude = ""                                  # `shell_env_prelude`: the pod's interactive-shell exports

    _p = staticmethod(at)

    def shell_env_prelude(self) -> str:
        return self.prelude

    def read_file(self, path: str, offset: int = 1, limit: int = 200, max_chars: int | None = None) -> FileSlice:
        lines = re.findall(r"[^\n]*\n|[^\n]+", self.files[self._p(path)])
        first = int(offset)
        return FileSlice("".join(lines[first - 1:first - 1 + int(limit)]), len(lines))

    def write_file(self, path: str, content: str, **kw: Any) -> str:
        self.files[self._p(path)] = content
        return self._p(path)

    def edit_file(self, path: str, old: str, new: str, *, check: Callable[[str], object] | None = None,
                  **kw: Any) -> str:
        text = self.files[self._p(path)].replace(old, new, 1)
        if check is not None:
            check(text)
        self.files[self._p(path)] = text
        return self._p(path)

    def sh(self, script: str, *, args: Iterable[str] = (), stdin: bytes | None = None) -> tuple[int, str, str]:
        args = list(args)
        self.calls.append((script, args))
        if self.reply is not None:
            return self.reply(script, args)
        if (mark := _CHDIR.search(script)) is not None:
            return 0, "".join(f"{mark.group(0)}{'+' if self._holds(p) else '-'}\n" for p in args), ""
        mark = _RUN_FILE.search(script)
        assert mark, f"a script that is no run-file read, and no reply to answer it: {script!r}"
        held = (self.files.get(p, self.IMAGE.get(p)) for p in (posixpath.normpath(self._p(a)) for a in args))
        return 0, "".join(f"{mark.group(0)}-\n" if text is None else f"{mark.group(0)}+\n{text}" for text in held), ""

    def read_each(self, paths: Iterable[str], *, limit: int) -> list[bytes | ExecError]:
        held = [self.files.get(self._p(p)) for p in paths]
        return [NoFile("no such file", "") if text is None else text.encode()[:limit] for text in held]

    def evidence_holds(self, path: str) -> bool:
        """As `ExecService.evidence_holds`, over a file map, which holds no link."""
        p = self._p(path)
        return (p.startswith("/workspace/evidence/") and not p.startswith("/workspace/evidence/provided/")
                and bool(self.files.get(p)))

    def _holds(self, path: str) -> bool:
        d = posixpath.normpath("/root" + path[1:] if path == "~" or path.startswith("~/") else self._p(path))
        return d in ("/", "/workspace", "/root") or any(f.startswith(d + "/") for f in self.files)


class Sessions(MemoryPod):
    """A `MemoryPod` whose name comes first, for the tests that hold panes."""

    def __init__(self, name: str, files: dict[str, str] | None = None) -> None:
        super().__init__(files, name=name)


class DirPod(Panes, PodNet):
    """The exec service over a local directory, /workspace being `ws`. A line runs in this host's `sh` with only
    `TOOLS` on PATH, so one that slips through a check reaches no network. A started job is recorded, never run."""

    TOOLS = ("sh", "cat", "tee", "cp", "mv", "chmod", "head", "sort", "grep", "realpath", "find", "sha256sum")

    def __init__(self, tmp_path: Path, *, programs: Iterable[str] = ()) -> None:
        require("DirPod")
        Panes.__init__(self, f"pod-{tmp_path.name}")
        PodNet.__init__(self)
        self.ws, self.bin = tmp_path.resolve() / "ws", tmp_path / "bin"
        self.ws.mkdir()
        self.born: int | None = self.ws.stat().st_ctime_ns  # so no file a test puts there is older than the pod
        self.bin.mkdir()
        for tool in self.TOOLS:
            (self.bin / tool).symlink_to(cast(str, shutil.which(tool)))
        for name in programs:                               # they do nothing: for a line that runs one by its path
            (self.ws / name).write_text("#!/bin/sh\n")
            (self.ws / name).chmod(0o755)
        self.ran: list[str] = []
        self.written: list[str] = []

    def _sh(self, argv: list[str], cwd: str = "/workspace") -> tuple[int, str, str]:
        return run_sh([a.replace("/workspace", str(self.ws)) for a in argv], cwd=cwd.replace("/workspace", str(self.ws)),
                      env={"PATH": str(self.bin), "HOME": str(self.ws)})

    def sh(self, script: str, *, args: Iterable[str] = (), stdin: bytes | None = None) -> tuple[int, str, str]:
        return self._sh(["sh", "-c", script, "sh", *args])

    def run(self, command: str, cwd: str = "/workspace", timeout: float | None = None,
            worker_id: str = "operator") -> ExecResult:
        self.ran.append(command)
        code, out, err = self._sh(["sh", "-c", command], cwd)
        return ExecResult("j1", "done", code, out, err, 0.0)

    def job_start(self, command: str, cwd: str = "/workspace", worker_id: str = "operator", label: str = "") -> str:
        self.ran.append(command)
        return "j2"

    def write_file(self, path: str, content: str, worker_id: str = "operator") -> str:
        self.written.append(path)
        rel = path.removeprefix("/workspace/")
        (self.ws / rel).parent.mkdir(parents=True, exist_ok=True)
        (self.ws / rel).write_text(content)
        return "/workspace/" + rel

    def created_ns(self) -> int | None:
        return self.born

    workspace = "/workspace"
    _at = S.ExecService._at
    digests = S.ExecService.digests      # the real script, run in this directory (`realpath`, `sha256sum`)


class RecordingPod(DirPod):
    """A `DirPod` that records a worker's line and never runs it, for lines that would do harm."""

    def run(self, command: str, cwd: str = "/workspace", timeout: float | None = None,
            worker_id: str = "operator") -> ExecResult:
        self.ran.append(command)
        return ExecResult("j1", "done", 0, "", "", 0.0)


class KeptFiles(dict):
    """A pod's files, kept in the engagement `d` at each write, so that a copy of `d` made at a kill holds them as
    they stood."""

    def __init__(self, d: Path, files: Mapping[str, str]) -> None:
        self._kept = d / "pod-files.json"
        super().__init__(json.loads(self._kept.read_text()) if self._kept.exists() else files)

    def __setitem__(self, path: str, text: str) -> None:
        super().__setitem__(path, text)
        self._kept.write_text(json.dumps(self))


class FakeExec(PodNet):
    """The pod as the coordinator reaches it, over a file map. `work` is the pod work of each worker id (`job <id>`,
    `session <name>`), and `carried` its live jobs that a look reads something of, each its owner's work too. Its shell
    answers the reach probe, the held probe and the data refresh alone."""

    workspace = "/workspace"
    unreadable = False                               # the pod cannot be asked for its own addresses

    def __init__(self, files: dict[str, str], packages: Iterable[str] = (), *, own: Iterable[str] = (),
                 dns: Mapping[str, tuple[Iterable[str], str]] | None = None, moved: Iterable[tuple[str, str]] = ()):
        super().__init__(own, dns)
        self.files: dict[str, Any] = files            # the test's own map; a bytes value: a file that is no UTF-8 text
        self.unread: set[str] = set()                # the paths whose file the pod cannot read
        self.packages = set(packages)                # the Debian packages dpkg has installed in the pod
        self.reaped: list[tuple[str, ...]] = []      # the worker ids of each `reap_owner` call
        self.unkept: list[tuple[tuple[str, ...], tuple[str, ...]]] = []   # each `reap_unkept` call's arguments
        self.work: dict[str, list[str]] = {}
        self.listening: set[int] = set()             # the ports a process of the pod listens on, beside those of `carried`
        self.carried: dict[str, Job] = {}
        self.moved = list(moved)                     # what `take_over` reports
        self.took: list[tuple[list[str], str]] = []  # the (earlier worker ids, worker id) of each `take_over` call
        self.broken = False                          # `take_over` raises

    def read_file(self, path, offset=1, limit=200):
        if path not in self.files:
            raise ExecError(f"cannot read {path}: not a file")      # as `ExecService.read_file` refuses one
        return self.files[path]

    def digests(self, paths):
        """None for a file the pod does not hold, as `ExecService.digests` answers."""
        held = [self.files.get(at(p)) for p in paths]
        return [None if text is None else hashlib.sha256(text if isinstance(text, bytes) else text.encode()).hexdigest()
                for text in held]

    def list_dir(self, path):
        names = [p.rsplit("/", 1)[1] for p in self.files if p.startswith(path.rstrip("/") + "/")]
        return "total\n" + "\n".join(f"-rw-r--r-- 1 r r 1 2026-10-07 00:00 {n}" for n in names)

    def write_file(self, path, content, worker_id="operator"):
        if isinstance(content, bytes):                      # read back as text, as the pod's read gives it, unless binary
            with contextlib.suppress(UnicodeDecodeError):
                content = content.decode()
        self.files[at(path)] = content
        return path

    def _ended(self, jids: Iterable[str]) -> list[str]:
        return [f"job {j}" for j in [*jids] if self.carried.pop(j, None)]

    def reap_owner(self, *worker_ids):
        self.reaped.append(worker_ids)
        return [*(item for w in worker_ids for item in self.work.pop(w, [])),
                *self._ended(j for j, job in self.carried.items() if job.owner in worker_ids)]

    def reap_workers(self):
        return self.reap_owner(*(w for w in {**self.work, **{x.owner: [] for x in self.carried.values()}} if w != "operator"))

    def reap_unkept(self, keep, jobs):
        """As `ExecService.reap_unkept`: a worker outside `keep` loses its work but the jobs `jobs` names."""
        self.unkept.append((tuple(keep), tuple(jobs)))
        spared, ended = {f"job {j}" for j in jobs}, []
        for w in [w for w in self.work if w != "operator" and w not in keep]:
            ended += [x for x in self.work[w] if x not in spared]
            if not (left := [x for x in self.work[w] if x in spared]):
                del self.work[w]
            else:
                self.work[w] = left
        return ended + self._ended(j for j, x in self.carried.items() if x.owner not in ("operator", *keep) and j not in jobs)

    def reap_jobs(self, *jids):
        """As `ExecService.reap_jobs`, of the jobs of `carried`."""
        return self._ended(j for j in jids if j in self.carried and self.carried[j].owner != "operator")

    def work_of(self, *worker_ids):
        return [*((item, w) for w in worker_ids for item in self.work.get(w, ())),
                *((f"job {j}", x.owner) for j, x in self.carried.items() if x.owner in worker_ids)]

    def look(self):
        """What `carried` and `listening` hold, or the failure of a pod that cannot be asked (`unreadable`)."""
        if self.unreadable:
            raise ExecError("pod container exegol-e not found")
        return Look(dict(self.carried), frozenset(self.listening).union(*(x.ports for x in self.carried.values())))

    def job_status(self, jid):
        """Every job still runs."""
        return "running", None

    def evidence_files(self):
        return [p for p in self.files if p.startswith("/workspace/evidence/")]

    def evidence_bytes(self, path, *, max_bytes, exclude=()):
        """As `ExecService.evidence_bytes` over a file map, which holds no link. The size cap is not applied."""
        p = at(path)
        held = (p.startswith("/workspace/evidence/") and not p.startswith("/workspace/evidence/provided/")
                and p not in map(at, exclude))
        return self.files[p].encode() if held and p in self.files else None

    def stream_file(self, path, *, limit, exclude=()):
        """As `ExecService.stream_file`; a path of `unread` is a file the pod cannot read."""
        if path in self.unread:
            raise ExecError(f"cannot read {path}: Permission denied")
        if (text := self.files.get(path)) is None:
            raise NoFile(f"{path}: no such file", path)
        yield text.encode()[:limit + 1]

    def read_each(self, paths, *, limit):
        def read(path):
            try:
                data = b"".join(self.stream_file(at(path), limit=limit))
            except ExecError as e:
                return e
            return data if len(data) <= limit else S.OverCap(f"{path}: larger than {limit} bytes, not read", len(data))
        return [read(path) for path in paths]

    def take_over(self, froms, worker_id, *, jobs=None):
        """As `ExecService.take_over`, of the jobs of `carried`; a take-over of whole workers reports `moved` too."""
        if self.broken:
            raise RuntimeError("pod gone")
        mine = [(j, x.owner) for j, x in self.carried.items() if x.owner in froms and (jobs is None or j in jobs)]
        for j, _ in mine:
            self.carried[j] = self.carried[j]._replace(owner=worker_id)
        if jobs is None:
            self.took.append((list(froms), worker_id))
        return [*((f"job {j}", who) for j, who in mine), *(self.moved if jobs is None else ())]

    def shell_env_prelude(self) -> str:
        return ""

    def show_browser(self) -> str:
        return ""

    def sh(self, script: str, *, args: Iterable[str] = (), stdin: bytes | None = None) -> tuple[int, str, str]:
        if script == PV.HELD_SH:
            return 0, self._held(*args), ""
        if script in (DRF.EXPLOITDB_SH, DRF.TOOL_SH, DRF.TEMPLATES_SH):   # a run start's data refresh: the image holds none
            return DRF.NOT_PROVISIONED, "", ""
        if script != PROBE_SCRIPT:
            raise AttributeError("FakeExec runs no pod script but the reach probe and the held probe")
        return 0, "no-timeout\n", ""

    def own_addresses(self) -> set[str]:
        """`own`, or the failure of a pod that cannot be asked (`unreadable`)."""
        if self.unreadable:
            raise ExecError("pod container exegol-e not found")
        return self.self_addresses()

    def _held(self, sentinel: str, *entries: str) -> str:
        """HELD_SH's answer: a sentinel line before each entry's dpkg lines or marker text, and one after the last."""
        out: list[str] = []
        for entry in entries:
            kind, _, rest = entry.partition(":")
            out.append(sentinel)
            if kind == "apt":
                out += [f"{p} installed" for p in rest.split() if p in self.packages]
            else:
                out.append(self.files.get(f"{PV.POD_MOUNT}/{PV.MARKER_DIR}/{rest}", ""))
        return "\n".join([*out, sentinel]) + "\n"


class FakePod(FakeExec):
    """A `FakeExec` that counts its `reap_workers` calls, which end no work, and with `down` fails its file writes and
    its reads of pod work."""

    def __init__(self, files: dict[str, str] | None = None, dns: Mapping[str, tuple[Iterable[str], str]] | None = None,
                 own: Iterable[str] = (), down: bool = False, *, moved: Iterable[tuple[str, str]] = ()):
        super().__init__({} if files is None else files, own=own, dns=dns, moved=moved)
        self.down = down
        self.reaps = 0

    def reap_workers(self):
        self.reaps += 1
        return []

    def write_file(self, path, content, worker_id="operator"):
        self._reach()
        return super().write_file(path, content, worker_id)

    def work_of(self, *worker_ids):
        self._reach()
        return super().work_of(*worker_ids)

    def _reach(self) -> None:
        if self.down:
            raise RuntimeError("container exegol-e not found")


PODS: list[tuple] = []


class FakePods:
    """Stands in for both pod backends, the host's and the host agent's. `blocked_why` is the reason the backend
    cannot act ('' = it can)."""
    status_of = "absent"
    blocked_why = ""

    def __init__(self, d, *_a):
        self.d = Path(d)

    def status(self):
        return {"status": FakePods.status_of, "mode": "wrapper"}

    def blocked(self, action, status):
        return FakePods.blocked_why

    def up(self, *, no_wait):
        PODS.append(("up", self.d.name, no_wait))
        return f"pod {self.d.name} up"

    def stop(self, *, reason=""):
        PODS.append(("stop", self.d.name, reason))
        return f"pod {self.d.name} stopped"

    def remove(self, *, reason=""):
        PODS.append(("remove", self.d.name, reason))
        return f"pod {self.d.name} removed"


def scripted_exec(sh: Callable[..., tuple[int, str, str]] | None = None, *, container: str = "no-such-container",
                  **kw: Any) -> ExecService:
    """A real `ExecService` whose `sh` is the test's. A `realpath -m` that `sh` leaves empty resolves to the path
    itself, so a test that scripts nothing about paths keeps its workspace."""
    svc = ExecService(container, **kw)
    if sh is not None:
        def answer(script: str, *a: Any, **k: Any) -> tuple[int, str, str]:
            code, out, err = sh(script, *a, **k)
            if code == 0 and not out.strip() and script.startswith("realpath -m "):
                out = shlex.split(script)[-1] + "\n"
            return code, out, err
        svc.sh = answer                               # type: ignore[method-assign]
    return svc


def pod_named(name: str) -> ExecService:
    """An `ExecService` whose container id is known: the shell-environment prelude is cached under it."""
    svc = scripted_exec(container=name)
    svc._c = type("C", (), {"id": f"c-{name}"})()
    return svc


def pane_snapshot(rows: list[str], cursor: int, width: int, *, marked: Iterable[int] = (), history: int = 0) -> str:
    """The pod's reply to `ExecService.session_line` for a pane of `rows`, the first `history` of them scrolled off
    and the cursor on visible row `cursor`. `marked`: the indexes of the rows tmux marks as wrapped onto the next."""
    k, wrapped = S.LINE_HISTORY_ROWS, set(marked)
    height, kept = len(rows) - history, min(history, S.LINE_HISTORY_ROWS)
    read = range(history - kept, len(rows))
    joined = "".join(rows[i] + ("" if i in wrapped and i + 1 < len(rows) else "\n") for i in read)
    each = [rows[0]] * (k - kept) + [rows[i] for i in read]
    return f"{height}\n{cursor} {width} {height} {history}\n{joined}" + "".join(r + "\n" for r in each)


def display_script(script: str, args: Iterable[str] = ()) -> str:
    """The script a display call runs in the pod, without the time limit it is wrapped in."""
    return [*args][-1] if script == BOUNDED else script


class VncPod(MemoryPod):
    """A `MemoryPod` with a display :2 and a VNC client: any other script is answered with the client's path."""

    def require_behind(self) -> None:
        """This pod has no gateway to stand behind."""

    def __init__(self) -> None:
        super().__init__(reply=lambda script, args: (0, "2\n" if script == OWN_DISPLAYS else "/usr/bin/vncviewer\n", ""))
        self.started: list[str] = []

    def sh(self, script: str, *, args: Iterable[str] = (), stdin: bytes | None = None) -> tuple[int, str, str]:
        args = list(args)
        return super().sh(display_script(script, args), args=args, stdin=stdin)

    def job_start(self, command: str, **kw: Any) -> str:
        self.started.append(command)
        return "j1"

    def pod_lock(self, name: str) -> contextlib.AbstractContextManager[None]:
        return contextlib.nullcontext()


class ShellPane(Sessions):
    """A shell line editor: the caret keys move, Tab completes from `completions`, Ctrl-C drops the line. The line shown
    differs from the keys sent."""
    def __init__(self, name: str, completions: dict[str, str] | None = None):
        super().__init__(name)
        self.completions = completions or {}
        self.line, self.caret = "", 0
        self.submitted: list[str] = []
        self.captures = 0
        self.fail = False

    def _insert(self, s: str) -> None:
        self.line = self.line[:self.caret] + s + self.line[self.caret:]
        self.caret += len(s)

    def session_send(self, name, text, *, enter=True, worker_id="operator"):
        super().session_send(name, text, enter=enter, worker_id=worker_id)
        keys, i = text + ("\r" if enter else ""), 0
        while i < len(keys):
            if keys.startswith(("\x1b[D", "\x1b[C"), i):
                self.caret = max(0, min(len(self.line), self.caret + (1 if keys[i + 2] == "C" else -1)))
                i += 3
                continue
            ch, i = keys[i], i + 1
            if ch in "\r\n":
                self.submitted.append(self.line)
                self.line, self.caret = "", 0
            elif ch == "\x03":
                self.line, self.caret = "", 0
            elif ch == "\t":
                word = self.line[:self.caret].rsplit(" ", 1)[-1]
                self._insert(self.completions.get(word, word)[len(word):])
            else:
                self._insert(ch)

    def session_line(self, name):
        self.captures += 1
        if self.fail:
            raise ExecError("can't find pane: magi-s")
        return "[exegol] /workspace # " + self.line


class VimPane(Sessions):
    """vim in a pane, whose keys are no shell line: `i` inserts until Escape, `:` opens the command line that Enter
    runs."""
    def __init__(self, name: str):
        super().__init__(name)
        self.mode, self.text, self.cmd = "normal", "", ""
        self.ran: list[str] = []
        self.captures = 0

    def session_send(self, name, text, *, enter=True, worker_id="operator"):
        super().session_send(name, text, enter=enter, worker_id=worker_id)
        for ch in text + ("\r" if enter else ""):
            if self.mode == "insert":
                if ch == "\x1b":
                    self.mode = "normal"
                else:
                    self.text += ch
            elif self.mode == "cmdline":
                if ch in "\r\n":
                    self.ran.append(self.cmd)
                    self.mode, self.cmd = "normal", ""
                else:
                    self.cmd += ch
            elif ch == "i":
                self.mode = "insert"
            elif ch == ":":
                self.mode, self.cmd = "cmdline", ":"

    def session_line(self, name):
        self.captures += 1
        return {"cmdline": self.cmd, "insert": "-- INSERT --"}.get(self.mode, "~")


class EditorPane(Sessions):
    """A shell line editor with the keys whose effect shells were seen to differ on (readline, zsh under oh-my-zsh, the
    terminal's own flush at Ctrl-Z)."""
    def __init__(self, name: str):
        super().__init__(name)
        self.line = ""
        self.submitted: list[str] = []
        self.captures = 0

    def session_send(self, name, text, *, enter=True, worker_id="operator"):
        super().session_send(name, text, enter=enter, worker_id=worker_id)
        unread, dropped = self.line, False
        for k, ch in enumerate(text):
            if dropped:
                dropped = False
            elif ch in "\r\n":
                self.submitted.append(self.line)
                self.line = unread = ""
            elif ch == "\x03":                          # drops the line, and the key after it in the same send
                self.line, unread, dropped = "", "", k + 1 < len(text)
            elif ch == "\x1a":                          # the terminal flushes what the shell has not read
                self.line = unread
            elif ch == "\x17":                          # zsh's backward-kill-word, WORDCHARS empty as in oh-my-zsh
                self.line = re.sub(r"[A-Za-z0-9]*[^A-Za-z0-9]*$", "", self.line, count=1)
            elif ch == "\x7f":                          # readline deletes the character under a zero-width one too
                while self.line and unicodedata.category(self.line[-1]) in ("Mn", "Me", "Cf"):
                    self.line = self.line[:-1]
                self.line = self.line[:-1]
            # zsh's magic-space, bound by oh-my-zsh: `!$` becomes the last word of the line submitted before
            elif ch == " " and (m := re.search(r"!\$(?::s/([^/]*)/([^/]*)/)?", self.line)) and self.submitted:
                word = self.submitted[-1].split()[-1].replace(m.group(1) or "", m.group(2) or "", 1)
                self.line = self.line[:m.start()] + word + self.line[m.end():] + ch
            else:
                self.line += ch
        if enter:
            self.submitted.append(self.line)
            self.line = ""

    def session_line(self, name):
        self.captures += 1
        return "$ " + self.line


def local_docker_service(tmp: str) -> ExecService:
    """An `ExecService` whose docker execs run on this host, the pod's /tmp at `tmp`."""
    client = Client(lambda name: SimpleNamespace(id=name), api=LocalDockerApi(tmp))
    return ExecService("exegol-acme", client=cast(Any, client))


@contextlib.contextmanager
def x_server(monkeypatch, tmp: Path, program: str) -> Iterator[None]:
    """A stand-in X server on PATH: run with `:N` it writes its pid to `.X<N>-lock` under `tmp` and stays. Those
    started are killed when the block ends."""
    started = tmp / "x-servers"
    stub_programs(monkeypatch, tmp, {program: (
        f"echo $$ >> {shlex.quote(str(started))}\n"
        f"printf '%10d\\n' $$ > {shlex.quote(str(tmp))}/.X\"${{1#:}}\"-lock\n"
        "exec python3 -c 'import time; time.sleep(60)' \"$@\"")})
    try:
        yield
    finally:
        for pid in started.read_text().split() if started.exists() else ():
            with contextlib.suppress(ProcessLookupError):
                os.kill(int(pid), signal.SIGKILL)


class GuiPod:
    """The exec surface `GuiService` uses, with a 1600x1000 display :2. Every call but `job_start` takes `delay`
    seconds. `pod_lock` is the real one, its flock run on this host over `tmp`."""

    def __init__(self, image: bytes = b"\xff\xd8jpeg", delay: float = 0.0, tmp: str | None = None,
                 viewer: str = "/usr/bin/vncviewer", windows: str = "Remote Desktop\nTerminal\n"):
        self.container_name = "exegol-acme"
        self.image, self.delay, self.viewer, self.windows = image, delay, viewer, windows
        if tmp is None:
            tmp = tempfile.mkdtemp(prefix="magi-gui-pod-")
            weakref.finalize(self, shutil.rmtree, tmp, ignore_errors=True)    # only a directory this pod made
        self.tmp = tmp
        self.calls: list[tuple[str, list[str], bytes | None]] = []
        self.stamps: list[tuple[int, str]] = []
        self.files: dict[str, str] = {}
        self.jobs: list[tuple[str, str, str]] = []
        self.saved: dict[str, bytes] = {}         # the bytes `put_file` was given, by path
        self._put = re.compile(r"printf '%s\\n' ([0-9.]+) > (\S+);")
        self._cat = re.compile(r"cat (\S+) 2>/dev/null")

    def require_behind(self) -> None:
        """This pod has no gateway to stand behind."""

    def sh(self, script, *, args=(), stdin=None) -> tuple[int, str, str]:
        script = display_script(script, args)
        self.stamps.append((time.monotonic_ns(), script))
        self.calls.append((threading.current_thread().name, ["sh", "-c", script, *args], stdin))
        time.sleep(self.delay)
        if script == OWN_DISPLAYS:
            return 0, "2\n", ""
        if "getdisplaygeometry" in script:
            return 0, "1600 1000\n", ""
        if "getwindowname" in script:
            return 0, self.windows, ""
        if "command -v vncviewer" in script:
            return 0, self.viewer + "\n", ""
        if m := self._put.search(script):
            self.files[m.group(2)] = m.group(1)
        if "import -window root" in script:
            return 0, base64.b64encode(self.image).decode(), ""
        if m := self._cat.search(script):
            return 0, self.files.get(m.group(1), ""), ""
        return 0, "", ""

    def put_file(self, path: str, data: bytes, *, parents: bool = True) -> str:
        self.stamps.append((time.monotonic_ns(), f"put_file {path}"))
        self.calls.append((threading.current_thread().name, ["put_file", path], data))
        time.sleep(self.delay)
        self.saved[path] = data
        return path

    def job_start(self, command: str, worker_id: str = "", label: str = "") -> str:
        self.jobs.append((command, label, worker_id))
        return "j1"

    def pod_lock(self, name):
        return local_docker_service(self.tmp).pod_lock(name)


def gui_over(pod, worker_id: str = "w1") -> GuiService:
    """A `GuiService` on `pod` that has found its display (:2) and its tools already."""
    g = GuiService(pod, worker_id)
    g._display, g._tools_ok = ":2", True
    return g
