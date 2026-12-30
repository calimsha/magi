"""The operator's tool manifest (`content/tools.yaml`) as the harness reads it, the gate that asks for an install, and
the install itself on the host (docs/provisioning.md).

A request names a manifest id, Debian packages or the requirements of an audited project, never a path, a URL, an index
or an option. An install begins only once the request is approved, or as `magi pod up` installs what a kind of work
declares. The harness runs one install on a host at a time; the script run by hand takes no lock."""
from __future__ import annotations

import contextlib
import fcntl
import os
import re
import secrets
import signal
import subprocess
import time
from collections.abc import Callable, Iterable, Mapping, Sequence
from pathlib import Path
from types import MappingProxyType
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from magi.config import exegol as host_exegol
from magi.config.exegol import MY_RESOURCES_DIR
from magi.config.paths import content_dir
from magi.fileio import PRIVATE_FILE, flock_wait, private_dir
from magi.state import gate_ask as GA
from magi.yamlio import load

from .requirements import PROJECT_ROOT, PYPI_HOSTS, ProjectVenv

MANIFEST_FILE = "tools.yaml"          # under content/
ID_RE = re.compile(r"[a-z0-9][a-z0-9_-]{0,39}")
POD_MOUNT = MY_RESOURCES_DIR          # where every pod mounts My-Resources; its bin/ is on the pod's PATH
REASON_MAX = 200                      # characters of a worker's reason that the gate step keeps
PACKAGE_RE = re.compile(r"[a-z0-9][a-z0-9+.-]+")   # a Debian package name: no option, path, URL or shell text
PACKAGES_MAX = 20                     # names one packages request may carry
PIN_SHOWN = 120                       # characters of a pin the gate step shows: a shared venv's lists every library
REQUIREMENTS_SHOWN = 300             # characters of the requirement list the gate step shows
_COMMIT_PIN_RE = re.compile(r"[0-9a-f]{40}(?![0-9a-zA-Z])")
_SHA256_RE = re.compile(r"[0-9a-f]{64}")
_INTERPRETER_RE = re.compile(r" py=\S+")
TOOLCHAIN = "toolchain-"              # the id prefix of a language's toolchain, the one kind of entry that lists languages

Method = Literal["release", "source", "pip", "venv", "apt"]
# what each install method does, as the gate step names it
METHODS: Mapping[Method, str] = MappingProxyType({
    "release": "a release download checked against its pinned sha256",
    "source": "built or fetched from its pinned source",
    "pip": "a pip app in its own venv",
    "venv": "a shared Python venv of pinned libraries",
    "apt": "Debian packages queued for Exegol's apt at a new pod container's first start",
})

_STEP = "install tool "
_APPROVE = (" — approve: the host agent runs scripts/provision-tools.sh --only {id} --apply (My-Resources is shared by "
            "every pod); deny: the worker goes on without it")
_STEP_RE = re.compile(rf"{_STEP}(?P<id>{ID_RE.pattern}) .*" + re.escape(_APPROVE).replace(r"\{id\}", "(?P=id)"),
                      re.DOTALL)
_PACKAGES = "install packages "
_IN_POD = (" — approve: the host agent runs apt-get install in this engagement's running pod and queues the packages "
           "in My-Resources for new pods; deny: the worker goes on without them")
_POD_RE = re.compile(rf"(?:{_STEP}(?P<id>{ID_RE.pattern}) .*?|{_PACKAGES}(?P<names>[a-z0-9+. -]+?) )into the running "
                     r"pod \(.*" + re.escape(_IN_POD), re.DOTALL)
_PROJECT = "install the Python requirements of "
_IN_VENV = (" — approve: the host agent runs pip in this engagement's running pod, from PyPI only, into that venv; "
            "deny: the worker goes on without them")
_PROJECT_RE = re.compile(rf"{re.escape(_PROJECT)}(?P<project>{re.escape(PROJECT_ROOT)}/\S+) \(.*{re.escape(_IN_VENV)}",
                         re.DOTALL)
_NAME_RE = re.compile(r"[A-Za-z0-9._-]+")
_PYTHON_RE = re.compile(r"bin/python3?")
_UPSTREAM_KINDS = ("github", "pypi", "npm", "rubygems", "url")
Reader = Literal["gcloud", "dotnet", "openshift"]     # a vendor's own release listing, read by `pods/pins/upstream.py`
_REPO_RE = re.compile(r"[A-Za-z0-9_-][A-Za-z0-9_.-]*/[A-Za-z0-9_-][A-Za-z0-9_.-]*")
_PACKAGE_RE = re.compile(r"(?:@[a-z0-9_-][a-z0-9._-]*/)?[A-Za-z0-9_-][A-Za-z0-9._-]*")


class Upstream(BaseModel):
    """Where a pinned entry's releases are listed: in one of these places."""
    model_config = ConfigDict(extra="forbid", frozen=True)

    github: str | None = None       # <owner>/<repo>
    pypi: str | None = None
    npm: str | None = None
    rubygems: str | None = None
    url: str | None = None          # a vendor's own listing, which `reader` reads
    reader: Reader | None = None

    @model_validator(mode="after")
    def _one(self) -> Upstream:
        named = [k for k in _UPSTREAM_KINDS if getattr(self, k) is not None]
        if len(named) != 1:
            raise ValueError(f"an upstream names one of {', '.join(_UPSTREAM_KINDS)}")
        if (self.url is None) != (self.reader is None):
            raise ValueError("a url upstream names its reader, and no other upstream names one")
        if self.url is not None and not self.url.startswith("https://"):
            raise ValueError(f"upstream url {self.url!r} is not https")
        if self.github is not None and not _REPO_RE.fullmatch(self.github):
            raise ValueError(f"upstream github {self.github!r} is not <owner>/<repo>")
        if named[0] in ("pypi", "npm", "rubygems") and not _PACKAGE_RE.fullmatch(self.value):
            raise ValueError(f"upstream {named[0]} {self.value!r} is not a package name")
        return self

    @property
    def kind(self) -> str:
        """`github`, `pypi`, `npm`, `rubygems`, or the reader of a `url`."""
        return self.reader or next(k for k in _UPSTREAM_KINDS if getattr(self, k) is not None)

    @property
    def value(self) -> str:
        """The repository, the package name or the listing's URL."""
        return next(str(getattr(self, k)) for k in _UPSTREAM_KINDS if getattr(self, k) is not None)


class ToolSpec(BaseModel):
    """An entry of the manifest. A `venv` entry names its `venv`, an `apt` entry neither that nor a `command`, and any
    other its `command`."""
    model_config = ConfigDict(extra="forbid", frozen=True)

    id: str
    method: Method
    version: str = Field(min_length=1)                              # the pin; of an apt entry the list of its packages
    sha256: str | None = None                                       # of the file a hashed pin downloads
    provenance: str | None = Field(default=None, min_length=1)      # what vouches for the hash (`PROVENANCES`)
    tag: str | None = Field(default=None, min_length=1)             # the release tag of a commit pin; None: it has none
    upstream: Upstream | Literal["none"] | None = None              # "none": there is no release line to follow
    hosts: tuple[str, ...] = Field(min_length=1)                    # what the install contacts
    command: str | None = None                                      # linked into bin/ of My-Resources
    venv: str | None = None                                         # its name under venvs/ of My-Resources
    python: str = "bin/python3"                                     # of the venv
    languages: tuple[str, ...] = ()     # a toolchain's: the names a map component may give the language it builds

    @model_validator(mode="after")
    def _where(self) -> ToolSpec:
        if not ID_RE.fullmatch(self.id):
            raise ValueError(f"tool id {self.id!r} must match {ID_RE.pattern}")
        want = {"venv": "venv", "apt": None}.get(self.method, "command")
        have = [f for f in ("command", "venv") if getattr(self, f) is not None]
        if have != ([want] if want else []):
            raise ValueError(f"{self.id}: a {self.method} entry names {want or 'neither command nor venv'}")
        for name in have:
            if not _NAME_RE.fullmatch(getattr(self, name)):
                raise ValueError(f"{self.id}: {name} {getattr(self, name)!r} is not a bare name")
        if not _PYTHON_RE.fullmatch(self.python):
            raise ValueError(f"{self.id}: python {self.python!r} is not bin/python or bin/python3")
        if bad := [p for p in self.packages if not PACKAGE_RE.fullmatch(p)]:
            raise ValueError(f"{self.id}: {bad[0]!r} is not a Debian package name ({PACKAGE_RE.pattern})")
        return self

    @model_validator(mode="after")
    def _pinned(self) -> ToolSpec:
        """A digest is 64 hex digits and says what vouches for it. Only a commit has a tag."""
        if (self.sha256 is None) != (self.provenance is None):
            raise ValueError(f"{self.id}: sha256 and provenance go together")
        if self.sha256 is not None and not _SHA256_RE.fullmatch(self.sha256):
            raise ValueError(f"{self.id}: sha256 {self.sha256!r} is not 64 lower-case hex digits")
        if self.tag is not None and not _COMMIT_PIN_RE.match(self.version):
            raise ValueError(f"{self.id}: only a commit pin has a tag")
        return self

    @model_validator(mode="after")
    def _languages(self) -> ToolSpec:
        """Only a toolchain lists `languages`, each a lower-case name."""
        if self.languages and not self.id.startswith(TOOLCHAIN):
            raise ValueError(f"{self.id}: only a {TOOLCHAIN}* entry lists languages")
        if bad := [n for n in self.languages if not n or n != n.strip().lower()]:
            raise ValueError(f"{self.id}: language {bad[0]!r} is not a lower-case name")
        return self

    @property
    def probe(self) -> str | None:
        """The file the install leaves, relative to My-Resources. None for an apt entry."""
        if self.command is not None:
            return f"bin/{self.command}"
        return f"venvs/{self.venv}/{self.python}" if self.venv is not None else None

    @property
    def packages(self) -> tuple[str, ...]:
        """The Debian packages of an `apt` entry, none for any other method."""
        return tuple(self.version.split()) if self.method == "apt" else ()

    def where(self) -> str:
        """How a pod finds the tool once installed."""
        # The directory and the name stand apart: the secret detector would read a long absolute path as a secret.
        if self.command is not None:
            return f"on PATH as `{self.command}` (check `command -v {self.command}`; it is in {POD_MOUNT}/bin)"
        if self.venv is not None:
            return f"the Python venv `{self.venv}` in {POD_MOUNT}/venvs: run its `{self.python}` by its absolute path"
        return "installed by apt-get in the running pod; My-Resources (setup/apt/packages.list) queues it for new pods"

    def pin(self) -> str:
        """The pin as a gate step shows it, at most PIN_SHOWN characters. The word `commit` before a commit id keeps the
        secret detector from reading it as a secret."""
        shown = self.version if len(self.version) <= PIN_SHOWN else self.version[:PIN_SHOWN].rsplit(" ", 1)[0] + " …"
        return f"commit {shown}" if _COMMIT_PIN_RE.match(shown) else shown


def manifest(path: Path | None = None) -> dict[str, ToolSpec]:
    """The manifest at `path`, by default the content directory's, by id in file order. OSError when it cannot be read,
    ValueError when it is no manifest."""
    p = path if path is not None else content_dir() / MANIFEST_FILE
    doc = _document(p)
    if not isinstance(doc, dict) or not doc:
        raise ValueError(f"{p}: not a mapping of tool ids")
    try:
        specs = {str(k): ToolSpec(id=str(k), **(v if isinstance(v, dict) else {})) for k, v in doc.items()}
    except ValidationError as e:
        raise ValueError(f"{p}: {e}") from None
    return _languages_once(p, specs)


def _languages_once(p: Path, specs: dict[str, ToolSpec]) -> dict[str, ToolSpec]:
    """`specs`, or a ValueError when two of them list the same language."""
    owner: dict[str, str] = {}
    for spec in specs.values():
        for name in spec.languages:
            if (other := owner.setdefault(name, spec.id)) != spec.id:
                raise ValueError(f"{p}: {spec.id}: language {name!r} is listed by {other} too")
    return specs


def _document(p: Path) -> Any:
    """The document at `p`. ValueError with the parser's position when it is no YAML."""
    try:
        return load(p.read_text())
    except yaml.YAMLError as e:
        raise ValueError(f"{p}: not YAML: {' '.join(str(e).split())[:300]}") from None


# ---------------------------------------------------------------- installing on the host

PROVISION_SCRIPT = Path("scripts") / "provision-tools.sh"   # under the repo
MANIFEST = Path("content") / MANIFEST_FILE      # under the repo: the manifest the script reads
MARKER_DIR = ".provisioned"          # under My-Resources: `<id>` holds the pin the script installed
INSTALL_TIMEOUT = 1800.0             # seconds one install may run, and the longest one install waits for another
INSTALL_KILL_GRACE = 10.0            # seconds a timed-out install's process group gets after SIGTERM, then after SIGKILL
INSTALL_TAIL = 4000                  # characters of an install's output its result keeps
INSTALL_LOCK = Path(".magi") / "install.lock"   # under the repo: the flock of the harness's installs
_INSTALL_ENV_DROP = ("MAGI_AGENT_TOKEN", "MAGI_AGENT_INSTALL_TOKEN", "MAGI_WEB_TOKEN", "MAGI_SERPAPI_KEY", "MAGI_SERPER_KEY",
                     "MAGI_BRAVE_KEY", "MAGI_GITHUB_TOKEN", "MAGI_NVD_KEY")   # an install needs none

Audit = Callable[..., None]          # (outcome, detail, status, **extra): writes the audit line of an install


class InstallRefused(Exception):
    """An install that did not run. `status` and `detail` are what the host agent answers."""

    def __init__(self, status: int, detail: str):
        super().__init__(detail)
        self.status, self.detail = status, detail


def _run(argv: list[str], cwd: Path, timeout: float) -> dict[str, Any]:
    """Run an install command in a process group of its own, without MAGI's tokens and keys in its environment. Past
    `timeout` the group gets SIGTERM, then SIGKILL, and `code` is None."""
    env = {k: v for k, v in os.environ.items() if k not in _INSTALL_ENV_DROP}
    t0 = time.monotonic()
    p = subprocess.Popen(argv, cwd=cwd, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                         stderr=subprocess.STDOUT, text=True, start_new_session=True)
    timed_out, out = False, ""
    try:
        out, _ = p.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        for sig in (signal.SIGTERM, signal.SIGKILL):
            with contextlib.suppress(ProcessLookupError):
                os.killpg(p.pid, sig)
            try:
                out, _ = p.communicate(timeout=INSTALL_KILL_GRACE)
                break
            except subprocess.TimeoutExpired:
                continue
    return {"code": None if timed_out else p.returncode, "tail": (out or "")[-INSTALL_TAIL:],
            "seconds": round(time.monotonic() - t0, 1), "timed_out": timed_out}


def install(repo: Path, argvs: Sequence[Sequence[str]], audit: Audit, *, subject: str,
            timeout: float | None = None, **extra: Any) -> dict[str, Any]:
    """Run the commands `argvs` in `repo`, without a shell, as one install within one `timeout`, up to the first that
    fails. It leaves exactly one audit line, and so does an InstallRefused. `code` is None when it timed out."""
    lock = repo / INSTALL_LOCK
    try:
        private_dir(lock.parent)
        fd = os.open(lock, os.O_RDWR | os.O_CREAT, PRIVATE_FILE)
    except OSError as e:
        audit("error", f"{subject}: {type(e).__name__}", 503, **extra)
        raise InstallRefused(503, f"the install lock {lock} cannot be opened: {e}") from None
    try:
        if not flock_wait(fd, fcntl.LOCK_EX, INSTALL_TIMEOUT):
            audit("refused", f"{subject}: another install is still running", 409, **extra)
            raise InstallRefused(409, "another install is still running")
        t0 = time.monotonic()
        limit = INSTALL_TIMEOUT if timeout is None else timeout
        tails: list[str] = []
        code: int | None = 0
        timed_out = False
        for argv in argvs:
            try:
                r = _run(list(argv), repo, max(limit - (time.monotonic() - t0), 0.0))
            except OSError as e:
                audit("error", f"{subject}: {type(e).__name__}", 503, **extra)
                raise InstallRefused(503, f"{argv[0]} did not start: {e}") from None
            tails.append(r["tail"])
            code, timed_out = r["code"], r["timed_out"]
            if code != 0:
                break
    finally:
        os.close(fd)
    seconds = round(time.monotonic() - t0, 1)
    how = "timed out" if timed_out else f"exit {code}"
    audit("ok" if code == 0 else "error", f"{subject}: {how} in {seconds:.0f}s", 200, **extra, code=code,
          seconds=seconds, timed_out=timed_out)
    return {"code": code, "tail": "".join(tails)[-INSTALL_TAIL:], "seconds": seconds, "timed_out": timed_out}


def install_tools(repo: Path, ids: Sequence[str], audit: Audit, *, image: str | None = None) -> dict[str, Any]:
    """`install` of manifest ids by the script of `repo`. An id the manifest lacks is refused, so nothing else reaches
    the script. The tools are built in `image`; None: in the image the host's pods are created from."""
    subject = ",".join(ids)
    try:
        known = manifest(repo / MANIFEST)
    except (OSError, ValueError) as e:
        audit("error", "the tool manifest cannot be read", 503)
        raise InstallRefused(503, f"the tool manifest cannot be read: {str(e)[:200]}") from None
    unknown = [i for i in ids if i not in known]
    if unknown:
        audit("refused", f"unknown tool id {unknown[0][:40]!r}", 400)
        raise InstallRefused(400, f"unknown tool id {unknown[0][:40]!r}: not in content/tools.yaml")
    script = repo / PROVISION_SCRIPT
    if not script.is_file() or not os.access(script, os.X_OK):
        audit("error", f"{subject}: {PROVISION_SCRIPT} is missing or not executable", 503, tool=subject)
        raise InstallRefused(503, f"{script} is missing or not executable")
    argv = [str(script), "--only", subject, "--apply", "--image", image or host_exegol.default_image()]
    return install(repo, [argv], audit, subject=subject, tool=subject)


def unprovisioned(ids: Iterable[str], known: Mapping[str, ToolSpec], my_resources: Path) -> list[str]:
    """Those of `ids` that `my_resources` does not hold at the manifest's pin. An id the manifest lacks is among them,
    for `install_tools` to refuse."""
    def held(i: str) -> bool:
        try:
            return i in known and _at_pin(known[i], (my_resources / MARKER_DIR / i).read_text())
        except OSError:
            return False
    return [i for i in dict.fromkeys(ids) if not held(i)]


def _at_pin(spec: ToolSpec, marker: str) -> bool:
    """Whether `marker`, the text of a MARKER_DIR file, records the pin of `spec`. The `py=` word is not compared: the
    script writes the interpreter of the image it built in."""
    recorded, pinned = (_INTERPRETER_RE.sub("", pin) for pin in (marker.rstrip("\n"), spec.version))
    return recorded == pinned


# $1 is a sentinel, each other argument `apt:<packages>` or `marker:<id>`. A sentinel line stands before each answer and
# after the last. The manifest's names are checked as it loads, so the unquoted list splits into names alone.
HELD_SH = ('s=$1; shift; set -f; for a; do echo "$s"; case $a in '
           "apt:*) dpkg-query -W -f='${Package} ${db:Status-Status}\\n' ${a#apt:} 2>/dev/null;; "
           f'marker:*) cat "{POD_MOUNT}/{MARKER_DIR}/${{a#marker:}}" 2>/dev/null; echo;; esac; done; echo "$s"')


def held_in_pod(specs: Iterable[ToolSpec], sh: Callable[..., tuple[int, str, str]]) -> set[str]:
    """The ids of `specs` that the running pod holds, read in one call of `sh`. An answer that is not whole holds none.
    An `apt` entry is asked of dpkg, since its marker says only that the packages are queued for new pods."""
    specs = list(specs)
    if not specs:
        return set()
    sentinel = f"__MAGI_HELD_{secrets.token_hex(8)}__"
    _code, out, _err = sh(HELD_SH, args=[sentinel, *(f"apt:{' '.join(s.packages)}" if s.method == "apt"
                                                      else f"marker:{s.id}" for s in specs)])
    answers = out.split(f"{sentinel}\n")
    if len(answers) != len(specs) + 2 or answers[0] or answers[-1]:
        return set()

    def held(spec: ToolSpec, text: str) -> bool:
        if spec.method != "apt":
            return _at_pin(spec, text)
        installed = {f[0] for line in text.splitlines() if len(f := line.split()) == 2 and f[1] == "installed"}
        return installed.issuperset(spec.packages)
    return {s.id for s, text in zip(specs, answers[1:-1], strict=True) if held(s, text)}


def unknown_text(tool: str, known: Mapping[str, ToolSpec]) -> str:
    """Why `tool` cannot be requested, with every id that can and how to ask for what has none."""
    return (f"{tool[:60]!r} is not in the operator's tool manifest (content/tools.yaml); its ids: {', '.join(known)}. "
            "tool_request also takes Debian `packages` and, on a code audit, a requirements file as `project`; ask for "
            "anything else with gate_request(kind=\"operator\")")


def toolchains_text(known: Mapping[str, ToolSpec]) -> str:
    """The manifest's toolchains with the languages of each, and how to ask for one. '' when there is none."""
    chains = [f"{i} ({', '.join(s.languages)})" for i, s in known.items() if i.startswith(TOOLCHAIN)]
    if not chains:
        return ""
    return ("Installable toolchains: " + ", ".join(chains) + ". One missing on `command -v` is requested with "
            f'`tool_request(tool="{TOOLCHAIN}<lang>", reason="…")` before its first build step.')


def request_name(facts: Mapping[str, Any]) -> str:
    """How texts name what the gate facts of a request ask for."""
    if packages := facts.get("packages"):
        return "packages " + " ".join(packages)
    if project := facts.get("project"):
        return f"project {project}"
    return str(facts.get("tool") or "?")


def package_refusal(packages: Sequence[str]) -> str | None:
    """Why Debian `packages` cannot be requested or installed, None when they can."""
    if not packages:
        return "packages: name the Debian packages to install"
    if len(packages) > PACKAGES_MAX:
        return f"packages: at most {PACKAGES_MAX} names per request ({len(packages)} given)"
    if bad := [p for p in packages if not PACKAGE_RE.fullmatch(p)]:
        return (f"not a Debian package name: {', '.join(repr(p[:60]) for p in bad[:5])} (a name matches "
                f"{PACKAGE_RE.pattern}: no option, path, URL or shell text)")
    return None


def apt_names(packages: Sequence[str] | None, tool: str | None) -> tuple[list[str], str | None]:
    """(the Debian names an install in a pod takes, why there are none): `packages`, or the list of apt entry `tool`,
    which PACKAGES_MAX does not bound."""
    if (packages is None) == (tool is None):
        return [], "name either packages or an apt entry of the tool manifest, not both"
    if tool is None:
        names = list(dict.fromkeys(packages or ()))
        return ([], why) if (why := package_refusal(names)) else (names, None)
    try:
        spec = manifest().get(tool)
    except (OSError, ValueError) as e:
        return [], f"the tool manifest cannot be read ({str(e)[:160]})"
    if spec is None or spec.method != "apt":
        return [], f"{tool!r} is not an apt entry of the tool manifest"
    return list(spec.packages), None


def request_step(wanted: ToolSpec | Sequence[str] | ProjectVenv, reason: str) -> str:
    """The gate step of a request: what is installed, where and from which hosts, the worker's reason, and what an
    approval runs."""
    why = " ".join(reason.split())[:REASON_MAX]
    if isinstance(wanted, ProjectVenv):
        return project_step(wanted, why)
    if isinstance(wanted, ToolSpec) and not wanted.packages:
        return (f"{_STEP}{wanted.id} {wanted.pin()} into My-Resources ({METHODS[wanted.method]}; install contacts "
                f"{', '.join(wanted.hosts)}): {why}" + _APPROVE.format(id=wanted.id))
    what, hosts = ((f"{_STEP}{wanted.id} {wanted.pin()}", ", ".join(wanted.hosts)) if isinstance(wanted, ToolSpec)
                   else (_PACKAGES + " ".join(wanted), "the pod's apt sources"))
    return f"{what} into the running pod (Debian packages; install contacts {hosts}): {why}{_IN_POD}"


def request_gate(si: str, wanted: ToolSpec | Sequence[str] | ProjectVenv, reason: str) -> dict[str, Any]:
    """The `gate.open` of a request on target `si`. Its facts hold what is asked for, which the install is made from."""
    fact: dict[str, Any]
    if isinstance(wanted, ProjectVenv):
        fact = {"project": wanted.project, "requirements": list(wanted.requirements)}
    else:
        fact = {"tool": wanted.id} if isinstance(wanted, ToolSpec) else {"packages": list(wanted)}
    return GA.gate("operator", si, request_step(wanted, reason), ask="tool", **fact)


def requested(step: str) -> str | None:
    """What a gate step asks to have installed, None unless the whole step has the shape `request_step` gives it: a
    question may mention an install."""
    if m := _PROJECT_RE.fullmatch(step):
        return request_name({"project": m["project"]})
    m = _STEP_RE.fullmatch(step) or _POD_RE.fullmatch(step)
    if m is None:
        return None
    found = m.groupdict()
    return found["id"] or request_name({"packages": found["names"].split()})


def project_step(plan: ProjectVenv, why: str) -> str:
    """The gate step of a project's requirements, for the worker's reason `why`."""
    shown = ", ".join(plan.requirements)
    if len(shown) > REQUIREMENTS_SHOWN:
        shown = shown[:REQUIREMENTS_SHOWN].rsplit(", ", 1)[0] + ", …"
    n = len(plan.requirements)
    return (f"{_PROJECT}{plan.project} ({n} requirement{'' if n == 1 else 's'} by name: {shown}) into the pod venv "
            f"{plan.venv} (pip; install contacts {', '.join(PYPI_HOSTS)}): {why}{_IN_VENV}")
