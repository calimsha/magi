"""The versions of the runners' components, their in-place updates and the image pins, and the reading of the live work
for which `maintenance.Stack` refuses an action.

An update installs an npm release as root inside the running container, and the next session uses it without a restart.
It is lost when the container is recreated, so `record_pin` writes the new version to harness.yaml and to the Dockerfile
ARG the next image is built from. The images others build are pinned by digest, in the Dockerfiles' FROM lines and in
compose.yaml, and nothing here rewrites those. A component the image was built without is never installed by an update
(`NotHeld`)."""
from __future__ import annotations

import logging
import os
import re
from collections.abc import Callable
from dataclasses import dataclass
from itertools import pairwise
from pathlib import Path
from typing import Any, NamedTuple

import httpx

from magi import yamlio
from magi.config.paths import harness_source
from magi.config.schema import load_harness
from magi.engagement.layout import MagiProcess, live_coordinators, magi_process

from . import health as H
from .base import RunnerUnavailable
from .runner_access import NotRunning, runner_exec, running_container

log = logging.getLogger(__name__)

PI_AUTH_DIR = "/opt/pi-ext/node_modules/@gotgenes/pi-anthropic-auth"
# what a version probe prints, exiting 0, when the runner's image does not hold the component
NOT_INSTALLED = "not installed"

# How each component tells its version, where its latest release is published and how it is updated in place. `update`
# runs in a root shell of the container, with `{version}` checked against TARGET_RE. A component the image may lack also
# has its directory there (`package`) and how to build an image that holds it (`build`).
RECIPES: dict[str, dict[str, Any]] = {
    "pi": {
        "version_cmd": ["pi", "--version"],
        "latest": ("https://registry.npmjs.org/@earendil-works%2Fpi-coding-agent/latest", "version"),
        "update": "export HOME=/root; npm install -g --ignore-scripts --no-audit --no-fund "
                  "@earendil-works/pi-coding-agent@{version} && pi --version",
    },
    "pi-auth": {
        "version_cmd": ["node", "-p", "require('fs').existsSync('" + PI_AUTH_DIR + "') ? require('" + PI_AUTH_DIR
                        + "/package.json').version : '" + NOT_INSTALLED + "'"],
        "package": PI_AUTH_DIR,
        "build": "set MAGI_PI_AUTH_EXTENSION=1 in .env and run ./start.sh --build",
        "latest": ("https://registry.npmjs.org/@gotgenes%2Fpi-anthropic-auth/latest", "version"),
        # the peers (pi-ai, pi-coding-agent) come from the running pi: --legacy-peer-deps keeps npm from adding copies
        "update": "export HOME=/root; cd /opt/pi-ext && npm install --omit=dev --ignore-scripts --legacy-peer-deps --no-audit "
                  "--no-fund @gotgenes/pi-anthropic-auth@{version} "
                  "&& node -e \"console.log(require('" + PI_AUTH_DIR + "/package.json').pi.extensions.join('\\n'))\" "
                  "> /opt/pi-ext/auth-entries.txt && cat /opt/pi-ext/auth-entries.txt "
                  "&& node -p \"require('" + PI_AUTH_DIR + "/package.json').version\"",
    },
}
# Driver → its updatable components, each (recipe key, harness.yaml pin key, title). The first is the runner's own CLI.
COMPONENTS: dict[str, list[tuple[str, str, str]]] = {
    "pi": [("pi", "cli_version", "CLI"), ("pi-auth", "extension_version", "Anthropic auth extension")],
}

# component → the Dockerfile and its ARG that hold its pin for image builds
ARG_PINS: dict[str, tuple[str, str]] = {
    "pi": ("docker/runner-pi/Dockerfile", "PI_VERSION"),
    "pi-auth": ("docker/runner-pi/Dockerfile", "PI_AUTH_VERSION"),
}


def _repo_path(harness_yaml, relative: str) -> Path:
    return Path(harness_yaml).resolve().parent / relative


def _resolved_in(harness_yaml, name: str) -> tuple[dict, tuple[str, str] | None]:
    """The runners of `harness_yaml`, or of the default configuration while that file is missing, and what `name`
    resolves to among them (`resolve`)."""
    runners = load_harness(harness_source(Path(harness_yaml)))["runtime"]["runners"]
    return runners, resolve(runners, name)


def _pinned_version(harness_yaml, comp: str) -> str | None:
    runners, hit = _resolved_in(harness_yaml, comp)
    pin = (runners.get(hit[0]) or {}).get(PIN_KEY_FOR[comp]) if hit else None
    return str(pin) if pin else None


def get_json(url: str, timeout: float) -> Any:
    r = httpx.get(url, timeout=timeout, headers={"Accept": "application/json", "User-Agent": "magi"}, follow_redirects=True)
    r.raise_for_status()
    return r.json()


# what a registry lookup raises: a failed request, a body that is no JSON (ValueError), or a reply without the version
# where it is looked for
REGISTRY_FAILURES = (httpx.HTTPError, OSError, ValueError, KeyError, TypeError, IndexError)


# ---------------------------------------------------------------- Dockerfile pins

# component → the runner field of harness.yaml that holds its pin
PIN_KEY_FOR = {comp: pin for comps in COMPONENTS.values() for comp, pin, _t in comps}


def read_arg(relative_dockerfile: str, arg_name: str, harness_yaml) -> str | None:
    """The default of the Dockerfile's `ARG <name>=` line, None when the line is missing."""
    m = re.search(rf"^ARG {arg_name}=(.*)$", _repo_path(harness_yaml, relative_dockerfile).read_text(), re.MULTILINE)
    return m.group(1).strip() if m else None


def write_arg_pin(relative_dockerfile: str, arg_name: str, version: str, harness_yaml) -> None:
    """Set the default of the Dockerfile's `ARG <name>=` line. It raises unless there is exactly one such line."""
    if version == "latest" or not TARGET_RE.fullmatch(version or ""):
        raise ValueError(f"refusing to pin non-version {version!r}")
    path = _repo_path(harness_yaml, relative_dockerfile)
    text = path.read_text()
    arg_re = re.compile(rf"^(ARG {arg_name}=).*$", re.MULTILINE)
    if len(arg_re.findall(text)) != 1:
        raise ValueError(f"{relative_dockerfile}: expected exactly one `ARG {arg_name}=` line")
    path.write_text(arg_re.sub(rf"\g<1>{version}", text, count=1))


def sync_arg_pins(harness_yaml) -> list[str]:
    """Bring the Dockerfiles' version ARGs in step with the pins of harness.yaml, and return a line for each one
    written. It works on the host alone: the stack's containers do not mount docker/."""
    done: list[str] = []
    for comp, (rel, arg) in ARG_PINS.items():
        version = _pinned_version(harness_yaml, comp)
        if not version or read_arg(rel, arg, harness_yaml) == version:
            continue
        write_arg_pin(rel, arg, version, harness_yaml)
        done.append(f"{comp}: {arg}={version}")
    return done


FROM_RE = re.compile(r"^FROM\s+(?:--platform=\S+\s+)?(\S+)", re.MULTILINE | re.IGNORECASE)
BASE_BUMP = ("bump a base digest: `docker pull <image:tag>` then `docker image inspect --format "
             "'{{index .RepoDigests 0}}' <image:tag>` and replace the @sha256 of the FROM line or compose.yaml image "
             "line (pins --sync never edits either)")
COMPOSE_FILE = "compose.yaml"


def base_images(harness_yaml) -> list[tuple[str, str, bool]]:
    """(Dockerfile, FROM reference, pinned by digest) for every FROM line under docker/."""
    root = _repo_path(harness_yaml, "docker")
    out: list[tuple[str, str, bool]] = []
    for path in sorted(root.glob("*/Dockerfile")):
        rel = str(path.relative_to(root.parent))
        out.extend((rel, ref, "@sha256:" in ref) for ref in FROM_RE.findall(path.read_text()))
    return out


def compose_images(harness_yaml) -> list[tuple[str, str, bool]]:
    """(service, image, pinned by digest) for every image of compose.yaml that no service of the file builds."""
    path = _repo_path(harness_yaml, COMPOSE_FILE)
    doc = yamlio.load(path.read_text()) or {}
    services = {name: svc or {} for name, svc in (doc.get("services") or {}).items()}
    # compose names a built image `<project>-<service>` when the service has no `image:`
    project = doc.get("name") or path.parent.name
    built = {svc.get("image") or f"{project}-{name}" for name, svc in services.items() if "build" in svc}
    return [(name, ref, "@sha256:" in ref) for name, svc in services.items()
            if (ref := svc.get("image")) and ref not in built]


def pin_report(harness_yaml) -> list[tuple[str, bool]]:
    """A (line, ok) for every pin: each version ARG against harness.yaml, and whether each image is pinned by digest.
    It reads files alone and asks no registry."""
    out: list[tuple[str, bool]] = []
    for comp, (rel, arg) in ARG_PINS.items():
        yaml_pin = _pinned_version(harness_yaml, comp)
        arg_pin = read_arg(rel, arg, harness_yaml)
        out.append((f"{comp:11s} harness={yaml_pin!s:10s} Dockerfile {arg}={arg_pin!s:10s}", yaml_pin == arg_pin))
    for rel, ref, pinned in base_images(harness_yaml):
        out.append((f"{rel:36s} FROM {ref}" + ("" if pinned else "  (not pinned by digest)"), pinned))
    for service, ref, pinned in compose_images(harness_yaml):
        out.append((f"{COMPOSE_FILE + ' ' + service:36s} image {ref}" + ("" if pinned else "  (not pinned by digest)"),
                    pinned))
    return out


def runner_components(rcfg: dict) -> list[tuple[str, str, str]]:
    """The runner's updatable components, as in COMPONENTS; the first is its own CLI."""
    return list(COMPONENTS.get(rcfg.get("driver") or "", []))


def resolve(runners: dict, name: str) -> tuple[str, str] | None:
    """The (runner, component) an update target names: a runner's name stands for its own CLI, a component's for that
    component on the first runner that carries it. None when it is neither."""
    if name in runners:
        return name, runner_components(runners[name] or {})[0][0]
    return next(((r, name) for r, rc in runners.items()
                 if any(key == name for key, _pin, _t in runner_components(rc or {}))), None)


VERSION_RE = re.compile(r"\d+\.\d+\.\d+(?:[-.][0-9A-Za-z.]+)?")
# The versions an update takes: `latest`, or a semver with an optional suffix. The text comes from a form or from a
# registry's answer and goes into a root `sh -c`, so it is matched with `fullmatch`: no text may follow the version.
TARGET_RE = re.compile(r"latest|\d+\.\d+\.\d+(?:[-+.][0-9A-Za-z.]+)?")


@dataclass
class RunnerVersion:
    runner: str
    container: str
    status: str
    installed: str | None = None
    pinned: str | None = None
    latest: str | None = None
    error: str | None = None
    component: str | None = None    # its recipe key; None: the runner's own CLI
    title: str = "CLI"
    conform: str | None = None      # what `health.runner_conform` says of its runner
    missing: str | None = None      # the image does not hold the component: why, and how to build it in

    @property
    def outdated(self) -> bool | None:
        if not self.installed or not self.latest:
            return None
        return version_of(self.installed) != version_of(self.latest)


def version_of(text: str | None) -> str | None:
    """The first release number (x.y.z with its suffix) in `text`, else the text itself; None for no text."""
    if not (text or "").strip():
        return None
    m = VERSION_RE.search(text or "")
    return m.group(0) if m else (text or "").strip()


def recipe_for(name: str) -> dict[str, Any]:
    return RECIPES.get(name, {})


class NotHeld(LookupError):
    """An update of a component the runner's image does not hold. Nothing was installed."""


def not_held(name: str) -> str:
    """Why component `name` is not installed, and how to build an image that holds it."""
    return f"the runner image was built without it: {recipe_for(name)['build']}"


class Installed(NamedTuple):
    """What a component's version probe found."""
    status: str                     # the container's
    version: str | None = None
    error: str | None = None
    held: bool = True               # False only when the probe answered that the image lacks the component


def installed_version(client, rcfg: dict, name: str) -> Installed:
    """The version of component `name` in the runner configured as `rcfg`."""
    try:
        c = running_container(client, rcfg["container"])
    except NotRunning as e:                      # a state to show, not a failure
        return Installed(e.status, error=str(e)[:120] if e.status == "absent" else None)
    except RunnerUnavailable as e:
        return Installed("absent", error=str(e)[:120])
    cmd = recipe_for(name).get("version_cmd")
    if not cmd:
        return Installed(c.status, error="no version command")
    code, out = runner_exec(c, list(cmd))
    txt = out.strip()
    if code != 0:
        return Installed(c.status, error=txt[-120:])
    if txt == NOT_INSTALLED:
        return Installed(c.status, held=False)
    return Installed(c.status, version_of(txt))


# `sh -c _ABSENT_PATHS sh <path>...` prints the paths the container does not hold, one a line
_ABSENT_PATHS = 'for p; do [ -e "$p" ] || echo "$p"; done; true'


def absent_paths(client, rcfg: dict) -> list[tuple[str, str | None]]:
    """The extensions the runner's `command` loads by absolute path that its container does not hold, each with why when
    it belongs to a component. A runner that does not run has none."""
    argv = list(rcfg.get("command") or [])
    paths = [p for flag, p in pairwise(argv) if flag in ("-e", "--extension") and p.startswith("/")]
    if not paths:
        return []
    try:
        c = running_container(client, rcfg["container"])
    except NotRunning:
        return []
    gone = runner_exec(c, ["sh", "-c", _ABSENT_PATHS, "sh", *paths])[1].splitlines()
    return [(p, _package_note(p)) for p in paths if p in gone]


def _package_note(path: str) -> str | None:
    """Why the component that `path` belongs to is not installed, None when it belongs to none."""
    return next((not_held(k) for k, r in RECIPES.items() if r.get("package") and path.startswith(r["package"] + "/")),
                None)


def latest_version(name: str, *, timeout: float = 6.0) -> str | None:
    """The latest release of component `name`, from the first source of its recipe that answers."""
    spec = recipe_for(name).get("latest")
    if not spec:
        return None
    sources = [spec] if isinstance(spec, tuple | list) and len(spec) == 2 and isinstance(spec[0], str) else list(spec)
    for url, key in sources:
        got = _fetch_version(url, key, timeout)
        if got:
            return got
    return None


def _fetch_version(url: str, key: str, timeout: float) -> str | None:
    try:
        d: Any = get_json(url, timeout)
        for part in str(key).split("."):
            d = d[part]
        return version_of(str(d))
    except REGISTRY_FAILURES as e:  # the next source is asked
        log.info("latest version from %s not read: %s: %s", url, type(e).__name__, e)
        return None


def versions(client, cfg: dict, *, check_latest: bool = True) -> list[RunnerVersion]:
    """One row for each updatable component of each runner."""
    out: list[RunnerVersion] = []
    for name, rcfg in (cfg.get("runtime") or {}).get("runners", {}).items():
        conform = H.runner_conform(client, cfg, name, rcfg)
        for i, (key, pin, title) in enumerate(runner_components(rcfg)):
            got = installed_version(client, rcfg, key)
            out.append(RunnerVersion(name, rcfg.get("container", "?"), got.status, got.version, rcfg.get(pin),
                                     latest_version(key) if check_latest and got.held else None, got.error,
                                     component=None if i == 0 else key, title=title, conform=conform,
                                     missing=None if got.held else not_held(key)))
    return out


def update(client, cfg: dict, name: str, version: str | None = None) -> tuple[bool, str, str | None]:
    """`update_component` for the runner or component `name` (`resolve`). Returns (whether it worked, the end of the
    output, the version installed afterwards)."""
    runners = cfg["runtime"]["runners"]
    hit = resolve(runners, name)
    if hit is None:
        return False, f"no runner carries {name}", None
    return update_component(client, runners[hit[0]], hit[1], version)


def update_component(client, rcfg: dict, comp: str, version: str | None) -> tuple[bool, str, str | None]:
    """Update component `comp` of the runner configured as `rcfg` in place to `version`, by default the latest release.
    Once installed, the runner's bindings are due a conform run. Returns what `update` does."""
    rec = recipe_for(comp)
    if not rec.get("update"):
        return False, f"no update recipe for {comp}", None
    target = version or latest_version(comp) or "latest"
    if not TARGET_RE.fullmatch(target):
        return False, f"refusing version {target!r}: expected 'latest' or a semver", None
    if rec.get("package") and not installed_version(client, rcfg, comp).held:
        raise NotHeld(f"{comp} is not installed: {not_held(comp)}")
    c = running_container(client, rcfg["container"])
    code, txt = runner_exec(c, ["sh", "-c", rec["update"].format(version=target)], user="root")
    inst = installed_version(client, rcfg, comp).version
    if code == 0:
        try:
            H.mark_updated(c, comp, inst or target)
        except Exception as e:  # noqa: BLE001 - the install stands; the operator learns conform is due from the output
            txt += f"\nupdate record not written ({str(e)[:120]}): run `magi runtime conform` for this runner's bindings"
    return code == 0, txt[-1500:], inst


CORE_CONTAINER = "magi-core"    # where the stack runs coordinators, as compose.yaml names it
TURNS = "turns"                 # the magi subcommand that answers the operator's messages while no run does


def _top(client, name: str, ps_args: str) -> tuple[Any, list[str], list[list[Any]]] | None:
    """`docker top` of container `name`: (container, column titles, rows), with the host's pids; None when it does not
    run. An unreachable docker API raises, since an unknown state is not an idle one."""
    try:
        c = running_container(client, name)
    except NotRunning:
        return None
    top = c.top(ps_args=ps_args)
    return c, list(top.get("Titles") or []), list(top.get("Processes") or [])


def runner_sessions(client, rcfg: dict) -> list[str]:
    """The command lines of the processes exec'd into a runner, such as its sessions. The container's own process and
    its descendants do not count."""
    top = _top(client, rcfg["container"], "-eo pid,ppid,args")
    if top is None:
        return []
    c, titles, rows = top
    i_pid, i_ppid = titles.index("PID"), titles.index("PPID")
    procs = [(str(p[i_pid]), str(p[i_ppid]), str(p[-1])) for p in rows]
    own = {str((c.attrs.get("State") or {}).get("Pid"))}
    grew = True
    while grew:
        before = len(own)
        own |= {pid for pid, ppid, _cmd in procs if ppid in own}
        grew = len(own) > before
    return [cmd for pid, _ppid, cmd in procs if pid not in own]


def turns_process(pid: int | str, age_s: int | str, args: str) -> MagiProcess | None:
    """The process-table row of a `magi turns`, None for any other. Its `eng` stays None: a rebuild would cut it, but it
    is no run of the engagement it answers for."""
    words = args.split()
    at = next((i for i, w in enumerate(words) if os.path.basename(w) == "magi"), len(words))
    return MagiProcess(int(pid), int(age_s), " ".join(words[at + 1:]), None) if words[at + 1:at + 2] == [TURNS] else None


def core_processes(client, container: str = CORE_CONTAINER) -> list[MagiProcess]:
    """The `magi run` and `magi turns` processes alive in the core container, none when it does not run."""
    top = _top(client, container, "-eo pid,etimes,args")
    if top is None:
        return []
    _c, titles, rows = top
    i_pid, i_age, i_args = titles.index("PID"), titles.index("ELAPSED"), titles.index("COMMAND")
    seen = [(row[i_pid], row[i_age], str(row[i_args])) for row in rows]
    return [p for row in seen if (p := magi_process(*row) or turns_process(*row)) is not None]


def live_runs(docker: Callable[[], Any], root: Path, container: str | None = CORE_CONTAINER) -> list[str]:
    """Every live run under `root`, and every process in `container` that answers the operator without one, as the
    guards name them. None for `container`: coordinators are the front end's own children, and no process is read."""
    if container is None:
        return live_coordinators(root)
    try:
        procs = core_processes(docker(), container)
    except Exception as e:  # noqa: BLE001 - an unknown state is not an idle one: this entry makes the guards refuse
        return [*live_coordinators(root), f"{container} (its processes could not be read: {str(e)[:160]})"]
    return live_coordinators(root, procs)


def record_pin(harness_yaml, name: str, version: str) -> str:
    """Pin the installed `version` of a component in harness.yaml and in its Dockerfile, for the next image build.
    Returns 'synced', 'host-only' (no Dockerfile here, as in the stack's containers) or 'no-dockerfile-pin'."""
    if version == "latest" or not TARGET_RE.fullmatch(version or ""):
        raise ValueError(f"refusing to pin non-version {version!r}")
    from magi.config.edit import HarnessEditor
    runners, hit = _resolved_in(harness_yaml, name)
    if hit is None:
        raise ValueError(f"no runner carries {name}")
    runner, comp = hit
    pin = next(p for key, p, _t in runner_components(runners[runner] or {}) if key == comp)
    HarnessEditor(harness_yaml).set_runner(runner, **{pin: version})
    if comp not in ARG_PINS:
        return "no-dockerfile-pin"
    rel, arg = ARG_PINS[comp]
    if not _repo_path(harness_yaml, rel).exists():
        return "host-only"
    write_arg_pin(rel, arg, version, harness_yaml)
    return "synced"


def as_dicts(rows: list[RunnerVersion]) -> list[dict]:
    return [{**r.__dict__, "outdated": r.outdated} for r in rows]
