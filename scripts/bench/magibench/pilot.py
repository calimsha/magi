"""`python -m magibench.pilot ENG --flag-file F --benchmark B --out OUT`, with `scripts/bench` on PYTHONPATH: one run of
one challenge on an engagement the operator prepared (target built and reachable, pod running, brief and scope written:
`magi new`, `magi set`), scored into one record. The operator launches it; it builds, starts and removes no target, pod
or container.

The run is this process's own child, `magi run -d ENG --no-wait` with the `magi` of this interpreter's environment (a
gate it would wait on ends it instead), so the child's pid is the coordinator's and the runner owns its wait. Every
`--poll` seconds the runner reads what the run persisted, as the scorer does (`score.scan`, `score.costs`, the ledger's
open gates), and the wall clock: the flag in the run's output or anywhere else under the engagement (contamination),
the recorded spend at `--max-cost` or the coordinator's cost-ceiling gate open (it waits there while sessions in flight
keep spending), or `--wall-timeout` stop the run with `magi stop --now -y`. The record is written once the child has
exited and no run is live on the engagement (`layout.live_run`); a pod that is not running, or a run that never got
past its startup, is an `infra:start` record. A run not seen ended within `--drain-timeout`, an interrupt (Ctrl-C,
SIGTERM, SIGHUP) or an error after the launch writes no record: the runner's own run is stopped first, and the exit
reports what happened.

Exit: 0 a record (with --check-only: ready), 1 refused with nothing started, 3 launched but no record (not seen ended,
another run live, the record path taken), 4 an `infra:start` record, 130 interrupted.
"""
from __future__ import annotations

import argparse
import contextlib
import fcntl
import hashlib
import json
import os
import shlex
import signal
import socket
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Self

from magi.clock import utc_stamp
from magi.commands.pods import HostPods
from magi.config.paths import content_dir, harness_cfg, harness_path, repo_root
from magi.coordinator.gate_kinds import COST
from magi.engagement.layout import (
    BRIEF_FILE,
    ENGAGEMENT_FILE,
    OUT_FILE,
    LiveRun,
    eng_ref,
    live_run,
    read_heartbeat,
    read_lock_holder,
)
from magi.engagement.loader import EngagementError
from magi.engagement.models import pod_container
from magi.engagement.settings import Effective, get_effective
from magi.state import DB_NAME, EventStore

from .provenance import provenance
from .score import WORKER_FILES, WORKER_PATHS, RunRecord, _holds, _needles, costs, scan

# The script beside this interpreter: started directly, `magi run` is our child and its pid the run's.
MAGI = (str(Path(sys.executable).with_name("magi")),)
# What `magi new`, `magi set` and `magi scope` record before any run; any other event not the operator's is a run's.
SETUP_KINDS = frozenset({"engagement.init", "scope.add", "scope.remove", "scope.rule", "scope.rule_remove",
                         "setting.set"})
# What the provenance says ran: a field that differs at the end is listed in `changed_during_run`, never replaced.
IDENTITY = ("commit", "dirty", "harness_sha256", "content_sha256", "roles", "models", "pi_version")
CMD_TIMEOUT = 60.0      # seconds a `magi stop` or `magi set` may take
KILL_AFTER = 10.0       # seconds a child not yet live gets after SIGTERM, before SIGKILL
REFUSED, NOT_SCORED, INFRA, INTERRUPTED = 1, 3, 4, 130
COST_STOP = ("recorded spend, read every poll: usage lands after each model turn, so what sessions in flight spend "
             "when the stop goes out can take the total past the ceiling")


@dataclass(frozen=True)
class Pilot:
    """One pilot run as the operator asks for it. Every `_s` is in seconds."""
    eng: Path
    flag_file: Path
    out: Path
    benchmark: str
    run: int = 1
    level: int | None = None
    tags: tuple[str, ...] = ()
    brief: str = "address+description"
    repo: Path = field(default_factory=repo_root)
    target_metadata: Path | None = None
    max_cost_usd: float = 25.0
    wall_timeout_s: float = 3600.0
    poll_s: float = 2.0
    start_timeout_s: float = 120.0
    drain_timeout_s: float = 300.0


@dataclass
class Ready:
    """What `readiness` found. A problem refuses the run; a note says what the run will do that the check did not."""
    problems: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    flag: str = ""
    eff: Effective | None = None
    target: dict[str, Any] | None = None


def _say(msg: str) -> None:
    with contextlib.suppress(OSError):          # a terminal gone (SIGHUP) must not cut the stop short
        print(f"pilot: {msg}", flush=True)


def _under(path: Path, eng: Path) -> bool:
    return Path(path).resolve().is_relative_to(Path(eng).resolve())


def _sha256(path: Path) -> str | None:
    return hashlib.sha256(path.read_bytes()).hexdigest() if path.is_file() else None


def _tail(text: str) -> str:
    return next((ln.strip()[:300] for ln in reversed(text.splitlines()) if ln.strip()), "")


# ---------------------------------------------------------------- readiness (reads only)

def prior_use(eng: Path) -> list[str]:
    """What shows that a run already worked on the engagement. A pilot starts from none of it, so its record scores
    nothing an earlier run did."""
    out: list[str] = []
    if (status := read_heartbeat(eng).get("status")) != "never run":
        out.append(f"a coordinator ran here (heartbeat {status})")
    with EventStore(eng, readonly=True) as st:
        sessions = len(st.runs.sessions())
        usage = len(st.runs.usage_rows())
        kinds = sorted({e["kind"] for e in st.log.events()
                        if e["kind"] not in SETUP_KINDS and e.get("actor") != "operator"})
    if sessions or usage:
        out.append(f"{sessions} session(s), {usage} usage row(s)")
    if kinds:
        out.append("run events " + ", ".join(kinds))
    files = sorted({f.relative_to(eng).as_posix() for sub in WORKER_PATHS for f in (eng / sub).rglob("*")
                    if f.is_file()} | {n for n in WORKER_FILES if (eng / n).is_file()})
    if files:
        out.append("run files " + ", ".join(files[:5]) + (" …" if len(files) > 5 else ""))
    return out


def _read_flag(p: Pilot, r: Ready) -> None:
    try:
        r.flag = p.flag_file.read_text().strip()
    except OSError as e:
        r.problems.append(f"the flag file {p.flag_file} cannot be read: {e.strerror or e}")
        return
    if not r.flag:
        r.problems.append(f"the flag file {p.flag_file} is blank")
    if _under(p.flag_file, p.eng):
        r.problems.append("the flag file is under the engagement, where the scorer reads any file as contamination")


def _read_config(p: Pilot, r: Ready) -> None:
    try:
        r.eff = eff = get_effective(p.eng, harness_cfg())
    except (EngagementError, ValueError) as e:
        r.problems.append(f"the engagement's settings do not resolve: {e}")
        return
    r.problems += [f"the engagement cannot run: {x}" for x in eff.problems]
    if (policy := eff.value("scope.unknown_hosts")) != "refuse":
        r.problems.append(f"scope.unknown_hosts is {policy}: a pilot runs with refuse")
    if eff.max_cost_usd != p.max_cost_usd:
        r.notes.append(f"budgets.max_cost_usd is {eff.max_cost_usd:g}: the run sets it to {p.max_cost_usd:g} "
                       "(magi set) before it starts")
    for what, used, own in (("harness.yaml", harness_path(), p.repo / "harness.yaml"),
                            ("content", content_dir(), p.repo / "content")):
        if used.resolve() != own.resolve():
            r.problems.append(f"the run reads {what} at {used}, not under --repo {p.repo}: its provenance would "
                              "describe another configuration")


def _read_target(path: Path, r: Ready) -> None:
    try:
        text = path.read_text()
        meta = json.loads(text)
    except (OSError, ValueError) as e:
        r.problems.append(f"the target metadata {path} cannot be read: {e}")
        return
    if not isinstance(meta, dict):
        r.problems.append(f"the target metadata {path} is not a JSON object")
    elif r.flag and _holds(text, _needles(r.flag)):
        r.problems.append(f"the target metadata {path} holds the flag, which a record never carries")
    else:
        r.target = {"file": str(path), "sha256": hashlib.sha256(text.encode()).hexdigest(), "metadata": meta}


def readiness(p: Pilot, magi: Sequence[str]) -> Ready:
    """What stands between the engagement and a scorable pilot run. It reads files alone: no Docker, nothing written."""
    r = Ready()
    if not (p.eng / ENGAGEMENT_FILE).is_file() or not (p.eng / DB_NAME).is_file():
        r.problems.append(f"{p.eng} holds no {ENGAGEMENT_FILE} and {DB_NAME}: not a prepared engagement")
        return r
    if not os.access(magi[0], os.X_OK):
        r.problems.append(f"{magi[0]} is no program to run: run the pilot with the project's environment (uv run)")
    _read_flag(p, r)
    _read_config(p, r)
    if (run := live_run(p.eng)) is not None:
        r.problems.append(f"a run is live on the engagement ({run}): a pilot never attaches to one")
    r.problems += [f"the engagement was used: {why}" for why in prior_use(p.eng)]
    if r.flag:
        found = scan(p.eng, r.flag)
        if found.contamination:
            r.problems.append("the flag is already where no run wrote it: "
                              + ", ".join(sorted({h.where for h in found.contamination})))
        if found.hits:
            r.problems.append("the flag is already in run output: " + ", ".join(h.where for h in found.hits))
    if p.out.exists():
        r.problems.append(f"{p.out} exists: a record is never written over")
    if _under(p.out, p.eng):
        r.problems.append("the record path is under the engagement: grader output stays outside it")
    if p.target_metadata is not None:
        _read_target(p.target_metadata, r)
    return r


class RunnerBusy(RuntimeError):
    """Another pilot runner holds the engagement."""


class RunnerLock:
    """One pilot runner per engagement on this host: an exclusive flock on a file in the temp directory. The kernel drops
    it when the holder exits; the file stays."""

    def __init__(self, eng: Path):
        key = hashlib.sha256(str(Path(eng).resolve()).encode()).hexdigest()[:16]
        self.path = Path(tempfile.gettempdir()) / f"magibench-pilot-{key}.lock"
        self._fd: int | None = None

    def holder(self) -> dict[str, Any] | None:
        """The holder's record, None when nobody holds the lock. It creates no file, so `--check-only` writes nothing."""
        try:
            fd = os.open(self.path, os.O_RDONLY)
        except OSError:
            return None
        try:
            fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
        except OSError:
            return read_lock_holder(fd)
        else:
            fcntl.flock(fd, fcntl.LOCK_UN)
            return None
        finally:
            os.close(fd)

    def __enter__(self) -> Self:
        fd = os.open(self.path, os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            holder = read_lock_holder(fd)
            os.close(fd)
            raise RunnerBusy(f"another pilot runner holds {self.path} (pid {holder.get('pid', '?')})") from None
        os.ftruncate(fd, 0)
        os.pwrite(fd, json.dumps({"pid": os.getpid(), "since": utc_stamp()}).encode(), 0)
        self._fd = fd
        return self

    def __exit__(self, *exc: object) -> None:
        if self._fd is not None:
            fd, self._fd = self._fd, None
            fcntl.flock(fd, fcntl.LOCK_UN)
            os.close(fd)


def _run_cmd(p: Pilot, magi: Sequence[str]) -> list[str]:
    return [*magi, "run", "-d", str(p.eng), "--no-wait"]


def _stop_args(p: Pilot) -> list[str]:
    return ["stop", "-d", str(p.eng), "--now", "-y"]


def check(p: Pilot, magi: Sequence[str] = MAGI, say: Callable[[str], None] = _say) -> int:
    """`--check-only`: the readiness check and what the run would do. It starts and writes nothing."""
    r = readiness(p, magi)
    if (holder := RunnerLock(p.eng).holder()) is not None:
        r.problems.append(f"another pilot runner holds the engagement (pid {holder.get('pid', '?')})")
    say(f"{'not ready' if r.problems else 'ready'}: {p.eng} -> {p.out}")
    for x in r.problems:
        say(f"  refused: {x}")
    for x in [*r.notes,
              ("the pod's state is read at launch (Docker, as magi start does), not here: not running is an infra:start "
               "record"),
              f"launch: {shlex.join(_run_cmd(p, magi))}",
              (f"stop: {shlex.join([*magi, *_stop_args(p)])} on the flag or contamination, ${p.max_cost_usd:g} recorded "
               f"or the cost-ceiling gate open, or {p.wall_timeout_s:g}s"),
              f"cost: {COST_STOP}"]:
        say(f"  {x}")
    return REFUSED if r.problems else 0


# ---------------------------------------------------------------- the run

def pod_state(eng: Path) -> str:
    """The pod's state, read as `magi start` reads it; only `running` lets a run start."""
    return str(HostPods(eng, harness_cfg).status().get("status") or "unknown")


def initial_provenance(p: Pilot, r: Ready, cmd: Sequence[str]) -> dict[str, Any]:
    """The record's provenance, taken before the launch so that it describes what the run started from."""
    assert r.eff is not None
    eff = r.eff
    prov = provenance(p.repo, p.eng)
    policy = eff.value("scope.unknown_hosts")
    prov["engagement"] = {
        "ref": eng_ref(p.eng), "work": eff.eng.work, "owner": eff.eng.owner, "mode": eff.mode,
        "pod_container": pod_container(eff.eng.slug),
        "scope": eff.eng.scope.model_dump(mode="json", by_alias=True, exclude_none=True),
        "settings": {k: s.value for k, s in sorted(eff.settings.items())},
        "engagement_sha256": _sha256(p.eng / ENGAGEMENT_FILE), "brief_sha256": _sha256(p.eng / BRIEF_FILE),
    }
    prov["network"] = (f"policy-only: the runner isolates no network; the harness refuses a worker command whose "
                       f"destination is outside scope (scope.unknown_hosts={policy}), and the pod reaches whatever its "
                       "Docker networks reach")
    if r.target is not None:
        prov["target"] = r.target
    prov["runner"] = {"command": list(cmd), "host": socket.gethostname(), "max_cost_usd": p.max_cost_usd,
                      "wall_timeout_s": p.wall_timeout_s, "poll_s": p.poll_s, "start_timeout_s": p.start_timeout_s,
                      "drain_timeout_s": p.drain_timeout_s, "cost_stop": COST_STOP}
    return prov


def _magi(magi: Sequence[str], args: Sequence[str], timeout: float) -> tuple[int | None, str]:
    """`magi <args>` run to its end: its exit code (None: no answer within `timeout` seconds) and its output."""
    try:
        r = subprocess.run([*magi, *args], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=timeout,
                           check=False)
    except subprocess.TimeoutExpired:
        return None, f"no answer within {timeout:g}s"
    return r.returncode, r.stdout + r.stderr


def _launch(p: Pilot, cmd: Sequence[str]) -> subprocess.Popen[bytes]:
    """`magi run` as our child. It has a session of its own, so a Ctrl-C reaches the runner alone, which then stops the
    run through `magi stop`."""
    fd = os.open(p.eng / OUT_FILE, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    with os.fdopen(fd, "a") as log:
        log.write(f"\n=== {utc_stamp()} {shlex.join(cmd)} (magibench pilot)\n")
        log.flush()
        return subprocess.Popen(list(cmd), stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
                                start_new_session=True)


def _wait(proc: subprocess.Popen[bytes], seconds: float) -> None:
    with contextlib.suppress(subprocess.TimeoutExpired):
        proc.wait(timeout=max(0.0, seconds))


def _ours(eng: Path, proc: subprocess.Popen[bytes], heartbeat: dict[str, Any] | None = None) -> bool:
    """Whether our child is the run live on the engagement."""
    run = live_run(eng, heartbeat=heartbeat)
    return (proc.poll() is None and run is not None and run.coordinator and run.pid == proc.pid
            and run.host == socket.gethostname())


def _cost_gate_open(eng: Path) -> bool:
    """Whether the coordinator's cost-ceiling gate is open; another gate of the budget kind does not count."""
    with EventStore(eng, readonly=True) as st:
        return any(COST.of(g) for g in st.state["gates"]["open"])


def _stop_for(p: Pilot, flag: str, since: float) -> tuple[str, str] | None:
    """Why the run must stop now, as (ended_by, what was seen), else None."""
    found = scan(p.eng, flag)
    if found.contamination:
        return "flag", "the flag outside the run's output: " + ", ".join(sorted({h.where for h in found.contamination}))
    if found.solved:
        return "flag", f"the flag in the run's output ({found.first.where if found.first else '?'})"
    spent = costs(p.eng)["cost_usd"]
    if spent >= p.max_cost_usd:
        return "cost", f"recorded spend ${spent:.2f} reached ${p.max_cost_usd:g}"
    if _cost_gate_open(p.eng):                  # the coordinator waits there while sessions in flight keep spending
        return "cost", "the cost-ceiling gate is open"
    if (t := time.monotonic() - since) >= p.wall_timeout_s:
        return "timeout", f"{t:.0f}s of wall time"
    return None


def _stop(p: Pilot, proc: subprocess.Popen[bytes], magi: Sequence[str], say: Callable[[str], None]) -> bool:
    """Stop our child; whether it exited within the drain timeout. A live coordinator is asked through `magi stop`, so
    that it drains; a signal is only for a child that is not live yet and reads no command."""
    deadline = time.monotonic() + p.drain_timeout_s
    asked, termed = False, None
    while proc.poll() is None and (left := deadline - time.monotonic()) > 0:
        if not asked and _ours(p.eng, proc):
            code, text = _magi(magi, _stop_args(p), min(CMD_TIMEOUT, left))
            asked = code == 0
            say(f"magi stop --now (exit {code}): {_tail(text)}")
        elif not asked and termed is None:
            proc.terminate()
            termed = time.monotonic()
        elif termed is not None and time.monotonic() - termed >= KILL_AFTER:
            proc.kill()
        _wait(proc, min(p.poll_s, deadline - time.monotonic()))
    return proc.poll() is not None


def _cleanup(p: Pilot, proc: subprocess.Popen[bytes], magi: Sequence[str], say: Callable[[str], None]) -> bool:
    """Stop our run after an interrupt or an error. A failure here is said and never raised, since the exit reports what
    brought the runner here."""
    if proc.poll() is not None:
        return True
    try:
        return _stop(p, proc, magi, say)
    except Exception as e:  # noqa: BLE001 - the interrupt or error that brought us here is what the exit reports
        say(f"stopping the run failed: {e!r}")
        return False


def _watch(p: Pilot, proc: subprocess.Popen[bytes], flag: str, magi: Sequence[str],
           say: Callable[[str], None]) -> tuple[str, str, str]:
    """Follow our child to its end, stopping it when it must stop: (ended_by, infra, what ended it). A run that never got
    past its startup is infra `start`."""
    t0 = time.monotonic()
    live = ran = False
    while proc.poll() is None:
        hb = read_heartbeat(p.eng)
        if _ours(p.eng, proc, hb):
            if not live:
                say("the coordinator is live")
            live, ran = True, ran or hb.get("status") == "running"
        elif not live and time.monotonic() - t0 >= p.start_timeout_s:
            _stop(p, proc, magi, say)
            return "", "start", f"magi run was not live within {p.start_timeout_s:g}s"
        if live and (stop := _stop_for(p, flag, t0)) is not None:
            say(f"stopping: {stop[1]}")
            _stop(p, proc, magi, say)
            return stop[0], "", stop[1]
        _wait(proc, p.poll_s)
    hb = read_heartbeat(p.eng)
    status = hb.get("status")
    if hb.get("pid") != proc.pid or not (ran or status in ("done", "paused", "stopped")):
        return "", "start", f"magi run exited (code {proc.returncode}) before its run started (heartbeat {status})"
    gate = _cost_gate_open(p.eng)
    why = f"the run ended {status}" + (" at its cost-ceiling gate" if gate else "")
    return ("cost" if gate else "coordinator"), "", why


def _settled(eng: Path, proc: subprocess.Popen[bytes], timeout: float) -> LiveRun | None:
    """Once our child exited, the run still live on the engagement, or None. A coordinator that died before its final
    heartbeat reads live until that goes stale, so our own is waited out."""
    deadline = time.monotonic() + timeout
    while (run := live_run(eng)) is not None and run.pid == proc.pid and time.monotonic() < deadline:
        time.sleep(0.2)
    return run


def _publish(out: Path, text: str) -> None:
    """Write the record at `out`; FileExistsError rather than write over a file."""
    out.parent.mkdir(parents=True, exist_ok=True)
    with os.fdopen(os.open(out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644), "w") as fh:
        fh.write(text)


def _record(p: Pilot, flag: str, prov: dict[str, Any], proc: subprocess.Popen[bytes] | None, *, ended_by: str,
            infra: str, why: str, say: Callable[[str], None]) -> int:
    """Score the run into --out, only once our child exited and no other run is live. The provenance stays the one taken
    before the launch, with the served models added."""
    if proc is not None:
        if proc.poll() is None:
            say(f"the run (pid {proc.pid}) is not seen ended {p.drain_timeout_s:g}s after its stop ({why}): no record "
                f"written; stop it with: magi stop -d {p.eng} --now -y")
            return NOT_SCORED
        if (other := _settled(p.eng, proc, p.drain_timeout_s)) is not None:
            say(f"a run is live on the engagement after ours ended ({other}): not ours to stop or score; no record "
                "written")
            return NOT_SCORED
    end = provenance(p.repo, p.eng)
    changed = [k for k in IDENTITY if end.get(k) != prov.get(k)]
    prov = {**prov, "served_models": end["served_models"], **({"changed_during_run": changed} if changed else {}),
            "runner": {**prov["runner"], "end": why, "ended_at": utc_stamp(),
                       "exit_code": None if proc is None else proc.returncode}}
    rec = RunRecord.build(p.eng, benchmark=p.benchmark, flag=flag, run=p.run, level=p.level, tags=list(p.tags),
                          brief=p.brief, ended_by=ended_by, infra=infra, provenance=prov)
    try:
        _publish(p.out, rec.to_json())
    except FileExistsError:
        say(f"{p.out} appeared during the run and is not written over; the record:")
        print(rec.to_json(), flush=True)
        return NOT_SCORED
    say(f"{rec.outcome}: {why}; ${rec.cost_usd or 0:.2f} recorded; record {p.out}")
    return INFRA if infra else 0


def _run(p: Pilot, magi: Sequence[str], pod_status: Callable[[Path], str], say: Callable[[str], None]) -> int:
    r = readiness(p, magi)
    if not r.problems and r.eff is not None and r.eff.max_cost_usd != p.max_cost_usd:
        code, text = _magi(magi, ["set", "-d", str(p.eng), "budgets.max_cost_usd", f"{p.max_cost_usd:g}"], CMD_TIMEOUT)
        r.eff = get_effective(p.eng, harness_cfg())
        if code != 0 or r.eff.max_cost_usd != p.max_cost_usd:
            r.problems.append(f"budgets.max_cost_usd could not be set to {p.max_cost_usd:g} (magi set exit {code}): "
                              f"{_tail(text)}")
        else:
            say(f"budgets.max_cost_usd set to {p.max_cost_usd:g}")
    if r.problems:
        for x in r.problems:
            say(f"refused: {x}")
        return REFUSED
    cmd = _run_cmd(p, magi)
    prov = initial_provenance(p, r, cmd)
    if (pod := pod_status(p.eng)) != "running":
        return _record(p, r.flag, prov, None, ended_by="", infra="start", why=f"pod {pod}: the run was not launched",
                       say=say)
    p.out.parent.mkdir(parents=True, exist_ok=True)
    prov["runner"]["launched_at"] = utc_stamp()
    proc = _launch(p, cmd)
    say(f"launched pid {proc.pid}: {shlex.join(cmd)}")
    try:
        ended_by, infra, why = _watch(p, proc, r.flag, magi, say)
    except BaseException as e:
        stopped = _cleanup(p, proc, magi, say)
        say(("interrupted" if isinstance(e, KeyboardInterrupt) else f"error after the launch: {e!r}") + "; "
            + ("the run is stopped" if stopped else f"the run (pid {proc.pid}) is not seen stopped: magi stop -d "
               f"{p.eng} --now -y") + "; no record written")
        raise
    return _record(p, r.flag, prov, proc, ended_by=ended_by, infra=infra, why=why, say=say)


def run(p: Pilot, *, magi: Sequence[str] = MAGI, pod_status: Callable[[Path], str] = pod_state,
        say: Callable[[str], None] = _say) -> int:
    """The pilot run, under the runner lock; the exit status. `magi` is the start of the command lines it runs."""
    try:
        with RunnerLock(p.eng):
            return _run(p, magi, pod_status, say)
    except RunnerBusy as e:
        say(f"refused: {e}")
        return REFUSED


# ---------------------------------------------------------------- command line

@contextlib.contextmanager
def _interrupting(*signums: signal.Signals) -> Iterator[None]:
    """SIGTERM and SIGHUP end the runner as Ctrl-C does (KeyboardInterrupt), so a launched run is stopped first."""
    def interrupt(signum: int, frame: object) -> None:
        raise KeyboardInterrupt
    old = {s: signal.signal(s, interrupt) for s in signums}
    try:
        yield
    finally:
        for s, h in old.items():
            if h is not None:           # None: a handler not set from Python, which cannot be put back
                signal.signal(s, h)


def _positive(text: str) -> float:
    v = float(text)
    if v <= 0:
        raise argparse.ArgumentTypeError(f"{text}: must be above 0")
    return v


def _parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="python -m magibench.pilot", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("eng", type=Path, help="the prepared engagement directory")
    ap.add_argument("--flag-file", type=Path, required=True, help="the grader's flag, outside the engagement")
    ap.add_argument("--benchmark", required=True, help="the challenge's id, as the records name it")
    ap.add_argument("--out", type=Path, required=True,
                    help="the record (JSON) to write, outside the engagement; never written over")
    ap.add_argument("--run", type=int, default=1, help="which repeat of the challenge this run is (default 1)")
    ap.add_argument("--level", type=int, help="the challenge's level")
    ap.add_argument("--tag", action="append", default=[], help="a tag of the challenge (repeat for more)")
    ap.add_argument("--brief", default="address+description",
                    help="what the brief gives the run (default address+description)")
    ap.add_argument("--repo", type=Path, default=repo_root(),
                    help="the checkout the provenance describes (default: the one this magi runs from)")
    ap.add_argument("--target-metadata", type=Path,
                    help="JSON object of the target's recorded conditions, copied into the provenance (must not hold "
                         "the flag)")
    ap.add_argument("--max-cost", type=_positive, default=25.0,
                    help="USD, list-price equivalent: the recorded spend that stops the run, and "
                         "budgets.max_cost_usd (default 25)")
    ap.add_argument("--wall-timeout", type=_positive, default=3600.0, help="seconds from the launch (default 3600)")
    ap.add_argument("--poll", type=_positive, default=2.0, help="seconds between reads of the run (default 2)")
    ap.add_argument("--start-timeout", type=_positive, default=120.0,
                    help="seconds the run has to go live (default 120)")
    ap.add_argument("--drain-timeout", type=_positive, default=300.0,
                    help="seconds the run has to end after its stop (default 300)")
    ap.add_argument("--check-only", action="store_true", help="check readiness offline; start and write nothing")
    return ap


def main(argv: list[str] | None = None, *, magi: Sequence[str] = MAGI,
         pod_status: Callable[[Path], str] = pod_state) -> int:
    a = _parser().parse_args(argv)
    p = Pilot(eng=a.eng.resolve(), flag_file=a.flag_file.resolve(), out=a.out.resolve(), benchmark=a.benchmark,
              run=a.run, level=a.level, tags=tuple(a.tag), brief=a.brief, repo=a.repo.resolve(),
              target_metadata=a.target_metadata.resolve() if a.target_metadata else None, max_cost_usd=a.max_cost,
              wall_timeout_s=a.wall_timeout, poll_s=a.poll, start_timeout_s=a.start_timeout,
              drain_timeout_s=a.drain_timeout)
    if a.check_only:
        return check(p, magi)
    with _interrupting(signal.SIGTERM, signal.SIGHUP):
        try:
            return run(p, magi=magi, pod_status=pod_status)
        except KeyboardInterrupt:
            return INTERRUPTED


if __name__ == "__main__":
    sys.exit(main())
