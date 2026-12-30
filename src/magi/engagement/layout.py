"""The engagement directory (`docs/architecture/engagement-directory.md`): which directory is an engagement, the names
of the files several modules share in it, and whether a run or a turn of the planner's session is at work on it.

`engagement_dir` is the one rule of which directory is an engagement. `coordinator_live` is the one test of whether a
run is live (`live_run` names the run): no other reading of the heartbeat, the lock or the process table answers it."""
from __future__ import annotations

import contextlib
import fcntl
import json
import os
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal, NamedTuple

from magi.clock import seconds_since
from magi.fileio import poll_until, try_flock
from magi.state import DB_NAME
from magi.state import goals as GL

ENGAGEMENT_FILE = "engagement.yaml"     # the engagement's scope and settings (engagement.loader)
ENGAGEMENT_LOCK = ".engagement.lock"    # flock held by every locked engagement.yaml edit
BRIEF_FILE = "brief.md"                 # the operator's brief
ENDPOINTS_DIR = "endpoints"             # the documents that name a target's endpoints (engagement.endpoints)
INTAKE_MARKER = ".brief-intake.json"    # which brief the intake last read
LOG_FILE = "coordinator.log"            # the run's operator-facing event log (JSON lines)
OUT_FILE = "coordinator.out"            # stdout/stderr of a run the web or the registry started
STATE_FILE = "coordinator.state.json"   # the run's heartbeat
LOCK_FILE = "coordinator.lock"          # one coordinator per engagement (coordinator.lock.CoordinatorLock)
TURN_LOCK_SUFFIX = ".planner.lock"      # one planner turn per engagement, beside its directory (turn_lock_path)
PROBE_RETRY_S = 0.2     # a probe (`_probe`) holds a lock for an instant: a take retries past one this long
CMD_FILE = "coordinator.cmd"            # nudges to a live run to read the ledger's commands (coordinator.commands)
CHAT_FILE = "chat.jsonl"                # a conversation file of an old engagement: nothing reads it, a purge drops it
THREADS_DIR = "threads"                 # the planner's thread (engagement.threads)
TRANSCRIPTS_DIR = "transcripts"         # each session's backend record, copied when the session ends or pauses
SERVED_SUFFIX = ".served.json"          # in `transcripts/`: what a session was started with, by the harness
ARCHIVE_DIR = "_archive"                # under the engagements root: archived engagements
ANALYSIS_FILE = "analysis.md"           # close-out: the reporter's analysis, first document of every deliverable set
DEBRIEF_FILE = "debrief.md"             # close-out: the ledger's debrief
RENDERS_DIR = "renders"                 # the cuts the operator rendered from the ledger (commands: `report render`)
ATTACHMENTS_DIR = "attachments"         # close-out: the evidence files that a client's document cites
GATEWAY_DIR = "gateway"                 # what MAGI and the pod's gateway leave each other (exec.gateway)
ARTIFACTS_DIR = "artifacts"             # bulk tool output kept whole (engagement.artifacts, ADR-0033)

STALE_AFTER = 30.0      # seconds without a heartbeat → the coordinator is considered gone
RUN_STATUSES = ("starting", "running")     # the heartbeat statuses of a coordinator in flight
# the statuses of a coordinator that is not in flight, beside `models.RunStatus`
RestStatus = Literal["continue", "never run", "unreadable", "stale (no heartbeat)"]
RunPhase = Literal["starting", "draining", "closing"]     # the heartbeat's phases beside the ledger's (`goals.Phase`)
DRIVING_VERBS = ("run",)                   # the magi subcommands that drive worker sessions
_CHUNK = 64 << 10


class NotAnEngagement(Exception):
    """A directory that is no engagement. `missing`: there is no directory, or no ledger in it. `outside`: the path or
    its engagement.yaml resolves out of an engagement directory's place."""

    def __init__(self, reason: Literal["missing", "outside"], path: Path):
        super().__init__(f"{path}: {'no engagement' if reason == 'missing' else 'out of an engagement directory'}")
        self.reason: Literal["missing", "outside"] = reason


def holds_ledger(d: Path) -> bool:
    """Whether `d` holds an engagement's ledger. `loader.scaffold` creates it with the directory, so a directory without
    one is never an engagement."""
    return (Path(d) / DB_NAME).is_file()


def archive_ref(name: str) -> tuple[str, str] | None:
    """(slug, stamp) of an archived engagement's directory name, `<slug>@<stamp>`; None for any other name (a slug
    never holds an `@`)."""
    slug, at, stamp = name.rpartition("@")
    return (slug, stamp) if at and slug and stamp else None


def archive_dir(root: Path, t: str, slug: str, stamp: str) -> Path:
    """Where engagement `<t>/<slug>` archived at `stamp` lives: `<root>/_archive/<t>/<slug>@<stamp>`."""
    return Path(root) / ARCHIVE_DIR / t / f"{slug}@{stamp}"


def _part(name: str) -> bool:
    """Whether `name` may be an owner directory or a slug: one path part. A `.` or `_` opens the names of the archive
    and of the harness's own files."""
    return bool(name) and not name.startswith((".", "_")) and "/" not in name and "\x00" not in name


def _placed(home: Path, real: Path) -> Path:
    """`real` when it is an engagement directory below `home`, else NotAnEngagement. Both have to be resolved, so that
    no symlink leads out."""
    rel = real.relative_to(home).parts if real.is_relative_to(home) else ()
    if len(rel) != 2 or not all(map(_part, rel)):
        raise NotAnEngagement("outside", real)
    try:
        inside = (real / ENGAGEMENT_FILE).resolve().parent == real
    except (OSError, RuntimeError):
        inside = False
    if not inside:
        raise NotAnEngagement("outside", real)
    if not holds_ledger(real):
        raise NotAnEngagement("missing", real)
    return real


def engagement_dir(root: Path, t: str, s: str, *, archived: bool = False) -> Path:
    """`<root>/<t>/<s>`, unresolved, when it is an engagement directory, else NotAnEngagement. With `archived` the base
    is `<root>/_archive` and `s` is `<slug>@<stamp>`."""
    base = Path(root) / ARCHIVE_DIR if archived else Path(root)
    d = base / t / s
    if not (_part(t) and _part(s)):
        raise NotAnEngagement("outside", d)
    if archived and archive_ref(s) is None:
        raise NotAnEngagement("missing", d)
    try:
        real = d.resolve(strict=True)
    except (OSError, RuntimeError):
        raise NotAnEngagement("missing", d) from None
    _placed(base.resolve(), real)
    return d


def find_engagement(root: Path, t: str, s: str) -> Path:
    """`engagement_dir` where `t` may also be the target owner whose directory it is (`lab` for `labs`)."""
    from .loader import owner_directory  # loader imports this module
    try:
        return engagement_dir(root, t, s)
    except NotAnEngagement:
        if owner_directory(t) == t:
            raise
    return engagement_dir(root, owner_directory(t), s)


def from_path(root: Path, raw: str | Path) -> Path:
    """The engagement directory an absolute path names, resolved, by the rule of `engagement_dir`. A relative path is
    `outside`."""
    if "\x00" in str(raw) or not Path(raw).is_absolute():
        raise NotAnEngagement("outside", Path(raw))
    try:
        real = Path(raw).resolve(strict=True)
    except (OSError, RuntimeError):
        raise NotAnEngagement("missing", Path(raw)) from None
    return _placed(Path(root).resolve(), real)


def engagements(root: Path, *, archived: bool = False) -> Iterator[tuple[str, str, Path]]:
    """(directory, slug, path) of every engagement under the engagements root, sorted. With `archived`, those of the
    archive instead, each slug as `<slug>@<stamp>`."""
    base = Path(root) / ARCHIVE_DIR if archived else Path(root)
    for d in sorted(base.glob("*/*")):
        t, s = d.parent.name, d.name
        try:
            engagement_dir(root, t, s, archived=archived)
        except NotAnEngagement:
            continue
        yield t, s, d


def rotated(path: Path) -> Path:
    """The previous generation of an append-only log."""
    return path.with_name(path.name + ".1")


class Place(NamedTuple):
    """Where a line of an append-only log starts. A renamed log keeps its inode."""
    ino: int
    offset: int


def _placed_backwards(path: Path, budget: list[int]) -> Iterator[tuple[Place, str]]:
    """`lines_backwards`, each line with its place."""
    try:
        fh = path.open("rb")
    except OSError:
        return
    with fh:
        ino, pos = os.fstat(fh.fileno()).st_ino, fh.seek(0, os.SEEK_END)
        carry = b""
        while pos > 0 and budget[0] > 0:
            step = min(_CHUNK, pos, budget[0])
            pos -= step
            budget[0] -= step
            fh.seek(pos)
            parts = (fh.read(step) + carry).split(b"\n")
            carry = parts[0]
            end = pos + sum(map(len, parts)) + len(parts) - 1
            for ln in reversed(parts[1:]):
                start = end - len(ln)
                if ln.strip():
                    yield Place(ino, start), ln.decode("utf-8", "replace")
                end = start - 1
        if pos == 0 and carry.strip():
            yield Place(ino, 0), carry.decode("utf-8", "replace")


def lines_backwards(path: Path, budget: list[int]) -> Iterator[str]:
    """Non-empty lines of `path`, newest first, reading at most budget[0] bytes (decremented as read).
    A line cut by the budget is dropped, never yielded partially."""
    return (ln for _at, ln in _placed_backwards(path, budget))


def log_places_backwards(path: Path, max_bytes: int) -> Iterator[tuple[Place, str]]:
    """Lines of an append-only log and then its rotated generation, newest first and each with its place, within one
    byte budget."""
    budget = [max_bytes]
    for p in (path, rotated(path)):
        yield from _placed_backwards(p, budget)


def log_lines_backwards(path: Path, max_bytes: int) -> Iterator[str]:
    return (ln for _at, ln in log_places_backwards(path, max_bytes))


def _at_rest(status: RestStatus) -> dict[str, Any]:
    """The status of a coordinator that does not tick: the type holds it to those the pages have a word for."""
    return {"status": status}


def read_heartbeat(eng_dir: Path) -> dict[str, Any]:
    """The heartbeat, plus its age `age_s`. One in flight that has not ticked for STALE_AFTER reads as stale. Whether a
    run is live is `coordinator_live`'s to say."""
    p = Path(eng_dir) / STATE_FILE
    if not p.exists():
        return _at_rest("never run")
    try:
        d = json.loads(p.read_text())
    except (OSError, json.JSONDecodeError):
        return _at_rest("unreadable")
    age = seconds_since(d.get("last_tick_ts"))
    d["age_s"] = None if age is None else int(age)
    if d.get("status") in RUN_STATUSES and (age is None or age >= STALE_AFTER):
        d |= _at_rest("stale (no heartbeat)")
    return d


def read_lock_holder(fd: int) -> dict[str, Any]:
    """The record the holder of the coordinator lock wrote into the lock file open at `fd`; {} when it wrote none."""
    try:
        rec = json.loads(os.pread(fd, 4096, 0).decode() or "{}")
    except (OSError, ValueError):
        return {}
    return rec if isinstance(rec, dict) else {}


def _probe(path: Path) -> int | None:
    """A descriptor open on the lock file while another holds its lock, the caller's to close; None when nobody does. It
    creates no file, so read-only views can ask."""
    try:
        fd = os.open(path, os.O_RDONLY)
    except OSError:
        return None
    if try_flock(fd, fcntl.LOCK_SH):
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)
        return None
    return fd


def lock_holder(eng_dir: Path) -> dict[str, Any] | None:
    """The record of the process that holds the engagement's coordinator lock; None when nobody holds it."""
    if (fd := _probe(Path(eng_dir) / LOCK_FILE)) is None:
        return None
    try:
        return read_lock_holder(fd)
    finally:
        os.close(fd)


def lock_said(holder: Mapping[str, Any]) -> str:
    """Who holds the coordinator lock and what for, by the record `holder`, as whoever is refused for it reads it."""
    who = f"pid {holder.get('pid', '?')} on {holder.get('host', '?')}, since {holder.get('since', '?')}"
    if holder.get("run"):
        return f"a coordinator is already running ({who}): stop it first"
    return f"{holder.get('doing') or 'a command is at work'} ({who}): available again once that is over"


def lock_busy(eng_dir: Path) -> str:
    """`lock_said` of a holder that is no run and says what it does, '' without one. A holder that says nothing holds the
    lock for an instant."""
    holder = lock_holder(eng_dir) or {}
    return lock_said(holder) if holder.get("doing") else ""


def live_run_id(eng_dir: Path, co: dict[str, Any]) -> str | None:
    """The id of the run a command taken now is bound to: the lock holder's, else that of the heartbeat in `co`
    (`coordinator_status`) while a run is live. None when neither names one."""
    if (held := lock_holder(eng_dir)) is not None and held.get("run"):
        return str(held["run"])
    return str(co["run"]) if co.get("alive") and co.get("run") else None
def turn_live(eng_dir: Path) -> bool:
    """Whether the engagement's turn lock is held, in any process. A turn writes its record while it holds the lock, so
    a record left pending while nobody holds it has lost its writer."""
    if (fd := _probe(turn_lock_path(eng_dir))) is None:
        return False
    os.close(fd)
    return True


def turn_lock_path(eng_dir: Path) -> Path:
    """The turn lock's file, `.<slug>.planner.lock` beside the resolved directory: an archive or a delete moves or
    removes the directory while it holds the lock, and a later take creates nothing in there."""
    real = Path(eng_dir).resolve()
    return real.parent / f".{real.name}{TURN_LOCK_SUFFIX}"


def take_turn_lock(eng_dir: Path) -> int | None:
    """The descriptor that holds the engagement's turn lock, for `release_turn_lock`; None when it is not free at
    once."""
    fd = os.open(turn_lock_path(eng_dir), os.O_RDWR | os.O_CREAT, 0o644)
    if try_flock(fd, fcntl.LOCK_EX):
        return fd
    os.close(fd)
    return None


def release_turn_lock(fd: int) -> None:
    fcntl.flock(fd, fcntl.LOCK_UN)
    os.close(fd)


@contextlib.contextmanager
def turn_lock(eng_dir: Path) -> Iterator[bool]:
    """The engagement's turn lock for the block. Yields whether it is held: the take outlasts a probe and waits for no
    holder."""
    fd = poll_until(lambda: take_turn_lock(eng_dir), PROBE_RETRY_S)
    try:
        yield fd is not None
    finally:
        if fd is not None:
            release_turn_lock(fd)


@dataclass(frozen=True)
class MagiProcess:
    """A `magi run` or `magi turns` process alive where coordinators run."""
    pid: int                # in the host's process table, not in the container's
    age_s: int
    verb: str
    eng: str | None         # the engagement a run's arguments name, `<directory>/<slug>`; a `magi turns` has none

    @property
    def process(self) -> str:
        return f"magi {self.verb}, host pid {self.pid}, up {self.age_s}s"

    def __str__(self) -> str:
        return (f"{self.eng} ({self.process})" if self.eng
                else f"magi {self.verb} (host pid {self.pid}, up {self.age_s}s)")


def magi_process(pid: int | str, age_s: int | str, args: str) -> MagiProcess | None:
    """The process-table row as a MagiProcess; None unless it runs one of DRIVING_VERBS. Its arguments are joined by
    spaces, so a directory with a space in its name is misread."""
    words = args.split()
    for i, w in enumerate(words):
        if os.path.basename(w) != "magi":
            continue
        rest = words[i + 1:]
        if rest and rest[0] in DRIVING_VERBS:
            return MagiProcess(int(pid), int(age_s), rest[0], _named_engagement(rest[1:]))
    return None


def _named_engagement(words: list[str]) -> str | None:
    """`<directory>/<slug>` of a magi command's `-d/--dir` or `-e/--eng`, which may name the target owner (`lab`) for
    its directory (`labs`)."""
    from .loader import owner_directory  # loader imports this module
    for i, w in enumerate(words):
        flag, eq, val = w.partition("=")
        if flag not in ("-d", "--dir", "-e", "--eng"):
            continue
        val = val if eq else (words[i + 1] if i + 1 < len(words) else "")
        parts = [p for p in val.split("/") if p not in ("", ".")]
        if len(parts) < 2 or ".." in parts[-2:]:
            return None
        t, s = parts[-2:]
        return f"{owner_directory(t) if flag in ('-e', '--eng') else t}/{s}"
    return None


def eng_ref(eng_dir: Path) -> str:
    """`<directory>/<slug>` of an engagement directory, as a MagiProcess names it."""
    d = Path(eng_dir).resolve()
    return f"{d.parent.name}/{d.name}"


@dataclass(frozen=True)
class LiveRun:
    """What shows that a run is live on an engagement."""
    coordinator: bool                   # its coordinator ticks or holds its lock; `pid` and `host` are from that record
    pid: int | None
    host: str | None
    procs: tuple[MagiProcess, ...]      # the magi processes that name the engagement
    answers: bool = False               # it ticks and answers the operator's messages; else a `magi turns` does

    def __str__(self) -> str:
        if self.pid is not None:
            return f"pid {self.pid} on {self.host}"
        return "; ".join(p.process for p in self.procs) or "its pid is unknown"


def live_run(eng_dir: Path, procs: Sequence[MagiProcess] = (), *, heartbeat: dict[str, Any] | None = None) -> LiveRun | None:
    """The run live on the engagement, None for none (`docs/architecture/run.md`, Liveness). A lock holder whose record
    names no run is none: a planner's turn outside a run, for example. `heartbeat`: one already read."""
    hb = read_heartbeat(eng_dir) if heartbeat is None else heartbeat
    ref = eng_ref(eng_dir)
    named = tuple(p for p in procs if p.eng == ref)
    record = hb if hb.get("status") in RUN_STATUSES else lock_holder(eng_dir)
    if record is not None and (record is hb or record.get("run")):
        answers = record is hb and hb.get("answers") is True        # a ticking heartbeat's word alone
        return LiveRun(True, record.get("pid"), record.get("host"), named, answers)
    return LiveRun(False, None, None, named) if named else None


def coordinator_live(eng_dir: Path, procs: Sequence[MagiProcess] = (), *, heartbeat: dict[str, Any] | None = None) -> bool:
    """Whether a run is live on the engagement: the one test of it."""
    return live_run(eng_dir, procs, heartbeat=heartbeat) is not None


@dataclass(frozen=True)
class RunRead:
    """The heartbeat and the live run of one reading, so that a page's status and the commands it offers agree."""
    heartbeat: dict[str, Any]
    live: LiveRun | None

    @classmethod
    def of(cls, eng_dir: Path, procs: Sequence[MagiProcess] = ()) -> RunRead:
        hb = read_heartbeat(eng_dir)
        return cls(hb, live_run(eng_dir, procs, heartbeat=hb))

    @property
    def status(self) -> dict[str, Any]:
        """The coordinator as the pages and the CLI show it: the heartbeat and `alive`, whether a run is live."""
        return {**self.heartbeat, "alive": self.live is not None}


def coordinator_status(eng_dir: Path, procs: Sequence[MagiProcess] = ()) -> dict[str, Any]:
    """`RunRead.status` of a new reading."""
    return RunRead.of(eng_dir, procs).status


def phase_shown(co: dict[str, Any], st: dict[str, Any]) -> tuple[str, str | None]:
    """The run's phase and why the run entered it: a live coordinator's from its status `co`, else the one the ledger
    state `st` gives, with no why."""
    if co.get("alive") and co.get("phase"):
        return co["phase"], co.get("phase_why")
    return GL.phase(st), None


def live_coordinators(root: Path, procs: Sequence[MagiProcess] = ()) -> list[str]:
    """Every live run under the engagements root as `<directory>/<slug>`, then each of `procs` that none of these
    covers. It goes by the run's own files, so a run is listed even where its directory is no valid engagement."""
    dirs = {f.parent for name in (STATE_FILE, LOCK_FILE) for f in Path(root).glob(f"*/*/{name}")}
    live = [f"{d.parts[-2]}/{d.parts[-1]}" for d in sorted(dirs) if ARCHIVE_DIR not in d.parts and coordinator_live(d)]
    return live + [str(p) for p in procs if p.eng not in live]


def heartbeat_workers(hb: dict[str, Any]) -> list[str]:
    """The scope items a heartbeat lists as running and its worker keys, each once."""
    return list(dict.fromkeys([*(hb.get("running") or []), *(hb.get("workers") or [])]))


def worker_target(key: str) -> str:
    """The scope item a heartbeat worker key works on (`handler:10.0.0.5`, `scout:x|2` → `10.0.0.5`, `x`)."""
    return key.split("|", 1)[0].split(":", 1)[-1]


def worker_rows(co: dict[str, Any]) -> list[dict[str, Any]]:
    """One row per live worker of a `coordinator_status`; `known` is False for a worker it lists without a status."""
    if not co["alive"]:
        return []
    status: dict[str, Any] = co.get("worker_status") or {}
    keys = [str(k) for k in dict.fromkeys([*(co.get("workers") or []), *status])]
    out = []
    for key in keys:
        s = status.get(key) or {}
        used, cap = int(s.get("tool_calls") or 0), s.get("max_tool_calls")
        out.append({"key": key, "target": worker_target(key),
                    "calls": used, "budget": cap, "pct": min(100, int(100 * used / cap)) if cap else 0,
                    "streak": int(s.get("refusal_streak") or 0), "last_result": s.get("last_result"),
                    "idle_s": s.get("last_magi_call_age_s"), "turn_s": s.get("turn_age_s"), "turn_no": s.get("turn_no"),
                    "known": bool(s)})
    return out


def worker_lines(co: dict[str, Any]) -> list[str]:
    """One line per live worker that a `coordinator_status` has a status for."""
    out = []
    for r in worker_rows(co):
        if not r["known"]:
            continue
        budget = f"{r['calls']}/{r['budget'] or '∞'} tool calls"
        refused = f"refused ×{r['streak']}" if r["streak"] else f"last result {r['last_result'] or '-'}"
        magi = "no magi call yet" if r["idle_s"] is None else f"last magi call {r['idle_s']:.0f}s ago"
        turn = (f"turn {r['turn_no'] or 0} for {r['turn_s']:.0f}s" if r["turn_s"] is not None
                else f"between turns (turn {r['turn_no'] or 0})")
        out.append(f"{r['key']}: {budget} · {refused} · {magi} · {turn}")
    return out
