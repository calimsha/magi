"""The plan of a prune, its deletions, and the prune of one engagement that is archived or deleted.

What no ledger names is deleted, so a session its ledger does not tell of yet, or cannot, must not pass for an orphan.
Hence a live run, a planner turn or a ledger that does not read refuses the prune, and `prune_all` holds the
engagements' turn locks from the reading of the ledgers to the last deletion. While an engagement is below the ledger
floor, no orphan is listed.
"""
from __future__ import annotations

import contextlib
import logging
import re
import shlex
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, NamedTuple

from magi.engagement.layout import ARCHIVE_DIR, turn_live, turn_lock
from magi.state import EventStore
from magi.state.db import LEDGER_FAILURES, LedgerTooOld
from magi.state.wakes import position

from ..health import runner_of
from ..pi import SESSION_ID
from ..runner_access import WORK_ROOT, runner_exec, running_container
from ..updates import CORE_CONTAINER, live_runs

log = logging.getLogger(__name__)

WORKER_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9_-]{0,63}$")
# the worker directory every engagement's planner shares: `Runtime.one_shot` names it by the role
PLANNER = "planner"


# ---------------------------------------------------------------- entries + plan


@dataclass
class Entry:
    """One thing a prune can delete: a session file or a worker directory."""
    runner: str
    kind: str                 # pi_session | worker_dir
    ident: str                # session id (uuid) or worker id
    path: str                 # container-side path the deletion targets
    bytes: int = 0
    owner: str | None = None          # archived owner `<type>/<slug>@<ts>`; None = orphan
    session_id: str | None = None      # session entries: the ledger session id
    failed: str | None = None          # set by apply() when the deletion failed

    @property
    def is_session(self) -> bool:
        return self.kind == "pi_session"


@dataclass
class RunnerPlan:
    runner: str
    container: str = "?"
    status: str = "unknown"
    entries: list[Entry] = field(default_factory=list)
    kept_sessions: int = 0          # what the live ledgers name for this runner, whether it is still there or not
    kept_workers: int = 0
    error: str | None = None

    def counts(self) -> dict[str, Any]:
        archived = [e for e in self.entries if e.owner is not None]
        orphan = [e for e in self.entries if e.owner is None]
        return {"runner": self.runner, "container": self.container, "status": self.status,
                "kept_sessions": self.kept_sessions, "kept_workers": self.kept_workers,
                "archived": {"count": len(archived), "bytes": sum(e.bytes for e in archived)},
                "orphan": {"count": len(orphan), "bytes": sum(e.bytes for e in orphan)},
                "total": {"count": len(self.entries), "bytes": sum(e.bytes for e in self.entries)},
                "error": self.error}


@dataclass
class PrunePlan:
    runners: list[RunnerPlan] = field(default_factory=list)
    failures: list[Entry] = field(default_factory=list)   # the entries apply() could not delete
    live: list[str] = field(default_factory=list)          # what makes apply() refuse
    skipped: list[str] = field(default_factory=list)       # live engagements below the ledger floor: no entry is an orphan
    held: Held | None = None                               # the turn locks it was made under; None: a preview
    deleted: int = 0                                       # the entries apply() deleted

    def summary(self) -> str:
        out: list[str] = []
        if self.live:
            out.append(f"refused ({', '.join(self.live)}): a live run or turn of the planner's session, an engagement "
                       "that appeared while the prune ran or one whose ledger does not read has sessions no ledger read "
                       "names, which would read as orphans")
        if self.skipped:
            out.append(f"skipped {', '.join(self.skipped)}: a ledger below this MAGI's floor is not read, so no session "
                       "that no ledger names is deleted, which may be its own; archive it by hand")
        for r in self.runners:
            c = r.counts()
            if r.error:
                out.append(f"{r.runner}: unreachable ({r.error})")
                continue
            out.append(f"{r.runner}: kept {c['kept_sessions']} session(s) / {c['kept_workers']} worker dir(s); "
                       f"prunable {c['total']['count']} ({fmt_bytes(c['total']['bytes'])}) "
                       f"— archived {c['archived']['count']} ({fmt_bytes(c['archived']['bytes'])}), "
                       f"orphan {c['orphan']['count']} ({fmt_bytes(c['orphan']['bytes'])})")
        if self.failures:
            out.append(f"{len(self.failures)} entr(ies) could not be deleted — they stay prunable")
        return "\n".join(out)


def fmt_bytes(n: int) -> str:
    size = float(n)
    for unit in ("B", "K", "M", "G"):
        if size < 1024 or unit == "G":
            return f"{size:.0f}{unit}" if unit == "B" else f"{size:.1f}{unit}"
        size /= 1024
    return f"{n}B"


# ---------------------------------------------------------------- keep-set / ownership


Ref = Mapping[str, str | None]      # a session a ledger names: worker_id, role, binding, session_id


def engagement_refs(eng_dir: Path) -> list[Ref]:
    """The runner sessions the ledger of `eng_dir` names: its sessions rows and the planner's session its next turn
    resumes. Raises one of `db.LEDGER_FAILURES` when the ledger does not read."""
    with EventStore(eng_dir, readonly=True) as store:
        at = position(store)
        rows: list[Ref] = [{k: s[k] for k in ("worker_id", "role", "binding", "session_id")} for s in store.runs.sessions()]
    # no worker id: every engagement's planner shares that directory, and the prune of one engagement must leave it
    if at.session_id and at.binding:
        rows.append({"worker_id": None, "role": PLANNER, "binding": at.binding, "session_id": at.session_id})
    return rows


def _buckets(cfg: dict, refs: Iterable[Ref]) -> dict[str, dict[str, set[str]]]:
    """runner → {"sessions": ids, "workers": ids} of `refs`. Every configured runner has its bucket, empty or not; a
    session on any other is left out."""
    out: dict[str, dict[str, set[str]]] = {name: {"sessions": set(), "workers": set()}
                                           for name in (cfg.get("runtime") or {}).get("runners", {})}
    for r in refs:
        bucket = out.get(runner_of(cfg, r["binding"] or "") or "")
        if bucket is None:
            continue
        if r["session_id"]:
            bucket["sessions"].add(r["session_id"])
        if r["worker_id"]:
            bucket["workers"].add(r["worker_id"])
    return out


class Unread(NamedTuple):
    """The live engagements whose ledger was not read: those that refuse the prune, each with why, and those below the
    ledger floor."""
    refuses: list[str]
    skipped: list[str]


def keep_set(root: Path, cfg: dict) -> tuple[dict[str, dict[str, set[str]]], Unread]:
    """What the engagements outside `_archive` keep on each runner, and those whose ledger was not read. Every `magi.db`
    counts, also one in a directory `layout.engagements` would not take for an engagement."""
    refs: list[Ref] = []
    unread = Unread([], [])
    for db in _live_ledgers(root):
        name = f"{db.parts[-3]}/{db.parts[-2]}"
        try:
            refs += [{**r, "worker_id": PLANNER} if r["role"] == PLANNER else r for r in engagement_refs(db.parent)]
        except LedgerTooOld:
            unread.skipped.append(name)
        except LEDGER_FAILURES as e:
            unread.refuses.append(f"{name} (its ledger does not read: {str(e)[:120]})")
    return _buckets(cfg, refs), unread


def archive_owners(root: Path, cfg: dict) -> tuple[dict[str, dict[str, set[str]]], dict[str, str]]:
    """What the archived ledgers name on each runner, and the owner `<type>/<slug>@<ts>` of each session id and of each
    worker, keyed `worker:<id>@<runner>`."""
    arc = root / ARCHIVE_DIR
    refs = {db: _archived_refs(db) for db in sorted(arc.glob("*/*/magi.db"))} if arc.is_dir() else {}
    ids = _buckets(cfg, [ref for rows in refs.values() for ref in rows])
    owners: dict[str, str] = {}
    for db, rows in refs.items():
        owner = f"{db.parts[-3]}/{db.parts[-2]}"
        for runner, bucket in _buckets(cfg, rows).items():
            owners.update(dict.fromkeys(bucket["sessions"], owner))
            owners.update({f"worker:{w}@{runner}": owner for w in bucket["workers"]})
    return ids, owners


def _archived_refs(db: Path) -> list[Ref]:
    """`engagement_refs` of an archived ledger, [] when it does not read: its entries are then listed as orphans."""
    try:
        return engagement_refs(db.parent)
    except LEDGER_FAILURES:
        return []


def _live_ledgers(root: Path) -> list[Path]:
    return [db for db in sorted(root.glob("*/*/magi.db")) if ARCHIVE_DIR not in db.parts]


def _turn(db: Path) -> str:
    return f"{db.parts[-3]}/{db.parts[-2]} (a planner turn)"


def live_turns(root: Path) -> list[str]:
    """The engagements outside `_archive` on which a turn of the planner runs now, with or without a run: it may use a
    session that no turn record names yet."""
    return [_turn(db) for db in _live_ledgers(root) if turn_live(db.parent)]


@dataclass(frozen=True)
class Held:
    """The ledgers `turns_held` found under `root`, and in `turns` the engagements whose lock a running turn holds."""
    root: Path
    ledgers: frozenset[Path]
    turns: tuple[str, ...]

    def appeared(self) -> list[str]:
        """The engagements that came under `root` since: the prune holds no turn lock of theirs."""
        return [f"{db.parts[-3]}/{db.parts[-2]} (appeared while the prune ran: run it again)"
                for db in _live_ledgers(self.root) if db not in self.ledgers]


@contextlib.contextmanager
def turns_held(root: Path) -> Iterator[Held]:
    """Hold the turn lock of every engagement outside `_archive`, so that no turn of theirs starts or records a session
    during the block. An engagement created or restored meanwhile is not held (`Held.appeared`)."""
    with contextlib.ExitStack() as stack:
        ledgers = _live_ledgers(root)
        yield Held(root, frozenset(ledgers),
                   tuple(_turn(db) for db in ledgers if not stack.enter_context(turn_lock(db.parent))))


def _planner_owned(e: Entry) -> bool:
    """Whether `e` is the planner's worker directory or a session file in it."""
    return (e.path.rsplit("/", 3)[-3] if e.is_session else e.ident) == PLANNER


# ---------------------------------------------------------------- exec plumbing


def _exec(c, argv: list[str], *, workdir: str = "/") -> str:
    """`runner_exec`'s output, "" on non-zero exit."""
    code, out = runner_exec(c, argv, workdir=workdir)
    return out if code == 0 else ""


def _du(c, root: str, find_expr: str) -> list[tuple[int, str]]:
    """(bytes, path) of every path `find <root> <find_expr>` names; [] when the root is absent."""
    out = _exec(c, ["sh", "-c", f"find {shlex.quote(root)} {find_expr} -exec du -sb {{}} + 2>/dev/null"],
                workdir="/")
    entries: list[tuple[int, str]] = []
    for line in out.strip().splitlines():
        m = re.match(r"^(\d+)\s+(.+)$", line.strip())
        if m:
            entries.append((int(m.group(1)), m.group(2)))
    return entries


def _sh_rm(c, path: str) -> None:
    """Delete one path; one that is already gone is no error."""
    runner_exec(c, ["sh", "-c", f"test ! -e {shlex.quote(path)} || rm -rf -- {shlex.quote(path)}"], workdir="/")


def _safe_child(root: str, name: str, pat: re.Pattern) -> str | None:
    """`root/name` when the whole `name` matches `pat`, else None: a crafted id cannot lead a deletion out of `root`."""
    return f"{root.rstrip('/')}/{name}" if pat.fullmatch(name) else None


# ---------------------------------------------------------------- the pi session store

PI_SESSION_RE = re.compile(rf"[0-9TZ:.-]+_(?P<uuid>{SESSION_ID.pattern})\.jsonl")


class PiStore:
    """What a prune can delete on one runner: the directories `WORK_ROOT/<worker>/` and the files pi writes in them,
    `sessions/<timestamp>_<uuid>.jsonl`. A container that is down raises `RunnerUnavailable`."""

    def __init__(self, runner: str, rcfg: dict, client):
        self.runner = runner
        self.rcfg = rcfg
        self.container = str(rcfg.get("container") or "?")
        self.client = client

    def container_obj(self):
        return running_container(self.client, self.container)

    def list_work(self) -> list[Entry]:
        out: list[Entry] = []
        for size, path in _du(self.container_obj(), WORK_ROOT, "-mindepth 1 -maxdepth 1"):
            name = path.rsplit("/", 1)[-1]
            if WORKER_RE.fullmatch(name):
                out.append(Entry(self.runner, "worker_dir", name, path, size))
        return out

    def delete_work(self, e: Entry) -> None:
        path = _safe_child(WORK_ROOT, e.ident, WORKER_RE)
        if path is None:
            raise ValueError(f"refusing work-dir delete: unvalidated id {e.ident!r} under {WORK_ROOT!r}")
        _sh_rm(self.container_obj(), path)

    def _sessions_dir(self, worker: str) -> str | None:
        parent = _safe_child(WORK_ROOT, worker, WORKER_RE)
        return f"{parent}/sessions" if parent else None

    def _session_files(self) -> list[tuple[int, str]]:
        """(bytes, path) of every `WORK_ROOT/*/sessions/*.jsonl`."""
        return _du(self.container_obj(), WORK_ROOT, "-mindepth 3 -maxdepth 3 -path '*/sessions/*.jsonl'")

    def list_sessions(self) -> list[Entry]:
        """One entry per session file. A file or a worker directory with a name of another shape is left alone."""
        out: list[Entry] = []
        for size, path in self._session_files():
            parent, _, name = path.rpartition("/")
            worker = parent.removesuffix("/sessions").rpartition("/")[2]
            m = PI_SESSION_RE.fullmatch(name)
            if m and self._sessions_dir(worker) == parent:
                sid = m.group("uuid")
                out.append(Entry(self.runner, "pi_session", sid, path, size, session_id=sid))
        return out

    def delete_session(self, e: Entry) -> None:
        """Delete the listed file, once its path is shown to be a session file of that id below the work root."""
        sid = e.session_id or e.ident
        if not SESSION_ID.fullmatch(sid):
            raise ValueError(f"refusing pi delete: unvalidated session id {sid!r}")
        parent, _, name = e.path.rpartition("/")
        worker = parent.removesuffix("/sessions").rpartition("/")[2]
        m = PI_SESSION_RE.fullmatch(name)
        sessions = self._sessions_dir(worker)
        if m is None or m.group("uuid") != sid or sessions is None or sessions != parent:
            raise ValueError(f"refusing pi delete: {e.path!r} is not a session file of {sid!r}")
        _sh_rm(self.container_obj(), f"{sessions}/{name}")

    def delete_session_id(self, session_id: str) -> None:
        """Delete every session file of the id, whichever worker directory holds it."""
        if not SESSION_ID.fullmatch(session_id):
            raise ValueError(f"refusing pi delete: unvalidated session id {session_id!r}")
        for _size, path in self._session_files():
            if path.endswith(f"_{session_id}.jsonl"):
                self.delete_session(Entry(self.runner, "pi_session", session_id, path, session_id=session_id))


# ---------------------------------------------------------------- plan / apply


def plan(client, cfg: dict, root: Path, *, only: str | None = None, container: str | None = CORE_CONTAINER,
         held: Held | None = None) -> PrunePlan:
    """What a prune would delete, and what refuses it; nothing is deleted. `held` is what `turns_held` yielded when the
    plan is to be applied. A runner that is down or fails has its reason on its own row and stops no other."""
    keep, unread = keep_set(root, cfg)
    arch, owners = archive_owners(root, cfg)
    turns = live_turns(root) if held is None else held.turns
    out = PrunePlan(live=[*live_runs(lambda: client, root, container), *turns, *unread.refuses], skipped=unread.skipped,
                    held=held)
    for name, rcfg in (cfg.get("runtime") or {}).get("runners", {}).items():
        if only and name != only:
            continue
        rp = RunnerPlan(runner=name, container=str(rcfg.get("container") or "?"))
        out.runners.append(rp)
        k = keep[name]
        rp.kept_sessions, rp.kept_workers = len(k["sessions"]), len(k["workers"])
        try:
            ad = PiStore(name, rcfg, client)
            rp.status = ad.container_obj().status
            for e in ad.list_sessions() + ad.list_work():
                if turns and _planner_owned(e):
                    continue                        # a turn in flight may be using it
                if e.is_session:
                    if e.session_id in k["sessions"]:
                        continue
                    if e.session_id in arch[name]["sessions"]:
                        e.owner = owners.get(e.session_id)
                else:
                    if e.ident in k["workers"]:
                        continue
                    if e.ident in arch[name]["workers"]:
                        e.owner = owners.get(f"worker:{e.ident}@{name}")
                # an orphan may be of an engagement below the ledger floor, whose ledger names nothing here
                if e.owner is not None or not out.skipped:
                    rp.entries.append(e)
        except Exception as e:  # noqa: BLE001
            rp.status, rp.error = "unreachable", str(e)[:160]
    return out


def apply(p: PrunePlan, client, cfg: dict, *, progress=None) -> PrunePlan:
    """Delete the plan's entries, or nothing when something refuses the prune. Called inside the `turns_held` block that
    made the plan; what cannot be deleted goes to `failures`."""
    # one that appears later, while the entries are deleted, is not seen
    if p.held is not None:
        p.live += p.held.appeared()
    if p.live:
        return p
    runners = (cfg.get("runtime") or {}).get("runners", {})
    for rp in p.runners:
        if rp.error:
            continue
        ad = PiStore(rp.runner, runners.get(rp.runner) or {}, client)
        for e in list(rp.entries):
            try:
                if e.is_session:
                    ad.delete_session(e)
                else:
                    ad.delete_work(e)
                rp.entries.remove(e)
                p.deleted += 1
            except Exception as ex:  # noqa: BLE001
                e.failed = str(ex)[:160]
                p.failures.append(e)
                if progress:
                    progress(rp.runner, e, ex)
    return p


def prune_all(client, cfg: dict, root: Path, *, only: str | None = None, container: str | None = CORE_CONTAINER,
              progress=None) -> PrunePlan:
    with turns_held(root) as held:
        return apply(plan(client, cfg, root, only=only, container=container, held=held), client, cfg, progress=progress)


# ---------------------------------------------------------------- per-engagement (hooks)


def prune_engagement(client, cfg: dict, refs: Iterable[Ref]) -> str | None:
    """Delete the sessions and worker directories of one engagement, whose `refs` were read before its directory went.
    Returns the error of each runner that failed, None when none did."""
    err: str | None = None
    runners = (cfg.get("runtime") or {}).get("runners", {})
    mine = _buckets(cfg, refs)
    old: list[str] = []
    for ids in mine.values():
        old += sorted(s for s in ids["sessions"] if not SESSION_ID.fullmatch(s))
        ids["sessions"] = {s for s in ids["sessions"] if SESSION_ID.fullmatch(s)}
    if old:
        log.debug("prune: skipping %d session id(s) that are not pi sessions (the pre-pi runner's): %s",
                  len(old), ", ".join(old))
    for runner, ids in mine.items():
        if not ids["sessions"] and not ids["workers"]:
            continue
        try:
            ad = PiStore(runner, runners[runner], client)
            for sid in ids["sessions"]:
                ad.delete_session_id(sid)
            for wid in ids["workers"]:
                ad.delete_work(Entry(runner, "worker_dir", wid, ""))
        except Exception as e:  # noqa: BLE001
            err = (err + "; " if err else "") + f"{runner}: {str(e)[:120]}"
    return err
