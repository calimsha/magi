"""`magimut run`: every (mutant, test) pair of the target modules that RUN.json does not hold yet. The pairs of one
mutant and one test file run in a fork of a parent that is warm with pytest and the third-party modules and has never
imported the measured package. `scripts/mutation/README.md` holds the outcomes and what each option does.

A test runs against a mutant only if it passed its baseline, a run with no mutant. A fork that ends early is charged to
the test it was running and to no other. The tests it never started are planned once more, in a second fork, and are
errors when that one leaves them unstarted too. How a run is made (first-kill, killed-in, units, tests, memory) is
fixed when RUN.json is created, and a later run that asks otherwise is refused. A stopped run resumes where it stopped.
"""
from __future__ import annotations

import importlib
import importlib.abc
import importlib.util
import json
import os
import resource
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import traceback
import warnings
from collections import Counter
from collections.abc import Callable, Iterable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import NoReturn

import pytest

from . import compare
from . import mutants as M
from .covmap import CovMap, import_root, module_name, sha256
from .report import PENDING, excluded, matrix, status_of
from .units import chooser

FLOOR_S = 10.0                  # a test's deadline is the larger of this and FACTOR times its time in the coverage pass
FACTOR = 20.0
STARTUP_S = 30.0                # a fork's allowance on top of its tests' deadlines: pytest's start, collection and end
RETRY_S = 0.05                  # a deadline that falls between two phases of a test is raised this much later
CHECKPOINT_S = 300.0
PROGRESS_S = 15.0
MEMORY_MB = 1024
MEMORY_EXIT = 96
MEMORY = "memory"
KILLED, TIMEOUT, SURVIVED, ERROR = "killed", "timeout", "survived", "error"
PASSED, FAILED, SKIPPED, UNSERVED = "passed", "failed", "skipped", "unserved"
OUTSIDE_EXIT, UNSERVED_EXIT, FAULT_EXIT = 97, 98, 99
MEANING = {SKIPPED: "the test skipped", UNSERVED: "the test never imported the target"}
EXIT_MEANING = {0: "pytest ran the session without the test", 1: "pytest ran the session without the test",
                2: "pytest was interrupted before the first test", 3: "pytest internal error",
                4: "pytest selected nothing for a node id: its file did not collect, or the test is gone",
                5: "pytest collected no test", OUTSIDE_EXIT: "the target resolved outside the coverage map's source",
                UNSERVED_EXIT: MEANING[UNSERVED], FAULT_EXIT: "the child failed around pytest"}
TWICE = "fork ended before the test started, twice"    # a test of its mutant's second fork that never started
PYTEST_ARGS = ["-q", "-p", "no:xdist", "-p", "no:cacheprovider"]
_HELD = {signal.SIGINT, signal.SIGTERM, signal.SIGHUP}    # held while a child forks, so none is left unreaped


class Refused(Exception):
    pass


@dataclass(frozen=True)
class Target:
    rel: str                    # repository-relative path
    group: str                  # the --modules argument it came from
    module: str                 # its dotted name
    origin: Path                # its absolute path


@dataclass(frozen=True)
class Job:
    tests: tuple[int, ...]          # one test file's tests, in the file's order
    nodeids: tuple[str, ...]
    deadlines: tuple[float, ...]    # each test's
    deadline: float                 # the fork's: its tests' deadlines summed and the startup allowance
    target: Target | None = None
    mutant: dict | None = None
    retry: bool = False             # a fork holding a test of its mutant already forked in the run: its last
    first_kill: bool = False        # a mutant's fork that stops after the first test the mutant fails
    memory_mb: int = MEMORY_MB      # virtual address space allowance above the fork's starting size


@dataclass(frozen=True)
class Fork:
    """A reaped fork. Times are `time.monotonic()`; `ended` holds each ended test's outcome, seconds and text."""
    status: int
    timed_out: bool
    end: float
    started: dict[str, float]
    ended: dict[str, tuple[str, float, str]]
    tail: str


class Run:
    """RUN.json and what is derived from it. Tests are indexes into `doc["tests"]`."""

    # baseline  {test: [outcome, seconds, detail]}
    # results   {mutant id: [[test, outcome, seconds(, detail)], ...]}, seconds the test's own in its fork
    # unneeded  under first-kill, {mutant id: [test, ...]}: the pairs never run
    def __init__(self, path: Path, doc: dict):
        self.path, self.doc = path, doc
        self.first_kill = bool(doc.get("first_kill"))
        self.sets = {frozenset(s): i for i, s in enumerate(doc["testsets"])}
        unneeded = doc.get("unneeded", {})
        self.done = {mid: {row[0] for row in doc["results"].get(mid, ())} | set(unneeded.get(mid, ()))
                     for mid in doc["results"].keys() | unneeded.keys()}
        self._files: dict[int, list[tuple[int, ...]]] = {}
        self.hints: dict[str, int] = {}     # under first-kill, mutant id: the test that killed its match in BASE

    @classmethod
    def open(cls, path: Path, cov: CovMap, repo: Path, way: dict) -> Run:
        """`way` is how the run is made: `first_kill`, `killed_in`, `units`, `limited_to` and `memory_mb`."""
        if path.exists():
            doc = json.loads(path.read_text())
            _check(doc, path, cov, way)
        else:
            doc = {"magimut": 1, "cov": {"path": str(cov.path.resolve()), "sha256": cov.sha256}, "repo": str(repo),
                   "tests": cov.tests, "seconds": cov.seconds, "testsets": [], "files": {}, "baseline": {},
                   "results": {}, "sessions": [], **({"first_kill": True, "unneeded": {}} if way["first_kill"] else {}),
                   **({"killed_in": {"path": way["killed_in"], "left_out": 0}} if way["killed_in"] else {}),
                   **({"units": {"path": way["units"]}} if way["units"] else {}),
                   **({"limited_to": way["limited_to"]} if way["limited_to"] else {}),
                   "memory_mb": way["memory_mb"]}
        return cls(path, doc)

    def testset(self, tests: frozenset[int]) -> int:
        if tests not in self.sets:
            self.sets[tests] = len(self.doc["testsets"])
            self.doc["testsets"].append(sorted(tests))
        return self.sets[tests]

    def by_file(self, tests: Iterable[int]) -> list[tuple[int, ...]]:
        """`tests` grouped by test file, in the suite's run order: the order their baseline passed in."""
        files: dict[str, list[int]] = {}
        for t in sorted(tests):
            files.setdefault(self.doc["tests"][t].split("::")[0], []).append(t)
        return [tuple(ts) for ts in files.values()]

    def files(self, testset: int) -> list[tuple[int, ...]]:
        """A testset's tests by test file; under first-kill the files are ordered by their fastest test."""
        if testset not in self._files:
            groups = self.by_file(self.doc["testsets"][testset])
            seconds = self.doc["seconds"]
            self._files[testset] = (sorted(groups, key=lambda ts: min(seconds[t] for t in ts)) if self.first_kill
                                    else groups)
        return self._files[testset]

    def pending(self, rels: list[str]) -> Iterator[tuple[str, dict, tuple[int, ...]]]:
        """Each mutant of `rels` not left out, with the tests of one test file that have no result for it yet."""
        for rel in rels:
            for m in (m for m in self.doc["files"][rel]["mutants"] if not m.get("left_out")):
                for tests in self.ordered(m):
                    left = self.left(m["id"], tests)
                    if left:
                        yield rel, m, left

    def ordered(self, m: dict) -> list[tuple[int, ...]]:
        """The mutant's tests by test file in the order they run. Under first-kill, the test that killed its match in
        BASE goes first, in a fork of its own."""
        groups = self.files(m["tests"])
        hint = self.hints.get(m["id"]) if self.first_kill else None
        if hint is None:
            return groups
        home = next(ts for ts in groups if hint in ts)
        rest = tuple(t for t in home if t != hint)
        return [(hint,), *([rest] if rest else []), *(ts for ts in groups if ts is not home)]

    def left(self, mutant_id: str, tests: tuple[int, ...]) -> tuple[int, ...]:
        done = self.done.get(mutant_id, set())
        return tuple(t for t in tests if t not in done)

    def record(self, mutant_id: str, test: int, outcome: str, seconds: float, detail: str) -> None:
        row: list = [test, outcome, round(seconds, 3)]
        if detail:
            row.append(detail)
        self.doc["results"].setdefault(mutant_id, []).append(row)
        self.done.setdefault(mutant_id, set()).add(test)

    def settle(self, mutant: dict, rows: list[tuple[int, str, float, str]]) -> None:
        """Under first-kill, once `rows` kill the mutant or run it out of memory, its other tests are not needed. A
        timeout does not settle it."""
        if not (self.first_kill and any(result in (KILLED, MEMORY) for _t, result, _s, _d in rows)):
            return
        done = self.done.setdefault(mutant["id"], set())
        left = [t for t in self.doc["testsets"][mutant["tests"]] if t not in done]
        self.doc["unneeded"].setdefault(mutant["id"], []).extend(left)
        done.update(left)

    def save(self) -> None:
        tmp = self.path.with_name(self.path.name + ".tmp")
        tmp.write_text(json.dumps(self.doc, separators=(",", ":")))
        os.replace(tmp, self.path)


def run(cov_path: Path, modules: list[str], out: Path, *, jobs: int, limit: int | None, first_kill: bool = False,
        killed_in: Path | None = None, units: Path | None = None, test_paths: list[str] | None = None,
        floor: float = FLOOR_S, factor: float = FACTOR, startup: float = STARTUP_S,
        memory_mb: int = MEMORY_MB) -> int:
    """`magimut run`: 0 done, 2 refused, 130 interrupted."""
    repo = Path.cwd().resolve()
    cov = CovMap.load(cov_path)
    cap = max(1, (os.cpu_count() or 1) - 2)
    if jobs > cap:
        _say(f"--jobs {jobs} capped at {cap}: two cores stay with the host")
        jobs = cap
    try:
        targets = _targets(modules, cov, repo)
        base, listed = _read(killed_in, "--killed-in"), _read(units, "--units")
        state = Run.open(out, cov, repo, {"first_kill": first_kill, "killed_in": _resolved(killed_in),
                                          "units": _resolved(units),
                                          "limited_to": _normal(test_paths, repo), "memory_mb": _allowance(memory_mb)})
        sources = _plan(state, cov, targets, base, None if listed is None else listed["units"])
        state.hints = _hints(state, base)
    except (Refused, compare.Refused) as e:
        _say(str(e))
        return 2
    state.save()
    rels = [t.rel for t in targets]
    by_rel = {t.rel: t for t in targets}
    seconds = state.doc["seconds"]
    names = state.doc["tests"]

    forked: set[tuple[str, int]] = set()    # the (mutant id, or "" for a baseline, test) of each fork so far

    def job(tests: tuple[int, ...], target: Target | None = None, mutant: dict | None = None) -> Job:
        key = "" if mutant is None else mutant["id"]
        retry = any((key, t) in forked for t in tests)
        forked.update((key, t) for t in tests)
        deadlines = tuple(max(floor, factor * seconds[t]) for t in tests)
        return Job(tests, tuple(names[t] for t in tests), deadlines, sum(deadlines) + startup, target, mutant, retry,
                   first_kill and mutant is not None, memory_mb)

    selected = _take(state.pending(rels), limit) if limit is not None else None

    def remaining() -> Iterator[tuple[str, dict, tuple[int, ...]]]:
        if selected is None:
            return state.pending(rels)
        return ((rel, m, left) for rel, m, tests in selected if (left := state.left(m["id"], tests)))

    def runnable(ok: set[int]) -> Iterator[tuple[str, dict, tuple[int, ...]]]:
        return ((rel, m, kept) for rel, m, tests in remaining() if (kept := tuple(t for t in tests if t in ok)))

    def unbased() -> list[tuple[int, ...]]:
        return state.by_file(t for t in needed if str(t) not in state.doc["baseline"])

    count, forks, needed = 0, 0, set()
    for _rel, _m, tests in remaining():
        count += len(tests)
        forks += 1
        needed.update(tests)
    baselines = unbased()
    _say(f"to run: {'at most ' if first_kill else ''}{count} pairs in {forks} forks over {len(needed)} tests "
         f"({sum(map(len, baselines))} baselines in {len(baselines)} forks first), --jobs {jobs}")
    if not count:
        return 0
    session = {"started": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "commit": _commit(repo), "jobs": jobs,
               "seconds": 0.0, "pairs": 0, "baselines": 0, "forks": 0, "interrupted": False}
    state.doc["sessions"].append(session)
    try:
        warm(cov.doc["warm"], cov.doc["package"])
    except Refused as e:
        _say(str(e))
        return 2
    signal.signal(signal.SIGTERM, _interrupt)
    signal.signal(signal.SIGHUP, _interrupt)
    tmp = Path(tempfile.mkdtemp(prefix="magimut-"))
    progress = _Progress(state, session)
    pool = _Pool(jobs, tmp, import_root(cov.source), sources, progress.tick)
    try:
        progress.phase("baseline", sum(map(len, baselines)))
        pool.drain_all(lambda: (job(tests) for tests in unbased()), progress.baseline)
        ok = {int(t) for t, b in state.doc["baseline"].items() if b[0] == PASSED}
        planned = [m for rel in rels for m in state.doc["files"][rel]["mutants"] if not m.get("left_out")]
        progress.phase("pairs", sum(len(tests) for _r, _m, tests in runnable(ok)), planned if first_kill else [])
        pool.drain_all(lambda: (job(tests, by_rel[rel], m) for rel, m, tests in _serial(runnable(ok), first_kill)),
                       progress.pair)
    except KeyboardInterrupt:
        session["interrupted"] = True
    finally:
        progress.close()
        _rmtree(tmp)
    _say(progress.summary())
    return 130 if session["interrupted"] else 0


def _take(units: Iterator[tuple[str, dict, tuple[int, ...]]], limit: int) -> list[tuple[str, dict, tuple[int, ...]]]:
    out = []
    for rel, m, tests in units:
        if limit <= 0:
            break
        out.append((rel, m, tests[:limit]))
        limit -= len(tests)
    return out


def _serial(units: Iterator[tuple[str, dict, tuple[int, ...]]],
            first_kill: bool) -> Iterator[tuple[str, dict, tuple[int, ...]]]:
    """`units`; under first-kill only each mutant's first, so its next test file waits for this one's verdicts."""
    seen: set[str] = set()
    for rel, m, tests in units:
        if not first_kill or m["id"] not in seen:
            seen.add(m["id"])
            yield rel, m, tests


def _check(doc: dict, path: Path, cov: CovMap, way: dict) -> None:
    if doc["cov"]["sha256"] != cov.sha256:
        raise Refused(f"{path} was made from another coverage map than {cov.path}; write a new RUN.json")
    made = {"first_kill": bool(doc.get("first_kill")), "killed_in": doc.get("killed_in", {}).get("path"),
            "units": doc.get("units", {}).get("path"), "limited_to": doc.get("limited_to"),
            "memory_mb": doc.get("memory_mb")}
    if made != way:
        raise Refused(f"{path} was made {_way(made)}; run it the same way or write a new RUN.json")


def _way(way: dict) -> str:
    said = (["with --first-kill"] * way["first_kill"] + [f"with --killed-in {way['killed_in']}"] * bool(way["killed_in"])
            + [f"with --units {way['units']}"] * bool(way["units"])
            + [f"with --tests {' '.join(way['limited_to'] or [])}"] * bool(way["limited_to"]))
    return (" and ".join(said) or "without --first-kill, --killed-in, --units or --tests") + (
        f", memory allowance {way['memory_mb']} MiB")


def _normal(paths: list[str] | None, repo: Path) -> list[str] | None:
    """The --tests paths as RUN.json records them, relative to `repo` as node ids are (`.` is the repository)."""
    return None if paths is None else sorted({_node_path(p, repo) for p in paths})


def _node_path(path: str, repo: Path) -> str:
    rel = os.path.normpath(os.path.relpath(repo / path, repo))
    if rel == ".." or rel.startswith("../"):
        raise Refused(f"--tests {path}: outside {repo}")
    return rel


def _allowance(memory_mb: int) -> int:
    if memory_mb <= 0:
        raise Refused("--memory-mb must be positive")
    return memory_mb


def _resolved(path: Path | None) -> str | None:
    return None if path is None else str(path.resolve())


def _read(path: Path | None, flag: str) -> dict | None:
    if path is None:
        return None
    try:
        return json.loads(path.read_text())
    except (OSError, ValueError) as e:
        raise Refused(f"{flag} {path}: {e}") from e


def _inside(targets: list[Target], entries: list[dict] | None) -> Callable[[str, int], bool]:
    """Whether a line of a target file lies in a unit `entries` (UNITS.json's) resolve to; every line without a list."""
    if entries is None:
        return lambda rel, line: True
    return chooser(entries, {t.rel: t.origin.read_text() for t in targets})


def _leave_out(state: Run, base: dict | None, added: list[str]) -> None:
    """Mark left out each mutant of the files `added` whose match in `base` survived there: it can be no regression."""
    if base is None:
        return
    status = matrix(base).status
    for rel, m, theirs in _matches(state, base):
        if rel in added and status[theirs["id"]] == SURVIVED:
            m["left_out"] = True
    state.doc["killed_in"]["left_out"] = sum(bool(m.get("left_out")) for f in state.doc["files"].values()
                                             for m in f["mutants"])


def _hints(state: Run, base: dict | None) -> dict[str, int]:
    """For each mutant, the test of its match's first killed pair in `base`, when that test executed the mutant here."""
    if base is None:
        return {}
    index = {name: t for t, name in enumerate(state.doc["tests"])}
    out: dict[str, int] = {}
    for _rel, m, theirs in _matches(state, base):
        killer = next((base["tests"][row[0]] for row in base["results"].get(theirs["id"], ()) if row[1] == KILLED),
                      None)
        if index.get(killer) in state.doc["testsets"][m["tests"]]:
            out[m["id"]] = index[killer]
    return out


def _matches(state: Run, base: dict) -> list[tuple[str, dict, dict]]:
    """Each mutant of `state` with a match in `base`: (its file, it, its match)."""
    theirs = compare.identities("BASE", base, [])
    return [(rel, m, theirs[key][1]) for key, (rel, m) in compare.identities(str(state.path), state.doc, []).items()
            if key in theirs]


def _targets(modules: list[str], cov: CovMap, repo: Path) -> list[Target]:
    source = (repo / cov.source).resolve()
    root = import_root(source)
    out: list[Target] = []
    for arg in modules:
        path = (repo / arg).resolve()
        if not path.exists():
            raise Refused(f"{arg}: no such file or directory")
        files = sorted(path.rglob("*.py")) if path.is_dir() else [path]
        for f in files:
            if not f.is_relative_to(source):
                raise Refused(f"{f.relative_to(repo)} is outside the coverage map's source {cov.source}")
            rel = str(f.relative_to(repo))
            if all(t.rel != rel for t in out):
                out.append(Target(rel, arg.rstrip("/"), module_name(f, root), f))
    return out


def _under(names: list[str], paths: list[str] | None) -> frozenset[int] | None:
    """The tests whose node id lies under one of `paths` (a test file or a directory); None stands for every test."""
    if paths is None:
        return None
    return frozenset(t for t, name in enumerate(names)
                     if any(p == "." or (f := name.split("::")[0]) == p or f.startswith(p + "/") for p in paths))


def _limited(tests_of: Callable[[int, int], frozenset[int]],
             allowed: frozenset[int] | None) -> Callable[[int, int], frozenset[int]]:
    return tests_of if allowed is None else lambda first, last: tests_of(first, last) & allowed


def _plan(state: Run, cov: CovMap, targets: list[Target], base: dict | None,
          entries: list[dict] | None) -> dict[str, str]:
    """Add the mutants of each target file not yet planned to `state`. The files' sources, by path: a file changed since
    the coverage pass is refused, as its lines no longer match the map."""
    inside = _inside(targets, entries)
    allowed = _under(state.doc["tests"], state.doc.get("limited_to"))
    sources: dict[str, str] = {}
    files = state.doc["files"]
    added: list[str] = []
    for t in targets:
        text = t.origin.read_text()
        digest = sha256(t.origin)
        recorded = cov.doc["files"].get(t.rel)
        if recorded is not None and recorded["sha256"] != digest:
            raise Refused(f"{t.rel} changed since the coverage pass: rerun magimut coverage")
        if t.rel in files and files[t.rel]["sha256"] != digest:
            raise Refused(f"{t.rel} changed since {state.path} planned it: write a new RUN.json")
        sources[t.rel] = text
        if t.rel in files:
            continue
        added.append(t.rel)
        tests_of = _limited(cov.selector(t.rel), allowed)
        mutants = [m for m in M.generate(text, executed=tests_of) if inside(t.rel, m.line)]
        files[t.rel] = {"group": t.group, "module": t.module, "sha256": digest, "executed": recorded is not None,
                        "mutants": [{"id": f"{t.rel}:{m.key}", **m.to_json(),
                                     "tests": state.testset(tests_of(m.first, m.last))} for m in mutants]}
    _leave_out(state, base, added)
    planned = [files[t.rel] for t in targets]
    kept = [m for f in planned for m in f["mutants"] if not m.get("left_out")]
    n_pairs = sum(len(state.doc["testsets"][m["tests"]]) for m in kept)
    n_forks = sum(len(state.files(m["tests"])) for m in kept)
    done = sum(len(state.done.get(m["id"], ())) for m in kept)
    left = sum(len(f["mutants"]) for f in planned) - len(kept)
    _say(f"plan: {len(planned)} files ({sum(f['executed'] for f in planned)} executed by a passing test), "
         f"{len(kept)} mutants, {n_pairs} pairs in {n_forks} forks of a mutant and a test file, {done} done"
         + (f"; {left} mutants left out, their match in {state.doc['killed_in']['path']} survived there"
            if "killed_in" in state.doc else ""))
    return sources


def warm(names: list[str], package: str) -> None:
    """Import what the suite imported from outside the repository. Refused if that imported `package` or left a thread
    running: a fork copies a lock such a thread holds and never sees it released."""
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        for name in names:
            try:
                importlib.import_module(name)
            except (Exception, SystemExit):  # noqa: BLE001, S110 - the child imports it again if a test needs it
                pass
    leaked = sorted(n for n in sys.modules if n == package or n.startswith(package + "."))
    if leaked:
        raise Refused(f"the parent imported {leaked[0]} before forking; the mutants would not be what tests import")
    if threading.active_count() > 1:
        raise Refused(f"the parent runs {threading.active_count()} threads after the warm imports; it must fork from one")


class _Pool:
    """Up to `jobs` forks at once. SIGCHLD stays blocked while the pool drains, so `sigtimedwait` misses no exit."""

    def __init__(self, jobs: int, tmp: Path, root: Path, sources: dict[str, str], tick: Callable[[], None]):
        self.jobs, self.tmp, self.root, self.sources, self.tick = jobs, tmp, root, sources, tick
        self.seq = 0

    def drain_all(self, plan: Callable[[], Iterator[Job]], done: Callable[[Job, Fork], None]) -> None:
        """Drain `plan()` until a plan is empty: a fork that ended early leaves its unstarted tests to the next plan. A
        retry leaves none, so this ends."""
        while True:
            forks = self.seq
            self.drain(plan(), done)
            if self.seq == forks:
                return

    def drain(self, work: Iterator[Job], done: Callable[[Job, Fork], None]) -> None:
        running: dict[int, _Child] = {}
        signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGCHLD})
        try:
            while True:
                while len(running) < self.jobs and (job := next(work, None)) is not None:
                    with _held_signals():
                        child = self._fork(job)
                        running[child.pid] = child
                if not running:
                    return
                now, reaped = time.monotonic(), False
                for pid, child in list(running.items()):
                    # WNOWAIT leaves the fork a zombie, so its process group can still be killed by its id
                    exited = os.waitid(os.P_PID, pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is not None
                    if exited or now >= child.deadline:
                        del running[pid]
                        done(child.job, self._reap(child, timed_out=not exited))
                        reaped = True
                if not reaped:
                    wait = min(c.deadline for c in running.values()) - time.monotonic()
                    signal.sigtimedwait({signal.SIGCHLD}, min(max(wait, 0.001), PROGRESS_S))
                self.tick()
        finally:
            for child in running.values():
                self._reap(child, timed_out=True)
            signal.pthread_sigmask(signal.SIG_UNBLOCK, {signal.SIGCHLD})

    def _fork(self, job: Job) -> _Child:
        self.seq += 1
        log, base, reports = self.tmp / f"{self.seq}.log", self.tmp / str(self.seq), self.tmp / f"{self.seq}.jsonl"
        sys.stdout.flush()
        sys.stderr.flush()
        deadline = time.monotonic() + job.deadline
        pid = os.fork()
        if pid == 0:
            _child(job, self.sources, self.root, log, base, reports)
        try:
            os.setpgid(pid, pid)
        except OSError:
            pass
        return _Child(job, pid, deadline, log, base, reports)

    def _reap(self, child: _Child, *, timed_out: bool) -> Fork:
        """Kill the fork's process group, so nothing a test started outlives its fork, then reap and read it."""
        try:
            os.killpg(child.pid, signal.SIGKILL)
        except OSError:
            pass
        _, status = os.waitpid(child.pid, 0)
        fork = Fork(status, timed_out, time.monotonic(), *_reports(child.reports), _tail(child.log))
        child.log.unlink(missing_ok=True)
        child.reports.unlink(missing_ok=True)
        _rmtree(child.base)
        return fork


@dataclass
class _Child:
    job: Job
    pid: int
    deadline: float
    log: Path
    base: Path
    reports: Path


class _MutantLoader(importlib.abc.MetaPathFinder, importlib.abc.Loader):
    """Loads the target's module from the mutated source. It stands first on `sys.meta_path` before pytest starts, so
    every importer gets the mutant, a test module's `from x import f` included."""

    def __init__(self, name: str, origin: Path, source: str):
        self.name, self.origin, self.source = name, origin, source
        self.package = origin.name == "__init__.py"
        self.served = False

    def find_spec(self, fullname, path=None, target=None):
        if fullname != self.name:
            return None
        home = self.origin.parent.parent if self.package else self.origin.parent
        if path is not None and str(home) not in {os.path.realpath(p) for p in path}:
            os.write(2, f"magimut: {fullname} resolves under {list(path)}, not {home}\n".encode())
            os._exit(OUTSIDE_EXIT)
        return importlib.util.spec_from_file_location(
            fullname, self.origin, loader=self,
            submodule_search_locations=[str(self.origin.parent)] if self.package else None)

    def create_module(self, spec):
        return None

    def exec_module(self, module) -> None:
        self.served = True
        exec(compile(self.source, str(self.origin), "exec", dont_inherit=True), module.__dict__)  # noqa: S102

    def get_source(self, fullname: str) -> str:
        return self.source


class _Deadline(BaseException):
    """Raised inside a test past its deadline. It is no Exception, so the code under test lets it through."""


class _Reporter:
    """The fork's pytest plugin: it gives each test its deadline and appends its start and its end to `path` as JSON
    lines, which survive a fork killed part way. With `stop`, the session ends after the first failed test."""

    def __init__(self, path: Path, deadlines: dict[str, float], loader: _MutantLoader | None, *, texts: bool,
                 stop: bool):
        self.fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        self.deadlines, self.loader, self.texts, self.stop = deadlines, loader, texts, stop
        self.current: str | None = None
        self.inside = self.late = False
        self.worst, self.text = PASSED, ""
        signal.signal(signal.SIGALRM, self._alarm)

    def _alarm(self, signum: int, frame: object) -> None:
        if self.current is None:
            return
        self.late = True
        if self.inside:                                  # raised between two phases it would end pytest, not the test
            raise _Deadline(f"{self.current} ran past its deadline")
        signal.setitimer(signal.ITIMER_REAL, RETRY_S)

    @pytest.hookimpl(wrapper=True, tryfirst=True)
    def pytest_runtest_protocol(self, item: pytest.Item, nextitem: pytest.Item | None):
        start = time.monotonic()
        self.current, self.late, self.worst, self.text = item.nodeid, False, PASSED, ""
        self._write({"start": item.nodeid, "at": start})
        signal.setitimer(signal.ITIMER_REAL, self.deadlines.get(item.nodeid, FLOOR_S))
        try:
            return (yield)
        finally:
            self.current = None
            signal.setitimer(signal.ITIMER_REAL, 0)
            outcome = (UNSERVED if self.loader is not None and not self.loader.served
                       else TIMEOUT if self.late else self.worst)
            self._write({"end": item.nodeid, "outcome": outcome, "seconds": time.monotonic() - start,
                         "text": self.text})
            self._end_on(item, outcome)

    @pytest.hookimpl(wrapper=True, tryfirst=True)
    def pytest_runtest_call(self, item: pytest.Item):
        self.inside = True
        try:
            return (yield)
        finally:
            self.inside = False

    pytest_runtest_setup = pytest_runtest_teardown = pytest_runtest_call

    def pytest_runtest_logreport(self, report: pytest.TestReport) -> None:
        if (report.failed and self.worst != FAILED) or (report.skipped and self.worst == PASSED):
            self.worst = FAILED if report.failed else SKIPPED
            self.text = _last(report.longreprtext) if self.texts else ""

    @pytest.hookimpl(tryfirst=True)
    def pytest_runtest_makereport(self, item: pytest.Item, call: pytest.CallInfo) -> None:
        """Exit before pytest formats the traceback, which could itself fail in a heap with no room left."""
        if call.excinfo is not None and call.excinfo.errisinstance(MemoryError):
            os._exit(MEMORY_EXIT)

    def _write(self, record: dict) -> None:
        os.write(self.fd, (json.dumps(record) + "\n").encode())

    def _end_on(self, item: pytest.Item, outcome: str) -> None:
        if self.stop and outcome == FAILED:
            item.session.shouldfail = "first kill"


def _child(job: Job, sources: dict[str, str], root: Path, log: Path, base: Path, reports: Path) -> NoReturn:
    code = FAULT_EXIT
    try:
        _limit_memory(job.memory_mb)
        os.setpgid(0, 0)
        for sig in _HELD:
            signal.signal(sig, signal.SIG_DFL)
        signal.pthread_sigmask(signal.SIG_UNBLOCK, _HELD | {signal.SIGCHLD})
        os.nice(10)
        fd = os.open(log, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        os.dup2(fd, 1)
        os.dup2(fd, 2)
        os.close(fd)
        sys.path.insert(0, str(root))
        loader = None
        if job.target is not None and job.mutant is not None:
            if job.target.module in sys.modules:
                raise RuntimeError(f"{job.target.module} imported before its mutant")
            loader = _MutantLoader(job.target.module, job.target.origin,
                                   M.apply(sources[job.target.rel], job.mutant["patches"]))
            sys.meta_path.insert(0, loader)
        reporter = _Reporter(reports, dict(zip(job.nodeids, job.deadlines, strict=True)), loader, texts=loader is None,
                             stop=job.first_kill)
        code = int(pytest.main([*job.nodeids, *PYTEST_ARGS, "--basetemp", str(base)], plugins=[reporter]))
        if code == 2 and loader is not None and not loader.served:
            code = UNSERVED_EXIT
    except BaseException as exc:  # noqa: BLE001 - whatever stops the child is its exit code
        code = _fault(exc)
    finally:
        try:
            sys.stdout.flush()
            sys.stderr.flush()
        finally:
            os._exit(code)



def _limit_memory(memory_mb: int) -> None:
    """Cap the child's address space, and its descendants', at its starting size plus `memory_mb` MiB. A lower limit it
    inherited is kept."""
    starting = int(Path("/proc/self/statm").read_text().split()[0]) * os.sysconf("SC_PAGE_SIZE")
    soft, hard = resource.getrlimit(resource.RLIMIT_AS)
    cap = min(n for n in (starting + memory_mb * 1024 * 1024, soft, hard) if n != resource.RLIM_INFINITY)
    resource.setrlimit(resource.RLIMIT_AS, (cap, cap))


def _fault(exc: BaseException) -> int:
    if isinstance(exc, MemoryError):
        os._exit(MEMORY_EXIT)
    traceback.print_exc()
    return FAULT_EXIT

def verdicts(job: Job, fork: Fork, *, baseline: bool) -> list[tuple[int, str, float, str]]:
    """The rows a reaped fork gives its tests: (test, outcome, seconds, detail). A test it never started gets no row and
    is left to the next plan, unless the fork was a retry."""
    named = {PASSED: PASSED if baseline else SURVIVED, FAILED: FAILED if baseline else KILLED, TIMEOUT: TIMEOUT,
             MEMORY: MEMORY}
    if not fork.started:                    # its file did not collect: no test to blame, and a rerun would end the same
        return _uncollected(job, fork)
    otherwise, meaning = _unreported(fork, baseline=baseline)
    out, never = [], []
    for test, nodeid in zip(job.tests, job.nodeids, strict=True):
        if nodeid in fork.ended:
            got, seconds, text = fork.ended[nodeid]
            result = named.get(got, ERROR)
            out.append((test, result, seconds, _join(MEANING.get(got, ""), text, result)))
        elif nodeid in fork.started:
            out.append((test, otherwise, fork.end - fork.started[nodeid], _join(meaning, fork.tail, otherwise)))
        else:
            never.append(test)
    killed = job.first_kill and any(result in (KILLED, MEMORY) for _t, result, _s, _d in out)
    return out + [(test, ERROR, 0.0, _join(TWICE, fork.tail, ERROR)) for test in never if job.retry and not killed]


def _unreported(fork: Fork, *, baseline: bool) -> tuple[str, str]:
    """The outcome of the test the fork was running when it ended, and what it means."""
    if fork.timed_out:
        return TIMEOUT, ""
    if _memory_end(fork):
        return MEMORY, "address space exhausted"
    return _terminated(fork, baseline=baseline)


def _memory_end(fork: Fork) -> bool:
    """Whether the fork ended on its address space limit. Only its exit code says so: a test can print any text."""
    return os.waitstatus_to_exitcode(fork.status) == MEMORY_EXIT


def _uncollected(job: Job, fork: Fork) -> list[tuple[int, str, float, str]]:
    result = MEMORY if _memory_end(fork) else ERROR
    meaning = "address space exhausted before the first test" if result == MEMORY else _no_test(fork)
    return [(test, result, 0.0, _join(meaning, fork.tail, result)) for test in job.tests]


def _terminated(fork: Fork, *, baseline: bool) -> tuple[str, str]:
    if os.WIFSIGNALED(fork.status):
        return (FAILED if baseline else KILLED), f"signal {os.WTERMSIG(fork.status)}"
    code = os.waitstatus_to_exitcode(fork.status)
    if code == 2:
        return (FAILED if baseline else KILLED), ""
    return ERROR, EXIT_MEANING.get(code, f"exit {code}")


def _no_test(fork: Fork) -> str:
    if fork.timed_out:
        return "the fork ran past its deadline before its first test"
    if os.WIFSIGNALED(fork.status):
        return f"signal {os.WTERMSIG(fork.status)} before the first test"
    code = os.waitstatus_to_exitcode(fork.status)
    return EXIT_MEANING.get(code, f"exit {code}")


def _reports(path: Path) -> tuple[dict[str, float], dict[str, tuple[str, float, str]]]:
    """What a fork's plugin wrote, as `Fork.started` and `Fork.ended`. A line the kill cut short is skipped."""
    started: dict[str, float] = {}
    ended: dict[str, tuple[str, float, str]] = {}
    try:
        lines = path.read_text().splitlines()
    except OSError:
        lines = []
    for line in lines:
        try:
            r = json.loads(line)
        except ValueError:
            continue
        if "end" in r:
            ended[r["end"]] = (r["outcome"], r["seconds"], r["text"])
        else:
            started[r["start"]] = r["at"]
    return started, ended


class _Progress:
    """Counts, progress lines and RUN.json checkpoints. Under first-kill the line counts the mutants decided, since the
    pairs to run are only an upper bound."""

    def __init__(self, state: Run, session: dict):
        self.state, self.session = state, session
        self.start = self.saved = self.shown = self.phase_start = time.monotonic()
        self.counts: Counter[str] = Counter()
        self.name, self.total, self.done = "", 0, 0
        self.mutants: list[str] = []
        self.fates: dict[str, str] = {}
        self.bad: set[int] = set()

    def phase(self, name: str, total: int, mutants: list[dict] | None = None) -> None:
        """Start a phase of `total` pairs; with `mutants`, its line counts how many of them are decided."""
        self.name, self.total, self.done, self.phase_start = name, total, 0, time.monotonic()
        self.mutants = [m["id"] for m in mutants or []]
        self.fates = matrix(self.state.doc).status if mutants else {}
        self.bad = excluded(self.state.doc)

    def baseline(self, job: Job, fork: Fork) -> None:
        rows = verdicts(job, fork, baseline=True)
        for test, result, seconds, detail in rows:
            self.state.doc["baseline"][str(test)] = [result, round(seconds, 3), detail]
            if result != PASSED:
                _say(f"baseline {result}: {self.state.doc['tests'][test]} (excluded: it does not pass unmutated)")
        self._ran(job, len(rows), len(job.tests) - len(rows), "baselines")

    def pair(self, job: Job, fork: Fork) -> None:
        assert job.mutant is not None
        rows = verdicts(job, fork, baseline=False)
        for test, result, seconds, detail in rows:
            self.state.record(job.mutant["id"], test, result, seconds, detail)
            self.counts[result] += 1
        self.state.settle(job.mutant, rows)
        outcomes = {row[0]: row[1] for row in self.state.doc["results"].get(job.mutant["id"], ())}
        self.fates[job.mutant["id"]] = status_of(self.state.doc, job.mutant, outcomes, self.bad)
        self._ran(job, len(rows), len(self.state.left(job.mutant["id"], job.tests)), "pairs")

    def _ran(self, job: Job, rows: int, requeued: int, kind: str) -> None:
        self.session[kind] += rows
        self.session["forks"] += 1
        self.done += rows
        if requeued:
            _say(f"requeued {requeued} of {len(job.tests)} tests of {job.nodeids[0].split('::')[0]} ("
                 f"{'baseline' if job.mutant is None else job.mutant['id']}): their fork ended before they started")

    def tick(self) -> None:
        now = time.monotonic()
        if now - self.shown >= PROGRESS_S:
            self.shown = now
            _say(f"{self.name} {self._where(now)} | "
                 + " ".join(f"{k} {self.counts[k]}" for k in (KILLED, MEMORY, TIMEOUT, SURVIVED, ERROR)))
        if now - self.saved >= CHECKPOINT_S:
            self.saved = now
            self.session["seconds"] = round(now - self.start, 3)
            self.state.save()

    def _where(self, now: float) -> str:
        rate = self.done / max(now - self.phase_start, 1e-9)
        if self.mutants:
            c = Counter(self.fates[m] for m in self.mutants)
            return (f"{rate:.2f} pairs/s, mutants {len(self.mutants) - c[PENDING]}/{len(self.mutants)} decided: "
                    f"{c[KILLED]} killed, {c[SURVIVED]} survived, {c[PENDING]} pending")
        eta = (self.total - self.done) / rate if rate else 0.0
        return f"{self.done}/{self.total} {rate:.2f}/s eta {_hms(eta)}"

    def close(self) -> None:
        self.session["seconds"] = round(time.monotonic() - self.start, 3)
        self.state.save()

    def summary(self) -> str:
        n = self.session["pairs"]
        return (f"ran {n} pairs and {self.session['baselines']} baselines in {self.session['forks']} forks, "
                f"{_hms(self.session['seconds'])} ({n / max(self.session['seconds'], 1e-9):.2f} pairs/s): "
                + ", ".join(f"{k} {self.counts[k]}" for k in (KILLED, MEMORY, TIMEOUT, SURVIVED, ERROR))
                + (" (interrupted)" if self.session["interrupted"] else ""))


def _join(meaning: str, detail: str, result: str) -> str:
    """The detail RUN.json keeps of a result: the output too when the outcome alone does not explain itself."""
    if result in (KILLED, SURVIVED, TIMEOUT, PASSED):
        return meaning
    return "\n".join(x for x in (meaning, detail) if x)


def _tail(log: Path) -> str:
    try:
        with log.open("rb") as f:
            f.seek(max(0, f.seek(0, os.SEEK_END) - 4000))
            return _last(f.read().decode(errors="replace"))
    except OSError:
        return ""


def _last(text: str, lines: int = 15) -> str:
    return "\n".join(text[-4000:].splitlines()[-lines:])


def _rmtree(path: Path) -> None:
    def unlock(func, p, _exc) -> None:
        try:
            os.chmod(os.path.dirname(p), 0o700)
            os.chmod(p, 0o700)
            func(p)
        except OSError:
            pass
    if path.exists():
        shutil.rmtree(path, onexc=unlock)


def _interrupt(signum, frame) -> NoReturn:
    raise KeyboardInterrupt


@contextmanager
def _held_signals() -> Iterator[None]:
    signal.pthread_sigmask(signal.SIG_BLOCK, _HELD)
    try:
        yield
    finally:
        signal.pthread_sigmask(signal.SIG_UNBLOCK, _HELD)


def _commit(repo: Path) -> str:
    try:
        head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=repo, capture_output=True, text=True, check=True)
        dirty = subprocess.run(["git", "status", "--porcelain", "--untracked-files=no"], cwd=repo,
                               capture_output=True, text=True, check=True)
    except (OSError, subprocess.CalledProcessError):
        return ""
    return head.stdout.strip() + ("-dirty" if dirty.stdout.strip() else "")


def _hms(seconds: float) -> str:
    s = int(seconds)
    return f"{s // 3600}h{s % 3600 // 60:02d}m{s % 60:02d}s"


def _say(text: str) -> None:
    print(f"magimut: {text}", file=sys.stderr, flush=True)
