"""The coverage pass (`magimut coverage`): the unit suite run once, serially, under coverage.py, with each test's lines
recorded under its node id. Setup that a module- or session-scoped fixture runs once is credited to the first test that
requests it.

COV.json:
  tests      [{id, outcome, seconds}] in run order; outcome passed, failed, skipped or xfail; seconds under coverage
  testsets   the distinct sets of passed tests (indexes into `tests`) that executed a line
  files      per measured file, repository-relative: its sha256, `lines` {line: testset} a passed test executed, and
             `import_lines` executed outside every test
  source     the measured package's directory
  warm       the third-party and standard library modules the suite imported, for the runner to import before it forks
"""
from __future__ import annotations

import hashlib
import json
import sys
import sysconfig
import time
from dataclasses import dataclass
from functools import cache, cached_property
from pathlib import Path

import pytest

PASSED = "passed"
_RANK = [PASSED, "skipped", "xfail", "failed"]      # a test's outcome is its worst phase's
_OWN = ("magimut", "coverage", "__main__", "__mp_main__")


class _Recorder:
    """The pytest plugin of the coverage pass. A test's context covers its setup, call and teardown."""

    def __init__(self, cov) -> None:
        self.cov = cov
        self.order: list[str] = []
        self.seconds: dict[str, float] = {}
        self.outcome: dict[str, str] = {}

    @pytest.hookimpl(wrapper=True)
    def pytest_runtest_protocol(self, item: pytest.Item, nextitem: pytest.Item | None):
        self.order.append(item.nodeid)
        self.cov.switch_context(item.nodeid)
        start = time.perf_counter()
        try:
            return (yield)
        finally:
            self.seconds[item.nodeid] = time.perf_counter() - start
            self.cov.switch_context("")

    def pytest_runtest_logreport(self, report: pytest.TestReport) -> None:
        now = ("failed" if report.failed else "xfail" if hasattr(report, "wasxfail")
               else "skipped" if report.skipped else PASSED)
        self.outcome[report.nodeid] = max(self.outcome.get(report.nodeid, PASSED), now, key=_RANK.index)


def import_root(source: Path) -> Path:
    """The directory a package directory is imported from: the parent of its top-level package."""
    root = source.resolve()
    while (root / "__init__.py").exists():
        root = root.parent
    return root


def module_name(path: Path, root: Path) -> str:
    """The dotted name `path` (a .py file under `root`) is imported as."""
    parts = list(path.resolve().relative_to(root).with_suffix("").parts)
    return ".".join(parts[:-1] if parts[-1] == "__init__" else parts)


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def measure(tests: list[str], source: Path, repo: Path) -> tuple[int, dict]:
    """Run the suite at `tests` under coverage of `source`: pytest's exit code and the COV.json document."""
    import coverage

    root = import_root(source)
    sys.path.insert(0, str(root))
    cov = coverage.Coverage(data_file=None, source=[str(source.resolve())], config_file=False, branch=False)
    cov.set_option("run:core", "ctrace")                 # sys.monitoring records no per-test contexts
    recorder = _Recorder(cov)
    start = time.perf_counter()
    cov.start()
    try:
        code = int(pytest.main([*tests, "-q", "-p", "no:xdist", "-p", "no:cacheprovider"], plugins=[recorder]))
    finally:
        cov.stop()
    suite_seconds = time.perf_counter() - start
    rows = [{"id": t, "outcome": recorder.outcome.get(t, "failed"), "seconds": round(recorder.seconds.get(t, 0.0), 6)}
            for t in recorder.order]
    index = {row["id"]: i for i, row in enumerate(rows) if row["outcome"] == PASSED}
    sets: dict[tuple[int, ...], int] = {}
    files: dict[str, dict] = {}
    data = cov.get_data()
    for name in sorted(data.measured_files()):
        path = Path(name)
        if not path.is_relative_to(repo):
            continue
        lines: dict[str, int] = {}
        import_lines: list[int] = []
        for line, contexts in sorted((data.contexts_by_lineno(name) or {}).items()):
            ids = tuple(sorted(index[c] for c in contexts if c in index))
            if "" in contexts:
                import_lines.append(line)
            if ids:
                lines[str(line)] = sets.setdefault(ids, len(sets))
        files[str(path.relative_to(repo))] = {"sha256": sha256(path), "lines": lines, "import_lines": import_lines}
    package = module_name(source / "__init__.py", root) if (source / "__init__.py").exists() else source.name
    return code, {"magimut": 1, "created": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "repo": str(repo),
                  "source": str(source.resolve().relative_to(repo)), "package": package, "tests_arg": tests,
                  "python": sys.version.split()[0], "suite_seconds": round(suite_seconds, 3), "tests": rows,
                  "testsets": [list(s) for s in sets], "files": files, "warm": warm_names(package)}


def warm_names(package: str) -> list[str]:
    """The imported modules that live in the standard library or site-packages, other than `package`'s and the tools'."""
    roots = [Path(p) for p in {sysconfig.get_path(k) for k in ("stdlib", "platstdlib", "purelib", "platlib")} if p]
    out = []
    for name, module in list(sys.modules.items()):
        file = getattr(module, "__file__", None)
        if file and name.split(".")[0] not in (package, *_OWN) and any(Path(file).is_relative_to(r) for r in roots):
            out.append(name)
    return sorted(out)


@dataclass
class CovMap:
    """A COV.json read back: which passed tests executed which lines."""

    path: Path
    doc: dict
    sha256: str

    @classmethod
    def load(cls, path: Path) -> CovMap:
        raw = path.read_bytes()
        return cls(path, json.loads(raw), hashlib.sha256(raw).hexdigest())

    @cached_property
    def tests(self) -> list[str]:
        return [t["id"] for t in self.doc["tests"]]

    @cached_property
    def _sets(self) -> list[frozenset[int]]:
        return [frozenset(s) for s in self.doc["testsets"]]

    @property
    def seconds(self) -> list[float]:
        return [t["seconds"] for t in self.doc["tests"]]

    @property
    def source(self) -> Path:
        return Path(self.doc["source"])

    def executed(self, rel: str) -> tuple[dict[int, frozenset[int]], frozenset[int], frozenset[int]]:
        """For file `rel`: each line a passing test executed, with those tests; the lines run at import; every test that
        ran a line of the file."""
        entry = self.doc["files"].get(rel)
        if entry is None:
            return {}, frozenset(), frozenset()
        lines = {int(n): self._sets[s] for n, s in entry["lines"].items()}
        return lines, frozenset(entry["import_lines"]), frozenset().union(*lines.values()) if lines else frozenset()

    def selector(self, rel: str):
        """For file `rel`: the tests (indexes into `tests`) that executed any of lines first..last. A line run only at
        import counts as executed by every test that ran a line of the file."""
        lines, imports, module = self.executed(rel)

        @cache
        def tests_of(first: int, last: int) -> frozenset[int]:
            span = range(first, last + 1)
            hit = [lines[n] for n in span if n in lines]
            if hit:
                return frozenset().union(*hit)
            return module if any(n in imports for n in span) else frozenset()
        return tests_of
