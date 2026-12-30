"""`python -m magimut coverage|changed|run|report|compare`, from the repository root with `scripts/mutation` on
PYTHONPATH. `scripts/mutation/README.md` holds each command's options and what it writes.

COV.json, UNITS.json and RUN.json are written outside any git work tree. Exit: 0 done, 1 the suite did not run
(coverage) or a mutant BASE kills survives in HEAD (compare), 2 refused, 130 interrupted.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path


def in_work_tree(path: Path) -> bool:
    return any((d / ".git").exists() for d in path.resolve().parents)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="magimut")
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("coverage")
    c.add_argument("--tests", nargs="+", default=["tests"])
    c.add_argument("--source", default="src/magi")
    c.add_argument("--out", required=True)
    c.set_defaults(func=_coverage)
    r = sub.add_parser("run")
    r.add_argument("--cov", required=True)
    r.add_argument("--modules", nargs="+", required=True)
    r.add_argument("--out", required=True)
    r.add_argument("--jobs", type=int, default=max(1, (os.cpu_count() or 1) - 2))
    r.add_argument("--limit", type=int)
    r.add_argument("--first-kill", action="store_true")
    r.add_argument("--killed-in", type=Path)
    r.add_argument("--units", type=Path)
    r.add_argument("--tests", nargs="+")
    r.add_argument("--memory-mb", type=int, default=1024)
    r.set_defaults(func=_run)
    g = sub.add_parser("changed")
    g.add_argument("--base", type=Path, required=True)
    g.add_argument("--head", type=Path, required=True)
    g.add_argument("--cov", type=Path, required=True)
    g.add_argument("--base-cov", type=Path)
    g.add_argument("--out", required=True)
    g.add_argument("--tests", default="tests")
    g.set_defaults(func=_changed)
    p = sub.add_parser("report")
    p.add_argument("run")
    p.set_defaults(func=_report)
    k = sub.add_parser("compare")
    k.add_argument("base")
    k.add_argument("head")
    k.add_argument("--modules", nargs="+", default=[])
    k.set_defaults(func=_compare)
    a = ap.parse_args(argv)
    if hasattr(a, "out") and in_work_tree(out := Path(a.out)):
        print(f"magimut: {out} is inside a git work tree; write it outside the repository (/tmp, ...)", file=sys.stderr)
        return 2
    return a.func(a)


def _report(a: argparse.Namespace) -> int:
    from . import report
    print(report.render(json.loads(Path(a.run).read_text())), end="")
    return 0


def _compare(a: argparse.Namespace) -> int:
    from . import compare
    try:
        text, regressed = compare.render(json.loads(Path(a.base).read_text()), json.loads(Path(a.head).read_text()),
                                         a.modules)
    except compare.Refused as e:
        print(f"magimut: {e}", file=sys.stderr)
        return 2
    print(text, end="")
    return 1 if regressed else 0


def _coverage(a: argparse.Namespace) -> int:
    from . import covmap
    out = Path(a.out)
    code, doc = covmap.measure(a.tests, Path(a.source), Path.cwd().resolve())
    if code not in (0, 1):
        print(f"magimut: pytest exited {code}; no coverage map written", file=sys.stderr)
        return 1
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(doc, separators=(",", ":")))
    counts: dict[str, int] = {}
    for t in doc["tests"]:
        counts[t["outcome"]] = counts.get(t["outcome"], 0) + 1
    print(f"magimut: {len(doc['tests'])} tests ({', '.join(f'{n} {k}' for k, n in sorted(counts.items()))}) in "
          f"{doc['suite_seconds']:.0f}s, {len(doc['files'])} files measured -> {out}", file=sys.stderr)
    return 0


def _run(a: argparse.Namespace) -> int:
    from . import runner
    return runner.run(Path(a.cov), a.modules, Path(a.out), jobs=a.jobs, limit=a.limit, first_kill=a.first_kill,
                      killed_in=a.killed_in, units=a.units, test_paths=a.tests, memory_mb=a.memory_mb)


def _changed(a: argparse.Namespace) -> int:
    from . import changed
    from .covmap import CovMap
    print(changed.run(a.base, a.head, CovMap.load(a.cov), a.tests, Path(a.out),
                      None if a.base_cov is None else CovMap.load(a.base_cov)), end="")
    return 0


if __name__ == "__main__":
    sys.exit(main())
