"""The scale gate (docs/architecture/tooling.md, Repository checks): the hot paths' work, counted by hooks and never timed, on
synthetic ledgers of one and four times a size. The counts repeat exactly, so the budgets need no retries or
medians. A count may grow linearly; a flat path's must not grow, and is also held to the pins of
`scale_pins.py`.

Collected only when MAGI_SCALE is set; run serially, since the ledgers are built once per session:

    nice -n 15 scripts/sandbox.sh env MAGI_SCALE=1 .venv/bin/pytest -q -p no:xdist tests/scale"""
import os
from collections import Counter
from pathlib import Path

import pytest
from scale_paths import Env, measure
from scale_seed import build, build_named
from scale_state import LOWER, RESULTS
from scale_work import traced_connect

from magi.state import db

if not os.environ.get("MAGI_SCALE"):
    collect_ignore_glob = ["test_*.py"]



@pytest.fixture(scope="session", autouse=True)
def traced():
    """Every ledger connection opened in the session counts its statements while a `Work` block is open."""
    mp = pytest.MonkeyPatch()
    mp.setattr(db, "connect", traced_connect(db.connect))
    yield
    mp.undo()


@pytest.fixture(scope="session")
def ledgers(tmp_path_factory):
    """`root(scale, named)`: the engagements root of the ledger of many rows, or of `named` hosts, built on first
    use."""
    built: dict[tuple[int, bool], Path] = {}

    def root(scale: int, named: bool = False) -> Path:
        if (scale, named) not in built:
            root_dir = tmp_path_factory.mktemp(f"built{scale}x") / "engagements"
            (build_named if named else build)(root_dir, scale)
            built[scale, named] = root_dir
        return built[scale, named]
    return root


@pytest.fixture(scope="session")
def counted(ledgers, tmp_path_factory):
    """`counts(builder, scale, named)`: the work of `builder`'s path on a private copy of that ledger, counted
    once."""
    seen: dict[tuple[str, int, bool], Counter] = {}

    def counts(builder, scale: int, named: bool = False) -> Counter:
        key = (builder.__name__, scale, named)
        if key not in seen:
            import shutil
            copy = tmp_path_factory.mktemp(f"run{scale}x") / "engagements"
            shutil.copytree(ledgers(scale, named), copy)
            env = Env(copy, scale)
            try:
                seen[key] = measure(builder(env), whole=named)
            finally:
                env.close()
        return seen[key]
    return counts


def pytest_terminal_summary(terminalreporter) -> None:
    if not RESULTS:
        return
    out = terminalreporter
    if LOWER:
        out.section("scale gate: pins to lower (a count fell below its pin; a fall never fails)")
        for line in LOWER:
            out.write_line(line)
    out.section("scale gate: work counts, 1x -> 4x (counts that differ; the ratio is 4x / 1x)")
    for name, (one, four, verdict) in RESULTS.items():
        grown = [f"{k} {one[k]}->{four[k]} (x{four[k] / one[k]:.1f})" if one[k] else f"{k} {one[k]}->{four[k]}"
                 for k in sorted({*one, *four}) if one[k] != four[k]]
        flat = sorted(k for k in {*one, *four} if one[k] == four[k])
        out.write_line(f"{verdict:5} {name}: " + (", ".join(grown) or "no count grows")
                       + (f"   | flat: {', '.join(f'{k}={one[k]}' for k in flat)}" if flat else ""))
