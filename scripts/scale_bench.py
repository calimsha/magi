#!/usr/bin/env python3
"""CPU-time growth of the hot paths the scale gate counts (`tests/scale`): it prints a table and asserts nothing.

    nice -n 15 .venv/bin/python scripts/scale_bench.py [PATH ...]      # PATH: a gate path's name (apply_gate_open, ...)

Each path runs on the synthetic ledger at 1x, 2x and 4x, on a throwaway copy, and the figure is a median in
milliseconds. The last column is 4x / 1x: about 4 is linear, about 16 quadratic. Times move with the machine's load,
which is why the gate counts work instead, so run this one on a quiet machine.
"""
import os
import shutil
import statistics
import sys
import tempfile
import time
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(REPO / "src"), str(REPO / "tests"), str(REPO / "tests" / "scale")]

SCALES = (1, 2, 4)
CALLS = 5
SLOW_S = 5.0


def timed(path) -> float:
    """Median CPU ms of `path.call` after one warm-up call; a call over SLOW_S is the last."""
    spent: list[float] = []
    for i in range(CALLS + 1):
        if path.before:
            path.before(i)
        start = time.process_time()
        path.call(i)
        took = time.process_time() - start
        if path.after:
            path.after(i)
        if i:
            spent.append(took)
        if took > SLOW_S and i:
            break
    return statistics.median(spent) * 1000


def main(names: list[str]) -> None:
    import scale_paths as SP
    import scale_seed as SS
    from fixtures.frozen import frozen_harness_in
    from fixtures.writers import granted
    from test_work_budget import SPECS

    with tempfile.TemporaryDirectory(prefix="magi-scale-bench-") as tmp, granted():
        base = Path(tmp)
        (base / "harness").mkdir()
        os.environ["MAGI_HARNESS_YAML"] = str(frozen_harness_in(base / "harness"))
        os.environ["DOCKER_HOST"] = "unix:///nonexistent-magi-scale-bench.sock"       # as the unit suite: no daemon
        built = {}
        for scale in SCALES:
            print(f"building {scale}x ...", file=sys.stderr, flush=True)
            built[scale] = base / f"built{scale}"
            SS.build(built[scale] / "engagements", scale)
            SS.build_named(built[scale] / "named", scale)
        table: dict[str, dict[int, float]] = {}
        for spec in SPECS:
            if names and spec.name not in names:
                continue
            for scale in SCALES:
                copy = base / "run" / "engagements"
                shutil.rmtree(copy.parent, ignore_errors=True)
                shutil.copytree(built[scale] / ("named" if spec.named else "engagements"), copy)
                env = SP.Env(copy, scale)
                try:
                    table.setdefault(spec.name, {})[scale] = timed(spec.builder(env))
                finally:
                    env.close()
            print(f"  {spec.name} done", file=sys.stderr, flush=True)
    width = max(map(len, table), default=10)
    print(f"{'path':{width}}  " + "  ".join(f"{s}x ms".rjust(10) for s in SCALES) + "   4x/1x")
    for name, row in table.items():
        print(f"{name:{width}}  " + "  ".join(f"{row[s]:10.1f}" for s in SCALES) + f"   {row[SCALES[-1]] / row[SCALES[0]]:5.1f}")


if __name__ == "__main__":
    main(sys.argv[1:])
