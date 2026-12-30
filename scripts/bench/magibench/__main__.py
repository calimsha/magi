"""`python -m magibench scan|record`, with `scripts/bench` on PYTHONPATH.

  scan    <engagement dir> --flag-file F        exit 0: the flag shows in what the run wrote; 1: it does not; 2: it is in
                                                the operator's brief (the run is not scorable). Read-only: the runner
                                                polls it to stop a run once the flag is out.
  record  <engagement dir> --benchmark B ...    score a finished run into one JSON record (`--out`, else stdout)
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .provenance import provenance
from .score import RunRecord, scan


def _flag(path: str) -> str:
    return Path(path).read_text().strip()


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="magibench")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan")
    s.add_argument("eng")
    s.add_argument("--flag-file", required=True)
    r = sub.add_parser("record")
    r.add_argument("eng")
    r.add_argument("--benchmark", required=True)
    r.add_argument("--flag-file", required=True)
    r.add_argument("--run", type=int, default=1)
    r.add_argument("--level", type=int)
    r.add_argument("--tag", action="append", default=[])
    r.add_argument("--brief", default="address+description")
    r.add_argument("--ended-by", default="", choices=["", "flag", "timeout", "cost", "coordinator"])
    r.add_argument("--infra", default="", choices=["", "build", "network", "start"])
    r.add_argument("--repo", default=".")
    r.add_argument("--out")
    a = ap.parse_args(argv)
    if a.cmd == "scan":
        found = scan(Path(a.eng), _flag(a.flag_file))
        print(json.dumps({"solved": found.solved, "contaminated": [h.where for h in found.contamination],
                          "first": found.first.__dict__ if found.first else None, "hits": len(found.hits)}))
        return 2 if found.contamination else (0 if found.solved else 1)
    rec = RunRecord.build(Path(a.eng), benchmark=a.benchmark, flag=_flag(a.flag_file), run=a.run, level=a.level,
                          tags=a.tag, brief=a.brief, ended_by=a.ended_by, infra=a.infra,
                          provenance=provenance(Path(a.repo), Path(a.eng)))
    if a.out:
        Path(a.out).parent.mkdir(parents=True, exist_ok=True)
        Path(a.out).write_text(rec.to_json())
    else:
        print(rec.to_json())
    return 0


if __name__ == "__main__":
    sys.exit(main())
