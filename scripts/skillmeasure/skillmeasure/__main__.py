"""`python -m skillmeasure <engagement dir> [--next N] [--content DIR] [--json]`, described in
scripts/skillmeasure/README.md. It writes nothing.

Exit: 0 the report was written, even with no delivery; 2 usage, or the engagement directory or its log is missing."""
from __future__ import annotations

import argparse
import json
import sys
from datetime import UTC, datetime
from pathlib import Path

from .measure import LOG_FILE, measure, session_use

REFUSED = 2
REPO = Path(__file__).resolve().parents[3]
DEFAULT_CONTENT = REPO / "content"


def _clock(ts: float | None) -> str:
    return "-" if ts is None else datetime.fromtimestamp(ts, UTC).strftime("%H:%M:%S")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m skillmeasure",
                                 description="Did an engagement's delivered skill attachments get opened?")
    ap.add_argument("engagement", type=Path, help="the engagement directory (holding coordinator.log, transcripts/)")
    ap.add_argument("--next", type=int, default=5, metavar="N", help="tool calls to report after each delivery (5)")
    ap.add_argument("--content", type=Path, default=DEFAULT_CONTENT,
                    help="the content root the headings are read under, `<DIR>/skills/<skill>/` (the repository's content/)")
    ap.add_argument("--json", action="store_true", help="the report as JSON instead of text")
    args = ap.parse_args(argv)

    eng = args.engagement
    if not eng.is_dir():
        print(f"no engagement directory {eng}", file=sys.stderr)
        return REFUSED
    log = eng / LOG_FILE
    if not log.exists():
        print(f"no {LOG_FILE} in {eng}", file=sys.stderr)
        return REFUSED
    reports = measure(eng, args.content, next_n=max(args.next, 0))
    uses = session_use(eng)
    totals = {"skill_list": sum(len(u.lists) for u in uses), "skill_search": sum(len(u.searches) for u in uses),
              "sessions": len(uses)}
    if args.json:
        print(json.dumps({
            "deliveries": [{**r.delivery.__dict__, "material": [m.__dict__ for m in r.delivery.material],
                            "opened": r.opened, "cited": r.cited, "next_calls": r.next_calls,
                            "transcript": r.transcript} for r in reports],
            "sessions": [{"worker": u.worker, "transcript": u.transcript, "skill_list": u.lists,
                          "skill_search": [{"ts": t, "query": q} for t, q in u.searches]} for u in uses],
            "totals": totals}, indent=1, ensure_ascii=False))
        return 0
    if not reports:
        print(f"no skill-attachment deliveries in {log}")
    for r in reports:
        d = r.delivery
        print(f"steer {d.ts:.0f} {d.worker} on {d.row} — {', '.join(m.call for m in d.material)} "
              f"(trigger {d.trigger})")
        print(f"  observed open: {', '.join(r.opened) or 'never'}")
        if r.cited:
            print(f"  observed citation (headings in its own text): {'; '.join(r.cited)}")
        print(f"  next calls: {', '.join(r.next_calls) or '-'}")
        if r.transcript:
            print(f"  transcript: {r.transcript}")
    if reports:
        opened = sum(1 for r in reports if r.opened)
        print(f"{len(reports)} deliveries, {opened} with an observed open, "
              f"{sum(1 for r in reports if r.cited)} with an observed citation")
    for u in uses:
        print(f"{u.worker} ({u.transcript}): skill_list x{len(u.lists)}"
              + (f" at {', '.join(_clock(t) for t in u.lists)}" if u.lists else "")
              + f", skill_search x{len(u.searches)}")
        for t, q in u.searches:
            print(f"  {_clock(t)} skill_search {q!r}")
    print(f"catalogue use: {totals['skill_list']} skill_list and {totals['skill_search']} skill_search calls "
          f"in {totals['sessions']} sessions")
    return 0


if __name__ == "__main__":
    sys.exit(main())
