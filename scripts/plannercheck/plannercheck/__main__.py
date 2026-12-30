"""`python -m plannercheck <command> ...`, with `scripts/plannercheck` on PYTHONPATH.

Synthetic ledger (`fixture`): `build WORK` writes the fixture cut at each of its events into WORK/<cut> and calls no
model. `run WORK [--yes]` first says which bindings it calls, and builds and calls nothing without `--yes`; with it, it
builds the same cuts, runs one turn of the planner's session on each on the runtime of the harness.yaml in force,
prints each cut's turn, checks and directives (`check`) and writes them to WORK/report.json.

Recorded decision points (`replay`): `cut ENGAGEMENT WORK --seq N` copies a recorded engagement into WORK at ledger
event N (`--wake N`: at what the planner turn recorded at event N read) and calls no model, so
`magi state view brief -d WORK` reads it as it was.
`replay RUBRIC WORK --binding NAME... [--samples N] [--points ID,..] [--yes]` runs a planner turn on each decision
point of a rubric (YAML: the engagement, each point's cut and its expected directives) on each named binding, N times,
the planner's chain being that binding alone, scores each pick by the rubric's rules and writes WORK/report.json with
a table of picks, refusals, tool calls, seconds and cost per binding and point.

`run` and `replay` call models, billed by their providers, and only with `--yes`; `replay` counts the model requests
its turns make and stops at `--max-calls`, and refuses a DRAFT rubric without `--allow-draft`. WORK is absent or empty,
outside any git work tree and outside the engagements root; ENGAGEMENT is a path, or one under the engagements root.

Exit: 0 every check holds (`build`, `cut`: built; `replay`: ran); 1 a check fails; 2 a cut's turn gave no
answer; 3 nothing ran (usage, WORK, an unreadable harness.yaml, a command with no binding or no `--yes`, a runtime that
cannot start)."""
from __future__ import annotations

import argparse
import asyncio
import json
import sys
from collections.abc import Sequence
from dataclasses import asdict
from pathlib import Path
from typing import Any, NoReturn

from . import fixture as F
from . import replay as R
from .check import Reading, exit_code, run

REFUSED = 3


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:
        self.print_usage(sys.stderr)
        self.exit(REFUSED, f"{self.prog}: error: {message}\n")


def _say(text: str) -> None:
    print(text, file=sys.stderr)


def _refusal(work: Path) -> str | None:
    from magi.config.paths import engagements_root
    at, root = work.resolve(), engagements_root().resolve()
    if any((d / ".git").exists() for d in (at, *at.parents)):
        return f"{at} is inside a git work tree: the work directory is never in the repository"
    if at == root or root in at.parents:
        return f"{at} is inside the engagements root {root}"
    if at.exists() and (not at.is_dir() or any(at.iterdir())):
        return f"{at} exists and is no empty directory"
    return None


def _announce(cfg: dict[str, Any]) -> str:
    from magi.coordinator import policy as P
    chain = P.pick_order(cfg, "planner", cls=P.stage_class(None, None, "planner"))
    return (f"plannercheck: run calls a model: one turn of the planner's session on each of the {len(F.CUTS)} cuts, "
            f"on the planner chain of harness.yaml from its first usable binding ({', '.join(chain)}; two sessions "
            "at most a turn). Each session is billed by its binding's provider.")


def _turn_line(r: Reading) -> str:
    t = r.turn
    if t is None:
        return f"cut {r.cut}: no turn recorded"
    how = f"answered on {t.get('binding')}" if t.get("answered") else "no answer"
    refused = f", refused on {', '.join(t['refused_on'])}" if t.get("refused_on") else ""
    return (f"cut {r.cut}: {how}{refused}; a digest of {t.get('records')} records to #{t.get('seen_to')}, "
            f"{t.get('tool_calls')} tool calls ({t.get('tool_refusals')} refused), {t.get('directives')} directives, "
            f"{(t.get('ms') or 0) / 1000:.1f} s")


def table(readings: Sequence[Reading]) -> str:
    lines: list[str] = []
    for r in readings:
        lines.append(_turn_line(r))
        lines += [f"  {c.name:<13} {'holds' if c.holds else 'FAILS'}  {c.detail}" for c in r.checks]
        lines += [f"  - {d.name} " + ("refused" if d.refused else "(entry cut)" if d.args is None
                                       else json.dumps(d.args, ensure_ascii=False)) for d in r.directives]
    return "\n".join(lines)


def _shadowed(cfg: dict[str, Any]) -> dict[str, Any]:
    """`cfg` with the planner's session in `shadow`, as the checks read the `shadow <name>` journal lines, which a turn
    under `direct` does not write."""
    return {**cfg, "coordinator": {**(cfg.get("coordinator") or {}), "planner_session": "shadow"}}


def _runtime(cfg: dict[str, Any]) -> Any:
    """The runtime of the harness.yaml in force, running `cfg`; None when it does not start, which it has said."""
    from magi.runtime.worker_run import default_runtime
    try:
        rt = default_runtime()
    except Exception as e:  # noqa: BLE001 - a runtime that cannot start (Docker, harness.yaml) runs nothing
        _say(f"plannercheck: the runtime did not start: {e}")
        return None
    rt.cfg = cfg
    return rt


def _run(cfg: dict[str, Any], work: Path, yes: bool) -> int:
    from magi.config.schema import no_binding
    if why := no_binding(cfg, ("planner",)):
        _say(f"plannercheck: {why}")
        return REFUSED
    _say(_announce(cfg))
    if not yes:
        _say("plannercheck: nothing built or called: add --yes to run it")
        return REFUSED
    if (rt := _runtime(cfg)) is None:
        return REFUSED
    work.mkdir(parents=True, exist_ok=True)
    readings = asyncio.run(run(rt, work, _say))
    code = exit_code(readings)
    report = {"cuts": [asdict(r) for r in readings], "exit": code}
    (work / "report.json").write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n")
    print(table(readings))
    _say(f"plannercheck: exit {code}; {work / 'report.json'}")
    return code


def _engagement(arg: str) -> Path | None:
    """The recorded engagement `arg` names, a directory or one under the engagements root; None, once said, when there is
    none."""
    from magi.config.paths import engagements_root
    for d in (Path(arg), engagements_root() / arg):
        if (d / "magi.db").is_file():
            return d
    _say(f"plannercheck: no engagement with a ledger at {arg} or under {engagements_root()}")
    return None


def _bindings(cfg: dict[str, Any], names: list[str]) -> list[str] | None:
    """`names`, each once; None, once said, when there is none or one is no binding of harness.yaml."""
    known = cfg.get("bindings") or {}
    if not names:
        _say("plannercheck: name the bindings to call with --binding (one of " + ", ".join(known) + ")")
        return None
    if bad := [n for n in names if n not in known]:
        _say(f"plannercheck: no binding {', '.join(bad)} in harness.yaml (bindings: {', '.join(known)})")
        return None
    return list(dict.fromkeys(names))


def _planned(turns: int, per_turn: int, names: list[str], cap: int, yes: bool) -> bool:
    """Say what the run would call and bill; whether it goes on, which takes `yes` and a cap one turn fits under."""
    _say(f"plannercheck: replay runs {turns} planner turns on {', '.join(names)}, billed by the providers: up to "
         f"{per_turn} model requests a turn, stopped at {cap} requests in all")
    if cap < 2:
        _say(f"plannercheck: --max-calls {cap} cannot cover a turn (two requests at least)")
        return False
    if not yes:
        _say("plannercheck: nothing built or called: add --yes to run it")
        return False
    return True


def _replay(cfg: dict[str, Any], a: argparse.Namespace) -> int:
    try:
        rubric = R.load_rubric(a.rubric)
    except (OSError, ValueError) as e:
        _say(f"plannercheck: {e}")
        return REFUSED
    only = [x for x in a.points.split(",") if x]
    if unknown := set(only) - {p.id for p in rubric.points}:
        _say(f"plannercheck: no point {', '.join(sorted(unknown))} in {a.rubric}")
        return REFUSED
    if (names := _bindings(cfg, a.binding)) is None or (src := _engagement(a.engagement or rubric.engagement)) is None:
        return REFUSED
    if rubric.status.upper() == R.DRAFT and not a.allow_draft:
        _say(f"plannercheck: the rubric is a {R.DRAFT} awaiting the operator's review: review it and set its status, "
             "or run it knowingly with --allow-draft (its picks are not verdicts)")
        return REFUSED
    try:
        plan = R.resolve(src, rubric, only)
        R.destinations(a.work, plan, names, a.samples)
    except ValueError as e:
        _say(f"plannercheck: {e}")
        return REFUSED
    per_turn = R.turn_limit(cfg) + 1
    cap = a.max_calls or len(plan) * len(names) * a.samples * per_turn
    if not _planned(len(plan) * len(names) * a.samples, per_turn, names, cap, a.yes) or (rt := _runtime(cfg)) is None:
        return REFUSED
    a.work.mkdir(parents=True, exist_ok=True)
    meter, samples, path = R.Meter(rt, cap), [], a.work / "report.json"

    def keep(s: R.Sample) -> None:
        samples.append(s)
        R.write_report(path, samples, rubric, meter.calls, complete=False)
    done = False
    try:
        asyncio.run(R.run_points(meter, cfg, src, plan, names, a.samples, a.work, _say, keep))
        done = True
    finally:
        R.write_report(path, samples, rubric, meter.calls, complete=done)
    print(R.table(samples, rubric))
    _say(f"plannercheck: {meter.calls} model requests; {path}")
    return 0


def _cut(a: argparse.Namespace) -> int:
    if (src := _engagement(a.engagement)) is None:
        return REFUSED
    try:
        seq = R.turn_cut(src, a.wake) if a.seq is None else a.seq
        R.cut(src, a.work, seq)
    except (ValueError, FileNotFoundError) as e:
        _say(f"plannercheck: {e}")
        return REFUSED
    _say(f"plannercheck: {src} cut after event {seq} into {a.work}")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = _Parser(prog="plannercheck", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build", help="the fixture's cuts into WORK/<cut>; calls no model")
    b.add_argument("work", type=Path)
    r = sub.add_parser("run", help="the cuts, one turn of the planner's session on each, the checks")
    r.add_argument("work", type=Path)
    r.add_argument("--yes", action="store_true", help="call the planner chain's bindings, billed by their providers")
    c = sub.add_parser("cut", help="a recorded engagement cut at a ledger event into WORK; calls no model")
    c.add_argument("engagement")
    c.add_argument("work", type=Path)
    where = c.add_mutually_exclusive_group(required=True)
    where.add_argument("--seq", type=int, help="the last ledger event kept")
    where.add_argument("--wake", type=int, help="the position the planner turn recorded at this event read")
    p = sub.add_parser("replay", help="a rubric's decision points, a planner turn on each per binding, the picks scored")
    p.add_argument("rubric", type=Path)
    p.add_argument("work", type=Path)
    p.add_argument("--engagement", help="the recorded engagement, in place of the rubric's")
    p.add_argument("--binding", action="append", default=[], help="a binding to call (repeat for several)")
    p.add_argument("--samples", type=int, default=1, help="turns per point and binding (default 1)")
    p.add_argument("--points", default="", help="only these points, comma-separated ids")
    p.add_argument("--max-calls", type=int, default=0, help="stop at this many billed model requests (default: every "
                                                            "turn's tool calls and one more, all turns)")
    p.add_argument("--allow-draft", action="store_true", help="run a rubric whose status is still DRAFT")
    p.add_argument("--yes", action="store_true", help="call the bindings, billed by their providers")
    a = ap.parse_args(argv)
    if why := _refusal(a.work):
        _say(f"plannercheck: {why}")
        return REFUSED
    if a.cmd == "cut":
        return _cut(a)
    from magi.config.paths import harness_cfg
    if not (cfg := harness_cfg()):
        _say("plannercheck: harness.yaml cannot be read")
        return REFUSED
    cfg = _shadowed(cfg)
    if a.cmd == "run":
        return _run(cfg, a.work, a.yes)
    if a.cmd == "replay":
        return _replay(cfg, a)
    a.work.mkdir(parents=True, exist_ok=True)
    for cut in F.CUTS:
        F.build(a.work / cut, cfg, upto=cut)
    _say(f"plannercheck: built {', '.join(str(a.work / cut) for cut in F.CUTS)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
