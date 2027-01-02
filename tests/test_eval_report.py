"""`magi eval report` (`state/compare.py`) over made-up groups of runs: the milestones of a brief with two goals,
the rule that tells two groups apart, what is left out and why, and what ran each run."""
import shutil
from pathlib import Path

import pytest
from fixtures import ledger_seed
from fixtures.coordinator import SI, FakePlanner, FakeRuntime, handback, handler_script, lab, run_to_end
from fixtures.ledger_seed import attempt, ledger_digest, mk, on_a_line, ret, seed, spawn
from typer.testing import CliRunner

from magi.cli.main import app
from magi.engagement.layout import archive_dir
from magi.state import EventStore
from magi.state import account as ACC
from magi.state import compare as CMP
from magi.state import invariants as INV

clock = ledger_seed.clock  # the shared fixture of fixtures.ledger_seed, named here for pytest
USER, ROOT = "the user flag is read", "the root flag is read"
CODE = {"code": "sha256:" + "a" * 12, "content/skills": "sha256:" + "b" * 12, "role handler": "sha256:" + "c" * 12}
DONE = {"status": "done", "cause": "work", "why": "goals met"}
RUN = {"user": ("01:00", 1.0), "root": ("02:00", 1.0)}


def _box(root: Path, clock, name: str, *, user=RUN["user"], root_flag=RUN["root"], start: dict | None = CODE,
         named: str = "glm > opus", goals=(USER, ROOT), end: dict | None = DONE, during=lambda s: None) -> Path:
    """A finished run of one box started at 00:30, each flag read at its time after its spend (None: never read).
    `start`: the digests its start records (None: no start); `during`: what else happens while it runs."""
    d = root / name
    d.mkdir(parents=True)
    clock("00:00")
    s = seed(mk(d, slug=name), SI)
    for text in goals:
        s.apply({"kind": "goal.set", "goal_kind": "result", "text": text}, actor="operator")
    clock("00:30")
    if start is not None:
        s.apply({"kind": "run.start", "digests": start, "names": {"role handler": named}})
    spawn(s, SI, worker_id="worker:w1", binding="glm")
    for gid, flag in (("G-1", user), ("G-2", root_flag)):
        if flag is not None:
            clock(flag[0])
            s.runs.record_usage(worker_id="w1", role="handler", binding="glm", input_tokens=9, output_tokens=1, cost_usd=flag[1])
            attempt(s, SI, f"flag of {gid}", "achieved", goal=gid, not_a_finding="a flag read, a milestone")
            s.apply({"kind": "goal.met", "id": gid, "results": [{"row": SI, "facet": f"flag of {gid}"}]}, actor="planner")
    clock("03:00")
    during(s)
    s.runs.record_usage(worker_id="w1", role="handler", binding="glm", input_tokens=9, output_tokens=1, cost_usd=0.5)
    ret(s, SI, ending="handback")
    if end is not None:
        s.apply({"kind": "run.end", **end})
    s.close()
    return d


def _group(root: Path, clock, prefix: str, *costs: float, **kw) -> list[Path]:
    """One box per cost, the run having spent that much when it read the root flag."""
    return [_box(root, clock, f"{prefix}-{n}", root_flag=("02:00", usd - 1.0), **kw) for n, usd in enumerate(costs, 1)]


def _report(before, after=(), measure: str | None = "cost:root flag", code: int = 0) -> str:
    args = [*map(str, before), *(["--against", *map(str, after), "--measure", str(measure)] if after else [])]
    res = CliRunner().invoke(app, ["eval", "report", *args])
    assert res.exit_code == code, res.output
    return res.output


def _part(text: str, head: str) -> list[str]:
    """The lines of the part of the report whose first line opens with `head`."""
    [part] = [p for p in text.split("\n\n") if p.startswith(head)]
    return part.splitlines()


# ---------------------------------------------------------------- milestones

def test_a_brief_with_two_goals_gives_two_milestones_and_one_goal_for_both_flags_gives_one(tmp_path):
    """The handler names on each flag's step the goal it shows. With one goal for all flags, the first flag read is
    its milestone and the second a step like any other."""
    def ran(name: str, texts: list[str], *named: str) -> list[tuple[str, str]]:
        d = lab(tmp_path / name)
        (d / "brief.md").write_text("Work 10.0.0.5.\n\n## Goals\n" + "".join(f"- {t}\n" for t in texts))
        read = [{"kind": "attempt", "scope_item": SI, "facet": flag, "outcome": "achieved", "goal": g,
                 "not_a_finding": "a flag read, a milestone"} for flag, g in zip(("user.txt", "root.txt"), named, strict=True)]
        rt = FakeRuntime(handler_script(handback("both read", emit=read, coverage_verdict="clean"))[0])
        run_to_end(d, rt, planner=FakePlanner(intake={"goals": [{"text": t} for t in texts]}), type_goals=True,
                   max_spawns=1)
        with EventStore(d) as s:
            return [(m["kind"], m["name"]) for m in ACC.milestones(INV.recorded(s))["marks"]]
    assert ran("two", [USER, ROOT], "G-1", "G-2") == [("goal", f"G-1 {USER}"), ("goal", f"G-2 {ROOT}")]
    [first, second] = ran("one", [], "G-1", "G-1")
    assert first[0] == "goal" and second == ("facet", "root.txt")


@pytest.mark.parametrize("recorded, hours", [(True, 2), (False, 6)])
def test_the_time_up_to_a_milestone_is_the_time_the_run_was_live_not_the_time_between_two_runs(tmp_path, clock, recorded, hours):
    """Paused 01:00 to 05:00, read at 06:00: two hours of work, six where the ledger records no start. The goal is
    named on the flag half an hour after it was read."""
    s = seed(mk(tmp_path), SI)
    s.apply({"kind": "goal.set", "goal_kind": "result", "text": ROOT}, actor="operator")
    began = [{"kind": "run.start", "digests": CODE}] if recorded else []
    s.apply_many(began)
    clock("01:00")
    s.apply({"kind": "run.end", "status": "paused", "cause": "operator", "why": "ask"})
    clock("05:00")
    s.apply_many(began)
    spawn(s, SI, worker_id="worker:w1")
    clock("06:00")
    attempt(s, SI, "root.txt", "achieved", not_a_finding="a flag read, a milestone")
    clock("06:30")
    attempt(s, SI, "root.txt", "achieved", goal="G-1", not_a_finding="a flag read, a milestone")
    got = ACC.milestones(INV.recorded(s))
    assert [(m["id"], m["since_start_s"]) for m in got["marks"]] == [("G-1", hours * 3600)] and got["after_last"]["s"] == 1800


# ---------------------------------------------------------------- the rule

@pytest.mark.parametrize("before, after, said", [
    ((4.0, 5.0, 6.0), (1.5, 2.0, 3.9), "BETTER (by luck alone 1 time in 10)"),
    ((2.0, 2.5, 3.0), (3.1, 4.0, 5.0, 6.0), "WORSE (by luck alone 1 time in 17)"),
    ((4.0, 5.0, 6.0), (1.5, 2.0, 4.0), "inside the noise"),              # one run touches the other side
    ((4.0, 5.0), (1.5, 2.0, 2.5), "inside the noise (3 runs a side")])   # a side too small to show anything
def test_a_group_is_better_or_worse_only_when_each_of_its_runs_lies_beyond_every_run_of_the_other(
        tmp_path, clock, before, after, said):
    text = _report(_group(tmp_path, clock, "base", *before), _group(tmp_path, clock, "new", *after))
    [head, base, new, verdict] = _part(text, "MEASURE ")
    assert "cost up to the goal `root flag`" in head and text.startswith(head)
    assert [base.split()[1:], new.split()[1:]] == [[f"${v:.2f}" for v in sorted(x)] for x in (before, after)]
    assert verdict.strip().startswith(said)


def test_a_goal_the_planner_stated_from_a_record_is_no_difference_in_what_the_runs_were_asked(tmp_path, clock):
    def found(s):
        s.apply({"kind": "goal.set", "goal_kind": "result", "text": "the customers' table is read", "record": SI}, actor="planner")
    runs = [CMP.Sample(d.name, INV.recorded(EventStore(d, readonly=True)), {}) for d in (
        _box(tmp_path, clock, "plain"), _box(tmp_path, clock, "found", during=found))]
    assert [list(x.goals.values()) for x in runs] == [[USER, ROOT]] * 2


def test_a_run_that_broke_and_was_taken_up_to_its_end_counts(tmp_path, clock):
    """Caught: a provider's outage in the night takes a run out of its group although it went on and finished."""
    def broke(s):
        s.apply({"kind": "run.end", "status": "paused", "cause": "runner", "why": "runner down"})
        s.apply({"kind": "run.start", "digests": CODE})
    new = [*_group(tmp_path, clock, "new", 1.0, 1.1), _box(tmp_path, clock, "resumed", root_flag=("02:00", 1.2), during=broke)]
    text = _report(_group(tmp_path, clock, "base", 4.0, 5.0, 6.0), new)
    assert "LEFT OUT none" in text and on_a_line(text, "BETTER")


def test_a_flag_never_read_costs_more_than_any_and_one_a_ceiling_cut_short_more_than_the_run_spent(tmp_path, clock):
    """Runs that ended at a standstill without the root flag lie beyond any that read it. A run its spend ceiling
    ended may have read it for a little more: it lies beyond what it spent, no further."""
    read = _group(tmp_path, clock, "read", 3.0, 3.1, 3.2)
    gave_up = {"status": "paused", "cause": "work", "why": "standstill"}
    never = [_box(tmp_path, clock, f"never-{n}", root_flag=None, end=gave_up) for n in range(3)]
    assert on_a_line(_report(read, never), "WORSE") and on_a_line(_report(never, read), "BETTER")
    assert _part(_report(never, read), "MEASURE")[1].count("not reached") == 3

    def ceiling(s):
        s.apply({"kind": "gate.open", "scope_item": "coordinator", "gate_kind": "budget", "next_step": "spent", "ask": "cost-ceiling"})
    asked = {"status": "paused", "cause": "operator", "why": "ask"}

    def capped(name: str, spent: float) -> list[Path]:
        return [_box(tmp_path, clock, f"{name}-{n}", user=("01:00", spent - 0.5), root_flag=None, end=asked, during=ceiling)
                for n in range(3)]
    low = _part(_report(read, capped("low", 2.0)), "MEASURE")
    assert low[2].count("not reached by $2.00") == 3 and low[3].strip().startswith("inside the noise")
    assert on_a_line(_report(read, capped("high", 9.0)), "WORSE")


def test_a_goal_claimed_and_never_declared_met_is_not_reached(tmp_path, clock):
    """The handler's word on the goal is not enough: the planner did not declare it."""
    def claims(s):
        attempt(s, SI, "a file that looks like it", "achieved", goal="G-2", not_a_finding="a flag read, a milestone")
    d = _box(tmp_path, clock, "claims", root_flag=None, during=claims, end={"status": "paused", "cause": "work", "why": "standstill"})
    with EventStore(d) as s:
        run = CMP.sample(s, "claims")
        assert [m["id"] for m in run.marks] == ["G-1", "G-2"]
        assert CMP.measure("cost:root flag").of(run) == (float("inf"), float("inf"))


# ---------------------------------------------------------------- what is left out, and what differs

def _by_operator(**event):
    return lambda s: s.apply(event, actor="operator")


@pytest.mark.parametrize("why, how", [
    ("steered by the operator: steer (1)", {"during": _by_operator(kind="steer", scope_item=SI, text="look at 8080")}),
    ("broken: it ended on `runner down`", {"end": {"status": "paused", "cause": "runner", "why": "runner down"}}),
    ("incomplete: its ledger records no end of the run", {"end": None}),
    ("incomplete: it ended stopped on `stop`", {"end": {"status": "stopped", "cause": "operator", "why": "stop"}}),
    ("its ledger does not hold the cost up to the goal `root flag`", {"goals": (USER, "the box is owned")}),
    ("its ledger does not hold the cost up to the goal `root flag`", {
        "root_flag": None, "during": _by_operator(kind="goal.met", id="G-2", note="I read it myself")}),
], ids=["steered", "broken", "no end", "stopped", "another goal", "met on his word"])
def test_a_run_that_says_nothing_about_the_change_is_named_with_why_and_leaves_the_figures(tmp_path, clock, why, how):
    """The run would have been the cheapest of its group: with it the verdict is a change for the better."""
    base = _group(tmp_path, clock, "base", 4.0, 5.0, 6.0)
    new = [*_group(tmp_path, clock, "new", 2.0, 2.1), _box(tmp_path, clock, "odd", **{"root_flag": ("02:00", 0.5), **how})]
    text = _report(base, new)
    assert _part(text, "LEFT OUT") == ["LEFT OUT 1", f"  odd: {why}"]
    assert "$1.50" not in text and _part(text, "MEASURE")[-1].strip().startswith("inside the noise")


def test_an_answer_to_the_run_s_own_question_steers_nothing(tmp_path, clock):
    def asked(s):
        s.apply({"kind": "gate.open", "scope_item": SI, "gate_kind": "state-change", "next_step": "write a marker"})
        s.apply({"kind": "gate.decide", "scope_item": SI, "status": "approved"}, actor="operator")
    text = _report([_box(tmp_path, clock, "asked", during=asked)])
    assert "LEFT OUT none" in text and on_a_line(text, "gates the operator decided") and on_a_line(text, "runs", "1")


def test_the_report_names_what_ran_the_groups_and_what_differs_and_never_guesses_at_an_older_ledger(tmp_path, clock):
    changed = {**CODE, "content/skills": "sha256:" + "d" * 12, "role handler": "sha256:" + "e" * 12}
    base = _group(tmp_path, clock, "base", 4.0, 5.0, 6.0)
    text = _report(base, _group(tmp_path, clock, "new", 1.5, 2.0, 2.5, start=changed, named="opus > glm"))
    assert _part(text, "WHAT DIFFERS") == [
        "WHAT DIFFERS BETWEEN THE GROUPS", "  content/skills: bbbbbbbb -> dddddddd",
        "  role handler: glm > opus [cccccccc] -> opus > glm [eeeeeeee]"]
    old = _group(tmp_path, clock, "old", 1.5, 2.0, 2.5, start=None)
    text = _report(base, old)
    assert "change, old-1, old-2, old-3: " in _part(text, "WHAT RAN THEM")[-1]
    assert len(_part(text, "WHAT DIFFERS")) == 2
    assert on_a_line(text, "old-1: done (goals met)", "no start")
    mixed = _report([*base, *_group(tmp_path, clock, "late", 4.0, start=changed)])
    assert on_a_line(mixed, "within runs, run by run: content/skills, role handler")


# ---------------------------------------------------------------- the command

def test_two_groups_are_judged_on_one_named_measure_or_refused(tmp_path, clock):
    base, new = _group(tmp_path, clock, "base", 4.0, 5.0), _group(tmp_path, clock, "new", 2.0)
    for measure, says in (("", "go together"), ("cost:flag", "names 2 goals"), ("findings", "is no measure")):
        assert says in _report(base, new, measure, code=2)
    assert "given twice" in _report(base, base, code=2)
    assert "no magi.db" in _report([tmp_path], code=2)
    alone = CliRunner().invoke(app, ["eval", "report", str(base[0]), "--measure", "spend"])
    assert alone.exit_code == 2


def test_an_archived_engagement_is_read_as_any_other_and_left_as_it_was(tmp_path, clock):
    kept = _box(tmp_path, clock, "box")
    dst = archive_dir(tmp_path / "root", "labs", "box", "20261101T000000Z")
    dst.parent.mkdir(parents=True)
    shutil.move(kept, dst)
    before = ledger_digest(dst)
    text = _report([dst])
    assert [ln.split()[:2] for ln in _part(text, "MILESTONES")[2:]] == [["$1.00", "30m00s"], ["$2.00", "1h30m"]]
    assert ledger_digest(dst) == before
