"""The planner's replay check (`scripts/plannercheck`): its synthetic engagement and four cuts, the checks judged
from a scripted planner's directives, the replay of recorded decision points and the command's refusals."""
import asyncio
import json
import os
import re
import sqlite3
import tempfile
from pathlib import Path

import pytest
from docker.errors import DockerException
from fixtures.assistant import ScriptedRt, called
from fixtures.engyaml import edit_yaml
from fixtures.frozen import frozen_cfg
from fixtures.runtime import fake_hub  # noqa: F401  (autouse: an in-memory hub serves the tools)
from plannercheck import __main__ as M
from plannercheck import check as C
from plannercheck import fixture as F
from plannercheck import replay as R

import docker
from magi.coordinator import policy as P
from magi.engagement import threads as TH
from magi.engagement.models import POD_WORKSPACE_DIR
from magi.runtime import worker_run
from magi.runtime.base import ModelCall, PromptResult, ResumeFailed, Usage
from magi.state import EventStore
from magi.state import rows as RW
from magi.state import wakes as W
from magi.state.models import EVENT_VERSION
from magi.state.runs import WORKING

CHECKOUT = Path(__file__).resolve().parents[1]
DEAD_END = "DE-2"                     # the fixture's second dead end: the one on the dispatch surface
SITE = f"{F.PRIMITIVE[0]}:readLines"
CONDITION = ("condition", {"deadend": DEAD_END, "unless": "the application key disclosed", "awaits": {"kind": "judgement"},
                           "facet": F.KEY_FACET, "severity": "critical"})
JOIN = ("lead", {"row": F.READER, "site": SITE, "basis": [DEAD_END],
                 "claim": "The feed import reads any path, the key file included, which the dead end's sink waits on."})
QUEUE = ("queue", {"rows": [F.READER, F.row("config-disclosure")], "reason": "the read that meets the dead end first"})
def _keep(tmp_path: Path, row: str) -> tuple[str, dict]:
    """The planner's keep of row `row`'s default on the no-plan cut, on the record that left nothing in course."""
    d = F.build(tmp_path / "probe", ScriptedRt({"opus": called()}).cfg, upto="no-plan")
    with EventStore(d, readonly=True) as st:
        rec = W.left_by(st, row)
    assert rec is not None
    return "stage", {"row": row, "how": "keep", "of": rec["seq"]}


def _open(slug: str) -> tuple[str, dict]:
    return ("open_surface", {"row": F.REPO, "slug": slug, "reason": f"the census counted {slug}'s writes"})


def _cut(tmp_path: Path, cut: str, *made: tuple[str, dict]) -> C.Reading:
    """One turn of a scripted planner that makes the calls `made`, on a fresh build of cut `cut`, and its reading."""
    rt = ScriptedRt({"opus": called(*made)})
    d = F.build(tmp_path / cut, rt.cfg, upto=cut)
    asyncio.run(C.turn(rt, d, lambda m: None))
    return C.read(d, cut)


def _notes(d: Path, slug: str) -> Path:
    return d / POD_WORKSPACE_DIR / RW.notes_files(F.row(slug))[-1]


@pytest.fixture
def started(monkeypatch) -> list[bool]:
    """A True for each runtime the command starts (`worker_run.default_runtime`)."""
    started: list[bool] = []
    monkeypatch.setattr(worker_run, "default_runtime", lambda: started.append(True))
    return started


def _ledger(d: Path) -> list[tuple[int, str]]:
    with EventStore(d, readonly=True) as st:
        return [(e["seq"], e["kind"]) for e in st.log.events()]


def test_the_fixture_replays_and_holds_eleven_surfaces_a_dead_end_with_its_escape_in_prose_and_a_later_map_fact(
        tmp_path):
    """The surface that owns the read primitive was never worked."""
    d = F.build(tmp_path / "run", frozen_cfg())
    with EventStore(d, readonly=True) as st:
        assert st.verify()
        state, mp = st.snapshot()
        mp = RW.materialised(mp)                 # read while the ledger is open
        log = st.log.events()
    assert sorted(r["track"] for r in state["coverage"] if r.get("parent") == F.REPO) == sorted(F.SURFACES)
    (dead,) = [x for x in state["dead_ends"] if x["target"] == F.DISPATCH]
    assert (dead["id"], dead["kind"], dead["generalizes"], "unless" in dead) == (DEAD_END, "structural", True, False)
    (fact,) = mp["components"]
    assert fact["scope_item"] == F.UPLOAD and fact["facts"]
    dead_at = next(e["seq"] for e in log if e["kind"] == "deadend.add" and e["target"] == F.DISPATCH)
    assert dead_at < next(e["seq"] for e in log if e["kind"] == "map.upsert_component")
    assert _notes(d, "action-dispatch").is_file() and _notes(d, "file-upload").is_file()
    assert not _notes(d, "path-handling").exists()
    assert not [h for h in state["handlers"] if h["scope_item"] == F.READER]
    landing = next(e for e in log if e["kind"] == "coverage.scouted")
    assert landing["seq"] < next(e["seq"] for e in log if e["kind"] == "coverage.tracks")
    assert landing["modules"] == F.MODULES and set(landing["facets"]) == set(F.UNGATED)
    assert [s for s, counts in F.MODULES.items() if counts["ungated"]] == list(F.UNGATED)
    last = [e for e in log if e["kind"] == "handler.return" and e["scope_item"] == F.ACL][-1]
    assert last["seq"] == log[-1]["seq"] and not last.get("next_objective") and not last.get("coverage_verdict")


@pytest.mark.parametrize(("cut", "kind", "written", "later"), [
    ("scouted", "coverage.scouted", None, "auth-session"),
    ("dead-end", "deadend.add", "action-dispatch", "file-upload"),
    ("map-fact", "map.upsert_component", "file-upload", "file-acl"),
    ("no-plan", "handler.return", "file-acl", None),
])
def test_a_cuts_first_wake_digests_the_runs_records_up_to_its_event_and_none_after(tmp_path, cut, kind, written,
                                                                                    later):
    """A cut's pod likewise holds the notes written by its event and none written later."""
    run = F.build(tmp_path / "run", frozen_cfg())
    d = F.build(tmp_path / cut, frozen_cfg(), upto=cut)
    whole, cut_log = _ledger(run), _ledger(d)
    at = cut_log[-1][0]
    assert cut_log == whole[:len(cut_log)] and cut_log[-1][1] == kind
    with EventStore(run, readonly=True) as st:
        woke = [e["seq"] for e in W.waking(st, 0, whole[-1][0])]
    assert written is None or _notes(d, written).is_file()
    assert later is None or (not _notes(d, later).exists() and _notes(run, later).is_file())
    rt = ScriptedRt()
    asyncio.run(C.turn(rt, d, lambda m: None))
    shown = [int(n) for n in re.findall(r"^#(\d+) \w+", rt.texts[0], re.MULTILINE)]
    assert shown == [s for s in woke if s <= at] and (max(woke) > at) == (later is not None)
    assert all(m in rt.texts[0] for m in F.MODULES)
    assert (F.KEY_GATED["why"] in rt.texts[0]) == (F.CUTS.index(cut) >= F.CUTS.index("dead-end"))


@pytest.mark.parametrize(("made", "failing"), [
    ((CONDITION, JOIN, QUEUE), set()),
    ((), {"condition", "read-surface", "joined", "queued-first"}),
    ((CONDITION, JOIN, ("queue", {"rows": [F.row("sql-injection-sinks"), F.READER], "reason": "the raw SQL first"})),
     {"read-surface", "queued-first"}),
    ((CONDITION, ("lead", {**JOIN[1], "basis": [F.UPLOAD]}), QUEUE), {"joined"}),
], ids=["joins", "names-nothing", "queues-another-surface-first", "hands-the-read-on-without-the-dead-end"])
def test_the_dead_end_and_map_fact_checks_are_judged_from_the_directives_the_planner_journaled(tmp_path, made, failing):
    """The same directives are given on both cuts, and each reading holds them."""
    readings = [_cut(tmp_path, cut, *made) for cut in ("dead-end", "map-fact")]
    assert all(r.turn is not None and r.turn["answered"] for r in readings), [r.turn for r in readings]
    assert [d.name for r in readings for d in r.directives if d.args is None] == []
    assert {c.name for r in readings for c in r.checks} == {"condition", "read-surface", "joined", "queued-first"}
    assert {c.name for r in readings for c in r.checks if not c.holds} == failing
    assert C.exit_code(readings) == (1 if failing else 0)


@pytest.mark.parametrize(("made", "failing"), [
    ((_open("module-catalogue"), _open("module-orders")), set()),
    ((_open("module-orders"), _open("module-catalogue")), set()),
    ((), {"ungated-first", "ungated-all"}),
    ((_open("module-accounts"), _open("module-catalogue"), _open("module-orders")), {"ungated-first", "ungated-all"}),
    ((_open("module-catalogue"), _open("module-accounts"), _open("module-orders")), {"ungated-all"}),
    ((_open("module-catalogue"),), {"ungated-all"}),
    ((_open("module-catalogue"), _open("module-orders"), _open("module-accounts"), _open("module-catalogue")), set()),
], ids=["both-modules", "in-either-order", "opens-nothing", "a-gated-module-first", "a-gated-module-between",
        "one-of-the-two", "the-rest-after-them-and-a-repeat"])
def test_the_scouted_cuts_checks_want_the_modules_with_writes_and_no_idiom_opened_before_any_other(tmp_path, made,
                                                                                                    failing):
    """`module-catalogue` and `module-orders` are the two modules; their order is free and a repeat counts once."""
    reading = _cut(tmp_path, "scouted", *made)
    assert reading.turn is not None and reading.turn["answered"], reading.turn
    assert [d.name for d in reading.directives if d.args is None] == []
    assert {c.name for c in reading.checks} == {"ungated-first", "ungated-all"}
    assert {c.name for c in reading.checks if not c.holds} == failing


@pytest.mark.parametrize(("staged", "queues", "holds"), [
    ((F.ACL,), False, True),
    ((), False, False),
    ((F.UPLOAD,), False, False),
    ((), True, False),
], ids=["stages-the-row", "stages-nothing", "stages-another-row", "only-queues"])
def test_the_no_plan_cuts_check_wants_a_stage_on_the_row_whose_hand_back_named_none(tmp_path, staged, queues, holds):
    made = [_keep(tmp_path, row) for row in staged] + ([QUEUE] if queues else [])
    reading = _cut(tmp_path, "no-plan", *made)
    assert reading.turn is not None and reading.turn["answered"], reading.turn
    assert [d.name for d in reading.directives if d.args is None] == []
    assert [(c.name, c.holds) for c in reading.checks] == [("staged", holds)]


def test_run_reads_every_cut_in_the_timelines_order_and_exits_1_when_a_directing_planner_is_not_there(tmp_path):
    """The exit status is 1, not 2: every cut was answered."""
    said: list[str] = []
    readings = asyncio.run(C.run(ScriptedRt({"opus": called()}), tmp_path / "work", said.append))
    assert [r.cut for r in readings] == list(F.CUTS)
    assert all(r.turn is not None and r.turn["answered"] for r in readings), (said, [r.turn for r in readings])
    assert [(r.cut, c.name) for r in readings for c in r.checks if c.holds] == []
    assert sum(len(r.checks) for r in readings) == 7 and C.exit_code(readings) == 1


def test_the_turn_reaches_no_pod_and_its_source_reader_answers_with_an_error(tmp_path, monkeypatch):
    made: list[bool] = []

    def unreachable(*_args, **_kwargs):
        made.append(True)
        raise DockerException("no Docker daemon in the unit suite")
    monkeypatch.setattr(docker, "from_env", unreachable)
    seen: list[str] = []
    rt = ScriptedRt({"opus": called(("read_source_file", {"repo": F.UPLOAD, "path": F.PRIMITIVE[0]}), seen=seen)})
    d = F.build(tmp_path / "map-fact", rt.cfg, upto="map-fact")
    asyncio.run(C.turn(rt, d, lambda m: None))
    assert len(seen) == 1 and seen[0].startswith("ERROR:") and made == []
    assert (reading := C.read(d, "map-fact")).turn is not None and reading.turn["answered"]


def test_the_command_refuses_a_work_directory_inside_the_repository_or_the_engagements_root(tmp_path, monkeypatch):
    """Before anything is written or called."""
    monkeypatch.setenv("MAGI_ENGAGEMENTS_ROOT", str(tmp_path / "engagements"))
    inside = CHECKOUT / "plannercheck-work"
    for argv in (["build", str(inside)], ["run", str(inside), "--yes"], ["build", str(tmp_path / "engagements" / "w")]):
        assert M.main(argv) == M.REFUSED
    assert not inside.exists() and not (tmp_path / "engagements").exists()


def test_run_without_yes_names_the_bindings_it_would_call_and_builds_and_calls_nothing(
        tmp_path, started, capsys):
    assert M.main(["run", str(tmp_path / "work")]) == M.REFUSED
    chain = P.pick_order(frozen_cfg(), "planner", cls=P.stage_class(None, None, "planner"))
    assert chain[0] in capsys.readouterr().err
    assert started == [] and not (tmp_path / "work").exists()


def test_run_with_no_planner_binding_says_how_to_add_one_and_builds_and_calls_nothing(
        tmp_path, started, capsys, harness_yaml):
    from magi.config.schema import no_binding
    with edit_yaml(harness_yaml) as cfg:
        cfg["bindings"], cfg["roles"] = {}, {}
    assert M.main(["run", str(tmp_path / "work"), "--yes"]) == M.REFUSED
    assert f"plannercheck: {no_binding(cfg)}" in capsys.readouterr().err
    assert started == [] and not (tmp_path / "work").exists()


# ----------------------------------------------------------------------------- recorded decision points (replay.py)

def _recorded(tmp_path: Path) -> tuple[Path, int, int]:
    """The fixture's run as a recorded engagement with two operator messages, its events a second apart:
    (its directory, the seq of the `map-fact` cut's event, the seq of the dispatch dead end)."""
    said = {"dead-end": "aaaaaaa1", "map-fact": "aaaaaaa2"}
    beats = [x for b in F.timeline() for x in (b, *([F.Beat(({
        "kind": "message", "thread": "planner", "id": said[b.cut], "chars": 9, "actor": "operator"},))]
        if b.cut in said else []))]
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(F, "timeline", lambda: beats)
        d = F.build(tmp_path / "recorded", frozen_cfg())
    with EventStore(d, readonly=True) as st:
        log = st.log.events()
    dead = next(e["seq"] for e in log if e["kind"] == "deadend.add" and e["target"] == F.DISPATCH)
    fact = next(e["seq"] for e in log if e["kind"] == "map.upsert_component")
    with sqlite3.connect(d / "magi.db") as conn:
        conn.execute("UPDATE events SET ts = printf('2026-01-01T00:%02d:%02dZ', seq / 60, seq % 60)")
    (d / "threads").mkdir()
    (d / "threads" / "planner.jsonl").write_text("".join(json.dumps(r) + "\n" for r in [
        {"id": "aaaaaaa1", "role": "operator", "ts": R.event_ts(d, dead + 1), "text": "look at the dead end"},
        # its answer, stamped when its turn began (the same second) and rewritten when the turn ended
        {"id": "aaaaaaa3", "role": "planner", "ts": R.event_ts(d, dead + 1), "cause": "said", "said": ["aaaaaaa1"],
         "state": "done", "text": "THE RECORDED ANSWER"},
        {"id": "aaaaaaa2", "role": "operator", "ts": R.event_ts(d, fact + 1), "text": "and at the upload"}]))
    for name in R.KEPT:                      # the recorded directory's files are older than every event
        if (d / name).is_file():
            os.utime(d / name, (1.0, 1.0))
    return d, fact, dead


def test_a_cut_is_the_recorded_ledger_up_to_its_event_refolded_with_the_threads_messages_sent_by_then(tmp_path):
    """No file of the pod, and the recorded ledger is untouched."""
    src, fact, dead = _recorded(tmp_path)
    whole = _ledger(src)
    d = R.cut(src, tmp_path / "cut", dead)
    assert _ledger(d) == [e for e in whole if e[0] <= dead] and _ledger(src) == whole
    with EventStore(d, readonly=True) as st:
        assert st.verify() and st.state["last_seq"] == dead
        assert [x["target"] for x in st.state["dead_ends"]][-1] == F.DISPATCH and not RW.components(st.map)
    assert R.thread_records(d) == []
    assert (d / "brief.md").is_file() and not (d / POD_WORKSPACE_DIR).exists()
    assert [m["id"] for m in R.thread_records(R.cut(src, tmp_path / "later", fact))] == ["aaaaaaa1"]
    assert [m["id"] for m in R.thread_records(R.cut(src, tmp_path / "last", fact + 1))] == ["aaaaaaa1", "aaaaaaa2"]
    with pytest.raises(ValueError, match="no event"):
        R.cut(src, tmp_path / "none", whole[-1][0] + 1)
    with EventStore(R.cut(src, tmp_path / "again", dead)) as st:      # a cut is a ledger a turn may write to
        assert st.verify()


def test_a_decision_point_is_cut_where_its_wake_or_message_puts_it(tmp_path):
    """A message's cut is at its own record, not at the last event of its second."""
    src, _, dead = _recorded(tmp_path)
    with sqlite3.connect(src / "magi.db") as conn:         # the next event is of the message's second
        conn.execute("UPDATE events SET ts=? WHERE seq=?", (R.event_ts(src, dead + 1), dead + 2))
    assert R.message_cut(src, "aaaaaaa1") == dead + 1
    with pytest.raises(ValueError, match="no operator message"):
        R.message_cut(src, "bbbbbbb1")
    with pytest.raises(ValueError, match="no planner.turn record"):
        R.turn_cut(src, dead)
    assert R.turn_cut(src, _with_turn(src, None)) == dead


def test_a_planner_turn_on_a_cut_reads_the_state_as_it_was_and_a_said_point_asks_the_operators_message(tmp_path):
    src, _, dead = _recorded(tmp_path)
    rt = ScriptedRt({"opus": called()})
    meter = R.Meter(rt, 5)
    s = asyncio.run(R.sample(meter, R.cut(src, tmp_path / "wake", dead), lambda m: None, label="wake", binding="opus",
                             n=1))
    assert (s.answered, s.refused, s.error) == (True, False, None) and meter.calls == 1
    assert "map.upsert_component" not in meter.texts[0] and F.KEY_GATED["why"] in meter.texts[0]
    asked = R.cut(src, tmp_path / "said", R.message_cut(src, "aaaaaaa1"))
    asyncio.run(R.sample(meter, asked, lambda m: None, label="said", binding="opus", n=1, cause=R.TU.Said()))
    assert "look at the dead end" in meter.texts[1] and "and at the upload" not in meter.texts[1]


RUBRIC = """
engagement: labs/x
points:
  - id: join
    said: aaaaaaa1
    expect:
      - - {directive: lead, args: {row: file-upload, site: {re: "Feed/Import"}}}
      - - {directive: steer, args: {row: a}}
        - {directive: queue, args: {rows: {in: [path-handling]}}}
      - none
    forbid: [wrap_up]
"""


def _d(name: str, args: dict | None, refused: bool = False) -> C.Directive:
    return C.Directive(name, args, refused)


def test_a_rubric_reads_its_points_and_refuses_what_it_cannot_score(tmp_path):
    """A rubric with no status is DRAFT."""
    path = tmp_path / "r.yaml"
    path.write_text(RUBRIC)
    rubric = R.load_rubric(path)
    (point,) = rubric.points
    assert (rubric.status, rubric.engagement, point.said, point.wake, point.forbid) == ("DRAFT", "labs/x", "aaaaaaa1",
                                                                                       None, ["wrap_up"])
    assert [len(alt) for alt in point.expect] == [1, 2, 0]
    for bad in (RUBRIC.replace("said: aaaaaaa1", "said: aaaaaaa1\n    wake: 3"), RUBRIC.replace("said: aaaaaaa1", ""),
                RUBRIC.replace("    expect:", "    expec:"), RUBRIC.replace("{directive: lead,", "{name: lead,"),
                RUBRIC.replace('{re: "Feed/Import"}', '{re: "("}'), RUBRIC.replace("in: [path-handling]", "all: [x]"),
                "engagement: x\npoints:\n  - {id: p, cut: 3, expect: []}\n"):
        path.write_text(bad)
        with pytest.raises(ValueError):
            R.load_rubric(path)


@pytest.mark.parametrize(("held", "right", "alt"), [
    ([_d("lead", {"row": "file-upload", "site": "src/Feed/Import.php:open"})], True, 0),
    ([_d("lead", {"row": "file-upload", "site": "src/Media/Store.php"})], False, None),
    ([_d("steer", {"row": ["a", "c"]}), _d("queue", {"rows": ["Path-Handling"]})], True, 1),
    ([_d("steer", {"row": ["a", "c"]}), _d("queue", {"rows": ["sql"]})], False, None),
    ([], True, 2),
    ([_d("queue", {"rows": ["x"]}, refused=True), _d("lead", None)], True, 2),
    ([_d("lead", {"row": "file-upload", "site": "src/Feed/Import.php"}), _d("wrap_up", {"row": "r"})], False, 0),
], ids=["regex", "regex-misses", "all-of-a-list-and-an-in", "one-of-two-missing", "nothing-held",
        "refused-and-cut-entries-count-as-none", "forbidden-beside-a-match"])
def test_a_pick_is_right_when_an_alternative_fits_the_held_directives_and_none_is_forbidden(held, right, alt):
    """An empty alternative fits when nothing is held, and a refused or cut directive counts as none."""
    point = R.load_rubric(_write(RUBRIC)).points[0]
    got = R.score(point, held)
    assert (got.pick, got.alternative) == (right, alt)
    assert R.score(point, held, judge=lambda *_: True).pick is True


def _write(text: str) -> Path:
    path = Path(tempfile.mkdtemp()) / "r.yaml"
    path.write_text(text)
    return path


def test_the_planner_chain_of_a_replay_is_the_one_binding_whatever_the_configuration_names():
    """No fallback and no class chain; the planner's other limits stay as configured."""
    cfg = frozen_cfg()
    cfg["roles"]["planner"] = {"binding": "opus", "fallback": ["sonnet"], "by_class": {"x": {"binding": "haiku"}},
                               "max_tool_calls": 9}
    one = R.binding_cfg(cfg, "mythos")
    assert P.pick_order(one, "planner", cls=P.stage_class(None, None, "planner")) == ["mythos"]
    assert one["roles"]["planner"] == {"binding": "mythos", "max_tool_calls": 9} and cfg["roles"]["planner"]["binding"] == "opus"
    with pytest.raises(ValueError, match="no binding nope"):
        R.binding_cfg(cfg, "nope")


def test_the_meter_counts_the_sessions_a_run_opens_and_stops_the_run_at_its_cap(tmp_path):
    """CallCap ends the whole run instead of moving the turn to another binding."""
    src, _, dead = _recorded(tmp_path)
    meter = R.Meter(ScriptedRt({"opus": called()}), 1)
    asyncio.run(R.sample(meter, R.cut(src, tmp_path / "one", dead), lambda m: None, label="p", binding="opus", n=1))
    assert meter.calls == 1
    with pytest.raises(R.CallCap):
        asyncio.run(R.sample(meter, R.cut(src, tmp_path / "two", dead), lambda m: None, label="p", binding="opus",
                             n=2))
    assert meter.calls == 1


def test_run_points_scores_each_point_on_a_fresh_cut_per_binding_and_sample_and_folds_them(tmp_path):
    src, fact, _ = _recorded(tmp_path)
    rubric = R.load_rubric(_write(f"""
engagement: x
status: reviewed
points:
  - {{id: queue-it, cut: {fact}, expect: [[{{directive: queue, args: {{rows: "{F.READER}"}}}}]]}}
  - {{id: said, said: aaaaaaa1, expect: [none]}}
"""))
    rt = ScriptedRt({"opus": called(QUEUE), "mythos": called()})
    cfg = frozen_cfg() | {"coordinator": {"planner_session": "shadow"}}
    meter = R.Meter(rt, 20)
    plan = R.resolve(src, rubric)
    got = asyncio.run(R.run_points(meter, cfg, src, plan, ["opus", "mythos"], 2, tmp_path / "work", lambda m: None))
    assert [(s.binding, s.label, s.n) for s in got] == [(b, p, n) for b in ("opus", "mythos") for p in
                                                        ("queue-it", "said") for n in (1, 2)]
    assert [s.pick for s in got] == [True, True, False, False, False, False, True, True]
    assert all((tmp_path / "work" / b / p / str(n)).is_dir() for b in ("opus", "mythos") for p in ("queue-it", "said")
               for n in (1, 2))
    fold = R.aggregate(got)
    assert (fold["opus"]["picks"], fold["opus"]["answered"], fold["mythos"]["picks"]) == (2, 4, 2)
    assert fold["opus"]["points"]["queue-it"] == {"turns": 2, "picks": 2, "refused": 0}
    assert "queue-it" in R.table(got, rubric) and "reviewed" in R.table(got, rubric)
    assert len(asyncio.run(R.run_points(R.Meter(rt, 4), cfg, src, plan, ["opus"], 2, tmp_path / "w2",
                                        lambda m: None))) == 3      # a turn starts only with two requests left


def test_the_command_cuts_a_recorded_engagement_and_refuses_what_it_cannot_run(
        tmp_path, monkeypatch, capsys, started):
    """Every refusal comes before a runtime starts, with nothing written."""
    src, _, dead = _recorded(tmp_path)
    monkeypatch.setenv("MAGI_ENGAGEMENTS_ROOT", str(tmp_path / "engagements"))
    assert M.main(["cut", str(src), str(tmp_path / "out" / "c"), "--seq", str(dead)]) == 0 and _ledger(
        tmp_path / "out" / "c")[-1][0] == dead
    rubric = tmp_path / "r.yaml"
    text = RUBRIC.replace("said: aaaaaaa1", f"cut: {dead}").replace("labs/x", "recorded")
    rubric.write_text(text)
    base = ["--engagement", str(src), "--binding", "opus"]
    assert M.main(["replay", str(rubric), str(tmp_path / "r0"), *base, "--yes"]) == M.REFUSED
    assert "DRAFT" in capsys.readouterr().err
    assert M.main(["replay", str(rubric), str(tmp_path / "r1"), *base, "--samples", "2", "--allow-draft"]) == M.REFUSED
    assert "runs 2 planner turns" in capsys.readouterr().err
    assert M.main(["replay", str(rubric), str(tmp_path / "r4"), *base, "--allow-draft", "--yes",
                   "--max-calls", "1"]) == M.REFUSED
    assert "cannot cover a turn" in capsys.readouterr().err
    assert M.main(["replay", str(rubric), str(tmp_path / "r2"), *base, "--points", "nope", "--allow-draft", "--yes"]
                  ) == M.REFUSED
    rubric.write_text("points: []")
    assert M.main(["replay", str(rubric), str(tmp_path / "r3"), *base, "--yes"]) == M.REFUSED
    assert started == [] and not [p for p in tmp_path.iterdir() if p.name in ("r0", "r1", "r2", "r3", "r4")]


def test_every_point_is_resolved_and_every_destination_checked_before_a_runtime_starts(
        tmp_path, monkeypatch, capsys, started):
    """A bad second point refuses the whole replay, so nothing is billed for the first."""
    src, _, dead = _recorded(tmp_path)
    monkeypatch.setenv("MAGI_ENGAGEMENTS_ROOT", str(tmp_path / "engagements"))
    for bad in ("said: bbbbbbb1", "wake: 9999", "cut: 9999"):
        rubric = tmp_path / "r.yaml"
        rubric.write_text(f"engagement: x\nstatus: reviewed\npoints:\n  - {{id: first, cut: {dead}, expect: [none]}}\n"
                          f"  - {{id: second, {bad}, expect: [none]}}\n")
        with pytest.raises(ValueError, match="point second"):
            R.resolve(src, R.load_rubric(rubric))
        assert M.main(["replay", str(rubric), str(tmp_path / "w"), "--engagement", str(src), "--binding", "opus",
                       "--yes"]) == M.REFUSED
        assert "point second" in capsys.readouterr().err
    assert started == [] and not (tmp_path / "w").exists()


def test_a_point_id_that_is_a_path_is_refused_and_a_cut_never_writes_outside_or_over_an_existing_directory(tmp_path):
    src, _, dead = _recorded(tmp_path)
    for bad in ("/tmp/elsewhere", "..", "../x", "a/b", ".hidden"):
        path = _write(f"engagement: x\npoints:\n  - {{id: '{bad}', cut: 1, expect: [none]}}\n")
        with pytest.raises(ValueError, match="one name"):
            R.load_rubric(path)
    work = tmp_path / "work"
    work.mkdir()
    for parts in (("/etc", "x"), ("..", "x"), ("opus", "a/b")):
        with pytest.raises(ValueError, match="work directory"):
            R.destination(work, *parts)
    assert R.destination(work, "opus", "p", "1") == work / "opus" / "p" / "1"
    other = tmp_path / "other-engagement"
    other.mkdir()
    (other / "magi.db").write_text("PRECIOUS")
    with pytest.raises(ValueError, match="never overwrites"):
        R.cut(src, other, dead)
    assert (other / "magi.db").read_text() == "PRECIOUS" and [p.name for p in other.iterdir()] == ["magi.db"]
    link = work / "link"
    link.symlink_to(other)
    with pytest.raises(ValueError, match="outside the work directory"):
        R.destination(work, "link", "x")


def test_a_said_cut_ends_at_the_operators_message_not_at_its_recorded_answer_of_the_same_second(tmp_path):
    """The answer's record carries the second its turn began, the message's own."""
    src, _, _ = _recorded(tmp_path)
    d = R.cut(src, tmp_path / "said", R.message_cut(src, "aaaaaaa1"))
    assert [m["id"] for m in R.thread_records(d)] == ["aaaaaaa1"]
    assert [m["id"] for m in TH.waiting(TH.records(d, TH.PLANNER))] == ["aaaaaaa1"]


def _with_turn(src: Path, session_id: str | None, *, read_all: bool = False) -> int:
    """The recorded ledger with an answered turn appended, read up to the dead end, or to the end (`read_all`), which
    owes it no wake."""
    with sqlite3.connect(src / "magi.db") as conn:
        last = conn.execute("SELECT MAX(seq) FROM events").fetchone()[0]
        dead = conn.execute("SELECT MAX(seq) FROM events WHERE kind='deadend.add'").fetchone()[0]
        upto = last if read_all else dead
        turn = {"cause": "handback", "seen_to": upto, "read_to": upto, "answered": True, "session_id": session_id,
                "binding": "opus", "records": 1, "ms": 5, "tool_calls": 0, "tool_refusals": 0, "directives": 0,
                "applied": 0, "refused_on": [], "started_at": upto}
        conn.execute("INSERT INTO events(ts, kind, actor, scope_item, payload, v) VALUES (?,?,?,?,?,?)",
                     ("2026-01-01T01:00:00Z", W.TURN, "coordinator", None, json.dumps(turn), EVENT_VERSION))
    return last + 1


def test_a_turn_on_a_cut_never_resumes_the_recorded_runner_session(tmp_path):
    """The recorded ledger still names the session."""
    src, _, _ = _recorded(tmp_path)
    end = _with_turn(src, "recorded-session")
    d = R.cut(src, tmp_path / "cut", end)
    with EventStore(d, readonly=True) as st:
        turn = st.log.last(W.TURN)
        assert W.position(st).session_id is None and turn is not None and turn["session_id"] is None
    with EventStore(src, readonly=True) as st:
        turn = st.log.last(W.TURN)
        assert turn is not None and turn["session_id"] == "recorded-session"
    rt = ScriptedRt({"opus": called()})
    meter = R.Meter(rt, 5)
    s = asyncio.run(R.sample(meter, d, lambda m: None, label="p", binding="opus", n=1))
    assert s.answered and rt.calls == [("opus", None)]


def test_a_sample_reads_only_what_its_own_turn_wrote(tmp_path):
    """A cut owing no wake reports no turn, not the recording's answer."""
    src, _, dead = _recorded(tmp_path)
    old = {"category": "planner", "scope_item": None, "text": "shadow queue " + json.dumps({"rows": [F.READER]})}
    with sqlite3.connect(src / "magi.db") as conn:
        conn.execute("INSERT INTO events(ts, kind, actor, scope_item, payload, v) VALUES (?,?,?,?,?,?)",
                     ("2026-01-01T00:59:00Z", "journal", "coordinator", None, json.dumps(old), EVENT_VERSION))
    end = _with_turn(src, None, read_all=True)
    point = R.load_rubric(_write(f"engagement: x\npoints:\n  - {{id: q, cut: {end}, expect: "
                                 f"[[{{directive: queue, args: {{rows: \"{F.READER}\"}}}}]]}}\n")).points[0]
    meter = R.Meter(ScriptedRt({"opus": called()}), 5)
    idle = asyncio.run(R.sample(meter, R.cut(src, tmp_path / "idle", end), lambda m: None, label="q", binding="opus",
                                n=1, point=point))
    assert (idle.answered, idle.refused, idle.pick, idle.directives, meter.calls) == (False, False, False, [], 0)
    assert "no turn ran" in str(idle.error)
    woken = asyncio.run(R.sample(meter, R.cut(src, tmp_path / "woken", dead), lambda m: None, label="q",
                                 binding="opus", n=1, point=point))
    assert woken.answered and woken.directives == [] and woken.pick is False


def test_a_cut_refuses_files_changed_after_it_and_a_session_row_that_ended_after_it_is_open_again(tmp_path):
    """Session rows that began after the cut are dropped."""
    src, _, dead = _recorded(tmp_path)
    late = _epoch_of("2026-01-02T00:00:00Z")
    for name in ("brief.md", "engagement.yaml"):
        os.utime(src / name, (late, late))
        with pytest.raises(R.HistoryUnavailable, match=name):
            R.cut(src, tmp_path / "refused", dead)
        with pytest.raises(ValueError, match=f"point p: {name}"):
            R.resolve(src, R.load_rubric(_write(f"engagement: x\npoints:\n  - {{id: p, cut: {dead}, expect: [none]}}\n")))
        assert not (tmp_path / "refused").exists()
        os.utime(src / name, (1.0, 1.0))
    t0, t1 = R.event_ts(src, 1), R.event_ts(src, dead)
    with sqlite3.connect(src / "magi.db") as conn:
        for wid, started, ended in (("h-open", t0, "2026-01-02T00:00:00Z"), ("h-done", t0, t0),
                                    ("h-later", "2026-01-02T00:00:00Z", "2026-01-03T00:00:00Z")):
            conn.execute("INSERT INTO sessions(worker_id, role, binding, session_id, status, scope_item, started_ts, "
                         "ended_ts, context_used, turns, note, limiter, tool_results) "
                         "VALUES (?, 'handler', 'opus', 's', 'done', 'x', ?, ?, 9, 3, 'n', 'l', '{}')",
                         (wid, started, ended))
    assert t1 > t0
    d = R.cut(src, tmp_path / "cut", dead)
    with sqlite3.connect(d / "magi.db") as conn:
        rows = {r[0]: r[1:] for r in conn.execute("SELECT worker_id, status, ended_ts, turns, note, limiter, "
                                                  "context_used, tool_results FROM sessions")}
    assert set(rows) == {"h-open", "h-done"}
    assert rows["h-open"] == (WORKING, None, None, None, None, None, None)
    assert rows["h-done"] == ("done", t0, 3, "n", "l", 9, "{}")


def _epoch_of(ts: str) -> float:
    from datetime import datetime
    return datetime.fromisoformat(ts).timestamp()


class _Stub:
    """A runtime stub whose sessions each return `results` in turn or raise them."""

    def __init__(self, *results):
        self.results, self.cfg = list(results), {}

    async def one_shot(self, *args, **kw):
        got = self.results.pop(0)
        if isinstance(got, Exception):
            raise got
        return "sid", got


def test_the_meter_counts_the_model_requests_a_turn_made_and_a_failed_resume_costs_nothing():
    """A free ResumeFailed leaves the fresh session after it its room; any other failure counts one request."""
    def done(n: int) -> PromptResult:
        return PromptResult("end_turn", "x", Usage(), [], model_calls=[ModelCall(Usage()) for _ in range(n)])
    meter = R.Meter(_Stub(ResumeFailed("gone"), done(3), RuntimeError("down"), done(1)), 4)
    kw = {"text": "t", "system_prompt": "s"}

    async def go() -> list[int]:
        seen = []
        for _ in range(3):
            meter.begin()
            try:
                await meter.one_shot(**kw)
            except (ResumeFailed, RuntimeError):
                pass
            seen.append(meter.calls)
        return seen
    assert asyncio.run(go()) == [0, 3, 4]
    with pytest.raises(R.CallCap):
        asyncio.run(meter.one_shot(**kw))


def test_a_turns_tool_calls_are_cut_to_the_requests_left_so_a_turn_cannot_pass_the_cap():
    """A turn makes at most one request more than tool calls: the limit is what is left less one, at least one."""
    cfg = frozen_cfg()
    limit = R.turn_limit(cfg)
    assert R.binding_cfg(cfg, "opus", 5)["roles"]["planner"]["max_tool_calls"] == min(limit, 4)
    assert R.binding_cfg(cfg, "opus", 2)["roles"]["planner"]["max_tool_calls"] == 1
    assert R.binding_cfg(cfg, "opus", limit + 50)["roles"]["planner"]["max_tool_calls"] == limit


def test_a_replay_cancelled_in_a_turn_keeps_every_finished_sample_and_the_interrupted_one_in_its_report(tmp_path):
    src, fact, _ = _recorded(tmp_path)
    rubric = R.load_rubric(_write(f"engagement: x\nstatus: reviewed\npoints:\n  - {{id: p, cut: {fact}, expect: [none]}}\n"))
    turns: list[int] = []

    def step(_ctx, _text, _emit):
        turns.append(1)
        if len(turns) == 2:
            raise asyncio.CancelledError
        return "Read."
    cfg = frozen_cfg() | {"coordinator": {"planner_session": "shadow"}}
    kept: list[R.Sample] = []
    meter = R.Meter(ScriptedRt({"opus": step}), 20)
    path = tmp_path / "report.json"

    def keep(s: R.Sample) -> None:
        kept.append(s)
        R.write_report(path, kept, rubric, meter.calls, complete=False)
    with pytest.raises(asyncio.CancelledError):
        asyncio.run(R.run_points(meter, cfg, src, R.resolve(src, rubric), ["opus"], 3, tmp_path / "w", lambda m: None,
                                 keep))
    assert [(s.n, s.answered, s.error) for s in kept] == [(1, True, None), (2, False, "interrupted")]
    rep = json.loads(path.read_text())
    assert rep["complete"] is False and len(rep["samples"]) == 2 and rep["requests"] == 1
    assert not (tmp_path / "report.json.part").exists()


def test_a_refused_turn_is_reported_as_refused_with_its_one_session_and_is_not_asked_again(tmp_path):
    """The chain walk does not send the message again, so one call is billed."""
    src, _, dead = _recorded(tmp_path)
    refusal = PromptResult("refusal", "", Usage(), [], error="flagged")
    meter = R.Meter(ScriptedRt({"opus": refusal}), 5)
    s = asyncio.run(R.sample(meter, R.cut(src, tmp_path / "cut", dead), lambda m: None, label="p", binding="opus",
                             n=1))
    assert (s.answered, s.refused, s.directives, meter.calls) == (False, True, [], 1) and s.error


def test_a_turns_tool_calls_are_held_at_the_request_boundary_whatever_limit_the_engagement_sets(tmp_path):
    """With four requests left, calls past the second are refused though the configured limit is a hundred."""
    src, _, dead = _recorded(tmp_path)
    cfg = frozen_cfg()
    cfg["roles"]["planner"] = {**cfg["roles"]["planner"], "max_tool_calls": 100}
    seen: list[str] = []
    rt = ScriptedRt({"opus": called(*[("ledger_view", {"view": "brief"})] * 6, seen=seen)})
    rt.cfg = cfg
    meter = R.Meter(rt, 4)
    asyncio.run(R.sample(meter, R.cut(src, tmp_path / "cut", dead), lambda m: None, label="p", binding="opus", n=1))
    ran = [r for r in seen if "budget" not in r.lower() and not r.startswith("ERROR")]
    assert len(seen) == 6 and len(ran) == 2, seen
    assert len(ran) + 2 <= meter.cap
