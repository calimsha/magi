"""The next stage of a coverage row, one entry in the `stages` section (`state/fold/stages.py`, `state/staged.py`): what
writes and takes it out, what the records' lines, the run metrics and the `next` lens say of it, and its order."""
from datetime import timedelta
from typing import Any, get_args

import pytest
from fixtures.ledger_seed import mk, on_a_line, planned, reopened, ret, seed, spawn, step_facet

from magi.clock import parse_stamp
from magi.state import Refused
from magi.state import gates as GT
from magi.state import staged as SG
from magi.state import wakes as W
from magi.state.metrics import metrics
from magi.state.models import StageEntry
from magi.state.views import viewed
from magi.state.views.planner import reading

SI, OTHER, THIRD, FOURTH = "10.0.0.5", "10.0.0.6", "10.0.0.7", "10.0.0.8"
OBJECTIVE, STOP = "Fingerprint the admin panel behind the login", "its framework and version known"
STAGE = {"objective": OBJECTIVE, "stop_condition": STOP, "skill": "web-recon", "refs": ["discovery-fingerprinting"]}
RELAY, RELAYED = "Relay the captured hash to the file server\nthen list its shares", "a relayed session, or refused"


def _directed(s) -> list[dict]:
    """The planner's and the operator's stages no session has started, in the section's order."""
    return [e for e in s.state.get(SG.SECTION) or () if SG.planners(e)]


def _stage(s, si: str = SI, **fields) -> tuple[int, str]:
    """The planner's stage of row `si` (`fields` over STAGE's): (the ledger position it was recorded after, the
    store's line of it)."""
    return planned(s, si, **{**STAGE, **fields})


def test_a_second_stage_of_a_row_replaces_the_first_and_each_line_names_the_stage_it_replaces(tmp_path):
    """A row's entry holds its newest stage whole, the hand-back's kept beneath it; each record's line names the stage it
    replaces."""
    s = mk(tmp_path)
    seed(s, SI, OTHER)
    spawn(s, SI)
    ret(s, SI, next_objective="enumerate the API routes", next_stop_condition="each route listed")
    first, named = _stage(s)
    assert on_a_line(named, SI, OBJECTIVE, STOP, "web-recon", "hand-back")
    second, replaced = _stage(s, objective=RELAY, stop_condition=RELAYED, skill=None, refs=[], needs_port="shell",
                              needs_gui=True)
    assert on_a_line(replaced, SI, RELAY.splitlines()[0], RELAYED, f"#{first}")
    assert "then list its shares" not in replaced and "web-recon" not in replaced
    other = _stage(s, OTHER)[1]
    assert on_a_line(other, OTHER, OBJECTIVE, STOP, "web-recon") and "#" not in other and "hand-back" not in other
    entry = SG.entry(s.state, SI)
    assert entry is not None and entry["ts"]
    assert {k: v for k, v in entry.items() if k not in ("ts", "default_stage")} == {
        "scope_item": SI, "by": SG.PLANNER, "read": "replaced", "facets": [step_facet(s, SI)], "objective": RELAY,
        "stop_condition": RELAYED, "refs": [], "needs_port": "shell", "needs_gui": True, "after_seq": second, "at": second}
    beneath = entry["default_stage"]
    assert (beneath["by"], beneath["stage"]["by"], beneath["stage"]["objective"]) == (
        SG.PLANNER, SG.HANDBACK, "enumerate the API routes")
    assert [e["scope_item"] for e in _directed(s)] == [SI, OTHER]
    s = reopened(s, tmp_path)
    assert SG.entry(s.state, SI) == entry


def test_an_entry_keeps_its_stages_limits_until_an_answer_names_others(tmp_path):
    """The limits of a stage stand in its row's entry, through a reopen of the ledger and an amend that names none, and
    an amend that names some replaces them; a keep carries none, and one under an order that is not active is refused."""
    s = mk(tmp_path)
    seed(s, SI)
    first, other = {"text": "read only", "source": "§2"}, {"text": "stay on this host", "source": "scope"}

    def limits() -> list[dict] | None:
        return (SG.entry(s.state, SI) or {}).get("limits")

    def answer(how: str, **fields) -> dict:
        return {"kind": "coverage.stage", "scope_item": SI, "how": how, **fields}
    _stage(s, limits=[first])
    s = reopened(s, tmp_path)
    s.apply(answer("amend", note="start with the login form"), actor="planner")
    assert limits() == [first]
    s.apply(answer("amend", limits=[other]), actor="planner")
    assert limits() == [other]
    for said, why in ((answer("keep", limits=[first]), "carries no stage"),
                      (answer("amend", limits=[{"text": "x", "source": "O-7"}]), "no active standing order")):
        with pytest.raises(Refused, match=why):
            s.apply(said, actor="planner")
    assert limits() == [other] and s.verify()


def test_a_resume_that_begins_the_stage_its_rows_entry_holds_takes_it_out_and_one_that_goes_on_leaves_it(tmp_path):
    """A resume that goes on with its stage leaves the row's entry; one that begins the stage held (`authored` its `at`)
    takes it out."""
    s = mk(tmp_path)
    seed(s, SI)
    spawn(s, SI, session_id="sess-1")
    ret(s, SI, ending="parked", session_id="sess-1")
    at, _ = _stage(s, SI)
    assert "leaves the entry" in spawn(s, SI, resume=True, session_id="sess-1")
    ret(s, SI, ending="parked", session_id="sess-1")
    assert "taken out" in spawn(s, SI, OBJECTIVE, STOP, resume=True, session_id="sess-1", authored=at)
    assert _directed(s) == [] and s.state["handlers"][0]["objective"] == OBJECTIVE and s.verify()
    assert metrics(s)["planner_stage"] == {"stages": 1, "ran": 1, "overtaken": 0}


def test_a_stage_recorded_before_a_records_stage_stays_through_its_spawns_and_goes_with_the_spawn_that_runs_it(tmp_path):
    """The planner's stage stays through a spawn of a stage aside and through its resume, which names no stage, and goes
    with the spawn that runs it."""
    s = mk(tmp_path)
    seed(s, SI)
    at, _ = _stage(s, SI)
    entry = SG.entry(s.state, SI)
    spawn(s, SI, "Settle what the row owes", stage="aside", session_id="sess-1")
    ret(s, SI, ending="parked", session_id="sess-1")
    spawn(s, SI, "Settle what the row owes", resume=True, session_id="sess-1")
    ret(s, SI, session_id="sess-1")
    assert SG.entry(s.state, SI) == entry
    s.rebuild()
    assert SG.entry(s.state, SI) == entry and s.verify()
    assert f"#{at}" in spawn(s, SI, OBJECTIVE, STOP, staged=at, authored=at)
    assert _directed(s) == [] and "stages" not in s.state and s.verify()
    assert [e.get("stage") for e in s.log.events(at, ("handler.spawn",))] == ["aside", "aside", None]
    assert metrics(s)["planner_stage"] == {"stages": 1, "ran": 1, "overtaken": 0}


def test_a_stage_recorded_right_after_an_observation_is_counted_run_by_the_spawn_that_ran_it(tmp_path):
    """The run metrics place a stage after the event before it in the whole ledger, observations included though they read
    none."""
    s = mk(tmp_path)
    seed(s, SI)
    s.apply({"kind": "map.upsert_host", "host": "10.0.0.9"})
    at, _ = _stage(s, SI)
    assert "taken out" in spawn(s, SI, OBJECTIVE, STOP, staged=at, authored=at)
    assert SG.entry(s.state, SI) is None
    ret(s, SI, **HANDBACK)
    assert metrics(s)["planner_stage"] == {"stages": 1, "ran": 1, "overtaken": 0}


HANDBACK = {"next_objective": RELAY, "next_stop_condition": RELAYED, "next_skill": "ad-attacks",
            "next_refs": ["relay"], "next_cleanup": ["fix-1"], "next_needs_gui": True}


def _entry(s, si: str = SI) -> dict[str, Any]:
    """Row `si`'s entry in the stages, which the test expects to exist."""
    entry = SG.entry(s.state, si)
    assert entry is not None
    return entry


def test_the_newer_of_the_planners_stage_and_a_hand_backs_stands_in_the_stages_entry_of_the_row(tmp_path):
    """Of the planner's stage and a hand-back's, the one recorded later is the row's entry, whole; `SG.planners` is false
    of a hand-back's."""
    s = mk(tmp_path)
    seed(s, SI)
    spawn(s, SI)
    ret(s, SI, **HANDBACK)
    at = _entry(s)["after_seq"]
    assert _entry(s) == {"scope_item": SI, "by": SG.HANDBACK, "objective": RELAY,
                        "stop_condition": RELAYED, "skill": "ad-attacks", "refs": ["relay"], "cleanup": ["fix-1"],
                        "needs_gui": True, "after_seq": at, "at": at, "ts": _entry(s)["ts"]}
    assert _directed(s) == []
    s.rebuild()
    assert _entry(s)["objective"] == RELAY and s.verify()
    assert "replaces the stage" in _stage(s, SI, objective=OBJECTIVE)[1]
    assert _directed(s)[0]["objective"] == OBJECTIVE and _entry(s)["by"] == SG.PLANNER
    s.rebuild()
    assert _entry(s)["objective"] == OBJECTIVE and s.verify()
    # a hand-back of the row's own stage naming one again replaces the planner's
    spawn(s, SI, OBJECTIVE, STOP)
    line = ret(s, SI, next_objective="map the shares", next_stop_condition="shares listed")
    assert "replaces the planner's stage" in line
    e = _entry(s)
    assert (e["by"], e["objective"], e["at"]) == (SG.HANDBACK, "map the shares", e["after_seq"]) and s.verify()


def test_a_hand_back_of_the_row_s_own_stage_that_names_none_clears_a_hand_back_s_entry(tmp_path):
    """A hand-back of the row's own stage that names none and reports no refusal clears a hand-back's entry, not the
    planner's."""
    s = mk(tmp_path)
    seed(s, SI)
    spawn(s, SI, session_id="sess-1")
    ret(s, SI, **HANDBACK)
    at = _entry(s)["after_seq"]
    assert _entry(s)["by"] == SG.HANDBACK
    spawn(s, SI, RELAY, RELAYED, resume=True, session_id="sess-1")       # a resume leaves the entry
    line = ret(s, SI, ending="handback", session_id="sess-1")
    assert "clears the stage" in line
    assert SG.entry(s.state, SI) is None and s.verify()
    s.rebuild()
    assert SG.entry(s.state, SI) is None and s.verify()
    # the planner's entry is not cleared by such a hand-back
    _stage(s, SI)
    spawn(s, SI, "fresh own stage", "done", session_id="sess-2")
    ret(s, SI, ending="handback", session_id="sess-2")
    assert _entry(s)["by"] == SG.PLANNER and s.verify()
    # and a spawn that runs the hand-back's stage takes it out
    ret(s, SI, **HANDBACK)
    at = _entry(s)["after_seq"]
    assert "taken out" in spawn(s, SI, RELAY, RELAYED, authored=at)
    assert SG.entry(s.state, SI) is None and s.verify()
    # the cleared entry was taken out, not replaced: the run metrics count no overtaken for it
    assert metrics(s)["planner_stage"] == {"stages": 1, "ran": 1, "overtaken": 1}


def test_the_metrics_count_the_stages_the_planner_wrote_and_not_its_word_to_anothers_or_the_operators(tmp_path):
    s = mk(tmp_path)
    seed(s, SI)
    spawn(s, SI)
    ret(s, SI, **HANDBACK)
    s.apply({"kind": "coverage.stage", "scope_item": SI, "how": "keep"}, actor="planner")
    assert "taken out" in spawn(s, SI, RELAY, RELAYED, authored=_entry(s)["at"])
    assert metrics(s)["planner_stage"] == {"stages": 0, "ran": 1, "overtaken": 0}
    ret(s, SI, **HANDBACK)
    _stage(s, SI)
    s.apply({"kind": "coverage.stage", "scope_item": SI, "how": "replace", **STAGE}, actor="operator")
    s.apply({"kind": "coverage.stage", "scope_item": SI, "how": "clear"}, actor="operator")
    assert metrics(s)["planner_stage"] == {"stages": 1, "ran": 1, "overtaken": 2}


def test_a_hand_back_that_did_not_run_the_row_s_own_stage_writes_no_entry(tmp_path):
    """A hand-back writes its stage only if its session ran the row's own, it names no `next_live` one and it reports no
    refusal, or is blocked on a prerequisite."""
    s = mk(tmp_path)
    seed(s, SI, OTHER)
    _stage(s, SI)
    _stage(s, OTHER)
    spawn(s, SI, "settle what the row owes", stage="aside")
    line = ret(s, SI, **HANDBACK)
    assert "its stage is the row's next" not in line and _entry(s, SI)["by"] == SG.PLANNER
    spawn(s, OTHER, "retest the login form", "retested", worker_id="worker:w1")
    line = ret(s, OTHER, next_objective=RELAY, next_stop_condition=RELAYED, refused_on="glm")
    assert "its stage is the row's next" not in line and _entry(s, OTHER)["by"] == SG.PLANNER
    ret(s, OTHER, next_objective=RELAY, next_stop_condition=RELAYED, blocked_on="a lease")
    assert _entry(s, OTHER)["by"] == SG.HANDBACK
    spawn(s, OTHER, "another own stage", "done")          # an unnamed fresh spawn leaves the entry
    ret(s, OTHER, next_objective="use the live target", next_stop_condition="done", next_live=True)
    assert _entry(s, OTHER)["objective"] == RELAY and s.verify()
    s.rebuild()
    assert [_entry(s, si)["objective"] for si in (SI, OTHER)] == [OBJECTIVE, RELAY] and s.verify()


def test_the_next_lens_and_the_planners_reading_name_a_stage_by_its_author(tmp_path):
    """The `next` lens and the planner's reading say whose a row's next stage is, in words of each author's own, and how
    long ago it was written; the reading names the record an answer names, but for the operator's stage."""
    assert set(SG.WHOSE) == set(get_args(StageEntry.model_fields["by"].annotation))
    assert len(set(SG.WHOSE.values())) == len(SG.WHOSE)
    s = mk(tmp_path)
    seed(s, SI, OTHER, THIRD, FOURTH)
    _stage(s, SI)
    s.apply({"kind": "coverage.stage", "scope_item": OTHER, "how": "replace", **STAGE}, actor="operator")
    spawn(s, THIRD)
    ret(s, THIRD, **HANDBACK)
    s.apply({"kind": "stage.set", "scope_item": FOURTH, "entry": {"objective": OBJECTIVE, "stop_condition": STOP}})
    rows = {SI: SG.PLANNER, OTHER: SG.OPERATOR, THIRD: SG.HANDBACK, FOURTH: SG.COORDINATOR}
    assert {si: _entry(s, si)["by"] for si in rows} == rows
    now = max(at for si in rows if (at := parse_stamp(_entry(s, si)["ts"]))) + timedelta(minutes=41)
    lens = viewed(s, "next", now=now)
    assert viewed(s, "rehydrate", now=now).count("41m ago)") == viewed(s, "planner-chain", now=now).count("41m ago)") == 4
    for si, by in rows.items():
        assert on_a_line(lens, SG.WHOSE[by], f"(recorded after #{_entry(s, si)['after_seq']}, 41m ago)")
        with s.pinned():
            read = reading(s.state, {}, s.projected(GT.HISTORY), {si: []}, saved=W.saved(s, [si]), planner=True, now=now)
        assert on_a_line(read, SG.WHOSE[by], _entry(s, si)["objective"].splitlines()[0], "written 41m ago")
        assert ("answer it `of` #" in read) is (by != SG.OPERATOR)


def test_the_next_lens_shows_a_candidates_stage_until_a_spawn_that_runs_it_takes_it_out(tmp_path):
    """The `next` lens shows under a candidate its stage, the objective's first line alone, until a spawn that runs it
    takes the entry out."""
    s = mk(tmp_path)
    seed(s, SI, OTHER)
    first, _ = _stage(s, SI, objective=RELAY)
    second, _ = _stage(s, OTHER)
    lens = viewed(s, "next")
    assert on_a_line(lens, SG.WHOSE[SG.PLANNER], f"(recorded after #{first})",
                     f"Relay the captured hash to the file server (stop: {STOP}; skill web-recon)")
    assert on_a_line(lens, SG.WHOSE[SG.PLANNER], f"(recorded after #{second})", OBJECTIVE)
    assert "then list its shares" not in lens
    spawn(s, SI, RELAY, STOP, authored=first)
    ret(s, SI)
    lens = viewed(s, "next")
    assert f"(recorded after #{first})" not in lens and on_a_line(lens, f"(recorded after #{second})", OBJECTIVE)


def test_rows_staged_out_of_key_order_read_back_as_recorded_and_the_ledger_verifies(tmp_path):
    """The stages keep the order a replay of the log folds them in: a replacement stands where the one it replaces stood,
    a row staged anew comes last."""
    s = mk(tmp_path)
    seed(s, SI, OTHER, THIRD)
    for si in (THIRD, SI, OTHER):
        _stage(s, si)
    _stage(s, SI, objective=RELAY)
    assert [e["scope_item"] for e in _directed(s)] == [THIRD, SI, OTHER] and s.verify()
    s = reopened(s, tmp_path)
    spawn(s, SI, RELAY, STOP, authored=_entry(s, SI)["at"])
    ret(s, SI)
    _stage(s, SI)
    assert [e["scope_item"] for e in _directed(s)] == [THIRD, OTHER, SI] and s.verify()
    s = reopened(s, tmp_path)
    assert [e["scope_item"] for e in _directed(s)] == [THIRD, OTHER, SI]
