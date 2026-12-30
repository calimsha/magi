"""What the operator reads of the planner's work, over a ledger with a facet in every state and of every origin
(`fixtures.plan_ledger`): the facets a closed row was left with, a row its only open lead holds, and where a steer
stands."""

import itertools
from typing import get_args

import pytest
from fixtures.plan_ledger import LEFT, ROW, plan_store

from magi.state import facets as FC
from magi.state import lifecycle as LC
from magi.state import standing as SDG
from magi.state import steers as ST
from magi.state import tracks as TR
from magi.state.views import debrief as DB
from magi.state.views import plan as PL
from magi.state.views import viewed
from magi.web.viewmodels import steer_line


@pytest.fixture
def ledger(tmp_path):
    s, ids = plan_store(tmp_path)
    yield s, ids
    s.close()


def _line(text: str, *words: str) -> str:
    """The one line of `text` that holds every one of `words`."""
    (hit,) = [ln for ln in text.splitlines() if all(w in ln for w in words)]
    return hit


def test_the_debrief_names_the_facets_a_closed_row_was_left_with_and_the_row_that_holds_the_most(ledger):
    s, ids = ledger
    out = viewed(s, "debrief")
    assert f"LEFT OWING on rows closed or set aside: {LEFT}" in out
    assert f"  {LEFT} ({LC.WORDS['operator']['deferred']}): 1 {FC.WORDS[FC.OPEN]}" in out
    assert ids["left"] in _line(out, "operator's lead", "jump host")
    assert "AT THE CEILING" not in out


def test_a_set_aside_row_whose_only_open_work_is_a_lead_is_held_by_the_plan_and_left_owing_in_the_debrief(ledger):
    """A lead is a facet of the row that owes it (`facets.subjects`), so a row with no facet of its own and one lead open
    is a row of the plan, owing it, and the debrief names it among those left owing."""
    s, ids = ledger
    (row,) = [r for r in s.state["coverage"] if r["scope_item"] == LEFT]
    assert not row.get("facets")                                                          # no facet stored on the row
    rows = dict(PL.held(s.state, None))
    assert [f["id"] for f, _ in rows[LEFT]] == [ids["left"]] and [st for _, st in rows[LEFT]] == ["open"]
    assert {"si": LEFT, "counts": {"open": 1}, "owing": [ids["left"]]} in PL.plan(s.state, None)["owing"]
    assert f"LEFT OWING on rows closed or set aside: {LEFT}" in viewed(s, "debrief")


def test_the_debrief_of_one_row_names_no_other_row_that_holds_as_many_facets_as_it_may(ledger, monkeypatch):
    s, _ = ledger
    monkeypatch.setattr(DB, "FACETS_MAX", FC.live(TR.coverage_row(s.state, ROW)))
    assert _line("\n".join(DB.facets_lines(s.state, None)), "AT THE CEILING", ROW)
    assert "AT THE CEILING" in "\n".join(DB.facets_lines(s.state, None, ROW))
    assert "AT THE CEILING" not in "\n".join(DB.facets_lines(s.state, None, LEFT))


def test_the_operator_is_shown_the_planners_orders_and_rank_of_a_row_while_a_planner_directs(ledger):
    s, ids = ledger
    orders = [f"{o['id']} (the planner's limit" for o in SDG.active(s.state) if SDG.author(o) == SDG.PLANNER]
    assert orders
    s.apply({"kind": "facet.rank", "ids": [ids["waiting"]], "reason": "the closest to an answer"}, actor="planner")
    for value, told in (("direct", True), ("off", False), ("direct", True)):
        s.apply({"kind": "setting.set", "key": ST.PLANNER_SESSION, "value": value, "origin": "harness"})
        brief = viewed(s, "spawn-brief", ROW)
        assert [x in brief for x in orders] == [told] * len(orders)
        assert (brief.index(f"  - {ids['waiting']} ") < brief.index(f"  - {ids['open']} ")) is told


def test_a_lead_reads_the_same_in_the_planners_lens_and_in_its_section_alone(ledger):
    s, ids = ledger
    lens, page = (_line(viewed(s, "planner-chain", section=x), f" {ids['left']} [") for x in (None, "findings"))
    assert lens == page and f"row={LEFT}" in page


def test_every_state_and_ruling_of_a_facet_has_words_for_every_audience():
    assert all(FC.WORDS.get(s) for s in FC.STATES)
    record = {"by": "operator", "why": "absent", "reason": "no such port", "row": ROW, "facet": "FT-1"}
    for audience, how in itertools.product(get_args(FC.Audience), (FC.WAITING, *FC.RULED)):
        assert FC.why_words(how, record, audience), (audience, how)


def test_an_accepted_does_not_apply_keeps_its_handlers_reason_from_the_planners_brief_and_shows_it_elsewhere(ledger):
    """An accepting ruling keeps the handler's own words as its reason. The planner's brief says who ruled and the kind;
    the operator's brief, the debrief and the row's own brief say why too."""
    s, ids = ledger
    reason = "the host filters every TCP port"
    assert reason in viewed(s, "brief") and reason not in viewed(s, "planner-brief")        # while it waits
    s.apply({"kind": "facet.rule", "scope_item": ROW, "accept": [ids["waiting"]]}, actor="planner")
    assert f"{ids['waiting']} by the planner" in _line(viewed(s, "planner-brief"), FC.WORDS[FC.RULED_OUT], "absent")
    assert reason not in viewed(s, "planner-brief")
    assert all(reason in viewed(s, lens, row) for lens, row in (("brief", None), ("debrief", None), ("spawn-brief", ROW)))


def test_a_steers_standing_is_waiting_carried_delivered_or_lapsed_by_its_stage(ledger):
    s, _ = ledger
    standing = {x["n"]: x["standing"] for x in PL.steers(s.state)["shown"]}
    assert standing == {1: ST.DELIVERED, 2: ST.LAPSED, 3: ST.LAPSED, 4: ST.CARRIED, 5: ST.WAITING}
    assert s.verify()                                               # the lifted order's stamp replays to the snapshot
    state = s.state
    delivered = ST.marks(state)
    line = {x["n"]: steer_line(x, state, delivered, ROW) for x in state["steers"]}
    assert line[2].endswith("(planner) — lapsed") and line[4].endswith("— carried") and line[5].endswith("— waiting")
    assert line[1].endswith("— delivered")
