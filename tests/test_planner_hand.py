"""The planner's `lead`, `rule` and `rank` tools on a row's facets: each its own record in every mode, and what is
refused."""

import pytest
from fixtures.coordinator import (
    SI,
)
from fixtures.ledger_seed import REPO, cut, seed
from fixtures.planner_session import _ledger, _tools
from fixtures.runtime import fake_hub  # noqa: F401  (autouse: an in-memory hub serves the tools)

from magi.coordinator import checklists as CHK
from magi.coordinator import directives as DR


@pytest.fixture(autouse=True)
def _no_checklist_scan(monkeypatch):
    """The facets opened here by hand are declared by no content: the checklist scan would withdraw them."""
    monkeypatch.setattr(CHK, "scan", lambda c: set())


@pytest.mark.parametrize("mode", ["ctf", "auto", "supervised"])
def test_the_planners_lead_rule_and_rank_are_its_own_records_in_every_mode_and_never_a_card(mode):
    """Holds under `direct` with the three named, `supervised` included."""
    cfg = {"coordinator": {"planner_session": "direct", "planner_directs": ["lead", "rule", "rank"]}}
    for name in ("lead", "rule", "rank"):
        assert DR.applies(name, cfg, mode) is DR.TABLE[name] and DR.carded(name, cfg, mode) is None


def test_the_rule_and_rank_tools_refuse_a_ruling_of_nothing_and_a_facet_ranked_twice(tmp_path):
    d, st = _ledger(tmp_path)
    seed(st, SI)
    _ctx, call = _tools(st, d)
    assert "names the facets it rules on" in call("rule", row=SI)
    assert "no coverage row 10.9.9.9" in call("rule", row="10.9.9.9", accept=["FT-1"])
    assert "each facet once" in call("rank", ids=["FT-1", "FT-1"], reason="the scan first")
    assert call("rule", row=SI, rule_out=[{"id": "FT-1", "reason": "the host filters TCP"}]) == "directed"


def test_the_lead_tool_refuses_a_row_whose_leads_no_session_would_work_saying_what_reopens_it(tmp_path):
    """A closed covered host still takes a lead (the run opens it a row); a set-aside host or closed surface none."""
    d, st = _ledger(tmp_path)
    seed(st, SI)
    parser, _session = cut(st, "xml-parser", "auth-session")
    _ctx, call = _tools(st, d)
    lead = {"claim": "the backup share is readable to guests", "basis": [SI]}
    assert call("lead", row=SI, topic="service", **lead) == "directed"
    for si in (SI, parser):
        st.apply({"kind": "coverage.close", "scope_item": si, "state": "covered", "verdict": "clean"})
    assert call("lead", row=SI, topic="service", **lead) == "directed"
    st.apply({"kind": "coverage.set", "scope_item": SI, "state": "deferred", "note": "the client's own"}, actor="operator")
    for si in (SI, parser):
        said = call("lead", row=si, **lead)
        assert said.startswith("REFUSED: ") and f"{si} is closed" in said
        assert "dead end" in said
    assert call("lead", row=REPO, **lead) == "directed"
