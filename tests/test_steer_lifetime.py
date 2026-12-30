"""Standing orders (`state/standing.py`): who records and lifts one, and the limits a planner's steer or stage carries
under sources that resolve."""
from __future__ import annotations

import pytest
from fixtures.coordinator import coordinator, idle_runtime, lab
from fixtures.ledger_seed import seed

from magi.coordinator import directives as DR
from magi.state import Refused
from magi.state import standing as SDG

SI = "10.0.0.5"


def test_only_the_operator_lifts_an_order_and_an_orders_author_and_source_are_the_stores(tmp_path):
    """The planner lifts none, not even its own, and its cap of active orders does not hold back the operator's."""
    d = lab(tmp_path)
    st = seed(d, SI)
    st.apply({"kind": "order.add", "text": "x"}, actor="planner")
    assert st.state["orders"][0]["by"] == "planner"
    with pytest.raises(Refused, match="stamped by the store"):
        st.apply({"kind": "order.add", "text": "y", "by": "operator"}, actor="planner")
    with pytest.raises(Refused, match="source is the planner's"):
        st.apply({"kind": "order.add", "text": "y", "source": "DE-1"}, actor="operator")
    read = {"kind": "order.add", "text": "z", "source": "brief", "sentence": "z"}
    for ev, actor in ((read, "planner"), ({**read, "source": None}, "coordinator"), ({**read, "sentence": None}, "coordinator")):
        with pytest.raises(Refused, match="reading of brief.md"):
            st.apply(ev, actor=actor)
    with pytest.raises(Refused, match="was not read from the brief"):
        st.apply({"kind": "order.withdraw", "id": "O-1"}, actor="coordinator")
    for i in range(SDG.ORDERS_MAX - 1):
        st.apply({"kind": "order.add", "text": f"p{i}"}, actor="planner")
    with pytest.raises(Refused, match="30 standing orders of the planner's"):
        st.apply({"kind": "order.add", "text": "one more"}, actor="planner")
    st.apply({"kind": "order.add", "text": "the operator's"}, actor="operator")
    st.apply({"kind": "order.withdraw", "id": "O-1"}, actor="operator")
    assert len(SDG.active(st.state)) == SDG.ORDERS_MAX and st.verify()


def test_a_limit_resolves_to_its_source_or_the_planners_directive_is_refused(tmp_path):
    """A source is an active order, a section of the rules, the scope, a set RoE key or a standing denial; the
    operator's steer carries no limits."""
    d = lab(tmp_path)
    st = seed(d, SI)
    c = coordinator(d, idle_runtime())
    st.apply({"kind": "order.add", "text": "no brute force"}, actor="operator")
    good = [{"text": "no brute force", "source": "O-1"}, {"text": "scope", "source": "scope"},
            {"text": "a hard stop", "source": "§1"}]
    for name in ("steer", "stage"):
        assert DR.refusal(name, st, {"row": SI, "text": "t", "limits": good}, False, c.eng, c.cfg) is None
    for source, why in (("O-7", "no active standing order"), ("§99", "no section"), ("roe.nope", "set no such key"),
                        ("gate:write marker", "no denial")):
        args = {"row": SI, "text": "t", "limits": [{"text": "x", "source": source}]}
        for name in ("steer", "stage"):
            assert why in (DR.refusal(name, st, args, False, c.eng, c.cfg) or ""), (name, source)
    with pytest.raises(Refused, match="limits are the planner's"):
        st.apply({"kind": "steer", "scope_item": SI, "text": "t", "limits": good}, actor="operator")
    with pytest.raises(Refused, match="no active standing order"):
        st.apply({"kind": "steer", "scope_item": SI, "text": "t", "limits": [{"text": "x", "source": "O-7"}]},
                 actor="planner")
    c.close()
