"""What a row owes and the step it takes (`coordinator.owed`), read from a ledger and a few settings with no
coordinator: the conditions and waits no random ledger reaches, and, for the orders of a flag hunt and a red team,
that a row with work always has a step that starts or a wait on something the ledger holds."""
import os
from datetime import UTC, datetime, timedelta

import pytest
from fixtures.ledger_seed import planned
from fixtures.owed_ledgers import (
    AGAIN,
    HOST,
    REPO,
    ROW,
    hand_ledger,
    in_phase,
    random_ledger,
    scale_ledger,
    session,
)

from magi.clock import utc_stamp
from magi.coordinator import owed as OW
from magi.engagement.loader import load_work
from magi.engagement.profile import StepKind, StepOrder
from magi.state import EventStore
from magi.state import facets as FC
from magi.state import gates as GT
from magi.state import goals as GL
from magi.state import lifecycle as LC
from magi.state import obligations as OB
from magi.state import tracks as TR
from magi.state.fold.coverage import close_hold

DEFAULT, FLAG_HUNT, RED_TEAM = StepOrder(), load_work("flag-hunt").order, load_work("red-team").order


def _read(s: EventStore, st, mp, *, directed=False, by_card=False, now=None, began=None, carded=(),
          closes_out=False) -> OW.Read:
    return OW.Read(s, st, mp, OW.Terms(directed=directed, by_card=by_card,
                                       removes_cleanup=True), now or datetime.now(UTC), began or utc_stamp(), lambda: carded,
                   closes_out)


def _owed(d, si: str, order=DEFAULT, **kw) -> list[tuple[str, str | None]]:
    with EventStore(d, readonly=True) as s, s.borrowed() as (st, mp):
        return [(x.kind, x.waits) for x in OW.owed(_read(s, st, mp, **kw), si, order)]


def _starts(d, si: str, order=DEFAULT, **kw) -> str | None:
    with EventStore(d, readonly=True) as s, s.borrowed() as (st, mp):
        x = OW.step(_read(s, st, mp, **kw), si, order)
        return x.kind if x else None


@pytest.mark.parametrize(("name", "row", "owed"), [
    ("cve", ROW, [("cve", None), ("retry", None)]),
    ("judged", ROW, [("close", None)]),
    ("denied", ROW, [("close", None)]),
    ("kept for live", ROW, [("review", None)]),
    ("ruling", ROW, [("retry", "ruling")]),
    ("answer", ROW, [("retry", "answer")]),
    ("asked", ROW, [("retry", "answer")]),
    ("held", ROW, []),                                            # its work is ended, its close the facet's
    ("reopened", ROW, [("retry", None)]),
    ("consolidation", REPO, [])])                                 # the run does not close out yet
def test_a_row_owes_the_steps_its_records_call_for(tmp_path, name, row, owed):
    assert _owed(hand_ledger(tmp_path, name), row) == owed


def test_a_repository_owes_its_consolidation_once_the_run_closes_out(tmp_path):
    assert _owed(hand_ledger(tmp_path, "consolidation"), REPO, closes_out=True) == [("consolidation", None)]


def test_a_rows_endings_with_no_plan_are_counted_from_its_last_plan_ruling_or_close(tmp_path):
    d = hand_ledger(tmp_path, "ruling")                # one session of the row's first stage, and a facet to rule on
    with EventStore(d) as s:
        def count() -> int:
            return next(r for r in s.state["coverage"] if r["scope_item"] == ROW).get("unplanned", 0)
        assert count() == 1
        for n, end in enumerate(({"waiting_for": "session"}, {"refused_on": "glm", "guardrail_blocked": True}), 2):
            session(s, ROW, n, AGAIN, end)
        assert count() == 1                            # neither a wait nor a refusal is one
        session(s, ROW, 4, AGAIN, {})
        assert count() == 2
        s.apply({"kind": "facet.rule", "scope_item": ROW, "refuse": [{"id": "FT-1", "reason": "it answers on 8080"}]},
                actor="operator")
        assert count() == 0
        session(s, ROW, 5, AGAIN, {})
        assert count() == 1
        session(s, ROW, 6, {"authored": s.state["last_seq"], "producer": "planner"}, {})
        assert count() == 1                            # the planned stage's own ending
        s.apply({"kind": "coverage.close", "scope_item": ROW, "verdict": "clean"}, actor="operator")
        assert count() == 0 and s.verify()


def test_no_order_closes_a_row_before_the_review_its_verdict_owes(tmp_path):
    """`cleaned`: the row's hand-back carried a verdict no reviewer judged."""
    steps: list[StepKind] = [k for k in DEFAULT.steps if k != "close"]
    first = StepOrder(steps=("close", *steps))
    unjudged, judged = hand_ledger(tmp_path / "a", "cleaned"), hand_ledger(tmp_path / "b", "judged")
    assert _owed(unjudged, ROW, first) == _owed(unjudged, ROW) == [("review", None)]
    assert _owed(judged, ROW, first) == [("close", None)]
    assert _owed(unjudged, ROW, StepOrder(steps=("close", *steps), without=("review",))) == [("close", None)]


def test_the_wait_for_the_reading_counts_from_the_run_and_ends_with_its_bound_but_not_under_a_card(tmp_path):
    d = hand_ledger(tmp_path, "ruling")
    late = datetime.now(UTC) + timedelta(hours=1)
    assert _owed(d, HOST, directed=True) == [("first", "reading")]
    assert _owed(d, HOST) == [("first", None)]
    assert _owed(d, HOST, directed=True, now=late) == [("first", None)]
    assert _owed(d, HOST, directed=True, now=late, began=utc_stamp(late.timestamp())) == [("first", "reading")]
    assert _owed(d, HOST, directed=True, now=late, carded={HOST}) == [("first", "reading")]


@pytest.mark.parametrize(("waits", "kind"), [({}, "directed"), ({"waiting_for": "session"}, "waited")])
def test_a_stage_its_hand_back_named_waits_for_the_reading_only_where_the_answer_is_a_card(tmp_path, waits, kind):
    """In supervised mode it is one before the card is there; in any other, an open card of the row's shows it."""
    d = hand_ledger(tmp_path, "ruling")
    late = datetime.now(UTC) + timedelta(hours=1)
    with EventStore(d) as s:
        session(s, HOST, 9, AGAIN, {"next_objective": "map the API", "next_stop_condition": "mapped", **waits})
    assert _owed(d, HOST, directed=True) == [(kind, None)]
    assert _owed(d, HOST, directed=True, by_card=True) == [(kind, "reading")]
    assert _owed(d, HOST, directed=True, by_card=True, now=late) == [(kind, None)]
    for by_card in (True, False):
        assert _owed(d, HOST, directed=True, by_card=by_card, now=late, carded={HOST}) == [(kind, "reading")]


def test_a_stage_the_planner_wrote_waits_for_the_reading_of_a_later_hand_back_that_named_none(tmp_path):
    """The planner's stage stays saved while the row's stage in course goes on and hands back naming nothing."""
    d = hand_ledger(tmp_path, "ruling")
    with EventStore(d) as s:
        session(s, HOST, 9, AGAIN, {"ending": "parked"})
        planned(s, HOST, objective="read the share", stop_condition="read")
        session(s, HOST, 10, {}, {})
    assert _owed(d, HOST, directed=True) == [("directed", "reading")]


def test_a_settling_run_derives_a_rows_cleanup_until_a_session_of_it_came_to_its_end(tmp_path):
    done = in_phase(hand_ledger(tmp_path / "a", "cleaned"), tmp_path / "done", GL.SETTLING)
    cut = in_phase(hand_ledger(tmp_path / "b", "cleanup cut"), tmp_path / "cut", GL.SETTLING)
    assert _starts(cut, ROW) == "cleanup" and _starts(done, ROW) is None
    with EventStore(done) as s:
        s.apply({"kind": "run.end", "status": "paused", "cause": "operator", "why": "stop"})
    assert _starts(done, ROW) == "cleanup"           # the next run derives it once more


def test_on_a_flag_hunt_the_owed_records_start_once_the_work_waits_and_while_the_run_settles(tmp_path):
    d = hand_ledger(tmp_path, "ruling and records")
    assert _owed(d, ROW, FLAG_HUNT) == [("retry", "ruling"), ("records", None)]
    with EventStore(d) as s:
        s.apply({"kind": "facet.rule", "scope_item": ROW, "refuse": [{"id": "FT-1", "reason": "it answers on 8080"}]},
                actor="operator")
    assert _starts(d, ROW, FLAG_HUNT) == "facets" and _starts(d, ROW) == "records"
    assert _starts(in_phase(d, tmp_path / "settling", GL.SETTLING), ROW, FLAG_HUNT) == "records"


def _stuck(s: EventStore, phase: GL.Phase, order: StepOrder, *, directed: bool) -> list[str]:
    """The open rows with work the run's phase may start that neither start nor wait for what the ledger holds."""
    out = []
    with s.borrowed() as (st, mp):
        read = _read(s, st, mp, directed=directed)
        for r in st["coverage"]:
            si = r["scope_item"]
            if LC.done(r) or si in TR.active(st):
                continue
            steps = list(OW.owed(read, si, order))
            waits = {x.waits for x in steps if x.waits is not None}
            held = close_hold(st, mp, si)
            real = {"reading": directed, "answer": bool(GT.unanswered_asks(st, si)),
                    "ruling": bool(FC.waits_for_ruling(st, si, mp))}
            if phase == GL.WORKING:
                # a row whose work may have ended stays open for a facet or a verdict somebody else settles
                over = r.get("carried_verdict") or st.get("cleanup") or r.get("unplanned", 0) > 1
                work = not (over and (held.left or held.alone or r.get("held_verdict")))
            else:
                work = phase == GL.SETTLING and OB.owed(st, mp, si)
            if any(not real[w] for w in waits) or work and not (
                    OW.step(read, si, order) or OW.ending(read, si, order) or waits):
                out.append(f"{si}: {steps} of {dict(r)}")
    return out


@pytest.mark.parametrize("seed", [*range(int(os.environ.get("MAGI_OWED_SEEDS", "24"))), "scale"])
def test_under_the_new_orders_a_row_with_work_starts_a_step_or_waits_for_what_the_ledger_holds(tmp_path, seed):
    made = scale_ledger(tmp_path) if seed == "scale" else random_ledger(tmp_path / "made", int(seed))
    stuck = []
    for phase in (GL.WORKING, GL.SETTLING, GL.FINISHING):
        with EventStore(in_phase(made, tmp_path / phase, phase), readonly=True) as s:
            for name, order in (("flag hunt", FLAG_HUNT), ("red team", RED_TEAM)):
                stuck += [f"{phase}, {name}, directed {on}: {x}" for on in (False, True)
                          for x in _stuck(s, phase, order, directed=on)]
    assert not stuck, "\n".join(stuck)
