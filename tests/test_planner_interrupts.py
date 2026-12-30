"""The interruption of a row's running handler session (`state/interrupts.py`): the ledger's rule for a steer that
interrupts and for `handler.end`, the planner's bounded per session and per successor."""
import pytest
from fixtures.coordinator import SI
from fixtures.ledger_seed import REPO, cut, mk, refused, reopened, ret, seed, spawn

from magi.state import interrupts as IR

OTHER = "10.0.0.6"
STEER = {"kind": "steer", "scope_item": SI, "text": "the scan has run for an hour: read its output now", "interrupt": True}
RETIRE = {"kind": "handler.end", "scope_item": SI, "how": "retire", "reason": "it repeats one request since #4"}
WRAP_UP = {"kind": "handler.end", "scope_item": SI, "how": "wrap_up", "reason": "F-001 meets the stage's stop condition"}
INTERRUPTIONS = (STEER, RETIRE, WRAP_UP)
NAMES = ("interrupt", "retire", "wrap_up")


def _running(path, mode: str = "ctf"):
    """A ledger at `path` in `mode` with rows SI and OTHER, the handler session of SI running as worker:w1."""
    s = mk(path, mode=mode)
    seed(s, SI, OTHER)
    spawn(s, SI, worker_id="worker:w1")
    return s


def _cut(s) -> str | None:
    """SI's handler row's mark of the planner's interruption (`interrupts.FIELD`)."""
    return next(h for h in s.state["handlers"] if h["scope_item"] == SI).get(IR.FIELD)


# ---------------------------------------------------------------- the ledger's rule


@pytest.mark.parametrize(("ev", "line"), [(STEER, f"steer #1 {SI} (interrupting): "),
                                          (RETIRE, f"planner retire {SI}: {RETIRE['reason']}"),
                                          (WRAP_UP, f"planner wrap-up {SI}: {WRAP_UP['reason']}")], ids=NAMES)
def test_the_store_refuses_a_planners_interruption_in_supervised_mode_and_of_a_row_with_no_running_session(
        tmp_path, ev, line):
    """In `supervised` mode the operator alone stops sessions."""
    s = _running(tmp_path / "supervised", mode="supervised")
    seq = s.state["last_seq"]
    refused(s, {**ev, "actor": "planner"}, match="in supervised mode")
    assert s.state["last_seq"] == seq
    s = _running(tmp_path / "ctf")
    refused(s, {**ev, "scope_item": OTHER, "actor": "planner"}, match=f"no session of {OTHER} runs")
    ret(s, SI)
    refused(s, {**ev, "actor": "planner"}, match=f"no session of {SI} runs")
    spawn(s, SI, worker_id="worker:w2")
    assert s.apply(ev, actor="planner").startswith(line) and _cut(s) == IR.CUT and s.verify()


def test_an_interruption_names_the_row_whose_handler_session_runs_and_bounds_the_planners_alone(tmp_path):
    """A repository with surfaces runs no session of its own: the surface is named."""
    s = _running(tmp_path, mode="supervised")
    for ev in INTERRUPTIONS:
        refused(s, {**ev, "actor": "worker:w1"}, match="coordinator-only")
        s.apply(ev, actor="operator")
    assert _cut(s) is None
    s = _running(tmp_path / "ctf")
    (track,) = cut(s, "auth-session")
    spawn(s, track, worker_id="worker:w2")
    refused(s, {**RETIRE, "scope_item": REPO, "actor": "planner"}, match="worked by its audit surfaces")
    s.apply({**RETIRE, "scope_item": track}, actor="planner")
    assert [h["scope_item"] for h in s.state["handlers"] if h.get(IR.FIELD)] == [track]


@pytest.mark.parametrize("ev", INTERRUPTIONS, ids=NAMES)
def test_a_session_the_planner_interrupted_is_not_interrupted_by_it_again_nor_is_its_successor(tmp_path, ev):
    """Once per session and never two sessions of a row in a row. The bound is ledger state."""
    s = _running(tmp_path)
    s.apply(ev, actor="planner")
    for again in INTERRUPTIONS:
        refused(s, {**again, "actor": "planner"}, match="you interrupted its running session already")
    ret(s, SI)
    spawn(s, SI, worker_id="worker:w1", resume=True)                 # the same backend session, resumed
    refused(s, {**RETIRE, "actor": "planner"}, match="you interrupted its running session already")
    ret(s, SI)
    spawn(s, SI, worker_id="worker:w2")                               # its successor
    assert _cut(s) == IR.AFTER
    for again in INTERRUPTIONS:
        refused(s, {**again, "actor": "planner"}, match="follows one you interrupted")
    ret(s, SI)
    spawn(s, SI, worker_id="worker:w3")
    s = reopened(s, tmp_path)
    assert _cut(s) is None
    s.apply(WRAP_UP, actor="planner")
    assert _cut(s) == IR.CUT
