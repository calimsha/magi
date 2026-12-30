"""The planner's session over a real ledger, its turns run with no coordinator: `_turn` runs the one the ledger owes
and records it as the coordinator would."""
import re

import pytest
from fixtures.assistant import ScriptedRt
from fixtures.content import real_skills
from fixtures.coordinator import SI, lab
from fixtures.ledger_seed import seed, turned
from fixtures.worker import text_caller

from magi.coordinator import turns as TU
from magi.coordinator.planner import LlmPlanner
from magi.engagement import threads as TH
from magi.mcp.budget import ToolBudget
from magi.mcp.worker import build_worker_mcp, make_exec, planner_context
from magi.state import EventStore
from magi.state import wakes as W

OTHER = "10.0.0.6"


def _seq(st: EventStore, event: dict) -> int:
    """Apply `event`; its ledger position."""
    st.apply(event)
    return st.state["last_seq"]


def _ledger(tmp_path) -> tuple:
    """A lab scoping two hosts with nothing recorded about them: (engagement directory, its open ledger)."""
    d = lab(tmp_path, hosts=(SI, OTHER))
    return d, EventStore(d)


def _digest(prompt: str) -> list[tuple[int, str]]:
    """The (ledger position, cause) of each line of the digest a turn's prompt carries."""
    return [(int(n), cause) for n, cause in re.findall(r"^#(\d+) (\w+)", prompt, re.MULTILINE)]


def _planner(rt, d) -> LlmPlanner:
    planner = LlmPlanner(rt, d, log=lambda m: None)
    planner.on_event = lambda e: None
    return planner


def _turn(rt, d, st) -> None:
    """The turn the ledger owes the planner, run as the tick starts it; nothing when it owes none."""
    wake = TU.pending(st)
    if wake is not None:
        planner = _planner(rt, d)
        turned(planner, st, wake)


def _tools(st, d, ex=None):
    """The planner's tools over ledger `st` as its hub serves them, called as the model calls them."""
    ctx = planner_context(st, d, real_skills(), ex or make_exec(st, "no-such-pod"),
                          budget=ToolBudget(40, stall_window=0), on_directive=lambda name, args: "directed")
    return ctx, text_caller(build_worker_mcp(ctx))


def _turns(st) -> list[dict]:
    return st.log.events(0, [W.TURN])


def _shadowed(st) -> list[str]:
    return [e["text"] for e in st.log.events(0, ["journal"]) if e["category"] == "planner"]


def _direct(rt: ScriptedRt, *names: str) -> ScriptedRt:
    """`rt` with the planner's session on `direct`, where what `names` lists takes effect."""
    rt.cfg.setdefault("coordinator", {}).update(planner_session="direct", planner_directs=list(names))
    return rt


def _turn_records(d) -> list[dict]:
    """The planner's turn records in its thread, oldest first."""
    return [r for r in TH.records(d, TH.PLANNER) if r["role"] == "planner"]


@pytest.fixture
def seeded(tmp_path) -> tuple:
    """`_ledger` with both its hosts seeded."""
    d, st = _ledger(tmp_path)
    seed(st, SI, OTHER)
    return d, st
