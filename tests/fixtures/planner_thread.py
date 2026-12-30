"""The planner's thread of a lab with two hosts, written by the coordinator's planner step (`_ran`) and read from its
file."""
import asyncio
from pathlib import Path

import pytest
from fixtures.coordinator import SI, woken
from fixtures.ledger_seed import seed
from fixtures.web import PLANNER_ENG, planner_lab

from magi.engagement import threads as TH
from magi.state import EventStore

OTHER = "10.0.0.6"
BASE = PLANNER_ENG


STEP, STEP2 = "write marker", "write marker again"
ORDER = "work the admin API before the public one"


def _lab(tmp_path) -> tuple[Path, Path, EventStore]:
    return planner_lab(tmp_path, SI, OTHER)


@pytest.fixture
def si_seeded(tmp_path) -> tuple[Path, Path, EventStore]:
    """`planner_lab` scoping SI and OTHER, with SI seeded."""
    root, d, st = _lab(tmp_path)
    seed(st, SI)
    return root, d, st


def _seq(st: EventStore, event: dict, actor: str | None = None) -> int:
    """Apply `event` as `actor`; its ledger position."""
    st.apply(event, actor=actor)
    return st.state["last_seq"]


def _gate(st: EventStore, step: str = STEP) -> int:
    return _seq(st, {"kind": "gate.open", "scope_item": SI, "gate_kind": "state-change", "next_step": step})


def _thread(d) -> list[dict]:
    return TH.records(d, TH.PLANNER)


def _ran(c, *ticks) -> None:
    """Do each of `ticks` (a ledger change, or None), then take the coordinator's planner step to its turn's end. `c`
    is closed after the last."""
    try:
        for tick in ticks:
            if tick is not None:
                tick()
            asyncio.run(woken(c))
    finally:
        c.close()
