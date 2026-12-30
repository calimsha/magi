"""What the Planner page and its notes read of the ledger, beside the thread (`web/assistant.py`), which is files. All of it
is text the planner wrote, shown as text."""
from __future__ import annotations

from typing import Any

from magi.state import standing as SD

from . import Fragment, Reads, TabView


def frag_status(v: TabView, out: dict[str, Any]) -> None:
    """What the planner last told the operator of the run; None while it told nothing."""
    out["status"] = SD.status(v.state)


FRAGMENTS: dict[str, Fragment] = {"planner_status": Fragment(frag_status, Reads(frozenset({"planner_status"})))}
