"""The Overview: the run with its live workers, goals and phase, the pending gates, and the timeline's last entries."""
from __future__ import annotations

from typing import Any

from magi.commands.core import offered_at
from magi.coordinator.gates import operator_waits
from magi.state import gates as GT
from magi.state import goals as GL
from magi.state import holds as HD
from magi.state import requests as RQ
from magi.state import wakes as W
from magi.state.fold.control import SETTINGS
from magi.state.lines import LINES

from .. import console as C
from ..gates import pending_gates
from . import RUN, Reads, TabView

# the commands the Overview offers: on a session at work, on a goal, and on the engagement whole
COMMANDS = ("steer", "handback", "budget", "retire", "cancel", *offered_at("goal"), "goal-add", "finish", "finish-withdraw")


def build(v: TabView, out: dict[str, Any]) -> None:
    out["a"], _pod = v.actions(slugs=COMMANDS, pod=False)
    out.update(C.run_view(v.state, v.co, v.st.log.last("run.end")), lines=C.timeline(v.st, v.state),
               pending=pending_gates(v.st, v.state, operator_waits(v.d, v.ctx.cfg, v.st)))


# what the pending gates are told from: the policy that decides one reads the findings and the spend, and an answer
# that waits for a pass stands by the records its request names (`requests.began`)
WAITS = frozenset({"gates", "handlers", "engagement", "control", "findings", GT.HISTORY, RQ.REQUESTS, SETTINGS,
                   *RQ.SESSION_ENDS, *W.ENDINGS})
WAITS_INPUTS = {"settings": lambda v: v.settings, "spend": lambda v: HD.overspent(v.state, v.st)}

# the gates; the live workers' rows and what keeps each from starting (`viewmodels.targets`); the goals, the phase and
# how the last run ended; the cleanup owed; the timeline, whose lines name a finding or a dead end alone
OVERVIEW = Reads(WAITS | {
    "coverage", "accounts", "cred_approvals", "listeners", "scope", "target_memory", "attempts", "steers",
    "session_reads", GL.GOALS, GL.GOALS_MET, GL.FINISH, "run.end", "cleanup", "dead_ends", "supports"},
    frozenset({LINES}), {**WAITS_INPUTS, RUN: lambda v: C.run_version(v.co)})


def reads(_v: TabView) -> Reads:
    return OVERVIEW
