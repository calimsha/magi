"""The knobs of the ledger's control row, each at its start value until a `setting.set` of the log says otherwise. The
limits of a row (`LIMITS`) are no setting of an engagement."""
from __future__ import annotations

from collections.abc import Mapping

from magi.config.defaults import BUDGETS, Knob

LIMITS: Mapping[str, Knob] = {
    "per_facet_attempt_cap": Knob(int, 1, 5, "attempts on one success condition before it is exhausted"),
    "per_target_attempt_cap": Knob(int, 1, 12, "attempts across every objective on one target"),
    "revisit_attempt_budget": Knob(int, 1, 4, "extra attempts a closed row the pass reopens is granted"),
}
KNOBS: Mapping[str, Knob] = {**BUDGETS, **LIMITS}
