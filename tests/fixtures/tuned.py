"""A constant of the harness set for the rest of a test, in the module that holds it: a wait shortened, a bound lowered.
The suite's `constants` fixture puts every one back as the test ends."""
from dataclasses import replace
from typing import Any

import pytest

from magi.state.modes import MODES

PATCH: list[pytest.MonkeyPatch] = []       # the running test's


def tuned(name: str, value: Any) -> None:
    """`magi.<name>` (`coordinator.stages.STALL_STAGES`) is `value` until the test ends."""
    PATCH[-1].setattr(f"magi.{name}", value)


def revise_rounds(n: int) -> None:
    """Every mode gives a finding `n` revise rounds until the test ends."""
    for mode, facts in MODES.items():
        PATCH[-1].setitem(MODES, mode, replace(facts, revise_rounds=n))       # type: ignore[arg-type]
