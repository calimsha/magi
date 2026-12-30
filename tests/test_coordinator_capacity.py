"""Capacity: a provider's cool-down by cause, and the bindings a role's needs pass over."""
import time

import pytest
from fixtures.coordinator import (
    CFG,
    DELIV,
    FakeRuntime,
    _closing,
    coordinator,
    lab,
)

from magi.coordinator import policy as P
from magi.coordinator.capacity import COOLDOWN_S
from magi.runtime.ending import CoolCause, Ending


@pytest.fixture
def closing(tmp_path):
    """A coordinator over a fresh lab whose sessions answer as in `_closing`, and its runtime."""
    rt = FakeRuntime(_closing)
    return coordinator(lab(tmp_path), rt, DELIV), rt


def test_a_providers_cool_down_is_set_by_its_cause(closing):
    """Billing cools six hours, a rate limit its retry-after (else ten minutes), an outage two minutes; a refusal or
    empty turns cool nothing; a cool-down is only extended."""
    c, _rt = closing
    cap = c.capacity
    now = time.time()
    rate = cap.provider_failed("ds-flash", Ending.RATE_LIMITED, "429 Too Many Requests; retry-after: 42")
    assert rate is not None and rate.cause == "rate_limit" and abs(rate.until - now - 42) < 5
    out = cap.provider_failed("glm", Ending.ERROR, "503 Service Unavailable")
    assert out is not None and out.cause == "outage"
    assert abs(out.until - now - COOLDOWN_S[CoolCause.OUTAGE]) < 5
    assert cap.provider_failed("glm", Ending.REFUSAL, "safeguards flagged this message") is None
    assert cap.provider_failed("glm", Ending.EMPTY_TURN, None) is None and cap.provider_failed("glm", Ending.ERROR, "kaboom") is None
    billing = cap.provider_failed("glm", Ending.BILLING, "402")
    assert cap.provider_failed("mistral-large", Ending.ERROR, "503") is billing and cap.cooling["mistral"].cause == "billing"


@pytest.mark.parametrize("asked", ["retry-after: 1766400000", "try again in 9000h"])
def test_a_rate_limit_that_asks_for_longer_than_any_window_cools_its_provider_a_week_at_most(closing, asked):
    """A date read as seconds must not keep a provider out of every pick: a week is the longest window."""
    c, _rt = closing
    now, week = time.time(), 7 * 86400
    weekly = c.capacity.provider_failed("opus", Ending.RATE_LIMITED, "429 rate limit reached; try again in 160h")
    assert weekly is not None and abs(weekly.until - now - 160 * 3600) < 5
    odd = c.capacity.provider_failed("glm", Ending.RATE_LIMITED, f"429 Too Many Requests; {asked}")
    assert odd is not None and abs(odd.until - now - week) < 5


def _picked(cfg: dict, role: str, **kw) -> str | None:
    bc = P.pick_binding(cfg, role, **kw)
    return bc.name if bc else None


def test_a_binding_known_to_lack_what_a_role_needs_is_skipped_for_that_role_only_and_an_unknown_one_is_kept():
    lacks = {"opus": {"images": False, "context": 200000}}
    assert _picked(CFG, "screen", caps=lacks) == "mistral-large"
    assert _picked(CFG, "planner", caps=lacks) == "opus"                                 # no need declared
    assert _picked(CFG, "screen", caps={}) == "opus"                                     # nothing known: kept
    assert _picked(CFG, "screen", caps={"opus": {"context": 200000}}) == "opus"          # images unknown: kept
    assert _picked(CFG, "screen", stuck=True, caps={"mythos": {"images": False}}) == "opus"   # the escalation too
    assert _picked(CFG, "screen", caps={b: {"images": False} for b in ("opus", "mistral-large", "sonnet")}) is None
