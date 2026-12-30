"""Capacity: a provider's cool-down by cause, the sessions a provider may run at once, and the bindings a role's needs
pass over."""
import copy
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
from magi.coordinator.capacity import COOLDOWN_S, Capacity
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


def _capped(log: list[str] | None = None, **providers: dict) -> Capacity:
    """A capacity over the frozen configuration with `providers` declared, a `_` of a name standing for its `-`."""
    cfg = copy.deepcopy(CFG)
    cfg["runtime"]["providers"] = {name.replace("_", "-"): p for name, p in providers.items()}
    return Capacity(cfg, (log if log is not None else []).append)


def _takes(cap: Capacity, role: str, **kw) -> tuple[str, str] | None:
    """The binding `cap` picks for `role`, and how the log names the pick."""
    bc = cap.pick(role, **kw)
    return bc and (bc.name, bc.reason)


@pytest.mark.parametrize(("rate_limit", "beside"), [("model", ("ds-flash", "primary")), ("account", ("glm", "fallback")),
                                                    (None, ("glm", "fallback"))])
def test_a_provider_takes_the_sessions_it_is_allowed_and_the_next_binding_the_rest_until_one_ends(rate_limit, beside):
    """The two bindings of one model count together, and another model of the provider only where the account's
    allowance is shared. A full binding is in no list of cool-downs."""
    cap = _capped(opencode_go={"max_sessions": 2} | ({"rate_limit": rate_limit} if rate_limit else {}))
    cap.reserve("ds-flash")
    assert _takes(cap, "scout") == ("ds-flash", "primary")
    cap.reserve("ds-go")
    assert _takes(cap, "scout") == ("glm", "fallback")
    assert cap.avoid() == set() and cap.cooling_notices() == []
    cap.release("ds-go")
    assert _takes(cap, "scout") == ("ds-flash", "primary")
    cap.reserve("glm-oc")
    assert _takes(cap, "scout") == beside


def test_where_no_binding_is_free_the_first_full_one_is_taken_before_any_that_cools_and_the_log_says_so_once():
    log: list[str] = []
    cap = _capped(log, mistral={"rate_limit": "model", "max_sessions": 1}, anthropic={"max_sessions": 1})
    for b in ("glm", "mistral-large", "opus"):                          # the whole chain of a cve helper
        cap.reserve(b)
    assert [_takes(cap, "cve") for _ in range(2)] == [("glm", "primary (full)")] * 2
    assert len([x for x in log if "used anyway" in x and "glm" in x]) == 1
    cap.provider_failed("glm", Ending.RATE_LIMITED, "429")
    assert _takes(cap, "cve") == ("mistral-large", "fallback (full)")
    cap.provider_failed("mistral-large", Ending.ERROR, "503")           # the provider, both its models
    assert _takes(cap, "cve") == ("opus", "fallback (full)")
    cap.provider_failed("opus", Ending.ERROR, "503")
    assert _takes(cap, "cve") == ("glm", "primary (cooling down)")


def test_a_stuck_rows_escalation_passes_over_a_full_binding():
    cap = _capped(anthropic={"max_sessions": 1})
    assert _takes(cap, "handler", stuck=True) == ("opus", "stuck-escalation")
    cap.reserve("sonnet")
    assert _takes(cap, "handler", stuck=True) == ("glm", "primary")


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
