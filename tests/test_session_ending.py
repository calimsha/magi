"""Session endings: what each means to the runtime and the coordinator, the harness limit one can name, and the
provider cause read from one."""
import typing

import pytest

from magi.runtime.base import StopReason, Usage
from magi.runtime.ending import (
    Ending,
    Limiter,
    TurnOutcome,
    WorkResult,
)

# ending -> (can_resume, retain_session_reference, stored status) for retired False / True, then
# (unfinished, infrastructure, stopped)
TABLE = {
    "handback":     ((True, False), (True, True), ("done", "retired"), (False, False, False)),
    "parked":       ((True, False), (True, True), ("at-gate", "retired"), (False, False, False)),
    "no_handback":  ((True, False), (True, False), ("no_handback", "no_handback"), (True, False, False)),
    "retired":      ((False, False), (True, True), ("retired", "retired"), (False, False, False)),
    "error":        ((False, False), (True, False), ("failed", "failed"), (True, False, False)),
    "refusal":      ((False, False), (False, False), ("failed", "failed"), (True, False, True)),
    "empty_turn":   ((False, False), (False, False), ("failed", "failed"), (True, False, True)),
    "rate_limited": ((False, False), (False, False), ("rate_limited", "rate_limited"), (True, False, False)),
    # a refused spend (402): unfinished, the binding's (the work moves on at once), never resumed, stored as itself
    "billing":      ((False, False), (False, False), ("billing", "billing"), (True, False, True)),
    "cancelled":    ((False, False), (True, True), ("cancelled", "cancelled"), (True, False, False)),
    "max_turns":    ((False, False), (True, True), ("max_turns", "max_turns"), (True, False, False)),
    "unavailable":  ((False, False), (True, True), ("unavailable", "unavailable"), (True, True, False)),
    "resume_failed": ((False, False), (True, True), ("resume_failed", "resume_failed"), (True, True, False)),
    "not_started":  ((False, False), (True, True), ("not_started", "not_started"), (True, True, False)),
}
COORDINATOR_MADE = ("unavailable", "resume_failed", "not_started")


def test_a_failure_note_says_cancelled_for_a_cancel_and_keeps_another_exceptions_message():
    import asyncio

    from magi.runtime.worker_run import _failure_note
    assert _failure_note(asyncio.CancelledError()) == "cancelled"
    assert _failure_note(RuntimeError("transport closed")) == "RuntimeError: transport closed"
    assert _failure_note(RuntimeError()) == "RuntimeError"


def test_the_set_of_endings_is_the_driver_stop_reasons_the_coordinator_made_ones_and_the_loop_made_ones():
    driver = set(typing.get_args(StopReason)) - {"end_turn"}
    loop = {"handback", "parked", "no_handback", "retired", "empty_turn"}
    assert {e.value for e in Ending} == driver | loop | set(COORDINATOR_MADE) == set(TABLE)


@pytest.mark.parametrize("ending", TABLE)
def test_every_ending_has_its_facts(ending):
    e = Ending(ending)
    (can0, can1), (keep0, keep1), stored, (unfinished, infra, stopped) = TABLE[ending]
    assert (e.can_resume(retired=False), e.can_resume(retired=True)) == (can0, can1)
    assert (e.retain_session_reference(retired=False), e.retain_session_reference(retired=True)) == (keep0, keep1)
    assert (e.unfinished, e.infrastructure, e.stopped) == (unfinished, infra, stopped)
    assert (e.stored_status(retired=False), e.stored_status(retired=True)) == stored
    # the pod jobs stay up exactly while the session can be resumed, read on the turn loop's own retire reason
    assert e.keep_pod_jobs(retire_why=None) is can0
    assert e.keep_pod_jobs(retire_why="context") is can1


def test_the_provider_cause_of_an_ending_is_its_refused_spend_rate_limit_or_the_outage_its_error_names():
    from magi.runtime.ending import CoolCause, provider_cause
    assert provider_cause(Ending.BILLING, None) is CoolCause.BILLING
    assert provider_cause("rate_limited", "429") is CoolCause.RATE_LIMIT
    # an error a session-less caller only saw as text (the planner's and the assistant's DriverError)
    assert provider_cause("error", "turn ended without an answer (billing: 402 API budget exhausted)") is CoolCause.BILLING
    assert provider_cause("error", "turn ended without an answer (rate_limited: 429)") is CoolCause.RATE_LIMIT
    # a ChatGPT subscription's usage limit and a login that needs a fresh sign-in cool the provider as a refused spend
    assert provider_cause("error", "The ChatGPT user has reached their Subscription Sharing usage limit. Ask the user "
                                   "to try again after their usage limit resets or use an API key instead.") is CoolCause.BILLING
    assert provider_cause("error", 'OAuth refresh failed for openai: OpenAI OAuth token request failed (400): '
                                   '{"error": "invalid_grant"}') is CoolCause.BILLING
    assert provider_cause("error", "503 Service Unavailable") is CoolCause.OUTAGE
    assert provider_cause("error", "connect ECONNREFUSED 1.2.3.4:443") is CoolCause.OUTAGE     # a refused connection, no refusal
    # not the provider's: a refusal (its family), empty turns, the infrastructure (the runner cools), a plain error
    assert [provider_cause(e, "503 Service Unavailable") for e in ("refusal", "empty_turn", "unavailable",
                                                                   "resume_failed", "handback")] == [None] * 5
    assert provider_cause("error", "kaboom") is None and provider_cause("error", None) is None


def test_a_result_and_an_outcome_carry_only_an_ending_and_a_limit_of_their_closed_sets():
    r = WorkResult("w", "handler", "opus", "s", "handback", None, Usage(), 1, limiter="stall")     # type: ignore[arg-type]
    assert r.status is Ending.HANDBACK and r.limiter is Limiter.STALL
    with pytest.raises(ValueError):
        WorkResult("w", "handler", "opus", "s", "finished", None, Usage(), 1)     # type: ignore[arg-type]
    with pytest.raises(ValueError):
        TurnOutcome(turns=1, status="finished", err=None, last_text="", session_id="s", retire_why=None,   # type: ignore[arg-type]
                    usage=Usage())
    with pytest.raises(ValueError):                                     # the backend's length stop is no limit
        TurnOutcome(turns=1, status=Ending.RETIRED, err=None, last_text="", session_id="s", retire_why=None,
                    usage=Usage(), limiter="max_turns")   # type: ignore[arg-type]


def test_a_capacity_429_is_the_providers_outage_not_its_rate_limit():
    from magi.runtime.ending import CoolCause, provider_cause
    msg = 'Mistral API error (429): {"object":"error","message":"Not enough capacity available for this request, please retry later'
    assert provider_cause("rate_limited", msg) is CoolCause.OUTAGE
    assert provider_cause(Ending.ERROR, msg) is CoolCause.OUTAGE
    assert provider_cause("rate_limited", "429 Too Many Requests, retry after 30s") is CoolCause.RATE_LIMIT
