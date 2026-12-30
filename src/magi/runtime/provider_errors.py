"""What a model provider's error text and the model name it reports say: the stop reason of the failed turn, whether the
provider itself is at fault, how long a rate limit lasts, and whether the binding's model is the one that answered.

The patterns are the providers' own wordings. A text that none of them matches is a plain error."""
from __future__ import annotations

import re

from .base import StopReason

SAFEGUARD_MARKERS = ("safeguards flagged", "cyber-related safeguards", "[cyber]",
                     "flagged for possible cybersecurity risk", "access_programs.cyber", 'stop_reason": "refusal',
                     "guardrail_violation", "blocked by guardrail policy")
# the word on its own, as in `refused by policy`; the word boundaries keep `ECONNREFUSED` out
_REFUSED_WORD = re.compile(r"\brefus(?:al|ed|es|ing)\b")


def is_safeguard_block(text: str) -> bool:
    """Whether an error text tells of a safety block on the provider's side."""
    low = (text or "").lower()
    return any(m in low for m in SAFEGUARD_MARKERS) or bool(_REFUSED_WORD.search(low))


# The provider refuses the account's access: its spend (a credit, a budget, a usage limit) or its login (an OAuth grant
# that needs a fresh sign-in, `invalid_grant`). OpenAI's `insufficient_quota` comes as a 429.
_BILLING = re.compile(r"\b402\b|payment required|insufficient[ _]credit|insufficient_quota|budget exhausted|"
                      r"exceeded your current quota|credit balance is too low|\busage limit\b|\binvalid_grant\b",
                      re.IGNORECASE)
# OpenCode Go's 429 for the spent allowance of one model. It is that model's rate limit, although `_BILLING` would match
# its `usage limit` too.
_MODEL_ALLOWANCE = re.compile(r"\bGoUsageLimitError\b|\bGo usage limit exceeded\b")
ALLOWANCE_WAIT_S = 3600.0     # the wait of a spent allowance whose text names none
# The longest wait a text is believed for: a week, the length of a subscription's weekly limit. Without it an odd number
# in a text would keep the provider out until the operator clears it.
RETRY_MAX_S = 7 * 86400.0
# The provider is down or overloaded, or the network path to it is broken.
_OUTAGE = re.compile(r"\b(?:502|503|504|529)\b|overloaded|service unavailable|bad gateway|gateway timeout|"
                     r"internal server error|econnreset|econnrefused|etimedout|enotfound|eai_again|fetch failed|"
                     r"socket hang up|network error|connection error|connection refused", re.IGNORECASE)
_RETRY_AFTER = re.compile(r"(?:retry[- _]?after|try again in|retry in|retrying in)[\"':=\s]*(\d+(?:\.\d+)?)\s*"
                          r"(ms|milliseconds?|s|secs?|seconds?|m|mins?|minutes?|h|hrs?|hours?|d|days?|w|weeks?)?\b",
                          re.IGNORECASE)


def stop_for_error(msg: str) -> StopReason:
    """The stop reason of a failed turn, from its error text."""
    # the order matters: `connection refused` also reads as a refusal, and a spent allowance as a usage limit
    if is_provider_outage(msg):
        return "error"
    if is_safeguard_block(msg):
        return "refusal"
    if _MODEL_ALLOWANCE.search(msg or ""):
        return "rate_limited"
    if _BILLING.search(msg or ""):
        return "billing"
    low = (msg or "").lower()
    if ("rate" in low and "limit" in low) or "429" in low:
        return "rate_limited"
    return "error"


def is_capacity_limit(msg: str) -> bool:
    """Whether a 429 tells of the provider's own lack of capacity, which is an outage and not the account's rate
    limit."""
    return "not enough capacity" in (msg or "").lower()


def is_provider_outage(msg: str) -> bool:
    """Whether an error text says that the provider is down, overloaded or unreachable."""
    return bool(_OUTAGE.search(msg or ""))


def retry_after(msg: str) -> float | None:
    """The seconds a rate limit asks to wait, at most `RETRY_MAX_S`. None when the text names no wait, except for a
    spent allowance, which then gets `ALLOWANCE_WAIT_S`."""
    m = _RETRY_AFTER.search(msg or "")
    if m is None:
        return ALLOWANCE_WAIT_S if _MODEL_ALLOWANCE.search(msg or "") else None
    unit = (m.group(2) or "s").lower()
    scale = 0.001 if unit == "ms" or unit.startswith("milli") else {
        "m": 60.0, "h": 3600.0, "d": 86400.0, "w": 7 * 86400.0}.get(unit[0], 1.0)
    secs = float(m.group(1)) * scale
    return min(secs, RETRY_MAX_S) if secs > 0 else None


def normalize_model_name(m: str) -> str:
    """A served model's name without its date suffix and context tag: `claude-opus-5-5-20261001[1m]` is
    `claude-opus-5-5`."""
    m = re.sub(r"\[\w+\]$", "", (m or "").strip())
    m = re.sub(r"-\d{8}$", "", m)
    return m


def model_matches(binding_model: str, served: str) -> bool:
    """Whether `served`, a name the backend reports as `provider/id` or as the id alone, is the binding's model."""
    return normalize_model_name(served) in (binding_model, binding_model.split("/", 1)[-1])


def model_mismatch_note(binding_model: str, served: str) -> str:
    return f"served model {normalize_model_name(served)} differs from the binding's {binding_model}"
