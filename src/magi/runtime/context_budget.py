"""A session's context limits and the eviction of its old tool results. docs/architecture/sessions.md ("The context
line") tells the mark, the line and the ceiling, and what happens at each.

The mark and the line are held against the working context, which is the gauge less the fixed prompt. The ceiling is
held against the whole gauge.

The pi extension acts before each model call, under the policies this module puts in the session's environment:
`docker/runner-pi/stop.ts` stops the turn at the line, and `docker/runner-pi/evict.ts` shortens what is sent. The
session file keeps every result. The eviction's boundary moves only every few calls, so that in between the session
sends the prefix its provider has cached.
"""
from __future__ import annotations

import json
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

from magi.config import defaults as D
from magi.mcp import results as R
from magi.mcp.registry import TOOLS, served

from . import health
from .base import Usage
from .prompt import DELIVERABLE, WRAPUP_MARKER

RETIRE_SHARE = 0.4        # the share of the room at which a session retires (the context line)
MARK_SHARE = 0.5          # the share of the line past which new skill material, and a new stage, go to a fresh session
CEILING_SHARE = 0.9       # the share of the reported window, the fixed prompt included, that cuts a session at once
WRAPUP_TOKENS = 12000     # kept between the line and the ceiling for the batch in flight and the wrap-up turn
EVICT_ENV = "MAGI_EVICT"     # the environment variable of the eviction policy
CONTEXT_ENV = "MAGI_CONTEXT"   # the environment variable of the context stop policy
_RESENDS_THINKING = "mistral"   # the provider whose pi transport sends a session's earlier thinking on every call


@dataclass(frozen=True)
class Line:
    """One session's context limits. `lineTokens` in `docker/runner-pi/stop.ts` computes the same line: the two change
    together."""
    tokens: int | None = None               # the cap of working context (`context_retire_tokens`)
    ratio: float | None = RETIRE_SHARE      # of the room
    mark: float = MARK_SHARE                # of the line; 0: no mark
    ceiling: float | None = CEILING_SHARE   # of the whole window
    reserve: int = WRAPUP_TOKENS            # the tokens kept between the line and the ceiling
    fixed: int = 0                          # the fixed prompt in tokens; 0: not measured

    def working(self, used: int) -> int:
        """The working context of a gauge of `used` tokens."""
        return max(0, used - self.fixed)

    def room(self, size: int | None) -> int | None:
        """What a window of `size` tokens leaves beside the fixed prompt; None when no window is reported."""
        return None if not size or size <= 0 else max(0, size - self.fixed)

    def line(self, size: int | None) -> float | None:
        """The context line in tokens of working context. With no window reported only the token cap draws one."""
        if not size or size <= 0:
            return float(self.tokens) if self.tokens else None
        cands = []
        if self.ratio:
            cands.append(self.ratio * max(0, size - self.fixed))
        if self.tokens:
            cands.append(float(self.tokens))
        if self.ceiling:
            cands.append(self.ceiling * size - self.fixed - self.reserve)
        return min(cands) if cands else None

    def ceiling_tokens(self, size: int | None) -> float | None:
        """The context ceiling in tokens of the whole gauge."""
        return self.ceiling * size if self.ceiling and size and size > 0 else None

    def reached(self, usage: Usage) -> str | None:
        """Why the session is at or over its context line; None below it, or when it has no gauge or no line."""
        used = usage.context_used
        if used is None:
            return None
        line = self.line(usage.context_size)
        if line is None:
            return None
        working = self.working(used)
        if working < line:
            return None
        if self.tokens is not None and line == float(self.tokens):
            return f"context {working} (gauge {used}, fixed {self.fixed}) >= retire budget {self.tokens}"
        if usage.context_size:
            return (f"context {working}/{self.room(usage.context_size)} "
                    f"(gauge {used}/{usage.context_size}, fixed {self.fixed}) >= line {line:.0f}")
        return f"context {working} (fixed {self.fixed}) >= line {line:.0f}"

    def over_ceiling(self, usage: Usage) -> str | None:
        """Why the session is at or over its context ceiling; None below it, or when it has no gauge or no ceiling."""
        limit = self.ceiling_tokens(usage.context_size)
        used = usage.context_used
        if limit is None or used is None or used < limit:
            return None
        return f"context {used}/{usage.context_size} >= {self.ceiling:.0%} of the window"

    def past(self, usage: Usage) -> bool:
        """Whether the session has reached the mark; False when it has no gauge, no line or no mark."""
        used = usage.context_used
        if used is None or not self.mark:
            return False
        line = self.line(usage.context_size)
        if line is None:
            return False
        return self.working(used) >= self.mark * line

    def usable(self, size: int | None) -> str | None:
        """Why a window of `size` leaves no room for a line; None when it does, or when no window is reported."""
        if not size or size <= 0:
            return None
        line = self.line(size)
        if self.ceiling is not None and self.ceiling * size <= self.fixed + self.reserve:
            return (f"binding window {size} leaves no line above its fixed prompt and the reserve "
                    f"(fixed prompt {self.fixed}, reserve {self.reserve}, "
                    f"ceiling {self.ceiling * size:.0f})")
        if line is not None and line <= 0:
            return (f"binding window {size} leaves no line above its fixed prompt and the reserve "
                    f"(fixed prompt {self.fixed}, reserve {self.reserve})")
        return None


def line(cfg: dict, role: str | None, *, fixed: int = 0) -> Line:
    """The context limits of a `role` session. `fixed` is its fixed prompt in tokens, 0 when not measured."""
    return Line(D.limit(cfg, role, "context_retire_tokens"), fixed=fixed)


def context_policy(cfg: dict, role: str | None, *, fixed_chars: int = 0, fixed: int = 0,
                   measure: bool = False) -> dict[str, Any]:
    """The policy `docker/runner-pi/stop.ts` reads. `fixed_chars` is the fixed prompt in characters, `fixed` in tokens
    when already measured, and `measure` has the first model call measure it."""
    limits = line(cfg, role)
    return {"retire": limits.ratio, "tokens": limits.tokens or None, "ceiling": limits.ceiling, "reserve": limits.reserve,
            "mark": limits.mark, "fixed_chars": int(fixed_chars), "fixed": int(fixed), "measure": bool(measure),
            "wrapup": WRAPUP_MARKER}


def context_environment(cfg: dict, role: str, *, fixed_chars: int = 0, fixed: int = 0,
                        measure: bool = False) -> dict[str, str]:
    """The environment that carries `context_policy` to the pi extension."""
    return {CONTEXT_ENV: json.dumps(context_policy(cfg, role, fixed_chars=fixed_chars, fixed=fixed,
                                                   measure=measure), separators=(",", ":"))}


def read_context_policy(raw: str | None) -> dict[str, Any] | None:
    """The context stop policy in the JSON of `CONTEXT_ENV`; None when it is unset or unreadable."""
    if not raw:
        return None
    try:
        policy = json.loads(raw)
    except (ValueError, TypeError):
        return None
    return policy if isinstance(policy, dict) else None


def fixed_prompt_tokens(policy: Mapping[str, Any], gauge: int | None, first_chars: int | None) -> int | None:
    """The fixed prompt in tokens: the first model call's gauge times the fixed prompt's share of the characters placed.
    `docker/runner-pi/stop.ts` measures it the same way, rounding included."""
    chars = int(policy.get("fixed_chars") or 0)
    if gauge is None or chars <= 0:
        return None
    total = chars + max(0, int(first_chars or 0))
    if total <= 0:
        return None
    return int(int(gauge) * chars / total + 0.5)


def line_of_policy(policy: Mapping[str, Any] | None, fixed: int = 0) -> Line:
    """The `Line` a context stop policy describes. With `fixed` 0 the fixed prompt is the policy's."""
    p = policy or {}
    fixed = int(fixed or p.get("fixed") or 0)
    ratio = p.get("retire", RETIRE_SHARE)
    mark = p.get("mark", MARK_SHARE)
    ceiling = p.get("ceiling", CEILING_SHARE)
    reserve = p.get("reserve", WRAPUP_TOKENS)
    tokens = p.get("tokens")
    return Line(int(tokens) if tokens else None, None if ratio is None else float(ratio), float(mark),
                None if ceiling is None else float(ceiling), int(reserve), int(fixed))


def over_line(cfg: dict) -> Callable[[str, int, int | None, int, frozenset[str] | None], bool]:
    """The run metrics' test of a model call against the context line (`state.metrics.OverLine`)."""
    def at_line(role: str, sent: int, window: int | None, fixed: int, kinds: frozenset[str] | None) -> bool:
        # a review of deliverables runs under the limits of `roles.deliverable`
        own = DELIVERABLE if kinds and DELIVERABLE in kinds else None
        return line(D.with_limits_of(cfg, role, own), role, fixed=fixed).reached(
            Usage(context_used=sent, context_size=window)) is not None
    return at_line


def eviction(cfg: dict, role: str | None) -> tuple[int, int] | None:
    """(the last tool results kept whole, the completed model calls between two moves of the boundary behind them); None
    while the eviction is off."""
    keep, every = (int(D.limit(cfg, role, key)) for key in ("context_keep_results", "context_evict_every"))
    return (keep, every) if keep > 0 and every > 0 else None


def resends_thinking(cfg: dict, binding: str | None) -> bool:
    """Whether each call sends the earlier thinking again to a provider that needs none back, so that it may be dropped.
    Anthropic needs its signed thinking back intact."""
    return binding is not None and health.provider_of(cfg, binding) == _RESENDS_THINKING


def environment(cfg: dict, role: str, binding: str | None, row: str | None = None) -> dict[str, str]:
    """The environment that carries the eviction policy to `docker/runner-pi/evict.ts`, whose `Policy` tells the keys.
    Empty when the eviction is off or the session has no tool whose result can be read again. Skill material is
    shortened only for a session served the tool that opens it again."""
    numbers = eviction(cfg, role)
    reread = {name: TOOLS[name].reread for name in sorted(served(role, row)) if TOOLS[name].reread}
    if numbers is None or not reread:
        return {}
    policy = {"keep": numbers[0], "every": numbers[1], "reread": reread, "hold": list(R.HELD), "head": R.JOB_HEAD,
              "lines": R.EVICTED}
    if "skill_load" in reread:
        policy["skill"] = R.SKILL
    if resends_thinking(cfg, binding):
        policy["thinking"] = True
    return {EVICT_ENV: json.dumps(policy, separators=(",", ":"))}
