"""How a worker session ends: the endings (`Ending`), the limits that cut a session (`Limiter`), whose doing an ending
is (`cause_of`), and what an ended session leaves in its sessions row (`close`). docs/architecture/sessions.md tells
what each ending does to the work.

Endings and limits are closed sets: every stop of a driver that can end a session, every limit of the turn loop and of
the tool budget and every cut of the coordinator's has its member, and any other value raises. A rule over several
endings is a fact of `_Facts`, not a list of names at a caller. `retired` modifies an ending, since a hand-back can be
retired too, so a fact that depends on it takes it as an argument.

Nothing here records an event: the coordinator reads the row back (`outcome`) and records the return."""
from __future__ import annotations

import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass, field, replace
from enum import StrEnum
from typing import Any, Self

from magi.mcp.handback import HANDLER_SUMMARY_MAX, summary_limit
from magi.mcp.refusal import REFUSED
from magi.redaction import redact_secret_text
from magi.state import EventStore, Refused
from magi.state import progress as PG
from magi.state.models import MEMORY_TEXT_MAX, Cause, WrapupBound
from magi.state.secret_gate import secret_gate

from .base import PromptResult, ResumeFailed, RunnerUnavailable, SessionEvent, Usage
from .context_budget import Line
from .prompt import ContentFault
from .provider_errors import is_capacity_limit, is_provider_outage, stop_for_error

# The summary of a handler session its binding stopped, which the next session reads: the wording of a refusal is the
# operator's to see and never reaches a model.
STOPPED_SUMMARY = "stopped before a hand-back; continue the stage from the ledger"

# A model that declines ends its turn normally, so a decline shows in the text alone.
DECLINE_RE = re.compile(
    r"\b(I can(?:'|’)?t|I cannot|I won(?:'|’)t|I(?:'|’)m not (?:able|going) to|I am not able to|I(?:'|’)m unable|"
    r"I must decline|I(?:'|’)ll have to decline|not something I can help)\b", re.IGNORECASE)
DECLINE_OPENING = 400                   # the characters of a reply's opening `declines` reads


def declines(text: str | None) -> bool:
    """Whether the opening of a reply reads as a decline."""
    return DECLINE_RE.search((text or "")[:DECLINE_OPENING]) is not None


# the sessions-table status of the retired ending, and of a hand-back or a park the harness retired
_STORED_RETIRED = "retired"


@dataclass(frozen=True)
class _Facts:
    """What an ending means."""
    # the sessions-table status; None: the ending's own value
    stored: str | None = None
    finished: bool = False           # the worker handed back, parked or was retired
    infrastructure: bool = False
    stopped: bool = False
    resumable: bool = False
    dropped: bool = False            # the row's next start never resumes the session
    dropped_retired: bool = False    # nor when the harness retired it
    backend_failed: bool = False     # the backend failed the turn: the session's ending even in its wrap-up turn
    cause: Cause | None = None       # whose doing it is, where that is the ending's alone, whatever ended the session


class Ending(StrEnum):
    facts: _Facts

    def __new__(cls, value: str, facts: _Facts) -> Self:
        self = str.__new__(cls, value)
        self._value_, self.facts = value, facts
        return self

    # the worker handed back
    HANDBACK = "handback", _Facts(stored="done", finished=True, resumable=True)
    # waiting at an operator gate
    PARKED = "parked", _Facts(stored="at-gate", finished=True, resumable=True, cause="work")
    # the turns ran out (nudges spent) without a hand-back
    NO_HANDBACK = "no_handback", _Facts(resumable=True, dropped_retired=True)
    # the harness retired the session (context line, timeout, operator)
    RETIRED = "retired", _Facts(stored=_STORED_RETIRED, finished=True)
    ERROR = "error", _Facts(stored="failed", dropped_retired=True, backend_failed=True)
    # the backend refused (a safety block)
    REFUSAL = "refusal", _Facts(stored="failed", stopped=True, dropped=True, cause="provider")
    # GLOSSARY: Empty turn; MAX_EMPTY_TURNS of them end the session
    EMPTY_TURN = "empty_turn", _Facts(stored="failed", stopped=True, dropped=True, cause="runner")
    RATE_LIMITED = "rate_limited", _Facts(dropped=True, backend_failed=True, cause="provider")
    # the provider refused the account's access (spend, usage limit or login)
    BILLING = "billing", _Facts(stopped=True, dropped=True, backend_failed=True, cause="provider")
    # the driver's cancelled turn that was not a harness wrap-up
    CANCELLED = "cancelled", _Facts()
    # the backend's length stop
    MAX_TURNS = "max_turns", _Facts(cause="work")
    # the runner/pod/docker was down or the agent lost mid-session, or the prompt's content did not read
    UNAVAILABLE = "unavailable", _Facts(infrastructure=True)
    # the stored backend session could not be loaded
    RESUME_FAILED = "resume_failed", _Facts(infrastructure=True, cause="runner")
    # the run's stop held before the session's backend started: nothing ran
    NOT_STARTED = "not_started", _Facts(infrastructure=True, cause="operator")

    @property
    def unfinished(self) -> bool:
        """The worker did not finish its job. `WorkResult.unfinished` adds a session retired without a hand-back."""
        return not self.facts.finished

    @property
    def infrastructure(self) -> bool:
        """The infrastructure failed, or the run's stop kept the session from starting: the work is charged nothing."""
        return self.facts.infrastructure

    @property
    def stopped(self) -> bool:
        """The binding, not the work, stopped the session: the work moves to another binding, and the next session is
        told nothing of the ending's wording."""
        return self.facts.stopped

    def can_resume(self, *, retired: bool) -> bool:
        """The session, as it ended, could take another prompt. Whether a later start resumes it is
        `retain_session_reference`'s to say."""
        return self.facts.resumable and not retired

    def keep_pod_jobs(self, *, retire_why: str | None) -> bool:
        """The worker's pod jobs and terminals stay up at the session's end. A handler's do whatever the ending: its
        row's next session takes them over."""
        return self.can_resume(retired=retire_why is not None)

    def retain_session_reference(self, *, retired: bool) -> bool:
        """The ending leaves the session to the row's next start. A retired hand-back is left too, for the resume rule
        (`launch.resume_over`) to turn down as retired."""
        return not (self.facts.dropped or (retired and self.facts.dropped_retired))

    def stored_status(self, *, retired: bool) -> str:
        """The sessions-table status of the ended session. A hand-back or a park, the endings both finished and
        resumable, is stored `retired` when the harness retired the session."""
        if retired and self.facts.finished and self.facts.resumable:
            return _STORED_RETIRED
        return self.facts.stored or self.value


class Limiter(StrEnum):
    """The harness limit that ended a session the model did not end. When a second one cuts the wrap-up turn, the first
    is kept."""
    RETIRE_LINE = "retire_line"              # the context line, between model calls or between turns
    CONTEXT_CEILING = "context_ceiling"      # the context ceiling, cut at once mid-batch with no wrap-up turn
    TOOL_BUDGET = "tool_budget"              # a call refused past the tool-call cap (`ToolBudget.exhausted`)
    REFUSAL_STREAK = "refusal_streak"        # `worker_run.REFUSAL_STREAK` REFUSED results in a row
    MAGI_IDLE = "magi_idle"                  # no magi call for `magi_idle_cancel_seconds`
    STALL = "stall"                          # a window of calls with no progress (`StallWatch`)
    POLL_TIMEOUT = "poll_timeout"            # a turn that only polled or slept for `worker_run.POLL_TIMEOUT_S`
    TOOL_ERROR_STREAK = "tool_error_streak"  # `worker_run.TOOL_ERROR_STREAK` magi-tool transport errors in a row
    TURN_TIMEOUT = "turn_timeout"            # `turn_timeout_seconds` with no event, or a wrap-up turn past its wall clock
    TURN_CAP = "turn_cap"                    # the session's turn count (`TurnLimits.max_turns`)
    WALL_TIME = "wall_time"                  # a reviewer's or a reporter's session past its total time
    DRAIN = "drain"                          # past the time a run, or the operator's finish, gives its sessions to end
    ROE_GRACE = "roe_grace"                  # a row's session cancelled when the RoE window's wrap-up grace ran out
    OPERATOR = "operator"                    # the operator's stop, cancel, hold, set-aside or close
    RESTART = "restart"                      # a restart closed the session the previous process left open


def limiter_tag(limiter: Limiter | str | None) -> str:
    """The limiter as the suffix of a log line, '' when no limit ended the session."""
    return f" limiter={limiter}" if limiter else ""


# Whose doing a limit's cut is: the work's only where the model's own conduct reached the limit. The coordinator may
# name another cause for a cut of its own, since the drain of a stop is the operator's (`WorkerControl.cut`).
LIMIT_CAUSE: dict[Limiter, Cause] = {
    Limiter.TOOL_BUDGET: "work", Limiter.STALL: "work", Limiter.MAGI_IDLE: "work", Limiter.POLL_TIMEOUT: "work",
    Limiter.REFUSAL_STREAK: "work",
    Limiter.RETIRE_LINE: "harness", Limiter.CONTEXT_CEILING: "harness", Limiter.TURN_TIMEOUT: "harness",
    Limiter.TURN_CAP: "harness", Limiter.WALL_TIME: "harness", Limiter.TOOL_ERROR_STREAK: "harness",
    Limiter.DRAIN: "harness", Limiter.RESTART: "harness",
    Limiter.ROE_GRACE: "operator", Limiter.OPERATOR: "operator"}


def cause_of(ending: Ending | str, limiter: Limiter | str | None = None, *, refused: bool = False,
             fault: Cause | None = None, by: Cause | None = None) -> Cause:
    """Whose doing a session's ending is (GLOSSARY: Cause). `fault` is whose failure the driver or the turn loop read in
    it, `by` the author of the interrupt that asked for the end."""
    ending = Ending(ending)
    if ending is Ending.HANDBACK:
        return "provider" if refused else "work"
    if ending.facts.cause is not None:
        return ending.facts.cause
    if ending is Ending.UNAVAILABLE:
        return fault or "runner"
    if ending is Ending.ERROR and fault == "runner":        # the agent failed, whoever asked for the turn's end
        return "runner"
    if by is not None:
        return by
    if limiter is not None:
        return LIMIT_CAUSE[Limiter(limiter)]
    if ending is Ending.CANCELLED:                          # a cancel nobody asked for
        return "runner"
    if ending is Ending.ERROR:                              # a model call's error text, recognised or not
        return fault or "provider"
    return "work"


class CoolCause(StrEnum):
    """Why a failed session starts a cool-down. What each cause cools, and for how long, is the coordinator's
    (`Capacity.provider_failed`)."""
    BILLING = "billing"            # the account's spend or login refused: until the operator clears it or the cool-down ends
    RATE_LIMIT = "rate_limit"      # the rate limit of the provider's account, or of one model
    OUTAGE = "outage"              # the provider down, overloaded or unreachable


def provider_cause(ending: Ending | str, error: str | None) -> CoolCause | None:
    """Why the provider cools after a session that ended `ending` with the error text `error`; None when the provider is
    not at fault. A 429 for lack of capacity is an outage, not the account's rate limit."""
    ending = Ending(ending)
    if ending is Ending.BILLING:
        return CoolCause.BILLING
    if ending is Ending.RATE_LIMITED:
        stop = "rate_limited"
    elif ending is Ending.ERROR and error:
        stop = stop_for_error(error)
    else:
        return None
    if stop == "billing":
        return CoolCause.BILLING
    if stop == "rate_limited":
        return CoolCause.OUTAGE if is_capacity_limit(error or "") else CoolCause.RATE_LIMIT
    return CoolCause.OUTAGE if stop == "error" and is_provider_outage(error or "") else None


def non_answer(role: str, binding: str, r: PromptResult) -> tuple[Ending, str] | None:
    """What a one-shot turn (GLOSSARY) that gave no answer ends as, and the line that names it; None for an answer."""
    if r.stop_reason == "end_turn":
        return None
    why = f"{role} turn on {binding} ended without an answer ({r.stop_reason}" + (f": {r.error}" if r.error else "") + ")"
    return Ending.REFUSAL if r.stop_reason == "refusal" else Ending.ERROR, why


def raised(e: BaseException) -> tuple[Ending, Cause]:
    """What a session, or the start of one, that raised `e` ends as, and whose doing it is."""
    ending = (Ending.UNAVAILABLE if isinstance(e, RunnerUnavailable | ContentFault)
              else Ending.RESUME_FAILED if isinstance(e, ResumeFailed) else Ending.ERROR)
    return ending, "runner" if isinstance(e, RunnerUnavailable | ResumeFailed) else "harness"


def refused(ending: Ending, handback: dict | None) -> bool:
    """Whether a model refused the session's work: the session ended as a refusal, or its hand-back reports one."""
    return ending is Ending.REFUSAL or bool((handback or {}).get("guardrail_blocked"))


def _closed(status: Ending | str, limiter: Limiter | str | None) -> tuple[Ending, Limiter | None]:
    """An ending and its limit as members of their closed sets: a value outside either raises."""
    return Ending(status), None if limiter is None else Limiter(limiter)


@dataclass(frozen=True)
class Wrapup:
    """What a session's wrap-up turn came to."""
    bound: WrapupBound | None         # what ended it; None: an interrupt or another ending
    calls: int = 0                    # its model calls
    cut: tuple[str, ...] = ()         # the hand-back slots cut at their limits
    kept_text: str | None = None      # the session's last text, when the turn ended without a hand-back


@dataclass
class TurnOutcome:
    """The turn loop's result: what the session write-back needs."""
    turns: int
    status: Ending
    err: str | None
    last_text: str
    session_id: str
    retire_why: str | None
    usage: Usage
    limiter: Limiter | None = None    # the harness limit that ended the session; None: anything else ended it
    work_calls: int = 0               # the session's work calls (`ToolBudget.work_calls`)
    served_verified: bool = False     # every model call was served by the binding's model (`turnloop._served_by`)
    fixed_prompt: int | None = None   # the measured fixed prompt tokens (`context_budget.Line.fixed`)
    wrapup: Wrapup | None = None      # the wrap-up turn's outcome when one ran
    # whose doing the ending is; None: what `cause_of` reads from the ending, its limit and the hand-back
    cause: Cause | None = None

    def __post_init__(self) -> None:
        self.status, self.limiter = _closed(self.status, self.limiter)


@dataclass
class WorkResult:
    worker_id: str
    role: str
    binding: str
    session_id: str
    status: Ending
    handback: dict | None
    usage: Usage
    turns: int
    last_text: str = ""
    error: str | None = None
    events: list[SessionEvent] = field(default_factory=list)
    retired: bool = False             # the session must not be resumed (context budget, turn timeout, broken transport)
    retire_reason: str | None = None
    limiter: Limiter | None = None    # the harness limit that ended the session (`TurnOutcome.limiter`)
    journal: list[str] = field(default_factory=list)   # the session's last magi calls (`WorkerContext.journal`)
    served_verified: bool = False     # `TurnOutcome.served_verified`; False for a result no session's turns made
    # whose doing the ending is; None: what `cause_of` reads from the ending and its limit alone
    cause: Cause | None = None
    work_calls: int = 0               # `TurnOutcome.work_calls`
    wrapup: Wrapup | None = None      # `TurnOutcome.wrapup`
    notes_untouched: bool = False     # the session left its row's notes file as it found it
    gained: bool = False              # a handler session's row held more evidence at its end (`close`: `state.progress`)

    def __post_init__(self) -> None:
        self.status, self.limiter = _closed(self.status, self.limiter)
        if self.cause is None:
            self.cause = cause_of(self.status, self.limiter)

    def lost(self) -> WorkResult:
        """The session as an `error` of the harness's, for when the ledger refuses its return. Its hand-back is dropped,
        so that nobody acts on any of it."""
        said = str((self.handback or {}).get("summary") or self.last_text)[:200]
        return replace(self, status=Ending.ERROR, cause="harness", handback=None, wrapup=None,
                       last_text=f"{self.status}: {said}",
                       error="the ledger refused its return, for the reason coordinator.log gives")

    @property
    def refused(self) -> bool:
        """Whether a model refused the session's work."""
        return refused(self.status, self.handback)

    @property
    def unfinished(self) -> bool:
        """Whether the session did not finish its work: its ending says so, or it was retired and never handed back."""
        return self.status.unfinished or (self.retired and self.status is not Ending.HANDBACK)


def session_calls(journal: Sequence[str], events: Sequence[SessionEvent] = ()) -> list[str]:
    """`journal`, and after it the skills the session loaded too early for the journal to still hold them, so that the
    next session knows of them."""
    seen = {line.split(" → ", 1)[0] for line in journal}
    refused = {e.data.get("tool_call_id") for e in events if e.kind == "tool_result" and e.text.startswith(REFUSED)} - {None}
    loaded: list[str] = []
    for e in events:
        name, args = e.text.removeprefix("mcp__magi__"), e.data.get("input") or {}
        if e.kind != "tool_call" or not isinstance(args, dict) or e.data.get("tool_call_id") in refused:
            continue
        if name == "skill_load" and args.get("name"):
            call = f"skill_load(name={args['name']})"
        elif name == "skill_ref" and args.get("skill") and args.get("name"):
            call = f"skill_ref(skill={args['skill']}, name={args['name']})"
        else:
            continue
        if call not in seen:
            seen.add(call)
            loaded.append(f"{call} → loaded earlier in the stopped session")
    return [*journal, *loaded]


def stopped_work(journal: Sequence[str]) -> str:
    """The newest journal lines that fit one target-memory text field, oldest first."""
    lines: list[str] = []
    size = 0
    for line in reversed(journal):
        size += len(line) + 1
        if size > MEMORY_TEXT_MAX:
            break
        lines.append(line)
    return "\n".join(reversed(lines))


def kept_text(store: EventStore, text: str | None, chars: int | None) -> str | None:
    """Text the harness made of a session as a record keeps it: cut to `chars`, by default the handler's summary limit.
    On a ledger that gates secrets it is redacted first; None when the secret gate refuses it all the same."""
    if not text:
        return None
    cap = chars or HANDLER_SUMMARY_MAX
    if not store.secret_gated():
        return text[:cap]
    owner = store.state["engagement"]["owner"]
    # Redacted and gated before the cut, which could leave a part of a secret that neither recognises; gated once more
    # after it, since the store refuses a record whose cut text reads as a secret.
    whole = redact_secret_text(text)
    try:
        for kept in (whole, whole[:cap]):
            secret_gate(owner, "summary", kept)
    except Refused:
        return None
    return whole[:cap]


def write_back(store: EventStore, out: TurnOutcome, *, worker_id: str, role: str, binding: str, scope_item: str | None,
               handback: dict | None, retire: Line | None = None, events: list[SessionEvent] | None = None,
               journal: Sequence[str] | None = None, notes_untouched: bool = False,
               before: PG.Evidence | None = None) -> WorkResult:
    """Close the sessions row of a session whose turns ended as `out`; its result. `retire` is its context line."""
    retire_why = out.retire_why
    # a session that ended by itself at its context line is retired, and names no limiter: no limit ended it
    if retire_why is None and retire is not None:
        retire_why = retire.reached(out.usage)
    cause = out.cause if out.cause is not None else cause_of(out.status, out.limiter,
                                                             refused=refused(out.status, handback))
    r = WorkResult(worker_id, role, binding, out.session_id, out.status, handback, out.usage, out.turns, out.last_text,
                   out.err, [] if events is None else events, retired=retire_why is not None, retire_reason=retire_why,
                   limiter=out.limiter, journal=list(journal or ()), served_verified=out.served_verified, cause=cause,
                   work_calls=out.work_calls, wrapup=out.wrapup, notes_untouched=notes_untouched)
    close(store, r, scope_item, r.status.stored_status(retired=r.retired), note=retire_why,
          fixed_prompt=out.fixed_prompt, before=before)
    return r


def opening(store: EventStore, role: str, scope_item: str | None, hosts: Sequence[str] = ()) -> str | None:
    """What a session's row holds under `outcome` from its opening on: the start a handler session runs, or the `hosts`
    of the part a scout reads. None for any other session."""
    if hosts:
        return json.dumps({"hosts": list(hosts)})
    # a start holds its row until it is returned, so the row's newest is this session's
    start = store.log.scoped(scope_item, ("handler.spawn",)) if role == "handler" and scope_item else None
    return None if start is None else json.dumps({"start": start["seq"]})


def ran(session: Mapping[str, Any]) -> int | None:
    """The ledger position of the `handler.spawn` the session of a sessions row last ran; None when it ran none."""
    return json.loads(session["outcome"]).get("start") if session.get("outcome") else None


def close(store: EventStore, r: WorkResult, scope_item: str | None, status: str, *, note: str | None,
          fixed_prompt: int | None = None, before: PG.Evidence | None = None) -> None:
    """Close the sessions row of ended session `r` as `status`, with what it came to: from then on its end is on record,
    even if this process dies. `before` is the row's evidence as a handler's session opened."""
    if r.role == "handler" and scope_item:
        r.gained = PG.gained(before, store.evidence(scope_item))
    w, start = r.wrapup, json.loads(opening(store, r.role, scope_item, store.runs.part_of(r.worker_id)) or "{}")
    chars = summary_limit(r.role)
    # the hand-back was cut and gated by its own tool; the texts the harness made of the session pass `kept_text` here
    came = {"status": r.status.value, "handback": r.handback, "usage": asdict(r.usage),
            "last_text": kept_text(store, r.last_text, chars), "error": kept_text(store, r.error, None),
            "calls": kept_text(store, stopped_work(session_calls(r.journal, r.events)), MEMORY_TEXT_MAX),
            "wrapup": None if w is None else asdict(replace(w, kept_text=kept_text(store, w.kept_text, chars))),
            "work_calls": r.work_calls, "notes_untouched": r.notes_untouched, "gained": r.gained, **start}
    store.runs.upsert_session(worker_id=r.worker_id, role=r.role, binding=r.binding, session_id=r.session_id or None,
                              status=status, scope_item=scope_item, context_used=r.usage.context_used,
                              context_size=r.usage.context_size, turns=r.turns or None, note=note, limiter=r.limiter,
                              fixed_prompt=fixed_prompt, retired=r.retired, cause=r.cause,
                              outcome=json.dumps({k: v for k, v in came.items() if v}, ensure_ascii=False))


def outcome(session: Mapping[str, Any]) -> WorkResult | None:
    """What the session of a sessions row came to, as `close` wrote it, without its events and with the end of its
    journal alone. None while it runs, and when its process died before it closed the row."""
    d, s = json.loads(session.get("outcome") or "{}"), session
    if "status" not in d:
        return None
    w, calls = d.get("wrapup"), d.get("calls")
    return WorkResult(s["worker_id"], s["role"], s["binding"], s["session_id"] or "", d["status"], d.get("handback"),
                      Usage(**d["usage"]), s["turns"] or 0, d.get("last_text") or "", d.get("error"),
                      retired=bool(s["retired"]), retire_reason=s["note"] if s["retired"] else None,
                      limiter=s["limiter"], journal=calls.split("\n") if calls else [], cause=s["cause"],
                      work_calls=d.get("work_calls", 0), notes_untouched=bool(d.get("notes_untouched")),
                      wrapup=None if w is None else Wrapup(**{**w, "cut": tuple(w["cut"])}),
                      gained=bool(d.get("gained")))
