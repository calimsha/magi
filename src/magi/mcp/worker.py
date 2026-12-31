"""The tools of one worker session, served as an MCP app of its own: what the session holds (`WorkerContext`), what its
calls decide by (`InForce`) and the wrapper its calls run in (`_wrap`). docs/architecture/worker-tools.md tells the order
of a call and of its checks.

- The address of the app holds a random token and is the session's identity (`hub.WorkerHub`).
- A refusal or a failure is an ordinary text result, so that the model reads the reason: `REFUSED:` for the exceptions of
  `REFUSALS`, `ERROR:` for any other.
- No tool takes an event: each builds the ones it records (ADR-0002).
- A thread cannot be killed, so a call that was cancelled, or whose session ended, has to stop itself: a pod call looks
  for the stop signal, and a tool asks `WorkerContext.live` before it writes to the ledger."""
from __future__ import annotations

import asyncio
import contextlib
import contextvars
import functools
import inspect
import json
import logging
import re
import threading
import time
from collections import deque
from collections.abc import Callable, Collection, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, cast

import anyio
from mcp.server.mcpserver import Context, MCPServer
from mcp.server.mcpserver.exceptions import ToolError, UnexpectedToolError
from mcp.server.mcpserver.tools import Tool as MCPTool
from mcp.server.mcpserver.utilities.func_metadata import FuncMetadata
from mcp.server.transport_security import TransportSecuritySettings
from mcp.types import CallToolResult, InputRequiredResult
from pydantic import ValidationError, create_model
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from magi.addresses import is_network
from magi.callstop import CALL_STOPPED
from magi.config import defaults as D
from magi.config import schema
from magi.engagement.deliverables import audience, deliverable_set
from magi.engagement.loader import EngagementError, engagement_from, read_doc
from magi.engagement.models import Engagement, Roe, ScanPolicy, ScopeEntry, has_gateway, side_container
from magi.engagement.profile import (
    Audience,
    OwnerProfile,
    WorkProfile,
    gate_policy_in_force,
    scan_in_force,
    unknown_hosts_in_force,
)
from magi.engagement.render import Hit
from magi.engagement.scope_order import held_behind
from magi.engagement.settings import recorded_engagement
from magi.exec import gateway, takein
from magi.exec import side as SD
from magi.exec.extract import placeholder
from magi.exec.extract.walk import Line
from magi.exec.pipelines import Policy, policy_in_force
from magi.exec.ratebucket import RateBucket, bucket_of, rate_bucket
from magi.exec.scope import Class, ScopeCheck, Verdict
from magi.exec.service import CallStopped, ExecError, ExecRefused, ExecService, stop_point
from magi.redaction import redact_free_text, redact_secret_text, redact_tool_input
from magi.skills import topics
from magi.skills.service import Open, SkillError, SkillsService
from magi.state import EventStore, Refused
from magi.state import gate_ask as GA
from magi.state import gates as GT
from magi.state import holds as HD
from magi.state import models as M
from magi.state import picks as PK
from magi.state import tracks as TR
from magi.state.fold.control import recorded_settings
from magi.state.fold.gates import opens
from magi.state.fold.registry import records
from magi.state.listeners import pools_from, restricted_to
from magi.state.listeners import taken as taken_ports
from magi.state.modes import MODES, Contact, GatePolicy, UnknownHostsPolicy, undeclared, withdrawn
from magi.state.runs import JOB_DIR

from . import (
    accountguard,
    autoingest,
    credguard,
    loginguard,
    registry,
    tools_artifacts,
    tools_bloodhound,
    tools_checks,
    tools_console,
    tools_cve,
    tools_exec,
    tools_gui,
    tools_history,
    tools_ledger,
    tools_pipelines,
    tools_planner,
    tools_probe,
    tools_requests,
)
from . import handback as HB
from . import logins as LG
from .budget import StallCall, ToolBudget
from .calltext import CallText, Login
from .guard import Asking, Guard, Ruling
from .panes import display_field, drive_display, hold_field, in_order
from .refusal import ERROR, REFUSED, FormatRefused, ToolRefused
from .results import (
    STEER,
    STEER_END,
    feedback_part,
    planner_part,
    same_run,
    shape,
    unmarked,
    with_note,
)

log = logging.getLogger(__name__)

DRIVER = "coordinator"       # the worker id of the harness's pipeline driver, which records as the coordinator
RESULT_CHARS = 8_000         # characters of a tool result a worker is shown, unless its work or the call asks for more
WAIT_MARGIN_S = 20.0         # a clamped wait returns this long before the turn deadline: room to read it and hand back

# How a scope refusal opens: an exclusion, a destination the scope does not declare, and one that could not be compared
# with an exclusion or a held target (`Verdict.unread`).
OUT_DENIED = "out of scope (denied)"
OUT_UNDECLARED = "out of scope (unknown destination, not declared in scope)"
OUT_UNREAD = "scope check not completed (the pod did not answer a lookup)"
_ALLOWED = ("Only scope.in targets, what they resolve to inside the pod (a private or docker address only when scope.in "
            "names it), the pod's own addresses, declared tooling hosts and operator-allowed destinations may be contacted")
# ctf auto-scope (`add`): the undeclared destinations one call may reach, counted over all its checks. A check that
# would exceed it is refused and records none.
AUTO_SCOPE_MAX = 25


def held_refusal(v: Verdict) -> str:
    """The refusal of a destination that a target held back by the scope order covers (`Verdict.held`)."""
    e = cast(ScopeEntry, v.held)
    after, one = ", ".join(e.after or ()), len(e.after or ()) == 1
    return (f"{v.reason}. {e.value} waits for {after} to be finished and {'its' if one else 'their'} findings "
            f"reviewed: no request goes to it from this row. Record in your hand-back's notes what you would test "
            f"there; {e.value}'s own row works it once the order lifts. Do not reshape the call to get past this check.")


def _denied(v: Verdict) -> str:
    return f"{OUT_DENIED}: {v.reason}. The engagement excludes it: do not contact it."


# What a session reads of a destination that `scope.TABLE` refuses outright, by its class.
_OUTRIGHT: Mapping[Class, Callable[[Verdict], str]] = {
    "unread": lambda v: (f"{OUT_UNREAD}: {v.reason}. Nothing was contacted, and this excludes nothing: the call is decided "
                         "afresh once the pod answers. Make it again in a moment; if it is refused the same way, carry on "
                         "with work that needs no such lookup and say so in your hand-back."),
    "held": held_refusal, "excluded": _denied, "random": _denied,
}
_NO_RESHAPE = "Do not reshape the command to get past this check."
# Of a program's source, in which no value is followed to where it goes.
_PAYLOADS = (" A payload the program sends a target, and no host it connects to, stands in a file the program reads, or in the "
             "address of the request that carries it (http://target/fetch?url=<payload>).")


@dataclass
class _Call:
    """A call in flight. Its thread stops at its next pod call or `WorkerContext.live` once the task that awaits it
    (`stop`) or its session (`session`) has ended."""
    session: threading.Event
    stop: threading.Event = field(default_factory=threading.Event)
    counted: list[str] = field(default_factory=list)      # the hosts ctf auto-scope counted for it (`AUTO_SCOPE_MAX`)
    # the steps of the gates whose approval the line being checked passed on: its other checks pass on it too (`once.read`)
    granted: list[str] = field(default_factory=list)
    held: list[tuple[int, str]] = field(default_factory=list)      # by line, those of every line whose use is not written yet
    line: int = 0                                         # the line of its text that is being checked
    # by line, the uses its passing rulings leave, written once the checks have passed (`goes_on`)
    passed: list[tuple[int, Callable[[], None]]] = field(default_factory=list)
    typed: list[tuple[int, str | None]] = field(default_factory=list)     # by line, what the display's field then holds
    # the parts of a batch that ran, each as the call it stands for; None: no batch
    ran: list[tuple[registry.Tool, dict[str, Any]]] | None = None
    # the gate answers it was given: each is delivered only when the result sent carries its words (`_wrap`)
    answers: list[GateAnswer] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)        # what its result ends with
    # the refusals that a rule of engagement gave its checks, each with the rule: one that its result tells is recorded
    ruled: dict[str, tuple[str, str | None]] = field(default_factory=dict)

    def stopped(self) -> bool:
        return self.stop.is_set() or self.session.is_set()


# The call the running task or thread serves: the tools of one message run concurrently, and each sees only its own.
_CALL: contextvars.ContextVar[_Call | None] = contextvars.ContextVar("magi_call", default=None)


def _covering(host: str) -> str:
    """What a cap refusal suggests asking for instead of many hosts like `host`: a CIDR for an address, else the domain
    above the name, while that domain still holds a dot."""
    if is_network(host):
        return "<CIDR>"
    parent = host.split(".", 1)[1] if host.count(".") >= 2 else ""
    return f"*.{parent}" if parent else "*.<domain>"


_MAGI_TOOL = re.compile(r"mcp__magi__([a-z0-9_]+)")   # the one name shape magi.ts lets through


def is_magi_tool(name: str) -> bool:
    """Whether `name` is exactly `mcp__magi__<tool>` with a declared tool; a name that merely contains one is not."""
    m = _MAGI_TOOL.fullmatch(name or "")
    return m is not None and m.group(1) in registry.TOOLS


@dataclass
class ProbeSpec:
    """The conformance probe a session of role `probe` serves: its tool, the colour `probe_image` shows (None: the tool
    picks one and sets it here) and the word `probe_refusal` carries."""
    tool: str
    colour: str | None = None
    nonce: str | None = None


@dataclass
class TurnGuard:
    """What the turn guard reads of a session's magi calls (`runtime.turnloop`)."""
    refusal_streak: int = 0                 # refused results in a row
    last_result: str | None = None          # ok | refused | format | error
    last_call_at: float | None = None       # `time.monotonic()` of the last start or end of a call
    calls_inflight: int = 0                 # while there is one, the session is not idle, however long it waits

    def begin(self) -> None:
        self.calls_inflight += 1
        self.last_call_at = time.monotonic()

    def end(self) -> None:
        self.calls_inflight -= 1
        self.last_call_at = time.monotonic()

    def result(self, kind: str) -> None:
        """A refusal extends the streak and any other result ends it, a `format` one too: the worker cures it by
        rewriting its text."""
        self.refusal_streak = self.refusal_streak + 1 if kind == "refused" else 0
        self.last_result = kind


@dataclass
class CallTally:
    """What a session's magi calls came to, counted by the results they returned: a cancelled call returns none and is
    not counted."""
    calls: int = 0
    errored: int = 0
    refused: dict[str, int] = field(default_factory=dict)       # by tool, a `FormatRefused` among them

    def result(self, tool: str, *, refused: bool = False, errored: bool = False) -> None:
        self.calls += 1
        self.errored += errored
        if refused:
            self.refused[tool] = self.refused.get(tool, 0) + 1


# (worker id, document, what in its text had it refused: empty once it is written)
OnDeliverable = Callable[[str, str, Sequence[Hit]], None]
# what waits to be told a session: its text, or its text with the claim told whether it reached the session; None for nothing
Steers = str | tuple[str, Callable[[bool], None] | None] | None


@dataclass(frozen=True)
class GateAnswer:
    """The gate pass's answer to a call that waited for a gate: the decision as the ledger reads it (`form`), its words,
    and `deliver`, told whether the result that carries them reached the session."""
    form: GT.Standing
    words: str
    deliver: Callable[[bool], None]

    @property
    def approved(self) -> bool:
        return self.form == "stands"


@dataclass
class WorkerContext:
    worker_id: str
    role: str
    scope_item: str | None
    store: EventStore
    exec: ExecService
    skills: SkillsService
    aside: ExecService | None = None        # the side container's (`place`); None where the kind of work has none
    on_handback: Callable[[str, dict], None] | None = None
    on_verdict: Callable[[str, dict], None] | None = None
    on_deliverable: OnDeliverable | None = None
    # the planner's proposal: (command line, why) → what the card says; ToolRefused when the line is not accepted
    on_propose: Callable[[str, str], str] | None = None
    # the planner's directive: (directive, its checked arguments) → what the model reads of it
    on_directive: Callable[[str, dict[str, Any]], str] | None = None
    in_run: bool = True                     # False: a planner's turn outside a run, which is served no directive
    on_refusal: Callable[[str], None] | None = None   # each refusal's text, for the coordinator log
    on_notice: Callable[[str], None] | None = None    # what the harness did for the session unasked, for the coordinator log
    # the steers pending for the session as a call begins: their text, or the text with the claim that `_wrap` settles
    steer_poll: Callable[[], Steers] | None = None
    # … and what the operator wrote to the session while the call ran, asked as its result goes back
    message_poll: Callable[[], Steers] | None = None
    reads: frozenset[str] = frozenset()     # the hosts whose reading a scout records: those of its part
    # why no helper of a role starts for the session's row now, None while one would. Without this hook no helper is
    # booked, since no pass would start it
    no_helper: Callable[[str], str | None] | None = None
    # the session recorded what a pass acts on; called from a tool's thread or from the event loop
    pass_due: Callable[[], None] | None = None
    # why no planner reads a handler's question now, None while one does; without this hook none does
    planner_reads: Callable[[], str | None] | None = None
    # waits for the decision of a gate, given as (row, step), for worker `worker_id`: None when none came within
    # `coordinator.gates.ANSWER_S` of the opening. Only a handler's session has it
    gate_answer: Callable[[tuple[str, str], str], GateAnswer | None] | None = None
    # what each gate of another row that the session was told to wait for asks about (`waits_for`)
    waited: list[dict[str, list[str]]] = field(default_factory=list)
    refused_ports: set[int] = field(default_factory=set)         # the ports the session was refused as another row's
    handbacks: list[dict] = field(default_factory=list)
    wrapping_up: bool = False                                    # the turn is the session's wrap-up turn
    wrapup_cut: set[str] = field(default_factory=set)            # hand-back slots cut at their limit in that turn
    # the session's context is past the mark up to which it takes new skill material (`context_budget.Line.past`)
    context_late: bool = False
    budget: ToolBudget = field(default_factory=ToolBudget)
    # the skill material the session holds: what its first message carried and what its skill calls opened
    opened: set[Open] = field(default_factory=set)
    max_tool_result_chars: int = RESULT_CHARS
    max_result_chars_cap: int = 32_000                           # what a call's max_chars may ask for (`_budget_chars`)
    scope: ScopeCheck | None = None                              # None: calls are not scope-checked
    in_force: InForce | None = None                              # None: the fields stay as given
    # the names a cve session's advisory_fetch alone reads; never in `scope`, so no command or other tool reaches them
    advisory_read: frozenset[str] = frozenset()
    # the vendor advisory names a session of another role never reaches undeclared, whatever the unknown-host policy
    vendor: frozenset[str] = frozenset()
    eng_dir: Path | None = None
    _last_screenshot: bytes | None = None                         # the sha256 of the last screenshot
    gui: Any = None                                              # the GuiService, made at its first use
    scope_unknown: UnknownHostsPolicy = "refuse"                 # what is done with undeclared destinations (`_enforce`)
    probe: ProbeSpec | None = None
    turn_deadline: float | None = None                           # `time.monotonic()` when the turn ends if no event comes
    roe: Roe | None = None
    no_access: bool = False                                      # whether the gate policy denies an ask for an access
    pipeline_policy: Policy = field(default_factory=Policy)
    proof_floor: str = "off"                                     # the lowest severity that needs a checked proof
    # whether the operator decides the creation of an object its author cannot remove
    unremovable_asks: bool = True
    finding_sections: tuple[str, ...] = tuple(D.FINDING_SECTIONS)   # the headings a finding draft fills
    listener_pools: dict[str, list[int]] = field(default_factory=lambda: pools_from({}))
    listener_published: list[int] | None = None                  # the only bookable ports; None: any
    # the gate kinds the policy approves by itself: a credential that waits for that decision alone may be used already
    auto_gates: frozenset[str] = frozenset()
    # whether a recorded lockout policy limits the logins of the target's accounts (client, program) or is only shown (lab, own)
    lockout_stops: bool = False
    # the asks of `gate_table` that a command which destroys, stops or floods at a target waits for (`OwnerProfile.asks`)
    asks: frozenset[str] = frozenset()
    # the kinds of step that a command at a target needs an approval for (`actguard`), each with the policy on its gate; one
    # that the policy approves by itself needs none
    needs: Mapping[str, GatePolicy] = field(default_factory=dict)
    # whether the work has live targets besides local instances (`WorkProfile.contact`), to which a tunnel may lead
    remote_targets: bool = True
    cred_used: set[tuple[str, str]] = field(default_factory=set)   # (credential, destination) this session recorded a use of
    turn: TurnGuard = field(default_factory=TurnGuard)
    tally: CallTally = field(default_factory=CallTally)
    waiting_on: str | None = None                                # the running job the last wait saw, with its clock; None where it was for a pane or a listener
    # the jobs of the pipelines this session started, each with the output its last `job_tail` read: waiting on one while
    # its output grows is progress
    pipeline_jobs: dict[str, str] = field(default_factory=dict)
    open_calls: list[str] = field(default_factory=list)          # the tool of each open call (`calling`)
    # the last calls, one line each (`_journal_line`): what a session that ends without a hand-back leaves the next one
    journal: deque[str] = field(default_factory=lambda: deque(maxlen=JOURNAL_MAX))
    stopped: threading.Event = field(default_factory=threading.Event)   # the session ended (`stop`)
    refused_by: set[tuple[str, str | None]] = field(default_factory=set)      # the rules a refusal is recorded of (`ruled_out`)
    # the documents the session may write, each with whom it is for
    deliverables: Mapping[str, Audience] = field(default_factory=dict)
    # whether a reporter's session records the report text that a rendered document prints
    report_text: bool = True
    # the session works a host the operator picked: it alone of the scouts records a finding or a dead end, and it asks
    # that host alone (`check_destination`)
    settles: bool = False
    leads_asked: bool = False       # its hand-back was refused once for the leads it left without an end
    # all that `verdict` takes: files by pod key, a row's coverage verdict by `fold.coverage.row_key`
    reviews: frozenset[str] = frozenset()
    # the pod path of the copy a draft of `reviews` is judged on, where that is not the draft's own path
    review_copies: Mapping[str, str] = field(default_factory=dict)

    @property
    def row(self) -> str | None:
        """The kind of the session's row (`tracks.row_kind`); None for a session with no row."""
        return TR.row_kind(self.store.state, self.scope_item) if self.scope_item else None

    @property
    def recon(self) -> bool:
        """Whether the run may only look (`roe.depth` is `recon`), as the call's reading of the ledger found it."""
        return HD.recon(self.store.state) if self.in_force is None else self.in_force.recon

    @property
    def rate(self) -> RateBucket | None:
        """The rate bucket every worker of the engagement draws from, None without a limit. It is looked up at each use,
        so a limit changed since the session started binds."""
        return None if self.eng_dir is None else bucket_of(self.eng_dir)

    def engagement(self) -> Engagement | None:
        """engagement.yaml as it stands, for what the ledger does not record of it: the provided logins. While it does not
        read, the engagement the calls decide by."""
        try:
            if self.eng_dir is not None:
                return engagement_from(read_doc(self.eng_dir))
        except (EngagementError, OSError, UnicodeError):
            pass
        return None if self.in_force is None else self.in_force.eng

    @property
    def tools(self) -> frozenset[str]:
        """The tools the session is served."""
        return registry.served(self.role, self.row, live=self.in_run, report_text=self.report_text, settles=self.settles)

    def stop(self) -> None:
        """The session ended: a call still running in a thread starts no pod call or ledger write from here on (`live`)."""
        self.stopped.set()

    def live(self) -> None:
        """CallStopped once the session has ended or the running thread's call was stopped. A tool has to ask it before
        each ledger write and in a long loop; a pod call looks for the signal itself (`exec.service.stop_point`)."""
        if self.stopped.is_set():
            raise CallStopped("stopped: the worker session ended; nothing more of this call runs")
        stop_point()

    def reread(self) -> str:
        """Read from the ledger what the call about to run decides by; what changed of it that no result has told yet."""
        return "" if self.in_force is None else self.in_force.refresh(self)

    def told_in_force(self, told: str) -> None:
        """`told`, what `reread` returned, reached the session in a result: it is not told again, and the session records
        the newest position it was read at. A refusal of that record changes nothing of the call."""
        if self.in_force is None:
            return
        with self.in_force.lock:
            terms = max((self.in_force.told.pop(t, 0) for t in told.splitlines()), default=0)
        if self.scope_item and terms > 0:
            with contextlib.suppress(Refused):
                self.store.apply({"kind": "session.read", "scope_item": self.scope_item, "worker_id": self.actor,
                                  "upto": 0, "terms": terms}, actor=self.actor, stamp=self.stamp)

    @contextlib.contextmanager
    def calling(self, tool: str) -> Iterator[None]:
        """A call of `tool` is open from its arrival to its end: the hub names those still open when the session ends."""
        self.open_calls.append(tool)
        try:
            yield
        finally:
            self.open_calls.remove(tool)

    def mark_screenshot(self, data: bytes) -> bool:
        """Whether the screenshot differs from the last one. One that does is progress: the model saw a new screen."""
        import hashlib
        digest = hashlib.sha256(data).digest()
        if digest == self._last_screenshot:
            return False
        self._last_screenshot = digest
        self.budget.mark_progress()
        return True

    def awaited(self, gate: Mapping[str, Any]) -> GateAnswer | None:
        """The gate pass's answer to `gate`, which this session's call opened or found pending; None when none came. Its
        delivery is settled with the call's result (`_Call.answers`), or at once outside a call."""
        if self.gate_answer is None:
            return None
        got = self.gate_answer(GA.identity(gate), self.worker_id)
        if got is not None:
            if (call := _CALL.get()) is not None:
                call.answers.append(got)
            else:
                got.deliver(True)
        return got

    def reply(self, got: GateAnswer | None, gate: Mapping[str, Any], also: str = "") -> str:
        """What a call that waits for `gate` answers with: the gate pass's answer `got`, else parked, with what the session
        does until the decision. `also` follows the answer's head."""
        return GA.parked(self.waits_for(gate), also) if got is None else f"{GA.answered(got.form, got.words)}{also}"

    def waits_for(self, gate: Mapping[str, Any]) -> str:
        """What the session is told to do until `gate` is decided. A gate of its own row parks it; one of another row does
        not park a handler, whose hand-back waits for what that gate asks about (`waited`)."""
        row = GA.identity(gate)[0]
        if self.role != "handler" or row == (self.scope_item or self.worker_id):
            return GT.worded("pending", "session")
        self.waited.append(GA.shared(gate))
        return GA.asked_first(gate)

    def waits(self) -> list[tuple[dict, dict[str, list[str]]]]:
        """The pending gates of other rows that ask about what the session was told to wait for, each with that part."""
        return GA.others(self.store.state, self.scope_item or "", GA.merged(self.waited))

    def waits_on(self) -> dict[str, list[str]]:
        """What a hand-back that waits for another row's decision records it waits on."""
        return GA.merged(part for _, part in self.waits())

    def waits_on_ports(self) -> dict[str, list[str]]:
        """What a hand-back that waits for a port records it waits on: the refused ports that another row holds now."""
        taken = taken_ports(self.store.state, self.scope_item or "", sorted(self.refused_ports))
        return {"port": [str(p) for p in taken]} if taken else {}

    def note(self, got: GateAnswer) -> None:
        """End the call's result with `got`, an approval that let the call go on."""
        self.end_with(GA.answered(got.form, got.words))

    def end_with(self, words: str) -> None:
        """End the call's result with `words`; outside a call, nothing."""
        if (call := _CALL.get()) is not None:
            call.notes.append(words)

    def check_scope(self, text: CallText) -> str:
        """Refuse, gate or let through each destination `text` names; the `NOTE:` of those it only mentions."""
        if not self.scope_checked:
            return ""
        try:
            self._enforce(lambda counted: text.assessed.verdict(counted, held=text.use.held))
        except ToolRefused as e:
            if text.kind.mode == "code" and str(e).startswith(OUT_UNDECLARED):
                raise ToolRefused(f"{e}{_PAYLOADS}") from None
            raise
        call = _CALL.get()
        return text.assessed.note(call.counted if call is not None else ()) if text.kind.told else ""

    def checking(self, line: int | None = None) -> None:
        """The checks that follow are of line `line` of the call's text, None: of another that this line types on the display.
        What they pass is held under it (`goes_on`), and no approval that an earlier one passed on is theirs."""
        if (call := _CALL.get()) is not None:
            call.line, call.granted = call.line if line is None else line, []

    def goes_on(self, through: int | None = None) -> None:
        """The lines up to `through` (None: all) have passed their checks and are about to reach the pod: write the uses
        they hold and what they leave in the display's field. What later lines passed stays held."""
        if (call := _CALL.get()) is not None:
            def waits(line: int) -> bool:
                return through is not None and line > through

            passed, typed = [p for p in call.passed if not waits(p[0])], [t for t in call.typed if not waits(t[0])]
            call.passed, call.typed = [p for p in call.passed if waits(p[0])], [t for t in call.typed if waits(t[0])]
            call.held = [h for h in call.held if waits(h[0])]
            # last held first: a delete's approval that another call has spent since refuses the call before a credential
            # counts as used
            for _, write in reversed(passed):
                write()
            if typed:
                hold_field(self.exec, typed[-1][1])

    def refused(self, gate: Mapping[str, Any]) -> str:
        """The refusal of a step like `gate`, which the engagement refuses whole (`roe.refused`); "" where it does not. Whoever
        rules a call asks it before a gate opens and before an approval counts."""
        refusals = {} if self.roe is None else self.roe.refusals
        why = GA.refused(refusals, gate)
        return why and self.by_rule(
            "roe.refused", f"refused: {why}. This is final, in every mode and whatever was approved before: no gate opens for it. Do not "
                           "ask for it again or reshape it; go on without it and say in your hand-back what it leaves untested.",
            next(k for k, said in refusals.items() if GA.refused({k: said}, gate)))

    def by_rule(self, rule: str, text: str, step: str | None = None) -> str:
        """`text`, the refusal that rule of engagement `rule` gives, kept for `ruled_out`."""
        if (call := _CALL.get()) is not None:
            call.ruled[text] = rule, step
        return text

    def ruled_out(self, result: str) -> None:
        """Record each rule of engagement whose refusal `result` tells, once for the session and only of one that may record it."""
        ruled = {} if (call := _CALL.get()) is None else call.ruled
        new = {rule for text, rule in ruled.items() if text in result} - self.refused_by
        if new and not self.stopped.is_set() and records(self.role, "rule.refused"):
            self.refused_by |= new
            with contextlib.suppress(Refused):
                self.store.apply_many([{"kind": "rule.refused", "rule": rule, "step": step} for rule, step in sorted(new, key=str)],
                                      actor=self.actor, stamp=self.stamp)

    def rule[R: Ruling](self, guard: Guard[R], text: CallText | Login | accountguard.Pinned) -> R:
        """`guard`'s passing ruling of `text`; a refused one is recorded at once and raised. When the gate pass approves
        every gate the refusal asks, the guard reads again, and the call goes on if it passes now."""
        ruling = guard.decided(self, guard.read(self, text))
        if not ruling.refused:
            return ruling
        refusal = guard.record(self, ruling)
        gates = [a.gate for a in ruling.asks] if isinstance(ruling, Asking) else []
        answers = [self.awaited(g) for g in gates]
        if gates and all(a is not None and a.approved for a in answers):
            again = guard.decided(self, guard.read(self, text))
            if not again.refused:
                for a in answers:
                    if a is not None:
                        self.note(a)
                return again
        raise ToolRefused(" ".join((refusal, *map(self.reply, answers, gates))))

    def recorded[R: Ruling](self, guard: Guard[R], ruling: R) -> None:
        """Record the passing `ruling` once the call's last check has passed (`goes_on`), so that a refused call leaves no
        use; at once outside a call."""
        def write() -> None:
            if refusal := guard.record(self, ruling):
                raise ToolRefused(refusal)
        if (call := _CALL.get()) is not None:
            call.passed.append((call.line, write))
        else:
            write()

    def check[R: Ruling](self, guard: Guard[R], text: CallText) -> R:
        """`guard`'s passing ruling of `text`, recorded with the call's others (`recorded`)."""
        ruling = self.rule(guard, text)
        self.recorded(guard, ruling)
        return ruling

    def grant(self, steps: Iterable[str]) -> None:
        """The line being checked passed on an approval of each of `steps`, whose use waits with it (`goes_on`)."""
        if (call := _CALL.get()) is not None:
            call.granted += (new := list(steps))
            call.held += [(call.line, step) for step in new]

    @property
    def granted(self) -> list[str]:
        """The steps whose approval the line being checked passed on (`_Call.granted`); none outside a call."""
        return call.granted if (call := _CALL.get()) is not None else []

    def held_uses(self, step: str) -> int:
        """How many approvals of `step` the running call passed on whose use is not written yet."""
        return sum(s == step for _line, s in call.held) if (call := _CALL.get()) is not None else 0

    def check_credential(self, host: str, ref: str, username: str = "") -> None:
        """Check and record the use on `host` of the credential a tool's parameters name (`ref`: its reference), like a
        command's, and the login it is for. This does not decide `host` as a destination."""
        to = (host.strip().lower(),)
        login = Login(accountguard.Reach([(f"{ref} {username}", ())], [(0, to)]),
                      [LG.Login(to, (LG.Word((username,)),))] if username else ())
        uses, tries = self.rule(credguard, login), self.rule(loginguard, login)
        self.recorded(credguard, uses)
        self.recorded(loginguard, tries)
        self.goes_on()

    def check_destination(self, host: str, *, read_only: bool = False) -> None:
        """Decide a bare host argument like a command's destination, whatever its shape: a dotless name, an encoded IPv4.
        `read_only`: an advisory host the scope does not declare, or a name a request only says to the address it goes to,
        refused only by what no policy lets through."""
        if not read_only and self.settles and self.scope_item and not PK.its_own(self.store, self.scope_item, host):
            own = TR.host_of(self.scope_item)
            raise ToolRefused(f"{host} is not {own}, the one host the operator picked for you, nor an address recorded of it: nothing "
                              "was sent. What you see of another host is a lead there (record_lead). An address of your own host is "
                              "recorded first (record_inventory, `resolves_to`)")
        if not self.scope_checked:
            return
        scope = cast(ScopeCheck, self.scope)

        def verdict(counted: Collection[str]) -> Verdict | None:
            try:
                return scope.destination_verdict(host, counted)
            except ValueError as e:
                raise ToolRefused(str(e)) from None
        if not read_only:
            self._enforce(verdict)
        elif (v := verdict(())) is not None:
            self._refuse_outright(v)

    def check_held(self, text: str, *hosts: str) -> None:
        """Refuse a request that names, by `hosts` or in the prose `text`, a target held back from the session's row. It
        does not do for a contact: a destination the pod could not look up passes."""
        if self.scope_checked and (v := cast(ScopeCheck, self.scope).held_named(text, hosts)) is not None:
            raise ToolRefused(held_refusal(v))

    def read_only_advisory(self, host: str) -> bool:
        """Whether advisory_fetch alone may read `host`: one of `pods.advisory_read_hosts` that is not also one of the
        `pods.advisory_hosts` the scope check admits."""
        return host in self.advisory_read and not (self.scope is not None and host in self.scope.advisory)

    def check_display(self, line: Line) -> str:
        """Check what `line` types on the pod's display as gui_type's text is; its `NOTE:`s. The field's text is replaced
        only once the call goes on (`goes_on`)."""
        call = _CALL.get()
        held = call.typed[-1][1] if call is not None and call.typed else display_field(self.exec)
        typed, notes = drive_display(self, line, held)
        if typed != held:
            if call is not None:
                call.typed.append((call.line, typed))
            else:
                hold_field(self.exec, typed)
        return notes

    def roe_refusal(self, now: datetime | None = None) -> str | None:
        """Why the engagement's window or a blackout refuses a call at `now` (None: the current time), None while testing
        is allowed. It binds a session that has no scope check too."""
        if self.roe is None:
            return None
        hold = HD.closed(self.roe.window, self.roe.blackout, now or datetime.now(UTC))
        return None if hold is None else f"not run: {hold.why} — no target may be contacted now; hand back"

    def check_roe(self) -> None:
        """Refuse a call outside the testing window or inside a blackout. The scope check does not ask this, so each tool
        that reaches a target has to."""
        if (refusal := self.roe_refusal()) is not None:
            raise ToolRefused(self.by_rule("roe.window", refusal))

    def check_rate(self, text: CallText) -> None:
        """Take one token of the engagement's rate for a text that contacts a destination; refuse it when none is left."""
        if (rate := self.rate) is not None and text.assessed.contacts and (wait := rate.take()):
            raise ToolRefused(f"rate limit: the rules of engagement allow {rate.rps:g} request(s)/s to targets across "
                              f"this engagement's workers, and that budget is spent — retry in {wait:.1f}s, and keep each "
                              "tool's own rate under it (nmap --max-rate, ffuf -rate, hydra -t, sleeps between requests).")

    def clamp_wait(self, seconds: float) -> tuple[float, str]:
        """(seconds, note): a wait cut to end `WAIT_MARGIN_S` before the turn deadline; the note is "" when it was not."""
        if self.turn_deadline is None:
            return seconds, ""
        left = self.turn_deadline - time.monotonic()
        room = max(0.0, left - WAIT_MARGIN_S)
        if seconds <= room:
            return seconds, ""
        return room, (f"[wait cut to {room:.0f}s of the {seconds:.0f}s asked: a wait of {max(left, 0.0):.0f}s would have "
                      "ended this turn]")

    def failure(self, tool: str, e: Exception) -> tuple[str, bool]:
        """(the line a worker reads of a call that raised `e`, whether `e` is a refusal). An unexpected exception is logged
        with its traceback."""
        if not isinstance(e, EXPECTED):
            log.exception("tool %s of %s raised %s", tool, self.actor, type(e).__name__)
        return _failure_line(e), isinstance(e, REFUSALS)

    def batch(self, tool: str, parts: Sequence[tuple[str, dict[str, Any], Callable[[], str]]]) -> str:
        """The result of a call that runs `parts`, each (label, arguments, body), in order as calls of `tool`. The parts
        after a failed one still run, and a batch whose every part is refused is refused."""
        spec, call = registry.declared(tool), _CALL.get()
        cap = max(self.max_result_chars_cap, self.max_tool_result_chars)
        out: list[str] = []
        refusals: list[str] = []
        ran: list[tuple[registry.Tool, dict[str, Any]]] = []
        if call is not None:
            call.ran = ran
        for i, (label, kw, body) in enumerate(parts, 1):
            self.live()                      # a stopped call or session starts no further part
            kept, granted = (len(call.counted), call.granted) if call is not None else (0, [])
            if call is not None:
                call.granted = []            # an approval of a command holds for its own part alone
            try:
                text, refused = body(), False
            except CallStopped:
                raise
            except Exception as e:  # noqa: BLE001 - a part's failure reaches the model as its text
                if call is not None:
                    # a failed part counts nothing toward `AUTO_SCOPE_MAX`, and the uses it still held are dropped
                    del call.counted[kept:]
                    call.passed, call.typed, call.held = [], [], []
                text, refused = self.failure(tool, e)
            else:
                text = _clipped(self, spec, text, kw, cap) if spec.clipped else text
                ran.append((spec, kw))
            finally:
                if call is not None:
                    call.granted = granted
            self.journal.append(_journal_line(tool, kw, text))
            out.append(f"[{i}/{len(parts)}] {label}\n{text.rstrip('\n')}")
            refusals += [text] if refused else []
        result = "\n\n".join(out)
        self.ruled_out("\n".join(refusals))
        if len(refusals) == len(parts):
            raise ToolRefused(f"every part of this call was refused:\n\n{result}")
        if (heard := self.on_refusal) is not None:
            for text in refusals:
                heard(text)
        return result

    def _refuse_outright(self, v: Verdict) -> None:
        """Refuse the destination of `v` when no role and no unknown-host policy lets it through."""
        if v.explicit:
            text = _OUTRIGHT[v.kind](v)
            raise ToolRefused(self.by_rule("scope", text) if text.startswith(OUT_DENIED) else text)

    def _enforce(self, verdict: Callable[[Collection[str]], Verdict | None]) -> None:
        """`_admit`, whose refusal of an undeclared destination is the scope's."""
        try:
            self._admit(verdict)
        except ToolRefused as e:
            if str(e).startswith(OUT_UNDECLARED):
                self.by_rule("scope", str(e))
            raise

    def _admit(self, verdict: Callable[[Collection[str]], Verdict | None]) -> None:
        """Refuse what `verdict` names, open its gate or let it through (docs/architecture/scope.md, "Decision order").
        `verdict(counted)` takes the hosts counted so far as allowed; they are recorded once the check passes."""
        call = _CALL.get()
        counted = call.counted if call is not None else []
        before = len(counted)
        domains: list[str] = []
        gone = withdrawn(self.store.log)
        # the verdict names one destination at a time, and a host counted is admitted, which may bring the next refusal
        while True:
            self.live()
            if (v := verdict([*counted, *domains])) is None:
                break
            self._refuse_outright(v)
            if self.role in schema.roles("advisory"):
                raise ToolRefused(f"{OUT_UNDECLARED}: {v.reason}. " + (
                    "A read-only advisory host (pods.advisory_read_hosts): only advisory_fetch reads its advisory text; "
                    "nothing else contacts it or downloads from it. Hand back the URL for the handler or the operator. "
                    if self.read_only_advisory(v.host) else
                    "Not an advisory host: hand back the URL for the handler or the operator (the operator adds hosts "
                    "through pods.advisory_hosts, pods.advisory_read_hosts for advisory_fetch alone, or pod.extra_allow). ")
                    + _NO_RESHAPE)
            led = self._led_to(v.host, v.undeclared) if self.scope_unknown == "add" else None
            action = undeclared(self.scope_unknown, v.host, gone, lab_host=led is not None and led.taken)
            rows = v.undeclared if action == "allow" else (v,)             # `allow` passes every destination at once
            if (u := next((u for u in rows if u.host in self.vendor), None)) is not None:
                way = ("Call spawn_helper(role=\"cve\") for the advisory text of a CVE; " if self.role == "handler"
                       else "Hand back the URL for the handler or the operator; ")
                raise ToolRefused(f"{OUT_UNDECLARED}: {u.reason}. A vendor advisory host: no role but cve reads "
                                  "advisory text, whatever the unknown-host policy, and no gate or scope rule can "
                                  f"open it. {way}the operator scopes the host in deliberately (scope.in in "
                                  f"engagement.yaml, or a scope rule). {_NO_RESHAPE}")
            if action == "allow" and (u := next((u for u in rows if u.link_local), None)) is not None:
                v, action = u, "refuse"
            reason, host = v.reason, v.host
            if action not in ("allow", "add") and host not in domains and self._own_domain(host):
                domains.append(host)
                continue
            if action in ("refuse", "refuse_not_lab"):
                # ctf approves a scope gate by itself only for a host it also adds by itself: a gate for these waits
                why = ("" if action == "refuse"
                       else "; a placeholder host stands for every name the fuzzer puts there and is never added to scope "
                            "(fuzz vhosts with a Host header against an in-scope URL)" if placeholder(host)
                       else f"; the operator withdrew the allow rule of {rule}, and ctf adds nothing that shares a host "
                            "with it to scope: split a range or a wildcard that holds more to leave it out"
                       if (rule := gone(host)) is not None
                       else f"; ctf does not take it in by itself: {led.why}" if led is not None else "")
                ask = ("" if led is not None and not led.gates else
                       f"If your assignment needs it, {self._scope_ask(host)}. ")
                raise ToolRefused(f"{OUT_UNDECLARED}: {reason}. {_ALLOWED}{why}. {ask}{_NO_RESHAPE}")
            if host in counted:
                raise ToolRefused(f"{OUT_UNDECLARED}: {reason}. {_ALLOWED}. If this one is legitimately needed, say so "
                                  "in your hand-back (the operator adds a scope rule).")
            if action == "allow":
                break
            if action == "add":
                if (named := len(counted) + len(v.undeclared)) > AUTO_SCOPE_MAX:
                    raise ToolRefused(
                        f"{OUT_UNDECLARED}: {reason}. This call names {named} destinations the scope does not declare, "
                        f"more than the {AUTO_SCOPE_MAX} ctf adds to scope in one call, so it is refused"
                        + (f" ({len(counted)} of them named by an earlier check of this call)" if counted else "")
                        + f" and none was added. Split them across calls of at most {AUTO_SCOPE_MAX} new destinations, "
                        f"or, for what covers them, {self._scope_ask(_covering(host))}.")
                counted.append(host)
                continue
            # gate: one open gate per destination, whichever row asked; an approval becomes a scope rule
            ev = GA.gate("scope", self.scope_item or self.worker_id, f"contact {host} (outside the declared scope)",
                         host=host, **self.host_facts("scope", host))
            try:
                if (gate := GA.opened(self.store.state, ev, anywhere=True, status="pending")) is None:
                    if not opens(self.role, "scope"):
                        raise ToolRefused(f"{OUT_UNDECLARED}: {reason}. {_ALLOWED}. If your assignment needs it, "
                                          f"{self._scope_ask(host)}. {_NO_RESHAPE}")
                    self.live()
                    self.store.apply(gate := ev, actor=self.actor, stamp=self.stamp)
            except Refused as e:
                raise ToolRefused(f"{OUT_UNDECLARED}: {reason} (no scope gate could be opened: {e})") from None
            raise ToolRefused(f"{OUT_UNDECLARED}: {host} — a scope gate is open for it (rules/core.md §2): an approval "
                              f"adds it to scope. {self.waits_for(gate)}")
        if new := counted[before:]:
            self.record_counted(new)

    def _scope_ask(self, host: str) -> str:
        """How this session asks for `host` in scope: by a gate where its role opens one, else by its hand-back."""
        return (f"ask the operator: gate_request(kind=\"scope\", host=\"{host}\", next_step=<why it is needed>) and read its "
                "reply (rules/core.md §2): an approval adds it to scope" if opens(self.role, "scope") else
                f"name {host} and why in your hand-back (the operator adds a scope rule)")

    def _led_to(self, host: str, among: Collection[Verdict]) -> takein.Reading:
        """Whether a self-scoping mode takes undeclared `host` in by itself. The names `among` the decision's undeclared
        destinations are looked up in one call."""
        scope = cast(ScopeCheck, self.scope)
        scope.resolved(u.host for u in among if M.is_hostname(u.host))
        return takein.read(scope, self.store, host)

    def host_facts(self, kind: str, host: str, address: str | None = None, *, asked: bool = False) -> dict[str, str]:
        """What a gate about `host`, seen on `address`, records in a self-scoping mode: why the mode takes it in by itself,
        or why not. One the session `asked` for is refused where no gate of `kind` settles it."""
        if self.scope is None or not MODES[self.store.state["engagement"]["mode"]].self_scoping:
            return {}
        try:
            to = M.gate_host(host, dotted=kind == "new-host") or ""
        except ValueError:
            return {}                            # the store refuses the gate, naming what is wrong with it
        led = takein.read(self.scope, self.store, to, () if address is None else (address,))
        if asked and not led.taken and kind not in led.gates:
            raise ToolRefused(f"no {kind} gate opens for {to}: {led.why}"
                              + (". Ask him with gate_request(kind=\"scope\")" if led.gates else ""))
        return {GA.TAKEN if led.taken else GA.OUTSIDE: led.why}

    def _own_domain(self, host: str) -> bool:
        """Whether `host` is an AD domain the ledger holds, which a command gives with an account (`nxc -d corp.lab`), and
        the pod resolves it to nothing outside the scope."""
        return any(d["domain"] == host for d in self.store.state.get("directory") or ()) \
            and cast(ScopeCheck, self.scope).nothing_outside(host)

    def record_counted(self, counted: list[str]) -> None:
        """Record the hosts a passed check counted; the coordinator's next pass writes their allow rules. Behind a gateway
        that enforces, the call goes on only once the gateway has taken them."""
        self.live()
        named, d = ", ".join(counted), self.store.dir
        try:
            [at] = self.store.apply_many([{"kind": "scope.counted", "hosts": counted}], actor=self.actor, stamp=self.stamp).positions
        except Refused as e:
            raise ToolRefused(f"{OUT_UNDECLARED}: {named} not recorded as counted ({e})") from None
        if gateway.enforces(d) and not gateway.wait_applied(d, at):
            raise ToolRefused(f"the gateway has not taken {named} yet: make the call again")

    @property
    def scope_checked(self) -> bool:
        return self.scope is not None

    @property
    def actor(self) -> str:
        if self.worker_id == DRIVER:
            return self.worker_id
        return f"worker:{self.worker_id}"

    @property
    def stamp(self) -> M.Stamp | None:
        """The writer's stamp on the session's records; None for the harness's driver, which is no worker's session."""
        if self.worker_id == DRIVER:
            return None
        return M.Stamp(session=self.actor, role=self.role, row=self.scope_item or None)

    @property
    def slug(self) -> str:
        """The engagement's slug, an internal name (`state/internal_names.py`)."""
        return self.store.state["engagement"]["slug"]

    def marker(self) -> str:
        """A new proof marker, which the worker plants on a target and cites. It names no finding, job or engagement, since
        others can read it there."""
        self.live()
        return self.store.runs.issue_marker(self.worker_id, self.slug)


def make_exec(store: EventStore, container: str, *, soft_limit: float = 45.0, client=None,
              scan: Callable[[], ScanPolicy] | None = None, gateway: str | None = None,
              named: Callable[[str], str] = str) -> ExecService:
    """The exec service of a container, its calls indexed in the transcripts table. `named`: the path the index holds a file
    of it under. `gateway`: `pod.gateway`; under `enforce` no command runs in a pod that is not behind the gateway."""
    def rec(r):
        store.runs.record_transcript(ts=r.ts, worker_id=r.worker_id, tool=r.tool, summary=r.summary, path=named(r.path),
                                     exit_code=r.exit_code, duration_ms=r.duration_ms, digest=r.extra.get("digest"),
                                     command=r.extra.get("command"), started_ns=r.extra.get("started"))
        if (cwd := r.extra.get("cwd")) is not None:
            store.runs.record_transcript(ts=r.ts, worker_id=r.worker_id, tool=JOB_DIR, summary=cwd, path=named(r.path),
                                         exit_code=None, duration_ms=0)
    gated = store.secret_gated()        # the summaries and commands indexed then carry no credential value
    return ExecService(container, client=client, soft_limit=soft_limit, on_record=rec, redact_secrets=gated,
                       started_of=lambda path: store.runs.started_of(named(path)), scan=scan,
                       gateway=store.dir if has_gateway(gateway) else None,
                       enforce=store.state["engagement"]["slug"] if gateway == "enforce" else "")


def make_aside(store: EventStore, contact: Contact, slug: str, *, soft_limit: float = 45.0, client=None) -> ExecService | None:
    """The exec service of the side container, None for a kind of work that has none. Its files are indexed under the
    paths the pod reads them at, which marks what ran there."""
    return make_exec(store, side_container(slug), soft_limit=soft_limit, client=client,
                     named=SD.as_pod_names) if SD.stands(contact) else None


def result_budget(work: WorkProfile) -> int:
    """The characters a session of `work` is shown of one tool result: never fewer than `RESULT_CHARS`."""
    return max(work.max_tool_result_chars or 0, RESULT_CHARS)


def planner_context(store: EventStore, eng_dir: Path, skills: SkillsService, ex: ExecService, *, budget: ToolBudget,
                    on_directive: Callable[[str, dict[str, Any]], str], in_run: bool = True,
                    on_propose: Callable[[str, str], str] | None = None,
                    message_poll: Callable[[], Steers] | None = None) -> WorkerContext:
    """The context of one session of a planner's turn, whose sessions share `budget`. It has no scope check, because no
    call of the role contacts a destination."""
    return WorkerContext(worker_id="planner", role="planner", scope_item=None, store=store, exec=ex, skills=skills,
                         budget=budget, eng_dir=eng_dir, on_directive=on_directive, in_run=in_run,
                         on_propose=on_propose, message_poll=message_poll)


def worker_context(eng: Engagement, work: WorkProfile, owner: OwnerProfile, cfg: dict, store: EventStore, eng_dir: Path, *, worker_id: str,
                   role: str, scope_item: str | None, container: str, skills: SkillsService,
                   client=None, on_extension: Callable[[str], None] | None = None,
                   deliverables: Collection[str] | None = None, report_text: bool = True, reviews: Collection[str] = (),
                   review_copies: Mapping[str, str] | None = None,
                   opened: Sequence[Open] = (), held_for: str | None = None,
                   pods_now: Callable[[], Mapping[str, Any] | None] | None = None, **hooks: Any) -> WorkerContext:
    """The context of one worker session. `deliverables` None: every written document of the set. `held_for`: the row whose
    held targets bind it, None for its own. `pods_now`: the `pods` section the run last applied, None for `cfg`'s."""
    pods = pods_now() if pods_now is not None else cfg.get("pods")
    row, soft = held_for or scope_item, float(cfg["exec"]["soft_limit_seconds"])
    with store.pinned():
        eng, scope_at, settings_at = _at_head(eng, store)
        held = tuple(held_behind(eng, store.state, row)) if row else ()
        recon = HD.recon(store.state)
        ex = make_exec(store, container, soft_limit=soft, client=client,
                       scan=lambda: scan_in_force(reading.eng, owner), gateway=eng.pod.gateway)
        aside = make_aside(store, work.contact, eng.slug, soft_limit=soft, client=client)
    rate_bucket(eng_dir, eng.roe.rate_limit_rps)      # what `WorkerContext.rate` reads, in a process with no coordinator
    reading = InForce(eng, work, owner, cfg, role, pods_now or (lambda: pods), row, scope_at, settings_at, pods, held, recon)
    if role not in registry.TOOLS["write_deliverable"].roles:
        deliverables = ()
    elif deliverables is None:
        deliverables = deliverable_set(work, eng.deliverable, store.state).written
    ctx = WorkerContext(worker_id=worker_id, role=role, scope_item=scope_item, store=store, exec=ex, skills=skills, aside=aside,
                        budget=ToolBudget.for_role(cfg, role, on_extension=on_extension),
                        max_tool_result_chars=result_budget(work),
                        max_result_chars_cap=work.max_result_chars_cap,
                        **_decided_by(eng, work, owner, cfg, pods, role, store, held), in_force=reading,
                        eng_dir=eng_dir,
                        finding_sections=tuple(work.finding_sections),
                        listener_pools=pools_from(cfg), listener_published=restricted_to(eng.pod),
                        deliverables={name: audience(work, name) for name in deliverables}, report_text=report_text,
                        reviews=frozenset(reviews), review_copies=dict(review_copies or {}),
                        opened=set(opened), **hooks)
    if ctx.scope is not None:
        ctx.scope.bind_pod(ctx.exec)      # derived DNS + the pod's own addresses come from the pod
    return ctx


SCOPE_KINDS = ("scope.add", "scope.remove")      # what moves the ledger's scope entries
SETTING_KINDS = ("setting.set",)                 # what moves the settings it records


def _at_head(eng: Engagement, store: EventStore) -> tuple[Engagement, int, int]:
    """`eng` as the ledger records it, with the positions of its newest scope and settings records, all read at one head.
    0: the ledger records nothing of that part; -1: its records do not read, so the first call reads them again."""
    with store.pinned():
        s_at, t_at = store.log.last_position(SCOPE_KINDS), store.log.last_position(SETTING_KINDS)
        if not (s_at or t_at):
            return eng, 0, 0
        try:
            return recorded_engagement(eng, store.state, recorded_settings(store), scope=s_at > 0,
                                       settings=t_at > 0), s_at, t_at
        except EngagementError:
            return eng, -1 if s_at else 0, -1 if t_at else 0


def _decided_by(eng: Engagement, work: WorkProfile, owner: OwnerProfile, cfg: Mapping[str, Any], pods: Mapping[str, Any] | None,
                role: str, store: EventStore, held: Sequence[ScopeEntry]) -> dict[str, Any]:
    """The fields of a session's context that are set again when the engagement or the run's configuration changes. `held`:
    the targets the scope order holds back from its row."""
    adv = role in schema.roles("advisory")
    advisory = D.pick(pods, D.PODS, "advisory_hosts") if adv else ()
    read = D.pick(pods, D.PODS, "advisory_read_hosts") if adv else ()
    return {"scope": ScopeCheck.from_engagement(eng, owner, work.contact, dict(pods) if pods is not None else None,
                                                advisory=advisory,
                                                rules=store, held=held),
            "advisory_read": frozenset(h for h in (str(x).strip().lower() for x in read) if h),
            "vendor": frozenset() if adv else D.vendor_hosts(pods),
            "scope_unknown": unknown_hosts_in_force(eng, owner), "roe": eng.roe,
            "pipeline_policy": policy_in_force(eng, owner, work.nuclei_tags),
            "proof_floor": eng.roe.proof_floor or work.proof_floor, "unremovable_asks": owner.unremovable == "operator",
            "lockout_stops": owner.lockout_stop, "asks": frozenset(owner.asks),
            "no_access": gate_policy_in_force(eng, owner, work.contact, "access") == "deny",
            "auto_gates": frozenset(k for k in ("cred-use",)
                                    if gate_policy_in_force(eng, owner, work.contact, k) == "auto_log"),
            "needs": {k: policy for k in ("state-change", "destructive")
                      if (policy := gate_policy_in_force(eng, owner, work.contact, k)) != "auto_log"},
            "remote_targets": work.contact == "remote"}


def _changed(old: Engagement, new: Engagement) -> list[str]:
    """What a session decides by that differs between `old` and `new`, one phrase each."""
    out = []
    for name, was, now in (("scope.in", old.scope.in_, new.scope.in_), ("scope.out", old.scope.out, new.scope.out)):
        a, b = {e.value for e in was}, {e.value for e in now}
        if a != b:
            out.append(name + "".join(f" +{v}" for v in sorted(b - a)) + "".join(f" -{v}" for v in sorted(a - b)))
    then, now_ = old.model_dump(mode="json", by_alias=True), new.model_dump(mode="json", by_alias=True)
    for path in (("scope", "login_only"), ("scope", "unknown_hosts"), ("scope", "names"), ("mode",), ("pod", "extra_allow"),
                 *(("roe", k) for k in Roe.model_fields)):
        if D.value_at(then, path) != (v := D.value_at(now_, path)):
            out.append(f"{'.'.join(path)} {json.dumps(v)[:200]}")
    return out


@dataclass
class InForce:
    """What a session's calls decide by, as the ledger records it (docs/architecture/scope.md, "Live reading"). A change is
    told at the end of a call's result, until one that tells it has reached the session."""
    eng: Engagement
    work: WorkProfile
    owner: OwnerProfile
    cfg: Mapping[str, Any]
    role: str
    pods: Callable[[], Mapping[str, Any] | None]
    row: str | None                          # the row whose held targets bind the session
    scope_at: int                            # the positions of the scope and settings records `eng` was built from
    settings_at: int
    seen: Mapping[str, Any] | None           # what `pods` gave at the last reading
    held: tuple[ScopeEntry, ...]
    recon: bool                              # read apart from the settings: it binds even while they do not read
    told: dict[str, int] = field(default_factory=dict)    # each change not told yet, with the position it was read at
    unread: tuple[int, int] | None = None    # the scope and settings positions whose records did not read, told once
    lock: threading.Lock = field(default_factory=threading.Lock)

    def refresh(self, ctx: WorkerContext) -> str:
        """Set `ctx`'s fields again where something moved; what changed and was not told yet. While records do not read, the
        calls decide by what was read before, and each call tries them again."""
        with self.lock:
            store = ctx.store
            s_at, t_at = store.log.last_position(SCOPE_KINDS), store.log.last_position(SETTING_KINDS)
            st, eng = store.state, self.eng
            self.recon = HD.recon(st)
            if (s_at, t_at) != (self.scope_at, self.settings_at):
                try:
                    eng = recorded_engagement(self.eng, st, recorded_settings(store), scope=s_at != self.scope_at,
                                              settings=t_at != self.settings_at)
                    self.scope_at, self.settings_at, self.unread = s_at, t_at, None
                except EngagementError as e:
                    if self.unread != (s_at, t_at):
                        self.unread = (s_at, t_at)
                        self.told[f"The scope and settings the ledger records at #{max(s_at, t_at)} do not "
                                  f"read ({str(e)[:200]}): your calls still decide by those read before."] = max(
                                      self.scope_at, self.settings_at)
            held = tuple(held_behind(eng, st, self.row)) if self.row else ()
            pods = self.pods()
            if eng is self.eng and held == self.held and pods == self.seen:
                return "\n".join(self.told)
            changes = _changed(self.eng, eng) + (["the run's advisory hosts"] if pods != self.seen else []) + (
                [f"the scope order holds back {', '.join(e.value for e in held) or 'nothing'}"] if held != self.held
                else [])
            self.eng, self.held, self.seen = eng, held, pods
            for name, value in _decided_by(eng, self.work, self.owner, self.cfg, pods, self.role, store, held).items():
                setattr(ctx, name, value)
            if ctx.scope is not None:
                ctx.scope.bind_pod(ctx.exec)
            if changes:
                self.told[f"In force for your calls from ledger #{max(s_at, t_at)}: {'; '.join(changes)}."] = max(
                    self.scope_at, self.settings_at)
            return "\n".join(self.told)


def _steer_block(poll: Callable[[], Steers] | None) -> tuple[str, Callable[[bool], None] | None]:
    """What `poll` gives as the prefix of a result (the planner's block, the review feedback's, the operator's) and the
    claim to settle. A marker their text quotes is put in round brackets, so only the harness's end line ends a block."""
    s = poll() if poll else None
    text, settle = s if isinstance(s, tuple) else (s or "", None)
    planner, rest = planner_part(text)
    feedback, rest = feedback_part(rest)
    rest = unmarked(rest.strip())
    operator = f"{STEER}{rest}\n{STEER_END}\n" if rest else ""
    return "".join(f"{block}\n" for block in (planner, feedback) if block) + operator, settle


def steer_unsettled(e: Exception) -> str:
    """The status line of a claim of steers whose settlement raised `e`."""
    return f"steer delivery not settled: {type(e).__name__}: {e}"


def _settle(ctx: WorkerContext, settle: Callable[[bool], None] | None, sent: bool) -> None:
    """Tell a claim whether what it stands for went back to the session with the call's result. A settlement that raises
    is a status line, never the call's failure."""
    if settle is None:
        return
    try:
        settle(sent)
    except Exception as e:  # noqa: BLE001 - the claim is the coordinator's: the result goes back all the same
        if ctx.on_notice is not None:
            ctx.on_notice(steer_unsettled(e))


REFUSALS = (ToolRefused, Refused, ExecRefused, CallStopped)
EXPECTED = (*REFUSALS, ExecError, SkillError)     # failures a tool reports by design (pod, file, skill): no traceback


def _failure_line(e: Exception) -> str:
    """What a worker reads of a call that raised `e`, with no marker of a steer in it."""
    return f"{REFUSED if isinstance(e, REFUSALS) else ERROR}{unmarked(str(e))}"


JOURNAL_MAX = 40             # calls a session's journal keeps, the last ones
_JOURNAL_ARG_MAX = 160       # characters of one argument value in a journal line
_JOURNAL_RESULT_MAX = 160    # characters of a call's result in a journal line
_JOURNAL_SKIP = frozenset({"timeout_seconds", "max_chars", "max_seconds", "max_lines", "offset", "limit"})


def _journal_line(name: str, kw: dict, result: Any) -> str:
    """`name(arg=value …) → first result line`, redacted. A refused call's arguments are left out: the ledger keeps the
    line, and a value the call was refused for may be a secret that no redaction recognises."""
    out = result if isinstance(result, str) else str(result)
    head = redact_secret_text(next((ln.strip() for ln in out.splitlines() if ln.strip()), ""))[:_JOURNAL_RESULT_MAX]
    if out.startswith(REFUSED):
        return f"{name}(…) → {head}"
    args = []
    for k, v in kw.items():
        if k in _JOURNAL_SKIP or v is None:
            continue
        text = (f"<{len(v)} chars>" if k in ("content", "new", "old") and isinstance(v, str)
                else str(redact_tool_input(v, redact_free_text)))
        args.append(f"{k}={' '.join(text.split())[:_JOURNAL_ARG_MAX]}")
    return f"{name}({', '.join(args)}) → {head}"


def _failure_text(ctx: WorkerContext, fn, block: str, e: Exception):
    """The result of a call that raised `e`, counted in the turn guard's view and the session's tally."""
    tool = getattr(fn, "__name__", "?")
    line, refused = ctx.failure(tool, e)
    kind = "format" if isinstance(e, FormatRefused) else "refused" if refused else "error"
    ctx.turn.result(kind)
    ctx.tally.result(tool, refused=refused, errored=not refused)
    return _text_result(ctx, block, line, refused=refused)


def _wrap(ctx: WorkerContext, fn):
    """`fn` as the session's app runs it: the steps around a tool's body, in the order docs/architecture/worker-tools.md
    gives ("A call"). It keeps `fn`'s signature, from which the schema is made."""
    name = fn.__name__
    spec = registry.declared(name)
    is_async = inspect.iscoroutinefunction(fn)
    cap = max(ctx.max_result_chars_cap, ctx.max_tool_result_chars)
    defaults = {k: p.default for k, p in inspect.signature(fn).parameters.items() if p.default is not p.empty}

    def journal(kw: dict, result: Any) -> None:
        ctx.journal.append(_journal_line(name, {k: v for k, v in kw.items() if defaults.get(k, kw) != v}, result))

    async def answer(block: str, a: tuple[Any, ...], kw: dict[str, Any], told: list[str],
                     answers: list[GateAnswer], claims: list[Callable[[bool], None] | None]):
        stalled_call: StallCall | None = None
        shown: str | None = None             # the text the worker reads of the call, before the steer and any note
        call = _Call(ctx.stopped, answers=answers)
        marks = _CALL.set(call), CALL_STOPPED.set(call.stopped)    # asyncio.to_thread copies both into the thread
        try:
            ctx.live()                       # a call arriving after the session ended starts nothing
            told[0] = await asyncio.to_thread(ctx.reread)      # the scope and settings in force, before anything decides
            if not ctx.budget.charge(spec):
                raise ToolRefused(ctx.budget.refusal)
            if not spec.stall_exempt:
                stalled_call = ctx.budget.stall.begin(name, kw)
            r = await fn(*a, **kw) if is_async else await asyncio.to_thread(fn, *a, **kw)
            if spec.clipped and isinstance(r, str):
                r = _clipped(ctx, spec, r, kw, cap)
            for note in call.notes:
                r = with_note(r, note)
        except Exception as e:  # noqa: BLE001 - every failure reaches the model as text
            shown = _failure_line(e)
            await asyncio.to_thread(ctx.ruled_out, shown)
            journal(kw, shown)
            r = _failure_text(ctx, fn, block, e)
        else:
            ctx.budget.worked(spec, kw, call.ran)
            if isinstance(r, str):
                r = unmarked(r)
            elif isinstance(r, list):
                r = [unmarked(x) if isinstance(x, str) else x for x in r]
            journal(kw, r)
            ctx.turn.result("ok")
            ctx.tally.result(name)
            shown = r if isinstance(r, str) else None
            r = _with_block(block, r)
        finally:
            # asyncio cannot cancel a thread: the body of a cancelled call stops at its next pod call or `live`
            call.stop.set()
            CALL_STOPPED.reset(marks[1])
            _CALL.reset(marks[0])
            ctx.turn.end()
            compared = None if shown is None else same_run(shown)
            if stalled_call is not None:
                repeat = ctx.budget.stall.end(name, kw, stalled_call, compared)
            else:                            # refused before it began: counted among the calls in a row all the same
                repeat = "" if spec.stall_exempt else ctx.budget.stall.repeat(name, kw, compared)
        # asked last, once the body ran: what the operator wrote meanwhile goes with this result, not with the next. A
        # session that ended reads no result
        late, claim = ("", None) if ctx.stopped.is_set() else _steer_block(ctx.message_poll)
        claims.append(claim)
        # the notes go last, so that the tool's text still starts with its `REFUSED:` or `ERROR:`
        return with_note(with_note(with_note(_with_block(late, r), told[0]), repeat), ctx.budget.note(spec))

    @functools.wraps(fn)
    async def inner(*a, **kw):
        block, settle = _steer_block(ctx.steer_poll)
        claims = [settle]                               # of the blocks the result carries
        told = [""]                                     # what of the reading's changes the result carries
        owed: list[GateAnswer] = []                     # the answers the result may carry (`_Call.answers`)
        ctx.turn.begin()                                # after the block: one that raises leaves the guard as it was
        try:
            r = await answer(block, a, kw, told, owed, claims)
            if told[0]:                                 # before the settles: a call ended here settles nothing as sent
                await asyncio.to_thread(ctx.told_in_force, told[0])
        except BaseException:
            for part in (*claims, *(got.deliver for got in owed)):
                _settle(ctx, part, False)               # no result carries the blocks: what they hold waits again
            raise
        for part in claims:
            _settle(ctx, part, True)
        for got in owed:                                # an answer the result left out is no delivery
            _settle(ctx, got.deliver, _carries(r, got.words))
        return r
    return inner


def _carries(result: Any, words: str) -> bool:
    """Whether a text of `result` holds `words` as a session reads them (`results.unmarked`)."""
    texts = [result] if isinstance(result, str) else [x for x in result if isinstance(x, str)] if isinstance(
        result, list) else [str(result)]
    said = unmarked(words)
    return any(said in t for t in texts)


def _with_block(block: str, result):
    if not block:
        return result
    if isinstance(result, str):
        return block + result
    if isinstance(result, list) and result and isinstance(result[0], str):
        return [block + result[0], *result[1:]]
    return [block, *result] if isinstance(result, list) else block + str(result)


def _text_result(ctx: WorkerContext, block: str, text: str, *, refused: bool):
    """A refusal or a failure as a normal text result; a refusal also reaches `on_refusal`."""
    if refused and ctx.on_refusal:
        ctx.on_refusal(text)
    return (block + text) if block else text


def _budget_chars(ctx: WorkerContext, max_chars: int | None) -> tuple[int, bool]:
    """(the characters a call's result may have, whether the cap cut the `max_chars` it asked for). The cap is never below
    the session's own budget."""
    if max_chars is None or max_chars <= 0:
        return ctx.max_tool_result_chars, False
    cap = max(ctx.max_result_chars_cap, ctx.max_tool_result_chars)
    return min(max_chars, cap), max_chars > cap


def _clipped(ctx: WorkerContext, tool: registry.Tool, r: str, kw: dict[str, Any], cap: int) -> str:
    """`tool`'s string result held to its call's budget; it says how to ask for more where the tool takes `max_chars`. `kw`:
    every argument the tool takes, given or not."""
    max_chars = kw.get("max_chars")
    budget, clamped = _budget_chars(ctx, max_chars)
    ask = f"; max_chars clamped to the cap {cap}" if clamped else (
        f"; pass max_chars up to {cap} for more" if "max_chars" in kw and max_chars is None else "")
    return shape(tool, r, budget, ask, int(kw.get("offset") or 1))


def _nulls_read(meta: FuncMetadata, arguments: dict[str, Any]) -> dict[str, Any]:
    """`arguments` with the text `null`, which a model writes for no value, read as None: the library would keep it as the
    text of an optional string. An argument that is a plain string keeps it."""
    texts = {f.alias or n for n, f in meta.arg_model.model_fields.items() if f.annotation is str}
    return {k: None if isinstance(v, str) and v.strip() == "null" and k not in texts else v
            for k, v in arguments.items()}


def _shape_problems(meta: FuncMetadata, arguments: dict[str, Any]) -> str | None:
    """What in `arguments` does not fit a tool's schema: the unknown names, else the first error of each wrong field. None
    when they fit."""
    model = meta.arg_model
    known = {f.alias or n for n, f in model.model_fields.items()}
    if unknown := sorted(arguments.keys() - known):
        return f"unknown argument(s) {', '.join(unknown)}: it takes {', '.join(sorted(known)) or 'none'}"
    given = meta.pre_parse_json(arguments)
    try:
        model.model_validate(given)
        return None
    except ValidationError:
        # the library's model stops at a list's first wrong item: the same fields in a plain model name every one
        fields: dict[str, Any] = {n: (f.annotation, f) for n, f in model.model_fields.items()}
        every = create_model(model.__name__, **fields)
    try:
        every.model_validate(given)
    except ValidationError as e:
        found: dict[str, str] = {}
        for err in e.errors():
            found.setdefault(".".join(str(x) for x in err["loc"]) or "arguments", err["msg"])
        return "; ".join(f"{k}: {v}" for k, v in found.items())
    return None


# The ASGI scope key under which `_ClientGiveUps` hands a tools/call request's cancel scope to `_WorkerMCP.call_tool`.
_GIVE_UP = "magi.give_up"


def _json_object(body: bytes) -> dict[str, Any]:
    """`body` as a JSON object; {} for anything else."""
    try:
        msg = json.loads(body)
    except (ValueError, RecursionError):
        return {}
    return msg if isinstance(msg, dict) else {}


class _ClientGiveUps:
    """ASGI middleware that cancels a tools/call the client gives up on: by closing its connection, or by a
    `notifications/cancelled` with its id, which the SDK does not match to the call's own POST."""

    def __init__(self, app: ASGIApp, limit: int) -> None:
        self.app, self.limit = app, limit
        self.calls: dict[str | int, anyio.CancelScope] = {}          # tools/call requests in flight, by JSON-RPC id

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or scope["method"] != "POST":
            return await self.app(scope, receive, send)
        # the body is read here and replayed to the app; one over `limit` is passed on for the SDK to refuse
        held: deque[Message] = deque()
        body, complete = bytearray(), False
        while not complete and len(body) <= self.limit:
            m = await receive()
            held.append(m)
            if m["type"] != "http.request":
                break
            body += m.get("body", b"")
            complete = not m.get("more_body", False)

        async def replay() -> Message:
            return held.popleft() if held else await receive()
        msg = _json_object(bytes(body)) if complete and len(body) <= self.limit else {}
        if msg.get("method") == "notifications/cancelled":
            params = msg.get("params")
            target = params.get("requestId") if isinstance(params, dict) else None
            if isinstance(target, str | int) and (given_up := self.calls.get(target)) is not None:
                given_up.cancel()
        rid = msg.get("id")
        if msg.get("method") != "tools/call" or not isinstance(rid, str | int):
            return await self.app(scope, replay, send)
        cs = anyio.CancelScope()
        scope[_GIVE_UP] = self.calls[rid] = cs                       # a later request reusing the id takes it over
        gone = asyncio.create_task(self._disconnected(receive, cs))
        try:
            await self.app(scope, replay, send)
        finally:
            gone.cancel()
            if self.calls.get(rid) is cs:
                del self.calls[rid]

    @staticmethod
    async def _disconnected(receive: Receive, cs: anyio.CancelScope) -> None:
        """Cancel `cs` once the client closes the connection. The server also reports a completed response as a
        disconnect; the call has left `cs` by then, and cancelling a scope already left does nothing."""
        while (await receive())["type"] != "http.disconnect":
            pass
        cs.cancel()


_NAMED_SCHEMAS = ("properties", "$defs")                                        # keyword -> {name: schema}
_NESTED_SCHEMAS = ("items", "anyOf", "oneOf", "allOf", "additionalProperties")   # keyword -> schema or schemas


def _lean(node: Any, model: bool = False) -> Any:
    """An input schema without the `title` pydantic gives every schema and without the `description` of a `$defs` model
    (`model`), which is its class's docstring. A property named `title` or `description` is a name, and stays."""
    if isinstance(node, list):
        return [_lean(n) for n in node]
    if not isinstance(node, dict):
        return node
    return {k: {name: _lean(s, k == "$defs") for name, s in v.items()} if k in _NAMED_SCHEMAS and isinstance(v, dict)
            else _lean(v) if k in _NESTED_SCHEMAS else v
            for k, v in node.items() if k != "title" and not (model and k == "description")}


_NULL = {"type": "null"}


def _plain(arg: dict[str, Any]) -> dict[str, Any]:
    """An argument's schema without what only says that it is optional, which its absence from `required` says already. The
    model that validates the call is not changed: it still takes null."""
    kinds = arg.get("anyOf") or ()
    if arg.get("default", "") is None and len(kinds) == 2 and _NULL in kinds:
        arg = {**next(k for k in kinds if k != _NULL),
               **{k: v for k, v in arg.items() if k not in ("anyOf", "default")}}
    return {k: v for k, v in arg.items() if k != "default" or v not in ("", [])}


def _give_up_scope(context: Context[Any, Request] | None) -> anyio.CancelScope | None:
    """The cancel scope of the HTTP request that carries the call of `context`; None in-process."""
    request = context.request_context.request if context is not None else None
    return request.scope.get(_GIVE_UP) if request is not None else None


class _WorkerMCP(MCPServer):
    """One worker session's app, which holds the tools the session is served and no other. Arguments that do not fit a
    schema are refused like a refusal a tool raises, never by an MCP error result."""

    def __init__(self, ctx: WorkerContext, tools: list[MCPTool]) -> None:
        super().__init__(f"magi-{ctx.role}", tools=tools)
        self.ctx, self.served = ctx, {t.name: t for t in tools}

    def http_app(self) -> Starlette:
        """The app as the hub mounts it. The runners reach it by the bridge gateway's address, which a Host check would
        refuse; the random token in the mount path is the access control."""
        app = self.streamable_http_app(
            stateless_http=True, json_response=True,
            transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=False))
        app.add_middleware(_ClientGiveUps, limit=self.session_manager.max_request_body_size)
        return app

    async def call_tool(self, name: str, arguments: dict[str, Any],
                        context: Context[Any, Any] | None = None) -> CallToolResult | InputRequiredResult:
        with self.ctx.calling(name):
            give_up = _give_up_scope(context)
            if give_up is None:
                return await self._ordered(name, arguments, context)
            if not give_up.cancel_called:              # else the client gave it up before it started: it never starts
                with give_up:
                    return await self._ordered(name, arguments, context)
            raise ToolError(f"cancelled: the client gave up on this {name} call")

    async def _ordered(self, name: str, arguments: dict[str, Any],
                       context: Context[Any, Any] | None) -> CallToolResult | InputRequiredResult:
        spec = registry.TOOLS.get(name)
        order = spec.order if spec is not None else None
        if order == "pane" and arguments.get("kind") == "pane" and tools_exec.pane_wait_refusal(self.ctx.tools):
            order = None                               # the body refuses it, without holding the pane's line
        async with in_order(order, self.ctx.exec, arguments):
            return await self._call(name, arguments, context)

    async def _call(self, name: str, arguments: dict[str, Any],
                    context: Context[Any, Any] | None) -> CallToolResult | InputRequiredResult:
        if (tool := self.served.get(name)) is not None:
            arguments = _nulls_read(tool.fn_metadata, arguments)
            if why := _shape_problems(tool.fn_metadata, arguments):
                def refuse(**_: Any) -> str:
                    raise ToolRefused(f"{name} arguments do not fit its schema — {why}")
                refuse.__name__ = name
                text = await _wrap(self.ctx, refuse)(**arguments)
                return tool.fn_metadata.convert_result(text)
        try:
            return await super().call_tool(name, arguments, context)
        except UnexpectedToolError as e:      # a harness bug outside `_wrap`'s reach: the library names the tool alone
            raise UnexpectedToolError(f"{e}: {e.__cause__}") from e.__cause__


# The body of a declared tool is a public method of one of `BODIES`, or is made for each session and named in `MADE`: the
# record tools and the hand-back.
BODIES: tuple[type[registry.Bodies], ...] = (tools_exec.ExecTools, tools_cve.CveTools, tools_gui.GuiTools,
                                             tools_ledger.LedgerTools, tools_probe.ProbeTools,
                                             tools_console.ConsoleTools, tools_planner.PlannerTools,
                                             tools_pipelines.PipelineTools, tools_checks.CheckTools, tools_requests.RequestTools, tools_artifacts.ArtifactTools,
                                             tools_history.HistoryTools,
                                             tools_bloodhound.BloodHoundTools)
MADE: tuple[str, ...] = (*(r.name for r in tools_ledger.RECORDS), "handback")
registry.check_bodies(BODIES, MADE)


def bodies(ctx: WorkerContext) -> dict[str, Callable[..., Any]]:
    """The bodies bound to `ctx`'s session, by tool name, without the wrapper of a call. They are more than the session is
    served."""
    found = {n: getattr(b, n) for b in (cls(ctx) for cls in BODIES) for n in registry.body_names(type(b))}
    found.update((fn.__name__, fn) for fn in (*tools_ledger.record_tools(ctx), HB.handback_tool(ctx)) if fn is not None)
    return {registry.declared(name).name: body for name, body in found.items()}


def tool_definition_chars(mcp: _WorkerMCP) -> int:
    """The characters of the tool definitions a session is served, as JSON: they are part of its fixed prompt."""
    total = 0
    for info in mcp.served.values():
        record = {"name": info.name, "description": info.description, "inputSchema": info.parameters}
        total += len(json.dumps(record, ensure_ascii=False, separators=(",", ":")))
    return total


def build_worker_mcp(ctx: WorkerContext) -> _WorkerMCP:
    """The app of `ctx`'s session, its tools in the order the registry declares them. A served tool with no body raises."""
    if why := registry.unknown_role(ctx.role):
        raise ValueError(why)
    autoingest.install(ctx)        # what a handler's or scout's ended job leaves is recorded without a tool call
    found, served = bodies(ctx), ctx.tools - tools_probe.unserved(ctx)
    tools: list[MCPTool] = []
    for name in (n for n in registry.TOOLS if n in served):
        if name not in found:
            raise ValueError(f"tool {name} is served to a {ctx.role} session and has no body")
        tool = MCPTool.from_function(_wrap(ctx, found[name]), name=name,
                                     description=topics.listed(inspect.cleandoc(found[name].__doc__ or "")))
        schema = _lean(tool.parameters)
        tool.parameters = {**schema, "properties": {n: _plain(a) for n, a in schema["properties"].items()}}
        tools.append(tool)
    return _WorkerMCP(ctx, tools)
