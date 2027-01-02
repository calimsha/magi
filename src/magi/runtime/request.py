"""What one worker session is started with. `SessionRequest` holds what every start names. What only one role is given
is in that role's part, so a start that names another role's field does not type."""
from __future__ import annotations

from collections.abc import Callable, Collection, Mapping, Sequence
from dataclasses import dataclass
from typing import ClassVar

from magi.mcp.worker import GateAnswer, OnDeliverable
from magi.state.models import HelperRole, Producer

from .base import SessionEvent

# Told, with the worker id, whether the backend took the session's first prompt. False: what the prompt carried never
# reached the session.
FirstSent = Callable[[str, bool], None]
# The text pending for a running session, None when there is none, and its claim, told once whether the text reached it.
SteerClaim = Callable[[], tuple[str, Callable[[bool], None] | None] | None]


@dataclass(frozen=True, kw_only=True)
class Resume:
    """The stored session a start continues, and the `kind` of continuation from `prompt` it is sent."""
    session_id: str
    kind: str


@dataclass(frozen=True, kw_only=True)
class HandlerPart:
    """A handler's start. Its caller has already recorded it in the ledger, and records its return."""
    role: ClassVar[str] = "handler"
    spawn: int                                  # the start's ledger position: a command bound to it acts on it alone
    worker_id: str                              # the id the start names; a resumed session's own
    resume: Resume | None
    producer: Producer | None
    facets: Sequence[str]                       # those of its row the stage works
    port: int | None                            # the listener port booked for the stage
    first_sent: FirstSent
    steer_claim: SteerClaim
    no_helper: Callable[[str], str | None]      # why no helper of a role starts for its row; None: one would
    # why no planner reads its question; None: one does. Called from the tools' threads and from the event loop
    planner_reads: Callable[[], str | None]
    # the answer to a gate a call of it opened. Called from the tool's thread, which waits for it
    gate_answer: Callable[[tuple[str, str], str], GateAnswer | None]
    # the earlier sessions of its row, whose running pod work it takes over before its first prompt. A handler's own pod
    # work is not reaped when its session ends
    takes_over: Callable[[str], Sequence[str]]
    # (workers, jobs): the jobs it takes over from any of these workers beside, a repair's (`coordinator/repairs.py`)
    takes_jobs: tuple[Sequence[str], Sequence[str]] = ((), ())


@dataclass(frozen=True, kw_only=True)
class ScoutPart:
    role: ClassVar[str] = "scout"
    assignment: str                             # of `prompt.FACTS["scout"]`: the part of the role prompt it reads
    first_sent: FirstSent
    steer_claim: SteerClaim                     # the recon steps opened on its row and the orders given since it started
    hosts: Sequence[str] = ()                   # the part of a list or a range it reads and records


@dataclass(frozen=True, kw_only=True)
class HelperPart:
    role: HelperRole
    booking: str
    assignment: str | None = None               # a scout's, as `ScoutPart.assignment`


@dataclass(frozen=True, kw_only=True)
class ReviewPart:
    role: ClassVar[str] = "reviewer"
    reviews: Collection[str]                    # all its `verdict` takes: files by pod key, a row's coverage verdict
    copies: Mapping[str, str]                   # the pod path it reads a draft of them from
    kinds: Collection[str]                      # `prompt.REVIEW_KINDS`: the parts of the role prompt it reads
    held_for: str | None                        # the row whose targets the scope order holds back from it
    limits_of: str | None                       # the role whose limit keys stand over the reviewer's
    on_verdict: Callable[[str, dict], None]


@dataclass(frozen=True, kw_only=True)
class ReportPart:
    role: ClassVar[str] = "reporter"
    deliverables: Collection[str]               # the documents it may write
    report_text: bool                           # it records the report text a rendered document prints
    on_deliverable: OnDeliverable


Part = HandlerPart | ScoutPart | HelperPart | ReviewPart | ReportPart


@dataclass(frozen=True, kw_only=True)
class SessionRequest:
    part: Part
    objective: str
    stop_condition: str
    scope_item: str | None = None
    skill: str | None = None                    # its spine is inlined in the first message
    skill_refs: Sequence[str] = ()              # the stage's material, by name (`SkillsService.opens`)
    assignment_extra: str = ""
    on_event: Callable[[SessionEvent], None] | None = None

    @property
    def role(self) -> str:
        return self.part.role

    @property
    def handler(self) -> HandlerPart | None:
        return self.part if isinstance(self.part, HandlerPart) else None

    @property
    def resume(self) -> Resume | None:
        return self.part.resume if isinstance(self.part, HandlerPart) else None
