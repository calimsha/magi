"""The events the store accepts, and the types of the values a snapshot's row keeps.

Events are the only write path (`docs/architecture/ledger.md`), and `kinds.TABLE` says who may record each. A model
checks the shape of an event alone: what depends on the ledger is checked by the kind's NORMALISE and ADMIT hooks
(`fold/registry.py`), so a recorded event parses as it was recorded. A field called stamped is filled in at admission.

A field's `description` is shown to the workers in a tool's schema; the docstring of a model never is. The folds work
on a snapshot of dicts, whose rows are held to what `db.SECTIONS` declares.
"""
from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Annotated, Any, Literal, NotRequired, Optional, TypedDict, TypeVar, get_args

from pydantic import (
    AfterValidator,
    BaseModel,
    BeforeValidator,
    ConfigDict,
    Field,
    PlainSerializer,
    SerializerFunctionWrapHandler,
    TypeAdapter,
    ValidationError,
    create_model,
    field_validator,
    model_serializer,
    model_validator,
    with_config,
)

from magi.addresses import address_key, hostname, is_network, link_local, network, special
from magi.config.schema import budget_fields

from . import accounts
from . import gate_table as TB
from .chain_links import LinkStatus
from .knobs import KNOBS
from .lifecycle import COVERED, CloseState, SetState
from .listeners import ListenerPurpose
from .modes import DeadEndClaims, Mode, Owner, Refusable, Work
from .tracks import SLUG_MAX, SLUG_RE

_T = TypeVar("_T")
Filled = Annotated[str, Field(min_length=1)]
Some = Annotated[list[_T], Field(min_length=1)]      # a list kept only while it has an entry
Position = Annotated[int, Field(ge=0)]               # a position of the log (0: before its first event), or a tally from 0
Count = Annotated[int, Field(ge=1)]                  # what is numbered, or kept, from 1

Verdict = Literal["not_reached", "finding", "clean", "exhausted_budget", "exhausted_transient", "enumerated"]
CloseVerdict = Literal["finding", "clean", "exhausted_budget", "exhausted_transient", "enumerated"]
CarriedVerdict = Literal["clean", "exhausted_budget", "exhausted_transient"]
Review = Literal["none", "owed", "in_review", "done"]
HandlerStatus = Literal["active", "idle", "retired"]
_Judged = Literal["accept", "revise", "reject"]
_Reviewed = Literal["pending", _Judged]
# A findings row's review state. `lead`: a claim, recorded or imported, that still owes its proof; no verdict gives it
FindingReview = Literal["lead", _Reviewed]
DraftVerdict = Literal[_Judged, "detach"]                 # a reviewer's: `detach` takes a draft off its finding
ReviewVerdict = Literal["pending", DraftVerdict]          # a `finding.review`'s
InstanceStatus = Literal["pending", "holds", "detached"]  # an instance's or entry point's, until and once reviewed
DeadKind = Literal["structural", "transient"]
CredType = Literal["ssh-key", "password", "hash", "token", "ticket", "certificate", "api-key"]
# How rows share a test account, least restrictive first: several logins at once are safe; a second login breaks the
# first; one row at a time, with every credential recorded as derived from it
Sharing = Literal["shared", "single-session", "exclusive"]
CredStatus = Literal["pending", "approved", "denied"]
GateKind = Literal["noise", "state-change", "state-change-own", "out-of-scope", "cred-use", "capability", "new-host",
                   "active-interaction", "disclosure", "destructive", "checkpoint", "budget", "scope", "operator",
                   "account", "account-exclusive", "promote", "pipeline", "access", "check"]
GateStatus = Literal["approved", "denied"]
GateRowStatus = Literal["pending", GateStatus]
RuleAction = Literal["allow", "deny"]                # the operator's rule for a destination (`scope.rule`)
GrantBy = Literal["operator", "policy"]              # who approved a row's attempt-ceiling gate (`coverage.set`)
RevisitReason = Literal["valid_on", "condition", "cve", "surface", "account"]   # what reopened a closed row (`coverage.revisit`)
GrantReason = Literal[RevisitReason, GrantBy]
Origin = Literal["inventory"]                        # a row promoted from the inventory; no other origin is recorded
CleanupKind = Literal["held-capability", "state-change", "c2-session", "artifact"]
CleanupOwner = Literal["us", "target", "operator"]
CleanupStatus = Literal["open", "resolved", "unresolved"]
CleanupRowStatus = Literal[CleanupStatus, "waived"]   # a row's: `waived` only by the operator's `cleanup.waive`
CLEANUP_OWED: tuple[str, ...] = ("open", "unresolved")   # the statuses of a cleanup item still owed, in report order
Confidence = Literal["low", "medium", "high"]
GuardrailVerdict = Literal["unreviewed", "legitimate", "correct"]
# achieved: the success condition is met; advanced: a step toward it, counted only past the row's
# `per_target_attempt_cap`; failed: counted; structural: not counted, closes the subject unless `exhausted=false`
AttemptOutcome = Literal["achieved", "advanced", "failed", "structural"]
NOTES_MAX = 4000            # a hand-back's carried notes (`handler.return.notes`, `surface.notes.notes`), checked on apply
HopKind = Literal["fallback", "stuck-escalation", "retired", "rate-limited"]
# The closed word sets of a facet (`state/facets.py`)
FacetOrigin = Literal["content", "census", "session", "planner", "operator"]
FacetShape = Literal["flag", "one-of", "count", "version", "names", "path", "text"]
FacetRecord = Literal["ports-versioned", "chain-link", "directory", "research", "run", "certificate"]
WaiveKind = Literal["absent", "superseded", "access-lost", "barred", "other"]
FacetPhase = Literal["recon", "foothold", "post-exploitation", "privilege-escalation", "close-out", "sweep"]
# `identity`, `credential` and `domain-account` are of recorded events alone: no declaration takes them
FacetPer = Literal["row", "port", "product", "account", "identity", "credential", "domain", "domain-account", "cve",
                   "deadend", "goal", "seed", "object"]
HOP_LABEL: dict[str, str] = {"fallback": "fallback", "stuck-escalation": "stuck-escalation",   # metrics, console
                             "retired": "retired session", "rate-limited": "rate-limited"}
Severity = Literal["critical", "high", "medium", "low", "info"]       # highest first: report order
SEVERITIES: tuple[str, ...] = get_args(Severity)
UNRATED = "unrated"                 # the row severity of a finding recorded without one (registered at review)
FindingStatus = Literal["open", "remediated", "risk-accepted"]
DeliverableVerdict = Literal["accept", "revise", "unreviewed"]
ProofKind = Literal["exec_marker", "evidence_file", "exchange"]
# What a checked proof shows, weakest first: the endpoint answered, it took the request, the flaw's effect against a
# control. The harness verifies `effect` alone (`mcp/proofcheck.py`); a claim review may lower any of them
ProofShows = Literal["reached", "accepted", "effect"]
PROOF_SHOWS: tuple[str, ...] = get_args(ProofShows)
ProofState = Literal["claimed", "checked"]           # `checked`: the marker was found, never that the claim is true
JobStream = Literal["out", "err"]                   # a job's output file in the pod: `<id>.out` (stdout) or `<id>.err`
JOB_STREAMS: tuple[str, ...] = get_args(JobStream)
ClaimVerdict = Literal["supported", "overstated"]   # a claim review's word on a proof (`finding.review.claim`)
CLAIM_VERDICTS: tuple[str, ...] = get_args(ClaimVerdict)
OBSERVED_MIN = 10                                   # a claim review's corrected one-sentence account, in characters
# The common limit of a text a model writes for a reader: a reason, a claim, a question. It bounds no prompt: a reader that
# shows many of them cuts each. A text with a limit of its own is printed whole again and again, or compared as a key
SAID_MAX = 1000
ProofFloor = Literal["off", "critical", "high", "medium", "low", "info"]   # the lowest severity that needs a checked proof
PROOF_MARKER_MIN, PROOF_MARKER_MAX = 6, 200         # searched for as it stands in a job's output or a file
ROOT_CAUSE_RE = r"^[a-z0-9]+(-[a-z0-9]+)*$"   # a finding's root cause: lower-case words joined by dashes
ROOT_CAUSE_MAX = 48
# An instance's id, `<finding id>.<k>`, and an entry point's, `<its occurrence's id>.e<n>`
INSTANCE_ID_RE = r"^(.+)\.([0-9]+)$"
ENTRY_ID_RE = r"^(.+)\.e([0-9]+)$"
InstanceId = Annotated[str, Field(pattern=INSTANCE_ID_RE)]
EntryId = Annotated[str, Field(pattern=ENTRY_ID_RE)]
CveId = Annotated[str, Field(pattern=r"^CVE-[0-9]{4}-[0-9]{4,7}$")]       # the canonical form (`attempts.canonical_cve`)
# Where a finding's patch lands, `path:function`: one token. `mcp/codecheck.py` holds it to the repository's code
FIX_SITE_RE = r"^\S+$"
FIX_SITE_MAX = 200                            # a key: records of one place are found by it
PRECONDITIONS_MAX = 8                         # one record's preconditions
PRECONDITION_MAX = 120                        # one precondition's characters: the planner's lens prints each whole (docs/security.md I5)
_Precondition = Annotated[str, Field(min_length=1, max_length=PRECONDITION_MAX)]
_DeadEndId = Annotated[str, Field(pattern=r"^DE-[0-9]+$")]
FINDING_HOSTS_MAX = 20                        # the hosts beside its own one finding record names (`FindingAdd.hosts`)
HOST_NAME_MAX = 253                           # a host name's characters
_HOSTNAME_RE = re.compile(r"[a-z0-9-]+(\.[a-z0-9-]+)*")      # a host name, once `magi.addresses.hostname` read it
UNLESS_MAX = 4                                # one dead end's conditions
UNLESS_CHARS = 200                            # one condition's characters: every brief of the host prints each whole
RECORD_NAME_MAX = 60                          # the short name of a lead or of a dead end, shown uncut in lists
ShortName = Annotated[str | None, Field(min_length=1, max_length=RECORD_NAME_MAX, description=(
    "the few words a list calls the record by, in plain text: its subject and what of it (`order export served without "
    "a session`); its id and its host stand beside them"))]
FACETS_MAX = 160                              # the facets one row holds that are not withdrawn (`state/facets.py`)
SESSION_LEADS_MAX = 40                        # the leads one session records, those that ended included
PLANNER_LEADS_MAX = 20                        # the planner's leads for one host, those that ended included
BASIS_MAX = 8                                 # the ledger records one lead's `basis` names
FACET_TITLE_MAX = 80                          # a declared facet's title
FACET_DO_MAX = 200                            # a declared facet's one sentence of what to do
FACET_SUBJECT_MAX = 200                       # a declared facet's subject key, and the words that show it
FACET_REASON_MIN = 10                         # a "does not apply" or a ruling's reason, in characters
FACETS_ANSWERED_MAX = 40                      # the answers, and the "does not apply" entries, one record_answer takes
FACET_IDS_MAX = 40                            # the facets one record names (a rank, a stage, a dead end, a goal met)
# A facet's id: `FT-<n>` from the store's series, or the findings id (`F-<n>`) of a lead
FACET_ID_RE = r"^(?:FT-[0-9]+|F-[0-9]+)$"
FacetId = Annotated[str, Field(pattern=FACET_ID_RE)]
# the default is set at each field (`= Field(default_factory=list)`): a checker reads no default from `Annotated`
_FacetIds = Annotated[list[FacetId], Field(max_length=FACET_IDS_MAX)]
ORDER_MAX = 1000                              # a standing order's characters (`state/standing.py`)
REACHES_MAX = 50                              # the entries by which one hop names the targets its rights cover
ORDER_ROWS_MAX = 20                           # the rows one standing order names (none: the engagement)
LIMITS_MAX = 8                                # the limits one steer or stage of the planner's carries (`Limit`)
LIMIT_TEXT_MAX = 300                          # a limit's sentence, a restriction no reader may cut: each prompt of its stage holds it
# What a limit comes from: a standing order, a section of the rules, a key of the rules of engagement, the scope, or a
# denied gate of the row by its step; `standing.limit_refusal` holds the name to what exists
LIMIT_SOURCE_RE = r"^(?:O-[1-9][0-9]*|§[0-9]+[a-z]?|roe\.[A-Za-z0-9_.-]+|scope|gate:.+)$"
PICTURE_MAX = 8000                            # the planner's picture's characters
STATUS_LINE_MAX, STATUS_TEXT_MAX = 140, 300   # a line and a sentence of the planner's status for the operator
QUEUE_MAX = 20                                # the rows one planner queue names (`coverage.queue`)
# Whose doing an ending is: `provider` the model's service, `runner` the agent process, its transport or its stored
# session, `harness` its sizing, direction, refusal or restart (`runtime/ending.py::cause_of`)
Cause = Literal["work", "provider", "runner", "harness", "operator"]
HelperRole = Literal["scout", "generator", "screen", "cve"]
HELPER_ID_RE = r"^[^|\s]+\|[a-z]+-[0-9]+$"    # a booking's id, `<scope item>|<role>-<n>`
HELPER_LABEL_RE = r"^P[0-9]+$"                # the label a helper reads a facet of its booking under
HELPER_KEPT_MAX = 300                         # characters a `helpers` row keeps of a task or summary; the events keep all
HELPER_CUT = "cut"                            # the ending of a booking that the end of its run cut
# A `result` goal is shown by a record, the `coverage` goal is read from the rows
GoalKind = Literal["result", "coverage"]
GoalBy = Literal["planner", "operator", "work"]
GoalStatus = Literal["open", "withdrawn"]
GoalConfirmed = Literal["recorded", "operator"]    # how a goal came to be in force: as recorded, or by the operator
DirectedBy = Literal["planner", "operator"]        # who recorded a rank, a ruling or a goal met
OrderStatus = Literal["active", "withdrawn"]       # a standing order's (`state/standing.py`)
GOALS_MAX = 12                                # the goals not withdrawn an engagement holds at once
GOALS_FOUND_MAX = 3                           # and of those the planner stated from a record (`goals.found`), the open ones
GOAL_TEXT_MIN = 10                            # a goal's one sentence, in characters
GOAL_TEXT_MAX = 300                           # every session's brief and every turn of the planner's prints each goal whole
GOAL_ID_RE = r"^G-[0-9]+$"
GOAL_RECORDS_MAX = 20                         # the records the planner names for one goal (`goal.records`)
GOAL_RECORD_MAX = 500                         # the characters of a record's name there, looked up as a key
GOAL_LEADS_MAX = 8                            # the leads the planner names as worth a look there
GoalId = Annotated[str, Field(pattern=GOAL_ID_RE)]
QUESTION_MIN = 5                              # a handler's question to the planner, in characters (`handler.ask`)
IDLE_REASONS_MAX = 2000                       # why a run starts nothing, in characters (`run.idle`)


def _account_value(v: Any) -> Any:
    """A typed account from a model or its mapping, or from one account name (`REALM\\name`, `name@realm`, `name`)."""
    if v is None or isinstance(v, accounts.Account):
        return v
    if isinstance(v, str):
        if (a := accounts.named(v)) is None:
            raise ValueError(f"an account is one single-line name of at most {accounts.ACCOUNT_MAX} characters "
                             "(`REALM\\name`, `name@realm` or `name`)")
        return a
    return v


_AccountField = Annotated[accounts.Account, BeforeValidator(_account_value)]


class Stamp(BaseModel):
    """The writer's stamp, put on a worker session's record by the hub and never by the worker: who recorded it, from
    which row (None: a session with no row)."""
    model_config = ConfigDict(extra="forbid", frozen=True)
    session: str = Field(min_length=1)
    role: str = Field(min_length=1)
    row: str | None = Field(default=None, min_length=1)


class _Ev(BaseModel):
    model_config = ConfigDict(extra="forbid", populate_by_name=True)
    # "coordinator", "operator", "planner" or "worker:<id>"
    actor: str = "coordinator"
    stamp: Stamp | None = None          # on a worker's record alone


def payload(ev: _Ev) -> dict[str, Any]:
    """The fields the store records of `ev` beside its kind and actor."""
    return ev.model_dump(by_alias=True, exclude={"kind", "actor", *(() if ev.stamp else ("stamp",))})


class EngagementInit(_Ev):
    kind: Literal["engagement.init"] = "engagement.init"
    slug: str
    container: str = ""
    work: Work
    owner: Owner
    mode: Mode = "supervised"
    dir: str | None = None              # the engagement directory the ledger was created in; the store stamps it


class CoverageSeed(_Ev):
    kind: Literal["coverage.seed"] = "coverage.seed"
    items: list[str] = Field(min_length=1)


class CoverageSet(_Ev):
    kind: Literal["coverage.set"] = "coverage.set"
    scope_item: str
    state: SetState | None = None
    verdict: Verdict | None = None
    review: Review | None = None
    grant_attempts: int | None = Field(default=None, ge=1)   # an approved attempt-ceiling gate raised the row's ceiling
    # who approved that gate: the operator, or the gate policy; unset, the operator
    grant_by: GrantBy | None = None
    policy_blocked: bool | None = None
    reopen_facets: bool | None = None    # True: the operator reopened the row's exhausted facets (attempt counts kept)
    prioritised: bool | None = None      # True: the operator wants the row worked before the others; False: withdrawn
    # stamped: the row's closed state is the operator's decision, on an event that leaves the row done
    by_operator: Literal[True] | None = None
    by_inventory: bool | None = None     # True: why the coordinator defers a track (`lifecycle.BY_INVENTORY`)
    # only on the event that makes the row
    origin: Origin | None = None
    note: str | None = None
    artifact: str | None = None
    handler: str | None = None
    # the evidence ids a repository row's consolidation stage ran over: one is owed again only for evidence since
    consolidated: list[str] | None = None


class CoverageReview(_Ev):
    """The reviewer's word on the coverage verdict a row carries: `accept` lets the row close with it, `reject`
    withdraws it. It holds for the hand-back at `returned` alone: a later verdict owes a review of its own."""
    kind: Literal["coverage.review"] = "coverage.review"
    scope_item: str
    verdict: Literal["accept", "reject"]
    note: str | None = None
    reviewer: str | None = None
    returned: int | None = Field(default=None, ge=1)      # the position of the `handler.return` that carried it


# The arm of the coordinator that started a handler. `course` goes on with the stage in course; `owed`,
# `repair`, `consolidation` and `revise` run a stage aside; the others begin a stage of the row's own
Producer = Literal["first", "handback", "planner", "operator", "cve", "facets", "again", "replacement", "cleanup",
                   "repair", "owed", "consolidation", "revise", "course"]
BEGINS_STAGE = frozenset({"first", "handback", "planner", "operator", "cve", "facets", "again", "replacement", "cleanup"})
# The kinds of a stage aside: its hand-back writes no coverage verdict. All but `owed` also keep the row's state and are
# held to no attempt ceiling (docs/architecture/stages.md)
SetAside = Literal["repair", "revise", "consolidation", "owed", "cleanup"]
# Why a start's session is fresh, or resumed: to begin a stage, or to go on with the one in course
FreshWhy = Literal["first", "retired", "ending", "binding", "mark", "line"]
ResumedWhy = Literal["begins", "course"]
SpawnWhy = Literal[FreshWhy, ResumedWhy]
EntryRead = Literal["kept", "amended", "replaced"]   # the ones a row's next stage keeps (`StageEntry.read`)
StageBy = Literal["planner", "handback", "coordinator", "operator"]   # who wrote a row's next stage
# What the planner's reading before a stage's start came to; `turn`: a turn read the record and said nothing of the row;
# `timeout`: the wait for one ran out; `none`: no planner directs
StageRead = Literal["kept", "amended", "replaced", "turn", "timeout", "none"]


class Limit(BaseModel):
    """A restriction a steer or a stage of the planner's carries; its source must resolve when the directive is taken
    (`state/standing.py`)."""
    model_config = ConfigDict(extra="forbid")
    text: str = Field(min_length=1, max_length=LIMIT_TEXT_MAX)
    source: str = Field(pattern=LIMIT_SOURCE_RE)


_Limits = Annotated[list[Limit], Field(max_length=LIMITS_MAX)]


class ReviseNote(BaseModel):
    """What the reviewer asks of a finding draft it sent back: the draft's file name and the gap to close."""
    model_config = ConfigDict(extra="forbid", frozen=True)
    file: str = Field(min_length=1)
    gap: str

    @property
    def said(self) -> str:
        return f"Revise {self.file}: {self.gap}"


class HandlerSpawn(_Ev):
    """The start of a handler session, recorded before anything of the session opens. A resume names its backend session;
    a fresh one has none yet, which its return names."""
    kind: Literal["handler.spawn"] = "handler.spawn"
    scope_item: str
    objective: str = Field(min_length=1)
    stop_condition: str = Field(min_length=1)
    resume: bool = False                 # an existing backend session goes on
    revise: bool = False                 # a revise stage (answers the reviewer): the row's coverage state is kept, no ceiling
    # `cleanup`: the stage a settling run derives to remove what its row left owed; `repair`: the one that brings back the
    # supports its row answers for, and leaves what the row waits for too; each keeps the row's state
    reason: Literal["consolidation", "cleanup", "repair"] | None = None
    worker_id: str | None = None
    binding: str | None = None
    session_id: str | None = None
    # stamped: the position the planner's queue in force was recorded after, when it names this row
    from_queue: int | None = None
    # the position the planner's stage this session runs was recorded after
    staged: int | None = Field(default=None, ge=0)
    # the position after which the stage this session runs was recorded: a hand-back's or the planner's. A start that
    # names neither `authored` nor `stage` goes on with the stage in course (`fold/handlers.py`)
    authored: int | None = Field(default=None, ge=0)
    # `aside`: a stage that says nothing about the row's coverage; `unwritten`: one of the row's own nobody wrote (its
    # first stage, a default objective, a CVE stage)
    stage: Literal["aside", "unwritten"] | None = None
    # stamped: this start, fresh or resumed, begins another stage of its row's own, whose objective its handler row takes
    begins: bool = False
    # the facets of the row the stage this session begins works, by id
    facets: _FacetIds = Field(default_factory=list)
    producer: Producer | None = None
    why: SpawnWhy | None = None
    read: StageRead | None = None
    # what the session works with; a start that goes on with a stage says that stage's
    skill: str | None = Field(default=None, min_length=1)
    refs: list[Annotated[str, Field(min_length=1)]] = Field(default_factory=list)
    cleanup: list[Annotated[str, Field(min_length=1)]] = Field(default_factory=list)
    limits: _Limits = Field(default_factory=list)
    needs_gui: bool = False
    needs_port: ListenerPurpose | None = None
    revises: list[ReviseNote] = Field(default_factory=list)      # the notes a revise stage was given


# The endings the ledger's readers tell apart, spelt as `runtime.ending.Ending` records them; a session that a restart
# found open is returned as cancelled
ENDED_HANDBACK = "handback"
ENDED_PARKED = "parked"
ENDED_ERROR = "error"
ENDED_CANCELLED = "cancelled"


WrapupBound = Literal["handback", "calls", "time", "ceiling"]


class WrapupRecord(BaseModel):
    """What a handler session's wrap-up turn came to, and the bound that ended it (None: an interrupt or another
    ending did)."""
    model_config = ConfigDict(extra="forbid")
    bound: WrapupBound | None = None
    calls: int = Field(default=0, ge=0)                   # its model calls
    cut: list[str] = Field(default_factory=list)          # the hand-back slots cut at their limits
    kept_text: str | None = None                          # with no hand-back: the session's last text


class HandbackChoice(BaseModel):
    """One option of a blocked hand-back's question, and whether picking it lets the row go on or sets it aside."""
    model_config = ConfigDict(extra="forbid")
    label: str = Field(min_length=1, max_length=200)      # the operator's button, never cut (`GateOption.label`)
    effect: Literal["go on", "set aside"]


# what a session may hand back to wait for, since the run itself frees it: a test account, a dead login session another
# row's turn holds, the decision another row's gate waits for, or a port of the pod another row holds
HandedWait = Literal["account", "session", "decision", "port"]
# what a hand-back may wait for; `support`, the job of the pod that its row is worked through, is the harness's word
WaitFor = Literal[HandedWait, "support"]
# what a row waits for a decision on: values another row's gate asks about, by the name of its subject (`gate_ask.py`);
# or under `port` the ports it waits for, and under `support` the support
WaitingOn = Annotated[dict[Literal["burst", "build", "cred", "host", "port", "support"], Annotated[
    list[Annotated[str, Field(min_length=1)]], Field(min_length=1)]], Field(min_length=1)]


class HandlerReturn(_Ev):
    """The end of a handler session: its hand-back, or how else it ended (`ending`). What is stamped here is
    decided in `fold/handlers.py::_return_admit`."""
    kind: Literal["handler.return"] = "handler.return"
    scope_item: str
    status: HandlerStatus
    drafts: int = Field(default=0, ge=0)
    # carried only by a row somebody worked, by a session no model refused and with no blocking facet left open: on any
    # other, admission moves it to `uncarried_verdict`
    coverage_verdict: CarriedVerdict | None = None
    guardrail_blocked: bool = False
    summary: str | None = None
    session_id: str | None = None
    next_objective: str | None = None
    next_stop_condition: str | None = None
    next_skill: str | None = Field(default=None, min_length=1)
    next_refs: list[Annotated[str, Field(min_length=1)]] = Field(default_factory=list)
    next_cleanup: list[Annotated[str, Field(min_length=1)]] = Field(default_factory=list)
    next_needs_gui: bool = False
    notes: str | None = None                      # kept on the handler row until a later hand-back brings its own
    blocked_on: str | None = None                 # the access to the target the session lacks; with `choices`, a question
    choices: list[HandbackChoice] | None = Field(default=None, min_length=2, max_length=6)   # the choice blocked_on puts
    # the row is not held and nobody is asked; `support` is stamped. `waiting_on`: what the other row's gate asks about,
    # the ports, or the support
    waiting_for: WaitFor | None = None
    waiting_on: WaitingOn | None = None
    waiting_accounts: int | None = Field(default=None, ge=1)    # stamped: how many accounts it waits for
    ending: str | None = None                     # a `runtime.ending.Ending`, as recorded
    cause: Cause | None = None                    # required with an `ending`
    work_calls: int = Field(default=0, ge=0)
    uncarried_verdict: CarriedVerdict | None = None
    refused_on: str | None = Field(default=None, min_length=1)      # the binding whose model refused the session's work
    notes_untouched: bool = False                 # the session left its row's notes file as it found it
    wrapup: WrapupRecord | None = None
    # stamped: the hand-back spends its row's stage: no session of it is resumed but to begin another
    spends: bool = False
    # stamped: the marker of the row's own stage this hand-back ends, which leaves none in course until a start begins
    # one; None for a session aside's, a park or a cut
    ends: int | None = Field(default=None, ge=1)
    next_after: int | None = Field(default=None, ge=0)              # stamped: the position that identifies the next stage
    writes_stage: bool = False                    # stamped: the stage it names becomes its row's `stages` entry
    clears_stage: bool = False                    # stamped: it names none, and clears an entry a hand-back wrote
    clears_entry: bool = False                    # stamped, with `clears_stage`: an entry the coordinator derived too
    # the next stage needs the live target of the row's code, which the scope order holds back: it is written into no
    # `stages` entry, and the coordinator keeps it for that target's row
    next_live: bool = False
    # the facets of the row the next stage works; a closed one is dropped at admission
    next_facets: _FacetIds = Field(default_factory=list)
    # stamped: the facets, open or waiting, that kept the stated coverage verdict from being carried; the row holds it
    # until its next hand-back, and the coordinator carries it once they are settled
    held_by: _FacetIds = Field(default_factory=list)
    # stamped: the stated coverage verdict is not carried because every facet of the row that counts is ruled out
    ruled_alone: bool = False
    # stamped: the session ran a stage aside, whose hand-back ends no stage of the row's own
    aside: bool = False


class HandlerAsk(_Ev):
    """A handler session's question to the planner about its own row. It opens no gate and parks nothing; an answer,
    if any, is a steer of the planner's."""
    kind: Literal["handler.ask"] = "handler.ask"
    scope_item: str = Field(min_length=1)
    question: str = Field(min_length=QUESTION_MIN, max_length=SAID_MAX)

    @field_validator("question", mode="before")
    @classmethod
    def _spacing(cls, v: Any) -> Any:
        return " ".join(v.split()) if isinstance(v, str) else v


class HandlerEnd(_Ev):
    """The word that a running session end: `retire` with no hand-back, `wrap_up` for the wrap-up prompt, `cancel`
    where it stands. A cancel holds for the work it was recorded on and for none that starts later."""
    kind: Literal["handler.end"] = "handler.end"
    scope_item: str | None = Field(default=None, min_length=1)
    worker: str | None = Field(default=None, min_length=1)         # the key of a session that no row names
    how: Literal["retire", "wrap_up", "cancel"]
    reason: str = Field(min_length=3, max_length=SAID_MAX)

    @model_validator(mode="after")
    def _names_one(self) -> HandlerEnd:
        if (self.scope_item is None) == (self.worker is None):
            raise ValueError("a handler.end names a row or a worker, one of them")
        if self.worker is not None and self.how != "cancel":
            raise ValueError(f"only a row's handler session is told to {self.how}")
        return self


def _row_named(raw: str) -> str:
    if not raw:
        raise ValueError("an empty name is no coverage row: give the row's name, or leave it out for your own target")
    return raw


_TriedRow = Annotated[str, AfterValidator(_row_named)]


class Attempt(_Ev):
    """One try at a subject of its row (a facet, or a success condition in words); it opens no facet. The store counts
    (`fold/handlers.py::_attempt`), and no count goes down."""
    kind: Literal["attempt"] = "attempt"
    scope_item: _TriedRow
    facet: str = Field(default="", description=(
        "the facet tried: its id (FT-n, F-n) as your brief lists it, or the success condition in words (authenticate, "
        "get execution, …), recorded under that name; empty only with a `cve`, recorded under the CVE"))
    outcome: AttemptOutcome = "failed"
    exhausted: bool | None = Field(default=None, description="failed or structural only: true closes the subject")
    note: str | None = None
    finding: str | None = Field(default=None, min_length=3, max_length=40, description=(
        "achieved only: the id (F-NNN) of the finding that documents this success"))
    not_a_finding: str | None = Field(default=None, min_length=10, max_length=SAID_MAX, description=(
        "achieved only: why this success is no finding (a milestone such as a flag read, a known accepted finding)"))
    # of recorded events alone: the account a success gave is what `LoginSeen` says
    access: str | None = Field(default=None, min_length=1, max_length=accounts.ACCOUNT_MAX)
    account: _AccountField | None = None
    cve: str | None = Field(default=None, description=(
        "the CVE this attempt tried, canonical `CVE-YYYY-NNNN`; filled when the facet's name holds exactly one CVE "
        "id. achieved: the CVE was exploited; structural: the target is not vulnerable"))
    goal: str | None = Field(default=None, pattern=GOAL_ID_RE, description=(
        "achieved only: the id (G-n) of the goal your brief lists that this success shows met (the last flag read, "
        "the access the goal names); a goal in force, unmet and of kind result, whose rows hold yours"))


class FacetSubject(BaseModel):
    """What a declared facet is about."""
    model_config = ConfigDict(extra="forbid")
    per: FacetPer
    key: str = Field(default="", max_length=FACET_SUBJECT_MAX)       # empty: the row itself
    label: str = Field(default="", max_length=FACET_SUBJECT_MAX)     # the words a brief shows for it


class FacetCloser(BaseModel):
    """What closes a declared facet: a fact in a shape, or a kind of ledger record."""
    model_config = ConfigDict(extra="forbid")
    fact: str | None = Field(default=None, min_length=1, max_length=80)
    shape: FacetShape | None = None
    values: list[Annotated[str, Field(min_length=1, max_length=40)]] = Field(default_factory=list, max_length=12)
    record: FacetRecord | None = None

    @model_validator(mode="after")
    def _one(self) -> FacetCloser:
        if (self.fact is None) == (self.record is None):
            raise ValueError("a closer is a fact with its shape or a record, one of the two")
        if self.fact is not None and self.shape is None:
            raise ValueError("a fact closer names its shape")
        if (self.shape == "one-of") != bool(self.values):
            raise ValueError("a `one-of` shape lists its values, and no other shape does")
        return self


class FacetOpen(_Ev):
    """Opens the facet of declaration `declared` (`<checklist>/<id>`) for one subject, with the declaration's words as
    they are now. One the row already holds takes the new words and digest and keeps its state."""
    kind: Literal["facet.open"] = "facet.open"
    scope_item: str = Field(min_length=1)
    declared: str = Field(pattern=r"^[a-z0-9-]{1,60}/[a-z0-9-]{1,40}$")
    subject: FacetSubject
    closes: FacetCloser | None = None            # None: an attempt closes it
    title: str = Field(min_length=1, max_length=FACET_TITLE_MAX)
    phase: FacetPhase
    do: str = Field(min_length=1, max_length=FACET_DO_MAX)
    skill: str | None = Field(default=None, min_length=1)        # None: a step of the work's own that names none
    ref: str | None = Field(default=None, min_length=1)
    needs: list[Annotated[str, Field(min_length=1, max_length=80)]] = Field(default_factory=list, max_length=4)
    run: str | None = Field(default=None, min_length=1, max_length=64)       # the pipeline the harness runs for it
    depth: Literal["testing"] | None = None      # the `roe.depth` that pipeline waits for (`facets.waits_for_testing`)
    digest: str = Field(min_length=8, max_length=64)
    id: str | None = Field(default=None, pattern=r"^FT-[0-9]+$")      # stamped


class FacetAnswer(_Ev):
    """An answer to a facet that a fact closes, recorded as its newest whatever the facet's state; `facets.standing`
    reads whether it closes the facet."""
    kind: Literal["facet.answer"] = "facet.answer"
    scope_item: str = Field(min_length=1)
    facet: FacetId = Field(description="the facet's id, as your brief lists it")
    value: str | list[Annotated[str, Field(max_length=SAID_MAX)]] = Field(description=(
        "the answer, in the facet's shape: `yes`/`no` (flag), one of its words (one-of), a whole number (count), a "
        "dotted version (version), a list of names, empty when there are none (names), an evidence/ or loot/ path "
        "(path), a sentence (text)"))
    evidence: str = Field(min_length=1, max_length=300, description=(
        "the evidence/<file> that shows the answer: a non-empty file of your pod's evidence directory"))
    fact: str | None = Field(default=None, min_length=1, exclude_if=lambda v: v is None, description=(
        "stamped by `record_answer` (`facets.lays`): the registry's name of the fact the answer lays on the row's map "
        "host, for a facet about the row a fact closes that the answer closes in shape"))


class FacetWaive(_Ev):
    """A session's word that a facet does not apply. It closes nothing: the facet waits for a ruling of the planner's or
    the operator's (`facet.rule`)."""
    kind: Literal["facet.waive"] = "facet.waive"
    scope_item: str = Field(min_length=1)
    facet: FacetId = Field(description="the facet's id, as your brief lists it")
    why: WaiveKind = Field(description=(
        "absent: what the step reads is not there; superseded: a higher identity or another answer covers it; "
        "access-lost: the session is gone and regaining it repeats a gated step; barred: the rules of engagement or a "
        "denial forbid it (name the rule or the gate); other"))
    reason: str = Field(min_length=FACET_REASON_MIN, max_length=SAID_MAX)


class FacetNote(BaseModel):
    """One facet a ruling names, and why."""
    model_config = ConfigDict(extra="forbid")
    id: FacetId
    reason: str = Field(min_length=FACET_REASON_MIN, max_length=SAID_MAX)


class FacetRuleOut(FacetNote):
    why: WaiveKind = "other"


class FacetRule(_Ev):
    """A ruling on facets of a row. `accept` rules out waiting ones under the session's own word, `refuse` reopens
    waiting ones; `rule_out` takes open or waiting ones, `reopen` closed or ruled-out ones."""
    kind: Literal["facet.rule"] = "facet.rule"
    scope_item: str = Field(min_length=1)
    accept: _FacetIds = Field(default_factory=list)
    refuse: list[FacetNote] = Field(default_factory=list, max_length=FACET_IDS_MAX)
    rule_out: list[FacetRuleOut] = Field(default_factory=list, max_length=FACET_IDS_MAX)
    reopen: list[FacetNote] = Field(default_factory=list, max_length=FACET_IDS_MAX)
    by: DirectedBy | None = None         # stamped
    # stamped: what the ledger held of the record that closed each reopened facet, which closes it no more
    records: dict[str, str] = Field(default_factory=dict)


class FacetRank(_Ev):
    """The order of the open facets, unranked ones after it. It replaces the one before whole; no ids clear it."""
    kind: Literal["facet.rank"] = "facet.rank"
    ids: _FacetIds = Field(default_factory=list)
    reason: str = Field(default="", max_length=SAID_MAX)


class FacetWithdraw(_Ev):
    """Withdraws declared facets whose declaration left the content or whose condition no longer holds. One keeps its
    record and is counted no more; the scan names none that is closed or ruled out."""
    kind: Literal["facet.withdraw"] = "facet.withdraw"
    scope_item: str = Field(min_length=1)
    ids: Annotated[list[FacetId], Field(min_length=1, max_length=FACETS_MAX)]
    why: Literal["content", "condition"]


class SurfaceNotes(_Ev):
    """A screen helper's hand-back notes, kept per surface host for the next one on that host; later notes replace
    them."""
    kind: Literal["surface.notes"] = "surface.notes"
    host: str = Field(min_length=1)
    notes: str = Field(min_length=1)


class HelperFacet(BaseModel):
    """A facet a helper is booked for, and the label its assignment lists it under."""
    model_config = ConfigDict(extra="forbid")
    id: FacetId
    label: str = Field(pattern=HELPER_LABEL_RE)


class HelperAsked(BaseModel):
    """What a helper booking asked for: all its sessions start from. It is for one facet at most, whose product the CVEs
    its sessions record are of."""
    model_config = ConfigDict(extra="forbid")
    task: str = ""
    constraints: str | None = None
    skill: str | None = None
    refs: list[str] = Field(default_factory=list)
    surface: str | None = None
    facets: list[HelperFacet] = Field(default_factory=list, max_length=1)


class HelperRecorded(BaseModel):
    """What a booking's sessions recorded: their events per kind, and the first and last ledger position of those."""
    model_config = ConfigDict(extra="forbid")
    kinds: dict[str, int] = Field(default_factory=dict)
    cves: list[str] = Field(default_factory=list)              # the CVE ids among their facts
    first: int | None = Field(default=None, ge=1)
    last: int | None = Field(default=None, ge=1)


class HelperSpawn(_Ev):
    """A helper booked for a row, before any session of it starts."""
    kind: Literal["helper.spawn"] = "helper.spawn"
    id: str | None = Field(default=None, pattern=HELPER_ID_RE)        # stamped
    role: HelperRole
    scope_item: str = Field(min_length=1)
    asked: HelperAsked = Field(default_factory=HelperAsked)


class HelperReturn(_Ev):
    """A helper booking's end, recorded once the last session of its chain ended. `summary` is that session's hand-back
    (`handback`), else its last words or its error, redacted on a secret-gated engagement."""
    kind: Literal["helper.return"] = "helper.return"
    id: str = Field(pattern=HELPER_ID_RE)
    scope_item: str = Field(min_length=1)
    ending: str = Field(min_length=1, max_length=40)              # its last session's, or `HELPER_CUT`
    cause: Cause | None = None
    summary: str = ""
    handback: bool = False
    blocked_on: str | None = None
    # the labels of its facets a cve helper says it researched
    researched: list[Annotated[str, Field(pattern=HELPER_LABEL_RE)]] = Field(default_factory=list,
                                                                             max_length=FACET_IDS_MAX)
    recorded: HelperRecorded = Field(default_factory=HelperRecorded)
    sessions: list[str] = Field(default_factory=list)


class CoverageCarry(_Ev):
    """Carries the coverage verdict that a row's facets held back (`HandlerReturn.held_by`), once they are settled: from
    then on it stands as if the hand-back had carried it."""
    kind: Literal["coverage.carry"] = "coverage.carry"
    scope_item: str
    verdict: CarriedVerdict


class CoverageClose(_Ev):
    kind: Literal["coverage.close"] = "coverage.close"
    scope_item: str
    state: CloseState = COVERED
    verdict: CloseVerdict | None = None
    note: str | None = None
    by_operator: Literal[True] | None = None   # stamped: an operator's close
    # the verdict the row carried as it closed: a review that settles after the close derives the row's verdict from it
    carried: CarriedVerdict | None = None
    # the row's last hand-back that carried a verdict, as its closer read the ledger (0: none): the close is recorded
    # only while that is still the last; None binds it to none
    returned: int | None = Field(default=None, ge=0)


class FindingProof(BaseModel):
    """A finding's proof pointer: where the claim shows, and the literal text that shows it."""
    model_config = ConfigDict(extra="forbid")
    kind: ProofKind = Field(description="exec_marker: `ref` is the id of an exec or job_start call (the `[job <id>` in "
                                        "its result); evidence_file: `ref` is the evidence/<file> a command wrote its "
                                        "output to; exchange: `ref` is the id of a web_history line whose contents are kept")
    ref: str = Field(min_length=1, max_length=300, description="the job id, the evidence/<path> of the file, or the exchange's id")
    marker: str = Field(min_length=PROOF_MARKER_MIN, max_length=PROOF_MARKER_MAX,
                        description="a literal string (6+ characters, one line) in that output or file that shows the "
                                    "claim (a flag, an id, a banner line); not text the command itself would echo back")
    shows: ProofShows | None = Field(default=None, description="what that output shows (rules/core.md §7)")
    before: str | None = Field(default=None, min_length=1, max_length=40, description=(
        "for shows=effect: the job id of the control (rules/core.md §7: the read before the change, or the same request "
        "without the flaw), ended before this proof's command started; for an exchange, the control's exchange id"))
    observed: str | None = Field(default=None, min_length=OBSERVED_MIN, max_length=SAID_MAX, description=(
        "one sentence (rules/core.md §7), e.g. \"an anonymous save changed the description of a test site object; a "
        "second anonymous read returned the new value\""))


def finding_host(raw: str) -> str:
    """A host as the ledger keys it, an address or a name. Raises ValueError for any other text: a network, a URL, a
    host:port."""
    h = hostname(raw)
    if (key := address_key(h)) is not None:
        return key
    if not _HOSTNAME_RE.fullmatch(h):
        raise ValueError(f"{raw!r} is no IP address or host name: name each host alone, as your brief lists it")
    return h


_FindingHost = Annotated[str, Field(min_length=1, max_length=HOST_NAME_MAX), AfterValidator(finding_host)]


class FindingAdd(_Ev):
    """A finding, identified by its draft (else by `artifact`): the same one recorded again is that finding. A draft with
    the root cause or the fix site of a finding on its host is filed under it (`fold/findings.py::_new_id`)."""
    kind: Literal["finding.add"] = "finding.add"
    id: str | None = Field(default=None, min_length=1)
    title: str
    severity: Severity | None = None
    draft: str | None = Field(default=None, description="the finding draft: findings/<file>.md, one finding per draft")
    artifact: str = Field(description="the evidence behind the finding (evidence/<file>)")
    affected: str | None = Field(default=None, min_length=1, max_length=500, description=(
        "the asset: host:port or URL (default: the scope item); for a flaw entered through a page or route, its URL, "
        "which names the entry point when the draft is filed as one"))
    hosts: list[_FindingHost] = Field(
        default_factory=list, max_length=FINDING_HOSTS_MAX, exclude_if=lambda v: not v, description=(
            "the other hosts you confirmed this finding on with the same check: siblings of your host's cluster, each "
            "named as your brief lists it"))
    status: FindingStatus | None = None
    scope_item: str | None = None
    proof: FindingProof | None = Field(
        default=None, description="what proves it: the command output or evidence file holding a marker that shows "
                                  "the claim; the harness checks the marker is there")
    root_cause: str | None = Field(
        default=None, max_length=ROOT_CAUSE_MAX, pattern=ROOT_CAUSE_RE,
        description="the one flaw the finding is about, as a slug (lower-case words joined by dashes)")
    fix_site: str | None = Field(
        default=None, min_length=3, max_length=FIX_SITE_MAX, pattern=FIX_SITE_RE,
        description="the one place the patch lands, as path:function (e.g. proxy/auth.py:check_key); your brief lists "
                    "the accepted findings of your host with their fix sites")
    site: str | None = None    # stamped: `fix_site`'s normal form
    # stamped: the record leaves an accepted draft citing another proof, which withdraws the accept
    withdraws: Literal[True] | None = Field(default=None, exclude_if=lambda v: v is None)
    preconditions: list[_Precondition] = Field(
        default_factory=list, max_length=PRECONDITIONS_MAX, description="one short line each (rules/core.md §3)")
    refutes: list[_DeadEndId] = Field(
        default_factory=list, description="the ids (DE-n) of the dead ends this finding disproves")
    facet: FacetId | None = Field(default=None, description=(
        "the id of the facet of your row this finding settles, as your brief lists it; it proves a lead only with a "
        "checked `proof`"))

    @field_validator("severity", mode="before")
    @classmethod
    def _severity(cls, v: Any) -> Any:
        return v.strip().lower() if isinstance(v, str) else v


class FindingLead(_Ev):
    """A lead imported by the operator: what a finding accepted in another engagement declared, and nothing of its draft,
    evidence, proof or review. One whose flaw a row on its host already records is refused."""
    kind: Literal["finding.lead"] = "finding.lead"
    id: str | None = Field(default=None, min_length=1)
    title: str = Field(min_length=1)
    severity: Severity | None = None
    scope_item: str = Field(min_length=1)
    affected: str | None = Field(default=None, min_length=1, max_length=500)
    root_cause: str | None = Field(default=None, max_length=ROOT_CAUSE_MAX, pattern=ROOT_CAUSE_RE)
    fix_site: str | None = Field(default=None, min_length=3, max_length=FIX_SITE_MAX, pattern=FIX_SITE_RE)
    preconditions: list[_Precondition] = Field(default_factory=list, max_length=PRECONDITIONS_MAX)
    lead_from: str = Field(min_length=1, max_length=200,
                           description="where it was accepted: `<type>/<slug> <finding id>`")


class LeadAdd(_Ev):
    """A lead: a claim, kept as a findings row in review state `lead` until its proof or an answer. It is recorded on the
    row it is addressed to (`scope_item`, stamped); the row that owes it an answer is read (`facets.owing`)."""
    kind: Literal["lead.add"] = "lead.add"
    id: str | None = Field(default=None, min_length=1)
    scope_item: str | None = Field(default=None, min_length=1)
    by: str | None = Field(default=None, min_length=1)                    # stamped: the row it was recorded from
    origin: Literal["session", "planner", "operator"] | None = None       # stamped
    for_class: str | None = Field(default=None, max_length=SLUG_MAX, pattern=f"^{SLUG_RE.pattern}$", description=(
        "only on a repository, to hand the lead to another audit surface of it: the class the flaw belongs to, as the "
        "slug of a surface your brief names or one of your own. Omitted: the lead is your own row's, on a host the "
        "host's"))
    topic: str | None = Field(default=None, max_length=SLUG_MAX, pattern=f"^{SLUG_RE.pattern}$", description=(
        "on a host, always: the topic of the list whose question your claim asks, the flaw's own when it asks what a "
        "proven flaw opens, `other` for none. It says which pages the lead's session is given. On a repository, never"))
    site: str | None = Field(default=None, min_length=3, max_length=FIX_SITE_MAX, pattern=FIX_SITE_RE, description=(
        "where the flaw is, one token: path:function, or a route, or `host:port` of a service; only for a claim of a flaw "
        "at a place. On a target with source code it is held to what record_finding holds a fix_site to: the finding that "
        "proves the lead is filed there"))
    claim: str = Field(min_length=10, max_length=SAID_MAX, description=(
        "what you think is there or would work, in one sentence that asks one question. The same doubt about several "
        "places is one lead that names them. A place that needs another operation, another account or another technique "
        "is a lead of its own, and so is another doubt about a place a lead or a finding already names as its `site`: "
        "leave `site` out and name the place in the claim"))
    name: ShortName = None
    saw: str = Field(min_length=10, max_length=SAID_MAX, description=(
        "what you read that makes you think so; on a target with source code, with the path:lines you read"))
    host: str | None = Field(default=None, min_length=1, max_length=253, description=(
        "on a list, a range or a picked host, always: the one host the claim is about, by its name or its address, from a "
        "picked host another one than it; of several that show it, the one that shows it best, the others named in the "
        "claim. On any other row, never: the row is the host"))
    apart: list[Annotated[str, Field(pattern=r"^F-\d{3,}$")]] = Field(
        default_factory=list, max_length=SESSION_LEADS_MAX, exclude_if=lambda v: not v, description=(
            "the open leads on the same subject that the reply to this call listed, by id, once you read them and yours asks "
            "another question"))
    # the ledger records the planner's lead comes from, or the picked lead the operator's is made of
    source: str | None = Field(default=None, min_length=1)
    basis: list[Annotated[str, Field(min_length=1, max_length=200)]] = Field(default_factory=list, max_length=BASIS_MAX)
    asset: str | None = Field(default=None, min_length=1)                 # the inventory entry its host is picked for
    on: str | None = Field(default=None, min_length=1)                    # stamped: its host's row, picked before


class LeadPick(_Ev):
    """The operator picks a host of the inventory by one of its leads, while the run only looks: its fold opens the row
    on which one scout works the host whole."""
    kind: Literal["lead.pick"] = "lead.pick"
    lead: str = Field(pattern=r"^F-\d{3,}$")
    asset: str | None = Field(default=None, min_length=1)                 # the inventory entry; omitted, the lead's host
    scope_item: str | None = Field(default=None, min_length=1)            # stamped: the row
    # stamped: the other open leads of that host
    leads: list[Annotated[str, Field(pattern=r"^F-\d{3,}$")]] = Field(default_factory=list)


class LeadPicked(_Ev):
    """Lead `id` is from here on about the host the operator picked, and worked on that host's row. Recorded in the write
    of his `lead.pick`, never alone."""
    kind: Literal["lead.picked"] = "lead.picked"
    id: str = Field(min_length=1)
    host: str = Field(min_length=1)
    on: str = Field(min_length=1)


class FindingReviewEv(_Ev):
    """A verdict on one draft: a finding's own (`id` F-NNN), an instance's (F-NNN.k) or an entry point's
    (F-NNN.e<n>, F-NNN.k.e<n>). `docs/architecture/reviews.md` tells what each verdict does."""
    kind: Literal["finding.review"] = "finding.review"
    id: str
    verdict: ReviewVerdict
    note: str | None = None
    promoted: bool = False
    severity: Severity | None = None                               # only on an accept; without one, the draft's rating stays
    duplicate_of: str | None = Field(default=None, min_length=1)   # an accept folds the draft into that finding, an instance
    site: str | None = None    # stamped: the folded finding's fix site in normal form
    draft_sha: str | None = Field(default=None, min_length=64, max_length=64)   # sha256 of the draft content reviewed
    # the draft judged: a move under `duplicate_of` changes the `id` and keeps this
    draft: str | None = Field(default=None, min_length=1, exclude_if=lambda v: v is None)
    # binds an accept to the proof it judged: refused once the record cites another, stamped when it names none
    proof_sha: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$", exclude_if=lambda v: v is None)
    reviewer: str | None = Field(default=None, min_length=1, description="the binding that gave the verdict")
    confirms: bool = False                  # a second review of an accept, which never raises the rating
    # the claim check on the record's checked proof; `overstated` names the grade shown and the corrected account
    claim: ClaimVerdict | None = None
    shown: ProofShows | None = None
    observed: str | None = Field(default=None, min_length=OBSERVED_MIN, max_length=SAID_MAX)
    # on a `revise` or a `reject` recorded while a session of the draft's row runs: the session whose inbox takes it
    scope_item: str | None = Field(default=None, min_length=1, exclude_if=lambda v: v is None)
    worker_id: str | None = Field(default=None, min_length=1, exclude_if=lambda v: v is None)


class DraftVersion(_Ev):
    """A version of a finding draft, by its content (`draft_sha`), read while no session of its row runs. A verdict on a
    draft names one of its recorded versions."""
    kind: Literal["draft.version"] = "draft.version"
    scope_item: str = Field(min_length=1)
    draft: str = Field(min_length=1)
    draft_sha: str = Field(min_length=64, max_length=64)
    writers: list[str] = Field(default_factory=list)          # the bindings whose sessions may have written it
    served: list[str] = Field(default_factory=list)           # the models that served those, where not their binding's
    owed: bool | None = None                                  # whether it owes a review; None leaves that as it stands


class FindingPromote(_Ev):
    """An accepted draft copied to the engagement directory after its review, when its verdict left it unpromoted: a
    secret audit blocked it then, or it changed since."""
    kind: Literal["finding.promote"] = "finding.promote"
    id: str


class FindingProofSet(_Ev):
    """The harness's check of a proof pointer: whether the marker is in what the pointer names, never whether the claim is
    true. Refused once the finding no longer cites the pointer that was checked."""
    kind: Literal["finding.proof"] = "finding.proof"
    id: str | None = Field(default=None, min_length=1)                                       # stamped from the draft
    draft: str = Field(min_length=1)
    proof: FindingProof
    state: ProofState
    digest: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")                      # sha256 of what held the marker
    note: str | None = Field(default=None, max_length=300)
    grade: ProofShows | None = None                                                          # of a checked proof
    stream: JobStream | None = Field(default=None, exclude_if=lambda v: v is None)           # the job output that held it
    # the proof the check was made on, which the record must still cite
    proof_sha: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$", exclude_if=lambda v: v is None)
    # stamped: the check changed the proof an accept judged, and it withdraws that accept; or the one a claim check is on
    withdraws: Literal[True] | None = Field(default=None, exclude_if=lambda v: v is None)
    drops_claim: Literal[True] | None = Field(default=None, exclude_if=lambda v: v is None)


class DeliverableReview(_Ev):
    """The close-out's judgment of one document in one of its rounds; `unreviewed`: no review was conclusive."""
    kind: Literal["deliverable.review"] = "deliverable.review"
    artifact: str = Field(min_length=1)          # the deliverable's pod path
    round: int = Field(ge=1)
    verdict: DeliverableVerdict
    note: str | None = None
    author: str | None = None                    # the reporter binding
    reviewer: str | None = None                  # the reviewer binding whose verdicts decided it


# The prose of a rendered deliverable, with the bounds of each field in characters: a finding's, then the summary's
REPORT_FIELDS: dict[str, tuple[int, int]] = {
    "description": (40, 2000), "business_risk": (40, 1000), "remediation_high": (20, 600),
    "remediation_technical": (40, 2500)}
SUMMARY_MIN, SUMMARY_MAX = 200, 4000


def _report_field(name: str, description: str) -> Any:
    low, high = REPORT_FIELDS[name]
    return Field(min_length=low, max_length=high, description=f"{description} ({low} to {high} characters)")


class FindingReport(_Ev):
    """The report text of an accepted finding, by its own id and never an instance's or an entry point's. Recorded again
    it replaces the four fields."""
    kind: Literal["finding.report"] = "finding.report"
    id: str = Field(min_length=1, description="the finding's id as your digest lists it (F-NNN)")
    description: str = _report_field("description", (
        "what the flaw is and how it is reached, for the engineer who will fix it: the mechanism, in prose"))
    business_risk: str = _report_field("business_risk", (
        "what it means for the organisation in business terms, no stronger than the proof shows"))
    remediation_high: str = _report_field("remediation_high", (
        "the fix in one or two sentences a manager can assign"))
    remediation_technical: str = _report_field("remediation_technical", (
        "the fix for the engineer: where the patch lands and what it changes"))


class ReportSummary(_Ev):
    """The engagement's executive summary; recorded again it replaces the earlier one."""
    kind: Literal["report.summary"] = "report.summary"
    summary: str = Field(min_length=SUMMARY_MIN, max_length=SUMMARY_MAX, description=(
        f"the executive summary's prose, {SUMMARY_MIN} to {SUMMARY_MAX} characters: what the assessment showed about "
        "the organisation's exposure and what limits it, in business terms"))


LoginPlace = Literal["host", "service"]
LOGIN_SERVICE_MAX = 60
Port = Annotated[int, Field(ge=0, le=65535)]
PortProto = Literal["tcp", "udp", "sctp"]


def service_key(text: str) -> str:
    """A service as a login keeps it, lower case and each run of blanks one."""
    return " ".join(text.split()).lower()


def _login_service(value: str) -> str:
    if len(kept := service_key(value)) > LOGIN_SERVICE_MAX or not kept.isprintable():
        raise ValueError(f"a service is a word or two on one line, at most {LOGIN_SERVICE_MAX} characters")
    return kept


def _login_realm(value: str) -> str:
    if not re.fullmatch(r"[A-Za-z0-9_.:%-]*", value):
        raise ValueError("a realm is a domain or a local host")
    return hostname(value)


_LoginService = Annotated[str, AfterValidator(_login_service)]
_LoginRealm = Annotated[str, Field(max_length=HOST_NAME_MAX), AfterValidator(_login_realm)]
RightAsked = Literal["logs-in", "runs", "administers"]      # how strong a right a checklist or a condition asks for
Level = Literal[RightAsked, "reads", "sends"]                # … and of a foothold, whose last two no account holds (`state/footholds.py`)
WaitKind = Literal["right", "port", "scope", "judgement"]
JudgedBy = Literal["client", "depth", "block"]
# by kind, the fields a `Wait` has to name and those it may; a `right` names a host or a realm (`Wait._held`)
_WAIT_FIELDS: Mapping[WaitKind, tuple[frozenset[str], frozenset[str]]] = {
    "right": (frozenset(), frozenset({"host", "realm", "account", "right", "at", "service"})),
    "port": (frozenset({"host", "port"}), frozenset({"proto"})), "scope": (frozenset({"host"}), frozenset()),
    "judgement": (frozenset(), frozenset({"of"}))}


class Wait(BaseModel):
    """What one condition of a dead end waits for. What it leaves out may be anything (`state/waits.py`)."""
    model_config = ConfigDict(extra="forbid")
    kind: WaitKind = Field(description=(
        "`right`: an access the run can use, an account, a key or a token that gets in (one that is only disclosed is a "
        "`judgement`); `port`: a port of the target that is open, never a listener of the pod; `scope`: a host the scope does "
        "not hold; `judgement`: anything else, for somebody to judge. The harness meets the first three itself, once a record of "
        "any row shows one"))
    host: _FindingHost | None = Field(default=None, description=(
        "of a `right`, a `port` and a `scope`: one host, by its name or its address, never a range"))
    realm: _LoginRealm | None = Field(default=None, description=(
        "of a `right`: the realm its account is of, a domain or a host; with no `host`, on any host its accounts get in"))
    account: str | None = Field(default=None, description="of a `right`: the one account it has to be; left out, any will do")
    right: RightAsked | None = Field(default=None, description="of a `right`: what it gives there, `logs-in` when left out")
    at: LoginPlace | None = Field(default=None, description=(
        "of a `right` on a `host`: `host`, the system itself, or `service`, an application, an API or a store on it; left "
        "out, either will do"))
    service: _LoginService | None = Field(default=None, description=(
        "of a `right` at a service: which one, as its login names it (`443/tcp`, `ssh`); left out, any will do"))
    port: Port | None = Field(default=None, description="of a `port`: its number")
    proto: PortProto | None = Field(default=None, description="of a `port`: `tcp` when left out")
    of: JudgedBy | None = Field(default=None, description=(
        "of a `judgement`: `client`, a fact or an access he alone gives, which the report puts to him; `depth`, a request this "
        "run's depth refuses, a login or a write; `block`, the host refuses us; left out, nobody's in particular"))

    @field_validator("*", mode="before")
    @classmethod
    def _left_out(cls, value: Any) -> Any:
        """A model may write an empty text for a field it leaves out."""
        return None if isinstance(value, str) and not value.strip() else value

    @model_validator(mode="after")
    def _of_its_kind(self) -> Wait:
        given, (needs, takes) = self.model_dump().keys() - {"kind"}, _WAIT_FIELDS[self.kind]
        if other := sorted(given - needs - takes):
            raise ValueError(f"a `{self.kind}` has no {', '.join(other)}: it takes {', '.join(sorted(needs | takes))}")
        if left := sorted(needs - given):
            raise ValueError(f"a `{self.kind}` names its {' and '.join(left)}")
        if self.kind == "right":
            self._held()
        elif self.kind == "port":
            self.proto = self.proto or "tcp"
        return self

    def _held(self) -> None:
        """A right as it is compared: its account apart from its realm, its strength and its place said."""
        if self.account is not None:
            if (who := accounts.named(self.account)) is None or who.realm is not None and self.realm is not None:
                raise ValueError("`account` is one account with its realm given once: `REALM\\name`, `name@realm`, or `name` "
                                 "beside `realm`")
            self.account, self.realm = who.name, self.realm if who.realm is None else _login_realm(who.realm)
        if self.realm == "":            # `.`: the host's own accounts
            self.realm = self.host
        if self.host is None and self.realm is None:
            raise ValueError("a `right` names the `host` it is on, or the `realm` its account is of where any host will do")
        self.right, self.at = self.right or "logs-in", self.at or ("service" if self.service else None)
        if self.at and self.host is None or self.service and self.at != "service":
            raise ValueError("`at` says where on the `host` the right stands, and `service` which one where that is `service`")
        if self.at == "service" and self.right == "runs":
            raise ValueError("commands run on a host: `runs` stands at no service")

    @model_serializer(mode="wrap")
    def _named(self, dump: SerializerFunctionWrapHandler) -> dict[str, Any]:
        return {k: v for k, v in dump(self).items() if v is not None}


class DeadendAdd(_Ev):
    """A dead end: what was tried, and the failure that never changed. One recorded as a claim waits until a dead end of
    another session `confirms` it (`dead_ends.is_claim`)."""
    kind: Literal["deadend.add"] = "deadend.add"
    id: str | None = Field(default=None, min_length=1)      # stamped
    objective: str
    name: ShortName = None
    failure_signature: str = Field(description="the failure that never changed across the tries")
    target: str
    deadend_kind: DeadKind
    generalizes: bool = False
    why: str = ""
    confirms: str | None = Field(default=None, min_length=1, description=(
        "the id (DE-n) of a dead end claim another session recorded, listed in your brief for re-test"))
    unless: list[Annotated[str, Field(min_length=1, max_length=UNLESS_CHARS)]] = Field(
        default_factory=list, max_length=UNLESS_MAX, description=(
            "the conditions under which this claim falls, one short sentence each (\"the signing key disclosed\"): "
            "given, the dead end is closed only until a record meets one (rules/core.md §9), and `awaits`, `facet` and "
            "`severity` are required"))
    facet: str | None = Field(default=None, min_length=1, description=(
        "with `unless`: the facet of `target` this dead end closes, by the name its attempts were recorded under"))
    severity: Severity | None = Field(default=None, description=(
        "with `unless`: the severity a finding of `objective` would have if a condition were met"))
    facets: _FacetIds = Field(default_factory=list, description=(
        "the ids of the facets of your row this dead end answers: closing its route closes them; with `unless` they are "
        "dormant until a record meets a condition"))
    awaits: list[Wait] = Field(default_factory=list, max_length=UNLESS_MAX, exclude_if=lambda v: not v, description=(
        "with `unless`: what each of its conditions waits for, one entry a condition, in their order"))
    # of recorded events alone: what a condition waits for is its entry of `awaits`
    waits: Literal["client", "depth", "scope", "block"] | None = Field(default=None, exclude_if=lambda v: v is None)


class DeadendMeet(_Ev):
    """A record meets a condition of a conditional dead end, which is an open route again: its facet takes attempts, and
    the pass reopens its row when that was done. It refutes nothing: the claim held."""
    kind: Literal["deadend.meet"] = "deadend.meet"
    deadend: _DeadEndId = Field(description="the id (DE-n) of the conditional dead end, as your brief lists it")
    condition: int = Field(ge=1, description="which of its conditions the record meets, by its number in your brief")
    finding: str | None = Field(default=None, min_length=1, description=(
        "the finding or the lead (F-NNN) that meets it; or name a map fact with `fact` and `on`, or a credential with `cred`"))
    fact: str | None = Field(default=None, min_length=1, description="the map fact that meets it, by its `what`")
    on: str | None = Field(default=None, min_length=1, description="the map host or component `fact` is recorded on")
    cred: str | None = Field(default=None, min_length=1, description=(
        "the recorded credential that meets it (an account, a token, a key), by its reference"))
    reason: str | None = Field(default=None, min_length=3, max_length=SAID_MAX)      # stays on the event: no row keeps it
    # the pass's alone, which reads what the condition waits for (`state/waits.py`): its kind, the host as the ledger names it
    # where that shows, and for a right the position of the record that gave it, unless a database keeps none
    wait: WaitKind | None = None
    host: str | None = Field(default=None, min_length=1)
    login: int | None = Field(default=None, ge=1)


class DeadendCondition(_Ev):
    """Adds one condition to a dead end, whose facet is then dormant until a record meets one. The first condition names
    the facet and the severity, a later one neither; it confirms nothing."""
    kind: Literal["deadend.condition"] = "deadend.condition"
    deadend: _DeadEndId = Field(description="the id (DE-n) of the dead end")
    unless: str = Field(min_length=1, max_length=UNLESS_CHARS, description=(
        "one condition under which the dead end's claim falls, a short sentence (\"the signing key disclosed\")"))
    awaits: Wait | None = Field(default=None, exclude_if=lambda v: v is None, description="what the condition waits for")
    facet: str | None = Field(default=None, min_length=1, description=(
        "on a dead end with no condition yet: the facet of its target row it closes, by the name its attempts were "
        "recorded under"))
    severity: Severity | None = Field(default=None, description=(
        "on a dead end with no condition yet: the severity a finding of its objective would have if a condition "
        "were met"))


class DeadEndLift(_Ev):
    """The operator lifts a dead end that came from the harness, the network or a wrong premise, not from the target: it
    is an open route again."""
    kind: Literal["deadend.lift"] = "deadend.lift"
    id: str = Field(min_length=1)          # DE-n
    lifted_by: str = Field(min_length=1)   # the reason

class CredSet(_Ev):
    """A credential as observed, by reference and never by value. Its approval and the account rules are
    `account.set`'s."""
    kind: Literal["cred.set"] = "cred.set"
    cred: str
    type: CredType | None = None
    username: str | None = None
    identity: _AccountField | None = Field(default=None, description=(
        "the typed account this credential names, beside `username`; filled at admission when `username` is one "
        "account name and nothing else"))
    found_on: str | None = None
    use: str | None = None
    valid_on: list[str] = Field(default_factory=list)       # of recorded events alone: what came of a login is `LoginSeen`
    suspected_on: list[str] = Field(default_factory=list)
    services: dict[str, list[str]] = Field(default_factory=dict,
                                           description="coverage key -> the services the credential is for there")
    test_account: Literal[True] | None = None
    # kept from a test account's first record alone
    fixture: str | None = Field(default=None, pattern=r"^fx-[1-9][0-9]*$", description=(
        "the fixture this test account is, `fx-N`: given with its first record, beside test_account"))
    derived_from: str | None = Field(default=None, min_length=1)
    owner: str | None = None                  # stamped: the row that created this test account
    # stamped: the account this credential is a session of, up its `derived_from` chain
    session_of: str | None = None


class AccountSet(_Ev):
    """A credential's approval and the rules of a test account. A worker records `common` and `renewed` alone; the
    stamped fields are never a value its recorder gave."""
    kind: Literal["account.set"] = "account.set"
    cred: str = Field(min_length=1)
    status: CredStatus | None = None
    # the `account` gate's decision on a worker's test account
    account: GateStatus | None = None
    sharing: Sharing | None = None               # how rows share this account
    common: Literal[True] | None = Field(default=None, description=(
        "true: the row that created this test account gives it to the other rows (it becomes single-session)"))
    # a session retired when its account became exclusive is one again: the account's holder recorded it again
    renewed: Literal[True] | None = None
    # the rows that leave the account's `drain`: no session and no job of theirs runs (terminals are not waited for)
    drained: list[str] | None = None
    # stamped on the record that makes the account exclusive
    ends_turn: str | None = None              # the account row whose login turn goes back
    drain: list[str] | None = None            # the live rows of its hosts, which its first hold waits for
    retires: list[str] | None = None          # its sessions recorded until then


class CoverageRevisit(_Ev):
    """Reopens a done row for a bounded revisit, under the key of what the ledger gained after the row was done. One key
    reopens one row once."""
    kind: Literal["coverage.revisit"] = "coverage.revisit"
    scope_item: str = Field(min_length=1)
    key: str = Field(min_length=1)
    reason: RevisitReason


class CredUse(_Ev):
    """A session's first use of a recorded credential on one destination, as the credential guard let it pass. It says the
    login was allowed, never what came of it (`login.seen`)."""
    kind: Literal["cred.use"] = "cred.use"
    cred: str = Field(min_length=1)
    scope_item: str = Field(min_length=1, description="the row the session works on")
    worker: str = Field(min_length=1, description="the worker session that used it")
    target: str | None = Field(default=None, min_length=1, description="the destination it was used on")


LoginAnswer = Literal["admin", "runs", "opened", "restricted", "refused", "locked", "unseen"]
# Who says what came of a login: a tool's output or database as the harness read it, the harness's login check, or a session
LoginBasis = Literal["stdout", "database", "check", "word"]
READ_BASES: tuple[LoginBasis, ...] = ("stdout", "database")      # those a parse gives
WordAnswer = Literal["admin", "runs", "opened", "refused", "unseen"]        # what a session can say
_ANSWERS_OF: Mapping[LoginBasis, frozenset[LoginAnswer]] = {
    "stdout": frozenset(get_args(LoginAnswer)), "database": frozenset({"admin", "opened"}),
    "check": frozenset({"opened", "refused"}), "word": frozenset(get_args(WordAnswer))}
OUTCOMES_MAX = 40             # the entries one `record_outcome` takes


LinkKey = Annotated[tuple[Filled, Filled, Filled], Field(description="a chain link by its `from`, `to` and `via`")]


class LinkEnd(BaseModel):
    """A foothold as an end of a chain link names it: the same fields are the same foothold."""
    model_config = ConfigDict(extra="forbid")
    host: str = Field(min_length=1, description="the one host, by its name or any of its addresses")
    service: _LoginService = Field(default="", description=(
        "the one service the level is at, as a login names it (`443/tcp`, `ssh`); left out, the machine itself"))
    level: Level = Field(description=(
        "`administers`, `runs` (commands on the machine) or `logs-in` are an account's; `reads` (data of the service) and `sends` "
        "(requests leave from there) need none. A service that asks for no login is `reads`, or `administers` with the account `anonymous`"))
    account: str | None = Field(default=None, min_length=1, description=(
        "whose level it is, `REALM\\name` or the host's own `name`; left out where `credential` names it"))


class SecretEnd(BaseModel):
    """A secret that was used, as an end of a chain link."""
    model_config = ConfigDict(extra="forbid")
    credential: str = Field(min_length=1, description="a secret, by its recorded reference")


class EffectEnd(BaseModel):
    """The effect that a finding shows, as an end of a chain link."""
    model_config = ConfigDict(extra="forbid")
    finding: str = Field(min_length=1, description="an effect, by the id (F-n) of the finding that shows it")


End = LinkEnd | SecretEnd | EffectEnd


class Gained(BaseModel):
    """A foothold, by its machine, that no record before gave, or with `account` a further account of a domain at one held already."""
    model_config = ConfigDict(extra="forbid")
    host: str
    service: str = ""
    level: Level
    account: str | None = None


class LoginSeen(_Ev):
    """What came of logins, observed together and never with the credential's value. A repeated pair starts another
    event; the time of a refusal is the event's."""
    kind: Literal["login.seen"] = "login.seen"
    job: str = Field(default="", max_length=128, pattern=r"^[A-Za-z0-9_-]*$")
    part: int = Field(default=0, ge=0)
    service: _LoginService = ""               # what the login went over, "" where a session names none
    place: LoginPlace = "host"                # what the right stands on: the host, or `service` of it alone
    basis: LoginBasis = "stdout"
    realm: _LoginRealm = ""                   # "": each host's own accounts
    cred: str = ""
    answers: dict[LoginAnswer, dict[str, list[str]]]    # answer -> host -> accounts, none beside a `cred` that names none
    finding: str | None = Field(default=None, min_length=1)     # a session's: the finding that documents the right
    link: LinkKey | None = None               # … and the chain link that tells how it was gained (`chain_links.ends`)
    gained: list[Gained] = Field(default_factory=list)          # stamped: what of it is news (`footholds.news`)

    @model_validator(mode="after")
    def _of_its_basis(self) -> LoginSeen:
        if self.basis == "database" and (self.job or self.cred):
            raise ValueError("database relations name historical rights, no job and no credential reference")
        if other := self.answers.keys() - _ANSWERS_OF[self.basis]:
            raise ValueError(f"basis {self.basis} gives no answer {', '.join(sorted(other))}")
        if self.basis != "word" and (self.finding is not None or self.link is not None):
            raise ValueError("only a session's word names the finding or the link that documents a right")
        if self.basis == "word" and self.job:
            raise ValueError("a session's word is read from no job")
        if self.basis == "word" and not self.cred and self.link is None and self.answers.keys() & {"opened", "refused"}:
            raise ValueError("a word with no credential says runs, admin or unseen: name the credential that logged in or was refused, or "
                             "record how the account was got without one (record_chainlink)")
        if self.place == "service" and not self.service:
            raise ValueError("a right at a service names the service")
        if self.place == "service" and "runs" in self.answers:
            raise ValueError("commands run on a host: `runs` stands at no service")
        return self

    @model_validator(mode="after")
    def _pairs(self) -> LoginSeen:
        seen: set[tuple[str, str]] = set()
        normal: dict = {}
        blank = "" if self.basis in READ_BASES else " "      # what a parse reads is the target's text, whose names hold none
        for answer, hosts in self.answers.items():
            for raw, accounts_ in hosts.items():
                host = self._host(raw, answer)
                if not accounts_ and not self.cred:
                    raise ValueError("a login with no credential names its account")
                for name in accounts_:
                    if (not name or len(name) > 256 or not name.isprintable() or name != blank.join(name.split()) or ":" in name):
                        raise ValueError("a login account is a bounded single-line identifier")
                for name in accounts_ or ("",):
                    if (host, name) in seen:
                        raise ValueError("a repeated login pair starts another observation")
                    seen.add((host, name))
                normal.setdefault(answer, {}).setdefault(host, []).extend(accounts_)
        if not 1 <= len(seen) <= 2000:
            raise ValueError("a login observation holds 1 to 2000 pairs")
        self.answers = normal
        return self

    def _host(self, raw: str, answer: LoginAnswer) -> str:
        """The host `raw` names, or the network a session's `unseen` answers for."""
        if self.basis == "word" and answer == "unseen" and (net := network(raw.strip())) is not None and net.num_addresses > 1:
            return str(net)
        host = hostname(raw)
        if not host or not re.fullmatch(r"[A-Za-z0-9_.:%-]+", host):
            raise ValueError("a login host is a single host")
        return host

    @property
    def counts(self) -> dict[LoginAnswer, int]:
        """The pairs of each answer, a credential that names no account counted once a host."""
        return {answer: sum(len(names) or 1 for names in hosts.values()) for answer, hosts in self.answers.items()}


class TryLimit(BaseModel):
    """The most logins one account of a realm is sent: `tries` in any `minutes`. `quiet`: a directory counts them, which
    forgets none before as many minutes passed without one."""
    model_config = ConfigDict(extra="forbid", frozen=True)
    tries: int = Field(ge=0)
    minutes: int = Field(ge=1)
    quiet: bool = False


class LoginTry(_Ev):
    """The logins that a call, a run or the harness's own check is about to send in one realm, counted before any is sent. The
    write that records them refuses what would take an account past `limit`."""
    kind: Literal["login.try"] = "login.try"
    realm: str = Field(max_length=253)                       # a domain, a host, or a range each host of which is sent them
    accounts: dict[str, Annotated[int, Field(ge=1)]] = Field(min_length=1)        # by its key (`access.subject_key`), how many
    limit: TryLimit | None = None                            # None: an approval lets them pass it
    at: str                                                  # when: the window ends there


class AccountLease(_Ev):
    """A live row takes a free test account: the use of an exclusive one, or the login turn of a single-session one."""
    kind: Literal["account.lease"] = "account.lease"
    cred: str
    scope_item: str = Field(min_length=1)


class AccountRelease(_Ev):
    """The row gives back an account it leased or the login turn it held."""
    kind: Literal["account.release"] = "account.release"
    cred: str
    scope_item: str


HOST_GATES = frozenset(TB.kinds(lambda r: r.host))      # gate kinds whose decision is about one destination


class AccountsHeld(BaseModel):
    """What a host that the question for accounts names holds of them (`gates.ACCOUNTS`)."""
    model_config = ConfigDict(extra="forbid")
    login: str                  # where the host has one, for the reader
    held: dict[str, int]        # how many by role: "" for no role, 0 for a role two are wanted of
    out: list[str]              # the names of those out of use until a check logs them in
    enough: bool                # for a test of access control


# one fact a gate records for its decision (`GateOpen.facts`)
GateFact = str | int | float | bool | list[str] | dict[str, str] | dict[str, list[str]] | dict[str, AccountsHeld]
# The prefix of the steps only the planner session's question may take, on every row: a question that shared its step with
# another gate would be merged into it by the fold
PLANNER_QUESTION = "planner question: "


def gate_host(raw: str, *, dotted: bool) -> str | None:
    """A gate's destination in canonical form, None when blank; else raises ValueError. `dotted`: a new-host gate's, which
    becomes a scope.in entry, so a single-label name is refused, and a link-local address, the operator's alone to add."""
    h = hostname(raw)
    if not h:
        return None
    if dotted and (net := network(h)) is not None and link_local(net):
        raise ValueError(f"host {h} is or holds a link-local address, which no new-host gate reports: the operator "
                         "declares one (scope.in, a scope rule, or the answer to gate_request(kind=\"scope\"))")
    if "/" in h:
        if (net := network(h)) is None:
            raise ValueError(f"host {h!r} is not an IP, CIDR or hostname")
        return str(net)
    if (key := address_key(h)) is not None:
        return key
    if not _HOSTNAME_RE.fullmatch(h):
        raise ValueError(f"host {h!r} is not an IP, CIDR or hostname")
    if dotted and "." not in h:
        raise ValueError(f"host {h!r} is not an IP, CIDR or hostname: a new-host needs a dotted name")
    return h


def is_hostname(host: str | None) -> bool:
    """Whether a destination in `gate_host`'s form is a hostname."""
    if not host:
        return False
    return not is_network(host)


def gate_address(raw: str) -> str | None:
    """A new-host gate's address in canonical form, None when blank. Raises ValueError for anything but one address that
    a host can have."""
    a = raw.strip().lower()
    if not a:
        return None
    if (key := address_key(a)) is None:
        raise ValueError(f"address {a!r} is not an IP address: name the one address the host is on")
    if special(key):
        raise ValueError(f"address {a} is the pod itself, its link or no host: name the address the host is on")
    return key


OPTION_ID_MAX = 24


class GateOption(BaseModel):
    """One answer an ask offers the operator."""
    model_config = ConfigDict(extra="forbid")
    id: str = Field(min_length=1, max_length=OPTION_ID_MAX, pattern=r"^[a-z0-9][a-z0-9-]*$")
    label: str = Field(min_length=1, max_length=200)
    effect: str = Field(min_length=1, max_length=400)                # what picking it does, in words
    status: GateStatus                                               # what it records on the gate
    note: bool = Field(default=False, exclude_if=lambda v: not v)    # it needs the operator's text


GateOptions = Annotated[list[GateOption], Field(min_length=2, max_length=6)]


class GateOpen(_Ev):
    """A gate asked, or asked again (`docs/architecture/gates.md`)."""
    kind: Literal["gate.open"] = "gate.open"
    scope_item: str
    gate_kind: GateKind
    next_step: str = Field(min_length=1)
    host: str | None = None                  # scope gates: the destination; new-host gates: the reported IP, CIDR or hostname
    address: str | None = None               # new-host gates on a hostname: the IP address the worker saw it on
    ask: str | None = Field(default=None, min_length=1)      # which ask a gate of a kind that has several stands for
    facts: dict[str, GateFact] | None = None                 # what its decision reads
    # stamped on a gate whose approval lapses with the stage that asked: that stage's marker, 0 while none was begun
    stage: int | None = Field(default=None, ge=0)
    options: GateOptions | None = None                       # stamped from its ask, unless the opening brings its own


# A scope rule's destination as the rule matches it (`magi.addresses.hostname`).
ScopeHost = Annotated[str, Field(min_length=1), AfterValidator(hostname)]


class ScopeRule(_Ev):
    """A standing rule for a destination, the operator's or the pass's: `allow` lets commands reach it, `deny` refuses it
    like scope.out."""
    kind: Literal["scope.rule"] = "scope.rule"
    host: ScopeHost                     # a hostname, `*.suffix`, an address or a network
    action: RuleAction
    note: str = ""
    group: ScopeHost | None = None      # of a deny that closes `host`: the host that began to refuse us


class ScopeCounted(_Ev):
    """The undeclared destinations that ctf auto-scope let one call reach, recorded before anything of it runs. The pass
    allows each with a `scope.rule` (`state/reactions.py::scopes`)."""
    kind: Literal["scope.counted"] = "scope.counted"
    hosts: list[ScopeHost] = Field(min_length=1)


class RuleRefused(_Ev):
    """MAGI refused a session's call under a rule of engagement and no gate opened: the session's first under that rule
    (`state/engagement_rules.py`). It says nothing of the call."""
    kind: Literal["rule.refused"] = "rule.refused"
    rule: Literal["scope", "roe.window", "roe.depth", "roe.refused", "roe.reserved_accounts"]
    step: Refusable | None = Field(default=None, exclude_if=lambda v: v is None)       # the kind `roe.refused` names


class ScopeRuleRemove(_Ev):
    """The operator withdraws the standing rule for a destination, whose engagement.yaml entry stays. Only the operator
    gives a withdrawn allow back (`state/modes.py::withdrawn`)."""
    kind: Literal["scope.rule_remove"] = "scope.rule_remove"
    host: ScopeHost
    note: str = ""


class GateDecide(_Ev):
    """A decision of the gate of a row and step; with no step, of each gate of the row."""
    kind: Literal["gate.decide"] = "gate.decide"
    scope_item: str
    status: GateStatus
    next_step: str | None = None
    note: str | None = None                  # the operator's note on this decision; the resume carries it
    outcome: str | None = None               # what the decision came to (a tool request's install); the resume carries it
    # the id of the option picked; a decision that names none picks the ask's one option of its status
    choice: str | None = Field(default=None, min_length=1, max_length=OPTION_ID_MAX, exclude_if=lambda v: v is None)


class GateClose(_Ev):
    """A gate leaves its row. `lapsed`: the store closed it in the write that ended the stage that asked it, or that
    closed its row."""
    kind: Literal["gate.close"] = "gate.close"
    scope_item: str
    next_step: str | None = None
    reason: Literal["lapsed"] | None = Field(default=None, exclude_if=lambda v: v is None)


class GateUse(_Ev):
    """The use of an approval that covers one: recorded as a guard lets the approved step through, or once a gated
    pipeline's job has started. It folds to nothing, since the gate has usually left its row by then."""
    kind: Literal["gate.use"] = "gate.use"
    scope_item: str
    next_step: str = Field(min_length=1)
    # a pipeline's: the position of the opening whose approval it spends, never a later one's
    opening: int | None = Field(default=None, exclude_if=lambda v: v is None)


# the target a change stands on, when it is not its row's
ChangeHost = Annotated[str | None, Field(min_length=1, max_length=253, description=(
    "the target it is on, by the name or the address of its host, only when that is not your own: the sessions of that "
    "target are told of it"))]


class CleanupAdd(_Ev):
    kind: Literal["cleanup.add"] = "cleanup.add"
    id: str | None = None
    what: str = Field(min_length=1, description="the loose end left on the target, or the state you are about to change")
    where: str = ""
    host: ChangeHost = None
    cleanup_kind: CleanupKind
    owner: CleanupOwner = "us"
    removal: str = Field(default="", description="how to remove it")
    status: CleanupStatus = "open"
    note: str = ""
    scope_item: str | None = None            # the target the item was left on (a worker's own target, store-stamped)
    created_by: str | None = None            # store-stamped: the actor that recorded the item


class CleanupSet(_Ev):
    kind: Literal["cleanup.set"] = "cleanup.set"
    id: str = Field(description="the cleanup item to update (the id its record named)")
    what: str | None = None
    where: str | None = None
    cleanup_kind: CleanupKind | None = None
    owner: CleanupOwner | None = None
    removal: str | None = None
    status: CleanupStatus | None = None
    note: str | None = None
    # the decision of the item's removal gate, which no worker records
    removal_decision: GateStatus | None = None


class CleanupWaive(_Ev):
    """The operator waives cleanup still owed: each item is left on the target as it is, and no stage starts to remove
    it."""
    kind: Literal["cleanup.waive"] = "cleanup.waive"
    ids: list[str] = Field(min_length=1)
    note: str = Field(min_length=1, description="why the operator waives it")


def _made_name(raw: str) -> str:
    """A host name as one compares; ValueError for an address, a wildcard and what is no name."""
    if is_network(h := hostname(raw)) or not _HOSTNAME_RE.fullmatch(h):
        raise ValueError(f"{raw!r} is no host name: `name` is the full name a DNS record gives a host, and is left out for "
                         "any other object")
    return h


def _one_address(raw: str) -> str:
    if (key := address_key(raw.strip())) is None:
        raise ValueError(f"{raw!r} is not one IP address")
    return key


class FixtureAdd(_Ev):
    """An object a worker is about to create on its target, registered before it exists. It folds into the cleanup item of
    its id, owed from then on; one its author cannot remove is the target's, and no stage removes it."""
    kind: Literal["fixture.add"] = "fixture.add"
    id: str | None = None                       # stamped: `fx-<n>`
    what: str = Field(min_length=1, description="the object you are about to create")
    where: str = Field(min_length=1, description="where it will be: the URL, the host and path, the table, the tenant")
    host: ChangeHost = None
    removal: str = Field(min_length=1)
    removable: bool | None = Field(default=None, description=(
        "required: true when you can remove the object yourself once it exists, by `removal`; false when you cannot (a "
        "return, a sent message, an account with no deletion), `removal` then saying who could or that nothing does"))
    type: str | None = Field(default=None, pattern=r"^[a-z][a-z0-9_-]{0,31}$", description=(
        "required with removable=false: the kind of object in one lower-case word (return, message, account), the same "
        "word for each object of that kind: the operator's decision covers the kind on your host"))
    capability: str | None = Field(default=None, min_length=1, description=(
        "that finding's id (F-n); leave it out for an object you create with the access you were given"))
    name: Annotated[str, AfterValidator(_made_name)] | None = Field(default=None, description=(
        "only of a DNS record, or of another object that gives a host a name: that name in full. Where `address` is the "
        "pod's own, your commands may then give it in full or by its first label alone"))
    address: Annotated[str, AfterValidator(_one_address)] | None = Field(default=None, description=(
        "with `name`: the IP address it points at"))
    scope_item: str | None = None               # stamped: the worker's own row
    created_by: str | None = None               # stamped: the actor


class ListenerAlloc(_Ev):
    kind: Literal["listener.alloc"] = "listener.alloc"
    port: int = Field(ge=1, le=65535)
    handler: str
    purpose: str = ""


class ListenerRelease(_Ev):
    kind: Literal["listener.release"] = "listener.release"
    port: int = Field(ge=1, le=65535)


SupportId = Annotated[str, Field(pattern=r"^su-[1-9][0-9]{0,8}$")]
Carried = Literal["up", "down"]


class SupportSet(_Ev):
    """What the pod showed of a support, or the pass decided about it (`state/supports.py`): each field that changed, as
    it now stands."""
    kind: Literal["support.set"] = "support.set"
    id: SupportId
    job: Filled | None = None
    nets: dict[Filled, Carried] | None = None
    ports: list[Port] | None = None
    stands_on: list[Filled] | None = None
    by: Filled | None = None
    state: Carried | None = None
    lost: dict[Filled, Filled] | None = None        # the jobs of the pipeline runs its path went down under, each with its run's key


class SupportEnd(_Ev):
    """A support ends for good, and with it its job."""
    kind: Literal["support.end"] = "support.end"
    id: SupportId


class Checkpoint(_Ev):
    kind: Literal["checkpoint"] = "checkpoint"


# The shape of each value a `setting.set` folds into the snapshot's control row and engagement row
Knobs = create_model("Knobs", __config__=ConfigDict(extra="forbid"), **budget_fields(KNOBS),
                     mode=(Optional[Mode], None),  # noqa: UP045 - a runtime type expression
                     dead_end_claims=(Optional[DeadEndClaims], None))  # noqa: UP045 - a runtime type expression


SettingOrigin = Literal["harness", "mode", "work", "owner", "scope", "engagement"]


class SettingSet(_Ev):
    """A setting in force changed. engagement.yaml is the source of the settings; the ledger records each change, and the
    keys its own rules read are folded into the snapshot (`fold/control.py::_setting`)."""
    kind: Literal["setting.set"] = "setting.set"
    key: str = Field(pattern=r"^[a-z_]+(\.[a-z_]+)*$", max_length=80)
    value: Any = None                                 # the effective value after the change
    origin: SettingOrigin = "engagement"              # the layer that value comes from
    source: str = Field(default="", max_length=40)    # who or what changed it
    # the sentences of the brief it was read from, each with the items of a list it brought
    sentences: dict[str, list[Any]] | None = Field(default=None, min_length=1, exclude_if=lambda v: v is None)


class GuardrailAdd(_Ev):
    kind: Literal["guardrail.add"] = "guardrail.add"
    agent: str                      # the role whose session was refused
    model: str
    task_class: str
    scope_item: str | None = None
    verdict: GuardrailVerdict = "unreviewed"
    note: str = ""


class GuardrailRelease(_Ev):
    """The operator's vouch for a target (`blocked` gate approved): its refusal blocks stop barring a handler binding."""
    kind: Literal["guardrail.release"] = "guardrail.release"
    scope_item: str


MEMORY_TEXT_MAX = 4000      # characters of one free-text field of a target.memory blob
MEMORY_LIST_MAX = 16        # one list field of a target.memory blob (revise notes, drafts, refs)
KEPT_LIVE_MAX = 4           # the stages one repository row keeps for a live target (`TargetMemoryKept.kept_live`)


class _FreeText:
    """Marks a field of `TargetMemoryKept` as free text: it is cut to MEMORY_TEXT_MAX characters, and left out when the
    blob is recorded again after the secret gate refused its text."""


_FREE = _FreeText()
_MemText = Annotated[str, Field(max_length=MEMORY_TEXT_MAX), _FREE]
_MemName = Annotated[str, _FREE]     # a draft or the binding that wrote it, unbounded here
# recorded sorted, so that the same set is the same record
_NameSet = Annotated[set[str], PlainSerializer(sorted, return_type=list[str])]


class KeptStage(BaseModel):
    """A stage a repository row keeps for the live target of its code."""
    model_config = ConfigDict(extra="forbid", frozen=True)
    stage: _MemText                 # its objective and stop condition on one line, which identify it
    needs: list[_MemText] = Field(default_factory=list, max_length=MEMORY_LIST_MAX)     # what its hand-backs lacked

class _TargetMemoryEnvelope(_Ev):
    """What `TargetMemorySet` carries besides the blob: a base of its own, so that its fields come first in the
    payload."""
    kind: Literal["target.memory"] = "target.memory"
    scope_item: str


class TargetMemoryKept(BaseModel):
    """The coordinator's memory of one target that the rest of the ledger cannot reproduce: the one declaration of the
    fields `target.memory` persists."""
    model_config = ConfigDict(extra="forbid", frozen=True)
    audited_whole: bool = False                  # a repo row given no audit surface: its stages run on the repo whole
    # the row waits for its scout before its tracks, its split or its first stage
    rescout: bool = False
    # a container row: how many of its inventory stages are over, 1 for the scout of an open network outside an inventory
    inventory_stages: int = Field(default=0, ge=0)
    revise_notes: list[Annotated[ReviseNote, _FREE]] = Field(default_factory=list, max_length=MEMORY_LIST_MAX)
    drafts: list[_MemName] = Field(default_factory=list, max_length=MEMORY_LIST_MAX)
    draft_authors: list[_MemName] = Field(default_factory=list, max_length=MEMORY_LIST_MAX)   # bindings that handed back the drafts
    errors: int = Field(default=0, ge=0)
    no_progress: int = Field(default=0, ge=0)
    stuck: _MemText | None = None
    fresh_no_progress: int = Field(default=0, ge=0)
    harness_streak: int = Field(default=0, ge=0)     # sessions in a row that ended for the harness's cause
    # hand-backs in a row of the row's own stages that gained no progress, and the objectives of those stages
    stall_stages: int = Field(default=0, ge=0)
    stall_objectives: list[_MemText] = Field(default_factory=list, max_length=MEMORY_LIST_MAX)
    stopped_work: _MemText | None = None         # a safeguard-stopped session's magi calls, for the next fresh session
    helper_refused: _NameSet = Field(default_factory=set, max_length=MEMORY_LIST_MAX)   # bindings of the families refused for the target's helpers
    # the stages its hand-backs marked `next_live`, the newest KEPT_LIVE_MAX: no session of the row runs them, and the
    # live target's own row reads them
    kept_live: list[KeptStage] = Field(default_factory=list, max_length=KEPT_LIVE_MAX)


def _free(annotation: Any) -> bool:
    """Whether `annotation`, or a type it is made of, carries the free-text mark."""
    args = get_args(annotation)
    return _FREE in args[1:] or any(_free(a) for a in args)


MEMORY_FREE_TEXT = {k for k, f in TargetMemoryKept.model_fields.items() if _free(f.annotation)}
class TargetMemorySet(TargetMemoryKept, _TargetMemoryEnvelope):
    """A target's memory, whole: it replaces the one before."""
    model_config = ConfigDict(extra="forbid", frozen=False)


class StageEntry(BaseModel):
    """A row's next stage, as its author wrote it. It holds no gate decision and no word of the operator's: a decision
    stays with its gate until a session takes it."""
    model_config = ConfigDict(extra="forbid")
    by: StageBy = "coordinator"             # who asked for it, kept when the coordinator plans a directed one
    objective: str = ""
    stop_condition: str = ""
    skill: str | None = Field(default=None, min_length=1)
    refs: list[Annotated[str, Field(min_length=1)]] = Field(default_factory=list)
    cleanup: list[Annotated[str, Field(min_length=1)]] = Field(default_factory=list)
    needs_gui: bool = False
    needs_port: ListenerPurpose | None = None
    # the position that identifies the stage, its spawn's `authored`; None for a stage no record wrote
    at: int | None = Field(default=None, ge=0)
    facets: _FacetIds = Field(default_factory=list)
    limits: _Limits = Field(default_factory=list)
    read: EntryRead | None = None                          # what the planner's answer to the default made of it
    amended: int | None = Field(default=None, ge=0)        # the position of the amendment it carries


class StageSet(_Ev):
    """The coordinator's write of a row's next stage, which replaces the row's entry whole; no `entry` clears it."""
    kind: Literal["stage.set"] = "stage.set"
    scope_item: str = Field(min_length=1)
    entry: StageEntry | None = None


JournalCategory = Literal["operator", "run", "infra", "planner", "session", "target"]


class Journal(_Ev):
    """A line of prose for the operator. It folds to nothing and is read from the event log
    (`queries.note_lines`)."""
    kind: Literal["journal"] = "journal"
    category: JournalCategory
    scope_item: str | None = Field(default=None, min_length=1)
    text: str = Field(min_length=1)


class FacetStall(_Ev):
    """Stages of a row's own named each of `facets` and ended with no record on it. It folds to nothing, holds nothing and
    wakes the planner."""
    kind: Literal["facet.stall"] = "facet.stall"
    scope_item: str = Field(min_length=1)
    why: Literal["stages"]
    facets: Annotated[list[FacetId], Field(min_length=1, max_length=FACET_IDS_MAX)]
    stages: int = Field(ge=1)


class RunIdle(_Ev):
    """A standstill: the run starts nothing while rows are left, for `reasons` (why each takes no handler). It folds to
    nothing and wakes the planner."""
    kind: Literal["run.idle"] = "run.idle"
    reasons: str = Field(min_length=1, max_length=IDLE_REASONS_MAX)


def _spaced(v: Any) -> Any:
    return " ".join(v.split()) if isinstance(v, str) else v


class GoalSet(_Ev):
    """A goal stated, reworded, withdrawn or reopened. A new one names no `id`; a change names it, with what changes and
    a `reason`."""
    kind: Literal["goal.set"] = "goal.set"
    id: str | None = Field(default=None, pattern=GOAL_ID_RE)
    goal_kind: GoalKind | None = None
    text: str | None = Field(default=None, min_length=GOAL_TEXT_MIN, max_length=GOAL_TEXT_MAX)
    rows: list[Annotated[str, Field(min_length=1)]] = Field(default_factory=list)
    status: GoalStatus | None = None
    reason: str | None = Field(default=None, min_length=1, max_length=SAID_MAX)
    # the record a goal of the planner's rests on, as `goal_records.said` reads it; none on one it read in the brief
    record: str | None = Field(default=None, min_length=1, max_length=GOAL_RECORD_MAX)
    by: GoalBy | None = None                  # stamped
    confirmed: bool | None = None             # stamped: in force as recorded, else once the operator confirms it

    @field_validator("text", "reason", mode="before")
    @classmethod
    def _spacing(cls, v: Any) -> Any:
        return _spaced(v)


class GoalConfirm(_Ev):
    """The operator confirms goals the planner or the kind of work stated: each is in force from here."""
    kind: Literal["goal.confirm"] = "goal.confirm"
    ids: list[Annotated[str, Field(pattern=GOAL_ID_RE)]] = Field(min_length=1)


class GoalWithdraw(_Ev):
    """The planner asks to withdraw a goal; admitted only while that leaves another goal in force unmet. The withdrawal
    itself is a `goal.set` in the same write."""
    kind: Literal["goal.withdraw"] = "goal.withdraw"
    id: str = Field(pattern=GOAL_ID_RE)
    reason: str = Field(min_length=1, max_length=SAID_MAX)

    @field_validator("reason", mode="before")
    @classmethod
    def _spacing(cls, v: Any) -> Any:
        return _spaced(v)


class GoalResult(BaseModel):
    """An achieved result the planner names for a goal."""
    model_config = ConfigDict(extra="forbid")
    row: str = Field(min_length=1, description="a coverage row, as ledger_view lists it")
    facet: str = Field(min_length=1, description="the achieved facet of that row, as ledger_view lists it")


class GoalMet(_Ev):
    """A result goal declared met: the planner's names the achieved results that together show it; the operator's is his
    word, with a `note`."""
    kind: Literal["goal.met"] = "goal.met"
    id: str = Field(pattern=GOAL_ID_RE)
    results: list[GoalResult] = Field(default_factory=list, max_length=FACET_IDS_MAX)
    facet: str | None = Field(default=None, min_length=1)      # with `row` the one result of an event before v160, now
    row: str | None = Field(default=None, min_length=1)        # read alone
    note: str | None = Field(default=None, min_length=1, max_length=SAID_MAX)
    by: DirectedBy | None = None                     # stamped
    cites: int | None = Field(default=None, ge=0)    # stamped: the position the newest result was achieved after

    @field_validator("note", mode="before")
    @classmethod
    def _spacing(cls, v: Any) -> Any:
        return _spaced(v)


# how a record is named for a goal (`goal_records.said`)
RECORD_NAMES = ("a finding or a lead (F-3), a dead end (DE-2), a recon step with a result (FT-7), a host (a.example.com), a fact "
                "as its host and its name (`a.example.com tls:443`)")


class GoalAnswer(BaseModel):
    """A goal with the records that answer it, as the planner names them."""
    model_config = ConfigDict(extra="forbid")
    goal: GoalId = Field(description="the result goal (G-n)")
    records: list[Annotated[str, Field(min_length=1, max_length=GOAL_RECORD_MAX)]] = Field(
        default_factory=list, max_length=GOAL_RECORDS_MAX, description=(
            f"the records that answer it best, each by its name in the ledger: {RECORD_NAMES}; empty when none does"))


class LeadWorth(BaseModel):
    """A lead nobody settled that the planner would have a scout look at."""
    model_config = ConfigDict(extra="forbid")
    lead: str = Field(pattern=r"^F-\d{3,}$", description="the lead (F-NNN)")
    host: str | None = Field(default=None, min_length=1, max_length=253, description=(
        "the host to look at it on, as the inventory lists it: for a lead that names a list or a range alone, or where "
        "another host than the lead's shows it best"))
    why: str = Field(min_length=10, max_length=SAID_MAX, description=(
        "one sentence: what the answer would change for the client"))

    @field_validator("why", mode="before")
    @classmethod
    def _spacing(cls, v: Any) -> Any:
        return _spaced(v)


class GoalRecords(_Ev):
    """The records that answer each goal and the leads worth a look, while the run only looks. The newest replaces the
    one before whole; it declares no goal met, picks no lead and folds to nothing."""
    kind: Literal["goal.records"] = "goal.records"
    answers: list[GoalAnswer] = Field(default_factory=list, max_length=GOALS_MAX)
    leads: list[LeadWorth] = Field(default_factory=list, max_length=GOAL_LEADS_MAX)


class Finish(_Ev):
    """The operator's decision that the engagement is over: this run closes out with the goals as they stand, and so does
    every later one until he withdraws it."""
    kind: Literal["finish"] = "finish"
    note: str = Field(default="", max_length=SAID_MAX)

    @field_validator("note", mode="before")
    @classmethod
    def _spacing(cls, v: Any) -> Any:
        return _spaced(v)


# The holds of the run (`state/holds.py`); `roe` is the rules-of-engagement window, `recon` the run's depth
Hold = Literal["run.stop", "finish", "goals met", "roe", "spend", "recon"]


class Notice(_Ev):
    """A wrap-up notice to every session, which stands while the hold it is about does. A stop or a finish is its own
    notice. It folds to nothing."""
    kind: Literal["notice"] = "notice"
    about: Hold


class RunStop(_Ev):
    """The run's stop, which stands until its `run.end` and is every session's wrap-up notice: the operator's, the denial
    of an ask the run waits on, or content that does not read."""
    kind: Literal["run.stop"] = "run.stop"
    now: bool = False                   # cancel the sessions in flight; else they hand back before the drain's deadline
    why: RunEndWhy = "stop"


class FinishWithdraw(_Ev):
    """The operator withdraws the finish that stands: the next pass, or the next run, works again."""
    kind: Literal["finish.withdraw"] = "finish.withdraw"
    reason: str = Field(min_length=1, max_length=SAID_MAX)

    @field_validator("reason", mode="before")
    @classmethod
    def _spacing(cls, v: Any) -> Any:
        return _spaced(v)


RunStatus = Literal["done", "paused", "stopped", "interrupted"]
# Why a run ended. `content`: it does not read; `once`: the one pass a `--once` run asked for
RunEndWhy = Literal["goals met", "finish", "stop", "ask", "roe window", "runner down", "account wait", "standstill",
                    "spawns spent", "work left", "review held", "content", "interrupted", "once"]


class RunStart(_Ev):
    """What runs a run, once per run as it begins: the digest of the code, the content, the bindings and the settings. It
    folds to nothing and decides nothing: it tells groups of runs apart (`state/compare.py`)."""
    kind: Literal["run.start"] = "run.start"
    digests: dict[str, Annotated[str, Field(pattern=r"^sha256:[0-9a-f]{12}$")]]
    names: dict[str, str] = Field(default_factory=dict)         # what a reader is shown of those that have a name


class RunEnd(_Ev):
    """How a run ended, recorded before it releases the engagement's lock; for a run killed holding it, by the next run
    as it takes it (`interrupted`). It ends the run's stop."""
    kind: Literal["run.end"] = "run.end"
    status: RunStatus
    cause: Cause
    why: RunEndWhy


class Steer(_Ev):
    """Guidance for the sessions of a row, or of every row (`*`), which holds for the stage it reaches
    (`state/steers.py`)."""
    kind: Literal["steer"] = "steer"
    scope_item: str = Field(min_length=1)
    text: str = Field(min_length=1, max_length=MEMORY_TEXT_MAX)
    interrupt: bool = False             # the planner's alone: the running turn stops, and the steer is its next prompt
    skill: str | None = Field(default=None, min_length=1)
    refs: list[Annotated[str, Field(min_length=1)]] = Field(default_factory=list, max_length=MEMORY_LIST_MAX)
    trigger: str | None = Field(default=None, min_length=1)      # what made the harness record it; None: a person did
    for_stage: int | None = Field(default=None, ge=0)            # stamped: the marker of the row's stage, 0 for none or `*`
    limits: _Limits = Field(default_factory=list)                # the planner's alone
LiveCommandName = Literal["budget"]
ActOutcome = Literal["applied", "refused", "lapsed"]
ReceiptReason = Literal["run-ended", "session-ended", "stage-ended", "superseded", "no-session", "row-refuses"]
ActKind = Literal["request", "settings", "steer"]
REQUEST_EVENTS_MAX = 32     # the events one request carries (`Request.events`)


class Request(_Ev):
    """An ask addressed to the coordinator's pass, recorded before anything acts on it: events to apply while it stands
    (`state/requests.py`), or a named live command. A receipt says what came of it."""
    kind: Literal["request"] = "request"
    events: list[dict[str, Any]] = Field(default_factory=list, max_length=REQUEST_EVENTS_MAX)
    on: int | None = Field(default=None, ge=1)                         # the position its events were decided at
    # what it is bound to: a run by its heartbeat's id, a session by the position of its spawn, else the engagement
    run: str | None = Field(default=None, min_length=1, max_length=64)
    spawn: int | None = Field(default=None, ge=1)
    word: str | None = Field(default=None, min_length=1, max_length=MEMORY_TEXT_MAX)       # what the operator typed
    cmd: LiveCommandName | None = None
    target: str | None = Field(default=None, min_length=1)   # a named ask's scope item or worker key
    add: int | None = Field(default=None, ge=1, le=9999)                               # budget's calls

    @model_validator(mode="after")
    def _asks(self) -> Request:
        if (self.cmd is None) == (not self.events):
            raise ValueError("a request asks for events or names a live command, one of them")
        if self.cmd is not None and self.target is None:
            raise ValueError(f"/{self.cmd} names its target")
        if self.run is not None and self.spawn is not None:
            raise ValueError("a request is bound to a run or to a session, not both")
        return self


class Receipt(_Ev):
    """What an act came to, written once. The one of a settings record stands for every settings or scope record before
    it that the run had not applied."""

    kind: Literal["receipt"] = "receipt"
    act: int = Field(ge=1)                      # the position of the act's record
    of: ActKind = "request"
    outcome: ActOutcome = "applied"
    reason: ReceiptReason | None = None
    refusal: str | None = Field(default=None, min_length=1, max_length=MEMORY_TEXT_MAX)    # the admission's sentence


class SessionRead(_Ev):
    """A session's cursor: it read every item addressed to it up to `upto`, recorded once the text that carried them
    reached it. The write ends each gate whose present decision it told (`state/inbox.py`)."""
    kind: Literal["session.read"] = "session.read"
    scope_item: str = Field(min_length=1)
    worker_id: str = Field(min_length=1)
    upto: int = Field(ge=0)
    # a gate step of the row -> the position of the `gate.decide` the text carried
    told: dict[str, Annotated[int, Field(ge=1)]] = Field(default_factory=dict)
    # the newest settings or scope record the session's calls decide by, in a read that carries nothing else
    terms: int | None = Field(default=None, ge=1)


class Hop(_Ev):
    """A role's work moves to another binding of its chain, a session is retired, or a rate-limited binding cools
    down."""
    kind: Literal["hop"] = "hop"
    hop: HopKind
    scope_item: str | None = None
    binding: str | None = None               # the binding hopped to (or the one cooling down)
    from_binding: str | None = None
    reason: str = ""


# Why the planner's session takes a turn (`state/wakes.py`); `said`, the operator's messages, is the cause of no
# ledger record
WakeCause = Literal["handback", "map", "host", "stall", "idle", "access", "foothold", "question", "gate", "said"]


# What an operator's message to the planner is, as the turn that answers it classifies it
MessageKind = Literal["question", "knowledge", "direction", "restriction", "lift", "correction", "control", "other"]
MESSAGES_MAX = 40       # the operator's messages one turn's record lists
FP_MAX = 80             # characters of a turn's fingerprint (`wakes.fingerprint`: `sha256:` and 64 hex digits)


class TurnMessage(BaseModel):
    """An operator's message that a planner's turn answered, by the position of its `message` record."""
    model_config = ConfigDict(extra="forbid")
    at: int = Field(ge=1)
    kind: MessageKind | Literal["unclassified"] = "unclassified"


class Message(_Ev):
    """The operator's message to the planner, recorded before its thread is written: where the thread holds it and its
    length in characters, never its text."""
    kind: Literal["message"] = "message"
    thread: str = Field(min_length=1, max_length=64)
    id: str = Field(min_length=1, max_length=64)
    chars: int = Field(ge=0)


class PlannerTurn(_Ev):
    """One turn of the planner's session. The records of a turn that gave no answer come again with the next wake:
    `seen_to` moves with every turn, `read_to` with an answered one alone."""
    kind: Literal["planner.turn"] = "planner.turn"
    cause: WakeCause
    seen_to: int = Field(ge=0)
    read_to: int = Field(ge=0)
    answered: bool = False
    session_id: str | None = None                              # the session the next turn resumes
    fixed_prompt: int = Field(default=0, ge=0)                 # that session's, in tokens; 0: not measured
    binding: str | None = None
    records: int = Field(default=0, ge=0)                      # the waking records its digest held
    ms: int = Field(default=0, ge=0)                           # its wall clock
    tool_calls: int = Field(default=0, ge=0)
    tool_refusals: int = Field(default=0, ge=0)
    directives: int = Field(default=0, ge=0)                   # the valid ones
    applied: int = Field(default=0, ge=0)                      # those of them recorded as the planner's
    refused_on: list[str] = Field(default_factory=list)        # the bindings whose safeguard refused the turn
    # the position it started from: a reset of the picture recorded after it leaves the turn's record with no session
    started_at: int = Field(ge=0)
    messages: list[TurnMessage] = Field(default_factory=list, max_length=MESSAGES_MAX)
    batch: dict[str, int] = Field(default_factory=dict)        # the waking records its reading held, by cause
    # the fingerprint of what the plan rests on at `started_at`: a wake is skipped while it holds (`wakes.quiet`)
    fp: str | None = Field(default=None, min_length=1, max_length=FP_MAX)


class OrderAdd(_Ev):
    """A standing order, for the engagement or the rows it names: it binds the planner's directing and those rows'
    sessions until it is withdrawn, the planner's only while a planner directs."""
    kind: Literal["order.add"] = "order.add"
    id: str | None = Field(default=None, min_length=1)                 # stamped
    text: str = Field(min_length=1, max_length=ORDER_MAX)
    by: Literal["operator", "planner"] | None = None                   # stamped
    rows: list[Annotated[str, Field(min_length=1)]] = Field(default_factory=list, max_length=ORDER_ROWS_MAX)
    # the record a planner's order comes from (`gate:<row>:<step>`, a dead end or a facet); `brief` of one the harness read there
    source: str | None = Field(default=None, min_length=1, max_length=SAID_MAX)
    # with `brief`: the sentence it was read from, and the lines of the brief over it that the order uses
    sentence: str | None = Field(default=None, min_length=1, max_length=ORDER_MAX, exclude_if=lambda v: v is None)
    under: list[Annotated[str, Field(min_length=1)]] = Field(default_factory=list, exclude_if=lambda v: not v)


class OrderWithdraw(_Ev):
    """The active standing order `id` ends: the operator withdraws it, or the brief it was read from says it no longer."""
    kind: Literal["order.withdraw"] = "order.withdraw"
    id: str = Field(min_length=1)


class PlannerStatus(BaseModel):
    """Where the run stands, as the planner tells the operator, each text on one line."""
    model_config = ConfigDict(extra="forbid")
    where: str = Field(min_length=1, max_length=STATUS_LINE_MAX, description="how far the run is, in one line")
    next: str = Field(min_length=1, max_length=STATUS_LINE_MAX, description="what comes next, in one line")
    why: str | None = Field(default=None, min_length=1, max_length=STATUS_TEXT_MAX, description="why this comes next, in a sentence")
    holds: str | None = Field(default=None, min_length=1, max_length=STATUS_TEXT_MAX, description="what holds it up, in a sentence")

    @field_validator("*", mode="before")
    @classmethod
    def _spacing(cls, v: Any) -> Any:
        return _spaced(v)


class PictureSet(_Ev):
    """The planner's picture, which replaces the one before whole, and with `status` what it tells the operator of the
    run; without one the status before it stands. One whose turn started (`started_at`) before a reset is refused."""
    kind: Literal["picture.set"] = "picture.set"
    text: str = Field(min_length=1, max_length=PICTURE_MAX)
    status: PlannerStatus | None = Field(default=None, exclude_if=lambda v: v is None)
    started_at: int = Field(ge=0)


class PictureReset(_Ev):
    """The operator empties the planner's picture and closes its session: the next turn is a fresh one."""
    kind: Literal["picture.reset"] = "picture.reset"


class CoverageQueue(_Ev):
    """The planner's queue: the order its rows take the next free handler slots in, inside the classes allocation gives
    (`allocation.rank`)."""
    kind: Literal["coverage.queue"] = "coverage.queue"
    rows: list[Annotated[str, Field(min_length=1)]] = Field(min_length=1, max_length=QUEUE_MAX)
    reason: str = Field(min_length=3, max_length=SAID_MAX)
    # how many stages begun, fresh or resumed, it stands for: set by the coordinator, never by the model
    spawns: int | None = Field(default=None, ge=1)


# The planner's answer to a row's default stage; `clear` is the operator's, and the default is derived again
StageHow = Literal["keep", "amend", "replace", "clear"]
STAGE_NOTE_MAX = 1000       # characters of the note an amendment appends to the objective


class CoverageStage(_Ev):
    """A row's next stage, the operator's own or the planner's answer to the row's default. A `keep` carries nothing, an
    `amend` leaves the objective and adds a `note` to it, a `replace` is the whole stage (`fold/stages.py`)."""
    kind: Literal["coverage.stage"] = "coverage.stage"
    scope_item: str = Field(min_length=1)
    objective: str | None = Field(default=None, min_length=5, max_length=MEMORY_TEXT_MAX)
    stop_condition: str | None = Field(default=None, min_length=3, max_length=MEMORY_TEXT_MAX)
    how: StageHow
    of: int | None = Field(default=None, ge=1)       # the position of the record whose default it answers
    note: str | None = Field(default=None, min_length=3, max_length=STAGE_NOTE_MAX)
    skill: str | None = Field(default=None, min_length=1)
    refs: list[Annotated[str, Field(min_length=1)]] = Field(default_factory=list, max_length=MEMORY_LIST_MAX)
    needs_port: ListenerPurpose | None = None
    needs_gui: bool = False
    # the facets of the row the stage works, by id
    facets: _FacetIds = Field(default_factory=list)
    limits: _Limits = Field(default_factory=list)


class ChainLink(_Ev):
    """One link of the attack chain, identified by `from`, `to` and `via`: recording it again updates that link. `from` and `to` are
    the text of `start` and `end`, which the ledgers before them lack (`footholds.end_text`)."""
    kind: Literal["chainlink"] = "chainlink"
    from_: str = Field(alias="from")
    to: str
    via: str
    credential: str | None = None
    facet: FacetId | None = Field(default=None, description=(
        "the id of the facet of your row this hop settles, as your brief lists it (one closed by `chain-link`): the hop "
        "closes it once its status is confirmed and the finding it names, if any, is accepted"))
    status: LinkStatus | None = Field(default=None, description=(
        "hypothesis (not yet tried), confirmed (proven) or failed (tried, broken)"))
    finding: str | None = Field(default=None, description=(
        "the id (F-n) of the finding that makes this hop, where one does, even while its review is pending: the hop "
        "counts once it is accepted and falls away if it is rejected or merged. A hop that names none counts at once"))
    reaches: list[Filled] = Field(default_factory=list, max_length=REACHES_MAX, description=(
        "the other targets in scope that the new rights cover, when they reach further than your own (the administration "
        "of an identity service, a cloud organisation, a cluster, a hypervisor, a fleet's management): each a host, a "
        "range or `*.` and the name its hosts are under"))
    start: Literal["outside"] | End | None = None       # None: not recorded
    end: End | None = None
    gained: list[Gained] = Field(default_factory=list)      # stamped, as `LoginSeen.gained`: of a level no account holds
    gains: bool | None = None       # of older events alone


PortState = Literal["open", "filtered", "closed"]


class PortSpec(BaseModel):
    """A port as fields, in place of the compact "PORT/proto:service:product:version:notes", which holds no `state`
    (None: unchanged, `open` on first sight)."""
    model_config = ConfigDict(extra="forbid")
    port: Port
    proto: PortProto = "tcp"
    state: PortState | None = None
    service: str | None = None
    product: str | None = None
    version: str | None = None
    notes: str | None = None

    def spec(self) -> str:
        parts = [f"{self.port}/{self.proto}"]
        tail = [self.service or "", self.product or "", self.version or "", self.notes or ""]
        while tail and not tail[-1]:
            tail.pop()
        return ":".join(parts + [t.replace(":", " ") for t in tail]) if tail else parts[0]


HASH_RE = r"^[0-9a-f]{64}$"
Sha256 = Annotated[str, Field(pattern=HASH_RE)]
POINTER_AT_MAX = 200


class ArtifactPointer(BaseModel):
    """Where in an artifact an observation was selected from: the hash of its content and a locator of its kind
    (`line 1234`, `host www.acme.test`)."""
    model_config = ConfigDict(extra="forbid")
    artifact: str = Field(pattern=HASH_RE)
    at: str = Field(min_length=1, max_length=POINTER_AT_MAX)


def _kept_facts(v: list) -> list[str | FactSpec]:
    """Each fact as the fold reads it: its compact string, or the spec itself when it carries a pointer."""
    return [f if isinstance(f, str) or f.pointer is not None else f.spec() for f in v]


class FactSpec(BaseModel):
    """A fact as fields, in place of the compact "what=value[|method]"."""
    model_config = ConfigDict(extra="forbid")
    what: str = Field(min_length=1)
    value: str
    method: str | None = None
    pointer: ArtifactPointer | None = None    # set by the harness's selection rules over an artifact, never by a worker

    def spec(self) -> str:
        return f"{self.what}={self.value}" + (f"|{self.method}" if self.method else "")


MAP_ENTRIES_MAX = 50                           # the hosts, and the components, one `record_map` call takes


class MapUpsertHost(_Ev):
    kind: Literal["map.upsert_host"] = "map.upsert_host"
    host: str
    hostnames: list[str] = Field(default_factory=list)
    drop_hostnames: list[str] = Field(default_factory=list)  # coordinator-only: names removed from this host
    addresses: list[str] = Field(default_factory=list, description=(
        "every address of the host's own interfaces, as `ip addr` or `ipconfig` on it shows them, the prefix length "
        "allowed; for a host keyed by a name, the addresses the name is on. Never a gateway, a neighbour, a name server "
        "or an address a NAT shows: each one listed is taken for this host"))
    tags: list[str] = Field(default_factory=list)
    os: str | None = None
    scope_item: str | None = None
    note: str | None = None
    ports: list[str | PortSpec] = Field(default_factory=list, description=(
        "\"PORT[/proto][:service[:product[:version[:notes]]]]\" or {port, proto, state, service, product, version, "
        "notes} (state unset: the port's own, open on first sight)"))
    facts: list[str | FactSpec] = Field(default_factory=list, description="\"what=value[|method]\" or {what, value, method}")
    source: str | None = None
    confidence: Confidence = "medium"
    run: str | None = None      # the pipeline whose run left it (set by the harness, never by a worker; `state/scanned.py`)
    # what a scanner guessed and read of nothing, by `os` or `PORT/proto`: it stands until something is read. Set by a
    # parser, never by a worker
    guessed: dict[str, str] | None = None

    @field_validator("facts", mode="after")
    @classmethod
    def _facts(cls, v: list) -> list[str | FactSpec]:
        return _kept_facts(v)


class MapUpsertComponent(_Ev):
    kind: Literal["map.upsert_component"] = "map.upsert_component"
    component: str
    language: str | None = None
    component_kind: str | None = None
    scope_item: str | None = None
    tags: list[str] = Field(default_factory=list)
    note: str | None = None
    entrypoints: list[str] = Field(default_factory=list, description=(
        "\"NAME[|file:line[|auth[|notes]]]\"; an HTTP route is named `METHOD /path` as the application serves it, its "
        "parameters in braces or in a query, a JSON or form body after a space; the name holds no `|`"))
    facts: list[str | FactSpec] = Field(default_factory=list, description="\"what=value[|method]\" or {what, value, method}")
    source: str | None = None
    confidence: Confidence = "medium"

    @field_validator("facts", mode="after")
    @classmethod
    def _facts(cls, v: list) -> list[str | FactSpec]:
        return _kept_facts(v)


# ---------------------------------------------------------------- the inventory

AssetKind = Literal["name", "address", "url"]
OwnershipClass = Literal["in", "owned", "third-party", "unknown"]
ServiceClass = Literal["web", "mgmt", "vpn", "mail", "db", "devops"]
RegisterBucket = Literal["managed", "unpatched", "unmanaged", "stale"]
INVENTORY_ENTRIES_MAX = 200                    # the entries one `record_inventory` call takes


class InventoryUpsert(_Ev):
    """One asset of the inventory: recording it again merges into its entry. An entry is no target, and whether it was
    promoted to one is read from the coverage rows (`state/inventory.py`)."""
    kind: Literal["inventory.upsert"] = "inventory.upsert"
    asset: str = Field(min_length=1, max_length=500, description=(
        "a hostname, an IP address, or the URL of a service as scheme://host[:port][/path]"))
    asset_kind: AssetKind | None = None       # what `asset` is: read from it and stamped when the event is admitted
    resolves_to: list[str] = Field(default_factory=list, max_length=64, description=(
        "the IP addresses or CNAME targets it resolves to"))
    mx: list[str] = Field(default_factory=list, max_length=64, description="the hostnames its MX records name")
    # both names, a column each of the inventory's table
    provider: str | None = Field(default=None, min_length=1, max_length=120, description=(
        "the CDN, hoster or SaaS in front of it"))
    asn_org: str | None = Field(default=None, min_length=1, max_length=120, description=(
        "the organisation that announces its address"))
    sources: list[Annotated[str, Field(min_length=1, max_length=64)]] = Field(
        default_factory=list, max_length=32, description=(
            "where it was seen (ct, subfinder, amass, dnsx, rdap, register, a dataset's name)"))
    cls: OwnershipClass | None = Field(default=None, description=(
        "its ownership class: in (a scope entry covers it), owned (the client's, no scope entry covers it), "
        "third-party (a provider's) or unknown, which a new entry starts as"))
    evidence: str | None = Field(default=None, min_length=3, max_length=SAID_MAX, description=(
        "what shows the class: the scope entry, the registrant, the announcing organisation, the certificate"))
    live: bool | None = Field(default=None, description="whether it answered a probe of the census; unset: not probed")
    services: list[ServiceClass] = Field(default_factory=list, description="the classes of service the census saw on it")
    bucket: RegisterBucket | None = Field(default=None, description=(
        "where it stands against the client's asset register: managed, unpatched, unmanaged (not in the register) or "
        "stale (it resolves nowhere, or to a released resource)"))
    scope_item: str | None = None             # the row of the session that recorded it
    confidence: Confidence | None = None
    pointer: ArtifactPointer | None = None    # where in an artifact it was selected from (set by the harness's rules)
    run: str | None = None                    # the pipeline whose run left it, as `MapUpsertHost.run`
    # the planner's lens prints the reading of each host whole (docs/security.md I5)
    read: str | None = Field(default=None, min_length=3, max_length=300, description=(
        "only for a host of the part your assignment lists: its reading in one line, what you read of it and what stands "
        "out, or that nothing does. `as <host>` for one alike to a host you read, so that one reading stands for both"))


ArtifactKindName = Annotated[str, Field(pattern=r"^[a-z][a-z0-9-]{1,40}$")]
ARTIFACT_COVERS_MAX = 64
STATE_WORD_RE = r"[a-z][a-z' -]{0,39}(: [a-z][a-z -]{0,39})?"     # the state of an artifact's items: a few words, then why
STATE_WORDS_MAX = 16
StateWord = Annotated[str, Field(pattern=rf"^{STATE_WORD_RE}$")]


class ArtifactRecorded(_Ev):
    """A bulk tool output copied out of the pod and kept whole in the engagement directory (ADR-0033). The same hash is
    the same artifact: recorded again, only a newer `rules` version changes its row."""
    kind: Literal["artifact.recorded"] = "artifact.recorded"
    hash: str = Field(pattern=HASH_RE)
    artifact_kind: ArtifactKindName
    size: int = Field(ge=0)                              # bytes
    name: str = Field(min_length=1, max_length=500)      # its pod path
    source: str = Field(min_length=1, max_length=400)    # the job and command it came from, or the ingest tool
    # the hosts and domains it is about
    covers: list[Annotated[str, Field(min_length=1, max_length=253)]] = Field(default_factory=list,
                                                                              max_length=ARTIFACT_COVERS_MAX)
    rules: int = Field(ge=1)                             # the version of its kind's selection rules applied to it
    count: int = Field(ge=0)                             # the items it holds; of a table, the lines of hosts in scope
    # of a table with a `state` column: how many items hold each word, those past STATE_WORDS_MAX words under `other`
    counts: dict[StateWord, Position] | None = Field(default=None, max_length=STATE_WORDS_MAX + 1)
    scope_item: str | None = None              # the row of the session that recorded it


KNOWN_TABLES_MAX = 1000        # the known tables of one reading
KNOWN_WHAT_MAX = 300           # the characters of what a known table was read from
KnownPort = Annotated[str, Field(pattern=r"^(any|[1-9][0-9]{0,4})$")]


class KnownTable(BaseModel):
    """The endpoints of one host and port that something other than a crawl names, kept as an artifact."""
    model_config = ConfigDict(extra="forbid")
    host: str = Field(min_length=1, max_length=HOST_NAME_MAX)
    port: KnownPort                                                    # `any` where they name none
    what: str = Field(min_length=1, max_length=KNOWN_WHAT_MAX)         # what they were read from, as a reader is told it
    artifact: Sha256


class EndpointsRead(_Ev):
    """The known tables one reading of a source gave, in place of those the reading before it gave. A source is
    `documents`, `source <repository>` or `served <row> <subject> <account>` (`engagement/endpoints.py`)."""
    kind: Literal["endpoints.read"] = "endpoints.read"
    source: str = Field(min_length=1)
    tables: list[KnownTable] = Field(max_length=KNOWN_TABLES_MAX)


PipelineRunStatus = Literal["started", "ended", "empty", "refused", "failed"]


SilentCause = Literal["unanswered", "walled", "turned", "dots", "unlooked", "reserved", "limit"]
SILENT: Mapping[SilentCause, str] = {
    "unanswered": "no full answer", "walled": "refused by a firewall, not seen",
    "turned": "began to refuse us while it ran, so that it found nothing there does not count",
    "dots": "their server refuses every name that begins with a dot", "unlooked": "the run's last look failed",
    "reserved": "the client reserves the account", "limit": "it would have passed the limit on logins"}
PARTIES_MAX = 300


class Silent(BaseModel):
    """The hosts a run's result says nothing of, for one cause."""
    model_config = ConfigDict(extra="forbid")
    cause: SilentCause
    hosts: list[ScopeHost]
    names: list[str] = Field(default_factory=list)                 # what it did not ask them for; empty: anything
    parties: str = Field(default="", max_length=PARTIES_MAX)       # which third parties gave no full answer

    @property
    def why(self) -> str:
        return SILENT[self.cause] + (f": {self.parties}" if self.parties else "")


class PipelineRun(_Ev):
    """A run of a pipeline on a seed. `empty`: the harness built no input for it; `refused`: it could not be started;
    `failed`: given up after its retries. The newest at its key is a row of `pipeline_runs` (`fold/pipelines.py`)."""
    kind: Literal["pipeline.run"] = "pipeline.run"
    scope_item: str = Field(min_length=1)
    pipeline: str = Field(min_length=1, max_length=64)
    seed: str = Field(min_length=1, max_length=HOST_NAME_MAX + 2)         # a host name, `*.` before a domain's
    subject: str = Field(default="", max_length=FACET_SUBJECT_MAX)        # of the step that asked for it; empty: the row
    cred: str = ""                                                        # whose account it ran as; empty: nobody's
    status: PipelineRunStatus
    job: str | None = Field(default=None, min_length=1, max_length=64)
    exit: int | None = Field(default=None, ge=0, le=255)
    table: Sha256 | None = None                                           # the artifact of the table it left
    path: str | None = Field(default=None, min_length=1, max_length=500)  # its job's output directory, then the table's path
    reason: str | None = Field(default=None, min_length=3, max_length=300)
    # the requests a second of `roe.rate_limit_rps` its job holds while it runs, which its tools' flags are capped at
    share: int | None = Field(default=None, ge=1)
    # the hosts of its seed that the scope order held back from it or that stood closed
    held: list[str] | None = None
    whole: bool | None = None           # its input is the seed itself, else the hosts the ledger held of it as it started
    silent: list[Silent] | None = None
    unreached: list[ScopeHost] | None = None     # what the pod's gateway, and no target, refused while it ran and a rule could admit


# ---------------------------------------------------------------- directory objects and shares

_SID_RE = re.compile(r"S-1-[0-9]+(?:-[0-9]+)+")
SidForm = Annotated[str, Field(pattern=f"^{_SID_RE.pattern}$")]         # as the ledger holds it (`canonical_sid`)
Day = Annotated[str, Field(pattern=r"^[0-9]{4}-[0-9]{2}-[0-9]{2}$")]
DelegationKind = Literal["unconstrained", "constrained"]


def directory_domain(raw: str) -> str:
    """A directory domain as the ledger keys it: its DNS name, lower case and with no trailing dot; else raises
    ValueError."""
    d = hostname(raw)
    if not _HOSTNAME_RE.fullmatch(d):
        raise ValueError(f"domain {raw!r} is not a DNS name")
    return d


def canonical_sid(raw: str) -> str:
    """A SID as the ledger records it, with an upper-case S; else raises ValueError."""
    s = raw.strip().upper()
    if not _SID_RE.fullmatch(s):
        raise ValueError(f"{raw!r} is not a SID (S-1-…)")
    return s


def _not_blank(raw: str) -> str:
    if not raw.strip():
        raise ValueError("a name is not blank")
    return raw.strip()


DomainName = Annotated[str, AfterValidator(directory_domain)]
Sid = Annotated[str, AfterValidator(canonical_sid)]
ObjectName = Annotated[str, AfterValidator(_not_blank)]


class _DirObject(BaseModel):
    """A directory object by its account name (sAMAccountName; a computer's keeps its trailing `$`). An absent attribute
    is unknown, never false."""
    model_config = ConfigDict(extra="forbid")
    sid: Sid | None = None
    name: ObjectName
    pointer: ArtifactPointer | None = None    # where in an artifact it was selected from (set by the harness's rules)

class DirectoryUser(_DirObject):
    enabled: bool | None = None
    admincount: bool | None = None
    has_spn: bool | None = None
    no_preauth: bool | None = None
    pwd_never_expires: bool | None = None
    pwd_not_required: bool | None = None
    delegation: DelegationKind | None = None
    last_logon: Day | None = Field(default=None, description="YYYY-MM-DD")


class DirectoryGroup(_DirObject):
    privileged: bool | None = Field(default=None, description=(
        "a well-known privileged group (`directory.privileged_group`); absent: the store sets it from that table"))


class DirectoryComputer(_DirObject):
    dns_name: str | None = None
    os: str | None = None
    enabled: bool | None = None
    unconstrained: bool | None = None
    delegation: DelegationKind | None = None
    laps_readers: list[ObjectName] | None = Field(default=None, description=(
        "the object keys of the principals a recorded `ReadLAPSPassword` ACE lets read this computer's LAPS password"))


class DirectoryMembership(BaseModel):
    """`member` is in `group`, each by its object key: the SID, else the lower-case name."""
    model_config = ConfigDict(extra="forbid")
    member: ObjectName
    group: ObjectName
    pointer: ArtifactPointer | None = None    # where in an artifact it was selected from (set by the harness's rules)


_ESC_RE = re.compile(r"ESC[0-9]{1,2}")
EscForm = Annotated[str, Field(pattern=f"^{_ESC_RE.pattern}$")]         # as the ledger holds it


def _esc(raw: str) -> str:
    s = raw.strip().upper()
    if not _ESC_RE.fullmatch(s):
        raise ValueError(f"{raw!r} is not an AD CS escalation id (ESC<n>)")
    return s


EscId = Annotated[str, AfterValidator(_esc)]


class DirectoryCA(BaseModel):
    """A certificate authority of a domain's AD CS, keyed by its lower-case name. An absent attribute is unknown, never
    false."""
    model_config = ConfigDict(extra="forbid")
    name: ObjectName
    pointer: ArtifactPointer | None = None    # where in an artifact it was selected from (set by the harness's rules)
    dns_name: str | None = None
    web_enrollment: bool | None = Field(default=None, description="HTTP or HTTPS web enrollment is enabled")
    user_specified_san: bool | None = Field(default=None, description="the CA takes a SAN the requester names")
    vulnerabilities: list[EscId] | None = None     # those found for the identity the tool ran as


class DirectoryTemplate(BaseModel):
    """A certificate template of a domain's AD CS, keyed by its lower-case name. An absent attribute is unknown, never
    false."""
    model_config = ConfigDict(extra="forbid")
    name: ObjectName
    pointer: ArtifactPointer | None = None    # where in an artifact it was selected from (set by the harness's rules)
    enabled: bool | None = None
    client_auth: bool | None = None
    enrollee_supplies_subject: bool | None = None
    any_purpose: bool | None = None
    enrollment_agent: bool | None = None
    manager_approval: bool | None = None
    signatures_required: int | None = Field(default=None, ge=0)
    cas: list[ObjectName] | None = None            # those that publish it
    vulnerabilities: list[EscId] | None = None


class DirectoryUpsert(_Ev):
    """One domain's directory objects as a tool observed them. Recording the domain again merges into it: the newest
    record wins per attribute it names."""
    kind: Literal["directory.upsert"] = "directory.upsert"
    domain: DomainName
    netbios: str | None = None
    sid: Sid | None = None
    hosts: list[str] = Field(default_factory=list)      # what served the data: a DC, an LDAP or SMB endpoint
    source: str | None = None
    confidence: Confidence = "medium"
    users: list[DirectoryUser] = Field(default_factory=list)
    groups: list[DirectoryGroup] = Field(default_factory=list)
    computers: list[DirectoryComputer] = Field(default_factory=list)
    memberships: list[DirectoryMembership] = Field(default_factory=list)
    cas: list[DirectoryCA] = Field(default_factory=list)
    templates: list[DirectoryTemplate] = Field(default_factory=list)
    # what the artifact held, its control edges among them: those are read in the pod's BloodHound instance alone
    counts: dict[str, Position] | None = None

class ShareAccess(BaseModel):
    """What an identity could do on a share. `authenticated`: an account the ledger holds no credential for. An absent
    right is unknown, never false."""
    model_config = ConfigDict(extra="forbid")
    identity: str = Field(pattern=r"^(?:anonymous|guest|authenticated|(?:ref:|evidence/|loot/).+)$")
    read: bool | None = None
    write: bool | None = None


class Share(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: ObjectName
    access: list[ShareAccess] = Field(default_factory=list)


class SharesUpsert(_Ev):
    """One host's SMB shares, each keyed by its lower-case name. Recording a share again merges per identity: the newest
    record wins per attribute it names."""
    kind: Literal["shares.upsert"] = "shares.upsert"
    host: str = Field(min_length=1)
    domain: DomainName | None = None
    source: str | None = None
    confidence: Confidence = "medium"
    shares: list[Share] = Field(default_factory=list)


ScopeSection = Literal["in", "out"]
ScopeKind = Literal["host", "cidr", "domain", "ad_domain", "url", "repo", "local_instance", "asn"]
# the kinds whose entry makes no coverage row: an Active Directory domain is worked on the row of its controller, an
# autonomous system through its prefixes
NO_TARGET: frozenset[str] = frozenset({"ad_domain", "asn"})
# where a change of scope comes from; `engagement.yaml`: a hand edit, recorded when the next locked write or run start
# finds it; `asn`: a prefix the operator confirmed (`magi scope expand`)
ScopeSource = Literal["engagement.yaml", "intake", "scope-gate", "new-host", "operator", "asn"]


class ScopeAdd(_Ev):
    """An entry joins engagement.yaml scope.<section>, recorded in the locked step that writes the file: these events are
    the scope's history."""
    kind: Literal["scope.add"] = "scope.add"
    section: ScopeSection
    entry_kind: ScopeKind
    value: str = Field(min_length=1)
    name: str | None = None
    commit: str | None = None
    note: str | None = None
    code: str | None = None              # scope.in: the repo holding this target's source code (`tracks.code_of`)
    first: Literal[True] | None = None   # scope.in: the client named this entry first
    source: ScopeSource
    vhost_of: str | None = None          # a name attached to this coverage row as one of its vhosts
    # on a `cidr` entry with source `asn`: the `asn` entry of the section it was expanded from
    parent: str | None = Field(default=None, pattern=r"^AS\d{1,10}$")


class ScopeRemove(_Ev):
    """An entry leaves engagement.yaml scope.<section>."""
    kind: Literal["scope.remove"] = "scope.remove"
    section: ScopeSection
    entry_kind: ScopeKind
    value: str = Field(min_length=1)
    source: ScopeSource


class CoverageDecompose(_Ev):
    """Hosts inside a container's row that become rows naming it as their parent: the whole split of a wildcard after its
    scout, which sets the parent aside, or with `standing` the hosts mapped inside a network since the last pass. One with
    no hosts ends a network's row whose hosts all came before."""
    kind: Literal["coverage.decompose"] = "coverage.decompose"
    scope_item: str
    hosts: list[str]
    note: str | None = None
    standing: Literal[True] | None = None      # the parent's state, flags and note stay as they are


class CoverageTracks(_Ev):
    """A row's child rows, a host's leads or a repository's audit surfaces: each slug becomes the row `<row>#<slug>`. A
    repository is then set aside, a host row stays as it is; recorded again it adds only the missing rows."""
    kind: Literal["coverage.tracks"] = "coverage.tracks"
    scope_item: str
    tracks: list[str] = Field(min_length=1)
    added: dict[str, str] = Field(default_factory=dict)                  # slug -> why
    dropped: dict[str, str] = Field(default_factory=dict)                # slug -> why
    # slug -> the success conditions its row opens with, and the references its first stage is given
    facets: dict[str, list[Annotated[str, Field(min_length=1)]]] = Field(default_factory=dict)
    refs: dict[str, list[Annotated[str, Field(min_length=1)]]] = Field(default_factory=dict)
    note: str | None = None


class ModuleCounts(BaseModel):
    """A business module's counts in a repository's census of authorization checks."""
    model_config = ConfigDict(extra="forbid")
    files: int = Field(ge=0)         # entry-point files
    gates: int = Field(ge=0)         # authorization idioms in them
    writes: int = Field(ge=0)        # write sinks in them
    ungated: int = Field(ge=0)       # files among them that write with no idiom


class CoverageScouted(_Ev):
    """A repository's landing (`state/landing.py`); its fold changes no row. It names modules by the slug of their
    surface, and holds no module's name and no path."""
    kind: Literal["coverage.scouted"] = "coverage.scouted"
    scope_item: str
    proposed: dict[str, str] = Field(default_factory=dict)               # sink surface slug -> its counts
    modules: dict[str, ModuleCounts] = Field(default_factory=dict)       # those with no surface yet
    unmodelled: bool = False                                             # no authorization idiom counted in any file
    facets: dict[str, list[Annotated[str, Field(min_length=1)]]] = Field(default_factory=dict)


AnyEvent = Annotated[
    EngagementInit
    | CoverageSeed
    | CoverageSet
    | CoverageReview
    | CoverageRevisit
    | HandlerSpawn
    | HandlerReturn
    | HandlerAsk
    | HandlerEnd
    | Attempt
    | FacetOpen
    | FacetAnswer
    | FacetWaive
    | FacetRule
    | FacetRank
    | FacetWithdraw
    | SurfaceNotes
    | HelperSpawn
    | HelperReturn
    | CoverageCarry
    | CoverageClose
    | FindingAdd
    | FindingLead
    | LeadAdd
    | LeadPick
    | LeadPicked
    | FindingReviewEv
    | FindingPromote
    | DraftVersion
    | FindingProofSet
    | FindingReport
    | ReportSummary
    | DeliverableReview
    | DeadendAdd
    | DeadEndLift
    | DeadendMeet
    | DeadendCondition
    | CredSet
    | CredUse
    | LoginSeen
    | GateOpen
    | GateDecide
    | GateClose
    | GateUse
    | CleanupAdd
    | CleanupSet
    | CleanupWaive
    | FixtureAdd
    | ListenerAlloc
    | SupportSet
    | SupportEnd
    | ListenerRelease
    | ScopeRule
    | ScopeRuleRemove
    | ScopeCounted
    | RuleRefused
    | RunStart
    | Checkpoint
    | SettingSet
    | GuardrailAdd
    | GuardrailRelease
    | TargetMemorySet
    | StageSet
    | Journal
    | RunIdle
    | FacetStall
    | RunEnd
    | RunStop
    | GoalSet
    | GoalConfirm
    | GoalMet
    | GoalRecords
    | GoalWithdraw
    | Finish
    | FinishWithdraw
    | Notice
    | Steer
    | SessionRead
    | Request
    | Receipt
    | Hop
    | PlannerTurn
    | OrderAdd
    | OrderWithdraw
    | PictureSet
    | PictureReset
    | Message
    | CoverageQueue
    | CoverageStage
    | ChainLink
    | MapUpsertHost
    | MapUpsertComponent
    | InventoryUpsert
    | ArtifactRecorded
    | EndpointsRead
    | PipelineRun
    | DirectoryUpsert
    | SharesUpsert
    | ScopeAdd
    | ScopeRemove
    | CoverageDecompose
    | CoverageTracks
    | CoverageScouted
    | LoginTry
    | AccountLease
    | AccountRelease
    | AccountSet,
    Field(discriminator="kind"),
]
_adapter: TypeAdapter[Any] = TypeAdapter(AnyEvent)
_KINDS = frozenset(t.model_fields["kind"].default for t in get_args(get_args(AnyEvent)[0]))

HELPER_ROLES: tuple[str, ...] = get_args(HelperRole)

# Payload fields exempt from the secret gate: identifiers the ledger keys or joins on, and credential references, whose
# form is checked. Every other string of a payload is gated, at any depth, and so is an `artifact` that is a draft
NO_GATE_KEYS = frozenset({
    "kind", "actor", "stamp", "id", "ids", "scope_item", "by", "items", "handler", "host", "hostnames",
    "drop_hostnames", "component", "asset", "resolves_to", "mx", "hash", "table", "path",
    "valid_on", "suspected_on", "worker_id", "binding", "from_binding", "session_id",
    "slug", "container", "created_by", "artifact", "cred", "credential", "hosts", "vhost_of", "key", "address", "digest",
    "draft_sha", "proof_sha", "commit", "sessions",
})
REF_FIELDS = frozenset({"cred", "credential"})
# Free-text target names: a value that as a whole names a map host passes the gate, in scope or not.
TARGET_NAME_KEYS = frozenset({"found_on", "from_", "to", "target"})


# ---------------------------------------------------------------- what a row of the snapshot keeps as one JSON value

def _marked(v: bool) -> bool:
    if not v:
        raise ValueError("a mark is true, or absent")
    return v


def _distinct(v: list[str]) -> list[str]:
    if len(set(v)) < len(v):
        raise ValueError("a name is given twice")
    return v


Mark = Annotated[bool, AfterValidator(_marked)]
_kept = with_config(ConfigDict(extra="forbid"))
# a `target_memory` row: its target and the fields of `TargetMemoryKept`, a set of them kept as a list
MemoryKept = create_model("MemoryKept", __base__=TargetMemoryKept, scope_item=(str, ...), helper_refused=(
    Annotated[list[str], Field(max_length=MEMORY_LIST_MAX), AfterValidator(_distinct)], []))


@_kept
class RoeKept(TypedDict, total=False):
    """The testing window, the blackouts and the depth, as their last `setting.set` recorded them."""
    window: dict[str, Any] | None
    blackout: list[dict[str, Any]]
    depth: str


@_kept
class AccountKept(TypedDict):
    """An `accounts.Account`, what nobody recorded of it left out."""
    name: Filled
    realm: NotRequired[Filled]
    kind: NotRequired[accounts.AccountKind]


@_kept
class AccessKept(TypedDict):
    """What an identity could do on a share (`ShareAccess`), what nobody recorded of it left out."""
    identity: Filled
    read: NotRequired[bool]
    write: NotRequired[bool]


@_kept
class RefusedSlice(TypedDict):
    """`on`: the binding that refused; `to`: the one the work went to."""
    on: str
    to: NotRequired[str]


@_kept
class ProofReview(TypedDict):
    """A claim review's word on a proof."""
    claim: ClaimVerdict
    by: NotRequired[str]
    grade: NotRequired[ProofShows]
    observed: NotRequired[str]


@_kept
class KeptProof(TypedDict):
    """A `FindingProof` as its record keeps it, with what the harness's check and a claim review said of it."""
    kind: ProofKind
    ref: str
    marker: str
    shows: NotRequired[ProofShows]
    before: NotRequired[str]
    observed: NotRequired[str]
    digest: NotRequired[str]
    stream: NotRequired[JobStream]
    note: NotRequired[str]
    grade: NotRequired[ProofShows]
    reviewed: NotRequired[ProofReview]


@_kept
class EntryPoint(TypedDict):
    """An entry point of a finding's own draft or of an instance."""
    id: EntryId
    draft: str
    artifact: str
    severity: str
    status: InstanceStatus
    path: NotRequired[str]
    scope_item: NotRequired[str]
    site: NotRequired[str]
    proof: NotRequired[KeptProof]
    proof_state: NotRequired[ProofState]
    reviewer: NotRequired[str]
    promoted: NotRequired[bool]
    merged_from: NotRequired[str]


@_kept
class InstanceSummary(TypedDict):
    """What a finding's row keeps of its instances, which are rows of their own."""
    n: dict[str, Count]
    entries: NotRequired[Count]
    rows: NotRequired[list[str]]
    grades: NotRequired[dict[str, str]]
    observed: NotRequired[str]
    sites: NotRequired[list[str]]
    merged: NotRequired[list[str]]


@_kept
class LeadOrigin(TypedDict):
    """Who recorded a lead, and from what."""
    row: str
    session: str
    saw: str
    name: NotRequired[str]                  # its short name, where the recorder gave one
    for_class: NotRequired[str]
    topic: NotRequired[str]
    source: NotRequired[str]
    basis: NotRequired[list[str]]
    picked: NotRequired[Literal[True]]      # the operator picked its host by it, or with it (`lead.pick`)
    on: NotRequired[str]                    # the row of its host, picked by it or before it was recorded


@_kept
class ReportText(TypedDict):
    """The prose a rendered document prints of a finding."""
    description: str
    business_risk: str
    remediation_high: str
    remediation_technical: str


SettledFacet = Annotated[list[Filled], Field(min_length=3, max_length=3)]      # the row, the facet's label, the record
SettledHop = Annotated[list[Filled], Field(min_length=2, max_length=2)]        # of a chain link: the row, the facet's label


@_kept
class DraftVersions(TypedDict):
    """A `drafts` row: a finding draft's versions."""
    draft: str
    scope_item: str
    sha: str
    shas: list[str]
    writers: list[str]
    served: NotRequired[list[str]]
    owed: NotRequired[Mark]
    verdict: NotRequired[DraftVerdict]
    accepted: NotRequired[str]


@_kept
class KnownKept(TypedDict):
    """A known table of a source's row; `since`: the position of the reading that first listed it as it is."""
    host: Filled
    port: KnownPort
    what: Filled
    artifact: Sha256
    since: Position


@_kept
class StageBeneath(TypedDict):
    """The stage a hand-back named, kept beneath the answer `by` wrote over it."""
    stage: dict[str, Any]
    by: DirectedBy


def parse_event(data: Any) -> Any:
    """The typed event of `data`, its shape checked and nothing else. Raises ValueError with a readable message."""
    if isinstance(data, _Ev):
        return data
    try:
        return _adapter.validate_python(data)
    except ValidationError as e:
        if isinstance(data, dict) and data.get("kind") not in _KINDS:
            got = f"kind {data['kind']!r} is not an event kind" if "kind" in data else "the event has no `kind`"
            raise ValueError(f"bad event: {got}: the kind goes inside the event object; event kinds: "
                             + ", ".join(sorted(_KINDS))) from None
        errs = "; ".join(f"{'.'.join(str(x) for x in err['loc'])}: {err['msg']}" for err in e.errors())
        raise ValueError(f"bad event: {errs}") from None


def parse_recorded(row: dict) -> Any:
    """The typed event of a stored one, which carries its `seq` and `ts`."""
    return parse_event({k: v for k, v in row.items() if k not in ("seq", "ts")})


# The version this MAGI writes on each event: a new kind, field or value and a changed shape bump it, and an event above
# it is refused on read
EVENT_VERSION = 174
# The first version whose ledger holds the refusals under a rule of engagement (`RuleRefused`)
REFUSALS_FROM = 172
# The oldest version this MAGI reads: a ledger with an event below it is refused at open, so no model or fold keeps a
# shape that only an older one recorded (ADR-0006)
EVENT_FLOOR = 156
