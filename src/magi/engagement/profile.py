"""The two files an engagement stands on: its kind of work (`WorkProfile`, content/work/<kind>.yaml) and its target
owner's rules (`OwnerProfile`, content/owners/<owner>.yaml), with the checks of an engagement file against them.

But for `description` the two share no key. How careful the harness is, in its gates, its rates and the sharing of an
account, is the owner's to say, and a kind of work loosens none of it.

A `*_in_force` function gives what holds for an engagement, its own setting over the default of the profile. A
`*_problem` function says why a combination cannot stand, None when it can. docs/architecture/scope.md (Admission and
promotion) and docs/architecture/gates.md (Gate policy) tell the rules.
"""
from __future__ import annotations

import re
from collections.abc import Iterable, Mapping, Sequence
from functools import cached_property
from typing import Annotated, Any, Literal, cast, get_args

from pydantic import BaseModel, BeforeValidator, Field, field_validator, model_validator

from magi.addresses import hostname
from magi.config import defaults as D
from magi.state import rows as RW
from magi.state.facets import FACET_ORIGINS, FacetPlace
from magi.state.gate_table import TABLE
from magi.state.models import (
    GOAL_TEXT_MAX,
    GOAL_TEXT_MIN,
    GOALS_MAX,
    NO_TARGET,
    GateKind,
    GoalKind,
    ProofFloor,
    ScopeKind,
    Sharing,
)
from magi.state.modes import (
    MODES,
    Contact,
    DeadEndClaims,
    GatePolicy,
    Mode,
    Owner,
    UnknownHosts,
    UnknownHostsPolicy,
    gate_policy,
    unanswered,
    unknown_hosts_default,
)

from . import browsers
from .layout import ANALYSIS_FILE, DEBRIEF_FILE
from .models import (
    Admission,
    Depth,
    Engagement,
    GatewayMode,
    Installs,
    ScanPolicy,
    StrictModel,
    order_problems,
    per_finding_fields,
    per_finding_only,
)

# the names of a deliverable's file, directories and template: none can leave the directory it is named in
_NAME = r"[a-z0-9][a-z0-9-]*"
_DOC_DIR = re.compile(rf"{_NAME}(?:/{_NAME})*")
_DOC_FILE = re.compile(rf"(?:{_NAME}/)*{_NAME}\.md")
_TEMPLATE = re.compile(rf"{_NAME}\.md")
PLATFORM_FIELD = "{platform}"        # in a per-finding template name: the engagement's deliverable.platform
# the documents rendered from the ledger (`engagement/render`), never written by the reporter
View = Literal["executive-summary", "report", "inventory", "ledger"]
# whom a document is for: a third party that reads it as written, a bug bounty platform too, or the operator. A client's
# holds no internal name (`state/internal_names.py`)
Audience = Literal["client", "internal"]


class DeliverableDoc(StrictModel):
    """One document of a kind of work's deliverable set besides analysis.md, or with
    `per: finding` a report for each candidate finding (`deliverables.candidates`)."""
    # its path under /workspace in the pod and under the engagement directory; `per: finding`: the reports' directory
    file: str
    # the reporter writes it from this file of content/work/<kind>/; PLATFORM_FIELD stands for deliverable.platform
    template: str | None = None
    view: View | None = None           # it is rendered from the ledger instead, for the audience of that view
    audience: Audience | None = None   # who reads a written document; None: a client
    per: Literal["finding"] | None = None
    index: str | None = None   # `per: finding`: the file of the entry that lists the reports, and the other findings

    def _template_problem(self) -> str | None:
        if self.template is None:
            return None
        if not _TEMPLATE.fullmatch(self.template.replace(PLATFORM_FIELD, "platform")):
            return f"template {self.template!r} is not a .md file name of lower-case words"
        if PLATFORM_FIELD in self.template and not self.per:
            return f"{PLATFORM_FIELD} names a per-finding report's template only"
        return None

    @model_validator(mode="after")
    def _check(self) -> DeliverableDoc:
        if not (_DOC_DIR if self.per else _DOC_FILE).fullmatch(self.file):
            raise ValueError(f"deliverables: {self.file!r} is not a relative {'directory' if self.per else '.md file'} "
                             "path of lower-case names")
        if (self.template is None) == (self.view is None):
            raise ValueError(f"deliverables: {self.file!r} names a template (the reporter writes it) or a view (it is "
                             "rendered from the ledger), one of the two")
        if self.view is not None and self.per:
            raise ValueError(f"deliverables: {self.file!r}: a view is one document, never a per-finding entry")
        if self.audience is not None and self.view is not None:
            raise ValueError(f"deliverables: {self.file!r}: a view names no audience, its render has one (a document "
                             "the reporter writes names its own: client or internal)")
        if (why := self._template_problem()) is not None:
            raise ValueError(f"deliverables: {why}")
        if (self.index is None) == bool(self.per):
            raise ValueError(f"deliverables: {self.file!r}: a per-finding entry names its index, no other entry does")
        return self


class WorkGoal(StrictModel):
    """A default goal of a kind of work, in one sentence."""
    kind: GoalKind
    text: str = Field(min_length=GOAL_TEXT_MIN, max_length=GOAL_TEXT_MAX)


class FirstStage(StrictModel):
    """The first handler stage of a host row. In its texts `{item}` stands for the row."""
    objective: str
    stop: str
    skill: str | None = None
    refs: list[str] = Field(default_factory=list)


# the kinds of step a row may owe (`coordinator/owed.py::KINDS` says when it owes each), in the default order
StepKind = Literal["repair", "records", "waited", "told", "revise", "directed", "course", "again", "first", "cve",
                   "facets", "review", "close", "retry", "consolidation", "cleanup"]
OptionalStep = Literal["cve", "review"]     # a work may leave these out; the rest settle what is owed (security.md, R4)


class StepOrder(StrictModel):
    """The order in which the steps a row owes are taken."""
    steps: tuple[StepKind, ...] = get_args(StepKind)
    without: tuple[OptionalStep, ...] = ()       # left out of `steps`
    # the open facets the `facets` step takes first, by origin or phase; and across rows, once their first stage is over
    facets: tuple[FacetPlace, ...] = FACET_ORIGINS

    @model_validator(mode="after")
    def _settles(self) -> StepOrder:
        if len(set(self.steps)) < len(self.steps):
            raise ValueError("order.steps names a step twice")
        if missing := [k for k in get_args(StepKind) if k not in (*self.steps, *get_args(OptionalStep))]:
            raise ValueError(f"order.steps leaves out {', '.join(missing)}: only "
                             f"{', '.join(get_args(OptionalStep))} may be")
        return self

    @cached_property
    def taken(self) -> tuple[StepKind, ...]:
        return tuple(k for k in self.steps if k not in self.without)


def checklists_held(work: str, lists: Mapping[Literal["live", "repository"], Sequence[str]], own: bool,
                    named: Sequence[str] | None) -> tuple[list[str], list[str]]:
    """The names of the checklists in force on the live rows and on the repository rows: those engagement.yaml names
    (`named`) or else the work's `lists`, then the work's own steps, if it has any (`own`), under its name."""
    def held(names: Sequence[str]) -> list[str]:
        return [*(n for n in (names if named is None else named) if n != work), *([work] if own else [])]
    return held(lists.get("live", ())), held(lists.get("repository", ()))


class WorkProfile(StrictModel):
    """What the engagement is for and how its work is cut. No key of it loosens a gate, a rate or a ceiling."""
    description: str
    coverage_unit: Literal["host", "component", "subject"] = "host"
    tracks: bool = True                  # a repository row is cut into audit surfaces after its scout; false: worked whole
    admission: Admission = "map"         # left out, a range in scope may make it `inventory` (`admission_default`)
    depth: dict[Owner, Depth] = Field(default_factory=dict)      # the default of `roe.depth`, by target owner
    scope_kinds: list[ScopeKind]
    # `local`: only local instances and repositories are targets; `none`: destinations are not checked, and a gate of
    # `modes.NO_CONTACT` is ruled at least as strictly as that says
    contact: Contact = "remote"
    dead_end_claims: DeadEndClaims = "structural"    # which dead ends wait for another session's confirmation
    proof_floor: ProofFloor = "off"      # the default of `roe.proof_floor`
    order: StepOrder = Field(default_factory=StepOrder)
    first_stage: FirstStage | None = None    # unset: `defaults.HOST_OBJECTIVE`; harness.yaml's entry stands over both,
    # and the pages of the row's services come before the material of any (`coordinator/stages.py::first_stage`)
    goals: list[WorkGoal] = Field(default_factory=list)      # each recorded at a run start while the ledger has no goal of its kind
    # the skills whose checklists are in force on each kind of row, and the work's own steps. Both are read from the
    # file at every scan (`skills/checklists.py::work_keys`), never from this cached profile
    checklists: dict[Literal["live", "repository"], list[str]] = Field(default_factory=dict)
    facets: list[dict[str, Any]] = Field(default_factory=list)
    deliverables: list[DeliverableDoc] = Field(min_length=1)   # besides analysis.md, in order
    # the headings of a finding draft; one that misses a heading or leaves it empty is refused
    finding_sections: list[str] = Field(default_factory=lambda: list(D.FINDING_SECTIONS), min_length=1)
    ship_evidence: bool = False          # close-out ships the evidence files its documents cite beside them
    # the coordinator asks the operator for the toolchains of the languages a repository's map names
    scout_toolchains: bool = False
    tools: list[str] = Field(default_factory=list)   # of content/tools.yaml: Pod up installs those My-Resources lacks
    # characters a session is shown of one tool result; it only raises the default (`mcp/worker.py::result_budget`)
    max_tool_result_chars: int | None = None
    max_result_chars_cap: int = 32_000   # characters a call may ask for, or the budget above when that is larger
    # the nuclei template tags a detection pipeline runs on this work; the function `nuclei_tags` rules `default-login`
    nuclei_tags: list[str] = Field(default_factory=lambda: list(NUCLEI_DETECTION))

    @field_validator("goals")
    @classmethod
    def _one_coverage_goal(cls, v: list[WorkGoal]) -> list[WorkGoal]:
        if sum(g.kind == "coverage" for g in v) > 1 or len(v) > GOALS_MAX:
            raise ValueError(f"goals: at most one coverage goal and {GOALS_MAX} goals")
        return v

    @model_validator(mode="after")
    def _check(self) -> WorkProfile:
        if "repo" not in self.scope_kinds:
            raise ValueError("scope_kinds must take repo (any engagement may audit the source it is given)")
        if bad := [t for t in self.nuclei_tags if not NUCLEI_TAG.fullmatch(t)]:
            raise ValueError(f"nuclei_tags names {', '.join(bad)}, which is no template tag")
        if bad := sorted(set(self.nuclei_tags) & set(NUCLEI_EXCLUDED)):
            raise ValueError(f"nuclei_tags names a tag no detection pipeline runs: {', '.join(bad)}")
        files = [d.file for d in self.deliverables]
        if len(set(files)) < len(files) or {ANALYSIS_FILE, DEBRIEF_FILE} & set(files):
            raise ValueError(f"deliverables name each file once, never {ANALYSIS_FILE} or {DEBRIEF_FILE}")
        if sum(1 for d in self.deliverables if d.per) > 1:
            raise ValueError("one per-finding deliverables entry at most")
        written = [d.file for d in self.deliverables if not d.per and d.view is None]
        if (per := self.per_finding) is not None and per.index not in written:
            raise ValueError(f"the per-finding entry's index {per.index!r} names no other deliverables "
                             "entry the reporter writes")
        views = [d.view for d in self.deliverables if d.view is not None]
        if len(set(views)) < len(views):
            raise ValueError("deliverables name each view once")
        return self

    def depth_for(self, owner: str) -> Depth:
        """The `roe.depth` on `owner`'s targets where engagement.yaml names none."""
        return self.depth.get(cast("Owner", owner), "testing")

    @property
    def per_finding(self) -> DeliverableDoc | None:
        """The deliverables entry that gives each candidate finding a report of its own, if any."""
        return next((d for d in self.deliverables if d.per == "finding"), None)


ACCOUNT_LOGINS = 2       # the default of `account_logins`, below a lockout at the third failure


AccountLogins = Annotated[Annotated[int, Field(ge=1)] | Literal["unbounded"],
                          BeforeValidator(lambda given: ACCOUNT_LOGINS if given is None else given)]


class OwnerProfile(StrictModel):
    """How careful the harness is with the target's owner: its gates, its rates, its secrets, the hosts beside the scope
    and the sharing of an account."""
    description: str
    directory: str = Field(pattern=r"^[a-z0-9][a-z0-9-]*$")      # its engagements live in <root>/<directory>/<slug>
    modes_allowed: list[Mode]
    default_mode: Mode
    gate_policy: dict[GateKind, GatePolicy]            # a mode that approves gates stands over it (`state/modes.py`)
    installs: Installs = "gate"              # the default of `roe.installs`
    secret_gate: bool
    unknown_hosts: UnknownHosts = "refuse"   # the default of `scope.unknown_hosts`, but in a self-scoping mode
    egress_profile: str                      # of harness.yaml's `pods.egress_profiles` (`tooling_hosts`)
    gateway: GatewayMode | None = None       # the `pod.gateway` a new engagement is written with, unless `gateway_unfit` says why not
    scan: ScanPolicy = Field(default_factory=ScanPolicy)         # the defaults of `roe.scan`, field by field (ADR-0032)
    provided_sharing: Sharing = "single-session"     # of a provided account whose entry names no `sharing`
    # the cleanup still owed when the goals are met: a cleanup stage removes it, or the debrief lists it
    cleanup_at_end: Literal["remove", "list"] = "remove"
    # who decides the creation of an object its author cannot remove: the operator, per type and host, whatever
    # `roe.fixtures` says; or the rule of any fixture
    unremovable: Literal["operator", "fixture"] = "operator"
    # how many default logins of one account name a check sends one service at most. No setting of an engagement
    # replaces it, and a key left empty counts as missing
    account_logins: AccountLogins = ACCOUNT_LOGINS
    # a login that could take an account to its recorded lockout threshold stops and asks; false: it is only shown
    lockout_stop: bool = True
    # which commands at a target wait. Each time, for the operator, in every mode (`gate_table`): one that destroys a store or a
    # tree whole, that stops a machine or a service, that floods. For an approval that the row's stage asked: one that deletes or
    # changes an object (ADR-0074)
    asks: tuple[Literal["destroy", "stop", "flood", "delete", "change"], ...] = ("destroy", "stop", "flood", "delete", "change")

    @model_validator(mode="after")
    def _check(self) -> OwnerProfile:
        if self.default_mode not in self.modes_allowed:
            raise ValueError(f"default_mode {self.default_mode} not in modes_allowed")
        for kind in self.gate_policy:
            if why := TABLE[kind].unowned:
                raise ValueError(f"gate_policy cannot name {kind}: {why}")
        return self


NUCLEI_DETECTION = ("exposure", "misconfig", "tech", "panel", "cve", "vkev")   # a work's default nuclei_tags
NUCLEI_TAG = re.compile(r"[a-z0-9][a-z0-9_.-]*")
NUCLEI_EXCLUDED = ("intrusive", "dos", "fuzz", "bruteforce", "rce", "sqli")        # never run by a detection pipeline
DEFAULT_LOGIN = "default-login"


def scan_default(eng: Engagement, owner: OwnerProfile) -> ScanPolicy:
    """The scan policy where `roe.scan` sets nothing: the owner's, with a browser picked by the engagement's name where
    the owner names none."""
    return owner.scan.model_copy(update={"user_agent": owner.scan.user_agent or browsers.pick(eng.slug)})


def scan_in_force(eng: Engagement, owner: OwnerProfile) -> ScanPolicy:
    """The pipelines' rates and policies: `scan_default` under each field `roe.scan` sets."""
    return scan_default(eng, owner).model_copy(update=eng.roe.scan.model_dump(exclude_none=True))


def nuclei_tags(eng: Engagement, owner: OwnerProfile, named: Iterable[str]) -> tuple[list[str], list[str]]:
    """(the tags a detection pipeline runs, those it excludes), from the tags the work `named`. `default-login` is run
    under `default_credentials: gated` and excluded otherwise."""
    gated = scan_in_force(eng, owner).default_credentials == "gated"
    tags = [t for t in named if t != DEFAULT_LOGIN]
    return ([*tags, DEFAULT_LOGIN], list(NUCLEI_EXCLUDED)) if gated else (tags, [*NUCLEI_EXCLUDED, DEFAULT_LOGIN])


def installs_in_force(eng: Engagement, owner: OwnerProfile) -> Installs:
    return eng.roe.installs or owner.installs


def depth_in_force(eng: Engagement, work: WorkProfile) -> Depth:
    return eng.roe.depth or work.depth_for(eng.owner)


def unknown_hosts_in_force(eng: Engagement, owner: OwnerProfile) -> UnknownHostsPolicy:
    """What a destination that the scope does not name gets: `scope.unknown_hosts`, else the mode's or the owner's."""
    return eng.scope.unknown_hosts or unknown_hosts_default(eng.mode, owner.unknown_hosts)


def tooling_hosts(eng: Engagement, owner: OwnerProfile, pods_cfg: Mapping[str, Any]) -> list[str]:
    """The hosts a session's commands may reach beside scope.in, none of them a target. `pods_cfg` is the `pods` section
    of harness.yaml."""
    egress = (pods_cfg.get("egress_profiles") or {}).get(owner.egress_profile) or {}
    named = pods_cfg.get("egress_extras") or {}
    return [*eng.scope.login_only, *eng.pod.extra_allow, *(pods_cfg.get("incidental_hosts") or []),
            *(h for name in egress.get("extras", []) for h in named.get(name, []))]


def gateway_unfit(work: WorkProfile, network: str | None) -> str:
    """Why the owner's `gateway` is not for an engagement of kind `work` whose `pod.network` is `network`, "" where it is."""
    if work.contact != "remote":
        return "this kind of work contacts no remote target from its pod"
    return "pod.network is host, this machine's own network, which none can stand in front of" if network == "host" else ""


def gate_policy_in_force(eng: Engagement, owner: OwnerProfile, contact: Contact, kind: GateKind) -> GatePolicy:
    """`state.modes.gate_policy` for `kind` on this engagement."""
    return gate_policy(eng.mode, owner.gate_policy, contact, kind, eng.roe.auto_approve, eng.roe.fixtures, eng.roe.refusals)


def unanswered_in_force(eng: Engagement, owner: OwnerProfile, contact: Contact, kind: GateKind) -> bool:
    """Whether `gate_policy_in_force` denies a gate of `kind` only because nobody answers it."""
    return unanswered(eng.mode, owner.gate_policy, contact, kind, eng.roe.auto_approve, eng.roe.fixtures, eng.roe.refusals)


def inventory_unfit(eng: Engagement, work: WorkProfile, owner: OwnerProfile) -> str | None:
    """Why `admission: inventory` cannot stand on this engagement, None when it can."""
    if work.coverage_unit != "host":
        return f"{eng.work} covers {work.coverage_unit}s — an inventory holds hosts apart from host coverage"
    if MODES[eng.mode].self_scoping:
        fit = [f"--mode {m}" for m in owner.modes_allowed if not MODES[m].self_scoping]
        return f"in {eng.mode} mode the map makes the targets, not an inventory — set {' or '.join(fit)}"
    return None


def admission_problem(eng: Engagement, work: WorkProfile, owner: OwnerProfile) -> str | None:
    if (eng.admission or work.admission) == "inventory" and (why := inventory_unfit(eng, work, owner)):
        return f"admission: {why}"
    return None


def admission_default(eng: Engagement, work: WorkProfile, owner: OwnerProfile) -> Admission:
    """The admission where engagement.yaml names none: the work's when its file names one, else `inventory` where that
    can stand and scope.in holds a `*.x` wildcard or a network of more than one address, else `map`."""
    if ("admission" not in work.model_fields_set and inventory_unfit(eng, work, owner) is None
            and any(RW.container(hostname(e.value)) for e in eng.scope.in_)):
        return "inventory"
    return work.admission


def depth_problem(eng: Engagement, work: WorkProfile, owner: OwnerProfile) -> str | None:
    """Why the depth in force cannot stand: `recon` makes no target, and admission by the map makes one of every
    host."""
    if depth_in_force(eng, work) != "recon" or (eng.admission or admission_default(eng, work, owner)) == "inventory":
        return None
    return ("roe.depth: recon makes no target, and admission is map, which makes one of every host found — "
            + (inventory_unfit(eng, work, owner) or "set admission to inventory") + ", or set roe.depth to testing")


def paths_problem(eng: Engagement, _work: WorkProfile, _owner: OwnerProfile) -> str | None:
    """Why the forbidden paths cannot stand: only a gateway that refuses holds every request to them."""
    if not eng.roe.forbidden_paths or eng.pod.gateway == "enforce":
        return None
    return (f"roe.forbidden_paths: only a gateway that refuses holds them, and pod.gateway is {eng.pod.gateway or 'unset'} — "
            "set pod.gateway to enforce (a pod made without a gateway has to be removed and created again, its private workspace "
            "with it), or reset roe.forbidden_paths, which keeps the pod")


def deliverable_problem(eng: Engagement, work: WorkProfile) -> str | None:
    """Why the PER_FINDING fields set away from their default cannot stand: the kind of work writes no such reports."""
    if work.per_finding is not None:
        return None
    keys = [f"{section}.{name}" for section, m in eng if isinstance(m, BaseModel)
            for name in sorted(per_finding_fields(type(m)))
            if getattr(m, name) != type(m).model_fields[name].get_default(call_default_factory=True)]
    return per_finding_only(", ".join(keys), eng.work) if keys else None


def check_against_profiles(eng: Engagement, work: WorkProfile, owner: OwnerProfile) -> list[str]:
    """The problems of an engagement file against its two profiles, and of its scope order."""
    problems: list[str] = []
    if eng.mode not in owner.modes_allowed:
        problems.append(f"mode {eng.mode} not allowed on the target owner {eng.owner} "
                        f"(allowed: {', '.join(owner.modes_allowed)})")
    for e in eng.scope.in_:
        if e.kind not in work.scope_kinds:
            problems.append(f"scope entry {e.kind}:{e.value} — kind not allowed for {eng.work}")
    if work.contact == "local":
        bad = [e.value for e in eng.scope.in_ if e.kind not in ("repo", "local_instance")]
        if bad:
            problems.append(f"{eng.work} may only target local instances; remove {', '.join(bad)} or use local_instance")
    if work.contact != "none" and not eng.scope.in_:
        problems.append("scope.in is empty — nothing is in scope, nothing may be targeted")
    problems += filter(None, (why(eng, work, owner) for why in (admission_problem, depth_problem, paths_problem)))
    if problem := deliverable_problem(eng, work):
        problems.append(problem)
    targets = {e.value for e in eng.scope.in_ if e.kind not in NO_TARGET}
    for c in eng.roe.provided_credentials:
        stray = [t for t in c.targets if t not in targets]
        if stray:
            problems.append(f"provided credential {c.label}: targets {', '.join(stray)} are not scope.in values that are "
                            "targets (an ad_domain or an asn entry is none: name the hosts, or no targets for all)")
    if eng.roe.login_check is not None and work.contact == "none":
        problems.append(f"roe.login_check: {eng.work} contacts nothing, so no account is logged in")
    problems += order_problems(eng)
    return problems
