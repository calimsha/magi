"""The harness.yaml schema: every key the code reads, typed, and unknown keys refused. An error names the key path
(`bindings.opus.price.input: …`).

`load_harness` returns the file's own dict and never a model dump, so an absent key stays absent and its reader takes the
default from `magi.config.defaults`. A valid file may configure no binding, or leave a role without one: `unbound` says
which roles name none, and `no_binding` is the one text that says so to the operator.
"""
from __future__ import annotations

import types
from collections.abc import Mapping
from dataclasses import dataclass
from functools import cache
from pathlib import Path
from typing import Annotated, Any, Literal, Optional

import yaml
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    ValidationError,
    create_model,
    field_validator,
    model_validator,
)

from magi import yamlio
from magi.config.containers import RUNNER_CONTAINER
from magi.config.defaults import (
    BUDGETS,
    COORDINATOR_KEYS,
    PLANNER,
    Knob,
    NonNegFloat,
    NonNegInt,
    PosFloat,
    PosInt,
    coordinator,
)
from magi.config.paths import harness_source
from magi.wrapperflags import default_args_refused


@dataclass(frozen=True)
class RoleFacts:
    """What the harness holds of a role, a column each. A reader asks a column (`roles`) and keeps no list of roles."""
    chain: bool = True              # harness.yaml names a binding chain for it (`roles.<name>`)
    session: bool = True            # sessions run under it: it is served tools
    # no run does without it. Any other role may name no binding: no work of it starts, and a second opinion walks the
    # reviewer's chain
    required: bool = False
    stage_class: str | None = None  # the class (STAGE_CLASSES) of every pick for it; None: its stage's
    fixed_chain: bool = False       # one kind of work, so its chain ignores `by_class`
    # its commands are scope-checked and metered
    target: bool = False
    drafts: bool = False            # it writes finding drafts or judges them
    # its scope check also passes `pods.advisory_hosts`, and its advisory_fetch alone reads `pods.advisory_read_hosts`
    advisory: bool = False
    ingests: bool = False           # its ended jobs are ingested
    skill: str | None = None        # the skill inlined for a helper of it when the handler names none


# `confirmer` and `deliverable` are chains, not session roles: reviewer sessions run on them. A second opinion picks from
# `confirmer`, else from the reviewer's chain, and a deliverable review from `deliverable` first when it is set.
ROLES: Mapping[str, RoleFacts] = types.MappingProxyType({
    "planner": RoleFacts(stage_class="review", fixed_chain=True),
    "handler": RoleFacts(required=True, target=True, drafts=True, ingests=True),
    "scout": RoleFacts(stage_class="recon", target=True, ingests=True),
    "generator": RoleFacts(stage_class="exploit", target=True),
    "screen": RoleFacts(target=True),
    "cve": RoleFacts(stage_class="cve", target=True, advisory=True, skill="cve-research"),
    "reviewer": RoleFacts(required=True, stage_class="review", fixed_chain=True, target=True, drafts=True),
    "confirmer": RoleFacts(session=False, stage_class="review", fixed_chain=True),
    "deliverable": RoleFacts(session=False, stage_class="review", fixed_chain=True),
    "reporter": RoleFacts(required=True, stage_class="report", fixed_chain=True),
    "probe": RoleFacts(chain=False),
})
NO_ROLE = RoleFacts(chain=False, session=False)     # what a name that is no role answers: `ROLES.get(name, NO_ROLE)`


@cache
def roles(fact: str) -> tuple[str, ...]:
    """The roles whose `fact` (a field of `RoleFacts`) holds or is set, in the table's order."""
    return tuple(r for r, f in ROLES.items() if getattr(f, fact))


# The stage classes the chains of `roles.<role>.by_class` are keyed by; `audit` is a repository surface's.
STAGE_CLASSES = ("recon", "exploit", "audit", "cve", "review", "report")
# The capabilities a role can need (`roles.<role>.needs`): binding selection skips a binding known to lack one.
NEEDS = ("images",)
# what `coordinator.default_objectives` names a first stage for: a kind of target, or a container row of an inventory
UNITS = ("host", "component", "subject", "domain", "cidr", "hosts")

Port = Annotated[int, Field(ge=1, le=65535)]
# One exact DNS name (lowercase, dotted, an alphabetic TLD): never an address, a CIDR or a wildcard.
HostName = Annotated[str, Field(pattern=r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")]
HostNames = Annotated[list[HostName], Field(min_length=1)]


# what is said, after its path, of a key harness.yaml or engagement.yaml holds and no model names
UNREAD = "this MAGI reads no such setting: delete the line"


class HarnessConfigError(ValueError):
    """harness.yaml does not parse or does not match the schema. Each problem reads `key.path: problem`."""

    def __init__(self, problems: list[str], source: str = "harness.yaml"):
        self.problems = problems
        super().__init__(f"{source}: " + "; ".join(problems))


class _S(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


def _key(help: str = "", default: Any = None, **control: Any) -> Any:
    """A key with the help shown beside it and what its control reads of it besides its type (`config.control`)."""
    return Field(default, description=help, json_schema_extra=control)


# VALID_THINKING_LEVELS of pi's `dist/cli/args.js`, 1.12.0
THINKING = ("off", "minimal", "low", "medium", "high", "xhigh", "max")


# ---------------------------------------------------------------- runtime

class Runner(_S):
    container: Annotated[str, Field(pattern=RUNNER_CONTAINER)] = _key("the web's Docker proxy reaches only these", ...)
    driver: Literal["pi"]
    command: Annotated[list[str], Field(min_length=1)] = _key("the program with its process-wide flags alone, one item a line: the driver appends prompt, model, thinking, "
                              "session and tool flags", ...)
    setup: str | None = _key("shell run before each session; {binding} and {worker} stand for the session's", long=True,
                             label="Setup before a session")
    cli_version: str | None = _key("the program's pinned version", label="Program version")
    extension_version: str | None = _key("pi: the auth extension's pinned version", label="Sign-in extension version")


class Provider(_S):
    """What the harness knows of a model provider beyond the bindings on it."""
    rate_limit: Literal["account", "model"] | None = _key(
        "whose allowance a rate limit spends: the account's, shared by all its models, or each model's own", label="Rate limit counts for")
    max_sessions: PosInt | None = _key(
        "how many sessions of a run may be on it at once: on all its models together, or on each where the rate limit counts for the "
        "model (unset: no limit)", label="Most sessions at once")


class Runtime(_S):
    runners: dict[str, Runner] = _key("status, versions, sign-in and model tests are on the System page", ...)
    providers: dict[str, Provider] | None = _key("a provider is the part of a binding's model before its first /", of="provider")

    @field_validator("providers")
    @classmethod
    def _providers_not_models(cls, providers: dict[str, Provider] | None) -> dict[str, Provider] | None:
        if models := sorted(name for name in providers or {} if "/" in name):
            raise ValueError(f"{', '.join(models)}: a provider is named by the part of a model before its first `/`")
        return providers


# ---------------------------------------------------------------- bindings and roles

class Price(_S):
    """US dollars per million tokens."""
    input: NonNegFloat | None = _key(label="Input price")
    output: NonNegFloat | None = _key(label="Output price")
    cached_input: NonNegFloat | None = _key(label="Cached input price")
    cache_write: NonNegFloat | None = _key("tokens written to the provider's cache (unset: billed as input)", label="Cache write price")


class Binding(_S):
    model: Annotated[str, Field(min_length=1)] = _key("its provider, then the model's id as pi lists it", ..., of="provider", then="/")
    runner: str = _key("the runner that runs it", ..., of="runner")
    thinking: str | None = _key("pi's level (pi clamps it to what the model supports)", choices=THINKING, label="Thinking level")
    family: str | None = _key("the model family a review excludes and a refusal passes over", of="family", free=True,
                              label="Model family")
    price: Price | None = _key("US dollars per million tokens")
    billing: Literal["subscription", "api"] | None = _key("how its calls are paid")


# the titles of a role's chain, here and in an engagement's settings
RUNS_ON, FALLBACKS = "Runs on", "Fallbacks"


class ClassChain(_S):
    """A role's chain for the picks of one stage class: each key set replaces the role's."""
    binding: str | None = _key("the binding the role runs on in this class (unset: the role's)", of="binding", label=RUNS_ON)
    fallback: list[str] | None = _key("tried after it, in order (unset: the role's)", of="binding", ordered=True, label=FALLBACKS)


class Role(_S):
    """harness.yaml's `roles.<role>`."""
    binding: str = _key("the binding the role runs on", ..., of="binding", label=RUNS_ON)
    fallback: list[str] | None = _key("bindings tried after it, in order", of="binding", ordered=True, label=FALLBACKS)
    stuck_escalation: str | list[str] | None = _key("what a stuck target's next session tries first", of="binding", ordered=True,
                                                    label="When a target is stuck")
    max_tool_calls: NonNegInt | None = _key(
        f"tool calls a session may make (unset: no limit, but {PLANNER['max_tool_calls']} a turn for the planner)",
        label="Tool call limit")
    context_retire_tokens: NonNegInt | None = _key(
        "a session retires at this context size; it only lowers the default, 40% of the model's window and less for a small one",
        label="Context size limit")
    # the eviction of old tool results (runtime/context_budget.py): either of the two at 0 turns it off
    context_keep_results: NonNegInt | None = _key(
        "the last tool results a session keeps whole; older ones that can be read again shrink to a line (0: off)",
        label="Tool results kept whole")
    context_evict_every: NonNegInt | None = _key("how often the older results are shrunk (0: off)", label="Model calls between shrinks")
    turn_timeout_seconds: PosFloat | None = _key("a turn whose session sends nothing for this long is stopped",
                                                 label="Silent turn stopped after")
    max_drafts_per_session: NonNegInt | None = _key("the reviewer's: drafts one session of a target's review holds",
                                                    label="Drafts in one review session")
    extend_calls: PosInt | None = _key(
        "at its limit, a session that progressed in its last 20 calls gets this many more, up to twice the limit (unset: never)",
        label="Tool calls added at the limit")
    needs: list[str] | None = _key("a binding known to lack one is skipped", choices=NEEDS, label="What its model must read")
    # never engagement.yaml's
    by_class: dict[str, ClassChain] | None = _key("models of its own for one class of stage", choices=STAGE_CLASSES,
                                                  label="Models by class of stage")


_ROLE_FIELDS: dict[str, Any] = {r: (Role | None, _key(label=r)) for r in roles("chain")}       # named as everywhere else
Roles = create_model("Roles", __base__=_S, **_ROLE_FIELDS)


# ---------------------------------------------------------------- coordinator

class Objective(_S):
    objective: str | None = _key("what the first stage works; {item} stands for the target", long=True)
    stop: str | None = _key("when that stage is done", long=True, label="Done when")
    skill: str | None = _key("the skill its first message carries", of="skill")
    refs: list[str] | None = _key("the pages of that skill it carries too", of="reference", label="Pages of the skill")
    objective_after_scout: str | None = _key("the objective once a scout mapped the target", long=True, label="Objective after a scout")
    stop_after_scout: str | None = _key("when that one is done", long=True, label="Done when, after a scout")
    objective_inventory: Annotated[list[str], Field(min_length=1)] | None = _key(
        "the objective of each stage of an inventory, in order", label="Inventory stages")
    stop_inventory: Annotated[list[str], Field(min_length=1)] | None = _key(
        "when each of them is done, in the same order", label="Inventory stages done when")

    @model_validator(mode="after")
    def _stages(self) -> Objective:
        if len(self.objective_inventory or ()) != len(self.stop_inventory or ()):
            raise ValueError("objective_inventory and stop_inventory name the same stages: one entry each per stage")
        return self


PortPool = Annotated[list[Port], Field(min_length=1)]


class ListenerPorts(_S):
    """Callback-listener port pools by purpose."""
    http: PortPool | None = _key(label="HTTP callbacks")
    shell: PortPool | None = _key(label="Reverse shells")
    c2: PortPool | None = _key(label="Command and control")


_COORDINATOR_SCALARS: dict[str, Any] = {
    k: (key.annotation | None, _key(key.help, label=key.label, choices=key.choices)) for k, key in COORDINATOR_KEYS.items()}
Coordinator = create_model(
    "Coordinator", __base__=_S, **_COORDINATOR_SCALARS,
    default_objectives=(dict[str, Objective] | None, _key("what a target's first session works on, by what the target is", choices=UNITS,
                                                          label="First stage of a target")),
    listener_ports=(ListenerPorts | None, _key("the ports a listener is given, by what calls back", label="Listener ports")))


def budget_fields(knobs: Mapping[str, Knob] = BUDGETS) -> dict[str, Any]:
    """`knobs` as optional model fields, through which harness.yaml, engagement.yaml and the ledger's `setting.set`
    validate them alike."""
    return {k: (Optional[Annotated[kn.kind, Field(ge=kn.min)]], _key(kn.help, label=kn.label)) for k, kn in knobs.items()}  # noqa: UP045 - a runtime type expression


Budgets = create_model("Budgets", __base__=_S, **budget_fields())


class Exec(_S):
    soft_limit_seconds: PosFloat = _key("past this, a command in the foreground goes on as a job", ..., label="Command becomes a job after")


# ---------------------------------------------------------------- pods and web

TOOLING = "Sets of tooling hosts"


class EgressProfile(_S):
    extras: list[str] | None = _key("what it adds to the hosts a command may reach", of="egress-extra", label=TOOLING)


class Pods(_S):
    """The wrapper binary and the default pod image are host-specific and stand in no harness.yaml
    (`magi.config.exegol`)."""
    wrapper_default_args: list[str] | None = _key("arguments of every pod's creation (allowlisted flags only), one a line",
                                                  label="Wrapper arguments of every pod")
    wrapper_timeout_seconds: PosFloat | None = _key("how long a pod's creation may take", label="Time to create a pod")
    ready_timeout_seconds: PosFloat | None = _key("how long a new pod has to become ready", label="Time for a pod to be ready")
    incidental_hosts: list[str] | None = _key("never targets: callback services", label="Hosts any command may name")
    # every other role is refused these unless the scope declares them, the code-hosting names apart
    advisory_hosts: HostNames | None = _key("what its commands reach besides scope; never targets", label="Hosts a CVE helper reaches")
    advisory_read_hosts: HostNames | None = _key("where it reads advisories, and no other role reaches undeclared",
                                                      label="Advisory sites a CVE helper reads")
    egress_extras: dict[str, list[str]] | None = _key("one host a line; an egress profile names those it adds", label=TOOLING)
    egress_profiles: dict[str, EgressProfile] | None = _key("an owner's file names its profile")

    @field_validator("wrapper_default_args")
    @classmethod
    def _host_safe(cls, args: list[str] | None) -> list[str] | None:
        """These reach every pod's creation, so they pass the wrapper-flag allowlist here as they do there."""
        if args and (bad := default_args_refused(args)):
            raise ValueError(f"not allowed: {bad}")
        return args


class Web(_S):
    theme: str | None = _key("the colours of a browser that picked none", of="theme")


class HarnessConfig(_S):
    version: Literal[1] | None = None
    runtime: Runtime
    bindings: dict[str, Binding] = _key("a model pi does not ship needs an entry in docker/runner-pi/models.json, which the image "
                                        "holds: rebuild runner-pi after adding one", ...)
    roles: Roles = _key("a role runs on its binding, and the bindings of its fallback chain are tried after it, in order", ...)  # type: ignore[valid-type]
    coordinator: Coordinator | None = None  # type: ignore[valid-type]
    budgets: Budgets | None = None  # type: ignore[valid-type]
    exec: Exec = _key("", ..., label="Commands")
    pods: Pods
    web: Web | None = None


# ---------------------------------------------------------------- errors

def _problems(e: ValidationError) -> list[str]:
    out: list[str] = []
    for err in e.errors():
        loc = tuple(err["loc"])
        path = ".".join(str(p) for p in loc) or "(top level)"
        if err["type"] == "extra_forbidden":
            out.append(f"{path}: {UNREAD}")
        elif err["type"] == "missing":
            out.append(f"{path}: required key missing")
        else:
            msg = str(err["msg"]).removeprefix("Value error, ")
            got = err.get("input")
            shown = "" if isinstance(got, dict | list) or err["type"] == "value_error" else f" (got {got!r})"
            out.append(f"{path}: {msg}{shown}")
    return out


def _repeated(names: list[str]) -> list[str]:
    return sorted({n for n in names if names.count(n) > 1})


def role_problems(role: str, r: dict, bindings: dict) -> list[str]:
    """What is wrong with one role's chains. A binding may stand once in a chain, its fallbacks and its escalation
    counted together."""
    out: list[str] = []
    where = f"roles.{role}"
    fallback = list(r.get("fallback") or [])
    raw = r.get("stuck_escalation")
    esc = [raw] if isinstance(raw, str) and raw else list(raw) if isinstance(raw, list) else []
    if r["binding"] not in bindings:
        out.append(f"{where}.binding: unknown binding {r['binding']!r}")
    out += [f"{where}.fallback: unknown binding {fb!r}" for fb in fallback if fb not in bindings]
    out += [f"{where}.stuck_escalation: unknown binding {name!r}" for name in esc if name not in bindings]
    if len(set(esc)) != len(esc):
        out.append(f"{where}.stuck_escalation: a binding repeated in the escalation chain")
    if r["binding"] in fallback:
        out.append(f"{where}.fallback: primary binding {r['binding']!r} repeated in its fallback chain")
    if dup := _repeated(fallback):
        out.append(f"{where}.fallback: {', '.join(dup)} repeated in its fallback chain")
    if both := sorted(set(esc) & {r["binding"], *fallback}):
        out.append(f"{where}.stuck_escalation: {', '.join(both)} already in its binding or fallback chain")
    for cls, e in (r.get("by_class") or {}).items():
        at = f"{where}.by_class.{cls}"
        if cls not in STAGE_CLASSES:
            out.append(f"{at}: unknown stage class (classes: {', '.join(STAGE_CLASSES)})")
            continue
        if e.get("binding") is not None and e["binding"] not in bindings:
            out.append(f"{at}.binding: unknown binding {e['binding']!r}")
        out += [f"{at}.fallback: unknown binding {fb!r}" for fb in e.get("fallback") or [] if fb not in bindings]
        chain = [e.get("binding") or r["binding"], *(fallback if e.get("fallback") is None else e["fallback"]), *esc]
        if dup := _repeated(chain):
            out.append(f"{at}: {', '.join(dup)} named more than once in its chain (binding, fallback, stuck_escalation)")
    out += [f"{where}.needs: unknown capability {n!r} (a role can need: {', '.join(NEEDS)})" for n in r.get("needs") or []
            if n not in NEEDS]
    return out


ADD_BINDING = ("add one on the web's Settings page (Bindings, then Roles), or with `magi config set-binding NAME "
               "--runner pi --model PROVIDER/MODEL` and `magi config set-role ROLE --binding NAME`, or from the "
               "commented examples in harness.yaml; then run `magi runtime conform`")


def unbound(cfg: dict, roles: tuple[str, ...] = roles("chain")) -> list[str]:
    """The roles of `roles` that name no binding in `cfg`. An entry with no `binding` is possible: an engagement can set
    the fallbacks of a role harness.yaml lacks."""
    have = cfg.get("roles") or {}
    return [r for r in roles if not (have.get(r) or {}).get("binding")]


def planner_session(cfg: Mapping[str, Any]) -> str:
    """`coordinator.planner_session` as set, else `direct` where the planner's role names a binding and `off`
    elsewhere."""
    own = (cfg.get("coordinator") or {}).get("planner_session")
    if own is not None:
        return "off" if own is False else str(own)
    return "off" if not cfg.get("bindings") or unbound(dict(cfg), ("planner",)) else "direct"


def directs(cfg: Mapping[str, Any], name: str) -> bool:
    """Whether directive `name` of the planner's session takes effect rather than being journaled alone."""
    return planner_session(cfg) == "direct" and name in coordinator(cfg, "planner_directs")


def no_binding(cfg: dict, roles: tuple[str, ...] = ()) -> str | None:
    """Why `cfg` runs no session of `roles` for want of a binding, with how to add one; None when nothing is missing."""
    if not cfg.get("bindings"):
        return f"no binding is configured: {ADD_BINDING}"
    if missing := unbound(cfg, roles):
        return f"no binding is configured for role{'s' if len(missing) > 1 else ''} {', '.join(missing)}: {ADD_BINDING}"
    return None


def _cross_problems(cfg: dict) -> list[str]:
    """The broken references between sections of a config that is structurally valid."""
    out: list[str] = []
    bindings = cfg["bindings"]
    runners = cfg["runtime"]["runners"]
    for name, b in bindings.items():
        if b["runner"] not in runners:
            out.append(f"bindings.{name}.runner: {b['runner']!r} is not in runtime.runners")
    for role, r in (cfg["roles"] or {}).items():
        if r is not None:
            out += role_problems(role, r, bindings)
    return out


# ---------------------------------------------------------------- entry points

def problems(cfg: Any) -> list[str]:
    """Every schema and cross-reference problem of a parsed harness.yaml; empty = valid."""
    if not isinstance(cfg, dict):
        return [f"(top level): must be a mapping, got {type(cfg).__name__}"]
    try:
        HarnessConfig.model_validate(cfg)
    except ValidationError as e:
        return _problems(e)
    return _cross_problems(cfg)


def validate_harness(cfg: Any, source: str = "harness.yaml") -> HarnessConfig:
    found = problems(cfg)
    if found:
        raise HarnessConfigError(found, source)
    return HarnessConfig.model_validate(cfg)


def parse_harness(text: str, source: str = "harness.yaml") -> dict:
    """The plain dict of valid harness.yaml text. A coordinator key's bare `off`, YAML's false, is written back as the
    word, so every reader compares one spelling."""
    try:
        cfg = yamlio.load(text)
    except yaml.YAMLError as e:
        raise HarnessConfigError([f"YAML does not parse: {str(e).splitlines()[0]}"], source) from None
    model = validate_harness(cfg, source)
    section = cfg.get("coordinator")
    for key in COORDINATOR_KEYS if isinstance(section, dict) else ():
        if section.get(key) is False and getattr(model.coordinator, key, None) == "off":
            section[key] = "off"
    return cfg


def load_harness(path: Path) -> dict:
    """Read, parse and validate a harness.yaml. OSError for a file that cannot be read, HarnessConfigError for any other
    fault, text that is not UTF-8 included."""
    try:
        text = Path(path).read_text(encoding="utf-8")
    except UnicodeDecodeError as e:
        raise HarnessConfigError([f"not UTF-8 text: {e.reason} at byte {e.start}"], str(path)) from None
    return parse_harness(text, str(path))


class HarnessFile:
    """The live configuration at `path`, read again when its mtime moves. A file that does not validate leaves the last
    good config in force, and `error` says why until a good file replaces it."""

    def __init__(self, path: Path):
        self.path = Path(path)
        self.error: str | None = None
        self._cfg: dict | None = None
        self._read: tuple[Path, int] | None = None      # the file read last and its mtime

    def current(self) -> dict:
        self.reload_if_changed()
        if self._cfg is None:
            raise HarnessConfigError([self.error or "never loaded"], str(self.path))
        return self._cfg

    def reload_if_changed(self) -> bool:
        """Whether a new good config was loaded. A rejected file is not read again until its mtime moves."""
        source = harness_source(self.path)
        try:
            m = source.stat().st_mtime_ns
        except OSError as e:
            self.error = f"cannot read {source}: {e.strerror or e}"
            return False
        if (source, m) == self._read:
            return False
        self._read = (source, m)
        try:
            cfg = load_harness(source)
        except HarnessConfigError as e:
            self.error = "; ".join(e.problems)
            return False
        except OSError as e:
            self.error = f"cannot read {source}: {e.strerror or e}"
            return False
        self._cfg, self.error = cfg, None
        return True
