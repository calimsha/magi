"""The one table of the defaults of harness.yaml's optional keys. Every reader of such a key takes its default from here
(`pick`, `coordinator`), and the Settings pages show the same tables, so the default shown is the default in force.

The control knobs (`BUDGETS`) and the coordinator's scalar keys (`COORDINATOR_KEYS`) are catalogues: an entry states a
key's type and default once, and the models, tables and schemas that carry the key derive from it."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Annotated, Any, Literal

from pydantic import BeforeValidator, Field

KeyPath = tuple[str, ...]          # a key's path in harness.yaml, e.g. ("roles", "handler", "binding")

# the bounds a numeric key validates against
NonNegInt = Annotated[int, Field(ge=0)]
PosInt = Annotated[int, Field(ge=1)]
NonNegFloat = Annotated[float, Field(ge=0)]
PosFloat = Annotated[float, Field(gt=0)]
# `off` as a key's value: YAML reads the bare word as the boolean false, which must validate as the same setting
YAML_OFF = BeforeValidator(lambda v: "off" if v is False else v)
Off = Annotated[Literal["off"], YAML_OFF]
# the directives of the planner's session (`coordinator/directives.py`), which `coordinator.planner_directs` may name
PlannerDirective = Literal["queue", "stage", "open_surface", "lead", "rule", "rank", "condition",
                           "meets", "steer", "interrupt", "retire", "wrap_up", "ask", "promote",
                           "goal", "goal_met", "goal_records", "order"]


@dataclass(frozen=True)
class Knob:
    """A control knob. A replay folds from `start`, so a default changed since `state.db.SCHEMA_FLOOR` last rose keeps
    the old one in `started`; each ledger reaches the new one at its next run, by a `setting.set`."""
    kind: type[int | float]
    min: int
    default: int | float
    help: str
    started: int | float | None = None
    label: str = ""

    @property
    def start(self) -> int | float:
        return self.default if self.started is None else self.started


@dataclass(frozen=True)
class Key:
    """A harness.yaml key with a built-in value. `annotation` is the pydantic type it validates as, and `choices` the
    names a mapping's keys take."""
    annotation: Any
    default: Any
    label: str
    help: str
    choices: tuple[str, ...] = ()


# The control knobs: the `budgets:` of harness.yaml and of engagement.yaml validate against them, and the ledger's
# control row (`state.knobs.KNOBS`) holds the values in force.
BUDGETS: dict[str, Knob] = {
    "max_concurrent_handlers": Knob(int, 1, 8, "handlers in flight at once, on disjoint targets, and the harness's pipeline runs at once over all rows", started=4,
                                    label="Handlers at once"),
    "max_cost_usd": Knob(float, 0, 0.0, "what may be spent before you are asked (0: no ceiling)", label="Cost ceiling"),
    "max_handlers_per_host": Knob(int, 1, 6, "live handlers on one host's rows at once, its own and its leads' (within "
                                             "max_concurrent_handlers, which alone bounds a repository's audit "
                                             "surfaces: a repository is no host)", started=2, label="Handlers at once on one host"),
    "target_budget": Knob(int, 1, 120, "coverage rows the planner's promotions make targets in one run (a cluster is one)",
                          started=60, label="Promotions in one run"),
}

# The coordinator's scalar keys, in the order of the Settings page.
COORDINATOR_KEYS: dict[str, Key] = {
    "planner_session": Key(Off | Literal["shadow", "direct"] | None, None, "Planner session", (
        "whether the planner has a session of its own (unset: it directs where its role names a binding, and is off "
        "elsewhere)")),
    # a directive that is not named is journaled and applied to nothing
    "planner_directs": Key(list[PlannerDirective],
                           ["queue", "lead", "condition", "meets", "steer", "ask", "stage", "wrap_up", "interrupt",
                            "rule", "rank", "order", "goal", "goal_met", "goal_records"],
                           "What the planner may direct",
                           "what takes effect of what a directing planner says; the rest is only journaled"),
    "wrapup_timeout_seconds": Key(PosFloat, 300, "Time to wrap up", (
        "how long a session has for the turn that hands its work back")),
    "magi_idle_cancel_seconds": Key(NonNegFloat, 300, "Turn without a tool call ended after", (
        "a turn that calls no tool for this long is ended: one turn to hand back, then the session retires (0: never)")),
    # it must exceed the longest a working pipeline writes nothing: a detection that finds nothing writes nothing for its
    # whole run, which can take 90 minutes (ADR-0036)
    "pipeline_quiet_seconds": Key(NonNegFloat, 10800, "Silent pipeline job ended after", (
        "a pipeline's job that writes nothing for this long is ended and its run recorded ended (0: never)")),
    # a detection over 81 endpoints at 20 requests a second takes over 8 hours
    "pipeline_wall_seconds": Key(NonNegFloat, 43200, "Any pipeline job ended after", (
        "a pipeline's job is ended this long after it started, however much it still writes (0: never)")),
    # past it the worker is retried once on another binding, else recorded UNREVIEWED
    "inline_wall_seconds": Key(dict[str, NonNegFloat], {"reporter": 1800, "reviewer": 900}, "Time limit of a report or a review", (
        "how long a session of the role may run before it is cancelled and tried once more on another binding (0: no "
        "limit; a role left empty keeps its default)"), ("reporter", "reviewer")),
    "reviewer_exclude_author_family": Key(bool, True, "Review by another model family", (
        "a review runs on no model of the family that wrote what it reviews")),
}
COORDINATOR: dict[str, Any] = {k: key.default for k, key in COORDINATOR_KEYS.items()}
# callback-listener pools by purpose: none of the classic listener ports IDS/IPS rules flag (magi.state.listeners)
LISTENER_PORTS: dict[str, list[int]] = {"http": [8000, 8080, 8443, 8888], "shell": [443, 8443, 9443, 2087],
                                        "c2": [443, 8443, 2083]}
# A host row's default objective where neither harness.yaml nor the kind of work (`WorkProfile.first_stage`) names one;
# `*_after_scout` holds once a scout mapped the row. Its `skill` and `refs` follow the pages of the row's services.
HOST_OBJECTIVE: dict[str, Any] = {
    "objective": ("Read what the runs recorded for {item}, settle the recon steps they left open, map by hand what no run "
                  "covered, record what stands out."),
    "stop": "surface mapped and recorded, or nothing reachable",
    "skill": "web-recon", "refs": ["discovery-fingerprinting"],
    "objective_after_scout": ("Go through {item} (its map and tables) as each account, record a lead for each thing worth "
                              "its own session, prove none, then settle open recon steps."),
    "stop_after_scout": "each signal recorded as a lead, the recon steps settled",
}
# The inventory stages of a wildcard or a CIDR row under `admission: inventory`, in order. Every stage opens `skill` and
# `refs`; `{item}` is the row.
INVENTORY_OBJECTIVE: dict[str, Any] = {
    "skill": "external-methodology", "refs": ["asm-inventory"],
    "objective_inventory": [
        ("Inventory of {item}, stage 1 of 3, passive sources (skill_ref('external-methodology', 'asm-inventory'), "
         "stage 1): the harness ran the discovery the row's steps name before this stage and recorded what it found; "
         "collect the names and addresses other public sources hold for {item} without contacting it, and record "
         "each with record_inventory, its sources set. No probe and no lookup against the client's own servers."),
        ("Inventory of {item}, stage 2 of 3, resolve and class (skill_ref('external-methodology', 'asm-inventory'), "
         "stage 2): resolve the recorded assets, and record for each what it resolves to, its provider, the "
         "organisation that announces its address, its ownership class and the evidence for it with "
         "record_inventory. No port is probed."),
        ("Inventory of {item}, stage 3 of 3, bounded census (skill_ref('external-methodology', 'asm-inventory'), "
         "stage 3): probe the recorded assets a scope entry covers at the engagement's rate, and record for each "
         "whether it is live, the service classes seen and its bucket against the asset register with "
         "record_inventory, and the ports no run recorded with record_map. The harness ran the pipelines the row's steps "
         "name before this stage and ingested what they left; a step's line says when its run left no result or still "
         "goes, and you wait for none. Read no "
         "host: scouts read them in parts once this stage and the runs are over. No exploitation: the row ends as "
         "an inventory.")],
    "stop_inventory": [
        "every asset the passive sources hold is recorded with its source, or they hold none",
        "every recorded asset has its ownership class with the evidence for it",
        "every recorded asset a scope entry covers is recorded live or not, with its services and its bucket"],
}
# The row of the hosts scope.in names has no stage before its hosts are read: scope.in made its inventory.
NAMED_OBJECTIVE: dict[str, Any] = {
    "skill": "external-methodology", "refs": ["asm-inventory"], "objective_inventory": [], "stop_inventory": []}
# What the scout of a part of a list or a range is given beside its hosts
READING: dict[str, Any] = {
    "skill": "external-methodology", "refs": ["reading-the-scans"],
    "objective": (
        "Read a part of {item}: the {n} host(s) listed below, which no other session reads. The harness ran its pipelines "
        "and ingested what they left; each step's line says how its run stands and where its files are, and you wait for "
        "none that still goes. Read what they kept of each host: what is odd, which hosts belong together, what a step with no "
        "result leaves open. Leave each host its reading with record_inventory (`read`), as you go: one line, what you read "
        "and what stands out, or that nothing does; `as <host>` for one alike to a host you read. A host left without one is "
        "read again by another session. Record a signal with record_lead, which names its host, and what the runs left out "
        "with record_map, several hosts a call. Start no run and sweep nothing. What you may ask of a host is a single "
        "address its stored replies or scripts name, and the same request in another form to compare the two answers."),
    "stop": "each host of the part has its reading",
}
ROLE: dict[str, Any] = {# a turn with no event of its session's (text, thought, tool call or result, usage) for this long is cut
                        "turn_timeout_seconds": 1800,
                        # the eviction of a session's old tool results (runtime/context_budget.py): the results kept
                        # whole and the model calls between two moves of its boundary; either one at 0 turns it off
                        "context_keep_results": 0, "context_evict_every": 0,
                        # read for the reviewer only: the drafts one session of a row's review holds (0 is the default)
                        "max_drafts_per_session": 5}
# the planner's, whose one session is taken up again for each turn: `max_tool_calls` counts a turn's
PLANNER: dict[str, Any] = {**ROLE, "max_tool_calls": 24, "context_keep_results": 10, "context_evict_every": 20}
BINDING: dict[str, Any] = {"billing": "api"}
# whose allowance a provider's rate limit spends, `account` (all its models share one) or `model` (each has its own), and
# how many of a run's sessions may spend one at once (None: no limit)
PROVIDER: dict[str, Any] = {"rate_limit": "account", "max_sessions": None}
PODS: dict[str, Any] = {"wrapper_timeout_seconds": 900, "ready_timeout_seconds": 600,
                        # the exact hosts a cve helper's commands reach besides scope
                        "advisory_hosts": ["nvd.nist.gov", "services.nvd.nist.gov", "www.cisa.gov", "cve.org",
                                           "www.cve.org", "github.com", "api.github.com", "raw.githubusercontent.com",
                                           "objects.githubusercontent.com", "codeload.github.com", "www.exploit-db.com",
                                           "gitlab.com", "api.osv.dev", "osv.dev"],
                        # the exact vendor advisory hosts only a cve helper's advisory_fetch reads: no command, never scope
                        "advisory_read_hosts": ["api.msrc.microsoft.com", "msrc.microsoft.com", "access.redhat.com",
                                                "security.access.redhat.com", "cveawg.mitre.org",
                                                "filestore.fortinet.com", "security.paloaltonetworks.com",
                                                "support.citrix.com", "psirtapi.global.sonicwall.com",
                                                "sec.cloudapps.cisco.com", "cert-portal.siemens.com", "www.se.com"]}
# The code-hosting names among `pods.advisory_hosts`: every role but the cve helper keeps the normal scope policy for
# them, where the other advisory names are refused it (`vendor_hosts`).
CODE_HOSTING_HOSTS: frozenset[str] = frozenset({"github.com", "api.github.com", "raw.githubusercontent.com",
                                                "objects.githubusercontent.com", "codeload.github.com", "gitlab.com"})
WEB: dict[str, Any] = {"theme": "auto"}   # the UI theme until a browser picks one: the system's light or dark
# a work file's `finding_sections` when its yaml names none: the headings every finding draft fills
FINDING_SECTIONS: list[str] = ["Summary", "Where", "Impact", "Evidence"]
# the turns a worker session runs before it ends at its turn count (`Limiter.TURN_CAP`)
WORKER_MAX_TURNS = 40
SESSION_SEND_MAX_WAIT_S = 30       # a `session_send` that asks for a longer `wait` is cut to it

# where each table applies in harness.yaml, `*` for any entry name (`matched`)
TABLES: dict[KeyPath, dict[str, Any]] = {
    ("coordinator",): COORDINATOR, ("coordinator", "listener_ports"): LISTENER_PORTS,
    ("coordinator", "default_objectives", "domain"): INVENTORY_OBJECTIVE,
    ("coordinator", "default_objectives", "cidr"): INVENTORY_OBJECTIVE,
    ("coordinator", "default_objectives", "hosts"): NAMED_OBJECTIVE,
    ("roles", "planner"): PLANNER, ("roles", "*"): ROLE, ("bindings", "*"): BINDING,
    ("runtime", "providers", "*"): PROVIDER, ("pods",): PODS, ("web",): WEB,
}


def matched[T](table: Mapping[KeyPath, T], path: KeyPath) -> T | None:
    """What `table` holds for `path`: the entry that names it exactly, before one whose `*` stands for a name; None for
    neither."""
    if path in table:
        return table[path]
    return next((v for pat, v in table.items()
                 if len(pat) == len(path) and all(p in ("*", x) for p, x in zip(pat, path, strict=True))), None)


def pick(node: Mapping[str, Any] | None, table: Mapping[str, Any], key: str) -> Any:
    """`node[key]` of a harness.yaml mapping, or the table's default while it is unset or null."""
    v = node.get(key) if isinstance(node, Mapping) else None
    return table[key] if v is None else v


def value_at(doc: Any, path: KeyPath) -> Any:
    """The value at `path` in `doc`; None when a step is no mapping or the key is missing."""
    for k in path:
        doc = doc.get(k) if isinstance(doc, Mapping) else None
    return doc


def vendor_hosts(pods: Mapping[str, Any] | None) -> frozenset[str]:
    """The exact vendor advisory names, lower-cased, that no role but an advisory one (`schema.RoleFacts`) reaches unless
    the scope declares them."""
    names = [*pick(pods, PODS, "advisory_read_hosts"),
             *(h for h in pick(pods, PODS, "advisory_hosts") if str(h).strip().lower() not in CODE_HOSTING_HOSTS)]
    return frozenset(h for h in (str(x).strip().lower() for x in names) if h)


def coordinator(cfg: Mapping[str, Any], key: str) -> Any:
    return pick(cfg.get("coordinator"), COORDINATOR, key)


def inventory_objective(cfg: Mapping[str, Any], kind: str) -> dict[str, Any]:
    """The inventory stages of a container row of scope kind `kind`: `domain` is a wildcard row, `cidr` a CIDR row and
    `hosts` the row of the hosts scope.in names."""
    path = ("coordinator", "default_objectives", kind)
    own, table = value_at(cfg, path), TABLES[path]
    return {k: pick(own, table, k) for k in table}


def limit(cfg: Mapping[str, Any], role: str | None, key: str) -> Any:
    """A limit of `role`'s sessions, or its default; None when neither sets it."""
    v = ((cfg.get("roles") or {}).get(role or "") or {}).get(key)
    return (matched(TABLES, ("roles", role or "")) or {}).get(key) if v is None else v


CHAIN_KEYS = frozenset({"binding", "fallback", "stuck_escalation", "needs", "by_class"})   # a role's keys that are no limit


def with_limits_of(cfg: dict, role: str, of: str | None) -> dict:
    """`cfg` with the limit keys `roles.<of>` sets standing over `roles.<role>`'s: a deliverable review, say, is a
    reviewer session under the limits of `roles.deliverable`."""
    own = {k: v for k, v in ((cfg.get("roles") or {}).get(of or "") or {}).items() if k not in CHAIN_KEYS}
    if not own:
        return cfg
    return {**cfg, "roles": {**cfg["roles"], role: {**(cfg["roles"].get(role) or {}), **own}}}


def table() -> dict[KeyPath, Any]:
    out = {base + (k,): v for base, t in TABLES.items() for k, v in t.items()}
    out.update({("budgets", k): kn.default for k, kn in BUDGETS.items()})
    return out
