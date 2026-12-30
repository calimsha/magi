"""The coordinator's pure decisions over the configuration and the ledger: what the policy does with a gate, which
binding a session runs on, what a row's first stage is asked to do, and when a row is stuck or owes a consolidation.
Nothing here reads a file or writes a record."""
from __future__ import annotations

import math
from collections.abc import Iterable, Mapping
from collections.abc import Set as AbstractSet
from dataclasses import dataclass
from typing import Literal

from magi.config import defaults as D
from magi.config import schema
from magi.config.schema import unbound
from magi.engagement.models import Engagement
from magi.engagement.profile import (
    FirstStage,
    OwnerProfile,
    WorkProfile,
    gate_policy_in_force,
    installs_in_force,
    unanswered_in_force,
)
from magi.exec.scope import auto_scopable
from magi.runtime import health
from magi.runtime.prompt import SCOUT_REPOSITORY, handback_ask
from magi.skills.service import skill_family
from magi.state import attempts as AT
from magi.state import dead_ends as DE
from magi.state import environment as EN
from magi.state import facets as FC
from magi.state import gate_ask as GA
from magi.state import gate_table as TB
from magi.state import gates as GT
from magi.state import lifecycle as LC
from magi.state import reach as R
from magi.state import rules as RU
from magi.state.attempts import effective_cap
from magi.state.findings import PATH_FACT, accepted, findings, instances_and_entries, on_path, repo_findings
from magi.state.holds import RoeHold, stamp
from magi.state.instances import Instances
from magi.state.models import HOST_GATES, GateKind
from magi.state.modes import MODES, Contact, GatePolicy, strictest
from magi.state.tracks import REPOSITORY, coverage_row, host_of, is_repo, row_kind, track_rows

from . import gate_kinds as GK


def open_gate_policy(owner: OwnerProfile, contact: Contact, eng: Engagement, gate: Mapping, *,
                     cost_ceiling: float = 0.0, promotion_held: bool = False, st: dict | None = None,
                     barred: bool = False, withdrawn: bool = False) -> GatePolicy:
    """What the gate policy does with one open gate; its rules are told in docs/architecture/gates.md ("Gate policy"). A
    gate that falls under several kinds is ruled on each, and the strictest ruling holds."""
    # `cost_ceiling`: 0 while the spend holds the run. `barred`: an operator's denial stands on what the gate names.
    # `withdrawn`: he took back the allow of its host. `st` None: a gate on no ledger, judged without its path.
    if GA.refused(eng.roe.refusals, gate):
        return "deny"
    if TB.of(gate).decides == "operator":
        return "block"
    if installs_in_force(eng, owner) == "auto" and GK.TOOL.of(gate):
        return "auto_log"
    if (MODES[eng.mode].approves_gates and math.isfinite(cost_ceiling) and cost_ceiling > 0
            and GK.CEILING.of(gate)):
        return "auto_log"
    if barred:
        return "block"
    return strictest(_ruling(owner, contact, eng, gate, kind, promotion_held, withdrawn, st)
                     for kind in GA.kinds(gate))


def _ruling(owner: OwnerProfile, contact: Contact, eng: Engagement, gate: Mapping, kind: GateKind,
            promotion_held: bool, withdrawn: bool, st: dict | None) -> GatePolicy:
    pol = gate_policy_in_force(eng, owner, contact, kind)
    if pol == "auto_log" and (withdrawn or kind in HOST_GATES and _outside(eng, gate, kind)):
        return "deny" if MODES[eng.mode].unattended else "block"
    if pol == "auto_log" and promotion_held and GK.PROMOTE.of(gate):
        return "block"
    # a denial for want of an answer becomes a wait; a kind the owner denies stays denied
    if pol == "deny" and st is not None and _on_path(owner, contact, eng, gate, kind, st):
        return "block"
    return pol


def _outside(eng: Engagement, gate: Mapping, kind: GateKind) -> bool:
    """Whether no policy approves the destination of host gate `gate`: in a self-scoping mode one the target did not
    lead to, in any other mode a `scope` gate's that is not `auto_scopable`."""
    if MODES[eng.mode].self_scoping:
        return GA.TAKEN not in GK.facts(gate)
    return kind == "scope" and not auto_scopable(gate.get("host") or "")


def _on_path(owner: OwnerProfile, contact: Contact, eng: Engagement, gate: Mapping, kind: GateKind, st: dict) -> bool:
    return (unanswered_in_force(eng, owner, contact, kind)
            and on_path(st, gate["handler"], GK.facts(gate).get(PATH_FACT)))


def critical_path(owner: OwnerProfile, contact: Contact, eng: Engagement, gate: Mapping, st: dict) -> bool:
    """Whether open gate `gate` is on a high or critical path (ADR-0039): it would be denied only because nobody
    answers, and its `finding` fact names a lead or a finding of its row that the ledger rates high or critical now."""
    return any(_on_path(owner, contact, eng, gate, kind, st) for kind in GA.kinds(gate))


def author_families(cfg: dict, authors: Iterable[str | None]) -> set[str]:
    """The model families a reviewer must not come from: those of the bindings that wrote what it reviews."""
    if not D.coordinator(cfg, "reviewer_exclude_author_family"):
        return set()
    return {family_of(cfg, b) for b in authors if b}


@dataclass(frozen=True)
class BindingChoice:
    """A pick: the binding chosen from a role's chain. It is `cooling` when a cool-down of its provider, its model or
    its runner covers it, and else `full` when it runs the most sessions it may."""
    name: str
    kind: Literal["primary", "fallback", "stuck-escalation"]
    cooling: bool = False
    full: bool = False

    @property
    def reason(self) -> str:
        return self.kind + (" (cooling down)" if self.cooling else " (full)" if self.full else "")


# ---------------------------------------------------------------- stage classes

AUDIT = "audit"        # the class of a repository surface's stages


def second_opinion_chain(cfg: dict, own: str | None = None) -> str:
    """The role whose chain a second opinion walks: `own` when it names a binding, else the confirmer, else the
    reviewer. The session that walks it is a reviewer's in every case."""
    return own if own and not unbound(cfg, (own,)) else "reviewer" if unbound(cfg, ("confirmer",)) else "confirmer"


def stage_class(skill: str | None, wake_reason: str | None, role: str) -> str:
    """The stage class of a pick for `role`: the role's own, else that of the stage. A wake within a stage keeps the
    stage's skill, so a resumed session keeps its class and its binding."""
    if own := schema.ROLES.get(role, schema.NO_ROLE).stage_class:
        return own
    if wake_reason == "revise":             # the session answers the reviewer's verdict on its draft
        return "review"
    if skill and skill_family(skill) == "cve":
        return "cve"
    if skill and (skill.endswith("-recon") or skill == "osint-methodology"):
        return "recon"
    return "exploit"


def row_stage_class(cfg: dict, st: Mapping, si: str, skill: str | None, wake_reason: str | None, role: str) -> str:
    """The stage class of a pick for `role` on a stage of row `si`: `audit` for every stage of a repository surface when
    the role takes its class from the stage and names an `audit` chain, else `stage_class`."""
    if (role not in schema.roles("stage_class") and row_kind(st, si) == REPOSITORY
            and class_chain(cfg, role, AUDIT) is not None):
        return AUDIT
    return stage_class(skill, wake_reason, role)


def class_chain(cfg: dict, role: str, cls: str | None) -> Mapping | None:
    """The `roles.<role>.by_class.<cls>` entry when it applies to the pick; a role with a fixed chain takes none."""
    if cls is None or role in schema.roles("fixed_chain"):
        return None
    return ((cfg["roles"].get(role) or {}).get("by_class") or {}).get(cls)


def class_note(cfg: dict, role: str, cls: str | None) -> str:
    return f"class {cls}" + (", its by_class chain" if class_chain(cfg, role, cls) is not None else "")


def primary(cfg: dict, role: str, cls: str | None = None) -> str | None:
    """The binding `role`'s chain starts with for a pick of class `cls`; None for a role that names no binding."""
    if unbound(cfg, (role,)):
        return None
    return (class_chain(cfg, role, cls) or {}).get("binding") or cfg["roles"][role]["binding"]


def binding_chain(cfg: dict, role: str, cls: str | None = None) -> list[str]:
    """`role`'s chain for a pick of stage class `cls`: its `binding`, then its `fallback` list, each replaced where the
    class's `by_class` entry sets it. Empty for a role that names no binding."""
    if (first := primary(cfg, role, cls)) is None:
        return []
    own = class_chain(cfg, role, cls) or {}
    fallback = own["fallback"] if own.get("fallback") is not None else cfg["roles"][role].get("fallback") or []
    return [first, *fallback]


def escalation(cfg: dict, role: str) -> list[str]:
    """`role`'s stuck-escalation chain, in order."""
    esc = (cfg["roles"].get(role) or {}).get("stuck_escalation")
    return [esc] if isinstance(esc, str) and esc else list(esc) if isinstance(esc, list) else []


# ---------------------------------------------------------------- capabilities

def lacking(cfg: dict, role: str, binding: str, observed: Mapping[str, Mapping[str, object]]) -> list[str]:
    """The capabilities `role` needs that `binding` is known to lack, by its model's data as the runner reported them
    (`observed`, by binding). One that nothing is known of is not among them."""
    needs = (cfg["roles"].get(role) or {}).get("needs") or []
    return [n for n in needs if (observed.get(binding) or {}).get(n) is False]


def conform_skips(cfg: dict, role: str, name: str, unfit: Mapping[str, str], cls: str | None = None) -> bool:
    """Whether a pick for `role` skips binding `name` for its conform result (`unfit`, by binding)."""
    return health.skipped(unfit.get(name), primary=name == primary(cfg, role, cls))


def pick_binding(cfg: dict, role: str, *, exclude_families: AbstractSet[str] = frozenset(), tried: AbstractSet[str] = frozenset(),
                 stuck: bool = False, cooled: AbstractSet[str] = frozenset(), full: AbstractSet[str] = frozenset(),
                 unfit: Mapping[str, str] | None = None, cls: str | None = None,
                 caps: Mapping[str, Mapping[str, object]] | None = None) -> BindingChoice | None:
    """The next usable binding of `role`'s chain for class `cls`, or of its escalation chain first when `stuck`. When
    every candidate of the role's chain is `full` or `cooled`, the first full one is returned, else the first cooled one,
    rather than nothing."""
    def usable(name: str) -> bool:
        return (name not in tried and not conform_skips(cfg, role, name, unfit or {}, cls)
                and cfg["bindings"][name].get("family", name) not in exclude_families
                and not lacking(cfg, role, name, caps or {}))

    if stuck:
        for name in escalation(cfg, role):
            if usable(name) and name not in cooled and name not in full:
                return BindingChoice(name, "stuck-escalation")
    crowded: BindingChoice | None = None
    cooling: BindingChoice | None = None
    first = primary(cfg, role, cls)
    for name in binding_chain(cfg, role, cls):
        if not usable(name):
            continue
        kind = "primary" if name == first else "fallback"
        if name in cooled:
            cooling = cooling or BindingChoice(name, kind, cooling=True)
        elif name in full:
            crowded = crowded or BindingChoice(name, kind, full=True)
        else:
            return BindingChoice(name, kind)
    return crowded or cooling


def pick_order(cfg: dict, role: str, *, stuck: bool = False, cls: str | None = None) -> list[str]:
    """The bindings a pick for `role` of class `cls` considers, in order."""
    return list(dict.fromkeys([*(escalation(cfg, role) if stuck else []), *binding_chain(cfg, role, cls)]))


def conform_exhausted(cfg: dict, role: str, *, tried: AbstractSet[str] = frozenset(),
                      unfit: Mapping[str, str] | None = None, stuck: bool = False, cls: str | None = None) -> str:
    """What the reason for a spent chain adds when conform took bindings out of it, and how to clear them; else ""."""
    skipped = [n for n in pick_order(cfg, role, stuck=stuck, cls=cls)
               if n not in tried and conform_skips(cfg, role, n, unfit or {}, cls)]
    if not skipped:
        return ""
    return (f" — every binding not yet tried failed conform ({', '.join(skipped)}): a passing "
            "`magi runtime conform` run returns it to the chain")


def role_bindings(cfg: dict) -> set[str]:
    """Every binding that a role's chain names, its escalation and `by_class` chains included."""
    out: set[str] = set()
    for role, r in (cfg.get("roles") or {}).items():
        r = r or {}
        out |= {b for b in [r.get("binding"), *(r.get("fallback") or []), *escalation(cfg, role)] if b}
        for own in (r.get("by_class") or {}).values():
            out |= {b for b in [own.get("binding"), *(own.get("fallback") or [])] if b}
    return out


# ---------------------------------------------------------------- the texts of a hold

def roe_pause_text(hold: RoeHold) -> str:
    """The journal entry of a run that the testing window holds."""
    if hold.until is None:
        return (f"paused: {hold.why}; the window does not reopen — widen roe.window in engagement.yaml and start "
                "the run again")
    return f"paused: {hold.why}; it resumes by itself at {stamp(hold.until)}"


def _wrap_up(why: str, resumes: str) -> str:
    return f"{why} Stop active work: {handback_ask('handler')} The stage resumes {resumes}. End your turn."


def roe_wrap_up(why: str) -> str:
    """What a handler in flight reads when the testing window closes on it."""
    return _wrap_up(f"Rules of engagement: {why} — no target may be contacted now.", "when the window opens")


def stop_wrap_up() -> str:
    """What a handler in flight reads once the run's stop is recorded."""
    return _wrap_up("The run is stopping.", "on the next run")


def finish_wrap_up() -> str:
    """What a handler in flight reads once the operator's finish stands."""
    return _wrap_up("The operator has finished the engagement as it stands.",
                    "only if the operator withdraws the finish")


def goals_met_notice() -> str:
    """What a handler in flight reads once the engagement's goals are met. Only settling work follows its stage."""
    return ("The engagement's goals are met: your session is not cut, and no new stage follows yours. Finish the step "
            "in hand without starting another line of work, record what it showed and what you left on the target to "
            "remove, then hand back.")


def family_of(cfg: dict, binding: str) -> str:
    return cfg["bindings"].get(binding, {}).get("family", binding)


def family_bindings(cfg: dict, family: str) -> set[str]:
    return {name for name in cfg["bindings"] if family_of(cfg, name) == family}


def refused_bindings(cfg: dict, state: dict, si: str) -> set[str]:
    """The bindings that row `si` must not be handed to again: those of every family whose model refused a handler's
    work on it, unless the operator released the refusal."""
    models = {g.get("model") for g in state.get("guardrail_blocks") or []
              if g.get("agent") == "handler" and g.get("scope_item") == si and not g.get("released")}
    fams = {family_of(cfg, name) for name, b in cfg["bindings"].items() if b.get("model") in models}
    return {name for fam in fams for name in family_bindings(cfg, fam)}


# the fresh handler sessions a row may start since its last progress before its spawn-budget gate holds it
SPAWN_CAP = 8
# the failures in a row that are retried: a row's session errors and its endings without a plan are counted apart
RETRIES = 1


def retries_spent(failures: int) -> bool:
    return failures > RETRIES


# What the first brief of a host row adds when the pod does not reach it directly, by its reach. How a pivot is built is
# the pivot skill's to say.
_PIVOT_HEAD = {
    R.UNKNOWN: ("Reach: unknown — establish the route first. No TCP connect from the pod has reached {item} yet, and a "
                "route entry is not reach: connect to it from the pod first; if nothing connects, it sits behind "
                "another host."),
    R.UNROUTED: "Reach: unrouted — needs pivot. The pod has no route to {item}: reach it through a host that does.",
    R.VIA: ("Reach: {reach} — the pod reaches {item} only through that tunnel: work through it, or replace it with a "
            "TUN route."),
}
_PIVOT_HOW = ("Before building or using any pivot, load the pivot owner {owner} and follow it: Ligolo-ng first (its "
              "relay runs on the pod, the relay port booked with listener_request(\"{relay}\")), chisel with "
              "proxychains only when the relay cannot run or egress is HTTP-only; a tool goes through a proxy only "
              "the way the owner shows. Record what you establish with record_map on {item}: `reach=direct` once a "
              "TCP connect from the pod succeeds (through a TUN route too), `reach=via <proxy>` when only a proxy "
              "reaches it, and `route=<the pod's route selection>`; or a dead end when no route can be built.")
# What a repository's scout is asked about business object types, which it records as map facts
SCOUT_OBJECTS = ("Name each business object type {item} lets its users create (an invoice, a member, a ticket: what "
                 "its forms, its API or its code create) with record_map, one fact per type: "
                 f"`{EN.fact('<type>', EN.NAMED, '<where you saw it>')}`, the type one lower-case slug. Create "
                 "nothing: naming a type is no test.")


def pivot_form(item: str, reach: R.Reach) -> str:
    head = _PIVOT_HEAD[reach.state].format(item=item, reach=reach.text)
    return f"{head} " + _PIVOT_HOW.format(owner=R.OWNER, relay=R.RELAY_PURPOSE, item=item)


def row_unit(st: Mapping, work: WorkProfile, si: str) -> str:
    """Row `si`'s coverage unit: `component` for a repository and its audit surfaces on any kind of work, else the
    work's own unit."""
    return "component" if is_repo(st, host_of(si)) else work.coverage_unit


def inventory_stages(cfg: dict, kind: str) -> int:
    """How many inventory stages a container row of scope kind `kind` runs."""
    return len(D.inventory_objective(cfg, kind)["objective_inventory"])


def default_objective(cfg: dict, unit: str, item: str, *, scouted: bool = False, inventory: int | None = None,
                      first: FirstStage | None = None) -> tuple[str, str, str | None, list[str]]:
    """(objective, stop, skill, refs) of the first stage of a row: harness.yaml's entry for its `unit`, over the kind of
    work's (`first`) or the built-in one. With `inventory`, the inventory stage of that index of a container row."""
    if inventory is not None:
        s = D.inventory_objective(cfg, unit)
        return (s["objective_inventory"][inventory].format(item=item), s["stop_inventory"][inventory].format(item=item),
                s["skill"], list(s["refs"] or []))
    d = D.value_at(cfg, ("coordinator", "default_objectives", unit)) or {}
    if "objective" not in d:            # an entry that names no objective changes the default key by key
        d = (first.model_dump() if first else D.HOST_OBJECTIVE if unit == "host" else {
            "objective": "Map the exposed surface of {item} and record every fact.", "stop": "surface recorded"}) | d
    obj, stop = d["objective"], d["stop"]
    # a scout mapped the target: the handler builds on what it recorded instead of sweeping again
    if scouted and d.get("objective_after_scout"):
        obj, stop = d["objective_after_scout"], d.get("stop_after_scout") or d["stop"]
    obj = obj.format(item=item)
    return obj, stop.format(item=item), d.get("skill"), list(d.get("refs") or [])


def scout_objective(cfg: dict, unit: str, item: str, assignment: str, *,
                    inventory: int | None = None) -> tuple[str, str, str | None, list[str]]:
    """`default_objective` for a scout's stage; a repository's also asks for the business object types."""
    obj, stop, skill, refs = default_objective(cfg, unit, item, inventory=inventory)
    if assignment == SCOUT_REPOSITORY:
        obj = f"{obj}\n\n{SCOUT_OBJECTS.format(item=item)}"
    return obj, stop, skill, refs


def checkpoint_due(state: dict) -> bool:
    c = state["control"]
    return c["spawns_used"] - c["last_checkpoint_at"] >= RU.CHECKPOINT_EVERY


def coordinator_gate_pending(state: dict) -> dict | None:
    """The pending gate of the run that allocation waits on, if any. The run's gates that hold one step or nothing, such
    as the planner's question, are none."""
    return next((g for g in GT.of(state, "coordinator", status="pending")
                 if TB.of(g).holds not in ("asker", "nothing") and not GT.session_question(g)), None)


def only_held_left(state: dict) -> bool:
    """Whether holds are all that keep the run from close-out: rows are open, and each of them is held."""
    rows = [r for r in state["coverage"] if not LC.done(r)]
    return bool(rows) and all(LC.row_held(state, r) for r in rows)


# ---------------------------------------------------------------- the consolidation stage

def consolidation_evidence(st: dict, si: str, instances: Instances) -> list[str]:
    """What a consolidation of repository row `si` runs over, as ids: its findings with their instances and entry
    points, and the dead ends a session on the row is shown."""
    ids = [x["id"] for f in instances.attached(repo_findings(st, si)) for x in (f, *instances_and_entries(f))]
    return ids + [d["id"] for d in st["dead_ends"] if d.get("id") and DE.reaches(d, si)]


def consolidation_owed(st: dict, si: str, instances: Instances) -> bool:
    """Whether repository row `si` owes its consolidation stage: its audit is over, there is something to combine, and
    some of the evidence is newer than its last consolidation."""
    row = coverage_row(st, si)
    if row is None or not is_repo(st, si):
        return False
    surfaces = track_rows(st, si)
    if not (all(map(LC.done, surfaces)) if surfaces else LC.ended(row)):
        return False
    if sum(map(accepted, repo_findings(st, si))) < 2 and not any(DE.shown(st, si, x) for x in (DE.CLAIMED, DE.CONDITIONAL)):
        return False
    return not set(consolidation_evidence(st, si, instances)) <= set(row.get("consolidated") or ())


# ---------------------------------------------------------------- stuck detection

STUCK_HANDBACKS = 2          # hand-backs in a row without progress
STUCK_FACET_MARGIN = 1       # how many attempts short of its cap an open facet is
STUCK_ATTEMPTS = 0.6         # the share of the row's attempt cap used with nothing confirmed


def stuck_reason(state: dict, si: str, *, handbacks_without_progress: int) -> str | None:
    """Why row `si` counts as stuck, so that its next pick takes the escalation chain; None when it does not."""
    row = coverage_row(state, si)
    if row is None:
        return None
    if handbacks_without_progress >= STUCK_HANDBACKS:
        return f"{handbacks_without_progress} hand-backs without progress"
    fcap = state["control"]["per_facet_attempt_cap"]
    for f, s in FC.tried(state, si):
        if s == FC.OPEN and (n := FC.held(state, si, f).get("attempts") or 0) >= max(fcap - STUCK_FACET_MARGIN, 1):
            return f"facet {f['name']!r} at {n}/{fcap}"
    cap = effective_cap(state, row)
    has_finding = any(f.get("scope_item") == si for f in findings(state))
    if cap and (used := AT.used(state, si)) >= STUCK_ATTEMPTS * cap and not has_finding:
        return f"attempts {used}/{cap} with nothing confirmed"
    return None
