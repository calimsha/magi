"""What the decision of each kind of gate does (`Kind.decide`), and the openings the coordinator builds. This module is
the home of that decision; the other facts of a kind are its row of `state.gate_table`. docs/architecture/gates.md
tells the kinds, the asks and the life of a gate.

- A decision is written in one piece with what it does in the ledger (`decision`). An install or a new cost ceiling is
  waited for first: until it is there, `decide` gives None and the gate stays pending.
- What a gate is about stands in its record, such as its `facts`. No decision takes the wording of a step apart.
- An ask is put once per row and subject (`asking`). One whose situation can come back is put again once it was
  decided, never beside its pending twin.
- What a decision came to is the `outcome` on its `gate.decide`."""
from __future__ import annotations

import copy
import hashlib
from collections.abc import Callable, Iterable, Mapping, Sequence
from collections.abc import Set as AbstractSet
from concurrent.futures import Future
from dataclasses import dataclass, field, replace
from functools import partial
from itertools import starmap
from pathlib import Path
from types import MappingProxyType
from typing import TYPE_CHECKING, Any

from pydantic import ValidationError

from magi.addresses import hostname
from magi.engagement.deliverables import deliverable_set
from magi.engagement.intake import mark
from magi.engagement.loader import EngagementError, edit_engagement, record_scope_rule
from magi.engagement.models import ProvidedCredential
from magi.engagement.settings import change_settings
from magi.exec.extract.tables import CC_TLDS, FILE_EXT, KNOWN_TLDS
from magi.pods import provisioning as PV
from magi.redaction import redact_secret_text
from magi.state import EventStore, Refused
from magi.state import facets as FC
from magi.state import fixtures as FX
from magi.state import gate_ask as GA
from magi.state import gate_table as TB
from magi.state import gates as GT
from magi.state import goal_records as GR
from magi.state import goals as GL
from magi.state import holds as HD
from magi.state import inventory as IV
from magi.state import leases as LS
from magi.state import lifecycle as LC
from magi.state import picks as PK
from magi.state import recon as RCN
from magi.state import tracks as TR
from magi.state.attempts import CEILING_GRANTORS
from magi.state.findings import lead_name
from magi.state.models import PLANNER_QUESTION, SAID_MAX, GateFact, GateKind, Journal
from magi.state.queries import BUDGET_GATE
from magi.state.rows import find
from magi.state.secret_gate import shown_cred
from magi.state.text import cut, one_line

from . import installs as IN
from . import ordering as OR
from .memory import TargetMemory

if TYPE_CHECKING:
    from .loop import Coordinator



@dataclass
class GateState:
    """What this run holds about gates beside the ledger. A restart loses it: lines said once are said once more."""
    logged: set[str] = field(default_factory=set)            # coordinator-level gates already logged as waiting
    installer: Callable[[], IN.ToolInstaller] | None = None  # the host agent's client factory (None: no agent for this run)
    installs: dict[tuple[str, str], Future[IN.ToolInstall]] = field(default_factory=dict)  # tool gate -> its install
    toolchains: set[tuple[str, str]] = field(default_factory=set)  # (repo row, toolchain) journalled as held by the pod
    unlisted: dict[str, set[str]] = field(default_factory=dict)  # repo row -> its languages no toolchain lists, journalled
    manifest: dict[str, PV.ToolSpec] | None = None  # the tool manifest as this run read it for its toolchain requests
    manifest_fault: str = ""      # why the tool manifest could not be read for the toolchain requests, journalled once


@dataclass(frozen=True)
class Effect:
    """What a gate's decision does, written with the decision in one write."""
    events: Sequence[dict[str, Any] | Journal] = ()
    outcome: str | None = None      # what it came to, recorded on the `gate.decide` and told with it
    told: bool = False              # a row's gate stays decided until a session reads it; any other closes at once
    after: Callable[[], None] | None = None     # run once the write committed


@dataclass(frozen=True)
class Kind:
    """One kind of gate."""
    row: TB.Row
    # what the decision of a gate does, given its row as decided; None while it waits for an effect outside the ledger:
    # the decision is not written then, and the next pass tries again
    decide: Callable[[Coordinator, dict], Effect | None]

    @property
    def name(self) -> str:
        return self.row.name

    @property
    def policy(self) -> GateKind:
        return self.row.policy

    def of(self, g: Mapping[str, Any]) -> bool:
        return (g.get("ask") or g.get("kind")) == self.name


def facts(g: Mapping[str, Any]) -> Mapping[str, Any]:
    return g.get("facts") or {}


def _noted(g: Mapping[str, Any], form: str = ": {}") -> str:
    """The note on decided gate `g` as a suffix in `form`, empty when it has none."""
    return form.format(g["note"]) if g.get("note") else ""


@dataclass(frozen=True)
class Decision:
    """The write of a decision. When the store refuses its effect, it is written without it (`refused`)."""
    events: list[dict[str, Any] | Journal]      # the `gate.decide`, the effect's, then the gate's close if it closes
    effect: int                                 # how many of them are the effect's
    after: Callable[[], None] | None            # run once they committed

    def refused(self, g: Mapping[str, Any], why: object) -> Decision:
        """This decision without its effect, with a journal entry that says the ledger refused it for `why`."""
        si, decide = GT.row_of(g), self.events[0]
        status = decide["status"] if isinstance(decide, dict) else "decided"
        return Decision([decide, *self.events[1 + self.effect:], Journal(
            category="run" if si == "coordinator" else "target", scope_item=None if si == "coordinator" else si,
            text=f"the {g.get('ask') or g['kind']} gate on {g['handler']} is {status}, and the ledger refused what its "
                 f"decision does: {str(why)[:300]}")], 0, None)


def decision(c: Coordinator, g: Mapping[str, Any], ev: Mapping[str, Any]) -> Decision | None:
    """The write of decision `ev`, a `gate.decide`, of pending gate `g`; None while its effect outside the ledger is not
    done. The gate closes in it unless a session is still told, or it is a `family` gate, which its review closes."""
    status = ev["status"]
    one = GA.of_status(g, status)
    choice = ev.get("choice") or (one[0]["id"] if len(one) == 1 else None)
    decided = {**g, "status": status, "note": ev.get("note"), "choice": choice, "outcome": ev.get("outcome"),
               "actor": ev.get("actor") or "coordinator"}
    eff = kind_of(g).decide(c, decided)
    if eff is None:
        return None
    outcome = ev.get("outcome") or eff.outcome
    decide = {**ev, "next_step": g["next_step"], **({"outcome": outcome} if outcome else {})}
    stays = FAMILY.of(g) or (eff.told and g["handler"] != "coordinator")
    close = [] if stays else [{"kind": "gate.close", "scope_item": g["handler"], "next_step": g["next_step"]}]
    return Decision([decide, *eff.events, *close], len(eff.events), eff.after)


def _told(c: Coordinator, g: dict) -> Effect:
    """A decision that writes nothing: its session is told it, and its readers find it in the gate history."""
    return Effect(told=True)


_DECIDED: dict[str, Kind] = {}


def _kind(name: str, decide: Callable[[Coordinator, dict], Effect | None]) -> Kind:
    _DECIDED[name] = kind = Kind(TB.TABLE[name], decide)
    return kind


# ---------------------------------------------------------------- operator asks: one gate per target and subject


def asking(c: Coordinator, ev: dict[str, Any], *, again: bool = False) -> list[dict[str, Any]]:
    """The events that put operator ask `ev`, none when the same ask is open or was closed before. With `again` only a
    pending one keeps it back: one decided and not yet told is closed first, as no opening sets it pending again."""
    if again:
        return GA.recurring(c.store.state, ev)
    return [] if GA.asked(c.store, ev) else [ev]


def hold(c: Coordinator, ev: dict[str, Any]) -> bool:
    """Hold the row of `ev` by opening that ask, in one write with the row's changed memory. False, logged, when the row
    is not held; True also when another gate holds it already."""
    si = ev["scope_item"]
    # the secret gate can refuse the ask for its words: it is then put in fixed ones
    fixed = {**ev, "next_step": f"{si} is held ({ev['ask']}): the ledger refused the record of why (coordinator.log "
                                "names the refusal)", "facts": {}}
    for asked in (ev, fixed):
        if GT.hold_of(c.store.state, si) is not None:
            return True
        if c.memory.write(si, asking(c, asked, again=True)):
            c.log(f"  {si}: held, the operator is asked ({ev['ask']}): {asked['next_step'][:300]}")
            return True
    c.log(f"  {si}: the ledger refused its {ev['ask']} ask twice — the row is NOT held")
    return False


def _decide_hold(c: Coordinator, g: dict, *events: dict[str, Any], restart: Callable[[TargetMemory], None] | None = None,
                 told: str = "") -> Effect:
    """The decision of ask `g`, which holds its row. `go on` releases it, with `events`, what `restart` makes of its
    memory, and `told` for its next session. `set aside` defers it; a finished row stays as it closed."""
    si = g["handler"]
    if g["status"] == "approved":
        again = c.memory.changes(si, restart) if restart is not None else []
        return Effect([*events, *again], outcome=told or None, told=bool(told),
                      after=lambda: c.log(f"  {si}: its {g['ask']} hold is released ({_noted(g, '{}') or 'go on'})"))
    done = LC.done(find(c.store.state["coverage"], "scope_item", si) or {})
    return Effect([LC.keep_closed_event(si) if done else LC.by_operator(LC.defer_event(
        si, f"set aside by the operator on its {g['ask']} ask" + _noted(g)))],
        after=lambda: c.log(f"  {si}: set aside on its {g['ask']} ask"))


def ask(c: Coordinator, ev: dict[str, Any], *, again: bool = False) -> None:
    """Put operator ask `ev`, unless `asking` keeps it back."""
    if evs := asking(c, ev, again=again):
        c.apply_many(evs)
        c.log(f"  operator ask ({ev.get('ask')}) on {ev['scope_item']} — gate opened (one per subject): "
              f"{ev['next_step'][:120]}")


# ---------------------------------------------------------------- family: a review with no family left


def family_gate(handler: str, subject: str, families: AbstractSet[str], denied: str,
                returned: int | None = None) -> dict[str, Any]:
    """No reviewer outside the author's `families` is available for `subject`, a scope item or a deliverable's file.
    `denied` says what a denial does. `returned`, for a target: see `RETURNED`, 0 for none."""
    asked = sorted(families)
    ev = GA.gate(FAMILY, handler, f"review outside the author's family: {subject}: no reviewer outside the author's "
                              f"family ({', '.join(asked)}) is available — approve: review it in that family; deny: "
                              f"{denied}", subject=subject, families=asked)
    if returned is not None:
        ev["facts"][RETURNED] = returned
    return ev


def family_gates(st: dict, handler: str, subject: str) -> list[dict]:
    """The open `family` gates on `subject`."""
    return [g for g in GT.of(st, handler) if FAMILY.of(g) and facts(g).get("subject") == subject]


def target_family_gates(st: dict, status: str | None = None) -> list[dict]:
    """The open `family` gates of the targets' reviews, those of the deliverable left out, with `status` when given."""
    return [g for g in GT.of(st, status=status) if FAMILY.of(g) and g["handler"] != "coordinator"]


def asked_families(g: Mapping[str, Any]) -> frozenset[str]:
    """The author families `family` gate `g` asks about: its decision answers a review excluding exactly these."""
    return frozenset(facts(g).get("families") or ())


RETURNED = "returned"      # a target's `family` gate: the position of the hand-back whose verdict a denial lets stand


def named_return(g: Mapping[str, Any]) -> int | None:
    """The `RETURNED` fact of `family` gate `g`, a gate row or its opening; None for a deliverable's, which has none."""
    v = facts(g).get(RETURNED)
    return v if isinstance(v, int) and not isinstance(v, bool) else None


FAMILY = _kind(GT.REVIEW_FAMILY, lambda c, g: Effect())    # decided, its review flow takes it (`decision`)


def close_family_gates(c: Coordinator, gates: Iterable[Mapping[str, Any]]) -> None:
    """Close the run's `family` gates `gates`, which no review takes any more."""
    for g in list(gates):
        c.apply({"kind": "gate.close", "scope_item": "coordinator", "next_step": g["next_step"]})


def close_left_gates(c: Coordinator) -> None:
    """Close each `family` gate of the run whose document left the deliverable set or is not reviewed: no review is
    left to take its decision."""
    gates = [g for g in GT.of(c.store.state, "coordinator") if FAMILY.of(g)]
    if gates:
        names = {d.name for d in deliverable_set(c.work, c.eng.deliverable, c.store.state).docs if d.reviewed}
        close_family_gates(c, (g for g in gates if facts(g).get("subject") not in names))


# ---------------------------------------------------------------- stall: stages in a row that gained no progress


def stall_gate(si: str, objectives: Sequence[str], stages: int) -> dict[str, Any]:
    """The last `stages` own stages of `si` brought no progress. `objectives` are theirs, oldest first."""
    done = "; ".join(f"{i}) {o}" for i, o in enumerate(objectives, 1))
    return GA.gate(STALL, si, f"stall on {si}: its last {stages} stages each handed back with no progress ({done}) — a pivot "
                          "is needed: go on runs the queued stage (a note naming a new objective is what the stage "
                          "is told); the planner's `stage` on this row replaces the queued one", subject=si,
                   stages=stages)


def _decide_stall(c: Coordinator, g: dict) -> Effect:
    """`go on`: the stall count restarts, and the queued stage is told the operator's note."""
    return _decide_hold(c, g, restart=TargetMemory.pivoted,
                        told="The operator answered the stall." if g.get("note") else "")


STALL = _kind(GT.STALL, _decide_stall)


# ---------------------------------------------------------------- check: a check by template, or requests, a scout asks for


def _decide_check(c: Coordinator, g: dict) -> Effect:
    """The scout is told the decision, an approval with the call that sends the approved text. `run_check` and `request`
    read it from the gate history."""
    f = facts(g)
    if g["status"] != "approved":
        return Effect(outcome="It is not asked again on those hosts: settle the lead by another look, or, where nothing else settles "
                              "it, record_deadend whose `unless` is the question only the client can answer (`of: client`).", told=True)
    return Effect(outcome=(
        f"run_check runs it now: template=\"{f['template']}\", hosts={[str(v).partition(' ')[2] for v in f[GT.CHECK]]}, the variables as "
        "the lead needs them." if "template" in f else
        f"request sends them now, as he read them: kept=\"{f.get('kept')}\" and nothing else."), told=True)


CHECK = _kind(GT.CHECK, _decide_check)


# ---------------------------------------------------------------- blocked: no handler binding left for a row


def blocked_gate(si: str) -> dict[str, Any]:
    """Every handler binding was refused for row `si`."""
    return GA.gate(BLOCKED, si, f"{si} is guardrail-blocked and every handler binding was refused for it — decide whether "
                            "the facet is worth another try; go on: you vouch for it (its refusal blocks are released "
                            "and the stage is retried from the head of the handler chain with your note; a new refusal "
                            "asks again)")


# what the stage retried after an approved `blocked` gate is told, the operator's note after it
VOUCHED = "The operator vouched for this work after a model refused it."


def _decide_blocked(c: Coordinator, g: dict) -> Effect:
    """`go on`: the operator vouches for the work. The row's refusal blocks end, and its stage is tried again from the
    head of the handler chain."""
    si = g["handler"]
    return _decide_hold(c, g, {"kind": "guardrail.release", "scope_item": si},
                        {"kind": "coverage.set", "scope_item": si, "policy_blocked": False}, told=VOUCHED)


BLOCKED = _kind(GT.BLOCKED, _decide_blocked)


# ---------------------------------------------------------------- hold, fault: the operator's hold, a row that cannot go on

HOLD = _kind(GT.HOLD, _decide_hold)


def fault_gate(si: str, cause: str, why: str) -> dict[str, Any]:
    """The sessions of row `si` cannot go on, for `cause` (`models.Cause`)."""
    return GA.gate(FAULT, si, f"{si} cannot go on, for the {cause}'s cause: {why} — go on (/reopen {si}) tries its "
                          "stage again", cause=cause)


def _decide_fault(c: Coordinator, g: dict) -> Effect:
    """`go on`: the row's counts start again, and its stage from the head of its chain (`chain.passed_over`)."""
    return _decide_hold(c, g, restart=TargetMemory.reopened,
                        told="The operator put the row back to work." if g.get("note") else "")


FAULT = _kind(GT.FAULT, _decide_fault)


# ---------------------------------------------------------------- promote, decompose: run-level target offers


def promote_gate(assets: Sequence[str], reason: str) -> dict[str, Any]:
    """The planner asks, for `reason`, that `assets` of the inventory become targets: hosts and clusters, by their
    keys."""
    return GA.gate(PROMOTE, "coordinator", f"promote {len(assets)} inventory asset(s) or cluster(s) to targets: "
                                       f"{', '.join(assets)} — {reason} — approve: each becomes a target of its own "
                                       "(a cluster, its first host) unless the scope refuses it, deny: none does",
                        assets=list(assets))


def _decide_promote(c: Coordinator, g: dict) -> Effect:
    """Approved: the host of each asset the gate names becomes a target of its own."""
    if g["status"] != "approved":
        return Effect()
    from .targets import promote_approved  # targets imports this module
    return promote_approved(c, map(IV.host, facts(g).get(IV.ASSETS) or ()), g.get("note"))


PROMOTE = _kind(IV.GATE_KIND, _decide_promote)


# ---------------------------------------------------------------- inventory: the checkpoint at the run's end

INVENTORY_SUBJECT = GT.RECON_COMPLETE     # the same at each checkpoint, so that its counts never make it another ask
LEADS_SAID = 8                      # the hosts whose open leads it names


def _many(n: int, what: str) -> str:
    return f"{n} {what}{'' if n == 1 else 's'}"


_LISTED = 20                       # the entries a list fact of a run's ask holds, the count of the rest after them
_ENTRY = 200                       # characters of one entry of such a fact
_SUBJECT = 1500                    # and of one that names hosts


def _listed(items: Iterable[str], most: int = _LISTED, each: int = _ENTRY, where: str = "") -> list[str]:
    """The first `most` of `items`, each cut to `each` characters, then the count of the rest and `where` they stand."""
    out = [cut(x, each) for x in items]
    return out[:most] + ([f"and {len(out) - most} more{where}"] if len(out) > most else [])


def _goal_facts(goals: Iterable[Mapping[str, Any]], stands: Mapping[str, Sequence[str]] = MappingProxyType({})) -> dict[str, GateFact]:
    """The facts by which a run's ask shows `goals`: under each id its text with how it `stands`, then further lines."""
    said = ((str(g["id"]), str(g["text"]), stands.get(g["id"], ())) for g in goals)
    return {gid: [" — ".join((text, *how[:1])), *how[1:]] for gid, text, how in said}


Answers = Mapping[str, Mapping[str, str]]       # `goal_records.answers`
_RECORD, _SAID = 80, 40            # characters of the line of a goal's record, and at least so many beyond its name


def _record_line(ref: str, words: str) -> str:
    """Record `ref` of a goal as the ask shows it: its name, then the first of its `words`."""
    # redacted before the cut, which would leave the start of a secret, and after it, which can make a word read as one
    return redact_secret_text(cut(redact_secret_text(f"{ref} — {words}"), max(_RECORD, len(ref) + _SAID)))


def _answered(g: Mapping[str, Any]) -> dict[str, list[str]]:
    """The goals that an approval of checkpoint `g` declares met, each with the names of its records."""
    return facts(g).get(GA.ANSWERED) or {}


def as_it_declares(store: EventStore, g: dict[str, Any], at: int) -> dict[str, Any]:
    """Gate `g`, opened at ledger position `at`, with only the goals its approval still declares met: not one met or
    stated anew since, and none once the run tests."""
    if not (shown := _answered(g)):
        return g
    keeps = {x["id"] for x in GL.unmet(store.state)} - GR.changed(store, at) if HD.recon(store.state) else set[str]()
    left = "stays as it stands: it, or roe.depth, changed since the ask"
    return {**g, "facts": {**facts(g), **{gid: [left] for gid in shown.keys() - keeps},
                           GA.ANSWERED: {gid: records for gid, records in shown.items() if gid in keeps}}}


def _worth(leads: Iterable[GR.Worth]) -> dict[str, str]:
    """`leads` as the fact `gate_ask.WORTH` of the checkpoint holds them."""
    return {x.pick: redact_secret_text(x.why) for x in leads}


def inventory_gate(awaiting: int, seeds: Sequence[RCN.Seed] = (), unmet: Sequence[Mapping[str, Any]] = (),
                   answers: Answers | None = None, asks: Sequence[str] = (), leads: Mapping[str, Sequence[Mapping[str, Any]]] = MappingProxyType({}),
                   worth: Sequence[GR.Worth] = (), picked: Sequence[PK.Host] = ()) -> dict[str, Any]:
    """The run's checkpoint at its end (ADR-0038), `awaiting` assets not promoted. `answers`: the records that answer
    each goal, None while the run tests. `worth`: the leads the planner finds worth a look, listed first."""
    met = {gid: records for gid, records in (answers or {}).items() if records}
    stands = {g["id"]: (f"stays unmet{'' if answers is None else ', no record answers it'} (goal met declares it, with your note)",) for g in unmet}
    stands |= {gid: (f"your approval declares it met on {_many(len(records), 'record')}:", *starmap(_record_line, records.items())) for gid, records in met.items()}
    failed = sum(1 for s in seeds if s.fault)
    step = ("Recon complete: close the run out, or keep it open? Close out (approve) tests only what was promoted, declares "
            f"{_many(len(met), 'goal')} met and leaves {len(unmet) - len(met)}; keep open (deny) tests that and asks again. "
            + (f"On {failed} of {len(seeds)} lists and ranges every run failed, a fault of the harness. " if failed else "")
            + f"{_many(len({h for s in seeds for h in s.hosts}), 'host')}, {len({h for s in seeds for h in s.account.left})} of them "
              f"nobody got to; {_many(awaiting, 'asset')} not promoted; {_many(sum(map(len, leads.values())), 'lead')} nobody settled.")

    def part(lines: Iterable[str], most: int = _LISTED, where: str = RCN.REST) -> list[str]:
        return _listed(map(redact_secret_text, lines), most, _SUBJECT, f" {where}")
    ev, named = GA.gate(INVENTORY, "coordinator", step, subject=INVENTORY_SUBJECT), {x.lead for x in worth}
    ev["facts"] |= {
        **({GA.WORTH: _worth(worth)} if worth else {}),
        **({GA.ANSWERED: {gid: [redact_secret_text(r) for r in records] for gid, records in met.items()}} if met else {}),
        **_goal_facts(unmet, stands), "hosts": part(RCN.accounts(seeds, RCN.HOSTS_SAID)), "left": part(RCN.words(seeds, RCN.HOSTS_SAID)),
        "asks": part(asks),
        "picked": part((f"{h.host}: {'; '.join(f'{p.name} {p.stands}' for p in h.ends)}" for h in picked), where="on the Targets page"),
        "leads": [*part((f"{x.lead} on {x.host}: {x.name} — {x.why} (/lead settle {x.pick})" for x in worth), len(worth)),
                  *part((f"{', '.join(f['id'] for f in left)} on {host}: {'; '.join(map(lead_name, left))}"
                         for host, fs in leads.items() if (left := [f for f in fs if f["id"] not in named])), LEADS_SAID, "on the Findings page"),
                  *([("/lead settle <lead>[=<asset>] sends one scout to the host, with every lead of it that stands open, which "
                      "withdraws this ask until it is done")] if leads else [])]}
    return ev


def inventory_approved(store: EventStore) -> bool:
    """Whether the operator approved the run's inventory checkpoint, the last one that closed."""
    return GT.recorded(store, lambda h: h.closed_status("coordinator", INVENTORY.of)) == "approved"


def _decide_inventory(c: Coordinator, g: dict) -> Effect:
    """Approved: the goals it showed with records are declared met, as the operator, who alone decides this ask."""
    if g["status"] != "approved":
        return Effect()
    met = _answered(as_it_declares(c.store, g, _opened_at(c.store, g)))
    return Effect([dict({"kind": "goal.met", "id": gid,
                         "note": cut(f"on the records Recon complete showed: {', '.join(records)}", SAID_MAX)}, actor="operator")
                   for gid, records in met.items()], outcome=f"declared met: {', '.join(met)}" if met else None)


def _opened_at(store: EventStore, g: Mapping[str, Any]) -> int:
    """The ledger position of the opening that left gate `g` pending."""
    return next(n for x, n in GT.opened(store) if GT.identity(x) == GT.identity(g))


def _goals_restated(c: Coordinator, g: Mapping[str, Any]) -> bool:
    """Whether what checkpoint `g` shows of the leads worth a look, of the goals or of their records stands no more."""
    if facts(g).get(GA.WORTH, {}) != _worth(GR.worth(c.store)):
        return True
    shown, log, at = _answered(g), c.store.log, _opened_at(c.store, g)
    if not HD.recon(c.store.state):
        return bool(shown)
    if (since := log.last_position((GR.KIND, GR.CHANGE))) <= at or log.last_position((GR.CHANGE,)) > at:
        return since > at
    named = GR.named(c.store)
    return any(shown.get(x["id"], []) != list(map(redact_secret_text, dict.fromkeys(named.get(x["id"], ()))))
               for x in GL.unmet(c.store.state))


INVENTORY = _kind(INVENTORY_SUBJECT, _decide_inventory)


def decompose_gate(si: str, more: int, cap: int) -> dict[str, Any]:
    """Row `si` holds `more` mapped hosts beyond the first `cap`."""
    return GA.gate(DECOMPOSE, "coordinator", f"decompose {si}: {more} more mapped host(s) beyond "
                                         f"the first {cap} — approve to queue them as their own "
                                         "targets, deny to leave them unqueued", subject=si)


def _decide_decompose(c: Coordinator, g: dict) -> Effect:
    """Approved: the hosts beyond the cap are queued once the decision is written, each placement in a write of its
    own."""
    if g["status"] != "approved":
        return Effect()
    from .targets import decompose_rest  # targets imports this module
    return Effect(after=lambda: decompose_rest(c, GA.subject(g)))


DECOMPOSE = _kind("decompose", _decide_decompose)


# ---------------------------------------------------------------- tool: a request for a tool, packages or a toolchain


def _tool(g: Mapping[str, Any]) -> str:
    return PV.request_name(facts(g))


def relay_install(gated: bool, g: Mapping[str, Any], installer: Callable[[], IN.ToolInstaller],
                  eng_dir: Path) -> IN.ToolOutcome:
    """Install what tool gate `g` asks for and wait for it, for a front-end that reaches the host agent where the
    coordinator cannot and records the outcome with the approval. `gated`: the ledger refuses secrets."""
    si = GT.row_of(g)
    want, why = IN.wanted(facts(g))
    if want is None:
        return IN.unlisted(gated, si, _tool(g), why)
    return IN.install_outcome(gated, si, want, IN.run_install(installer, want, eng_dir))


def _decide_tool(c: Coordinator, g: dict) -> Effect | None:
    """Approved: the host agent installs what the gate asks for, on a thread, and the decision waits for its end. One
    that brings its outcome was relayed by a front-end (`relay_install`). A failed install is not tried again."""
    key, si = GT.identity(g), GT.row_of(g)
    if out := g.get("outcome"):
        return _recorded(c, g, si, out)
    tool = _tool(g)
    if g["status"] == "denied":
        return _tool_outcome(c, g, IN.ToolOutcome(f"tool request on {si}: {tool} denied by the operator",
                                                  f"Nothing was installed: {tool} stays unavailable: {IN.WITHOUT}."))
    gated = c.store.secret_gated()
    want, why = IN.wanted(facts(g))
    if want is None:
        return _tool_outcome(c, g, IN.unlisted(gated, si, tool, why))
    pending = c.gate_state.installs.get(key)
    if pending is None:
        c.gate_state.installs[key] = IN.start_install(c.gate_state.installer, want, c.eng_dir)
        c.log(f"  tool install {want.shown} for {si}: asking the host agent")
        return None
    if not pending.done():
        return None
    del c.gate_state.installs[key]
    try:
        r = pending.result()
    except Exception as e:  # noqa: BLE001 - a call that never returned is no answer
        r = IN.ToolInstall(unserved=f"{type(e).__name__}: {str(e)[:200]}")
    return _tool_outcome(c, g, IN.install_outcome(gated, si, want, r))


def _recorded(c: Coordinator, g: dict, si: str, out: str) -> Effect:
    """The effect of tool gate `g`, whose decision brings outcome `out`. The front-end that relayed the install has
    journalled a toolchain that was not installed."""
    return Effect(outcome=out, told=True, after=lambda: c.log(
        f"  tool gate on {si} {g['status']}, outcome on the gate: {out.splitlines()[0][:200]}"))


def _tool_outcome(c: Coordinator, g: dict, o: IN.ToolOutcome) -> Effect:
    """The effect of tool gate `g` that came to `o`."""
    return Effect(not_installed(g, o.installed, o.note), outcome=o.resume, told=True, after=lambda: c.log(f"  {o.note}"))


def not_installed(g: Mapping[str, Any], installed: bool, why: str) -> list[Journal]:
    """The journal entry that toolchain gate `g` installed nothing, for `why`, so its repository's stages start without
    it. None for an install that happened, and none for a worker's tool gate."""
    if installed or not (repo := facts(g).get(GT.TOOLCHAIN_FOR)):
        return []
    return [Journal(category="target", scope_item=str(repo),
                    text=f"toolchain {facts(g).get('tool')} not installed, the stages of {repo} start without it: {why}")]


TOOL = _kind("tool", _decide_tool)

# the reason in a toolchain gate's step
TOOLCHAIN_WHY = ("for repository {key} ({repo}): its map names a language this builds, and that repository's handler "
                 "stages wait for this gate and its install")


def toolchain_gate(repo: str, spec: PV.ToolSpec) -> dict[str, Any]:
    """The coordinator's own request for toolchain `spec`, which the map of repository row `repo` calls for."""
    # a digest leads the reason, so that two repositories' steps differ where the reason is cut
    key = hashlib.sha256(repo.encode()).hexdigest()[:8]
    ev = PV.request_gate("coordinator", spec, TOOLCHAIN_WHY.format(key=key, repo=repo))
    return {**ev, "facts": {**ev["facts"], GT.TOOLCHAIN_FOR: repo}}


def toolchain_waits(st: Mapping[str, Any]) -> set[str]:
    """The repository rows whose handler stages wait for a toolchain: its gate stays open until its install ended or was
    denied."""
    return {str(repo) for g in GT.of(st, "coordinator") if TOOL.of(g) and (repo := facts(g).get(GT.TOOLCHAIN_FOR))}


# ---------------------------------------------------------------- question: anything else asked of the operator


def question_gate(si: str, question: str, *, session: bool = False) -> dict[str, Any]:
    """A question to the operator. With `session` it is the planner session's, whose step starts with
    `PLANNER_QUESTION`: the store keeps that start for it, so no other gate shares its step."""
    step = " ".join((question or "").split())[:300]
    if not session:
        return GA.gate(QUESTION, si, step)
    g = GA.gate(QUESTION, si, PLANNER_QUESTION + step)
    g.setdefault("facts", {})[GT.SESSION] = True
    return g


QUESTION = _kind("question", _told)    # its decision, with the note, is the answer


# ---------------------------------------------------------------- cost ceiling: the run's spend


def cost_spent(c: Coordinator) -> float:
    """USD the run's calls cost so far. A call without a price adds nothing, and the planner's turns that the operator's
    messages opened are left out."""
    return c.store.runs.cost_usd()


def cost_ceiling_gate(spent: float, ceiling: float, unit: float) -> dict[str, Any]:
    """The run spent `spent` of its `ceiling`; an approval grants another `unit`. All in USD."""
    amount = round(unit, 2)
    return GA.gate(COST, "coordinator", f"spent ${spent:.2f} of ${ceiling:.2f} — approve grants another ${amount:.2f}, "
                                    "deny stops", amount=amount)


_DENIED = ({"kind": "run.stop", "why": "ask"},)    # a denial that stops the run


def _decide_cost(c: Coordinator, g: dict) -> Effect | None:
    """Approved: the ceiling becomes the spend plus the amount offered, written to engagement.yaml before the decision;
    while that write fails, each gate pass tries it again. Denied: the run stops."""
    if g["status"] != "approved":
        return Effect(_DENIED, after=partial(c.gate_state.logged.discard, COST.policy))

    def granted() -> None:
        c.reload_engagement()
        c.gate_state.logged.discard(COST.policy)
    unit = float(a) if (a := facts(g).get("amount")) is not None else c.settings.cost_unit_usd
    values: dict[str, float] = {"budgets.max_cost_usd": round(cost_spent(c) + unit, 2)}
    # the unit defaults to the ceiling, which grows: written too, so that the next approval grants the same
    if c.settings.get("budgets.cost_unit_usd").origin != "engagement" and unit > 0:
        values["budgets.cost_unit_usd"] = unit
    try:
        for dl in change_settings(c.eng_dir, c.store, values, actor="coordinator", source=BUDGET_GATE, cfg=c.rt.cfg):
            c.log(f"  ledger: {dl}")
    except (Refused, EngagementError, ValueError, OSError) as e:
        if (key := f"failed {g['next_step']}") not in c.gate_state.logged:
            c.gate_state.logged.add(key)
            c.journal("run", f"budget gate approved but the new ceiling was not written: {e}")
        return None
    return Effect(after=granted)


COST = _kind(TB.COST_CEILING, _decide_cost)

# ---------------------------------------------------------------- brief intake, preflight: asked before the seed

FINDINGS_MAX = 2000                # characters of each list of findings in the step of an ask at the run's start


def _findings(items: Sequence[str]) -> str:
    """As many of `items` as FINDINGS_MAX holds, with the count of the rest. The first is shown even where it is longer,
    cut."""
    shown: list[str] = []
    for item in items:
        if shown and sum(map(len, shown)) + len(item) > FINDINGS_MAX:
            break
        shown.append(item if len(item) <= FINDINGS_MAX else f"{item[:FINDINGS_MAX]}… (cut here: the run journal holds it whole)")
    more = len(items) - len(shown)
    return "; ".join(shown) + (f"; and {more} more, not shown here (the run journal names each)" if more else "")


def _decide_start(c: Coordinator, g: dict) -> Effect:
    """The decision of an ask the run awaits before its seed: a denial stops the run."""
    return Effect() if g["status"] == "approved" else Effect(_DENIED)


def intake_gate(left_out: Sequence[str], recorded: Sequence[str] = (), unclear: Sequence[str] = (), unread: str = "",
                stamp: str = "") -> dict[str, Any]:
    """What the operator settles of a reading of the brief: what was left out or recorded in other words, the scans a
    ban may forbid, and the place from which on it was not read. `stamp` names the texts read."""
    does = [f"approve {what}: {_findings(items)}" for what, items in (
        ("keeps, as engagement.yaml now holds it", recorded), ("goes on without", left_out),
        ("lets these scans start, but for those you put on `roe.scan.never` first", unclear),
        ("goes on with nothing read of brief.md from here on, its bans and exclusions among it", [f'"{unread}"'] if unread else [])) if items]
    return GA.gate(INTAKE, "coordinator", f"brief intake: {' — '.join(does)} — deny stops the run, to correct brief.md "
                                      "or engagement.yaml", **({"texts": stamp} if unclear or unread else {}))


UNREAD = "unread"           # the fact of an intake ask on texts of which no valid reading came


def unread_gate(runs: Sequence[str], stamp: str) -> dict[str, Any]:
    """No valid reading came of the brief and `roe.prohibited`, whose texts `stamp` names: whether the pipelines `runs`
    start with the bans unread."""
    return GA.gate(INTAKE, "coordinator", (
        "brief intake: the planner gave no reading of brief.md and roe.prohibited, so what they forbid binds the sessions alone — "
        f"approve starts the harness's scans all the same, but for those you put on `roe.scan.never` first: {', '.join(runs)} — "
        "deny stops the run, and the next one reads them again"), subject=f"{UNREAD} {stamp}", texts=stamp, unread=True)


def ask_unread(c: Coordinator, ev: dict[str, Any] | None = None) -> None:
    """Put `ev` (`unread_gate`), unless None, and close every other ask on unread texts: they changed or were read
    since."""
    for g in [g for g in GT.of(c.store.state, "coordinator") if INTAKE.of(g) and facts(g).get(UNREAD)]:
        if ev is None or not GA.same_ask(g, ev):
            c.apply({"kind": "gate.close", "scope_item": "coordinator", "next_step": g["next_step"]})
    if ev is not None:
        ask(c, ev, again=True)


def _decide_intake(c: Coordinator, g: dict) -> Effect:
    """As `_decide_start`. Where the ask names its texts, an approval is kept for exactly these, and a denial has the
    next start read them again."""
    if (stamp := facts(g).get("texts")) is None:
        return _decide_start(c, g)
    said = {"approved": stamp} if g["status"] == "approved" else {"read": None}
    return replace(_decide_start(c, g), after=partial(mark, c.eng_dir, **said))


INTAKE = _kind("intake", _decide_intake)


def preflight_gate(failed: Sequence[tuple[str, str, str]]) -> dict[str, Any]:
    """The checks `failed` of the preflight, each a `preflight.Failure.finding`. Their keys are the subject, so the same
    failed checks are one ask however their findings read."""
    # a remedy that the next check shares is said once, after the last of them
    parts = [f"({n}) {saw}" + ("" if n < len(failed) and failed[n][2] == remedy else f" — {remedy}")
             for n, (_key, saw, remedy) in enumerate(failed, 1)]
    return GA.gate(PREFLIGHT, "coordinator", f"preflight: {len(failed)} check(s) failed before any worker started: "
                                         f"{_findings(parts)} — approve goes on as things are, deny stops the run",
                          subject="; ".join(sorted(key for key, _saw, _remedy in failed)))


def ask_preflight(c: Coordinator, failed: Sequence[tuple[str, str, str]], *, new: bool) -> bool:
    """Put the preflight's failed checks to the operator in one ask; whether it is open. The same checks are not asked
    about again once he approved them, unless one is `new`: it did not fail at the start before this one."""
    ev = preflight_gate(failed)
    si, same = ev["scope_item"], partial(GA.same_ask, ev)
    if not new and GT.recorded(c.store, lambda h: h.closed_status(si, same)) == "approved":
        return False
    ask(c, ev, again=True)
    return any(map(same, GT.of(c.store.state, si)))


PREFLIGHT = _kind("preflight", _decide_start)


# ---------------------------------------------------------------- goals, standstill: the run's asks on its goals

def waiting_goals(st: Mapping[str, Any]) -> list[dict]:
    """The goals that wait for the operator's confirmation."""
    return [g for g in GL.goals(st) if GL.standing(st, g) == "proposed"]


def goals_gate(goals: Sequence[Mapping[str, Any]], held: str = "", records: Mapping[str, str] = MappingProxyType({})) -> dict[str, Any]:
    """The goals to confirm, in one ask. `held`: the targets the scope order holds back. `records`: what the ledger holds of
    each record that a goal rests on."""
    ids = [str(g["id"]) for g in goals]
    step = (f"confirm the goals before any scout or handler starts: {', '.join(ids)}"
            + (f" — nothing starts on a target the scope order holds back (`after` in engagement.yaml): {held[:600]}"
               if held else "")
            + " — confirm puts them in force and the run goes on, stop stops the run; goal add, edit or withdraw "
              "changes them first")
    return _goals_ask(GOALS, step, goals, records)


def _goals_ask(kind: Kind, step: str, goals: Sequence[Mapping[str, Any]], records: Mapping[str, str]) -> dict[str, Any]:
    """The ask of `kind` about `goals`, each shown with who stated it and the record it rests on."""
    ids = [str(g["id"]) for g in goals]
    ev = GA.gate(kind, "coordinator", step, subject=", ".join(ids), goals=ids)
    ev["facts"] |= _goal_facts(goals, {g["id"]: (
        f"{g['kind']}, the {g.get('by') or 'planner'}'s",
        *([f"from {_record_line(r, records.get(r, 'no longer on record'))}"] if (r := GL.record(g)) else ())) for g in goals})
    return ev


def ask_goals(c: Coordinator) -> None:
    """Ask the operator to confirm the goals that wait for it, while none is in force. A denial stops one run, so the
    next one asks again."""
    st = c.store.state
    if GL.in_force(st) or not (waiting := waiting_goals(st)):
        return
    ask(c, goals_gate(waiting, OR.waiting_text(OR.waiting(c)), _rests_on(c, waiting)), again=True)


def _rests_on(c: Coordinator, goals: Sequence[Mapping[str, Any]]) -> Mapping[str, str]:
    return GR.said(c.store, filter(None, map(GL.record, goals)))


GOALS = _kind(TB.GOALS, _decide_start)


def proposed_goals(st: Mapping[str, Any]) -> list[dict]:
    """The goals that the planner stated from what the run found and the operator has still to answer. None while the run
    asks about every goal at its start."""
    return [] if any(map(GOALS.of, GT.of(st, "coordinator", status="pending"))) else [
        g for g in GL.found(st) if GL.standing(st, g) == "proposed"]


def proposed_gate(goals: Sequence[Mapping[str, Any]], records: Mapping[str, str]) -> dict[str, Any]:
    """The goals the planner proposes, in one ask that nothing waits for. `records`: as for `goals_gate`."""
    return _goals_ask(PROPOSED, (
        f"confirm the goals the planner proposes, or turn them down: {', '.join(str(g['id']) for g in goals)} — each rests on "
        "the record shown with it. Nothing waits for your answer, and the run may end before it. goal confirm and goal "
        "withdraw take one of them alone"), goals, records)


def ask_proposed(c: Coordinator) -> None:
    """Ask the operator about the goals the planner proposes, all in one ask."""
    if goals := proposed_goals(c.store.state):
        ask(c, proposed_gate(goals, _rests_on(c, goals)), again=True)


def _decide_proposed(c: Coordinator, g: dict) -> Effect:
    """Turned down: the goals that still wait are withdrawn for the operator's reason. `confirm` is its option's command
    (`option_command`)."""
    return Effect([] if g["status"] == "approved" else [
        {"kind": "goal.set", "id": x["id"], "status": "withdrawn", "reason": g["note"]} for x in _asked_goals(c.store.state, g)])


def _asked_goals(st: Mapping[str, Any], g: Mapping[str, Any]) -> list[dict]:
    """The goals ask `g` names that still wait for the operator."""
    asked = {str(x) for x in facts(g).get("goals") or ()}
    return [x for x in waiting_goals(st) if str(x["id"]) in asked]


PROPOSED = _kind(TB.PROPOSED, _decide_proposed)


def standstill_subject(st: Mapping[str, Any]) -> str:
    """The subject of a standstill ask: the ids of the goals that keep the run from settling."""
    return ", ".join(str(g["id"]) for g in GL.holding(st)) or "none in force"


def _facet_lines(st: dict, mp: Mapping, planner: bool) -> list[str]:
    """The open and waiting facets of the open rows, a line each, in the rank in force within a row."""
    out = []
    for r in st["coverage"]:
        if LC.done(r):
            continue
        si = r["scope_item"]
        held = FC.by_rank(st, [(f, s) for f, s in FC.states(st, si, mp) if s in FC.OWES], planner=planner)
        out += [f"{si}: {f.get('id') or f.get('name')} {s}" + (f" ({f.get('origin')})" if s == FC.WAITING else "")
                for f, s in held]
    return out


def standstill_gate(st: dict, mp: Mapping, reasons: Sequence[str], *, planner: bool) -> dict[str, Any]:
    """The run that cannot go on, with the unmet goals, the facets owed and the held rows.
    `reasons`: why nothing starts. `planner`: whether the planner directs the run, whose rank then counts."""
    unmet = GL.holding(st)
    step = ("Nothing left to run: finish, go on or stop? Finish closes out as things stand, go on takes the run up again once "
            "you changed what holds it, stop ends the run. Nothing starts, and "
            + (f"{_many(len(unmet), 'goal')} left unmet." if unmet else "no goal is in force (goal confirm, goal add)."))
    held = [f"{r['scope_item']}: {g['next_step']}" for r in st["coverage"] if (g := LC.row_held(st, r)) is not None]
    ev = GA.gate(STANDSTILL, "coordinator", step, subject=standstill_subject(st))
    ev["facts"] |= {**_goal_facts(unmet), "reasons": _listed(reasons), "facets": _listed(_facet_lines(st, mp, planner)),
                    "held": _listed(held)}
    return ev


def ask_standstill(c: Coordinator, reasons: Sequence[str]) -> None:
    """Put the run's standstill to the operator, again at each one, never beside the same pending ask."""
    with c.store.borrowed() as (st, mp):
        ev = standstill_gate(st, mp, reasons, planner=c.planner_on)
    ask(c, ev, again=True)


STANDSTILL = _kind(TB.STANDSTILL, lambda c, g: Effect())    # its effect is its option's command (`option_command`)


def withdraw_run_asks(c: Coordinator) -> None:
    """Close, undecided, each pending `goals`, `proposed-goals`, `standstill` and `inventory` ask of the run that asks about what no
    longer stands. The next occasion asks again on what stands then."""
    from .gates import recon_over  # gates imports this module
    st = c.store.state
    asks = [g for g in GT.of(st, "coordinator", status="pending") if GOALS.of(g) or PROPOSED.of(g) or STANDSTILL.of(g)
            or INVENTORY.of(g)]
    if not asks:
        return
    at = {GT.identity(g): n for g, n in GT.opened(c.store)} if any(STANDSTILL.of(g) for g in asks) else {}
    for g in asks:
        if GOALS.of(g):
            stale = not _asked_goals(st, g)
        elif PROPOSED.of(g):
            stale = facts(g)["goals"] != [x["id"] for x in proposed_goals(st)]
        elif INVENTORY.of(g):
            stale = _goals_restated(c, g) or GL.phase(st) == GL.WORKING and (
                bool(IV.unfinished_seeds(st)) or any(TR.awaits_scout(st, r["scope_item"]) for r in st["coverage"]))
        else:                       # a standstill gives way to the inventory checkpoint
            stale = (GA.subject(g) != standstill_subject(st) or recon_over(c)
                     or (GT.identity(g) in at and acted_since(c.store, at[GT.identity(g)])))
        if stale and c.apply({"kind": "gate.close", "scope_item": "coordinator", "next_step": g["next_step"]}):
            c.log(f"  the run's {g['ask']} ask is withdrawn, undecided: what it asked about changed")


# The records after a standstill's opening that may let work start (`acted_since`).
_GO_ON_KINDS = ("coverage.set", "steer", "gate.decide", "goal.set", "facet.rule", "facet.answer", "facet.waive")


def _lets_work_start(e: Mapping[str, Any]) -> bool:
    """Whether record `e`, of `_GO_ON_KINDS`, may let work start: a row put back to work, whoever did it, or the
    operator's own steer, answer to a row's gate, new or reopened goal, or word on a facet."""
    if e["kind"] in ("coverage.set", "gate.decide") and e["scope_item"] != "coordinator" and GT.released(e):
        return True
    if e.get("actor") != "operator" or e["kind"] == "coverage.set":
        return False
    match e["kind"]:
        case "gate.decide":
            return e.get("scope_item") != "coordinator"
        case "goal.set":
            return e.get("id") is None or e.get("status") == "open"
        case _:
            return True


def acted_since(store: EventStore, at: int) -> bool:
    """Whether the ledger holds, after position `at` of a standstill ask's opening, a record that may let work start. A
    cool-down cleared on the host is none, so only `stop` or `finish` answers the ask then."""
    return any(_lets_work_start(e) for e in store.log.tail(at, _GO_ON_KINDS))


def option_refusal(store: EventStore, g: Mapping[str, Any], at: int, oid: str) -> str | None:
    """Why option `oid` of ask `g`, opened at ledger position `at`, cannot be picked yet, None when it can."""
    if not (STANDSTILL.of(g) and oid == "go-on") or acted_since(store, at):
        return None
    return ("go on is offered once you changed what holds the run since the ask: reopen a row, answer a row's ask, "
            "add or reopen a goal, steer a row or rule on a facet; else answer finish or stop")


@dataclass(frozen=True)
class OptionCommand:
    """The operator command that an option of the run's asks runs before its decision is recorded."""
    name: str
    args: Mapping[str, Any]
    needed: bool = True         # the option is refused while the command is unavailable; else the decision stands alone


def option_command(st: Mapping[str, Any], g: Mapping[str, Any], oid: str, note: str) -> OptionCommand | None:
    """The command that option `oid` of ask `g` runs, None for an option whose decision is its whole effect."""
    # with no row left to work, only an unmet goal that the ask does not declare met keeps the run from closing out
    if INVENTORY.of(g) and oid == "close-out" and GL.phase(st) == GL.WORKING and LC.all_done(st):
        met = _answered(g)
        return None if met and met.keys() >= {x["id"] for x in GL.holding(st)} else OptionCommand("finish", {"note": note})
    if STANDSTILL.of(g) and oid == "finish":
        return OptionCommand("finish", {"note": note})
    if STANDSTILL.of(g) and oid == "stop":
        return OptionCommand("stop", {}, needed=False)
    if oid == "confirm" and (GOALS.of(g) or PROPOSED.of(g)):
        ids = [x["id"] for x in _asked_goals(st, g)]
        return OptionCommand("goal confirm", {"id": ids}) if ids else None
    return None


# ---------------------------------------------------------------- spawn budget, attempt ceiling: a target's budget


def spawn_budget_gate(si: str, used: int, cap: int) -> dict[str, Any]:
    """Row `si` started `used` fresh sessions without progress, of `cap` at most."""
    return GA.gate(SPAWN, si, f"spawn budget: {used} fresh sessions on {si} without progress, "
                          f"{cap} at most — go on grants another {cap}")


def _decide_spawn(c: Coordinator, g: dict) -> Effect:
    """`go on`: the row gets a fresh spawn budget."""
    def fresh(mem: TargetMemory) -> None:
        mem.kept.fresh_no_progress = 0
    return _decide_hold(c, g, restart=fresh,
                        told="The operator granted another spawn budget." if g.get("note") else "")


SPAWN = _kind(GT.SPAWN_BUDGET, _decide_spawn)


def attempt_ceiling_gate(si: str, used: int, ceiling: int, grant: int) -> dict[str, Any]:
    """Row `si` made `used` attempts, which reaches its `ceiling`: its cap and what was granted since."""
    return GA.gate(CEILING, si, f"attempt ceiling: {used} attempts on {si} reached its ceiling of {ceiling} "
                            f"(its cap and what was granted since) — go on grants another {grant} attempts")


def _decide_ceiling(c: Coordinator, g: dict) -> Effect:
    """`go on`: the row gets as many further attempts as its cap, recorded under who granted them: the operator, or the
    gate policy, which may approve this ask."""
    grant = int(c.store.state["control"]["per_target_attempt_cap"])
    grantor = "policy" if GT.by_policy(g, g["actor"]) else "operator"
    by = CEILING_GRANTORS[grantor]
    return _decide_hold(c, g, {"kind": "coverage.set", "scope_item": g["handler"], "grant_attempts": grant,
                               "grant_by": grantor, "note": f"attempt ceiling raised by {by} (+{grant}){_noted(g)}"},
                        told=f"{by[0].upper()}{by[1:]} raised the attempt ceiling by {grant}." if g.get("note") else "")


CEILING = _kind(GT.ATTEMPT_CEILING, _decide_ceiling)


# ---------------------------------------------------------------- access, choice: what a blocked hand-back asks


def _decide_access(c: Coordinator, g: dict) -> Effect:
    """The row's next session is told the answer. A yes to the run's question for accounts steers the hosts it is
    for."""
    if g["handler"] == "coordinator":
        from .accounts import reached  # accounts imports startup, which imports this module
        return Effect(reached(c, g) if g["status"] == "approved" else ())
    return Effect(told=True, outcome="The access is there." if g["status"] == "approved" else (
        "Not provided: the access is the target's to yield, and asking for it again is refused. Record what needs it as "
        "a dead end whose `unless` says what would bring it (a `judgement` `of: client` when he alone can), and go on with "
        "what does without it. What is ours (a file, a fact, a decision) is asked with "
        'gate_request(kind="operator").'))


ACCESS = _kind(GT.ACCESS, _decide_access)


def _decide_choice(c: Coordinator, g: dict) -> Effect:
    """An option that goes on is told to the row's next session; one that sets the row aside defers it."""
    o = GA.chosen(g)
    picked = o["label"] if o is not None else g["status"]
    if g["status"] != "approved":
        return Effect([LC.by_operator(LC.defer_event(g["handler"], f"set aside by the operator: {picked}" + _noted(g)))])
    return Effect(told=True, outcome=f"The operator chose: {picked}.")


CHOICE = _kind(GT.CHOICE, _decide_choice)


# ---------------------------------------------------------------- target-block: a scout its target blocked


def target_block_gate(si: str, blocked_on: str) -> dict[str, Any]:
    """The scout of `si` is blocked on `blocked_on`, which only the operator can deal with."""
    return GA.gate(TARGET_BLOCK, si, f"the scout of {si} is blocked: {' '.join(blocked_on.split())}",
                   blocked_on=blocked_on)


def _block_answer(g: Mapping[str, Any]) -> str:
    """What the scout that runs once the operator released `target-block` gate `g` is told."""
    on = facts(g).get("blocked_on")
    return "The operator dealt with what the last scout was blocked on" + (f" ({on})" if on else "") + "."


def provided_answer(c: Coordinator, si: str) -> str | None:
    """What a scout that maps `si` again is told of the row's last released `target-block` ask. None for a row without
    one, and while that gate is open: the scout reads the decision itself then."""
    with c.store.pinned():
        asks = [g for g in c.store.projected(GT.HISTORY).approved(handler=si) if TARGET_BLOCK.of(g)]
        if not asks or GT.of(c.store.state, si, step=asks[-1]["next_step"]):
            return None
    return one_line(_block_answer(asks[-1]) + _noted(asks[-1], " The operator's note: {}"))


def _decide_target_block(c: Coordinator, g: dict) -> Effect:
    """`go on`: the row's scout runs again, told the answer."""
    return _decide_hold(c, g, told=_block_answer(g))


TARGET_BLOCK = _kind(GT.TARGET_BLOCK, _decide_target_block)


def row_question(g: Mapping[str, Any]) -> bool:
    """Whether gate `g` is a worker's question to the operator, which the run works past on its other rows."""
    return QUESTION.of(g) and g["handler"] != "coordinator"


# ---------------------------------------------------------------- checkpoint, account: the coordinator's own asks


def checkpoint_gate(spawns: int) -> dict[str, Any]:
    """The run's periodic checkpoint, after `spawns` starts."""
    return GA.gate(CHECKPOINT, "coordinator", f"checkpoint after {spawns} fresh sessions — review progress (magi status), "
                                          "then carry on or stop")


def _decide_checkpoint(c: Coordinator, g: dict) -> Effect:
    """The run's checkpoint is acknowledged either way, so that the next run does not open on it; a denial stops the
    run. A worker's checkpoint is a step of its own."""
    if g["handler"] != "coordinator":
        return Effect(told=True)
    return Effect([{"kind": "checkpoint"}, *([{"kind": "run.stop"}] if g["status"] == "denied" else [])],
                  after=partial(c.gate_state.logged.discard, CHECKPOINT.policy))


CHECKPOINT = _kind("checkpoint", _decide_checkpoint)


def account_gate(cred: Mapping[str, Any]) -> dict[str, Any]:
    """Whether test account `cred`, a row of `cred_approvals`, may be used. The gate's row is the credential."""
    return GA.gate(ACCOUNT, cred["cred"], f"let {cred.get('found_on') or '?'}'s test account {cred['cred']} be used: by "
                                      "the row that created it, and by the other rows once that row releases it",
                   cred=cred["cred"])


def _decide_account(c: Coordinator, g: dict) -> Effect:
    """The decision is recorded on the account's row, whoever gave it: an approval puts the account in use, a denial
    bars it."""
    cred = g["handler"]
    return Effect([GA.cred_set(ACCOUNT.policy, cred, g["status"])]
                  if any(x["cred"] == cred for x in c.store.state["cred_approvals"]) else ())


ACCOUNT = _kind("account", _decide_account)


def _exclusive_stays(ref: object) -> str:
    """What the handler of an `account-exclusive` gate that marked nothing is told."""
    return f"{ref} stays as it is: carry on with the recorded session, or hand back `blocked_on` what you need"


def _decide_account_exclusive(c: Coordinator, g: dict) -> Effect:
    """Approved, the account is made exclusive before the decision is written. The handler is told how it stands."""
    ref = facts(g).get("cred")
    row = find(c.store.state["cred_approvals"], "cred", ref) if isinstance(ref, str) else None
    if g["status"] != "approved" or row is None:
        out = _exclusive_stays(ref)
    elif (why := _mark_exclusive(c, row["cred"])) is not None:
        out = f"{ref} could not be marked exclusive ({why}), so {_exclusive_stays(ref)}"
    else:
        out = (f"{ref} is exclusive now: take it with lease_account; if it is refused while sessions from before end, "
               "hand back waiting_for=\"account\"")
    return Effect(outcome=out, told=True)


def _mark_exclusive(c: Coordinator, ref: str) -> str | None:
    """Make account `ref` exclusive, a provided one in engagement.yaml first, then in the ledger; why it was not, None
    once it is. After a kill between the two, the next pass or run start records what the file holds."""
    provided = (find(c.store.state["cred_approvals"], "cred", ref) or {}).get("found_on") == LS.PROVIDED_FOUND_ON
    try:
        was, wrote = _file_sharing(c, ref, LS.EXCLUSIVE) if provided else (_NO_ENTRY, None)
    except (EngagementError, ValueError, OSError) as e:
        c.log(f"  {ref} not marked exclusive: engagement.yaml did not take it: {e}")
        return str(e)[:200]
    if provided and wrote is None:
        c.log(f"  {ref}: no roe.provided_credentials entry names it: its sharing is the ledger's alone")
    row = find(c.store.state["cred_approvals"], "cred", ref)
    if row is not None and LS.state(c.store.state, row) == LS.EXCLUSIVE:
        return None
    if c.apply({"kind": "account.set", "cred": ref, "sharing": LS.EXCLUSIVE}) is not None:
        return None
    if wrote is None:
        return "the ledger refused it"
    try:                            # an entry that the operator edited since is left as it is
        _back, restored = _file_sharing(c, ref, was, expect=wrote)
    except (EngagementError, ValueError, OSError) as e:
        c.log(f"  {ref}: engagement.yaml not put back after the ledger refused the mark: {e}")
        restored = None
    return "the ledger refused it" + ("" if restored is not None else "; engagement.yaml was left as found")


_NO_ENTRY = object()     # `_file_sharing`: no roe.provided_credentials entry is the credential


def _file_sharing(c: Coordinator, ref: str, sharing: object, *,
                  expect: Mapping[str, Any] | None = None) -> tuple[object, dict | None]:
    """Set `sharing`, None to unset it, on engagement.yaml's entry of `ref`, with `expect` only while the entry is still
    that. Returns its `sharing` before and the entry written; (`_NO_ENTRY`, None) when nothing was."""
    was, wrote = _NO_ENTRY, None
    with edit_engagement(c.eng_dir, None, cfg=c.rt.cfg, source="operator") as ed:
        entry = _provided_entry(ed.doc, ref)
        if entry is not None and (expect is None or entry == expect):
            was = entry.get("sharing")
            if sharing is None:
                entry.pop("sharing", None)
            else:
                entry["sharing"] = sharing
            wrote = copy.deepcopy(entry)
    if wrote is not None and was != sharing:
        c.reload_engagement()
    return was, wrote


def _provided_entry(doc: Mapping[str, Any], ref: str) -> dict | None:
    """The `roe.provided_credentials` entry of engagement.yaml document `doc` that is credential `ref`."""
    roe = doc.get("roe")
    for e in (roe.get("provided_credentials") or []) if isinstance(roe, dict) else []:
        try:
            if isinstance(e, dict) and ProvidedCredential.model_validate(e).ref == ref:
                return e
        except ValidationError:
            continue
    return None


ACCOUNT_EXCLUSIVE = _kind("account-exclusive", _decide_account_exclusive)


def _decide_cred_use(c: Coordinator, g: dict) -> Effect:
    """An approval and the operator's denial are recorded on the credential, for every row. The gate policy's denial is
    this gate's alone, and the next use asks again. A credential decided since the gate opened stays as it is."""
    st = c.store.state
    row = find(st["cred_approvals"], "cred", facts(g).get("cred"))
    if row is None:
        return Effect(told=True)
    ref, status = shown_cred(row)[0], LS.status(st, row)
    if status != "pending":
        return Effect(outcome=f"{ref} was {status} already and stays so: this decision changes nothing of it.", told=True)
    if g["status"] == "approved":
        out = (f"Every row may use {ref} on any host in scope, to check whether it works there too included, unless what "
               "it derives from is denied.")
    elif GT.by_policy(g, g["actor"]):
        return Effect(outcome=f"{ref} stays undecided and no row uses it yet: sent again, the same use is denied again "
                              "while the engagement's terms stand. A use that serves a lead or a finding of the row "
                              'rated high or critical is asked with gate_request(kind="cred-use", cred=<its reference>, '
                              'finding="F-n", next_step=<what the use is for>).', told=True)
    else:
        out = f"{ref} is barred for every row, with all that derives from it."
    return Effect([GA.cred_set(CRED_USE.policy, row["cred"], g["status"])], outcome=out, told=True)


CRED_USE = _kind("cred-use", _decide_cred_use)


def _decide_destructive(c: Coordinator, g: dict) -> Effect:
    """The decision on a removal is also recorded on the cleanup item, where the ledger looks when a worker reports the
    item resolved. Any other destructive gate is its worker's own step."""
    item = FX.gated_item(c.store.state, g)
    return Effect([{"kind": "cleanup.set", "id": item["id"], "removal_decision": g["status"]}]
                  if item is not None and item.get("removal_decision") != g["status"] else (), told=True)


DESTRUCTIVE = _kind("destructive", _decide_destructive)


# ---------------------------------------------------------------- the asks that a guard opens for one run of a command


def _decide_once(c: Coordinator, g: dict) -> Effect:
    """The guard reads the decision from the gate history: an approval passes the command it held once, a denial refuses
    its statements on its row."""
    if g["status"] == "approved":
        return Effect(outcome="Send the same command again, the same way and to the same place: it passes once, and "
                              "any other asks again.", told=True)
    left = ("remove what you created one object at a time, by name, and name what is left" if g["kind"] == "destructive"
            else "name what it leaves untested")
    return Effect(outcome=f"It stays refused on this row: {left} in your hand-back.", told=True)


for _ask in TB.ONCE:
    _kind(_ask, _decide_once)


# ---------------------------------------------------------------- pipeline: a gated pipeline on one seed

def _decide_pipeline(c: Coordinator, g: dict) -> Effect:
    """An approval covers one run, started by the harness or by the session that is told. A denial is final for the
    pipeline on that seed, on every row, and an approval beside it runs nothing. Neither changes the row's state."""
    si, step, f = g["handler"], g["next_step"], facts(g)
    pipeline, seed = f.get("pipeline"), f.get("seed")
    if not pipeline or not seed:
        return Effect(after=lambda: c.log(f"  {si}: the pipeline gate {step[:120]!r} names no pipeline or no seed: it "
                                          "closes, told to no session"))
    if g["status"] != "approved":
        return Effect(after=lambda: c.log(f"  {si}: {pipeline} on {seed} denied by the operator{_noted(g)}"))
    from .targets import inventory_kind  # targets imports this module
    scout = inventory_kind(c, si) is not None
    told = f"The operator approved {pipeline} on {seed}: start it with pipeline_start; the approval covers one run"
    if GT.recorded(c.store, lambda h: bool(h.denied(step=step))):
        return Effect(after=lambda: c.log(f"  {si}: {pipeline} on {seed} approved by the operator{_noted(g)} — a gate "
                                          "of the seed stands denied, which is final for it on every row: no session "
                                          "is told"))
    if GT.driven(g):
        return Effect(after=lambda: c.log(f"  {si}: {pipeline} on {seed} approved by the operator{_noted(g)}: the harness runs it"))
    if scout:
        return Effect(outcome=told + ".", told=True)

    def provided() -> None:
        st = c.store.state
        row = find(st["coverage"], "scope_item", si) or {}
        stays = "" if LC.takes_work(st, row) else f" — the row stays {'held' if LC.row_held(st, row) else LC.state(row)}"
        c.log(f"  {si}: {pipeline} on {seed} approved by the operator{_noted(g)}{stays}")
    return Effect(outcome=told + ".", told=True, after=provided)


PIPELINE = _kind(GT.PIPELINE_RUN, _decide_pipeline)


# ---------------------------------------------------------------- scope, new-host: a destination


def _plausible_destination(host: str) -> bool:
    """False for a name whose last label is a file extension and no TLD, such as `a.map`: the extractor's mistake. Its
    denial records a rule and no entry of engagement.yaml."""
    label = hostname(host).rsplit(".", 1)[-1]
    return not (label in FILE_EXT and label not in KNOWN_TLDS and label not in CC_TLDS)


def _decide_scope(c: Coordinator, g: dict) -> Effect:
    """The decision becomes a standing rule for the destination and an entry of engagement.yaml, recorded before the
    decision itself is. The gate policy's denial records nothing: it answers that one step."""
    si, host, approved = g["handler"], g["host"], g["status"] == "approved"
    # a standing exclusion that nobody decided would refuse every in-scope name that resolves to the address
    if not approved and GT.by_policy(g, g["actor"]):
        return Effect(outcome=f"Nobody answers scope gates in this run, so nothing about {host} was recorded: it stays "
                              "outside the declared scope.", told=True)
    action = "allow" if approved else "deny"
    if any(r.get("host") == host and r.get("action") == action for r in c.store.state.get("scope_rules", [])):
        return Effect(outcome=_scope_ruled(host, approved), told=True)
    try:
        deltas, outcome = record_scope_rule(c.eng_dir, c.store, host, action, cfg=c.rt.cfg, note=f"scope gate on {si}",
                                            source="scope-gate", actor="coordinator",
                                            write_entry=approved or _plausible_destination(host))
    except (Refused, EngagementError, ValueError, OSError) as e:
        c.log(f"  scope rule {action} {host} not recorded: {e}")
        return Effect(outcome=(f"The scope rule for {host} could not be recorded, so scope is unchanged and {host} is "
                               "still refused; the operator adds the rule by hand.") if approved else
                      f"The deny rule for {host} could not be recorded, so scope is unchanged.", told=True)
    for dl in deltas:
        c.log(f"  ledger: {dl}")
    c.log(f"  scope rule: {action} {host}; engagement.yaml: {outcome}")
    c.reload_engagement()
    from .targets import login_only_resume  # targets imports this module
    out = login_only_resume(c, host) if approved else None
    return Effect(outcome=out or _scope_ruled(host, approved), told=True)


def _scope_ruled(host: str, approved: bool) -> str:
    return f"A standing scope rule {'admits' if approved else 'refuses'} {host} from now on."


SCOPE = _kind("scope", _decide_scope)


def new_host_gate(address: str, names: str) -> dict[str, Any]:
    """No row owns `address`, which is on the map and in scope; `names` are its hostnames there."""
    return GA.gate(NEW_HOST, "coordinator", f"new host {address}" + (f" ({names})" if names else "") + ": on the map, in "
                         "scope, no target owns it — make it a target of its own, or leave it", host=address)


def _decide_new_host(c: Coordinator, g: dict) -> Effect:
    """Approved: the host is placed before the decision is written. The operator's choice of `target` makes it a
    target; `vhost` and the gate policy's approval place it as the map does."""
    from .targets import map_offer_left, place_new_host  # targets imports this module
    host, si, address = g["host"], g["handler"], g.get("address")
    if g["status"] != "approved" or c.work.coverage_unit != "host":
        return Effect(told=True)
    if si == "coordinator" and (left := map_offer_left(c, host)) is not None:
        out = left
    else:
        try:
            picked = None if GT.by_policy(g, g["actor"]) else GA.chosen(g)
            out = place_new_host(c, host, address, si, as_target=picked is not None and picked["id"] == "target")
        except (Refused, EngagementError, ValueError, OSError) as e:
            out = f"{host} was not added to scope ({e}). Continue your assignment."
    return Effect(outcome=out, told=True)


NEW_HOST = _kind("new-host", _decide_new_host)


# ---------------------------------------------------------------- the declared kinds

_kind(GT.CRACK, _told)
# every kind a gate is decided as; a gate kind with no decision of its own is told to its session
KINDS: Mapping[str, Kind] = MappingProxyType({
    name: _DECIDED[name] if row.under else _DECIDED.get(name) or Kind(row, _told) for name, row in TB.TABLE.items() if not row.asks})


def kind_of(g: Mapping[str, Any]) -> Kind:
    return KINDS[g.get("ask") or g["kind"]]
