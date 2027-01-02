"""The rows a run starts with, the scouts that map a row, and the rows of a host's leads and a repository's audit
surfaces. docs/architecture/stages.md (The scout) and tracks.md tell the same.

A scout is a work of the pass: its task runs the sessions, and the pass settles what they came to. A row is marked
(`TargetMemoryKept.rescout`) from before its scout starts until that settlement, so a scout that a killed run left
unsettled runs again, and no handler starts on the row before. A scout that reads a part of a row's hosts has no mark.

A scout started here has no handler to hand back to. When its target blocks a scout of the whole row, the row is held by
the `target-block` ask, and once the operator lets it go on a scout maps the row again.

A repository's landing is the record that its scout is over. It is written once, with the gate census read at that
moment, and settled by the surfaces it opens or by having the repository audited whole."""
from __future__ import annotations

import asyncio
import hashlib
import re
from collections.abc import Callable, Collection, Mapping, Sequence
from dataclasses import dataclass
from functools import partial
from typing import TYPE_CHECKING, Any, NamedTuple

from magi.config import defaults as D
from magi.config.schema import no_binding
from magi.mcp import census as CN
from magi.redaction import looks_like_secret, redact_secret_text
from magi.runtime.ending import Ending, WorkResult, limiter_tag
from magi.runtime.prompt import SCOUT_LEAD, SCOUT_LIST, SCOUT_REPOSITORY
from magi.runtime.request import ScoutPart, SessionRequest
from magi.state import changes as CH
from magi.state import closures as CL
from magi.state import db
from magi.state import facets as FC
from magi.state import gates as GT
from magi.state import holds as HD
from magi.state import kinds as K
from magi.state import landing as LD
from magi.state import lifecycle as LC
from magi.state import models as M
from magi.state import picks as PK
from magi.state import placement as PL
from magi.state import rank as RK
from magi.state import rows as RW
from magi.state import supports as SU
from magi.state import tracks as TR
from magi.state.findings import findings, needs_revision, review_pending
from magi.state.fold.coverage import CloseHold, child_refusal, close_hold, close_verdict, operator_held
from magi.state.fold.findings import finding_key
from magi.state.rows import pod_path
from magi.state.text import on_lines

from . import admission as AD
from . import checklists as CHK
from . import directives as DR
from . import driver as DV
from . import gate_kinds as GK
from . import ordering as OR
from . import owed as OW
from . import parts as PT
from . import passes as PS
from . import policy as P
from . import targets as T
from . import tracking as TK
from .chain import ChainWalk, Failed, ended
from .inbox import NO_BRIEF, Brief
from .memory import TargetMemory
from .reconcile import SCOUT, Work
from .stages import checked_skill

if TYPE_CHECKING:
    from .loop import Coordinator


def seed(c: Coordinator) -> None:
    """Record the declared scope and make its targets rows. On a ledger that has its coverage, only split what a kill
    between a scout's settlement and its row's split left whole."""
    c.reload_engagement()                  # engagement.yaml → ledger before the coverage reads its scope
    if c.store.state["coverage"]:
        T.decompose(c)
        return
    if not c.eng.scope.in_:
        raise ValueError("scope.in is empty")
    if not (seeds := T.seedable(c, c.eng.scope.in_)):
        text = (f"scope.in holds no target: {', '.join(f'{e.kind} {e.value}' for e in c.eng.scope.in_)} — nothing is "
                "worked until it names one (a host, a network, a web domain or a repo): `magi scope add in <entry>`, "
                "answer the run's standstill ask with stop, then start the run again")
        c.log(f"  {text}")
        c.journal("run", text)
        return
    T.seed_rows(c, seeds)
    if held_back := OR.waiting(c):         # scope entries ordered after others: no scout yet
        c.log(f"  scope order: {OR.waiting_text(held_back)}")
        c.journal("run", f"scope order — {OR.waiting_text(held_back)}")


def _assignment(st: Mapping[str, Any], si: str) -> str:
    """What the scout of row `si` is assigned, by what the row is."""
    if TR.hostless(st, si):
        return SCOUT_LEAD
    return SCOUT_REPOSITORY if TR.is_repo(st, si) else SCOUT_LIST


LEAD_STOP = ("each lead of the host is answered, and so is what you met there beside them: a finding whose proof is your own output, a "
             "dead end with what you saw, or what it waits for; and the short pass before them recorded")
LEAD_REVISE = ("Close each gap by looking, update the draft under findings/ in place and record the finding again with the "
               "proof that shows it. A gap no look can close is said in the draft.")
LEAD_REFS = ("safe-proof", "settle-by-looking")     # of `external-methodology`: never the pages of the lead's topic, which test


def _lead_objective(c: Coordinator, si: str) -> tuple[str, tuple[str, ...]]:
    """What the scout of picked host row `si` is to end, and the ids it names: what is left open or was sent back, every
    lead when nothing is. What was asked of the row's findings that were sent back comes first."""
    st = c.store.state
    host = PK.host(st, si)
    notes = [M.ReviseNote(file=file, gap=f.get("note") or "").said for file, f in OW.revising_findings(st).items()
             if f.get("scope_item") == si]
    asked = [p for p in host.ends if p.state in (PK.LEFT, PK.BACK)] or list(host.leads)
    return on_lines([
        *(["Findings of this host were sent back:", *(f"- {n}" for n in notes), LEAD_REVISE] if notes else []),
        f"Work {host.host} whole, by looking: end each lead below, and what you meet there beside them.",
        *("- " + (PK.asked({**p.lead, "id": p.id}) if p.lead else f"{p.id}, which an earlier scout met there: {p.title}") for p in asked)
    ]), tuple(p.id for p in asked)


def _pick_class(c: Coordinator, si: str) -> str | None:
    """The stage class that picks the binding of row `si`'s scout: a judgment's (`review`) for a picked host, else its
    role's own."""
    return "review" if TR.hostless(c.store.state, si) else None


def _lead_over(c: Coordinator, si: str, told: Collection[str] | None = None) -> None:
    """Close picked host row `si`, whose scout is over: covered once its leads are answered and nothing is left open,
    else set aside. `told` is what the scout was told of; None asks for no lead that came too late for it."""
    st = c.store.state
    row, host = TR.coverage_row(st, si), PK.host(st, si)
    assert row is not None, "a picked host's row is never removed"
    left = [p.id for p in host.leads if p.state == PK.LEFT]
    # what was picked or sent back while the scout ran keeps the row open for one more scout, which is told of it
    unseen = [p.id for p in host.ends if told is not None and p.id not in told and (
        p.state == PK.BACK or p.state == PK.LEFT and (p.lead.get("lead_by") or {}).get("picked"))]
    verdict = "clean" if all(p.state == PK.CLEAR for p in host.ends) else "exhausted_transient"      # till a finding is accepted
    said = "; ".join(p.said for p in host.ends) + (f". What is not settled stays a lead (lead settle {left[0]} sends another scout)"
                                                    if left else "")
    with c.store.borrowed() as (seen, mp):
        covered = not left and not close_hold(seen, mp, si).left
    close = [] if unseen or LC.done(row) or LC.row_held(st, row) is not None else [
        {"kind": "coverage.close", "scope_item": si, "state": LC.COVERED if covered else LC.DEFERRED,
         "verdict": close_verdict(st, row, None) or verdict, "carried": verdict, "note": redact_secret_text(said)[:500]}]
    with c.memory.changing(si) as mem:
        mem.kept.rescout, mem.kept.revise_notes = False, mem.kept.revise_notes if unseen else []
        # the drafts that no review settled: their review gives the row its verdict, or a scout again
        mem.kept.drafts = [pod_path(finding_key(f)) for f in findings(st) if f.get("scope_item") == si and f.get("draft")
                           and (review_pending(f) or needs_revision(f))]
        c.memory.write(si, close)
    c.log(f"  {si}: {said}" + (f" — another scout goes on with {', '.join(unseen)}, which came too late for this one" if unseen else ""))
    c.journal("target", redact_secret_text(said)[:900], scope_item=si)


@dataclass(frozen=True)
class Scouted:
    """What the work of a scout came to."""
    result: WorkResult | None = None        # of its last session, None when none gave one
    owed: str = ""                          # why the rest of its chain is not run, which leaves the scout owed
    told: frozenset[str] = frozenset()      # the ids its last session was told of


def _asker(c: Coordinator, si: str) -> HD.Asker:
    """Who asks for the start of row `si`'s scout: a first one, or one that runs again after any helper session of the
    row. A picked host's counts as the second kind, which the spend holds too."""
    return HD.Asker.RESCOUT if c.store.runs.helper_count(si) or TR.hostless(c.store.state, si) else HD.Asker.SCOUT


class Given(NamedTuple):
    """What each session of a scout is given."""
    objective: str
    stop: str
    skill: str | None
    refs: Sequence[str]
    told: Brief = NO_BRIEF              # the part of the inbox its first prompt tells
    hosts: tuple[str, ...] = ()         # those it reads, none for a scout of the whole row
    leads: tuple[str, ...] = ()         # the ids its objective names on a picked host


# what the scout of an inventory row whose names are internal reads after the reason (`checklists.inside_line`)
INSIDE = ("Tell these names to nobody outside either: ask no certificate log, archive, search engine, passive source or public "
          "resolver for them, by any tool. `lookup` asks the pod's own resolver. Where this stage is to ask such a source, your "
          "hand-back says that it was not asked.")


def _inside(c: Coordinator, si: str) -> str:
    """What a scout of row `si` is told of its internal names, '' where the engagement counts none."""
    return f"{line[0]} {INSIDE}" if (line := c.checklist_scan.inside.get(si)) else ""


def _given(c: Coordinator, si: str) -> Given:
    """What the scout of the whole row `si` is given, on an inventory row for the stage it is in. The decisions and
    steers in its objective stay owed to the next scout until the backend took the prompt."""
    kind = T.inventory_kind(c, si)
    assignment = _assignment(c.store.state, si)
    obj, stop, skill, refs = P.scout_objective(c.cfg, kind or P.row_unit(c.store.state, c.work, si), si, assignment,
                                               inventory=None if kind is None else c.memory.m(si).kept.inventory_stages)
    leads: tuple[str, ...] = ()
    if assignment == SCOUT_LEAD:
        (obj, leads), stop, skill, refs = _lead_objective(c, si), LEAD_STOP, "external-methodology", list(LEAD_REFS)
    told = c.inbox.scout(si)
    return Given("\n\n".join(x for x in (obj, _inside(c, si), GK.provided_answer(c, si), told.decisions, told.text) if x), stop, skill, refs, told, leads=leads)


def _part(c: Coordinator, si: str, hosts: tuple[str, ...]) -> Given:
    objective = "\n\n".join(filter(None, (PT.assignment(c, si, hosts), _inside(c, si))))
    return Given(objective, D.READING["stop"], D.READING["skill"], D.READING["refs"], hosts=hosts)


async def _scout(c: Coordinator, si: str, binding: str, asker: HD.Asker, hops: list[dict[str, Any]],
                 give: Callable[[], Given]) -> Scouted:
    """Run the sessions of a scout on row `si` down its chain, from `binding`, whose slot the pass has counted. The hops
    go to `hops`, which the pass records as it settles the scout."""
    start, assignment, given = AD.Start(asker, si), _assignment(c.store.state, si), give()
    skill, refs = checked_skill(c, si, given.skill, list(given.refs), "default objective")
    walk = ChainWalk(c.capacity, "scout", hops.append, scope_item=si, cls=_pick_class(c, si))
    named = f"scout {si}" + (f", {len(given.hosts)} host(s) from {given.hosts[0]}" if given.hosts else "")

    def first_sent(wid: str, sent: bool) -> None:
        """Record what the prompt carried of the inbox as told, once the backend took it (`sent`)."""
        if given.told.told or given.told.steers:
            c.inbox.brief_sent(si, wid, sent, given.told)

    told = set[str]()

    async def session(b: str, held: bool) -> WorkResult | Failed[WorkResult]:
        told.clear()
        told.update(given.leads)
        c.log(f"  {named} on {b} ({P.class_note(c.cfg, 'scout', walk.cls)}): {given.objective[:80]}")
        return ended(asker, await c.run_worker(
            SessionRequest(part=ScoutPart(assignment=assignment, first_sent=first_sent,
                                          steer_claim=CHK.opened_since(c, si, told), hosts=given.hosts),
                           objective=given.objective, stop_condition=given.stop, scope_item=si, skill=skill, skill_refs=refs,
                           assignment_extra=walk.carry(),
                           on_event=c.telemetry.sink("|".join((f"{SCOUT}{si}", *given.hosts[:1])))),
            b, reserved=held, note=walk.note(b, "this scout"), asker=asker))

    came = await walk.run(session, label=named, log=c.log, binding=binding, reserved=True,
                          refusal=lambda: AD.refusal(c, start))
    r, owed = came.result, "" if came.refused is None else str(came.refused)
    if r is not None and r.status is Ending.NOT_STARTED:
        owed = r.error or "the run is stopping"
    return Scouted(r, owed, frozenset(told))


def _came(c: Coordinator, si: str, hops: Sequence[dict[str, Any]], work: Work) -> Scouted | None:
    """What the ended scout `work` of row `si` came to, once its hops and its summary are recorded. None when it was cut
    its chain was not run whole, or its runner was lost: the row stays as it is, and a scout runs on it again."""
    if hops:
        c.apply_many(hops)
    if work.task.cancelled():
        return None
    if (raised := work.task.exception()) is not None:
        c.log(f"  scout {si} failed: {type(raised).__name__}: {raised}")
        out = Scouted()
    else:
        out = work.task.result()
    if out.result is not None:
        c.unavailable(out.result)
    DV.sweep(c, now=True)
    if out.owed:
        c.log(f"  scout {si}: {out.owed} — the rest of its chain is not run, its scout stays owed")
        return None
    if out.result is not None and out.result.status is Ending.UNAVAILABLE:       # the next start waits for it
        return None
    if (r := out.result) is not None and r.cause in ("work", "operator"):
        if summary := ((r.handback or {}).get("summary") or r.last_text or "").strip():
            c.journal("session", f"scout {si}: {summary[:600]}", scope_item=si)
        c.log(f"  scout {si}: {r.status}{limiter_tag(r.limiter)}")
    return out


def _unscouted(out: Scouted) -> tuple[M.Cause, str] | None:
    """Whose doing it is that a scout did not do its work, and why. None when its last session ended for the work's
    cause or the operator's."""
    if (r := out.result) is None:
        return "harness", "its scout's session did not start (coordinator.log names the failure)"
    if r.cause in ("work", "operator"):
        return None
    return r.cause or "harness", (f"its scout's sessions ended for the {r.cause}'s cause ({r.status}) and no binding of the "
                                  "scout chain is left")


def _closed_group(c: Coordinator, si: str, hb: Mapping[str, Any]) -> bool:
    """Close the host that hand-back `hb` says began to refuse us, with its group. False when it names none, or one that
    is closed already."""
    host = hb.get("blocked_host")
    closing = CL.closing(c.store, host, hb.get("blocked_on") or "", si) if host else []
    return bool(closing) and c.apply_many(closing) is not None


def _scout_ended(c: Coordinator, si: str, asker: HD.Asker, hops: Sequence[dict[str, Any]], work: Work) -> None:
    """Settle the scout `work` of the whole row `si`: it mapped nothing (`_not_scouted`), its target blocked it, which
    holds the row, its path is down, or it ends the row's inventory stage or its wait."""
    if (out := _came(c, si, hops, work)) is None:
        return
    if (why := _unscouted(out)) is not None:
        _not_scouted(c, si, asker, *why)
        return
    r = out.result
    assert r is not None                                   # else `_unscouted` says so
    hb, listed = r.handback or {}, RW.container_kind(c.store.state, si) is not None
    blocked, host = hb.get("blocked_on") or "", hb.get("blocked_host")
    if _closed_group(c, si, hb):
        if listed:              # the row stays marked and no ask opens: a scout goes on with the hosts that are left
            return
        blocked += f" (it is closed: `{CL.OPENS} {host}` first, then go on)"
    if blocked and not (host and listed):
        if not GK.hold(c, GK.target_block_gate(si, blocked)):       # a row that cannot be held goes on
            _scouting_over(c, si)
    elif listed and (su := c.store.read(lambda st, mp: SU.down(st, mp, si))) is not None:    # the row stays marked: a scout runs again once the path is up
        c.log(f"  scout {si}: the path of {su} is down, so what it did not find says nothing")
    elif T.inventory_kind(c, si) is None and not _asks(c, si):
        _scouting_over(c, si, out.told)
    elif r.status is Ending.PARKED or T.inventory_kind(c, si) is None:     # owed until the gate is decided, and nothing failed
        with c.memory.changing(si) as mem:
            mem.kept.rescout = False
    else:
        _stage_ended(c, si, f"its scout was blocked: {blocked}" if blocked else
                     "" if r.status is Ending.HANDBACK else "its scout ended with no hand-back")


def _asks(c: Coordinator, si: str) -> bool:
    """Whether row `si`, a network's or a picked host's with an unanswered lead, has a gate that is undecided, or decided
    with no session told."""
    st = c.store.state
    gates = GT.of(st, si)
    return any(map(GT.parks, gates)) if RW.container(si) == "cidr" else bool(gates) and bool(PK.unended(st, si))


def _scouting_over(c: Coordinator, si: str, told: Collection[str] | None = None) -> None:
    """End the wait of row `si` for its scout: a picked host's row closes, any other loses its mark. A network's then closes
    once its hosts are placed (`_hosts_placed`), and another container is split."""
    st = c.store.state
    if TR.hostless(st, si):
        _lead_over(c, si, told)
        return
    with c.memory.changing(si) as mem:
        mem.kept.rescout = False
        if RW.container(si) == "cidr":
            mem.kept.inventory_stages = 1
    T.decompose(c, si)


def _failed(c: Coordinator, mem: TargetMemory, failed: str) -> bool:
    """Count the end of a scout's work on an inventory row, and whether its retries are spent with it. `failed` says why
    the work was not done, and "" starts the count again."""
    spent = bool(failed) and P.retries_spent(mem.kept.errors + 1)
    mem.kept.errors = mem.kept.errors + 1 if failed and not spent else 0
    return spent


def _stage_ended(c: Coordinator, si: str, failed: str) -> None:
    """Count the inventory stage of container row `si` as done, or leave it to run again when `failed` says why it is
    not. Past its retries the row is held by a `fault` ask."""
    kind = T.inventory_kind(c, si)
    assert kind is not None                                # its caller's condition
    with c.memory.changing(si) as mem:
        mem.kept.rescout = False
        at, spent = mem.kept.inventory_stages, _failed(c, mem, failed)
        mem.kept.inventory_stages = at + (not failed)
    # a row the operator held or closed while the session ran stays as he left it
    if spent and TK.inventory_owed(c, si):
        GK.hold(c, GK.fault_gate(si, "work", f"inventory stage {at + 1} of {P.inventory_stages(c.cfg, kind)}: {failed}, "
                                             "past its retries"))


# ---------------------------------------------------------------- the hosts of a seed, read in parts

def read_parts(c: Coordinator, si: str) -> bool:
    """Start scouts on parts of the hosts due in container row `si`, once no run that a session waits for is owed, and
    close the row when nothing of it is left. Whether it still waits."""
    c.scan_checklists()         # opens the steps of a row made since the last scan, whose runs come before the reading
    if AD.refusal(c, AD.Start(HD.Asker.SCOUT, si)) is not None or DV.holds(c, si, FC.by_run):
        return True
    due, asker = RK.due(c.store, si), _asker(c, si)
    # handlers, the harness's runs and parts share the one limit
    limit = int(c.store.state["control"]["max_concurrent_handlers"])
    while (len(c.running) + len(c.effects.driving) + sum(bool(w.hosts) for w in c.effects.works.values()) < limit
           and (part := PT.cut(due, c.store.ranking(), PT.held(c)))):
        if AD.refusal(c, AD.Start(asker, si)) is not None:
            return True
        hops: list[dict[str, Any]] = []
        if (bc := _binding(c, si, hops)) is None:
            return not _not_scouted(c, si, asker, "harness", "no scout binding could serve its scout")
        if bc.name in c.capacity.unavailable():
            return True
        hosts = tuple(h.host for h in part)
        c.effects.start(Work(f"{SCOUT}{si}|{hosts[0]}", partial(_scout, c, si, bc.name, asker, hops, partial(_part, c, si, hosts)),
                             slot=bc.name, settle=partial(_part_ended, c, si, hops), hosts=hosts))
    if due or PT.held(c, si) or DV.owed(c, si, FC.by_run):
        return True
    _close(c, si)
    return False


def _hosts_placed(c: Coordinator, si: str) -> None:
    """Close network row `si`, whose scout is over, unless hosts of it still wait for a row of their own."""
    if not T.placing(c, si):
        _close(c, si)


def _part_ended(c: Coordinator, si: str, hops: Sequence[dict[str, Any]], work: Work) -> None:
    """Settle the scout `work` that read a part of row `si`. A host left without a reading stays due, and a part that
    leaves every host due is a failure of the row's work."""
    if (out := _came(c, si, hops, work)) is None:
        return
    hb = (out.result.handback if out.result is not None else None) or {}
    _closed_group(c, si, hb)
    done = bool({*work.hosts} - {h.host for h in RK.due(c.store, si)})
    cause, why = _unscouted(out) or ("work", "its scout left none")
    if not done and (blocked := hb.get("blocked_on")):
        why = f"its scout was blocked: {blocked}"
    with c.memory.changing(si) as mem:
        spent = _failed(c, mem, "" if done else why)
    if spent and TK.inventory_owed(c, si):
        GK.hold(c, GK.fault_gate(si, cause, f"no reading of {len(work.hosts)} host(s) from {work.hosts[0]}, past its "
                                              f"retries: {redact_secret_text(why)[:300]}"))


def _close(c: Coordinator, si: str) -> None:
    """Close container row `si` as enumerated, and its wait for a scout with it, set aside while anything of it is open or
    waiting. Outside an inventory nobody is to settle what is left on a network, a host the operator gave no row among it, so
    its row ends as a split one does. A close
    that the ledger refuses holds the row for the operator."""
    with c.store.borrowed() as (st, mp):
        hold = close_hold(st, mp, si)
    by_map, aside = not T.by_inventory(c), f"; set aside holding {hold.left} open or waiting" if hold.left else ""
    out = by_map and T.left_out(c, si)
    note = ("the operator left the hosts mapped inside it past its bound without a row" if out else
            "each host mapped inside it is a target of its own" if by_map else
            f"{c.store.inventory.tally(RW.own_names(st)).awaiting} asset(s) of the inventory await a promotion (magi inventory promote)")
    if by_map and (hold.left or hold.alone or out):
        closed = T.set_network_aside(c, si, f"{note}{aside}")
    else:
        with c.memory.changing(si) as mem:
            mem.kept.rescout = False
            if by_map:                      # one opened again is scouted again
                mem.kept.inventory_stages = 0
            closed = c.memory.write(si, [LC.enumerated_event(si, f"enumerated: {note}{aside}", covered=not hold.left)])
    if not closed:
        why = ("every step of it is ruled out, so its close is the operator's (/close)" if hold.alone
               else "the ledger refused its close (coordinator.log names the refusal)")
        GK.hold(c, GK.fault_gate(si, "harness", f"its hosts are recorded and {why}"))


CLOSED_ASIDE = PS.Declared(frozenset(K.KINDS))       # what settles a facet may be any record


def _close_aside(c: Coordinator) -> None:
    """Close covered each row that `_close` set aside, once nothing of it is open or waiting. One that the operator
    closed or deferred himself stays as he left it."""
    def read(lent: PS.Read, _moved: CH.Changes) -> list[str]:
        return [r["scope_item"] for r in lent.st["coverage"]
                if (LC.state(r), r.get("verdict")) == (LC.DEFERRED, LC.ENUMERATED) and not r.get(LC.BY_OPERATOR)
                and close_hold(lent.st, lent.mp, r["scope_item"]) == CloseHold("", alone=False)]

    def act(over: list[str]) -> bool:
        for si in over:
            _close(c, si)
        return True
    c.steps.run(CLOSED_ASIDE, read, act)


def _not_scouted(c: Coordinator, si: str, asker: HD.Asker, cause: M.Cause, why: str) -> bool:
    """Settle a scout that mapped nothing, and whether that holds the row. A row scouted before, or an open one that no
    handler works, is held with its mark standing, so its release runs the scout. Any other goes on with what is mapped."""
    st = c.store.state
    if asker is HD.Asker.RESCOUT or TK.no_handler(c, si, st) and LC.takes_work(st, TR.coverage_row(st, si) or {}):
        return GK.hold(c, GK.fault_gate(si, cause, f"{why}, and the row still waits for it"))
    c.telemetry.log_once(f"  {si}: {why} — the row goes on with what is mapped")
    _scouting_over(c, si)
    return False


# ---------------------------------------------------------------- tracks

async def track_stage(c: Coordinator) -> bool:
    """The pass's step for the scouts, the audit surfaces and the rows of leads. True while a row waits for a scout or
    for the reading of its hosts, or a landing for the planner."""
    pending = TK.pending(c)
    over = _scout_hosts(c, [si for si, s in pending.items() if s == "scout"])
    ready = [si for si, s in pending.items() if s == "ready"] + [si for si in over if TK.cut(c, si)]
    if ready:
        await assign_tracks(c, ready)
    landed = settle_landings(c)
    lead_rows(c)
    reading = [(read_parts if T.by_inventory(c) else _hosts_placed)(c, si) for si, s in pending.items() if s == "read"]
    _close_aside(c)
    return landed or any(reading) or any(s in ("scout", "wait") and si not in over for si, s in pending.items())


# what says which leads owe a row, and whether their host row takes one now
LEAD_ROWS = PS.Declared(frozenset({"coverage", db.GATES, "findings", "attempts", "dead_ends", "handlers",
                                   "target_memory", "scope", PL.ADDRESSES}), inputs=T.by_inventory)


def lead_rows(c: Coordinator) -> None:
    """Open a row for each lead that a host's row owes and that has none, unless the host takes no child row at the
    moment. Nothing else opens the row of a lead, and the ledger asks `child_refusal` again in the write."""
    def read(lent: PS.Read, _moved: CH.Changes) -> dict[str, list[str]]:
        st = lent.st
        return {h: ids for h, ids in FC.rows_due(st).items()
                if child_refusal(st, h) is None and not TK.no_handler(c, h, st)}

    def act(due: dict[str, list[str]]) -> bool:
        made = [c.apply({"kind": "coverage.tracks", "scope_item": h, "tracks": [TR.lead_slug(i) for i in ids],
                         "added": {TR.lead_slug(i): f"lead {i}" for i in ids}}) for h, ids in due.items()]
        return None not in made
    c.steps.run(LEAD_ROWS, read, act)


def _unsettled(c: Coordinator, st: dict, h: str, landing: dict) -> list[str] | None:
    """The surfaces that settling the landing of repository row `h` still opens, cut to the room it has. [] when the
    repository has no surface at all and is to be audited whole, None when the landing is settled."""
    if c.memory.m(h).kept.audited_whole:
        return None
    new = [s for s in landing.get("proposed") or {} if TR.coverage_row(st, TR.track_key(h, s)) is None]
    if new:
        dropped = TK.dropped(c.store, h)
        new = [s for s in new if s not in dropped]
    room = TR.room(st, h) or 0
    if new[room:]:
        c.telemetry.log_once(f"  tracks {h}: a repository holds {TR.SURFACES_MAX} surfaces: left out {', '.join(new[room:])}")
    return new[:room] or (None if TR.track_rows(st, h) else [])


def settle_landings(c: Coordinator) -> bool:
    """Settle each open landing, and whether one waits for the planner, who has still to read it or whose card for the
    repository is undecided. One on a row that the operator holds or set aside waits for his /reopen."""
    if not TK.enabled(c):
        return False
    st = c.store.state
    directed = TK.surfaces_directed(c)
    waiting = False
    for h, landing in LD.landings(c.store).items():
        if (TR.coverage_row(st, h) is None or operator_held(st, h)
                or (new := _unsettled(c, st, h, landing)) is None):
            continue
        if directed and (DR.awaits_reading(c, TK.SURFACE, landing["seq"], landing["ts"]) or h in TK.carded(c)):
            waiting = True
        else:
            _settle(c, h, landing, new)
    return waiting


def _settle(c: Coordinator, h: str, landing: dict, new: list[str]) -> None:
    """Open the surfaces `new` of repository row `h`, or, with none, have it audited whole. A write the store refuses,
    such as on a row the operator held meanwhile, leaves the landing to a later pass."""
    if new:
        c.apply({"kind": "coverage.tracks", "scope_item": h, "tracks": new, "added": _sink_reasons(c, h, landing, new)})
        return
    with c.memory.changing(h) as mem:
        mem.kept.audited_whole = True
    if c.memory.m(h).kept.audited_whole:
        c.log(f"  {h}: no audit surface — the repo is audited whole")


def _binding(c: Coordinator, si: str, hops: list[dict[str, Any]]) -> P.BindingChoice | None:
    """The binding the next scout of row `si` starts on, its hops added to `hops`. None, which the log tells, when none
    can serve it."""
    bc = ChainWalk(c.capacity, "scout", hops.append, scope_item=si, cls=_pick_class(c, si)).pick()
    if bc is None:
        c.telemetry.log_once("  scout stage skipped: " + (no_binding(c.cfg, ("scout",)) or "no binding available for scouts"))
    return bc


def _scout_hosts(c: Coordinator, items: list[str]) -> list[str]:
    """Start a scout on each of `items`, its row marked first, and return the rows that no binding can serve and that go
    on with what is mapped. A start the admission refuses leaves its row waiting as it is."""
    unserved: list[str] = []
    for si in items:
        if not RW.takes_scout(c.store.state, si):   # its host became a target meanwhile, or an earlier run marked it
            _scouting_over(c, si)
            continue
        asker = _asker(c, si)
        if AD.refusal(c, AD.Start(asker, si)) is not None:
            continue
        hops: list[dict[str, Any]] = []
        bc = _binding(c, si, hops)
        if bc is not None and bc.name in c.capacity.unavailable():
            continue
        with c.memory.changing(si) as mem:
            mem.kept.rescout = True
        if bc is None:
            if not _not_scouted(c, si, asker, "harness", "no scout binding could serve its scout"):
                unserved.append(si)
            continue
        if c.memory.m(si).kept.rescout:         # the store refuses the mark of a row that got a track meanwhile
            c.effects.start(Work(f"{SCOUT}{si}", partial(_scout, c, si, bc.name, asker, hops, partial(_given, c, si)), slot=bc.name,
                                 settle=partial(_scout_ended, c, si, asker, hops)))
    if items:           # before the pass awaits, as a scout's first message, built then, lists its row's recon steps
        c.scan_checklists()
    return unserved


CENSUS_FACET = "unauthorised write: {path}"       # the facet of an entry point that writes with no authorization idiom
SINK_REASON = "its gate census counted {counts}; gate_census names the files with the most"    # a sink surface's reason


async def _censuses(c: Coordinator, repos: list[str]) -> dict[str, CN.Census]:
    """The gate census of each of `repos` with room for a surface, read from the pod now. A repository with no checkout,
    or with neither an entry point nor a sink, has none, nor has one that could not be read."""
    out: dict[str, CN.Census] = {}
    if c.roe_hold() is not None:
        return out
    st = c.store.state
    for h in repos:
        if not TR.room(st, h):
            continue
        try:
            found = await asyncio.to_thread(CN.census, c.exec(), h, "", CN.own_idioms(TK.components(c, h)))
        except Exception as e:  # noqa: BLE001 - without a census the landing records none
            c.log(f"  gate census of {h} not read: {e}")
            continue
        if found is not None and (found.rows or found.sinks):
            out[h] = found
            c.log(f"  gate census of {h}: {len(found.rows)} entry-point file(s), {len(found.ungated)} writing with no "
                  "authorization idiom" + ("" if found.modelled else " (no idiom counted in any file)")
                  + "".join(f"; {s.kind} sinks: {s.hits}" for s in found.sinks))
    return out


def _facet_path(path: str) -> str:
    """Entry-point file `path` as a facet names it. A directory may be a business module's name, which is never recorded
    as it is, so each is written as its words in lower case, as `tracks.module_slug` does."""
    *dirs, name = path.split("/")
    return "/".join([*("-".join(re.findall(r"[a-z0-9]+", d.lower())) or "_" for d in dirs), name])


def _module_facets(m: CN.Module) -> list[str]:
    """The facets the surface of module `m` opens with, one per entry point that writes with no authorization idiom. A
    path that reads as a secret gets none, since the ledger would refuse the whole record."""
    alike: dict[str, dict[str, str]] = {}
    for r in m.ungated:
        alike.setdefault(_facet_path(r.path), {})[r.path] = hashlib.sha256(r.path.encode()).hexdigest()
    # paths that word alike are told apart by the first digits of their digest, as many as that takes
    suffix: dict[str, str] = {}
    for digests in (g for g in alike.values() if len(g) > 1):
        n = next(n for n in range(6, 65) if len({h[:n] for h in digests.values()}) == len(digests))
        suffix |= {p: f"~{h[:n]}" for p, h in digests.items()}
    paths = (_facet_path(r.path) + suffix.get(r.path, "") for r in m.ungated)
    return [n for p in paths if not looks_like_secret(n := CENSUS_FACET.format(path=p))]


def landing_event(c: Coordinator, h: str, census: CN.Census | None) -> dict[str, Any]:
    """The record of repository row `h`'s landing, with what its gate `census` counted, None when none was read. It
    names a module by its slug and gives a sink surface's counts with no path, as a directory may be a module's name."""
    ev: dict[str, Any] = {"kind": LD.KIND, "scope_item": h}
    if census is None:
        return ev
    st = c.store.state
    have = {t["track"] for t in TR.track_rows(st, h)}
    # a facet closed as guarded counts one attempt, and half the row's attempts are left for the surface's own work
    most = max(1, st["control"]["per_target_attempt_cap"] // 2)
    mods = [m for m in census.modules() if m.surface not in have]
    fields = {"proposed": {s.surface: s.text(paths=False) for s in census.sinks if s.surface not in have},
              "modules": {m.surface: {"files": m.files, "gates": m.gates, "writes": m.writes, "ungated": len(m.ungated)}
                          for m in mods},
              "unmodelled": bool(mods) and not census.modelled,
              "facets": {m.surface: names[:most] for m in mods if (names := _module_facets(m))}}
    return ev | {k: v for k, v in fields.items() if v}


async def assign_tracks(c: Coordinator, repos: list[str]) -> None:
    """Record the landing of each of `repos`, whose scout is over, with the gate census read for it. One that has a
    landing keeps it."""
    todo = [h for h in repos if LD.scouted(c.store, h) is None]
    census = await _censuses(c, todo)
    for h in todo:
        c.apply(landing_event(c, h, census.get(h)))
    if TK.surfaces_directed(c):
        for h in repos:
            c.log(f"  {h}: landed — the planner opens its audit surfaces; its gate census's settle once it has "
                  "read the landing")


def _sink_reasons(c: Coordinator, h: str, landing: dict | None, kept: list[str]) -> dict[str, str]:
    """The reason each sink surface `kept` of row `h` is recorded with: its counts from the landing, with no path, since
    a stage's objective carries the reason."""
    out = {slug: SINK_REASON.format(counts=counts)
           for slug, counts in ((landing or {}).get("proposed") or {}).items() if slug in kept}
    for slug, why in out.items():
        c.log(f"  tracks {h}: the gate census proposes {slug}: {why}")
    return out



