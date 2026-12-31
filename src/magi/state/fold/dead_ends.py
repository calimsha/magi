"""What the ledger records of dead ends, the routes a session found to lead nowhere
(docs/architecture/stages.md, "Dead ends"). `state/dead_ends.py` defines their statuses.

- A claim stands once another session records a dead end that `confirms` it.
- A conditional dead end (`unless`) neither confirms a claim nor is confirmed: it waits for a record that
  meets one of its conditions, each with an entry of what it waits for (`awaits`), and its facet is dormant until then.
  The pass meets a right, a port and a scope that shows (`state/waits.py`); anybody names the record that meets any.
- A finding refutes a dead end, so the refutation is recorded with the finding (`dead_ends.refute`)."""
from __future__ import annotations

from .. import access as AC
from .. import attempts as AT
from .. import dead_ends as DE
from .. import facts as FT
from .. import models as M
from .. import rows as RW
from .. import waits as WT
from ..attempts import facet_name
from ..kinds import COORDINATOR
from ..refusal import Refused
from ..secret_gate import shown_cred
from .findings import named, resolve, settling
from .registry import (
    Projected,
    Worker,
    admit,
    admit_projected,
    fold,
    handler_row,
    hydrates,
    key,
    observes,
    planner_kind,
    worker_kind,
    writer,
)


def _deadend_scout(st: dict, mp: dict, ev: M.DeadendAdd, w: Worker) -> None:
    """A scout's dead end is about its picked host alone: it neither generalizes nor confirms a claim."""
    named = [*ev.facets, *([ev.facet] if (ev.facet or "").upper().startswith("F-") else [])]
    if settling(st, w, ev.target, named) and (ev.generalizes or ev.confirms):
        raise Refused("a scout's dead end is about its host alone: record it without generalizes and confirms")


worker_kind("deadend.add", target="target", helpers=("scout",), shared_address=True, check=_deadend_scout)


def _confirmable(st: dict, ev: M.DeadendAdd) -> None:
    """Refuses a `confirms` that is not the word of another session, shown the claim, on a claim that has no
    condition."""
    if not DE.is_claim(st, ev.deadend_kind):
        raise Refused(f"only a structural dead end confirms {ev.confirms} — a transient one records on its own")
    claim = RW.find(st["dead_ends"], "id", ev.confirms)
    if claim is None:
        raise Refused(f"no dead end {ev.confirms} — confirms names the id of a claim your brief lists")
    if ev.unless or claim.get("unless"):
        raise Refused(f"confirms {ev.confirms}: a dead end recorded with `unless` waits for its condition — it is met, "
                      "refuted or lifted, never confirmed, and it confirms no claim")
    if claim["status"] != DE.CLAIMED:
        raise Refused(f"{ev.confirms} is no claim to confirm any more: {DE.status_of(claim)} — record what you saw "
                      "yourself without confirms")
    if not DE.reaches(claim, ev.target):
        raise Refused(f"{ev.confirms} is a claim on {claim['target']} that does not generalize — only a session on "
                      "that target confirms it")
    if claim.get("created_by") == ev.actor:
        raise Refused(f"{ev.confirms} is your own claim — another session confirms it")


@admit("deadend.add")
def _deadend_admit(st, mp, ev: M.DeadendAdd) -> M.DeadendAdd:
    """The id is stamped here, so a replay never allocates one. A session names facets only of its own row,
    not in a dead end it records on another, such as a track's on its host row."""
    if ev.confirms is not None:
        _confirmable(st, ev)
    if any((ev.unless, ev.awaits, ev.facet, ev.severity)) and not all((ev.unless, ev.facet or ev.facets, ev.severity)):
        raise Refused("unless, awaits, facets and severity come together: the conditions under which the claim falls, what "
                      "each waits for, the facets of the target it closes and the severity its objective would have")
    if len(ev.awaits) != len(ev.unless):
        raise Refused(f"`awaits` says what each condition of `unless` waits for, one entry a condition in their order: "
                      f"{len(ev.unless)} condition(s), {len(ev.awaits)} of `awaits`")
    if (ev.facets or ev.facet is not None) and ev.stamp is not None and ev.stamp.row != ev.target:
        raise Refused(f"a dead end names facets of {ev.target} only from that row's session: record it without "
                      "facets, facet and unless, or on your own row")
    return ev.model_copy(update={"id": DE.dead_end_id(len(st["dead_ends"]) + 1),
                                 "facet": facet_name(ev.facet) if ev.facet else None})


@fold("deadend.add", dead_ends=lambda st, mp, ev: [x for x in (ev.id, ev.confirms) if x])
def _deadend(st, mp, ev: M.DeadendAdd, ts: str) -> str:
    """A dead end that confirms a claim stands at once, and the claim with it. `recorder_row` is the row whose
    handler row lists the claim once it lapses (`dead_ends.unconfirmed`)."""
    des = st["dead_ends"]
    row = {"objective": ev.objective, "failure_signature": ev.failure_signature, "target": ev.target,
           "generalizes": ev.generalizes, "kind": ev.deadend_kind, "why": ev.why, **({"name": ev.name} if ev.name else {}),
           **({"unless": ev.unless, "severity": ev.severity} if ev.unless else {}),
           **({"awaits": [_entry(n, w) for n, w in enumerate(ev.awaits, 1)]} if ev.awaits else {}),
           **({"facet": ev.facet} if ev.unless and ev.facet else {}),
           **({"facets": list(dict.fromkeys(ev.facets))} if ev.facets else {})}
    shown = f"{ev.target} [{ev.deadend_kind}{',generalizes' if ev.generalizes else ''}] {ev.objective!r}"
    confirmed = RW.find(des, "id", ev.confirms) if ev.confirms else None
    if confirmed is not None:
        confirmed["status"] = DE.STANDING
    status = DE.CLAIMED if DE.is_claim(st, ev.deadend_kind) and not ev.confirms else DE.STANDING
    des.append({"id": ev.id, **row, "status": status, "created_by": ev.actor,
                "recorder_row": handler_row(ev) or ev.target})
    return (f"deadend {ev.id} {shown}: {status}" + (f"; {ev.confirms} now stands" if confirmed is not None else "")
            + (f"; closed unless {DE.unless_words(row)}" if ev.unless else ""))


def _entry(n: int, w: M.Wait) -> dict:
    """What condition `n` of a dead end waits for, as its row keeps it."""
    return {"condition": n, **w.model_dump()}


def _words(text: str) -> str:
    """`text` without case or spacing: two conditions that read the same are one."""
    return "".join(text.split()).casefold()


@admit("deadend.condition")
def _condition_admit(st, mp, ev: M.DeadendCondition) -> M.DeadendCondition:
    """The condition says what it waits for. The first names the facet of the target's row it closes and the severity its
    objective would have; a later one names neither, since they are the dead end's by then."""
    d = RW.find(st["dead_ends"], "id", ev.deadend)
    if d is None:
        raise Refused(f"no dead end {ev.deadend}")
    if d["status"] in DE.OPEN:
        raise Refused(f"{ev.deadend} is {DE.status_of(d)}: an open route takes no condition")
    if ev.awaits is None:
        raise Refused("`awaits` says what the condition waits for: a right, a port, the scope or a judgement")
    held = d.get("unless") or []
    if len(held) >= M.UNLESS_MAX:
        raise Refused(f"{ev.deadend} holds {M.UNLESS_MAX} conditions already: {DE.unless_words(d)}")
    if (n := next((i for i, u in enumerate(held, 1) if _words(u) == _words(ev.unless)), None)) is not None:
        raise Refused(f"{ev.deadend} holds that condition already, as ({n}) {held[n - 1]}")
    if held:
        if ev.facet is not None or ev.severity is not None:
            raise Refused(f"{ev.deadend} holds a condition already, so its facet ({d.get('facet') or ', '.join(d.get('facets') or ())}) and its severity "
                          f"({d['severity']}) are the dead end's: give the condition alone")
        return ev
    if ev.facet is None or ev.severity is None:
        raise Refused(f"{ev.deadend} holds no condition yet: its first comes with `facet`, the facet of "
                      f"{d['target']} it closes, and `severity`, the severity its objective would have")
    return ev.model_copy(update={"facet": facet_name(ev.facet)})


@fold("deadend.condition", dead_ends=key("deadend"))
def _condition(st, mp, ev: M.DeadendCondition, ts: str) -> str:
    """The condition makes the dead end conditional and its facet dormant; its status stays as it was."""
    d = RW.find(st["dead_ends"], "id", ev.deadend)
    assert d is not None  # admission checked
    d["unless"] = [*(d.get("unless") or ()), ev.unless]
    if ev.awaits is not None:
        d["awaits"] = [*(d.get("awaits") or ()), _entry(len(d["unless"]), ev.awaits)]
    if ev.facet is not None:
        d["facet"], d["severity"] = ev.facet, ev.severity
    n, said, waits = DE.conditions(d)[-1]
    return (f"deadend {ev.deadend}: closed unless ({n}) {said} [{DE.wait_words(waits)}]; its facet "
            f"{d.get('facet') or ', '.join(d.get('facets') or ())!r} on {d['target']} dormant")


@admit("deadend.lift")
def _lift_admit(st, mp, ev: M.DeadEndLift) -> None:
    d = RW.find(st["dead_ends"], "id", ev.id)
    if d is None:
        raise Refused(f"no dead end {ev.id}")
    if d["status"] == DE.REFUTED:
        raise Refused(f"{ev.id} is refuted by {d['refuted_by']} already — it is an open route")


@fold("deadend.lift", dead_ends=key("id"))
def _lift(st, mp, ev: M.DeadEndLift, ts: str) -> str:
    """A lifted dead end is an open route: the harness, the network or a premise failed, not the target."""
    d = RW.find(st["dead_ends"], "id", ev.id)
    if d is not None:
        d["status"], d["lifted_by"] = DE.LIFTED, ev.lifted_by
    return f"deadend {ev.id} lifted by the operator: {ev.lifted_by}"


def _same_host(st: dict, mp: dict, ev: M.DeadendMeet, worker: Worker) -> None:
    """A worker meets the condition of a dead end of its own host only."""
    d = RW.find(st["dead_ends"], "id", ev.deadend)
    if d is not None and not DE.of_host(d, worker.target):
        raise Refused(f"{ev.deadend} is a dead end of {d['target']}, not of your host — a session of its host or "
                      "the operator records that its condition is met")


worker_kind("deadend.meet", target=None, check=_same_host)


def _planner_meets(st: dict, mp: dict, ev: M.DeadendMeet) -> None:
    """Unlike a worker, the planner meets a dead end of any host: joining what two hosts showed is its
    work."""
    d = RW.find(st["dead_ends"], "id", ev.deadend)
    if d is None:
        return
    if not d.get("unless"):
        raise Refused(f"{ev.deadend} holds no condition — a meeting meets a condition the dead end holds: give it "
                      "one with `condition` first")


planner_kind("deadend.meet", check=_planner_meets)

observes("deadend.meet", hosts=lambda st, mp, ev: [x for x in (ev.on, ev.host) if x],
         components=lambda st, mp, ev: (ev.on,) if ev.on else ())


@admit("deadend.meet")
def _meet_admit(st, mp, ev: M.DeadendMeet) -> None:
    """A meeting names one condition by its number and the one record that meets it: a finding or a lead by
    its id, a map fact by its `what` and the host or component it is on, or a credential by its reference. Whether
    a credential may be used is operational state: who records a meeting asks it first (`leases.unusable`)."""
    d = RW.find(st["dead_ends"], "id", ev.deadend)
    if d is None:
        raise Refused(f"no dead end {ev.deadend}")
    if not DE.conditional(d):
        raise Refused(f"{ev.deadend} is {DE.status_of(d)} — only a dead end closed unless a condition holds is met")
    if ev.condition > len(d["unless"]):
        raise Refused(f"{ev.deadend} has no condition {ev.condition} — its conditions: {DE.unless_words(d)}")
    if (ev.wait is not None) != (writer(ev.actor) == COORDINATOR) or (ev.wait is None) != (ev.host is None) or ev.login and ev.wait != "right":
        raise Refused("only the coordinator's pass meets a condition by what it waits for, and it meets none by a record it names")
    if sum(x is not None for x in (ev.finding, ev.fact, ev.cred, ev.wait)) != 1 or (ev.fact is None) != (ev.on is None):
        raise Refused("name the one record that meets the condition: `finding` (a finding's or a lead's id), `fact` (its "
                      "`what`) with the map host or component it is `on`, or `cred` (a credential's reference)")
    if ev.cred is not None and RW.find(st["cred_approvals"], "cred", ev.cred) is None:
        raise Refused(f"no credential {shown_cred({'cred': ev.cred})[0]} — name one the ledger holds, by its reference")
    if ev.finding is not None and resolve(st, ev.finding) is None:
        raise Refused(f"no finding or lead {ev.finding} — name a record the ledger holds")
    if ev.fact is not None and ev.on is not None:
        owners = [o for o in (RW.host_keyed(mp, ev.on), *RW.components_keyed(mp, (ev.on,))) if o is not None]
        if not any(f.get("what") in (ev.fact, FT.name(ev.fact)) for o in owners for f in o["facts"]):
            raise Refused(f"no fact {ev.fact!r} on {ev.on} in the map — name a fact the ledger holds")


@admit_projected("deadend.meet", AC.ACCESS)
def _meet_shown(st, mp, ev: M.DeadendMeet, projected: Projected) -> None:
    """What the pass read has to stand in the ledger this write is made in (`waits.stands`)."""
    if ev.wait is None or ev.host is None:
        return
    w = DE.conditions(RW.find(st["dead_ends"], "id", ev.deadend) or {})[ev.condition - 1][2]
    if w["kind"] != ev.wait or not WT.stands(st, mp, w, ev.host, ev.login or AC.UNDATED, projected(AC.ACCESS).rows):
        raise Refused(f"nothing on {ev.host} shows what condition {ev.condition} of {ev.deadend} waits for: {DE.wait_words(w)}")


hydrates("deadend.meet", lambda st, mp, ev, owners: named(ev.finding))     # the instance that meets a condition


def _by(d: dict, ev: M.DeadendMeet) -> str:
    """What met dead end `d`, as its `met_by` says it. A right names no account: its record does."""
    if ev.wait is None:
        return ev.finding or (f"{DE.CREDENTIAL}{ev.cred}" if ev.cred else f"fact {ev.fact} on {ev.on}")
    if ev.wait == "right":
        return f"a right on {ev.host}" + (f" (record {ev.login})" if ev.login else "")
    w = DE.conditions(d)[ev.condition - 1][2]
    return f"port {w['port']}/{w['proto']} open on {ev.host}" if ev.wait == "port" else f"{ev.host} in scope"


def _named_subjects(st: dict, mp: dict, ev: M.DeadendMeet) -> list[tuple[str, str]]:
    """The keys of the target's `attempts` rows about a subject the dead end names."""
    d = RW.find(st["dead_ends"], "id", ev.deadend) or {}
    return [(a["scope_item"], a["facet"]) for a in AT.of(st, d.get("target") or "")
            if any(a["facet"] == n or AT.same_name(a["facet"], n) for n in DE.named(d))]


@fold("deadend.meet", dead_ends=key("deadend"), attempts=_named_subjects)
def _meet(st, mp, ev: M.DeadendMeet, ts: str) -> str:
    """The subjects the dead end kept dormant lose their exhaustion and a structural outcome, and keep their
    attempt counts. A row already done is reopened by a `coverage.revisit`, not here."""
    d = RW.find(st["dead_ends"], "id", ev.deadend)
    if d is None:
        return f"deadend {ev.deadend}: no such dead end"
    d["status"], d["met"], d["met_by"], d["met_after"] = DE.MET, ev.condition, _by(d, ev), st["last_seq"]
    out = f"deadend {ev.deadend} met by {DE.met_by(d)}: an open route again"
    for key_ in _named_subjects(st, mp, ev):
        a = next(x for x in st["attempts"] if (x["scope_item"], x["facet"]) == key_)
        a.pop("exhausted", None)
        if a.get("kind") == "structural":
            a.pop("kind")
    return out
