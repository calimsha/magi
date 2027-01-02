"""What the ledger records of gates (docs/architecture/gates.md), cleanup items, listeners and scope rules,
and the gate history, a projection that each gate event advances (ADR-0034).

- A gate is identified by its row and step. The steps of the planner's question, of each ask of
  `gate_table.ONCE` and of a pipeline start with a prefix no other gate may use, so no other gate shares an
  identity with them.
- A decided gate takes no opening until it is closed, or its decision would be lost. Only those asks and a
  pipeline's can be asked again, by rules of their own.
- What a denial reaches: a pipeline's holds for its seed on every row, one of those asks' for its statements on
  the row, a crack's on the row, a check's on every row, and a burst's, a build's or a staying object's on the
  host.
- The checks against a denial and against a spent approval read the history inside the write, so they see what
  was recorded since the caller read the ledger."""
from __future__ import annotations

import sqlite3
from collections.abc import Iterable

from .. import capability as CP
from .. import db
from .. import fixtures as FX
from .. import gate_ask as GA
from .. import gate_table as TB
from .. import gates as GT
from .. import inventory as IV
from .. import leases as LS
from .. import lifecycle as LC
from .. import models as M
from .. import rows as RW
from ..gates import (
    EVENTS,
    HISTORY,
    PIPELINE_RUN,
    PIPELINE_STEP,
    TOLD,
    USE,
    History,
    encoded,
    gate_match,
    history,
    identity,
    is_pending,
    of,
    same_set,
    session_question,
    session_question_pending,
    stage_in_course,
)
from ..kinds import OPERATOR
from ..modes import ASKED_GATES
from ..queries import cve_facts
from ..refusal import (
    ApprovalLeft,
    ApprovalSpent,
    GateDecided,
    QuestionPending,
    Refused,
    SeedDenied,
    StatementDenied,
    UseAsked,
    UseDecided,
)
from ..rows import find, find_or_add
from ..tracks import host_of, hostkey, kind_of
from . import projection as PR
from .handlers import begins_stage
from .registry import (
    Projected,
    Worker,
    admit,
    admit_projected,
    fold,
    follows,
    handler_row,
    key,
    normalise,
    observes,
    records,
    worker_kind,
)


def _promoted_assets(st, mp, ev: M.GateOpen) -> Iterable[str]:
    assets = (ev.facts or {}).get(IV.ASSETS) if ev.gate_kind == IV.GATE_KIND else None
    return [a for a in assets if isinstance(a, str)] if isinstance(assets, list) else ()


def _build_hosts(st, mp, ev: M.GateOpen) -> Iterable[str]:
    return RW.names_of(ev.scope_item) if (ev.facts or {}).get(GA.BUILD) else ()


observes("gate.open", inventory=_promoted_assets, hosts=_build_hosts)


@normalise("gate.open")
def _gate_open_shape(st, mp, ev: M.GateOpen) -> M.GateOpen:
    """Hosts and subjects are recorded in canonical form. Without an `ask` an operator gate is a question, a
    budget gate one about the target's spawns or, on `coordinator`, about the cost ceiling."""
    if ev.ask is not None and ev.gate_kind not in ASKED_GATES and (
            (row := TB.TABLE.get(ev.ask)) is None or row.under != ev.gate_kind):
        raise Refused(f"a {ev.gate_kind} gate is decided as itself: `ask` names a kind of an operator or budget gate")
    try:
        host = M.gate_host(ev.host, dotted=ev.gate_kind == "new-host") if ev.host is not None else None
        address = M.gate_address(ev.address) if ev.address is not None else None
    except ValueError as e:
        raise Refused(str(e)) from None
    if ev.gate_kind in M.HOST_GATES and not host:
        raise Refused(f"a {ev.gate_kind} gate needs host=<IP, CIDR or hostname> of the destination it is about")
    if address is not None and (ev.gate_kind != "new-host" or not M.is_hostname(host)):
        raise Refused("address names where a new-host gate's hostname is: give it only with kind=\"new-host\" and a "
                      "hostname as host")
    ask, facts = ev.ask, ev.facts
    if ev.gate_kind in ASKED_GATES and ask is None:
        ask = ("question" if ev.gate_kind == "operator"
               else "cost-ceiling" if ev.scope_item == "coordinator" else "spawn-budget")
    shaped = ev.model_copy(update={"host": host, "address": address, "ask": ask,
                                   "facts": _subjects(ev.gate_kind, facts)})
    stage = stage_in_course(st, ev.scope_item) if GT.lapses_by_terms(shaped.model_dump()) else None
    offered = ev.options if ev.options is not None else [
        M.GateOption(**o) for o in GA.options(shaped.model_dump()) or ()] or None
    return shaped.model_copy(update={"stage": stage, "options": offered})


@normalise("gate.decide")
def _gate_decide_shape(st, mp, ev: M.GateDecide) -> M.GateDecide:
    """A choice is recorded by the option's id, and must agree with the decision's status. Whether the option
    has the text it needs is checked by the command alone (`commands/ops.py::_decision`)."""
    hit = [x for x in st["gates"]["open"] if gate_match(x, ev.scope_item, ev.next_step)]
    g = hit[0] if len(hit) == 1 and hit[0].get("options") else None
    if g is None:
        if ev.choice is not None:
            raise Refused(f"gate on {ev.scope_item}: it offers no options, so a decision names none")
        return ev.model_copy(update={"choice": None})
    if ev.choice is not None:
        o = GA.option(g, ev.choice)
        if o is None:
            raise Refused(f"gate on {ev.scope_item} offers no option {ev.choice!r}: {GA.options_line(g)}")
        if o["status"] != ev.status:
            raise Refused(f"gate on {ev.scope_item}: option {o['id']} records {o['status']}, not {ev.status}")
        return ev.model_copy(update={"choice": o["id"]})
    return ev.model_copy(update={"choice": picked(g, ev)})


def picked(g: dict, ev: M.GateDecide) -> str | None:
    """The option decision `ev` picks: the one it names, else the gate's only option of that status. None when
    several have it, as when the gate policy approves a new host's name."""
    if ev.choice is not None:
        return ev.choice
    one = GA.of_status(g, ev.status)
    return one[0]["id"] if len(one) == 1 else None


def _subjects(kind: M.GateKind, facts: dict[str, M.GateFact] | None) -> dict[str, M.GateFact] | None:
    """`facts` with each subject a worker's step touches (`gate_ask.STEP_SUBJECTS`) as a sorted list of
    distinct values in canonical form, since every reader decides by comparing them."""
    given = {name: v for name, v in (facts or {}).items() if name in GA.STEP_SUBJECTS}
    if not given:
        return facts
    if kind not in GA.STEP_KINDS:
        raise Refused(f"{', '.join(given)} name what a worker's own step touches: a {kind} gate names none")
    if GA.BUILD in given and kind not in GA.BUILD_KINDS:
        raise Refused(f"a build runs behind a state-change or destructive gate: a {kind} gate names none")
    out = dict(facts or {})
    for name, v in given.items():
        values = [v] if isinstance(v, str) else v if isinstance(v, list) else []
        if not values:
            raise Refused(f"{name} names one value or a non-empty list of them")
        try:
            out[name] = sorted({GA.subject_form(name, x) for x in values})
        except ValueError as e:
            raise Refused(str(e)) from None
    return out


def opens(role: str, gate_kind: str) -> bool:
    """Whether the role of a session lets it open a gate of `gate_kind`. Only scouts and handlers open any."""
    row = TB.TABLE[gate_kind]
    return records(role, "gate.open") and (row.scout if role == "scout" else not row.unhandled)


def _gate_open_worker(st, mp, ev: M.GateOpen, w: Worker) -> None:
    """A `state-change-own` gate names a fixture of the worker's own row that is still owed, an
    `account-exclusive` gate a test account of its row's host that is not exclusive yet."""
    if not opens(w.role, ev.gate_kind):
        raise Refused("a scout opens the gates of pipeline_start, request and run_check alone" if w.role == "scout"
                      else f"the {ev.gate_kind} gate is {TB.TABLE[ev.gate_kind].unhandled}")
    if ev.gate_kind == FX.CHANGE_GATE_KIND and (why := FX.change_refusal(st, ev.scope_item,
                                                                         (ev.facts or {}).get(FX.CHANGE_FACT))):
        raise Refused(why)
    if ev.gate_kind == "account-exclusive" and (why := LS.exclusive_refusal(st, ev.scope_item,
                                                                           (ev.facts or {}).get("cred"))):
        raise Refused(why)
    _builds_recorded(st, mp, ev)


def _builds_recorded(st, mp, ev: M.GateOpen) -> None:
    """A worker asks for the build of a CVE only once a CVE fact on its row's map host records it."""
    builds = GA.SUBJECTS[GA.BUILD].of(ev.model_dump(include={"facts"}))
    if not builds:
        return
    known = {f["id"].upper() for f in cve_facts(st, mp, ev.scope_item)}
    if unknown := sorted(builds - known):
        raise Refused(f"build names {', '.join(unknown)}, which no CVE fact of {ev.scope_item}'s host records: the "
                      "cve helper's record_map fact of a CVE comes first")


worker_kind("gate.open", target="scope_item", helpers=("scout",), check=_gate_open_worker)


def _once(step: str) -> str:
    """The ask of `gate_table.ONCE` that `step` starts as, "" for none."""
    return next((ask for ask, start in TB.ONCE.items() if step.startswith(start)), "")


@admit("gate.open")
def _gate_open_admit(st, mp, ev: M.GateOpen) -> M.GateOpen:
    """Each reserved step prefix is taken by its own kind of gate alone, on every row: the fold merges two
    gates of one step, so a decision of the one would land on the other."""
    once, start = _once(ev.next_step), TB.ONCE.get(ev.ask or "")
    if start and once != ev.ask:
        raise Refused(f"a {ev.ask} gate opens on a step starting {start!r}")
    if once and once != ev.ask:
        raise Refused(f"a step starting {TB.ONCE[once]!r} names a gate that a guard opens for one run of a command, not "
                      f"{ev.actor}'s {ev.gate_kind} gate on {ev.scope_item}: ask with a step of your own words")
    if once and not _statements(ev):
        raise Refused(f"a {once} gate names the statements it holds: `statements`, a non-empty list")
    run = ev.ask == PIPELINE_RUN
    if ev.next_step.startswith(PIPELINE_STEP) != run or (run and ev.gate_kind != "pipeline"):
        raise Refused(f"a pipeline gate opens on a step starting {PIPELINE_STEP!r}, and only it does: the harness opens "
                      "it as such a pipeline is to start")
    question = (ev.scope_item == "coordinator" and ev.gate_kind == "operator" and ev.ask == "question"
                and session_question(ev.model_dump(include={"facts"})))
    reserved = ev.next_step.startswith(M.PLANNER_QUESTION)
    promotion = ev.gate_kind == IV.GATE_KIND
    if promotion and ev.scope_item != "coordinator":
        raise Refused(f"a promote gate is the run's, on coordinator: {ev.scope_item} takes none")
    if promotion and (why := IV.ask_refusal(st, (ev.facts or {}).get(IV.ASSETS), IV.loaded(st))) is not None:
        raise Refused(why)
    # the planner opens two gates alone, each on `coordinator`: its session's question and its promotion ask
    if ev.actor == "planner" and not (promotion and not reserved):
        if not question:
            raise Refused(f"the planner opens no gate but its question to the operator and its promotion ask, each on "
                          f"coordinator: a {ev.ask or ev.gate_kind} gate on {ev.scope_item} is neither")
        if not reserved:
            raise Refused(f"the planner's question to the operator opens on a step starting {M.PLANNER_QUESTION!r}")
    elif reserved:
        raise Refused(f"a step starting {M.PLANNER_QUESTION!r} is the planner's question to the operator on "
                      f"coordinator: {ev.actor}'s {ev.ask or ev.gate_kind} gate on {ev.scope_item} may not take it")
    if reserved and (g := session_question_pending(st, ev.model_dump(include={"scope_item", "next_step"}))):
        raise QuestionPending(f"the planner's question {g['next_step'][:160]!r} is pending: it asks one at a time")
    ev = _cred_use_open(st, ev)
    _undecided(st, ev)
    _holds(st, ev)
    return ev


def _holds(st, ev: M.GateOpen) -> None:
    """At most one gate holds a row. A done row has no stage left to hold, but a settling stage or a scout may
    still run on it: FAULT, BLOCKED and TARGET_BLOCK hold it all the same."""
    if not GT.holds(ev.model_dump(include={"gate_kind", "ask"})):
        return
    if (held := GT.hold_of(st, ev.scope_item)) is not None:
        raise Refused(f"{ev.scope_item} is held already: {held['next_step'][:200]!r} waits for the operator")
    row = find(st["coverage"], "scope_item", ev.scope_item)
    if row is not None and LC.done(row) and ev.ask not in (GT.FAULT, GT.BLOCKED, GT.TARGET_BLOCK):
        raise Refused(f"{ev.scope_item} is {LC.state(row)}: there is nothing to hold")


def _undecided(st, ev: M.GateOpen) -> None:
    """An opening of a decided gate would set it pending again and drop its decision before the coordinator
    ran it. An ask of `gate_table.ONCE` and a pipeline's have rules of their own (`_once_open`, `_run_open`)."""
    if ev.ask in (*TB.ONCE, PIPELINE_RUN):
        return
    if (g := next((x for x in of(st, ev.scope_item, step=ev.next_step) if not is_pending(x)), None)) is not None:
        raise GateDecided(_decided_text(g), dict(g))


def _decided_text(g: dict) -> str:
    return (f"the {g['kind']} gate on {g['handler']} is {g['status']}: {g['next_step'][:160]!r} — its decision stands "
            "and no opening sets it pending again")


def _cred_use_open(st, ev: M.GateOpen) -> M.GateOpen:
    """But for the operator's own, a gate opens only while its credential's use is undecided and no other gate
    asks about it. The links up the credential's chain are checked in `mcp/credguard.py` alone."""
    if ev.gate_kind != "cred-use":
        return ev
    facts = ev.facts or {}
    c = find(st["cred_approvals"], "cred", str(facts.get("cred") or ""))
    if c is None:
        raise Refused("a cred-use gate names the recorded credential it asks about, by its `cred` fact: this one names "
                      "none the ledger records")
    if _operators(ev):
        return ev
    undecided = (LS.status(st, c) == "pending" and not LS.suspected(st, c)
                 and (not c.get("test_account") or LS.acct(st, c).get("account") == "approved"))
    # matched by credential, never by step: two withheld references render alike, a corrected type changes it
    asking = GA.cred_gates(st, c["cred"])
    if LS.denied(st, c):
        raise UseDecided("the use of the credential this cred-use gate asks about is denied: no gate opens for it unless "
                         "the operator allows it again", denied=True)
    if not undecided:
        raise UseDecided("the use of the credential this cred-use gate asks about is decided, or no gate's to decide, "
                         "since the gate was asked for", denied=False)
    here = of(st, ev.scope_item, step=ev.next_step)
    if asking != here:
        raise UseAsked("a cred-use gate asks about this credential already, or another gate holds this row's step: no "
                       "second gate opens", dict([*asking, *here][0]))
    for g in here:                                 # the same gate asked again keeps the facts it holds
        facts = {**g["facts"], **facts}
    return ev.model_copy(update={"facts": facts})


def _statements(ev: M.GateOpen) -> list[str]:
    named = (ev.facts or {}).get("statements")
    return named if isinstance(named, list) else []


def _asked(x: dict, ev: M.GateOpen) -> None:
    """Gate row `x` takes the ask, the stage marker, the facts and the options of `ev`, and loses those it
    lacks."""
    for k, v in (("ask", ev.ask), ("stage", ev.stage)):
        if v is not None and v != "":
            x[k] = v
        else:
            x.pop(k, None)
    if ev.facts:
        x["facts"] = ev.model_dump(include={"facts"})["facts"]
    else:
        x.pop("facts", None)
    if ev.options:
        x["options"] = [o.model_dump() for o in ev.options]
    else:
        x.pop("options", None)


def _named(st, mp, ev: M.GateDecide | M.GateClose) -> list[tuple[str, str]]:
    """The identities of the open gates the event names. One that names no step names every gate of its
    row."""
    return [identity(x) for x in of(st, ev.scope_item, step=ev.next_step)]


def _cancels(ev: M.GateOpen) -> bool:
    """Whether opening `ev` is the operator's `/cancel` of its row."""
    return bool((ev.facts or {}).get(GT.ENDS_WORK))


@fold("gate.open", gates=lambda st, mp, ev: ((ev.scope_item, ev.next_step),),
      handlers=lambda st, mp, ev: (ev.scope_item,) if _cancels(ev) else ())
def _gate_open(st, mp, ev: M.GateOpen, ts: str) -> str:
    """A `/cancel` also marks the handler row, so the mark outlives the gate."""
    if _cancels(ev) and (h := find(st["handlers"], "scope_item", ev.scope_item)) is not None:
        h[GT.CANCELLED] = True
    g = st["gates"]["open"]
    for x in g:
        if gate_match(x, ev.scope_item, ev.next_step):
            if ev.gate_kind == "operator" and x.get("kind") == "operator":
                return f"gate {ev.scope_item} [operator] already open ({x['status']}): {ev.next_step!r}"
            x["kind"], x["status"] = ev.gate_kind, "pending"
            for k in ("note", "outcome", "choice"):                # a re-opened request awaits a new decision
                x.pop(k, None)
            if ev.host:
                x["host"] = ev.host
            if ev.address:
                x["address"] = ev.address
            else:
                x.pop("address", None)
            _asked(x, ev)
            return f"gate {ev.scope_item} [{ev.gate_kind}] re-opened: {ev.next_step!r}"
    x = {"handler": ev.scope_item, "kind": ev.gate_kind, "next_step": ev.next_step, "status": "pending",
         **({"host": ev.host} if ev.host else {}), **({"address": ev.address} if ev.address else {})}
    _asked(x, ev)
    g.append(x)
    return f"gate {ev.scope_item} [{ev.gate_kind}] pending: {ev.next_step!r} ({len(g)} open)"


def _gate_admit(st, mp, ev: M.GateDecide | M.GateClose) -> None:
    if not of(st, ev.scope_item, step=ev.next_step):
        raise Refused(f"no open gate for {ev.scope_item}" + (f" with next_step={ev.next_step!r}" if ev.next_step else ""))


admit("gate.decide")(_gate_admit)
admit("gate.close")(_gate_admit)


def _not_denied(recorded: History, handler: str, statements: Iterable[str]) -> None:
    """Refuses a gate or a use that holds a statement the operator denied on row `handler`, in this gate or
    another."""
    held = recorded.barred(handler)
    if denied := tuple(dict.fromkeys(s for s in statements if s in held)):
        raise StatementDenied(f"the operator denied {'; '.join(denied)} on {handler}: refused for good wherever it "
                              "runs, and no gate opens for it again", denied)


def _seed_not_denied(recorded: History, handler: str, step: str) -> None:
    """A pipeline step names the pipeline and the seed and no row, so its denial on one row holds on every
    row: no gate of it opens and no approval of it is used."""
    if recorded.denied(step=step):
        raise SeedDenied(f"gate on {handler}: the operator denied {step!r} on a row: the denial is final for the seed "
                         "on every row, so no gate of it opens and no approval of it is used")


@admit_projected("gate.open", HISTORY)
def _gate_open_history(st, mp, ev: M.GateOpen, projected: Projected) -> None:
    """Every check of an opening that reads the gate history is here: `registry.admit_projected` holds one
    hook per kind."""
    if ev.gate_kind == CP.GATE_KIND:
        fid = (ev.facts or {}).get(CP.FACT)
        if why := CP.gate_refusal(st, fid, CP.decision(projected(HISTORY), fid)):
            raise Refused(why)
    if ev.ask == PIPELINE_RUN:
        _seed_not_denied(projected(HISTORY), ev.scope_item, ev.next_step)
        _run_open(st, ev, projected(HISTORY))
    elif _once(ev.next_step):
        _once_open(ev, projected(HISTORY))
    _subjects_not_denied(ev, projected(HISTORY))


def _run_open(st, ev: M.GateOpen, recorded: History) -> None:
    """An approved pipeline gate opens again on another endpoint set, which lapses the approval left, or once
    none is left. On the set that approval covers it is refused: the opening would take the approval back."""
    g = next((x for x in of(st, ev.scope_item, step=ev.next_step) if x["status"] == "approved"), None)
    if g is None:
        return
    left, approved = recorded.run_approval(ev.scope_item, ev.next_step)
    if left and same_set(approved, ev.facts or {}):
        raise GateDecided(_decided_text(g), dict(g))


def _operators(ev: M.GateOpen) -> bool:
    """Whether opening `ev` is the operator's own, by which he changes a decision already made
    (`gate_ask.overruling`): an earlier decision or denial refuses the opening of anyone else."""
    return ev.actor == OPERATOR


def _subjects_not_denied(ev: M.GateOpen, recorded: History) -> None:
    """Nobody but the operator opens a gate about something whose denial stands. A crack's denial reaches its
    row, a check's every row, a burst's, a build's or a staying object's the host."""
    opened = ev.model_dump(include={"scope_item", "ask", "facts"})
    if _operators(ev) or not GA.lasting(opened):
        return
    words = GA.words(opened, GA.rulings(recorded, opened))
    where = {"host": hostkey(ev.scope_item), "row": ev.scope_item, "every": "every row"}
    denied = [said for reach, on in where.items() if (said := GA.denials(
        {(name, v): word for (name, v), word in words.items() if GA.SUBJECTS[name].reach == reach}, on))]
    if denied:
        raise Refused(f"{'; '.join(denied)}: a hard block, and no gate opens for it")


def _once_open(ev: M.GateOpen, recorded: History) -> None:
    """An approval left unused refuses the opening, since setting the gate pending again would take it
    back."""
    _not_denied(recorded, ev.scope_item, _statements(ev))
    if recorded.single_use(ev.scope_item, ev.next_step, _once(ev.next_step)):
        raise ApprovalLeft(f"gate on {ev.scope_item}: an approval of {ev.next_step!r} is left unused: the statement "
                           "runs on it, no gate opens")


@fold("gate.decide", gates=_named)
def _gate_decide(st, mp, ev: M.GateDecide, ts: str) -> str:
    hit = [x for x in st["gates"]["open"] if gate_match(x, ev.scope_item, ev.next_step)]
    for x in hit:
        x["status"] = ev.status
        for k in ("note", "outcome"):                              # each belongs to the decision it came with
            if v := getattr(ev, k):
                x[k] = v
            else:
                x.pop(k, None)
        if choice := picked(x, ev):
            x["choice"] = choice
        else:
            x.pop("choice", None)
    return f"gate {ev.scope_item}: {ev.status} ({len(hit)} gate{'s' if len(hit) > 1 else ''})"


@fold("gate.close", gates=_named)
def _gate_close(st, mp, ev: M.GateClose, ts: str) -> str:
    keep = [x for x in st["gates"]["open"] if not gate_match(x, ev.scope_item, ev.next_step)]
    st["gates"]["open"] = keep
    return f"gate {ev.scope_item}: {'lapsed' if ev.reason else 'closed'} ({len(keep)} open)"


def lapsing(st: dict, si: str, marker: int | None = None) -> list[dict]:
    """The events that close the gates of row `si` that lapse with the stage of `marker`, or with any stage
    when it is None."""
    return [{"kind": "gate.close", "scope_item": si, "next_step": g["next_step"], "reason": "lapsed"}
            for g in GT.lapsing(st, si, marker)]


@follows("handler.return")
def _handed_back_lapses(st, mp, ev: M.HandlerReturn) -> list[dict]:
    """A hand-back ends the stage its session ran, the row's own or one aside, and the gates that lapse with
    it. A session that ends without a hand-back ends no stage."""
    return lapsing(st, ev.scope_item, stage_in_course(st, ev.scope_item)) if ev.ending == M.ENDED_HANDBACK else []


@follows("handler.return")
def _handed_back_asks(st, mp, ev: M.HandlerReturn) -> list[dict]:
    """A blocked hand-back asks the operator for what it waits for. It asks nothing while the same ask is
    open, a decided one included: the row's next session is told that decision."""
    if not ev.blocked_on:
        return []
    ask = GA.blocked_ask(ev.scope_item, ev.blocked_on, [c.model_dump() for c in ev.choices or ()])
    return [] if GA.opened(st, ask) else [ask]


@follows("handler.spawn")
def _begun_lapses(st, mp, ev: M.HandlerSpawn) -> list[dict]:
    """A start that begins another stage of the row's own lapses the gates of every stage before it. Any other
    start lapses those of the stage aside, unless it resumes that session aside."""
    h = find(st["handlers"], "scope_item", ev.scope_item)
    if h is None:
        return []
    if begins_stage(h, ev):
        return lapsing(st, ev.scope_item)
    goes_on = ev.stage == "aside" and ev.resume and ev.session_id is not None and ev.session_id == h.get("session_id")
    return lapsing(st, ev.scope_item, int(h["aside_at"])) if h.get("aside_at") and not goes_on else []


@follows("coverage.close")
def _closed_ends(st, mp, ev: M.CoverageClose) -> list[dict]:
    """A row's close lapses all its open gates, pending or decided, but those that ask about no session's work
    (`gates.apart`)."""
    return [{"kind": "gate.close", "scope_item": ev.scope_item, "next_step": g["next_step"], "reason": "lapsed"}
            for g in GT.of(st, ev.scope_item) if not GT.apart(g)]


@follows("coverage.set")
@follows("coverage.tracks")
@follows("coverage.decompose")
def _done_ends(st, mp, ev: M.CoverageSet | M.CoverageTracks | M.CoverageDecompose) -> list[dict]:
    """A move that takes a row out of work ends its hold. A host that gets rows for its leads goes on beside
    them, as a network beside the hosts found in it, so its hold stays."""
    if (ev.kind == "coverage.set" and ev.state not in LC.DONE
            or ev.kind == "coverage.decompose" and ev.standing
            or ev.kind == "coverage.tracks" and not kind_of(st, ev.scope_item).container
            or (g := GT.hold_of(st, ev.scope_item)) is None):
        return []
    return [{"kind": "gate.close", "scope_item": ev.scope_item, "next_step": g["next_step"], "reason": "lapsed"}]


@follows("lead.pick")
def _picked_goes_on(st, mp, ev: M.LeadPick) -> list[dict]:
    """A pick gives the run work again, so a "Recon complete" still pending closes undecided."""
    return [{"kind": "gate.close", "scope_item": g["handler"], "next_step": g["next_step"]}
            for g in GT.of(st, "coordinator", status="pending") if g.get("ask") == GT.RECON_COMPLETE]


def _gate_use_worker(st, mp, ev: M.GateUse, w: Worker) -> None:
    if w.role == "scout" and not ev.next_step.startswith(PIPELINE_STEP):
        raise Refused(f"a scout spends a pipeline gate's approval alone: {ev.actor} spends none of {ev.next_step!r}")


worker_kind("gate.use", target="scope_item", helpers=("scout",), check=_gate_use_worker)


@admit_projected("gate.use", HISTORY)
def _gate_use_left(st, mp, ev: M.GateUse, projected: Projected) -> None:
    """Read inside the write: of two uses of one approval the second is refused, and so is a use after a
    denial of the statement or the seed, even with an approval left."""
    recorded = projected(HISTORY)
    _not_denied(recorded, ev.scope_item, (s for g in recorded.approved(handler=ev.scope_item)
                                          if identity(g) == (ev.scope_item, ev.next_step)
                                          for s in (g.get("facts") or {}).get("statements") or ()))
    run = ev.next_step.startswith(PIPELINE_STEP)
    if run:
        _seed_not_denied(recorded, ev.scope_item, ev.next_step)
    # an approval of a later opening covers the endpoint set that opening named, not the caller's
    if run and ev.opening is not None and recorded.run_opening(ev.scope_item, ev.next_step) != ev.opening:
        raise ApprovalSpent(f"gate on {ev.scope_item}: {ev.next_step!r} was opened again since the opening this use "
                            "names: an approval of the later opening covers what that one named")
    left = (recorded.run_approval(ev.scope_item, ev.next_step)[0] if run
            else recorded.single_use(ev.scope_item, ev.next_step, _once(ev.next_step)))
    if not left:
        raise ApprovalSpent(f"gate on {ev.scope_item}: no approval of {ev.next_step!r} is left to use: each approval "
                            "covers one use")


@follows("gate.use")
def _used_ends(st, mp, ev: M.GateUse) -> list[dict]:
    """An approval that is used covers one use, so its use closes the gate."""
    approved = GT.of(st, ev.scope_item, step=ev.next_step, status="approved")
    return [{"kind": "gate.close", "scope_item": ev.scope_item, "next_step": ev.next_step}] if approved else []


@fold("gate.use")
def _gate_use(st, mp, ev: M.GateUse, ts: str) -> str:
    return f"gate {ev.scope_item}: approval used: {ev.next_step!r}"


_HISTORY_ROW = "INSERT INTO p_gate_events VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"


def _history_rows(conn: sqlite3.Connection) -> PR.Rows:
    """The gate history computed from the whole ledger, which `_history_update` must equal event by event."""
    events, pending, told = history(db.events(conn, kinds=(*EVENTS, USE, TOLD)))
    return {"p_gate_events": events, "p_gate_pending": pending, "p_gate_told": told}


def _history_update(conn: sqlite3.Connection, d: PR.Delta) -> None:
    """Advances the gate history by event `d`. `opening` is the position of the opening that left the gate
    pending as it stands: a repeat that changes nothing keeps the earlier one."""
    ev = d.ev
    if ev.kind == TOLD:
        conn.executemany("INSERT OR REPLACE INTO p_gate_told VALUES (?, ?, ?)", [(ev.scope_item, *t) for t in ev.told.items()])
        return
    if ev.kind == USE:
        conn.execute(_HISTORY_ROW, (d.seq, 0, USE, ev.actor, d.ts, ev.scope_item, ev.next_step, hostkey(ev.scope_item),
                                    None, None, None, None))
        return
    before, after = d.before.get(db.GATES, {}), d.after.get(db.GATES, {})
    keys = [(ev.scope_item, ev.next_step)] if ev.kind == "gate.open" else list(before)
    for n, gate in enumerate(keys):
        was, now = before.get(gate), after.get(gate)
        opening: int | None = None
        if now is None or not is_pending(now):
            conn.execute("DELETE FROM p_gate_pending WHERE handler = ? AND next_step = ?", gate)
        elif was is not None and is_pending(was) and was == now:
            opening = conn.execute("SELECT opening FROM p_gate_pending WHERE handler = ? AND next_step = ?",
                                   gate).fetchone()[0]
        else:
            opening = d.seq
            conn.execute("INSERT OR REPLACE INTO p_gate_pending VALUES (?, ?, ?)", (*gate, opening))
        conn.execute(_HISTORY_ROW, (d.seq, n, ev.kind, ev.actor, d.ts, *gate, hostkey(gate[0]), was and was["status"],
                                    now and now["status"], opening, encoded(now if now is not None else before[gate])))


_HISTORY_DDL = (
    ("CREATE TABLE IF NOT EXISTS p_gate_events(seq INTEGER NOT NULL, n INTEGER NOT NULL, event TEXT NOT NULL, "
     "actor TEXT, ts TEXT NOT NULL, handler TEXT NOT NULL, next_step TEXT NOT NULL, host TEXT NOT NULL, was TEXT, "
     "status TEXT, opening INTEGER, gate TEXT, PRIMARY KEY(seq, n)) WITHOUT ROWID"),
    "CREATE INDEX IF NOT EXISTS p_gate_events_gate ON p_gate_events(handler, next_step, seq)",
    "CREATE INDEX IF NOT EXISTS p_gate_events_host ON p_gate_events(host, event, status, seq)",
    # each finding's capability decision (`History.capability`): the decisions of `capability` gates by the finding
    (f"CREATE INDEX IF NOT EXISTS p_gate_events_capability ON p_gate_events("
     f"json_extract(gate, '$.facts.{GT.CAPABILITY_FACT}'), seq) WHERE event = 'gate.decide' "
     f"AND json_extract(gate, '$.kind') = '{GT.CAPABILITY}'"),
    ("CREATE TABLE IF NOT EXISTS p_gate_pending(handler TEXT NOT NULL, next_step TEXT NOT NULL, "
     "opening INTEGER NOT NULL, PRIMARY KEY(handler, next_step)) WITHOUT ROWID"),
    ("CREATE TABLE IF NOT EXISTS p_gate_told(handler TEXT NOT NULL, next_step TEXT NOT NULL, "
     "at INTEGER NOT NULL, PRIMARY KEY(handler, next_step)) WITHOUT ROWID"),
)
# the rows hold `tracks.hostkey` of each gate's handler: a change of what it or `magi.addresses.host_of` gives
# needs a higher `version`
PR.table(HISTORY, reads=(db.GATES,), kinds=(USE, TOLD), before=(db.GATES,), version=4, ddl=_HISTORY_DDL,
         tables=(("p_gate_events", "seq, n"), ("p_gate_pending", "handler, next_step"), ("p_gate_told", "handler, next_step")),
         rows=_history_rows, update=_history_update, view=History)


@fold("scope.rule", scope_rules=key("host"))
def _scope_rule(st, mp, ev: M.ScopeRule, ts: str) -> str:
    rules = st.setdefault("scope_rules", [])
    rules[:] = [r for r in rules if r.get("host") != ev.host] + [{"host": ev.host, "action": ev.action, "note": ev.note}]
    return f"scope rule: {ev.action} {ev.host}" + (f" ({ev.note})" if ev.note else "")


@admit("scope.rule_remove")
def _scope_rule_remove_admit(st, mp, ev: M.ScopeRuleRemove) -> None:
    if not any(r.get("host") == ev.host for r in st.get("scope_rules", [])):
        raise Refused(f"no scope rule for {ev.host}")


@fold("scope.rule_remove", scope_rules=key("host"))
def _scope_rule_remove(st, mp, ev: M.ScopeRuleRemove, ts: str) -> str:
    st["scope_rules"] = [r for r in st.get("scope_rules", []) if r.get("host") != ev.host]
    return f"scope rule removed: {ev.host}" + (f" ({ev.note})" if ev.note else "")


def owed_cleanup(st: dict, ids: Iterable[str] | None = None) -> list[dict]:
    """The cleanup items still owed, all or those `ids` names: the open ones first, then the unresolved."""
    wanted = None if ids is None else set(ids)
    rows = [x for x in st.get("cleanup", []) if wanted is None or x.get("id") in wanted]
    return [x for s in M.CLEANUP_OWED for x in rows if x.get("status") == s]


def _cleanup_id(st: dict, ev: M.CleanupAdd) -> str:
    """The id the event names, else the next `cl-N`: fixtures have a series of their own and are not
    counted."""
    return ev.id or f"cl-{sum(not FX.is_fixture(x) for x in st.get('cleanup', [])) + 1}"


def _cleanup_add_worker(st, mp, ev: M.CleanupAdd, w: Worker) -> None:
    """A worker cannot record an artifact as removed already: it was never registered as a fixture, so its
    removal was the operator's to approve."""
    if ev.cleanup_kind == FX.ARTIFACT and ev.status == "resolved":
        raise Refused("an artifact is recorded resolved only as a registered fixture or once the operator approved its "
                      "removal: this one was never registered — record it as owed (no status, or unresolved), its "
                      "note saying what became of it")


worker_kind("cleanup.add", target="scope_item", check=_cleanup_add_worker)


for _kind in ("cleanup.add", "fixture.add"):
    observes(_kind, hosts=lambda st, mp, ev: (ev.host, hostkey(ev.host)) if ev.host else ())


def stands_on(st: dict, mp: dict, host: str | None) -> str | None:
    """The target that the `host` of a registered change names, by its own row; None where it names none. Whoever works on
    that row is told of the change, so a `host` no row answers to is refused."""
    if host is None:
        return None
    if not (rows := RW.Names(st, mp, vhosts=RW.vhosts(st)).answering(host)):
        raise Refused("`host` names no target of the engagement, so no session would be told of the change: leave it out for a "
                      "change on your own target, and for one on a host that is no target leave it out too and say in `where` "
                      "which host it is")
    return host_of(rows[0])


@admit("cleanup.add")
def _cleanup_add_admit(st, mp, ev: M.CleanupAdd) -> M.CleanupAdd:
    """The store stamps who left the item, the target it stands on (`stands_on`) and, for a worker, on which row:
    `cleanup.set` checks that ownership. A fixture's id is given only by its registration."""
    cid = _cleanup_id(st, ev)
    if FX.is_id(cid):
        raise Refused(f"{cid} is a fixture id: a fixture is registered before its object exists (fixture.add), never "
                      "recorded as a loose end")
    if find(st.get("cleanup", []), "id", cid) is not None:
        raise Refused(f"cleanup id {cid} already exists — use cleanup.set to update it")
    update: dict[str, str | None] = {"id": cid, "created_by": ev.actor, "host": stands_on(st, mp, ev.host)}
    if (mine := handler_row(ev)) is not None:
        update["scope_item"] = mine
    return ev.model_copy(update=update)


def add_cleanup(st: dict, cid: str, ev: M.CleanupAdd) -> None:
    st.setdefault("cleanup", []).append(
        {"id": cid, "what": ev.what, "where": ev.where, "kind": ev.cleanup_kind, "owner": ev.owner,
         "removal": ev.removal, "status": ev.status, "note": ev.note,
         **({"scope_item": ev.scope_item} if ev.scope_item else {}),
         **({"created_by": ev.created_by} if ev.created_by else {}),
         **({"elsewhere": [{"host": ev.host}]} if ev.host else {})})


@fold("cleanup.add", cleanup=key("id"))
def _cleanup_add(st, mp, ev: M.CleanupAdd, ts: str) -> str:
    assert ev.id is not None, "cleanup.add is recorded with its id"
    cid = ev.id
    add_cleanup(st, cid, ev)
    return f"cleanup {cid} [{ev.cleanup_kind}] {ev.status}: {ev.what!r} @ {ev.where or '-'}"


# each `cleanup.set` field and the key of a cleanup item it sets
_COLUMNS = {"what": "what", "where": "where", "cleanup_kind": "kind", "owner": "owner", "removal": "removal",
            "status": "status", "note": "note", "removal_decision": "removal_decision"}
_REGISTERED = ("what", "where", "cleanup_kind", "owner", "removal")    # the fields a fixture's registration fixes


def _cleanup_set_fields(ev: M.CleanupSet) -> None:
    """The removal decision is the operator's: only the coordinator records it, from the item's removal
    gate."""
    if ev.removal_decision is not None:
        raise Refused("cleanup.set removal_decision is the operator's decision on the item's removal gate — "
                      f"{ev.actor} records none")


def _cleanup_set_worker(st, mp, ev: M.CleanupSet, w: Worker) -> None:
    """A worker changes only items recorded on its own row. A fixture stays as registered, an artifact stays
    one, and an item is resolved only when its removal is the worker's to make or the operator approved it."""
    row = find(st.get("cleanup", []), "id", ev.id)
    if row is None:
        return                                   # admission refuses an item the ledger does not hold
    if row.get("scope_item") != w.target:
        raise Refused(f"cleanup item {ev.id} was not recorded on {w.target!r} — "
                      "report its state in your hand-back instead")
    if row.get("status") == "waived" and ev.status not in (None, "resolved"):
        raise Refused(f"cleanup item {ev.id} was waived by the operator: it stays as it is unless you remove it, and "
                      "an artifact that is no registered fixture is removed only once its removal gate is approved; "
                      "then record it resolved — report anything else in your hand-back")
    changed = [k for k in _REGISTERED if getattr(ev, k) not in (None, row.get(_COLUMNS[k]))]
    if FX.is_fixture(row) and changed:
        raise Refused(f"{ev.id} is a registered fixture: what it is, where it is and how it is removed stay as "
                      f"registered ({', '.join(changed)} cannot change) — put what you learned since in its note")
    if row.get("kind") == FX.ARTIFACT and "cleanup_kind" in changed:
        raise Refused(f"{ev.id} is an artifact and stays one: its kind does not change")
    if ev.status == "resolved" and (why := FX.removal_refusal(row)) is not None:
        raise Refused(why)


worker_kind("cleanup.set", target=None, fields=_cleanup_set_fields, check=_cleanup_set_worker)


@admit("cleanup.set")
def _cleanup_set_admit(st, mp, ev: M.CleanupSet) -> None:
    if find(st.get("cleanup", []), "id", ev.id) is None:
        raise Refused(f"no cleanup item {ev.id!r}")


@fold("cleanup.set", cleanup=key("id"))
def _cleanup_set(st, mp, ev: M.CleanupSet, ts: str) -> str:
    row = find(st.get("cleanup", []), "id", ev.id)
    if row is None:
        return f"cleanup {ev.id}: no such item"
    changed = []
    for k, col in _COLUMNS.items():
        v = getattr(ev, k)
        if v is not None:
            row[col] = v
            changed.append(f"{col}={v}")
    return f"cleanup {ev.id}: " + (" ".join(changed) or "no change")


@admit("cleanup.waive")
def _cleanup_waive_admit(st, mp, ev: M.CleanupWaive) -> M.CleanupWaive:
    owed = [x["id"] for x in owed_cleanup(st)]
    status = {x["id"]: x.get("status") for x in st.get("cleanup", [])}
    if bad := [f"{i} ({status.get(i) or 'no such item'})" for i in ev.ids if i not in owed]:
        raise Refused(f"only cleanup still owed is waived, not {', '.join(bad)} — owed: {', '.join(owed) or 'none'}")
    return ev.model_copy(update={"ids": list(dict.fromkeys(ev.ids))})


@fold("cleanup.waive", cleanup=lambda st, mp, ev: ev.ids)
def _cleanup_waive(st, mp, ev: M.CleanupWaive, ts: str) -> str:
    waived = [x for x in st.get("cleanup", []) if x.get("id") in ev.ids]
    for x in waived:
        x["status"] = "waived"
    return f"cleanup waived by the operator: {', '.join(x['id'] for x in waived) or 'none'}"


worker_kind("listener.alloc", target="handler")


@admit("listener.alloc")
def _listener_alloc_admit(st, mp, ev: M.ListenerAlloc) -> None:
    held = find(st.get("listeners", []), "port", ev.port)
    if held and held.get("handler") != ev.handler:
        raise Refused(f"port {ev.port} already allocated to {held.get('handler')} "
                      f"({held.get('purpose') or '-'}) — assign a different port")


@fold("listener.alloc", listeners=key("port"))
def _listener_alloc(st, mp, ev: M.ListenerAlloc, ts: str) -> str:
    held = find_or_add(st.setdefault("listeners", []), "port", ev.port,
                       {"handler": ev.handler, "purpose": ev.purpose})
    if ev.purpose:
        held["purpose"] = ev.purpose
    return f"listener {ev.port} -> {ev.handler}" + (f" ({ev.purpose})" if ev.purpose else "")


@fold("listener.release", listeners=key("port"))
def _listener_release(st, mp, ev: M.ListenerRelease, ts: str) -> str:
    st["listeners"] = [x for x in st.get("listeners", []) if x.get("port") != ev.port]
    return f"listener {ev.port} released"

