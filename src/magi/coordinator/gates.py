"""The gate pass of a tick (`process_gates`), told in docs/architecture/gates.md: it withdraws the run's asks that are
settled, opens the gates the coordinator raises itself and decides what the owner's gate policy decides.

Which pending gates wait for the operator is the policy's answer (`judged`); which of them the run waits on is
`awaited_of`'s. A run that does not wait for the operator works past the gates that hold one row or one step, and pauses
at them only once nothing else can run (`paused_idle`).

A decision is one write with what it does, bound to the opening it judged: a gate that a record touched since the
pass's head is left to the next pass. Only a pass decides by policy, so a run ends no earlier than the pass that has
decided every gate the policy decides (`end_hold`)."""
from __future__ import annotations

import time
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from functools import cache
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal

from magi.callstop import CALL_STOPPED
from magi.clock import seconds_since
from magi.config.schema import HarnessConfigError
from magi.engagement.loader import EngagementError, read_doc
from magi.engagement.profile import gate_policy_in_force
from magi.engagement.settings import Effective, effective_of
from magi.mcp.worker import GateAnswer
from magi.state import EventStore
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
from magi.state import rank as RK
from magi.state import receipts as RC
from magi.state import requests as RQ
from magi.state import rows as RW
from magi.state import tracks as TR
from magi.state.fold.leases import DERIVED
from magi.state.fold.scope import names_in_scope
from magi.state.modes import Contact, GatePolicy, withdrawn

from . import admission as AD
from . import driver as DV
from . import gate_kinds as GK
from . import owed as OW
from . import policy as P
from . import stages as ST
from . import tracking as TK
from .targets import admits_by_inventory, by_inventory

ANSWER_S = 10.0     # how long a call waits for the decision of the gate it opened or was refused for

if TYPE_CHECKING:
    from magi.engagement.models import Engagement
    from magi.engagement.profile import OwnerProfile

    from .loop import Coordinator


async def process_gates(c: Coordinator) -> bool:
    """One gate pass. The run's own gates are judged before those of the rows. False when the run must pause: it does
    not wait for the operator, and a gate that only he decides is pending."""
    GK.close_left_gates(c)
    GK.withdraw_run_asks(c)
    GK.ask_proposed(c)
    c.at = c.store.head()           # the head the pass decides at, after the operator's requests were admitted
    _approve_creds(c)
    _decide_accounts(c)
    for own in (True, False):
        _decide_by_policy(c, own)
    if not c.wait_for_operator and (waiting := _stops_for(c)):
        c.log(f"  {len(waiting)} gate(s) await the operator — pausing (magi approve|deny)")
        return False
    return True


def answer(c: Coordinator, si: str, gate: tuple[str, str], worker: str) -> GateAnswer | None:
    """The decision of `gate`, which a call of `worker`'s session on row `si` opened or found asking, as that session
    would read it. Waits in the call's thread; None once the time is up, the gate ended or the call was stopped."""
    c.pass_due()
    age = seconds_since(GT.recorded(c.store, lambda h: h.opened_at(*gate))) or 0.0
    # the opening's stamp names a whole second: the wait counts from its end
    stopped, deadline, seen = CALL_STOPPED.get(), time.monotonic() + ANSWER_S + 1 - age, 0
    while (told := c.inbox.decision(si, f"worker:{worker}", gate)) is None:
        left = deadline - time.monotonic()
        if left <= 0 or (stopped is not None and stopped()) or not GT.of(c.store.state, gate[0], step=gate[1]):
            return None
        seen = c.store.wait_head(seen, min(0.25, left))
    return GateAnswer(*told)


def _decide_by_policy(c: Coordinator, own: bool) -> None:
    """Write the gate policy's decision on each pending gate of the run (`own`) or of the rows that it does not leave to
    the operator. Each is judged again right before its write, because an earlier decision may change the answer."""
    pending = [g for g in GT.pending(c.store.state) if (g["handler"] == "coordinator") == own]
    if all(pol == "block" for _, pol in _judged(c, pending)):
        return
    for g in pending:
        if (pol := _policy(c, g)) == "block":
            continue
        status = "denied" if pol == "deny" else "approved"
        why = GA.refused(c.eng.roe.refusals, g)
        ev = {"kind": "gate.decide", "scope_item": g["handler"], "status": status, "next_step": g["next_step"],
              **({"outcome": f"This is final: {why}."} if why else {})}
        if (d := GK.decision(c, g, ev)) is None:        # an effect outside the ledger failed: the gate stays pending
            continue
        written = c.decide(d.events)
        if written is None and d.effect:                # the store refused the effect: the decision stands without it
            d = d.refused(g, "the line above")
            written = c.decide(d.events)
        if written is None or written.returned:
            continue
        if d.after is not None:
            d.after()
        if status == "denied":
            c.log(f"  gate {g['kind']} on {g['handler']}: denied by policy{why and f': {why}'}")


def policy_pending(c: Coordinator) -> list[dict]:
    """The pending gates that the gate policy decides at the next gate pass."""
    return [g for g, pol in _judged(c, GT.pending(c.store.state)) if pol != "block"]


type EndHold = Literal["pipeline", "gates"]


def end_hold(c: Coordinator) -> EndHold | None:
    """What holds the run's end: `pipeline` while a pipeline run is driven or followed, `gates` while a session still
    has to read a decision, the gate policy has one to make or one of the operator's is not applied yet."""
    if DV.driving(c):
        return "pipeline"
    if unsettled(c) or policy_pending(c) or any(map(RQ.decision, RQ.waiting(c.store))):
        return "gates"
    return None


def _judged(c: Coordinator, gates: list[dict]) -> list[tuple[dict, GatePolicy]]:
    """Each of `gates` with the gate policy's judgement of it."""
    if not gates:
        return []
    with judging(c.owner, c.work.contact, c.eng, c.settings, c.store) as judge:
        return [(g, judge(g)) for g in gates]


def unsettled(c: Coordinator) -> list[dict]:
    """The decided gates that a handler's start still has to tell its row's session: the run neither stops nor finishes
    before. A held row's wait for its release, and those of a row no handler works are read by its scout."""
    st = c.store.state
    if GL.stop(st) is not None:
        return []
    lasting = HD.lasting(st)
    return [g for g in GT.of(st, status=GT.DECIDED) if not GK.FAMILY.of(g)
            and (row := TR.coverage_row(st, si := g["handler"])) and not LC.row_held(st, row)
            and not TK.no_handler(c, si, st) and (ST.due(c, si, st, lasting) or _starts_later(c, si))]


def _starts_later(c: Coordinator, si: str) -> bool:
    """Whether the first step that row `si` owes starts at a later pass or run: the spend or the testing window refuses
    it now, or the run's spawn allowance is spent."""
    with c.store.borrowed() as (st, mp):
        asker = next((s.asker for s in OW.starts(ST.read_of(c, st, mp), si, c.work.order)), None)
    if asker is None:
        return False
    no = AD.refusal(c, AD.Start(asker, si))
    if no is None or no.why is None:               # none: the row's wait for its scout
        return c.spawns_spent()
    return no.why in (HD.SPEND, HD.WINDOW)


def waits(c: Coordinator, g: Mapping[str, Any]) -> bool:
    """Whether pending gate `g` waits for the operator: the policy neither approves nor denies it."""
    return _policy(c, g) == "block"


def _policy(c: Coordinator, g: Mapping[str, Any]) -> GatePolicy:
    return judged(c.owner, c.work.contact, c.eng, c.settings, c.store, g)


def judged(owner: OwnerProfile, contact: Contact, eng: Engagement, eff: Effective, store: EventStore,
           g: Mapping[str, Any]) -> GatePolicy:
    """What the gate policy does with open gate `g`, as the ledger stands. The gate pass and the front-ends both ask
    this, so a gate the operator sees as his is one the next pass leaves to him."""
    with judging(owner, contact, eng, eff, store) as judge:
        return judge(g)


@contextmanager
def judging(owner: OwnerProfile, contact: Contact, eng: Engagement, eff: Effective,
            store: EventStore) -> Iterator[Callable[[Mapping[str, Any]], GatePolicy]]:
    """`judged` for each gate the block asks about, with the ledger read once, at one head, however many they are. The
    block writes nothing."""
    with store.pinned():
        st = store.state
        ceiling = 0.0 if HD.overspent(st, store) else HD.ceiling(st)    # 0: an attempt ceiling waits for the operator
        history = cache(lambda: store.projected(GT.HISTORY))
        approved = cache(lambda: GK.inventory_approved(store))
        gone = withdrawn(store.log)

        def judge(g: Mapping[str, Any]) -> GatePolicy:
            held = GK.PROMOTE.of(g) and admits_by_inventory(eff) and not approved()
            barred = bool(GA.deniable(g)) and GA.denial_stands(st, history(), g)
            return P.open_gate_policy(owner, contact, eng, g, cost_ceiling=ceiling, promotion_held=held, st=st,
                                      barred=barred,
                                      withdrawn=any(gone(h) for h in (g.get("host"), g.get("address"))
                                                    if h and not names_in_scope(st, h)))
        yield judge


def operator_waits(d: str | Path, cfg: dict, store: EventStore) -> Callable[[Mapping[str, Any]], bool]:
    """Whether a pending gate of the engagement in `d` waits for the operator, for a front-end outside the run. Where
    the engagement's settings cannot be read, every gate does."""
    try:
        eff = effective_of(d, read_doc(d), cfg, store.pair)
    except (EngagementError, HarnessConfigError):
        return lambda g: True
    return lambda g: judged(eff.owner, eff.work.contact, eff.eng, eff, store, g) == "block"


def standing(store: EventStore, cfg: dict) -> list[str]:
    """The requests not yet settled and the open gates as lines, each pending gate told as the operator's or the gate
    policy's."""
    waits = operator_waits(store.dir, cfg, store)
    with store.pinned():
        return RC.standing_lines(store.state, store.projected(GT.HISTORY), waits,
                                 requests=store.projected(RQ.REQUESTS).open())


def for_phase(c: Coordinator, g: Mapping[str, Any], phase: GL.Phase) -> bool:
    """Whether the run in `phase` still has a use for the decision of gate `g`: a row's gate only while the phase starts
    the work that reads it. No phase waits for the hold of a finished row."""
    if GT.holds(g) and LC.done(TR.coverage_row(c.store.state, g["handler"]) or {}):
        return False
    if phase == GL.WORKING:
        return True
    if GT.session_question(g):
        return AD.in_phase(phase, HD.Asker.TURN)
    if TR.coverage_row(c.store.state, si := g["handler"]) is None:
        return phase == GL.SETTLING or TB.of(g).finishing
    return AD.in_phase(phase, ST.asker_of(c, si))


def _pending(c: Coordinator) -> list[dict]:
    """The pending gates that the run's phase still has a use for."""
    st = c.store.state
    pending, phase = GT.pending(st), GL.phase(st)
    return [g for g in pending if for_phase(c, g, phase)]


def awaited(c: Coordinator) -> list[dict]:
    """The pending gates the run waits on, whether the operator or the next gate pass decides them."""
    st = c.store.state
    return awaited_of(_pending(c), c.wait_for_operator,
                      lambda g: P.critical_path(c.owner, c.work.contact, c.eng, g, st))


def _stops_for(c: Coordinator) -> list[dict]:
    """The pending gates that a run pauses at when it does not wait for the operator: those it waits on that only he
    decides."""
    return [g for g, pol in _judged(c, awaited(c)) if pol == "block"]


def awaited_of(pending: list[dict], wait_for_operator: bool,
               on_path: Callable[[Mapping[str, Any]], bool] = lambda g: False) -> list[dict]:
    """Of `pending`, the gates a run waits on. One that does not wait for the operator works past those that hold one
    row or one step, those on a high or critical path (`on_path`) and the planner's question. None waits for an ask about
    what the planner proposed."""
    pending = [g for g in pending if not TB.of(g).proposal]
    return pending if wait_for_operator else [
        g for g in pending if TB.of(g).holds in ("run", "asker") and not (
            GK.row_question(g) or GT.session_question(g) or on_path(g))]


def paused_idle(c: Coordinator) -> bool:
    """Whether a run that does not wait for the operator pauses at the gates it worked past, asked once nothing else can
    run. The log names each."""
    if c.wait_for_operator or not (asks := awaited_of(_pending(c), True)):
        return False
    c.log(f"  nothing else can run: {len(asks)} gate(s) await the operator — pausing (magi approve|deny): "
          + "; ".join(str(g["next_step"])[:160] for g in asks))
    return True


def _approve_creds(c: Coordinator) -> None:
    """Approve the pending credentials that need no gate: all of them where the policy logs `cred-use`, else a token
    derived from an approved one. A denial of the credential, its account or its source is never overridden."""
    auto = gate_policy_in_force(c.eng, c.owner, c.work.contact, "cred-use") == "auto_log"
    with c.store.pinned():
        st = c.store.state
        # an account the login check left suspected is put in use by a check that logs it in, never by the policy
        pending = [x for x in st["cred_approvals"] if LS.status(st, x) == "pending" and not LS.suspected(st, x)
                   and not LS.account_denied(st, x)]
        source = c.store.projected(DERIVED).links(*(x["cred"] for x in pending))
    for x in pending:
        src = RW.find(st["cred_approvals"], "cred", source.get(x["cred"], ""))
        if LS.revoked_source(st, source, x["cred"]) is not None:
            continue
        if not auto and (src is None or LS.status(st, src) != "approved"):
            continue
        c.apply({"kind": "account.set", "cred": x["cred"], "status": "approved"})


def _undecided_accounts(st: Mapping[str, Any]) -> list[dict]:
    """The test accounts that have no `account` decision and no gate asking for one."""
    asked = {g["handler"] for g in GT.of(st) if GK.ACCOUNT.of(g)}
    return [x for x in st["cred_approvals"]
            if x.get("test_account") and not LS.acct(st, x).get("account") and x["cred"] not in asked]


def _decide_accounts(c: Coordinator) -> None:
    """Open the `account` gate of each test account nobody was asked about, decided at once where the decision on its
    fixture carries to it. One whose source is denied gets none: the store would refuse its approval."""
    if not _undecided_accounts(c.store.state):
        return
    with c.store.pinned():
        st, history = c.store.state, c.store.projected(GT.HISTORY)
        new = _undecided_accounts(st)
        source = c.store.projected(DERIVED).links(*(x["cred"] for x in new))
        words = [(x, FX.carried(st, history, x)) for x in new if LS.revoked_source(st, source, x["cred"]) is None]
    for x, word in words:
        ask = GK.account_gate(x)
        # the note names the operator's decision: one without a note reads as the policy's
        c.apply_many([ask] if word is None else GA.settled(
            ask, word.status, None if word.by_policy else f"the operator's decision on {x['fixture']}, the fixture it is",
            [GA.cred_set(GK.ACCOUNT.policy, x["cred"], word.status)]))


async def checkpoint(c: Coordinator) -> bool:
    st = c.store.state
    if not P.checkpoint_due(st):
        return True
    pol = gate_policy_in_force(c.eng, c.owner, c.work.contact, "checkpoint")
    if pol == "auto_log":
        c.apply({"kind": "checkpoint"})
        return True
    if not any(GK.CHECKPOINT.of(g) for g in GT.of(st)):
        c.apply(GK.checkpoint_gate(st["control"]["spawns_used"]))
    if "checkpoint" not in c.gate_state.logged:
        c.gate_state.logged.add("checkpoint")
        c.log("  checkpoint due — waiting for the operator")
    return c.wait_for_operator


def recon_over(c: Coordinator) -> bool:
    """Whether the recon is over and the run stands at its inventory checkpoint, where no standstill is asked: every row
    is finished, and every seed closed on its inventory or as covered."""
    st = c.store.state
    return LC.all_done(st) and not IV.unfinished_seeds(st) and inventory_checkpoint(c, ask=False)


def inventory_checkpoint(c: Coordinator, *, ask: bool = True) -> bool:
    """Whether the run's end waits at its inventory checkpoint (ADR-0038), opened here unless `ask` is False. It waits
    until the operator approves, while hosts await a promotion or the recon left something open."""
    if not by_inventory(c) or GK.inventory_approved(c.store):
        return False
    awaiting = c.store.inventory.tally(RW.own_names(c.store.state)).awaiting
    if awaiting and any(GK.INVENTORY.of(g) for g in GT.pending(c.store.state)):
        return True
    seeds = RK.recon(c.store)
    if not awaiting and not any(s.left for s in seeds):
        return False
    if ask:
        unmet = GL.unmet(c.store.state)
        GK.ask(c, GK.inventory_gate(awaiting, seeds, unmet, GR.answers(c.store, unmet), RK.asks(c.store),
                                    PK.free(c.store.state), GR.worth(c.store), PK.of(c.store.state)), again=True)
    return True


def open_cost_gate(c: Coordinator) -> bool:
    """Whether the spend holds the run. Its `cost-ceiling` gate is opened here when none is open."""
    st = c.store.state
    if not HD.overspent(st, c.store):
        return False
    spent, ceiling = GK.cost_spent(c), c.settings.max_cost_usd
    if not any(GK.COST.of(g) for g in GT.of(st)):
        c.apply(GK.cost_ceiling_gate(spent, ceiling, c.settings.cost_unit_usd))
    if "budget" not in c.gate_state.logged:
        c.gate_state.logged.add("budget")
        c.log(f"  cost ceiling reached (${spent:.2f} of ${ceiling:.2f}) — waiting for the operator")
    return True


async def cost_gate(c: Coordinator) -> bool:
    """Whether the pass goes on: the spend holds nothing, or the run waits for the operator."""
    return not open_cost_gate(c) or c.wait_for_operator
