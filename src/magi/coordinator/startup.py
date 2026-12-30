"""The steps of a run's start that come before its first pass. This module decides why a run does not start (`refusal`,
which `magi run` and the registry's `start` ask too), what a restart does to the ledger a dead coordinator left
(`rehydrate`), how brief.md becomes engagement data (`intake_brief`) and how the provided credentials reach the pod and
the ledger (`install_provided_creds`). docs/architecture/run.md (From start to the first worker) tells the order."""
from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path
from typing import TYPE_CHECKING, Literal

from magi.config.paths import content_dir
from magi.config.schema import no_binding
from magi.engagement.briefmarks import marked
from magi.engagement.intake import (
    IntakeGoal,
    IntakeResult,
    Texts,
    apply_intake,
    laid_out,
    mark,
    sha256_of,
    to_read,
)
from magi.engagement.loader import EngagementError, says
from magi.engagement.models import entry_value
from magi.engagement.settings import get_effective
from magi.runtime import health
from magi.runtime.ending import LIMIT_CAUSE, Limiter, limiter_tag
from magi.runtime.prompt import ContentFault, check_content
from magi.state import Refused
from magi.state import closures as CL
from magi.state import goals as GL
from magi.state import leases as LS
from magi.state import standing as SD
from magi.state.fold.handlers import SESSIONS
from magi.state.fold.scope import names_row
from magi.state.kinds import COORDINATOR
from magi.state.leases import PROVIDED_FOUND_ON
from magi.state.modes import MODES
from magi.state.refusal import AccountLeased
from magi.state.runs import INTERRUPTED

from . import checklists as CHK
from . import gate_kinds as GK
from . import stages as ST
from . import targets as T
from .planner import NoPlanner

if TYPE_CHECKING:
    from magi.engagement.models import ProvidedCredential

    from .loop import Coordinator


def refusal(eng_dir: Path, cfg: dict) -> str | None:
    """Why no run starts on the engagement at `eng_dir` under harness.yaml `cfg`, None when one may. The Coordinator
    refuses for the same reasons."""
    if why := no_binding(cfg):
        return why
    try:
        if why := get_effective(eng_dir, cfg).refusal():
            return why
        check_content(content_dir())
    except (EngagementError, ContentFault) as e:
        return str(e)
    return None


def check_row(c: Coordinator) -> None:
    """Raise ValueError when the run is bound to a row the coverage does not hold. A ledger with no coverage yet passes,
    so this is asked again after the seed."""
    rows = [r["scope_item"] for r in c.store.state["coverage"]]
    if c.row is not None and rows and c.row not in rows:
        raise ValueError(f"{c.row} is no coverage row: a run is bound to one of {', '.join(rows[:8])}"
                         + (f" (+{len(rows) - 8} more)" if rows[8:] else ""))


def rehydrate(c: Coordinator) -> None:
    """Close what a dead coordinator left open: its reviews are owed again, its sessions interrupted, its run ended. A
    row still active is left to the first pass (`stages.compare`)."""
    for si in [r["scope_item"] for r in c.store.state["coverage"] if r.get("review") == "in_review"]:
        c.apply({"kind": "coverage.set", "scope_item": si, "review": "owed"})
    # a coordinator owns every worker: a row still working at startup belongs to a process that is gone
    stale = c.store.runs.close_open_sessions(INTERRUPTED, "coordinator restarted while this session was open",
                                             Limiter.RESTART, LIMIT_CAUSE[Limiter.RESTART])
    if stale:
        c.log(f"  marked {stale} stale session row(s) {INTERRUPTED}{limiter_tag(Limiter.RESTART)}")
    c.end_killed()
    with c.store.pinned():
        t = c.store.projected(SESSIONS).totals()
    if t.fresh or t.resumes:
        c.log(f"  rehydrated from the ledger: {t.fresh} fresh handler session(s), {t.resumes} resume(s) so far")
    ST.ask_toolchains(c)


async def intake_brief(c: Coordinator) -> None:
    """Have the planner read brief.md and the bans once they or the pipelines changed, and merge what it finds into the
    engagement. Without a valid reading, one that brings something, the engagement stays as it is, the sessions get the brief
    itself (`intake.unread_brief`), and the next run start reads again."""
    texts = to_read(c.eng_dir, c.eng)
    if texts.changed:
        _dropped_orders(c, texts)
    if not texts.due:
        GK.ask_unread(c)
        return
    why = "this run has no planner" if isinstance(c.planner, NoPlanner) else "the planner gave no valid answer"
    try:
        got = await c.planner.intake(c.eng, c.work, c.owner, texts.part)
    except Exception as e:  # noqa: BLE001
        got, why = None, f"the reading failed: {str(e)[:300]}"
    if got is None:
        _unread(c, texts, why)
        return
    try:
        denied = frozenset(r["host"] for r in c.store.state.get("scope_rules", []) if r.get("action") == "deny"
                           ) - CL.shut(CL.closed(c.store.log))           # a closed host is the scope's still
        res = apply_intake(c.eng_dir, got, c.work, c.owner, cfg=c.rt.cfg, denied=denied, store=c.store, texts=texts)
    except (EngagementError, ValueError, OSError, Refused) as e:
        _unread(c, texts, f"the reading was not applied: {str(e)[:300]}")
        return
    c.reload_engagement()
    added = [e for e in c.eng.scope.in_ if e.value in res.scope_in]
    if added and c.store.state["coverage"] and (seeds := T.seedable(c, added)):
        T.seed_rows(c, seeds)
    if texts.fresh:
        _brief_goals(c, got.goals, res)
        _brief_orders(c, res)
    where = marked(c.eng_dir, c.eng, c.store, reading=True)["count"]
    c.journal("planner", res.summary() + (f"; {where}" if where else ""))
    if where:
        c.log(f"  brief intake: {where}")
    for kept in res.never:
        c.log(f"  brief intake: roe.scan.never keeps out {kept}")
    for kept in res.settings:
        c.log(f"  brief intake: {kept}")
    GK.ask_unread(c)
    unread = "" if MODES[c.eng.mode].approves_gates else res.unread
    if res.left_out or res.recorded or res.unclear or unread:
        if c.apply(GK.intake_gate(res.left_out, res.recorded, res.unclear, unread, res.stamp)) is None:
            raise ValueError("brief intake: the ledger refused what the operator has to decide (coordinator.log says why), and nothing "
                             "starts without his decision")
        c.log(f"  brief intake left out {len(res.left_out)} item(s), recorded {len(res.recorded)} for the operator to confirm and "
              f"found {len(res.unclear)} ban(s) for him to decide on{', with a part of brief.md not read' if unread else ''} — gate "
              "opened, nothing starts before the decision")
    # last: the brief and its bans count as read only once the ask about them is recorded
    mark(c.eng_dir, read=res.stamp, brief=sha256_of(texts.brief), unasked=None)


def _unread(c: Coordinator, texts: Texts, why: str) -> None:
    """No reading of `texts` came: the log and the journal say `why` and what the sessions get, and the bans are put to the
    operator."""
    gets = ("; nobody read brief.md, so every session gets it as it is written, a provided secret as its reference"
            if texts.fresh and says(texts.brief) else "")
    c.log(f"  brief intake: {why}{gets} — it is read at the next run start")
    c.journal("planner", f"brief intake: {why}{gets}")
    _bans_unread(c, texts)


def _bans_unread(c: Coordinator, texts: Texts) -> None:
    """Ask the operator before the harness's scans start on bans nobody read, unless he approved these very texts or the
    mode approves its gates."""
    runs = CHK.may_start(c) if texts.held else []
    asks = bool(runs) and not texts.approved and not MODES[c.eng.mode].approves_gates
    GK.ask_unread(c, GK.unread_gate(runs, texts.stamp) if asks else None)
    if runs and not asks:
        c.log(f"  the bans of brief.md and roe.prohibited are not read against the harness's scans: {', '.join(runs)} may start")


def _brief_goals(c: Coordinator, goals: Sequence[IntakeGoal], res: IntakeResult) -> None:
    """Record the brief's goals as the planner's. One that names something outside the scope is left out and put to the
    operator, so that a goal about one target never becomes the whole engagement's."""
    for g in goals:
        if unknown := [r for r in g.rows if not names_row(c.store.state, r)]:
            res.leave_out(f"goal {g.text!r}: it names {', '.join(unknown)}, no target of the scope — state it "
                          "again with `magi goal` once the target is in scope")
            continue
        try:
            c.store.apply({"kind": "goal.set", "goal_kind": g.kind, "text": g.text, "rows": list(g.rows)},
                          actor="planner")
        except (Refused, ValueError) as e:
            c.log(f"  brief intake: goal not recorded: {e}")


def _read_orders(c: Coordinator) -> dict[str, tuple[str, list[str]]]:
    """The sentence of each standing order read from the brief and the lines over it that it uses, by its id, without those a
    changed brief withdrew: the brief may say these again, and never again one the operator withdrew."""
    log = c.store.log
    gone = {e["id"] for e in log.events(kinds=("order.withdraw",)) if e["actor"] == COORDINATOR}
    return {e["id"]: (e["sentence"], e.get("under") or []) for e in log.events(kinds=("order.add",))
            if e.get("source") == SD.BRIEF and e["id"] not in gone}


def _dropped_orders(c: Coordinator, texts: Texts) -> None:
    """Withdraw each active standing order whose sentence, or a line over it that it uses, the changed brief of `texts` no
    longer holds, and tell which."""
    active, laid = {o["id"] for o in SD.active(c.store.state)}, laid_out(c.eng_dir, c.eng, texts.brief)
    if not (gone := {oid: said for oid, (said, under) in _read_orders(c).items() if oid in active and not laid.where(said, under)}):
        return
    for oid in gone:
        c.apply({"kind": "order.withdraw", "id": oid})
    told = "brief intake: brief.md changed and no longer says, or not under the words the order uses, " + "; ".join(
        f'"{said}" (standing order {oid}, withdrawn)' for oid, said in gone.items())
    c.log(f"  {told}")
    c.journal("planner", told)


def _brief_orders(c: Coordinator, res: IntakeResult) -> None:
    """Record the conduct and the hints read as standing orders, but a sentence that has its order wherever this one holds. One
    binds the rows its entries are; when one of them is no row of its own it binds the engagement, and its text says what
    it is about."""
    read, rows = _read_orders(c), T.rows_named(c)
    active = {o["id"] for o in SD.active(c.store.state)}
    given = [(said, place) for oid, (said, under) in read.items() if oid in active for place in res.laid.where(said, under)]
    ended = {said for oid, (said, _) in read.items() if oid not in active}
    for text, sentence, under, entries in res.told:
        at = [(sentence, place) for place in res.laid.where(sentence, under)]
        if sentence in ended or all(x in given for x in at):
            continue
        asked = list(dict.fromkeys(map(entry_value, entries)))
        named = [e for e in asked if names_row(c.store.state, e)]
        bound = [rows[e.lower()] for e in named if e.lower() in rows]
        if len(bound) < len(asked):
            bound = []
            if about := [e for e in named if e.lower() not in text.lower()]:
                text = f"{', '.join(about)}: {text}"
        try:
            c.store.apply({"kind": "order.add", "text": text, "rows": bound, "source": SD.BRIEF, "sentence": sentence,
                           "under": under}, actor=COORDINATOR)
        except (Refused, ValueError) as e:
            res.dropped.append(f'standing order "{text}" ({" ".join(str(e).split())[:200]})')
            continue
        given += at
        res.orders.append(c.store.state["orders"][-1]["id"])
        c.log(f"  brief intake: standing order {SD.order_line(c.store.state['orders'][-1])}")


def default_goals(c: Coordinator) -> None:
    """Record each default goal of the kind of work whose kind no goal of the ledger has, a withdrawn one included."""
    held = {g["kind"] for g in GL.goals(c.store.state)}
    if new := [g for g in c.work.goals if g.kind not in held]:
        c.apply_many([{"kind": "goal.set", "goal_kind": g.kind, "text": g.text} for g in new])


def install_provided_creds(c: Coordinator, creds: Sequence[ProvidedCredential] | None = None,
                           status: Literal["approved", "pending"] = "approved") -> None:
    """Copy the provided credentials (`creds`; None: all) into the pod and record each by its reference: the secret
    never enters the ledger. An operator's decision on a known one stands. ValueError when one cannot be installed."""
    creds = c.eng.roe.provided_credentials if creds is None else creds
    if not creds:
        return
    ex = c.exec()
    known = {x["cred"]: x for x in c.store.state["cred_approvals"]}
    everywhere = [e.value for e in c.eng.scope.in_]
    for pc in creds:
        try:
            ex.write_file(pc.ref, pc.install_bytes(c.eng_dir), worker_id="coordinator")
        except Exception as e:  # noqa: BLE001
            raise ValueError(f"provided credential {pc.label}: cannot install {pc.ref} in the pod: {e}") from None
        targets = pc.targets or everywhere
        row, sharing = known.get(pc.ref), pc.sharing_on(c.owner)
        missing: list[str] = []
        if row is None:
            evs = [{"kind": "cred.set", "cred": pc.ref, "type": pc.type, "username": pc.username, "use": pc.use,
                    "found_on": PROVIDED_FOUND_ON, "suspected_on": targets},
                   {"kind": "account.set", "cred": pc.ref, "status": status,
                    **({"sharing": sharing} if pc.type in LS.ACCOUNT_TYPES else {})}]
        else:                                  # a known one gains its missing targets and the file's sharing alone
            missing = [t for t in targets if t not in row["valid_on"] + row["suspected_on"]]
            share = (row.get("type") in LS.ACCOUNT_TYPES and not row.get("owner")
                     and LS.sharing(c.store.state, row) != sharing)
            if not missing and not share:
                continue
            evs = [*([{"kind": "cred.set", "cred": pc.ref, "suspected_on": missing}] if missing else []),
                   *([{"kind": "account.set", "cred": pc.ref, "sharing": sharing}] if share else [])]
        try:
            recorded = c.apply_many(evs, reraise=(AccountLeased,)) is not None
        except AccountLeased:                  # a row's lease keeps the sharing as it is: the missing targets alone
            recorded = not missing or c.apply({"kind": "cred.set", "cred": pc.ref, "suspected_on": missing}) is not None
        if not recorded:
            raise ValueError(f"provided credential {pc.label}: the ledger refused {pc.ref} (see coordinator.log)")


def load_conform(c: Coordinator) -> None:
    """Read the runners' conform records, and log each role-chain binding that has none."""
    c.capacity.load_conform()
    for b in c.capacity.unrecorded():
        c.log(f"  no conform record for {b} on {health.runner_of(c.cfg, b)}: its unfit, capability and heal checks "
              "are inert until `magi runtime conform` runs")
