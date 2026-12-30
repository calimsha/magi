"""The folds that steer a run: settings, checkpoints, steers and what the sessions read of them, requests and
their receipts, guardrail blocks, hops, and how a run starts, stops and ends. `docs/architecture/ledger.md`
(Control and requests) and `sessions.md` (Steers) tell them.

Three projections are kept here: `SETTINGS`, the value the last `setting.set` of each key recorded; the inbox,
the records addressed to a session; and the requests, each with the outcome its receipt settled. Several kinds
fold to nothing in the snapshot: they are read from the event log or from one of these tables.

A steer releases no hold: one on a held row waits for the row's next session."""
from __future__ import annotations

import json
import sqlite3
from itertools import takewhile
from typing import TYPE_CHECKING, Any

from pydantic import ValidationError

from .. import db
from .. import gates as GT
from .. import goals as GL
from .. import holds as HD
from .. import inbox as IB
from .. import interrupts as IR
from .. import inventory as IV
from .. import lifecycle as LC
from .. import models as M
from .. import receipts as RC
from .. import requests as RQ
from .. import standing as SDG
from .. import steers as SD
from .. import tracks as TR
from ..kinds import OPERATOR
from ..knobs import KNOBS
from ..refusal import Refused
from ..rows import find
from . import projection as PR
from .registry import (
    WHOLE,
    Projected,
    admit,
    admit_projected,
    appended,
    fold,
    follows,
    planner_kind,
    positions,
    worker_kind,
)

if TYPE_CHECKING:
    from ..store import EventStore

_KNOB_PREFIX = "budgets."


def snapshot_cell(setting: str) -> tuple[str, str] | None:
    """The (section, field) a setting folds into and `M.Knobs` validates it by. None for any other key;
    `_setting` still folds two sorts of those, the planner's session and the kept `roe` keys."""
    if setting in ("mode", "dead_end_claims"):
        return "engagement", setting
    knob = setting.removeprefix(_KNOB_PREFIX)
    return ("control", knob) if setting.startswith(_KNOB_PREFIX) and knob in KNOBS else None


@fold("checkpoint")
def _checkpoint(st, mp, ev: M.Checkpoint, ts: str) -> str:
    st["control"]["last_checkpoint_at"] = st["control"]["spawns_used"]
    return f"checkpoint at spawn {st['control']['spawns_used']}"


@admit("setting.set")
def _setting_admit(st, mp, ev: M.SettingSet) -> None:
    cell = snapshot_cell(ev.key)
    if cell is None:
        return
    try:
        M.Knobs.model_validate({cell[1]: ev.value})
    except ValidationError as e:
        raise Refused(f"{ev.key}: {e.errors()[0]['msg']}") from None
    if ev.value is None:
        raise Refused(f"{ev.key}: a value in force is required")


@fold("setting.set")
def _setting(st, mp, ev: M.SettingSet, ts: str) -> str:
    if (cell := snapshot_cell(ev.key)) is not None:
        section, field_ = cell
        st[section][field_] = KNOBS[field_].kind(ev.value) if section == "control" else ev.value
    elif ev.key == SD.PLANNER_SESSION:
        st["engagement"]["directs"] = SD.directing(ev.value, next_position(st))
    elif ev.key in HD.KEPT:
        st["engagement"]["roe"] = {**st["engagement"].get("roe", {}), HD.KEPT[ev.key]: ev.value}
    via = f"; {ev.source}" if ev.source else ""
    said = " by " + ", ".join(f'"{s}"' for s in ev.sentences) if ev.sentences else ""
    return f"setting {ev.key} = {json.dumps(ev.value, ensure_ascii=False)} ({ev.origin}{via}){said}"


SETTINGS = "settings"


class Settings:
    """The view of `SETTINGS`: the value the last `setting.set` of each key recorded."""
    __slots__ = ("_ask",)

    def __init__(self, ask: PR.Ask) -> None:
        self._ask = ask

    def _rows(self, where: str, *args: Any) -> list[dict[str, Any]]:
        """The rows `where` keeps, in key order, shaped as `setting.set` events."""
        return [{"key": k, "value": json.loads(v)} for k, v in self._ask(
            lambda conn: conn.execute(f"SELECT key, value FROM p_settings{where} ORDER BY key", args).fetchall())]

    def all(self) -> dict[str, Any]:
        """Every setting by key, in key order. They are decoded in one go, because every pass reads them."""
        return json.loads(self._ask(lambda conn: conn.execute(
            "SELECT json_group_object(key, json(value)) FROM (SELECT key, value FROM p_settings ORDER BY key)"
        ).fetchone())[0])

    def positions(self) -> dict[str, int]:
        """The ledger position of each key's last `setting.set`."""
        return dict(self._ask(lambda conn: conn.execute("SELECT key, seq FROM p_settings").fetchall()))

    def admission(self) -> str:
        """The admission in force, `BY_MAP` when none is recorded."""
        return IV.recorded_admission(self._rows(" WHERE key = ?", IV.ADMISSION))

    def directs(self) -> int | None:
        """The position since which a planner directs, 0 when none does; None when no record says."""
        row = self._ask(lambda conn: conn.execute("SELECT value, seq FROM p_settings WHERE key = ?",
                                                  (SD.PLANNER_SESSION,)).fetchone())
        return None if row is None else SD.directing(json.loads(row[0]), row[1])


def recorded_settings(store: EventStore) -> dict[str, Any]:
    """Every setting as the ledger records it, read at one head. A key the snapshot does not hold has no other
    source."""
    with store.pinned():
        return store.projected(SETTINGS).all()


def promote_after(store: EventStore) -> str:
    """The `promote_after` in force, `seed` when none is recorded."""
    return str(recorded_settings(store).get("promote_after") or "seed")


def _settings_value(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False)


def _settings_rows(conn: sqlite3.Connection) -> PR.Rows:
    """The table read from the whole log: the last `setting.set` of each key."""
    last = {e["key"]: e for e in db.events(conn, kinds=("setting.set",))}
    return {"p_settings": [(k, _settings_value(e.get("value")), e["seq"]) for k, e in last.items()]}


def _settings_update(conn: sqlite3.Connection, d: PR.Delta) -> None:
    conn.execute("INSERT OR REPLACE INTO p_settings VALUES (?, ?, ?)", (d.ev.key, _settings_value(d.ev.value), d.seq))


PR.table(SETTINGS, reads=(), kinds=("setting.set",), version=1,
         ddl=(("CREATE TABLE IF NOT EXISTS p_settings(key TEXT PRIMARY KEY, value TEXT NOT NULL, seq INTEGER NOT NULL) "
               "WITHOUT ROWID"),),
         tables=(("p_settings", "key"),), rows=_settings_rows, update=_settings_update, view=Settings)


@admit("guardrail.add")
def _guardrail_admit(st, mp, ev: M.GuardrailAdd) -> None:
    if len(ev.task_class) > 200:
        raise Refused("task_class is too long — record the CLASS, not the content: a terse technique label, "
                      "never the blocked payload or prompt.")


@fold("guardrail.add", guardrail_blocks=appended("guardrail_blocks"))
def _guardrail(st, mp, ev: M.GuardrailAdd, ts: str) -> str:
    gb = st.setdefault("guardrail_blocks", [])
    gb.append({"agent": ev.agent, "model": ev.model, "task_class": ev.task_class, "scope_item": ev.scope_item,
               "timestamp": ts, "operator_verdict": ev.verdict, "note": ev.note})
    unrev = sum(1 for g in gb if g.get("operator_verdict") == "unreviewed")
    return (f"guardrail #{len(gb)} {ev.agent}@{ev.model} {ev.task_class!r} ({unrev} unreviewed) — do not "
            "re-run the same task on another model to shop for one that won't object; the fallback chain is "
            "the recorded, bounded path.")


@fold("guardrail.release", guardrail_blocks=positions(
    "guardrail_blocks", lambda g, ev: g.get("scope_item") == ev.scope_item and not g.get("released")))
def _guardrail_release(st, mp, ev: M.GuardrailRelease, ts: str) -> str:
    held = [g for g in st.get("guardrail_blocks") or [] if g.get("scope_item") == ev.scope_item and not g.get("released")]
    for g in held:
        g["released"] = True
    return f"guardrail release {ev.scope_item}: {len(held)} block(s) released by the operator's vouch"


worker_kind("journal", target="scope_item", helpers=M.HELPER_ROLES)


@fold("journal")
def _journal(st, mp, ev: M.Journal, ts: str) -> str:
    return f"journal {ev.category}" + (f" {ev.scope_item}" if ev.scope_item else "") + f": {ev.text[:120]!r}"


@fold("run.idle")
def _idle(st, mp, ev: M.RunIdle, ts: str) -> str:
    return f"run idle: {ev.reasons}"


@fold("facet.stall")
def _stall(st, mp, ev: M.FacetStall, ts: str) -> str:
    return f"facet stall {ev.scope_item} ({ev.why}): {', '.join(ev.facets)}"


@fold("run.start")
def _run_start(st, mp, ev: M.RunStart, ts: str) -> str:
    return f"run start: code {ev.digests.get('code')}"


@fold("run.end", stop=WHOLE)
def _run_end(st, mp, ev: M.RunEnd, ts: str) -> str:
    st.pop(GL.STOP, None)
    return f"run end: {ev.status} ({ev.why}, cause {ev.cause})"


@fold("run.stop", stop=WHOLE)
def _run_stop(st, mp, ev: M.RunStop, ts: str) -> str:
    """The run stops for the first cause recorded; a later one changes no end."""
    if GL.stop(st) is None:
        st[GL.STOP] = [{"why": ev.why}]
    return "run stop" + (" now" if ev.now else " (after in-flight turns)") + ("" if ev.why == "stop" else f": {ev.why}")


@admit("finish")
def _finish_admit(st, mp, ev: M.Finish) -> None:
    if GL.finish(st) is not None:
        raise Refused("finish: a finish stands already")
    if not st["coverage"]:
        raise Refused("finish: the engagement has no coverage row yet")


@fold("finish", finish=WHOLE)
def _finish(st, mp, ev: M.Finish, ts: str) -> str:
    st[GL.FINISH] = [{"note": ev.note, "ts": ts, "after_seq": st["last_seq"]}]
    return "the operator finished the engagement" + (f": {ev.note}" if ev.note else "")


@admit("finish.withdraw")
def _finish_withdraw_admit(st, mp, ev: M.FinishWithdraw) -> None:
    if GL.finish(st) is None:
        raise Refused("finish.withdraw: no finish stands")


@fold("finish.withdraw", finish=WHOLE)
def _finish_withdraw(st, mp, ev: M.FinishWithdraw, ts: str) -> str:
    st.pop(GL.FINISH, None)
    return f"the operator withdrew the finish: {ev.reason}"


def _untold(st: dict, si: str) -> list[int]:
    """The numbers of the planner's steers on row `si` that wait to be read: neither told nor lapsed."""
    mine = [s for s in st.get("steers") or [] if s["scope_item"] == si and s["actor"] == "planner"]
    return [s["n"] for s in SD.due(st, mine, SD.told(st, si), SD.marker(st, si))]


def _asked_since(st: dict, si: str, n: int) -> bool:
    """Whether row `si`'s session asked the planner a question after steer `n`. `asked_at` is the number of
    steers there were at its newest question."""
    h = find(st["handlers"], "scope_item", si)
    return h is not None and h.get("asked_at", 0) >= n


def _planner_steer(st: dict, mp: dict, ev: M.Steer) -> None:
    """The planner steers one row that is not done; on a held row the steer waits. A second steer before the
    first is read must answer a question of the row's session or interrupt it."""
    row = TR.coverage_row(st, ev.scope_item)
    if row is None:
        raise Refused(f"{ev.scope_item} is no coverage row: a steer of the planner's names one row, never `*`")
    if LC.done(row):
        raise Refused(f"{ev.scope_item} is {LC.state(row)}: a closed row runs no session that would read the steer")
    if ev.interrupt:
        if (why := IR.refusal(st, ev.scope_item)) is not None:
            raise Refused(why)
    elif (untold := _untold(st, ev.scope_item)) and not _asked_since(st, ev.scope_item, untold[-1]):
        raise Refused(f"your steer #{untold[-1]} has not reached {ev.scope_item} yet: its sessions read it at their next "
                      "tool result or start, and until then the row takes no other steer of yours but one that answers "
                      "a question its session asks you")


planner_kind("steer", check=_planner_steer)


@admit("steer")
def _steer_admit(st, mp, ev: M.Steer) -> M.Steer:
    """The store stamps the stage a steer is for, 0 for `*`: a recorder that gives one is refused."""
    if ev.refs and ev.skill is None:
        raise Refused("refs without a skill: name the skill they are references of")
    if ev.for_stage is not None:
        raise Refused("a steer's stage is stamped by the store: omit `for_stage`")
    if ev.limits and ev.actor != "planner":
        raise Refused("limits are the planner's: the operator's steer is its own word")
    if why := SDG.order_refusal(st, (x.source for x in ev.limits)):
        raise Refused(why)
    return ev.model_copy(update={"for_stage": 0 if ev.scope_item == "*" else SD.in_course(st, ev.scope_item)})


def _interrupting(ev: M.Steer) -> bool:
    return ev.interrupt and ev.actor == IR.PLANNER


@fold("steer", steers=lambda st, mp, ev: (len(st.get("steers") or ()) + 1,),
      handlers=lambda st, mp, ev: (ev.scope_item,) if _interrupting(ev) else ())
def _steer(st, mp, ev: M.Steer, ts: str) -> str:
    steers = st.setdefault("steers", [])
    n = len(steers) + 1
    material = ({"skill": ev.skill, "refs": ev.refs} if ev.skill else {})
    if ev.trigger:
        material["trigger"] = ev.trigger
    limits = {"limits": [x.model_dump() for x in ev.limits]} if ev.limits else {}
    steers.append({"n": n, "scope_item": ev.scope_item, "text": ev.text, "actor": ev.actor, "ts": ts, **material,
                   "for_stage": ev.for_stage, **limits, "at": next_position(st)})
    if _interrupting(ev):
        IR.interrupted(st, ev.scope_item)
        return (f"steer #{n} {ev.scope_item} (interrupting): {ev.text[:120]!r} — its running turn is interrupted at the "
                "coordinator's next beat")
    return f"steer #{n} {ev.scope_item}: {ev.text[:120]!r}"


def _session_read_worker(st, mp, ev: M.SessionRead, w) -> None:
    """A worker records only the terms its own calls decide by. What its texts carried, and the decisions they
    told, is recorded by the coordinator that delivered them."""
    if (ev.worker_id, ev.scope_item) != (ev.actor, w.target) or ev.upto or ev.told:
        raise Refused(f"{ev.actor} records the terms its own calls decide by, on its row, and nothing else of a read")


worker_kind("session.read", target="scope_item", helpers=M.HELPER_ROLES, check=_session_read_worker)


@admit("session.read")
def _session_read_admit(st, mp, ev: M.SessionRead) -> None:
    if (at := max(ev.upto, ev.terms or 0)) > int(st.get("last_seq") or 0):
        raise Refused(f"session.read reaches position {at}, past the ledger's head")


@admit_projected("session.read", GT.HISTORY)
def _session_read_told(st, mp, ev: M.SessionRead, projected: Projected) -> M.SessionRead:
    """Keep of `told` (a gate's step -> the position of the decision told) only what is still untold. A gate
    decided or asked again since the read is not the one it ends."""
    if not ev.told:
        return ev
    untold = {(g["next_step"], at) for g, at in projected(GT.HISTORY).untold(ev.scope_item)}
    present = {step: at for step, at in ev.told.items() if (step, at) in untold}
    return ev if present == ev.told else ev.model_copy(update={"told": present})


@follows("session.read")
def _told_ends(st, mp, ev: M.SessionRead) -> list[dict]:
    """A read that told decisions closes their gates in the same write."""
    return [{"kind": "gate.close", "scope_item": ev.scope_item, "next_step": step} for step in _open(st, ev)]


def _open(st: dict, ev: M.SessionRead) -> list[str]:
    """The steps read `ev` told whose gate is still open: the decision of a closed one wakes no stage."""
    return [step for step in ev.told if GT.of(st, ev.scope_item, step=step)]


def _wakes(st: dict, ev: M.SessionRead) -> bool:
    """Whether this read tells the row's own written stage a gate's decision or a steer of the operator's, so
    that a hand-back may spend it. A steer older than the stage does not count: the stage began with it."""
    h, si = SD.handler(st, ev.scope_item), ev.scope_item
    if h.get("worker_id") != ev.worker_id or h.get("authored") is None or h.get("aside") or h.get("woken"):
        return False
    if _open(st, ev):
        return True
    after = max(int(h.get("marker") or 0), SD.cursor(st, si, ev.worker_id))
    if ev.upto <= after:
        return False
    names = (si, "*", (TR.coverage_row(st, si) or {}).get("parent"))
    newer = takewhile(lambda s: s["at"] > after, reversed(st.get("steers") or []))
    return any(s["actor"] == OPERATOR and s["at"] <= ev.upto and s["scope_item"] in names for s in newer)


@fold("session.read", session_reads=lambda st, mp, ev: ((ev.scope_item, ev.worker_id),),
      handlers=lambda st, mp, ev: (ev.scope_item,) if _wakes(st, ev) else ())
def _session_read(st, mp, ev: M.SessionRead, ts: str) -> str:
    """Raise the session's cursor and the terms its calls decide by. Neither ever goes back."""
    woke = _wakes(st, ev)
    if woke and (h := find(st["handlers"], "scope_item", ev.scope_item)) is not None:
        h["woken"] = True
    reads = st.setdefault("session_reads", [])
    row = next((r for r in reads if r["scope_item"] == ev.scope_item and r["worker_id"] == ev.worker_id), None)
    if row is None and (ev.upto or ev.terms):           # a read that told decisions alone sets no cursor
        reads.append(row := {"scope_item": ev.scope_item, "worker_id": ev.worker_id, "upto": 0})
    if row is not None:
        row["upto"] = max(row["upto"], ev.upto)
    if row is not None and ev.terms:
        row["terms"] = max(row.get("terms") or 0, ev.terms)
    if ev.terms:
        return f"{ev.worker_id} on {ev.scope_item} decides by the settings and scope as of position {ev.terms}"
    return (f"{ev.worker_id} on {ev.scope_item} read up to position {ev.upto}"
            + (f", told {len(ev.told)} decision{'s' if len(ev.told) > 1 else ''}" if ev.told else "")
            + (", which woke its stage" if woke else ""))


def _inbox_update(conn: sqlite3.Connection, d: PR.Delta) -> None:
    """Insert the item a record makes, if any. No later record changes it."""
    ev = d.ev
    n = conn.execute("SELECT count(*) + 1 FROM p_inbox WHERE kind = ?", (IB.STEER,)).fetchone()[0] \
        if ev.kind == "steer" else 0
    if (it := IB.item({"actor": ev.actor, **M.payload(ev), "kind": ev.kind}, d.seq, n)) is not None:
        conn.execute("INSERT INTO p_inbox VALUES (?, ?, ?, ?, ?, ?, ?, ?)", it)


_INBOX_DDL = (
    ("CREATE TABLE IF NOT EXISTS p_inbox(seq INTEGER PRIMARY KEY, kind TEXT NOT NULL, to_kind TEXT NOT NULL, "
     "to_name TEXT NOT NULL, ref INTEGER NOT NULL, actor TEXT NOT NULL, stage INTEGER, origin TEXT)"),
    "CREATE INDEX IF NOT EXISTS p_inbox_to ON p_inbox(to_name, seq)",
    "CREATE UNIQUE INDEX IF NOT EXISTS p_inbox_ref ON p_inbox(kind, ref) WHERE kind = 'steer'",
)


def _inbox_rows(conn: sqlite3.Connection) -> dict[str, list[tuple]]:
    """The table read from the whole log."""
    return IB.recorded(db.events(conn, kinds=IB.KINDS))


PR.table(IB.INBOX, reads=(), kinds=IB.KINDS, version=15, ddl=_INBOX_DDL,
         tables=(("p_inbox", "seq"),), rows=_inbox_rows, update=_inbox_update, view=IB.Inbox)


@fold("notice")
def _notice(st, mp, ev: M.Notice, ts: str) -> str:
    """A wrap-up notice folds to nothing: every session reads it from its inbox."""
    return f"notice: {ev.about}"


def next_position(st: dict) -> int:
    """The position the event being folded will have in the log."""
    return int(st.get("last_seq") or 0) + 1


@admit("request")
def _request_admit(st, mp, ev: M.Request) -> None:
    """Each event a request asks for must parse, be no request itself, and name no author but the request's
    own: it is applied as that author's."""
    head = int(st.get("last_seq") or 0)
    if ev.on is not None and ev.on > head:
        raise Refused(f"the request answers #{ev.on}, past the ledger's head")
    if ev.spawn is not None and ev.spawn > head:
        raise Refused(f"the request is for the session begun at #{ev.spawn}, past the ledger's head")
    for e in ev.events:
        try:
            asked = M.parse_event({**e, "actor": ev.actor})
        except ValueError as err:
            raise Refused(f"the request asks for {err}") from None
        if asked.kind == "request":
            raise Refused("the request asks for a request: a request asks for the events themselves")
        if e.get("actor", ev.actor) != ev.actor:
            raise Refused(f"the request asks for an event of {e['actor']}: a request's events are its author's, "
                          f"{ev.actor}")


def _planner_request(st, mp, ev: M.Request) -> None:
    """The planner asks for events, never a live command, and its request is bound to a run: it lapses when
    that run ends."""
    if ev.cmd is not None or ev.run is None:
        raise Refused("the planner's request asks for events and is bound to the run that served its turn")


planner_kind("request", check=_planner_request)


@fold("request")
def _request(st, mp, ev: M.Request, ts: str) -> str:
    """A request folds to nothing in the snapshot: it is a row of its own table."""
    asks = ", ".join(f"{e.get('kind')} {e.get('scope_item') or ''}".rstrip() for e in ev.events) or ev.target
    bound = f" for run {ev.run}" if ev.run else f" for the session begun at #{ev.spawn}" if ev.spawn else ""
    return f"request #{next_position(st)} {ev.word + ' ' if ev.word else ''}({asks}){bound}: recorded"


def _requests_update(conn: sqlite3.Connection, d: PR.Delta) -> None:
    """A request adds a row, and its receipt settles that row: none is ever removed."""
    ev = d.ev
    if ev.kind == "request":
        conn.execute("INSERT INTO p_requests VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'recorded', NULL, NULL, NULL)",
                     (d.seq, ev.actor, d.ts, RQ.events_text(ev.events), ev.on, ev.run, ev.spawn, ev.word))
    elif ev.kind == "receipt" and ev.of == "request":
        conn.execute("UPDATE p_requests SET state = ?, why = ?, refusal = ?, settled = ? WHERE at = ?",
                     (ev.outcome, ev.reason, ev.refusal, d.seq, ev.act))


_REQUESTS_DDL = (
    ("CREATE TABLE IF NOT EXISTS p_requests(at INTEGER PRIMARY KEY, actor TEXT NOT NULL, ts TEXT NOT NULL, "
     "events TEXT NOT NULL, decided_at INTEGER, run TEXT, spawn INTEGER, word TEXT, state TEXT NOT NULL, why TEXT, "
     "refusal TEXT, settled INTEGER)"),
    "CREATE INDEX IF NOT EXISTS p_requests_open ON p_requests(at) WHERE state = 'recorded'",
)


def _requests_rows(conn: sqlite3.Connection) -> dict[str, list[tuple]]:
    """The table read from the whole log."""
    return RQ.rows(db.events(conn, kinds=("request", "receipt")))


PR.table(RQ.REQUESTS, reads=(), kinds=("request", "receipt"), version=2, ddl=_REQUESTS_DDL,
         tables=(("p_requests", "at"),), rows=_requests_rows, update=_requests_update, view=RQ.Requests)


@admit("receipt")
def _receipt_admit(st, mp, ev: M.Receipt) -> None:
    """A receipt that is not `applied` names its reason, and a steer's only ever says that it lapsed."""
    if ev.outcome != "applied" and ev.reason is None:
        raise Refused(f"a receipt {ev.outcome} names its reason")
    if ev.of == "steer" and (ev.outcome != "lapsed" or _steer_at(st, ev.act) is None):
        raise Refused(f"#{ev.act}: a steer's receipt says it lapsed, of a steer the ledger records at that position")
    if ev.of != "request" and ev.act > int(st.get("last_seq") or 0):
        raise Refused(f"#{ev.act} is no record of the ledger")


@admit_projected("receipt", RQ.REQUESTS)
def _receipt_of_request(st, mp, ev: M.Receipt, projected) -> None:
    """A request is settled once. Its receipt carries the refusal's sentence when it was refused, and only
    then."""
    if ev.of != "request":
        return
    r = projected(RQ.REQUESTS).get(ev.act)
    if r is None or r.state != "recorded":
        raise Refused(f"request #{ev.act} awaits no receipt: "
                      + ("it is no request of the ledger" if r is None else f"it is {r.state}"))
    if (ev.refusal is not None) != (ev.outcome == "refused"):
        raise Refused(f"request #{ev.act}: its receipt carries a refusal's sentence when refused, and only then")


def _steer_at(st: dict, at: int) -> dict | None:
    return next((s for s in st.get("steers") or () if s.get("at") == at), None)


def _lapsing(st: dict, mp: dict, ev: M.Receipt) -> tuple[int, ...]:
    s = _steer_at(st, ev.act) if ev.of == "steer" else None
    return (s["n"],) if s is not None else ()


@fold("receipt", steers=_lapsing)
def _receipt(st, mp, ev: M.Receipt, ts: str) -> str:
    """Only a steer's receipt changes the snapshot: the steer is marked `lapsed`, and no session reads it."""
    said = (f"{ev.outcome} ({RC.REASONS[ev.reason]})" if ev.reason else ev.outcome) + (
        f": {ev.refusal}" if ev.refusal else "")
    if ev.of == "steer":
        if (s := _steer_at(st, ev.act)) is not None:
            s["lapsed"] = ev.reason or "lapsed"
            return f"steer #{s['n']} {s['scope_item']} lapsed undelivered: {said}"
        return f"receipt steer #{ev.act}: {said}"
    return f"receipt {ev.of} #{ev.act}: {said}"


@fold("hop", hops=appended("hops"))
def _hop(st, mp, ev: M.Hop, ts: str) -> str:
    row = {"hop": ev.hop, "reason": ev.reason, "ts": ts}
    row |= {k: getattr(ev, k) for k in ("scope_item", "binding", "from_binding") if getattr(ev, k)}
    st.setdefault("hops", []).append(row)
    route = " -> ".join(x for x in (ev.from_binding, ev.binding) if x)
    return f"hop {ev.hop} {ev.scope_item or '-'} {route}".rstrip() + (f": {ev.reason[:120]}" if ev.reason else "")
