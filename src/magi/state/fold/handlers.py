"""The handler folds: starts and hand-backs, the attempts sessions record, their questions to the planner, the
notes a hand-back leaves and the coordinator's memory of a target. `docs/architecture/stages.md` tells the
stages.

A handler row's marks belong to the row's own stage in course; a stage aside leaves them as they are. A stage
a hand-back or the planner wrote is known by the ledger position its record was recorded after (`authored`).
When a decision or a steer reached it (`woken`) and its hand-back leaves nothing to go on with, it is spent,
and no session starts on it again. Every mark comes from committed records, so a restart reads the same ones.

The `SESSIONS` projection keeps each backend session as the ledger records it. A resume is admitted by that
record, not by what its caller says of the session."""
from __future__ import annotations

import json
import sqlite3
from collections.abc import Collection, Iterable, Mapping
from dataclasses import dataclass, field, replace
from typing import Any, NamedTuple

from .. import accounts, db
from .. import attempts as AT
from .. import dead_ends as DE
from .. import facets as FC
from .. import gates as GT
from .. import goals as GL
from .. import interrupts as IR
from .. import inventory as IV
from .. import leases as LS
from .. import lifecycle as LC
from .. import models as M
from .. import refused_slices as RS
from .. import rules as RU
from .. import staged as SG
from .. import steers as SR
from .. import supports as SU
from .. import tracks as TR
from ..attempts import attempt_ceiling, canonical_cve, facet_name
from ..findings import is_lead
from ..refusal import Refused
from ..rows import container_kind, find, find_or_add, names_of
from ..surfaces import surface_host
from . import projection as PR
from . import queue as QU
from . import stages as STG
from .control import SETTINGS, next_position
from .findings import named, resolve
from .registry import (
    WHOLE,
    Projected,
    admit,
    admit_projected,
    fold,
    follows,
    handler_row,
    hydrates,
    key,
    normalise,
    observes,
    worker_kind,
)
from .rows import _need, subject

# why no session starts on a spent stage
SPENT = ("{si}: a gate's decision or a steer reached that stage and its hand-back named no next one — no session "
         "starts on it again or goes on with it, and a session that ran it is resumed only by a start that begins "
         "another stage; the row's next stage is the planner's, else its first stage over what is recorded")
ASKS_MAX = 3     # the questions one handler session may put to the planner
# why a handler's question to the planner is not taken, and what the handler does instead
NO_PLANNER = "no planner reads questions in this run"
ASK_INSTEAD = ("decide from your brief and the ledger, ask for a decision with gate_request, and name what only the "
               "operator can supply in your hand-back's blocked_on")


def _notes_fit(field: str, notes: str | None) -> None:
    """Refuse carried notes longer than `models.NOTES_MAX`."""
    if notes is not None and len(notes) > M.NOTES_MAX:
        raise Refused(f"{field} is {len(notes)} characters; the limit is {M.NOTES_MAX} — keep what the next session "
                      "needs and leave out what the ledger already holds")


@admit("handler.spawn")
def _spawn_admit(st, mp, ev: M.HandlerSpawn) -> M.HandlerSpawn | None:
    """One owner per target, and no start on a held row or on a spent stage. A resume that goes on with its
    stage meets no attempt ceiling; revise, consolidation, cleanup and repair stages pass it."""
    r = _need(st, "coverage", "scope_item", ev.scope_item)
    if (hold := LC.row_held(st, r)) is not None:
        raise Refused(f"{ev.scope_item} is held: {hold['next_step'][:200]!r} waits for the operator")
    h = find(st["handlers"], "scope_item", ev.scope_item)
    held = {f.get("id") for f in FC.subjects(st, ev.scope_item)}
    # a facet the row no longer holds (a lead moved to its track) is dropped
    facets = [i for i in ev.facets if i in held]
    begins = _names_another(h or {}, ev)
    starts = not ev.resume or begins
    if starts and starts_spent(h or {}, ev.authored, ev.stage):
        raise Refused(SPENT.format(si=ev.scope_item))
    at = attempt_ceiling(st, r)
    if starts and not ev.revise and ev.reason is None and at.reached:
        raise Refused(f"{ev.scope_item} at attempt ceiling {at.used}/{at.cap} — a new stage, in a fresh session or a "
                      "resumed one, needs the operator's budget gate")
    if h is not None and h.get("status") == "active":
        raise Refused(f"{ev.scope_item} already has an ACTIVE handler (objective: {h.get('objective') or '?'}) "
                      "— one owner per target. Return it first, or pick another target.")
    queued = QU.stamp(st, ev.scope_item)
    if (queued, begins, facets) == (ev.from_queue, ev.begins, ev.facets):
        return None
    return ev.model_copy(update={"from_queue": queued, "begins": begins, "facets": facets})


def starts_spent(h: Mapping[str, Any], authored: int | None = None, stage: str | None = None) -> bool:
    """Whether a start on handler row `h` that names `authored`, or else goes on with the stage in course, is
    on a spent stage. Any stage the row ever spent counts; a stage aside, or one nobody wrote, never does."""
    spent = h.get("spent") or ()
    if not spent or stage == "aside":
        return False
    if authored is not None:
        return authored in spent
    return stage is None and h.get("authored") in spent


def session_spent(h: Mapping[str, Any]) -> bool:
    """Whether the session handler row `h` stores ran a spent stage: the row's stage in course is spent, and
    no session of a stage aside started since."""
    return starts_spent(h) and not h.get("aside")


def aside_over(h: Mapping[str, Any]) -> bool:
    """Whether the session handler row `h` stores ran a stage aside that handed back while the row's own stage
    is in course: the row's next start goes on with its own stage, never in that session."""
    return bool(h.get("aside")) and not h.get("aside_at") and bool(SR.course(h))


def aside_kind(e: Mapping[str, Any]) -> M.SetAside | None:
    """The kind of the stage aside recorded spawn `e` runs. None for a stage of the row's own, and for a
    session aside whose spawn names no kind: a resume its admission stamped aside."""
    if e.get("stage") != "aside":
        return None
    if e.get("revise"):
        return "revise"
    return e.get("reason") or ("owed" if e.get("producer") == "owed" else None)


@dataclass(frozen=True)
class Recorded:
    """What the ledger records of one backend session, as its newest record leaves it."""
    row: str
    aside: bool                     # its newest turn ran a stage aside
    authored: int | None = None     # the written stage that turn ran; None: one nobody wrote, or aside
    spent: bool = False             # it ran a spent stage, and no start has begun another stage in it since


@dataclass
class _Course:
    """Where one row stands after the records read so far, as `p_sessions_course` keeps it."""
    aside: bool = False                                     # the newest turn runs a stage aside
    authored: int | None = None                             # its own stage in course; None: nobody wrote it
    sessions: set[str] = field(default_factory=set)         # those that ran that stage


def _took(at: _Course, out: dict[str, Recorded], e: Mapping[str, Any]) -> None:
    """Read recorded spawn or return `e` into its row's course `at` and the sessions `out`, by id. `out` must
    hold what earlier records give of the session `e` names and of every session of `at`."""
    resumed_into = e["kind"] == "handler.spawn" and bool(e.get("resume") and e.get("begins"))
    if e["kind"] == "handler.spawn":
        at.aside = e.get("stage") == "aside"
        another = e.get("stage") == "unwritten" or e.get("authored") not in (None, at.authored)
        if not at.aside and (not e.get("resume") or resumed_into) and another:
            at.authored, at.sessions = e.get("authored"), set()
    if sid := e.get("session_id"):
        if not at.aside:
            at.sessions.add(sid)
        out[sid] = Recorded(e["scope_item"], at.aside, None if at.aside else at.authored,
                            sid in out and out[sid].spent and not resumed_into)
    if e["kind"] == "handler.return" and e.get("spends"):
        for x in at.sessions:
            out[x] = replace(out[x], spent=True)


def _courses(evs: Iterable[Mapping[str, Any]]) -> tuple[dict[str, Recorded], dict[str, _Course]]:
    """The sessions the spawns and returns `evs` name (oldest first), by id, and each row's course after them.
    A return that spends a stage marks every session that ran it, not only the one that handed back."""
    rows: dict[str, _Course] = {}
    out: dict[str, Recorded] = {}
    for e in evs:
        _took(rows.setdefault(e["scope_item"], _Course()), out, e)
    return out, rows


SESSIONS = "sessions"
SESSION_KINDS = ("handler.spawn", "handler.return")       # the records that name a session
CARRY = "coverage.carry"            # the coordinator's carry of a held verdict: a row's last to carry one, as a return


class Totals(NamedTuple):
    """The handler sessions of the whole ledger."""
    fresh: int
    resumes: int
    returns: int
    stages: int


class Tally(NamedTuple):
    """Counts of handler sessions by row; a row with none is absent. `stages` holds the distinct objectives
    its fresh sessions started."""
    fresh: dict[str, int]
    resumes: dict[str, int]
    returns: dict[str, int]
    stages: dict[str, set[str]]

    def totals(self) -> Totals:
        """The counts summed over the rows."""
        return Totals(sum(self.fresh.values()), sum(self.resumes.values()), sum(self.returns.values()),
                      sum(map(len, self.stages.values())))


def spawn_tally(events: Iterable[Mapping[str, Any]]) -> Tally:
    """The `Tally` of the spawns and returns among `events`; other kinds are skipped."""
    out = Tally({}, {}, {}, {})
    for p in events:
        if p["kind"] not in SESSION_KINDS:
            continue
        si = p["scope_item"]
        if p["kind"] == "handler.return":
            out.returns[si] = out.returns.get(si, 0) + 1
        elif p.get("resume"):
            out.resumes[si] = out.resumes.get(si, 0) + 1
        else:
            out.fresh[si] = out.fresh.get(si, 0) + 1
            out.stages.setdefault(si, set()).add(p["objective"])
    return out


def last_carried(evs: Iterable[Mapping[str, Any]]) -> dict[str, int]:
    """Per row, the position of the last record among `evs` (oldest first) that carried a coverage verdict to
    it; a row without one is absent."""
    return {e["scope_item"]: e["seq"] for e in evs if carries(e)}


def _listed(sessions: Iterable[str]) -> str:
    """A course's sessions as `p_sessions_course` keeps them: a JSON list, sorted."""
    return json.dumps(sorted(sessions))


def _stored(conn: sqlite3.Connection, sids: Collection[str]) -> dict[str, Recorded]:
    """The sessions of `sids` that `p_sessions` holds, by id."""
    return {sid: Recorded(row, bool(aside), authored, bool(spent)) for sid, row, aside, authored, spent in conn.execute(
        "SELECT session_id, row, aside, authored, spent FROM p_sessions WHERE session_id IN "
        "(SELECT value FROM json_each(?))", (json.dumps(list(sids)),))}


class Sessions:
    """The view of `SESSIONS`: answers from its tables what `_courses`, `spawn_tally` and `last_carried` would
    answer from the whole log."""
    __slots__ = ("ask",)

    def __init__(self, ask: PR.Ask) -> None:
        self.ask = ask

    def get(self, sid: str) -> Recorded | None:
        """What the ledger records of session `sid`: None when no record names it."""
        return self.ask(lambda conn: _stored(conn, (sid,))).get(sid)

    def tally(self, rows: Collection[str] | None = None) -> Tally:
        """The `Tally` of every row, or of `rows` alone when given."""
        where = "" if rows is None else " WHERE row IN (SELECT value FROM json_each(?))"
        args = () if rows is None else (json.dumps(list(rows)),)
        counts, stages = self.ask(lambda conn: (
            conn.execute(f"SELECT row, fresh, resumes, returns FROM p_sessions_tally{where}", args).fetchall(),
            conn.execute(f"SELECT row, objective FROM p_sessions_stage{where}", args).fetchall()))
        out = Tally({}, {}, {}, {})
        for row, fresh, resumes, returns in counts:
            for into, n in ((out.fresh, fresh), (out.resumes, resumes), (out.returns, returns)):
                if n:
                    into[row] = n
        for row, objective in stages:
            out.stages.setdefault(row, set()).add(objective)
        return out

    def totals(self) -> Totals:
        """The counts over every row, summed by the database."""
        return self.ask(lambda conn: Totals(*conn.execute(
            "SELECT coalesce(sum(fresh), 0), coalesce(sum(resumes), 0), coalesce(sum(returns), 0), "
            "(SELECT count(*) FROM p_sessions_stage) FROM p_sessions_tally").fetchone()))

    def last_carrying(self, si: str) -> int:
        """The position of the last record that carried a coverage verdict to row `si`; 0 when none did."""
        hit = self.ask(lambda conn: conn.execute("SELECT last_carrying FROM p_sessions_tally WHERE row = ?",
                                                 (si,)).fetchone())
        return 0 if hit is None else hit[0]


def _sessions_update(conn: sqlite3.Connection, d: PR.Delta) -> None:
    """Advance the tables by one record: `_took` on its row's course and the sessions that course names. A
    `CARRY` moves only the row's last carrying position."""
    e = d.ev.model_dump()
    row, sid = e["scope_item"], e.get("session_id")
    if e["kind"] == CARRY:
        conn.execute("INSERT INTO p_sessions_tally(row, last_carrying) VALUES (?, ?) "
                     "ON CONFLICT(row) DO UPDATE SET last_carrying = excluded.last_carrying", (row, d.seq))
        return
    got = conn.execute("SELECT aside, authored, sessions FROM p_sessions_course WHERE row = ?", (row,)).fetchone()
    at = _Course() if got is None else _Course(bool(got[0]), got[1], set(json.loads(got[2])))
    was = _stored(conn, [*at.sessions, *([sid] if sid else ())])
    out = dict(was)
    _took(at, out, e)
    conn.execute("INSERT OR REPLACE INTO p_sessions_course VALUES (?, ?, ?, ?)",
                 (row, at.aside, at.authored, _listed(at.sessions)))
    conn.executemany("INSERT OR REPLACE INTO p_sessions VALUES (?, ?, ?, ?, ?)",
                     [(s, r.row, r.aside, r.authored, r.spent) for s, r in out.items() if was.get(s) != r])
    if e["kind"] == "handler.return":
        counted = "returns"
    elif e["resume"]:
        counted = "resumes"
    else:
        counted = "fresh"
        conn.execute("INSERT OR IGNORE INTO p_sessions_stage VALUES (?, ?)", (row, e["objective"]))
    conn.execute(f"INSERT INTO p_sessions_tally(row, {counted}) VALUES (?, 1) "
                 f"ON CONFLICT(row) DO UPDATE SET {counted} = {counted} + 1", (row,))
    if e["kind"] == "handler.return" and carries(e):
        conn.execute("UPDATE p_sessions_tally SET last_carrying = ? WHERE row = ?", (d.seq, row))


def _sessions_rows(conn: sqlite3.Connection) -> PR.Rows:
    """The tables read from the whole log: the reference `_sessions_update` must agree with."""
    evs = db.events(conn, kinds=(*SESSION_KINDS, CARRY))
    out, courses = _courses(e for e in evs if e["kind"] in SESSION_KINDS)
    t, carried = spawn_tally(evs), last_carried(evs)
    return {"p_sessions": [(s, r.row, r.aside, r.authored, r.spent) for s, r in out.items()],
            "p_sessions_course": [(row, c.aside, c.authored, _listed(c.sessions)) for row, c in courses.items()],
            "p_sessions_tally": [(row, t.fresh.get(row, 0), t.resumes.get(row, 0), t.returns.get(row, 0),
                                  carried.get(row, 0))
                                 for row in t.fresh.keys() | t.resumes.keys() | t.returns.keys() | carried.keys()],
            "p_sessions_stage": [(row, o) for row, objectives in t.stages.items() for o in objectives]}


_SESSIONS_DDL = (
    ("CREATE TABLE IF NOT EXISTS p_sessions(session_id TEXT PRIMARY KEY, row TEXT NOT NULL, aside INTEGER NOT NULL, "
     "authored INTEGER, spent INTEGER NOT NULL) WITHOUT ROWID"),
    ("CREATE TABLE IF NOT EXISTS p_sessions_course(row TEXT PRIMARY KEY, aside INTEGER NOT NULL, authored INTEGER, "
     "sessions TEXT NOT NULL) WITHOUT ROWID"),
    ("CREATE TABLE IF NOT EXISTS p_sessions_tally(row TEXT PRIMARY KEY, fresh INTEGER NOT NULL DEFAULT 0, "
     "resumes INTEGER NOT NULL DEFAULT 0, returns INTEGER NOT NULL DEFAULT 0, "
     "last_carrying INTEGER NOT NULL DEFAULT 0) WITHOUT ROWID"),
    ("CREATE TABLE IF NOT EXISTS p_sessions_stage(row TEXT NOT NULL, objective TEXT NOT NULL, "
     "PRIMARY KEY(row, objective)) WITHOUT ROWID"),
)
PR.table(SESSIONS, reads=(), kinds=(*SESSION_KINDS, CARRY), version=3, ddl=_SESSIONS_DDL,
         tables=(("p_sessions", "session_id"), ("p_sessions_course", "row"), ("p_sessions_tally", "row"),
                 ("p_sessions_stage", "row, objective")),
         rows=_sessions_rows, update=_sessions_update, view=Sessions)


@admit_projected("handler.spawn", SETTINGS, SESSIONS)
def _spawn_by_ledger(st, mp, ev: M.HandlerSpawn, projected: Projected) -> M.HandlerSpawn | None:
    """The checks of a spawn that need the settings or the recorded sessions."""
    _spawn_by_inventory(st, ev, projected)
    return _resume_as_recorded(st, ev, projected) if ev.resume else None


def _spawn_by_inventory(st, ev: M.HandlerSpawn, projected: Projected) -> None:
    """No session, fresh or resumed, starts on a network's row, nor while targets are admitted from the inventory on any
    container row, or on a track of one: the row's work is what its scouts record."""
    host = TR.host_of(ev.scope_item)
    if (kind := container_kind(st, host)) is None:
        return
    if projected(SETTINGS).admission() != IV.BY_INVENTORY:
        if kind == "cidr":
            raise Refused(f"{host} is a network: its scout maps it and no handler works it, each host mapped inside it is a "
                          "target of its own")
    else:
        raise Refused(f"{host} is a {kind} row and admission is inventory: its scouts record its inventory and no "
                      "handler works it — a host under it is tested once promoted (magi inventory promote)")


def _resume_as_recorded(st, ev: M.HandlerSpawn, projected: Projected) -> M.HandlerSpawn | None:
    """Admit a resume by what the ledger records of its session. One that last ran aside, or on another stage
    than the one in course, is stamped `aside`: it marks nothing of that stage."""
    h = find(st["handlers"], "scope_item", ev.scope_item) or {}
    sid = ev.session_id
    # the projection is asked only when the session is not the row's last, or some row has a spent stage
    if sid and sid == h.get("session_id") and not any(x.get("spent") for x in st["handlers"]):
        rec = Recorded(ev.scope_item, bool(h.get("aside")), h.get("authored"))
    else:
        rec = projected(SESSIONS).get(sid or "")
    begins = _names_another(h, ev)
    if rec is not None and rec.spent and not begins:
        raise Refused(SPENT.format(si=rec.row))
    if rec is not None and rec.row != ev.scope_item:
        raise Refused(f"session {sid} is recorded on {rec.row}, not on {ev.scope_item} — a resume continues a "
                      "session of its own row")
    if begins:          # a session that ran a spent stage may begin another
        return None
    aside = ev.stage == "aside" or (rec is not None and (rec.aside or rec.authored != h.get("authored")))
    if not aside and starts_spent(h):
        raise Refused(SPENT.format(si=ev.scope_item))
    return ev.model_copy(update={"stage": "aside"}) if aside and ev.stage != "aside" else None


@fold("handler.spawn", coverage=key("scope_item"), handlers=key("scope_item"), queue=WHOLE, stages=key("scope_item"))
def _spawn(st, mp, ev: M.HandlerSpawn, ts: str) -> str:
    c = st["control"]
    h = find_or_add(st["handlers"], "scope_item", ev.scope_item,
                    {"status": "idle", "last_summary": "", "objective": "", "stop_condition": ""})
    h["status"] = "active"
    if ev.reason != "repair":
        _waits_no_more(h)
    h.pop(GT.CANCELLED, None)              # what its earlier sessions left in the pod is this one's
    # a stage aside writes no objective, and a resume that goes on with its stage keeps the one the row has
    if ev.stage != "aside" and not (ev.resume and not ev.begins and (h.get("objective") or "").strip()):
        h["objective"], h["stop_condition"] = ev.objective, ev.stop_condition
    _stage_of(st, h, ev, next_position(st))
    if ev.facets:
        h["facets"] = list(ev.facets)
    elif not ev.resume or ev.begins:
        h.pop("facets", None)
    for k in ("worker_id", "binding", "session_id"):
        v = getattr(ev, k)
        if v is not None:
            h[k] = v
    if not ev.resume:
        if ev.session_id is None:          # its backend session is not open yet: its return names it
            h.pop("session_id", None)
        # a fresh session is offered the claims its brief shows, but a revise stage re-tests nothing
        offered = [] if ev.revise else [d["id"] for d in DE.shown(st, ev.scope_item, DE.CLAIMED)[:DE.SHOWN_MAX]]
        if offered:
            h["offered_claims"] = offered
        else:
            h.pop("offered_claims", None)
        h.pop("asks", None)                # its questions to the planner are counted from none
        IR.started(h)                      # the planner's interruption of the row's sessions moves on
    r = find(st["coverage"], "scope_item", ev.scope_item)
    if r is not None:
        if not keeps_state(ev.revise, ev.reason):   # a set-aside row stays finished
            r["state"] = LC.IN_PROGRESS
        if ev.begins and ev.producer not in ("again", "replacement"):    # its own stage again is no plan
            r.pop("unplanned", None)
        if not ev.resume and ev.binding:            # the row's refused slices run again in this session
            RS.moved(r, ev.binding)
    if not ev.resume or ev.begins:
        c["spawns_used"] += 1
    queue = QU.started(st, ev) + STG.started(st, ev)
    if ev.resume:
        begun = (f" begins a stage: objective={ev.objective!r} (spawns_used {c['spawns_used']})" if ev.begins
                 else f" (spawns_used unchanged at {c['spawns_used']})")
        return (f"resume {ev.scope_item} session={ev.session_id or '?'}{begun} (active {len(TR.active(st))}/"
                f"{c['max_concurrent_handlers']})" + queue)
    return (f"spawn {ev.scope_item} #{c['spawns_used']} objective={ev.objective!r} "
            f"(active {len(TR.active(st))}/{c['max_concurrent_handlers']}, since_checkpoint "
            f"{c['spawns_used'] - c['last_checkpoint_at']}/{RU.CHECKPOINT_EVERY})" + queue)


def keeps_state(revise: bool, reason: str | None) -> bool:
    """Whether a spawn leaves its coverage row's state where it is: a revise, consolidation, cleanup or repair
    stage does; any other moves the row to in progress."""
    return revise or reason is not None


def _names_another(h: Mapping[str, Any], ev: M.HandlerSpawn) -> bool:
    return names_another(h, ev.authored, ev.stage)


def names_another(h: Mapping[str, Any], authored: int | None, stage: str | None) -> bool:
    """Whether a spawn that gives `authored` and `stage` names a stage of the row's own other than the one in
    course. With none in course any it names is another, the stage a hand-back ended included."""
    return (stage != "aside" and not (authored is None and stage is None)
            and (authored != h.get("authored", -1) or not SR.course(h)))


def begins_stage(h: Mapping[str, Any], ev: M.HandlerSpawn) -> bool:
    """Whether spawn `ev` begins another stage of the row's own. A resume does so only when its admission
    stamped it (`begins`)."""
    return _names_another(h, ev) and (not ev.resume or ev.begins)


def _stage_of(st: Mapping[str, Any], h: dict, ev: M.HandlerSpawn, at: int) -> None:
    """Mark handler row `h` with the stage spawn `ev`, recorded at position `at`, runs. A stage aside leaves
    the marks of the row's own stage standing; only a start that begins another stage replaces them."""
    if ev.stage == "aside":
        # a resume of the session aside in course keeps its marker, so the gates it asked stay that stage's
        goes_on = ev.resume and h.get("aside_at") and ev.session_id and ev.session_id == h.get("session_id")
        if not goes_on:
            h["aside_at"] = at
        kind = aside_kind(ev.model_dump(include={"stage", "revise", "reason", "producer"}))
        h["aside"] = kind or (h.get("aside") if goes_on else None) or ev.stage
        return
    h.pop("aside", None)
    h.pop("aside_at", None)
    if not begins_stage(h, ev):
        return
    h.pop("woken", None)
    h["marker"], h["floor"] = at, SR.mark(st, ev.scope_item)    # its sessions read their inbox from `floor`
    if ev.authored is not None:
        h["authored"] = ev.authored
    else:
        h.pop("authored", None)
    if ev.begins:
        h["stage_objective"], h["stage_stop_condition"] = ev.objective, ev.stop_condition


# every name of the row: the path to one written as a URL is read by its host's (`supports.down`)
observes("handler.return", hosts=lambda st, mp, ev: names_of(ev.scope_item))


@dataclass(frozen=True)
class Uncarried:
    """Why the coverage verdict a hand-back states is not carried to its row."""
    # refused | support (the path to its host is down) | unworked | held | alone (every facet that counts is ruled out)
    why: str
    held: tuple[str, ...] = ()      # the ids of the facets and leads that hold it


USED_UP = "exhausted_transient"         # the verdict that timeouts or resets stopped the work


def uncarried(st: dict, mp: Mapping | None, si: str, verdict: M.CarriedVerdict, *, refused: bool,
              work_calls: int) -> Uncarried | None:
    """Why row `si` does not take the `verdict` its hand-back states; None when it does. `refused`: a model
    refused the session. `work_calls` are the session's own, not yet added to the row's."""
    r = _need(st, "coverage", "scope_item", si)
    if refused:
        return Uncarried("refused")
    if verdict == USED_UP and SU.down(st, {} if mp is None else mp, si) is not None:
        return Uncarried("support")
    if not (AT.tried_on(st, si) or r.get("work_calls", 0) + work_calls):
        return Uncarried("unworked")
    kept = FC.keeps(st, si, mp)
    if ids := kept.ids:
        return Uncarried("held", tuple(ids))
    return Uncarried("alone") if kept.alone else None


def recorded_uncarried(e: Mapping[str, Any]) -> Uncarried:
    """Why recorded return `e` did not carry its verdict, read from the stamps of its admission."""
    held = tuple(e.get("held_by") or ())
    return Uncarried("refused" if e.get("refused_on") or e.get("guardrail_blocked")
                     else "support" if e.get("waiting_for") == "support" else "held" if held
                     else "alone" if e.get("ruled_alone") else "unworked", held)


def uncarried_words(why: Uncarried) -> str:
    """The words the return's delta, the hand-back's reply and the event line all use."""
    return {"refused": "the session was refused", "support": "the path to its host is down", "unworked": "no work observed",
            "alone": "every facet of the row that counts is ruled out"}.get(
        why.why, f"facets open or waiting: {FC.ids_words([{'id': i} for i in why.held])}")


@admit("handler.return")
def _return_admit(st, mp, ev: M.HandlerReturn) -> M.HandlerReturn:
    """Decide whether the row takes the stated verdict, and stamp what the return does to the row's stage. No
    hand-back is refused for an open facet: the row holds the verdict until the facets are settled."""
    h = _need(st, "handlers", "scope_item", ev.scope_item)
    _need(st, "coverage", "scope_item", ev.scope_item)
    _notes_fit("notes", ev.notes)
    if ev.choices and not ev.blocked_on:
        raise Refused("choices are the options of the question blocked_on puts: a hand-back with no blocked_on has none")
    refused = bool(ev.refused_on or ev.guardrail_blocked)
    if why := _cause_refusal(ev, refused):
        raise Refused(f"handler.return {ev.scope_item}: {why}")
    names = None if not ev.waiting_on else "port" if "port" in ev.waiting_on else "decision"
    if names != (ev.waiting_for if ev.waiting_for in ("decision", "port") else None):
        raise Refused("waiting_on comes with waiting_for=decision, naming what another row's gate asks about, or with "
                      "waiting_for=port, naming the ports")
    own = not h.get("aside")
    # a hand-back that waits for nothing else and states nothing the lost path cannot have caused
    if (own and ev.ending == M.ENDED_HANDBACK and not (refused or ev.waiting_for or ev.blocked_on)
            and ev.coverage_verdict in (None, USED_UP) and (su := SU.down(st, mp, ev.scope_item)) is not None):
        ev = ev.model_copy(update={"waiting_for": "support", "waiting_on": {"support": [su]}})
    # the exclusive accounts the row needs free at once: those it holds and one more
    waiting = len(LS.held(st, ev.scope_item)) + 1 if ev.waiting_for == "account" else None
    no = (uncarried(st, mp, ev.scope_item, ev.coverage_verdict, refused=refused, work_calls=ev.work_calls)
          if ev.coverage_verdict else None)
    held = list(no.held) if no is not None else []
    alone = no is not None and no.why == "alone"
    carried = bool(ev.coverage_verdict) and no is None
    # a stage a decision or a steer reached is spent by a hand-back that leaves nothing to go on with
    spends = bool(h.get("woken") and h.get("authored") is not None and not h.get("aside") and not starts_spent(h)
                  and ev.ending == M.ENDED_HANDBACK and not ev.next_objective and not carried and not refused
                  and not ev.waiting_for)
    writes = bool(ev.next_objective and own and not refused and not ev.next_live)
    clears = bool(not ev.next_objective and not refused and own)
    ends = bool(clears and ev.ending == M.ENDED_HANDBACK and not ended_already(h)
                and _derived_entry(st, ev.scope_item, h))
    if stray := _stray_facets(st, ev.scope_item, ev.next_facets):
        raise Refused(f"next_facets: {', '.join(stray)} is no facet of {ev.scope_item}")
    # a facet of another row of the host (a lead moved to its track) is dropped, as a closed one is
    kept = [i for i in ev.next_facets if (f := find(FC.subjects(st, ev.scope_item), "id", i)) is not None
            and FC.standing(st, ev.scope_item, f, mp) in FC.OWES]
    stamped = {"waiting_accounts": waiting, "spends": spends, "next_facets": kept if ev.next_objective else [],
               "held_by": held[:M.FACET_IDS_MAX], "ruled_alone": alone,
               "next_after": st["last_seq"] if ev.next_objective else None, "writes_stage": writes,
               "clears_stage": clears, "clears_entry": ends,
               "aside": not own,
               "ends": (SR.in_course(st, ev.scope_item) or None) if own and ev.ending == M.ENDED_HANDBACK else None}
    if ev.coverage_verdict and not carried:
        return ev.model_copy(update={"coverage_verdict": None, "uncarried_verdict": ev.coverage_verdict, **stamped})
    return ev.model_copy(update=stamped)


def _stray_facets(st: dict, si: str, ids: Iterable[str]) -> list[str]:
    """The ids that name no facet of any row of `si`'s host, nor a lead addressed to that host (a track opened
    since may owe it)."""
    host = TR.host_of(si)
    held = {f.get("id") for r in st["coverage"] if TR.host_of(r["scope_item"]) == host for f in FC.of(r)} | {
        f["id"] for f in st["findings"] if is_lead(f) and TR.host_of(f.get("scope_item") or "") == host}
    return [i for i in ids if i not in held]


def _cause_refusal(ev: M.HandlerReturn, refused: bool) -> str | None:
    """Why the cause a return names is refused, None when it is not. A hand-back or a park is the work's, but
    the provider's when a hand-back reports a refusal (`refused`)."""
    if ev.ending is None:
        return None
    if ev.cause is None:
        return f"the {ev.ending} ending names no cause"
    owed = ("provider" if refused else "work") if ev.ending == M.ENDED_HANDBACK else \
        "work" if ev.ending == M.ENDED_PARKED else None
    if owed is not None and ev.cause != owed:
        return f"a {ev.ending} ending" + (" that reports a refusal" if refused and owed == "provider" else "") + \
            f" is the {owed}'s, not the {ev.cause}'s"
    return None


def _lapse_claims(st: dict, h: dict, ev: M.HandlerReturn) -> list[str]:
    """Mark unconfirmed, on their recorders' rows, the claims the session was offered and did not confirm. A
    park lapses nothing, nor does a return that names no ending while a gate is open on the row."""
    if ev.ending == M.ENDED_PARKED or (ev.ending is None and GT.of(st, ev.scope_item)):
        return []
    lapsed = []
    offered = [d for d in (DE.by_id(st, i) for i in h.get("offered_claims") or ()) if d and d["status"] == DE.CLAIMED]
    rows = {x["scope_item"]: x for x in reversed(st["handlers"])} if offered else {}   # one pass; the first row wins
    for d in offered:
        kept = rows.get(d.get("recorder_row"))
        if kept is not None and d["id"] not in (kept.get("unconfirmed") or ()):
            kept["unconfirmed"] = [*(kept.get("unconfirmed") or ()), d["id"]]
            lapsed.append(d["id"])
    return lapsed


def _lapsing(st: dict, mp: dict, ev: M.HandlerReturn) -> list[str]:
    """The handler rows a hand-back may write: its own, and those of the recorders of the claims it was
    offered."""
    h = find(st["handlers"], "scope_item", ev.scope_item)
    offered = filter(None, (DE.by_id(st, i) for i in (h or {}).get("offered_claims") or ()))
    return list(dict.fromkeys([ev.scope_item, *(d["recorder_row"] for d in offered if d.get("recorder_row"))]))


def _waits_no_more(h: dict) -> None:
    """Take out of handler row `h` what its last hand-back waited for."""
    for k in ("waiting_accounts", "waiting_session", "waiting_on"):
        h.pop(k, None)


def drop_waits(st: dict, si: str) -> None:
    """Take out of row `si`'s handler row, when it has one, what its last hand-back waited for."""
    if (h := find(st["handlers"], "scope_item", si)) is not None:
        _waits_no_more(h)


def _derived_entry(st: dict, si: str, h: Mapping[str, Any]) -> bool:
    """Whether the coordinator wrote row `si`'s entry of a stage nobody directed: a default (no `at`) or the
    one the last hand-back named. One merged from the planner's or the operator's stage stays."""
    e = SG.entry(st, si)
    return e is not None and e.get("by") == SG.COORDINATOR and e.get("at") in (None, h.get("next_after"))


def ended_already(h: Mapping[str, Any]) -> bool:
    """Whether a hand-back has already ended the row's own stage: a session woken on it since hands back once
    more. `ended` holds the marker of the stage that hand-back ended, 0 for one begun with no marker."""
    return h.get("ended") is not None and h["ended"] == int(h.get("marker") or 0)


def _return_handler(h: dict, ev: M.HandlerReturn, ts: str) -> None:
    """Fold the return into handler row `h`. Only a hand-back ends the stage in course, the row's own or the
    one aside: a park or a cut leaves it."""
    h["status"] = ev.status
    if ev.ending == M.ENDED_HANDBACK:
        if ev.aside:
            h.pop("aside_at", None)
        else:
            h["ended"] = int(h.get("marker") or 0)
    if ev.summary:
        h["last_summary"] = ev.summary
    h["last_handback_ts"] = ts
    if ev.session_id:
        h["session_id"] = ev.session_id
    for k, v in (("next_objective", ev.next_objective), ("next_after", ev.next_after),
                 *((("ending", ev.ending),) if not ev.aside else ())):
        if v is not None:
            h[k] = v
        else:
            h.pop(k, None)             # absent, not null: keeps replay identical to the sparse snapshot
    if ev.notes:
        h["notes"] = ev.notes          # a hand-back without notes (a release, a stopped session) keeps the last ones
    if ev.notes_untouched:
        h["notes_untouched"] = True
    else:
        h.pop("notes_untouched", None)
    if ev.spends and h.get("authored") is not None and h["authored"] not in h.get("spent", ()):
        h["spent"] = [*h.get("spent", ()), h["authored"]]


def carries(hand_back: Mapping[str, Any]) -> bool:
    """Whether a recorded event carried a coverage verdict to its row: a return with one, or the coordinator's
    carry of a verdict the row held."""
    return hand_back["kind"] == CARRY or (hand_back["kind"] == "handler.return"
                                          and bool(hand_back.get("coverage_verdict")))


def _return_coverage(r: dict, ev: M.HandlerReturn) -> None:
    """Fold the return into coverage row `r`. A held verdict (`held_verdict`) stays until a later verdict, the
    coordinator's carry or the close: a return that states none leaves it."""
    r[LC.POLICY_BLOCKED] = bool(ev.guardrail_blocked)
    if ev.refused_on:
        RS.record(r, ev.refused_on)
    if ev.work_calls:
        r["work_calls"] = r.get("work_calls", 0) + ev.work_calls
    if ev.drafts:
        r["review"] = "owed"
    if ev.ends and not (ev.waiting_for or ev.refused_on or ev.guardrail_blocked):
        r["unplanned"] = r.get("unplanned", 0) + 1      # stages ended in a row with no planned one started
    if ev.coverage_verdict:
        r["carried_verdict"] = ev.coverage_verdict
        r.pop("held_verdict", None)
        return
    if held := bool(ev.uncarried_verdict and (ev.held_by or ev.ruled_alone)):
        r["held_verdict"] = ev.uncarried_verdict
    if held or (ev.ending == M.ENDED_HANDBACK and not ev.aside):
        r.pop("carried_verdict", None)          # an earlier hand-back's: the row closes on its last one's


def _return_waits(h: dict, ev: M.HandlerReturn) -> None:
    """Handler row `h` names what this return waits for, or nothing when it waits for nothing. A repair's return leaves
    what the row's own stage waits for."""
    if ev.aside and h.get("aside") == "repair":
        return
    _waits_no_more(h)
    waited = {"waiting_session": ev.waiting_for == "session", "waiting_accounts": ev.waiting_accounts,
              "waiting_on": ev.waiting_on}
    h.update({k: v for k, v in waited.items() if v})


def _handback_clauses(ev: M.HandlerReturn) -> str:
    """The delta's clauses on what the session handed back."""
    out = ""
    if ev.uncarried_verdict:
        why = recorded_uncarried(ev.model_dump(include={"refused_on", "guardrail_blocked", "waiting_for", "held_by", "ruled_alone"}))
        out += f" {ev.uncarried_verdict} verdict not carried: {uncarried_words(why)}"
    if ev.drafts:
        out += f" drafts={ev.drafts} review=owed"
    if ev.notes:
        out += f" notes={len(ev.notes)} chars"
    return out


def _wait_clauses(h: dict, ev: M.HandlerReturn) -> str:
    """The delta's clauses on what the session was blocked on and what its row waits for."""
    out = ""
    if ev.blocked_on:
        out += f" blocked on {ev.blocked_on[:120]!r}"
    if (wait := LS.waiting(h)) is not None:
        out += f" {LS.waiting_text(wait)}"
    return out


def _return_delta(st: dict, r: dict, h: dict, ev: M.HandlerReturn, lapsed: list[str]) -> str:
    at = attempt_ceiling(st, r)
    out = f"return {ev.scope_item}: {ev.status} attempts={at.used}/{at.cap} work={ev.work_calls}"
    out += _handback_clauses(ev) + _wait_clauses(h, ev)
    if ev.refused_on:
        out += f" refused on {ev.refused_on}"
    if ev.notes_untouched:
        out += " notes file untouched"
    if lapsed:
        out += f" unconfirmed={','.join(lapsed)}"
    if at.reached:
        out += " !! attempt ceiling reached — a fresh stage waits for the operator's budget gate"
    return out


@fold("handler.return", handlers=_lapsing, coverage=key("scope_item"), stages=key("scope_item"))
def _return(st, mp, ev: M.HandlerReturn, ts: str) -> str:
    """Fold the return into its handler row, its coverage row and the row's stages entry."""
    h = find(st["handlers"], "scope_item", ev.scope_item)
    r = find(st["coverage"], "scope_item", ev.scope_item)
    if h is None or r is None:
        return f"return {ev.scope_item}: no such handler"
    lapsed = _lapse_claims(st, h, ev)
    _return_handler(h, ev, ts)
    _return_coverage(r, ev)
    _return_waits(h, ev)
    return (_return_delta(st, r, h, ev, lapsed) + (STG.handed_back(st, ev, ts) if ev.writes_stage else "")
            + (STG.cleared(st, ev.scope_item, written=ev.clears_entry) if ev.clears_stage else ""))


worker_kind("handler.ask", target="scope_item")


@admit("handler.ask")
def _ask_admit(st, mp, ev: M.HandlerAsk) -> None:
    """A handler asks about its own row only: a track's session about its track, never the host row. A resume
    keeps the count of questions, a fresh session starts from none."""
    if handler_row(ev) != ev.scope_item:
        raise Refused(f"a question to the planner is a running handler session's, about its own row: {ev.actor} runs "
                      f"no session of {ev.scope_item}")
    if (n := (find(st["handlers"], "scope_item", ev.scope_item) or {}).get("asks", 0)) >= ASKS_MAX:
        raise Refused(f"this session asked the planner {n} question(s), all it may: "
                      f"nothing recorded; {ASK_INSTEAD}")


@fold("handler.ask", handlers=key("scope_item"))
def _ask(st, mp, ev: M.HandlerAsk, ts: str) -> str:
    """`asked_at` keeps how many steers the ledger held when the question came: a steer the planner records
    later answers it."""
    h = find(st["handlers"], "scope_item", ev.scope_item)
    if h is None:
        return f"question {ev.scope_item}: no such handler"
    h["asks"] = h.get("asks", 0) + 1
    h["asked_at"] = len(st.get("steers") or [])
    return (f"question {ev.scope_item} ({h['asks']} of {ASKS_MAX} this session): "
            f"{ev.question!r}")


@admit("handler.end")
def _end_admit(st, mp, ev: M.HandlerEnd) -> None:
    """Only the operator cancels a session; `interrupts.refusal` decides the rest."""
    if ev.how == "cancel" and ev.actor != "operator":
        raise Refused("only the operator cancels a session (/cancel)")
    if ev.scope_item is not None and (
            why := IR.refusal(st, ev.scope_item, planner=ev.actor == IR.PLANNER, cancel=ev.how == "cancel")) is not None:
        raise Refused(why)


_ENDS = {"retire": "retire", "wrap_up": "wrap-up", "cancel": "cancel"}


@fold("handler.end", handlers=lambda st, mp, ev: (ev.scope_item,) if ev.scope_item else ())
def _end(st, mp, ev: M.HandlerEnd, ts: str) -> str:
    """Only the planner's word marks the row interrupted. The session itself reads the record from its
    inbox."""
    if ev.actor == IR.PLANNER and ev.scope_item is not None:
        IR.interrupted(st, ev.scope_item)
    return f"{ev.actor} {_ENDS[ev.how]} {ev.scope_item or ev.worker}: {ev.reason}"


@normalise("attempt")
def _attempt_normalise(st, mp, ev: M.Attempt) -> M.Attempt:
    """CVE ids become canonical, and blanks are filled: `cve` from a label that holds exactly one id, the
    label from `cve`. The label is not resolved to a facet here."""
    update: dict[str, Any] = {}
    cve = AT.tried_cve(ev.facet, ev.cve)          # ADMIT refuses a `cve` that is no CVE id
    if cve is not None and cve != ev.cve:
        update["cve"] = cve
    name = facet_name(ev.facet.strip()) if ev.facet.strip() else (cve or "")
    if name != ev.facet:
        update["facet"] = name
    return ev.model_copy(update=update) if update else ev


worker_kind("attempt", target="scope_item")


@admit("attempt")
def _attempt_admit(st, mp, ev: M.Attempt) -> None:
    """An attempt must agree with itself and with what the ledger holds. A conditional dead end on its subject
    or its CVE refuses it, unless the subject was achieved already."""
    if ev.outcome in ("achieved", "advanced") and ev.exhausted is not None:
        raise Refused(f"exhausted belongs to a failed or structural outcome — {ev.outcome} "
                      + ("closes the facet itself" if ev.outcome == "achieved" else "keeps the facet open"))
    if ev.access is not None or ev.account is not None:
        raise Refused("access and account are no fields of an attempt: say which account got in, where and how far, with record_outcome")
    if ev.outcome != "achieved" and not (ev.finding is ev.not_a_finding is ev.goal is None):
        raise Refused("finding, not_a_finding and goal belong to an achieved outcome")
    if ev.finding is not None and ev.not_a_finding is not None:
        raise Refused("name the finding that documents the success or why it is none, not both")
    if ev.cve is not None and (canonical_cve(ev.cve) or "").upper() != ev.cve.upper():
        raise Refused("cve is a CVE id in canonical form CVE-YYYY-NNNN, in the digits 0 to 9")
    if not ev.facet:
        raise Refused("an attempt names its facet, or a `cve` it tried")
    if ev.finding is not None:
        hit = resolve(st, ev.finding)
        if hit is None or (hit[1] or hit[0]).get("scope_item") not in (None, ev.scope_item):
            raise Refused(f"no finding {ev.finding} on {ev.scope_item}: name the id record_finding gave the draft that "
                          "documents this success")
    tried = AT.labelled(st, ev.scope_item, ev.facet)
    if ev.goal is not None and (why := _goal_refusal(st, ev, tried)):
        raise Refused(why)
    if (waits := DE.holding(st, ev.scope_item, ev.facet, ev.cve)) and not tried.get("achieved"):
        raise Refused(f"facet {ev.facet!r} is dormant — closed by {DE.waiting_words(waits)}: it takes no attempt "
                      "until a record meets a condition of each (record_met); pick another success condition")


def _goal_refusal(st: dict, ev: M.Attempt, tried: Mapping) -> str | None:
    """Why an achieved attempt may not name goal `ev.goal`; `tried` is its subject's record. Whether the goal
    is met is operations, which a fact's admission does not read."""
    g = GL.find(st, ev.goal or "")
    if g is None or g not in GL.in_force(st):
        return f"no goal {ev.goal} in force: name a goal your brief lists"
    if g["kind"] == "coverage":
        return f"{ev.goal} is the coverage goal: no record shows it"
    if not GL.about(g, ev.scope_item):
        return f"{ev.goal} is about {', '.join(g['rows'])}, not {ev.scope_item}"
    if tried.get("goal") not in (None, ev.goal):
        return f"facet {ev.facet!r} names goal {tried['goal']} already"
    return None


hydrates("attempt", lambda st, mp, ev, owners: named(ev.finding))     # the instance a success names


@fold("attempt", attempts=lambda st, mp, ev: ((ev.scope_item, ev.facet),))
def _attempt(st, mp, ev: M.Attempt, ts: str) -> str:
    """Fold the attempt into its row's subject of that label. Only a failed one counts, and an advanced one
    once the row has had `per_target_attempt_cap` advances."""
    fcap = st["control"]["per_facet_attempt_cap"]
    cur = subject(st, ev.scope_item, ev.facet)
    if ev.cve:
        held = cur.setdefault("cves", [])
        if ev.cve not in held:
            held.append(ev.cve)
    if ev.note:
        cur["note"] = ev.note
    head = f"attempt {ev.scope_item} {ev.facet!r}"
    if ev.outcome == "achieved":
        cur["achieved_after"] = st["last_seq"]   # the position its newest achieved record came after
        if ev.goal is not None:
            cur["goal"] = ev.goal
        cur["achieved"] = True
        if ev.finding is not None:
            cur["settled"] = ev.finding
        elif ev.not_a_finding is not None:
            cur["settled"] = f"not a finding: {ev.not_a_finding}"
        if ev.account is not None:
            held = cur.setdefault("accounts", [])
            if accounts.key(ev.account) not in {accounts.key(accounts.Account.model_validate(a)) for a in held}:
                held.append(ev.account.model_dump(exclude_none=True))
            if "access" not in cur:
                cur["access"] = ev.access or ev.account.text
        elif ev.access is not None:
            cur["access"] = ev.access                  # it names no single account
        tail = "".join(f"; {k} {cur[k]}" for k in ("settled", "access") if k in cur)
        return f"{head} ACHIEVED ({cur['attempts']}/{fcap} counted){tail}"
    if ev.outcome == "advanced":
        knob = st["control"]["per_target_attempt_cap"]
        over = AT.advances(st, ev.scope_item) >= knob
        cur["advanced"] = cur.get("advanced", 0) + 1
        if over:
            cur["attempts"] += 1
            return (f"{head} advanced past the row's {knob} advances: counted ({cur['attempts']}/{fcap}, "
                    f"target {AT.used(st, ev.scope_item)} counted)")
        return f"{head} advanced, not counted ({cur['attempts']}/{fcap}, advanced {cur['advanced']}x)"
    if ev.outcome == "structural":
        cur["kind"] = ev.outcome
    else:
        cur["attempts"] += 1
    note = ""
    closes = ev.exhausted if ev.exhausted is not None else ev.outcome == "structural"
    if closes or cur["attempts"] >= fcap:
        cur["exhausted"] = st["last_seq"]
        note = " EXHAUSTED"
    counted = "structural, not counted" if ev.outcome == "structural" else f"{cur['attempts']}/{fcap}"
    return f"{head} {counted}{note} (target {AT.used(st, ev.scope_item)} counted)"


@normalise("surface.notes")
def _surface_notes_normalise(st, mp, ev: M.SurfaceNotes) -> M.SurfaceNotes:
    """The host is normalised as a screen helper's surface is, so its notes are found again."""
    try:
        host = surface_host("screen", ev.host)
    except ValueError as e:
        raise Refused(str(e)) from None
    return ev if host == ev.host else ev.model_copy(update={"host": host})


@admit("surface.notes")
def _surface_notes_admit(st, mp, ev: M.SurfaceNotes) -> None:
    _notes_fit("notes", ev.notes)


@fold("surface.notes", surface_notes=key("host"))
def _surface_notes(st, mp, ev: M.SurfaceNotes, ts: str) -> str:
    """The last screen hand-back's notes of one surface host replace the ones before."""
    find_or_add(st.setdefault("surface_notes", []), "host", ev.host, {})["notes"] = ev.notes
    return f"surface notes {ev.host}: {len(ev.notes)} chars"


@admit("target.memory")
def _target_memory_admit(st, mp, ev: M.TargetMemorySet) -> None:
    """A mark is refused only when newly set. Both checks read the write's own state, so an operator's /defer
    recorded after the coordinator read the row still counts."""
    from .coverage import operator_held  # state/fold/coverage.py imports this module

    _need(st, "coverage", "scope_item", ev.scope_item)
    was = find(st.get("target_memory") or [], "scope_item", ev.scope_item) or {}
    if ev.audited_whole and not was.get("audited_whole") and TR.is_repo(st, ev.scope_item) and (
            why := operator_held(st, ev.scope_item)):
        raise Refused(f"{ev.scope_item} is {why}: it is not audited whole — /reopen is the operator's")
    if (ev.rescout and not was.get("rescout") and TR.is_container(st, ev.scope_item)
            and any(not LC.done(t) for t in TR.track_rows(st, ev.scope_item))):
        raise Refused(f"{ev.scope_item} has tracks: their handlers work it, and no scout is owed to map it")


@fold("target.memory", target_memory=key("scope_item"))
def _target_memory(st, mp, ev: M.TargetMemorySet, ts: str) -> str:
    """Replace the coordinator's memory blob for one target. Only set fields are kept, an empty text among
    them (an all-default blob removes the row), so the snapshot stays sparse and a replay reproduces it."""
    blob = {k: v for k, v in ev.model_dump(exclude={"kind", "actor", "scope_item"}).items() if v or v == ""}
    rows = st.setdefault("target_memory", [])
    r = find(rows, "scope_item", ev.scope_item)
    if blob:
        new = {"scope_item": ev.scope_item, **blob}
        if r is None:
            rows.append(new)
        else:
            rows[rows.index(r)] = new
    elif r is not None:
        rows.remove(r)
    return f"memory {ev.scope_item}: " + (" ".join(sorted(blob)) or "cleared")


@follows("handler.return")
def _handed_back_steers(st, mp, ev: M.HandlerReturn) -> list[dict]:
    """A hand-back that ends the row's own stage lapses the steers of the planner's and the harness's written
    for that stage and not delivered."""
    return SR.ending(st, ev.scope_item, ev.ends) if ev.ends is not None else []


@follows("handler.spawn")
def _begun_steers(st, mp, ev: M.HandlerSpawn) -> list[dict]:
    """A start that begins another stage of the row's own ends the one in course, and its steers lapse."""
    h = find(st["handlers"], "scope_item", ev.scope_item)
    return SR.ending(st, ev.scope_item, SR.in_course(st, ev.scope_item)) if h is not None and begins_stage(h, ev) else []


@follows("coverage.close")
def _closed_steers(st, mp, ev: M.CoverageClose) -> list[dict]:
    """A row's close ends its stage in course, and its steers lapse."""
    return SR.ending(st, ev.scope_item, SR.in_course(st, ev.scope_item))
