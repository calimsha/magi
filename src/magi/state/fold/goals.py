"""The goals of a run (docs/architecture/run.md) and the declarations that one is met. A goal and its
declaration are kept apart (`goals`, `goals_met`): a declaration never writes the goal, and it counts only
while it is newer than the operator's last reopen of that goal.

- A goal is in force as recorded when it is the operator's or the mode is `ctf`, else once the operator
  confirms it. This is stamped at admission, so a later change of mode moves no goal.
- The planner states the brief's goals, which name no record, and goals of its own from what the run found, each with the
  record it rests on and few of them open at once. It changes none. It asks for a withdrawal with `goal.withdraw`, and the write
  that admits it records the change of the goal as the coordinator's.
- The planner shows a result met only by achieved results, of one row or of several; that they show the whole goal is
  its judgement. The operator's word needs only a note. The coverage goal is read from the rows and never declared met."""
from __future__ import annotations

import re
from typing import cast

from .. import attempts as AT
from .. import facets as FC
from .. import goals as GL
from .. import holds as HD
from .. import models as M
from ..refusal import Refused
from ..rows import find
from .registry import admit, fold, follows, key, normalise
from .scope import names_row

_ACTOR_BY = {"coordinator": "work", "planner": "planner", "operator": "operator"}


def _next_id(st: dict) -> str:
    numbers = [int(m.group(1)) for g in GL.goals(st) if (m := re.fullmatch(r"G-([0-9]+)", g["id"]))]
    return f"G-{max(numbers, default=0) + 1}"


@normalise("goal.set")
def _set_normalise(st, mp, ev: M.GoalSet) -> M.GoalSet:
    """Who stated the goal and whether it is in force are stamped here, never taken from the recorder. A goal
    the operator rewords or reopens is confirmed by that."""
    if ev.actor.startswith("worker:"):
        return ev                                # the actor check refuses it
    if ev.by is not None or ev.confirmed is not None:
        raise Refused("goal.set: `by` and `confirmed` are the store's to stamp")
    if ev.actor == "planner" and ev.id is not None:
        raise Refused("goal.set: the planner states a new goal and changes none: its withdrawal of one is "
                      "goal.withdraw, which the pass admits")
    if ev.id is not None and GL.find(st, ev.id) is None:
        raise Refused(f"goal.set: no goal {ev.id}")
    by = _ACTOR_BY.get(ev.actor)
    if ev.id is None:
        confirmed = by == "operator" or st["engagement"]["mode"] == "ctf"
        return ev.model_copy(update={"id": _next_id(st), "goal_kind": ev.goal_kind or "result",
                                     "status": ev.status or "open", "by": by, "confirmed": confirmed})
    if ev.text is not None and by == "operator":
        return ev.model_copy(update={"by": by, "confirmed": True})
    if ev.status == "open" and by == "operator":
        return ev.model_copy(update={"confirmed": True})
    return ev


def _new_refusal(st: dict, ev: M.GoalSet) -> str | None:
    if ev.text is None:
        return "a new goal names its text"
    if ev.status != "open":
        return "a new goal is open"
    if ev.actor == "coordinator" and any(g["by"] != "work" and g["kind"] == ev.goal_kind for g in GL.goals(st)):
        return ("the coordinator records only the kind of work's default goals, each only while no goal of the operator's or "
                "the planner's is of its kind")
    standing = [g for g in GL.goals(st) if g["status"] != "withdrawn"]
    if len(standing) >= M.GOALS_MAX:
        return f"{M.GOALS_MAX} goals stand already"
    if ev.goal_kind == "coverage":
        if ev.rows:
            return "the coverage goal is about the whole engagement: it names no rows"
        if any(g["kind"] == "coverage" for g in standing):
            return "an engagement has one coverage goal"
    if unknown := [r for r in ev.rows if not names_row(st, r)]:
        return f"the scope names no {', '.join(unknown)}"
    return None


def _change_refusal(st: dict, g: dict, ev: M.GoalSet) -> str | None:
    if ev.actor == "coordinator" and (ev.status != "withdrawn" or ev.text is not None or ev.rows or ev.goal_kind):
        return "the coordinator records only the kind of work's default goals and the withdrawal a goal.withdraw brings"
    if ev.goal_kind is not None and ev.goal_kind != g["kind"]:
        return f"{g['id']} is a {g['kind']} goal: its kind does not change"
    if ev.status is not None and not ev.reason:
        return "a goal's withdrawal or reopening names its reason"
    if ev.status == "withdrawn" and g["status"] == "withdrawn":
        return f"{g['id']} is withdrawn already"
    if ev.text is not None and g["status"] == "withdrawn":
        return f"{g['id']} is withdrawn: reopen it first"
    return None


@admit("goal.set")
def _set_admit(st, mp, ev: M.GoalSet) -> None:
    """Whether the ledger holds the goal's `record`, and how many such goals are open, is not checked here, since neither the
    records nor the goals met are part of `st`: `coordinator/directives.py::refuse_goal` does."""
    g = GL.find(st, ev.id or "")
    why = _new_refusal(st, ev) if g is None else _change_refusal(st, g, ev)
    if why:
        raise Refused(f"goal.set: {why}")


@fold("goal.set", goals=key("id"))
def _set(st, mp, ev: M.GoalSet, ts: str) -> str:
    """The operator's reopen stamps `reopened_after`, on a goal that still stands too: no declaration and no
    facet achieved before that position shows the goal met."""
    rows = st.setdefault(GL.GOALS, [])
    g = find(rows, "id", ev.id)
    if g is None:
        rows.append({"id": ev.id, "kind": ev.goal_kind or "result", "text": ev.text or "", "rows": list(ev.rows),
                     "by": ev.by or "operator", "status": ev.status or "open",
                     **({"confirmed": "recorded"} if ev.confirmed else {}),
                     **({"rests_on": [{"record": ev.record}]} if ev.record else {})})
        return f"goal {ev.id} ({ev.goal_kind}, the {ev.by}'s{f', from {ev.record}' if ev.record else ''}): {ev.text}" + ("" if ev.confirmed else " — to confirm")
    if ev.text is not None:
        g["text"] = ev.text
        if ev.by is not None:
            g["by"] = ev.by
    if ev.confirmed:
        g["confirmed"] = "operator"
    if ev.status is not None:
        g["status"] = ev.status
        if ev.status == "open" and ev.confirmed:
            g["reopened_after"] = st["last_seq"]
    return f"goal {ev.id}: " + (ev.status or "reworded") + (f" — {ev.reason}" if ev.reason else "")


@admit("goal.withdraw")
def _withdraw_admit(st, mp, ev: M.GoalWithdraw) -> None:
    """The planner never withdraws a goal the operator stated or confirmed, nor one whose withdrawal would
    leave none unmet that the run's end waits for."""
    g = GL.find(st, ev.id)
    why = (f"no goal {ev.id}" if g is None else f"{ev.id} is withdrawn already" if g["status"] == "withdrawn"
           else f"{ev.id} is the operator's: the planner changes it no more"
           if g["by"] == "operator" or g.get("confirmed") == "operator"
           else f"withdrawing {ev.id} would leave no goal unmet that the run's end waits for"
           if not [u for u in GL.holding(st) if u["id"] != ev.id] else None)
    if why:
        raise Refused(f"goal.withdraw: {why}")


@follows("goal.withdraw")
def _withdrawn(st, mp, ev: M.GoalWithdraw) -> list[dict]:
    return [{"kind": "goal.set", "id": ev.id, "status": "withdrawn", "reason": ev.reason}]


@fold("goal.withdraw")
def _withdraw(st, mp, ev: M.GoalWithdraw, ts: str) -> str:
    """Changes nothing: the `goal.set` that follows in the same write withdraws the goal (`_withdrawn`)."""
    return f"the planner withdraws goal {ev.id}"


@admit("goal.confirm")
def _confirm_admit(st, mp, ev: M.GoalConfirm) -> None:
    for gid in ev.ids:
        g = GL.find(st, gid)
        if g is None or g["status"] == "withdrawn" or g.get("confirmed"):
            raise Refused(f"goal.confirm: {gid} is " + ("unknown" if g is None else "withdrawn"
                                                        if g["status"] == "withdrawn" else "confirmed already"))


@fold("goal.confirm", goals=lambda st, mp, ev: ev.ids)
def _confirm(st, mp, ev: M.GoalConfirm, ts: str) -> str:
    for gid in ev.ids:
        if (g := find(st.get(GL.GOALS) or [], "id", gid)) is not None:
            g["confirmed"] = "operator"
    return f"goals confirmed: {', '.join(ev.ids)}"


@normalise("goal.met")
def _met_normalise(st, mp, ev: M.GoalMet) -> M.GoalMet:
    if ev.actor.startswith("worker:"):
        return ev
    if ev.by is not None or ev.cites is not None:
        raise Refused("goal.met: `by` and `cites` are the store's to stamp")
    by = "planner" if ev.actor == "planner" else "operator"
    return ev.model_copy(update={"by": by, "cites": max(
        (a["achieved_after"] for r in ev.results if "achieved_after" in (a := _tries(st, r) or {})), default=None)})


def _tries(st: dict, r: M.GoalResult) -> dict | None:
    """What the row of `r` recorded of the subject it names, a facet or a session's own subject; None when the row holds
    no such subject. An achievement older than the facet's last reopen is left out."""
    f = FC.get(find(st["coverage"], "scope_item", r.row), r.facet)
    if f is None:
        return AT.labelled(st, r.row, r.facet) or None
    a = AT.on(st, r.row, f)
    if a.get("achieved") and not AT.achieved(a, FC.since(f)):
        a.pop("achieved")
    return a


def _undeclarable(st: dict, gid: str) -> str | None:
    """Why goal `gid` cannot be declared met now, None when it can."""
    g = GL.find(st, gid)
    return (f"no goal {gid}" if g is None else f"{gid} is withdrawn" if g["status"] == "withdrawn"
            else f"{gid} is not confirmed: the operator confirms it first" if not g.get("confirmed")
            else f"{gid} is met already" if GL.declared(st, g) is not None
            else f"{gid} is the coverage goal: it is read from the rows, never declared" if g["kind"] == "coverage"
            else None)


@admit("goal.met")
def _met_admit(st, mp, ev: M.GoalMet) -> None:
    why = _undeclarable(st, ev.id)
    if why is None and ev.actor == "operator" and not ev.note:
        why = "the operator's word names its note"
    if why is None and ev.actor == "planner":
        why = _citation_refusal(st, mp, ev, cast(dict, GL.find(st, ev.id)))
    if why:
        raise Refused(f"goal.met: {why}")


def _citation_refusal(st: dict, mp: dict, ev: M.GoalMet, g: dict) -> str | None:
    """Why the results the planner names do not show `g` met: every one of them that does not hold, and every evidence
    facet still owed on their rows."""
    if not ev.results:
        return "the planner names the achieved results that together show the goal met, each by its row and its facet"
    owed = [x for si in dict.fromkeys(r.row for r in ev.results) for x in GL.evidence(st, ev.id, si, mp)]
    return "; ".join([*filter(None, (_result_refusal(st, r, g) for r in ev.results)),
                      *(f"the evidence facet {f['id']} of {ev.id} on {si} is open or waiting: the goal is met once what "
                        "shows it is in evidence" for si, f in owed)]) or None


def _result_refusal(st: dict, r: M.GoalResult, g: dict) -> str | None:
    a = _tries(st, r)
    if a is None:
        return f"{r.row} holds no facet {r.facet!r}"
    if not a.get("achieved"):
        return f"facet {r.facet!r} of {r.row} is not achieved"
    if not GL.citable(g, a):
        return (f"facet {r.facet!r} of {r.row} was achieved before the operator reopened {g['id']}: only a facet "
                "achieved since shows it met")
    return None


@fold("goal.met", goals_met=key("id"))
def _met(st, mp, ev: M.GoalMet, ts: str) -> str:
    rows = {m["id"]: m for m in st.get(GL.GOALS_MET) or ()}
    named = [{"n": n, "row": r.row, "facet": r.facet} for n, r in enumerate(ev.results, 1)]
    met = {"id": ev.id, **{k: v for k, v in (("by", ev.by), ("row", ev.row), ("facet", ev.facet), ("cites", ev.cites),
                                             ("note", ev.note), ("results", named or None)) if v is not None},
           "ts": ts, "after_seq": st["last_seq"]}
    st[GL.GOALS_MET] = list({**rows, ev.id: met}.values())      # a goal declared again keeps its place, as in its table
    shown = ", ".join(f"{r['facet']} on {r['row']}" for r in GL.results(met))
    return f"goal {ev.id} met ({ev.by})" + (f": {shown}" if shown else "")


@admit("goal.records")
def _records_admit(st, mp, ev: M.GoalRecords) -> None:
    """Whether the ledger holds the named records is not checked here, since the inventory is no part of `st`:
    `coordinator/directives.py::refuse_goal_records` does."""
    ids = [a.goal for a in ev.answers]
    why = ("roe.depth is testing: a goal is met by the achieved results that show it" if not HD.recon(st)
           else "name each goal once" if len(set(ids)) != len(ids)
           else "; ".join(filter(None, (_undeclarable(st, gid) for gid in ids))))
    if why:
        raise Refused(f"goal.records: {why}")


@fold("goal.records")
def _records(st, mp, ev: M.GoalRecords, ts: str) -> str:
    return "; ".join((f"records named for {len(ev.answers)} goal(s), {len(ev.leads)} lead(s) worth a look",
                      *(f"{a.goal}: {', '.join(a.records) or 'none'}" for a in ev.answers), *(x.lead for x in ev.leads)))
