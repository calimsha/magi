"""What the Planner page and the Notes page read of the ledger, beside the thread (`web/assistant.py`), which is files:
what the planner told the operator of the run, its own picture, and what it decided. All of it is text the planner wrote,
shown as text."""
from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from magi.commands.paging import whole_number
from magi.coordinator import directives as DR
from magi.state import dead_ends as DE
from magi.state import facets as FC
from magi.state import findings as FN
from magi.state import gates as GT
from magi.state import goals as GL
from magi.state import rows as RW
from magi.state import standing as SD
from magi.state import tracks as TR
from magi.state.lines import short
from magi.state.secret_gate import shown_cred

from . import Fragment, Reads, TabView

PAGE = 50                   # the decisions of one page
NEW_MAX = 100               # how many decisions since the last look are counted
NAMED = 200                 # characters a decision's line keeps of its reason
# filter -> the kinds of the planner's events it keeps
GROUPS: dict[str, tuple[str, ...]] = {
    "plans": ("coverage.stage", "coverage.tracks", "lead.add", "facet.rule"), "order": ("coverage.queue", "facet.rank"),
    "told": ("steer", "handler.end"), "dead-ends": ("deadend.condition", "deadend.meet"),
    "goals": ("gate.open", "goal.set", "goal.withdraw", "goal.met", "goal.records"), "standing": ("order.add",)}
DECIDED = tuple(k for kinds in GROUPS.values() for k in kinds)
# a field of such an event -> the name its directive's argument goes by, in the order an opened decision shows them
SAYS = {"text": "text", "next_step": "question", "objective": "objective", "note": "note", "claim": "claim", "unless": "unless",
        "awaits": "awaits", "reason": "reason", "added": "reason", "stop_condition": "stop", "limits": "limits", "skill": "skill",
        "refs": "refs", "facets": "facets",
        "ids": "ids", "accept": "accept", "refuse": "refuse", "rule_out": "rule_out", "reopen": "reopen", "source": "source", "basis": "basis",
        "topic": "topic", "site": "site", "apart": "apart", "facet": "facet", "severity": "severity", "deadend": "deadend", "condition": "condition",
        "finding": "finding", "fact": "fact", "on": "on", "cred": "cred", "results": "results", "answers": "answers", "leads": "leads",
        "needs_port": "needs_port", "needs_gui": "needs_gui", "rows": "rows", "record": "record", "goal": "goal"}


def frag_status(v: TabView, out: dict[str, Any]) -> None:
    """What the planner last told the operator of the run; None while it told nothing."""
    out["status"] = SD.status(v.state)


def frag_picture(v: TabView, out: dict[str, Any]) -> None:
    """The planner's picture, None while it has none."""
    out["picture"] = SD.picture(v.state)


def _place(si: str) -> str:
    """Row `si` as a person names it: its target, and the lead or the audit surface it works there."""
    target, _, slug = si.partition(TR.SEP)
    if not slug:
        return target
    return f"{target}, lead {int(slug[2:])}" if TR.LEAD_RE.fullmatch(slug) else f"{target}, {slug}"


def _goal(e: Mapping[str, Any], state: Mapping[str, Any]) -> str:
    """The text of the goal that decision `e` names by its id alone, "" for any other decision."""
    if e["kind"] not in GL.KINDS or e.get("text"):
        return ""
    return next(g["text"] for g in GL.goals(state) if g["id"] == e["id"])


def _target(e: Mapping[str, Any], state: Mapping[str, Any]) -> tuple[str, str]:
    """(the row that decision `e` is about, how it is named), each "" for one on the whole run. A decision on several
    rows names them and has no row."""
    named = [r for r in (e.get("scope_item"), *(e.get("rows") or ())) if r and r != DR.RUN]
    if e.get("deadend"):
        named = [d["target"] for d in [RW.find(state["dead_ends"], "id", e["deadend"])] if d]
    return named[0] if len(named) == 1 else "", ", ".join(map(_place, named))


def _why(e: Mapping[str, Any]) -> str:
    """The reason the planner wrote for decision `e`; "" for one it gave none, such as a plan it kept."""
    if e["kind"] in ("facet.rule", "goal.records"):
        return " ".join(str(x.get("reason") or x.get("why")) for k in ("rule_out", "refuse", "reopen", "leads") for x in e.get(k) or ())
    if e["kind"] == "coverage.tracks":
        return " ".join((e.get("added") or {}).values())
    said = next((e[k] for k in ("text", "note", "objective", "reason", "claim", "unless", "next_step") if e.get(k)), "")
    return GT.asked_text(str(e.get("scope_item")), str(said))


def _question(state: Mapping[str, Any], si: str, fid: str) -> str:
    """Open question `fid` of row `si` by its name, a lead by its own, with the id after it."""
    lead, f = RW.find(state["findings"], "id", fid), FC.get(FC.row_of(state, si), fid)
    name = FN.lead_name(lead) if lead else FC.shown_name(f) if f else None
    return f"{name} ({fid})" if name else fid


def _decision(e: Mapping[str, Any], state: Mapping[str, Any]) -> dict[str, Any]:
    (row, target), goal = _target(e, state), _goal(e, state)
    held = {**e, "goal": goal, "cred": e.get("cred") and shown_cred(e)[0], "added": [*(e.get("added") or {}).values()],
            "awaits": e.get("awaits") and DE.wait_words(e["awaits"]),
            "accept": [_question(state, e["scope_item"], x) for x in e.get("accept") or ()]}
    return {"seq": e["seq"], "ts": e["ts"], "did": DR.did(e), "row": row, "target": goal or target, "why": short(_why(e), NAMED),
            "says": [{"name": name, "value": x} for k, name in SAYS.items() if (x := held.get(k)) not in (None, "", [], {}, False)]}


def _since(v: TabView) -> int:
    return whole_number(v.q.get("since")) or 0


def frag_decisions(v: TabView, out: dict[str, Any]) -> None:
    """A page of what the planner decided, newest first, older than position `?before=`; of a filter of GROUPS, or with
    `?kind=new` after position `?since=`. `new` counts all those after it, up to NEW_MAX."""
    kind, log = v.q.get("kind", ""), v.st.log
    rows = log.newest(GROUPS.get(kind, DECIDED), limit=PAGE + 1, before=whole_number(v.q.get("before")), actor=DR.ACTOR,
                      after=_since(v) if kind == "new" else 0)
    out.update(rows=[_decision(e, v.state) for e in rows[:PAGE]], more=len(rows) > PAGE, groups=list(GROUPS),
               new=len(log.newest(DECIDED, limit=NEW_MAX, actor=DR.ACTOR, after=_since(v))))


_ASKED = {"query": lambda v: [v.q.get(k, "") for k in ("kind", "before", "since")]}
FRAGMENTS: dict[str, Fragment] = {
    "planner_status": Fragment(frag_status, Reads(frozenset({"planner_status"}))),
    "picture": Fragment(frag_picture, Reads(frozenset({"picture"}))),
    "decisions": Fragment(frag_decisions, Reads(frozenset({*DECIDED, "coverage", "dead_ends", "findings", GL.GOALS}), asked=_ASKED))}
