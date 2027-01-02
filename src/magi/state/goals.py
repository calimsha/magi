"""The engagement's goals, which of them are met, and the phase of the run they and the operator's finish put it in.
docs/architecture/run.md (How a run ends) tells what each phase allows.

A result is met by its declaration, a `goal.met` recorded after the operator's last reopen of the goal. Where a goal has
an evidence facet, such as a captured flag's, the planner may not declare it while that facet is still owed on a row
whose result it names (`evidence`).

The coverage goal is never declared. It is met once no row is open and every row that takes work of its own is covered,
or was set aside by the operator, by an inventory admission or by a split into its hosts. A row the coordinator set
aside for another reason leaves it unmet.

The run's end waits for the goals in force, but for those the planner stated from what the run found: of these it waits for
the ones the operator confirmed, reworded or reopened alone (`deciding`)."""
from __future__ import annotations

from collections.abc import Mapping
from typing import Any, Final, Literal

from magi.addresses import covers, pattern_term

from . import chain_links as CL
from . import facets as FC
from . import lifecycle as LC
from . import rows as RW
from .tracks import containers, host_of, hostkey

# sections of the snapshot
GOALS = "goals"            # a row a goal
GOALS_MET = "goals_met"    # a result's newest `goal.met`
FINISH = "finish"          # one row (note, ts, after_seq) while the operator's finish stands
STOP = "stop"              # one row (why) from the run's `run.stop` to its `run.end`
KINDS = ("goal.set", "goal.confirm", "goal.met", "goal.withdraw")     # the records of a goal


def goals(st: Mapping[str, Any]) -> list[dict]:
    return list(st.get(GOALS) or ())


def find(st: Mapping[str, Any], gid: str) -> dict | None:
    return next((g for g in goals(st) if g["id"] == gid), None)


def record(g: Mapping[str, Any]) -> str | None:
    """The record that goal `g` rests on, None for one that the planner did not state from what the run found."""
    return next((x["record"] for x in g.get("rests_on") or ()), None)


def in_force(st: Mapping[str, Any]) -> list[dict]:
    """The goals confirmed and not withdrawn."""
    return [g for g in goals(st) if g.get("confirmed") and g["status"] != "withdrawn"]


def deciding(st: Mapping[str, Any]) -> list[dict]:
    """The goals in force that the run's end waits for (the module docstring). `confirmed` holds `operator` by his own act, and
    `recorded` where the mode took the goal as stated."""
    return [g for g in in_force(st) if not record(g) or g["confirmed"] == "operator"]


def _settled(r: Mapping[str, Any]) -> bool:
    if LC.state(r) == LC.COVERED:
        return True
    return LC.done(r) and (bool(r.get(LC.BY_OPERATOR)) or LC.decomposed(r) or bool(r.get(LC.BY_INVENTORY)))


def covered(st: Mapping[str, Any]) -> bool:
    """Whether the coverage goal is met (the module docstring); never by a ledger without a row that takes work."""
    if not LC.all_done(st):
        return False
    boxes = containers(st)
    rows = [r for r in st["coverage"] if r["scope_item"] not in boxes]
    return bool(rows) and all(_settled(r) for r in rows)


def declared(st: Mapping[str, Any], g: Mapping[str, Any]) -> dict | None:
    """The declaration that result `g` is met: its newest `goal.met`, unless the operator reopened `g` since."""
    d = next((m for m in st.get(GOALS_MET) or () if m["id"] == g["id"]), None)
    after = g.get("reopened_after")
    return d if d is not None and (after is None or d["after_seq"] > after) else None


def met(st: Mapping[str, Any], g: Mapping[str, Any]) -> bool:
    return covered(st) if g["kind"] == "coverage" else declared(st, g) is not None


def unmet(st: Mapping[str, Any]) -> list[dict]:
    return [g for g in in_force(st) if not met(st, g)]


def holding(st: Mapping[str, Any]) -> list[dict]:
    """The goals that keep the run from settling."""
    return [g for g in deciding(st) if not met(st, g)]


def about(g: Mapping[str, Any], si: str) -> bool:
    """Whether goal `g` is the engagement's, or names row `si` or its host row."""
    return not g["rows"] or si in g["rows"] or host_of(si) in g["rows"]


def unmet_results(st: Mapping[str, Any], si: str) -> list[dict]:
    """The results not met that are about row `si` or the engagement."""
    return [g for g in unmet(st) if g["kind"] == "result" and about(g, si)]


def open_targets(st: Mapping[str, Any], mp: Mapping, hop: Mapping[str, Any]) -> list[str]:
    """The targets but its session's own that the link of event `hop` gives rights on and that an unmet result is about: the one it
    ends on, and those that it names in `reaches` or covers. None once the link is no longer held as crossed."""
    open_ = [g for g in unmet(st) if g["kind"] == "result"]
    if not open_ or CL.ends(hop) not in {CL.ends(x) for _, x in CL.crossed(st)}:
        return []
    own, reaches = host_of((hop.get("stamp") or {}).get("row") or ""), (CL.reaching(st, hop) or {}).get("reaches") or ()
    names = RW.Names(st, mp, vhosts=RW.vhosts(st))
    end = (CL.ended(st).get(CL.ends(hop)) or {}).get("end") or {}
    named = [names.answering(word) for word in filter(None, (end.get("host"), *reaches))]
    if terms := [t for x in reaches if (t := pattern_term(x)) is not None]:
        known = {**{hostkey(r["scope_item"]): () for r in st["coverage"]}, **RW.hostnames(mp)}
        named += [names.owners_of(host) for host, also in known.items()
                  if any(covers(t, n) for t in terms for n in (host, *also))]
    # a goal may name a child row of a target: the rows are matched, then the target is told
    about_ = (si for rows in named if own not in rows for si in rows if any(about(g, si) for g in open_))
    return [t for t in dict.fromkeys(map(host_of, about_)) if RW.container_kind(st, t) is None]


def results(d: Mapping[str, Any]) -> list[dict]:
    """The results that declaration `d` names, each its `row` and `facet`; none where it is the operator's word."""
    return [{"row": r["row"], "facet": r["facet"]} for r in d.get("results") or ([d] if d.get("facet") else ())]


def citable(g: Mapping[str, Any], f: Mapping[str, Any]) -> bool:
    """Whether `f`, what stands of a facet's tries, may be named to show goal `g` met: it was achieved, and since the
    operator's last reopen of `g`."""
    after = g.get("reopened_after")
    return bool(f.get("achieved")) and (
        after is None or (f.get("achieved_after") is not None and f["achieved_after"] > after))


def evidence(st: dict, gid: str, si: str | None = None, mp: Mapping | None = None) -> list[tuple[str, dict]]:
    """The evidence facets of goal `gid` still open or waiting, on row `si` or on all, each with its row: the declared
    facets about the goal. They bar the planner's `goal.met` that names a result of the row, and not the operator's."""
    rows = st.get("coverage") or () if si is None else [r for r in (FC.row_of(st, si),) if r is not None]
    return [(r["scope_item"], f) for r in rows for f in FC.of(r)
            if FC.declared(f) and (f.get("subject") or {}).get("per") == "goal"
            and (f.get("subject") or {}).get("key") == gid and FC.standing(st, r["scope_item"], f, mp) in FC.OWES]


Standing = Literal["met", "unmet", "proposed", "withdrawn"]


def standing(st: Mapping[str, Any], g: Mapping[str, Any]) -> Standing:
    """Where goal `g` stands; a `proposed` one waits for the operator's confirmation."""
    if g["status"] == "withdrawn":
        return "withdrawn"
    if not g.get("confirmed"):
        return "proposed"
    return "met" if met(st, g) else "unmet"


def found(st: Mapping[str, Any]) -> list[dict]:
    """The planner's goals that rest on a record and are open, those that wait for the operator among them."""
    return [g for g in goals(st) if g["kind"] == "result" and g["by"] == "planner" and record(g) and standing(st, g) in ("proposed", "unmet")]


Phase = Literal["working", "settling", "finishing"]
WORKING: Final = "working"
SETTLING: Final = "settling"
FINISHING: Final = "finishing"


def goals_met(st: Mapping[str, Any]) -> bool:
    """Whether every goal that the run's end waits for is met, and there is one."""
    return bool(deciding(st)) and not holding(st)


def finish(st: Mapping[str, Any]) -> dict | None:
    """The operator's finish, None once it was withdrawn."""
    return next(iter(st.get(FINISH) or ()), None)


def stop(st: Mapping[str, Any]) -> dict | None:
    """The run's stop, from its `run.stop` to its `run.end`: no further session starts and the run does not close out."""
    return next(iter(st.get(STOP) or ()), None)


def closes_out(st: Mapping[str, Any]) -> bool:
    """Whether the run closes out: nothing but the operator's finish and the goals met ends its work."""
    return finish(st) is not None or goals_met(st)


def phase(st: Mapping[str, Any]) -> Phase:
    """The run's phase, read anew each time: a goal added or reopened, or a row reopened under a coverage goal, puts a
    settling run back to work."""
    if finish(st) is not None:
        return FINISHING
    return SETTLING if goals_met(st) else WORKING
