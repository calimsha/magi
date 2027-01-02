"""Builders of the lines that more than one lens shows. Those that take `planner` leave out for the planner what a
worker wrote."""
from __future__ import annotations

from collections.abc import Collection, Iterable, Mapping, Sequence
from typing import Any

from .. import capability as CP
from .. import chain_links as CL
from .. import dead_ends as DE
from .. import fixtures as FX
from .. import goals as GL
from .. import paths as P
from .. import refused_slices as RS
from ..findings import entry_points, fmt_entry
from ..metrics import counts
from ..queries import NoteLine
from ..text import short_name

_GOAL_BY = {"planner": "the planner's", "operator": "the operator's", "work": "the kind of work's"}


def engagement_words(e: Mapping[str, Any]) -> str:
    return f"{e['work']}/{e['owner']}/{e['mode']}"


def _met_words(st: dict, g: dict, planner: bool) -> str:
    """How a result was declared met (`goals.declared`). The planner is told the rows of the results it named and not
    their facets' names, which are a worker's text."""
    m = GL.declared(st, g) or {}
    named = GL.results(m)
    cited = ("" if not named else f" citing results on {', '.join(dict.fromkeys(r['row'] for r in named))}" if planner
             else " citing " + ", ".join(f"{r['facet']!r} on {r['row']}" for r in named))
    note = f": {m['note']}" if m.get("note") else ""
    return f" by the {m.get('by', 'operator')}{cited} at {m.get('ts', '?')}{note}" if m else ""


def goal_line(st: dict, g: dict, *, planner: bool = False) -> str:
    """One goal with its standing (`goals.standing`)."""
    s = GL.standing(st, g)
    words = {"met": "MET" + _met_words(st, g, planner), "unmet": "UNMET", "withdrawn": "withdrawn",
             "proposed": "proposed: waits for the operator's confirmation"}[s]
    rows = f" on {', '.join(g['rows'])}" if g.get("rows") else ""
    rests = f" from {r}" if (r := GL.record(g)) else ""
    return f"  {g['id']} {g['kind']}{rows}, {_GOAL_BY.get(g['by'], g['by'])}{rests}: {g['text']} — {words}"


def goal_lines(st: dict, *, planner: bool = False, waiting: bool = False) -> list[str]:
    """The goals in force with their standing, and with `waiting` those that wait for the operator to confirm, which bind
    nothing yet."""
    standings = ("met", "unmet", "proposed") if waiting else ("met", "unmet")
    shown = [g for g in GL.goals(st) if GL.standing(st, g) in standings]
    if not shown:
        return []
    force = GL.in_force(st)
    head = f"GOALS {len(force)} in force, {len(force) - len(GL.unmet(st))} met"
    return [head, *(goal_line(st, g, planner=planner) for g in shown)]


def phase_line(st: dict) -> str:
    """The run's phase (`goals.phase`) and why it is in it."""
    phase = GL.phase(st)
    if phase == GL.FINISHING:
        note = (GL.finish(st) or {}).get("note")
        return "PHASE finishing: the operator's finish stands" + (f" ({note})" if note else "")
    if phase == GL.SETTLING:
        return "PHASE settling: every goal the run's end waits for is met"
    unmet = ", ".join(g["id"] for g in GL.holding(st))
    return f"PHASE working: goals unmet {unmet}" if unmet else "PHASE working: no goal in force"


NAMES_SHOWN = 12         # what one list in a line names, then "(+N more)"


def some(texts: Sequence[str], most: int = NAMES_SHOWN) -> str:
    more = len(texts) - most
    return ", ".join(texts[:most]) + (f" (+{more} more)" if more > 0 else "")


def tally_line(values: Iterable[object]) -> str:
    """`value=count` for each distinct value, in value order."""
    return " ".join(f"{k}={v}" for k, v in counts(values).items())


def counted(by: Mapping[str, int], words: Mapping[str, str] | None = None) -> str:
    """The counts `by`, each named by its word of `words` (None: by its own name): `3 open, 1 ruled out`."""
    return ", ".join(f"{n} {k if words is None else words[k]}" for k, n in by.items())


REFUSED_SHOWN = 12       # rows the refused-slices section lists, then "(N more)"


def refused_slice_lines(st: dict) -> list[str]:
    """The rows a model refused a slice of (`refused_slices`)."""
    rows = [r for r in st["coverage"] if RS.of(r)]
    return bounded("REFUSED SLICES %d (the binding that refused each, and where it ran again):"
                    % sum(len(RS.of(r)) for r in rows),
                    [f"  {r['scope_item']}: {RS.mark(r)}" for r in rows], REFUSED_SHOWN)


def bounded(head: str | None, lines: list[str], limit: int) -> list[str]:
    """`head` and at most `limit` of `lines`, the rest counted. Nothing when there are no lines."""
    if not lines:
        return []
    more = [f"  ({len(lines) - limit} more)"] if len(lines) > limit else []
    return [*([head] if head else []), *lines[:limit], *more]


def hop_text(st: dict, n: int) -> str:
    link = next((h for _, h in P.shown_links(st, ((i, h) for i, h in CL.links(st, waiting=True) if i == n))), None)
    return CL.fmt_link(n, link) if link is not None else f"hop {n} (not recorded)"


def live_grants(row: dict) -> list[dict]:
    """The row's revisit grants not yet consumed."""
    return [g for g in row.get("revisits", []) if not g.get("consumed")]


def _entry_list(rec: dict) -> str:
    return ", ".join(map(fmt_entry, entry_points(rec)))


def _instance_words(i: dict) -> str:
    return (f"{i['id']} {i['status']}/{i['severity']}" + (f" {i['path']}" if i.get("path") else "")
            + (f" (entry points {e})" if (e := _entry_list(i)) else ""))


def identity(f: dict) -> str:
    """What a finding's line (`findings.fmt_finding`) leaves out of its identity, "" when there is nothing."""
    parts = [f"root cause {f['root_cause']}"] if f.get("root_cause") else []
    if f.get("fix_site"):
        parts.append(f"fix site {f['fix_site']}")
    if own := _entry_list(f):
        parts.append(f"entry points {own}")
    if inst := f.get("instances"):
        parts.append("instances " + ", ".join(map(_instance_words, inst)))
    if pre := f.get("preconditions"):
        parts.append("preconditions: " + "; ".join(pre))
    return f" — {'; '.join(parts)}" if parts else ""


def capability_words(st: dict, f: dict) -> str:
    """The decision on a finding's capability and the fixtures built with its primitive, "" while nobody decided."""
    decision = CP.standing(f)
    if decision is None:
        return ""
    built = ", ".join(f"{x['id']} on {x.get('scope_item') or '-'}" for x in CP.uses(st, f["id"]))
    return f" — capability {decision}" + (f" (built with it: {built})" if built else "")


def dead_end_line(d: dict) -> str:
    return "[%s%s] %s -> %s" % (d.get("kind"), ",generalizes" if d.get("generalizes") else "", d["objective"],
                                d["failure_signature"])


# the words for a cleanup item whose removal is the operator's decision (`fixtures.removal`)
_REMOVAL = {FX.UNDECIDED: "no fixture: removed only once its destructive gate is approved",
            FX.APPROVED: "no fixture: its removal is approved", FX.DENIED: "no fixture: its removal is denied, it stays"}


def removal_words(x: dict) -> str:
    """What is added to a cleanup item whose removal is the operator's decision, "" for any other."""
    words = _REMOVAL.get(FX.removal(x))
    return f" ({words})" if words else ""


def built_with(x: dict) -> str:
    """What is added to a fixture built with a finding's primitive, "" for any other item."""
    return f" (built with the primitive of {x['capability']})" if x.get("capability") else ""


def status_line(d: dict, lapsed: Collection[str]) -> str:
    """A dead end for the operator, by its short name. `lapsed` holds the ids of the unconfirmed claims
    (`dead_ends.unconfirmed`)."""
    named = {**d, "objective": short_name(d["objective"], d.get("name"))}
    return " ".join(x for x in (d.get("id"), f"[{DE.status_of(d, lapsed)}]", dead_end_line(named)) if x)


def notes_lines(notes: Sequence[NoteLine]) -> list[str]:
    return ["", "-- notes --", *map(str, notes)] if notes else []
