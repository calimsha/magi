"""The ways of a run to its ends, as the Path of Intel and the report's compromise chain show them: which ends, which steps led to
each, and what is left out.

An *end* is a goal that was met or, below the goals, a step whose accepted finding of high or critical severity is demonstrated. A
*way* is the steps that led to one (`footholds.Ways.way`): of each step its earliest record, back to the outside, to a start that
nobody knows or to a step it holds already. Ways that share steps hold them once. Nothing here is stored and nobody types an end.

A goal is joined to its step by the results its declaration names: by the finding that documents a result or, where none does, as with
a flag that was read, by the strongest foothold the run then held on that host, which is worked out.

docs/architecture/ledger.md (Footholds) tells what a step is."""
from __future__ import annotations

from collections.abc import Collection, Mapping
from typing import Any, Final, Literal, NamedTuple

from . import access as AC
from . import attempts as AT
from . import chain_links as CL
from . import facets as FC
from . import findings as F
from . import footholds as FH
from . import goals as GL
from . import rows as RW
from .tracks import host_of

STEPS_MAX: Final = 24           # the steps shown
ENDS_MAX: Final = 12            # … and the ends
FOLDED_MIN: Final = 4           # the room in which a way too long for it is shown with its middle folded


class Reached(NamedTuple):
    """One way in which an end was reached."""
    at: FH.Gain | None              # the step it was reached at, None where nobody knows
    result: str                     # the finding or the subject of work that shows it
    worked_out: bool                # code named the step, no record does


class End(NamedTuple):
    kind: Literal["goal", "effect"]
    id: str                         # the goal, or the gravest finding of the step
    reached: tuple[Reached, ...]    # those shown; none of a goal that the operator called met
    left: int                       # … and how many more there are
    note: str                       # the words a goal was declared met with


class Shown(NamedTuple):
    """A step as shown."""
    step: FH.Step                   # its `start` is a step shown, or None
    skipped: int                    # how many steps are folded between that start and this one
    accounts: tuple[str, ...]
    finding: str                    # what proves it, "" for none
    claimed: bool                   # a session alone says so: no tool showed it and no finding it rests on is accepted
    lost: str                       # of an access nothing stands of: why
    others: tuple[FH.Step, ...]     # the other records of it, the oldest first


class Paths(NamedTuple):
    steps: tuple[Shown, ...]
    ends: tuple[End, ...]           # the goals first, then the gravest effects, the newest first
    more_ends: int                  # the ends left out
    folded: tuple[FH.Step, ...]     # the steps in the folded middle of a way
    others: tuple[FH.Step, ...]     # the accesses that are not shown, the newest first
    open_goals: int                 # the results in force that are not met
    awaiting: int                   # the findings of high or critical severity that await their review
    undemonstrated: int             # … those accepted without a demonstration


def graves(st: Mapping[str, Any]) -> list[dict]:
    """The findings of a severity that ends a way, as recorded."""
    return [f for f in st["findings"] if f.get("severity") in F.PATH_SEVERITIES]


def _reached(st: Mapping, w: FH.Ways, r: Mapping[str, str], upto: int) -> Reached:
    """The step that result `r` of a goal, declared met at position `upto`, was reached at."""
    row = FC.row_of(st, r["row"])
    facet = FC.get(row, r["facet"])
    tries = AT.on(st, r["row"], facet) if facet is not None else AT.labelled(st, r["row"], r["facet"])
    for named in filter(None, (tries.get("settled"), (facet or {}).get("id"))):
        f = FC.goes_by(st, str(named).partition(".")[0])
        if f is not None and f.get("review") not in ("lead", "reject"):
            return Reached(w.one(FH.Effect(f["id"])), f["id"], False)
    at = w.strongest_on(AC.host_key(host_of(r["row"])), tries.get("achieved_after") or upto)
    return Reached(at, (FC.shown_name(facet) if facet is not None else None) or r["facet"], at is not None)


def _ends(st: Mapping, w: FH.Ways) -> list[End]:
    """Every end, in the order they are shown."""
    met = [(d, g) for g in GL.in_force(st) if g["kind"] == "result" and (d := GL.declared(st, g)) is not None]
    goals = [End("goal", g["id"], tuple(_reached(st, w, r, d["after_seq"]) for r in GL.results(d)), 0, d.get("note") or "")
             for d, g in sorted(met, key=lambda x: -x[0]["after_seq"])]
    effects = dict[FH.Gain, dict]()
    for _, f in sorted(enumerate(graves(st)), key=lambda x: (F.severity_rank(x[1]["severity"]), -x[0])):
        if F.accepted(f) and F.demonstrated(f):
            effects.setdefault(w.one(FH.Effect(f["id"])), f)            # a step that several findings show is one end
    return goals + [End("effect", f["id"], (Reached(at, f["id"], False),), 0, "") for at, f in effects.items()]


class _Page:
    """The steps shown, each with one start: what a way adds to those of the ways before it."""

    def __init__(self, w: FH.Ways) -> None:
        self.w = w
        self.steps: dict[FH.Gain, tuple[FH.Step, int]] = {}         # each with how many steps are folded before it
        self.folded: list[FH.Step] = []

    def missing(self, to: FH.Gain) -> tuple[FH.Gain, list[FH.Step]]:
        """The step that `to` is shown as, and the steps of its way that are not shown yet. Each starts at the step shown for its start,
        which may be one that covers the place a link named; where the way closes on itself the start is left out."""
        way, new, start = self.w.way(to), list[FH.Step](), None
        for s in reversed(way):
            if s.at in self.steps or any(s.at == n.at for n in new):
                start = s.at if s.at in self.steps else None
                break
            new.append(s)
        new.reverse()
        for i, s in enumerate(new):
            new[i] = s if s.start is None else s._replace(start=start, by=s.by if start is not None else "")
            start = s.at
        return way[-1].at, new

    def add(self, to: FH.Gain, *, fold: bool = False) -> FH.Gain | None:
        """Show the way to `to`: the step it is shown as, None where there is no room for it. `fold`: a way that is too long is shown
        without its middle."""
        at, new = self.missing(to)
        room = STEPS_MAX - len(self.steps)
        if len(new) > room and not (fold and room >= FOLDED_MIN):
            return None
        over = max(0, len(new) - room)
        if over:
            head = room // 2
            self.folded += new[head:head + over]
            new = [*new[:head], new[head + over]._replace(start=new[head - 1].at), *new[head + over + 1:]]
        for i, s in enumerate(new):
            self.steps[s.at] = (s, over if over and i == room // 2 else 0)
        return at


def paths(st: dict, mp: Mapping) -> Paths:
    """The ways to the ends of the run. Where every step fits, the accesses that led to no end are shown too, and while there is no
    end the newest of them with their ways; the others are told apart."""
    w = FH.Ways(st, mp)
    page, every, shown = _Page(w), _ends(st, w), list[End]()
    for end in every:
        if len(shown) == ENDS_MAX:
            break
        at = [r._replace(at=page.add(r.at, fold=True)) if r.at is not None else r for r in end.reached]
        drawn = tuple(r for r, was in zip(at, end.reached, strict=True) if r.at is not None or was.at is None)
        if drawn or not end.reached:
            shown.append(end._replace(reached=drawn, left=len(at) - len(drawn)))
    gained = [s for s in {s.at: s for s in reversed(w.every)}.values() if isinstance(s.at, FH.Foothold)]
    gained.sort(key=lambda s: -s.seq)

    def rest() -> list[FH.Step]:
        on = page.steps.keys() | {s.at for s in page.folded}
        return [s for s in gained if s.at not in on]
    if not every:
        for s in rest():
            page.add(s.at)
    elif len(left := rest()) + len(page.steps) <= STEPS_MAX:
        alone = _Page(w)
        alone.steps = dict(page.steps)
        if all(alone.add(s.at) is not None for s in left):
            page.steps = alone.steps
    grave = graves(st)
    return Paths(_shown(st, mp, w, page.steps.values()), (*shown,), len(every) - len(shown), (*page.folded,), (*rest(),),
                 sum(g["kind"] == "result" for g in GL.unmet(st)), sum(map(F.review_pending, grave)),
                 sum(F.accepted(f) and not F.demonstrated(f) for f in grave))


def _shown(st: dict, mp: Mapping, w: FH.Ways, steps: Collection[tuple[FH.Step, int]]) -> tuple[Shown, ...]:
    """`steps` with what the run holds of each and what proves it."""
    on = {s.at.host for s, _ in steps if isinstance(s.at, FH.Foothold) and not FH.in_code(s.at.host)}
    held = {h.at: h for h in (FH.held(st, mp, on) if on else ())}
    links, ended, proves = st["attack_chain"], CL.ended(st), dict[FH.Gain, str]()
    for f in st["findings"]:
        if f.get("review") not in ("lead", "reject"):
            proves.setdefault(w.one(FH.Effect(f["id"])), f["id"])
    into = dict[FH.Gain, list[FH.Step]]()
    for s in w.every:
        into.setdefault(s.at, []).append(s)

    def one(s: FH.Step, skipped: int) -> Shown:
        link = links[s.link - 1] if s.link else {}
        made = (s.at.finding if isinstance(s.at, FH.Effect) else link.get("finding") or proves.get(s.at)) or ""
        h = _holding(held, s.at) if isinstance(s.at, FH.Foothold) else None
        sure = F.accepted(RW.find(st["findings"], "id", made) or {})
        if h is not None and h.at == s.at:
            accounts, claimed = h.accounts, h.claimed
        else:                       # an effect, or an access that one account outgrew, or that nobody holds: a repository's
            named = ended[CL.ends(link)]["end"] if link else {}
            accounts = (named["account"],) if named.get("account") else ()
            claimed = not isinstance(s.at, FH.Secret) and not sure and (h is None or h.claimed)
        return Shown(s, skipped, accounts, made, claimed, h.lost if h is not None and h.at == s.at else "",
                     tuple(o for o in into.get(s.at, ()) if o.link != s.link))
    return tuple(one(s, n) for s, n in steps)


def _holding(held: Mapping[FH.Foothold, FH.Held], at: FH.Foothold) -> FH.Held | None:
    """What the run holds of `at`: that foothold, else one that covers it."""
    return held.get(at) or next((h for g, h in held.items() if not h.lost and FH.covers(g, at)), None)


