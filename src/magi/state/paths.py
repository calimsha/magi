"""The ways of a run to its ends, as the Path of Intel and the report's compromise chain show them: which ends, which steps led to
each, and what is left out.

An *end* is a goal that was met or, below the goals, a step whose accepted finding of high or critical severity is demonstrated. A
goal reached at such a step is the one end there and names the finding. A *way* is the steps that led to an end
(`footholds.Ways.way`): of each step its earliest record, back to the outside, to a start that nobody knows or to a step it holds
already. Ways that share steps hold them once. Nothing here is stored and nobody types an end.

A goal is joined to its step by the results its declaration names: by the finding that documents a result or, where none does, as with
a flag that was read, by the strongest foothold the run then held on that host, which is worked out.

docs/architecture/ledger.md (Footholds) tells what a step is."""
from __future__ import annotations

from collections.abc import Collection, Iterable, Mapping
from typing import Any, Final, Literal, NamedTuple

from . import access as AC
from . import attempts as AT
from . import chain_links as CL
from . import facets as FC
from . import findings as F
from . import footholds as FH
from . import goals as GL
from . import models as M
from . import rows as RW
from .leases import PROVIDED_FOUND_ON
from .secret_gate import holds_ref, ref_text, shown_cred
from .tracks import host_of

STEPS_MAX: Final = 24           # the steps shown
ENDS_MAX: Final = 12            # … and the ends
FOLDED_MIN: Final = 4           # the room in which a way too long for it is shown with its middle folded


class Reached(NamedTuple):
    """One way in which an end was reached."""
    at: FH.Gain | None              # the step it was reached at, None where nobody knows
    result: str                     # the finding or the subject of work that shows it
    worked_out: bool                # code named the step, no record does
    grave: str = ""                 # the gravest finding that would end a way at that step, "" for none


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
    """Every end, in the order they are shown. A step that several findings show is one end, and none of its own where a goal was
    reached at it."""
    def shown(to: FH.Gain) -> FH.Gain:
        return w.way(to)[-1].at
    effects = dict[FH.Gain, str]()
    for _, f in sorted(enumerate(graves(st)), key=lambda x: (F.severity_rank(x[1]["severity"]), -x[0])):
        if F.accepted(f) and F.demonstrated(f):
            effects.setdefault(shown(FH.Effect(f["id"])), f["id"])

    def at_goal(r: Reached) -> Reached:
        return r if r.at is None else r._replace(at=(at := shown(r.at)), grave=effects.get(at, ""))
    met = [(d, g) for g in GL.in_force(st) if g["kind"] == "result" and (d := GL.declared(st, g)) is not None]
    goals = [End("goal", g["id"], tuple(at_goal(_reached(st, w, r, d["after_seq"])) for r in GL.results(d)), 0, d.get("note") or "")
             for d, g in sorted(met, key=lambda x: -x[0]["after_seq"])]
    taken = {r.at for g in goals for r in g.reached}
    return goals + [End("effect", fid, (Reached(at, fid, False, fid),), 0, "") for at, fid in effects.items() if at not in taken]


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
            accounts = (_account(named["account"]),) if named.get("account") else ()
            claimed = not isinstance(s.at, FH.Secret) and not sure and (h is None or h.claimed)
        return Shown(s, skipped, accounts, made, claimed, h.lost if h is not None and h.at == s.at else "",
                     tuple(o for o in into.get(s.at, ()) if o.link != s.link))
    return tuple(one(s, n) for s, n in steps)


def _holding(held: Mapping[FH.Foothold, FH.Held], at: FH.Foothold) -> FH.Held | None:
    """What the run holds of `at`: that foothold, else one that covers it."""
    return held.get(at) or next((h for g, h in held.items() if not h.lost and FH.covers(g, at)), None)


# ---------------------------------------------------------------- as a document tells them

UNSURE: Final = "a step that no review confirms"
GUESSED: Final = "That the last step met the goal is worked out from the records: it is the strongest access the run held there by then."
ACCOUNTS_TOLD: Final = 4


class Line(NamedTuple):
    """A step of a way in words. One that is not `sure` holds UNSURE alone."""
    what: str
    place: str
    how: str                # the technique as a session wrote it, else what the records say
    start: str              # what there is to say of where it started, "" for a start that a record names
    finding: str            # the accepted finding that proves it, "" for none
    gain: FH.Gain | None    # None for the steps in the folded middle of a way


class Way(NamedTuple):
    lines: list[Line]
    says: str               # what there is to say of its last step: GUESSED where code joined it to the goal, else ""


def ways(st: Mapping, p: Paths, end: End, *, refs: bool) -> list[Way]:
    """The ways to `end`, each from its first step. `refs`: a secret is told by its reference too, which no client reads."""
    out = list[Way]()
    for r in end.reached:
        way = list[Line]()
        for x in _back(p, r.at):
            way.append(_line(st, x, refs=refs))
            if x.skipped:
                way.append(Line(f"{x.skipped} steps that are not listed here", "", "", "", "", None))
        if way:
            out.append(Way(way[::-1], GUESSED if r.worked_out else ""))
    return out


def _line(st: Mapping, x: Shown, *, refs: bool) -> Line:
    s, link = x.step, st["attack_chain"][x.step.link - 1] if x.step.link else {}
    made = RW.find(st["findings"], "id", x.finding) or {}
    if x.claimed or link.get("finding") and not F.accepted(RW.find(st["findings"], "id", link["finding"]) or {}):
        return Line(UNSURE, "", "", "", "", s.at)
    c = (RW.find(st["cred_approvals"], "cred", s.at.credential) or {"cred": s.at.credential}) if isinstance(s.at, FH.Secret) else {}
    given = c.get("found_on") == PROVIDED_FOUND_ON
    if isinstance(s.at, FH.Foothold):
        who = [a for a in x.accounts if refs or not holds_ref(a)]
        what = FH.WORDS[s.at.level] + (f", as {', '.join(who[:ACCOUNTS_TOLD])}" if who else "") + (f" and {n} more" if (n := len(who) - ACCOUNTS_TOLD) > 0 else "")
        place = f"{s.at.host} {FH.place_text(s.at) or 'machine'}"
    elif isinstance(s.at, FH.Secret):
        ref, user = shown_cred(c)
        what = (c.get("type") or "secret").replace("-", " ") + user.replace(", user", " of", 1) + (f" ({ref})" if refs else "")
        place = "" if given else next(iter((c.get("found_on") or "").split()), "")
    else:
        what, place = made.get("title") or s.at.finding, host_of(made.get("scope_item") or "")
    how = link.get("via") or ("given by the client" if given else "derived from the secret before" if isinstance(s.at, FH.Secret) and isinstance(s.start, FH.Secret)
                              else "found with the step before" if isinstance(s.at, FH.Secret) and s.start is not None
                              else "the secret before was used" if isinstance(s.start, FH.Secret) else "")
    start = ("start worked out from the records" if s.by in ("credential", "support") else "" if s.by else "start not recorded")
    return Line(what, place, how, start, x.finding if F.accepted(made) else "", s.at)


def end_words(st: Mapping, end: End) -> str:
    """What `end` is called: the goal as the engagement has it, or the title of the finding."""
    row = GL.find(st, end.id) if end.kind == "goal" else RW.find(st["findings"], "id", end.id)
    return (row or {}).get("text" if end.kind == "goal" else "title") or end.id


def graves_met(st: Mapping, end: End) -> list[tuple[str, str]]:
    """The severity and the id of each finding that `end`, a goal, names beside it; nothing for an effect, which is its finding."""
    met = dict.fromkeys(r.grave for r in end.reached if r.grave) if end.kind == "goal" else ()
    return [(f["severity"], f["id"]) for fid in met if (f := RW.find(st["findings"], "id", fid)) is not None]


def more_ways(end: End) -> list[str]:
    """What to say of the ways to `end` that found no room, no line for none."""
    return [f"More ways to it, not listed here: {end.left}."] if end.left else []


def alone(p: Paths, end: End) -> bool:
    """Whether all that is known of `end`, an effect, is its finding: no step before it and no start."""
    return end.kind == "effect" and all(x.step.start is None and not x.step.by and not x.step.link for x in p.steps if x.step.at == end.reached[0].at)


def told(st: Mapping, p: Paths) -> list[str]:
    """Every end with its ways, a line a step, for a reader inside the engagement."""
    out: list[str] = []
    for end in p.ends:
        out.append(f"{'goal met' if end.kind == 'goal' else 'effect'} {end.id}: {end_words(st, end)}"
                   + (f" ({', '.join(f'{severity} effect {fid}' for severity, fid in of)})" if (of := graves_met(st, end)) else ""))
        if alone(p, end):
            out[-1] += " (no way to it is recorded)"
            continue
        of = ways(st, p, end, refs=True)
        for n, way in enumerate(of, 1):
            out += [f"  way {n} of {len(of)}:"] if len(of) > 1 else []
            out += [f"  {i}. " + "; ".join(filter(None, (" on ".join(filter(None, (x.what, x.place))), x.how, x.start, x.finding))) for i, x in enumerate(way.lines, 1)]
            out += [f"  {way.says}"] if way.says else []
        out += [] if of else ["  how it was reached is not recorded"]
        out += [f"  {x}" for x in more_ways(end)]
    return out + ([f"{p.more_ends} more ends are left out"] if p.more_ends else [])


def apart(st: Mapping, p: Paths) -> list[tuple[int, dict]]:
    """The links that may be told (`chain_links.links`), each with its number, on no way that `told` gives, as a text names them."""
    on = {x.step.link for end in p.ends for r in end.reached for x in _back(p, r.at)}
    return shown_links(st, ((n, x) for n, x in CL.links(st) if n not in on))


def shown_links(st: Mapping, links: Iterable[tuple[int, dict]]) -> list[tuple[int, dict]]:
    """`links`, each with its number, as a text or a page names what they join: a credential by its reference and an account by its
    label, each withheld where it reads as a secret. The ends of an older ledger's are as recorded, but for one that is a reference."""
    ends = CL.ended(st)

    def shown(x: dict) -> dict:
        at = ends.get(CL.ends(x)) or {}
        return {**x, "from": _end_text(x["from"], at.get("start")), "to": _end_text(x["to"], at.get("end")),
                "credential": shown_cred({"cred": ref})[0] if (ref := x.get("credential")) else ref}
    return [(n, shown(x)) for n, x in links]


def _end_text(text: str, e: Mapping | None) -> str:
    """The end of a link recorded as `text`; `e`: its fields, None for one that has none."""
    if e is None:
        return text if ref_text(text) is None else shown_cred({"cred": text})[0]
    if e.get("credential"):
        return f"credential {shown_cred({'cred': e['credential']})[0]}"
    return FH.end_text(M.LinkEnd.model_validate({**e, "account": _account(e["account"])})) if e.get("account") else text


def _account(name: str) -> str:
    """The account an end of a link names, which carries its realm where it has one."""
    return AC.account_label({"account": name, "realm": "", "host": ""})


def _back(p: Paths, to: FH.Gain | None) -> list[Shown]:
    at, out = {x.step.at: x for x in p.steps}, list[Shown]()
    while to is not None and (x := at.get(to)) is not None:
        out.append(x)
        to = x.step.start
    return out
