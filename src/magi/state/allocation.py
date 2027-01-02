"""The allocation decision: which coverage rows may take a handler next, in what order, and why the others
wait. The coordinator acts on it and the `next` lens prints it; `docs/architecture/tracks.md` tells the order
(Which row goes next).

A row a guardrail refusal stalled comes after every other, and of the rest the ones the operator prioritised go first.
Then a row's tier decides, which is what its next stage is: the first stage of a row nobody has worked, in every kind of
work, and with it the steps that the kind's `order.facets` puts before the leads; a lead; every later step; the steps of
phase `sweep`. Inside one of these a row on whose host the run holds a right, one with a credential to try, a revisit or
a live session goes first. The order excludes nothing: a free slot takes the next row, whatever its tier. The planner's
queue orders rows inside a class only, so with it or without it the candidates and the class at each place are the same;
its facet rank orders a row's own facets and no row."""
from __future__ import annotations

from collections.abc import Collection, Mapping, Sequence

from . import access as AC
from . import facets as FC
from . import leases as LS
from . import lifecycle as LC
from . import tracks as TR
from .attempts import attempt_ceiling
from .rows import find, names_of

SWEEP = "sweep"                     # the phase whose steps are the last of a row's stages

# Where a row's next stage stands, lower first: on which side of the leads (-1 before, 0 a lead, 1 after), and whether it is of the phase `sweep`; then the stage in one word, empty when nothing says it.
type Stage = tuple[int, bool, str]
# Lower goes first: whether a guardrail refusal stalled the row, its stage's place, and minus what breaks a tie there.
type Tier = tuple[bool, int, bool, int]


def _skipped(st: dict, live: dict, active: set, hosts, r: dict, waiting: Mapping[str, LS.Wait],
             kept_back: Mapping[str, str], ix: LS.Index) -> str | None:
    """Why row `r` takes no handler next, None when it is a candidate.
    `waiting`: the rows whose hand-back waited (`leases.waits`); `ix`: the lease index of `st`."""
    si = r["scope_item"]
    if si in hosts:
        return "tracks"
    if LC.done(r):
        return LC.state(r)
    return ("handler active" if si in active else TR.admits(st, live, si)) or LS.start_wait(st, si, kept_back, waiting, ix=ix) or None


def skipped_words(skipped: tuple[str, str]) -> str:
    """A row `rank` skipped, with why."""
    return f"{skipped[0]}({skipped[1]})"


def _next_stage(st: dict, r: dict, ended: Collection[str], leads: Mapping[str, Sequence[dict]],
                places: Sequence[FC.FacetPlace]) -> Stage:
    """Row `r`'s next stage: its first, which goes before any lead, while no hand-back ended a stage of it, else its
    open facet that comes first in `places`. The first stage of a child row that owes a lead of its parent is that
    lead's."""
    si = r["scope_item"]
    if si not in ended and not any(f["scope_item"] == r.get("parent") for f in leads.get(si, ())):
        return -1, False, "first"
    f = FC.next_open(st, si, places, leads)
    names = FC.place_names(f) if f is not None else ()
    at, lead = FC.place(names, places), FC.place(("lead",), places)
    return (at > lead) - (at < lead), SWEEP in names, names[-1] if names else ""


def _tier(st: dict, r: dict, idle: set, held: Mapping[str, Collection[str]], ix: LS.Index, stage: Stage) -> tuple[Tier, str, list]:
    """Candidate row `r`'s tier, the reason that sets it and the credentials it reads: the place of its next `stage`, and
    inside a place a right on its host, a credential to try there, a revisit or a live session."""
    si, state = r["scope_item"], LC.state(r)
    tie, why, creds = 0, "cold", list[dict]()
    if here := [held[n] for n in AC.own_names(si) if n in held]:
        tie, why = 2, "held"
        creds = [c for ref in dict.fromkeys(ref for refs in here for ref in refs) if (c := find(st["cred_approvals"], "cred", ref)) is not None]
    elif creds := LS.creds_on(st, si, ix=ix):
        tie, why = 1, "suspected_on"
    if state == LC.IN_PROGRESS and si in idle:
        tie += 3
        why = "resume/" + why
    if state == LC.REVISIT:
        tie += 3
        why = "revisit/" + why
    side, sweeps, word = stage
    if word:
        why = f"{word}/{why}"
    blocked = LC.policy_blocked(r) and state != LC.REVISIT      # a revisit grant is a new angle: never sunk
    if blocked:
        why = "guardrail-blocked/" + why
    return (blocked, side, sweeps, -tie), why, creds


def _candidate(st: dict, r: dict, idle: set, struct: dict[str, list], held: Mapping[str, Collection[str]], ix: LS.Index,
               stage: Stage) -> dict:
    """Candidate row `r`'s ranking entry: its tier and the reason it reads, marked prioritised and at its ceiling."""
    si = r["scope_item"]
    tier, why, creds = _tier(st, r, idle, held, ix, stage)
    if LC.prioritised(r):
        why = "prioritised/" + why
    # a row at its ceiling stays a candidate: its resumes run, and a fresh stage of it asks the operator
    if (k := attempt_ceiling(st, r)).reached:
        why += "/at-ceiling"
    return {"scope_item": si, "tier": tier, "why": why, "creds": creds, "attempts": k.used,
            "late": TR.is_precondition(r.get("track")), "prioritised": LC.prioritised(r), "slot": 0, "row": r,
            "order_tier": tier, "dead_ends": [d for n in sorted(names_of(si)) for d in struct.get(n, [])]}


def _turn(r: dict, waiting: Collection[str]) -> int:
    """Row `r`'s place among those its order tier ties it with: 0 a revisit track, or one whose wait for an
    account or a session is met; 1 a track no session has worked, or a row that is no track; 2 the rest."""
    si, state = r["scope_item"], LC.state(r)
    if not TR.is_track(r):
        return 1
    if state == LC.REVISIT or si in waiting:
        return 0
    return 1 if state == LC.UNTOUCHED else 2


def _lift(st: dict, cands: list[dict]) -> None:
    """Bring the order tier of each track candidate of turn 0 or 1 (`_turn`) that is not a precondition surface up to
    the first tier of its host's track candidates of turn 2, when that goes before its own."""
    top: dict[str, Tier] = {}
    for c in cands:
        tier: Tier = c["tier"]
        if c["turn"] == 2:
            hk = TR.handler_host(st, c["scope_item"])
            top[hk] = min(top.get(hk, tier), tier)
    for c in cands:
        tier = c["tier"]
        if TR.is_track(c["row"]) and c["turn"] < 2 and not c["late"]:
            c["order_tier"] = min(tier, top.get(TR.handler_host(st, c["scope_item"]), tier))


def _slot(st: dict, live: dict, cands: list[dict]) -> None:
    """Each track candidate's slot, in ranked order: its host's live handlers plus the host's candidates before it."""
    seen: dict[str, int] = {}
    for c in cands:
        if TR.is_track(c["row"]):
            hk = TR.handler_host(st, c["scope_item"])
            c["slot"] = len(live.get(hk, [])) + seen.get(hk, 0)
            seen[hk] = seen.get(hk, 0) + 1


def _in_turn(st: dict, cands: list[dict], waiting: Mapping[str, LS.Wait]) -> None:
    """Put the ranked candidates that waited for a port in the order they waited, in the places they have between them."""
    at = [i for i, c in enumerate(cands) if (w := waiting.get(c["scope_item"])) is not None and w.kind == "port"]
    if len(at) > 1:
        since = {h["scope_item"]: h.get("last_handback_ts") or "" for h in st["handlers"]}
        for i, c in zip(at, sorted((cands[i] for i in at), key=lambda c: since[c["scope_item"]]), strict=True):
            cands[i] = c


def queued(st: dict) -> tuple[str, ...]:
    """The planner's queue in force (`fold/queue.py`): the rows it names that have not started, in its order; () when
    there is none."""
    return tuple(next(iter(st.get("queue") or ()), {}).get("rows", ()))


def queue_room(st: dict) -> int | None:
    """How many more stages, begun in a fresh session or a resumed one, the planner's queue in force orders before
    it lapses (`fold/queue.py`); None when there is none."""
    q = next(iter(st.get("queue") or ()), None)
    return None if q is None else q["spawns"] - (st["control"]["spawns_used"] - q["at_spawn"])


def rank(st: dict, held: Mapping[str, Collection[str]], kept_back: Mapping[str, str], *, queue: bool = True,
         leases: LS.Index | None = None, places: Sequence[FC.FacetPlace] = FC.FACET_ORIGINS):
    """(The candidates in order, the skipped rows with why), from `st`, the rights the run holds (`access.by_name`), the
    rows a support keeps back (`supports.kept_back`) and the lease index alone: the result is kept while none of them
    changes. `queue` False: the planner's queue is used up."""
    ix = LS.index(st) if leases is None else leases
    live = TR.live_by_host(st)
    active = {si for sis in live.values() for si in sis}
    idle = {h["scope_item"] for h in st["handlers"] if h.get("status") == "idle"}
    hosts = TR.containers(st)
    struct: dict[str, list] = {}
    for d in st["dead_ends"]:
        struct.setdefault(d.get("target", ""), []).append(d)
    cands: list[dict] = []
    skipped: list[tuple[str, str]] = []
    created = {r["scope_item"]: i for i, r in enumerate(st["coverage"])}
    waiting = LS.waits(st)
    ended = {h["scope_item"] for h in st["handlers"] if h.get("ended") is not None}
    leads = FC.leads_by_row(st)
    for r in st["coverage"]:
        if skip := _skipped(st, live, active, hosts, r, waiting, kept_back, ix):
            skipped.append((r["scope_item"], skip))
        else:
            cands.append(_candidate(st, r, idle, struct, held, ix, _next_stage(st, r, ended, leads, places)))
    q = {si: i for i, si in enumerate(queued(st) if queue else ())}
    for c in cands:
        c["turn"] = _turn(c["row"], waiting)
        if c["scope_item"] in q:
            c["why"] += f"/queued#{q[c['scope_item']] + 1}"
    _lift(st, cands)
    led = {si for si in leads if FC.owed(st, si, leads)}

    # what stands before the queue's place is a row's class; a host's n-th track comes after every (n-1)-th
    def order(c):
        refused, *stage = c["order_tier"]
        return (refused, not c["prioritised"], stage, c["slot"], c["late"], c["turn"],
                c["turn"] != 1 or c["scope_item"] not in led, q.get(c["scope_item"], len(q)), c["attempts"],
                created[c["scope_item"]])
    cands.sort(key=order)           # the order the slots are counted in, then the ranking with them
    _slot(st, live, cands)
    cands.sort(key=order)
    _in_turn(st, cands, waiting)
    return cands, skipped
