"""What the domain modules register per event kind: a `FOLD` each, the rest optional. In the order they run:
- `NORMALISE` rewrites an event into the shape it is recorded in, and may refuse it.
- `check_actor` decides who may record the kind, by the kinds table, `WORKER_KINDS` and `PLANNER_KINDS`.
- `ADMIT` refuses an event by the snapshot, or returns it stamped with what the store records about it.
- `ADMIT_PROJECTED` does the same by the projections it declares (`NEEDS`), as they stand inside the write.
- `FOLLOWS` names the events an admitted one brings into its write, read before the fold.
- `FOLD` changes the state and the map. It reads only its arguments and never refuses: replay runs it alone.

A hook writes nothing, and is handed only the sections of its kind's layer and of the layers before it.
`docs/architecture/ledger.md` (Admission, Folds and replay) tells the whole path."""
from __future__ import annotations

from collections.abc import Callable, Collection, Iterable
from dataclasses import dataclass
from functools import cache
from typing import Any

from .. import db
from .. import rows as RW
from .. import tracks as TR
from ..kinds import CONTROL, COORDINATOR, KINDS, OPERATOR, ORDER, PLANNER, WORKER
from ..models import HELPER_ROLES
from ..refusal import Refused
from ..runs import WORKING
from ..tracks import hostkey

Fold = Callable[[dict, dict, Any, str], str]
Hook = Callable[[dict, dict, Any], Any]
Projected = Callable[[str], Any]
ProjectedHook = Callable[[dict, dict, Any, Projected], Any]
# row keys: the key column, a tuple when the key is composite, or the position in a list with no key column
Keys = Callable[[dict, dict, Any], Iterable[Any]]
Owners = Callable[[str], Collection[str]]
Hydrate = Callable[[dict, dict, Any, Owners], Iterable[str]]
WHOLE = None    # for a fold that rewrites the section: it holds one row at most, or any row may change
# … or what gives it, for a fold that rewrites the section with some of its events and leaves it alone with the others
Touch = Callable[[dict, dict, Any], Iterable[Any] | None]
Touches = dict[str, Touch | None]

FOLD: dict[str, Fold] = {}
NORMALISE: dict[str, Hook] = {}
ADMIT: dict[str, Hook] = {}
ADMIT_PROJECTED: dict[str, ProjectedHook] = {}
NEEDS: dict[str, tuple[str, ...]] = {}
# the rows a fold appends, changes or removes, read before it runs. The store persists only these, so a fold
# that changes another diverges from its replay. The scalar sections (`db.SCALARS`) need no entry
TOUCHES: dict[str, Touches] = {}
# the rows of `db.OBSERVED` sections a kind reads but does not change; a write loads only the declared ones
OBSERVES: dict[str, dict[str, Keys]] = {}
HYDRATES: dict[str, Hydrate] = {}       # the findings whose instances a write loads
FOLLOWS: dict[str, Hook] = {}


def key(attr: str) -> Keys:
    """The one row named by the event's `attr`."""
    return lambda st, mp, ev: (getattr(ev, attr),)


def appended(section: str) -> Keys:
    """The row a fold appends to `section`, a list with no key column: the position after its last."""
    return lambda st, mp, ev: (len(st.get(section) or ()),)


def positions(section: str, changes: Callable[[dict, Any], bool]) -> Keys:
    """The positions of the rows of `section`, a list with no key column, that `changes(row, ev)` picks. They
    hold only because such a list is appended to and changed in place, never cut."""
    return lambda st, mp, ev: [i for i, r in enumerate(st.get(section) or ()) if changes(r, ev)]


def layers(kind: str) -> tuple[str, ...]:
    """The layers `kind`'s hooks read: its own and those before it."""
    return ORDER[:ORDER.index(KINDS[kind].layer) + 1]


@cache
def _seen(layer: str) -> frozenset[str]:
    """The keys of the dicts a hook of a kind of `layer` is handed. Every layer reads the ledger's
    position."""
    upto = ORDER[:ORDER.index(layer) + 1]
    return frozenset({"last_seq", *(n for n in (*db.SECTIONS, db.GATES, *db.SCALARS) if db.layer(n) in upto)})


def handed(kind: str, st: dict, mp: dict) -> tuple[dict, dict]:
    """The (state, map) dicts a hook of `kind` is handed, cut to its layers. The counters of the control row
    are operations, so a hook of an earlier layer does not see them."""
    layer = KINDS[kind].layer
    if layer == ORDER[-1]:
        return st, mp
    seen = _seen(layer)
    out = {k: v for k, v in st.items() if k in seen}
    out["control"] = {k: v for k, v in st["control"].items() if k not in db.COUNTER_COLUMNS}
    return out, {k: v for k, v in mp.items() if k in seen}


def fold(kind: str, **touches: Touch | None):
    if whole := sorted(name for name, keys in touches.items() if keys is WHOLE and name in db.OBSERVED):
        raise ValueError(f"{kind}: an observation section is touched by the rows it names, never WHOLE: {whole}")
    if other := sorted(name for name in touches if db.layer(name) != KINDS[kind].layer):
        raise ValueError(f"{kind} is {KINDS[kind].layer}: its fold touches {other}, of another layer")

    def deco(fn: Fold) -> Fold:
        def shaped(st: dict, mp: dict, ev: Any, ts: str) -> str:
            delta = fn(st, mp, ev, ts)
            db.canonical(st, mp, touches)
            return delta
        FOLD[kind] = shaped
        TOUCHES[kind] = touches
        return fn
    return deco


def observes(kind: str, **sections: Keys) -> None:
    """Declare the observation rows that admitting or folding `kind` reads without changing them."""
    if other := sorted(sections.keys() - db.OBSERVED):
        raise ValueError(f"{kind}: {other} are no observation sections")
    OBSERVES[kind] = sections


def hydrates(kind: str, findings: Hydrate) -> None:
    """Declare the ids of the findings whose instances admitting or folding `kind` reads or changes.
    `owners(key)` gives the findings that hold an instance or an entry point of the draft `key`."""
    HYDRATES[kind] = findings


def hydrated(st: dict, mp: dict, ev: Any, owners: Owners) -> set[str]:
    """The ids of the findings whose instances the store loads for `ev`."""
    fn = HYDRATES.get(ev.kind)
    return set() if fn is None else set(fn(st, mp, ev, owners))


def touched(st: dict, mp: dict, ev: Any) -> dict[str, set[Any] | None]:
    """Section -> the keys `ev` touches, None for the whole section. Called before the fold: a removed row is
    named by the key it had."""
    named = {name: None if keys is None else keys(st, mp, ev) for name, keys in TOUCHES[ev.kind].items()}
    return {name: None if rows is None else set(rows) for name, rows in named.items()}


def observed_keys(st: dict, mp: dict, ev: Any) -> dict[str, set[Any]]:
    """Observation section -> the keys of the rows the store loads for `ev`."""
    out: dict[str, set[Any]] = {}
    for name, keys in (*TOUCHES.get(ev.kind, {}).items(), *OBSERVES.get(ev.kind, {}).items()):
        if name in db.OBSERVED and keys is not None:
            out.setdefault(name, set()).update(keys(st, mp, ev) or ())
    if names := _checked_names(st, ev):
        out.setdefault(db.HOSTS, set()).update(names)
    return out


def _checked_names(st: dict, ev: Any) -> set[str]:
    """The map hosts `check_actor` itself looks up: a vhost row's, when its handler may record about the
    address it shares."""
    rule = WORKER_KINDS.get(ev.kind)
    if rule is not None and rule.shared_address and (mine := handler_row(ev)) is not None:
        return {hostkey(TR.host_of(mine))}
    return set()


def normalise(kind: str):
    """Register `fn(st, mp, ev) -> ev`: the event as it will be recorded, or `Refused`."""
    def deco(fn: Hook) -> Hook:
        NORMALISE[kind] = fn
        return fn
    return deco


def admit(kind: str):
    """Register `fn(st, mp, ev) -> ev | None`, which raises `Refused`, or returns the event stamped; None
    leaves it."""
    def deco(fn: Hook) -> Hook:
        ADMIT[kind] = fn
        return fn
    return deco


def follows(kind: str):
    """Register `fn(st, mp, ev) -> [event, ...]`: events recorded right after `ev`, in its write, each
    admitted and folded like any other. Several hooks of a kind run in the order they were registered."""
    def deco(fn: Hook) -> Hook:
        prior = FOLLOWS.get(kind)
        FOLLOWS[kind] = fn if prior is None else (lambda st, mp, ev: [*prior(st, mp, ev), *fn(st, mp, ev)])
        return fn
    return deco


def admit_projected(kind: str, *needs: str):
    """Register `fn(st, mp, ev, projected) -> ev | None`, as `admit`. `projected(name)` answers for the names
    in `needs` alone, and counts the earlier events of the same write."""
    def deco(fn: ProjectedHook) -> ProjectedHook:
        ADMIT_PROJECTED[kind], NEEDS[kind] = fn, needs
        return fn
    return deco


def needed(kind: str, projected: Projected) -> Projected:
    """`projected` cut to the names `kind`'s hook declared: any other raises `KeyError`."""
    needs = NEEDS[kind]

    def answer(name: str) -> Any:
        if name not in needs:
            raise KeyError(f"the admission of {kind} declares no need of {name}")
        return projected(name)
    return answer


# ---------------------------------------------------------------- who records a kind

@dataclass(frozen=True)
class Worker:
    """The worker session an event comes from, its stamp already checked. `target` is its row, '' for none."""
    role: str
    target: str


WorkerCheck = Callable[[dict, dict, Any, Worker], None]


@dataclass(frozen=True)
class WorkerKind:
    """Which workers may record a kind the kinds table gives to workers, and what their events may not
    carry."""
    target: str | None              # the event's field that names the handler's row; None: it has none
    helpers: frozenset[str]         # the helper roles that record it
    shared_address: bool            # a vhost row's handler may also name the row owning the address it shares
    fields: Callable[[Any], None] | None    # refuses what no worker sets
    check: WorkerCheck | None               # refuses what this worker may not carry
    session: str | None = None      # the one role whose sessions record it, no handler and no helper


WORKER_KINDS: dict[str, WorkerKind] = {}
_HANDLER_ONLY = WorkerKind(None, frozenset(), False, None, None)     # a kind with no entry: a handler's, about any row


def worker_kind(kind: str, *, target: str | None, helpers: Iterable[str] = (), shared_address: bool = False,
                fields: Callable[[Any], None] | None = None, check: WorkerCheck | None = None) -> None:
    """Register `kind` as one a worker records (see `WorkerKind`)."""
    if unknown := set(helpers) - set(HELPER_ROLES):
        raise ValueError(f"{kind}: {', '.join(sorted(unknown))} is no helper role ({', '.join(HELPER_ROLES)})")
    WORKER_KINDS[kind] = WorkerKind(target, frozenset(helpers), shared_address, fields, check)


def session_kind(kind: str, role: str) -> None:
    """Register `kind` as one only a session of `role` records."""
    WORKER_KINDS[kind] = WorkerKind(None, frozenset(), False, None, None, session=role)


def records(role: str, kind: str) -> bool:
    """Whether a session of `role` may record `kind`. A handler may record every worker kind but another
    role's own."""
    if WORKER not in KINDS[kind].writers:
        return False
    rule = WORKER_KINDS.get(kind, _HANDLER_ONLY)
    if rule.session is not None:
        return role == rule.session
    return role == "handler" or role in rule.helpers


PlannerCheck = Callable[[dict, dict, Any], None]
PLANNER_KINDS: dict[str, PlannerCheck] = {}


def planner_kind(kind: str, check: PlannerCheck) -> None:
    """Register `check(st, mp, ev)`, which refuses what the planner's event of `kind` may not carry."""
    PLANNER_KINDS[kind] = check


def _on_shared_address(st: dict, mp: dict, named: str, mine: str) -> bool:
    """Whether `named` is a row that owns the address the vhost row of `mine` shares: never that vhost row
    itself, and never a track."""
    if TR.split(named)[1] is not None:
        return False
    vhost = TR.host_of(mine)
    owners = RW.Names(st, mp, vhosts=RW.vhosts(st)).owners_of(hostkey(vhost))
    return hostkey(named) in {hostkey(r) for r in owners if r != vhost and TR.split(r)[1] is None}


def writer(actor: str) -> str:
    """The writer an actor counts as in the kinds table: any but a worker, the operator and the planner is the
    coordinator, the harness included."""
    return WORKER if actor.startswith("worker:") else actor if actor in (OPERATOR, PLANNER) else COORDINATOR


def handler_row(ev: Any) -> str | None:
    """The row of the handler session that recorded `ev`, None for any other writer. `check_actor` has checked
    the stamp before `ADMIT` or a later hook reads it."""
    return ev.stamp.row if ev.stamp is not None and ev.stamp.role == "handler" else None


def check_actor(st: dict, mp: dict, ev: Any, session_of: Callable[[str], dict | None], *,
                granted: bool = False) -> None:
    """Refuse an event its actor may not record. A control kind needs the pass's grant whoever records it, and
    a worker's stamp must match the open session of its id (`session_of`)."""
    kind = KINDS[ev.kind]
    if kind.cls == CONTROL and not granted:
        raise Refused(f"{ev.kind} is control: only the coordinator's pass records it")
    if (who := writer(ev.actor)) not in kind.writers:
        by = "coordinator-only" if who == WORKER else f"recorded by {', '.join(sorted(kind.writers)) or 'no writer'}"
        raise Refused(f"{ev.kind} is {by}; {ev.actor} may not record it")
    if who != WORKER and ev.stamp is not None:
        raise Refused(f"a stamp is a worker session's: {ev.actor}'s record carries none")
    if who == PLANNER:
        if (check := PLANNER_KINDS.get(ev.kind)) is not None:
            check(*handed(ev.kind, st, mp), ev)
        return
    if who != WORKER:
        return
    if (s := ev.stamp) is None or s.session != ev.actor:
        raise Refused(f"{ev.actor}'s record carries no stamp of its session: a worker records through its tools only")
    start = session_of(ev.actor.removeprefix("worker:")) or {}
    if start.get("status") != WORKING:
        raise Refused(f"{ev.actor} runs no session — events from it are not accepted")
    if (start["role"], start["scope_item"] or None) != (s.role, s.row):
        raise Refused(f"{ev.actor}'s stamp names a {s.role} session of {s.row}; its session is another")
    w = Worker(s.role, s.row or "")
    rule = WORKER_KINDS.get(ev.kind, _HANDLER_ONLY)
    if rule.session is not None:
        if w.role != rule.session:
            raise Refused(f"{ev.kind} is recorded by a {rule.session} session only; {ev.actor} may not record it")
        return
    if rule.fields is not None:
        rule.fields(ev)
    if w.role != "handler":
        if w.role in HELPER_ROLES:
            if records(w.role, ev.kind):
                if rule.check is not None:
                    rule.check(*handed(ev.kind, st, mp), ev, w)
                return
            kinds = sorted(k for k in KINDS if records(w.role, k))
            raise Refused(f"a {w.role} records only {', '.join(kinds)}: put the {ev.kind} in your hand-back instead")
        raise Refused(f"{ev.actor} runs no handler session — a {w.role} session records none of {ev.kind}")
    si = w.target
    named = getattr(ev, rule.target) if rule.target else None
    own = {si, TR.host_of(si)}      # a child row's handler may name its parent row too
    if named and named not in own and not (rule.shared_address and _on_shared_address(st, mp, named, si)):
        raise Refused(f"{ev.actor} owns {si!r} but the event names {named!r} — "
                      "surface it as a new host/objective instead of acting on it")
    if rule.check is not None:
        rule.check(*handed(ev.kind, st, mp), ev, w)
