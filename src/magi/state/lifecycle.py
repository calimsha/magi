"""The states of a coverage row, the moves between them, and the questions a reader asks of a row instead of comparing
state names. A held row keeps its state, since the hold is its pending gate (`row_held`).

The records that move a row:
  coverage.set        any state but revisit (`SetState`)
  handler.spawn       -> in_progress, but for a stage that leaves the row as it is (`fold.handlers.keeps_state`)
  coverage.close      -> covered | deferred (`CloseState`), the grants consumed
  coverage.revisit    -> revisit, for a closed row only (`open_revisit`)
  coverage.tracks     -> deferred for a repository row; a host row stays as it is
  coverage.decompose  -> deferred and decomposed for the parent, never while it is in progress
                         (`decompose_refusal`); a parent the event leaves `standing` stays as it is
  lead.pick           -> untouched for the row of the picked host
A move that takes a row out of work ends its hold in the same write."""
from __future__ import annotations

from collections.abc import Mapping
from typing import Any, Final, Literal, get_args

CovState = Literal["untouched", "in_progress", "covered", "deferred", "revisit"]
SetState = Literal["untouched", "in_progress", "covered", "deferred"]   # revisit is entered only through a grant
CloseState = Literal["covered", "deferred"]

UNTOUCHED: Final = "untouched"     # not worked yet, or reopened to be worked again
IN_PROGRESS: Final = "in_progress"
COVERED: Final = "covered"         # closed with an outcome
DEFERRED: Final = "deferred"       # set aside or closed so, or its work is on its child rows
REVISIT: Final = "revisit"         # a done row the pass reopened under a grant, for a bounded number of attempts
ENUMERATED: Final = "enumerated"   # the verdict of a container row closed once its hosts are recorded: none of it tested
STATES: Final[tuple[str, ...]] = get_args(CovState)
DONE: Final[tuple[str, ...]] = get_args(CloseState)        # finished: closed, or set aside
_OPEN: Final = tuple(s for s in STATES if s not in DONE)   # the verdict stays not_reached until close

# The flags of a row. All but `policy_blocked` are present only while true.
DECOMPOSED: Final = "decomposed"            # a container row split whole into rows of its hosts
POLICY_BLOCKED: Final = "policy_blocked"    # a model refused the work of the row's last session: the row ranks last
PRIORITISED: Final = "prioritised"          # the operator wants the row worked first; it ends when the row closes
BY_OPERATOR: Final = "by_operator"          # the row's closed state is the operator's decision; a revisit keeps it
BY_INVENTORY: Final = "by_inventory"        # the coordinator set the track aside for its network's inventory; any move ends it

Audience = Literal["operator", "client"]
# The console's statuses of a row, in the order its lists take the rows: its state, or what stands over it at present.
STATUSES: Final = ("working", "waiting", "stuck", "account", "idle", REVISIT, UNTOUCHED, "held", DEFERRED, COVERED)
# The client's words are those of a report, which knows no live run.
WORDS: Final[Mapping[Audience, Mapping[str, str]]] = {
    "operator": {"working": "working", "waiting": "waiting for you", "stuck": "no worker",
                 "account": "waiting for an account", "idle": "idle", "held": "on hold",
                 UNTOUCHED: "not started", IN_PROGRESS: "in progress", COVERED: "covered", DEFERRED: "deferred",
                 REVISIT: "reopened for another pass"},
    "client": {UNTOUCHED: "untouched", IN_PROGRESS: "in_progress", COVERED: "covered", DEFERRED: "deferred",
               REVISIT: "revisit"},
}
VERDICTS: Final[Mapping[Audience, Mapping[str, str]]] = {
    "operator": {"not_reached": "not reached", "finding": "finding", "clean": "clean",
                 "exhausted_budget": "budget exhausted", "exhausted_transient": "transient errors exhausted",
                 ENUMERATED: "enumerated, not tested"},
    "client": {"not_reached": "not reached", "finding": "finding", "clean": "clean",
               "exhausted_budget": "exhausted budget", "exhausted_transient": "exhausted transient",
               ENUMERATED: "enumerated"},
}

Row = Mapping[str, Any]


# ---------------------------------------------------------------- reading a row

def state(row: Row) -> str:
    return row.get("state", UNTOUCHED)


def decomposed(row: Row) -> bool:
    return bool(row.get(DECOMPOSED))


def policy_blocked(row: Row) -> bool:
    return bool(row.get(POLICY_BLOCKED))


def prioritised(row: Row) -> bool:
    return bool(row.get(PRIORITISED))


def done(row: Row) -> bool:
    """Covered or deferred: no work of it is allocated."""
    return state(row) in DONE


def shut(row: Row) -> str:
    """Why the operator's word on open work does not apply to `row`, and what makes it apply; '' while it is open."""
    return f"is {'set aside' if state(row) == DEFERRED else 'covered'}: reopen it first" if done(row) else ""


def all_done(st: Mapping[str, Any]) -> bool:
    return all(map(done, st["coverage"]))


def ended(row: Row) -> bool:
    """Closed with a verdict: what the row's sessions left running in the pod, such as listeners, is ended. A row set
    aside without one keeps it."""
    return done(row) and row.get("verdict", "not_reached") != "not_reached"


def row_held(st: Mapping[str, Any], row: Row) -> dict | None:
    """The pending gate that holds `row`: while it is pending no stage or scout of the row starts. A finished row can be
    held too, by the gate of its settling stage."""
    from .gates import hold_of  # models imports this module, and gates models

    return hold_of(st, row["scope_item"]) if "scope_item" in row else None


def takes_work(st: Mapping[str, Any], row: Row) -> bool:
    """Whether `row` is open and not held: allocation may start a stage of it."""
    return not done(row) and row_held(st, row) is None


def set_aside(row: Row) -> bool:
    """Done by the operator's decision, or deferred with no verdict, as a repository with surfaces or a split range is.
    A met dead end reopens no such row."""
    return done(row) and (bool(row.get(BY_OPERATOR)) or row.get("verdict", "not_reached") == "not_reached")


def review_owed(row: Row) -> bool:
    """A review of the row's drafts waits for a reviewer to take it."""
    return row.get("review") == "owed"


def review_outstanding(row: Row) -> bool:
    """A review is owed or under way. It holds neither the row's stages nor its close."""
    return row.get("review") in ("owed", "in_review")


# ---------------------------------------------------------------- what the ledger admits

def decompose_refusal(row: Row) -> str:
    """Why `coverage.decompose` may not split the row now ('' when it may)."""
    return "is being worked — decompose it before its handler stage" if state(row) == IN_PROGRESS else ""


def invariant_breach(row: Row) -> str:
    """What is wrong with the row's state, verdict and grants together, '' when nothing is. The store refuses a write
    that leaves a row so."""
    s, vd = state(row), row.get("verdict", "not_reached")
    if s == COVERED and vd == "not_reached":
        return "covered with verdict not_reached — set a real outcome"
    if s in _OPEN and vd not in (None, "not_reached"):
        return f"{s} with verdict {vd} — stays not_reached until close"
    if s == REVISIT and not any(not g.get("consumed") for g in row.get("revisits", [])):
        return "state=revisit with no live revisit grant"
    return ""


# ---------------------------------------------------------------- the fold's moves

def open_revisit(row: dict, grant: dict) -> str:
    """Reopens a done row for another pass under `grant`, its outcome pending again. Returns the prior verdict."""
    row.setdefault("revisits", []).append(grant)
    prior = row.get("verdict", "not_reached")
    row["state"], row["verdict"] = REVISIT, "not_reached"
    row.pop(BY_INVENTORY, None)
    return prior


# ---------------------------------------------------------------- the coverage.set events of the operator's moves

def defer_event(si: str, note: str) -> dict[str, Any]:
    return {"kind": "coverage.set", "scope_item": si, "state": DEFERRED, "note": note}


def by_operator(ev: dict[str, Any]) -> dict[str, Any]:
    """`ev` as the operator's decision on the row's closed state, for a decision applied on his word. Admission keeps
    the mark only on an event that leaves the row done, and stamps the operator's own events itself."""
    return {**ev, BY_OPERATOR: True}


def keep_closed_event(si: str) -> dict[str, Any]:
    """Sets a closed row aside as it closed: its state, its verdict and its note stay."""
    return by_operator({"kind": "coverage.set", "scope_item": si})


def prioritise_event(si: str, on: bool) -> dict[str, Any]:
    """The operator's priority on the row, or its withdrawal. It carries no note, so the row's own stays."""
    return {"kind": "coverage.set", "scope_item": si, PRIORITISED: on}


def reopen_event(si: str, note: str, *, facets: bool) -> dict[str, Any]:
    """Reopens a done row, its verdict and its review cleared. Admission keeps a review that is outstanding. With
    `facets` its exhausted facets reopen too, their attempt counts kept."""
    ev: dict[str, Any] = {"kind": "coverage.set", "scope_item": si, "state": UNTOUCHED,
                          "verdict": "not_reached", "review": "none", "note": note}
    if facets:
        ev["reopen_facets"] = True
    return ev


# ---------------------------------------------------------------- the coordinator's close of a row on its inventory

def enumerated_event(si: str, note: str, *, covered: bool = True) -> dict[str, Any]:
    """Closes container row `si` once its hosts are recorded. The ledger refuses it covered while a facet is open or waiting or a
    handed lead owes an answer, so such a row closes deferred."""
    return {"kind": "coverage.close", "scope_item": si, "state": COVERED if covered else DEFERRED,
            "verdict": ENUMERATED, "note": note}
