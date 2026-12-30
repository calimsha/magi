"""A finding's capability: whether rows may build fixtures with what an accepted finding proves. Creating an
object on a target with a finding's primitive is a use of its capability, and the worker declares it where it
registers the object (`fixture.add`'s `capability`). `docs/architecture/worker-tools.md` tells the path
(Fixtures and removals).

The decision is one per finding, whichever rows ask: the first decision of its `capability` gate, which the
gate history keeps. APPROVED lets every row register what it builds with the primitive, DENIED refuses every
row, and no gate asks again."""
from __future__ import annotations

from collections.abc import Mapping
from typing import TYPE_CHECKING, Any, Final

from . import fixtures as FX
from . import gate_ask as GA
from . import gates as GT
from . import models as M
from .findings import PATH_FACT, accepted
from .frozen import freeze
from .rows import find

if TYPE_CHECKING:
    from .store import EventStore

GATE_KIND: Final[M.GateKind] = GT.CAPABILITY      # the gate kind that asks for a finding's capability
# the fact of that gate: the id of the finding it asks about, as every gate names the finding its step serves (so a
# gate policy that reads a high or critical finding of the gate's row reads it here too: `findings.path_refusal`)
FACT: Final = PATH_FACT
APPROVED: Final = "approved"
DENIED: Final = "denied"
_TITLE_MAX = 120                                  # characters of the finding's title a capability gate's step quotes


def finding(st: Mapping[str, Any], fid: object) -> dict | None:
    """The finding with id `fid`; None for anything else, an instance's id included."""
    return find(st.get("findings", []), "id", fid) if isinstance(fid, str) else None


def decision(history: GT.History, fid: object) -> str | None:
    """The decision on the capability of finding `fid` the gate history holds (`gates.History.capability`): APPROVED or
    DENIED, None while nobody decided."""
    return history.capability(fid) if isinstance(fid, str) else None


def with_decisions(store: EventStore, st: dict) -> dict:
    """Snapshot `st` with each finding whose capability is decided as a copy that carries the decision. The
    caller holds a pin (`EventStore.pinned`), so that the gate history is read at the snapshot's head."""
    decided = store.projected(GT.HISTORY).capabilities()
    if not decided:
        return st
    return {**st, "findings": freeze([{**f, "capability": decided[f["id"]]} if f.get("id") in decided else f
                                      for f in st["findings"]])}


def standing(f: Mapping[str, Any]) -> str | None:
    """The decision finding row `f` carries on its capability as a view is given it (`with_decisions`): APPROVED or
    DENIED, None while nobody decided."""
    return f.get("capability")


def naming_refusal(st: Mapping[str, Any], fid: object) -> str | None:
    """Why `fid` names no finding whose primitive a fixture can be built with: it is no finding's own id, or its
    finding is not accepted. None when it names an accepted finding."""
    f = finding(st, fid)
    if f is None:
        return (f"{fid!r} names no finding: capability is the id (F-n) of an accepted finding, its own and never an "
                "instance's")
    if not accepted(f):
        return (f"{fid} is {f.get('review')}, not accepted: a fixture is built with a finding's primitive only once "
                "the review accepted the finding")
    return None


def named(st: Mapping[str, Any], fid: object) -> dict | None:
    """The accepted finding `fid` names by its own id, the only one a fixture or a `capability` gate names; else None
    (`naming_refusal` says why)."""
    f = finding(st, fid)
    return f if f is not None and accepted(f) else None


def use_refusal(st: Mapping[str, Any], fid: object, decided: str | None) -> str | None:
    """Why a fixture built with the primitive of finding `fid` is not registered now; None once its capability
    is approved. `decided`: the decision on it (`decision`)."""
    f = named(st, fid)
    if f is None:
        return naming_refusal(st, fid)
    if decided == APPROVED:
        return None
    if decided == DENIED:
        return (f"the capability of {fid} is denied: no row builds a fixture with its primitive and no gate asks "
                "again — say in your hand-back what that leaves untested")
    return (f"the capability of {fid} is not approved: building a fixture with a finding's primitive waits for one "
            "decision per finding")


def gate(si: str, f: Mapping[str, Any]) -> dict[str, Any]:
    """The gate.open that asks for the capability of finding `f`, opened on row `si`."""
    title = " ".join(str(f.get("title") or "").split())[:_TITLE_MAX]
    step = (f"use the primitive of {f['id']} ({f.get('severity')}, on {f.get('scope_item') or '-'}: {title}) to build "
            "fixtures — approve: every row may register the objects it creates with it, each one logged with its row; "
            "deny: no row uses it")
    return GA.gate(GATE_KIND, si, step, **{FACT: f["id"]})


def gate_finding(g: Mapping[str, Any]) -> str | None:
    """The id of the finding gate `g` asks the capability of (its `finding` fact); None for any other gate."""
    named = (g.get("facts") or {}).get(FACT)
    return named if g.get("kind") == GATE_KIND and isinstance(named, str) else None


def open_gate(st: Mapping[str, Any], fid: str) -> dict | None:
    """The open gate, pending or decided, on any row, that asks for the capability of finding `fid`; None when none
    is open."""
    return next((g for g in GT.of(st, kind=GATE_KIND) if gate_finding(g) == fid), None)


def gate_refusal(st: Mapping[str, Any], fid: object, decided: str | None) -> str | None:
    """Why a worker's `capability` gate that names `fid` is not taken; None for an accepted finding nobody
    asked about yet. `decided`: the decision on its capability (`decision`)."""
    f = named(st, fid)
    if f is None:
        return naming_refusal(st, fid)
    if decided is not None:
        return f"the capability of {fid} is {decided}: one decision per finding, and no gate asks again"
    if (g := open_gate(st, f["id"])) is not None:
        return (f"a capability gate is open for {fid} on {g['handler']}: one gate per finding, and its decision covers "
                "every row")
    return None


def uses(st: Mapping[str, Any], fid: str) -> list[dict]:
    """The uses of the capability of finding `fid`, in ledger order: the fixtures registered as built with its
    primitive, each on the row that registered it (`scope_item`, `created_by`), removed or not."""
    return [x for x in st.get("cleanup", []) if FX.is_fixture(x) and x.get("capability") == fid]
