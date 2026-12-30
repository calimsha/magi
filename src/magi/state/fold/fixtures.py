"""The fixture fold: a handler registers an object before it creates it, and from then on the object is owed
as cleanup (`state/fixtures.py`).

The store numbers a fixture `fx-N` at admission and records the id on the event, so a replay never allocates
one. The cleanup item keeps the finding whose primitive built the fixture (`capability`), the record of that
use."""
from __future__ import annotations

from .. import capability as CP
from .. import fixtures as FX
from .. import models as M
from .. import tracks as TR
from ..gates import HISTORY
from ..refusal import Refused
from .gates import add_cleanup, stands_on
from .registry import Projected, admit_projected, fold, handler_row, key, worker_kind

worker_kind("fixture.add", target="scope_item")


@admit_projected("fixture.add", HISTORY)
def _fixture_admit(st, mp, ev: M.FixtureAdd, projected: Projected) -> M.FixtureAdd:
    """The row is the recording handler's own, whatever row the event names. A fixture built with a finding's
    primitive is refused until the gate history, as the write holds it, has its capability approved."""
    si = handler_row(ev) or ev.scope_item
    if not si or TR.coverage_row(st, si) is None:
        raise Refused(f"a fixture is registered on a coverage row, and {si!r} is none")
    if ev.capability is not None and (why := CP.use_refusal(
            st, ev.capability, CP.decision(projected(HISTORY), ev.capability))) is not None:
        raise Refused(why)
    return ev.model_copy(update={"id": FX.next_id(st), "scope_item": si, "created_by": ev.actor,
                                 "host": stands_on(st, mp, ev.host)})


@fold("fixture.add", cleanup=key("id"))
def _fixture_add(st, mp, ev: M.FixtureAdd, ts: str) -> str:
    fid = ev.id or FX.next_id(st)
    add_cleanup(st, fid, FX.cleanup_of(ev, fid))
    if ev.capability:
        st["cleanup"][-1]["capability"] = ev.capability
    if ev.type:
        st["cleanup"][-1]["type"] = ev.type
    if ev.name and ev.address:
        st["cleanup"][-1]["names"] = [{"name": ev.name, "address": ev.address}]
    built = f", built with the primitive of {ev.capability}" if ev.capability else ""
    return f"fixture {fid} registered on {ev.scope_item}, owed as cleanup{built}: {ev.what!r} @ {ev.where} -> {ev.removal}"
