"""Helper booking folds: `helper.spawn` opens a booking in the `helpers` section, and `helper.return`, the
coordinator's record, marks it returned (`state/helpers.py` reads them).

A booking is a claim of who books it, a handler for its own row or the coordinator. Its admission holds the
rules: a handler's caps, one running screen helper per surface host across all rows, and an id the store
gives, never twice. The row keeps the first `HELPER_KEPT_MAX` characters of the task and of the summary, and
no constraints; the events keep them whole."""
from __future__ import annotations

from .. import helpers as HS
from .. import models as M
from ..refusal import Refused
from ..surfaces import surface_host
from .registry import Worker, admit, fold, key, worker_kind

AT_ONCE = 2        # helpers one row holds at once, the coordinator's own apart
A_SESSION = 12     # helpers one handler session books in all


def _spawn_worker(st, mp, ev: M.HelperSpawn, w: Worker) -> None:
    """A handler books for its own row alone, never for its track's host row, and within its caps."""
    if ev.scope_item != w.target:
        raise Refused(f"a helper works its handler's own row, {w.target}, not {ev.scope_item}")
    if sum(b["by"] != HS.COORDINATOR for b in HS.running(st, w.target)) >= AT_ONCE:
        raise Refused(f"helper cap reached ({AT_ONCE} at once)")
    if HS.charged(st, HS.booker(ev.actor)) >= A_SESSION:
        raise Refused(f"helper budget exhausted ({A_SESSION} per handler session)")


worker_kind("helper.spawn", target="scope_item", check=_spawn_worker)


@admit("helper.spawn")
def _spawn_admit(st, mp, ev: M.HelperSpawn) -> M.HelperSpawn:
    try:
        surface = surface_host(ev.role, ev.asked.surface or "")
    except ValueError as e:
        raise Refused(str(e)) from None
    if surface and (holder := HS.holder(st, surface)):
        raise Refused(f"screen surface {surface} is held by {holder} (a screen helper of {holder.split('|')[0]}); "
                      "wait for it (helper_wait) or work without the screen")
    return ev.model_copy(update={"id": HS.next_id(st, ev.scope_item, ev.role),
                                 "asked": ev.asked.model_copy(update={"surface": surface or None})})


@fold("helper.spawn", helpers=key("id"))
def _spawn(st, mp, ev: M.HelperSpawn, ts: str) -> str:
    by = HS.booker(ev.actor)
    st.setdefault(HS.HELPERS, []).append({
        "id": ev.id, "role": ev.role, "scope_item": ev.scope_item, "by": by,
        "asked": {**ev.asked.model_dump(exclude_none=True, exclude={"constraints"}),
                  "task": ev.asked.task[:M.HELPER_KEPT_MAX]},
        "status": HS.RUNNING, "after_seq": st["last_seq"], "ts": ts})
    return f"helper {ev.id} booked by {by}"


@admit("helper.return")
def _return_admit(st, mp, ev: M.HelperReturn) -> None:
    b = HS.booking(st, ev.id)
    if b is None or b["status"] != HS.RUNNING or b["scope_item"] != ev.scope_item:
        raise Refused(f"helper.return: no running booking {ev.id} of {ev.scope_item}")
    if stray := HS.stray(b, ev.researched):
        raise Refused(f"helper.return: booking {ev.id} holds no facet labelled {', '.join(stray)}")


@fold("helper.return", helpers=key("id"))
def _return(st, mp, ev: M.HelperReturn, ts: str) -> str:
    b = HS.booking(st, ev.id)
    assert b is not None                         # admitted: the booking runs
    b.update({"status": HS.RETURNED, "ending": ev.ending, "ended_ts": ts,
              "recorded": ev.recorded.model_dump(exclude_none=True)})
    for k, v in (("cause", ev.cause), ("summary", ev.summary[:M.HELPER_KEPT_MAX]), ("blocked_on", ev.blocked_on),
                 ("researched", list(ev.researched)), ("sessions", list(ev.sessions))):
        if v:
            b[k] = v
    return f"helper {ev.id} returned: {ev.ending}"
