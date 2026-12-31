"""What the ledger records of the coverage rows: how a row is made, set, reviewed, closed and reopened, the
child rows of a host or a repository, and the row of a lead the operator picks for a scout
(docs/architecture/tracks.md).

- While the run is `recon` no event makes a host a target; a picked lead opens a row for its scout alone.
- Only the operator closes a row covered while a facet or a lead of it still owes an answer, and the receipt
  of his close names what is left open.
- A verdict that open facets kept from being carried waits in `held_verdict` and is carried once they are
  settled.
- A close or a verdict review that names a hand-back is recorded only while that hand-back is the row's last
  to carry a coverage verdict."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass

from .. import facets as FC
from .. import gates as GT
from .. import holds as HD
from .. import inventory as IV
from .. import landing as LD
from .. import lifecycle as LC
from .. import models as M
from .. import picks as PK
from .. import staged as SG
from .. import tracks as TR
from ..findings import accepted, linked
from ..refusal import Refused, StaleHandBack
from ..rows import find, find_or_add, own_host
from . import stages as STG
from .handlers import SESSIONS, drop_waits
from .registry import Projected, admit, admit_projected, fold, follows, key, normalise, observes, planner_kind
from .rows import _cov_create, _need, row_hosts


@admit("engagement.init")
def _init_admit(st, mp, ev: M.EngagementInit) -> None:
    if st["engagement"].get("slug"):
        raise Refused("engagement already initialised — refusing to re-init")


@fold("engagement.init")
def _init(st, mp, ev: M.EngagementInit, ts: str) -> str:
    st["engagement"].update(slug=ev.slug, container=ev.container, work=ev.work, owner=ev.owner, mode=ev.mode,
                            dir=ev.dir or "")
    return f"init {ev.slug} {ev.work}/{ev.owner}/{ev.mode}"


@admit("coverage.seed")
def _seed_admit(st, mp, ev: M.CoverageSeed) -> None:
    """While the run is `recon` an item that would make a host's row is refused; the row of a range or a
    repository is no target and is made."""
    for it in ev.items:
        if ((why := HD.no_target(st, it)) is not None and own_host(st, it) is not None
                and find(st["coverage"], "scope_item", it) is None):
            raise Refused(why)


@fold("coverage.seed", coverage=lambda st, mp, ev: ev.items)
def _seed(st, mp, ev: M.CoverageSeed, ts: str) -> str:
    new = 0
    for it in ev.items:
        before = len(st["coverage"])
        find_or_add(st["coverage"], "scope_item", it, _cov_create())
        new += len(st["coverage"]) - before
    return f"coverage +{new} ({len(st['coverage'])} rows)"


def _grant(r: dict, ev: M.CoverageSet) -> list[str]:
    """Row `r` takes the attempts an approved attempt-ceiling gate adds: a grant like a revisit's, consumed
    when the row closes, whose reason is who approved the gate."""
    if ev.grant_attempts is None:
        return []
    by = ev.grant_by or "operator"
    n = 1 + sum(1 for g in r.get("revisits", []) if g.get("reason") == by)
    r.setdefault("revisits", []).append({"cred": f"{by}#{n}", "reason": by, "budget": ev.grant_attempts,
                                         "consumed": False})
    return [f"+{ev.grant_attempts} attempts ({by}#{n})"]


def _set_fields(r: dict, ev: M.CoverageSet) -> list[str]:
    changed = []
    for k in ("state", "verdict", "review", "note"):
        v = getattr(ev, k)
        if v is not None:
            r[k] = v
            changed.append(f"{k}={v!r}" if k == "note" else f"{k}={v}")
    return changed


def _set_marks(r: dict, ev: M.CoverageSet) -> list[str]:
    """Runs after `_set_fields`, since it reads the row's new state: a closed state is the operator's decision
    only while the row stays done, and an event that opens the row clears that mark."""
    changed = []
    if ev.policy_blocked is not None:
        r[LC.POLICY_BLOCKED] = ev.policy_blocked
        changed.append(f"policy_blocked={ev.policy_blocked}")
    if ev.prioritised is not None:
        if ev.prioritised:
            r[LC.PRIORITISED] = True
        else:
            r.pop(LC.PRIORITISED, None)
        changed.append("prioritised" if ev.prioritised else "priority cleared")
    if ev.by_operator and LC.done(r):
        r[LC.BY_OPERATOR] = True
        changed.append("kept closed by the operator")
    elif ev.state is not None and ev.state not in LC.DONE:
        r.pop(LC.BY_OPERATOR, None)
    if ev.state is not None:
        r.pop(LC.BY_INVENTORY, None)
    if ev.by_inventory:
        r[LC.BY_INVENTORY] = True
    return changed


# the counts of the row's memory (`models.TargetMemoryKept`) that a reopening starts again
_COUNTS = ("errors", "harness_streak", "stall_stages", "stall_objectives", "fresh_no_progress")


def _reopening(st, mp, ev: M.CoverageSet) -> tuple[str, ...]:
    """The row whose counts the event starts again: the one it names, when it opens a done row."""
    r = find(st["coverage"], "scope_item", ev.scope_item)
    return (ev.scope_item,) if r is not None and LC.done(r) and ev.state not in (None, *LC.DONE) else ()


def _restart(st: dict, si: str) -> None:
    rows = st.get("target_memory") or []
    if (kept := find(rows, "scope_item", si)) is None:
        return
    left = {k: v for k, v in kept.items() if k not in _COUNTS}
    if len(left) > 1:
        rows[rows.index(kept)] = left
    else:
        rows.remove(kept)


def _reopen(st: dict, r: dict, ev: M.CoverageSet) -> list[str]:
    """An exhaustion recorded before this position (`tries_after`) closes no subject of the row any more; the
    attempt counts are kept. The words name only the subjects that are open again: a dormant one is not."""
    if not ev.reopen_facets:
        return []
    was = [s for _, s in FC.tried(st, ev.scope_item)]
    r["tries_after"] = st["last_seq"]
    named = [f["name"] for (f, now), s in zip(FC.tried(st, ev.scope_item), was, strict=True)
             if s == FC.CLOSED and now == FC.OPEN]
    return ["facets reopened: " + ", ".join(named)] if named else []


def _claim_refusal(st: dict, r: dict, si: str) -> str:
    """Why the operator cannot set row `r` aside as it closed (`lifecycle.keep_closed_event`), '' when he can.
    A container is refused because its children are what gets reopened."""
    if TR.is_container(st, si):
        return "worked by its audit surfaces: set aside the one that should stay closed"
    if LC.done(r):
        return "already set aside" if LC.set_aside(r) else ""
    return f"open again ({LC.state(r)})"


@admit("coverage.set")
def _set_admit(st, mp, ev: M.CoverageSet) -> M.CoverageSet:
    """`by_operator` is kept only on an event that leaves the row done, and stamped on the operator's own that
    sets such a state. An event that carries it and sets no state only sets the closed row aside."""
    r = find(st["coverage"], "scope_item", ev.scope_item) or {}
    if not r and (why := HD.no_target(st, ev.scope_item)) is not None:
        raise Refused(why)
    if ev.origin is not None and r:
        raise Refused(f"{ev.scope_item} is a row already — a row's origin is recorded as the row is made")
    own = ev.actor == "operator" and ev.state is not None
    if ev.by_operator and ev.state is None and (why := _claim_refusal(st, r, ev.scope_item)):
        raise Refused(f"{ev.scope_item} is {why} — nothing was set aside")
    by = (ev.by_operator or own) and (ev.state or LC.state(r)) in LC.DONE
    # reopening a row never drops a review that is owed or under way
    review = None if ev.review == "none" and LC.review_outstanding(r) else ev.review
    return ev.model_copy(update={"by_operator": by or None, "review": review})


@fold("coverage.set", coverage=key("scope_item"), handlers=key("scope_item"), target_memory=_reopening)
def _cov_set(st, mp, ev: M.CoverageSet, ts: str) -> str:
    """The row is made when absent, and takes an origin only then. Any state but `deferred` drops what the
    row's last hand-back waited for."""
    rows = len(st["coverage"])
    if _reopening(st, mp, ev):
        _restart(st, ev.scope_item)
    r = find_or_add(st["coverage"], "scope_item", ev.scope_item, _cov_create())
    changed = [*_grant(r, ev), *_set_fields(r, ev), *_set_marks(r, ev)]
    if ev.state not in (None, LC.DEFERRED):
        drop_waits(st, ev.scope_item)
    if ev.origin is not None and len(st["coverage"]) > rows:
        r["origin"] = ev.origin
        changed.append(f"origin={ev.origin}")
    if ev.consolidated is not None:
        r["consolidated"] = list(ev.consolidated)
        changed.append(f"consolidated={len(ev.consolidated)}")
    changed += _reopen(st, r, ev)
    if ev.note is not None:
        r["note_ts"] = ts
    if ev.state in LC.DONE:
        r["done_after"] = st["last_seq"]
    return f"coverage {ev.scope_item}: " + (" ".join(changed) or "no change")


@admit("coverage.revisit")
def _revisit_admit(st, mp, ev: M.CoverageRevisit) -> None:
    """One key reopens a row once."""
    r = _need(st, "coverage", "scope_item", ev.scope_item)
    if not LC.done(r):
        raise Refused(f"{ev.scope_item} is not closed: a revisit reopens a closed row")
    if TR.is_container(st, ev.scope_item):
        raise Refused(f"{ev.scope_item} is worked by its audit surfaces — they are reopened instead")
    if any(g["cred"] == ev.key for g in r.get("revisits", [])):
        raise Refused(f"{ev.scope_item} holds a grant of {ev.key} already")


@fold("coverage.revisit", coverage=key("scope_item"))
def _revisit(st, mp, ev: M.CoverageRevisit, ts: str) -> str:
    """The row reopens under a grant of `revisit_attempt_budget` attempts and keeps its `by_operator` mark."""
    r = find(st["coverage"], "scope_item", ev.scope_item)
    if r is None:
        return f"revisit {ev.scope_item}: no such target"
    budget = st["control"]["revisit_attempt_budget"]
    prior = LC.open_revisit(r, {"cred": ev.key, "reason": ev.reason, "budget": budget, "consumed": False})
    r["note"], r["note_ts"] = f"reopened by {ev.key} ({ev.reason}); prior verdict={prior}", ts
    return f"revisit {ev.scope_item}: reopened by {ev.key} ({ev.reason}) +{budget} attempts (prior verdict={prior})"


_ROW_KEY = "row:"


def row_key(si: str) -> str:
    """The name a review assignment gives row `si`'s coverage verdict: `row:<si>`, beside the files it names
    by path."""
    return _ROW_KEY + si


def is_row_key(key: str) -> bool:
    return key.startswith(_ROW_KEY)


@admit("coverage.review")
def _review_admit(st, mp, ev: M.CoverageReview) -> None:
    r = _need(st, "coverage", "scope_item", ev.scope_item)
    if not r.get("carried_verdict"):
        raise Refused(f"{ev.scope_item} carries no coverage verdict to review")


@admit_projected("coverage.review", SESSIONS)
def _review_current(st, mp, ev: M.CoverageReview, projected: Projected) -> None:
    """A review that names the hand-back it judged is recorded only while that is the row's last to carry a
    coverage verdict: a later verdict owes its own review, and a reject of the older would withdraw it."""
    if ev.returned is not None and (last := projected(SESSIONS).last_carrying(ev.scope_item)) != ev.returned:
        raise StaleHandBack(f"verdict review of {ev.scope_item}: the hand-back it judged ({ev.returned}) is no longer "
                            f"the row's last to carry a coverage verdict ({last or 'none'})")


@fold("coverage.review", coverage=key("scope_item"))
def _review(st, mp, ev: M.CoverageReview, ts: str) -> str:
    """An accept leaves the carried verdict for the row's close; a reject clears it."""
    r = find(st["coverage"], "scope_item", ev.scope_item)
    if r is None:
        return f"verdict review {ev.scope_item}: no such target"
    carried = r.get("carried_verdict")
    if ev.verdict == "reject":
        r.pop("carried_verdict", None)
        r["note"] = f"the reviewer rejected the {carried} verdict" + (f": {ev.note}" if ev.note else "")
        r["note_ts"] = ts
    return f"verdict review {ev.scope_item}: {ev.verdict} {carried}"


def close_verdict(st: dict, r: dict, verdict: str | None) -> str | None:
    """The verdict row `r` closes with: the explicit `verdict`, else `finding` when an accepted finding is
    linked to the row, else the one it carried."""
    if verdict:
        return verdict
    if any(accepted(f) and linked(f, r["scope_item"]) for f in st["findings"]):
        return "finding"
    return r.get("carried_verdict")


observes("coverage.carry", hosts=row_hosts)
observes("coverage.close", hosts=row_hosts)


def carry_refusal(st: dict, mp: Mapping | None, si: str, verdict: str) -> str | None:
    """Why row `si` cannot carry `verdict` now, None when it can. Only the verdict its facets held back
    (`held_verdict`) is carried, once they are settled and nothing of the row runs or is queued."""
    r = _need(st, "coverage", "scope_item", si)
    if not LC.takes_work(st, r):
        return f"{si} is {LC.state(r)}{' and held' if LC.row_held(st, r) else ''}: it carries no verdict"
    if r.get("held_verdict") != verdict:
        return (f"{si}'s last hand-back holds no {verdict} verdict its facets kept from being carried"
                + (f" (it holds {r['held_verdict']})" if r.get("held_verdict") else ""))
    kept = FC.keeps(st, si, mp)
    if words := kept.words:
        return f"{si} holds {words} open or waiting: its verdict is not carried"
    return _works(st, si) or (f"every facet of {si} is ruled out: no verdict is carried on rulings alone"
                              if kept.alone else None)


def _works(st: dict, si: str) -> str | None:
    """Why row `si` takes no verdict while a session of it runs or a stage of it is queued; None otherwise."""
    if any(h["scope_item"] == si and h.get("status") == "active" for h in st["handlers"]):
        return f"a session of {si} is in course: its hand-back states the row's verdict"
    return f"a stage of {si} is queued: it runs before the row takes a verdict" if SG.entry(st, si) else None


@admit("coverage.carry")
def _carry_admit(st, mp, ev: M.CoverageCarry) -> None:
    if why := carry_refusal(st, mp, ev.scope_item, ev.verdict):
        raise Refused(why)


@fold("coverage.carry", coverage=key("scope_item"))
def _carry(st, mp, ev: M.CoverageCarry, ts: str) -> str:
    """The row carries the verdict as if its last hand-back had carried it itself."""
    r = find(st["coverage"], "scope_item", ev.scope_item)
    if r is None:
        return f"carry {ev.scope_item}: no such target"
    r["carried_verdict"] = ev.verdict
    r.pop("held_verdict", None)
    return f"carry {ev.scope_item}: the {ev.verdict} verdict its last hand-back stated is carried, its facets settled"


@dataclass(frozen=True)
class CloseHold:
    """What keeps a row from closing covered: the words for what is left open or waiting (`left`, '' for
    nothing), and whether nothing but rulings settled its facets (`alone`)."""
    left: str
    alone: bool


def close_hold(st: dict, mp: Mapping | None, si: str) -> CloseHold:
    """What keeps any actor but the operator from closing row `si` covered. `alone` counts only on a row that
    holds the steps about its host (`tracks.works_host`), so never on a lead's row."""
    r = _need(st, "coverage", "scope_item", si)
    kept = FC.keeps(st, si, mp)
    return CloseHold(kept.words, kept.alone and TR.works_host(r))


@admit("coverage.close")
def _close_admit(st, mp, ev: M.CoverageClose) -> M.CoverageClose:
    """The verdict is derived here and recorded, never in the fold. The operator may close a row covered over
    what `close_hold` names, but not while it works, nor with a verdict its accepted findings contradict."""
    r = _need(st, "coverage", "scope_item", ev.scope_item)
    operator = ev.actor == "operator"
    hold = (close_hold(st, mp, ev.scope_item) if ev.state == LC.COVERED and not operator
            else CloseHold("", alone=False))
    if hold.left:
        raise Refused(f"{ev.scope_item} holds {hold.left} open or waiting, neither closed by what closes it nor ruled "
                      "out: it does not close covered")
    if operator and (why := _works(st, ev.scope_item)):
        raise Refused(why)
    if operator and ev.verdict and (ev.verdict == "finding") != (close_verdict(st, r, None) == "finding"):
        raise Refused(f"{ev.scope_item}: " + ("no accepted finding is linked to it — state clean, exhausted_budget or "
                      "exhausted_transient" if ev.verdict == "finding" else "an accepted finding is linked to it"))
    verdict = close_verdict(st, r, ev.verdict)
    if hold.alone:
        raise Refused(f"every facet of {ev.scope_item} that counts is ruled out: no verdict is carried on rulings "
                      "alone, and the row is the operator's to close (/close)")
    if not verdict:
        raise Refused(f"{ev.scope_item} has no accepted finding and no carried verdict — "
                      "pass verdict clean|exhausted_budget|exhausted_transient")
    return ev.model_copy(update={"verdict": verdict, "by_operator": True if operator else None,
                                 "carried": None if operator else ev.carried if ev.verdict else r.get("carried_verdict")})


@admit_projected("coverage.close", SESSIONS)
def _close_cleared(st, mp, ev: M.CoverageClose, projected: Projected) -> None:
    """A close that names the hand-back it was cleared with (`returned`, 0 for none) is recorded only while
    that is the row's last to carry a coverage verdict: one that came since may owe a verdict review."""
    if ev.returned is not None and (last := projected(SESSIONS).last_carrying(ev.scope_item)) != ev.returned:
        raise StaleHandBack(f"close of {ev.scope_item}: the row's last hand-back to carry a coverage verdict is now "
                            f"{last or 'none'}, and its close was cleared with {ev.returned or 'none'} — the row stays open")


@fold("coverage.close", coverage=key("scope_item"), handlers=key("scope_item"), stages=key("scope_item"))
def _close(st, mp, ev: M.CoverageClose, ts: str) -> str:
    r = find(st["coverage"], "scope_item", ev.scope_item)
    if r is None:
        return f"close {ev.scope_item}: no such target"
    left = FC.blocking_words(st, ev.scope_item, mp) if ev.by_operator else ""
    r.pop("carried_verdict", None)
    r.pop("held_verdict", None)
    r.pop(LC.PRIORITISED, None)
    r.pop("unplanned", None)
    r.pop(LC.BY_INVENTORY, None)
    r["state"], r["done_after"] = ev.state, st["last_seq"]
    if ev.by_operator:
        r[LC.BY_OPERATOR] = True
    if ev.verdict:
        r["verdict"] = ev.verdict
    for g in r.get("revisits", []):
        g["consumed"] = True
    if ev.note:
        r["note"] = ev.note
        r["note_ts"] = ts
    for h in st["handlers"]:
        if h["scope_item"] == ev.scope_item and h["status"] == "active":
            h["status"] = "idle"
    return (f"close {ev.scope_item}: {ev.state}/{ev.verdict}" + (f"; left open or waiting: {left}" if left else "")
            + STG.closed(st, ev.scope_item))


def child_refusal(st: dict, si: str, *, coordinator: bool = True) -> str | None:
    """Why row `si` takes no child row now, None when it does. The `coordinator` alone is also refused on a
    row the operator holds or set aside; a host whose own stage alone is held still takes its leads' rows."""
    r = _need(st, "coverage", "scope_item", si)
    if TR.is_track(r):
        return f"{si} is a track — tracks belong to a host row"
    if LC.decomposed(r):
        return f"{si} is decomposed into host rows — tracks belong to each host row"
    if TR.kind_of(st, si).container and TR.session_runs(st, si):
        return f"{si} has a live handler — tracks are added before or after its stages, not during one"
    if (find(st.get("target_memory") or [], "scope_item", si) or {}).get("rescout"):
        return f"{si} waits for its scout: it takes no track before that scout ends"
    if coordinator and (why := operator_held(st, si, leads=TR.kind_of(st, si).leads_home)):
        return f"{si} is {why}: the coordinator adds no track to it — /reopen is the operator's"
    return None


@admit("coverage.tracks")
def _tracks_admit(st, mp, ev: M.CoverageTracks) -> None:
    """Only the coordinator adds child rows to a host; the operator and the planner add them to a
    repository."""
    r = _need(st, "coverage", "scope_item", ev.scope_item)
    if ev.actor != "coordinator" and (why := TR.name_refusal(st, r)):
        raise Refused(f"{ev.scope_item}: {why}")
    # read inside the write: a /hold or /defer recorded since the coordinator read the row still counts
    if why := child_refusal(st, ev.scope_item, coordinator=ev.actor == "coordinator"):
        raise Refused(why)
    if bad := [s for s in [*ev.tracks, *ev.added, *ev.dropped] if not TR.takes(st, ev.scope_item, s)]:
        raise Refused(f"unknown track(s) {', '.join(dict.fromkeys(bad))} for {ev.scope_item} "
                      f"({TR.kind_of(st, ev.scope_item).takes})")
    if stray := [s for s in ev.facets if s not in ev.tracks]:
        raise Refused(f"facets are seeded on tracks the record lists, not on {', '.join(stray)}")
    have = {t["track"] for t in TR.track_rows(st, ev.scope_item)}
    if stray := [s for s in ev.refs if s not in ev.tracks]:
        raise Refused(f"references are given to tracks the record lists, not to {', '.join(stray)}")
    new = [s for s in dict.fromkeys(ev.tracks) if s not in have]
    if (room := TR.room(st, ev.scope_item)) is not None and len(new) > room:
        raise Refused(f"{ev.scope_item} takes {room} more audit surface(s) (a repository holds "
                      f"{TR.SURFACES_MAX}), not {len(new)}")


# ---------------------------------------------------------------- lead.pick

def _pick_asset(st: Mapping, ev: M.LeadPick) -> str | None:
    """The key of the inventory entry the pick is for: the one it names, else its lead's host. None for a lead
    that names only a list or a range."""
    named = ev.asset or PK.host_for(st, ev.lead)
    return (IV.keyed(named) or (named or None,))[0]


@normalise("lead.pick")
def _pick_named(st, mp, ev: M.LeadPick) -> M.LeadPick:
    """The pick takes the host's other open leads with it. A picked host has one row, named after the lead it
    was first picked by."""
    asset = _pick_asset(st, ev)
    host = IV.host(asset or "")
    row = next((r["scope_item"] for r in TR.track_rows(st, host)), TR.track_key(host, TR.lead_slug(ev.lead)))
    return ev.model_copy(update={"asset": asset, "scope_item": row, "leads": [
        f["id"] for f in PK.pickable(st) if f.get("affected") == host and f["id"] != ev.lead]})


@admit("lead.pick")
def _pick_admit(st, mp, ev: M.LeadPick) -> None:
    if why := PK.idle(st) or PK.barred(st, ev.lead, IV.host(ev.asset or ""), lambda _host: any(
            e["asset"] == ev.asset for e in IV.loaded(st))):
        raise Refused(why)


observes("lead.pick", inventory=lambda st, mp, ev: (ev.asset,) if ev.asset else ())


@fold("lead.pick", coverage=key("scope_item"))
def _pick(st, mp, ev: M.LeadPick, ts: str) -> str:
    """The lead's row opens and waits for a scout. The host itself gets no row, so it is no target."""
    assert ev.scope_item is not None and ev.asset is not None, "lead.pick is recorded with its row"
    host, slug = TR.split(ev.scope_item)
    r = find_or_add(st["coverage"], "scope_item", ev.scope_item, _cov_create() | {"parent": host, "track": slug})
    r.update(state=LC.UNTOUCHED, verdict="not_reached", note=f"{host} was picked by the operator for a scout of its own",
             note_ts=ts)
    r.pop(LC.BY_OPERATOR, None)
    r.pop(LC.BY_INVENTORY, None)
    return f"{', '.join((ev.lead, *ev.leads))} picked for {host}: {ev.scope_item} waits for its scout"


@follows("lead.add")
def _made_is_picked(st, mp, ev: M.LeadAdd) -> list[dict]:
    """A lead made of a picked one for another host is picked for that host in the write that records it."""
    return [{"kind": "lead.pick", "actor": ev.actor, "lead": ev.id, "asset": ev.asset}] if ev.asset else []


@follows("lead.pick")
def _picked_moves(st, mp, ev: M.LeadPick) -> list[dict]:
    """Each lead of the pick records, in the same write, the host it is about and the row it is worked on."""
    return [{"kind": "lead.picked", "actor": ev.actor, "id": fid, "host": IV.host(ev.asset or ""), "on": ev.scope_item}
            for fid in (ev.lead, *ev.leads)]


@follows("coverage.set")
def _host_takes_its_leads(st, mp, ev: M.CoverageSet) -> list[dict]:
    """The write that makes a host a target reopens the closed rows of its picked leads that nobody answered:
    they are ordinary lead rows from then on. A row the operator set aside stays closed."""
    if find(st["coverage"], "scope_item", ev.scope_item) is not None:
        return []
    left = {TR.track_key(ev.scope_item, TR.lead_slug(f["id"])) for f in FC.unanswered(st) if f["scope_item"] == ev.scope_item}
    return [LC.reopen_event(t["scope_item"], f"{ev.scope_item} is a target: its lead is worked", facets=False)
            for t in TR.track_rows(st, ev.scope_item) if LC.done(t) and t["scope_item"] in left and not t.get(LC.BY_OPERATOR)]


def operator_held(st: Mapping, si: str, *, leads: bool = False) -> str:
    """Why only the operator puts host or repository row `si` back to work, '' when that is not so. With
    `leads`, a hold counts only when it holds the host's leads too."""
    def held(t: Mapping) -> Mapping | None:
        g = LC.row_held(st, t)
        return g if g is not None and (not leads or GT.holds_host(g)) else None
    row = TR.coverage_row(st, si)
    if row is not None and (hold := held(row)) is not None:
        return "held by the operator" if hold["ask"] == GT.HOLD else "held"
    kids = TR.track_rows(st, si)
    # a repository with surfaces is stored `deferred` as their container, which is nobody's decision
    if row is not None and LC.done(row) and (row.get(LC.BY_OPERATOR) or not kids and TR.is_repo(st, si)):
        return LC.state(row)
    rows = TR.members(st, si)
    if all(held(t) or LC.done(t) for t in rows) and any((h := held(t)) is not None and h["ask"] == GT.HOLD for t in rows):
        return "held by the operator (its rows are)"
    return ""


def shut_to_leads(st: Mapping, si: str) -> bool:
    """Whether no session would work a lead placed on row `si`: all its rows are done, and none opens for the
    lead, since the row is a repository's or the operator set the host aside."""
    rows = TR.members(st, si)
    return bool(rows) and all(map(LC.done, rows)) and (TR.kind_of(st, si).container or bool(operator_held(st, si)))


def _surface_planner(st, mp, ev: M.CoverageTracks) -> None:
    """The planner opens one new audit surface at a time, with its reason, and drops none. In `supervised`
    mode it opens none: its surface is then a card, and the operator's approval records it as his."""
    si = ev.scope_item
    if st["engagement"]["mode"] == "supervised":
        raise Refused("in supervised mode an audit surface is the operator's to open: the planner's surface is a card "
                      "the operator approves")
    if why := operator_held(st, si):
        raise Refused(f"{si} is {why}: the planner opens no surface on it — /reopen is the operator's")
    if any(h["scope_item"] == si for h in st["handlers"]):
        raise Refused(f"{si} is audited whole by a handler of its own: it takes no audit surface")
    slugs = list(dict.fromkeys(ev.tracks))
    if len(slugs) != 1 or list(ev.added) != slugs or not ev.added[slugs[0]] or ev.dropped:
        raise Refused("the planner opens one audit surface at a time, with its reason, and drops none")
    if TR.coverage_row(st, TR.track_key(si, slugs[0])) is not None:
        raise Refused(f"{si} has the surface {slugs[0]} already")
    if TR.is_precondition(slugs[0]) and (slugs[0] not in LD.open_preconditions(st, si) or not TR.core_placed(st, si)):
        raise Refused(f"{slugs[0]} opens only for a precondition of {si} no surface covers (the surfaces lens names "
                      "each under its slug), once every other surface of it has had its first handler")


planner_kind("coverage.tracks", check=_surface_planner)


@fold("coverage.tracks",
      coverage=lambda st, mp, ev: (ev.scope_item, *(TR.track_key(ev.scope_item, s) for s in ev.tracks)))
def _tracks(st, mp, ev: M.CoverageTracks, ts: str) -> str:
    """One child row per new slug, with the facets the record seeds on it. A container is then `deferred` by
    nobody's decision, its children holding its work; a host row stays as it is."""
    host = find(st["coverage"], "scope_item", ev.scope_item)
    if host is None:
        return f"tracks {ev.scope_item}: no such target"
    new, seeded, n = [], 0, FC.highest(st["coverage"]) + 1        # a replay holds no projection to ask
    container = TR.kind_of(st, ev.scope_item).container
    for slug in dict.fromkeys(ev.tracks):
        si = TR.track_key(ev.scope_item, slug)
        if find(st["coverage"], "scope_item", si) is not None:
            continue
        facets: list[dict] = []
        for name in dict.fromkeys(ev.facets.get(slug, ())):
            facets.append({"id": f"FT-{n}", "name": name, "origin": "census", "by": ev.scope_item})
            n += 1
        seeded += len(facets)
        # a ruling the host row holds on a lead moves to the lead's own row
        if not container and (ruled := find(host.get("facets") or [], "id", TR.lead_id(slug))) is not None:
            host["facets"].remove(ruled)
            facets.append(ruled)
        row = (_cov_create() | {"scope_item": si, "parent": ev.scope_item, "track": slug}
               | ({"facets": facets} if facets else {}))
        st["coverage"].append(row)
        new.append(slug)
    every = [r["track"] for r in TR.track_rows(st, ev.scope_item)]
    edits = [f"+{s}: {why}" for s, why in ev.added.items()] + [f"-{s}: {why}" for s, why in ev.dropped.items()]
    said = f"{ev.actor}: {'; '.join(edits)}" if edits else ""
    if container:
        host["state"] = LC.DEFERRED
        host.pop(LC.BY_OPERATOR, None)
        host["note"] = (ev.note or f"tracks: {', '.join(every)}" + (f" ({said})" if said else ""))[:500]
        host["note_ts"] = ts
    return (f"tracks {ev.scope_item}: +{len(new)} ({', '.join(new) or 'none new'}; {len(every)} in all)"
            + (f"; {said}" if said else "") + (f"; {seeded} facet(s) seeded" if seeded else ""))


@admit("coverage.scouted")
def _scouted_admit(st, mp, ev: M.CoverageScouted) -> None:
    """A landing is a repository's alone, and gives facets only to the business modules it lists."""
    _need(st, "coverage", "scope_item", ev.scope_item)
    if not TR.is_repo(st, ev.scope_item):
        raise Refused(f"{ev.scope_item} is no repository row: a landing is a repository's")
    if bad := [s for s in [*ev.proposed, *ev.modules] if not TR.takes(st, ev.scope_item, s)]:
        raise Refused(f"unknown surface(s) {', '.join(dict.fromkeys(bad))} for {ev.scope_item} "
                      f"({TR.kind_of(st, ev.scope_item).takes})")
    if stray := [s for s in ev.facets if s not in ev.modules]:
        raise Refused(f"facets are given to the business modules the record lists, not to {', '.join(stray)}")


@fold("coverage.scouted")
def _scouted(st, mp, ev: M.CoverageScouted, ts: str) -> str:
    """No row changes: `state/landing.py` reads the event itself."""
    proposed = f" ({', '.join(ev.proposed)})" if ev.proposed else ""
    return (f"scouted {ev.scope_item}: {len(ev.proposed)} sink surface(s) proposed{proposed}; {len(ev.modules)} "
            "business module(s) with no surface" + ("; no authorization idiom counted" if ev.unmodelled else ""))


