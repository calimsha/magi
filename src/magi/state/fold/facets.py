"""What the ledger records of a row's facets, the list of what the row must answer
(docs/architecture/stages.md, "Attempts and facets"): their opening, answers, rulings and rank.
`state/facets.py` reads how each one stands.

- An answer and a "does not apply" are facts of the row's own session. They are recorded whatever the facet's
  state, and the reader decides what they do to it.
- Ruling out the facet a product's lookup was booked for rules the product out on every row, until that facet
  is reopened or withdrawn (`facets.product_ruling`). An accepted "does not apply" holds for its own row
  alone.
- A refusal, a reopen and a change of closer supersede what was recorded of the facet before them, by position
  (`superseded.after`); an accept and a ruling out supersede nothing."""
from __future__ import annotations

from .. import attempts as AT
from .. import facets as FC
from .. import lifecycle as LC
from .. import models as M
from .. import tracks as TR
from ..findings import is_lead
from ..refusal import Refused
from ..rows import find
from . import projection as PR
from .map import _host_row
from .registry import WHOLE, Projected, admit, admit_projected, fold, key, normalise, observes, worker_kind
from .rows import _need, row_hosts, subject

PR.memory(FC.NUMBER, reads=("coverage",), build=lambda st, mp: FC.highest(st["coverage"]),
          update=lambda top, d: max(top, FC.highest(d.after["coverage"].values())))


def _row(st: dict, si: str) -> dict:
    r = _need(st, "coverage", "scope_item", si)
    return r


def _facet(st: dict, si: str, fid: str) -> dict:
    """Facet `fid` of row `si`, a lead the row owes counted as one."""
    _row(st, si)
    f = find(FC.subjects(st, si), "id", fid)
    if f is None:
        raise Refused(f"{fid} is no facet of {si}: name one your brief lists")
    return f


def _ruled_on(st: dict, r: dict, fid: str) -> dict | None:
    """The facet of row `r` that takes a ruling on `fid`. A lead has no facet row until it is ruled on, so its
    first ruling makes one under the lead's id."""
    if (f := find(FC.of(r), "id", fid)) is not None:
        return f
    if (lead := find(st.get("findings") or (), "id", fid)) is None or not is_lead(lead):
        return None
    f = {k: v for k, v in FC.lead_facet(lead).items() if k in ("id", "name", "origin", "by")}
    r.setdefault("facets", []).append(f)
    return f


def _declared(r: dict, declared: str, subject: str) -> dict | None:
    return next((f for f in FC.of(r) if (f.get("decl") or {}).get("declared") == declared
                 and (f.get("subject") or {}).get("key", "") == subject), None)


# ---------------------------------------------------------------- facet.open


@admit_projected("facet.open", FC.NUMBER)
def _open_admit(st, mp, ev: M.FacetOpen, projected: Projected) -> M.FacetOpen:
    """The store stamps the id: a row holds one facet per declaration and subject, so opening it again takes
    the id it has. `FACETS_MAX` stops only a new one."""
    r = _row(st, ev.scope_item)
    if LC.done(r):
        raise Refused(f"{ev.scope_item} is {LC.state(r)}: its facets open when it reopens")
    if ev.closes is not None and (rec := ev.closes.record) is not None and ev.subject.per not in FC.RECORDS[rec]:
        raise Refused(f"record {rec} closes a facet about {', '.join(FC.RECORDS[rec])}, not {ev.subject.per}")
    held = _declared(r, ev.declared, ev.subject.key)
    if held is None and FC.live(r) >= M.FACETS_MAX:
        raise Refused(f"{ev.scope_item} holds {M.FACETS_MAX} facets: no more open on it")
    fid = held["id"] if held is not None else f"FT-{projected(FC.NUMBER) + 1}"
    return ev if ev.id == fid else ev.model_copy(update={"id": fid})


@fold("facet.open", coverage=key("scope_item"))
def _open(st, mp, ev: M.FacetOpen, ts: str) -> str:
    """Opening a facet again replaces its declaration and keeps its state. A new closer applies at once while
    the facet is open or waiting; on a settled one it stays `pending` until a reopen."""
    r = find(st["coverage"], "scope_item", ev.scope_item)
    assert r is not None and ev.id is not None, "facet.open is admitted on a row with its id"
    decl = {"declared": ev.declared, "title": ev.title, "phase": ev.phase, "do": ev.do, "digest": ev.digest,
            **({"skill": ev.skill} if ev.skill else {}),
            **({"ref": ev.ref} if ev.ref else {}), **({"needs": list(ev.needs)} if ev.needs else {}),
            **({"run": ev.run} if ev.run else {}), **({"depth": ev.depth} if ev.depth else {})}
    closes = ev.closes.model_dump(exclude_none=True, exclude_defaults=True) if ev.closes is not None else None
    subject = ev.subject.model_dump()
    f = find(FC.of(r), "id", ev.id)
    if f is None:
        r.setdefault("facets", []).append({"id": ev.id, "name": ev.title, "origin": "content", "by": ev.declared,
                                           **({"closes": closes} if closes else {}), "subject": subject,
                                           "decl": decl, "basis": [ev.digest]})
        return f"facet {ev.id} opened on {ev.scope_item}: {ev.declared} {subject['key'] or 'the row'}"
    was = f.get("state")
    if was == FC.WITHDRAWN:
        _restore(f)
    if f.get("closes") != closes:
        if FC.standing(st, ev.scope_item, f, mp) in FC.OWES:
            _closer(f, closes)
            _supersede(st, f, ts)
            f.pop("pending", None)
        else:
            f["pending"] = {"closes": closes}
    else:
        f.pop("pending", None)
    f.update(name=ev.title, decl=decl, subject=subject, basis=[ev.digest])
    return (f"facet {ev.id} on {ev.scope_item} opened again under {ev.digest}"
            + (" (it had been withdrawn)" if was == FC.WITHDRAWN else ""))


def _closer(f: dict, closes: dict | None) -> None:
    """Sets the closer of facet `f`; without one (None) an attempt closes it."""
    if closes:
        f["closes"] = closes
    else:
        f.pop("closes", None)


def _supersede(st: dict, f: dict, ts: str) -> dict:
    """What was recorded of facet `f` before this position counts for nothing (`facets.since`). Returns its
    `superseded`, for the caller to add what else it supersedes."""
    sup = f.setdefault("superseded", {})
    sup.update(at=ts, after=st["last_seq"])
    return sup


def _restore(f: dict) -> None:
    prior = f.pop("was", None)
    if prior:
        f["state"] = prior
    else:
        f.pop("state", None)


# ---------------------------------------------------------------- facet.withdraw


@admit("facet.withdraw")
def _withdraw_admit(st, mp, ev: M.FacetWithdraw) -> None:
    for fid in ev.ids:
        if not FC.declared(_facet(st, ev.scope_item, fid)):
            raise Refused(f"{fid} was not opened by content: only a declared facet is withdrawn")


@fold("facet.withdraw", coverage=key("scope_item"))
def _withdraw(st, mp, ev: M.FacetWithdraw, ts: str) -> str:
    """A withdrawn facet owes nothing and is no longer counted. Only a ruling out is kept in `was` for a later
    opening to restore: every other state is read from the records."""
    r = find(st["coverage"], "scope_item", ev.scope_item)
    assert r is not None
    for fid in ev.ids:
        f = find(FC.of(r), "id", fid)
        if f is not None and f.get("state") != FC.WITHDRAWN:
            if f.get("state") == FC.RULED_OUT:
                f["was"] = f["state"]
            f["state"] = FC.WITHDRAWN
    return f"facets withdrawn on {ev.scope_item} ({ev.why}): {', '.join(ev.ids)}"


# ---------------------------------------------------------------- facet.answer and facet.waive


def _of_its_row(ev: M.FacetAnswer | M.FacetWaive) -> None:
    """Only a session of the facet's own row speaks of it: a track's session answers nothing on its host row.
    `mcp/tools_ledger.py::_answer_tool` checks that a scout answers recon facets alone."""
    if ev.stamp is None or ev.stamp.row != ev.scope_item:
        raise Refused(f"a facet of {ev.scope_item} is answered by a session of that row alone; {ev.actor} may not")


worker_kind("facet.answer", target="scope_item", helpers=("scout",))
worker_kind("facet.waive", target="scope_item", helpers=("scout",))
for _kind in ("facet.open", "facet.rule"):
    observes(_kind, hosts=row_hosts)


@admit("facet.answer")
def _answer_admit(st, mp, ev: M.FacetAnswer) -> None:
    """An answer that does not close its facet is recorded all the same: `facets.answers` reads whether it
    does."""
    _of_its_row(ev)
    if not ev.evidence.startswith("evidence/") or ".." in ev.evidence.split("/"):
        raise Refused("evidence is a pod reference evidence/<file> of the file that shows the answer")


def _value(ev: M.FacetAnswer) -> str:
    return ev.value if isinstance(ev.value, str) else ", ".join(ev.value)


def _lays(st: dict, mp: dict, ev: M.FacetAnswer) -> tuple[str, ...]:
    """The map host the answer writes its fact on: the row's when it names a `fact`, else none. Read from the
    event alone, never from the facet."""
    return (host,) if ev.fact and (host := TR.hostkey(TR.host_of(ev.scope_item))) else ()


def _answered(st: dict, ev: M.FacetAnswer, ts: str) -> dict:
    return {"value": ev.value, "evidence": ev.evidence, "by": ev.actor.removeprefix("worker:"),
            "row": ev.stamp.row if ev.stamp is not None else None, "ts": ts, "after": st["last_seq"]}


@fold("facet.answer", attempts=lambda st, mp, ev: ((ev.scope_item, ev.facet),), hosts=_lays)
def _answer(st, mp, ev: M.FacetAnswer, ts: str) -> str:
    """The newest answer replaces the one before. One that names a `fact` also writes it on the row's map
    host, with the evidence as its source."""
    hosts = _lays(st, mp, ev)
    subject(st, ev.scope_item, ev.facet)["answer"] = _answered(st, ev, ts)
    value = _value(ev)
    if hosts:
        h = _host_row(mp, hosts[0], ts)
        h["facts"].append({"what": ev.fact, "value": value, "method": "answer",
                           "confidence": "high", "source": ev.evidence, "timestamp": ts})
        h["last_updated"] = ts
    return f"facet {ev.facet} on {ev.scope_item} answer recorded: {value[:120]!r} ({ev.evidence})"


@admit("facet.waive")
def _waive_admit(st, mp, ev: M.FacetWaive) -> None:
    _of_its_row(ev)


@fold("facet.waive", attempts=lambda st, mp, ev: ((ev.scope_item, ev.facet),))
def _waive(st, mp, ev: M.FacetWaive, ts: str) -> str:
    """The facet does not close by this: `facets.standing` reads whether it waits for a ruling."""
    subject(st, ev.scope_item, ev.facet)["said"] = {"why": ev.why, "reason": ev.reason,
                                                     "by": ev.actor.removeprefix("worker:"), "after": st["last_seq"]}
    return f"facet {ev.facet} on {ev.scope_item} said not to apply ({ev.why})"


# ---------------------------------------------------------------- facet.rule


def _ruled_by_operator(f: dict) -> bool:
    return (f.get("ruling") or {}).get("by") == "operator"


def _operator_kept(st: dict, f: dict) -> dict | None:
    """The facet the operator reopened, or whose "does not apply" he refused, that keeps the planner from
    ruling `f` out: `f` or, when it waits for a product's lookup, any row's facet about that product."""
    key = FC.product(f)
    about = [x for r in st["coverage"] for x in FC.of(r) if FC.product(x) == key] if key else [f]
    return next((x for x in about if _ruled_by_operator(x) and x["ruling"]["how"] in ("reopen", "refuse")), None)


def _planner_refusal(st: dict, f: dict, how: str, spent: bool) -> str | None:
    """Why the planner may not rule `how` on facet `f`, None when it may. It never undoes the operator's word,
    and what a census seeded or the harness's own run closes is not its to rule out."""
    origin = f["origin"]
    if how in ("rule_out", "accept") and FC.by_run(f):
        return f"{f['id']} is the harness's run's to close: the operator alone rules it out"
    if how in ("rule_out", "accept", "refuse"):
        if origin in ("census", "operator"):
            return f"{f['id']} was opened by the {origin}: the planner rules it out never"
        if (kept := _operator_kept(st, f)) is not None:
            return (f"{kept['id']} was reopened by the operator, or its \"does not apply\" refused: the planner never "
                    f"rules out {f['id']}")
    if how == "reopen":
        if _ruled_by_operator(f):
            return f"{f['id']} was ruled out by the operator: the planner reopens it never"
        if origin == "content":
            return f"{f['id']} is declared: what the planner ruled out of it stays ruled out under that record"
        if origin in ("census", "operator"):
            return f"{f['id']} was opened by the {origin}: the planner reopens it never"
        ruled_mine = (f.get("ruling") or {}).get("by") == "planner" and f.get("state") == FC.RULED_OUT
        if not (ruled_mine or spent):
            return f"{f['id']}: the planner reopens only a facet it ruled out or one the tries exhausted"
    return None


@admit("facet.rule")
def _rule_admit(st, mp, ev: M.FacetRule) -> M.FacetRule:
    """The store stamps who ruled and, for a reopened facet a record closed, what the ledger held of that
    record: the fold supersedes exactly that."""
    named = [*((i, "accept") for i in ev.accept), *((n.id, "refuse") for n in ev.refuse),
             *((n.id, "rule_out") for n in ev.rule_out), *((n.id, "reopen") for n in ev.reopen)]
    if not named:
        raise Refused("a ruling names at least one facet")
    if len({i for i, _ in named}) != len(named):
        raise Refused("a ruling names each facet once")
    want = {"accept": (FC.WAITING,), "refuse": (FC.WAITING,), "rule_out": FC.OWES, "reopen": (FC.CLOSED, FC.RULED_OUT)}
    records: dict[str, str] = {}
    r = _row(st, ev.scope_item)
    for fid, how in named:
        f = _facet(st, ev.scope_item, fid)
        if (state := FC.standing(st, ev.scope_item, f, mp)) not in want[how]:
            raise Refused(f"{fid} is {state}: {how.replace('_', ' ')} takes a facet that is {' or '.join(want[how])}")
        spent = AT.exhausted(AT.on(st, ev.scope_item, f), FC.tries_since(r, f))
        if ev.actor == "planner" and (why := _planner_refusal(st, f, how, spent)) is not None:
            raise Refused(why)
        if how == "reopen" and state == FC.CLOSED and FC.closer(f) == "record":
            records[fid] = FC.record_evidence(st, ev.scope_item, f, mp)
    return ev.model_copy(update={"by": ev.actor, "records": records})


@fold("facet.rule", coverage=key("scope_item"))
def _rule(st, mp, ev: M.FacetRule, ts: str) -> str:
    """An accepted "does not apply" is ruled out under the session's own words. A facet refused or reopened is
    work again, so the row's count of endings that left it no plan (`unplanned`) starts anew."""
    r = find(st["coverage"], "scope_item", ev.scope_item)
    assert r is not None
    by = ev.by or ev.actor
    for fid in ev.accept:
        f = _ruled_on(st, r, fid)
        said = AT.on(st, ev.scope_item, f).get("said") or {} if f is not None else {}
        _ruled(f, {"by": by, "how": "accept", "why": said.get("why", "other"), "reason": said.get("reason", "")})
    for n in ev.rule_out:
        _ruled(_ruled_on(st, r, n.id), {"by": by, "how": "rule-out", "why": n.why, "reason": n.reason})
    for n in ev.refuse:
        if (f := _ruled_on(st, r, n.id)) is not None:
            _supersede(st, f, ts)
            f["refused"] = n.reason
            f["ruling"] = {"by": by, "how": "refuse", "reason": n.reason}
    for n in ev.reopen:
        if (f := _ruled_on(st, r, n.id)) is not None:
            _reopen(st, mp, ev.scope_item, f, ts)
            if n.id in ev.records:
                f["superseded"]["record"] = ev.records[n.id]
            f["ruling"] = {"by": by, "how": "reopen", "reason": n.reason}
    if ev.refuse or ev.reopen:
        r.pop("unplanned", None)
    parts = [f"{w} {', '.join(ids)}" for w, ids in (
        ("accepted", ev.accept), ("refused", [n.id for n in ev.refuse]), ("ruled out", [n.id for n in ev.rule_out]),
        ("reopened", [n.id for n in ev.reopen])) if ids]
    return f"facets of {ev.scope_item} ruled by the {by}: " + "; ".join(parts)


def _reopen(st: dict, mp: dict, si: str, f: dict, ts: str) -> None:
    """What closed facet `f` is superseded, so only evidence recorded since closes it. The attempt counts are
    kept, and a closer that a later opening left `pending` takes effect."""
    sup = _supersede(st, f, ts)
    for section, held in zip(("findings", "dead_ends"), FC.naming(st, si, f), strict=True):
        if held:
            sup[section] = sorted({*sup.get(section, ()), *(x["id"] for x in held)})
    if FC.proven(st, f):
        sup["proven"] = True
    if facts := FC.settling_facts(st, si, f, mp):
        sup["facts"] = [*sup.get("facts", ()), *([x["value"], x.get("timestamp")] for x in facts)]
    f.pop("state", None)
    if "pending" in f:
        _closer(f, f.pop("pending")["closes"])


def _ruled(f: dict | None, ruling: dict) -> None:
    if f is not None:
        f["state"] = FC.RULED_OUT
        f["ruling"] = ruling


# ---------------------------------------------------------------- facet.rank


@admit("facet.rank")
def _rank_admit(st, mp, ev: M.FacetRank) -> None:
    if ev.actor == "operator" and ev.ids:
        raise Refused("the operator clears the planner's rank (no ids); the order itself is the planner's")
    if ev.actor == "planner" and not ev.ids:
        raise Refused("a rank names the facets it orders")
    held = {f.get("id") for r in st.get("coverage") or () for f in FC.of(r)} | {
        f["id"] for f in st.get("findings") or () if is_lead(f)}
    if unknown := [i for i in ev.ids if i not in held]:
        raise Refused(f"{', '.join(unknown)}: no facet has that id")


@fold("facet.rank", facet_rank=WHOLE)
def _rank(st, mp, ev: M.FacetRank, ts: str) -> str:
    """The ledger holds one rank, and each record replaces it whole."""
    st["facet_rank"] = [{"ids": list(ev.ids), "reason": ev.reason, "by": ev.actor, "ts": ts}]
    return f"facets ranked: {', '.join(ev.ids)}" if ev.ids else "the facets' rank cleared"


@normalise("facet.rank")
def _rank_normalise(st, mp, ev: M.FacetRank) -> M.FacetRank:
    deduped = list(dict.fromkeys(ev.ids))
    return ev if deduped == ev.ids else ev.model_copy(update={"ids": deduped})
