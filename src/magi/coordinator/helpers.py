"""Helper workers: the one-off tasks that handlers delegate, and the research the coordinator books itself.

A booking is a `helper.spawn` record: a handler's, within its caps, or the coordinator's own for the lookup of a product
(`book_research`), which no handler's cap or budget counts. The pass starts the work of each booking from that record
alone. The end of a booking is the coordinator's `helper.return`, written as the pass settles the work or, when no work
is left, as the run ends (`cut`). A handler that waits for its helper reads the ledger.

What a lookup recorded reaches the other hosts that name the product as the coordinator's own record. The roles of the
helpers are told in docs/architecture/roles.md."""
from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from functools import cache
from typing import TYPE_CHECKING, Any

from magi.config import schema
from magi.config.schema import unbound
from magi.mcp.handback import HELPER_SUMMARY_MAX
from magi.runtime.base import Usage
from magi.runtime.ending import Ending, WorkResult, kept_text, outcome
from magi.runtime.prompt import SCOUT_HELPER
from magi.runtime.request import HelperPart, SessionRequest
from magi.state import closures as CL
from magi.state import facets as FC
from magi.state import helpers as HS
from magi.state import holds as HD
from magi.state import kinds as K
from magi.state import lifecycle as LC
from magi.state import models as M
from magi.state import rows as RW
from magi.state import steers as SR
from magi.state.cve import is_cve_fact
from magi.state.fold.map import CVES
from magi.state.queries import latest_facts, map_component, map_host
from magi.state.refusal import Refused
from magi.state.surfaces import gui_surface
from magi.state.text import on_lines
from magi.state.views.spawn import surface_notes_brief

from . import admission as AD
from . import passes as PS
from . import policy as P
from .chain import ChainWalk, Failed, ended
from .memory import class_reason
from .reconcile import Work, failure

if TYPE_CHECKING:
    from .loop import Coordinator

# Fingerprint lines a cve brief shows per section, then "(N more)".
FINGERPRINT_LIMIT = 20
# The kinds of record that a worker's session writes
WORKERS = tuple(k.name for k in K.TABLE if K.WORKER in k.writers)
_VERSIONED = re.compile(r"\d+\.\d+")


def _bounded(lines: list[str]) -> list[str]:
    extra = len(lines) - FINGERPRINT_LIMIT
    return lines[:FINGERPRINT_LIMIT] + ([f"  ({extra} more)"] if extra > 0 else [])


def cve_brief(st: dict, mp: Mapping, si: str, booked: list[dict] | tuple = ()) -> str:
    """What a cve helper starts from: the products and versions the map holds for row `si`, what is known or being
    looked up already, and the products it is booked for (`booked`, facets by `id` and `label`)."""
    h = map_host(mp, si)
    comp = map_component(st, mp, si)
    lines: list[str] = []
    facts: list[dict] = []
    if h:
        lines += [" ".join(x for x in (f"  {p['port']}/{p['proto']}", p.get("service"), p.get("product"),
                                       p.get("version")) if x)
                  for p in h.get("ports") or [] if p.get("product") or p.get("version")]
        lines += [f"  os: {h['os']}"] if h.get("os") else []
        facts += latest_facts(h.get("facts") or [])
    if comp:
        lines.append(f"  component {comp['path']}: language {comp.get('language') or '?'}, kind {comp.get('kind') or '?'}")
        facts += latest_facts(comp.get("facts") or [])
    known = [f for f in facts if is_cve_fact(f["what"])]
    lines += [f"  fact {f['what']}: {f['value']}" for f in facts
              if not is_cve_fact(f["what"]) and _VERSIONED.search(f"{f['what']} {f['value']}")]
    where = h["host"] if h else si
    out = [f"Fingerprint of {where} (the map's products and versions: start from them):", *_bounded(lines)] if lines \
        else [f"Fingerprint of {where}: no product or version mapped yet — work from the version your task names."]
    if known:
        out += ["CVE facts already recorded there (extend or correct them, do not redo them):",
                *_bounded([f"  {f['what']}: {f['value']}" for f in known])]
    row = FC.row_of(st, si)
    own, looked = {b["id"] for b in booked}, HS.lookups(st)
    if done := [f for f in FC.of(row) if (f.get("closes") or {}).get("record") == "research" and f["id"] not in own
                and (FC.standing(st, si, f) == FC.CLOSED or any(x.running for x in looked.get(f["subject"]["key"], ())))]:
        out += ["Products of the target a research booking looked up or is looking up (do not redo them):",
                *_bounded([f"  {_subject(f)}" for f in done])]
    if booked:
        out += ["Product to look up, by its label (hand the label back in `researched` once you looked it up):",
                *[f"  {b['label']}: {_subject(FC.get(row, b['id']) or {})}" for b in booked]]
    return on_lines(out)


def _subject(f: Mapping) -> str:
    s = f.get("subject") or {}
    return str(s.get("label") or s.get("key") or f.get("name") or f.get("id"))


def screen_brief(c: Coordinator, si: str) -> str:
    """What a handler's brief says of its host's screen window; empty when the host has none and none is held."""
    h = map_host(c.store.map, si)
    host = h["host"] if h else si
    if holder := HS.holder(c.store.state, host.strip().lower()):
        return (f"Screen window on {host}: OPEN, held by {holder}. Another screen helper for {host} is refused until it "
                "hands back; helper_wait it if it is yours, else work without the screen meanwhile.")
    if h and gui_surface(h.get("ports", [])):
        return f"Screen window on {host}: closed (no screen helper holds it; spawn one with surface=\"{host}\")."
    return ""


def _walk(c: Coordinator, si: str, role: str, hops: list[dict[str, Any]]) -> ChainWalk:
    """A walk of `role`'s chain for a helper of row `si`, its hops kept in `hops`. It passes over the families that
    refused the row's helpers before; those that refused its handler are not among them."""
    st = c.store.state
    # the class of the handler's stage
    h = SR.handler(st, si)
    cls = P.row_stage_class(c.cfg, st, si, c.memory.stage_start(h).get("skill"), class_reason(SR.aside(h)), role)
    return ChainWalk(c.capacity, role, hops.append, scope_item=si, refused=set(c.memory.m(si).kept.helper_refused),
                     cls=cls)


def refusal(c: Coordinator, si: str, role: str) -> str | None:
    """Why row `si`'s handler may book no helper of `role`; None when it may."""
    if (no := AD.refusal(c, AD.Start(HD.Asker.HELPER, si))) is not None:
        return f"{no}: no helper starts; finish your work and hand back"
    return _chainless(c, si, role)


def _chainless(c: Coordinator, si: str, role: str) -> str | None:
    """Why no binding of `role`'s chain would run a helper of row `si`; None while one would."""
    if unbound(c.cfg, (role,)):
        return f"no binding available for a {role} helper: roles.{role} is not configured"
    if _walk(c, si, role, []).pick() is None:
        return _no_binding(role)
    return None


def _no_binding(role: str) -> str:
    return ("no binding available for a screen helper (roles.screen chain) — record the surface and work it without the "
            "screen" if role == "screen" else f"no binding available for a {role} helper")


def step(c: Coordinator) -> None:
    """Start the bookings made since the last pass, then book and start the research the map calls for."""
    start_booked(c, c.store.state)
    book_research(c)


def start_booked(c: Coordinator, st: Mapping[str, Any]) -> None:
    """Start the work of each running booking that has none. A work stays in the table until its booking's end is
    recorded, so a booking gets one work."""
    for b in HS.running(st):
        if b["id"] not in c.effects.works:
            _start(c, b)


def _start(c: Coordinator, b: Mapping[str, Any]) -> None:
    """Start the work of booking `b`, whose sessions walk the role's chain. When the admission refuses the next session,
    the booking ends as its last one did, or `not_started`."""
    hid, si, role = b["id"], b["scope_item"], b["role"]
    asked = next(c.store.log.tail(b["after_seq"], ("helper.spawn",)))["asked"]      # whole: the row keeps the start of it
    asker = HD.Asker.RESEARCH if b["by"] == HS.COORDINATOR else HD.Asker.HELPER
    skill, surface = asked.get("skill") or schema.ROLES.get(role, schema.NO_ROLE).skill, asked.get("surface")
    hops: list[dict[str, Any]] = []
    walk = _walk(c, si, role, hops)

    async def session(binding: str, reserved: bool) -> WorkResult | Failed[WorkResult]:
        c.log(f"  ↳ helper {role} for {si} on {binding} ({P.class_note(c.cfg, role, walk.cls)}): {asked['task'][:80]}")
        extra = "\n".join(x for x in (
            c.store.read(lambda st, mp: cve_brief(st, mp, si, asked["facets"])) if role == "cve" else "",
            surface_notes_brief(c.store.state, surface) if surface else "",
            f"Constraints: {asked['constraints']}" if asked.get("constraints") else "") if x)
        return ended(asker, await c.run_worker(
            SessionRequest(part=HelperPart(role=role, booking=hid, assignment=SCOUT_HELPER if role == "scout" else None),
                           objective=asked["task"],
                           stop_condition="task done and recorded", scope_item=si, skill=skill,
                           skill_refs=asked["refs"], assignment_extra=walk.carry(extra),
                           on_event=c.telemetry.sink(hid)),
            binding, reserved=reserved, note=walk.note(binding, "this helper"), asker=asker))

    async def run() -> WorkResult:
        came = await walk.run(session, label=f"↳ helper {hid}", log=c.log,
                              refusal=lambda: AD.refusal(c, AD.Start(asker, si)))
        if came.result is not None:
            return came.result
        ending, why = ((Ending.UNAVAILABLE, _no_binding(role)) if came.refused is None
                       else (Ending.NOT_STARTED, f"{came.refused}: no session starts"))
        return WorkResult("", role, "", "", ending, None, Usage(), 0, error=why)

    c.effects.start(Work(hid, run, settle=lambda work: _ended(c, b, walk, hops, work)))


# The task of the coordinator's research booking; the brief names the product
RESEARCH_TASK = ("Look up the advisories of the product your brief lists under a label, record each CVE that applies "
                 "within the limit the product's line states, if any, and hand back its label in `researched` once you "
                 "looked it up.")


# The clock, the spend and the bindings' health are not declared: they tell only whether an owed lookup is booked, and
# the step runs at every pass until it is.
RESEARCH = PS.Declared(frozenset({"coverage", "gates", "helpers", "attempts"}),
                       inputs=lambda c: not unbound(c.cfg, ("cve",)),
                       aside={CVES: "a lookup's records are complete when its return moves `helpers`",
                              "hosts": "a host that gains a fact only removes work"})


def _research_owed(c: Coordinator, st: dict) -> list[list[tuple[str, dict]]]:
    """Each product owed a lookup, as its open research facets with their rows, in coverage order. A product a running
    booking lists, or whose lookups failed more often than is retried, is owed none."""
    if unbound(c.cfg, ("cve",)):
        return []
    held: dict[str, list[tuple[str, dict]]] = {}
    for r in st["coverage"]:
        if LC.takes_work(st, r):
            for f in FC.open_research(st, r["scope_item"]):
                held.setdefault(f["subject"]["key"], []).append((r["scope_item"], f))
    looked = HS.lookups(st)
    return [at for key, at in held.items() if not any(x.running for x in looked.get(key, ()))
            and not P.retries_spent(len(FC.lookups_failed(st, key)))]


def _listed_cves(read: PS.Read) -> list[tuple[str, list[Mapping[str, Any]]]]:
    """The rows whose products were looked up, each with the CVEs with exploit code that those lookups recorded and its
    map host lacks."""
    st, looked = read.st, HS.lookups(read.st)
    products: dict[str, list[str]] = {}
    for r in st["coverage"]:
        si = r["scope_item"]
        for f in FC.of(r):
            if (key := FC.product(f)) in looked and FC.standing(st, si, f) == FC.CLOSED and LC.takes_work(st, r):
                products.setdefault(si, []).append(key)
    if not products:
        return []
    keys = dict.fromkeys(k for ks in products.values() for k in ks)
    recorded = read.store.projected(CVES).by_session([w for k in keys for w in HS.sessions(looked[k])])
    cves = {k: HS.exploitable(looked[k], recorded).values() for k in keys}
    owed = {si: [f for k in ks for f in cves[k]] for si, ks in products.items() if any(cves[k] for k in ks)}
    named = {si: {f["what"] for h in hosts[:1] for f in h["facts"]}
             for si, hosts in RW.hosts_of_rows(read.mp, owed).items() if hosts}
    return [(si, left) for si, names in named.items() if (left := [f for f in owed[si] if f["what"] not in names])]


def _lay(c: Coordinator, si: str, cves: Sequence[Mapping[str, Any]]) -> None:
    """Record on row `si`'s map host those of `cves` it names no fact of. The host is read right before the write, so
    what its handler said of a CVE stands."""
    if (h := c.store.read(lambda _st, mp: map_host(mp, si))) is None:
        return
    named = {f["what"] for f in h["facts"]}
    evs = [{"kind": "map.upsert_host", "host": h["host"], "source": f["source"], "confidence": f["confidence"],
            "facts": [{k: f[k] for k in ("what", "value", "method")}]}
           for f in {f["what"]: f for f in cves}.values() if f["what"] not in named]
    try:
        c.apply_many(evs, reraise=(Refused,))
    except Refused as e:
        c.telemetry.log_once(f"  {si}: a looked-up product's CVEs are not on its map host — {e}")


def book_research(c: Coordinator) -> None:
    """Lay the CVEs of the products looked up on the hosts that name them, then book one cve helper for each product
    owed a lookup, on the first of its rows that may start one. A product no row books waits for the next pass."""
    def act(due: tuple[list[tuple[str, list[Mapping[str, Any]]]], list[list[tuple[str, dict]]]]) -> bool:
        listed, owed = due
        for si, cves in listed:
            _lay(c, si, cves)

        @cache
        def books(si: str) -> bool:
            if AD.refusal(c, AD.Start(HD.Asker.RESEARCH, si)) is not None:
                return False
            if (no := _chainless(c, si, "cve")) is not None:
                c.telemetry.log_once(f"  {si}: no research booking this pass — {no}")
            return no is None
        booked = 0
        for held in owed:
            if (at := next((x for x in held if books(x[0])), None)) is None:
                continue
            si, f = at
            booked += c.apply({"kind": "helper.spawn", "role": "cve", "scope_item": si,
                               "asked": {"task": RESEARCH_TASK, "facets": HS.listed([f])}}) is not None
            start_booked(c, c.store.state)
        return booked == len(owed)
    c.steps.run(RESEARCH, lambda read, _moved: (_listed_cves(read), _research_owed(c, read.st)), act)


def _return(c: Coordinator, b: Mapping[str, Any], ending: str, cause: M.Cause | None, **said: Any) -> dict:
    """The end of booking `b`: its `ending` and whose doing it is (`cause`), what its last session said (`said`), and
    what its sessions recorded."""
    sessions = c.store.runs.booked(b["id"])
    actors = {f"worker:{w}" for w in sessions}
    mine = [e for e in c.store.log.tail(b["after_seq"], WORKERS) if e["actor"] in actors] if actors else []
    return {"kind": "helper.return", "id": b["id"], "scope_item": b["scope_item"], "ending": ending, "cause": cause,
            "recorded": HS.recorded(mine).model_dump(exclude_none=True), "sessions": sessions, **said}


def _ended(c: Coordinator, b: Mapping[str, Any], walk: ChainWalk, hops: Sequence[dict[str, Any]], work: Work) -> None:
    """Settle booking `b`, whose work ended, by its last session's result. The families that refused it are kept in the
    row's memory, so later helpers pass them over, after a restart too."""
    came = [*hops, *c.memory.changes(b["scope_item"], lambda mem: mem.kept.helper_refused.update(walk.refused))]
    if work.task.cancelled():
        r = WorkResult("", b["role"], "", "", Ending.CANCELLED, None, Usage(), 0, cause=work.cause)
    elif (e := work.task.exception()) is not None:
        r = failure("", b["role"], "", e)
    else:
        r = work.task.result()
    c.unavailable(r)
    _record(c, b, r, came)


def _record(c: Coordinator, b: Mapping[str, Any], r: WorkResult, came: Sequence[dict[str, Any]] = ()) -> None:
    """Record the end `r` of booking `b` in one write, with what its walk came to (`came`) and the notes a screen helper
    leaves the next one on its host."""
    notes = None
    if hb := r.handback:
        # the host closes before the end is recorded: the handler reads of the block once calls to the host are refused
        if (host := hb.get("blocked_host")) and (closing := CL.closing(c.store, host, hb["blocked_on"], b["scope_item"])):
            c.apply_many(closing)
        notes = hb.get("notes")
        held = HS.labels(b)                                 # a label its list does not hold answers nothing
        said = {"summary": hb.get("summary") or "", "handback": True, "blocked_on": hb.get("blocked_on"),
                "researched": [x for x in hb.get("researched") or () if x in held]}
    else:
        said = {"summary": kept_text(c.store, r.last_text or r.error, HELPER_SUMMARY_MAX) or ""}
    surface = b["asked"].get("surface")
    left = [{"kind": "surface.notes", "host": surface, "notes": notes}] \
        if surface and isinstance(notes, str) and notes.strip() else []
    # a store that refuses the words still takes the end without them
    if c.apply_many([*came, *left, _return(c, b, r.status.value, r.cause, **said)]) is None:
        c.apply_many([*came, _return(c, b, r.status.value, r.cause)])


def cut(c: Coordinator) -> None:
    """End every booking still running as the run ends, or as the next run records a killed one's end. One whose session
    handed back before the kill ends on that hand-back, which its sessions row keeps."""
    for b in HS.running(c.store.state):
        ran = c.store.runs.booked(b["id"])
        r = outcome(c.store.runs.session_for_worker(ran[-1]) or {}) if ran else None
        if r is not None and r.handback:
            _record(c, b, r)
        else:
            c.apply(_return(c, b, M.HELPER_CUT, "harness"))
