"""The run's invariants (`state/invariants.py`), each over scripted ledgers that breach it and that do not. What the
ledger does not record is counted apart (pending, ambiguous, unknown), never as a breach."""

import pytest
from fixtures import ledger_seed
from fixtures.coordinator import (
    DELIV,
    FakeRuntime,
    _clean_handler,
    coordinator,
    handback,
    lab,
    run_coordinator,
    run_to_end,
)
from fixtures.kill import kills
from fixtures.ledger_seed import attempt, gate_decide, gate_open, mk, ret, seed, spawn
from fixtures.raw_ledger import recorded as recorded_raw

from magi.coordinator.stages import cve_stage_objective
from magi.state import EventStore
from magi.state import gates as GT
from magi.state import helpers as HS
from magi.state import invariants as INV

clock = ledger_seed.clock  # the shared fixture of fixtures.ledger_seed, named here for pytest
SI = "10.0.0.5"
SPAWN = "handler.spawn"
STEP = "sweep the subnet"


def _seq(s) -> int:
    """The position of the last event `s` recorded."""
    return s.state["last_seq"]


def _reading(s, invariant: str, run: INV.Run | None = None) -> INV.Reading:
    return next(r for r in INV.read(run or INV.recorded(s)) if r.invariant.id == invariant)


def _located(s, invariant: str) -> list[tuple[tuple[int, ...], str | None]]:
    """Where each breach of `invariant` on the ledger `s` is: its ledger positions and what it is on."""
    return [(b.at, b.on) for b in _reading(s, invariant).breaches]


def _spawn(s, clock, at: str, *, objective="o", session="s1", resume=False, **kw) -> int:
    clock(at)
    spawn(s, SI, objective, worker_id="worker:h1", binding="glm", session_id=session, resume=resume, **kw)
    return _seq(s)


def _return(s, *, ending="handback", work_calls=3, session="s1") -> int:
    ret(s, SI, ending=ending, work_calls=work_calls, session_id=session)
    return _seq(s)


def _part(s, clock, at: str, **kw) -> tuple[int, int]:
    """A session part of SI begun at `at` and ended at once (`_return`'s `ending`, `work_calls`): its spawn's and its
    return's positions."""
    spawned = _spawn(s, clock, at, **{k: v for k, v in kw.items() if k in ("objective", "session", "resume")})
    return spawned, _return(s, **{k: v for k, v in kw.items() if k in ("ending", "work_calls", "session")})


def _aside(s, clock, at: str, session: str) -> None:
    """A fresh session of SI that runs a stage aside (an owed-records stage), begun at `at` and handed back at once."""
    _spawn(s, clock, at, session=session, stage="aside", producer="owed")
    _return(s, session=session)


def _set_aside(s) -> int:
    s.apply({"kind": "coverage.set", "scope_item": SI, "state": "deferred", "note": "set aside"})
    return _seq(s)


def _close_out(s, clock, at: str) -> None:
    """A reporter session starts at `at`: the close-out begins."""
    clock(at)
    s.runs.upsert_session(worker_id="reporter-1", role="reporter", binding="b", session_id="r1", status="working",
                          scope_item=None)


def _close(s, step: str = STEP) -> int:
    s.apply({"kind": "gate.close", "scope_item": SI, "next_step": step})
    return _seq(s)


def _policy_decision(s, clock, at: str) -> int:
    """A noise gate on SI opened and approved by the gate policy at `at`: the decision's position."""
    clock(at)
    gate_open(s, SI, STEP, "noise")
    gate_decide(s, SI, "approved", STEP)
    return _seq(s)


def _session(s, worker: str, role: str = "handler", **kw) -> None:
    s.runs.upsert_session(worker_id=worker, role=role, binding="b", session_id=f"{worker}-s", scope_item=SI, **kw)


# ---------------------------------------------------------------- each invariant, breached and kept

def _work_after_close_out(s, clock):
    _part(s, clock, "01:00")
    _close_out(s, clock, "02:00")
    spawned, _ = _part(s, clock, "03:00", objective="another stage", session="s2")
    return [((spawned,), SI)]


def _no_work_after_close_out(s, clock):
    _part(s, clock, "01:00")
    _close_out(s, clock, "02:00")
    return []


def _work_in_the_second_close_out_began(s, clock):
    _close_out(s, clock, "02:00")
    _part(s, clock, "02:00", objective="another stage", session="s2")     # ordered against it by nothing
    return []


def _close_out_over_failed_row(s, clock):
    _, failed = _part(s, clock, "01:00", ending="error", work_calls=0)
    aside = _set_aside(s)
    _close_out(s, clock, "02:00")
    return [((failed, aside), SI)]


def _close_out_over_a_failed_row_a_revise_stage_left_set_aside(s, clock):
    _, failed = _part(s, clock, "01:00", ending="error", work_calls=0)
    aside = _set_aside(s)
    clock("01:30")
    spawn(s, SI, "answer the reviewer", worker_id="worker:h1", binding="glm", session_id="s2", revise=True)
    _return(s, session="s2")
    _close_out(s, clock, "02:00")
    return [((failed, aside), SI)]


def _close_out_after_the_row_reopened(s, clock):
    _part(s, clock, "01:00", ending="error", work_calls=0)
    _set_aside(s)
    s.apply({"kind": "coverage.set", "scope_item": SI, "state": "untouched"})
    _close_out(s, clock, "02:00")
    return []


def _set_aside_for_a_providers_failure_after_work(s, clock):
    _part(s, clock, "01:00", ending="no_handback", work_calls=4)
    _spawn(s, clock, "02:00", session="s2")
    ret(s, SI, ending="error", work_calls=4, session_id="s2", cause="provider")
    failed = [e["seq"] for e in s.log.events() if e["kind"] == "handler.return"]
    return [((*failed, _set_aside(s)), SI)]


def _set_aside_for_a_failure_of_the_works_before_any_call(s, clock):
    _part(s, clock, "01:00", ending="no_handback", work_calls=0)
    _set_aside(s)
    return []


def _set_aside_after_a_part_with_no_cause_recorded(s, clock):
    _part(s, clock, "01:00", ending=None, work_calls=0)
    _set_aside(s)
    return []


def _stage_begun_twice(s, clock):
    first, _ = _part(s, clock, "01:00")
    again, _ = _part(s, clock, "02:00", session="s2")
    return [((first, again), SI)]


def _written_stage_begun_twice_under_two_texts(s, clock):
    first = _spawn(s, clock, "01:00", objective="map the shares", authored=1)
    _return(s)
    again = _spawn(s, clock, "02:00", objective="map the shares, smaller batches", session="s2", authored=1)
    _return(s, session="s2")
    return [((first, again), SI)]


def _stage_resumed(s, clock):
    _part(s, clock, "01:00")
    _part(s, clock, "02:00", resume=True)
    _part(s, clock, "03:00", objective="another stage", session="s2")
    return []


def _part_without_work(s, clock):
    _, idle = _part(s, clock, "01:00", work_calls=1)
    return [((idle,), SI)]


def _parts_with_work(s, clock):
    _part(s, clock, "01:00", work_calls=2)
    _part(s, clock, "02:00", objective="another stage", session="s2", ending="error", work_calls=0)
    return []


def _part_cancelled_after_one_recorded_call(s, clock):
    _, cancelled = _part(s, clock, "01:00", ending="cancelled", work_calls=1)
    return [((cancelled,), SI)]


def _parts_whose_work_is_unrecorded(s, clock):
    _part(s, clock, "01:00", ending="cancelled", work_calls=0)          # a restart released it
    _part(s, clock, "02:00", objective="another stage", session="s2", ending=None, work_calls=0)
    _spawn(s, clock, "03:00", objective="a third", session="s3")         # running at the head
    return []


def _late_policy_decision(s, clock):
    decided = _policy_decision(s, clock, "01:00")
    clock("01:05")
    return [((decided, _close(s)), SI)]


def _prompt_policy_decision(s, clock):
    _policy_decision(s, clock, "01:00")
    _close(s)
    clock("02:00")
    gate_open(s, SI, "restart the service?", "operator")
    gate_decide(s, SI, "approved", "restart the service?", actor="operator")
    clock("03:00")                                          # the operator's decision is no policy decision
    _close(s, "restart the service?")
    return []


def _policy_decision_unsettled_past_the_deadline(s, clock):
    decided = _policy_decision(s, clock, "01:00")
    clock("01:01")
    s.apply({"kind": "journal", "category": "run", "text": "the ledger goes on"})
    return [((decided,), SI)]


def _policy_decision_still_pending(s, clock):
    _policy_decision(s, clock, "01:00")                     # read the moment it is made
    return []


def _refused_hand_back(s, clock):
    _session(s, "h1", status="done")
    s.runs.add_tool_results("h1", calls=5, errored=0, refused={"handback": 2})
    return [((), "h1")]


def _accepted_hand_back(s, clock):
    _session(s, "h1", status="done")
    s.runs.add_tool_results("h1", calls=5, errored=0, refused={"exec": 1})
    return []


def _cut_mid_turn(s, clock):
    _session(s, "h1", status="retired", retired=True, note="context 90/100", limiter="context_ceiling")
    return [((), "h1")]


def _cut_by_the_turn_timeout(s, clock):
    _session(s, "h1", status="retired", retired=True, note="turn timeout after 1800s with no event",
             limiter="turn_timeout")
    return [((), "h1")]


def _retired_between_turns(s, clock):
    _session(s, "h1", status="retired", retired=True, note="context 90/100 >= 40% of the window", limiter="retire_line")
    return []


def _turn(s, directives: int, applied: int) -> int:
    s.apply({"kind": "planner.turn", "cause": "handback", "seen_to": _seq(s), "read_to": _seq(s),
             "started_at": _seq(s), "directives": directives, "applied": applied})
    return _seq(s)


def _turn_without_directive(s, clock):
    _turn(s, 1, 1)
    return [((_turn(s, 0, 0),), None)]


def _turns_with_directives(s, clock):
    _turn(s, 2, 1)
    return []


def _steer(s, clock, refs: list[str], at: str = "01:00") -> int:
    clock(at)
    s.apply({"kind": "steer", "scope_item": SI, "text": "read these", "skill": "web-recon", "refs": refs},
            actor="planner")
    return _seq(s)


def _opener(s, clock, at: str, worker: str, opened: list) -> None:
    """A session of SI begun at `at` that opened `opened`."""
    clock(at)
    _session(s, worker, status="working")
    s.runs.set_opened(worker, opened)


def _material_left_unopened(s, clock):
    _opener(s, clock, "00:10", "h0", [("ad-methodology", "kerberos")])
    clock("00:30")
    _session(s, "h0", status="done")                       # opened it, but ended before the steer
    steered = _steer(s, clock, ["recon-map", "ad-methodology/kerberos"])
    _opener(s, clock, "01:01", "h1", [("web-recon", "recon-map")])
    return [((steered,), SI)]


def _material_opened(s, clock):
    _steer(s, clock, ["recon-map", "ad-methodology/kerberos"])
    _opener(s, clock, "01:01", "h1", [("web-recon", "recon-map"), ("ad-methodology", "kerberos")])
    return []


def _material_as_the_skills_service_resolves_it(s, clock):
    _steer(s, clock, ["web-recon", "ad-methodology/kerberos"])     # its own spine named, and another's reference
    _opener(s, clock, "01:01", "h1", [("web-recon", None), ("ad-methodology", "kerberos")])
    return []


def _facts(s, *names: str) -> None:
    s.apply({"kind": "map.upsert_host", "host": SI, "facts": [{"what": n, "value": "required"} for n in names]})


def _one_fact_under_two_keys(s, clock):
    # two URL paths whose case tells them apart are one key under the invariant's reading (the stated limit)
    _facts(s, "https://x/app", "https://x/APP", "https://x/other")
    return [((), SI)]


def _one_key_each(s, clock):
    _facts(s, "smb signing", "ldap signing", "smb signing required")
    return []


# ---------------------------------------------------------------- the planner's work

OPEN = {"kind": "facet.open", "phase": "recon", "do": "settle it", "skill": "recon", "digest": "a" * 8}
BOOKING = f"{SI}|cve-1"


def _begin(s, clock, at: str, *, session="s1", **kw) -> int:
    """A fresh session of SI that begins a stage of the row's own (its first: `unwritten`), for the planner's reading's
    `read` and the start's `why` in `kw`: its position."""
    return _spawn(s, clock, at, session=session, stage="unwritten", producer=kw.pop("producer", "handback"),
                  why=kw.pop("why", "first"), **kw)


def _facet(s, name: str = "smb-signing", per: str = "row", key: str = "", **closes) -> str:
    """A declared facet of SI about `per` `key`, closed by a fact of `name` unless `closes` says what: its id."""
    s.apply({**OPEN, "scope_item": SI, "declared": f"recon/{name}", "title": name,
             "subject": {"per": per, "key": key, "label": key}, "closes": closes or {"fact": name, "shape": "text"}})
    return next(f["id"] for f in reversed(ledger_seed.row(s, SI)["facets"]) if f.get("name") == name)


def _raw(s, kind: str, payload: dict, actor: str = "coordinator") -> int:
    """`payload` recorded past the store's admission, as an older or a faulty build might have written it, and the
    ledger folded again: its position."""
    recorded_raw(s, kind, {"kind": kind, **payload}, actor=actor)
    s.rebuild()
    return _seq(s)


def _run_end(s) -> int:
    s.apply({"kind": "run.end", "status": "done", "cause": "work", "why": "goals met"})
    return _seq(s)


def _started_without_the_reading(s, clock):
    return [((_begin(s, clock, "01:00", read="timeout"),), SI)]


def _started_beside_the_reading(s, clock):
    """A stage its hand-back named, which the planner steers once it read that hand-back."""
    _begin(s, clock, "01:00", producer="handback")
    s.apply({"kind": "steer", "scope_item": SI, "text": "look at 445 first"}, actor="planner")
    return []


def _fresh_with_no_reason(s, clock):
    return [((_spawn(s, clock, "01:00"),), SI)]


def _fresh_for_a_reason(s, clock):
    _begin(s, clock, "01:00", why="first")
    return []


def _turn_on_answered_hand_backs(s, clock):
    _part(s, clock, "01:00")
    _begin(s, clock, "01:05", session="s2")
    s.apply({"kind": "planner.turn", "cause": "handback", "seen_to": _seq(s), "read_to": _seq(s),
             "started_at": _seq(s), "batch": {"handback": 1}})
    return [((_seq(s),), None)]


def _turn_before_the_answer(s, clock):
    _, handed = _part(s, clock, "01:00")
    _begin(s, clock, "01:05", session="s2")
    s.apply({"kind": "planner.turn", "cause": "handback", "seen_to": handed, "read_to": handed,
             "started_at": handed, "batch": {"handback": 1}})
    return []


def _facet_left_at_the_end(s, clock):
    _facet(s)
    return [((_run_end(s),), SI)]


def _facet_withdrawn_before_the_end(s, clock):
    s.apply({"kind": "facet.withdraw", "scope_item": SI, "ids": [_facet(s)], "why": "condition"})
    _run_end(s)
    return []


def _closed_over_an_open_facet(s, clock):
    _facet(s)
    return [((_raw(s, "coverage.close", {"scope_item": SI, "verdict": "clean"}),), SI)]


def _closed_with_nothing_owed(s, clock):
    _raw(s, "coverage.close", {"scope_item": SI, "verdict": "clean"})
    return []


def _replaced_with_no_facet(s, clock):
    return [((_begin(s, clock, "01:00", producer="planner", read="replaced"),), SI)]


def _replaced_naming_its_facet(s, clock):
    _begin(s, clock, "01:00", producer="planner", read="replaced", facets=[_facet(s)])
    return []


def _planners_stage_on_a_superseded_hand_back(s, clock):
    _, first = _part(s, clock, "01:00")
    _, newer = _part(s, clock, "01:10", session="s2")
    kept = _raw(s, "coverage.stage", {"scope_item": SI, "how": "keep", "of": first}, actor="planner")
    return [((first, newer, kept), SI)]


def _planners_stage_on_the_last_hand_back(s, clock):
    _part(s, clock, "01:00")
    _, last = _part(s, clock, "01:10", session="s2")
    _raw(s, "coverage.stage", {"scope_item": SI, "how": "keep", "of": last}, actor="planner")
    return []


def _planners_queue_read_undirected(s, clock):
    return [((_raw(s, SPAWN, {"scope_item": SI, "objective": "o", "stop_condition": "s", "begins": True,
                              "read": "none", "from_queue": 1, "why": "first"}),), SI)]


def _wrap_up_cut_by_its_bound(s, clock):
    _spawn(s, clock, "01:00")
    ret(s, SI, ending="handback", work_calls=3, wrapup={"bound": "calls", "calls": 4})
    return [((_seq(s),), SI)]


def _wrap_up_handed_back(s, clock):
    _spawn(s, clock, "01:00")
    ret(s, SI, ending="handback", work_calls=3, wrapup={"bound": "handback", "calls": 2})
    return []


def _book(s, facet: str) -> None:
    s.apply({"kind": "helper.spawn", "role": "cve", "scope_item": SI,
             "asked": {"task": "research it", "facets": [{"id": facet, "label": "P1"}]}})


def _product_left_unresearched(s, clock):
    opened = _seq(s) + 1
    _book(s, _facet(s, "research", "product", "openssh 8.2", record="research"))
    return [((opened, _run_end(s)), SI)]


def _product_researched(s, clock):
    _book(s, _facet(s, "research", "product", "openssh 8.2", record="research"))
    s.apply({"kind": "helper.return", "id": BOOKING, "scope_item": SI, "ending": "handback", "researched": ["P1"]})
    _run_end(s)
    return []


def _product_withdrawn_before_its_row_closed(s, clock):
    s.apply({"kind": "facet.withdraw", "scope_item": SI, "why": "condition",
             "ids": [_facet(s, "research", "product", "openssh 8.2", record="research")]})
    _raw(s, "coverage.close", {"scope_item": SI, "verdict": "clean"})
    return []


def _product_opened_again_after_its_withdrawal(s, clock):
    fid = _facet(s, "research", "product", "openssh 8.2", record="research")
    s.apply({"kind": "facet.withdraw", "scope_item": SI, "why": "condition", "ids": [fid]})
    assert _facet(s, "research", "product", "openssh 8.2", record="research") == fid
    return [((_seq(s), _raw(s, "coverage.close", {"scope_item": SI, "verdict": "clean"})), SI)]


def _on(s, si: str, key: str = "openssh 8.2") -> str:
    """The lookup facet about product `key` opened on row `si`, seeded: its id."""
    seed(s, si)
    s.apply({**OPEN, "scope_item": si, "declared": "recon/research", "title": "research",
             "subject": {"per": "product", "key": key, "label": key}, "closes": {"record": "research"}})
    return ledger_seed.row(s, si)["facets"][-1]["id"]


def _look_up(s, si: str, fid: str) -> int:
    """A lookup booked for facet `fid` of row `si` that hands back its label: the position of its return."""
    s.apply({"kind": "helper.spawn", "role": "cve", "scope_item": si,
             "asked": {"task": "research it", "facets": [{"id": fid, "label": "P1"}]}})
    s.apply({"kind": "helper.return", "id": HS.bookings(s.state, si)[-1]["id"], "scope_item": si, "ending": "handback",
             "researched": ["P1"]})
    return _seq(s)


def _product_looked_up_once_for_three_hosts(s, clock):
    """One host's row names it before the lookup returned and closes after, one once it had returned."""
    _on(s, "h2")
    _look_up(s, SI, _on(s, SI))
    _on(s, "h3")
    for si in (SI, "h2", "h3"):
        _raw(s, "coverage.close", {"scope_item": si, "verdict": "clean"})
    _run_end(s)
    return []


def _product_looked_up_after_a_row_closed_over_it(s, clock):
    fid = _on(s, SI)
    _on(s, "h2")
    opened = _seq(s)
    closed = _raw(s, "coverage.close", {"scope_item": "h2", "verdict": "clean"})
    _look_up(s, SI, fid)
    _run_end(s)
    return [((opened, closed), "h2")]


def _booking_left_open(s, clock):
    _book(s, _facet(s))
    booked = _seq(s)
    return [((booked, _run_end(s)), SI)]


def _booking_ended(s, clock):
    _book(s, _facet(s))
    s.apply({"kind": "helper.return", "id": BOOKING, "scope_item": SI, "ending": "handback"})
    _run_end(s)
    return []


def _start_never_returned(s, clock):
    started = _spawn(s, clock, "01:00")
    return [((started, _run_end(s)), SI)]


def _stage_begun_again_after_a_start_never_told_it(s, clock):
    _spawn(s, clock, "01:00", begins=True)
    s.apply({"kind": "handler.return", "scope_item": SI, "status": "idle", "ending": "cancelled", "cause": "harness"})
    _part(s, clock, "02:00", session="s2")
    return []


def _starts_returned(s, clock):
    _part(s, clock, "01:00")
    _part(s, clock, "02:00", session="s2")
    _run_end(s)
    return []


def _ended_row(s, clock) -> int:
    """SI worked by one session, closed with a verdict, its listener still booked; the run's end."""
    spawn(s, SI, worker_id="worker:h1")
    s.apply({"kind": "listener.alloc", "port": 443, "handler": SI, "purpose": "shell"})
    ret(s, SI, ending="handback")
    s.apply({"kind": "coverage.close", "scope_item": SI, "verdict": "clean"})
    return _run_end(s)


def _ended_row_that_kept_its_work(s, clock):
    end = _ended_row(s, clock)
    return [((end,), SI), ((end,), SI)]


def _ended_row_reaped(s, clock):
    _ended_row(s, clock)
    s.runs.mark_reaped(["h1"])
    s.apply({"kind": "listener.release", "port": 443})
    return []


def _ended_row_whose_port_a_support_listens_on(s, clock):
    _ended_row(s, clock)
    s.runs.mark_reaped(["h1"])
    s.apply({"kind": "support.set", "id": "su-1", "job": "20270101-200934-6770ad", "nets": {"10.99.6.0/24": "up"},
             "ports": [443], "stands_on": [SI], "by": SI, "state": "up"})
    return []


_USER = {"cred": "loot/svc.txt", "type": "password", "username": "DARK\\svc", "found_on": SI}


def _user_with_no_account(s, clock):
    return [((_raw(s, "cred.set", _USER),), SI)]


def _user_typed(s, clock):
    s.apply({"kind": "cred.set", **_USER})
    return []


def _exploited(s, clock) -> int:
    """An attempt that exploited CVE-2026-0001 under a subject in words: its position."""
    _spawn(s, clock, "01:00")
    attempt(s, SI, "exploit CVE-2026-0001", "achieved", actor="worker:h1", cve="CVE-2026-0001",
            not_a_finding="a milestone of the lab")
    return _seq(s)


def _cve_stage(s, clock, cve: str) -> int:
    """The start of a CVE stage of SI whose objective, as the coordinator writes it, lists `cve`: its position."""
    listed = [{"id": cve, "exploit": "poc", "range": "< 2.4", "vetting": "follows CVE-2026-0001"}]
    return _begin(s, clock, "01:10", session="s2", producer="cve", objective=cve_stage_objective(SI, listed))


def _closed_with_every_facet_ruled_out(s, clock):
    fid = _facet(s)
    s.apply({"kind": "facet.rule", "scope_item": SI, "rule_out": [{"id": fid, "reason": "the share is not there"}]},
            actor="operator")
    return [((_raw(s, "coverage.close", {"scope_item": SI, "verdict": "clean"}),), SI)]


def _leads_row_closed_with_its_lead_ruled_out(s, clock):
    [lead] = ledger_seed.lead_rows(s, SI, ledger_seed.host_lead(s, SI, "/login"))
    s.apply({"kind": "facet.rule", "scope_item": lead, "rule_out": [{"id": "F-001", "reason": "the form is gone"}]},
            actor="operator")
    s.apply({"kind": "coverage.close", "scope_item": lead, "verdict": "exhausted_transient"})
    return []


def _cve_staged_again(s, clock):
    tried = _exploited(s, clock)
    _return(s)
    return [((tried, _cve_stage(s, clock, "CVE-2026-0001")), SI)]


def _cve_staged_once(s, clock):
    _exploited(s, clock)
    _return(s)
    _cve_stage(s, clock, "CVE-2026-0002")
    return []


def _asked(s, clock) -> None:
    """A session of SI asked a gate at 01:00, under a spend ceiling of 10 USD and a testing window that ends at 03:00."""
    s.apply_many([{"kind": "setting.set", "key": "budgets.max_cost_usd", "value": 10.0},
                  {"kind": "setting.set", "key": "roe.window", "value": {"end": "2026-11-01T03:00:00Z"}}])
    _spawn(s, clock, "01:00")
    gate_open(s, SI, STEP, "noise")


def _decided_at(s, clock, at: str) -> int:
    clock(at)
    gate_decide(s, SI, "approved", STEP)
    return _seq(s)


def _tells(s, decision: int, upto: int = 0) -> int:
    """SI's session records the read that told it `decision`, whose newest item is at `upto`: the read's position."""
    s.apply({"kind": "session.read", "scope_item": SI, "worker_id": "worker:h1", "upto": upto, "told": {STEP: decision}})
    return next(e["seq"] for e in reversed(s.log.events(0, ("session.read",))))


def _told_to_the_next_part_but_one(s, clock, *, work_calls: int) -> tuple[int, int, int]:
    """A gate a parked session asked is decided, a stage aside runs, and the session resumed after it is told: the
    positions of the decision, of that read and of its part's return, which made `work_calls`."""
    _asked(s, clock)
    _return(s, ending="parked")
    decision = _decided_at(s, clock, "01:10")
    _aside(s, clock, "01:20", "a1")
    _spawn(s, clock, "01:30", resume=True)
    return decision, _tells(s, decision), _return(s, work_calls=work_calls)


def _told_late_to_a_part_that_did_nothing(s, clock):
    return [(_told_to_the_next_part_but_one(s, clock, work_calls=0), SI)]


def _told_late_to_a_part_that_worked(s, clock):
    _told_to_the_next_part_but_one(s, clock, work_calls=3)
    return []


def _spent(s, usd: float) -> None:
    s.runs.record_usage(worker_id="h1", role="handler", binding="b", input_tokens=1, output_tokens=1, cost_usd=usd)


def _told_a_decision_made_under_the_stop(s, clock):
    _asked(s, clock)
    s.apply({"kind": "run.stop"})
    decision = _decided_at(s, clock, "01:10")
    return [((decision, _tells(s, decision)), SI)]


def _told_a_decision_beside_the_finishs_notice(s, clock):
    _asked(s, clock)
    decision = _decided_at(s, clock, "01:10")
    s.apply({"kind": "finish"}, actor="operator")
    return [((decision, _tells(s, decision, upto=_seq(s))), SI)]


def _told_a_decision_once_the_window_closed(s, clock):
    _asked(s, clock)
    decision = _decided_at(s, clock, "03:00")
    return [((decision, _tells(s, decision)), SI)]


def _told_a_decision_over_the_spend(s, clock):
    _asked(s, clock)
    _spent(s, 10.0)
    decision = _decided_at(s, clock, "01:10")
    return [((decision, _tells(s, decision)), SI)]


def _told_once_every_hold_was_lifted(s, clock):
    _asked(s, clock)
    _spent(s, 10.0)
    s.apply_many([{"kind": "run.stop"}, {"kind": "setting.set", "key": "roe.blackout",
                                         "value": [{"start": "2026-11-01T01:00:00Z", "end": "2026-11-01T01:20:00Z"}]}])
    s.apply({"kind": "finish"}, actor="operator")
    decision = _decided_at(s, clock, "01:10")
    clock("01:20")
    s.apply({"kind": "finish.withdraw", "reason": "go on"}, actor="operator")
    s.apply_many([{"kind": "run.end", "status": "stopped", "cause": "operator", "why": "stop"},
                  {"kind": "setting.set", "key": "budgets.max_cost_usd", "value": 20.0}])
    _tells(s, decision)
    return []


def _told_between_two_spend_holds(s, clock):
    _asked(s, clock)
    _spent(s, 10.0)
    decision = _decided_at(s, clock, "01:10")
    for at, cap in (("01:11", 20.0), ("01:12", 10.0)):
        clock(at)
        s.apply({"kind": "setting.set", "key": "budgets.max_cost_usd", "value": cap})
    _tells(s, decision)
    return []


def _told_between_two_blackouts_begun_alike(s, clock):
    _asked(s, clock)
    dark = [{"start": "2026-11-01T01:00:00Z", "end": "2026-11-01T02:00:00Z"}]
    s.apply({"kind": "setting.set", "key": "roe.blackout", "value": dark})
    decision = _decided_at(s, clock, "01:10")
    for at, spans in (("01:11", []), ("01:12", dark)):
        clock(at)
        s.apply({"kind": "setting.set", "key": "roe.blackout", "value": spans})
    _tells(s, decision)
    return []


def _told_in_a_blackout_made_longer(s, clock):
    _asked(s, clock)
    decision = 0
    for at, end in (("01:05", "02:00"), ("01:12", "02:30")):
        clock(at)
        s.apply({"kind": "setting.set", "key": "roe.blackout",
                 "value": [{"start": f"2026-11-01T{at}:00Z", "end": f"2026-11-01T{end}:00Z"}]})
        decision = decision or _decided_at(s, clock, "01:10")
    return [((decision, _tells(s, decision)), SI)]


CASES = [
    ("delivery-not-stale", _told_late_to_a_part_that_did_nothing),
    ("delivery-not-stale", _told_late_to_a_part_that_worked),
    ("no-decision-under-a-hold", _told_between_two_spend_holds),
    ("no-decision-under-a-hold", _told_between_two_blackouts_begun_alike),
    ("no-decision-under-a-hold", _told_in_a_blackout_made_longer),
    ("no-decision-under-a-hold", _told_a_decision_made_under_the_stop),
    ("no-decision-under-a-hold", _told_a_decision_beside_the_finishs_notice),
    ("no-decision-under-a-hold", _told_a_decision_once_the_window_closed),
    ("no-decision-under-a-hold", _told_a_decision_over_the_spend),
    ("no-decision-under-a-hold", _told_once_every_hold_was_lifted),
    ("close-out-terminal", _work_after_close_out), ("close-out-terminal", _no_work_after_close_out),
    ("close-out-terminal", _work_in_the_second_close_out_began),
    ("close-out-over-failed-row", _close_out_over_failed_row),
    ("close-out-over-failed-row", _close_out_over_a_failed_row_a_revise_stage_left_set_aside),
    ("close-out-over-failed-row", _close_out_after_the_row_reopened),
    ("failure-not-charged", _set_aside_for_a_providers_failure_after_work),
    ("failure-not-charged", _set_aside_for_a_failure_of_the_works_before_any_call),
    ("failure-not-charged", _set_aside_after_a_part_with_no_cause_recorded),
    ("stage-started-once", _stage_begun_twice), ("stage-started-once", _written_stage_begun_twice_under_two_texts),
    ("stage-started-once", _stage_resumed),
    ("stage-started-once", _stage_begun_again_after_a_start_never_told_it),
    ("parts-do-work", _part_without_work), ("parts-do-work", _parts_with_work),
    ("parts-do-work", _part_cancelled_after_one_recorded_call), ("parts-do-work", _parts_whose_work_is_unrecorded),
    ("policy-decision-prompt", _late_policy_decision), ("policy-decision-prompt", _prompt_policy_decision),
    ("policy-decision-prompt", _policy_decision_unsettled_past_the_deadline),
    ("policy-decision-prompt", _policy_decision_still_pending),
    ("hand-back-accepted", _refused_hand_back), ("hand-back-accepted", _accepted_hand_back),
    ("no-mid-turn-cut", _cut_mid_turn), ("no-mid-turn-cut", _cut_by_the_turn_timeout),
    ("no-mid-turn-cut", _retired_between_turns),
    ("planner-turn-yields", _turn_without_directive), ("planner-turn-yields", _turns_with_directives),
    ("material-opened", _material_left_unopened), ("material-opened", _material_opened),
    ("material-opened", _material_as_the_skills_service_resolves_it),
    ("one-key-per-fact", _one_fact_under_two_keys), ("one-key-per-fact", _one_key_each),
    ("start-follows-reading", _started_without_the_reading), ("start-follows-reading", _started_beside_the_reading),
    ("fresh-for-a-reason", _fresh_with_no_reason), ("fresh-for-a-reason", _fresh_for_a_reason),
    ("turn-reads-a-batch", _turn_on_answered_hand_backs), ("turn-reads-a-batch", _turn_before_the_answer),
    ("facets-disposed", _facet_left_at_the_end), ("facets-disposed", _facet_withdrawn_before_the_end),
    ("no-close-over-owed-facets", _closed_over_an_open_facet),
    ("no-close-over-owed-facets", _closed_with_nothing_owed),
    ("replaced-stage-names-facets", _replaced_with_no_facet),
    ("replaced-stage-names-facets", _replaced_naming_its_facet),
    ("directive-bounds", _planners_stage_on_a_superseded_hand_back),
    ("directive-bounds", _planners_stage_on_the_last_hand_back),
    ("directive-bounds", _planners_queue_read_undirected), ("directive-bounds", _closed_with_every_facet_ruled_out),
    ("directive-bounds", _leads_row_closed_with_its_lead_ruled_out),
    ("wrap-up-hands-back", _wrap_up_cut_by_its_bound), ("wrap-up-hands-back", _wrap_up_handed_back),
    ("products-researched", _product_left_unresearched), ("products-researched", _product_researched),
    ("products-researched", _product_withdrawn_before_its_row_closed),
    ("products-researched", _product_opened_again_after_its_withdrawal),
    ("products-researched", _product_looked_up_once_for_three_hosts),
    ("products-researched", _product_looked_up_after_a_row_closed_over_it),
    ("bookings-end", _booking_left_open), ("bookings-end", _booking_ended),
    ("starts-returned", _start_never_returned), ("starts-returned", _starts_returned),
    ("ended-rows-hold-nothing", _ended_row_that_kept_its_work), ("ended-rows-hold-nothing", _ended_row_reaped),
    ("ended-rows-hold-nothing", _ended_row_whose_port_a_support_listens_on),
    ("accounts-typed", _user_with_no_account), ("accounts-typed", _user_typed),
    ("cve-not-staged-again", _cve_staged_again), ("cve-not-staged-again", _cve_staged_once),
]


@pytest.mark.parametrize(("invariant", "case"), CASES, ids=[c.__name__.strip("_") for _, c in CASES])
def test_an_invariant_locates_each_breach_by_the_records_that_make_it_and_finds_none_where_it_holds(
        tmp_path, clock, invariant, case):
    s = seed(mk(tmp_path), SI)
    expected = case(s, clock)
    assert _located(s, invariant) == expected


# ---------------------------------------------------------------- what the ledger does not record, counted apart


def test_a_second_lookup_of_a_product_is_a_figure_and_one_a_reopen_asked_for_is_not_counted_as_repeated(tmp_path, clock):
    """The time to research is counted per product, from its first opening on any row to its first lookup."""
    s = seed(mk(tmp_path), SI)
    clock("01:00")
    fids = {si: _on(s, si) for si in (SI, "h2")}
    clock("01:10")
    _look_up(s, "h2", fids["h2"])
    clock("01:20")
    _on(s, "h3")
    _on(s, "h3", "nginx 1.26.2")

    def figures() -> tuple:
        got = _reading(s, "products-researched")
        assert got.breaches == ()
        f = got.figures
        return (f["products"], f["researched"], f["pending"], f["lookups_per_product"]["max"], f["repeated"],
                f["open_to_research_s"]["sum"])
    assert figures() == (2, 1, 1, 1, 0, 600)
    _look_up(s, SI, fids[SI])
    assert figures() == (2, 1, 1, 2, 1, 600)
    s.apply({"kind": "facet.rule", "scope_item": SI, "reopen": [{"id": fids[SI], "reason": "look it up again"}]},
            actor="operator")
    _look_up(s, SI, fids[SI])
    assert figures() == (2, 1, 1, 3, 1, 600)


def test_a_decision_is_pending_until_the_deadline_and_overdue_after_it(tmp_path, clock):
    s = seed(mk(tmp_path), SI)
    _policy_decision(s, clock, "01:00")
    assert _reading(s, "policy-decision-prompt").figures["pending"] == 1
    clock("01:01")
    s.apply({"kind": "journal", "category": "run", "text": "the ledger goes on"})
    figures = _reading(s, "policy-decision-prompt").figures
    assert (figures.get("pending"), figures["overdue"]) == (None, 1)


def test_each_decision_is_told_by_the_read_that_names_it_and_one_no_read_named_ended_untold(tmp_path, clock):
    """One read tells the decisions of two gates of its row, one of them recorded again with its outcome; the third gate
    closes with no read of it."""
    s = seed(mk(tmp_path), SI)
    _asked(s, clock)
    others = ("read the mailbox", "restart the service")
    for step in others:
        gate_open(s, SI, step, "noise")
    first = _decided_at(s, clock, "01:10")
    for step in others:
        gate_decide(s, SI, "approved", step)
    s.apply({"kind": "gate.decide", "scope_item": SI, "status": "approved", "next_step": others[0], "outcome": "done"})
    s.apply({"kind": "session.read", "scope_item": SI, "worker_id": "worker:h1", "upto": 0,
             "told": {STEP: first, others[0]: _seq(s)}})
    _close(s, others[1])
    figures = _reading(s, "policy-decision-prompt").figures
    assert (figures["decisions"], figures["told"], figures["ended"]) == (3, 2, 1)
    assert _reading(s, "delivery-not-stale").figures == {"told": 2, "unknown_work": 0}


def test_a_decision_told_in_a_text_on_its_way_as_a_hold_began_is_listed_apart(tmp_path, clock):
    """The read is recorded once its text reached the session: nothing it held was recorded under the stop, so the
    ledger does not say whether the read was made under it."""
    s = seed(mk(tmp_path), SI)
    _asked(s, clock)
    decision = _decided_at(s, clock, "01:10")
    s.apply({"kind": "run.stop"})
    read = _tells(s, decision)
    got = _reading(s, "no-decision-under-a-hold")
    assert got.breaches == () and got.figures == {"told": 1, "unplaced": [f"#{decision}/#{read}"]}


def test_parts_whose_work_is_unrecorded_are_counted_apart(tmp_path, clock):
    s = seed(mk(tmp_path), SI)
    _parts_whose_work_is_unrecorded(s, clock)
    assert _reading(s, "parts-do-work").figures == {"parts": 3, "unrecorded": 2, "no_return": 1}


def test_material_opened_only_by_a_session_open_across_the_steer_is_ambiguous(tmp_path, clock):
    s = seed(mk(tmp_path), SI)
    _opener(s, clock, "00:30", "h1", [("web-recon", "recon-map")])     # still open as the steer comes
    _steer(s, clock, ["web-recon/recon-map"])
    reading = _reading(s, "material-opened")
    assert (reading.breaches, reading.figures) == ((), {"attached": 1, "ambiguous": 1})


def test_a_name_the_ledger_cannot_resolve_is_credited_to_neither_reading_and_a_piece_counts_once(tmp_path, clock):
    """A bare name other than the steer's skill is its skill's reference or the spine of the skill of that name: a
    session opening the spine proves neither. The same reference named bare and qualified is one piece."""
    s = seed(mk(tmp_path), SI)
    _steer(s, clock, ["ad-methodology", "recon-map", "web-recon/recon-map"])
    _opener(s, clock, "01:01", "h1", [("ad-methodology", None), ("web-recon", "recon-map")])
    reading = _reading(s, "material-opened")
    assert (reading.breaches, reading.figures) == ((), {"attached": 2, "opened": 1, "unresolved": 1})


def test_a_session_killed_before_it_recorded_what_it_opened_is_reported_unknown(tmp_path, clock):
    """The reader holds a session row without a record of what it opened as unknown, never as one that opened
    nothing."""
    s = seed(mk(tmp_path), SI)
    _steer(s, clock, ["web-recon/recon-map"])
    clock("01:01")
    _session(s, "h1", status="working")
    reading = _reading(s, "material-opened")
    assert (reading.breaches, reading.figures) == ((), {"attached": 1, "unknown": 1})


def test_a_session_that_opened_nothing_records_so(tmp_path, clock):
    s = seed(mk(tmp_path), SI)
    _steer(s, clock, ["web-recon/recon-map"])
    _opener(s, clock, "01:01", "h1", [])
    assert _located(s, "material-opened") == [((_seq(s),), SI)]


# ---------------------------------------------------------------- the invariants that measure


def test_a_stage_is_known_by_its_marker_and_a_fresh_session_that_goes_on_with_it_is_another_of_its_sessions(
        tmp_path, clock):
    """A second fresh session that goes on with a stage, its first retired, counts as that stage's even under another
    objective text; a resumed part counts no fresh session."""
    s = seed(mk(tmp_path), SI)
    begun = _begin(s, clock, "01:00", objective="map the host")
    _return(s, ending="retired")
    again = _spawn(s, clock, "01:10", objective="map the host, go on", session="s2", why="retired")
    _return(s, session="s2")
    _spawn(s, clock, "01:20", session="s2", resume=True)
    assert _located(s, "stage-started-once") == [((begun, again), SI)]
    figures = _reading(s, "fresh-sessions-per-stage").figures
    assert (figures["stages"], figures["stages_by_marker"], figures["fresh_sessions"], figures["resumed_parts"],
            figures["fresh_by_why"]) == (1, 1, 2, 1, {"first": 1, "retired": 1})


def test_a_stage_a_resume_begins_is_a_stage_and_a_stage_aside_is_none(tmp_path, clock):
    """A fresh session and two resumes of it begin three stages; a fresh session of a stage aside is counted apart."""
    s = seed(mk(tmp_path), SI)
    _begin(s, clock, "01:00")
    _return(s)
    for at in ("01:10", "01:20"):
        _spawn(s, clock, at, resume=True, authored=_seq(s))
        _return(s)
    _aside(s, clock, "01:30", "a1")
    figures = _reading(s, "fresh-sessions-per-stage").figures
    assert (figures["stages"], figures["stages_by_marker"], figures["fresh_sessions"], figures["fresh_aside"],
            figures["per_stage"]) == (3, 3, 1, 1, 0.33)
    assert _located(s, "stage-started-once") == []


def test_a_stage_aside_ends_no_wait_and_a_row_still_waiting_is_reported_with_its_position_and_age(tmp_path, clock):
    """A row's wait runs from its hand-back to its own next stage, or to the ledger's end; a stage aside ends none."""
    s = seed(mk(tmp_path), SI)
    _begin(s, clock, "01:00")
    handed = _return(s)
    _aside(s, clock, "01:10", "a1")
    started = _begin(s, clock, "02:30", session="s2", why="ending")
    again = _return(s, session="s2")
    _aside(s, clock, "03:00", "a2")
    clock("03:30")
    s.apply({"kind": "journal", "category": "operator", "text": "the ledger's last record"})
    figures = _reading(s, "eligible-rows-served").figures
    assert (figures["longest_s"], figures["row"], figures["from_seq"], figures["to_seq"]) == (
        5400, SI, handed, started)
    assert figures["waiting_at_end"] == {SI: {"from_seq": again, "age_s": 3600, "gated": False}}


@pytest.mark.parametrize("released", [False, True])
def test_a_row_the_operator_holds_waits_for_nothing_until_he_releases_it(tmp_path, clock, released):
    """RP-28: the wait of a row held by the operator counts from its release (here ninety minutes, 03:00 to 04:30)."""
    s = seed(mk(tmp_path), SI)
    _begin(s, clock, "01:00")
    clock("01:30")
    s.apply(gate := GT.hold_gate(SI), actor="operator")
    _return(s)
    clock("02:00")
    s.apply({"kind": "coverage.set", "scope_item": SI, "prioritised": True}, actor="operator")
    assert _reading(s, "eligible-rows-served").figures["waiting_at_end"] == {}
    if released:
        clock("03:00")
        s.apply({"kind": "gate.decide", "scope_item": SI, "next_step": gate["next_step"], "status": "approved",
                 "choice": GT.GO_ON}, actor="operator")
        at = _seq(s)
        waiting = _reading(s, "eligible-rows-served").figures["waiting_at_end"]
        assert waiting == {SI: {"from_seq": at, "age_s": 0, "gated": False}}
        started = _begin(s, clock, "04:30", session="s2", why="ending")
        figures = _reading(s, "eligible-rows-served").figures
        assert (figures["longest_s"], figures["from_seq"], figures["to_seq"], figures["gated"]) == (5400, at, started, 0)


TYPED = ("fresh-for-a-reason", "replaced-stage-names-facets", "no-close-over-owed-facets", "directive-bounds",
         "steer-lives-with-stage", "bookings-end", "accounts-typed", "cve-not-staged-again", "turn-reads-a-batch")


COMPARED = ("stage-started-once", "bookings-end", "starts-returned", "ended-rows-hold-nothing", "one-hold-a-row")


def test_a_run_killed_after_any_write_and_run_again_breaches_none_of_the_comparisons_invariants(tmp_path):
    """Killed after each write and run again, each ledger ends with every start returned once, every booking ended and
    nothing held by an ended row."""
    def script(role: str, call: dict) -> dict:
        if role != "handler":
            return _clean_handler(role, call)
        if call["objective"].startswith("work the web"):
            return handback("done", coverage_verdict="clean")
        return handback("mapped", next_objective="work the web", next_stop_condition="done", emit=[
            {"kind": "helper.spawn", "role": "scout", "scope_item": SI, "asked": {"task": "sweep"}},
            {"kind": "listener.alloc", "port": 443, "handler": SI, "purpose": "shell"}])
    d = lab(tmp_path)
    live = kills(d, tmp_path / "kills", lambda: run_to_end(d, FakeRuntime(script)))
    wrong = {}
    for k in live:
        assert run_to_end(k.dir, FakeRuntime(script)) == "done", k.after
        with EventStore(k.dir) as s:
            readings = {r.invariant.id: r.breaches for r in INV.read(INV.recorded(s))}
        if found := {i: readings[i] for i in COMPARED if readings[i]}:
            wrong[k.after, k.dir.name] = found
    assert not wrong


def test_a_ledger_the_new_build_writes_breaches_none_of_the_typed_invariants(tmp_path):
    d = lab(tmp_path)
    c = coordinator(d, FakeRuntime(_clean_handler), DELIV)
    assert run_coordinator(c) == "done"
    readings = {r.invariant.id: r for r in INV.read(INV.recorded(c.store))}
    assert {i: readings[i].breaches for i in TYPED} == dict.fromkeys(TYPED, ())
    assert "unrecorded" not in readings["fresh-sessions-per-stage"].figures["fresh_by_why"]
    assert readings["fresh-for-a-reason"].figures["fresh"] > 0
