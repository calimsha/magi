"""`ChainWalk.run`: when it asks whether a session may start, which endings move a scout's or a helper's work on, what
keeps close-out's reporter from starting, and how the rows of one pass spread over a chain whose providers are capped."""
import asyncio
from datetime import UTC, datetime, timedelta
from typing import get_args

import pytest
from fixtures.coordinator import (
    CFG,
    FakeRuntime,
    calls_of,
    coordinator,
    decide,
    handback,
    hold_target,
    lab,
    own_cfg,
)
from fixtures.coordinator_gates import _spend
from fixtures.engyaml import amend_engagement
from fixtures.ledger_seed import seed
from fixtures.wait import eventually

from magi.coordinator import admission as AD
from magi.coordinator import closeout as CO
from magi.coordinator import helpers as H
from magi.coordinator.capacity import Capacity
from magi.coordinator.chain import ChainWalk, Failed, ended
from magi.engagement.deliverables import deliverable_set
from magi.runtime.base import Usage
from magi.runtime.ending import Ending, WorkResult
from magi.state.holds import FINISH, SPEND, STOP, WINDOW, Asker
from magi.state.models import Cause

REVIEWERS = ["opus", "mistral-large"]             # the head of the frozen reviewer chain


@pytest.mark.parametrize("refused", [None, 1, 2], ids=lambda n: f"refused at ask {n}" if n else "admitted")
def test_the_admission_is_asked_before_each_pick(refused):
    """Each session of a walk is asked for before its binding is picked; a refusal ends the walk there, with what its
    last session came to."""
    seen: list[str] = []
    cap = Capacity(CFG, lambda m: None)
    no = AD.Refusal(STOP)

    def refusal() -> AD.Refusal | None:
        seen.append("asked")
        return no if seen.count("asked") == refused else None

    async def session(binding: str, reserved: bool) -> Failed[str]:
        seen.append(binding)
        return Failed(Ending.ERROR, f"broke on {binding}")

    walk = ChainWalk(cap, "reviewer", lambda hop: seen.append(f"hop to {hop['binding']}"))
    came = asyncio.run(walk.run(session, label="review", log=lambda m: None, sessions=2, refusal=refusal))
    first, second = REVIEWERS
    whole = ["asked", first, "asked", f"hop to {second}", second]
    asks = [n for n, x in enumerate(whole) if x == "asked"]
    assert seen == (whole if refused is None else whole[:asks[refused - 1] + 1])
    assert came.refused is (None if refused is None else no) and not came.no_binding
    assert came.result == {None: f"broke on {second}", 1: None, 2: f"broke on {first}"}[refused]


STOPPED = {"refusal", "empty_turn", "billing"}
INFRASTRUCTURE = {"unavailable", "resume_failed", "not_started"}


@pytest.mark.parametrize("asker", [Asker.SCOUT, Asker.RESCOUT, Asker.HELPER, Asker.RESEARCH], ids=lambda a: a.name)
def test_a_scout_moves_on_after_an_ending_nobody_of_the_works_made_and_a_helper_only_when_its_binding_stopped_it(asker):
    """Both move on when the binding stopped the session. A scout also does when the cause is neither the work's nor
    the operator's and the infrastructure did not end it."""
    scout = asker in (Asker.SCOUT, Asker.RESCOUT)
    for ending in Ending:
        for cause in get_args(Cause):
            r = WorkResult("w", "cve", "glm", "s", ending, None, Usage(), 1, journal=["exec(id) → uid=0"], cause=cause)
            moves = ending.value in STOPPED or (
                scout and cause not in ("work", "operator") and ending.value not in INFRASTRUCTURE)
            assert ended(asker, r) == (Failed(ending, r, journal=r.journal) if moves else r), (ending, cause)


@pytest.mark.parametrize(("hold", "starts"), [(WINDOW, True), (SPEND, True), (FINISH, True), (STOP, False)])
def test_close_outs_reporter_is_kept_from_starting_by_the_stop_alone(tmp_path, monkeypatch, hold, starts):
    """KL-38: the reporter asks no admission. It starts past the window, over the spend and under the operator's
    finish, and not once a stop is recorded."""
    now = datetime(2026, 10, 10, 9, 0, tzinfo=UTC)
    d = amend_engagement(lab(tmp_path, budgets={"max_cost_usd": 10}),
                         roe={"window": {"end": (now + timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")}})
    rt = FakeRuntime(lambda role, call: handback("written"))
    c = coordinator(d, rt, clock=lambda: now + timedelta(hours=2 if hold == WINDOW else 0))
    if hold == SPEND:
        _spend(d, 10.0)
    elif hold == FINISH:
        seed(c.store, "10.0.0.5")
        c.store.apply({"kind": "finish", "note": "the test ended"}, actor="operator")
    elif hold == STOP:
        c.apply({"kind": "run.stop", "why": "stop", "now": False})
    refused = AD.refusal(c, AD.Start(Asker.REVIEW))
    assert refused is not None and refused.why == hold              # it holds another start of the run

    def asked(*_a):
        raise AssertionError("the reporter asked the admission")
    monkeypatch.setattr(AD, "refusal", asked)
    dset = deliverable_set(c.work, c.eng.deliverable, c.store.state)
    docs = [x for x in dset.docs if x.name == "analysis.md"]

    async def write():
        shared = CO._Shared(dset, "", asyncio.Semaphore(1), {})
        return await CO._write(c, shared, docs, {}, lambda e: None, revise=False)
    author, why, _, _ = asyncio.run(write())
    c.close()
    assert (len(calls_of(rt, "reporter")), author, why) == ((1, "sonnet", None) if starts else (0, None, CO.STOPPED))


ROWS = ("10.0.0.5", "10.0.0.6", "10.0.0.7")


def _capped_rows(tmp_path, fallback: list[str], script, **mistral):
    """A coordinator over ROWS with a place for each, whose handlers and cve helpers run on `glm`, then `fallback`, and
    whose provider `mistral` is declared as given; and its runtime."""
    d = lab(tmp_path, hosts=ROWS, budgets={"max_concurrent_handlers": len(ROWS)})
    seed(d, *ROWS).close()
    rt = FakeRuntime(script)
    cfg = own_cfg(rt)
    for role in ("handler", "cve"):
        cfg["roles"][role] = {"binding": "glm", "fallback": fallback}
    cfg["runtime"]["providers"] = {"mistral": mistral}
    return coordinator(d, rt), rt


@pytest.mark.parametrize(("fallback", "mistral", "on"), [
    (["mistral-large", "opus"], {"rate_limit": "model", "max_sessions": 1}, ["glm", "mistral-large", "opus"]),
    (["mistral-large", "opus"], {"rate_limit": "account", "max_sessions": 2}, ["glm", "glm", "opus"]),
    ([], {"max_sessions": 1}, ["glm", "glm", "glm"]),                # a single provider: it leaves no row without a session
    (["mistral-large", "opus"], {}, ["glm", "glm", "glm"]),          # unset
], ids=["by model", "by account", "one provider", "unset"])
def test_the_rows_that_start_in_one_pass_spread_over_the_chain(tmp_path, fallback, mistral, on):
    """Each start counts before the next one's pick. A chain whose every binding is full still has one for a helper."""
    c, rt = _capped_rows(tmp_path, fallback, lambda role, call: handback("done"), **mistral)
    holds = [hold_target(rt, si) for si in ROWS]

    async def one_pass() -> None:
        await c.tick()
        await eventually(lambda: len(rt.calls) == len(ROWS))
        assert H.refusal(c, ROWS[0], "cve") is None
        for held in holds:
            held.set()
        await asyncio.gather(*c.workers.values())
    asyncio.run(one_pass())
    c.close()
    assert calls_of(rt, "handler", "binding") == on


def test_a_session_that_goes_on_after_its_gate_stays_on_its_binding_though_that_is_full(tmp_path):
    parked = {"status": "parked", "gate": ("state-change", "write marker")}
    c, rt = _capped_rows(tmp_path, ["opus"], lambda role, call: handback("done") if call["resume"] else parked,
                         max_sessions=1)
    first, others = ROWS[0], [hold_target(rt, si) for si in ROWS[1:]]

    async def passes() -> None:
        await c.tick()
        await eventually(lambda: len(rt.calls) == len(ROWS) and first not in c.running)
        c.capacity.reserve("glm")                       # another session took the place it left
        decide(c.store, first, "approved")
        await c.tick()
        await eventually(lambda: len(rt.calls) > len(ROWS))
        for held in others:
            held.set()
        await asyncio.gather(*c.workers.values())
    asyncio.run(passes())
    c.close()
    assert [(x["binding"], bool(x["resume"])) for x in rt.calls if x["scope_item"] == first] == [("glm", False), ("glm", True)]
