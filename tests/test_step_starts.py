"""Each kind of step makes the start its row of `owed.KINDS` states: who produced it, what its stage is to the row's
own, whether it begins one, what the planner's reading came to and what the spawn allowance counts. Every start is
made by `stages.start_step` on a row that owes the step."""
import asyncio
from collections.abc import Callable
from typing import NamedTuple, get_args

import pytest
from fixtures.coordinator import (
    DELIV,
    SI,
    FakeRuntime,
    add_finding,
    code_audit,
    coordinator,
    handback,
    handler_script,
    lab,
    steer,
)
from fixtures.ledger_seed import (
    as_worker,
    attempt_event,
    cve_fact,
    helper_session,
    host_lead,
    lead_rows,
    seed,
)
from fixtures.owed_ledgers import OWN, REPO, session

from magi.coordinator import owed as OW
from magi.coordinator import stages as ST
from magi.engagement.profile import StepKind
from magi.state import EventStore

NAMED = {"next_objective": "read the share", "next_stop_condition": "read"}
REMOVES = {**NAMED, "next_cleanup": ["cl-1"]}
PARKED = {"ending": "parked"}
OWED = {"stage": "aside", "producer": "owed"}
SHELL = {"kind": "cleanup.add", "what": "a shell", "where": SI, "cleanup_kind": "c2-session", "owner": "us"}
LEAD = f"{SI}#f-001"

type Build = Callable[[EventStore], None]


class Start(NamedTuple):
    """What a start's record says, and what the run's spawn allowance counts it as."""
    producer: str
    stage: str | None = "unwritten"      # `written`: a stage a record wrote, named by its position
    begins: bool = True
    keeps: str | None = None             # what keeps the row's state
    read: str | None = "none"            # no planner directs
    counted: int = 1


ON = Start("course", None, begins=False, read=None, counted=0)


def _aside(kind: str, *, keeps: bool = True, counted: int = 1) -> Start:
    return Start(kind, "aside", False, kind if keeps else None, None, counted)


def _written(by: str, read: str = "none") -> Start:
    return Start(by, "written", read=read)


def _during(*evs: dict) -> Callable[[EventStore, str], None]:
    def record(s: EventStore, worker: str) -> None:
        for ev in evs:
            as_worker(s, ev, worker)
    return record


def _ends(end: dict, stage: dict = OWN, *evs: dict, staged: bool = False, steered: bool = False) -> Build:
    """The row's one session, of `stage`, recorded `evs` and came to `end`; then the operator wrote the next stage
    (`staged`) or steered the row (`steered`)."""
    def build(s: EventStore) -> None:
        session(s, SI, 1, stage, end, lambda w: _during(*evs)(s, w))
        if staged:
            s.apply({"kind": "coverage.stage", "scope_item": SI, "how": "replace", "objective": "read the mail",
                     "stop_condition": "read"}, actor="operator")
        if steered:
            steer(s, SI, "look at the mail host")
    return build


def _revise(s: EventStore) -> None:
    _ends({})(s)
    add_finding(s, verdict="revise")


def _cve(s: EventStore) -> None:
    _ends({})(s)
    helper_session(s, "cve", SI, "cve-1")
    as_worker(s, cve_fact(SI, "CVE-2021-41773"), "worker:cve-1")


def _facet(s: EventStore) -> None:
    s.apply({"kind": "facet.open", "scope_item": SI, "declared": "web-recon/vhosts", "subject": {"per": "row"},
             "closes": {"fact": "vhosts", "shape": "names"}, "title": "vhosts", "phase": "recon", "do": "read it",
             "skill": "web-recon", "digest": "0" * 8}, actor="coordinator")
    _ends({})(s)


def _spent(s: EventStore, si: str = SI) -> None:
    """A steer reached the stage a hand-back of row `si` named, whose own hand-back named none."""
    def told(worker: str) -> None:
        steer(s, si, "look at the mail host")
        s.apply({"kind": "session.read", "scope_item": si, "worker_id": worker, "upto": s.state["last_seq"]})
    session(s, si, 1, OWN, NAMED)
    session(s, si, 2, {"authored": s.state["stages"][0]["at"], "producer": "handback"}, {}, told)


def _lead(s: EventStore) -> None:
    lead_rows(s, SI, host_lead(s, SI, "/login?user"))


def _spent_lead(s: EventStore) -> None:
    """The stage of the lead's row is spent, the lead ruled out, and a steer reopens the row's work."""
    _lead(s)
    _spent(s, LEAD)
    s.apply({"kind": "facet.rule", "scope_item": LEAD, "rule_out": [{"id": "F-001", "reason": "the form is gone"}]},
            actor="operator")
    steer(s, LEAD, "look once more")


def _unremoved(s: EventStore) -> None:
    """The stage that removes the shell a session left handed back with the shell in place."""
    _ends(REMOVES, OWN, SHELL)(s)
    session(s, SI, 2, {"authored": s.state["stages"][0]["at"], "producer": "cleanup", "cleanup": ["cl-1"]}, {})


def _met(end: dict) -> Build:
    """The row's session left a shell and came to `end`, and the goals are met."""
    def build(s: EventStore) -> None:
        _ends(end, OWN, SHELL)(s)
        s.apply({"kind": "goal.set", "goal_kind": "result", "text": "the flag is read"}, actor="operator")
        s.apply({"kind": "goal.met", "id": "G-1", "note": "read"}, actor="operator")
    return build


def _consolidation(s: EventStore) -> None:
    session(s, REPO, 1, OWN, {"coverage_verdict": "clean"})
    for n in (1, 2):
        s.apply({"kind": "finding.add", "title": f"f{n}", "severity": "low", "draft": f"findings/{n}.md",
                 "artifact": f"findings/{n}.md", "scope_item": REPO, "root_cause": f"rc{n}"})
        s.apply({"kind": "finding.review", "id": s.state["findings"][-1]["id"], "verdict": "accept", "note": "ok"})
    s.apply({"kind": "coverage.close", "scope_item": REPO})


def _lost(s: EventStore) -> None:
    """A tunnel that the row answers for lost its agent, and a row behind it waits."""
    seed(s, "10.99.6.3")
    s.apply({"kind": "support.set", "id": "su-1", "job": "20270101-200934-6770ad", "nets": {"10.99.6.0/24": "down"}, "by": SI})


# a case: its name, the step the row owes, the ledger, the starts that step makes one after the other, the row
CASES: list[tuple[str, StepKind, Build, list[Start], str]] = [
    ("repair", "repair", _lost, [_aside("repair")], SI),
    ("records", "records", _ends({}, OWN, attempt_event(SI, "login", "achieved")), [_aside("owed", keeps=False)], SI),
    ("waited", "waited", _ends({**NAMED, "waiting_for": "session"}), [_written("handback")], SI),
    ("told", "told", _ends(PARKED, steered=True), [ON], SI),
    ("told aside", "told", _ends(PARKED, OWED, steered=True), [_aside("owed", keeps=False, counted=0)], SI),
    ("told queued", "told", _ends({"ending": "rate_limited", "cause": "provider"}, staged=True, steered=True),
     [_written("operator", "replaced")], SI),
    ("revise", "revise", _revise, [_aside("revise", counted=0)], SI),
    ("directed", "directed", _ends(NAMED), [_written("handback")], SI),
    ("directed by the operator", "directed", _ends({}, staged=True), [_written("operator", "replaced")], SI),
    ("directed cleanup", "directed", _ends(REMOVES), [_written("cleanup")], SI),
    ("course", "course", _ends({"ending": "retired"}), [ON], SI),
    ("again", "again", _ends({"waiting_for": "session"}), [Start("again")], SI),
    ("first", "first", lambda s: None, [Start("first")], SI),
    ("first of a lead", "first", _lead, [Start("facets", read=None)], LEAD),
    ("cve", "cve", _cve, [Start("cve"), Start("again")], SI),
    ("facets", "facets", _facet, [Start("facets"), Start("again")], SI),
    ("retry", "retry", _ends({}), [Start("again")], SI),
    ("retry cleanup", "retry", _unremoved, [_written("cleanup")], SI),
    ("retry spent", "retry", _spent, [Start("replacement")], SI),
    ("retry spent of a lead", "retry", _spent_lead, [Start("facets")], LEAD),
    ("consolidation", "consolidation", _consolidation, [_aside("consolidation")], REPO),
    ("cleanup", "cleanup", _met({}), [_aside("cleanup")], SI),
    ("cleanup queued", "cleanup", _met(REMOVES), [_written("cleanup")], SI),
]


async def _made(d, si: str, kind: StepKind, n: int) -> list[Start]:
    """The `n` starts row `si` makes for a step of `kind`, each session handing back nothing new."""
    c, out = coordinator(d, FakeRuntime(handler_script(handback("nothing new"))[0]), DELIV, type_goals=True), []
    for _ in range(n):
        with c.store.borrowed() as (st, mp):
            step, used = OW.step(ST.read_of(c, st, mp, closes_out=True), si, c.work.order), st["control"]["spawns_used"]
        assert step is not None and step.kind == kind
        ST.start_step(c, si, step)
        assert si in c.running
        e = c.store.log.scoped(si, ("handler.spawn",)) or {}
        out.append(Start(e["producer"], "written" if e.get("authored") is not None else e.get("stage"),
                         bool(e.get("begins")), "revise" if e.get("revise") else e.get("reason"), e.get("read"),
                         c.store.state["control"]["spawns_used"] - used))
        await c.effects.drain(None)
    c.close()
    return out


@pytest.mark.parametrize(("kind", "build", "starts", "si"), [c[1:] for c in CASES], ids=[c[0] for c in CASES])
def test_a_step_makes_the_start_of_its_kind(tmp_path, kind, build, starts, si):
    d = code_audit(tmp_path) if si == REPO else lab(tmp_path, type_="client", mode="auto")
    with seed(d, REPO if si == REPO else SI) as s:
        build(s)
    assert asyncio.run(_made(d, si, kind, len(starts))) == starts


def test_every_kind_of_step_that_starts_a_session_has_a_case():
    assert {kind for _, kind, *_ in CASES} == set(get_args(StepKind)) - {"review", "close"}
