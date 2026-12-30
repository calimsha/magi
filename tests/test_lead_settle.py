"""The operator picks a lead about a host in a run that only looks (`lead.pick`, `roe.depth: recon`): its row,
the one scout that ends the host's leads, and what no other scout may conclude. The ledger and the coordinator
are real, the sessions scripted."""
import asyncio
import re
from collections.abc import Callable
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from fixtures.commands import operator_ctx
from fixtures.coordinator import FakeRuntime, coordinator, handback, own_cfg, said_of, verdicts
from fixtures.engyaml import amend_engagement, scoped
from fixtures.ledger_seed import as_worker, helper_session, on_a_line
from fixtures.runtime import fake_hub  # noqa: F401  (autouse: an in-memory hub serves the tools)
from fixtures.scope import scope_check
from fixtures.worker import async_text_caller, context_of, mcp_over, text_caller

from magi.commands import CommandError, execute
from magi.coordinator import tracking as TK
from magi.coordinator.loop import Coordinator
from magi.mcp.refusal import ToolRefused
from magi.mcp.worker import build_worker_mcp
from magi.runtime.prompt import SCOUT_LEAD
from magi.state import EventStore, Refused
from magi.state import facets as FC
from magi.state import findings as F
from magi.state import gate_ask as GA
from magi.state import gates as GT
from magi.state import lifecycle as LC
from magi.state import picks as PK
from magi.state import tracks as TR
from magi.state.modes import MODES
from magi.state.views import viewed

RANGE, HOST, OTHER, UNSEEN = "10.0.0.0/28", "10.0.0.3", "10.0.0.4", "10.0.0.9"
ROW = f"{HOST}#f-001"
STAGES = {"skill": "external-methodology", "refs": ["asm-inventory"], "objective_inventory": ["census {item}"],
          "stop_inventory": ["names probed"]}
LEAD = {"kind": "lead.add", "scope_item": RANGE, "host": HOST, "topic": "other", "name": "open export",
        "claim": "the export page answers anyone with a list of invoices", "saw": "a link to /export in the front page"}
DRAFT = f"findings/{ROW}-export.md"
FINDING = {"kind": "finding.add", "title": "The export answers anyone", "severity": "medium", "draft": DRAFT, "artifact": DRAFT,
           "root_cause": "missing-authz-export", "scope_item": ROW, "facet": "F-001",
           "proof": {"kind": "exec_marker", "ref": "job-1", "marker": "invoice-7781", "shows": "reached"}}
DEAD = {"kind": "deadend.add", "objective": "read the export with no session", "failure_signature": "302 to /login",
        "target": ROW, "deadend_kind": "structural", "why": "the page asks for a login", "facets": ["F-001"]}
ASKED = {**DEAD, "unless": ["the export is meant to be public"], "severity": "medium"}


def _census(leads: tuple[dict, ...]) -> dict:
    return handback("two hosts answer", emit=[
        *({"kind": "inventory.upsert", "asset": h, "cls": "in", "evidence": "a scope.in entry", "live": True} for h in (HOST, OTHER)),
        *leads])


class Rig:
    """A `recon` run over a client's range whose census records two hosts and `leads`; each scout of a picked
    host answers the next of `ends`, the last one again."""

    def __init__(self, tmp_path: Path, *ends: dict | Callable[[dict], dict], reviewer: Callable[[dict], dict] | None = None,
                 leads: tuple[dict, ...] = (LEAD,)) -> None:
        self.d = amend_engagement(scoped(tmp_path, [("cidr", RANGE)], type_="client", mode="supervised"),
                                  roe=lambda was: {**(was or {}), "depth": "recon"})
        self.settled: list[dict] = []
        self.reviews: list[dict] = []
        self.files = {f"/workspace/{DRAFT}": "# The export answers anyone\n\n## Summary\nanyone reads it\n"}

        def script(role: str, call: dict) -> dict:
            if role == "reviewer":
                self.reviews.append(call)
                assert reviewer is not None, "no review was scripted"
                return reviewer(call)
            assert role == "scout", f"a {role} session started on {call['scope_item']}"
            if call["assignment"] != SCOUT_LEAD:
                return _census(leads)
            self.settled.append(call)
            end = ends[min(len(self.settled), len(ends)) - 1]
            return end(call) if callable(end) else end
        self.rt = FakeRuntime(script)
        self.c: Coordinator | None = None

    def run(self) -> str:
        """One run of the engagement, to its end or to the ask it pauses at."""
        own_cfg(self.rt).setdefault("coordinator", {}).update(planner_session="off")
        c = self.c = coordinator(self.d, self.rt, self.files, planner=None, wait_for_operator=False)
        c.cfg["coordinator"]["default_objectives"]["cidr"] = STAGES
        return asyncio.run(asyncio.wait_for(c.run(), 60))

    def pick(self, lead: str = "F-001") -> str:
        with EventStore(self.d) as s:
            return str(execute(operator_ctx(self.d, s), "lead-settle", {"lead": lead}))

    def word(self, slug: str) -> None:
        """The operator's `/<slug>` of the picked lead's row."""
        with EventStore(self.d) as s:
            execute(operator_ctx(self.d, s), slug, {"target": ROW})

    def read(self, of: Callable[[EventStore], Any]) -> Any:
        with EventStore(self.d, readonly=True) as s:
            return of(s)

    def row(self, si: str = ROW) -> dict:
        return self.read(lambda s: dict(TR.coverage_row(s.state, si) or {}))

    def asks(self) -> list[str]:
        return self.read(lambda s: [said_of(g) for g in GT.pending(s.state) if g.get("ask") == GT.RECON_COMPLETE])

    def log(self, *kinds: str) -> list[dict]:
        return self.read(lambda s: s.log.events(0, kinds))


def _stands_at_recon_complete(rig: Rig) -> None:
    """The run stands where a pick found it: one "Recon complete", no row of the host and no pipeline run or handler."""
    assert len(rig.asks()) == 1 and rig.row(HOST) == {} and rig.log("pipeline.run", "handler.spawn") == []
    assert rig.read(lambda s: s.verify())


@pytest.mark.parametrize(("end", "state", "verdict", "words"), [
    (handback("read", emit=[DEAD]), LC.COVERED, "clean", "does not hold"),
    (handback("read", emit=[ASKED]), LC.COVERED, "exhausted_transient", "meant to be public"),
    (handback("nothing sure"), LC.DEFERRED, "exhausted_transient", "is not settled"),
], ids=["it does not hold", "only the client can say", "no end"])
def test_a_picked_lead_ends_as_its_scout_leaves_it_and_the_run_stands_at_recon_complete_again(tmp_path, end, state, verdict, words):
    rig = Rig(tmp_path, end)
    assert rig.run() == "paused"
    [asked] = rig.asks()
    assert "1 lead nobody settled" in asked and "F-001 on 10.0.0.3" in asked and "/lead settle" in asked
    before = rig.read(lambda s: s.state["last_seq"])
    assert "F-001 is picked for 10.0.0.3" in rig.pick()
    assert rig.asks() == [] and rig.row()["parent"] == HOST and rig.row(HOST) == {}
    assert [e["kind"] for e in rig.read(lambda s: s.log.events(before)) if e["kind"] != "setting.set"] == ["lead.pick", "lead.picked", "gate.close"]
    assert rig.run() == "paused"
    [call] = rig.settled
    assert (call["scope_item"], call["skill"], call["skill_refs"]) == (ROW, "external-methodology", ["safe-proof", "settle-by-looking"])
    assert call["binding"] == rig.rt.cfg["roles"]["scout"]["by_class"]["review"]["binding"]
    assert LEAD["claim"] in call["objective"] and LEAD["saw"] in call["objective"] and HOST in call["objective"]
    assert (rig.row()["state"], rig.row()["verdict"]) == (state, verdict) and words in rig.row()["note"]
    assert [x for x in rig.read(lambda s: viewed(s, "debrief")).splitlines() if x.startswith(f"    lead F-001 on {HOST} ") and words in x]
    left = rig.read(lambda s: [f["id"] for f in FC.unanswered(s.state)])
    assert left == (["F-001"] if state == LC.DEFERRED else []) and ("F-001" in rig.asks()[0]) == bool(left)
    _stands_at_recon_complete(rig)


def test_a_scout_that_settles_nothing_starts_no_second_one_and_a_second_pick_does(tmp_path):
    rig = Rig(tmp_path, handback("nothing sure"), handback("read", emit=[DEAD]))
    rig.run()
    rig.pick()
    assert rig.run() == rig.run() == "paused" and len(rig.settled) == 1
    rig.pick("f-001")
    assert rig.run() == "paused" and len(rig.settled) == 2
    assert (rig.row()["state"], rig.row()["verdict"]) == (LC.COVERED, "clean")
    _stands_at_recon_complete(rig)


def test_a_lead_answered_on_one_host_is_looked_at_on_another_and_never_twice_on_one(tmp_path):
    """The other host's lead is made and picked in one write. A host with no answer may be picked again."""
    other = f"{OTHER}#f-002"
    rig = Rig(tmp_path, handback("read", emit=[DEAD]), handback("nothing sure"), handback("read", emit=[{**DEAD, "target": other, "facets": ["F-002"]}]))
    rig.run()
    rig.pick()
    rig.run()
    before = rig.read(lambda s: s.state["last_seq"])
    assert "F-002" in rig.pick(f"F-001={OTHER}")
    assert [F.lead_name(f) for f in rig.read(lambda s: s.state["findings"])] == ["Open export"] * 2
    assert [e["kind"] for e in rig.read(lambda s: s.log.events(before)) if e["kind"] != "setting.set"] == ["lead.add", "lead.pick", "lead.picked", "gate.close"]
    with pytest.raises(CommandError, match="F-002 is picked already"):
        rig.pick(f"F-001={OTHER}")
    rig.run()
    assert rig.settled[1]["scope_item"] == other and all(x in rig.settled[1]["objective"] for x in (LEAD["claim"], f"on {HOST}: {LEAD['saw']}"))
    assert "F-002 is picked for 10.0.0.4" in rig.pick(f"F-001={OTHER}") and len(rig.read(lambda s: s.state["findings"])) == 2
    rig.run()
    assert rig.row(other)["state"] == LC.COVERED and len(rig.settled) == 3
    for lead, said in (("F-001", f"F-001 on {HOST} does not hold"), (f"F-002={HOST}", f"F-001 on {HOST} does not hold"),
                       (f"F-001={OTHER}", f"F-002 on {OTHER} does not hold"), ("F-002", f"F-002 on {OTHER} does not hold")):
        with pytest.raises(CommandError, match=f"lead {said}"):
            rig.pick(lead)
    assert len(rig.read(lambda s: s.state["findings"])) == 2
    _stands_at_recon_complete(rig)


CHECK = GA.gate(GT.CHECK, ROW, f"check export-open (text {'a' * 12}) on https://{HOST}", check=[GA.check_value("a" * 64, f"https://{HOST}")],
                template="export-open", reason="the list is asked for by POST")


@pytest.mark.parametrize("end", ["parked", "handback"])
@pytest.mark.parametrize(("word", "told"), [("approve", ("APPROVED", "run_check", CHECK["facts"]["template"], f"https://{HOST}")),
                                            ("deny", ("DENIED", "the operator", "only the client can answer"))])
def test_a_scout_that_asks_for_a_check_leaves_its_lead_open_and_the_one_that_goes_on_is_told_the_answer_once(tmp_path, end, word, told):
    """No scout starts on the row before the operator answers."""
    def asks(call: dict) -> dict:
        with EventStore(rig.d) as s:
            as_worker(s, CHECK, f"worker:{call['worker_id']}")
        return {"status": "parked"} if end == "parked" else handback("it waits for the operator")
    rig = Rig(tmp_path, asks, handback("read", emit=[DEAD]))
    rig.run()
    rig.pick()
    for _ in range(2):
        assert rig.run() == "paused"
        assert len(rig.settled) == 1 and rig.row()["state"] not in (LC.COVERED, LC.DEFERRED)
        assert [g["kind"] for g in rig.read(lambda s: GT.of(s.state, ROW))] == [GT.CHECK]
    rig.word(word)
    assert rig.run() == "paused"
    first, second = rig.settled
    assert all(x in second["objective"] for x in told) and "Gate decision" not in first["objective"]
    assert rig.read(lambda s: GT.of(s.state, ROW)) == [] and rig.row()["state"] == LC.COVERED
    _stands_at_recon_complete(rig)


def test_a_question_the_client_answers_is_a_lead_again_and_starts_nothing_by_itself(tmp_path):
    """The met condition reopens the lead, but its row stays closed: under `recon` only a pick starts work on it."""
    rig = Rig(tmp_path, handback("read", emit=[ASKED]))
    rig.run()
    rig.pick()
    rig.run()
    with EventStore(rig.d) as s:
        s.apply({"kind": "lead.add", "scope_item": RANGE, "claim": "the client says the export is internal", "saw": "his mail of today"}, actor="operator")
        s.apply({"kind": "deadend.meet", "deadend": "DE-1", "condition": 1, "finding": "F-002"}, actor="operator")
    assert rig.run() == "paused" and len(rig.settled) == 1
    assert "F-001" in rig.read(lambda s: [f["id"] for f in FC.unanswered(s.state)]) and rig.row()["state"] == LC.COVERED
    _stands_at_recon_complete(rig)


def test_a_host_made_a_target_takes_its_picked_leads_row_as_one_of_its_own(tmp_path):
    rig = Rig(tmp_path, handback("nothing sure"))
    rig.run()
    rig.pick()
    rig.run()
    with EventStore(rig.d) as s:
        ctx = operator_ctx(rig.d, s)
        execute(ctx, "set", {"key": "roe.depth", "value": "testing"}, confirm="yes")
        s.apply({"kind": "coverage.set", "scope_item": HOST, "origin": "inventory"}, actor="coordinator", grant=s.grant())
        assert (TR.coverage_row(s.state, ROW) or {})["state"] == LC.UNTOUCHED and not TR.hostless(s.state, ROW)
        assert FC.owing(s.state, s.state["findings"][0]) == ROW and FC.rows_due(s.state) == {}


# ---------------------------------------------------------------- the review of what it found

def _found(*texts: str, **record: Any) -> list[Callable[[dict], dict]]:
    """One scout answer per text of `texts`: the finding (`record` over `FINDING`), with a draft that reads as
    that text."""
    def end(text: str) -> Callable[[dict], dict]:
        def answer(call: dict) -> dict:
            RIG[-1].files[f"/workspace/{DRAFT}"] = f"# The export answers anyone\n\n## Summary\n{text}\n"
            return handback("it holds", emit=[{**FINDING, **record}])
        return answer
    return [end(x) for x in texts]


RIG: list[Rig] = []


def _judged(tmp_path: Path, ends: list[Callable[[dict], dict]], *said: str) -> Rig:
    """A run whose scout recorded a finding of the picked lead; each review answers the next of `said`, the
    last again."""
    def reviewer(call: dict) -> dict:
        return verdicts((DRAFT, said[min(len(rig.reviews), len(said)) - 1], "name the account that asked"))
    RIG.append(rig := Rig(tmp_path, *ends, reviewer=reviewer))
    rig.run()
    rig.pick()
    assert rig.run() == "paused"
    return rig


@pytest.mark.security
def test_r3_a_scouts_finding_is_judged_by_another_family_and_the_run_waits_for_it_before_recon_complete(tmp_path):
    """R3: the writer of the draft is the scout's binding. "Recon complete" is asked again only after the verdict."""
    rig = _judged(tmp_path, _found("anyone reads it"), "accept")
    family = {b: c["family"] for b, c in rig.rt.cfg["bindings"].items()}
    [scout], [review] = rig.settled, rig.reviews
    assert family[review["binding"]] != family[scout["binding"]]
    [version] = [e for e in rig.log("draft.version") if e.get("writers")]
    assert version["writers"] == [scout["binding"]]
    assert (rig.row()["state"], rig.row()["verdict"]) == (LC.COVERED, "finding")
    assert [(f["id"], f["review"]) for f in rig.read(lambda s: s.state["findings"])] == [("F-001", "lead"), ("F-002", "accept")]
    asks = [e["seq"] for e in rig.log("gate.open") if e.get("ask") == GT.RECON_COMPLETE]
    assert len(asks) == 2 and asks[1] > rig.log("finding.review")[-1]["seq"] and "F-001" not in rig.asks()[0]
    _stands_at_recon_complete(rig)


def test_a_finding_sent_back_starts_a_scout_that_is_told_the_verdict_and_its_second_version_is_judged(tmp_path):
    rig = _judged(tmp_path, _found("anyone reads it", "nobody signed in reads it"), "revise", "accept")
    assert len(rig.settled) == len(rig.reviews) == 2
    assert "name the account that asked" not in rig.settled[0]["objective"]
    assert "name the account that asked" in rig.settled[1]["objective"] and LEAD["claim"] in rig.settled[1]["objective"]
    assert rig.row()["verdict"] == "finding" and [e["verdict"] for e in rig.log("finding.review")] == ["revise", "accept"]
    _stands_at_recon_complete(rig)


def test_a_finding_sent_back_past_the_cap_starts_no_more_scouts_and_the_run_does_not_wait(tmp_path):
    rig = _judged(tmp_path, _found("one", "two", "three", "four"), "revise")
    cap = rig.read(lambda s: MODES[s.state["engagement"]["mode"]].revise_rounds)
    assert len(rig.settled) == 1 + cap and [e["verdict"] for e in rig.log("finding.review")] == ["revise"] * cap
    _stands_at_recon_complete(rig)
    assert rig.run() == "paused" and len(rig.settled) == 1 + cap


def test_a_high_finding_is_confirmed_and_a_confirmation_that_sends_it_back_starts_a_scout(tmp_path):
    rig = _judged(tmp_path, _found("anyone reads it", "nobody signed in reads it", severity="high"),
                  "accept", "revise", "accept", "accept")
    assert [(e["verdict"], bool(e.get("confirms"))) for e in rig.log("finding.review")] == [
        ("accept", False), ("revise", True), ("accept", False), ("accept", True)]
    assert len(rig.settled) == 2 and rig.row()["verdict"] == "finding"
    _stands_at_recon_complete(rig)


def test_a_finding_of_a_picked_host_the_operator_sends_back_starts_a_scout_that_is_told_his_note(tmp_path):
    rig = _judged(tmp_path, _found("anyone reads it", "nobody signed in reads it"), "accept")
    with EventStore(rig.d) as s:
        execute(operator_ctx(rig.d, s), "finding-send-back", {"finding": "F-002", "reason": "name an invoice of another client"})
    assert not LC.done(rig.row())
    assert rig.run() == "paused"
    assert len(rig.settled) == len(rig.reviews) == 2 and "name an invoice of another client" in rig.settled[1]["objective"]
    assert [(e["actor"], e["verdict"]) for e in rig.log("finding.review")] == [
        ("coordinator", "accept"), ("operator", "revise"), ("coordinator", "accept")]
    assert rig.row()["verdict"] == "finding"
    _stands_at_recon_complete(rig)


def test_a_scout_that_starts_while_another_finding_of_its_host_is_reviewed_is_told_what_the_operator_sent_back(tmp_path):
    """He sends F-003 back while the second pick's finding is in review, and the row's scout starts before that
    review ends."""
    other, why = f"findings/{ROW}-build.md", "name an invoice of another client"
    met = {**FINDING, "title": "The build is old", "draft": other, "artifact": other, "root_cause": "old-build", "facet": "F-002"}
    rig = _with_leads(tmp_path, handback("it holds", emit=[FINDING]), handback("so does this", emit=[met]), handback("read again"),
                      reviewer=lambda call: verdicts(*((k, "accept", "it shows") for k in call["review_copies"])),
                      more=({k: v for k, v in SECOND.items() if k != "host"},))
    rig.files[f"/workspace/{other}"] = "# The build is old\n"
    rig.pick()
    rig.run()
    rig.pick(f"F-002={HOST}")

    class Until:
        """Holds the second review until the row's next scout has started."""
        async def wait(self) -> None:
            if len(rig.reviews) == 1 and len(rig.log("finding.review")) == 1:
                with EventStore(rig.d) as s:
                    execute(operator_ctx(rig.d, s), "finding-send-back", {"finding": "F-003", "reason": why})
            while len(rig.reviews) == 1 and len(rig.settled) < 3:
                await asyncio.sleep(0.005)
    rig.rt.role_block["reviewer"] = Until()
    rig.run()
    assert len(rig.settled) >= 3 and why in rig.settled[2]["objective"] and why not in rig.settled[1]["objective"]


def test_a_picked_row_the_operator_holds_waits_for_his_reopen(tmp_path):
    """Held before its scout and held while it runs, where the hold outlasts that scout's end."""
    def held(call: dict) -> dict:
        with EventStore(rig.d) as s:            # as the pass admits his /hold
            s.apply(GT.hold_gate(ROW), actor="operator")
        return handback("nothing sure")
    rig = Rig(tmp_path, held, handback("read", emit=[DEAD]))
    rig.run()
    rig.pick()
    rig.word("hold")
    for settled in (0, 1, 2):
        rig.run()
        rig.run()
        assert len(rig.settled) == settled
        if settled < 2:
            assert not LC.done(rig.row())
            rig.word("reopen")
    assert rig.row()["verdict"] == "clean"
    _stands_at_recon_complete(rig)


@pytest.mark.security
@pytest.mark.parametrize(("order", "scouts"), [({"after": [OTHER]}, 0), ({}, 1)], ids=["ordered after another", "no order"])
def test_s1_no_scout_looks_at_a_picked_host_the_scope_order_holds_back(tmp_path, order, scouts):
    """S1: the host is ordered after one that is not finished, so its lead's row waits as the host's own would."""
    rig = Rig(tmp_path, handback("read", emit=[DEAD]))
    amend_engagement(rig.d, scope=lambda was: {**was, "in": [*was["in"], {"kind": "host", "value": OTHER},
                                                             {"kind": "host", "value": HOST, **order}]})
    rig.run()
    rig.pick()
    rig.run()
    assert len(rig.settled) == scouts and LC.done(rig.row()) is bool(scouts)


def test_a_row_its_scout_left_unanswered_gets_another_when_the_operator_reopens_it(tmp_path):
    rig = Rig(tmp_path, handback("nothing sure"), handback("read", emit=[DEAD]))
    rig.run()
    rig.pick()
    rig.run()
    rig.word("reopen")
    rig.word("hold")
    rig.run()
    assert len(rig.settled) == 1 and rig.asks() == [] and rig.read(lambda s: PK.pickable(s.state)) == []   # it has its row
    rig.word("reopen")
    rig.run()
    assert len(rig.settled) == 2 and rig.row()["verdict"] == "clean"
    _stands_at_recon_complete(rig)


def test_a_finding_sent_back_on_a_row_the_operator_set_aside_starts_no_scout(tmp_path):
    def aside(call: dict) -> dict:
        rig.word("defer")
        return verdicts((DRAFT, "revise", "name the account that asked"))
    RIG.append(rig := Rig(tmp_path, *_found("anyone reads it"), reviewer=aside))
    rig.run()
    rig.pick()
    rig.run()
    assert len(rig.reviews) == len(rig.settled) == 1 and LC.done(rig.row()) and rig.row().get(LC.BY_OPERATOR)


@pytest.mark.parametrize("before", ["its scout", "its answer"])
def test_a_host_made_a_target_takes_its_picked_lead_from_the_scouts(tmp_path, before):
    """Its scout not started, or its finding rejected: the row stays open, waits for no scout and is not offered."""
    rig = _judged(tmp_path, _found("anyone reads it"), "reject") if before == "its answer" else Rig(tmp_path, handback("x"))
    if before == "its scout":
        rig.run()
        rig.pick()
    assert rig.read(lambda s: TK.rescout_owed(s.state, ROW)) is (before == "its scout")
    with EventStore(rig.d) as s:
        execute(operator_ctx(rig.d, s), "set", {"key": "roe.depth", "value": "testing"}, confirm="yes")
        s.apply({"kind": "coverage.set", "scope_item": HOST, "origin": "inventory"}, actor="coordinator", grant=s.grant())
        assert not LC.done(TR.coverage_row(s.state, ROW) or {}) and not TK.rescout_owed(s.state, ROW)
        assert [f["id"] for f in FC.unanswered(s.state)] == ["F-001"] and PK.pickable(s.state) == []


def test_a_finding_the_review_rejects_leaves_the_lead_open(tmp_path):
    rig = _judged(tmp_path, _found("anyone reads it"), "reject")
    assert (rig.row()["state"], rig.row()["verdict"]) == (LC.COVERED, "exhausted_transient")
    assert "F-001" in rig.asks()[0]
    _stands_at_recon_complete(rig)
    assert "F-001 is picked" in rig.pick()


def test_a_finding_sent_back_is_its_scouts_though_the_depth_is_testing_by_then(tmp_path):
    """No host became a target, so no handler works its row."""
    def testing(call: dict) -> dict:
        if len(rig.reviews) == 1:
            with EventStore(rig.d) as s:
                execute(operator_ctx(rig.d, s), "set", {"key": "roe.depth", "value": "testing"}, confirm="yes")
        return verdicts((DRAFT, "revise" if len(rig.reviews) == 1 else "accept", "name the account that asked"))
    RIG.append(rig := Rig(tmp_path, *_found("anyone reads it", "nobody signed in reads it"), reviewer=testing))
    rig.run()
    rig.pick()
    rig.run()
    assert len(rig.settled) == 2 and rig.row()["verdict"] == "finding" and rig.log("handler.spawn") == []


# ---------------------------------------------------------------- what a pick is refused for

@pytest.fixture
def scanned(tmp_path) -> Rig:
    rig = Rig(tmp_path, handback("nothing sure"))
    rig.run()
    return rig


@pytest.mark.security
def test_i2_a_lead_is_picked_by_the_operator_alone(scanned):
    """I2: a kind of the operator's is recorded by nobody else. A pick opens the lead's row and no host's."""
    with EventStore(scanned.d) as s:
        helper_session(s, "scout", RANGE, "lister")
        for ev in ({"kind": "lead.pick", "lead": "F-001"}, {"kind": "lead.picked", "id": "F-001", "host": HOST, "on": ROW}):
            for actor in ("planner", "coordinator"):
                with pytest.raises(Refused, match="recorded by operator"):
                    s.apply(ev, actor=actor)
            with pytest.raises(Refused, match="may not record it"):
                as_worker(s, ev, "worker:lister")
        made = {k: v for k, v in LEAD.items() if k != "host"} | {"scope_item": OTHER, "asset": OTHER}
        for ev in ({**made, "basis": ["F-001"]}, {**made, "source": "F-001"}):
            with pytest.raises(Refused, match="recorded by operator"):
                s.apply(ev, actor="planner")
        with pytest.raises(Refused, match="may not record it"):
            as_worker(s, made | {"scope_item": RANGE}, "worker:lister")
        rows = [r["scope_item"] for r in s.state["coverage"]]
        s.apply({"kind": "lead.pick", "lead": "F-001"}, actor="operator")
        assert [r["scope_item"] for r in s.state["coverage"]] == [*rows, ROW]
        assert s.state["findings"][0]["lead_by"]["picked"] and s.state["findings"][0]["scope_item"] == HOST


@pytest.mark.security
def test_s3_a_pick_is_refused_where_no_scout_may_look_and_names_why(scanned):
    """S3: a pick makes no target and reaches nothing the scope does not; each refusal writes nothing and names the lead,
    the host or the setting it is about."""
    d, outside = scanned.d, "192.0.2.1"
    with EventStore(d) as s:
        ctx = operator_ctx(d, s)

        def written() -> list[dict]:                                    # a command first files the harness's settings
            return [e for e in s.log.events(0) if e["kind"] != "setting.set"]

        def refused(named: str, lead: str = "F-001") -> None:
            seen = written()
            with pytest.raises((CommandError, Refused), match=re.escape(named)):
                execute(ctx, "lead-settle", {"lead": lead})
            assert written() == seen
        refused("F-009", "F-009")
        refused(UNSEEN, f"F-001={UNSEEN}")
        s.apply({"kind": "inventory.upsert", "asset": outside, "run": "ext-resolve"}, actor="coordinator")
        assert s.inventory.by_host(outside)                             # the scope alone bars it
        refused(outside, f"F-001={outside}")
        execute(ctx, "scope add", {"section": "out", "entry": OTHER}, confirm="yes")
        assert s.inventory.by_host(OTHER)                               # the exclusion alone bars it
        refused(OTHER, f"F-001={OTHER}")
        s.apply({"kind": "lead.add", "scope_item": RANGE, "claim": "several hosts share one sign-in", "saw": "one page on all"}, actor="operator")
        refused("F-002", "F-002")
        execute(ctx, "set", {"key": "roe.depth", "value": "testing"}, confirm="yes")
        execute(ctx, "scope add", {"section": "in", "entry": "repo /workspace/app"}, confirm="yes")
        s.apply({"kind": "coverage.set", "scope_item": "/workspace/app"}, actor="coordinator", grant=s.grant())
        execute(ctx, "set", {"key": "roe.depth", "value": "recon"}, confirm="yes")
        s.apply({"kind": "lead.add", "scope_item": "/workspace/app", "claim": "the export route checks no session", "saw": "no check in routes.py"}, actor="operator")
        refused("F-003", "F-003")
        assert s.log.events(0, ("lead.pick",)) == []
        execute(ctx, "lead-settle", {"lead": "F-001"})
        assert [e["lead"] for e in s.log.events(0, ("lead.pick",))] == ["F-001"] and TR.awaits_scout(s.state, ROW)
        refused("F-001")
        execute(ctx, "finish", {"note": "enough"}, confirm="yes")
        refused("finish-withdraw")
        execute(ctx, "finish-withdraw", {"reason": "one more look"}, confirm="yes")
        execute(ctx, "set", {"key": "roe.depth", "value": "testing"}, confirm="yes")
        refused("roe.depth", "F-002=10.0.0.3")


@pytest.mark.security
def test_s3_a_targets_lead_is_its_rows_and_no_pick_takes_it(scanned):
    """S3: a host made a target before the depth was `recon` has its leads on rows the run opens for them."""
    with EventStore(scanned.d) as s:
        ctx = operator_ctx(scanned.d, s)
        execute(ctx, "set", {"key": "roe.depth", "value": "testing"}, confirm="yes")
        s.apply({"kind": "coverage.set", "scope_item": HOST, "origin": "inventory"}, actor="coordinator", grant=s.grant())
        execute(ctx, "set", {"key": "roe.depth", "value": "recon"}, confirm="yes")
        with pytest.raises(Refused, match="is a target"):
            s.apply({"kind": "lead.pick", "lead": "F-001"}, actor="operator")
        with pytest.raises(CommandError, match="no lead waits for a scout"):
            execute(ctx, "lead-settle", {"lead": "F-001"})


# ---------------------------------------------------------------- what a scout may conclude

@pytest.mark.security
def test_i2_a_scout_concludes_about_the_host_he_picked_for_it_and_no_other(scanned):
    """I2: only the picked host's scout records a finding or dead end, about its host's leads or what no lead names,
    and with a proof."""
    with EventStore(scanned.d) as s:
        for claim, host in (("the status page names the build", HOST), ("the other host lists its files", OTHER)):      # F-002, F-003
            s.apply({**LEAD, "claim": claim, "host": host}, actor="operator")
        s.apply({"kind": "scope.add", "section": "in", "entry_kind": "repo", "value": "git.test/a", "source": "operator"}, actor="operator")
        for n, si in enumerate((RANGE, HOST, "git.test/a", f"{OTHER}#f-003")):          # the last a lead's row nobody picked
            helper_session(s, "scout", si, f"other-{n}")
            for ev in ({**FINDING, "scope_item": si}, {**DEAD, "target": si}):
                with pytest.raises(Refused, match="concludes nothing"):
                    as_worker(s, ev, f"worker:other-{n}")
        s.apply({"kind": "lead.pick", "lead": "F-001"}, actor="operator")
        helper_session(s, "scout", ROW, "settler")
        for ev, words in (({**FINDING, "facet": "F-003"}, "nothing else"), ({**FINDING, "scope_item": HOST}, "nothing else"),
                          ({**FINDING, "scope_item": f"{OTHER}#f-003"}, "nothing else"), ({**FINDING, "hosts": [OTHER]}, "nothing else"),
                          ({**FINDING, "proof": None}, "with `proof`"),
                          ({**FINDING, "facet": None, "proof": None}, "with `proof`"), ({**DEAD, "facets": ["F-001", "F-002"]}, "nothing else"),
                          ({**DEAD, "facets": ["F-003"]}, "nothing else"), ({**DEAD, "target": HOST}, "nothing else"),
                          ({**ASKED, "facets": [], "facet": "f-003"}, "nothing else"), ({**DEAD, "generalizes": True}, "generalizes"),
                          ({"kind": "attempt", "scope_item": ROW, "facet": "F-001", "outcome": "achieved"}, "records only")):
            with pytest.raises(Refused, match=words):
                as_worker(s, {k: v for k, v in ev.items() if v is not None}, "worker:settler")
        assert s.state["dead_ends"] == [] and not [f for f in s.state["findings"] if f["review"] != "lead"]
        for ev in (DEAD, {**DEAD, "facets": ["F-002"]}, {**DEAD, "facets": []}, {**ASKED, "facets": [], "facet": "the archive"}, FINDING,
                   {**FINDING, "facet": None, "draft": "findings/more.md", "artifact": "findings/more.md", "root_cause": "open-archive"}):
            as_worker(s, {k: v for k, v in ev.items() if v is not None}, "worker:settler")
        assert {d["target"] for d in s.state["dead_ends"]} == {f["scope_item"] for f in s.state["findings"] if f["review"] == "pending"} == {ROW}


@pytest.mark.security
def test_i2_only_the_scout_of_a_picked_lead_is_served_a_finding_and_a_dead_end(scanned):
    """I2: through the tool set as served, a call of either from any other scout reaches no body."""
    with EventStore(scanned.d) as s:
        s.apply({"kind": "lead.pick", "lead": "F-001"}, actor="operator")
    ends = {"record_finding", "record_deadend"}
    for si, settles in ((RANGE, False), (HOST, False), (ROW, False), (ROW, True)):
        with EventStore(scanned.d) as s:
            wid = f"s{settles}-{si}"
            helper_session(s, "scout", si, wid)
            ctx = context_of(scanned.d, "scout", wid, store=s, scope_item=si, settles=settles)
            assert (ctx.tools & ends == ends) is settles and "record_lead" in ctx.tools
            assert ("pipeline_start" in ctx.tools) is not settles
            draft = "# The export\n\n" + "\n\n".join(f"## {x}\ntext" for x in ctx.finding_sections)
            call = text_caller(mcp_over(ctx, SimpleNamespace(read_file=lambda path, draft=draft, **kw: draft)))
            if not settles:
                for tool, ev in (("record_finding", FINDING), ("record_deadend", DEAD)):
                    with pytest.raises(Exception, match="Unknown tool|not found|unknown"):
                        call(tool, **{k: v for k, v in ev.items() if k != "kind"})
                continue
            said = call("record_finding", **{k: v for k, v in FINDING.items() if k not in ("kind", "proof")})
            assert "lead F-001" in said and "only with a proof this run checked" in said and len(s.state["findings"]) == 1
            assert "DE-1" in call("record_deadend", **{k: v for k, v in DEAD.items() if k not in ("kind", "target")})


def test_a_lead_recorded_on_a_list_names_its_host_and_one_of_a_host_names_none(scanned):
    async def record(si: str, **given: Any) -> str:
        with EventStore(scanned.d) as s:
            helper_session(s, "scout", si, f"r-{len(given)}")
            ctx = context_of(scanned.d, "scout", f"r-{len(given)}", store=s, scope_item=si)
            return await async_text_caller(build_worker_mcp(ctx))("record_lead", claim="the status page names its build",
                                                                 saw="a build number in the footer", topic="other", **given)
    assert "list or a range" in asyncio.run(record(RANGE))
    assert "F-002" in asyncio.run(record(RANGE, host=f"{OTHER}."))
    assert scanned.read(lambda s: s.state["findings"][-1]["affected"]) == OTHER
    assert "F-002 is picked for 10.0.0.4" in scanned.pick("F-002")


# ---------------------------------------------------------------- a host worked whole

SECOND = {**LEAD, "claim": "the status page names its build", "saw": "a build number in the footer"}
THIRD = {**LEAD, "claim": "the sign-in lets anyone register", "saw": "a register link on the sign-in page"}
ELSEWHERE = {**LEAD, "host": OTHER, "claim": "the admin page answers anyone", "saw": "a link to it in a script"}


def _with_leads(tmp_path: Path, *ends: dict | Callable[[dict], dict], more: tuple[dict, ...] = (SECOND, THIRD), **kw: Any) -> Rig:
    """The run at its "Recon complete" with F-001 and the leads `more` nobody settled."""
    rig = Rig(tmp_path, *ends, leads=(LEAD, *more), **kw)
    rig.run()
    return rig


def _ledger_tool(rig: Rig, s: EventStore) -> Any:
    """The tools of the session `settler`, as served to a picked host's scout."""
    return text_caller(mcp_over(context_of(rig.d, "scout", "settler", store=s, scope_item=ROW, settles=True), SimpleNamespace()))


def test_one_scout_ends_every_lead_of_its_host_and_what_it_meets_there_with_no_pick_more(tmp_path):
    met = "the archive at /old lists every file"
    rig = _with_leads(tmp_path, handback("all four", emit=[
        DEAD, {**DEAD, "facets": ["F-002"], "why": "the build is no secret"}, {**ASKED, "facets": ["F-003"], "waits": "depth"},
        {**FINDING, "title": met, "facet": None, "root_cause": "open-archive"}]), reviewer=lambda call: verdicts((DRAFT, "accept", "it shows")))
    assert f"F-001, F-002, F-003 on {HOST}" in rig.asks()[0]
    assert "F-001 is picked for 10.0.0.3, with F-002, F-003 of that host" in rig.pick()
    assert rig.run() == "paused"
    [call] = rig.settled
    assert call["scope_item"] == ROW and all(x[k] in call["objective"] for x in (LEAD, SECOND, THIRD) for k in ("claim", "saw"))
    assert [r["scope_item"] for r in rig.read(lambda s: s.state["coverage"])] == [RANGE, ROW]
    assert (rig.row()["state"], rig.row()["verdict"]) == (LC.COVERED, "finding")
    assert rig.read(lambda s: FC.unanswered(s.state)) == [] and "nobody settled" in rig.asks()[0] and f"on {HOST}" not in rig.asks()[0]
    assert on_a_line(rig.asks()[0], f"{HOST}: Open export does not hold (DE-1); Open export does not hold (DE-2); Open export waits ",
                     f"(DE-3); {met.capitalize()} holds: finding F-004")
    said = rig.read(lambda s: viewed(s, "debrief")).split("HOSTS PICKED 1:")[1]
    assert f"\n  {HOST}: F-001, F-002, F-003\n" in said and f"lead F-001 on {HOST} does not hold" in said
    assert on_a_line(said, f"lead F-003 on {HOST} waits") and on_a_line(said, f" on {HOST} holds: finding F-004: {met}")
    assert len(rig.log("lead.pick")) == 1 and len(rig.log("lead.add")) == 3 and rig.read(lambda s: s.verify())


def test_a_lead_picked_while_the_host_is_at_work_joins_its_scout_which_is_told_of_it(tmp_path):
    """The second pick opens no row and starts no session: the running one reads the lead at its next result."""
    told: list[str] = []

    def work(call: dict) -> dict:
        assert call["steer_claim"]() is None
        rig.pick("F-002=10.0.0.3")
        text, sent = call["steer_claim"]()
        sent(True)
        told.append(text)
        assert call["steer_claim"]() is None
        return handback("both", emit=[DEAD, {**DEAD, "facets": ["F-002"]}])
    rig = _with_leads(tmp_path, work, more=({**{k: v for k, v in SECOND.items() if k != "host"}},))
    rig.pick()
    rig.run()
    assert SECOND["claim"] in told[0] and SECOND["saw"] in told[0] and "F-002" in told[0]
    assert len(rig.settled) == 1 and rig.row()["verdict"] == "clean" and rig.row(f"{HOST}#f-002") == {}
    _stands_at_recon_complete(rig)


def test_a_claim_looked_at_on_one_host_joins_the_open_row_of_another(tmp_path):
    second = f"{OTHER}#f-002"
    rig = _with_leads(tmp_path, handback("read", emit=[DEAD]),
                      handback("both", emit=[{**DEAD, "target": second, "facets": [f]} for f in ("F-002", "F-003")]), more=(ELSEWHERE,))
    rig.pick()
    rig.run()
    rig.pick("F-002")
    assert f"F-003 is picked for {OTHER}" in rig.pick(f"F-001={OTHER}")
    with pytest.raises(CommandError, match="F-003 is picked already"):
        rig.pick(f"F-001={OTHER}")
    rig.run()
    assert [c["scope_item"] for c in rig.settled] == [ROW, second] and rig.row(second)["verdict"] == "clean"
    assert rig.settled[1]["objective"].count(LEAD["claim"]) == 1 and rig.read(lambda s: FC.unanswered(s.state)) == []


def test_a_lead_picked_too_late_for_the_running_scout_is_looked_at_by_the_next_and_by_one_alone(tmp_path):
    """The first scout was not told of it, so the row stays open for one more, and no third starts."""
    def late(call: dict) -> dict:
        rig.pick("F-002=10.0.0.3")
        return handback("the first", emit=[DEAD])
    rig = _with_leads(tmp_path, late, handback("nothing sure"), more=({k: v for k, v in SECOND.items() if k != "host"},))
    rig.pick()
    rig.run()
    rig.run()
    assert len(rig.settled) == 2 and SECOND["claim"] in rig.settled[1]["objective"] and LEAD["claim"] not in rig.settled[1]["objective"]
    assert rig.row()["state"] == LC.DEFERRED and [f["id"] for f in rig.read(lambda s: PK.pickable(s.state))] == ["F-002"]


def test_a_finding_sent_back_while_the_host_is_at_work_on_another_lead_is_taken_up_by_the_next_scout(tmp_path):
    """The running scout is not told of the verdict, so one more session is owed, and no fourth."""
    def meanwhile(call: dict) -> dict:
        with EventStore(rig.d) as s:
            s.apply({"kind": "finding.review", "id": "F-003", "draft": DRAFT, "verdict": "revise", "note": "name the account",
                     "draft_sha": rig.log("draft.version")[-1]["draft_sha"]})
        return handback("the second", emit=[{**DEAD, "facets": ["F-002"]}])
    rig = _with_leads(tmp_path, handback("it holds", emit=[FINDING]), meanwhile, handback("nothing more"),
                      reviewer=lambda call: verdicts((DRAFT, "accept", "it shows")), more=({k: v for k, v in SECOND.items() if k != "host"},))
    rig.pick()
    rig.run()
    rig.pick(f"F-002={HOST}")
    rig.run()
    rig.run()
    assert len(rig.settled) == 3 and LEAD["claim"] not in rig.settled[1]["objective"]
    assert "F-001" in rig.settled[2]["objective"] and SECOND["claim"] not in rig.settled[2]["objective"] and LC.done(rig.row())


def test_a_lead_another_scout_records_about_a_picked_host_is_the_rows_and_none_is_lost_when_it_is_left(tmp_path):
    """A lead the row's scout leaves, or one recorded too late, waits for a new pick or the operator's reopening
    of the row."""
    def works(call: dict) -> dict:
        with EventStore(rig.d) as s:
            s.apply(THIRD, actor="operator")
        return handback("the first", emit=[DEAD])
    rig = _with_leads(tmp_path, works, handback("nothing sure"), more=())
    rig.pick()
    with EventStore(rig.d) as s:
        s.apply(SECOND, actor="operator")
        assert FC.owing(s.state, s.state["findings"][-1]) == ROW and PK.pickable(s.state) == []
    rig.run()
    rig.run()
    assert len(rig.settled) == 1 and SECOND["claim"] in rig.settled[0]["objective"]
    assert [f["id"] for f in rig.read(lambda s: PK.pickable(s.state))] == ["F-002", "F-003"]
    assert f"F-002, F-003 on {HOST}" in rig.asks()[0]
    since = {**SECOND, "claim": "the footer names who wrote the page"}
    with EventStore(rig.d) as s:
        s.apply(since, actor="operator")
        assert [f["id"] for f in PK.pickable(s.state)] == ["F-002", "F-003", "F-004"]
    rig.word("reopen")
    assert rig.read(lambda s: PK.pickable(s.state)) == []
    rig.run()
    assert all(x["claim"] in rig.settled[1]["objective"] for x in (SECOND, THIRD, since)) and LEAD["claim"] not in rig.settled[1]["objective"]


def test_what_a_scout_sees_of_another_host_is_a_lead_there_which_starts_nothing_until_it_is_picked(tmp_path):
    second = f"{OTHER}#f-002"
    rig = _with_leads(tmp_path, handback("one", emit=[DEAD, {**ELSEWHERE, "scope_item": ROW}]),
                      handback("read", emit=[{**DEAD, "target": second, "facets": ["F-002"]}]), more=())
    rig.pick()
    rig.run()
    assert len(rig.settled) == 1 and rig.row()["verdict"] == "clean" and rig.row(second) == {} and f"F-002 on {OTHER}" in rig.asks()[0]
    assert f"F-002 is picked for {OTHER}" in rig.pick("F-002")
    rig.run()
    assert rig.settled[1]["scope_item"] == second and rig.row(second)["verdict"] == "clean"


def test_a_picked_hosts_scout_records_no_lead_of_its_own_host_and_is_told_to_end_it(tmp_path):
    rig = _with_leads(tmp_path, handback("x"), more=())
    rig.pick()
    given = {k: v for k, v in ELSEWHERE.items() if k not in ("kind", "scope_item", "host")}
    with EventStore(rig.d) as s:
        helper_session(s, "scout", ROW, "settler")
        use = _ledger_tool(rig, s)
        s.apply({"kind": "map.upsert_host", "host": HOST, "hostnames": ["export.acme.test"]}, actor="coordinator")
        for named in ({}, {"host": HOST}, {"host": "Export.acme.test"}):
            assert "you end yourself" in use("record_lead", **given, **named) and len(s.state["findings"]) == 1
        assert "F-002" in use("record_lead", **given, host=OTHER) and s.state["findings"][-1]["affected"] == OTHER


def test_a_hand_back_that_leaves_leads_unended_is_refused_once(tmp_path):
    """A lead a dead end keeps waiting counts as ended, and a blocked scout is not asked."""
    rig = _with_leads(tmp_path, handback("x"))
    rig.pick()
    with EventStore(rig.d) as s:
        helper_session(s, "scout", ROW, "settler")
        as_worker(s, DEAD, "worker:settler")
        as_worker(s, {**ASKED, "facets": ["F-002"]}, "worker:settler")
        for blocked, answers in (({}, ["have no end yet", "hand-back recorded"]), ({"blocked_on": "a challenge page"}, ["hand-back recorded"])):
            use = _ledger_tool(rig, s)
            for words in answers:
                said = use("handback", summary="F-003 could not be read", **blocked)
                assert words in said and ("F-003" in said and "F-001" not in said and "F-002" not in said) is (words == "have no end yet")


def test_a_question_a_scout_leaves_says_what_it_waits_for(tmp_path):
    rig = _with_leads(tmp_path, handback("x"), more=())
    rig.pick()
    given = {k: v for k, v in ASKED.items() if k not in ("kind", "target")}
    with EventStore(rig.d) as s:
        helper_session(s, "scout", ROW, "settler")
        use = _ledger_tool(rig, s)
        assert "waits: say what" in use("record_deadend", **given) and s.state["dead_ends"] == []
        assert "DE-1" in use("record_deadend", **given, waits="block")
        with pytest.raises(Refused, match="waits says what"):
            s.apply({**DEAD, "waits": "client"}, actor="operator")


def test_a_picked_hosts_scout_asks_that_host_alone_by_the_names_recorded_of_it(tmp_path):
    rig = _with_leads(tmp_path, handback("x"), more=())
    rig.pick()
    with EventStore(rig.d) as s:
        s.apply({"kind": "map.upsert_host", "host": HOST, "hostnames": ["export.acme.test"]}, actor="coordinator")
        helper_session(s, "scout", ROW, "settler")
        ctx = context_of(rig.d, "scout", "settler", store=s, scope_item=ROW, settles=True)
        ctx.scope = scope_check(f"cidr {RANGE}", "host export.acme.test", rules=s)
        for own in (HOST, "export.acme.test", "Export.acme.test."):
            ctx.check_destination(own)
        for other in (OTHER, UNSEEN, "acme.test"):
            with pytest.raises(ToolRefused, match=f"is not {HOST}"):
                ctx.check_destination(other)
