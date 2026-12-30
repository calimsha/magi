"""How a run ends once its recon is over (`Coordinator._turn_owed`, `gates.recon_over`): the planner's owed turn comes
first in every mode, then the inventory checkpoint, which names the goals left unmet and to which a standstill gives
way. Scripted scouts and real turns of the planner's session on a scripted backend."""
import asyncio
import re
from pathlib import Path

import pytest
from fixtures.assistant import ScriptedRt, called
from fixtures.commands import operator_ctx
from fixtures.coordinator import (
    DELIV,
    FakePlanner,
    FakeRuntime,
    _closing,
    coordinator,
    cut_coordinator,
    handback,
    lab,
    own_cfg,
    reads_part,
    roles_of,
    said_of,
    scout_script,
)
from fixtures.engyaml import amend_engagement, scoped
from fixtures.ledger_seed import as_worker, deadend, host_lead, mk, refused, seed, spawn
from fixtures.planner_session import _direct
from fixtures.runtime import fake_hub  # noqa: F401  (autouse: an in-memory hub serves the tools)
from test_rank import page

from magi.commands import CommandError, execute
from magi.coordinator import gate_kinds as GK
from magi.coordinator.loop import Coordinator
from magi.coordinator.planner import LlmPlanner
from magi.coordinator.turns import Turned
from magi.state import EventStore, Refused
from magi.state import gates as GT
from magi.state import goal_records as GR
from magi.state import goals as GL
from magi.state import lifecycle as LC

RANGE, HOST = "10.0.0.0/28", "10.0.0.3"
STAGES = {"skill": "external-methodology", "refs": ["asm-inventory"], "objective_inventory": ["passive {item}", "class {item}", "census {item}"],
          "stop_inventory": ["names recorded", "names classed", "names probed"]}
GOALS = ("the exposed hosts are named", "the sign-in pages are named")


class Judge(LlmPlanner):
    """The planner's session: its first turn takes `seconds` and meets the goals of `meets`, turns name `names` and
    `leads` to the record tool, and `seen` holds its answers."""

    def __init__(self, d: Path, *meets: str, seconds: float = 0.1, names: dict[str, list[str]] | None = None,
                 leads: list[dict] | None = None) -> None:
        self.seen: list[str] = []
        said = {"answers": [{"goal": g, "records": rs} for g, rs in (names or {}).items()], **({"leads": leads} if leads else {})}
        replies = {"opus": called(("goal_records", said), seen=self.seen)} if names or leads else {}
        super().__init__(_direct(ScriptedRt(replies), "rule", "goal_records"), d)
        self.d, self.meets, self.seconds = d, list(meets), seconds

    async def turn(self, cause) -> Turned:
        await asyncio.sleep(self.seconds)
        with EventStore(self.d) as s:
            while self.meets:
                execute(operator_ctx(self.d, s), "goal met", {"id": self.meets.pop(), "note": "the map says so"}, confirm="yes")
        return await super().turn(cause)


def _scout(call: dict) -> dict:
    return handback("one host answers", emit=[
        {"kind": "map.upsert_host", "host": HOST, "ports": ["22/tcp:ssh"], "facts": [{"what": "banner", "value": "staging box"}]},
        {"kind": "inventory.upsert", "asset": HOST, "cls": "in", "evidence": "a scope.in entry", "live": True}])


def _recon(tmp_path: Path, mode: str = "auto", *more: str, goals: tuple[str, ...] = GOALS) -> Path:
    """A client's range, and `more`, under `roe.depth: recon`, with the results `goals` the operator asks for."""
    d = amend_engagement(scoped(tmp_path, [("cidr", r) for r in (RANGE, *more)], type_="client", mode=mode), roe=lambda was: {**(was or {}), "depth": "recon"})
    with EventStore(d) as s:
        for text in goals:
            s.apply({"kind": "goal.set", "text": text}, actor="operator")
    return d


def _over(d: Path, planner: Judge | FakePlanner | None, make=coordinator, *at, **kw) -> Coordinator:
    rt = FakeRuntime(scout_script(_scout)[0])
    own_cfg(rt).setdefault("coordinator", {}).update(planner_session="direct" if planner else "off", planner_directs=["rule", "goal_records"])
    c = make(d, *at, rt, **{"planner": planner, **kw})
    c.cfg["coordinator"]["default_objectives"]["cidr"] = STAGES
    return c


def _run(c: Coordinator) -> str:
    return asyncio.run(asyncio.wait_for(c.run(), 40))


def _log(d: Path, *kinds: str) -> list[dict]:
    with EventStore(d, readonly=True) as s:
        return s.log.events(0, kinds or None)


def _asked(d: Path) -> list[tuple[str, str]]:
    """The run's own asks as they were opened: each ask and what it says whole."""
    return [(e["ask"], said_of(e)) for e in _log(d, "gate.open") if e["scope_item"] == "coordinator"]


@pytest.mark.parametrize(("mode", "waits"), [("auto", True), ("supervised", False)], ids=["auto", "no-wait"])
def test_an_unattended_recon_waits_for_the_planner_then_ends_at_recon_complete_with_the_goals_left_unmet(tmp_path, mode, waits):
    """The turn woken by the last scout's landing runs before the run asks: no standstill cuts it."""
    d = _recon(tmp_path, mode)
    assert _run(_over(d, Judge(d, "G-1"), wait_for_operator=waits)) == "paused"
    [(ask, said)] = _asked(d)
    assert ask == "inventory" and f"G-2: {GOALS[1]}" in said and "G-1" not in said and "testing" not in said
    turns, opened = _log(d, "planner.turn"), _log(d, "gate.open")[-1]["seq"]
    closed = _log(d, "coverage.close")[-1]["seq"]
    assert [t["cause"] for t in turns][-1] == "idle" and closed < turns[-1]["read_to"] and turns[-1]["seq"] < opened
    assert [(e["status"], e["why"]) for e in _log(d, "run.end")] == [("paused", "ask")]


def test_a_turn_that_records_nothing_holds_no_unattended_run(tmp_path):
    """Its chain has no session to give, say: the wake stays owed, and the run goes to its ask."""
    d, planner = _recon(tmp_path), FakePlanner()
    assert _run(_over(d, planner)) == "paused"
    assert planner.wakes and [ask for ask, _ in _asked(d)] == ["inventory"] and not _log(d, "planner.turn")


def test_a_harness_reload_that_cannot_be_applied_holds_no_unattended_run(tmp_path):
    """No turn starts while it waits: the run goes to its ask, the wake left owed."""
    d, reloads = _recon(tmp_path), []
    c = _over(d, planner := Judge(d))

    def reload() -> bool:
        if reloads or "scout" not in roles_of(c.rt):
            return False
        c.rt.cfg = {**c.rt.cfg, "roles": {}}
        return not reloads.append(True)
    c.rt.reload_if_changed = reload
    assert _run(c) == "paused" and reloads and c.planner is planner
    assert [ask for ask, _ in _asked(d)] == ["inventory"]


def test_a_recon_with_a_range_set_aside_stands_still_until_the_operator_rules_on_it(tmp_path):
    """Its census is not over, so its recon is not complete: one ask, and one end."""
    d = _recon(tmp_path, "auto", aside := "10.0.9.0/28")
    with EventStore(d) as s:
        seed(s, RANGE, aside)
        s.apply(LC.by_operator(LC.defer_event(aside, "not now")), actor="operator")
    assert _run(_over(d, Judge(d))) == "paused"
    [(ask, said)] = _asked(d)
    step, *parts = said.splitlines()
    assert ask == "standstill" and len(_log(d, "run.end")) == 1
    assert step.index("?") < 60 and "2 goals left unmet" in step and not any(text in step for text in GOALS)
    assert [x for x in parts if any(text in x for text in GOALS)] == [f"G-{n}: {text}" for n, text in enumerate(GOALS, 1)]


def _as_the_old_code_left_it(tmp_path: Path) -> tuple[Path, int]:
    """A ledger of a recon paused at a standstill's ask with the scout's landing unread and the run ended."""
    d = _recon(tmp_path)
    assert _run(_over(d, None)) == "paused"
    at = next(e["seq"] for e in _log(d, "gate.open") if e["ask"] == "inventory") - 1
    old = tmp_path / "old"
    c = cut_coordinator(d, old, at)
    with c.store.borrowed() as (st, mp):
        ask = GK.standstill_gate(st, mp, ["roe.depth is recon, which starts no handler: the operator sets it to testing"], planner=True)
    c.store.apply(ask)
    c.store.apply({"kind": "run.end", "status": "paused", "why": "standstill", "cause": "work"})
    c.close()
    return old, _log(old)[-1]["seq"]


def test_a_recon_the_old_code_paused_at_its_standstill_goes_to_the_planner_and_to_recon_complete(tmp_path):
    d, left = _as_the_old_code_left_it(tmp_path)
    planner = Judge(d)
    assert _run(_over(d, planner)) == "paused"
    new = [e for e in _log(d) if e["seq"] > left]
    order = [e["kind"] if e["kind"] != "gate.open" else e["ask"] for e in new if e["kind"] in ("gate.close", "gate.open", "planner.turn", "run.end")]
    assert order[0] == "gate.close" and order[1] == "planner.turn" and order[-2:] == ["inventory", "run.end"]
    assert "standstill" not in order and all(f"G-{n}: {text}" in _asked(d)[-1][1] for n, text in enumerate(GOALS, 1))
    with EventStore(d) as s:
        assert [g["ask"] for g in GT.pending(s.state)] == ["inventory"]
    assert _run(_over(d, planner)) == "paused" and len(_asked(d)) == 2          # it waits at that ask, and asks nothing more


@pytest.mark.security
def test_recon_complete_approved_with_a_goal_unmet_closes_the_run_out_as_the_goals_stand(tmp_path):
    """The approval is the operator's finish: the next run contacts nothing, asks nothing and closes out."""
    d = _recon(tmp_path)
    assert _run(_over(d, Judge(d))) == "paused"
    with EventStore(d) as s:
        assert "finish recorded" in execute(operator_ctx(d, s), "approve", {"target": "coordinator", "note": "the recon is what we need"})
    c = _over(d, Judge(d))
    assert _run(c) == "done" and roles_of(c.rt).count("scout") == 0
    assert [e["why"] for e in _log(d, "run.end")] == ["ask", "finish"] and len(_asked(d)) == 1
    with EventStore(d, readonly=True) as s:
        assert [g["id"] for g in GL.unmet(s.state)] == ["G-1", "G-2"]


THREE = (*GOALS, "the test hosts are named")
BANNER = f"{HOST} banner"
NAMED = {"G-1": [HOST], "G-2": [], "G-3": [BANNER, HOST]}


def _pending(d: Path) -> dict:
    with EventStore(d, readonly=True) as s:
        [g] = GT.pending(s.state)
        return g


def _operator(d: Path, command: str, **args) -> str:
    with EventStore(d) as s:
        return execute(operator_ctx(d, s), command, args, confirm="yes")


def _unmet(d: Path) -> list[str]:
    with EventStore(d, readonly=True) as s:
        return [g["id"] for g in GL.unmet(s.state)]


@pytest.mark.security
@pytest.mark.parametrize("every", [False, True], ids=["one-unanswered", "every-one-answered"])
def test_recon_complete_approved_declares_the_goals_it_shows_with_records_and_no_other_in_one_write(tmp_path, every):
    """The approval declares met, as the operator, the goals shown with records, in the write of the decision.
    It is also his finish only while another goal stays unmet."""
    d = _recon(tmp_path, goals=THREE)
    assert _run(_over(d, Judge(d, names=NAMED | ({"G-2": [HOST]} if every else {})))) == "paused"
    shown = {g: "\n".join(_pending(d)["facts"][g]) for g in ("G-1", "G-2", "G-3")}
    assert "staging box" in shown["G-3"] and HOST in shown["G-1"] and ("no record" in shown["G-2"]) is not every
    _operator(d, "approve", target="coordinator")
    assert _run(_over(d, Judge(d))) == "done"
    assert _unmet(d) == ([] if every else ["G-2"])
    met = _log(d, "goal.met")
    assert [(e["id"], e["actor"]) for e in met] == [(g, "operator") for g in ("G-1", "G-2", "G-3") if every or g != "G-2"]
    [decided], [closed] = _log(d, "gate.decide"), _log(d, "gate.close")
    assert [decided["seq"], *(e["seq"] for e in met), closed["seq"]] == list(range(decided["seq"], closed["seq"] + 1))
    assert _log(d, "run.end")[-1]["why"] == ("goals met" if every else "finish") and bool(_log(d, "finish")) is not every


@pytest.mark.security
def test_the_planners_naming_of_records_changes_no_goal(tmp_path):
    """Every goal stays as it was before the operator's answer and after a denial,
    and no other writer names a record."""
    d = _recon(tmp_path, goals=THREE)
    planner = Judge(d, names=NAMED)
    assert _run(_over(d, planner)) == "paused"
    assert planner.seen and not any(x.startswith("REFUSED") for x in planner.seen) and _log(d, "goal.records")
    assert _unmet(d) == ["G-1", "G-2", "G-3"] and not _log(d, "goal.met")
    _operator(d, "deny", target="coordinator")
    assert _run(_over(d, Judge(d))) == "paused"
    assert _unmet(d) == ["G-1", "G-2", "G-3"] and not _log(d, "goal.met") and len(_asked(d)) == 2
    with EventStore(d) as s:
        for actor in ("operator", "coordinator"):
            refused(s, {"kind": "goal.records", "answers": [{"goal": "G-2", "records": [HOST]}], "actor": actor})


@pytest.mark.parametrize("names", [{"G-1": [HOST, "F-9"]}, {"G-1": ["10.0.0.77"]}, {"G-1": [f"{HOST} tls:443"]},
                                   {"G-1": ["FT-1"]}, {"G-9": [HOST]}], ids=["lead", "host", "fact", "step", "goal"])
def test_a_record_the_ledger_does_not_hold_answers_no_goal(tmp_path, names):
    """It is refused in the planner's turn by its name, and the ask says that no record was named."""
    d = _recon(tmp_path)
    planner = Judge(d, names=names)
    assert _run(_over(d, planner)) == "paused"
    [(goal, records)] = names.items()
    assert planner.seen and all(x.startswith("REFUSED") and (records[-1] if goal == "G-1" else goal) in x for x in planner.seen)
    assert not _log(d, "goal.records") and "G-1" in _asked(d)[-1][1] and "declares it met on" not in _asked(d)[-1][1]


def test_a_goal_he_rewords_before_he_approves_stays_unmet_and_the_rest_are_declared(tmp_path):
    d = _recon(tmp_path, goals=THREE)
    assert _run(_over(d, Judge(d, names=NAMED))) == "paused"
    _operator(d, "goal edit", id="G-3", text="the test hosts with a login page are named")
    assert "changed since" in _operator(d, "approve", target="coordinator")
    assert _run(_over(d, Judge(d))) == "done" and _unmet(d) == ["G-2", "G-3"]


@pytest.mark.security
def test_an_ask_that_showed_records_declares_no_goal_once_the_run_tests(tmp_path):
    """A run whose goals are met starts no handler,
    so declaring them would leave what the operator promotes untested."""
    d = _recon(tmp_path, goals=THREE)
    assert _run(_over(d, Judge(d, names=NAMED | {"G-2": [HOST]}))) == "paused"
    _operator(d, "set", key="roe.depth", value="testing")
    assert "finish recorded" in _operator(d, "approve", target="coordinator")
    assert _run(_over(d, Judge(d))) == "done" and _unmet(d) == ["G-1", "G-2", "G-3"] and not _log(d, "goal.met")


def test_records_named_again_before_he_answers_replace_the_ask(tmp_path):
    d = _recon(tmp_path, goals=THREE)
    assert _run(_over(d, Judge(d, names=NAMED))) == "paused"
    for names, asks in ((NAMED, 1), ({"G-2": [HOST]}, 2)):
        with EventStore(d) as s:
            s.apply({"kind": "goal.records", "answers": [{"goal": g, "records": r} for g, r in names.items()]}, actor="planner")
        assert _run(_over(d, Judge(d))) == "paused" and len(_asked(d)) == asks
    shown = {g: "\n".join(_pending(d)["facts"][g]) for g in ("G-1", "G-2", "G-3")}
    assert HOST in shown["G-2"] and "no record" in shown["G-1"] and "no record" in shown["G-3"]
    _operator(d, "goal edit", id="G-1", text="the hosts exposed to the Internet are named")
    assert _run(_over(d, Judge(d))) == "paused" and "G-1: the hosts exposed to the Internet" in said_of(_pending(d))
    _operator(d, "set", key="roe.depth", value="testing")
    assert _run(_over(d, Judge(d))) == "paused" and "your approval declares" not in said_of(_pending(d)) and len(_asked(d)) == 4


WHY = "the client learns whether anyone reads its invoices"


def _with_leads(tmp_path: Path) -> Path:
    """`_recon` with three leads nobody settled: F-001 and F-003 on HOST, F-002 on the range, of no host."""
    d = _recon(tmp_path)
    with EventStore(d) as s:
        for claim, on in (("the export answers anyone", {"host": HOST, "name": "open export"}), ("several hosts share one sign-in", {}),
                          ("the status page names the build", {"host": HOST})):
            s.apply({"kind": "lead.add", "scope_item": RANGE, "topic": "other", "claim": claim, "saw": "a link in the front page", **on},
                    actor="operator")
    return d


def test_recon_complete_shows_first_the_leads_the_planner_named_until_they_are_picked_and_the_planner_picks_none(tmp_path):
    """A new naming replaces the ask. The other leads of a host picked since are no longer shown as worth a look,
    though its scout left them open."""
    d = _with_leads(tmp_path)
    planner = Judge(d, leads=[{"lead": "F-002", "host": HOST, "why": WHY}, {"lead": "F-001", "why": WHY}])
    assert _run(_over(d, planner)) == "paused" and not any(x.startswith("REFUSED") for x in planner.seen)
    facts = _pending(d)["facts"]
    assert facts["leads"][:3] == [f"F-002 on {HOST}: Several hosts share one sign-in — {WHY} (/lead settle F-002={HOST})",
                                  f"F-001 on {HOST}: Open export — {WHY} (/lead settle F-001)",
                                  f"F-003 on {HOST}: The status page names the build"]
    assert list(facts["worth"].items()) == [(f"F-002={HOST}", WHY), ("F-001", WHY)] and not _log(d, "lead.pick")
    with EventStore(d) as s:
        s.apply({"kind": "goal.records", "answers": [], "leads": [{"lead": f, "why": WHY} for f in ("F-003", "F-001")]}, actor="planner")
    assert _run(_over(d, Judge(d))) == "paused" and len(_asked(d)) == 2
    lead = next(iter(_pending(d)["facts"]["worth"]))
    assert lead == "F-003" and f"{lead} is picked for {HOST}" in _operator(d, "lead-settle", lead=lead)
    assert _run(_over(d, Judge(d))) == "paused" and len(_asked(d)) == 3
    assert [(e["lead"], e["leads"]) for e in _log(d, "lead.pick")] == [("F-003", ["F-001"])]
    assert "worth" not in _pending(d)["facts"] and f"F-001, F-003 on {HOST}: Open export; The status page names the build" in _pending(d)["facts"]["leads"]


def test_recon_complete_is_asked_again_without_a_lead_that_is_worth_no_look_any_more(tmp_path):
    """A lead stops being worth a look when it is settled or ruled out, its host is denied, or the run tests."""
    d = _with_leads(tmp_path)
    assert _run(_over(d, Judge(d))) == "paused"
    _operator(d, "lead-settle", lead="F-001")
    assert _run(_over(d, Judge(d))) == "paused"
    with EventStore(d) as s:
        s.apply({"kind": "goal.records", "answers": [], "leads": [{"lead": f, "why": WHY} for f in ("F-001", "F-003")]}, actor="planner")
    assert _run(_over(d, Judge(d))) == "paused" and [*_pending(d)["facts"]["worth"]] == ["F-001", "F-003"]
    _operator(d, "facet rule-out", target=f"{HOST}#f-001", id="F-001", reason="the page is a demo")
    assert _run(_over(d, Judge(d))) == "paused" and [*_pending(d)["facts"]["worth"]] == ["F-003"]
    with EventStore(d) as s:
        s.apply({"kind": "scope.rule", "host": HOST, "action": "deny", "note": "it began to refuse us", "group": HOST}, actor="coordinator")
    assert _run(_over(d, Judge(d))) == "paused" and "worth" not in _pending(d)["facts"] and f"F-003 on {HOST}: The status page names the build" in _pending(d)["facts"]["leads"]
    _operator(d, "set", key="roe.depth", value="testing")
    assert _run(_over(d, Judge(d))) == "paused" and "worth" not in _pending(d)["facts"]


CLOSED, OUT, SSO = "10.0.0.4", "10.0.0.5", "sso.idp.test"


@pytest.mark.parametrize(("lead", "words"), [({"lead": "F-009"}, "no lead F-009"), ({"lead": "F-002"}, "names no host"),
                                             ({"lead": "F-001", "host": "10.0.0.7"}, "holds no 10.0.0.7"),
                                             ({"lead": "F-001", "host": CLOSED}, f"{CLOSED} is not in scope, or an exclusion or a scope rule bars it"),
                                             ({"lead": "F-001", "host": OUT}, f"{OUT} is not in scope, or an exclusion or a scope rule bars it"),
                                             ({"lead": "F-001", "host": SSO}, f"{SSO} is a login-only host")],
                         ids=["unknown", "no host", "host unknown", "closed", "excluded", "login-only"])
def test_a_lead_no_scout_could_be_sent_to_is_named_by_no_record(tmp_path, lead, words):
    """What "Recon complete" shows as worth a look is what `lead settle` takes: both refuse the same, in the same
    words."""
    d = _with_leads(tmp_path)
    amend_engagement(d, scope=lambda was: {**was, "out": [{"kind": "host", "value": OUT}], "login_only": [SSO]})
    with EventStore(d) as s:
        for host in (CLOSED, OUT):
            s.apply({"kind": "inventory.upsert", "asset": host, "cls": "in", "evidence": "a scope.in entry", "live": True})
        s.apply({"kind": "scope.rule", "host": CLOSED, "action": "deny", "note": "it began to refuse us", "group": CLOSED}, actor="coordinator")
    planner = Judge(d, leads=[{**lead, "why": WHY}])
    assert _run(_over(d, planner)) == "paused"
    assert planner.seen and all(x.startswith("REFUSED") and words in x for x in planner.seen) and not _log(d, "goal.records")
    assert "worth" not in _pending(d)["facts"]
    with pytest.raises((CommandError, Refused), match=re.escape(words)):
        _operator(d, "lead-settle", lead="=".join(x for x in (lead["lead"], lead.get("host")) if x))
    with EventStore(d) as s:
        refused(s, {"kind": "lead.pick", "lead": lead["lead"], "asset": lead.get("host"), "actor": "operator"})


def test_what_a_goal_may_be_answered_by_is_read_in_the_ledgers_words(tmp_path):
    """A lead and a dead end are said by their text. While the run tests no record is named for a goal."""
    s = seed(mk(tmp_path), "h1")
    s.apply({"kind": "goal.set", "text": GOALS[0]}, actor="operator")
    spawn(s, "h1", worker_id="worker:w1")
    as_worker(s, deadend("h1", objective="log in as admin"), "worker:w1")
    host_lead(s, "h1", "/login")
    [lead], [dead] = s.state["findings"], s.state["dead_ends"]
    said = GR.said(s, [lead["id"], dead["id"], "h1 os", "h9"])
    assert list(said) == [lead["id"], dead["id"]]
    assert lead["title"] in said[lead["id"]] and "log in as admin" in said[dead["id"]]
    refused(s, {"kind": "goal.records", "answers": [{"goal": "G-1", "records": [lead["id"]]}], "actor": "planner"}, "testing")


def test_a_run_whose_goals_are_met_ends_once_the_turn_the_ledger_owes_is_over(tmp_path):
    """The hand-back that met the coverage goal woke the planner: the run closes out once a turn read it."""
    d = lab(tmp_path)
    rt = FakeRuntime(_closing)
    own_cfg(rt).setdefault("coordinator", {}).update(planner_session="direct", planner_directs=["rule"])
    assert _run(coordinator(d, rt, DELIV, planner=Judge(d, seconds=0.5), wait_for_operator=False)) == "done"
    [end], back = _log(d, "run.end"), _log(d, "handler.return")[-1]
    assert end["why"] == "goals met" and any(back["seq"] <= t["read_to"] < end["seq"] for t in _log(d, "planner.turn"))


def test_recon_complete_is_asked_once_every_part_of_a_list_is_read_and_the_planner_had_its_turn_on_it(tmp_path):
    """Thirteen unlike hosts make two parts. The ask waits for both and for the turn owed once the seed closed."""
    hosts = [f"h{chr(97 + n)}.example" for n in range(13)]
    d = amend_engagement(scoped(tmp_path, [("host", h) for h in hosts], type_="client", mode="auto"), admission="inventory",
                         roe=lambda was: {**(was or {}), "depth": "recon"})
    with EventStore(d) as s:
        for h in hosts:
            page(s, h, h.partition(".")[0])
    rt = FakeRuntime(scout_script(reads_part)[0])
    own_cfg(rt).setdefault("coordinator", {}).update(planner_session="direct", planner_directs=["rule"])
    assert _run(coordinator(d, rt, planner=Judge(d))) == "paused"
    [closed] = [e["seq"] for e in _log(d, "coverage.close")]
    turns, [asked] = _log(d, "planner.turn"), [e for e in _log(d, "gate.open") if e["ask"] == "inventory"]
    assert closed < next(t["seq"] for t in turns if t["seen_to"] >= closed) < asked["seq"]
    assert max(e["seq"] for e in _log(d, "inventory.upsert") if e.get("read")) < closed
    assert "13 host(s): 13 read" in said_of(asked) and "13 hosts, 0 of them" in asked["next_step"]
