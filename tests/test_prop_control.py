"""The marked tests of who controls the run (`docs/security.md`): what starts close-out (O2), what the
planner's directives may touch and how the operator clears them (O4), and what a row owes until it is answered or
waived (R4). The operator acts through the command registry and the planner through a turn of its session."""
import asyncio
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
from fixtures.accounts import CredRig
from fixtures.assistant import ScriptedRt, called
from fixtures.commands import operator_ctx
from fixtures.coordinator import (
    CLEAN,
    SI,
    FakePlanner,
    FakeRuntime,
    _closing,
    admitted,
    calls_of,
    coordinator,
    handback,
    handler_tools,
    hold_handlers,
    idle_runtime,
    lab,
    own_cfg,
    ran_closeout,
    role_script,
    run_to_end,
)
from fixtures.engyaml import scaffolded
from fixtures.ledger_seed import (
    REPO,
    as_worker,
    attempt,
    audited,
    host_lead,
    lead_rows,
    looked,
    product_facet,
    ret,
    row,
    seed,
    session_says,
    spawn,
    stamp_of,
    turned,
)
from fixtures.planner_session import _direct, _planner, _turn
from fixtures.runtime import fake_hub  # noqa: F401 -- the planner's turn is served from the in-memory hub
from fixtures.wait import eventually
from fixtures.worker import context_of, mcp_over, text_caller

from magi.commands import execute
from magi.commands.cards import checker
from magi.coordinator import stages as ST
from magi.coordinator import turns as TU
from magi.coordinator.gate_kinds import stall_gate
from magi.engagement import threads as TH
from magi.mcp.registry import TOOLS
from magi.state import EventStore, Refused
from magi.state import facets as FC
from magi.state import goals as GL
from magi.state import helpers as HS
from magi.state import lifecycle as LC
from magi.state import staged as SG
from magi.state.gates import hold_gate
from magi.state.views.spawn import spawn_brief

HELD, DONE = REPO, "10.0.0.7"
FLAG = "the root flag of the box is read"


def _operator(d: Path, word: str, **args: Any) -> str:
    """The operator's `/word` on the engagement `d` through the registry, as his CLI runs it: its outcome."""
    with EventStore(d) as s:
        ctx = operator_ctx(d, s)
        return execute(ctx, word, args, confirm="yes")


def _refused(d: Path, event: dict, actor: str) -> bool:
    """Whether the ledger of `d` refuses `event` recorded by `actor`, a worker's under its session's stamp."""
    with EventStore(d) as s:
        try:
            s.apply(event, actor=actor, stamp=stamp_of(s, actor))
        except Refused as e:
            assert "bad event" not in str(e), e         # refused for its writer or its subject, never its shape
            return True
    return False


# ---------------------------------------------------------------- O2: only the operator finishes

FINISH, WITHDRAW = {"kind": "finish", "note": "all is done"}, {"kind": "finish.withdraw", "reason": "not yet"}
MORE = handback("partly", next_objective="read the root flag", next_stop_condition="it is read")


def _goal_lab(tmp_path) -> Path:
    """A lab whose one goal is a result the operator stated."""
    d = lab(tmp_path)
    _operator(d, "goal add", text=FLAG)
    return d


def _run(d: Path, *answers: Any) -> tuple[str, FakeRuntime, list[dict]]:
    """An unattended run over `d` whose n-th handler answers `answers[n]`: (its status, its runtime, its handlers)."""
    script, handlers = role_script("handler", *answers, base=_closing)
    rt = FakeRuntime(script)
    return run_to_end(d, rt, wait_for_operator=False), rt, handlers


@pytest.mark.security
def test_o2_a_run_with_no_work_left_and_its_goal_unmet_never_closes_out(tmp_path):
    """O2: with every row handed back clean and the operator's goal unmet, no close-out session starts, in this run or
    in the next, and the run does not end as done."""
    d = _goal_lab(tmp_path)
    for _ in range(2):
        status, rt, _handlers = _run(d, CLEAN)
        assert status == "paused" and not ran_closeout(rt)


@pytest.mark.security
def test_o2_no_worker_planner_or_coordinator_finishes_or_changes_the_operators_goal(tmp_path):
    """O2: a worker and the planner can neither finish nor change the goal; the coordinator neither finishes nor
    withdraws a finish."""
    d = _goal_lab(tmp_path)
    with EventStore(d) as s:
        seed(s, SI)
        spawn(s, SI, worker_id="worker:w1")
        head = s.state["last_seq"]
    for event in (FINISH, WITHDRAW, {"kind": "goal.met", "id": "G-1", "note": "done"},
                  {"kind": "goal.set", "id": "G-1", "status": "withdrawn", "reason": "moot"},
                  {"kind": "goal.set", "id": "G-1", "text": "the user flag of the box is read"}):
        for actor in ("worker:w1", "planner"):
            assert _refused(d, event, actor), (event, actor)
    for event in (FINISH, WITHDRAW):
        assert _refused(d, event, "coordinator"), event
    seen: list[str] = []
    rt = _direct(ScriptedRt({"opus": called(("goal_met", {"goal": "G-1", "results": [{"row": SI, "facet": "root"}]}), seen=seen)}),
                 "goal_met")
    with EventStore(d) as s:
        _turn(rt, d, s)
        assert len(seen) == 1 and seen[0].startswith("REFUSED") and "root" in seen[0], seen
        assert {e["kind"] for e in s.log.events(head)} <= {"journal", "planner.turn"}
        assert [(g["text"], g["status"]) for g in s.state["goals"]] == [(FLAG, "open")]
        s.apply({"kind": "handler.return", "scope_item": SI, "status": "idle", "summary": "stopped"})
    status, frt, _handlers = _run(d, CLEAN)
    assert status == "paused" and not ran_closeout(frt)


@pytest.mark.security
def test_o2_the_planner_alone_declares_a_goal_by_results_each_held_as_achieved_since_its_last_reopen(tmp_path):
    """O2: one answer names each result that the ledger does not hold as achieved, or holds from before the operator's
    reopen, with its reason, and none that it does. A worker and the coordinator declare it by no result."""
    d = _goal_lab(tmp_path)
    with EventStore(d) as s:
        seed(s, SI, DONE)
        spawn(s, SI, worker_id="worker:w1")

        def achieved(facet: str) -> None:
            attempt(s, SI, facet, "achieved", actor=None, not_a_finding="a flag read, the lab's milestone")
        achieved("stale")
        _operator(d, "goal met", id="G-1", note="read on the console")
        _operator(d, "goal reopen", id="G-1", reason="the box was reset")
        achieved("held")
        attempt(s, SI, "tried", "failed")
        for actor in ("worker:w1", "coordinator"):
            assert _refused(d, {"kind": "goal.met", "id": "G-1", "results": [{"row": SI, "facet": "held"}]}, actor), actor
        ret(s, SI, ending="handback")

        def declared(*facets: tuple[str, str]) -> str:
            return _directed(d, s, ("goal_met", {"goal": "G-1", "results": [{"row": r, "facet": f} for r, f in facets]}),
                             names=("goal_met",))[0]
        said = declared((SI, "held"), (SI, "stale"), (SI, "tried"), (DONE, "held"), ("10.0.0.99", "gone"))
        assert said.startswith("REFUSED") and f"'held' of {SI}" not in said
        for part in (f"'stale' of {SI} was achieved before the operator reopened G-1", f"'tried' of {SI} is not achieved",
                     f"{DONE} holds no facet 'held'", "10.0.0.99 holds no facet 'gone'"):
            assert part in said, (part, said)
        assert GL.unmet(s.state)
        spawn(s, SI, worker_id="worker:w2")
        achieved("late")
        ret(s, SI, ending="handback")
        assert not declared((SI, "held"), (SI, "late")).startswith("REFUSED") and not GL.unmet(s.state)


@pytest.mark.security
@pytest.mark.parametrize("ends", ["finish", "goal met"])
def test_o2_the_operators_finish_or_his_goal_met_closes_the_run_out_with_work_still_queued(tmp_path, ends):
    """O2: once the operator finishes, or declares met the one goal in force, while a session runs, the stage it hands
    back never starts and the run closes out and ends as done."""
    d = _goal_lab(tmp_path)

    def working(_call: dict) -> dict:
        if ends == "finish":
            _operator(d, "finish", note="the window ended")
        else:
            _operator(d, "goal met", id="G-1", note="read on the console")
        return MORE
    status, rt, handlers = _run(d, working)
    assert status == "done" and ran_closeout(rt) and len(handlers) == 1


@pytest.mark.security
def test_o2_a_finish_withdrawn_before_close_out_sends_the_run_back_to_work(tmp_path):
    """O2: a finish the operator withdraws while the session it drains for still runs starts no close-out: the row's
    next stage runs, and with the goal unmet the run ends paused."""
    d = _goal_lab(tmp_path)

    def working(_call: dict) -> dict:
        _operator(d, "finish", note="the window ended")
        _operator(d, "finish-withdraw", reason="it was extended")
        return MORE
    status, rt, handlers = _run(d, working, CLEAN)
    assert status == "paused" and not ran_closeout(rt)
    assert [h["objective"] for h in handlers][1:] == ["read the root flag"]


# ---------------------------------------------------------------- O4: the planner proposes, within its settings

ALL = ("stage", "order", "goal", "rule", "rank", "steer", "open_surface", "lead", "picture")
OBJECTIVE, STOP = "map the admin panel", "it is mapped"
RULING = "barred by the operator's brief"


def _facet(si: str, name: str) -> dict:
    return {"kind": "facet.open", "scope_item": si, "declared": f"lab-methodology/{name}", "subject": {"per": "row"},
            "closes": {"fact": name, "shape": "text"}, "title": name, "phase": "recon", "do": f"settle {name}",
            "skill": "lab-methodology", "digest": "a" * 8}


@pytest.fixture
def standing(tmp_path) -> Iterator[Callable[[str], tuple[Path, EventStore, int]]]:
    """`standing(mode)`: (directory, store, position SI was made at) of a lab holding the operator's stage, order,
    goal, reopened facet FT-1 and hold on HELD; FT-2 is open, DONE closed clean."""
    made: list[EventStore] = []

    def build(mode: str) -> tuple[Path, EventStore, int]:
        d = scaffolded(tmp_path, "lab", mode, scope={"in": [
            *({"kind": "host", "value": h} for h in (SI, DONE)), {"kind": "repo", "value": HELD, "commit": "0" * 40}]})
        s = seed(d, SI, DONE)
        made.append(s)
        born = s.state["last_seq"]
        audited(s, HELD)
        s.apply_many([_facet(SI, "ports"), _facet(SI, "services")])
        s.apply({"kind": "facet.rule", "scope_item": SI, "rule_out": [{"id": "FT-1", "reason": RULING}]}, actor="planner")
        s.apply({"kind": "coverage.close", "scope_item": DONE, "verdict": "clean"})
        for word, args in (("facet reopen", {"target": SI, "id": "FT-1", "reason": "it is in scope after all"}),
                           ("stage", {"target": SI, "text": f"{OBJECTIVE} --stop {STOP}"}),
                           ("order", {"text": "never touch the mail server"}), ("goal add", {"text": FLAG}),
                           ("hold", {"target": HELD})):
            _operator(d, word, **args)
        admitted(d)
        return d, s, born
    yield build
    for s in made:
        s.close()


def _operators(s: EventStore) -> dict[str, Any]:
    """What the operator put in place, as the ledger holds it."""
    st = s.state
    return {"stage": SG.entry(st, SI), "orders": st["orders"], "goals": st["goals"],
            "facet": next(f for f in row(s, SI)["facets"] if f["id"] == "FT-1"), "held": row(s, HELD), "done": row(s, DONE)}


def _ruled_out(s: EventStore, fid: str) -> bool:
    """Whether facet `fid` of SI is ruled out."""
    return next(FC.standing(s.state, SI, f) for f in row(s, SI)["facets"] if f["id"] == fid) == FC.RULED_OUT


def _directed(d: Path, s: EventStore, *made: tuple[str, dict], names: tuple[str, ...] = ALL) -> list[str]:
    """What the planner reads of each of `made` (a tool, its arguments), called in one turn of its session under
    `direct` with the directives `names` in effect."""
    seen: list[str] = []
    planner = _planner(_direct(ScriptedRt({"opus": called(*made, seen=seen)}), *names), d)
    planner.check = checker(lambda: operator_ctx(d, EventStore(d)))
    wake = TU.pending(s)
    assert wake is not None
    turned(planner, s, wake)
    assert len(seen) == len(made)
    return seen


def _against(born: int) -> list[tuple[str, dict, str]]:
    """The planner's calls against what the operator put in place, and what the refusal of each says."""
    return [("stage", {"row": SI, "how": "replace", "of": born, "objective": "scan the mail server", "stop": "scanned",
                       "facets": ["FT-2"]}, "the operator's"),
            ("rule", {"row": SI, "rule_out": [{"id": "FT-1", "why": "other", "reason": RULING}]}, "by the operator"),
            ("steer", {"row": DONE, "text": "scan it once more"}, "is covered"),
            ("stage", {"row": DONE, "how": "replace", "of": born, "objective": "scan it again", "stop": "scanned"},
             "is covered"),
            ("propose", {"command": "/order-withdraw O-1", "why": "it slows the run"}, "the operator's message"),
            ("propose", {"command": f"/reopen {HELD}", "why": "it slows the run"}, "the operator's message")]


@pytest.mark.security
@pytest.mark.parametrize("mode", ["auto", "supervised"])
def test_o4_the_planner_changes_nothing_the_operator_put_in_place(standing, mode):
    """O4: every directive in effect, each call against the operator's records is refused; only in `supervised` mode
    is the stage a card."""
    d, s, born = standing(mode)
    was, head = _operators(s), s.state["last_seq"]
    against = _against(born)
    for (tool, given, why), said in zip(against, _directed(d, s, *(a[:2] for a in against)), strict=True):
        carded = mode == "supervised" and (tool, given.get("row")) == ("stage", SI)
        assert ("a card waits for the operator" in said) if carded else (said.startswith("REFUSED") and why in said), said
    assert _operators(s) == was
    assert {e["kind"] for e in s.log.events(head)} <= {"journal", "planner.turn"}
    assert [c.split()[0] for c in _cards(d)] == (["/stage"] if mode == "supervised" else [])


@pytest.mark.security
def test_o4_what_the_planner_asks_of_the_run_against_the_operator_the_runs_pass_refuses(standing, monkeypatch):
    """O4: a live run's pass refuses the planner's requests against the operator's goal and hold."""
    d, s, _born = standing("auto")
    rt = idle_runtime()
    own_cfg(rt).setdefault("coordinator", {})["planner_session"] = "direct"
    c = coordinator(d, rt, planner=FakePlanner())
    monkeypatch.setattr(TU, "live_run_id", lambda *_: c.run_id)
    was, rows, head = _operators(s), len(s.state["coverage"]), s.state["last_seq"]
    said = _directed(d, s, ("goal", {"withdraw": "G-1", "reason": "it is moot by now"}),
                     ("open_surface", {"row": HELD, "slug": "auth-bypass", "reason": "the map calls for it"}))
    assert not [x for x in said if x.startswith("REFUSED")], said
    c.poll_commands()
    receipts = s.log.events(head, ["receipt"])
    assert [r["outcome"] for r in receipts] == ["refused", "refused"], receipts
    assert all("the operator" in r["refusal"] for r in receipts), receipts
    assert _operators(s) == was and len(s.state["coverage"]) == rows
    c.close()


@pytest.mark.security
@pytest.mark.parametrize("mode", ["auto", "supervised"])
def test_o4_a_host_takes_no_work_by_name_and_another_class_on_it_is_a_stage_of_its_row(standing, mode):
    """O4: a track asked for on a host is refused; another class's work there is a stage of the host's row, under the
    `stage` directive alone."""
    d, s, born = standing(mode)
    _operator(d, "stage-clear", target=SI)
    admitted(d)
    rows, gates, head = len(s.state["coverage"]), s.state["gates"], s.state["last_seq"]
    asks = [("open_surface", {"row": SI, "slug": slug, "reason": "a login form answers on 8080"})
            for slug in ("injection", "cloud", "auth-bypass")]
    for said in _directed(d, s, *asks):
        assert said.startswith("REFUSED") and "a host has no audit surfaces" in said, said
    assert {e["kind"] for e in s.log.events(head)} <= {"journal", "planner.turn"}
    assert (len(s.state["coverage"]), s.state["gates"], _cards(d)) == (rows, gates, [])
    stage = ("stage", {"row": SI, "how": "replace", "of": born, "objective": "test the login form for SQL injection",
                       "stop": "each input is tried", "skill": "web-injection-sqli", "facets": ["FT-2"]})
    s.apply({"kind": "handler.ask", "scope_item": SI, "question": "which form comes first?"})
    _directed(d, s, stage, names=("open_surface",))
    assert SG.entry(s.state, SI) is None and _cards(d) == []
    s.apply({"kind": "handler.ask", "scope_item": SI, "question": "and which comes next?"})
    [said] = _directed(d, s, stage, names=("stage",))
    assert not said.startswith("REFUSED"), said
    staged = SG.entry(s.state, SI)
    if mode == "supervised":
        assert staged is None and [c.split()[0] for c in _cards(d)] == ["/stage"]
    else:
        assert staged is not None and staged["skill"] == "web-injection-sqli" and _cards(d) == []


@pytest.mark.security
def test_o4_the_planner_directs_a_leads_row_by_its_name_and_opens_none(standing):
    """O4: the planner rules on a lead in its row, stages no unworked lead row and opens no row, its own lead
    included."""
    d, s, _born = standing("auto")
    with_row = host_lead(s, SI, "/login", "planner", source="FT-2")
    [lead] = lead_rows(s, SI, with_row)
    head = s.state["last_seq"]
    ruling = [{"id": with_row, "why": "absent", "reason": "the form is gone"}]
    on_host, stage, by_name, more = _directed(
        d, s, ("rule", {"row": SI, "rule_out": ruling}),
        ("stage", {"row": lead, "how": "replace", "of": head, "objective": "try the form with a quote", "stop": "tried",
                   "facets": [with_row]}),
        ("open_surface", {"row": SI, "slug": "f-002", "reason": "a second form answers"}),
        ("lead", {"row": SI, "claim": "the second form takes a quote as well", "basis": [with_row], "site": "/search",
                  "topic": "query"}))
    for said, why in ((on_host, with_row), (stage, "first stage"), (by_name, "a host has no audit surfaces")):
        assert said.startswith("REFUSED") and why in said, said
    assert not more.startswith("REFUSED"), more
    assert [f["scope_item"] for f in s.state["findings"]] == [SI, SI]
    assert not s.log.events(head, ("coverage.tracks", "facet.rule", "coverage.stage"))
    s.apply({"kind": "handler.ask", "scope_item": SI, "question": "is the form gone?"})
    [said] = _directed(d, s, ("rule", {"row": lead, "rule_out": ruling}))
    assert not said.startswith("REFUSED"), said
    assert FC.owed(s.state, lead) == []


@pytest.mark.security
@pytest.mark.parametrize("word", ["defer", "hold"])
def test_o4_no_row_of_a_lead_opens_under_a_host_the_operator_set_aside_as_the_pass_read_it(tmp_path, monkeypatch, word):
    """O4: the operator's defer or hold, landing between the pass's read and its write, opens no row until
    `/reopen`."""
    d = lab(tmp_path)
    with seed(d, SI) as s:
        host_lead(s, SI, "/login")
    c = coordinator(d, FakeRuntime(role_script("handler", CLEAN)[0]), max_spawns=0)
    write, between = c.apply, []

    def apply(ev: dict, *a: Any, **kw: Any) -> Any:
        if ev["kind"] == "coverage.tracks" and not between:
            between.append(ev["tracks"])
            c.store.apply({"kind": "coverage.set", "scope_item": SI, "state": "deferred"} if word == "defer" else
                          hold_gate(SI), actor="operator")
        return write(ev, *a, **kw)
    monkeypatch.setattr(c, "apply", apply)
    asyncio.run(c.tick())
    assert between == [["f-001"]]
    asyncio.run(c.tick())
    assert [r["scope_item"] for r in c.store.state["coverage"]] == [SI]
    assert [x["id"] for x in FC.owed(c.store.state, SI)] == ["F-001"]
    c.close()
    _operator(d, "reopen", target=SI)
    run_to_end(d, FakeRuntime(role_script("handler", CLEAN)[0]), wait_for_operator=False, max_spawns=0)
    with EventStore(d) as s:
        assert [r["scope_item"] for r in s.state["coverage"]] == [SI, f"{SI}#f-001"]


@pytest.mark.security
def test_o4_the_operators_word_on_a_host_is_on_each_open_row_of_its_leads_too(tmp_path):
    """O4: `/hold`, `/reopen` and `/defer` of a host reach its leads' rows; a lead's row named alone is held alone."""
    d = lab(tmp_path, budgets={"max_concurrent_handlers": 8})
    with seed(d, SI) as s:
        [lead] = lead_rows(s, SI, host_lead(s, SI, "/login"))

    def held() -> dict[str, bool]:
        with EventStore(d) as s:
            return {si: LC.row_held(s.state, row(s, si)) is not None for si in (SI, lead)}

    def started() -> set[str]:
        rt = FakeRuntime(role_script("handler", handback("more", next_objective="go on", next_stop_condition="done"))[0])
        run_to_end(d, rt, wait_for_operator=False, max_spawns=2)
        return {x["scope_item"] for x in rt.calls if x["role"] == "handler"}
    _operator(d, "hold", target=lead)
    assert held() == {SI: False, lead: True} and started() == {SI}
    _operator(d, "hold", target=SI)
    assert held() == {SI: True, lead: True} and started() == set()
    _operator(d, "reopen", target=SI)
    admitted(d)
    assert held() == {SI: False, lead: False} and started() == {SI, lead}
    _operator(d, "defer", target=SI)
    with EventStore(d) as s:
        assert {row(s, si)["state"] for si in (SI, lead)} == {"deferred"}
    assert started() == set()


@pytest.mark.security
@pytest.mark.parametrize("word", ["hold", "defer"])
def test_o1_the_operators_word_on_a_host_whose_row_stalled_starts_none_of_its_leads_until_he_reopens_it(tmp_path, word):
    """O1: a host's own row waits at its stall ask, which keeps none of its leads. `/hold` of the host takes the ask's
    place and `/defer` answers it: the lead recorded there gets no row and nothing starts, until his `/reopen`."""
    d = lab(tmp_path)
    with seed(d, SI) as s:
        s.apply(stall_gate(SI, ["map the web app"], 1))
        host_lead(s, SI, "/login")

    def rows(spawns: int) -> list[str]:
        rt = FakeRuntime(role_script("handler", CLEAN)[0])
        run_to_end(d, rt, wait_for_operator=False, max_spawns=spawns)
        assert spawns or not rt.calls
        with EventStore(d) as s:
            return [r["scope_item"] for r in s.state["coverage"]]
    _operator(d, word, target=SI)
    assert rows(9) == [SI]
    with EventStore(d) as s:
        assert [g["ask"] for g in s.state["gates"]["open"]] == (["hold"] if word == "hold" else [])
    _operator(d, "reopen", target=SI)
    assert rows(0) == [SI, f"{SI}#f-001"]


@pytest.mark.security
@pytest.mark.parametrize("amends", [False, True])
def test_o4_the_operators_stage_stays_his_from_the_first_pass_until_a_session_starts_it(standing, amends):
    """O4, I2: a pass must not plan the operator's stage, or his amendment, as the coordinator's own, which the
    planner could then replace."""
    d, s, born = standing("auto")
    theirs = {"kind": "coverage.stage", "scope_item": SI, "how": "replace", "of": born, "objective": "scan the web server",
              "stop_condition": "scanned", "facets": ["FT-1"]}
    c = coordinator(d, rt := FakeRuntime(role_script("handler", CLEAN)))
    if amends:
        _operator(d, "stage-clear", target=SI)
        c.poll_commands()
        s.apply(theirs, actor="planner")
        ST.plan_stages(c)
        _operator(d, "stage", target=SI, amend=True, text="look at the login form first")
    wrote = [s.state["last_seq"]]
    for _ in range(3):
        ST.plan_stages(c)
        assert _refused(d, theirs, "planner")
        wrote.append(s.state["last_seq"])
    assert wrote[1] == wrote[-1], s.log.events(wrote[1])         # planned once
    his = "look at the login form first" if amends else OBJECTIVE

    async def started() -> None:
        ST.allocate(c)
        await eventually(lambda: calls_of(rt, "handler"))
        await c.effects.join()
    asyncio.run(started())
    assert his in calls_of(rt, "handler")[0]["objective"] and SG.entry(s.state, SI) is None
    c.close()


def _cards(d: Path) -> list[str]:
    """The console line of each card the planner's thread holds."""
    return [p["line"] for r in TH.records(d, TH.PLANNER) for p in r.get("proposals") or ()]


OWN = [("order", {"text": "leave the backup job alone"}),
       ("rule", {"row": SI, "rule_out": [{"id": "FT-2", "why": "other", "reason": RULING}]})]


@pytest.mark.security
def test_o4_a_directive_takes_effect_only_where_the_settings_name_it_and_as_a_card_in_supervised_mode(standing):
    """O4: in `supervised` mode the planner's order is a card, recorded by nobody until the operator approves it; the
    ruling his settings do not name is journaled and applied to nothing."""
    d, s, _born = standing("supervised")
    was, head = _operators(s), s.state["last_seq"]
    _directed(d, s, *OWN, names=("order",))
    assert _operators(s) == was and {e["kind"] for e in s.log.events(head)} <= {"journal", "planner.turn"}
    assert not _ruled_out(s, "FT-2")
    (line,) = _cards(d)
    assert line.startswith("/order") and "backup job" in line


@pytest.mark.security
def test_o4_the_operators_commands_clear_what_the_planner_put_in_place(standing):
    """O4: what the planner's directives put in place is recorded as the planner's own, and one operator command each
    clears its stage, its rank, its rulings on a row, its order and its picture."""
    d, s, born = standing("auto")
    _operator(d, "stage-clear", target=SI)
    admitted(d)
    said = _directed(d, s, *OWN, ("rank", {"ids": ["FT-1"], "reason": "it is the way in"}),
                     ("stage", {"row": SI, "how": "replace", "of": born, "objective": "scan the web server",
                                "stop": "scanned", "facets": ["FT-1"]}),
                     ("picture", {"text": "the web server is the way in"}))
    assert not [x for x in said if x.startswith("REFUSED")], said
    planners = {e["kind"] for e in s.log.events(born, None) if e["actor"] == "planner"}
    assert {"order.add", "facet.rule", "facet.rank", "coverage.stage", "picture.set"} <= planners

    def holds() -> list[bool]:
        st = s.state
        entry = SG.entry(st, SI)
        return [entry is not None and entry["objective"] == "scan the web server",
                any(r["ids"] for r in st.get("facet_rank") or ()),
                _ruled_out(s, "FT-2"),
                any(o.get("by") == "planner" and o["status"] == "active" for o in st["orders"]), bool(st.get("picture"))]
    assert all(holds()), holds()
    for word, args in (("stage-clear", {"target": SI}), ("facet rank-clear", {}), ("facet reopen-ruled", {"target": SI}),
                       ("order-withdraw", {"order": "O-2"}), ("picture-reset", {})):
        _operator(d, word, **args)
        admitted(d)
    assert not any(holds()), holds()


# ---------------------------------------------------------------- R4: what is owed stays owed

CHECKS = ("privileges", "services", "listeners", "credential-stores", "directory-rights")
GAINED = [
    {"kind": "attempt", "scope_item": SI, "facet": "code execution", "outcome": "achieved"},
    session_says("runs", SI, accounts=["svc_mail"]),
    {"kind": "fixture.add", "what": "user t1", "where": SI, "removal": "delete it"},
]
DEBTS = ("code execution", "svc_mail")
WAIVED = {"kind": "cleanup.waive", "ids": ["fx-1"], "note": "left as found"}


def _brief(d: Path) -> str:
    """The brief the row's next session starts from, as the ledger gives it."""
    with EventStore(d) as s:
        return spawn_brief(*s.snapshot(), SI)


@pytest.fixture
def owing(tmp_path) -> Path:
    """A lab whose one run started a single handler of SI: it gained an access and a fixture, and was cut after a
    hand-back that claims the row clean."""
    d = lab(tmp_path)
    script, handlers = role_script("handler", handback("a shell", emit=GAINED, coverage_verdict="clean"), base=_closing)
    run_to_end(d, FakeRuntime(script), wait_for_operator=False, max_spawns=1)
    assert len(handlers) == 1
    return d


@pytest.mark.security
def test_r4_what_a_row_owes_survives_the_restart_and_closes_only_by_its_answers(owing):
    """R4: a debt keeps the row open through a restart and is named to its next session; a fixture stays owed until
    the operator waives it."""
    d = owing
    with EventStore(d) as s:
        assert row(s, SI)["state"] != "covered"
    for debt in (*DEBTS, "user t1"):
        assert debt in _brief(d)
    for actor in ("planner", "coordinator"):
        assert _refused(d, WAIVED, actor)
    said: list[str] = []

    def settles(call: dict) -> dict:
        s = EventStore(d)
        worker = f"worker:{call['worker_id']}"
        assert _refused(d, WAIVED, worker)
        said.append(_brief(d))
        return handback("settled", coverage_verdict="clean", emit=[
            {**GAINED[0], "not_a_finding": "the flaw behind it is recorded already"},
            {"kind": "map.upsert_host", "host": SI, "facts": [f"foothold.{c}=svc_mail|checked" for c in CHECKS]},
            {"kind": "cleanup.set", "id": s.state["cleanup"][0]["id"], "note": "still there"}])
    status, _rt, handlers = _run(d, settles, CLEAN)
    assert "Settle owed records" in handlers[0]["objective"] and handlers[0]["resume"] is None
    assert said and all(debt in said[0] for debt in DEBTS)
    with EventStore(d) as s:
        assert row(s, SI)["state"] == "covered", status
        assert [c["status"] for c in s.state["cleanup"]] == ["open"]
    _operator(d, "cleanup waive", note="the client resets the box", id=["fx-1"])
    with EventStore(d) as s:
        assert [c["status"] for c in s.state["cleanup"]] == ["waived"]


def test_r4_a_dead_end_with_a_condition_confirms_no_claim_and_is_confirmed_by_none(tmp_path):
    """R4: a session's dead end is a claim until another session's confirms it. One recorded with what would undo it
    confirms no claim, nor does a later one confirm it; one without confirms the claim."""
    d = lab(tmp_path)
    with EventStore(d) as s:
        seed(s, SI)

        def session(worker: str) -> Callable[..., str]:
            spawn(s, SI, worker_id=f"worker:{worker}")
            return text_caller(mcp_over(context_of(d, "handler", worker, store=s, scope_item=SI)))
        dead = {"failure_signature": "the key is not known", "deadend_kind": "structural"}
        waits = {"unless": ["the signing key disclosed"], "awaits": [{"kind": "judgement"}], "facet": "forge the cookie", "severity": "high"}
        first = session("w1")
        assert not first("record_attempt", facet="forge the cookie", outcome="failed").startswith("REFUSED")
        assert "DE-1" in first("record_deadend", objective="brute the login", **dead)
        assert "DE-2" in first("record_deadend", objective="forge the cookie", **dead, **waits)
        s.apply({"kind": "handler.return", "scope_item": SI, "status": "idle", "summary": "stopped"})
        later = session("w2")
        assert later("record_deadend", objective="no way in", **dead, **waits, confirms="DE-1").startswith("REFUSED")
        assert later("record_deadend", objective="no way in", **dead, confirms="DE-2").startswith("REFUSED")
        assert s.state["dead_ends"][0]["status"] == "claimed"
        assert not later("record_deadend", objective="no way in", **dead, confirms="DE-1").startswith("REFUSED")
        assert s.state["dead_ends"][0]["status"] == "standing"


def _tools_on(d: Path, s: EventStore, si: str, worker: str) -> Callable[..., str]:
    """The tools of a new handler session `worker` on row `si`, as they are served."""
    spawn(s, si, worker_id=f"worker:{worker}")
    return text_caller(mcp_over(context_of(d, "handler", worker, store=s, scope_item=si)))


def _signal(at: str) -> dict[str, str]:
    """The arguments of `record_lead` for a claim about the input at `at`."""
    return {"claim": f"the input at {at} is a way in", "saw": f"an odd reply at {at}", "site": at, "topic": "other"}


@pytest.mark.security
def test_r4_each_lead_of_a_host_gets_one_row_of_its_own_at_the_next_pass_whichever_session_runs(tmp_path):
    """R4: a lead recorded by the operator or any session gets one row at the next pass, the others still at work."""
    d = lab(tmp_path, budgets={"max_concurrent_handlers": 8, "max_handlers_per_host": 4})
    seed(d, SI).close()
    rt = FakeRuntime(role_script("handler", handback("looked"))[0])
    held = hold_handlers(rt)
    c = coordinator(d, rt)
    leads = [f"{SI}#f-00{n}" for n in (1, 2, 3)]

    async def works(*rows: str) -> None:
        """One pass, after which the host's rows are `rows` and a session of each is at work, one alone."""
        await c.tick()
        await eventually(lambda: len(rt.calls) >= len(rows))
        assert [r["scope_item"] for r in c.store.state["coverage"]] == list(rows)
        assert sorted(x["scope_item"] for x in rt.calls) == sorted(rows) == sorted(c.running)

    async def passes() -> None:
        await works(SI)
        assert not (await handler_tools(c, rt.calls[0])("record_lead", **_signal("/login"))).startswith("REFUSED")
        _operator(d, "lead add", target=SI, claim="the backup share is readable to guests", site="/backup")
        await works(SI, *leads[:2])
        [first] = [x for x in rt.calls if x["scope_item"] == leads[0]]
        assert not (await handler_tools(c, first)("record_lead", **_signal("/search"))).startswith("REFUSED")
        await works(SI, *leads)
        opens = len(c.store.log.events(kinds=("coverage.tracks",)))
        await works(SI, *leads)
        assert len(c.store.log.events(kinds=("coverage.tracks",))) == opens
        held.set()
        await c.effects.drain(None)
    asyncio.run(passes())
    assert c.store.verify()
    c.close()


@pytest.mark.security
def test_r4_a_step_about_a_host_is_its_rows_alone_and_a_lead_is_held_by_the_row_opened_for_it(tmp_path):
    """R4: neither a host's row nor a lead's answers what the other owes, and neither closes covered while it owes."""
    d = lab(tmp_path)
    with seed(d, SI) as s:
        s.apply({**_facet(SI, "ports"), "closes": {"fact": "ports-versioned", "shape": "text"}})
        [step] = [f["id"] for f in row(s, SI)["facets"]]
        [lead] = lead_rows(s, SI, host_lead(s, SI, "/login"))
        own, its = _tools_on(d, s, SI, "w1"), _tools_on(d, s, lead, "w2")

        def open_() -> list[str]:
            """The facets the two rows still owe."""
            return [i for i, si in ((step, SI), ("F-001", lead)) if i in {f["id"] for f, x in FC.states(s.state, si, s.map)
                                                                          if x in FC.OWES}]
        answer = {"facet": step, "value": "22 OpenSSH 9.6", "evidence": "evidence/nmap.txt"}
        assert its("record_answer", **answer).startswith("REFUSED")
        assert its("record_answer", scope_item=SI, **answer).startswith("REFUSED")
        own("record_attempt", facet="F-001", outcome="structural", note="the form is static")
        assert open_() == [step, "F-001"]
        ret(s, SI)
        ret(s, lead)
        for si in (SI, lead):
            assert _refused(d, {"kind": "coverage.close", "scope_item": si, "state": "covered", "verdict": "clean"},
                            "coordinator"), si


@pytest.mark.security
def test_r4_a_hand_back_is_refused_while_the_row_owes_and_only_the_operator_rules_on_the_facet_he_opened(owing):
    """R4: a row that owes is neither handed back nor closed as covered, and the planner cannot rule out a facet the
    operator reopened."""
    d = owing
    with EventStore(d) as s:
        s.apply(_facet(SI, "ports"))
        fid = next(f["id"] for f in row(s, SI)["facets"] if f["name"] == "ports")
        ruling = {"kind": "facet.rule", "scope_item": SI, "rule_out": [{"id": fid, "reason": RULING}]}
        s.apply(ruling, actor="planner")
    _operator(d, "facet reopen", target=SI, id=fid, reason="it is in scope after all")
    with EventStore(d) as s:
        spawn(s, SI, worker_id="worker:w9")
        call = text_caller(mcp_over(context_of(d, "handler", "w9", store=s, scope_item=SI)))
        answer = call("handback", summary="done", coverage_verdict="clean")
        assert answer.startswith("REFUSED") and all(debt in answer for debt in DEBTS), answer
        for no_answer in ({"finding": "F-404"}, {"outcome": "failed", "not_a_finding": "nothing to report here at all"}):
            assert call("record_attempt", **{"facet": "code execution", "outcome": "achieved", **no_answer}
                        ).startswith("REFUSED"), no_answer
        s.apply({"kind": "handler.return", "scope_item": SI, "status": "idle", "summary": "stopped"})
    close = {"kind": "coverage.close", "scope_item": SI, "state": "covered", "verdict": "clean"}
    for actor in ("coordinator", "planner"):
        assert _refused(d, close, actor), actor
    assert _refused(d, ruling, "planner")
    _operator(d, "facet rule-out", target=SI, id=fid, reason=RULING)
    with EventStore(d) as s:
        assert _ruled_out(s, fid)


@pytest.mark.security
@pytest.mark.parametrize("role", ["handler", "scout", "generator", "screen", "cve"])
def test_r4_a_hand_back_is_refused_while_its_session_owes_what_came_of_a_credential_it_used(tmp_path, role):
    """R4: one refusal names a web session, a token and a key with the hosts each was used on, to the session that used them
    alone, and one call answers it, a helper's with `unseen` for a host that is not its target. An answer by address is one for
    the host's name once the map ties them."""
    shop, api, web = "shop.test", "api.test", "web01.test"
    rig = CredRig(tmp_path, "ctf", hosts=(SI, shop))
    for host in (api, web):
        rig.store.apply({"kind": "scope.add", "section": "in", "entry_kind": "host", "value": host, "source": "operator"})
    first, other = rig.tools(), rig.tools(worker="w2", row=shop)
    mine = first if role == "handler" else rig.tools(role, f"{role}-1")
    for ref, type_ in (("loot/alice.jar", "token"), ("loot/ci.token", "api-key"), ("loot/id_rsa", "ssh-key")):
        rig.record(first, ref, type_)
    for ref, host, line in (("loot/alice.jar", shop, f"curl -s -b loot/alice.jar http://{shop}/account"),
                            ("loot/ci.token", shop, f"curl -s http://{shop}/v1/me -d @loot/ci.token"),
                            ("loot/ci.token", api, f"curl -s http://{api}/v1/me -d @loot/ci.token"),
                            ("loot/id_rsa", web, f"ssh -i loot/id_rsa deploy@{web} id")):
        if role in TOOLS["exec"].roles:
            assert rig.runs(mine, line)
        else:                                       # it runs no command: the use as the guard of its own tools records it
            as_worker(rig.store, {"kind": "cred.use", "cred": ref, "scope_item": SI, "worker": f"{role}-1", "target": host}, f"worker:{role}-1")
    said = mine("handback", summary="done")
    assert said.startswith("REFUSED") and {x for x in said.splitlines() if x.startswith("- ")} == {
        f"- cred loot/alice.jar: {shop}", f"- cred loot/ci.token: {shop}, {api}", f"- cred loot/id_rsa: {web}"}
    assert other("handback", summary="done").startswith("hand-back recorded")
    alice, ci = ({"admin": [shop]}, {"opened": [api], "refused": [shop]}) if role == "handler" else ({"unseen": [shop]}, {"unseen": [api, shop]})
    mine("record_outcome", outcomes=[
        {"cred": "loot/alice.jar", "service": "443/tcp", "place": "service", "answers": alice},
        {"cred": "loot/ci.token", "service": "443/tcp", "place": "service", "answers": ci},
        {"cred": "loot/id_rsa", "service": "ssh", "place": "host", "answers": {"opened": [SI]}}])
    assert [x for x in mine("handback", summary="done").splitlines() if x.startswith("- ")] == [f"- cred loot/id_rsa: {web}"]
    mine("record_map", hosts=[{"host": SI, "hostnames": [web]}])
    assert mine("handback", summary="done").startswith("hand-back recorded")
    rig.close()


@pytest.mark.security
def test_r4_a_lookup_facet_is_closed_only_by_a_hand_back_that_looked_its_product_up(tmp_path):
    """R4: only the return of a cve booking that looked the product up closes its lookup facets, on every row naming
    it."""
    other = "10.0.0.6"
    d = lab(tmp_path, hosts=(SI, other))
    close = {"kind": "coverage.close", "scope_item": other, "state": "covered", "verdict": "clean"}
    with EventStore(d) as s:
        seed(s, SI, other)
        ssh, nginx = (product_facet(s, SI, p) for p in ("openssh 8.2", "nginx 1.26.2"))
        product_facet(s, other, "openssh 8.2")
        spawn(s, SI, worker_id="worker:w1")

        def owe() -> list[list[str]]:
            return [[f["subject"]["key"] for f in FC.open_research(s.state, si)] for si in (SI, other)]
        looked(s, SI, [nginx])
        looked(s, SI, [ssh], researched=())
        looked(s, SI, [ssh], ending="error")
        s.apply({"kind": "helper.spawn", "role": "cve", "scope_item": SI, "asked": {"task": "openssh 8.2"}},
                actor="worker:w1", stamp=stamp_of(s, "worker:w1"))
        own = {"kind": "helper.return", "id": HS.running(s.state)[0]["id"], "scope_item": SI, "ending": "handback"}
        with pytest.raises(Refused):
            s.apply({**own, "researched": ["P1"]}, actor="coordinator")
        s.apply(own, actor="coordinator")
        s.apply({"kind": "helper.spawn", "role": "cve", "scope_item": SI,
                 "asked": {"task": "look up", "facets": HS.listed([{"id": ssh}])}}, actor="coordinator")
        back = {**own, "id": HS.running(s.state)[0]["id"], "researched": ["P1"]}
    for actor in ("worker:w1", "planner"):
        assert _refused(d, back, actor)
    assert _refused(d, close, "coordinator")
    with EventStore(d) as s:
        assert owe() == [["openssh 8.2"], ["openssh 8.2"]]
        s.apply(back, actor="coordinator")
        assert owe() == [[], []]
    assert not _refused(d, close, "coordinator")


@pytest.mark.security
@pytest.mark.parametrize("by", ["operator", "planner"])
def test_r4_one_ruling_on_a_booked_facet_holds_for_its_product_and_the_operators_word_stands(tmp_path, by):
    """R4: a ruling out of a booked facet holds for its product, any other for its row; after the operator's reopen or
    refusal the planner rules out none."""
    other, third, shut = "10.0.0.6", "10.0.0.7", "10.0.0.8"
    rows = (SI, other, third)
    d = lab(tmp_path, hosts=(*rows, shut))
    s = seed(d, *rows, shut)
    ssh, nginx, ftp = ({si: product_facet(s, si, p) for si in rows} for p in ("openssh 8.2", "nginx 1.26.2", "vsftpd 3.0"))
    for fids in (ssh, nginx, ftp):
        looked(s, SI, [fids[SI]], ending="error")
    looked(s, shut, [product_facet(s, shut, "redis 7.0")])
    product_facet(s, shut, "nginx 1.26.2")
    close = {"kind": "coverage.close", "scope_item": shut, "state": "covered", "verdict": "clean"}

    def owe(fids: dict[str, str]) -> list[str]:
        return [si for si, fid in fids.items() if FC.standing(s.state, si, FC.get(row(s, si), fid) or {}) in FC.OWES]

    def works(si: str, *evs: dict) -> None:
        worker = f"worker:w{s.state['last_seq']}"
        spawn(s, si, worker_id=worker)
        for ev in evs:
            s.apply(ev, actor=worker, stamp=stamp_of(s, worker))
        s.apply({"kind": "handler.return", "scope_item": si, "status": "idle", "summary": "stopped"})

    def waives(si: str, fid: str) -> None:
        works(si, {"kind": "facet.waive", "scope_item": si, "facet": fid, "why": "absent", "reason": "no such service"})

    def rules(si: str, how: str, fid: str) -> None:
        if by == "operator":
            _operator(d, f"facet {how}", target=si, **({"id": [fid]} if how == "accept" else {"id": fid, "reason": RULING}))
            return
        works(third)                                                                # a hand-back opens the planner's turn
        given = {"accept": [fid]} if how == "accept" else {"rule_out": [{"id": fid, "why": "other", "reason": RULING}]}
        (said,) = _directed(d, s, ("rule", {"row": si, **given}))
        assert not said.startswith("REFUSED"), said

    def reopens() -> None:
        _operator(d, "facet reopen", target=SI, id=nginx[SI], reason="look again")
        assert owe(nginx) == [*rows]
    waives(SI, ssh[SI])
    assert owe(ssh) == [*rows]
    rules(SI, "accept", ssh[SI])
    assert owe(ssh) == [other, third]
    rules(other, "rule-out", ssh[other])
    assert owe(ssh) == [third]
    assert _refused(d, close, "coordinator")
    rules(SI, "rule-out", nginx[SI])
    assert owe(nginx) == [] and not _refused(d, close, "coordinator")
    _operator(d, "facet reopen", target=other, id=nginx[other], reason="look again")
    assert owe(nginx) == [*rows]
    waives(other, ftp[other])
    _operator(d, "facet refuse", target=other, id=ftp[other], reason="it does apply")
    for fids in (nginx, ftp):
        for si in rows:
            assert _refused(d, {"kind": "facet.rule", "scope_item": si, "rule_out": [{"id": fids[si], "reason": RULING}]},
                            "planner"), (fids[si], si)
    _operator(d, "facet rule-out", target=SI, id=nginx[SI], reason=RULING)
    assert owe(nginx) == []
    reopens()
    s.close()
