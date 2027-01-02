"""Seeding: the scout stage and its fallbacks, the scout of a row the operator reopens or releases, and the planner's
first stages."""


import pytest
from fixtures.coordinator import (
    CFG,
    NET,
    FakeRuntime,
    _clean_handler,
    by_binding,
    calls_of,
    decide,
    handback,
    lab,
    open_gates,
    run_to_end,
    scout_answer,
    scout_script,
    submit_live,
)
from fixtures.ledger_seed import planned, seed
from fixtures.tuned import tuned

from magi.coordinator import gate_kinds as GK
from magi.state import EventStore
from magi.state import goals as GL
from magi.state import lifecycle as LC
from magi.state import not_tested as NT
from magi.state.metrics import metrics


def _primary_scout_fails(answer):
    """A runtime script: the scout chain's primary answers `answer`, every other scout hands back mapped."""
    script, _ = scout_script(by_binding({CFG["roles"]["scout"]["binding"]: answer}, scout_answer()))
    return script


@pytest.mark.parametrize(("status", "error"), [("empty_turn", "2 empty turns"), ("refusal", "triggered safeguards")])
def test_a_scout_that_ends_on_empty_turns_or_is_refused_is_rerun_on_the_scout_chains_next_binding(tmp_path, status, error):
    """The fresh session is on the next family with the same objective and the stopped one's calls, never the
    refusal's text."""
    d = lab(tmp_path, hosts=(NET,))
    rt = FakeRuntime(_primary_scout_fails({"status": status, "error": error,
                                           "journal": ["exec(command=nmap -sV 10.0.0.5) → 22/tcp"]}))
    assert run_to_end(d, rt) == "done"
    scouts = calls_of(rt, "scout")
    assert [x["binding"] for x in scouts] == ["ds-flash", "glm"]
    assert scouts[1]["objective"] == scouts[0]["objective"] and "nmap -sV 10.0.0.5" in scouts[1]["extra"]
    assert "safeguards" not in scouts[1]["extra"]
    if status == "refusal":
        st = EventStore(d)
        hops = [(h["from_binding"], h["binding"]) for h in st.state["hops"] if h["hop"] == "fallback"]
        assert hops == [("ds-flash", "glm")] and metrics(st)["hops"]["fallback"] == 1


WILD = "*.shop.lab"


def test_a_run_allowed_no_handler_scouts_every_wildcard_and_the_next_plain_run_scouts_none_again(tmp_path):
    """The plain run starts each wildcard's handler though no scout mapped a name inside."""
    hosts = [WILD, "*.tip.lab", "*.zoo.lab"]
    d = lab(tmp_path, hosts=hosts)
    script, _ = scout_script(scout_answer())
    none, plain = FakeRuntime(script), FakeRuntime(script)
    assert run_to_end(d, none, max_spawns=0) == "stopped"
    assert sorted((x["role"], x["scope_item"]) for x in none.calls) == [("scout", h) for h in hosts]
    assert run_to_end(d, plain) == "done"
    assert calls_of(plain, "scout") == [] and sorted(x["scope_item"] for x in calls_of(plain, "handler")) == hosts


# ---------------------------------------------------------------- a scout no handler started, blocked by its target

WAF = "every request to shop.lab is answered by a WAF block page since the port sweep"
ANSWER = "the client allowlisted the pod: stay under 5 requests a second"


def _blocked_first(*rows: str):
    """A runtime script whose first scout of each of `rows` hands back blocked on WAF, every other mapped; returns
    (script, scout calls)."""
    left = set(rows)

    def answer(call: dict) -> dict:
        if call["scope_item"] in left:
            left.discard(call["scope_item"])
            return handback("the target blocks the sweep", blocked_on=WAF)
        return handback("mapped")
    return scout_script(answer)


def _unattended(d, rt) -> str:
    return run_to_end(d, rt, wait_for_operator=False)


def _asks(d) -> list[dict]:
    """Every `target-block` ask the ledger of `d` opened, decided or not."""
    return [e for e in EventStore(d).log.events(kinds=["gate.open"]) if e.get("ask") == GK.TARGET_BLOCK.name]


def _on(rt, host: str) -> list[tuple[str, str]]:
    """The (role, scope item) of each session `rt` served on `host` or a track of it, in order."""
    return [(x["role"], x["scope_item"]) for x in rt.calls if (x["scope_item"] or "").split("#")[0] == host]


def test_a_reopen_of_a_row_its_blocked_scout_holds_runs_the_scout_again_before_its_handler(tmp_path):
    """The scout is told that what blocked the last one is dealt with."""
    d = lab(tmp_path, hosts=(WILD,))
    script, scouts = _blocked_first(WILD)
    rt = FakeRuntime(script)
    assert _unattended(d, rt) == "paused"
    submit_live(d, {"cmd": "reopen", "target": WILD})
    assert _unattended(d, rt) == "done"
    assert _on(rt, WILD) == [("scout", WILD), ("scout", WILD), ("handler", WILD)]
    assert f"({WAF})" in scouts[1]["objective"]
    assert len(_asks(d)) == 1


def test_a_reopen_after_a_denial_runs_the_scout_again_with_no_answer(tmp_path):
    d = lab(tmp_path, hosts=(WILD,))
    script, scouts = _blocked_first(WILD)
    rt = FakeRuntime(script)
    assert _unattended(d, rt) == "paused"
    decide(d, WILD, "denied")
    assert _unattended(d, rt) == "done"
    submit_live(d, {"cmd": "reopen", "target": WILD})
    assert _unattended(d, rt) == "done"
    assert _on(rt, WILD) == [("scout", WILD), ("scout", WILD), ("handler", WILD)]
    assert WAF not in scouts[1]["objective"] and len(_asks(d)) == 1


# ---------------------------------------------------------------- the mark of a blocked scout's row, enforced


def test_a_released_row_whose_ask_is_still_pending_waits_for_that_decision_before_its_scout(tmp_path):
    """A release and the ask's answer are two writes: a release alone starts no session on the row."""
    d = lab(tmp_path, hosts=(WILD,))
    script, scouts = _blocked_first(WILD)
    rt = FakeRuntime(script)
    assert _unattended(d, rt) == "paused"
    EventStore(d).apply(LC.reopen_event(WILD, "reopened by an operator steer", facets=False))
    assert _unattended(d, rt) == "paused"
    assert _on(rt, WILD) == [("scout", WILD)] and [g["status"] for g in open_gates(d)] == ["pending"]
    decide(d, WILD, "approved", note=ANSWER)
    assert _unattended(d, rt) == "done"
    assert _on(rt, WILD) == [("scout", WILD), ("scout", WILD), ("handler", WILD)] and scouts[1]["objective"].endswith(ANSWER)


def test_unknown_skills_and_refs_the_planner_names_are_dropped_and_logged(tmp_path):
    d = lab(tmp_path, hosts=("10.0.0.5", "10.0.0.6"))
    store = seed(d, "10.0.0.5", "10.0.0.6")
    planned(store, "10.0.0.5", objective="map the app", stop_condition="mapped", skill="web-nope", refs=["recon"])
    planned(store, "10.0.0.6", objective="probe the API", stop_condition="probed", skill="web-api",
            refs=["graphql", "soap"])
    rt = FakeRuntime(_clean_handler)
    assert run_to_end(d, rt) == "done"
    h = {x["scope_item"]: x for x in calls_of(rt, "handler")}
    # the handler still starts, its stage with the row's first stage's skill and refs and none of the dropped one's
    assert (h["10.0.0.5"]["skill"], h["10.0.0.5"]["skill_refs"]) == ("web-recon", ["discovery-fingerprinting"])
    assert "# skill: web-recon" in h["10.0.0.5"]["first"]
    assert (h["10.0.0.6"]["skill"], h["10.0.0.6"]["skill_refs"]) == ("web-api", ["graphql"])


@pytest.mark.parametrize("answer", ["approved", "denied"])
def test_the_hosts_of_a_range_within_its_bound_are_worked_while_the_rest_wait_for_the_operator(tmp_path, answer):
    """The range stays open until he answers, and its scout runs once. Denied, it ends set aside: the host left out is told
    as not tested, and the goal is settled as for a range split by hand."""
    tuned("coordinator.targets.DECOMPOSE_MAX", 1)
    d = lab(tmp_path, hosts=(NET,))
    EventStore(d).apply_many([{"kind": "map.upsert_host", "host": h} for h in ("10.0.0.5", "10.0.0.6")], actor="coordinator")
    rt = FakeRuntime(_clean_handler)
    assert run_to_end(d, rt, wait_for_operator=False) == "paused"
    assert calls_of(rt, "handler", "scope_item") == ["10.0.0.5"]
    assert [g["ask"] for g in open_gates(EventStore(d), None)] == ["decompose"]
    with EventStore(d) as s:
        row = next(r for r in s.state["coverage"] if r["scope_item"] == NET)
        assert LC.state(row) == LC.UNTOUCHED and not GL.covered(s.state)
        [ask] = open_gates(s, None)
        decide(s, ask["handler"], answer, ask["next_step"])
    assert run_to_end(d, rt) == "done"
    assert calls_of(rt, "handler", "scope_item") == ["10.0.0.5", "10.0.0.6"][:1 + (answer == "approved")]
    assert calls_of(rt, "scout", "scope_item") == [NET]
    with EventStore(d) as s, s.borrowed() as (st, mp):
        row = next(r for r in st["coverage"] if r["scope_item"] == NET)
        assert (LC.state(row), LC.decomposed(row)) == ((LC.COVERED, False) if answer == "approved" else (LC.DEFERRED, True))
        [told] = NT.not_tested(s, st, mp).seeds
        assert GL.covered(st) and told.seed == NET
        assert [g.said for g in told.left if "host(s)" in g.said] == (
            [] if answer == "approved" else ["1 host(s) found there were made no target, and not tested"])
