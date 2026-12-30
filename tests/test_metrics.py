"""The run's metrics, from a snapshot and from a store, and the binding picked while one cools."""
from fixtures import ledger_seed
from fixtures.content import state_skel
from fixtures.frozen import frozen_cfg
from fixtures.ledger_seed import gate_decide, gate_open, mk, ret, seed, spawn
from fixtures.tuned import tuned

from magi.coordinator.policy import pick_binding
from magi.runtime.context_budget import over_line
from magi.state.metrics import metrics, metrics_from_snapshot

CFG = frozen_cfg()
clock = ledger_seed.clock  # the shared fixture of fixtures.ledger_seed, named here for pytest
SI = "10.0.0.5"


def _state():
    st = state_skel()
    st["engagement"].update(slug="v2lab", type="lab", mode="ctf")
    st["control"]["spawns_used"] = 9
    st["coverage"] = [{"scope_item": "10.0.0.5", "state": "covered", "verdict": "finding"},
                      {"scope_item": "10.0.0.6", "state": "deferred", "verdict": "not_reached"},
                      {"scope_item": "10.0.0.7", "state": "in_progress", "verdict": "not_reached"}]
    st["attempts"] = [{"scope_item": "10.0.0.5", "facet": "a", "attempts": 4},
                      {"scope_item": "10.0.0.6", "facet": "a", "attempts": 9},
                      {"scope_item": "10.0.0.6", "facet": "b", "attempts": 3},
                      {"scope_item": "10.0.0.7", "facet": "a", "attempts": 1}]
    st["findings"] = [{"id": "a", "review": "accept"}, {"id": "b", "review": "revise"}]
    st["handlers"] = [{"scope_item": "10.0.0.5", "last_handback_ts": "2026-10-07T10:00:00Z", "last_summary": "x"},
                      {"scope_item": "10.0.0.6", "last_handback_ts": "2026-10-07T12:30:00Z", "last_summary": "y"}]
    st["guardrail_blocks"] = [{"agent": "handler"}]
    st["notes"] = "fallback 10.0.0.6: glm -> mistral-large\nstuck-escalation 10.0.0.6 -> opus: churn\nretired session 10.0.0.5: ctx\n"
    return st


def test_snapshot_metrics():
    tuned("state.rules.CHECKPOINT_EVERY", 8)
    m = metrics_from_snapshot(_state(), {"hosts": [{"host": "10.0.0.5"}]}, first_ts="2026-10-07T10:00:00Z", last_ts="2026-10-07T12:30:00Z")
    assert m["targets"] == 3 and m["covered"] == 1 and m["deferred"] == 1 and m["findings_accepted"] == 1
    assert m["spawns_per_target"] == 3.0 and m["attempts_total"] == 17 and m["checkpoints"] == 1 and m["handbacks"] == 2
    assert m["hops"] == {"fallback": 0, "stuck-escalation": 0, "retired session": 0, "rate-limited": 0}   # notes: no hop
    assert m["wall_clock_s"] == 9000 and m["hosts_mapped"] == 1 and m["cost_usd"] is None
    assert m["spawns_total"] == 9 and m["checkpoint_period"] == 8 and m["resumes_total"] == 0


def _pick(role, **kw):
    bc = pick_binding(CFG, role, **kw)
    assert bc is not None
    return bc


def test_pick_binding_skips_cooled_but_never_returns_nothing_for_cooling_alone():
    assert _pick("handler", cooled={"glm"}).name == "mistral-large"
    both = _pick("handler", cooled={"glm", "mistral-large"})
    assert both.name == "glm" and "cooling down" in both.reason          # a delay, not a dead end
    assert pick_binding(CFG, "handler", tried={"glm", "mistral-large"}) is None   # refusals are
    assert _pick("reviewer", exclude_families={"anthropic"},
                 cooled={"mistral-large", "glm"}).reason.endswith("(cooling down)")


def test_metrics_count_screen_helpers_and_real_findings_only(tmp_path):
    """Every helper role counts, as for the helper budget; only reviewed findings count."""
    s = mk(tmp_path, slug="m", container="")
    seed(s, "10.0.0.5")
    for i, role in enumerate(("scout", "generator", "screen", "handler")):
        s.runs.upsert_session(worker_id=f"w{i}", role=role, binding="glm", session_id=None, status="done", scope_item="10.0.0.5")
    s.apply({"kind": "finding.add", "title": "t", "severity": "low", "artifact": "findings/t.md", "scope_item": "10.0.0.5"})
    s.apply({"kind": "finding.review", "id": "F-001", "verdict": "accept"})
    s.rebuild()
    m = metrics(s)
    assert m["helpers_total"] == 3 and s.runs.helper_count("10.0.0.5") == 3
    assert (m["findings_total"], m["findings_accepted"]) == (1, 1)


def test_snapshot_metrics_have_the_same_fields_whatever_the_snapshot_holds():
    usage = [{"binding": "glm", "calls": 1, "cost_usd": 0.1}]
    bare = set(metrics_from_snapshot(state_skel()))
    full = set(metrics_from_snapshot(_state(), {"hosts": []}, usage_by_binding=usage, first_ts="a", last_ts="b"))
    assert bare == full and {"cost_usd", "roles", "gate_waits", "cache_misses", "tool_results"} <= bare


def test_snapshot_metrics_total_the_usage_against_the_cost_ceiling():
    usage = [{"binding": "glm", "calls": 4, "input_tokens": 100, "fresh_input_tokens": 60, "cache_read_tokens": 30,
              "cache_write_tokens": 10, "thought_tokens": 2, "output_tokens": 10, "cost_usd": 0.5},
             {"binding": "opus", "calls": 3, "input_tokens": 7, "cost_usd": None}]
    st = _state()
    st["control"]["max_cost_usd"] = 12.5
    m = metrics_from_snapshot(st, usage_by_binding=usage)
    assert m["usage_by_binding"] == usage and m["cost_usd"] == 0.5 and m["cost_ceiling_usd"] == 12.5
    assert m["calls_without_cost"] == 3                                    # the calls of the binding that reported no cost
    tokens = ("tokens_in", "tokens_out", "tokens_fresh", "tokens_cache_read", "tokens_cache_write", "tokens_thought")
    assert [m[k] for k in tokens] == [107, 10, 60, 30, 10, 2]
    bare = metrics_from_snapshot(_state())
    assert bare["cost_usd"] is None and bare["cost_ceiling_usd"] is None and bare["usage_by_binding"] == []
    assert bare["calls_without_cost"] == 0 and [bare[k] for k in tokens] == [0] * 6


def test_the_goal_metrics_count_the_goals_met_of_those_in_force():
    """A proposal and a withdrawn goal are not in force."""
    st = _state()
    st["goals"] = [
        {"id": "G-1", "kind": "result", "status": "open", "confirmed": True},
        {"id": "G-2", "kind": "result", "status": "open", "confirmed": True},
        {"id": "G-3", "kind": "coverage", "status": "open", "confirmed": True},
        {"id": "G-4", "kind": "result", "status": "open", "confirmed": False},
        {"id": "G-5", "kind": "result", "status": "withdrawn", "confirmed": True}]
    st["goals_met"] = [{"id": "G-1", "ts": "2026-10-07T11:00:00Z", "after_seq": 9},
                       {"id": "G-2", "ts": "2026-10-07T10:00:00Z", "after_seq": 5}]
    m = metrics_from_snapshot(st)
    assert (m["goals_met"], m["goals_in_force"]) == (2, 3)
    assert metrics_from_snapshot(_state())["goals_met"] == 0


def test_snapshot_metrics_leave_the_wall_clock_unset_without_two_readable_times():
    for first, last in ((None, "2026-10-07T12:30:00Z"), ("2026-10-07T10:00:00Z", None), ("yesterday", "2026-10-07T12:30:00Z")):
        m = metrics_from_snapshot(_state(), first_ts=first, last_ts=last)
        assert (m["first_event"], m["last_event"], m["wall_clock_s"]) == (first, last, None)


def test_snapshot_metrics_tally_sessions_resumes_stages_and_the_hops_the_ledger_typed():
    st = _state()
    st["hops"] = [{"hop": "fallback"}, {"hop": "rate-limited"}, {"hop": "rate-limited"}]
    m = metrics_from_snapshot(st, sessions_by_status={"working": 1, "retired": 4}, spawns_by_target={"10.0.0.5": 2},
                              resumes_by_target={"10.0.0.5": 2}, stages_by_target={"10.0.0.5": 2, "10.0.0.6": 1},
                              helpers_total=3, handbacks=7)
    assert m["hops"] == {"fallback": 1, "stuck-escalation": 0, "retired session": 0, "rate-limited": 2}   # the rows only
    assert (m["sessions_by_status"], m["sessions_retired"]) == ({"working": 1, "retired": 4}, 4)
    assert (m["resumes_total"], m["resumes_by_target"], m["spawns_by_target"]) == (2, {"10.0.0.5": 2}, {"10.0.0.5": 2})
    assert (m["stages_total"], m["stages_per_target"], m["helpers_total"], m["handbacks"]) == (3, 1.0, 3, 7)
    plain = metrics_from_snapshot(_state())
    assert (plain["stages_per_target"], plain["spawns_by_target"], plain["sessions_retired"]) == (None, {}, 0)
    assert metrics_from_snapshot(_state(), handbacks=0)["handbacks"] == 0        # given, so not counted from the handler rows


# ---------------------------------------------------------------- the figures per role, idle time, gate waits


def test_a_deliverable_review_is_held_to_the_deliverable_roles_retire_line_not_the_reviewers(tmp_path):
    """Both are `reviewer` sessions on one binding. A call is held over the line less the fixed prompt the session
    measured."""
    cfg = {**CFG, "roles": {**CFG["roles"], "reviewer": {**CFG["roles"]["reviewer"], "context_retire_tokens": 150_000},
                            "deliverable": {"binding": "opus", "context_retire_tokens": 400_000}}}
    s = mk(tmp_path)
    for worker, kinds, fixed, sent in (("r-row", {"drafts", "verdict"}, None, [200_000]), ("r-fixed", {"drafts"}, 60_000, [200_000]),
                                       ("r-del", {"deliverable"}, None, [200_000, 450_000])):
        s.runs.upsert_session(worker_id=worker, role="reviewer", binding="opus", session_id=worker, status="done",
                              scope_item=None if kinds == {"deliverable"} else SI, review_kinds=kinds, fixed_prompt=fixed)
        for tokens in sent:
            s.runs.record_usage(worker_id=worker, role="reviewer", binding="opus", session_id=worker, input_tokens=tokens,
                                output_tokens=10, context_size=1_000_000, tokens_scope="request")
    reviewer = metrics(s, over_line(cfg))["roles"]["reviewer"]
    assert (reviewer["calls"], reviewer["calls_over_line"], reviewer["tokens_over_line"]) == (4, 2, 650_000)


def test_a_gate_that_takes_a_pending_asks_step_waits_from_its_own_opening(tmp_path, clock):
    """A question asked again as it was keeps its wait; a budget gate that takes its step starts a new one."""
    s = mk(tmp_path)
    seed(s, SI)
    clock("01:00")
    gate_open(s, SI, "restart the service?", "operator")
    clock("01:30")
    gate_open(s, SI, "restart the service?", "operator")          # asked again as it was: the same wait
    clock("02:00")
    gate_decide(s, SI, "denied", "restart the service?", actor="operator")
    clock("03:00")
    gate_open(s, SI, "restart nginx?", "operator")
    clock("04:00")
    gate_open(s, SI, "restart nginx?", "budget")                  # the budget gate takes the question's step
    clock("04:30")
    gate_decide(s, SI, "approved", "restart nginx?", actor="operator")
    assert metrics(s)["gate_waits"] == [{"kind": "budget", "ask": "spawn-budget", "decided": 1, "waited_s": 1800},
                                         {"kind": "operator", "ask": "question", "decided": 1, "waited_s": 3600}]


def test_a_resumed_handler_session_does_not_run_between_its_hand_back_and_its_resume(tmp_path, clock):
    """A resumed session keeps one sessions row, with its first start."""
    s = mk(tmp_path)
    seed(s, SI)
    for start, end, resumed in (("01:00", "02:00", False), ("05:00", "06:00", True)):
        clock(start)
        spawn(s, SI, worker_id="worker:h1", binding="glm", **({"resume": True, "session_id": "s1"} if resumed else {}))
        s.runs.upsert_session(worker_id="h1", role="handler", binding="glm", session_id="s1", status="working", scope_item=SI)
        clock(end)
        s.runs.upsert_session(worker_id="h1", role="handler", binding="glm", session_id="s1", status="done", scope_item=SI)
        ret(s, SI, session_id="s1")
    m = metrics(s)
    assert (m["wall_clock_s"], m["no_session_s"], m["no_session_longest_s"]) == (21600, 14400, 10800)


# ---------------------------------------------------------------- cache misses

# session -> (binding, its model calls as (tokens sent, read from the cache)), in the order they were made
_CACHE_CALLS = {
    "s-1": ("glm", [(40_000, 0), (100_000, 40_000), (120_000, 0), (130_000, 12_000), (140_000, 65_000)]),
    "s-2": ("opus", [(20_000, 0), (25_000, 0)]),
    "s-3": ("glm", [(50_000, 0)]),
    "s-5": ("opus", [(150_000, 0), (40_000, 35_000)]),          # the context shrank between the two calls
    "s-6": ("opus", [(150_000, 0), (40_000, 0)]),
}


def _cache_calls(s):
    """The calls of `_CACHE_CALLS`, one handler worker per session, and one turn total on a binding with no call."""
    for session, (binding, calls) in _CACHE_CALLS.items():
        for sent, cached in calls:
            s.runs.record_usage(worker_id=f"h-{session}", role="handler", binding=binding, session_id=session,
                                input_tokens=sent, cache_read_tokens=cached, output_tokens=100, tokens_scope="request")
    s.runs.record_usage(worker_id="r-1", role="reviewer", binding="mini", session_id="s-4", input_tokens=90_000,
                        output_tokens=100, tokens_scope="turn")


def test_a_later_call_that_reads_less_than_half_of_what_it_sent_again_from_the_cache_is_a_miss_per_binding(tmp_path):
    """Sent again is the smaller of a call's input and the previous call's; the miss is that less what was read. A
    session's first call never counts."""
    s = mk(tmp_path)
    _cache_calls(s)
    assert metrics(s)["cache_misses"] == {
        "glm": {"calls": 6, "calls_resent": 4, "calls_cache_missed": 2, "tokens_cache_missed": 100_000 + 108_000},
        "opus": {"calls": 6, "calls_resent": 3, "calls_cache_missed": 2, "tokens_cache_missed": 20_000 + 40_000}}
