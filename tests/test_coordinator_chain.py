"""The binding chain of a stage: refusals pass over the family, empty turns over the binding, stuck escalation,
stage classes and fallback hops."""

import pytest
from fixtures.coordinator import (
    CFG,
    CLEAN,
    DELIV,
    SI,
    FakeRuntime,
    calls_of,
    coordinator,
    handback,
    handler_script,
    lab,
    reviewer_script,
    run_coordinator,
    run_to_end,
    verdicts,
)
from fixtures.ledger_seed import hops_of, row_of
from fixtures.tuned import tuned

from magi.coordinator import gate_kinds as GK
from magi.coordinator import policy as P
from magi.runtime.base import RunnerUnavailable, SessionEvent
from magi.runtime.ending import session_calls
from magi.state import EventStore
from magi.state import gates as GT
from magi.state.metrics import metrics


def test_a_refused_family_on_one_target_leaves_other_targets_untouched(tmp_path):
    d = lab(tmp_path, hosts=("10.0.0.5", "10.0.0.6"))

    def answer(call):
        first_of_target = call["scope_item"] == SI and sum(x["scope_item"] == SI for x in calls) == 1
        return {"status": "refusal", "error": "declined"} if first_of_target else CLEAN   # only the first target's opus refuses
    script, calls = handler_script(answer)
    c = coordinator(d, FakeRuntime(script), DELIV)
    c.cfg["roles"]["handler"]["binding"] = "opus"
    c.cfg["roles"]["handler"]["fallback"] = ["mistral-large"]
    assert run_coordinator(c) == "done"
    by_target: dict[str, list[str]] = {}
    for call in calls:
        by_target.setdefault(call["scope_item"], []).append(call["binding"])
    assert by_target["10.0.0.5"][0] == "opus"                          # refusal → family-wide skip → fallback
    assert "opus" not in by_target["10.0.0.5"][1:]                      # never again on the refused target
    assert by_target["10.0.0.6"][0] == "opus"                          # the other target is unaffected


def test_a_single_family_chain_spent_by_refusal_ends_at_the_blocked_ask_and_never_defers_the_target(tmp_path):
    """The row waits on the operator, neither deferred nor held for a cause, and an unattended run ends paused."""
    d = lab(tmp_path)
    script, calls = handler_script({"status": "refusal", "error": "declined"})
    c = coordinator(d, FakeRuntime(script), DELIV, wait_for_operator=False)
    c.cfg["roles"]["handler"]["binding"] = "opus"
    c.cfg["roles"]["handler"]["fallback"] = ["sonnet"]                # anthropic only
    assert run_coordinator(c) == "paused"
    assert [h["binding"] for h in calls] == ["opus"]                   # sonnet is family-tried: never spawned
    r = row_of(d)
    assert r["state"] != "deferred" and not r.get("held_cause")
    assert [GK.kind_of(g) for g in GT.of(EventStore(d).state, SI, status="pending")] == [GK.BLOCKED]


def test_stuck_target_escalates_binding_and_reviewer_avoids_its_family(tmp_path):
    d = lab(tmp_path)
    draft = "/workspace/findings/10.0.0.5-rce.md"

    def tried(call):      # a hand-back, nothing new in the ledger, still asking for more
        return handback("tried things", next_objective=f"keep trying round {len(calls)}",
                        next_stop_condition="x")
    handlers, calls = handler_script(tried, tried, handback("got it", drafts_pending=[draft],
                                                            coverage_verdict="clean"))   # the escalated one
    script, _ = reviewer_script(verdicts(draft), base=handlers)
    rt = FakeRuntime(script)
    c = coordinator(d, rt, {draft: "# rce\n", **DELIV})
    assert run_coordinator(c) == "done"
    bindings = [h["binding"] for h in calls]
    assert bindings[0] == bindings[1] == "glm" and bindings[2] == CFG["roles"]["handler"]["stuck_escalation"], bindings
    assert any(h["binding"] == "opus" and h["scope_item"] == SI for h in hops_of(d, "stuck-escalation"))
    rev = next(x for x in calls_of(rt, "reviewer") if "Deliverable" not in x["objective"])
    assert CFG["bindings"][rev["binding"]]["family"] != CFG["bindings"]["opus"]["family"]


def test_an_escalation_whose_runner_is_down_as_it_starts_is_one_hop(tmp_path):
    """Each try must not record a hop: hops count against `launch.MAX_HOPS`."""
    d = lab(tmp_path)
    handlers, calls = handler_script(*[lambda call: handback("tried things", next_objective=f"round {len(calls)}",
                                                             next_stop_condition="x")] * 2, CLEAN)
    rt = FakeRuntime(handlers)
    tuned("coordinator.capacity.RUNNER_COOLDOWN_S", 0.01)
    run_worker, refused = rt.run_worker, list[str]()

    async def refuses_once(eng_dir, request, binding, **hooks):
        if request.role == "handler" and binding == "opus" and not refused:
            refused.append(request.scope_item)
            raise RunnerUnavailable("the runner is down")
        return await run_worker(eng_dir, request, binding, **hooks)
    rt.run_worker = refuses_once
    assert run_coordinator(coordinator(d, rt, DELIV)) == "done"
    assert refused == [SI] and [h["binding"] for h in calls] == ["glm", "glm", "opus"]
    [hop] = hops_of(d, "stuck-escalation")
    assert (hop["binding"], hop["scope_item"], hop["reason"]) == ("opus", SI, "2 hand-backs without progress")


def test_a_skill_the_stopped_session_was_refused_is_not_told_as_loaded():
    def load(name: str, answer: str) -> list[SessionEvent]:
        return [SessionEvent("tool_call", "mcp__magi__skill_load", {"input": {"name": name}, "tool_call_id": name}),
                SessionEvent("tool_result", answer, {"tool_call_id": name})]
    told = session_calls(["skill_load(…) → REFUSED: the tool budget is spent"],
                         [*load("web-recon", "# Web recon"), *load("ad-enum", "REFUSED: the tool budget is spent")])
    assert [line.split(" → ")[0] for line in told] == ["skill_load(…)", "skill_load(name=web-recon)"]


def test_a_refusal_hands_the_same_stage_objective_to_the_next_family(tmp_path):
    d = lab(tmp_path)
    stage = "Escalate to root through the contractor sudo group membership"
    script, calls = handler_script(
        handback("foothold as contractor", next_objective=stage, next_stop_condition="root shell"),
        {"status": "refusal", "error": "blocked",
         "journal": ["exec(command=curl -c j https://t/wp-login.php) → 302", "read_file(path=functions.php) → <?php"]},
        CLEAN)
    assert run_to_end(d, script) == "done"
    assert calls[1]["objective"] == stage and calls[1]["binding"] == "glm"
    assert calls[2]["objective"] == stage                                  # not the generic default objective
    # the stopped session's recorded calls reach the next session once, never the refusal's wording
    assert "exec(command=curl -c j https://t/wp-login.php) → 302\nread_file(path=functions.php) → <?php" in calls[2]["extra"]
    assert "blocked" not in calls[2]["extra"]
    assert not any(r.get("stopped_work") for r in EventStore(d).state.get("target_memory", []))   # delivered once
    assert P.family_of(CFG, calls[2]["binding"]) != P.family_of(CFG, "glm")


def test_a_stage_written_with_the_last_ones_words_is_not_charged_with_its_sessions(tmp_path):
    """Sessions are told apart by stage, not by its words: the new stage starts at the head of the chain."""
    d = lab(tmp_path)
    again = {"next_objective": "test the login", "next_stop_condition": "login tested"}

    def found(port: str) -> dict:                       # progress: a row that gains nothing escalates
        return handback("mapped", **again, emit=[{"kind": "map.upsert_host", "host": SI, "source": "nmap", "ports": [port]}])
    script, calls = handler_script(found("80/tcp:http"), {"status": "empty_turn", "error": "2 empty turns"},
                                   found("443/tcp:https"), {"status": "error", "error": "the session broke"}, CLEAN)
    assert run_to_end(d, script) == "done"
    assert [x["binding"] for x in calls] == ["glm", "glm", "mistral-large", "glm", "glm"]
    assert [x["objective"] for x in calls[1:4]] == ["test the login"] * 3


def test_a_refused_handler_stage_on_the_next_family_is_one_fallback_hop(tmp_path):
    """A later stage on the same binding is no hop."""
    d = lab(tmp_path)
    script, calls = handler_script(
        {"status": "refusal", "error": "safeguards flagged this message"},
        handback("web mapped", next_objective="test the login", next_stop_condition="login tested"),
        CLEAN)
    c = coordinator(d, FakeRuntime(script), DELIV)
    c.cfg["roles"]["handler"]["binding"] = "opus"
    c.cfg["roles"]["handler"]["fallback"] = ["sonnet", "mistral-large"]
    assert run_coordinator(c) == "done"
    assert [h["binding"] for h in calls] == ["opus", "mistral-large", "mistral-large"]
    fallbacks = hops_of(d, "fallback")
    assert [(h["from_binding"], h["binding"], h.get("scope_item")) for h in fallbacks] == [("opus", "mistral-large", SI)]
    assert metrics(EventStore(d))["hops"]["fallback"] == 1


@pytest.mark.parametrize("skill, wake, role, cls", [
    (None, None, "scout", "recon"),
    (None, None, "generator", "exploit"), (None, None, "cve", "cve"), ("web-recon", "revise", "cve", "cve"),
    (None, None, "reviewer", "review"), (None, None, "planner", "review"),
    (None, None, "reporter", "report"),
    ("web-recon", "stage", "handler", "recon"), ("osint-methodology", "stage", "handler", "recon"),
    ("cve-research", "stage", "handler", "cve"),
    ("web-injection-sqli", "stage", "handler", "exploit"), (None, "stage", "handler", "exploit"),
    ("web-recon", "revise", "handler", "review"), ("cve-research", "revise", "handler", "review"),
    ("web-recon", "stage", "screen", "recon"), ("thick-client-methodology", "gate", "screen", "exploit"),
])
def test_the_stage_class_of_a_pick(skill, wake, role, cls):
    assert P.stage_class(skill, wake, role) == cls


def test_the_stage_class_is_total():
    from magi.config.schema import STAGE_CLASSES, roles
    skills = [None, "", "web-recon", "cve-research", "osint-methodology", "web-xss", "ad-methodology", "unheard-of"]
    wakes = [None, "stage", "gate", "revise", "steer", "continue", "unheard-of"]
    assert {P.stage_class(s, w, r) for s in skills for w in wakes for r in roles("chain")} == set(STAGE_CLASSES) - {P.AUDIT}
