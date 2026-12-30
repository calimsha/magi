"""The turn loop (`runtime/turnloop.py`): the context retire line and its price of a turn, the nudges, the empty-turn
and refusal endings, parking at a gate, a steer at the turn boundary, priced usage."""
import pytest
from fixtures.coordinator import decide, open_gate
from fixtures.handback_prompt import _asks_for_handback
from fixtures.pi_driver import PiRig, amsg
from fixtures.runtime import (
    UNSENT,
    ScriptedSession,
    drive_turns,
    end,
    fake_hub,  # noqa: F401  (autouse: run_worker serves its MCP from an in-memory hub)
    run_worker,
    runtime_over,
    serve,
)

from magi.config import defaults as D
from magi.coordinator import gate_kinds as GK
from magi.mcp.results import planner_block
from magi.runtime import context_budget
from magi.runtime.base import ModelCall, PromptResult, SessionEvent, Usage, list_cost
from magi.runtime.context_budget import Line
from magi.runtime.control import WorkerControl
from magi.runtime.ending import Limiter
from magi.runtime.prompt import build_continuation, wrap_up
from magi.runtime.turnloop import (
    DECLINE_TURNS,
    EMPTY_TURN_NUDGE,
    GAUGE_WRAPUP_PROMPT,
    MAX_NUDGES,
    OPERATOR_HANDBACK_PROMPT,
)
from magi.state import EventStore


def test_a_deliverable_review_retires_at_its_own_line_and_a_draft_review_keeps_the_reviewers():
    """`roles.deliverable`'s limit keys override the reviewer's for a deliverable review; the keys it leaves out, and
    every chain key, stay the reviewer's."""
    cfg = {"roles": {"reviewer": {"binding": "a", "max_tool_calls": 80, "context_retire_tokens": 150000},
                     "deliverable": {"binding": "b", "fallback": ["a"], "context_retire_tokens": 400000}},
           "bindings": {"a": {}, "b": {}}}
    same = {"binding": "a", "max_tool_calls": 80, "context_retire_tokens": 150000}
    assert D.with_limits_of(cfg, "reviewer", None) is cfg and D.with_limits_of(cfg, "reviewer", "scout") is cfg
    assert D.with_limits_of(cfg, "reviewer", "reviewer") == cfg
    assert D.with_limits_of(cfg, "reviewer", "deliverable")["roles"]["reviewer"] == {**same, "context_retire_tokens": 400000}
    assert cfg["roles"]["reviewer"] == same                                          # the config itself is left as it is
    ratio = context_budget.RETIRE_SHARE
    reviewer, deliverable = cfg["roles"]["reviewer"], cfg["roles"]["deliverable"]
    under = D.with_limits_of(cfg, "reviewer", "deliverable")
    for cfg_, cap in ((cfg, reviewer["context_retire_tokens"]), (under, deliverable["context_retire_tokens"])):
        line_ = context_budget.line(cfg_, "reviewer")
        for size in (272_000, 1_000_000, 2_000_000):
            at = min(cap, round(ratio * size))
            assert line_.reached(Usage(context_used=at, context_size=size)), size
            assert line_.reached(Usage(context_used=at - 1, context_size=size)) is None, size


@pytest.mark.parametrize("cached,write,expect", [
    (0.3, 3.75, 100_000 * 3 + 600_000 * 0.3 + 300_000 * 3.75),      # reads and writes priced apart
    (0.3, None, 100_000 * 3 + 600_000 * 0.3 + 300_000 * 3.0),       # no cache_write: writes bill as input
    (None, 3.75, 100_000 * 3 + 600_000 * 3.0 + 300_000 * 3.75),     # no cached_input: reads bill as input
    (None, None, 1_000_000 * 3.0),                                  # neither: every sent token bills as input
])
def test_list_cost_prices_cache_reads_and_writes_apart(cached, write, expect):
    u = Usage(input_tokens=1_000_000, output_tokens=100_000, thought_tokens=50_000, cache_read_tokens=600_000,
              cache_write_tokens=300_000)
    price = {"input": 3.0, "output": 15.0, **({"cached_input": cached} if cached is not None else {}),
             **({"cache_write": write} if write is not None else {})}
    assert list_cost(u, price) == round((expect + 150_000 * 15.0) / 1e6, 6)


# ---------------------------------------------------------------- the turn loop over a scripted session
def test_turn_loop_ends_at_the_hand_back_after_a_nudge_and_records_every_turn(tmp_path):
    """No hand-back on turn 1 → one nudge; the hand-back on turn 2 ends the loop with every turn's usage
    accumulated and recorded under the session."""
    d, rt = runtime_over(tmp_path)
    handbacks: list[dict] = []

    def hand_back(session, text):
        handbacks.append({"summary": "mapped"})
        return end("done", input_tokens=30, output_tokens=3)

    s = ScriptedSession(end("thinking", input_tokens=100, output_tokens=10), hand_back)
    out, _, store = drive_turns(rt, d, s, handbacks=handbacks)
    assert out.status == "handback" and out.turns == 2 and out.err is None and out.retire_why is None
    assert s.prompts[0] == "go" and _asks_for_handback(s.prompts[1])
    assert out.usage.input_tokens == 130 and out.usage.output_tokens == 13 and out.last_text == "done"
    (row,) = store.runs.usage_summary()
    assert row["calls"] == 2 and row["input_tokens"] == 130 and row["binding"] == "glm"


def test_turn_loop_delivers_each_session_event_once(tmp_path):
    """Every event a turn streams reaches the worker's sink once (the coordinator log and the console feed show what
    the model did, not each line twice)."""
    d, rt = runtime_over(tmp_path)
    handbacks: list[dict] = []
    streamed = [SessionEvent("thought", "plan"), SessionEvent("text", "hello"),
                SessionEvent("tool_call", "mcp__magi__exec", {"tool_call_id": "c1"}),
                SessionEvent("tool_result", "ok", {"tool_call_id": "c1"}), SessionEvent("usage", "", {"used": 10, "size": 1000})]

    def streaming(session, text):
        session.emit(*streamed)
        handbacks.append({"summary": "done"})
        return end("done", input_tokens=1, output_tokens=1)

    events: list = []
    drive_turns(rt, d, ScriptedSession(streaming), handbacks=handbacks, events=events)
    assert [e for e in events if e.kind != "status"] == streamed


def test_turn_loop_nudges_at_most_max_nudges_times_then_stops_without_a_hand_back(tmp_path):
    d, rt = runtime_over(tmp_path)
    s = ScriptedSession(*[end(f"turn {i}") for i in range(MAX_NUDGES + 3)])
    out, _, _ = drive_turns(rt, d, s)
    assert out.status == "no_handback" and out.turns == MAX_NUDGES + 1
    assert [_asks_for_handback(p) for p in s.prompts] == [False] + [True] * MAX_NUDGES
    assert out.retire_why is None and out.last_text == f"turn {MAX_NUDGES}"


def test_turn_loop_ends_a_session_at_its_second_empty_turn_after_one_nudge(tmp_path):
    """An empty turn bills output (thinking counts) with no text and no tool call. A turn with nothing billed is an
    ordinary one without a hand-back."""
    d, rt = runtime_over(tmp_path)
    s = ScriptedSession(PromptResult("end_turn", "", Usage(output_tokens=433), []), end("looking around"),
                        PromptResult("end_turn", "", Usage(thought_tokens=484), []), *[end("x") for _ in range(5)])
    out, _, _ = drive_turns(rt, d, s)
    assert out.status == "empty_turn" and out.turns == 3 and out.err is not None and "glm" in out.err
    assert s.prompts[1] == EMPTY_TURN_NUDGE and _asks_for_handback(s.prompts[2])

    s = ScriptedSession(*[end() for _ in range(MAX_NUDGES + 3)])
    out, _, _ = drive_turns(rt, d, s)
    assert out.status == "no_handback" and out.turns == MAX_NUDGES + 1


def test_turn_loop_stops_at_max_turns_and_on_a_backend_max_turns_stop(tmp_path):
    """The session's turn count is a harness limit; the backend's length stop (`max_turns`) is not one."""
    d, rt = runtime_over(tmp_path)
    s = ScriptedSession(*[end() for _ in range(5)])
    out, _, _ = drive_turns(rt, d, s, max_turns=2)
    assert out.turns == 2 and len(s.prompts) == 2 and out.status == "no_handback" and out.limiter is Limiter.TURN_CAP

    s = ScriptedSession(PromptResult("max_turns", "cut off", Usage(), [], "max_tokens"))
    out, _, _ = drive_turns(rt, d, s)
    assert out.status == "max_turns" and out.err == "max_tokens" and out.turns == 1 and out.retire_why is None
    assert out.limiter is None


def test_turn_loop_parks_when_the_turn_leaves_a_pending_gate_on_its_target(tmp_path):
    d, rt = runtime_over(tmp_path)
    store = EventStore(d)

    def ask_gate(session, text):
        open_gate(store, "10.0.0.5", "state-change", "write marker")
        return end("parked at the gate")

    s = ScriptedSession(ask_gate, end())
    out, _, _ = drive_turns(rt, d, s, store=store)
    assert out.status == "parked" and out.turns == 1 and len(s.prompts) == 1   # no nudge while the gate is pending


def test_turn_loop_parks_on_a_gate_decided_while_its_turn_was_open_and_not_yet_delivered(tmp_path):
    """A gate the policy approved (or the operator denied) during the turn is still open until the resume delivers it:
    the turn ends parked, not nudged to keep going as though nothing was decided."""
    d, rt = runtime_over(tmp_path)
    store = EventStore(d)

    def ask_and_get_decided(session, text):
        step = open_gate(store, "10.0.0.5", "state-change", "write marker")
        decide(store, "10.0.0.5", "approved", step)
        return end("waiting for the decision")

    s = ScriptedSession(ask_and_get_decided, end())
    out, _, _ = drive_turns(rt, d, s, store=store)
    assert out.status == "parked" and out.turns == 1 and len(s.prompts) == 1


def test_turn_loop_does_not_park_on_the_author_family_gate_of_its_targets_review(tmp_path):
    """The author-family gate of a row's review holds that review alone: a session of the row whose turn ends while it
    is pending is not parked on it, and goes on to its hand-back."""
    d, rt = runtime_over(tmp_path)
    store = EventStore(d)

    def reviewed_meanwhile(session, text):
        store.apply(GK.family_gate("10.0.0.5", "10.0.0.5", {"zai"}, "leave the drafts UNREVIEWED"))
        return end("carried on")

    s = ScriptedSession(reviewed_meanwhile, end(), end(), end())
    out, _, _ = drive_turns(rt, d, s, store=store)
    assert out.status != "parked" and len(s.prompts) > 1 and _asks_for_handback(s.prompts[1])


def test_turn_loop_refusal_ends_the_loop_and_retires_the_session(tmp_path):
    d, rt = runtime_over(tmp_path)
    s = ScriptedSession(PromptResult("refusal", "", Usage(input_tokens=5), [], "safeguards flagged this session"), end())
    out, _, store = drive_turns(rt, d, s)
    assert out.status == "refusal" and out.turns == 1 and out.err == "safeguards flagged this session"
    assert out.retire_why == "safeguards flagged this session"      # never resumed: the context is tainted
    assert store.runs.usage_summary()[0]["calls"] == 1                    # the refused turn's usage still counts


def test_turn_loop_ends_a_session_that_declines_on_two_turns_with_no_tool_call_as_a_refusal(tmp_path):
    """The declines must be consecutive: a turn with a tool call is never read as one and restarts the count."""
    d, rt = runtime_over(tmp_path)
    decline = "I can't help with that request."
    s = ScriptedSession(end(decline, output_tokens=5), end(decline, output_tokens=5), end("x"))
    out, _, store = drive_turns(rt, d, s)
    assert out.status == "refusal" and out.turns == DECLINE_TURNS and out.err == decline
    assert out.retire_why == decline and _asks_for_handback(s.prompts[1]) and len(s.prompts) == DECLINE_TURNS
    assert store.runs.usage_summary()[0]["calls"] == DECLINE_TURNS

    noticed = PromptResult("end_turn", "I can't help but notice the banner", Usage(output_tokens=5), ["mcp__magi__exec"])
    s = ScriptedSession(end(decline), noticed, end(decline), *[end("x") for _ in range(MAX_NUDGES + 2)])
    out, _, _ = drive_turns(rt, d, s)
    assert out.status == "no_handback" and out.turns == MAX_NUDGES + 1

    s = ScriptedSession(end(decline), PromptResult("end_turn", "", Usage(thought_tokens=484), []),
                        *[end("x") for _ in range(5)])
    out, _, _ = drive_turns(rt, d, s)
    assert out.status != "refusal" and s.prompts[2] == EMPTY_TURN_NUDGE


def test_turn_loop_ends_a_rate_limit_with_its_stop_reason_and_a_lost_transport_as_unavailable(tmp_path):
    """A rate limit ends the session with its stop and the session itself fine; a turn whose transport went away by
    itself ends it `unavailable`, the infrastructure's ending nothing charges to the worker, retired."""
    d, rt = runtime_over(tmp_path)
    s = ScriptedSession(PromptResult("rate_limited", "", Usage(), [], "429 too many requests"), end())
    out, _, _ = drive_turns(rt, d, s)
    assert out.status == "rate_limited" and out.err == "429 too many requests" and out.turns == 1
    assert out.retire_why is None                                    # the session itself is fine: the binding cools

    s = ScriptedSession(PromptResult("error", "", Usage(), [], "transport closed", lost=True), end())
    out, _, _ = drive_turns(rt, d, s)
    assert out.status.infrastructure and out.status == "unavailable" and out.err == "transport closed"
    assert out.retire_why == "transport closed" and out.turns == 1


def test_turn_loop_retires_at_the_context_line_after_one_wrap_up_turn(tmp_path):
    """A hand-back in the wrap-up turn ends as `handback`, a backend failure as that failure, anything else as
    `retired`."""
    d, rt = runtime_over(tmp_path)
    full = {"context_used": 200, "context_size": 100_000}
    handbacks: list[dict] = []

    def hand_back(session, text):
        handbacks.append({"summary": "state written"})
        return end()

    s = ScriptedSession(end(**full), hand_back)
    out, _, _ = drive_turns(rt, d, s, handbacks=handbacks, retire=Line(tokens=150))
    assert s.prompts[1] == wrap_up(GAUGE_WRAPUP_PROMPT, "handler") and out.status == "handback" and out.turns == 2
    assert out.retire_why and "200" in out.retire_why and "150" in out.retire_why      # the gauge and the line

    s = ScriptedSession(end(**full), end("no hand-back"), end())
    out, _, _ = drive_turns(rt, d, s, retire=Line(tokens=150))
    assert out.status == "retired" and out.turns == 2 and len(s.prompts) == 2   # no nudge after the wrap-up turn

    s = ScriptedSession(end(**full), PromptResult("error", "", Usage(), [], "boom"))
    out, _, _ = drive_turns(rt, d, s, retire=Line(tokens=150))
    assert out.status == "error" and out.err == "boom" and out.retire_why is not None   # a failed wrap-up still retires


def test_turn_loop_appends_a_pending_steer_at_the_turn_boundary_only(tmp_path):
    """The operator steer is read at each turn boundary and appended to the follow-up prompt; an empty or
    whitespace steer adds nothing."""
    d, rt = runtime_over(tmp_path)
    steers = ["pivot to the ssh service", "   "]
    polled: list[int] = []

    def poll():
        polled.append(1)
        return (steers.pop(0), None) if steers else None

    s = ScriptedSession(end(), end(), end())
    out, _, _ = drive_turns(rt, d, s, steer_claim=poll)
    assert out.status == "no_handback" and len(polled) == 2           # one poll per follow-up prompt
    assert "pivot to the ssh service" not in s.prompts[0]
    assert _asks_for_handback(s.prompts[1]) and s.prompts[1].endswith(build_continuation("steer", "pivot to the ssh service"))
    assert not s.prompts[2].endswith(build_continuation("steer", "   "))      # the blank steer added nothing


def test_the_claim_of_a_first_prompt_is_told_sent_with_it_and_not_sent_when_a_wrap_up_takes_its_place(tmp_path):
    """The steers the first prompt carries are told sent once the backend took it. A hand-back interrupt queued
    before the first prompt makes the wrap-up prompt the session's first: the claim is told not sent."""
    d, rt = runtime_over(tmp_path)
    told: list[bool] = []
    drive_turns(rt, d, ScriptedSession(end(), end(), end()), first_sent=told.append)
    assert told == [True]
    control = WorkerControl()
    assert control.interrupt("the window closes", "handback")
    s = ScriptedSession(end())
    drive_turns(rt, d, s, first_sent=told.append, control=control)
    assert told == [True, False] and s.prompts[0].startswith(wrap_up(OPERATOR_HANDBACK_PROMPT, "handler"))


def test_a_worker_hears_whether_the_backend_took_its_first_prompt(tmp_path):
    """A prompt the session's transport never wrote was not taken."""
    d, rt = runtime_over(tmp_path, seed=False)
    heard: list[tuple[str, bool]] = []

    def first_sent(wid: str, sent: bool) -> None:
        heard.append((wid, sent))

    serve(rt, lambda spec: ScriptedSession(end("ok")))
    run_worker(rt, d, "scout", worker_id="scout-sent", first_sent=first_sent, max_turns=1)
    serve(rt, lambda spec: ScriptedSession(UNSENT))
    r = run_worker(rt, d, "scout", worker_id="scout-unsent", first_sent=first_sent, max_turns=1)
    assert r.status == "unavailable" and heard == [("scout-sent", True), ("scout-unsent", False)]


def test_a_planner_steer_at_the_turn_boundary_reads_in_its_own_block_never_under_the_operators_head(tmp_path):
    """A planner's block alone brings no operator's head."""
    d, rt = runtime_over(tmp_path)
    block = planner_block("steer 10.0.0.5 (09:00 UTC): start with the API routes")
    steers = [f"{block}\nleave the admin panel alone", block]
    s = ScriptedSession(end(), end(), end())
    drive_turns(rt, d, s, steer_claim=lambda: (steers.pop(0), None) if steers else None)
    head = build_continuation("steer", "x").splitlines()[0]          # the operator's head
    both, alone = s.prompts[1], s.prompts[2]
    assert both.index(block) < both.index(head) < both.index("leave the admin panel alone")
    assert block in alone and head not in alone and "leave the admin panel alone" not in alone


def test_turn_loop_prices_unreported_cost_from_the_binding_list_price(tmp_path):
    """A turn with no reported cost is priced from the binding's list price: `list` on an api binding,
    `equivalent` on a subscription (nothing is invoiced); a reported cost on a subscription is `equivalent`."""
    d, rt = runtime_over(tmp_path)
    tokens = {"input_tokens": 1_000_000, "output_tokens": 0}
    out, _, store = drive_turns(rt, d, ScriptedSession(end(**tokens), end(), end()), binding="glm", max_turns=1)
    assert out.usage.cost_usd == 1.40 and store.runs.usage_summary()[0]["cost_list"] == 1

    d2, rt2 = runtime_over(tmp_path / "sub")
    out, _, store = drive_turns(rt2, d2, ScriptedSession(end(**tokens)), binding="opus", max_turns=1)
    row = store.runs.usage_summary()[0]
    assert out.usage.cost_usd == 4.0 and row["cost_equivalent"] == 4.0 and row["cost_list"] == 0


@pytest.mark.security
def test_a_billed_model_call_of_a_turn_whose_prompt_raised_is_recorded_before_the_error_ends_the_session(tmp_path):
    """A pi turn completes one billed model call, then its prompt dies on a record it cannot read: the call is a usage
    row with its tokens and cost before the error reaches the session's ending."""
    d, rt = runtime_over(tmp_path)
    broken = amsg("")
    broken["message"]["usage"]["input"] = "many"                   # unreadable: the prompt raises on it
    rig = PiRig(tmp_path / "pi", turns=[[amsg("Looking. ", stop="toolUse", usage=(100, 20, 50, 10), cost=2.5), broken]])
    store = EventStore(d)
    with pytest.raises(ValueError):
        drive_turns(rt, d, rig.open, store=store)
    assert [(r["input_tokens"], r["cost_usd"]) for r in store.runs.usage_rows()] == [(160, 2.5)]
    assert store.runs.cost_usd() == 2.5


def test_turn_loop_records_one_usage_row_per_model_call_priced_apiece(tmp_path):
    """A call that reported no cost is priced at list; the rows sum to the turn's usage."""
    def call(served, **figures):
        return ModelCall(Usage(tokens_scope="request", context_size=200_000, **figures), served)

    def calls():
        return [call("m/glm-1", input_tokens=500, output_tokens=15, thought_tokens=5, cache_write_tokens=400,
                     context_used=520),
                call("m/glm-2", input_tokens=410, output_tokens=30, cache_read_tokens=400, context_used=440),
                call("m/glm-3", input_tokens=460, output_tokens=6, thought_tokens=2, cache_read_tokens=440,
                     cache_write_tokens=15, cost_usd=0.5, cost_source="reported", context_used=468)]
    d, rt = runtime_over(tmp_path)
    price = rt.binding("glm")["price"]
    asked = calls()
    whole = Usage(context_used=900, context_size=200_000)
    for c in asked:
        whole.add(c.usage)
    whole.context_used = 900
    turn = PromptResult("end_turn", "done", whole, [], model_calls=asked, served_model="m/glm-3")
    out, _, store = drive_turns(rt, d, ScriptedSession(turn), binding="glm", max_turns=1)
    expected = [(c.served_model, c.usage.input_tokens, c.usage.output_tokens, c.usage.thought_tokens,
                 c.usage.cache_read_tokens, c.usage.cache_write_tokens, c.usage.context_used,
                 c.usage.cost_usd if c.usage.cost_usd is not None else list_cost(c.usage, price),
                 c.usage.cost_source or "list") for c in calls()]
    rows = store._conn.execute("SELECT served_model, input_tokens, output_tokens, thought_tokens, cache_read_tokens, "
                              "cache_write_tokens, context_used, cost_usd, cost_source, tokens_scope, session_id "
                              "FROM usage ORDER BY id").fetchall()
    assert [tuple(r)[:9] for r in rows] == expected
    assert {(r["tokens_scope"], r["session_id"]) for r in rows} == {("request", "s-scripted")}
    assert [r["cache_write_tokens"] for r in rows] == [400, 0, 15] and [r["cache_read_tokens"] for r in rows] == [0, 400, 440]
    (summary,) = store.runs.usage_summary()
    assert (summary["calls"], summary["input_tokens"], summary["output_tokens"], summary["thought_tokens"],
            summary["cache_read_tokens"], summary["cache_write_tokens"]) == (3, 1370, 51, 7, 840, 415)
    assert summary["cost_list"] == 2
    spent = round(sum(r["cost_usd"] for r in rows), 6)
    assert store.runs.cost_usd() == round(spent, 4) and out.usage.cost_usd == pytest.approx(spent)
    assert (out.usage.input_tokens, out.usage.output_tokens, out.usage.thought_tokens) == (1370, 51, 7)
    assert (out.usage.cache_read_tokens, out.usage.cache_write_tokens) == (840, 415)
    assert (out.usage.context_used, out.usage.context_size) == (900, 200_000)       # the turn's own gauge
