"""The context limits (`runtime/context_budget.py`) and the pi extension's stop between model calls
(`docker/runner-pi/stop.ts`)."""
import json
import shutil
import subprocess

import pytest
from fixtures.frozen import REPO

from magi.runtime import context_budget
from magi.runtime.base import Usage
from magi.runtime.context_budget import Line

needs_node = pytest.mark.skipif(not shutil.which("node"), reason="needs node, which runs stop.ts")


def test_the_four_limits_are_drawn_per_role_named():
    """The line is the lowest of the retire share of window less fixed prompt, the role's token cap, and the ceiling
    share of the window less reserve and fixed prompt."""
    cfg = {"roles": {"handler": {}, "scout": {"context_retire_tokens": 50_000}, "cve": {"context_retire_tokens": 5_000}}}
    rows = (
        # role, window, fixed prompt, line of working context, mark, ceiling (gross), usable?
        ("handler", 200_000, 10_000, 76_000, 38_000, 180_000, None),
        ("scout", 200_000, 10_000, 50_000, 25_000, 180_000, None),
        ("handler", 1_000_000, 0, 400_000, 200_000, 900_000, None),
        ("handler", None, 10_000, None, None, None, None),          # no window: no ratio or ceiling
        ("handler", 200_000, 169_000, -1_000, None, 180_000, "binding window 200000"),
        ("cve", 30_000, 15_000, 0, None, 27_000, "binding window 30000"),
        ("cve", None, 0, 5_000, 2_500, None, None),             # no window: the cap alone
    )
    for role, window, fixed, want_line, want_mark, want_ceiling, refusal in rows:
        ln = context_budget.line(cfg, role, fixed=fixed)
        assert ln.line(window) == (None if want_line is None else want_line), (role, window, fixed)
        assert ln.ceiling_tokens(window) == want_ceiling
        if want_mark:
            assert not ln.past(Usage(context_used=fixed + want_mark - 1, context_size=window))
            assert ln.past(Usage(context_used=fixed + want_mark, context_size=window))
        if want_mark is None and window is None:
            assert not ln.past(Usage(context_used=10**9))
        if want_line is not None and want_line > 0:
            assert ln.reached(Usage(context_used=fixed + want_line - 1, context_size=window)) is None
            assert ln.reached(Usage(context_used=fixed + want_line, context_size=window))
        refused = ln.usable(window)
        assert (refused is None) is (refusal is None)
        if refusal is not None:
            assert refused and refused.startswith(refusal)
    assert Line(150_000, None).reached(Usage()) is None                                    # no gauge: nothing to retire on
    assert not Line(150_000, 0.4, 0).past(Usage(context_used=149_999))                     # a share of 0 marks nothing


def test_the_fixed_prompt_is_measured_from_the_first_calls_character_share(tmp_path):
    """The first call's gauge times the fixed prompt's share of the characters placed, rounded."""
    policy = {"fixed_chars": 3000, "fixed": 0, "measure": True, "retire": 0.4, "tokens": None, "ceiling": 0.9,
              "reserve": 12_000, "mark": 0.5, "wrapup": "[magi: wrap-up turn]\n"}
    assert context_budget.fixed_prompt_tokens(policy, 1000, 1000) == 750
    assert context_budget.fixed_prompt_tokens(policy, None, 1000) is None
    assert context_budget.fixed_prompt_tokens({"fixed_chars": 0}, 1000, 1000) is None
    ln = context_budget.line_of_policy(policy, fixed=750)
    assert ln.fixed == 750 and ln.ratio == 0.4 and ln.mark == 0.5 and ln.reserve == 12_000
    assert context_budget.read_context_policy("not json") is None
    assert context_budget.read_context_policy(json.dumps(policy)) == policy


_NODE = """
import { contextStop } from %s;
const p = %s;
const out = {};
const stop = contextStop(JSON.stringify(p));
out.malformed = contextStop("not json") === null && contextStop(undefined) === null;
stop.agentStart("x".repeat(1000));
stop.modelCall({ role: "assistant", usage: { input: 180, output: 0, cacheRead: 0, cacheWrite: 0 } });
const ctx = { model: { contextWindow: 100000 } };
out.fixed = stop.fixed();
out.first = stop.beforeCall(ctx);
stop.modelCall({ role: "assistant", usage: { input: 100000, output: 0, cacheRead: 0, cacheWrite: 0 } });
out.second = stop.beforeCall(ctx);
stop.agentStart(p.wrapup + "hand back now");
out.wrapupEarly = [0, 1, 2, 3].map((i) => { stop.modelCall({ role: "assistant", usage: { input: 0, output: 0 } }); return stop.beforeCall(ctx); });
out.wrapupAtFour = stop.beforeCall(ctx);
process.stdout.write(JSON.stringify(out));
"""


@needs_node
def test_the_extension_stops_before_the_next_model_call_at_the_line_and_at_four_wrap_up_calls():
    """No stop at the first model call; a wrap-up turn stops before its fifth; a malformed policy gives no stop."""
    policy = {"retire": 0.4, "tokens": None, "ceiling": 0.9, "reserve": 12_000, "mark": 0.5, "fixed_chars": 1000,
              "fixed": 0, "measure": True, "wrapup": "[magi: wrap-up turn]\n"}
    script = _NODE % (json.dumps(str(REPO / "docker" / "runner-pi" / "stop.ts")), json.dumps(policy))
    run = subprocess.run([str(shutil.which("node")), "--input-type=module", "-e", script], text=True,
                         timeout=60, capture_output=True, check=False)
    assert run.returncode == 0, run.stderr
    out = json.loads(run.stdout)
    assert out["malformed"] is True and out["fixed"] == 90 and out["first"] is False and out["second"] is True
    assert out["wrapupEarly"] == [False, False, False, True] and out["wrapupAtFour"] is True


_NODE_EDGE = """
import { contextStop } from %s;
const p = %s;
const stop = contextStop(JSON.stringify(p));
stop.agentStart("x".repeat(1000));
stop.modelCall({ role: "assistant" });                       // no usage: no gauge, nothing measured
stop.modelCall({ role: "assistant", usage: { input: 180, output: 0, cacheRead: 0, cacheWrite: 0 } });
const ctx = { model: { contextWindow: 100000 } };
const out = { fixed: stop.fixed(), next: stop.beforeCall(ctx) };
stop.modelCall({ role: "assistant", usage: { input: 99999, output: 0, cacheRead: 0, cacheWrite: 0 } });
out.line = stop.beforeCall(ctx);
process.stdout.write(JSON.stringify(out));
"""


@needs_node
def test_the_extension_ignores_a_zero_token_cap_and_measures_after_a_first_call_without_a_gauge():
    """`context_retire_tokens: 0` is the cap off, and a first call with no usage does not latch the fixed prompt."""
    cfg = {"roles": {"handler": {"context_retire_tokens": 0}}}
    assert context_budget.context_policy(cfg, "handler")["tokens"] is None
    policy = {"retire": 0.4, "tokens": 0, "ceiling": 0.9, "reserve": 12_000, "mark": 0.5, "fixed_chars": 1000,
              "fixed": 0, "measure": True, "wrapup": "[magi: wrap-up turn]\n"}
    script = _NODE_EDGE % (json.dumps(str(REPO / "docker" / "runner-pi" / "stop.ts")), json.dumps(policy))
    run = subprocess.run([str(shutil.which("node")), "--input-type=module", "-e", script], text=True,
                         timeout=60, capture_output=True, check=False)
    assert run.returncode == 0, run.stderr
    out = json.loads(run.stdout)
    assert out["fixed"] == 90 and out["next"] is False and out["line"] is True
