"""The pi driver (`magi.runtime.pi`): its reading of errors and stops, `PiDriver` over a scripted `pi --mode rpc`, the
session file read back through the runner, and a pi runner as the Runtime builds it."""
import asyncio
import json
import os
import subprocess
import uuid
from dataclasses import replace
from pathlib import Path
from typing import Any, cast

import pytest
from fixtures.engyaml import dump_yaml
from fixtures.fake_docker import Client, FakeDocker, MemoryRunner
from fixtures.frozen import frozen_cfg
from fixtures.pi_driver import PI_CWD, PI_SETTLED, PiRig, amsg, pi_driver, pi_log, pi_spec, pi_turn
from fixtures.runtime import drive_session
from fixtures.tuned import tuned
from fixtures.wait import eventually
from fixtures.worker import worker_ctx

from magi.runtime.context_budget import CONTEXT_ENV, Line
from magi.runtime.pi import PiDriver, StderrRing
from magi.runtime.provider_errors import (
    is_provider_outage,
    is_safeguard_block,
    model_matches,
    model_mismatch_note,
    retry_after,
    stop_for_error,
)
from magi.runtime.worker_run import Runtime

_CYBER = "This content was flagged for possible cybersecurity risk. If this seems wrong, try rephrasing your request."
_CYBER_PARAM = "confirm that the access_programs.cyber parameter is set to the appropriate tier"
_USAGE_LIMIT = ("The ChatGPT user has reached their Subscription Sharing usage limit. Ask the user to try again after "
                "their usage limit resets or use an API key instead.")
_INVALID_GRANT = ('OAuth refresh failed for openai: OpenAI OAuth token request failed (400): {\n  "error": "invalid_grant",'
                  '\n  "error_reason": "refresh_token_invalidated"\n}')
# OpenCode Go's answers as its Console sends them: one model's spent allowance (a 429) and the account's spent credit.
_GO_ALLOWANCE = ('429 {"type":"error","error":{"type":"GoUsageLimitError","message":"Go usage limit exceeded"},'
                 '"metadata":{"workspace":"wrk_go_limit","limitName":"5 hour"}}')
_GO_CREDIT = '402 {"type":"error","error":{"type":"CreditLimitExceeded","message":"Credit limit exceeded."}}'


@pytest.mark.parametrize(("read", "msg", "expected"), [
    *[(stop_for_error, m, "rate_limited") for m in ("rate limit exceeded, retry later", "HTTP 429", "429 Too Many Requests",
                                                    "429 rate limit", _GO_ALLOWANCE, "429 Go usage limit exceeded",
                                                    "Go usage limit exceeded")],
    *[(stop_for_error, m, "error") for m in ("kaboom", "", "port 4021 closed", "ordinary network failure",
                                             "connect ECONNREFUSED 1.2.3.4:443", "connection refused",
                                             "503 Service Unavailable: connection refused",
                                             "OAuth refresh failed for openai: fetch failed")],
    *[(stop_for_error, m, "billing") for m in (
        "402 API budget exhausted", "HTTP 402 Payment Required", "insufficient credit on this account",
        "Your credit balance is too low to access the Anthropic API",
        '429 {"error": {"code": "insufficient_quota", "message": "You exceeded your current quota"}}',
        _USAGE_LIMIT, _INVALID_GRANT, _GO_CREDIT, "402 Credit limit exceeded.")],
    *[(stop_for_error, m, "refusal") for m in (
        "API Error: Mythos 5.1's safeguards flagged this message. Details: `[cyber]`",
        "API Error: model safeguards flagged this turn `[cyber]`", "Error: request REFUSED by policy",
        ("This request triggered cyber-related safeguards. To learn about the Cyber Verification Program and apply for "
         "access, visit our help center"),
        _CYBER, _CYBER_PARAM, "429 " + _CYBER, "402 " + _CYBER_PARAM,
        ('Mistral API error (403): {"object":"error","message":"Request blocked by guardrail policy",'
         '"type":"guardrail_violation","param":null,"code":"1920","raw_status_code":403}'))],
    (retry_after, "429 rate limit; retry-after: 42", 42.0),
    (retry_after, "Rate limit reached. Please try again in 2m", 120.0),
    (retry_after, "retrying in 1500ms", 1.5),
    (retry_after, "429 rate limit, try again in 3 days", 3 * 86400.0),
    (retry_after, "retry in 2 hrs", 7200.0),
    (retry_after, "try again in 1 week", 7 * 86400.0),
    (retry_after, "try again in 30d", 7 * 86400.0),
    (retry_after, '"retry_after": 7.5', 7.5),
    (retry_after, "429 rate limit", None),
    (retry_after, _GO_ALLOWANCE, 3600.0),
    (retry_after, "429 Go usage limit exceeded; retry-after: 120", 120.0),
    *[(is_provider_outage, m, True) for m in ("503 Service Unavailable", "529 overloaded_error", "fetch failed",
                                              "read ECONNRESET", "502 Bad Gateway", "connect ECONNREFUSED 1.2.3.4:443",
                                              "connection refused", "503 Service Unavailable: connection refused")],
    *[(is_provider_outage, m, False) for m in ("kaboom", "tool error: no such file", "Error: request REFUSED by policy")],
])
def test_the_stop_a_wait_and_a_provider_outage_are_read_from_the_error_text(read, msg, expected):
    """A provider down or unreachable is an `error`, never a refusal. Billing is read before the rate limit, but one
    model's spent allowance is a rate limit. A wait is in seconds."""
    assert read(msg) == expected
    if read is stop_for_error and not is_provider_outage(msg):
        assert is_safeguard_block(msg) is (expected == "refusal")


def test_the_refusal_marker_is_the_whole_word():
    """`refused`/`refusal` mark a safety block as a word; inside `ECONNREFUSED` it is a broken connection."""
    assert is_safeguard_block("Error: request REFUSED by policy") and is_safeguard_block("refusal")
    assert not is_safeguard_block("connect ECONNREFUSED 1.2.3.4:443")


def test_a_served_model_is_the_bindings_by_its_id_with_or_without_the_provider_the_backend_names():
    binding = "mistral/zai-glm-5-3"
    for served in ("zai-glm-5-3", "zai-glm-5-3-20261001", "mistral/zai-glm-5-3", "mistral/zai-glm-5-3-20261001[1m]"):
        assert model_matches(binding, served), served
    for served in ("mistral-small-2603", "mistral/mistral-small-2603", "other/zai-glm-5-3", ""):
        assert not model_matches(binding, served), served
    nested = "openrouter/meta-llama/llama-3-70b"                                   # an id may contain a slash
    assert model_matches(nested, "meta-llama/llama-3-70b") and model_matches(nested, f"{nested}-20261001")
    assert not model_matches(nested, "llama-3-70b")
    note = model_mismatch_note("claude-opus-5-5", "claude-opus-4-8-20260101")      # a dated served id is named without its date
    assert "claude-opus-4-8" in note and "claude-opus-5-5" in note and "20260101" not in note


@pytest.mark.security
def test_magi_tool_gate_accepts_only_exact_magi_tool_names():
    """Worker tool isolation, client side: only `mcp__magi__<tool>` naming a declared hub tool counts."""
    from magi.mcp.worker import is_magi_tool

    assert is_magi_tool("mcp__magi__exec")
    for name in ("mcp__magi__", "mcp__magi__nope", "mcp__magi_evil__exec", "magi_exec", "mcp_magi.exec", "magi.exec",
                 "MCP magi: exec", "bash", "Bash", "read_file", "mcp__github__create_issue", "xmcp__magi__exec", ""):
        assert not is_magi_tool(name), name


def test_pi_session_flags_name_the_tools_only_with_an_mcp_url():
    """The MCP URL itself never appears on the command line: pi reads MAGI_MCP_URL from the environment."""
    from magi.runtime.pi import PiSession
    drv = pi_driver("docker")
    tools = PiSession(drv, pi_spec(mcp_url="http://172.18.0.1:4100/w/tok/mcp")).argv()
    sid = tools[tools.index("--session-id") + 1]
    assert tools == ["docker", "exec", "-i", "-e", "MAGI_MCP_URL", "-e", "NO_PROXY", "-w", PI_CWD, "magi-runner-pi",
                     "pi", "--mode", "rpc", "-ne", "-e", "/opt/pi-ext/auth.ts", "-ns", "-np", "-nc", "--no-themes",
                     "--system-prompt", f"{PI_CWD}/SYSTEM-{sid}.md", "--model", "mistral/zai-glm-5-3", "--thinking", "high",
                     "--session-dir", f"{PI_CWD}/sessions", "--session-id", sid,
                     "-e", "builtin:mcp", "-e", "/opt/pi-ext/magi.ts", "--tools", "mcp__magi__*"]
    assert not any("tok" in a for a in tools)
    env = PiSession(drv, pi_spec(mcp_url="http://172.18.0.1:4100/w/tok/mcp"))._passed()
    assert env["NO_PROXY"] == "172.18.0.1"                # the hub is asked without the runner's proxy
    bare = PiSession(drv, pi_spec(resume="5f0c7a52-1d1e-4c39-9a51-6f7b3c2d9e10", thinking=None)).argv()
    assert bare[-7:] == ["--model", "mistral/zai-glm-5-3", "--session-dir", f"{PI_CWD}/sessions",
                         "--session-id", "5f0c7a52-1d1e-4c39-9a51-6f7b3c2d9e10", "--no-tools"]
    assert "MAGI_MCP_URL" not in bare and "builtin:mcp" not in bare and "--thinking" not in bare


def test_pi_resume_of_a_session_with_no_messages_is_resume_failed(tmp_path):
    from magi.runtime.base import ResumeFailed
    sid = "5f0c7a52-1d1e-4c39-9a51-6f7b3c2d9e10"
    rig = PiRig(tmp_path, messageCount=0)
    with pytest.raises(ResumeFailed, match=sid):
        asyncio.run(rig.driver.open(rig.spec(resume=sid)))
    assert [r["cmd"]["type"] for r in pi_log(rig.log) if "cmd" in r] == ["get_state"]   # the process was ended there

    ok = PiRig(tmp_path / "ok", messageCount=4)

    async def resumed():
        s = await ok.driver.open(ok.spec(resume=sid))
        await s.close()
        return s.session_id
    assert asyncio.run(resumed()) == sid


def test_pi_open_places_the_whole_system_prompt_in_the_session_cwd_before_pi_starts(tmp_path):
    """The prompt is large and not ASCII on purpose. Auto-compaction is turned off; a resume replaces it."""
    rig = PiRig(tmp_path, messageCount=2)
    prompt = "RULES é ✓\r\n" + "x" * (1 << 20) + "\nend"

    async def run(spec):
        s = await rig.driver.open(spec)
        sid, ctx = s.session_id, s.context_size
        await s.close()
        return sid, ctx, s.proc
    sid, ctx, proc = asyncio.run(run(rig.spec(system_prompt=prompt, mcp_url="http://hub/w/t/mcp")))
    assert str(uuid.UUID(sid)) == sid and ctx == 200000 and proc is None
    placed = Path(rig.cwd) / f"SYSTEM-{sid}.md"
    assert placed.read_bytes() == prompt.encode()
    recs = pi_log(rig.log)
    spawn = recs[0]
    assert spawn["prompt"] == prompt                                           # in place, whole, when pi started
    assert spawn["argv"][spawn["argv"].index("--system-prompt") + 1] == str(placed)
    assert spawn["mcp_url"] == "http://hub/w/t/mcp" and spawn["argv"][spawn["argv"].index("--session-id") + 1] == sid
    cmds = [r["cmd"] for r in recs if "cmd" in r]
    assert [c["type"] for c in cmds] == ["get_state", "set_auto_compaction"] and cmds[1]["enabled"] is False
    assert len({c["id"] for c in cmds}) == 2
    assert asyncio.run(run(rig.spec(resume=sid, system_prompt="SHORTER")))[0] == sid
    assert placed.read_bytes() == b"SHORTER"


def test_pi_open_that_cannot_place_the_system_prompt_is_runner_unavailable_and_starts_no_pi(tmp_path):
    import re

    from magi.runtime.base import RunnerUnavailable
    rig = PiRig(tmp_path / "blocked")
    Path(rig.cwd).parent.write_text("a file where the worker directories belong")
    with pytest.raises(RunnerUnavailable, match=rf"could not place SYSTEM-[0-9a-f-]{{36}}\.md in magi-runner-pi:"
                                                rf"{re.escape(rig.cwd)}: mkdir: "):
        asyncio.run(rig.driver.open(rig.spec()))
    down = PiRig(tmp_path / "down")
    down.down()
    with pytest.raises(RunnerUnavailable, match=rf"could not place SYSTEM-[0-9a-f-]{{36}}\.md in magi-runner-pi:"
                                                rf"{re.escape(down.cwd)}: ."):
        asyncio.run(down.driver.open(down.spec()))
    assert [r for r in pi_log(rig.log) + pi_log(down.log) if "argv" in r] == []


def test_a_stop_read_while_the_system_prompt_is_placed_starts_no_pi(tmp_path):
    from magi.runtime.base import NotStarted
    rig = PiRig(tmp_path)
    stopped: list[bool] = []

    async def stop_while_placing():
        rig.hang()
        try:
            opening = asyncio.ensure_future(rig.driver.open(replace(rig.spec(), stopping=lambda: bool(stopped))))
            await eventually(lambda: any(x[0] == "exec" for x in rig.docker.log))
            stopped.append(True)
        finally:
            rig.release()
        return await opening

    with pytest.raises(NotStarted, match="the run is stopping"):
        asyncio.run(stop_while_placing())
    assert [r for r in pi_log(rig.log) if "argv" in r] == []


def test_pi_open_whose_docker_binary_is_missing_is_runner_unavailable(tmp_path):
    from magi.runtime.base import RunnerUnavailable
    rig = PiRig(tmp_path)
    rig.driver.docker_bin = str(tmp_path / "no-docker")
    with pytest.raises(RunnerUnavailable, match="pi process in magi-runner-pi did not start: "):
        asyncio.run(rig.driver.open(rig.spec()))


def test_pi_open_refuses_a_model_pi_did_not_select(tmp_path):
    from magi.runtime.base import DriverError
    rig = PiRig(tmp_path, model="mistral/mistral-small")
    with pytest.raises(DriverError) as ei:
        asyncio.run(rig.driver.open(rig.spec()))
    assert "mistral/mistral-small" in str(ei.value) and "mistral/zai-glm-5-3" in str(ei.value)
    assert "prompt" not in [r["cmd"]["type"] for r in pi_log(rig.log) if "cmd" in r]


def test_pi_turn_sums_usage_over_its_model_calls_and_maps_events(tmp_path):
    """Reasoning tokens are counted once, as thought; the turn's context gauge is the settled one."""
    events = [{"type": "agent_start"},
              {"type": "message_update", "assistantMessageEvent": {"type": "thinking_delta", "contentIndex": 0, "delta": "hmm"}},
              {"type": "message_update", "assistantMessageEvent": {"type": "text_delta", "contentIndex": 1, "delta": "Look"}},
              {"type": "message_update", "assistantMessageEvent": {"type": "text_delta", "contentIndex": 1, "delta": "ing. "}},
              amsg("Looking. ", stop="toolUse", usage=(100, 20, 50, 10), reasoning=5, cost=0.01),
              {"type": "tool_execution_start", "toolCallId": "c1", "toolName": "mcp__magi__exec", "args": {"command": "id"}},
              {"type": "tool_execution_end", "toolCallId": "c1", "toolName": "mcp__magi__exec", "isError": True,
               "result": {"content": [{"type": "text", "text": "ERROR: "}, {"type": "text", "text": "no pod"}]}},
              {"type": "auto_retry_start", "attempt": 1, "maxAttempts": 3, "delayMs": 10, "errorMessage": "529 overloaded"},
              {"type": "message_update", "assistantMessageEvent": {"type": "text_delta", "contentIndex": 0, "delta": "Done"}},
              amsg("Done.", usage=(30, 7, 200, 0), cost=0.02),
              {"type": "agent_end", "messages": [], "willRetry": False}, PI_SETTLED]
    r, seen, _log = pi_turn(tmp_path, events)
    assert r.stop_reason == "end_turn" and r.error is None and r.text == "Looking. Done."
    u = r.usage
    assert (u.input_tokens, u.output_tokens, u.thought_tokens, u.cache_read_tokens, u.cache_write_tokens) == (390, 22, 5, 250, 10)
    assert round(u.cost_usd or 0, 6) == 0.03 and u.cost_source == "reported" and u.tokens_scope == "turn"
    assert (u.context_used, u.context_size) == (4321, 200000)                 # the settled gauge, not the last call's
    assert r.tool_calls == ["mcp__magi__exec"] and r.served_model == "mistral/zai-glm-5-3"
    kinds = [(e.kind, e.text) for e in seen]
    assert kinds[:4] == [("sent", ""), ("thought", "hmm"), ("text", "Look"), ("text", "ing. ")]
    call = next(e for e in seen if e.kind == "tool_call")
    assert call.text == "mcp__magi__exec" and call.data == {"input": {"command": "id"}, "tool_call_id": "c1"}
    res = next(e for e in seen if e.kind == "tool_result")
    assert res.text == "ERROR: no pod" and res.data == {"tool_call_id": "c1", "status": "failed"}
    assert [e.data for e in seen if e.kind == "usage"] == [{"used": 180, "size": 200000}, {"used": 237, "size": 200000}]
    assert any(k == "status" and "529 overloaded" in t for k, t in kinds)             # the retry reaches the event stream


def test_pi_turn_reports_each_model_call_with_its_own_figures(tmp_path):
    """A dated response model wins over the name asked for; the turn's usage is the sum of the calls."""
    events = [amsg("one", stop="toolUse", usage=(100, 20, 0, 400), reasoning=5, cost=0.01),
              amsg("two", stop="toolUse", usage=(10, 30, 400, 0), cost=0),
              amsg("three", usage=(5, 8, 440, 15), reasoning=2, cost=0.03),
              PI_SETTLED]
    events[1]["message"]["responseModel"] = "zai-glm-5-3-20261001"
    r, _seen, _log = pi_turn(tmp_path, events)
    assert r.stop_reason == "end_turn"
    figures = [(c.usage.input_tokens, c.usage.output_tokens, c.usage.thought_tokens, c.usage.cache_read_tokens,
                c.usage.cache_write_tokens, c.usage.cost_usd, c.usage.cost_source, c.usage.context_used,
                c.usage.context_size, c.usage.tokens_scope, c.served_model) for c in r.model_calls]
    assert figures == [(500, 15, 5, 0, 400, 0.01, "reported", 520, 200000, "request", "mistral/zai-glm-5-3"),
                       (410, 30, 0, 400, 0, None, None, 440, 200000, "request", "mistral/zai-glm-5-3-20261001"),
                       (460, 6, 2, 440, 15, 0.03, "reported", 468, 200000, "request", "mistral/zai-glm-5-3")]
    assert round(r.usage.cost_usd or 0, 6) == 0.04 and r.usage.tokens_scope == "turn"    # the sums are test_pi_turn_sums_usage's


def test_pi_turn_with_billed_output_and_no_text_or_tool_call_is_an_empty_turn(tmp_path):
    """A lone thinking block counts as empty; an empty message nothing was billed for does not."""
    def shaped(content, out=433):
        m = amsg("", usage=(100, out, 0, 0))
        m["message"]["content"] = content
        return [m, PI_SETTLED]

    cases = {"no-content": (shaped([]), True),
             "thinking-only": (shaped([{"type": "thinking", "thinking": "Let me enumerate the vhost."}]), True),
             "unbilled": (shaped([], out=0), False),
             "text": ([amsg("Done."), PI_SETTLED], False)}
    for name, (events, empty) in cases.items():
        (tmp_path / name).mkdir()
        r, _seen, _log = pi_turn(tmp_path / name, events)
        assert r.stop_reason == "end_turn" and r.empty is empty, name


def test_pi_cancel_aborts_the_running_turn(tmp_path):
    """A turn pi itself reports aborted is `cancelled` too, its text and usage kept."""
    rig = PiRig(tmp_path, turns=[[
        {"type": "message_update", "assistantMessageEvent": {"type": "text_delta", "contentIndex": 0, "delta": "one "}},
        "WAIT_ABORT", amsg("one ", stop="aborted"), {"type": "agent_settled", "aborted": True}]])

    async def run():
        s = await rig.driver.open(rig.spec())
        streaming = asyncio.Event()
        turn = asyncio.ensure_future(s.prompt("count", lambda e: streaming.set() if e.kind == "text" else None))
        await asyncio.wait_for(streaming.wait(), 10)
        await s.cancel()
        r = await asyncio.wait_for(turn, 10)
        await s.cancel()                                  # no open turn: a no-op
        await s.close()
        return r
    r = asyncio.run(run())
    assert r.stop_reason == "cancelled"
    assert [c["cmd"]["type"] for c in pi_log(rig.log) if "cmd" in c].count("abort") == 1
    r, _seen, _log = pi_turn(tmp_path / "aborted", [amsg("par", stop="aborted"), {"type": "agent_settled", "aborted": True}])
    assert r.stop_reason == "cancelled" and r.text == "par" and r.usage.output_tokens == 20


def test_pi_partial_turn_is_the_open_turn_as_far_as_its_model_calls_ended(tmp_path):
    """What a caller whose wait on the prompt was cancelled records: a copy, None before and after a prompt."""
    rig = PiRig(tmp_path, turns=[[
        amsg("Looking. ", stop="toolUse", usage=(100, 20, 50, 10), reasoning=5, cost=0.01),
        {"type": "tool_execution_start", "toolCallId": "c1", "toolName": "mcp__magi__exec", "args": {"command": "id"}},
        "WAIT_ABORT", amsg("", stop="aborted", usage=(30, 7, 200, 0), cost=0.02), {"type": "agent_settled", "aborted": True}]])

    async def run():
        s = await rig.driver.open(rig.spec())
        before = s.partial_turn()
        calling = asyncio.Event()
        turn = asyncio.ensure_future(s.prompt("go", lambda e: calling.set() if e.kind == "tool_call" else None))
        await asyncio.wait_for(calling.wait(), 10)
        mid = s.partial_turn()
        await s.cancel()
        r = await asyncio.wait_for(turn, 10)
        after = s.partial_turn()
        await s.close()
        return before, mid, r, after
    before, mid, r, after = asyncio.run(run())
    assert before is None and after is None
    assert mid is not None and (mid.stop_reason, mid.text, mid.tool_calls) == ("cancelled", "Looking. ", ["mcp__magi__exec"])
    u = mid.usage
    assert (u.input_tokens, u.output_tokens, u.thought_tokens, u.cache_read_tokens, u.cache_write_tokens) == (160, 15, 5, 50, 10)
    assert u.cost_usd == 0.01 and u.cost_source == "reported" and mid.served_model == "mistral/zai-glm-5-3"
    assert (u.context_used, u.context_size) == (180, 200000)                 # the last ended call's gauge
    assert r.stop_reason == "cancelled" and r.usage.input_tokens == 160 + 230 and r.usage.context_used == 4321
    assert [c.usage.input_tokens for c in mid.model_calls] == [160]           # only the call that ended
    assert [c.usage.input_tokens for c in r.model_calls] == [160, 230]


@pytest.mark.parametrize(("usage", "late"), [(None, True), ((0, 0, 0, 0), False)], ids=["no-usage", "zero"])
def test_a_model_call_without_usage_leaves_the_context_late_and_one_reporting_zero_tokens_clears_it(tmp_path, usage,
                                                                                                     late):
    """No usage object is no gauge, so the mark stays; a usage of zero tokens is a gauge of 0, under the share."""
    second = amsg("Done.", usage=usage or (0, 0, 0, 0))
    if usage is None:
        del second["message"]["usage"]
    rig = PiRig(tmp_path, turns=[[amsg("Looking.", stop="toolUse", usage=(100_000, 0, 0, 0)), second, PI_SETTLED]])
    ctx = worker_ctx(tmp_path, "handler")
    drive_session(ctx, rig.open, retire=Line(150_000, None, mark=0.5), max_turns=1)
    assert ctx.context_late is late


def test_the_first_model_call_measures_the_fixed_prompt_from_the_harnesses_characters(tmp_path):
    """In tokens: the call's gauge times the fixed prompt's share of the characters the harness placed."""
    policy = {"retire": 0.4, "tokens": None, "ceiling": 0.9, "reserve": 12_000, "mark": 0.5, "fixed_chars": 1000,
              "fixed": 0, "measure": True, "wrapup": "[magi: wrap-up turn]\n"}
    first = amsg("Looking.", stop="toolUse", usage=(100, 20, 50, 10))
    rig = PiRig(tmp_path, turns=[[first, PI_SETTLED]])
    seen: list = []

    async def run():
        s = await rig.driver.open(replace(rig.spec(), env={CONTEXT_ENV: json.dumps(policy)}))
        try:
            return await s.prompt("x" * 1000, seen.append)
        finally:
            await s.close()
    r = asyncio.run(run())
    usages = [e for e in seen if e.kind == "usage"]
    assert r.stop_reason == "end_turn" and r.error is None
    assert usages and usages[0].data["used"] == 180 and usages[0].data["size"] == 200000
    assert usages[0].data["fixed"] == 90       # 180 gauge * 1000 / (1000 + 1000)


def test_a_first_model_call_without_usage_leaves_the_fixed_prompt_to_the_first_gauged_call(tmp_path):
    policy = {"retire": 0.4, "tokens": None, "ceiling": 0.9, "reserve": 12_000, "mark": 0.5, "fixed_chars": 1000,
              "fixed": 0, "measure": True, "wrapup": "[magi: wrap-up turn]\n"}
    first = amsg("Looking.", stop="toolUse", usage=(100, 20, 50, 10))
    del first["message"]["usage"]
    second = amsg("Done.", usage=(100, 20, 50, 10))
    rig = PiRig(tmp_path, turns=[[first, second, PI_SETTLED]])
    seen: list = []

    async def run():
        s = await rig.driver.open(replace(rig.spec(), env={CONTEXT_ENV: json.dumps(policy)}))
        try:
            return await s.prompt("x" * 1000, seen.append)
        finally:
            await s.close()
    r = asyncio.run(run())
    usages = [e for e in seen if e.kind == "usage"]
    assert r.stop_reason == "end_turn" and len(usages) >= 2
    assert "fixed" not in usages[0].data and usages[1].data.get("fixed") == 90


def test_a_binding_whose_window_leaves_no_line_above_the_fixed_prompt_and_the_reserve_is_refused_named(tmp_path):
    policy = {"retire": 0.4, "tokens": None, "ceiling": 0.9, "reserve": 12_000, "mark": 0.5,
              "fixed_chars": 10_000_000, "fixed": 0, "measure": True, "wrapup": "[magi: wrap-up turn]\n"}
    rig = PiRig(tmp_path, turns=[[amsg("Looking.", stop="toolUse", usage=(190_000, 0, 0, 0)), PI_SETTLED]])
    seen: list = []

    async def run():
        s = await rig.driver.open(replace(rig.spec(), env={CONTEXT_ENV: json.dumps(policy)}))
        try:
            return await s.prompt("x" * 1000, seen.append)
        finally:
            await s.close()
    r = asyncio.run(run())
    assert r.stop_reason == "error" and r.error and "glm" in r.error and "fixed prompt" in r.error


def test_pi_rate_limit_error_is_rate_limited(tmp_path):
    msg = '429 {"type":"error","error":{"type":"rate_limit_error","message":"Number of requests exceeded"}}'
    r, seen, _log = pi_turn(tmp_path, [amsg("", stop="error", error=msg, usage=(0, 0, 0, 0), cost=0), PI_SETTLED])
    assert r.stop_reason == "rate_limited" and r.error == msg and r.usage.cost_usd is None
    r, seen, _log = pi_turn(tmp_path, [amsg("", stop="error", error="socket hang up", usage=(0, 0, 0, 0)), PI_SETTLED])
    assert r.stop_reason == "error" and [e.text for e in seen if e.kind == "error"] == ["socket hang up"]


@pytest.mark.parametrize("outage", ["connect ECONNREFUSED 10.9.9.9:443", "503 Service Unavailable: connection refused"])
def test_a_model_call_that_fails_on_the_providers_outage_ends_the_turn_as_an_error_never_a_refusal(tmp_path, outage):
    """The word `refused` in a refused connection never makes it a safety block."""
    r, seen, _log = pi_turn(tmp_path, [amsg("", stop="error", error=outage, usage=(0, 0, 0, 0)), PI_SETTLED])
    assert r.stop_reason == "error" and r.error == outage
    assert [e.text for e in seen if e.kind == "error"] == [outage]


def test_pi_turn_served_by_another_model_is_a_refusal(tmp_path):
    r, seen, _log = pi_turn(tmp_path, [amsg("hi", model="mistral-small-2603"), PI_SETTLED])
    assert r.stop_reason == "refusal" and r.served_model == "mistral/mistral-small-2603"
    assert r.error and "mistral/mistral-small-2603" in r.error and "mistral/zai-glm-5-3" in r.error     # the served model, the binding's
    assert any(e.kind == "status" and "mistral-small-2603" in e.text for e in seen)
    r, _seen, _log = pi_turn(tmp_path, [amsg("hi", model="zai-glm-5-3-20261001"), PI_SETTLED])
    assert r.stop_reason == "end_turn"                                       # a dated id is the same model


def test_pi_process_exit_mid_turn_loses_the_session(tmp_path):
    """A turn lost after two ended model calls keeps their summed usage and the last call's context gauge."""
    events = [amsg("Look. ", stop="toolUse", usage=(100, 20, 50, 10), cost=0.01),
              amsg("Again. ", stop="toolUse", usage=(30, 7, 200, 0), cost=0.02),
              {"type": "message_update", "assistantMessageEvent": {"type": "text_delta", "contentIndex": 0, "delta": "wor"}},
              "EXIT"]
    r, seen, _log = pi_turn(tmp_path, events)
    assert r.stop_reason == "error" and r.lost and r.text == "Look. Again. wor"
    u = r.usage
    assert (u.input_tokens, u.output_tokens, u.context_used, u.context_size) == (390, 27, 237, 200000)
    assert round(u.cost_usd or 0, 6) == 0.03 and u.cost_source == "reported" and len(r.model_calls) == 2
    assert "exit 3" in (r.error or "")
    assert r.stderr_tail[-1] == "FATAL: provider socket hung up"
    assert "FATAL: provider socket hung up" in [e.text for e in seen if e.kind == "error"][-1]


# pi's refusal of a prompt while a run is active (AgentSession.prompt without a streamingBehavior)
_BUSY = "Agent is already processing. Specify streamingBehavior ('steer' or 'followUp') to queue the message."


@pytest.mark.parametrize("settles", ["after_the_refusal", "before_the_response"])
def test_a_prompt_pi_refuses_while_an_earlier_run_is_active_is_sent_again_and_delivered_once(tmp_path, monkeypatch,
                                                                                              settles):
    """The prompt waits for the earlier run's `agent_settled`; none of that run's events are the turn's."""
    monkeypatch.setattr("magi.runtime.pi.BUSY_RETRY", 0.05)
    earlier = [amsg("stale ", usage=(9, 9, 0, 0)), PI_SETTLED]
    turns = ([{"refuse": _BUSY, "then": earlier}, [amsg("Done."), PI_SETTLED]] if settles == "after_the_refusal"
             else [{"refuse": _BUSY, "then": []}, [*earlier, "RESPOND", amsg("Done."), PI_SETTLED]])
    rig = PiRig(tmp_path, turns=turns)
    seen: list = []

    async def run():
        s = await rig.driver.open(rig.spec())
        try:
            return await s.prompt("go", seen.append)
        finally:
            await s.close()
    r = asyncio.run(run())
    assert r.stop_reason == "end_turn" and r.error is None and r.text == "Done."
    assert r.usage.input_tokens == 160 and len(r.model_calls) == 1
    assert [e.kind for e in seen].count("sent") == 1 and not [e for e in seen if e.kind == "error"]
    assert [c["cmd"]["message"] for c in pi_log(rig.log) if c.get("cmd", {}).get("type") == "prompt"] == ["go", "go"]


def test_a_prompt_waiting_on_an_earlier_run_that_is_cancelled_is_never_sent_again(tmp_path, monkeypatch):
    monkeypatch.setattr("magi.runtime.pi.BUSY_RETRY", 30.0)
    rig = PiRig(tmp_path, turns=[{"refuse": _BUSY, "then": ["WAIT_ABORT", {"type": "agent_settled", "aborted": True}]}])
    seen: list = []

    async def run():
        waiting = asyncio.Event()

        def on_event(e):
            seen.append(e)
            if e.kind == "status":
                waiting.set()
        s = await rig.driver.open(rig.spec())
        try:
            turn = asyncio.ensure_future(s.prompt("go", on_event))
            await asyncio.wait_for(waiting.wait(), 10)
            await s.cancel()
            return await asyncio.wait_for(turn, 10)
        finally:
            await s.close()
    r = asyncio.run(run())
    cmds = [c["cmd"]["type"] for c in pi_log(rig.log) if "cmd" in c]
    assert r.stop_reason == "cancelled" and "sent" not in [e.kind for e in seen]
    assert cmds.count("prompt") == 1 and cmds.count("abort") == 1


def test_the_agents_stderr_tail_reads_without_the_secrets_it_printed():
    secret = "Hunter" + "2xyzQ9"

    async def drain() -> list[str]:
        stream = asyncio.StreamReader()
        stream.feed_data(f"connecting with password: {secret} to the provider\nFATAL: socket hung up\n".encode())
        stream.feed_eof()
        ring = StderrRing()
        await ring.drain(stream)
        return ring.tail()

    first, last = asyncio.run(drain())
    assert first.startswith("connecting with password: ") and first.endswith(" to the provider") and secret not in first
    assert last == "FATAL: socket hung up"


# ---------------------------------------------------------------- the session file read back through the runner


def test_a_pi_session_reads_its_own_session_file_back_through_the_runner(tmp_path):
    """Byte for byte (large, not UTF-8): the newest file of this session, or None when pi wrote none."""
    other = "5f0c7a52-1d1e-4c39-9a51-6f7b3c2d9e10"
    rig = PiRig(tmp_path)
    sessions = Path(rig.cwd) / "sessions"
    record = b'{"type": "session"}\n' + bytes(range(256)) + b"\xff\xfe\x00\r\n" * 1000 + b"y" * (4 << 20)

    async def run():
        s = await rig.driver.open(rig.spec())
        await s.close()
        sessions.mkdir()
        (sessions / f"2026-10-01T10-00-00-000Z_{other}.jsonl").write_bytes(b'{"other": 1}\n')
        none = await s.transcript()
        (sessions / f"2026-10-01T10-00-00-000Z_{s.session_id}.jsonl").write_bytes(b'{"older": 1}\n')
        (sessions / f"2026-10-02T10-00-00-000Z_{s.session_id}.jsonl").write_bytes(record)
        return none, await s.transcript()
    assert asyncio.run(run()) == (None, record)


def test_a_pi_session_file_that_cannot_be_read_is_runner_unavailable(tmp_path, monkeypatch):
    """An id that is not pi's is a plain DriverError and reaches no runner."""
    import os
    import re

    from magi.runtime import pi as P
    from magi.runtime.base import DriverError, RunnerUnavailable
    rig = PiRig(tmp_path)

    async def opened():
        s = await rig.driver.open(rig.spec())
        await s.close()
        return s
    s = asyncio.run(opened())
    unreadable = Path(rig.cwd) / "sessions" / f"2026-10-02T10-00-00-000Z_{s.session_id}.jsonl"
    unreadable.parent.mkdir()
    unreadable.write_bytes(b"{}\n")
    unreadable.chmod(0)
    if os.geteuid() != 0:                                  # root reads it anyway
        with pytest.raises(RunnerUnavailable, match=rf"could not read session {s.session_id} in magi-runner-pi: exit 1: cat: "):
            asyncio.run(s.transcript())
    unreadable.chmod(0o600)
    monkeypatch.setattr(P, "TRANSCRIPT_TIMEOUT", 0.5)

    async def stalled():
        rig.hang()
        try:
            return await s.transcript()
        finally:
            rig.release()
    with pytest.raises(RunnerUnavailable, match=rf"could not read session {s.session_id} in magi-runner-pi: ."):
        asyncio.run(stalled())
    rig.down()
    with pytest.raises(RunnerUnavailable, match=rf"could not read session {s.session_id} in magi-runner-pi: ."):
        asyncio.run(s.transcript())
    with pytest.raises(DriverError, match=re.escape("not a pi session id: 'not-a-uuid'")) as ei:
        asyncio.run(P.PiSession(rig.driver, rig.spec(resume="not-a-uuid")).transcript())
    assert not isinstance(ei.value, RunnerUnavailable)


# ---------------------------------------------------------------- a pi runner as the Runtime builds it


def _pi_runtime(tmp_path, container, **runner):
    """A Runtime over the frozen config with a minimal pi runner; `runner` sets or overrides its keys."""
    cfg = frozen_cfg()
    cfg["runtime"]["runners"]["pi"] = {
        "container": "magi-runner-pi", "driver": "pi", "cli_version": "1.1.0", "extension_version": "3.4.2",
        "command": ["pi", "--mode", "rpc", "-ne", "-e", "/opt/pi-ext/auth.ts", "-ns", "-np", "-nc", "--no-themes"], **runner}
    path = tmp_path / "harness.yaml"
    dump_yaml(path, cfg)
    return Runtime(path, client=cast(Any, Client(lambda name: container)))


def test_driver_for_a_pi_runner_prepares_the_worker_in_one_exec_and_returns_a_pi_driver(tmp_path):
    box = MemoryRunner()
    rt = _pi_runtime(tmp_path, box, setup="true")
    driver, _runner = rt.driver_for(rt.binding("glm"), "w1")
    assert isinstance(driver, PiDriver)
    assert len(box.execs) == 1                                # the sessions directory and the setup: one round trip


def test_a_workers_directory_is_the_one_the_runtime_makes_pi_reads_and_prune_lists(tmp_path):
    from magi.runtime.pi import PiSession
    from magi.runtime.prune import PiStore
    sid, root = "11111111-2222-3333-4444-555555555555", tmp_path / "work"
    root.mkdir()
    tuned("runtime.plumbing.WORK_ROOT", str(root))
    tuned("runtime.prune.core.WORK_ROOT", str(root))
    rt = _pi_runtime(tmp_path, FakeDocker().runner(), setup=f"test -d {root}/{{worker}}/sessions && touch {root}/{{worker}}/setup-ran")
    driver, runner = rt.driver_for(rt.binding("glm"), "w1")
    assert (root / "w1" / "setup-ran").exists()
    spec = rt.make_spec(rt.binding("glm"), runner, worker_id="w1", role="handler", system_prompt="x", mcp_url=None,
                        resume_session_id=sid)
    assert spec.cwd == str(root / "w1")
    record = root / "w1" / "sessions" / f"2026-10-11T07-59-38-945Z_{sid}.jsonl"
    record.write_bytes(b'{"type": "session"}\n')
    assert asyncio.run(PiSession(cast(PiDriver, driver), spec).transcript()) == b'{"type": "session"}\n'
    store = PiStore("pi", runner, rt.client)
    assert [e.path for e in store.list_work()] == [spec.cwd]
    assert [(e.session_id, e.path) for e in store.list_sessions()] == [(sid, str(record))]


def test_a_worker_directory_that_cannot_be_made_refuses_the_session_before_the_setup_runs(tmp_path):
    from magi.runtime.base import RunnerUnavailable
    (tmp_path / "work").write_text("a file where the work root belongs")
    tuned("runtime.plumbing.WORK_ROOT", str(tmp_path / "work"))
    rt = _pi_runtime(tmp_path, FakeDocker().runner(), setup=f"touch {tmp_path}/setup-ran")
    with pytest.raises(RunnerUnavailable, match=r"exited 1: tool isolation not applied.*mkdir: "):
        rt.driver_for(rt.binding("glm"), "w1")
    assert not (tmp_path / "setup-ran").exists()


def test_check_runners_reports_a_key_or_what_pi_holds_for_each_provider_its_bindings_name(tmp_path):
    """No key's value leaves the container, and pi's reason reaches the line only as a short lower-case identifier."""
    def checked(env: dict[str, str], logins: dict[str, tuple[int, bytes]]) -> tuple[dict, list[str], bytes]:
        asked: list[str] = []
        said: list[bytes] = []

        def answer(cmd, user):
            if cmd[:2] == ["sh", "-c"]:                       # the key test runs for real, in this environment
                r = subprocess.run(cmd, env={"PATH": os.environ["PATH"], **env}, capture_output=True, check=False)
                said.append(r.stdout + r.stderr)
                return r.returncode, r.stdout + r.stderr
            if cmd[:3] == ["pi", "auth", "check"]:
                assert cmd[3] == "--provider" and cmd[5:] == ["--json"]
                asked.append(cmd[4])
                return logins[cmd[4]]
            return 0, b"{}"
        got = _pi_runtime(tmp_path, MemoryRunner(answer)).check_runners()["pi"]
        assert (got["container"], got["status"]) == ("magi-runner-pi", "running")
        items = [item.split(" ", 1) for item in got["auth"].split("; ")]
        assert len({p for p, _ in items}) == len(items)
        return dict(items), sorted(asked), b"".join(said)

    auth, asked, said = checked({"MISTRAL_API_KEY": "sk-mistral-secret", "OPENAI_API_KEY": ""}, {
        "anthropic": (0, b'{"status":"ready","provider":"anthropic","authType":"oauth"}'),
        "opencode-go": (1, b'{"status":"not_ready","provider":"opencode-go","reason":"credentials_not_configured"}'),
        "openai": (2, b"Error: bad auth.json")})
    assert auth == {"anthropic": "login", "mistral": "key", "opencode-go": "none", "openai": "invalid"}
    assert asked == ["anthropic", "openai", "opencode-go"] and b"sk-mistral-secret" not in said
    auth, asked, _said = checked({"ANTHROPIC_API_KEY": "a", "OPENCODE_API_KEY": "o", "OPENAI_API_KEY": "k"}, {
        "mistral": (1, b'{"status":"not_ready","provider":"mistral","reason":"credential_not_available"}')})
    assert auth == {"anthropic": "key", "mistral": "not_ready (credential_not_available)", "opencode-go": "key",
                    "openai": "key"}
    assert asked == ["mistral"]
    auth, _asked, _said = checked({"MISTRAL_API_KEY": "m"}, {
        "anthropic": (1, b'{"status":"not_ready","provider":"anthropic","reason":"sk-ant-api03-Zx9_secret"}'),
        "opencode-go": (2, b'{"status":"invalid","provider":"opencode-go","reason":"https://auth.example/t?k=abc"}'),
        "openai": (1, b'{"status":"not_ready","provider":"openai","reason":"stored key sk-abc did not resolve"}')})
    assert auth == {"anthropic": "not_ready", "mistral": "key", "opencode-go": "invalid", "openai": "not_ready"}
