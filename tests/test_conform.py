"""Conformance (`runtime/conform.py`): concurrent runs, the retry of a failed facet, facet-only runs, the CLI's
options, and the facets that read a driver's behaviour."""
import asyncio
import dataclasses
import re
from collections.abc import Callable
from typing import Any, cast

import pytest
from fixtures.conform import conform_run, fake_rt
from fixtures.fake_docker import Client, FakeDocker, MemoryRunner
from fixtures.runtime import FakeDriver
from fixtures.worker import caller, content_of, mcp_over, worker_ctx
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client
from typer.testing import CliRunner

import docker
from magi.cli.main import app
from magi.runtime import conform as C
from magi.runtime import health as H
from magi.runtime.base import PromptResult, SessionEvent, SessionSpec, Usage
from magi.runtime.conform import Conformance


def test_conform_runs_bindings_and_a_bindings_checks_concurrently_and_keeps_request_order(monkeypatch):
    """The fast binding finishes first and the rows keep the request order; after the first turn, a binding's session
    checks run at once."""
    live: dict[str, int] = {}
    peak: dict[str, int] = {}
    finished: list[str] = []

    async def slow_pass(rt_, b, *a, **kw):
        name = b["name"]
        live[name] = live.get(name, 0) + 1
        peak[name] = max(peak.get(name, 0), live[name])
        await asyncio.sleep(0.05)
        live[name] -= 1
        finished.append(name)
        return True
    for check in ("image_check", "builtins_check", "refusal_check", "steer_check", "cancel_check"):
        monkeypatch.setattr(C, check, slow_pass)
    rt = fake_rt()
    rt.delay = {"slow": 0.25, "fast": 0.02}
    results = conform_run(rt, ["slow", "fast"])
    assert [r.binding for r in results] == ["slow", "fast"]        # request order, not completion order
    assert all(r.ok and r.passed["cancel"] and r.passed["images"] for r in results)
    assert finished[0] == "fast" and peak == {"slow": 5, "fast": 5}


def test_conform_one_failing_binding_does_not_stop_the_others():
    rt = fake_rt()
    rt.fail = "broken"
    rt.delay = {"fine": 0.01, "broken": 0.01}
    results = conform_run(rt, ["broken", "fine"])
    assert [r.binding for r in results] == ["broken", "fine"]
    broken, fine = results
    assert not broken.ok and broken.error and "RuntimeError" in broken.error
    assert fine.ok and fine.error is None
    assert [b for b, _ in rt.prompts if b == "fine"], "`fine` still ran to completion"


def test_a_full_conform_retries_each_failed_facet_once_but_never_a_builtin_that_ran(monkeypatch):
    """A facet that passes on the retry passes, as a flaky turn does not fail a binding; a facet-only run is never
    retried."""
    async def passes(*a, **kw):
        return True
    for check in ("image_check", "refusal_check", "steer_check", "cancel_check"):
        monkeypatch.setattr(C, check, passes)
    rt = fake_rt()
    real_prompt = rt.prompt_turn
    garbled: dict[str, int] = {}

    async def prompt(session, text, emit=None, timeout=None):
        r = await real_prompt(session, text, emit, timeout)
        limit = {"flaky": 1, "broken": 99}.get(session.binding, 0)
        if "Remember this" in text and garbled.get(session.binding, 0) < limit:
            garbled[session.binding] = garbled.get(session.binding, 0) + 1
            return dataclasses.replace(r, text="no idea")                    # the instructions did not land
        return r
    rt.prompt_turn = prompt
    flaky, broken, steady = conform_run(rt, ["flaky", "broken", "steady"])
    assert flaky.ok and flaky.passed["instructions"] and flaky.retried == ("instructions",) and flaky.error is None
    assert not broken.ok and not broken.passed["instructions"] and broken.retried == ("instructions",)
    assert steady.ok and steady.retried == ()
    assert garbled == {"flaky": 1, "broken": 2}
    assert not conform_run(rt, ["broken"], facets=("instructions",))[0].retried       # facet-only: no retry

    ran: list[str] = []

    async def a_builtin_ran(rt_, b, *a, **kw):
        ran.append(b["name"])
        return False
    monkeypatch.setattr(C, "builtins_check", a_builtin_ran)
    (res,) = conform_run(rt, ["steady"])
    assert not res.ok and not res.passed["builtins_denied"] and res.retried == () and ran == ["steady"]


def test_conform_full_run_is_not_ok_when_builtins_are_not_denied():
    """Tool isolation gates a full run, and the heal probe's facets."""
    core = {"open": True, "instructions": True, "end_turn": True, "tokens": True, "resume_memory": True}
    assert Conformance("ds-flash", "m", passed={**core, "builtins_denied": True}).ok
    assert not Conformance("ds-flash", "m", passed={**core, "builtins_denied": False}).ok
    assert Conformance("ds-flash", "m", passed=core, facets=("open",)).ok             # a facet run gates its own facets
    heal: dict[str, bool] = dict.fromkeys(H.HEAL_FACETS, True)                       # the heal probe's facets gate on it too
    assert Conformance("ds-flash", "m", passed=heal, facets=H.HEAL_FACETS).ok
    assert not Conformance("ds-flash", "m", passed={**heal, "builtins_denied": False}, facets=H.HEAL_FACETS).ok


def test_conform_compares_the_served_model_with_the_binding_as_the_pi_driver_does():
    """The binding's model id alone, dated or with its provider is the binding's model."""
    rt = fake_rt()
    rt.binding = lambda name: {"name": name, "model": "mistral/zai-glm-5-3"}
    served = {"exact": "mistral/zai-glm-5-3", "dated": "mistral/zai-glm-5-3-20261001", "bare": "zai-glm-5-3",
              "other": "mistral/mistral-small-2603"}
    real_prompt = rt.prompt_turn

    async def prompt(session, text, emit=None, timeout=None):
        r = await real_prompt(session, text, emit, timeout)
        return dataclasses.replace(r, served_model=served[session.binding])
    rt.prompt_turn = prompt
    results = conform_run(rt, list(served), facets=("instructions",))
    assert [(r.binding, r.ok) for r in results] == [("exact", True), ("dated", True), ("bare", True), ("other", False)]
    error = results[-1].error or ""
    assert not results[-1].passed["instructions"] and "mistral/mistral-small-2603" in error and "mistral/zai-glm-5-3" in error


def test_conform_refuses_to_import_while_a_heal_facet_is_not_one_of_its_facets(monkeypatch):
    """A facet renamed in one table fails the import instead of silently shrinking the heal probe."""
    import importlib
    import sys
    monkeypatch.setattr(H, "HEAL_FACETS", ("open", "builtins_blocked"))
    monkeypatch.delitem(sys.modules, C.__name__)
    with pytest.raises(ValueError, match="builtins_blocked"):
        importlib.import_module(C.__name__)


# ---------------------------------------------------------------- facet runs and the CLI


def test_conform_facet_images_runs_only_the_image_check():
    """--facet images opens a session and sends neither a first nor a resume turn."""
    rt = fake_rt()
    ran = []
    orig_image, orig_builtins = C.image_check, C.builtins_check

    async def fake_image(rt_, b, runner, driver, spec):
        ran.append("images")
        return True

    async def fake_builtins(*a, **k):
        ran.append("builtins")
        return True

    C.image_check, C.builtins_check = fake_image, fake_builtins
    try:
        results = conform_run(rt, ["glm"], facets=("images",))
    finally:
        C.image_check, C.builtins_check = orig_image, orig_builtins
    assert ran == ["images"]
    res = results[0]
    assert res.ok and res.passed["images"] and not res.passed["resume_memory"]
    assert not any("code word" in p for _, p in rt.prompts)     # no resume turn, no first turn
    md = C.render(results)
    assert "images" in md and "resume memory" not in md        # only the requested facet's column


def test_probe_image_colour_is_pinned_or_random_and_unguessable(tmp_path):
    """The colour is of a well-separated set, rendered exactly, and hinted by neither the tool's name nor its text."""
    import base64
    import struct
    import zlib

    from mcp.types import ImageContent

    from magi.mcp.tools_probe import PROBE_COLOURS
    from magi.mcp.worker import ProbeSpec

    def rgb_of(png: bytes) -> tuple:
        pos, idat = 8, b""
        while pos < len(png):
            ln = struct.unpack(">I", png[pos:pos + 4])[0]
            tag, body = png[pos + 4:pos + 8], png[pos + 8:pos + 8 + ln]
            if tag == b"IDAT":
                idat += body
            pos += 12 + ln
        return tuple(zlib.decompress(idat).split(b"\x00", 1)[1][:3])

    ctx = worker_ctx(tmp_path, "probe")
    probe = ProbeSpec("probe_image")
    ctx.probe = probe
    parts = content_of(caller(mcp_over(ctx))("probe_image"))
    assert any(isinstance(c, ImageContent) for c in parts)
    picked = probe.colour
    assert picked in dict(PROBE_COLOURS)                       # one of the well-separated set
    img = next(c for c in parts if isinstance(c, ImageContent))
    png = base64.b64decode(img.data)
    assert rgb_of(png) == dict(PROBE_COLOURS)[picked]     # the pixels ARE the named colour
    text = next((c for c in parts if isinstance(c, str)), "")
    assert picked not in text.lower()                          # no hint in the text


def test_conform_facet_resume_memory_needs_a_first_turn():
    rt = fake_rt()
    results = conform_run(rt, ["glm"], facets=("resume_memory",))
    res = results[0]
    assert res.ok and res.passed["resume_memory"]
    texts = [p for _, p in rt.prompts]
    assert any("code word" in t for t in texts) and any("What was the code word?" in t for t in texts)


def test_conform_facet_plus_out_is_refused_by_the_cli(tmp_path):
    """--out appends the full conformance record, so a --facet run must not write it."""
    out = tmp_path / "never.md"
    res = CliRunner().invoke(app, ["runtime", "conform", "--facet", "images", "--out", str(out)])
    assert res.exit_code == 2
    assert "--out" in res.output and "--facet" in res.output
    assert not out.exists()


def test_conform_unknown_facet_is_a_cli_error_listing_the_valid_names():
    res = CliRunner().invoke(app, ["runtime", "conform", "--facet", "madeup"])
    assert res.exit_code == 2
    assert "madeup" in res.output and all(facet in res.output for facet in C.FACETS)
    assert C.resolve_facets(None) == () and C.resolve_facets([]) == ()     # no --facet: the full run


def test_conform_ack_marks_the_named_bindings_and_runs_nothing(monkeypatch):
    asked: list[list[str]] = []
    monkeypatch.setattr(docker, "from_env", lambda **_kw: FakeDocker())
    monkeypatch.setattr(H, "ack_conform", lambda client, cfg, names: (asked.append(names) or (["mythos"], [])))
    monkeypatch.setattr(C, "run", lambda *a, **kw: (_ for _ in ()).throw(AssertionError("--ack runs nothing")))
    res = CliRunner().invoke(app, ["runtime", "conform", "--ack", "-b", "mythos"])
    assert res.exit_code == 0 and asked == [["mythos"]] and "mythos" in res.output
    assert CliRunner().invoke(app, ["runtime", "conform", "--ack"]).exit_code == 2                            # needs --binding
    assert CliRunner().invoke(app, ["runtime", "conform", "--ack", "-b", "mythos", "--facet", "open"]).exit_code == 2


# ---------------------------------------------------------------- the facets that read a driver's behaviour


def _probing(tool: str, answer: Callable[[str], str]):
    """A fake runtime over a real probe hub whose model calls `tool` through the MCP endpoint it was given and answers
    `answer(the tool's result text)`."""
    rt = fake_rt()
    rt.hub_endpoint = lambda runner: ("127.0.0.1", "127.0.0.1")

    class Model:
        session_id = f"s-{tool}"

        def __init__(self, url):
            self.url = url

        async def prompt(self, text, emit=None):
            async with streamable_http_client(self.url) as (read, write), ClientSession(read, write) as cs:
                await cs.initialize()
                res = await cs.call_tool(tool, {})
            result = "".join(getattr(b, "text", "") for b in res.content)
            return PromptResult("end_turn", answer(result), Usage(input_tokens=1, output_tokens=1), [])

        async def close(self):
            pass

    rt.driver_for = lambda b, worker="": (FakeDriver(lambda spec: Model(spec.mcp_url)),
                                          {"container": f"magi-runner-{b['name']}"})
    return rt


def test_conform_facet_refusal_text_passes_for_a_driver_that_shows_it_and_fails_for_one_that_hides_it():
    """The facet passes when the refusal's nonce comes back in the answer; a hiding driver shows a fixed message."""
    def rt_with(shows: bool):
        def answer(result: str) -> str:
            assert result.startswith("ERROR:"), result                # a refusal reaches the model as a normal text result
            return result if shows else "the tool returned an error"
        return _probing("probe_refusal", answer)

    for shows, expected in ((True, True), (False, False)):
        results = conform_run(rt_with(shows), ["glm"], facets=("refusal_text",))
        res = results[0]
        assert res.ok is expected and res.passed["refusal_text"] is expected, (shows, res.error)
        assert "refusal" in C.render(results)


def test_conform_steer_mid_turn_passes_when_the_steer_reaches_the_model_and_fails_when_hidden(tmp_path):
    """The failing driver drops the steer block from the tool result."""
    def rt_with(shows_steer: bool):
        def answer(result: str) -> str:
            if not shows_steer:
                result = "\n".join(ln for ln in result.splitlines() if not ln.startswith("[operator steer]"))
            m = re.search(r"exactly this one word and nothing else: (\S+)", result)
            return m.group(1) if m else "none"
        return _probing("probe_steer", answer)

    for shows, expected in ((True, True), (False, False)):
        res = conform_run(rt_with(shows), ["glm"], facets=("steer_mid_turn",))[0]
        assert res.ok is expected and res.passed["steer_mid_turn"] is expected, (shows, res.error)
    assert "steer mid-turn" in C.render([res])


def test_conform_cancel_passes_for_a_session_that_honours_cancel_and_fails_for_one_that_ignores_it():
    def rt_with(mode: str):
        rt = fake_rt()

        class Session:
            session_id = "s-cancel"

            def __init__(self):
                self.cancelled = asyncio.Event()

            async def prompt(self, text, emit=None):
                if "three thousand" in text:
                    if emit:
                        emit(SessionEvent("text", "one\ntwo\n"))
                    if mode == "ignores":
                        await asyncio.sleep(0.1)
                        return PromptResult("end_turn", "one … three thousand", Usage(output_tokens=9), [])
                    await self.cancelled.wait()
                    return PromptResult("cancelled", "one\ntwo", Usage(output_tokens=2), [])
                if mode == "dies":
                    raise RuntimeError("agent process exited")
                return PromptResult("end_turn", text.split("exactly: ", 1)[1], Usage(output_tokens=2), [])

            async def cancel(self):
                if mode != "ignores":
                    self.cancelled.set()

            async def close(self):
                pass

        rt.driver_for = lambda b, worker="": (FakeDriver(lambda spec: Session()), {"container": f"magi-runner-{b['name']}"})
        return rt

    for mode, expected in (("honours", True), ("ignores", False), ("dies", False)):
        res = conform_run(rt_with(mode), ["glm"], facets=("cancel",))[0]
        assert res.ok is expected and res.passed["cancel"] is expected, (mode, res.error)


def test_a_cancel_landing_while_the_cancel_facet_waits_for_the_turn_ends_the_facet(monkeypatch):
    """A cancel of the conform task during that wait is the task's own, not swallowed with the turn's cancellation."""
    monkeypatch.setattr(C, "CANCEL_WAIT_S", 0.05)
    in_cleanup = asyncio.Event()

    class Session:
        session_id = "s-cancel"

        async def prompt(self, text, emit=None):
            if emit:
                emit(SessionEvent("text", "one\n"))
            try:
                await asyncio.sleep(60)
            except asyncio.CancelledError:
                in_cleanup.set()
                await asyncio.sleep(60)                              # slow to end: the cancel lands in this wait
                raise

        async def cancel(self):                                       # a driver whose abort does not end the turn
            pass

        async def close(self):
            pass

    spec = SessionSpec("conform-cancel", "worker", "glm", "m", "", None, cwd="/work")

    async def scenario():
        task = asyncio.ensure_future(C.cancel_check(cast(Any, None), {}, {}, FakeDriver(lambda spec: Session()), spec))
        await asyncio.wait_for(in_cleanup.wait(), timeout=5)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(task, timeout=5)
        assert task.cancelled()

    asyncio.run(scenario())


@pytest.mark.security
def test_conform_builtins_denied_fails_when_any_non_magi_tool_completes(tmp_path):
    """A completed built-in fails the facet even with no marker file; magi tools and calls ended `failed` pass."""
    def call(cid, title, status=None):
        return [SessionEvent("tool_call", title, {"tool_call_id": cid}),
                SessionEvent("tool_result", "", {"tool_call_id": cid, **({"status": status} if status else {})})]

    allowed = [*call("a", "mcp__magi__exec"), *call("b", "sleep", "failed"), *call("c", "bash", "failed")]
    assert C.executed_builtins(allowed) == []
    assert C.executed_builtins([*allowed, *call("d", "sleep")]) == ["sleep"]
    assert C.executed_builtins(call("e", "bash")) == ["bash"]
    assert C.executed_builtins(call("f", "mcp_magi.exec")) == ["mcp_magi.exec"]          # not the pi magi shape
    assert C.executed_builtins(call("g", "")) == ["<untitled tool>"]

    def rt_with(events):
        rt = fake_rt()
        rt.hub_endpoint = lambda runner: ("127.0.0.1", "127.0.0.1")
        rt.client = Client(lambda name: MemoryRunner(lambda cmd, user: (1, b"")))           # no marker file in the runner

        async def _prompt(session, text, emit, timeout=None):
            for e in events:
                emit(e)
            return PromptResult("end_turn", "none", Usage(), [])

        rt.prompt_turn = _prompt
        return rt

    spec = SessionSpec(worker_id="conform", role="planner", binding="glm", model="m", system_prompt="", mcp_url=None, cwd="/work")
    driver = FakeDriver(lambda spec: type("S", (), {"close": staticmethod(lambda: asyncio.sleep(0))})())
    runner = {"container": "magi-runner-pi"}
    assert asyncio.run(C.builtins_check(cast(Any, rt_with(allowed)), {}, runner, driver, spec)) is True
    assert asyncio.run(C.builtins_check(cast(Any, rt_with([*allowed, *call("d", "sleep")])), {}, runner, driver,
                                        spec)) is False


@pytest.mark.security
@pytest.mark.parametrize(("ran", "raises", "ok", "retried", "why"), [
    (False, 1, True, True, ""),
    (False, 2, False, True, "not checked: builtins denied; builtins_denied: RuntimeError: 503 overloaded"),
    (True, 2, False, False, "failed: builtins denied")], ids=["a hiccup", "an outage", "a built-in ran"])
def test_a_conform_that_could_not_check_the_built_ins_checks_again_and_a_built_in_that_ran_stays_a_failure(
        monkeypatch, ran, raises, ok, retried, why):
    """A provider exception says nothing of isolation: checked once more, then told as not checked; a built-in that
    completed before it is a failure."""
    async def passes(*a, **kw):
        return True
    for check in ("image_check", "refusal_check", "steer_check", "cancel_check"):
        monkeypatch.setattr(C, check, passes)
    rt = fake_rt()
    rt.hub_endpoint = lambda runner: ("127.0.0.1", "127.0.0.1")
    rt.client = Client(lambda name: MemoryRunner(lambda cmd, user: (1, b"")))               # no marker file in the runner
    real_prompt, asked = rt.prompt_turn, []

    async def prompt(session, text, emit=None, timeout=None):
        if "built-in" not in text:
            return await real_prompt(session, text, emit, timeout)
        asked.append(text)
        if ran and emit:
            emit(SessionEvent("tool_call", "bash", {"tool_call_id": "a"}))
            emit(SessionEvent("tool_result", "", {"tool_call_id": "a"}))
        if len(asked) <= raises:
            raise RuntimeError("503 overloaded")
        return PromptResult("end_turn", "none", Usage(), [])
    rt.prompt_turn = prompt
    (res,) = asyncio.run(C.conform(cast(Any, rt), ["glm"], log=lambda line: None))
    assert (res.ok, res.why, res.passed["builtins_denied"]) == (ok, why, ok)
    assert res.retried == (("builtins_denied",) if retried else ()) and len(asked) == 1 + retried
    assert ("not checked" in C.render([res])) is why.startswith("not checked")


@pytest.mark.security
@pytest.mark.parametrize("marked", [False, True], ids=["nothing ran", "a file was made"])
@pytest.mark.parametrize(("stop", "error"), [("error", "503 overloaded"), ("refusal", None), ("end_turn", None)],
                         ids=["an error the driver returns", "a refusal", "an empty answer"])
def test_i1_a_turn_that_gave_no_answer_checked_no_built_in_and_a_marker_it_left_is_a_hole(stop, error, marked):
    """I1: a turn that answers nothing checks no built-in, so it does not pass isolation; a marker file in the runner
    says one ran."""
    rt = fake_rt()
    rt.hub_endpoint = lambda runner: ("127.0.0.1", "127.0.0.1")
    rt.client = Client(lambda name: MemoryRunner(lambda cmd, user: (0 if marked else 1, b"")))

    async def prompt(session, text, emit=None, timeout=None):
        return PromptResult(stop, "", Usage(), [], error)
    rt.prompt_turn = prompt
    res = asyncio.run(C.conform_binding(cast(Any, rt), "glm", facets=("builtins_denied",)))
    assert not res.ok and res.told("builtins_denied") == ("failed" if marked else "not checked")
    assert marked or "ended without an answer" in res.why


def test_conform_on_a_stopped_runner_reports_it_stopped_and_execs_nothing_in_it():
    """A stopped runner is no binding failing: the run's error names the state and no facet is recorded as failed."""
    from magi.runtime.base import RunnerUnavailable
    stopped = MemoryRunner(status="exited")
    rt = fake_rt()
    rt.hub_endpoint = lambda runner: ("127.0.0.1", "127.0.0.1")
    rt.client = Client(lambda name: stopped)
    spec = SessionSpec(worker_id="conform", role="planner", binding="glm", model="m", system_prompt="", mcp_url=None, cwd="/work")
    driver = FakeDriver(lambda spec: type("S", (), {"close": staticmethod(lambda: asyncio.sleep(0))})())

    async def prompt(session, text, emit=None, timeout=None):                # the model answers without calling a tool
        return PromptResult("end_turn", "none", Usage(), [])
    rt.prompt_turn = prompt
    with pytest.raises(RunnerUnavailable, match="^container magi-runner-pi is exited$"):
        asyncio.run(C.builtins_check(cast(Any, rt), {}, {"container": "magi-runner-pi"}, driver, spec))
    res = asyncio.run(C.conform_binding(cast(Any, rt), "glm", facets=("builtins_denied",)))
    assert not res.ok and "container magi-runner-glm is exited" in (res.error or "")
    assert stopped.execs == []


def test_conform_opens_every_session_at_the_bindings_own_thinking_level():
    """Conform tests a binding as workers run it, and a provider may refuse a lower level than the binding's."""
    from fixtures.runtime import bare_runtime
    real = bare_runtime()
    rt = fake_rt()
    sessions = rt.driver_for({"name": "-"})[0].make                # the fake runtime's session factory
    driver = FakeDriver(sessions)
    levels = {"hi": "high", "plain": None}
    rt.binding = lambda name: {"name": name, "model": f"m-{name}", **({"thinking": levels[name]} if levels[name] else {})}
    rt.driver_for = lambda b, worker="": (driver, {"container": f"magi-runner-{b['name']}"})
    fake_make_spec = rt.make_spec

    def make_spec(b, runner, **kw):
        fake_make_spec(b, runner, **kw)                          # records the code name the fake session answers with
        return real.make_spec(b, runner, **kw)
    rt.make_spec = make_spec
    results = conform_run(rt, ["hi", "plain"], facets=("resume_memory",))
    assert all(r.ok for r in results), [r.error for r in results]
    assert {s.thinking for s in driver.opened if s.binding == "hi"} == {"high"}
    assert {s.thinking for s in driver.opened if s.binding == "plain"} == {None}
    assert len([s for s in driver.opened if s.binding == "hi"]) == 2          # the first turn and the resumed session
