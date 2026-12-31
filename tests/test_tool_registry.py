"""The worker tool surface, per tool: its roles, whether its result is clipped, whether it is exempt from the call
budget, and its arrival-order scope. A tool body nobody declared, a declared tool with no body or with two, and a
session served a tool it has no body for fail here."""
import asyncio
import base64

import pytest
from fixtures.pod import scripted_exec
from fixtures.worker import async_caller, caller, content_of, mcp_over, tool_text, tools_of, worker_ctx
from mcp.types import ImageContent

from magi.config import schema
from magi.mcp import panes, registry, tools_gui, tools_ledger
from magi.mcp import worker as W
from magi.mcp.results import shape
from magi.state import tracks as TR

# name -> (roles, clipped, budget-exempt, ordering scope)
TABLE: dict[str, tuple[set[str], bool, bool, str | None]] = {
    "advisory_fetch": ({"cve"}, True, False, None),
    "artifact_query": ({"handler", "scout"}, True, False, None),
    "web_history": ({"handler", "scout", "reviewer"}, True, False, None),
    "bloodhound_load": ({"handler", "scout"}, True, False, None),
    "bloodhound_query": ({"handler", "scout"}, True, False, None),
    "exploit_search": ({"cve"}, True, False, None),
    "poc_fetch": ({"cve"}, False, False, None),
    "poc_unpack": ({"cve"}, False, False, None),
    "edit_file": ({"generator", "handler"}, True, False, None),
    "exec": ({"generator", "handler", "reviewer", "scout"}, True, False, None),
    "exec_batch": ({"generator", "handler", "reviewer", "scout"}, False, False, None),
    "gate_census": ({"handler", "scout"}, True, False, None),
    "gate_request": ({"handler"}, False, False, None),
    "ask_planner": ({"handler"}, False, False, None),
    "row_read": ({"handler"}, False, False, None),
    "grep": ({"cve", "generator", "handler", "reporter", "reviewer", "scout"}, True, False, None),
    "gui_click": ({"screen"}, True, False, "display"),
    "gui_key": ({"screen"}, True, False, "display"),
    "gui_move": ({"screen"}, True, False, "display"),
    "gui_rdp": ({"screen"}, True, False, "display"),
    "gui_screenshot": ({"screen"}, True, False, "display"),
    "gui_scroll": ({"screen"}, True, False, "display"),
    "gui_type": ({"screen"}, True, False, "display"),
    "gui_vnc": ({"screen"}, True, False, "display"),
    "gui_windows": ({"screen"}, True, False, "display"),
    "handback": ({"cve", "generator", "handler", "reporter", "reviewer", "scout", "screen"}, False, True, None),
    "helper_wait": ({"handler"}, True, False, None),
    "ingest_file": ({"handler", "scout"}, True, False, None),
    "job_kill": ({"generator", "handler", "scout"}, True, False, None),
    "job_list": ({"generator", "handler", "reviewer", "scout"}, True, False, None),
    "job_start": ({"generator", "handler", "scout"}, True, False, None),
    "job_tail": ({"generator", "handler", "reviewer", "scout"}, True, False, None),
    "job_wait": ({"generator", "handler", "reviewer", "scout"}, True, False, None),
    "pipeline_list": ({"handler", "scout"}, False, False, None),
    "pipeline_start": ({"handler", "scout"}, True, False, None),
    "run_check": ({"scout"}, True, False, None),
    "request": ({"scout"}, True, False, None),
    "lookup": ({"scout"}, True, False, None),
    "lease_account": ({"handler"}, True, False, None),
    "list_dir": ({"cve", "generator", "handler", "reporter", "reviewer", "scout"}, True, False, None),
    "listener_request": ({"handler"}, True, False, None),
    "proof_marker": ({"handler"}, False, False, None),
    "probe_image": ({"probe"}, True, False, None),
    "probe_refusal": ({"probe"}, True, False, None),
    "probe_steer": ({"probe"}, True, False, None),
    "read_file": ({"cve", "generator", "handler", "reporter", "reviewer", "scout"}, True, False, None),
    "read_files": ({"cve", "generator", "handler", "reporter", "reviewer", "scout"}, False, False, None),
    "record_answer": ({"handler", "scout"}, True, False, None),
    "record_attempt": ({"handler"}, True, False, None),
    "record_chainlink": ({"handler"}, True, False, None),
    "record_cleanup": ({"handler"}, True, True, None),
    "record_cred": ({"handler", "screen"}, True, True, None),
    "record_outcome": ({"handler", "scout", "generator", "screen", "cve"}, True, True, None),
    "record_deadend": ({"handler"}, True, False, None),
    "record_finding": ({"handler"}, True, True, None),
    "record_fixture": ({"handler"}, True, True, None),
    "record_lead": ({"cve", "generator", "handler", "scout", "screen"}, True, True, None),
    "record_inventory": ({"cve", "generator", "handler", "scout", "screen"}, True, False, None),
    "record_map": ({"cve", "generator", "handler", "scout", "screen"}, True, False, None),
    "record_met": ({"handler"}, True, False, None),
    "record_report": ({"reporter"}, True, True, None),
    "record_summary": ({"reporter"}, True, True, None),
    "session_close": ({"handler"}, True, False, "session"),
    "session_open": ({"handler"}, True, False, "session"),
    "session_read": ({"handler"}, True, False, "session"),
    "session_send": ({"handler"}, True, False, "session"),
    "skill_list": ({"cve", "generator", "handler", "reporter", "reviewer", "scout", "screen"}, False, True, None),
    "skill_load": ({"cve", "generator", "handler", "reporter", "reviewer", "scout", "screen"}, False, False, None),
    "skill_ref": ({"cve", "generator", "handler", "reporter", "reviewer", "scout", "screen"}, False, False, None),
    "skill_search": ({"cve", "generator", "handler", "reporter", "reviewer", "scout", "screen"}, False, False, None),
    "spawn_helper": ({"handler"}, True, False, None),
    "tool_request": ({"handler"}, False, False, None),
    "verdict": ({"reviewer"}, False, True, None),
    "write_deliverable": ({"reporter"}, False, True, None),
    "write_file": ({"cve", "generator", "handler", "scout"}, False, False, None),
    "wait_for": ({"generator", "handler", "reviewer", "scout"}, True, False, "pane"),
    "ledger_view": ({"planner"}, True, False, None),
    "ledger_events": ({"planner"}, True, False, None),
    "coordinator_log": ({"planner"}, True, False, None),
    "read_engagement_file": ({"planner"}, True, False, None),
    "list_engagement_files": ({"planner"}, True, False, None),
    "propose": ({"planner"}, False, False, None),
    "read_source_file": ({"planner"}, True, False, None),
    "queue": ({"planner"}, False, False, None),
    "stage": ({"planner"}, False, False, None),
    "open_surface": ({"planner"}, False, False, None),
    "lead": ({"planner"}, False, False, None),
    "rule": ({"planner"}, False, False, None),
    "rank": ({"planner"}, False, False, None),
    "condition": ({"planner"}, False, False, None),
    "meets": ({"planner"}, False, False, None),
    "steer": ({"planner"}, False, False, None),
    "interrupt": ({"planner"}, False, False, None),
    "retire": ({"planner"}, False, False, None),
    "wrap_up": ({"planner"}, False, False, None),
    "ask": ({"planner"}, False, False, None),
    "promote": ({"planner"}, False, False, None),
    "goal": ({"planner"}, False, False, None),
    "goal_met": ({"planner"}, False, False, None),
    "goal_records": ({"planner"}, False, False, None),
    "order": ({"planner"}, False, False, None),
    "picture": ({"planner"}, False, False, None),
    "classify": ({"planner"}, False, False, None),
}
# what reaches the pod, writes, records or acts: never a tool of the planner's session
def _declared() -> set[str]:
    return set(registry.TOOLS)


def _shaped(name: str, text: str, budget: int = 400, offset: int = 1) -> str:
    return shape(registry.TOOLS[name], text, budget, "", offset)


def test_a_result_is_read_again_only_from_its_jobs_file_or_by_a_call_that_reads_and_acts_on_nothing():
    """What eviction may replace in a session's context (`Tool.reread`); a call that acts, or read a changing view,
    keeps its result."""
    by_way: dict[str, set[str]] = {}
    for name, tool in registry.TOOLS.items():
        if tool.reread:
            by_way.setdefault(tool.reread, set()).add(name)
    assert set(by_way) == {"job", "call"}
    assert all(n in ("exec", "request", "lookup") or n.startswith("job_") for n in by_way["job"])      # its output is a job's file
    acting = {n for n, t in registry.TOOLS.items() if t.work or t.order or n.startswith(("record_", "write_", "edit_"))}
    assert not by_way["call"] & acting                                             # called again, it acts on nothing


def test_role_tools_and_the_magi_tool_gate_derive_from_the_declarations():
    assert set(schema.roles("advisory")) <= set(schema.roles("session"))
    for unknown in ("assistant", "confirmer"):                       # no session role is served anything
        with pytest.raises(ValueError, match=f"unknown role '{unknown}'"):
            registry.served(unknown)
    with pytest.raises(TypeError):
        registry.TOOLS["exec"] = registry.TOOLS["grep"]      # type: ignore[index]
    assert all(W.is_magi_tool(f"mcp__magi__{n}") for n in registry.TOOLS)
    assert not W.is_magi_tool("mcp__magi__never_declared")


def test_no_worker_role_holds_a_tool_that_decides_a_gate():
    """`gate_census` counts authorization checks in audited code: it opens no gate, and it is no work call."""
    assert [n for n in registry.TOOLS if any(w in n for w in ("approve", "deny", "decide"))] == []
    assert sorted(n for n in registry.TOOLS if "gate" in n) == ["gate_census", "gate_request"]
    assert {r for r in schema.roles("session") if "gate_request" in registry.served(r)} == {"handler"}
    census = registry.TOOLS["gate_census"]
    assert (census.roles, census.work, census.budget_free) == ({"handler", "scout"}, False, False)
    assert registry.TOOLS["ask"].runs and {r for r in schema.roles("session") if "ask" in registry.served(r)} == {"planner"}
    assert "ask" not in registry.served("planner", live=False)


# The tools one role alone is served: the reviewer's verdict, the reporter's deliverable and report text.
ROLE_ONLY = {"verdict": "reviewer", "write_deliverable": "reporter", "record_report": "reporter",
             "record_summary": "reporter"}


@pytest.mark.parametrize("name", sorted(ROLE_ONLY))
def test_a_role_exclusive_tool_is_served_to_its_role_alone_on_every_row(name):
    """Whatever the kind of a session's row, or none, the reviewer alone is served `verdict` and the reporter alone
    `write_deliverable`, `record_report` and `record_summary`."""
    holders = {r for r in schema.roles("session") for row in (None, *TR.ROW_KINDS) if name in registry.served(r, row)}
    assert holders == {ROLE_ONLY[name]}


def test_ordered_calls_queue_per_display_and_per_session(tmp_path):
    """The display is one queue and each session by name another; a tool declared with no order never waits."""
    ex = worker_ctx(tmp_path, "handler").exec

    async def run() -> list[str]:
        started: list[str] = []
        hold = asyncio.Event()

        async def call(tag: str, tool: str, name: str, *, held: bool = False) -> None:
            spec = registry.TOOLS.get(tool)
            async with panes.in_order(spec.order if spec is not None else None, ex, {"name": name}):
                started.append(tag)
                if held:
                    await hold.wait()

        first = [asyncio.create_task(call(tag, tool, "a", held=True))
                 for tag, tool in (("a1", "session_send"), ("d1", "gui_click"))]
        await asyncio.sleep(0)
        later = [asyncio.create_task(call(tag, tool, name)) for tag, tool, name in
                 (("a2", "session_read", "a"), ("d2", "gui_type", "b"), ("b", "session_send", "b"), ("x", "exec", "a"),
                  ("u", "no_such_tool", "a"))]
        await asyncio.sleep(0.05)
        assert sorted(started) == ["a1", "b", "d1", "u", "x"]       # a2 and d2 wait for their pane's earlier call
        hold.set()
        await asyncio.gather(*first, *later)
        return started

    assert sorted(asyncio.run(run())[5:]) == ["a2", "d2"]


def test_a_cancelled_waiter_keeps_its_place_in_line_until_its_predecessor_ends(tmp_path):
    """A call cancelled while it waits is gone at once, but the calls queued behind it still wait for the call it was
    queued behind, and a call arriving after the cancel queues behind that place too."""
    ex = worker_ctx(tmp_path, "handler").exec

    async def run() -> list[str]:
        started: list[str] = []
        hold = asyncio.Event()

        async def call(tag: str, *, held: bool = False) -> None:
            async with panes.in_order("session", ex, {"name": "a"}):
                started.append(tag)
                if held:
                    await hold.wait()

        first = asyncio.create_task(call("A", held=True))
        await asyncio.sleep(0)
        second = asyncio.create_task(call("B"))
        third = asyncio.create_task(call("C"))
        await asyncio.sleep(0.02)
        second.cancel()
        await asyncio.sleep(0.02)
        fourth = asyncio.create_task(call("D"))
        await asyncio.sleep(0.05)
        assert second.cancelled() and started == ["A"], started        # A still holds the session
        hold.set()
        await asyncio.gather(first, third, fourth)
        return started

    assert asyncio.run(run()) == ["A", "C", "D"]


def test_a_wait_on_a_pane_queues_with_that_sessions_calls_and_a_wait_of_another_kind_runs_at_once(tmp_path):
    """wait_for on a pane starts once the calls that arrived before it on the session its target names have ended,
    so it sees what they typed; a wait on another session's pane, and one on a job or a listener, never waits."""
    ex = worker_ctx(tmp_path, "handler").exec

    async def run() -> list[str]:
        started: list[str] = []
        hold = asyncio.Event()

        async def call(tag: str, tool: str, arguments: dict[str, str], *, held: bool = False) -> None:
            async with panes.in_order(registry.TOOLS[tool].order, ex, arguments):
                started.append(tag)
                if held:
                    await hold.wait()

        sent = asyncio.create_task(call("send", "session_send", {"name": "a"}, held=True))
        await asyncio.sleep(0)
        waits = [asyncio.create_task(call(kind + target, "wait_for", {"kind": kind, "target": target}))
                 for kind, target in (("pane", "a"), ("pane", "b"), ("job", "a"), ("listener", "a"))]
        await asyncio.sleep(0.05)
        assert sorted(started) == ["joba", "listenera", "paneb", "send"]       # the wait on pane a waits for the send
        hold.set()
        await asyncio.gather(sent, *waits)
        return started

    assert asyncio.run(run())[4:] == ["panea"]


def test_a_wait_on_a_pane_is_refused_where_session_read_is_not_served_and_never_holds_the_panes_line(tmp_path):
    """A scout is refused without reading the pane or queueing; a handler waits for the earlier call, then reads."""
    looks: list[str] = []

    def sh(script: str, *, args=(), stdin=None) -> tuple[int, str, str]:
        looks.append(script)
        return 0, "matched\nREADY", ""
    ex = scripted_exec(sh, container=f"pod-{tmp_path.name}")
    scout, handler = (async_caller(mcp_over(worker_ctx(tmp_path, role), ex)) for role in ("scout", "handler"))

    async def run() -> tuple[str, list[str], str]:
        hold = asyncio.Event()

        async def holding() -> None:
            async with panes.in_order("session", ex, {"name": "a"}):
                await hold.wait()
        held = asyncio.create_task(holding())
        await asyncio.sleep(0)
        refused = tool_text(await asyncio.wait_for(scout("wait_for", kind="pane", target="a", pattern="READY"), 2))
        waiting = asyncio.ensure_future(handler("wait_for", kind="pane", target="a", pattern="READY", seconds=5))
        await asyncio.sleep(0.1)
        before = list(looks)
        hold.set()
        await held
        return refused, before, tool_text(await waiting)

    refused, before, read = asyncio.run(run())
    assert refused.startswith("REFUSED: ") and "session_read" in refused and before == []
    assert read.startswith("[pane a: matched after ") and read.endswith("\nREADY") and len(looks) == 1


@pytest.mark.parametrize(("tool", "singles"), [("exec_batch", {"exec"}), ("read_files", {"read_file"}),
                                               ("wait_for", {"exec", "session_send"})])
def test_a_batch_or_a_wait_is_served_exactly_where_the_calls_it_stands_for_are(tool, singles):
    """exec_batch is served to the sessions served exec, read_files to those served read_file and wait_for to those
    served exec or session_send, on every row and with none: none of them reaches a session its single calls do not."""
    for role in schema.roles("session"):
        for row in (None, *TR.ROW_KINDS):
            tools = registry.served(role, row)
            assert (tool in tools) == bool(tools & singles), (role, row)


def _registered() -> list[str]:
    """Every tool name that has a body: a method of a body class (`worker.BODIES`) or a tool a session makes
    (`worker.MADE`)."""
    return [*(n for cls in W.BODIES for n in registry.body_names(cls)), *W.MADE]


def test_every_registered_tool_is_declared_and_every_declared_tool_is_registered(tmp_path):
    names = _registered()
    assert len(names) == len(set(names)), "a tool is registered twice"
    assert set(names) == _declared() == set(W.bodies(worker_ctx(tmp_path, "handler")))   # what a session is given


def test_the_typed_record_tools_are_the_declared_record_tools():
    assert {r.name for r in tools_ledger.RECORDS} == {n for n in _declared() if n.startswith("record_")}


@pytest.mark.security
@pytest.mark.parametrize("role", sorted({r for roles, *_ in TABLE.values() for r in roles}))
def test_a_role_serves_exactly_its_declared_tools(tmp_path, role):
    ctx = worker_ctx(tmp_path, role)
    ctx.probe = W.ProbeSpec("probe_image") if role == "probe" else None
    served = set(tools_of(mcp_over(ctx)))
    expected = {n for n, (roles, *_) in TABLE.items() if role in roles}
    assert served == (expected & {"probe_image"} if role == "probe" else expected)


def test_tool_schemas_preserve_parameters(tmp_path):
    tools = tools_of(mcp_over(worker_ctx(tmp_path, "handler")))
    assert set(tools["exec"].input_schema["properties"]) == {"command", "cwd", "timeout_seconds", "max_chars"}
    assert tools["exec"].input_schema["required"] == ["command"]
    assert {"draft", "artifact", "severity", "title"} <= set(tools["record_finding"].input_schema["required"])
    finding = tools["record_finding"].input_schema                        # listed lean: a property named title stays
    assert "title" in finding["properties"] and "title" not in finding and "title" not in finding["properties"]["draft"]
    proof = finding["$defs"]["FindingProof"]                             # a model's docstring is not listed, its
    assert proof["properties"]["marker"]["description"] and "description" not in proof     # fields' descriptions are
    report = tools_of(mcp_over(worker_ctx(tmp_path, "reporter")))["record_report"].input_schema
    assert "description" in report["properties"]                          # an argument named description stays


def test_a_probe_serves_only_the_tool_its_spec_names_and_its_image_tool_answers_a_png(tmp_path):
    ctx = worker_ctx(tmp_path, "probe")
    assert tools_of(mcp_over(ctx)) == {}                                        # no spec: nothing is served
    ctx.probe = W.ProbeSpec("probe_image")
    images = [c for c in content_of(caller(mcp_over(ctx))("probe_image")) if isinstance(c, ImageContent)]
    assert len(images) == 1 and images[0].mime_type == "image/png"
    assert base64.b64decode(images[0].data).startswith(b"\x89PNG\r\n\x1a\n") and ctx.probe.colour is not None


def test_result_shaping_per_tool():
    long = "".join(f"\x1b[32mline {i:03d}\x1b[0m\n" for i in range(200))
    for name in ("exec", "job_wait", "job_start", "job_tail", "session_read"):
        assert "\x1b" not in _shaped(name, long), name                      # colour codes never reach the model
    assert "\x1b" in _shaped("list_dir", long)
    assert "/workspace/jobs/<id>.out" in _shaped("exec", long)                # the file that holds the whole output
    assert "/workspace/jobs/j7.out" in _shaped("job_wait", "[job j7 running]\n" + long)
    assert "continue with offset=" in _shaped("read_file", long)              # where the next page starts
    for name, tool in registry.TOOLS.items():                                 # a clipped tool is held to its budget
        assert (len(_shaped(name, long)) < len(long)) == tool.clipped, name


def test_a_tool_body_no_role_declares_fails_at_registration(tmp_path, monkeypatch):
    class Stray(registry.Bodies):
        def never_declared(self) -> str:
            return "x"

    with pytest.raises(registry.UndeclaredTool, match="never_declared"):
        registry.check_bodies((*W.BODIES, Stray), W.MADE)                  # the check the worker's import runs
    monkeypatch.setattr(W, "BODIES", (*W.BODIES, Stray))
    for role in ("handler", "reporter", "probe"):
        with pytest.raises(registry.UndeclaredTool, match="never_declared"):
            W.build_worker_mcp(worker_ctx(tmp_path, role))


def test_a_declared_tool_with_no_body_or_two_fails_and_no_session_is_built_without_one(tmp_path, monkeypatch):
    """Every declared tool has one body: the check the worker's import runs refuses a tool with none or with two, and
    a session served a tool it has no body for is never built, so no tool is missing from a session in silence."""
    others = tuple(c for c in W.BODIES if c is not tools_gui.GuiTools)
    with pytest.raises(ValueError, match="with no body: gui_click, gui_key"):
        registry.check_bodies(others, W.MADE)
    with pytest.raises(ValueError, match="two bodies: gui_click, gui_key"):
        registry.check_bodies((*W.BODIES, tools_gui.GuiTools), W.MADE)
    monkeypatch.setattr(W, "BODIES", others)
    assert "exec" in tools_of(W.build_worker_mcp(worker_ctx(tmp_path, "handler")))     # served no gui tool: built
    with pytest.raises(ValueError, match="gui_screenshot"):
        W.build_worker_mcp(worker_ctx(tmp_path, "screen"))


def test_the_stall_window_leaves_out_only_the_tools_that_end_the_assignment_and_skill_list():
    """The reporter's report text is its assignment's end, as `write_deliverable` is: one record per finding makes no
    progress the window knows."""
    exempt = {n for n, t in registry.TOOLS.items() if t.stall_exempt}
    assert exempt == {"handback", "verdict", "write_deliverable", "record_report", "record_summary", "skill_list"}
    assert all(registry.TOOLS[n].budget_free for n in exempt)
