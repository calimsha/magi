"""The worker tool registry: a declaration per tool, and the set of tools a session is served (`served`).
docs/architecture/worker-tools.md (The registry) tells what a declaration fixes and how a tool is added.

A session lists its tools in the order they are declared here. A tool's body is a public method of a `Bodies` class,
whose name, parameters and docstring become the tool's name, schema and description. The tools of `worker.MADE` are
made for each session instead. This module imports nothing from `magi.mcp`, so any module of it can import this one."""
from __future__ import annotations

import inspect
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Literal, get_args

from magi.config import schema
from magi.config.defaults import PlannerDirective
from magi.state.tracks import LIVE, ROW_KINDS

# How a string result is held to its budget (`results.shape`): "whole" is never cut, "page" and "matches" end at a line
# unless one line exceeds the budget, the others keep head and tail, "job_output" with a marker naming the job's file.
Shaping = Literal["whole", "text", "output", "job_output", "page", "matches"]

# What calls queue for, in arrival order (`panes.in_order`): the pod's display, the terminal session a call names, or
# the one a wait on a pane names. A runner may send a message's calls concurrently, and their order changes the input.
Order = Literal["display", "session", "pane"]

# How a result evicted from a session's context (`runtime.context_budget`) is read again: "job" from the job's output
# file, "call" by the same call. A tool declares neither when its call acts or reads what does not stay, as a pane.
Reread = Literal["job", "call"]


@dataclass(frozen=True)
class Tool:
    name: str
    roles: frozenset[str]
    # the kinds of row (`tracks.ROW_KINDS`) whose sessions it serves: a tool that acts on a live target (a pane, a
    # listener, an account lease) serves no repository surface
    rows: frozenset[str] = frozenset(ROW_KINDS)
    shaping: Shaping = "text"
    hint: str | None = None          # what a clipped result says about reading the rest, when not the default
    # never counted and never refused for the budget: a session at its cap must still end its assignment and make the
    # records whose loss would cost, which the store checks and bounds as any other (`models.SESSION_LEADS_MAX`)
    budget_free: bool = False
    # outside the stall window (`budget.StallWatch`); the budget-free records of a handler or a helper are in it
    stall_exempt: bool = False
    # a call that acts on the pod or a target (runs a command, types into a session, acts on the display): one that
    # runs is a work call, counted for the session and, a handler's, on its row (`ToolBudget.worked`)
    work: bool = False
    order: Order | None = None
    reread: Reread | None = None     # how its result is read again once evicted from the context; None: never evicted
    # a directive of the planner's: served only to a turn the run's coordinator runs, which admits it (`served`'s
    # `live`); a turn outside a run is served none
    runs: bool = False
    # the report text a rendered document prints: served only to the reporter session that records it (`served`'s
    # `report_text`), never to one that writes a document
    report_text: bool = False
    # by role, whether it is served only on a host the operator picked (True) or only on every other assignment (False);
    # a role not named is served it on both (`served`'s `settles`)
    settling: Mapping[str, bool] = MappingProxyType({})

    @property
    def clipped(self) -> bool:
        return self.shaping != "whole"


class UndeclaredTool(ValueError):
    """A tool body was registered that `registry.TOOLS` does not declare."""


def _tool(name: str, roles: str, rows: str = " ".join(ROW_KINDS), **kw) -> Tool:
    return Tool(name, frozenset(roles.split()), frozenset(rows.split()), **kw)


_PICKED, _UNPICKED = MappingProxyType({"scout": True}), MappingProxyType({"scout": False})

# A role's record_* tools are the kinds its actor rules let it record (`state.fold.registry.WORKER_KINDS`).
_DECLARED: tuple[Tool, ...] = (
    _tool("exec", "handler scout generator reviewer", shaping="job_output", work=True, reread="job"),
    # whole, as read_files: `WorkerContext.batch` holds each part to the budget of the call it stands for
    _tool("exec_batch", "handler scout generator reviewer", shaping="whole", work=True),
    _tool("job_start", "handler scout generator", shaping="job_output", work=True),
    _tool("job_wait", "handler scout generator reviewer", shaping="job_output", reread="job"),
    _tool("job_tail", "handler scout generator reviewer", shaping="output", reread="call",
          hint="ask for fewer lines, or read a slice of /workspace/jobs/<id>.out with read_file"),
    _tool("job_kill", "handler scout generator"),
    _tool("job_list", "handler scout generator reviewer", hint="the job files are under /workspace/jobs/",
          reread="call"),
    _tool("pipeline_list", "scout handler", LIVE, shaping="whole", reread="call", settling=_UNPICKED),
    _tool("pipeline_start", "scout handler", LIVE, work=True, settling=_UNPICKED),
    # requests and names given as data, which the harness sends, those with a body once the operator allowed them (tools_requests)
    _tool("request", "scout", LIVE, shaping="job_output", work=True, reread="job"),
    _tool("lookup", "scout", LIVE, shaping="job_output", work=True, reread="job"),
    # a nuclei template the harness reads and runs, some once the operator allowed it (tools_checks)
    _tool("run_check", "scout", LIVE, work=True),
    # the bulk tool output the harness kept whole (ADR-0033): a handler or scout reads it, the planner never
    _tool("artifact_query", "handler scout", reread="call"),
    # what the pod's gateway recorded of the web, which every session's and pipeline's jobs sent (tools_history)
    _tool("web_history", "handler scout reviewer", LIVE, shaping="output", hint="narrow it with q", reread="call"),
    # the pod's BloodHound CE instance (tools_bloodhound): a handler or scout starts, loads and queries it, the planner
    # never
    _tool("bloodhound_load", "handler scout", work=True),
    _tool("bloodhound_query", "handler scout", reread="call"),
    # the roles of exec or session_send: a wait on a job, a pane or a callback listener
    _tool("wait_for", "handler scout generator reviewer", shaping="output", order="pane",
          hint="read the rest with job_tail or read_file"),
    _tool("session_open", "handler", LIVE, order="session"),
    _tool("session_send", "handler", LIVE, order="session", work=True, hint="read the screen with session_read"),
    _tool("session_read", "handler", LIVE, shaping="output", hint="ask for fewer lines", order="session"),
    _tool("session_close", "handler", LIVE, order="session"),
    _tool("advisory_fetch", "cve"),
    _tool("exploit_search", "cve", reread="call"),
    _tool("poc_fetch", "cve", shaping="whole"),
    _tool("poc_unpack", "cve", shaping="whole"),
    _tool("gui_screenshot", "screen", order="display"),
    _tool("gui_click", "screen", order="display", work=True),
    _tool("gui_move", "screen", order="display"),
    _tool("gui_scroll", "screen", order="display", work=True),
    _tool("gui_type", "screen", order="display", work=True),
    _tool("gui_key", "screen", order="display", work=True),
    _tool("gui_windows", "screen", order="display"),
    _tool("gui_rdp", "screen", order="display", work=True),
    _tool("gui_vnc", "screen", order="display", work=True),
    _tool("read_file", "handler scout generator reviewer reporter cve", shaping="page", reread="call"),
    _tool("read_files", "handler scout generator reviewer reporter cve", shaping="whole", reread="call"),
    _tool("write_file", "handler scout generator cve", shaping="whole"),
    _tool("edit_file", "handler generator"),
    _tool("grep", "handler scout generator reviewer reporter cve", shaping="matches", reread="call"),
    _tool("list_dir", "handler scout generator reviewer reporter cve", hint="list a subdirectory", reread="call"),
    # reads the row's repository in the pod, never a target: the gate census (`census`)
    _tool("gate_census", "handler scout", shaping="page", hint="or pass path to census one directory of the repository",
          reread="call"),
    _tool("skill_list", "handler scout generator reviewer reporter screen cve", shaping="whole", budget_free=True,
          stall_exempt=True, reread="call"),
    _tool("skill_load", "handler scout generator reviewer reporter screen cve", shaping="whole", reread="call"),
    _tool("skill_ref", "handler scout generator reviewer reporter screen cve", shaping="whole", reread="call"),
    _tool("skill_search", "handler scout generator reviewer reporter screen cve", shaping="whole", reread="call"),
    _tool("record_map", "handler scout generator screen cve"),
    _tool("record_inventory", "handler scout generator screen cve"),
    _tool("record_cred", "handler screen", budget_free=True),
    _tool("record_outcome", "handler scout generator screen cve", budget_free=True),       # the roles a use is recorded of
    _tool("record_finding", "handler scout", budget_free=True, settling=_PICKED),
    _tool("record_attempt", "handler"),
    _tool("record_answer", "handler scout"),
    _tool("record_deadend", "handler scout", settling=_PICKED),
    _tool("record_met", "handler"),
    _tool("record_chainlink", "handler"),
    _tool("record_lead", "handler scout generator screen cve", budget_free=True),
    _tool("record_cleanup", "handler", budget_free=True),
    _tool("record_fixture", "handler", budget_free=True),
    _tool("record_report", "reporter", budget_free=True, stall_exempt=True, report_text=True),
    _tool("record_summary", "reporter", budget_free=True, stall_exempt=True, report_text=True),
    _tool("ingest_file", "handler scout", hint="the facts are in the ledger; nothing more to read here"),
    _tool("gate_request", "handler", shaping="whole"),
    # a question to the planner about the session's own row: it records the question and waits for nothing
    _tool("ask_planner", "handler", shaping="whole"),
    # a section of the session's own row's brief by name (`views.spawn.row_page`): it reads the ledger again
    _tool("row_read", "handler", shaping="whole", reread="call"),
    _tool("tool_request", "handler", shaping="whole"),
    _tool("listener_request", "handler", LIVE),
    _tool("proof_marker", "handler", shaping="whole"),
    _tool("lease_account", "handler", LIVE),
    _tool("spawn_helper", "handler"),
    _tool("helper_wait", "handler"),
    _tool("verdict", "reviewer", shaping="whole", budget_free=True, stall_exempt=True),
    _tool("write_deliverable", "reporter", shaping="whole", budget_free=True, stall_exempt=True),
    _tool("handback", "handler scout generator reviewer reporter screen cve", shaping="whole", budget_free=True,
          stall_exempt=True),
    # runtime conformance only (tools_probe)
    _tool("probe_image", "probe"),
    _tool("probe_refusal", "probe"),
    _tool("probe_steer", "probe"),
    # the planner's lookups over the ledger and the files under the engagement directory (tools_console), and a command
    # it proposes to the operator (tools_planner.PlannerTools.propose)
    _tool("ledger_view", "planner", hint="ask for one target's spawn-brief lens", reread="call"),
    _tool("ledger_events", "planner", hint="name a target or an event kind, or ask for fewer events", reread="call"),
    _tool("coordinator_log", "planner", shaping="output", hint="ask for fewer lines, or one worker's", reread="call"),
    _tool("read_engagement_file", "planner", shaping="page", reread="call"),
    _tool("list_engagement_files", "planner", hint="list a subdirectory", reread="call"),
    _tool("propose", "planner", shaping="whole"),
    # a repository's source file, read in the pod, and what the planner hands to its session's hook (tools_planner): it
    # runs no command and records nothing itself
    _tool("read_source_file", "planner", shaping="page", reread="call"),
    # a queue may be refused until stages are answered: the answers and the queue sent again are never past the budget
    *(_tool(name, "planner", shaping="whole", runs=True, budget_free=name in ("queue", "stage"))
      for name in get_args(PlannerDirective)),
    _tool("picture", "planner", shaping="whole"),
    _tool("classify", "planner", shaping="whole"),
)

# Read-only: the surface never changes while the process runs.
TOOLS: Mapping[str, Tool] = MappingProxyType({t.name: t for t in _DECLARED})

if len(TOOLS) != len(_DECLARED):
    raise ValueError("a tool is declared twice in mcp/registry.py")
if unknown := {*schema.roles("advisory"), *(r for t in _DECLARED for r in t.roles)} - set(schema.roles("session")):
    raise ValueError(f"tools or advisory hosts are declared for role(s) no session has: {', '.join(sorted(unknown))}")
if wrong := sorted(t.name for t in _DECLARED if not t.rows or t.rows - set(ROW_KINDS)):
    raise ValueError(f"mcp/registry.py declares no row kind or an unknown one for {', '.join(wrong)}")
# A job's result is read again from the job file its head names (`shaping` job_output); a call that acts is never
# made again to read what it returned.
if wrong := sorted(t.name for t in _DECLARED if (t.reread == "job" and t.shaping != "job_output")
                   or (t.reread == "call" and t.work)):
    raise ValueError(f"mcp/registry.py declares a result read again that cannot be: {', '.join(wrong)}")


def unknown_role(role: str) -> str | None:
    """Why `role` is no role a session runs under (`schema.RoleFacts.session`); None when it is one."""
    names = schema.roles("session")
    return None if role in names else f"unknown role {role!r} (roles: {', '.join(names)})"


def served(role: str, row: str | None = None, *, live: bool = True, report_text: bool = True,
           settles: bool | None = None) -> frozenset[str]:
    """The tools a session of `role` on a row of kind `row` is served; None for `row` or `settles` sets no such limit.
    `live`: the run's coordinator runs the turn (`Tool.runs`). `settles`: it works a picked host (`Tool.settling`)."""
    if why := unknown_role(role):
        raise ValueError(why)
    if row is not None and row not in ROW_KINDS:
        raise ValueError(f"unknown row kind {row!r} (kinds: {', '.join(ROW_KINDS)})")
    return frozenset(t.name for t in TOOLS.values()
                     if role in t.roles and (row is None or row in t.rows) and (live or not t.runs)
                     and (report_text or not t.report_text) and (settles is None or t.settling.get(role, settles) == settles))


def declared(name: str) -> Tool:
    """The declaration of tool `name`; `UndeclaredTool` when there is none."""
    try:
        return TOOLS[name]
    except KeyError:
        raise UndeclaredTool(f"tool {name} is registered but not declared in mcp/registry.py") from None


class Bodies:
    """The bodies of a module's tools, bound to a session. A public method is a tool; the model reads its docstring."""

    def __init__(self, ctx: Any) -> None:
        self.ctx, self.ex, self.st, self.sk = ctx, ctx.exec, ctx.store, ctx.skills


def body_names(cls: type[Bodies]) -> tuple[str, ...]:
    """The tools whose bodies `cls` holds: the public methods it defines, by name."""
    return tuple(n for n, v in vars(cls).items() if not n.startswith("_") and inspect.isfunction(v))


def check_bodies(classes: Iterable[type[Bodies]], made: Iterable[str]) -> None:
    """Raise `UndeclaredTool` for a body without a declaration, ValueError for a declared tool with no body or two.
    `made`: the tools whose body each session makes."""
    names = [*(n for cls in classes for n in body_names(cls)), *made]
    for name in names:
        declared(name)
    if twice := sorted({n for n in names if names.count(n) > 1}):
        raise ValueError(f"tool(s) with two bodies: {', '.join(twice)}")
    if missing := sorted(TOOLS.keys() - set(names)):
        raise ValueError(f"mcp/registry.py declares tool(s) with no body: {', '.join(missing)}")
