"""A worker's context on a fresh ledger without Docker, and calls of its MCP app.

`worker_ctx` builds a bare context whose exec service no test may reach unless it gives a pod (`mcp_over`); tools bind
the exec service when the app is built, so the pod comes first. `context_of` builds one as a coordinator's run does,
over a scaffolded engagement. `caller` and `text_caller` run a call to its end; a scripted turn's step, already inside
a running loop, uses their `async_` counterparts. See `docs/architecture/worker-tools.md`."""
import asyncio
from collections.abc import Awaitable, Callable, Iterable
from pathlib import Path
from typing import Any, cast

from fixtures.content import real_skills
from fixtures.engyaml import edit_doc, new_engagement
from fixtures.frozen import frozen_cfg
from fixtures.ledger_seed import seed as seed_rows
from fixtures.ledger_seed import seeded_store, spawn
from fixtures.pod import DirPod, MemoryPod, scripted_exec
from fixtures.scope import scope_check
from fixtures.tuned import tuned
from mcp.server.mcpserver import MCPServer
from mcp.types import TextContent

from magi.config.defaults import FINDING_SECTIONS
from magi.engagement.settings import effective_in
from magi.exec.service import ExecService
from magi.mcp.budget import ToolBudget
from magi.mcp.refusal import ToolRefused
from magi.mcp.registry import TOOLS
from magi.mcp.worker import WorkerContext, build_worker_mcp, worker_context
from magi.state import EventStore
from magi.state import rows as RW
from magi.state.modes import UnknownHostsPolicy


def finding_draft(title: str = "finding", sections: Iterable[str] = FINDING_SECTIONS) -> str:
    """A finding draft that fills every one of `sections`, as `record_finding` admits it."""
    return f"# {title}\n" + "".join(f"\n## {s}\n{s} of {title}.\n" for s in sections)


def drafts_pod(*keys: str, files: dict[str, str] | None = None) -> MemoryPod:
    """A pod holding a filled finding draft at each path of `keys`, the evidence `evidence/a.txt`, and `files`."""
    return MemoryPod({**{k: finding_draft(k) for k in keys}, "evidence/a.txt": "what the target answered\n", **(files or {})})


def content_of(result: Any) -> list[Any]:
    return list(result.content)


def tool_text(result: Any) -> str:
    """Text of the first content block of a `call_tool` result."""
    block = content_of(result)[0]
    assert isinstance(block, TextContent), block
    return block.text


def refused_text(result: Any) -> str:
    """Text of a refusal, which is a normal (non-error) text result starting `REFUSED:`."""
    text = tool_text(result)
    assert text.startswith("REFUSED: "), text
    return text


def mcp_over(ctx: WorkerContext, pod: Any = None) -> MCPServer:
    """The MCP app of `ctx`, whose exec service is `pod` when one is given: tools bind the exec service when the app
    is built."""
    if pod is not None:
        ctx.exec = cast(ExecService, pod)
    return build_worker_mcp(ctx)


def caller(mcp: MCPServer) -> Callable[..., Any]:
    """`call(tool, **arguments)`: the raw result of one call of `tool` on `mcp`, run to its end."""
    def call(tool: str, /, **arguments: Any) -> Any:
        return asyncio.run(mcp.call_tool(tool, arguments))
    return call


def text_caller(mcp: MCPServer) -> Callable[..., str]:
    """`call(tool, **arguments)`: the text of the result of one call of `tool` on `mcp`."""
    call = caller(mcp)

    def text(tool: str, /, **arguments: Any) -> str:
        return tool_text(call(tool, **arguments))
    return text


def async_caller(mcp: MCPServer) -> Callable[..., Awaitable[Any]]:
    """As `caller`, awaited from inside a running loop."""
    async def call(tool: str, /, **arguments: Any) -> Any:
        return await mcp.call_tool(tool, arguments)
    return call


def async_text_caller(mcp: MCPServer) -> Callable[..., Awaitable[str]]:
    """As `text_caller`, awaited from inside a running loop."""
    call = async_caller(mcp)

    async def text(tool: str, /, **arguments: Any) -> str:
        return tool_text(await call(tool, **arguments))
    return text


def repeat_call(mcp: MCPServer, tool: str, /, **arguments: Any) -> tuple[Callable[[], Awaitable[str]], list[str]]:
    """(call, seen): `await call()` makes the same call each time and answers its text, which `seen` collects."""
    text, seen = async_text_caller(mcp), []

    async def call() -> str:
        seen.append(result := await text(tool, **arguments))
        return result
    return call, seen


def send_tool(ctx, fx):
    """`send(text, enter=True)`: session_send to session `s` of the pod `fx` for a worker of `ctx`."""
    call = caller(mcp_over(ctx, fx))

    def send(text, enter=True):
        return call("session_send", name="s", text=text, enter=enter)
    return send


def tools_of(mcp: MCPServer) -> dict[str, Any]:
    """The tools `mcp` serves, by name (their `input_schema` is what a client sees)."""
    return {t.name: t for t in asyncio.run(mcp.list_tools())}


def _context(worker_id: str, role: str, scope_item: str, st: EventStore) -> WorkerContext:
    return WorkerContext(worker_id, role, scope_item, st, scripted_exec(), real_skills())


def worker_ctx(tmp_path, role, worker_id="w1", *, type_="lab", mode="ctf", row="h1"):
    """A `role` session on row `row` of a fresh ledger. The row's handler session runs: `worker:w1`, or
    `worker:handler-1` beside a session of another role. A network's row has none."""
    st = seeded_store(tmp_path / role, (row,), type_=type_, mode=mode)
    if RW.container(row) != "cidr":
        spawn(st, row, worker_id="worker:w1" if role == "handler" else "worker:handler-1")
    if role != "handler":
        st.runs.upsert_session(worker_id=worker_id, role=role, binding="b", session_id="x", status="working",
                               scope_item=row)
    return _context(worker_id, role, row, st)


def watch_progress(ctx: WorkerContext) -> Callable[[], bool]:
    """A fresh budget for `ctx` and what tells whether a call since recorded progress: two calls past the cap of two
    go through. Ask once, after at most two counted calls."""
    ctx.budget = ToolBudget(2, extend_calls=2)
    tuned("mcp.budget.EXTEND_WINDOW", 3)
    return lambda: all(ctx.budget.charge(TOOLS["skill_load"]) for _ in range(3 - ctx.budget.calls))


def gave(store: EventStore, host: str, *found: str) -> None:
    """A record of `host` that names each of `found`, as the handler that read its hosts file makes it."""
    store.apply({"kind": "map.upsert_host", "host": host, "facts": [f"hosts-file={a} peer|cat /etc/hosts" for a in found]})


def scope_ctx(tmp_path, role="handler", policy: UnknownHostsPolicy = "refuse", worker_id="w1", *,
              out: Iterable[str] = (), rules: bool = True, mode="ctf") -> WorkerContext:
    """`worker_ctx` whose scope check declares 10.0.0.1 alone, with `policy` for every other destination.
    `rules=False`: it never reads the scope rules recorded."""
    ctx = worker_ctx(tmp_path, role, worker_id=worker_id, mode=mode)
    ctx.scope = scope_check("host 10.0.0.1", out=out, rules=ctx.store if rules else None)
    ctx.scope_unknown = policy
    return ctx


def scope_call(tmp_path, pod, role: str = "handler", **ctx_kw: Any) -> Callable[..., Any]:
    """`call(tool, **arguments)` of a worker of `role` over `pod`, whose scope declares 10.0.0.1 alone."""
    return caller(mcp_over(scope_ctx(tmp_path, role, **ctx_kw), pod))


def ran(call: Callable[..., Any], pod: DirPod, command: str) -> None:
    """`command` through the exec tool of `call` reaches the pod, as the one command it ran."""
    before = len(pod.ran)
    tool_text(call("exec", command=command))
    assert pod.ran[before:] == [command], command


def refusal(check: Callable[..., Any], /, *args: Any, **kw: Any) -> str | None:
    """The reason `check(*args, **kw)` is refused with; None when it passes."""
    try:
        check(*args, **kw)
    except ToolRefused as e:
        return str(e)
    return None


def refused_reason(check: Callable[..., Any], /, *args: Any, **kw: Any) -> str:
    """As `refusal`; fails when the check passes."""
    reason = refusal(check, *args, **kw)
    assert reason is not None, "the check passed"
    return reason


def helper_ctx(tmp_path, role: str, scope_item: str, *, type_: str = "lab", mode: str = "ctf",
               items: tuple[str, ...] = ()) -> WorkerContext:
    """A helper session's context (`<role>-1`): its own session row and no handler's."""
    st = seeded_store(tmp_path / role, (scope_item, *items), type_=type_, mode=mode)
    st.runs.upsert_session(worker_id=f"{role}-1", role=role, binding="b", session_id="x", status="working",
                           scope_item=scope_item)
    return _context(f"{role}-1", role, scope_item, st)


def scaffolded(root, *, type_: str = "lab", mode: str | None = "supervised", scope_in: tuple[str, ...] = (),
               unknown_hosts: str | None = None, seed: str | None = None, **doc_keys: Any) -> Path:
    """An engagement directory as `magi new` scaffolds it, which names no checklist unless `doc_keys` gives one. With
    `seed` its ledger holds that coverage row and the handler `worker:w1` on it."""
    d = new_engagement(root, "e", type_, mode=mode)
    with edit_doc(d) as doc:
        if scope_in:
            doc["scope"] = {"in": [{"kind": "host", "value": v} for v in scope_in],
                            **({"unknown_hosts": unknown_hosts} if unknown_hosts else {})}
        doc.update({"checklists": [], **doc_keys})
    if seed:
        with EventStore(d) as st:
            seed_rows(st, seed)
            spawn(st, seed, worker_id="worker:w1")
    return d


def context_of(d: Path, role: str, worker_id: str = "w1", *, store: EventStore | None = None, cfg: dict | None = None,
               scope_item: str | None = "10.0.0.5", **kw: Any) -> WorkerContext:
    """The context a coordinator-run worker of `role` gets over engagement directory `d`; `kw` goes to
    `worker_context`."""
    store = store or EventStore(d)
    eff = effective_in(store, frozen_cfg())
    return worker_context(eff.eng, eff.work, eff.owner, cfg or frozen_cfg(), store, d, worker_id=worker_id, role=role,
                          scope_item=scope_item, container="magi-test-pod",
                          skills=real_skills(), **kw)
