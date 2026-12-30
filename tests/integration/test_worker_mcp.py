"""Worker-MCP hub end to end: a real MCP client over streamable HTTP against a throwaway Exegol container."""
import asyncio
import threading
from pathlib import Path

import pytest
from fixtures.ledger_seed import init_event, seed, spawn

from magi.exec.service import ExecService
from magi.mcp.hub import WorkerHub, running
from magi.mcp.worker import WorkerContext
from magi.skills.service import SkillsService
from magi.state import EventStore
from magi.state import rows as RW

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture(scope="module")
def box(docker_client, exegol_image):
    c = docker_client.containers.run(exegol_image, entrypoint=["sleep", "infinity"], detach=True, name="magi-test-mcp",
                                     labels={"source": "magi-test"}, auto_remove=True, init=True)
    c.exec_run(["mkdir", "-p", "/workspace"])
    yield c
    c.remove(force=True)


@pytest.fixture(scope="module")
def hub(box, docker_client, tmp_path_factory):
    d = tmp_path_factory.mktemp("eng")
    store = EventStore(d, create=True)
    store.apply(init_event("lab", "mcp", mode="ctf"))
    seed(store, "h1")
    spawn(store, "h1", worker_id="worker:w1")
    svc = ExecService(box.name, client=docker_client, soft_limit=3, poll=0.2)
    handbacks: list = []
    ctx = WorkerContext(worker_id="w1", role="handler", scope_item="h1", store=store, exec=svc,
                        skills=SkillsService(ROOT / "content" / "skills"),
                        on_handback=lambda w, s: handbacks.append((w, s)),
                        no_helper=lambda role: None)
    hub = WorkerHub(ctx, port=0)           # port=0: the OS picks a free port, no cross-suite collisions
    serving = running(hub)
    loop = asyncio.new_event_loop()
    th = threading.Thread(target=loop.run_forever, daemon=True)
    th.start()
    asyncio.run_coroutine_threadsafe(serving.__aenter__(), loop).result(timeout=30)
    yield {"url": hub.url, "store": store, "handbacks": handbacks, "ctx": ctx}
    asyncio.run_coroutine_threadsafe(serving.__aexit__(None, None, None), loop).result(timeout=30)
    loop.call_soon_threadsafe(loop.stop)
    th.join(timeout=5)


def _call(url, name, args):
    from mcp import ClientSession
    from mcp.client.streamable_http import streamable_http_client
    from mcp.types import TextContent

    async def go():
        async with streamable_http_client(url) as (r, w), ClientSession(r, w) as s:
            await s.initialize()
            res = await s.call_tool(name, args)
            text = "\n".join(c.text for c in res.content if isinstance(c, TextContent))
            return res.is_error, text
    return asyncio.run(go())


def _tools(url):
    from mcp import ClientSession
    from mcp.client.streamable_http import streamable_http_client

    async def go():
        async with streamable_http_client(url) as (r, w), ClientSession(r, w) as s:
            await s.initialize()
            return sorted(t.name for t in (await s.list_tools()).tools)
    return asyncio.run(go())


def test_handler_tool_surface(hub):
    tools = _tools(hub["url"])
    assert "exec" in tools and "record_attempt" in tools and "gate_request" in tools and "handback" in tools
    assert "emit" not in tools
    assert "verdict" not in tools and "write_deliverable" not in tools


def test_exec_and_files_through_mcp(hub):
    err, out = _call(hub["url"], "exec", {"command": "echo hi from pod; id -u"})
    assert not err and "hi from pod" in out and "done exit=0" in out
    err, out = _call(hub["url"], "write_file", {"path": "recon/a.txt", "content": "x=1\n"})
    assert not err and out == "/workspace/recon/a.txt"
    err, out = _call(hub["url"], "read_file", {"path": "recon/a.txt"})
    assert not err and out == "x=1\n"
    err, out = _call(hub["url"], "read_file", {"path": "/etc/passwd"})
    assert not err and out.startswith("REFUSED:") and "outside" in out


def test_long_command_returns_job(hub):
    err, out = _call(hub["url"], "exec", {"command": "sleep 6; echo late"})
    assert not err and "running" in out.splitlines()[0]
    jid = out.split("[job ")[1].split()[0]
    err, out = _call(hub["url"], "job_wait", {"job_id": jid, "max_seconds": 15})
    assert not err and "done exit=0" in out and "late" in out


def test_ledger_tools(hub):
    store = hub["store"]
    err, out = _call(hub["url"], "record_attempt", {"facet": "auth"})
    assert not err and "attempt h1 'auth' 1/5" in out
    err, out = _call(hub["url"], "record_attempt", {"scope_item": "other", "facet": "auth"})
    assert not err and out.startswith("REFUSED:") and "owns 'h1'" in out
    err, out = _call(hub["url"], "record_attempt", {"facet": "auth", "outcome": "progress"})
    assert not err and out.startswith("REFUSED:") and "outcome: Input should be 'achieved'" in out
    xml = '<nmaprun><host><status state="up"/><address addr="10.0.0.9" addrtype="ipv4"/><ports><port protocol="tcp" portid="80"><state state="open"/><service name="http"/></port></ports></host></nmaprun>'
    _call(hub["url"], "write_file", {"path": "recon/scan.xml", "content": xml})
    err, out = _call(hub["url"], "ingest_file", {"path": "recon/scan.xml", "format": "nmap-xml"})
    assert not err and not out.startswith(("REFUSED", "ERROR")) and RW.hosts(store.map)[0]["host"] == "10.0.0.9"
    err, out = _call(hub["url"], "gate_request", {"kind": "state-change", "next_step": "write a file on the target"})
    assert not err and out.startswith("parked") and store.state["gates"]["open"][0]["kind"] == "state-change"
    err, out = _call(hub["url"], "skill_load", {"name": "web-recon"})
    assert not err and out.startswith("# skill: web-recon")
    err, out = _call(hub["url"], "spawn_helper", {"role": "scout", "task": "sweep"})
    assert not err and out == "h1|scout-1"
    err, out = _call(hub["url"], "handback", {"summary": "done", "coverage_verdict": "clean"})
    assert not err and hub["handbacks"][-1][1]["coverage_verdict"] == "clean"
    assert store.verify()
