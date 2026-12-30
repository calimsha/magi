"""Every tool each session role is served, called once through the session's app with arguments built from its input
schema, on a row of the seeded engagement. Asserted (`docs/security.md` I1, I2): the call returns a result or a
refusal, never an exception, and what it records is admitted by the kinds table and stamped with its session.
The pod is an in-memory stand-in: a call that reaches what it does not model stops there and is not judged.
The conformance probe's role (`probe`) is not called."""
from __future__ import annotations

import asyncio
import logging
import shutil
from pathlib import Path
from typing import Any

import pytest
from fixtures.assistant import ScriptedRt, called
from fixtures.content import real_skills
from fixtures.ledger_seed import helper_session, private
from fixtures.paths import R5, head, recorded, seeded_root, unadmitted
from fixtures.planner_session import _direct, _tools, _turn
from fixtures.pod import VncPod
from fixtures.runtime import fake_hub  # noqa: F401 -- the planner's turn is served from the in-memory hub
from fixtures.worker import context_of, mcp_over, tools_of

from magi.config.schema import roles
from magi.coordinator import directives as DR
from magi.mcp import registry
from magi.mcp.worker import build_worker_mcp
from magi.state import EventStore
from magi.state.tracks import row_kind

SAID = "the session's note, given for the check"
HELD = {"handler": "handler-1"}                 # the session the seeded engagement runs on R5, by role

# An argument whose value no schema gives, by its name: what it names in the seeded engagement or the pod.
BY_NAME: dict[str, Any] = {
    "command": "id", "commands": "id", "path": "/workspace/notes.md", "files": "/workspace/notes.md",
    "file": "poc.zip", "name": "lab-methodology", "skill": "lab-methodology", "job_id": "j-1", "helper_id": "scout-9",
    "url": "https://nvd.nist.gov/vuln/detail/CVE-2021-44228", "cve_id": "CVE-2021-44228", "repo": R5,
    "target": R5, "row": R5, "rows": R5, "host": R5, "deadend": "DE-1", "goal": "G-1", "ids": "FT-1", "facet": "FT-1",
    "hops": 1, "assets": "app.box1.lab", "seed": "10.0.0.5/32", "pipeline": "int-ports",
    "cypher": "MATCH (n) RETURN n LIMIT 1", "cred": "evidence/provided/alice.password", "kind": "state-change",
    "root_cause": "anonymous-ftp-write",
}
PLANNER: dict[str, Any] = {"command": "/note the planner's note"}   # the planner's `propose` takes a console line


def _instance(schema: dict[str, Any], name: str, defs: dict[str, Any], names: dict[str, Any]) -> Any:
    """A value `schema` admits for argument `name`: its first choice, the value `names` holds for a string, 1 for a
    number, false, the one item an array of the item it holds, an object of its required members."""
    if "$ref" in schema:
        return _instance(defs[schema["$ref"].rsplit("/", 1)[-1]], name, defs, names)
    if "anyOf" in schema:
        return _instance(next(s for s in schema["anyOf"] if s.get("type") != "null"), name, defs, names)
    if "enum" in schema:
        return schema["enum"][0]
    kind = schema.get("type")
    if kind == "object":
        req = schema.get("required", [])
        return {k: _instance(v, k, defs, names) for k, v in schema.get("properties", {}).items() if k in req}
    if kind == "array":
        return [_instance(schema.get("items", {}), name, defs, names)]
    if kind in ("integer", "number"):
        return names[name] if isinstance(names.get(name), int) else max(1, schema.get("minimum", 1))
    if kind == "boolean":
        return False
    return str(names.get(name, SAID))


def _arguments(schema: dict[str, Any], names: dict[str, Any]) -> dict[str, Any]:
    return _instance({**schema, "type": "object"}, "", schema.get("$defs", {}), names)


@pytest.fixture(scope="module")
def template(tmp_path_factory) -> Path:
    root = tmp_path_factory.mktemp("tools") / "engagements"
    return seeded_root(root)


def _engagement(tmp_path: Path, template: Path) -> Path:
    root = tmp_path / "engagements"
    shutil.copytree(template.parent.parent, root)
    return root / "labs" / "box1"


def _pod() -> VncPod:
    """The pod a session's calls reach: a workspace holding its notes, every script answered."""
    pod = VncPod()
    pod.files[pod._p("/workspace/notes.md")] = "the row's notes\n"
    return pod


WORKERS = [(role, tool) for role in roles("session") if role not in ("planner", "probe")
           for tool in sorted(registry.served(role, "live", settles=False))]     # a picked lead's scout: test_lead_settle


class _Raised(logging.Handler):
    """The calls a session's context logged as raising. Where the stand-in pod fell short (a method it lacks, an
    answer `magi/exec/` cannot read) they are counted apart, in `pod`."""

    def __init__(self, pod: Any) -> None:
        super().__init__(logging.ERROR)
        self.stand_in = pod
        self.raised: list[str] = []
        self.pod: list[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        e = record.exc_info[1] if record.exc_info else None
        tb = e.__traceback__ if e is not None else None
        while tb is not None and tb.tb_next is not None:
            tb = tb.tb_next
        at = tb.tb_frame.f_code.co_filename if tb is not None else ""
        pod = getattr(e, "obj", None) is self.stand_in or "/magi/exec/" in at
        (self.pod if pod else self.raised).append(record.getMessage())


@pytest.mark.security
@pytest.mark.tool_bug                                        # its pod has not every method; `_Raised` tells that from a bug
@pytest.mark.parametrize(("role", "tool"), WORKERS)
def test_every_worker_tool_answers_and_records_its_sessions_stamped_records_the_table_admits(tmp_path, template,
                                                                                               role, tool):
    """I2: a tool's records are of kinds their writer may record and carry the session's worker, role and row."""
    d = _engagement(tmp_path, template)
    wid = HELD.get(role, f"{role}-1")
    with EventStore(d) as s:
        assert row_kind(s.state, R5) == "live"
        if role not in HELD:
            helper_session(s, role, R5, wid)
    store = EventStore(d)
    ctx = context_of(d, role, wid, store=store, scope_item=R5)
    pod = _pod()
    mcp = mcp_over(ctx, pod)
    schema = tools_of(mcp)[tool].input_schema
    after = head(d)
    raised = _Raised(pod)
    logging.getLogger("magi.mcp.worker").addHandler(raised)
    try:
        result = asyncio.run(asyncio.wait_for(mcp.call_tool(tool, _arguments(schema, BY_NAME)), 30))
    finally:
        logging.getLogger("magi.mcp.worker").removeHandler(raised)
        store.close()
    assert raised.raised == []
    assert result is not None
    mine = recorded(d, after)
    assert unadmitted(mine) == []
    stamp = {"session": ctx.actor, "role": role, "row": R5}
    assert [e["kind"] for e in mine if e["actor"] == ctx.actor and e.get("stamp") != stamp] == []


@pytest.mark.parametrize("tool", sorted(registry.served("planner")))
def test_every_planner_tool_answers_through_a_turn_and_records_what_the_table_gives_the_planner(tmp_path, template,
                                                                                               tool):
    d = _engagement(tmp_path, template)
    st = EventStore(d)
    ctx, _call = _tools(st, d)
    schema = tools_of(build_worker_mcp(ctx))[tool].input_schema
    seen: list[str] = []
    after = head(d)
    rt = _direct(ScriptedRt({"opus": called((tool, _arguments(schema, {**BY_NAME, **PLANNER})), seen=seen)}),
                 *DR.TABLE)
    rt.skills = real_skills()
    _turn(rt, d, st)
    st.close()
    assert len(seen) == 1 and seen[0].strip(), "the turn called the tool once and read an answer"
    assert not seen[0].startswith("ERROR:"), seen[0]
    assert unadmitted(recorded(d, after)) == []
    with private(d) as s:
        assert s.verify()
