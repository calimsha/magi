"""A stage's material (GLOSSARY): a fresh session of any role holds it before its first call, from its first
message; a resumed session is given only what it does not hold; a file that cannot be carried whole says so in
its place."""
from __future__ import annotations

from pathlib import Path

import pytest
from fixtures.content import write_skill
from fixtures.runtime import (
    UNSENT,
    ScriptedSession,
    end,
    fake_hub,  # noqa: F401  (autouse: run_worker serves its MCP from an in-memory hub)
    guarded_runtime,
    run_worker,
    serve,
)
from fixtures.worker import async_text_caller

from magi.mcp.refusal import REFUSED
from magi.mcp.results import skill_attachment
from magi.mcp.worker import build_worker_mcp
from magi.runtime.prompt import MAX_SKILL_CHARS
from magi.runtime.request import Resume
from magi.skills.service import SkillsService
from magi.state import EventStore
from magi.state.runs import opened

ROW = "10.0.0.5"
FIRST, SECOND = "skill_ref('web-recon', 'first')", "skill_ref('web-recon', 'second')"
OTHER = "skill_load('web-auth')"


def _corpus(root: Path) -> SkillsService:
    write_skill(root, "web-recon", body="# Recon\nthe spine", refs={"first": "# First\nstep one", "second": "# Second\nstep two"})
    write_skill(root, "web-auth", body="# Auth\nthe other spine")
    return SkillsService(root)


@pytest.fixture
def rig(tmp_path, monkeypatch):
    """`run(role, *calls, **request)` runs a part of session `s-1` and gives (first prompt, each call's text);
    `held()` is the material its sessions row holds."""
    d, rt, made = guarded_runtime(tmp_path, monkeypatch)
    rt.skills = _corpus(tmp_path / "skills")

    def run(role: str, *calls: tuple[str, dict], **request) -> tuple[str, list[str]]:
        prompts: list[str] = []
        seen: list[str] = []

        async def step(session, text):
            prompts.append(text)
            call = async_text_caller(build_worker_mcp(made[-1]))
            for tool, kw in calls:
                seen.append(await call(tool, **kw))
            await call("handback", summary="settled")
            return end("handed back")
        serve(rt, lambda spec: ScriptedSession(step, session_id="s-1"))
        run_worker(rt, d, role, scope_item=ROW, worker_id=f"{role}-k", **request)
        return prompts[0], seen

    def held() -> list[tuple[str, str | None]] | None:
        with EventStore(d) as store:
            return opened(store.runs.session_for("s-1") or {})
    return run, held, (d, rt)


READ = ("read_file", {"path": "findings/x.md"})


@pytest.mark.tool_bug
@pytest.mark.parametrize(("role", "work"), [
    *((role, READ) for role in ("handler", "scout", "generator", "cve", "reviewer", "reporter")),
    ("screen", ("record_map", {"hosts": [{"host": ROW, "ports": ["80/tcp:http"]}]}))])
def test_a_session_of_any_role_holds_its_stages_material_before_its_first_call_which_runs(rig, role, work):
    run, held, (_, rt) = rig
    first, (said,) = run(role, work, skill="web-recon", skill_refs=["first", "web-auth"])
    assert skill_attachment(FIRST, "# First\nstep one") in first and "the spine" in first
    assert skill_attachment(OTHER, rt.skills.load("web-auth").strip()) in first and "step two" not in first
    assert not said.startswith(REFUSED)
    assert held() == [("web-auth", None), ("web-recon", None), ("web-recon", "first")]


@pytest.mark.tool_bug
def test_a_resumed_session_is_given_only_the_material_it_does_not_hold(rig):
    """Held: what its first message carried and what it opened itself."""
    run, held, _ = rig
    run("handler", ("skill_ref", {"skill": "web-recon", "name": "second.md"}), skill="web-recon", skill_refs=["first"])
    same, _ = run("handler", resume=Resume(session_id="s-1", kind="gate"), skill="web-recon", skill_refs=["first"])
    assert "step one" not in same and "the spine" not in same
    stage = {"skill": "web-recon", "skill_refs": ["first", "second", "web-auth"], "resume": Resume(session_id="s-1", kind="stage")}
    new, (said,) = run("handler", READ, **stage)
    assert "the other spine" in new and not said.startswith(REFUSED)
    assert not any(x in new for x in ("the spine", "step one", "step two"))
    again, _ = run("handler", **stage)
    assert "the other spine" not in again
    assert held() == [("web-auth", None), ("web-recon", None), ("web-recon", "first"), ("web-recon", "second")]


def test_a_session_whose_first_prompt_was_never_sent_holds_nothing_of_it(rig):
    _, held, (d, rt) = rig
    serve(rt, lambda spec: ScriptedSession(UNSENT, session_id="s-1"))
    run_worker(rt, d, "handler", scope_item=ROW, worker_id="handler-k", skill="web-recon", skill_refs=["first"])
    assert held() == []


def test_a_file_that_is_missing_unreadable_or_too_large_says_so_in_its_place(rig, tmp_path):
    """The rest of the material is carried beside it, and only what was carried counts as held."""
    run, held, _ = rig
    refs = tmp_path / "skills" / "web-recon" / "references"
    (refs / "gone.md").symlink_to(tmp_path / "nowhere.md")
    (refs / "binary.md").write_bytes(b"\xff\xfe not text")
    (refs / "large.md").write_text("x" * MAX_SKILL_CHARS + "the end")
    first, _ = run("handler", skill="web-recon", skill_refs=["gone", "binary", "large", "second"])
    places = [first.index(f"unavailable: skill_ref('web-recon', '{n}')") for n in ("gone", "binary")]
    assert places == sorted(places) and places[1] < first.index("skill_ref('web-recon', 'large')]") < first.index("step two")
    assert "the end" not in first and "skill_ref('web-recon', 'large') returns the whole file" in first
    assert held() == [("web-recon", None), ("web-recon", "large"), ("web-recon", "second")]
