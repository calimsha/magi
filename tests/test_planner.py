"""The planner: its answers' extraction and validation, the brief intake, its binding chain, its system prompt and a run
with a fake planner."""
import asyncio
import json
from pathlib import Path
from typing import Literal

import pytest
from fixtures.content import CONTENT, SKILLS, write_skill
from fixtures.coordinator import (
    CFG,
    DELIV,
    FakePlanner,
    FakeRuntime,
    coordinator,
    handback,
    handler_script,
    lab,
    run_coordinator,
)
from fixtures.engyaml import engagement, role_chain
from fixtures.ledger_seed import hops, on_a_line, planned, seed
from fixtures.profiles import profiles
from fixtures.runtime import fake_hub  # noqa: F401  (autouse: an in-memory hub serves the tools)
from pydantic import BaseModel, Field

from magi.coordinator.planner import LlmPlanner, extract_json
from magi.engagement.intake import BriefIntake
from magi.exec.pipelines import load_pipelines
from magi.runtime.base import DriverError
from magi.runtime.prompt import build_system_prompt
from magi.skills.service import SkillsService
from magi.state import EventStore
from magi.state.metrics import metrics

CHAIN = [CFG["roles"]["planner"]["binding"], *CFG["roles"]["planner"]["fallback"]]


def test_extract_json_variants():
    assert extract_json('Sure: {"a": 1}') == {"a": 1}
    assert extract_json('```json\n{"a": {"b": [1, 2]}}\n```\ntrailing') == {"a": {"b": [1, 2]}}
    assert extract_json('note {"x": "}", "y": "{"} end') == {"x": "}", "y": "{"}
    with pytest.raises(ValueError):
        extract_json("no json here")


class AnswersRt:
    """A planner runtime answering each planner turn with the next scripted answer (an exception: the turn fails)."""
    def __init__(self, answers, skills_root=SKILLS):
        self.answers, self.asked, self.systems, self.bindings = list(answers), [], [], []
        self.cfg = CFG
        self.content_dir = CONTENT
        self.skills = SkillsService(skills_root)

    async def run_planner(self, eng_dir, *, binding_name, system_prompt, text):
        self.asked.append(text)
        self.systems.append(system_prompt)
        self.bindings.append(binding_name)
        answer = self.answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return answer


def _no_answers() -> AnswersRt:
    """A runtime whose every binding of the planner chain gives no answer."""
    return AnswersRt([DriverError(f"no answer on {b}") for b in CHAIN])


def _intake(**fields) -> str:
    """The planner's brief intake answer: a goal, `fields` adding to it."""
    return json.dumps({"goals": [{"text": "The one lab host is tested."}], **fields})


def _planner(rt, d, log=lambda m: None) -> LlmPlanner:
    return LlmPlanner(rt, d, log=log)


def _coordinator(d, planner, script=lambda role, call: {}, **kw):
    """A coordinator on `d` whose workers answer `script` (default: nothing), asking `planner`."""
    return coordinator(d, FakeRuntime(script), planner=planner, **kw)


def _ask(method, *args, type_="lab", **kw):
    """One planner call (`p.intake`, `p._ask`) for an engagement of the pair `type_`, with its profiles."""
    return asyncio.run(method(engagement(type_), *profiles(type_), *args, **kw))


def _carries(asked, token):
    """The retry (`asked[1]`) carries the validation error that names `token`; the first ask did not."""
    return token in asked[1] and token not in asked[0]


def test_llm_planner_retries_once_on_invalid_answer(tmp_path):
    rt = AnswersRt(['{"credentials": [{"username": "admin"}]}', _intake()])     # the first: a credential with no secret
    got = _ask(_planner(rt, tmp_path).intake, "the brief")
    assert isinstance(got, BriefIntake) and len(got.goals) == 1
    assert len(rt.asked) == 2 and _carries(rt.asked, "credentials.0.secret")
    assert _ask(_planner(AnswersRt(["garbage", "still garbage"]), tmp_path).intake, "the brief") is None


def test_the_intake_is_handed_the_brief_whole_the_bans_and_what_each_scan_does_and_names_no_scan_there_is_not(tmp_path):
    """An intake ban that names a pipeline there is not is asked for again."""
    eng = engagement("client").model_copy(deep=True)
    eng.roe.prohibited = ["No scans by night."]
    ban = {"sentence": "No scans by night.", "pipelines": ["ext-scan"], "whole": False}
    rt = AnswersRt([_intake(bans=[ban]), _intake(bans=[{**ban, "pipelines": ["ext-ports"]}])])
    got = asyncio.run(_planner(rt, tmp_path).intake(eng, *profiles("client"), "x" * 100_000 + " the last word"))
    assert got is not None and got.bans[0].pipelines == ["ext-ports"] and _carries(rt.asked, "'ext-scan' is no pipeline")
    assert "the last word" in rt.asked[0] and "- No scans by night." in rt.asked[0]
    for name, p in load_pipelines().items():
        assert on_a_line(rt.asked[0], f"- {name} ", p.contacts, p.words), name


def test_a_planner_binding_with_no_answer_is_logged_and_the_next_binding_answers(tmp_path):
    """A planner turn that times out (or is refused, or its session fails) is a logged miss, and the planner chain's
    next binding is asked; only when every binding gave nothing does the call answer nothing, with a line naming them."""
    timeout = DriverError("planner turn on opus ended without an answer (cancelled: turn timeout after 600s)")
    rt, logs = AnswersRt([timeout, _intake()]), []
    got = _ask(_planner(rt, tmp_path, logs.append).intake, "the brief")
    assert isinstance(got, BriefIntake) and len(got.goals) == 1
    assert rt.bindings == CHAIN[:2]                                     # the primary, then the first fallback
    assert any("turn timeout after 600s" in m for m in logs)
    rt2, logs2 = _no_answers(), []
    assert _ask(_planner(rt2, tmp_path, logs2.append).intake, "the brief") is None
    assert rt2.bindings == CHAIN and any(all(b in m for b in CHAIN) for m in logs2)   # one line names every binding tried


def _corpus(root: Path) -> Path:
    """Two skills of one family: alpha-recon with two references, alpha-method with none."""
    write_skill(root, "alpha-recon", "Maps the alpha surface. Then more detail.",
                refs={r: f"# {r}\n" for r in ("spider", "lookup")})
    write_skill(root, "alpha-method", "Routes alpha work to its skills.")
    return root


def test_the_planner_system_prompt_lists_each_skill_with_its_first_sentence_and_reference_names(tmp_path):
    """The planner names a skill and the references a stage is given, so its system prompt carries per skill the exact
    name, the description's first sentence and the reference stems (read live), identical across calls."""
    corpus = _corpus(tmp_path / "skills")
    rt = AnswersRt([_intake()] * 3, skills_root=corpus)
    p = _planner(rt, tmp_path)
    _ask(p.intake, "the brief")
    _ask(p.intake, "the brief")
    first, second = rt.systems
    assert first == second                                              # cache-friendly while the corpus is unchanged
    lines = first.splitlines()
    recon, method = (next(ln for ln in lines if name in ln) for name in ("alpha-recon", "alpha-method"))
    assert "Maps the alpha surface" in recon and "Then more detail" not in recon     # the description's first sentence
    assert recon.index("lookup") < recon.index("spider")                              # its references, sorted
    assert "Routes alpha work to its skills" in method and "lookup" not in method and "spider" not in method
    (corpus / "alpha-recon" / "references" / "vhosts.md").write_text("# vhosts\n")
    _ask(p.intake, "the brief")
    assert "vhosts" in next(ln for ln in rt.systems[2].splitlines() if "alpha-recon" in ln)


def test_a_worker_system_prompt_carries_skill_names_by_family_not_the_planner_catalogue(tmp_path):
    system = build_system_prompt(CONTENT, "handler", engagement(), *profiles("lab"),
                                 SkillsService(_corpus(tmp_path / "skills")))
    assert "alpha-method" in system and "alpha-recon" in system
    assert "Maps the alpha surface" not in system and "spider" not in system


def test_coordinator_uses_planner(tmp_path):
    """Each row starts on the stage the planner recorded for it; a hand-back with no next stage and no verdict leaves no
    plan, so the row runs that stage again."""
    d = lab(tmp_path, hosts=("10.0.0.1", "10.0.0.2"))
    objectives: list[tuple[str, str]] = []

    def handler(call):
        first = not any(si == call["scope_item"] for si, _ in objectives)
        objectives.append((call["scope_item"], call["objective"]))
        if first:
            return handback("found a credential reference")       # ambiguous: no verdict, no next step
        return handback("stage two done", coverage_verdict="clean")

    store = seed(d, "10.0.0.1", "10.0.0.2")
    for si in ("10.0.0.1", "10.0.0.2"):
        planned(store, si, objective=f"planned first stage for {si}", stop_condition="stage done", skill="web-recon")
    script, _ = handler_script(handler)
    fp = FakePlanner()
    c = _coordinator(d, fp, script, files=DELIV)
    assert run_coordinator(c) == "done"
    assert fp.calls == ["intake"]
    assert sorted(objectives) == sorted([(si, f"planned first stage for {si}") for si in ("10.0.0.1", "10.0.0.2")] * 2)
    st = EventStore(d)
    stamped = [(e["scope_item"], e.get("staged") is not None) for e in st.log.events(kinds=("handler.spawn",))]
    assert sorted(stamped) == [("10.0.0.1", False), ("10.0.0.1", True), ("10.0.0.2", False), ("10.0.0.2", True)]
    assert all(r["state"] == "covered" for r in st.state["coverage"])


def test_the_planner_runs_on_the_engagements_own_planner_chain(tmp_path):
    """engagement.yaml's roles.planner (binding and fallback) is the chain the planner asks, not harness.yaml's."""
    d = lab(tmp_path)
    role_chain(d, "planner", "glm", "sonnet")
    rt = AnswersRt([DriverError("no answer on glm"), _intake()])
    p = _planner(rt, d)
    _coordinator(d, p)
    assert isinstance(_ask(p.intake, "the brief"), BriefIntake) and rt.bindings == ["glm", "sonnet"]


class _Change(BaseModel):
    action: Literal["add", "drop"]
    reason: str = Field(min_length=3, max_length=300)


class _Changes(BaseModel):
    """A planner answer whose strings have a length limit."""
    changes: list[_Change]


def test_an_over_length_planner_string_is_truncated_not_a_failed_answer(tmp_path):
    """A reason past its 300-character limit: the answer stands, the reason cut to fit with an ellipsis last, one log
    line naming the field, no second ask. An answer with any other validation error is still asked again."""
    long = "the reused key opens the second host " * 11                         # 407 characters
    answer = json.dumps({"changes": [{"action": "add", "reason": long}, {"action": "drop", "reason": "static"}]})
    rt, logs = AnswersRt([answer]), []
    got = _ask(_planner(rt, tmp_path, logs.append)._ask, "Name the changes.", "- 10.0.0.5", _Changes)
    assert got is not None and len(rt.asked) == 1
    assert got.changes[0].reason == long[:299] + "…" and got.changes[1].reason == "static"
    assert len(logs) == 1 and "changes.0.reason" in logs[0]
    both = json.dumps({"changes": [{"action": "remove", "reason": long}]})
    rt2 = AnswersRt([both, answer])
    assert _ask(_planner(rt2, tmp_path)._ask, "Name the changes.", "- 10.0.0.5", _Changes)
    assert len(rt2.asked) == 2 and _carries(rt2.asked, "changes.0.action")


def test_a_planner_question_moved_to_the_next_binding_is_one_fallback_hop(tmp_path):
    """A planner binding that gives no answer and the chain's next one that does: one typed `fallback` hop from the
    first to the second, counted as one fallback hop in the run metrics."""
    d = lab(tmp_path)
    rt = AnswersRt([DriverError("planner turn on opus ended without an answer (refusal)"), _intake()])
    p = _planner(rt, d)
    _coordinator(d, p)
    assert isinstance(_ask(p.intake, "the brief"), BriefIntake)
    st = EventStore(d)
    first, second = rt.bindings
    assert hops(st) == [("fallback", first, second)]
    assert "planner" in st.state["hops"][0]["reason"]
    assert metrics(st)["hops"]["fallback"] == 1
