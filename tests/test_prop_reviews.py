"""The marked tests of what ships (`docs/security.md`, R3): whole runs of a coordinator over a pod whose files
outlive it, killed after writes and run again; sessions answer by what the ledger and pod hold."""
from __future__ import annotations

import asyncio
import hashlib
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from fixtures.coordinator import (
    CFG,
    CLEAN,
    DELIV,
    SI,
    FakeRuntime,
    _closing,
    calls_of,
    decide,
    handback,
    lab,
    own_cfg,
    run_to_end,
    verdict,
)
from fixtures.kill import kills
from fixtures.ledger_seed import private
from fixtures.pod import KeptFiles

pytestmark = pytest.mark.security

DRAFT = f"/workspace/findings/{SI}-weak-config.md"
FIRST, SECOND = "# weak config\nGET /admin\n", "# weak config\nGET /admin?all=1\n"


class Until:
    """A hold of a session in flight until `cond` holds."""

    def __init__(self, cond: Callable[[], object]) -> None:
        self.cond = cond

    async def wait(self) -> None:
        while not self.cond():
            await asyncio.sleep(0.005)


def _log(d: Path, *kinds: str) -> list[dict]:
    with private(d) as s:
        return s.log.events(kinds=kinds or None)


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def _finding(d: Path) -> dict[str, Any]:
    with private(d) as s:
        assert s.verify()
        [f] = s.state["findings"]
        return f


# ---------------------------------------------------------------- R3: what ships was judged

def _proof(n: int) -> dict:
    return {"kind": "evidence_file", "ref": f"evidence/proof-{n}.txt", "marker": "uid=0(root)"}


def _found(n: int) -> dict:
    return {"kind": "finding.add", "title": "weak config", "severity": "low", "draft": DRAFT, "artifact": DRAFT,
            "scope_item": SI, "root_cause": "weak-config", "proof": _proof(n)}


def _rewriting(d: Path, second: str) -> tuple[FakeRuntime, KeptFiles]:
    """SI drafts FIRST, rewrites it as SECOND while the reviewer reads it, then records the finding on another proof;
    the reviewer accepts FIRST and answers `second` to SECOND."""
    files = KeptFiles(d, DELIV)

    def handed() -> int:
        return sum(e["ending"] == "handback" for e in _log(d, "handler.return"))

    def script(role: str, call: dict) -> dict:
        if role == "reviewer" and call["review_copies"]:
            read = {key: files[copy] for key, copy in call["review_copies"].items()}
            return {"verdicts": [verdict(key, "accept" if text == FIRST else second, f"read {_sha(text)}")
                                 for key, text in read.items()]}
        if role != "handler":
            return _closing(role, call)
        n = handed()
        if n == 0:
            files[DRAFT] = FIRST
            return handback("drafted", emit=[_found(1)], drafts_pending=[DRAFT], next_objective="look at the panel")
        if n == 1:
            files[DRAFT] = SECOND
            return handback("rewritten", next_objective="prove it again")
        return handback("proved", emit=[_found(2)], drafts_pending=[DRAFT], coverage_verdict="clean")
    rt = FakeRuntime(script)

    def ready() -> bool:
        reading, judged = any(c["review_copies"] for c in calls_of(rt, "reviewer")), bool(_log(d, "finding.review"))
        return {0: True, 1: reading or judged}.get(handed(), judged)
    rt.block[SI] = Until(ready)         # type: ignore[assignment]
    rt.role_block["reviewer"] = Until(lambda: files.get(DRAFT) != FIRST)        # type: ignore[assignment]
    return rt, files


def _sound(d: Path, second: str) -> None:
    """At any write: each verdict names the version its reviewer read, a new proof withdraws an accept, and only an
    accepted text has shipped."""
    said = {_sha(FIRST): "accept", _sha(SECOND): second}
    proof, standing = None, "pending"
    for e in _log(d, "finding.add", "finding.review"):
        if e["kind"] == "finding.review":
            assert e["verdict"] == said[e["draft_sha"]]
            standing = e["verdict"]
        elif e["proof"]["ref"] != proof:
            proof, standing = e["proof"]["ref"], "pending" if standing == "accept" else standing
    if proof is not None:
        f = _finding(d)
        assert f["review"] == standing and not (f["promoted"] and standing != "accept")
    for file in (d / "findings").glob("*.md"):
        text, _, review = file.read_text().partition("\n\n## Review\n")
        assert said[_sha(text + "\n")] == "accept" and review.startswith("Verdict: accept\n")


@pytest.mark.parametrize("second", ["accept", "reject"])
def test_r3_a_verdict_stands_on_the_version_and_the_proof_its_reviewer_read_through_a_kill_at_any_write(tmp_path, second):
    """R3: the verdict stays on the version read and another proof withdraws it; a run killed after a write ends as
    the live run does."""
    d = lab(tmp_path / "live")
    live = kills(d, tmp_path, lambda: run_to_end(d, *_rewriting(d, second)))

    def came(at: Path) -> tuple[str, bool]:
        _sound(at, second)
        return _finding(at)["review"], _finding(at)["promoted"]
    assert [e["draft_sha"] for e in _log(d, "finding.review")] == [_sha(FIRST), _sha(SECOND)]
    assert came(d) == (second, second == "accept") and list((d / "findings").glob("*.md"))
    after = [k.after for k in live]
    for k in live[after.index("finding.add"):after.index("reporter working")]:
        _sound(k.dir, second)
        assert run_to_end(k.dir, *_rewriting(k.dir, second)) == "done", k.after
        assert came(k.dir) == came(d), k.after


def test_r3_a_document_ships_as_its_review_accepted_it_or_under_a_banner_that_says_it_is_not(tmp_path):
    """R3: a document sent back at every round ships under a banner that says no review accepted it."""
    d = lab(tmp_path)

    def script(role: str, call: dict) -> dict:
        if role != "reviewer":
            return CLEAN if role == "handler" else _closing(role, call)
        [doc] = [f for f in DELIV if f in call["objective"]]
        return {"verdicts": [verdict(doc, "accept" if doc.endswith("analysis.md") else "revise", "it names no host")]}
    assert run_to_end(d, FakeRuntime(script)) == "done"
    assert (d / "analysis.md").read_text() == DELIV["/workspace/analysis.md"]
    sent_back = (d / "writeup.md").read_text()
    assert sent_back.startswith("> **") and sent_back.endswith(DELIV["/workspace/writeup.md"])


# ---------------------------------------------------------------- R3: no reviewer of the families that wrote it

OTHER = f"/workspace/findings/{SI}-open-share.md"
REFUSED = {"status": "refusal", "error": "safeguards flagged this message"}


def _runtime(script: Callable[[str, dict], dict], *reviewers: str, per_session: int = 5) -> FakeRuntime:
    """A runtime whose reviewer chain is `reviewers`, each session given `per_session` drafts at most."""
    rt = FakeRuntime(script)
    roles = own_cfg(rt)["roles"]
    roles["reviewer"] = {**roles["reviewer"], "binding": reviewers[0], "fallback": list(reviewers[1:]),
                         "max_drafts_per_session": per_session}
    return rt


def _family(binding: str) -> str:
    return CFG["bindings"][binding]["family"]


def _drafting(*drafts: str) -> dict:
    """The finding of each of `drafts`, each on a flaw of its own."""
    return {"emit": [{"kind": "finding.add", "title": d, "severity": "low", "draft": d, "artifact": d, "scope_item": SI,
                      "root_cause": Path(d).stem.removeprefix(f"{SI}-")} for d in drafts], "drafts_pending": list(drafts)}


@pytest.mark.parametrize("chain", [("glm", "mistral-large", "opus"), ("mistral-large", "glm", "sonnet"),
                                   ("opus", "mistral-large", "glm")])
def test_r3_a_reviewer_is_of_no_family_that_wrote_the_version_it_judges(tmp_path, chain):
    """R3: whoever wrote or rewrote a draft or document, its reviewer is of none of their families, whatever the
    chain's order."""
    d = lab(tmp_path)
    files, wrote, judged = KeptFiles(d, DELIV), dict[str, set[str]](), list[tuple[str, str]]()

    def script(role: str, call: dict) -> dict:
        if role == "reviewer" and call["review_copies"]:
            judged.extend((files[copy], call["binding"]) for copy in call["review_copies"].values())
            return {"verdicts": [verdict(k) for k in call["review_copies"]]}
        if role != "handler":
            return _closing(role, call)
        family = _family(call["binding"])
        if not wrote:
            files[DRAFT], wrote[FIRST] = FIRST, {family}
            return handback("drafted", next_objective="look at the panel", **_drafting(DRAFT))
        if family in wrote[FIRST]:
            return REFUSED
        files[DRAFT], wrote[SECOND] = SECOND, {*wrote[FIRST], family}
        return handback("rewritten", drafts_pending=[DRAFT], coverage_verdict="clean")
    rt = _runtime(script, *chain)
    assert run_to_end(d, rt, files) == "done"
    for doc in DELIV:
        reporters, reviewers = ({_family(c["binding"]) for c in calls_of(rt, role) if doc in c["objective"]}
                                for role in ("reporter", "reviewer"))
        assert reporters and reviewers and not reporters & reviewers, doc
    assert len(wrote[SECOND]) == 2 and SECOND in {text for text, _ in judged}
    assert not [(text, b) for text, b in judged if _family(b) in wrote[text]]


def _judges(d: Path) -> Callable[[str, dict], dict]:
    """A handler that hands two drafts back at once, a reviewer that accepts what it is given."""
    def script(role: str, call: dict) -> dict:
        if role == "reviewer" and call["review_copies"]:
            return {"verdicts": [verdict(k) for k in call["review_copies"]]}
        return handback("drafted", coverage_verdict="clean", **_drafting(DRAFT, OTHER)) if role == "handler" \
            else _closing(role, call)
    return script


def _alone(d: Path, per_session: int = 5) -> str:
    """An unattended run of `d` whose only reviewer is of the family that writes its drafts."""
    files = KeptFiles(d, DELIV)
    if DRAFT not in files:
        files[DRAFT], files[OTHER] = FIRST, SECOND
    return run_to_end(d, _runtime(_judges(d), "glm", per_session=per_session), files, wait_for_operator=False)


def _asked(d: Path) -> list[dict]:
    return [g for g in _log(d, "gate.open") if "author's family" in g["next_step"] and g["scope_item"] == SI]


def _reviews(d: Path) -> list[tuple[str, str, bool]]:
    """Each finding's draft and what its record says of its review, whether it shipped after it."""
    with private(d) as s:
        return sorted((f["draft"], f["review"], f["promoted"]) for f in s.state["findings"])


def test_r3_with_no_other_family_the_operator_is_asked_once_and_his_denial_accepts_nothing(tmp_path):
    """R3: with no reviewer outside the author's family one gate asks; denied, nothing is judged or ships."""
    d = lab(tmp_path)
    for _ in range(2):
        assert _alone(d) == "stopped" and len(_asked(d)) == 1 and not _log(d, "finding.review")
    decide(d, SI, "denied")
    assert _alone(d) == "done"
    assert len(_asked(d)) == 1 and not _log(d, "finding.review")
    assert _reviews(d) == [(f, "pending", False) for f in sorted((DRAFT, OTHER))] and not list((d / "findings").glob("*"))


def test_r3_an_approval_lets_the_authors_family_judge_once_whatever_write_a_kill_follows(tmp_path):
    """R3: the approval covers one draft; the other is asked about anew, through a kill after any write."""
    d = lab(tmp_path / "live")
    assert _alone(d, 1) == "stopped"
    decide(d, SI, "approved")
    live = kills(d, tmp_path, lambda: _alone(d, 1))
    assert (len(_log(d, "finding.review")), len(_asked(d))) == (1, 2)
    wrong = {}
    for k in live:
        _alone(k.dir, 1)
        if (came := (len(_log(k.dir, "finding.review")), len(_asked(k.dir)))) != (1, 2):
            wrong[k.dir.name, k.after] = came
    assert wrong == {}


@pytest.mark.parametrize("fell", ["reviewer", "handler"])
def test_r3_the_model_that_served_a_session_counts_and_not_the_one_its_binding_names(tmp_path, fell):
    """R3: a binding may fall back to a model it does not name, for a reviewer as for a writer."""
    d = lab(tmp_path)
    files = KeptFiles(d, DELIV)
    files[DRAFT] = FIRST
    elsewhere = {"served_model": CFG["bindings"]["glm" if fell == "reviewer" else "mistral-large"]["model"]}

    def script(role: str, call: dict) -> dict:
        if role == "reviewer" and call["review_copies"]:
            first = call["binding"] == "mistral-large"
            return {"verdicts": [verdict(k, "accept" if first else "reject") for k in call["review_copies"]],
                    **(elsewhere if first and fell == role else {})}
        if role != "handler":
            return _closing(role, call)
        return handback("drafted", coverage_verdict="clean", **_drafting(DRAFT)) | (elsewhere if fell == role else {})
    assert run_to_end(d, _runtime(script, "mistral-large", "opus"), files) == "done"
    assert [(e["reviewer"], e["verdict"]) for e in _log(d, "finding.review")] == [("opus", "reject")]


@pytest.mark.parametrize(("chain", "came"), [
    (("mistral-large", "glm", "opus"), ["mistral-large", "opus"]),
    (("mistral-large", "glm"), ["mistral-large"])], ids=["a third family", "none left"])
def test_r3_a_high_finding_is_confirmed_outside_the_families_that_wrote_and_accepted_it_or_says_it_is_not(
        tmp_path, chain, came):
    """R3: an accepted high finding is judged again outside both families; with none left it ships as unconfirmed and
    nobody is asked."""
    d = lab(tmp_path)
    files = KeptFiles(d, DELIV)
    files[DRAFT] = FIRST

    def script(role: str, call: dict) -> dict:
        if role == "reviewer" and call["review_copies"]:
            return {"verdicts": [verdict(k, reasoning=f"read by {call['binding']}") for k in call["review_copies"]]}
        drafted = _drafting(DRAFT)
        drafted["emit"][0]["severity"] = "high"
        return handback("drafted", coverage_verdict="clean", **drafted) if role == "handler" else _closing(role, call)
    assert run_to_end(d, _runtime(script, *chain), files) == "done"
    reviews = _log(d, "finding.review")
    assert [(e["reviewer"], e["confirms"]) for e in reviews] == [(b, b != came[0]) for b in came]
    assert {e["draft_sha"] for e in reviews} == {_sha(FIRST)} and not _asked(d)
    [shipped] = [f.read_text() for f in (d / "findings").glob("*.md")]
    assert shipped.startswith(FIRST) and all(f"read by {binding}" in shipped for binding in came)
    assert ("unconfirmed" in (d / "debrief.md").read_text()) is (len(came) == 1)


@pytest.mark.parametrize(("rated", "third"), [("low", "opus"), ("high", "gpt-sol")])
def test_r3_a_verdict_on_an_instance_leaves_the_findings_own_reviewer_out_of_its_confirmation(tmp_path, rated, third):
    """R3: a confirmation comes from neither the writer's family nor that of a reviewer whose accept the rating rests
    on."""
    d = lab(tmp_path)
    files, second = KeptFiles(d, DELIV), f"/workspace/findings/{SI}-weak-panel.md"
    files[DRAFT], files[second] = FIRST, SECOND

    def script(role: str, call: dict) -> dict:
        if role == "reviewer" and call["review_copies"]:
            silent = call["binding"] == "mistral-large" and any(key.endswith("weak-panel.md") for key in call["review_copies"])
            return handback("no verdict") if silent else {"verdicts": [verdict(k) for k in call["review_copies"]]}
        if role != "handler":
            return _closing(role, call)
        drafted = _drafting(DRAFT, second)
        for found, severity, site in zip(drafted["emit"], ("high", rated), ("app.py:show", "panel.py:show"), strict=True):
            found.update(severity=severity, root_cause="weak-config", fix_site=site)
        return handback("drafted", coverage_verdict="clean", **drafted)
    assert run_to_end(d, _runtime(script, "mistral-large", "opus", "gpt-sol", per_session=1), files) == "done"
    assert [(e["id"], e["reviewer"], e["confirms"]) for e in _log(d, "finding.review")] == [
        ("F-001", "mistral-large", False), ("F-001.1", "opus", False), ("F-001", third, True)]
    with private(d) as s:
        [f] = s.instances.attached(s.state["findings"])
    assert (f["reviewer"], f["confirmer"], f["instances"][0]["reviewer"]) == ("mistral-large", third, "opus")
