"""The operator's word on an accepted finding (`finding rate`, `finding send-back`): given through the registry on a
run that ended and on a live one, then what the coordinator's passes, the ledger and the engagement directory make
of it. The coordinator and the ledger are real; the sessions are scripted."""
import asyncio
import hashlib
from collections.abc import Callable
from pathlib import Path

import pytest
from fixtures.commands import operator_ctx
from fixtures.coordinator import (
    DELIV,
    SI,
    FakeRuntime,
    _closing,
    calls_of,
    handback,
    lab,
    own_cfg,
    run_to_end,
    verdict,
)
from fixtures.engyaml import amend_engagement
from fixtures.heartbeat import live_heartbeat
from fixtures.ledger_seed import ret, spawn
from fixtures.pod import KeptFiles
from fixtures.tuned import revise_rounds

from magi.commands import CommandError, execute
from magi.state import EventStore

DRAFT = f"/workspace/findings/{SI}-weak-config.md"
PROMOTED = f"findings/{SI}-weak-config.md"
FIRST, SECOND = "# weak config\nGET /admin\n", "# weak config\nGET /admin?all=1\n"
WHY = "show that a session with no login reads it"


def _word(d: Path, slug: str, **args: str) -> str:
    with EventStore(d) as s:
        return execute(operator_ctx(d, s), slug, args)


def _log(d: Path, *kinds: str) -> list[dict]:
    with EventStore(d, readonly=True) as s:
        assert s.verify()
        return s.log.events(kinds=kinds)


def _finding(d: Path) -> dict:
    with EventStore(d, readonly=True) as s:
        [f] = s.state["findings"]
        return dict(f)


def _ratings(text: str) -> list[str]:
    """The ratings the review blocks of a promoted draft state."""
    return [ln.split()[1] for ln in text.splitlines() if ln.startswith("Severity: ")]


class Rig:
    """One host whose handler drafts one finding. Each review answers the next of `said` (verdict, severity or None),
    the last one again; a revise stage writes `after`; `meanwhile` runs as each session is about to answer."""

    def __init__(self, tmp_path: Path, *said: tuple[str, str | None], severity: str = "low", after: str = SECOND) -> None:
        self.d = lab(tmp_path)
        self.files = KeptFiles(self.d, DELIV)
        self.said, self.severity, self.after = said, severity, after
        self.judged: list[tuple[str, bool]] = []
        self.revised: list[str] = []
        self.next: Callable[[dict], dict] = lambda call: handback("ok", coverage_verdict="clean")
        self.meanwhile: Callable[[str, dict], None] = lambda role, call: None

    def _script(self, role: str, call: dict) -> dict:
        self.meanwhile(role, call)
        if role == "reviewer" and call["review_copies"]:
            [(key, copy)] = call["review_copies"].items()
            v, sev = self.said[min(len(self.judged), len(self.said) - 1)]
            self.judged.append((self.files[copy], "Confirm" in call["objective"]))
            return {"verdicts": [verdict(key, v, f"review {len(self.judged)}") | ({"severity": sev} if sev else {})]}
        if role != "handler":
            return _closing(role, call)
        if call["objective"].startswith("Revise "):
            self.revised.append(call["objective"])
            self.files[DRAFT] = self.after
            return handback("revised", drafts_pending=[DRAFT])
        if DRAFT not in self.files:
            self.files[DRAFT] = FIRST
            return self.first()
        return self.next(call)

    def first(self) -> dict:
        found = {"kind": "finding.add", "title": "weak config", "severity": self.severity, "draft": DRAFT, "artifact": DRAFT,
                 "scope_item": SI, "root_cause": "weak-config"}
        return handback("drafted", emit=[found], drafts_pending=[DRAFT], coverage_verdict="clean")

    def run(self) -> FakeRuntime:
        rt = FakeRuntime(self._script)
        roles = own_cfg(rt)["roles"]
        roles["reviewer"] = {**roles["reviewer"], "binding": "mistral-large", "fallback": ["glm", "opus"]}
        assert run_to_end(self.d, rt, self.files) == "done"
        return rt


def test_a_rating_after_the_run_is_one_value_everywhere_and_the_next_close_out_writes_the_documents_again(tmp_path):
    rig = Rig(tmp_path, ("accept", "low"))
    rig.run()
    d = rig.d
    assert _ratings((d / PROMOTED).read_text()) == ["low"]
    said = _word(d, "finding-rate", finding="F-001", severity="medium", reason="it lists every user")
    f = _finding(d)
    assert (f["severity"], f["review"], f["promoted"]) == ("medium", "accept", True) and "it lists every user" in f["note"]
    text = (d / PROMOTED).read_text()
    assert text.startswith(FIRST) and _ratings(text) == ["medium"] and "review 1" in text
    assert "was low" in said
    for doc in ("analysis.md", "writeup.md", "debrief.md"):
        assert doc in said and (d / doc).read_text().startswith("> **NOT CURRENT**")
    _word(d, "finding-rate", finding="F-001", severity="high", reason="and their hashes")
    assert _ratings((d / PROMOTED).read_text()) == ["high"]
    assert (d / "writeup.md").read_text().count("NOT CURRENT") == 1                     # marked once
    rig.said = (("accept", None),)
    rig.run()
    assert not any("NOT CURRENT" in (d / doc).read_text() for doc in ("analysis.md", "writeup.md", "debrief.md"))
    assert _finding(d)["severity"] == "high" and "high" in (d / "debrief.md").read_text()


@pytest.mark.security
@pytest.mark.parametrize(("slug", "more", "now"), [("finding-rate", {"severity": "medium"}, "medium"),
                                                   ("finding-send-back", {}, "not accepted")])
def test_r3_a_document_written_before_the_operators_word_is_published_as_not_current(tmp_path, slug, more, now):
    """R3: he gives his word while the reporters write, so both documents say they are not current. The debrief is
    written after it, and the next close-out writes the documents again."""
    rig, said = Rig(tmp_path, ("accept", "low")), []

    def word(role: str, call: dict) -> None:
        if role == "reporter" and not said:
            said.append(_word(rig.d, slug, finding="F-001", reason=WHY, **more))
    rig.meanwhile = word
    rig.run()
    assert said and "writeup.md" not in said[0]
    for doc in ("analysis.md", "writeup.md"):
        text = (rig.d / doc).read_text()
        assert text.startswith("> **NOT CURRENT**") and text.count("NOT CURRENT") == 1
    debrief = (rig.d / "debrief.md").read_text()
    assert not debrief.startswith(">") and f"NOT CURRENT (F-001 was low and is {now})" in debrief
    rig.run()
    assert not any("NOT CURRENT" in (rig.d / doc).read_text() for doc in ("analysis.md", "writeup.md", "debrief.md"))


@pytest.mark.security
def test_r3_a_reviewer_who_sends_an_accepted_finding_back_withdraws_its_promotion(tmp_path):
    """R3: the first reviewer accepted a high finding and it was promoted; its confirmer sends it back. It counts as
    promoted no more, from the revise stage on, though the file stays."""
    rig = Rig(tmp_path, ("accept", "high"), ("revise", None), ("reject", None), severity="high")
    stood: list[dict] = []
    rig.meanwhile = lambda role, call: stood.extend([_finding(rig.d)] if call["objective"].startswith("Revise ") else [])
    rig.run()
    [promoted], [_, back, _] = _log(rig.d, "finding.promote"), _log(rig.d, "finding.review")
    assert promoted["seq"] < back["seq"] and (back["verdict"], back["confirms"]) == ("revise", True)
    assert [(f["review"], f["promoted"]) for f in stood] == [("revise", False)]
    assert not _finding(rig.d)["promoted"] and (rig.d / PROMOTED).read_text().startswith(FIRST)


@pytest.mark.security
@pytest.mark.parametrize("says", ["accept", "revise"])
def test_r3_a_verdict_of_a_review_that_began_before_the_operator_sent_the_finding_back_does_not_answer_him(tmp_path, says):
    """R3: a reviewer already working on a later version read nothing of his reason, so its verdict is not recorded
    and the version is judged again with his note."""
    rig = Rig(tmp_path, ("accept", "low"), (says, None), ("accept", None))
    rig.run()
    _word(rig.d, "reopen", target=SI)

    def again(call: dict) -> dict:
        rig.files[DRAFT] = SECOND
        return handback("rewritten", drafts_pending=[DRAFT], coverage_verdict="clean")
    briefs: list[str] = []

    def word(role: str, call: dict) -> None:
        if role == "reviewer" and call["review_copies"]:
            briefs.append(call["extra"])
            if len(briefs) == 1:
                _word(rig.d, "finding-send-back", finding="F-001", reason=WHY)
    rig.next, rig.meanwhile = again, word
    rig.run()
    assert [text for text, _ in rig.judged] == [FIRST, SECOND, SECOND]
    assert [WHY in b for b in briefs] == [False, True] and not rig.revised
    assert [(e["actor"], e["verdict"]) for e in _log(rig.d, "finding.review")] == [
        ("coordinator", "accept"), ("operator", "revise"), ("coordinator", "accept")]
    assert (rig.d / PROMOTED).read_text().startswith(SECOND)


def test_a_finding_sent_back_on_a_row_whose_last_session_the_operator_cancelled_is_worked_once_he_reopens_it(tmp_path):
    rig = Rig(tmp_path, ("accept", "low"))
    rig.run()
    with EventStore(rig.d) as s:
        spawn(s, SI, worker_id="worker:w9", revise=True, stage="aside")
        s.apply({"kind": "handler.end", "scope_item": SI, "how": "cancel", "reason": "enough"}, actor="operator")
        ret(s, SI, ending="cancelled", cause="operator")
    said = _word(rig.d, "finding-send-back", finding="F-001", reason=WHY)
    assert f"/reopen {SI}" in said and "next run" not in said
    rig.run()
    assert not rig.revised and _finding(rig.d)["review"] == "revise"
    _word(rig.d, "reopen", target=SI)
    rig.run()
    [told] = rig.revised
    assert WHY in told and _finding(rig.d)["review"] == "accept"


@pytest.mark.parametrize(("phase", "when"), [("working", "in this run"), ("settling", "in this run"), ("draining", "next run"),
                                             ("closing", "next run")])
def test_the_receipt_of_a_send_back_names_the_run_whose_session_works_it(tmp_path, phase, when):
    d = _held(tmp_path)
    live_heartbeat(d, "running", phase=phase)
    said = _word(d, "finding-send-back", finding="F-001", reason=WHY)
    assert [x for x in ("in this run", "next run") if x in said] == [when]


@pytest.mark.security
def test_r3_the_confirmation_of_a_finding_the_operator_rated_is_held_outside_both_families_and_keeps_his_severity(tmp_path):
    """R3: a rating is no second review, so a finding raised to high is still confirmed, outside the writer's and the
    first reviewer's families, and the confirmer's lower rating does not replace his."""
    rig = Rig(tmp_path, ("accept", "low"), ("accept", "medium"))
    rig.run()
    assert "second review" in _word(rig.d, "finding-rate", finding="F-001", severity="high", reason="it lists every user")
    rig.run()
    assert rig.judged == [(FIRST, False), (FIRST, True)]
    first, _, confirmed = _log(rig.d, "finding.review")
    assert first["reviewer"] == "mistral-large" != confirmed["reviewer"] and confirmed["confirms"]
    f = _finding(rig.d)
    assert (f["severity"], f["confirmation"], f["reviewer"]) == ("high", "confirmed", "mistral-large")
    assert set(_ratings((rig.d / PROMOTED).read_text())) == {"high"}


def test_a_review_that_comes_back_to_the_version_the_operator_rated_keeps_his_severity(tmp_path):
    """The operator rates the finding and sends it back, and its session hands the same text back; the reviewer rates
    it low again. A later version is the reviewer's to rate."""
    rig = Rig(tmp_path, ("accept", "low"), after=FIRST)
    rig.run()
    _word(rig.d, "finding-rate", finding="F-001", severity="medium", reason="it lists every user")
    _word(rig.d, "finding-send-back", finding="F-001", reason=WHY)
    rig.run()
    assert rig.judged == [(FIRST, False)] * 2 and _finding(rig.d)["severity"] == "medium"
    assert _ratings((rig.d / PROMOTED).read_text()) == ["medium"]
    rig.after = SECOND
    _word(rig.d, "finding-send-back", finding="F-001", reason=WHY)
    rig.run()
    assert rig.judged[2:] == [(SECOND, False)] and _finding(rig.d)["severity"] == "low"


@pytest.mark.security
@pytest.mark.parametrize("last", ["accept", "reject"])
def test_r3_a_finding_sent_back_is_accepted_and_promoted_no_more_until_its_next_version_is_judged(tmp_path, last):
    """R3: accept and promotion are withdrawn at once and what shipped says so; the next run revises the draft with
    his note, and only a version its new review accepts ships."""
    rig = Rig(tmp_path, ("accept", "low"), (last, None))
    rig.run()
    said = _word(rig.d, "finding-send-back", finding="F-001", reason=WHY)
    assert "next run" in said and SI in said
    f = _finding(rig.d)
    assert (f["review"], f["promoted"]) == ("revise", False) and "reviewer" not in f
    assert (rig.d / PROMOTED).read_text().startswith("> **NOT CURRENT**")
    assert (rig.d / "writeup.md").read_text().startswith("> **NOT CURRENT**")
    rig.run()
    [told] = rig.revised
    assert WHY in told and "operator" in told
    assert rig.judged == [(FIRST, False), (SECOND, False)]
    f, text = _finding(rig.d), (rig.d / PROMOTED).read_text()
    assert (f["review"], f["promoted"]) == (last, last == "accept")
    assert text.startswith(SECOND) if last == "accept" else text.startswith("> **NOT CURRENT**")


def test_a_finding_sent_back_while_its_row_works_is_revised_and_judged_in_the_same_run(tmp_path):
    rig = Rig(tmp_path, ("accept", "low"))
    d = rig.d
    first = rig.first
    rig.first = lambda: {**first(), "handback": {"summary": "drafted", "drafts_pending": [DRAFT],
                                                 "next_objective": "look at the panel"}}
    said: list[str] = []

    def later(call: dict) -> dict:
        if not said:
            said.append(_word(d, "finding-send-back", finding="F-001", reason=WHY))
            return handback("looked", next_objective="look at the login")
        return handback("ok", coverage_verdict="clean")
    rig.next = later
    rt = FakeRuntime(rig._script)

    class Accepted:
        """Holds the row's second session until the first review is recorded."""
        async def wait(self) -> None:
            while len(calls_of(rt, "handler")) > 1 and not _log(d, "finding.review"):
                await asyncio.sleep(0.005)
    rt.block[SI] = Accepted()           # type: ignore[assignment]
    assert run_to_end(d, rt, rig.files) == "done"
    assert said and "in this run" in said[0]
    objectives = [c["objective"] for c in calls_of(rt, "handler")]
    assert len(objectives) == 4 and WHY in objectives[3]        # its queued stage first (`order.steps`), then the revision
    spawn, closed = _log(d, "handler.spawn")[3], _log(d, "coverage.close")
    assert spawn["revise"] and all(e["seq"] > spawn["seq"] for e in closed)              # before the row closes
    assert [text for text, _ in rig.judged] == [FIRST, SECOND] and _finding(d)["review"] == "accept"
    assert (d / PROMOTED).read_text().startswith(SECOND)


def test_the_operator_sends_back_past_the_reviewers_rounds_and_the_next_reviewer_decides(tmp_path):
    rig = Rig(tmp_path, ("revise", None), ("accept", None), ("revise", None), ("accept", None))
    revise_rounds(1)
    rig.run()
    assert _finding(rig.d)["revise_rounds"] == 1
    _word(rig.d, "finding-send-back", finding="F-001", reason=WHY)
    rig.after = SECOND + "again\n"
    rig.run()
    assert len(rig.revised) == 2
    given = [(e["actor"], e["verdict"]) for e in _log(rig.d, "finding.review")]
    assert given[:3] == [("coordinator", "revise"), ("coordinator", "accept"), ("operator", "revise")]
    assert ("coordinator", "revise") not in given[3:]                                   # its reviewers' rounds are used


def _held(tmp_path: Path) -> Path:
    """F-001 accepted with its instance F-001.1 and F-002 pending, each draft of a version the ledger holds."""
    d = lab(tmp_path)
    with EventStore(d) as s:
        s.apply({"kind": "coverage.seed", "items": [SI]})
        for i, (name, root, site) in enumerate((("a", "one", "x.py:f"), ("b", "one", "y.py:g"), ("c", "two", "z.py:h"))):
            draft = f"findings/{SI}-{name}.md"
            s.apply({"kind": "finding.add", "title": name, "severity": "low", "draft": draft, "artifact": draft, "scope_item": SI,
                     "root_cause": root, "fix_site": site})
            sha = hashlib.sha256(name.encode()).hexdigest()
            s.apply({"kind": "draft.version", "scope_item": SI, "draft": draft, "draft_sha": sha, "writers": ["b"], "owed": True})
            if i < 2:
                s.apply({"kind": "finding.review", "id": ("F-001", "F-001.1")[i], "verdict": "accept", "reviewer": ("glm", "opus")[i],
                         "draft": draft, "draft_sha": sha})
    return d


def test_an_instance_is_rated_and_never_sent_back_and_no_word_is_taken_on_what_no_review_accepted(tmp_path):
    d = _held(tmp_path)
    said = _word(d, "finding-rate", finding="F-001.1", severity="high", reason="this one is reachable from outside")
    with EventStore(d, readonly=True) as s:
        f = s.state["findings"][0]
        [inst] = s.instances.get("F-001", ["F-001.1"])
        assert (f["severity"], f["draft_severity"], inst["severity"], inst["status"]) == ("high", "low", "high", "holds")
        assert (f["reviewer"], inst["reviewer"]) == ("glm", "opus") and s.verify()
    assert "F-001 is high" in said
    before = len(_log(d))
    for slug, args in (("finding-send-back", {"finding": "F-001.1"}), ("finding-send-back", {"finding": "F-002"}),
                       ("finding-rate", {"finding": "F-002", "severity": "high"}),
                       ("finding-rate", {"finding": "F-009", "severity": "high"})):
        with pytest.raises(CommandError, match=args["finding"]):
            _word(d, slug, **args, reason=WHY)
    with pytest.raises(CommandError, match="reason"):
        _word(d, "finding-send-back", finding="F-001")
    assert len(_log(d)) == before


@pytest.mark.security
def test_r3_a_rating_stands_on_the_proof_the_operators_command_read(tmp_path):
    """R3: the finding is recorded with another proof between what the command reads and what it records. The accept
    is withdrawn by then, and the rating does not bring it back."""
    d = _held(tmp_path)

    def recorded() -> dict:                     # the command reads harness.yaml between the two
        with EventStore(d) as s:
            f = s.state["findings"][0]
            s.apply({"kind": "finding.add", "id": "F-001", "title": f["title"], "severity": "low", "draft": f["draft"],
                     "artifact": f["draft"], "scope_item": SI, "root_cause": "one", "fix_site": "x.py:f",
                     "proof": {"kind": "exec_marker", "ref": "job-9", "marker": "uid=0(root)"}})
        return {}
    with EventStore(d) as s, pytest.raises(CommandError, match="no longer cites"):
        ctx = operator_ctx(d, s)
        ctx.cfg = recorded
        execute(ctx, "finding-rate", {"finding": "F-001", "severity": "medium", "reason": WHY})
    with EventStore(d, readonly=True) as s:
        f = s.state["findings"][0]
        assert (f["review"], f["severity"]) == ("pending", "low")


@pytest.mark.security
def test_r2_a_severity_the_proof_floor_covers_needs_a_checked_proof_from_the_operator_too(tmp_path):
    """R2: at or above the floor no finding stands on a claim, whoever rates it."""
    d = _held(tmp_path)
    amend_engagement(d, roe=lambda was: {**(was or {}), "proof_floor": "high"})
    with pytest.raises(CommandError, match="checked proof"):
        _word(d, "finding-rate", finding="F-001", severity="high", reason=WHY)
    _word(d, "finding-rate", finding="F-001", severity="medium", reason=WHY)
    with EventStore(d, readonly=True) as s:
        assert s.state["findings"][0]["severity"] == "medium"
