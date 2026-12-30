"""The author families the reviewer dispatch leaves out (`coordinator/review_dispatch.py`): the gate that asks about them,
the key that turns the exclusion off, and a document each round of which another family wrote."""

from fixtures.coordinator import (
    DELIV,
    SI,
    FakeRuntime,
    _closing,
    coordinator,
    handback,
    lab,
    reviewed,
    run_coordinator,
    verdicts_on,
)
from fixtures.frozen import frozen_cfg

from magi.config import defaults as D
from magi.coordinator import gate_kinds as GK
from magi.coordinator import policy as P
from magi.state import EventStore


def test_a_family_gate_names_the_families_its_decision_answers(tmp_path):
    s = EventStore(lab(tmp_path))
    for subject in (SI, "https://app.box.htb:8443/", "writeup.md"):
        for families in ({"zai"}, {"mistral", "zai"}):
            s.apply(GK.family_gate(SI, subject, families, "leave them unreviewed"))
        gates = GK.family_gates(s.state, SI, subject)
        assert all(GK.kind_of(g) is GK.FAMILY for g in gates)
        assert sorted(sorted(GK.asked_families(g)) for g in gates) == [["mistral", "zai"], ["zai"]]
    s.apply(GK.question_gate(SI, "which port?"))
    assert [GK.asked_families(g) for g in s.state["gates"]["open"] if GK.QUESTION.of(g)] == [frozenset()]


def test_an_unset_exclusion_key_excludes_the_authors_family_and_false_lifts_it():
    cfg = frozen_cfg()
    del cfg["coordinator"]["reviewer_exclude_author_family"]
    assert D.coordinator(cfg, "reviewer_exclude_author_family") is True
    assert P.author_families(cfg, ["glm", None, "sonnet"]) == {"zai", "anthropic"}
    cfg["coordinator"]["reviewer_exclude_author_family"] = False
    assert P.author_families(cfg, ["glm", "sonnet"]) == set()


def _rewritten(tmp_path, reviewers: list[tuple[str, str]], **kw):
    """sonnet writes each first round and its revision is refused, so mistral-large writes it; writeup.md is sent back
    once. `reviewers` collects (document, binding) of each deliverable review."""
    sent: list[str] = []

    def script(role, call):
        if role == "handler":
            return handback("ok", coverage_verdict="clean")
        if role == "reporter":
            revise = call["objective"].startswith("Revise")
            return {"status": "refusal", "error": "blocked"} if revise and call["binding"] == "sonnet" else handback("wrote")
        if "Deliverable" not in call["objective"]:
            return _closing(role, call)
        [doc] = reviewed([call])
        reviewers.append((doc, call["binding"]))
        if doc == "writeup.md" and not sent:
            sent.append(doc)
            return verdicts_on(call, {doc: ("revise", "fix the title")})
        return verdicts_on(call)
    d = lab(tmp_path)
    return d, coordinator(d, FakeRuntime(script), DELIV, **kw)


def _writeup_reviews(d):
    return [(x.get("author"), x.get("reviewer"), x["verdict"]) for x in EventStore(d).state["deliverable_reviews"]
            if x["artifact"].endswith("/writeup.md")]


def test_a_rewritten_document_is_reviewed_outside_the_family_of_every_reporter_that_wrote_a_round_of_it(tmp_path):
    """The second round's review excludes anthropic (sonnet) and mistral (mistral-large), so it runs on glm."""
    reviewers: list[tuple[str, str]] = []
    d, c = _rewritten(tmp_path, reviewers)
    assert run_coordinator(c) == "done"
    assert _writeup_reviews(d) == [("sonnet", "mistral-large", "revise"), ("mistral-large", "glm", "accept")]
    assert [b for doc, b in reviewers if doc == "writeup.md"] == ["mistral-large", "glm"]
    log = (d / "coordinator.log").read_text().splitlines()
    assert any("review of writeup.md on glm" in x and "anthropic, mistral excluded" in x for x in log)
