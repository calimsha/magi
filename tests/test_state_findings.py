"""Findings and their drafts in the ledger: identity by draft then artifact, the rating and the binding a review
leaves, a deliverable's reviews and their rounds, and a fix site's normal form."""

from fixtures.ledger_seed import (
    finding_event,
    instanced,
    mk,
    refused,
    reopened,
    seed,
    spawn,
)

from magi.state.findings import fmt_finding, numbered, review_rounds


def test_a_reviews_severity_rides_only_on_an_accept_and_replays_as_the_findings_rating(tmp_path):
    """An accept carrying a severity rates the finding and one without keeps the rating; a revise or reject
    carrying one is refused, nothing recorded."""
    s = mk(tmp_path)
    seed(s, "h1")
    s.apply({"kind": "finding.add", "title": "rpc overflow", "severity": "low", "draft": "findings/h1-rpc.md",
             "artifact": "evidence/h1-rpc.txt", "scope_item": "h1"})
    s.apply({"kind": "finding.review", "id": "F-001", "verdict": "revise", "note": "no auth state"})
    for verdict in ("revise", "reject"):
        refused(s, {"kind": "finding.review", "id": "F-001", "verdict": verdict, "severity": "critical"},
                match="only on an accept")
    assert (s.state["findings"][0]["review"], s.state["findings"][0]["severity"]) == ("revise", "low")
    s.apply({"kind": "finding.review", "id": "F-001", "verdict": "accept", "note": "pre-auth heap write",
             "severity": "critical"})
    s.apply({"kind": "finding.review", "id": "F-001", "verdict": "accept"})
    f = s.state["findings"][0]
    assert (f["severity"], f["review"], f["revise_rounds"], f["note"]) == ("critical", "accept", 1, "pre-auth heap write")
    s.rebuild()
    assert list(instanced(s).values()) == [f] and s.verify()
    reopened(s, tmp_path, readonly=True)


def test_a_finding_shows_the_binding_of_its_latest_review_and_nothing_extra_without_one(tmp_path):
    """The reviewer a verdict records is the finding's `reviewer`, on the line the debrief prints; a finding reviewed
    without one carries no such field and its line is unchanged."""
    s = mk(tmp_path)
    seed(s, "h1")
    for n in ("a", "b"):
        s.apply({"kind": "finding.add", "title": f"flaw {n}", "severity": "low", "draft": f"findings/h1-{n}.md",
                 "artifact": f"evidence/h1-{n}.txt", "scope_item": "h1", "root_cause": f"rc-{n}"})
    s.apply({"kind": "finding.review", "id": "F-001", "verdict": "accept", "reviewer": "glm-5"})
    s.apply({"kind": "finding.review", "id": "F-002", "verdict": "accept"})
    a, b = s.state["findings"]
    assert a["reviewer"] == "glm-5" and "reviewer" not in b
    assert " by glm-5" in fmt_finding(a) and " by " not in fmt_finding(b)
    s.rebuild()
    assert s.state["findings"] == [a, b] and s.verify()


def test_a_detached_draft_folded_in_again_is_the_same_instance_on_the_proof_and_hosts_the_accept_judged(tmp_path):
    """The instance keeps the proof that accept judged, the hosts recorded since and the finding id it held while
    detached, which no later finding takes."""
    s = mk(tmp_path)
    s.apply({"kind": "scope.add", "section": "in", "entry_kind": "cidr", "value": "10.0.0.0/24", "source": "engagement.yaml"})
    seed(s, "10.0.0.5")
    s.apply({"kind": "map.upsert_host", "host": "10.0.0.7"})
    first, second = ({"kind": "evidence_file", "ref": f"evidence/{n}.txt", "marker": "uid=0(root)"} for n in ("one", "two"))
    s.apply(finding_event("10.0.0.5", "a", "no-auth"))
    s.apply(finding_event("10.0.0.5", "b", "no-auth", proof=first))
    s.apply({"kind": "finding.review", "id": "F-001", "verdict": "accept", "reviewer": "glm"})
    s.apply({"kind": "finding.review", "id": "F-001.1", "verdict": "accept", "reviewer": "opus"})
    s.apply({"kind": "finding.review", "id": "F-001.1", "verdict": "detach", "reviewer": "sonnet"})
    s.apply(finding_event("10.0.0.5", "b", "another", proof=second, hosts=["10.0.0.7"]))
    assert [f["id"] for f in s.state["findings"]] == ["F-001", "F-002"]
    s.apply({"kind": "finding.review", "id": "F-002", "verdict": "accept", "duplicate_of": "F-001", "reviewer": "gpt-sol"})
    [inst] = instanced(s)["F-001"]["instances"]
    assert (inst["id"], inst["status"], inst["merged_from"]) == ("F-001.1", "holds", "F-002")
    assert (s.state["findings"][0]["reviewer"], inst["reviewer"]) == ("glm", "gpt-sol")
    assert inst["proof"] == second and inst["hosts"] == ["10.0.0.7"]
    s.apply(finding_event("10.0.0.5", "c", "a-third"))
    assert [f["id"] for f in s.state["findings"]] == ["F-001", "F-003"] and s.verify()


def test_a_finding_is_its_draft_and_its_artifact_is_the_evidence(tmp_path):
    """A finding recorded with its artifact alone is joined by a draft at that path; a draft outside
    `findings/<file>.md` is refused."""
    s = mk(tmp_path)
    seed(s, "h1")
    base = {"kind": "finding.add", "severity": "high", "artifact": "evidence/h1-dump.txt", "scope_item": "h1"}
    s.apply({**base, "title": "sqli", "draft": "findings/h1-sqli.md"})
    s.apply({**base, "title": "idor", "draft": "/workspace/findings/h1-idor.md"})
    s.apply({**base, "title": "sqli again", "draft": "/workspace/findings/h1-sqli.md"})
    s.apply({"kind": "finding.add", "title": "old", "severity": "low", "artifact": "findings/h1-old.md"})
    s.apply({**base, "title": "old", "draft": "findings/h1-old.md"})
    rows = {f["id"]: f for f in s.state["findings"]}
    assert [(i, f.get("draft")) for i, f in rows.items()] == [
        ("F-001", "findings/h1-sqli.md"), ("F-002", "/workspace/findings/h1-idor.md"), ("F-003", "findings/h1-old.md")]
    assert rows["F-001"]["container_artifact"] == rows["F-002"]["container_artifact"] == "evidence/h1-dump.txt"
    for bad in ("handlers/h1-notes.md", "findings/h1/writeup.md", "findings/h1-sqli.txt"):
        refused(s, {**base, "title": "writeup", "draft": bad}, match="finding draft")
    assert s.verify()


def test_deliverable_review_is_a_coordinator_event_shown_in_the_views(tmp_path):
    s = mk(tmp_path)
    seed(s, "h1")
    spawn(s, "h1", worker_id="worker:w1")
    dr = {"kind": "deliverable.review", "artifact": "/workspace/writeup.md", "round": 1, "verdict": "revise",
          "note": "mechanism invented", "author": "glm", "reviewer": "sonnet"}
    refused(s, {**dr, "actor": "worker:w1"}, match="coordinator-only")
    refused(s, {**dr, "verdict": "maybe"}, match="verdict")
    s.apply(dr)
    s.apply({**dr, "round": 2, "verdict": "accept", "note": None})
    st = s.state
    assert [(d["round"], d["verdict"]) for d in st["deliverable_reviews"]] == [(1, "revise"), (2, "accept")]
    assert st["findings"] == []
    assert s.verify()


def test_a_deliverable_review_is_numbered_as_its_own_documents_round_across_close_outs():
    """A document's nth review is its round n whatever round was recorded, and the count of rounds is the most one
    document went through."""
    def reviews(*rows):
        return [{"artifact": f"/workspace/{name}", "round": rnd, "verdict": verdict} for name, rnd, verdict in rows]
    whole = reviews(("a.md", 1, "revise"), ("b.md", 1, "accept"), ("a.md", 2, "accept"),
                    ("a.md", 3, "accept"), ("b.md", 3, "revise"), ("b.md", 4, "accept"))
    own = reviews(("b.md", 1, "accept"), ("a.md", 1, "revise"), ("a.md", 2, "accept"),
                  ("b.md", 2, "revise"), ("a.md", 3, "accept"), ("b.md", 3, "accept"))
    for dr in (whole, own):
        assert sorted((d["artifact"][-4:], n, d["verdict"]) for n, d in numbered(dr)) == [
            ("a.md", 1, "revise"), ("a.md", 2, "accept"), ("a.md", 3, "accept"),
            ("b.md", 1, "accept"), ("b.md", 2, "revise"), ("b.md", 3, "accept")]
        assert review_rounds(dr) == 3
    assert numbered([]) == [] and review_rounds([]) == 0


def test_a_fix_sites_normal_form_folds_case_a_leading_dot_slash_and_the_paths_separators():
    """Two fix sites are compared in one normal form: lower case, the path with `/` for `\\`, without `./`, a doubled
    `/` or `x/..`; the function keeps its qualifier or route, and a one-token site without `:` is a path."""
    from magi.state.fold.findings import fix_site_form
    same = ["inc/_db.inc:connectCompany", "./inc/_db.inc:connectcompany", "INC/_DB.INC:CONNECTCOMPANY",
            "inc//_db.inc:connectCompany", "inc\\_db.inc:connectCompany", ".\\inc\\_db.inc:connectCompany",
            "inc/lib/../_db.inc:connectCompany", " ./inc/./_db.inc:ConnectCompany "]
    assert {fix_site_form(x) for x in same} == {"inc/_db.inc:connectcompany"}
    assert fix_site_form("src/Parser.cpp:Parser::parse") == "src/parser.cpp:parser::parse"
    assert fix_site_form("./routes/users.js:/Login") == "routes/users.js:/login"
    assert fix_site_form("./Login.PHP") == "login.php"
    assert fix_site_form("inc/_db.inc:connectCompany") != fix_site_form("inc/_db.inc:connectCompanies")
