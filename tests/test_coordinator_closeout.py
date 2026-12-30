"""Close-out: the reporter's rounds, the review of each deliverable and the digest the reporter reads."""
from collections import Counter

import pytest
from fixtures.closeout_docs import _accepted, _pod_of, _reporter_sessions, _rounds, _session
from fixtures.coordinator import (
    DELIV,
    FakeRuntime,
    _clean_handler,
    calls_of,
    coordinator,
    deliverable_script,
    handback,
    lab,
    named_documents,
    reviewed,
    run_coordinator,
    run_to_end,
    verdicts,
    verdicts_on,
)
from fixtures.ledger_seed import chainlink, hops_of, on_a_line, seed

from magi.runtime.base import DriverError
from magi.state import EventStore
from magi.state.findings import findings


def _deliverable_verdicts(verdict, *reasons):
    """A deliverable review's answer: `verdict` on each of the deliverable documents, one per reason given."""
    return verdicts(*((f, verdict, why) for f, why in zip(DELIV, reasons)))


def test_closeout_revise_round_reruns_the_reporter_with_the_defects_and_promotes(tmp_path):
    """A revision session carries its own document's defects only; promotion happens once, at the end."""
    d = lab(tmp_path)
    script, deliverable_rounds = deliverable_script(
        _deliverable_verdicts("revise", "no exec summary", "missing scope section"),
        _deliverable_verdicts("accept", "fixed", "fixed"))
    rt = FakeRuntime(script)
    files = {**DELIV, "/workspace/findings/10.0.0.5-x.md": "# x\n", "/workspace/analysis.md": "# analysis (revised)\n",
             "/workspace/writeup.md": "# writeup (revised)\n"}    # the revised content must win over DELIV's placeholder text
    assert run_to_end(d, rt, files) == "done"

    # each document had a reporter session and a review of its own, then a revision and a second review
    assert _reporter_sessions(rt) == ["Revise /workspace/analysis.md", "Revise /workspace/writeup.md",
                                      "Write /workspace/analysis.md", "Write /workspace/writeup.md"]
    assert Counter(reviewed(deliverable_rounds)) == {"analysis.md": 2, "writeup.md": 2}
    # a first session's assignment carried the template/digest, a revision's its own document's defects verbatim
    assert not any("no exec summary" in x["extra"] for x in calls_of(rt, "reporter") if x["objective"].startswith("Write"))
    analysis, writeup = (_session(rt, "reporter", "Revise", n)["extra"] for n in ("analysis.md", "writeup.md"))
    assert "no exec summary" in analysis and "missing scope section" not in analysis
    assert "missing scope section" in writeup and "no exec summary" not in writeup
    # the ledger shows each document's revise round then its accept, one deliverable review each (no pseudo-finding)
    st = EventStore(d).state
    assert _rounds(d) == {n: [(1, "revise"), (2, "accept")] for n in ("analysis.md", "writeup.md")}
    sent_back = [x for x in st["deliverable_reviews"] if x["verdict"] == "revise"]
    assert sorted(x["note"] for x in sent_back) == ["missing scope section", "no exec summary"]
    assert all(x["reviewer"] for x in sent_back)
    assert not any(f["id"] == "deliverable" for f in st["findings"])
    # promotion happened once, at the end, of the revised files
    assert (d / "analysis.md").read_text() == "# analysis (revised)\n"
    assert (d / "writeup.md").read_text() == "# writeup (revised)\n"
    assert (d / "debrief.md").exists()


@pytest.mark.parametrize(("first", "second", "verdict"), [
    (verdicts("/workspace/notes.md"), {}, "unreviewed"),                              # a verdict on another file, then none
    (DriverError("reviewer session failed"), verdicts(*DELIV), "accept"),
    ({"status": "error", "error": "cancelled by the operator"}, verdicts(*DELIV), "accept")])
def test_a_deliverable_review_without_a_complete_verdict_is_retried_once_on_another_binding(tmp_path, first, second, verdict):
    """Such a review never accepts; a retry with no verdict either promotes the file under the UNREVIEWED banner."""
    d = lab(tmp_path)
    script, rounds = deliverable_script(first, second)
    rt = FakeRuntime(script)
    assert run_to_end(d, rt) == "done"
    for name in ("analysis.md", "writeup.md"):                # each document's review retried once, elsewhere
        mine = [r["binding"] for r in rounds if r["objective"].endswith(name)]
        assert len(mine) == 2 and mine[0] != mine[1]
    assert len(calls_of(rt, "reporter")) == 2                 # nothing for a reporter to fix
    reviews = EventStore(d).state["deliverable_reviews"]
    assert [x["verdict"] for x in reviews] == [verdict] * 2
    assert ("reviewer" not in reviews[0]) is (verdict == "unreviewed")
    for name, body in (("analysis.md", "a"), ("writeup.md", "w")):
        text = (d / name).read_text()
        assert text.startswith("> **UNREVIEWED DRAFT**") is (verdict == "unreviewed") and text.endswith(body)
    assert EventStore(d).verify()


def test_the_deliverable_review_walks_the_deliverable_role_and_runs_under_its_limits(tmp_path):
    """With no `roles.deliverable` it picks from the reviewer's chain."""
    d = lab(tmp_path / "own")
    script, rounds = deliverable_script(lambda call: verdicts_on(call))
    rt = FakeRuntime(script)
    c = coordinator(d, rt, DELIV)
    c.cfg["roles"]["deliverable"] = {"binding": "glm", "fallback": ["mistral-large"], "context_retire_tokens": 400000}
    assert run_coordinator(c) == "done"
    assert [(x["binding"], x["limits_of"]) for x in rounds] == [("glm", "deliverable")] * 2
    d = lab(tmp_path / "unset")
    script, rounds = deliverable_script(lambda call: verdicts_on(call))
    rt = FakeRuntime(script)
    assert run_to_end(d, rt) == "done"
    assert [(x["binding"], x["limits_of"]) for x in rounds] == [("mistral-large", "deliverable")] * 2
    assert "deliverable" not in rt.cfg["roles"]


def test_a_verdict_on_a_same_named_file_elsewhere_never_accepts_the_assigned_document(tmp_path):
    """A verdict names its document by its path under /workspace, never by its file name alone."""
    d = lab(tmp_path)
    decoy = verdicts(("findings/analysis.md", "accept", "reads well"), ("/workspace/writeup.md", "accept", "ok"))
    script, rounds = deliverable_script(decoy)
    assert run_to_end(d, FakeRuntime(script), {**DELIV, "/workspace/findings/analysis.md": "decoy"}) == "done"
    mine = [r["binding"] for r in rounds if r["objective"].endswith("/workspace/analysis.md")]
    assert len(mine) == 2 and mine[0] != mine[1]
    assert _rounds(d) == {"analysis.md": [(1, "unreviewed")], "writeup.md": [(1, "accept")]}
    text = (d / "analysis.md").read_text()
    assert text.startswith("> **UNREVIEWED DRAFT**") and text.endswith("a")


def test_a_reporter_that_ends_without_a_hand_back_has_not_written_the_deliverable(tmp_path):
    """The document is written again on the next binding before any review."""
    for last in ("handback", "no_handback"):
        d = lab(tmp_path / last)

        def script(role, call, last=last):
            if role == "reporter" and (last == "no_handback" or call["binding"] == "sonnet"):
                return {"status": "no_handback"}
            return _clean_handler(role, call)
        rt = FakeRuntime(script)
        assert run_to_end(d, rt) == "done"
        assert Counter(calls_of(rt, "reporter", "binding")) == {"sonnet": 2, "mistral-large": 2}
        assert [(h["from_binding"], h["binding"]) for h in hops_of(d, "fallback")] == [("sonnet", "mistral-large")] * 2
        reviews = calls_of(rt, "reviewer")
        dr = EventStore(d).state["deliverable_reviews"]
        if last == "handback":
            assert len(reviews) == 2 and [x["verdict"] for x in dr] == ["accept", "accept"]
        else:
            assert reviews == [] and [x["verdict"] for x in dr] == ["unreviewed", "unreviewed"]


def _ranked_ledger(tmp_path):
    """Two hosts: an accepted medium, an accepted critical with its affected address and a pending high draft;
    returns (engagement directory, runtime, coordinator)."""
    d = lab(tmp_path, hosts=("10.0.0.5", "10.0.0.6"))
    rt = FakeRuntime(_clean_handler)
    c = coordinator(d, rt, DELIV)
    s = c.store
    s.apply({"kind": "finding.add", "title": "anon ftp", "severity": "medium", "artifact": "findings/10.0.0.5-ftp.md",
             "scope_item": "10.0.0.5"})
    s.apply({"kind": "finding.add", "title": "rce", "severity": "critical", "artifact": "findings/10.0.0.6-rce.md",
             "scope_item": "10.0.0.6", "affected": "10.0.0.6:8443"})
    s.apply({"kind": "finding.add", "title": "draft", "severity": "high", "artifact": "findings/10.0.0.6-x.md"})
    for fid in ("F-001", "F-002"):
        s.apply({"kind": "finding.review", "id": fid, "verdict": "accept"})
    return d, rt, c


def test_the_reporters_digest_lists_the_accepted_findings_highest_severity_first_with_their_status(tmp_path):
    """An accepted critical no confirmation confirmed reads `unconfirmed`."""
    from magi.coordinator.closeout import _ledger_digest
    _d, _rt, c = _ranked_ledger(tmp_path)
    acc = _ledger_digest(c).split("Coverage verdicts:")[0]
    nd = "no proof, not demonstrated"
    assert (acc.index(f"F-002 [unconfirmed critical/open, {nd}] 10.0.0.6:8443")
            > acc.index("Present, effect not shown here"))
    assert acc.index("F-002 [unconfirmed critical/open") < acc.index(f"F-001 [medium/open, {nd}] 10.0.0.5")
    assert "F-003" not in acc


def test_closeout_records_deliverable_reviews_and_the_reporter_gets_ranked_real_findings(tmp_path):
    d, rt, c = _ranked_ledger(tmp_path)
    assert run_coordinator(c) == "done"
    st = EventStore(d).state
    dr = st["deliverable_reviews"]
    assert [(x["round"], x["verdict"], x["artifact"]) for x in dr] == [(1, "accept", "/workspace/analysis.md"),
                                                                       (1, "accept", "/workspace/writeup.md")]
    assert dr[0]["author"] and dr[0]["reviewer"]
    reporter_extra = calls_of(rt, "reporter", "extra")
    assert "F-002 [unconfirmed critical/open, no proof, not demonstrated]" in reporter_extra[0]
    assert [f["id"] for f in findings(st) if f.get("review") == "accept"] == ["F-001", "F-002"] and len(findings(st)) == 3
    assert (d / "debrief.md").exists()
    assert EventStore(d).verify()


def test_the_reporters_digest_lists_the_ledgers_chain_links_with_their_status(tmp_path):
    """In the chain's order; a link recorded again appears once with its last status."""
    from magi.coordinator.closeout import _ledger_digest
    d = lab(tmp_path)
    c = coordinator(d, FakeRuntime(_clean_handler), DELIV)
    s = c.store
    seed(s, "10.0.0.5")
    chainlink(s, {"kind": "chainlink", "from": "internet", "to": "10.0.0.5", "via": "anonymous ftp"})
    chainlink(s, {"kind": "chainlink", "from": "10.0.0.5", "to": "root@10.0.0.5", "via": "sudo", "status": "hypothesis"})
    chainlink(s, {"kind": "chainlink", "from": "10.0.0.5", "to": "root@10.0.0.5", "via": "sudo", "status": "confirmed",
             "credential": "evidence/svc.pw"})
    chainlink(s, {"kind": "chainlink", "from": "10.0.0.5", "to": "10.0.0.6", "via": "ssh key reuse", "status": "failed"})
    lines = _ledger_digest(c).splitlines()
    at = next(i for i, ln in enumerate(lines) if ln.startswith("Attack chain"))
    assert lines[at + 1:at + 4] == ["- 1. internet > 10.0.0.5 via anonymous ftp (finding F-001)",
                                    "- 2. 10.0.0.5 > root@10.0.0.5 via sudo (credential evidence/svc.pw) (finding F-001) [confirmed]",
                                    "- 3. 10.0.0.5 > 10.0.0.6 via ssh key reuse (finding F-001) [failed]"]
    assert not lines[at + 4].startswith("- ")


def test_a_bug_bountys_set_is_its_index_and_a_report_per_candidate_and_a_report_left_unwritten_drops_out(tmp_path):
    """The index's session starts after the reports' and lists a report left unwritten in the appendix."""
    d = lab(tmp_path, type_="bugbounty", mode="auto")
    wrote = ["analysis.md", "deliverables/index.md", "deliverables/F-001.md"]

    def script(role, call):
        if role == "reporter":
            return {**handback("ok"), "wrote": wrote}
        if role == "reviewer" and "Deliverable" in call["objective"]:
            return verdicts(*named_documents(call))
        return _clean_handler(role, call)
    rt = FakeRuntime(script)
    files = _pod_of(*wrote) | {"/workspace/deliverables/F-002.md": "# stale\n"}
    c = coordinator(d, rt, files)
    for sev in ("critical", "low", "info"):
        _accepted(c, f"{sev} bug", sev, f"evidence/{sev}.txt")
    assert run_coordinator(c) == "done"
    assert _reporter_sessions(rt) == sorted(f"Write /workspace/{n}" for n in [*wrote, "deliverables/F-002.md"])
    index = _session(rt, "reporter", "Write", "deliverables/index.md")
    assert calls_of(rt, "reporter")[-1] is index
    assert "The reports the index lists: deliverables/F-001.md\n" in index["extra"]
    appendix = index["extra"].split("index appendix:", 1)[1].split("\n\n", 1)[0]
    assert "F-003 [info" in appendix and on_a_line(appendix, "F-002", "unwritten")
    assert sorted(reviewed([x for x in calls_of(rt, "reviewer") if "Deliverable" in x["objective"]])) == sorted(wrote)
    assert _rounds(d) == {n: [(1, "accept")] for n in wrote}
    assert any("no report for F-002" in e["text"] for e in EventStore(d).log.events(kinds=["journal"]))
    assert sorted(p.name for p in (d / "deliverables").iterdir()) == ["F-001.md", "index.md"]
    assert "deliverables/F-002.md no report" in (d / "debrief.md").read_text()


def test_the_reporters_digest_lists_demonstrated_findings_then_the_other_accepted_ones_with_why_not(tmp_path):
    from magi.coordinator.closeout import _ledger_digest
    d = lab(tmp_path, hosts=("10.0.0.5",))
    c = coordinator(d, FakeRuntime(_clean_handler), DELIV)
    s = c.store
    rows = [("a", "high", "effect", "the name changed to the marker"), ("b", "high", "accepted", "the request was taken"),
            ("c", "medium", None, None)]
    for name, sev, grade, said in rows:
        art = f"findings/10.0.0.5-{name}.md"
        ev = {"kind": "finding.add", "title": name, "severity": sev, "artifact": art, "draft": art,
              "scope_item": "10.0.0.5", "root_cause": f"rc-{name}"}
        if grade:
            ev["proof"] = {"kind": "exec_marker", "ref": "j1", "marker": "uid=0(root)", "shows": grade, "observed": said}
        s.apply(ev)
        if grade:
            s.apply({"kind": "finding.proof", "draft": art, "proof": ev["proof"], "state": "checked", "digest": "0" * 64,
                     "grade": grade, "note": f"{grade} note"})
        s.apply({"kind": "finding.review", "id": f"F-00{'abc'.index(name) + 1}", "verdict": "accept"})
    digest = _ledger_digest(c).split("Coverage verdicts:")[0]
    demo, apart = digest.split("Present, effect not shown here")
    assert "F-001 [unconfirmed high/open, proof=effect]" in demo and "observed: the name changed to the marker" in demo
    assert "F-002" not in demo and "F-003" not in demo
    assert "F-002 [unconfirmed high/open, proof=accepted, not demonstrated]" in apart
    assert "not demonstrated: best proof grade accepted (accepted note)" in apart and "observed: the request was taken" in apart
    assert "F-003 [medium/open, no proof, not demonstrated]" in apart and "not demonstrated: no proof" in apart
    assert apart.index("F-002") < apart.index("F-003")
