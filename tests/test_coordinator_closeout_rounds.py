"""Close-out: the review rounds of the deliverable set, each document sent back, revised and reviewed again on its own
track."""
import posixpath
import re
from collections import Counter

import pytest
from fixtures.closeout_docs import (
    _BOUNTY_SET,
    _SUMMARY,
    _body,
    _bounty,
    _client,
    _pod_of,
    _report_text,
    _reporter_sessions,
    _rounds,
    _session,
)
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
from fixtures.ledger_seed import hops_of, journal_of, on_a_line
from fixtures.tuned import tuned

from magi.coordinator.closeout import NOT_WRITTEN, SENT_BACK_BANNER, STOPPED
from magi.coordinator.commands import append_command
from magi.state import EventStore
from magi.state.views import viewed


def test_a_second_round_rewrites_and_reviews_the_documents_the_review_sent_back_and_the_index_with_a_report(tmp_path):
    """The index comes back with a report sent back because it lists the reports."""
    files = _pod_of(*_BOUNTY_SET, tag=" (round 1)")

    def reporter(call):
        if call["objective"].startswith("Revise /workspace/deliverables/F-002.md"):
            files["/workspace/deliverables/F-002.md"] = "# report two (round 2)\n"   # what its write_deliverable leaves
        return handback("ok")
    script, reviews = deliverable_script(lambda call: verdicts_on(call, {"F-002.md": ("revise", "no CVSS vector")}),
                                         verdicts_on, reporter=reporter)
    d, rt, c = _bounty(tmp_path, script, files, "critical", "high")
    assert run_coordinator(c) == "done"

    def listed(call):                       # the assignment's own lines: its templates and the digest follow them
        return [x for x in call["extra"].split("\n\nTemplate ", 1)[0].splitlines() if x.startswith("- deliverables/")]
    assert _reporter_sessions(rt) == sorted([*(f"Write /workspace/{n}" for n in _BOUNTY_SET),
                                             "Revise /workspace/deliverables/F-002.md",
                                             "Revise /workspace/deliverables/index.md"])
    assert sorted(rt.writable) == sorted([*([n] for n in _BOUNTY_SET), ["deliverables/F-002.md"],
                                          ["deliverables/index.md"]])
    assert listed(_session(rt, "reporter", "Write", "deliverables/F-002.md")) == [
        "- deliverables/F-002.md: the report of F-002 (template finding-generic.md)"]
    assert listed(_session(rt, "reporter", "Revise", "deliverables/F-002.md")) == [
        "- deliverables/F-002.md: the report of F-002 (template finding-generic.md)",
        "- deliverables/F-002.md: no CVSS vector"]                               # the document, then the reviewer's defect
    index = _session(rt, "reporter", "Revise", "deliverables/index.md")
    assert listed(index) == ["- deliverables/index.md (template index.md)"] and "no CVSS vector" not in index["extra"]
    assert ": deliverables/F-001.md, deliverables/F-002.md\n" in index["extra"]
    assert Counter(reviewed(reviews)) == {"analysis.md": 1, "deliverables/F-001.md": 1, "deliverables/F-002.md": 2,
                                          "deliverables/index.md": 2}
    assert _rounds(d) == {"analysis.md": [(1, "accept")], "deliverables/index.md": [(1, "accept"), (2, "accept")],
                          "deliverables/F-001.md": [(1, "accept")],
                          "deliverables/F-002.md": [(1, "revise"), (2, "accept")]}
    [sent_back] = [x for x in EventStore(d).state["deliverable_reviews"] if x["verdict"] == "revise"]
    assert "no CVSS vector" in sent_back["note"]
    assert {n: (d / n).read_text() for n in _BOUNTY_SET} == (
        {n: _body(n, " (round 1)") for n in _BOUNTY_SET[:3]} | {"deliverables/F-002.md": "# report two (round 2)\n"})
    assert all(f"{n} accepted" in (d / "debrief.md").read_text() for n in _BOUNTY_SET)


def test_a_document_sent_back_ships_under_the_banner_that_says_so_when_the_run_stops_before_its_revision(tmp_path):
    d = lab(tmp_path)

    def sent_back(call):
        append_command(d, {"cmd": "stop"})
        return verdicts_on(call, {"writeup.md": ("revise", "no scope section")})
    script, _reviews = deliverable_script(sent_back)
    assert run_to_end(d, FakeRuntime(script)) == "stopped"
    assert _rounds(d)["writeup.md"] == [(1, "revise")]
    assert (d / "writeup.md").read_text() == SENT_BACK_BANNER + DELIV["/workspace/writeup.md"]
    assert f"writeup.md not accepted ({STOPPED})" in (d / "debrief.md").read_text()


def test_a_later_close_out_counts_its_rounds_on_and_a_fallback_reviewer_is_given_the_earlier_rounds_defects(tmp_path):
    """A review is given only the defects of the rounds before it."""
    d = lab(tmp_path)
    first, second = "the scope section is missing", "the scope section names no window"
    script, reviews = deliverable_script(
        lambda call: verdicts_on(call, {"writeup.md": ("revise", first)}),
        lambda call: verdicts_on(call, {"writeup.md": ("revise", second)}),
        {"status": "refusal", "error": "blocked"}, verdicts(*DELIV))
    rt = FakeRuntime(script)
    assert run_to_end(d, rt) == "done" and run_to_end(d, rt) == "done"
    st = EventStore(d)
    assert _rounds(d) == {"analysis.md": [(1, "accept"), (2, "accept")],
                          "writeup.md": [(1, "revise"), (2, "revise"), (3, "accept")]}
    one, two, refused, fallback = (r for r in reviews if r["objective"].endswith("writeup.md"))
    _, again = (r for r in reviews if r["objective"].endswith("analysis.md"))
    earlier = [f"- round 1: {first}", f"- round 2: {second}"]
    assert "Review round 2." in again["extra"] and "Earlier rounds" not in again["extra"]
    assert "Review round 1." in one["extra"] and not any(line in one["extra"] for line in earlier)
    assert "Review round 2." in two["extra"] and earlier[0] in two["extra"] and earlier[1] not in two["extra"]
    for call in (refused, fallback):
        assert "Review round 3." in call["extra"] and all(line in call["extra"] for line in earlier)
    assert [(h["from_binding"], h["binding"]) for h in hops_of(d, "fallback")] == [(refused["binding"],
                                                                                  fallback["binding"])]
    assert st.state["deliverable_reviews"][-1]["reviewer"] == fallback["binding"] != refused["binding"]
    assert "DELIVERABLE REVIEW 3 round(s)" in viewed(st, "debrief") and st.verify()


def test_a_review_that_does_not_conclude_leaves_unreviewed_only_the_documents_it_covered(tmp_path):
    script, reviews = deliverable_script(
        lambda call: verdicts_on(call, {"executive-summary.md": ("revise", "no risk rating")}), {},
        reporter=lambda call: handback("ok", emit=_report_text()))
    d, _rt, c, _files = _client(tmp_path, script)
    assert run_coordinator(c) == "done"
    assert Counter(reviewed(reviews)) == {"analysis.md": 1, "report.md": 1, "executive-summary.md": 3}
    assert _rounds(d) == {"analysis.md": [(1, "accept")], "report.md": [(1, "accept")],
                          "executive-summary.md": [(1, "revise"), (2, "unreviewed")]}
    [unreviewed] = [x for x in EventStore(d).state["deliverable_reviews"] if x["verdict"] == "unreviewed"]
    assert "reviewer" not in unreviewed and unreviewed["note"]
    summary = (d / "executive-summary.md").read_text()
    assert summary.startswith("> **UNREVIEWED DRAFT**") and "\n\n# Executive summary\n" in summary and _SUMMARY in summary
    assert (d / "analysis.md").read_text() == "# analysis.md\n"
    assert (d / "report.md").read_text().startswith("# Technical report\n")
    [outcomes] = [x for x in (d / "debrief.md").read_text().splitlines() if x.startswith("Deliverable review: ")]
    assert ("analysis.md accepted" in outcomes and "executive-summary.md UNREVIEWED" in outcomes
            and "report.md accepted" in outcomes)


@pytest.mark.parametrize("ending", ["no_handback", "retired"])
def test_a_reporter_that_never_finishes_has_skipped_no_report_so_every_document_is_unreviewed(tmp_path, ending):
    """Only a reporter that finished may leave a candidate's report unwritten; `retired` is one the harness
    ends without a hand-back."""
    script, reviews = deliverable_script(verdicts_on, reporter=lambda call: {"status": ending})
    d, rt, c = _bounty(tmp_path, script, _pod_of(*_BOUNTY_SET), "critical", "high")
    assert run_coordinator(c) == "done"
    assert Counter(calls_of(rt, "reporter", "binding")) == {"sonnet": 4, "mistral-large": 4} and reviews == []
    rows = EventStore(d).state["deliverable_reviews"]
    assert sorted((x["verdict"], x["artifact"].removeprefix("/workspace/")) for x in rows) == sorted(
        ("unreviewed", n) for n in _BOUNTY_SET)
    assert all(x["note"].startswith("the reporter did not finish") for x in rows)
    assert not any("no report for" in e["text"] for e in EventStore(d).log.events(kinds=["journal"]))
    for n in _BOUNTY_SET:
        assert (d / n).read_text().startswith("> **UNREVIEWED DRAFT**")


def test_a_dropped_report_is_not_asked_for_again_when_the_review_sends_another_back(tmp_path):
    names = ["analysis.md", "deliverables/index.md", *(f"deliverables/F-00{n}.md" for n in (1, 2, 3))]
    kept = [n for n in names if n != "deliverables/F-002.md"]

    def reporter(call):
        return {**handback("ok"), "wrote": kept} if call["objective"].startswith("Write") else handback("ok")
    script, reviews = deliverable_script(lambda call: verdicts_on(call, {"F-003.md": ("revise", "no impact statement")}),
                                         verdicts_on, reporter=reporter)
    files = _pod_of(*names) | {"/workspace/deliverables/F-002.md": "# stale\n"}
    d, rt, c = _bounty(tmp_path, script, files, "critical", "high", "medium")
    assert run_coordinator(c) == "done"
    assert sorted(rt.writable) == sorted([*([n] for n in names), ["deliverables/F-003.md"], ["deliverables/index.md"]])
    assert Counter(reviewed(reviews)) == {"analysis.md": 1, "deliverables/F-001.md": 1, "deliverables/F-003.md": 2,
                                          "deliverables/index.md": 2}
    assert _rounds(d) == {"analysis.md": [(1, "accept")], "deliverables/index.md": [(1, "accept"), (2, "accept")],
                          "deliverables/F-001.md": [(1, "accept")],
                          "deliverables/F-003.md": [(1, "revise"), (2, "accept")]}
    for start in ("Write", "Revise"):
        assert on_a_line(_session(rt, "reporter", start, "deliverables/index.md")["extra"], "F-002", "unwritten")
    [dropped] = [e["text"] for e in EventStore(d).log.events(kinds=["journal"]) if "no report for" in e["text"]]
    assert "F-002" in dropped and "round 1" in dropped
    assert sorted(p.name for p in (d / "deliverables").iterdir()) == ["F-001.md", "F-003.md", "index.md"]
    [outcomes] = [x for x in (d / "debrief.md").read_text().splitlines() if x.startswith("Deliverable review: ")]
    assert "deliverables/F-002.md no report" in outcomes and "deliverables/F-003.md accepted" in outcomes


def test_a_report_left_out_in_the_second_round_moves_to_the_index_appendix_the_same_round_reviews(tmp_path):
    """The promoted index names as a report exactly the reports promoted beside it."""
    index = "/workspace/deliverables/index.md"
    files = _pod_of(*_BOUNTY_SET) | {index: "# Index\n| F-001 |\n| F-002 |\n"}

    def reporter(call):
        if not call["objective"].startswith("Revise"):
            return handback("ok")
        if index not in call["objective"]:
            return {**handback("ok"), "wrote": []}
        files[index] = "# Index\n| F-001 |\n\nAppendix: F-002 (ineligible class)\n"     # what its write_deliverable leaves
        return {**handback("ok"), "wrote": ["deliverables/index.md"]}
    script, reviews = deliverable_script(lambda call: verdicts_on(call, {"F-002.md": ("revise", "ineligible class")}),
                                         verdicts_on, reporter=reporter)
    d, rt, c = _bounty(tmp_path, script, files, "critical", "high")
    assert run_coordinator(c) == "done"
    named = re.findall(r"^\| (F-\d+) \|$", (d / "deliverables" / "index.md").read_text(), re.MULTILINE)
    assert named == ["F-001"] == sorted(p.stem for p in (d / "deliverables").iterdir() if p.name != "index.md")
    assert sorted(rt.writable) == sorted([*([n] for n in _BOUNTY_SET), ["deliverables/F-002.md"],
                                          ["deliverables/index.md"]])
    assert on_a_line(_session(rt, "reporter", "Revise", "deliverables/index.md")["extra"], "F-002", "unwritten")
    assert Counter(reviewed(reviews)) == {"analysis.md": 1, "deliverables/F-001.md": 1, "deliverables/F-002.md": 1,
                                          "deliverables/index.md": 2}
    rows = EventStore(d).state["deliverable_reviews"]
    assert [(x["round"], x["verdict"]) for x in rows if x["artifact"] == index] == [(1, "accept"), (2, "accept")]
    [outcomes] = [x for x in (d / "debrief.md").read_text().splitlines() if x.startswith("Deliverable review: ")]
    assert "deliverables/index.md accepted" in outcomes and "deliverables/F-002.md no report" in outcomes


def test_findings_below_the_threshold_are_listed_in_the_index_appendix_and_get_no_document_of_their_own(tmp_path):
    script, reviews = deliverable_script(verdicts_on)
    d, rt, c = _bounty(tmp_path, script, _pod_of(*_BOUNTY_SET), "critical", "high", "medium", "low", "info",
                       platform="hackerone", min_severity="high")
    c.store.apply({"kind": "finding.add", "title": "pending high", "severity": "high", "artifact": "evidence/f6.txt"})
    assert run_coordinator(c) == "done"
    assert _reporter_sessions(rt) == sorted(f"Write /workspace/{n}" for n in _BOUNTY_SET)
    assert sorted(rt.writable) == sorted([n] for n in _BOUNTY_SET)
    extra = _session(rt, "reporter", "Write", "deliverables/F-002.md")["extra"]
    assert "- deliverables/F-002.md: the report of F-002 (template finding-hackerone.md)" in extra
    assert extra.count("Template finding-hackerone.md:") == 1
    listed = _session(rt, "reporter", "Write", "deliverables/index.md")["extra"]
    appendix = listed.split("index appendix:", 1)[1].split("\n\n", 1)[0].split("\n- ")[1:]
    assert [x.split()[0] for x in appendix] == ["F-003", "F-004", "F-005"]
    assert sorted(reviewed(reviews)) == sorted(_BOUNTY_SET)
    assert sorted(p.name for p in (d / "deliverables").iterdir()) == ["F-001.md", "F-002.md", "index.md"]


def test_a_document_the_finishing_reporter_never_wrote_is_asked_for_again_never_reviewed_or_promoted(tmp_path):
    d = lab(tmp_path)

    def script(role, call):
        if role == "reporter":
            return {**handback("ok"), "wrote": ["analysis.md"]}
        if role == "reviewer" and "Deliverable" in call["objective"]:
            return verdicts(*named_documents(call))
        return _clean_handler(role, call)
    rt = FakeRuntime(script)
    c = coordinator(d, rt, DELIV)
    assert run_coordinator(c) == "done"
    reviews = [x for x in calls_of(rt, "reviewer") if "Deliverable" in x["objective"]]
    assert len(reviews) == 1 and "analysis.md" in reviews[0]["objective"] and "writeup.md" not in reviews[0]["objective"]
    assert _reporter_sessions(rt) == ["Revise /workspace/writeup.md", "Write /workspace/analysis.md",
                                      "Write /workspace/writeup.md"]
    assert {x["artifact"] for x in EventStore(d).state["deliverable_reviews"] if x["verdict"] == "accept"} == {
        "/workspace/analysis.md"}
    assert (d / "analysis.md").is_file() and not (d / "writeup.md").exists()
    assert "writeup.md not written" in (d / "debrief.md").read_text()


def test_a_document_unwritten_in_its_first_round_and_sent_back_in_its_second_is_told_as_it_ended(tmp_path):
    d = lab(tmp_path)

    def reporter(call):
        return {**handback("ok"), "wrote": []} if call["objective"].startswith("Write /workspace/writeup.md") else handback("ok")
    script, reviews = deliverable_script(lambda call: verdicts_on(call, {"writeup.md": ("revise", "no scope section")}),
                                         reporter=reporter)
    assert run_to_end(d, FakeRuntime(script)) == "done"
    assert Counter(reviewed(reviews)) == {"analysis.md": 1, "writeup.md": 1}
    assert _rounds(d)["writeup.md"] == [(1, "revise"), (2, "revise")]
    assert (d / "writeup.md").read_text() == SENT_BACK_BANNER + DELIV["/workspace/writeup.md"]
    [outcomes] = [x for x in (d / "debrief.md").read_text().splitlines() if x.startswith("Deliverable review: ")]
    assert "writeup.md not accepted" in outcomes and NOT_WRITTEN not in outcomes


def test_a_stop_after_a_round_left_a_document_unwritten_never_promotes_the_pods_copy_of_it(tmp_path):
    """The pod still holds an earlier copy at writeup.md's name."""
    d = lab(tmp_path)

    def script(role, call):
        if role == "reporter" and call["objective"].startswith("Write /workspace/writeup.md"):
            append_command(d, {"cmd": "stop"})
            return {**handback("ok"), "wrote": []}
        return _clean_handler(role, call)
    rt = FakeRuntime(script)
    assert run_to_end(d, rt) == "stopped"
    assert _reporter_sessions(rt) == ["Write /workspace/analysis.md", "Write /workspace/writeup.md"]
    assert _rounds(d)["writeup.md"] == [(1, "revise")] and not (d / "writeup.md").exists()
    assert f"writeup.md {NOT_WRITTEN} ({STOPPED})" in (d / "debrief.md").read_text()


def test_a_report_whose_every_write_was_refused_is_asked_for_again_and_never_reads_as_moved_to_the_appendix(tmp_path):
    """A write is refused for an internal name it held; that is no choice of the appendix."""
    from magi.engagement.render import Hit
    held = (Hit("", "finding id", "F-002", "summary"),)
    report, rest = "deliverables/F-002.md", [n for n in _BOUNTY_SET if n != "deliverables/F-002.md"]
    why = "every write of it was refused for what it held (the document: finding id F-002 (summary))"
    for again in (False, True):
        def reporter(call, again=again):
            first = call["objective"].startswith("Write")
            if first or again:
                return {**handback("ok"), "wrote": rest if first else ["deliverables/index.md"], "refused": {report: held}}
            return handback("ok")
        script, reviews = deliverable_script(verdicts_on, reporter=reporter)
        d, rt, c = _bounty(tmp_path / str(again), script, _pod_of(*_BOUNTY_SET), "critical", "high")
        assert run_coordinator(c) == "done"
        second = _session(rt, "reporter", "Revise", report)
        assert _session(rt, "reporter", "Revise", "deliverables/index.md")
        assert f"- {report}: {why}: " in second["extra"]
        assert Counter(reviewed(reviews)) == {"analysis.md": 1, "deliverables/F-001.md": 1, "deliverables/index.md": 2,
                                              **({} if again else {report: 1})}
        assert not any("no report for" in e["text"] for e in journal_of(d))
        [outcomes] = [x for x in (d / "debrief.md").read_text().splitlines() if x.startswith("Deliverable review: ")]
        assert "appendix" not in outcomes
        assert (f"{report} not written ({why})" in outcomes) is again and (f"{report} accepted" in outcomes) is not again
        assert (d / report).exists() is not again


# ---------------------------------------------------------------- each document on its own track


def test_a_document_sent_back_is_revised_and_reviewed_again_alone_while_the_others_stay_accepted(tmp_path):
    d = lab(tmp_path)
    script, reviews = deliverable_script(lambda call: verdicts_on(call, {"writeup.md": ("revise", "no scope section")}),
                                         verdicts_on)
    rt = FakeRuntime(script)
    assert run_to_end(d, rt) == "done"
    assert _reporter_sessions(rt) == ["Revise /workspace/writeup.md", "Write /workspace/analysis.md",
                                      "Write /workspace/writeup.md"]
    assert Counter(reviewed(reviews)) == {"analysis.md": 1, "writeup.md": 2}
    revision = _session(rt, "reporter", "Revise", "writeup.md")["extra"]
    assert "- writeup.md: no scope section" in revision and "- analysis.md" not in revision
    assert _rounds(d) == {"analysis.md": [(1, "accept")], "writeup.md": [(1, "revise"), (2, "accept")]}
    assert "Deliverable review: accepted" in (d / "debrief.md").read_text()


def test_each_documents_review_runs_outside_the_family_of_the_binding_that_wrote_that_document(tmp_path):
    """opus refuses every review; analysis.md is written by mistral-large and writeup.md by sonnet."""
    d = lab(tmp_path)

    def script(role, call):
        if role == "reporter" and call["binding"] == "sonnet" and "analysis.md" in call["objective"]:
            return {"status": "no_handback"}
        if role == "reviewer" and call["binding"] == "opus":
            return {"status": "refusal", "error": "blocked"}
        return _clean_handler(role, call)
    rt = FakeRuntime(script)
    assert run_to_end(d, rt) == "done"
    ran = {n: [r["binding"] for r in calls_of(rt, "reviewer") if r["objective"].endswith(n)]
           for n in ("analysis.md", "writeup.md")}
    assert ran == {"analysis.md": ["opus", "glm"], "writeup.md": ["mistral-large"]}
    assert {posixpath.basename(x["artifact"]): (x["author"], x["reviewer"], x["verdict"])
            for x in EventStore(d).state["deliverable_reviews"]} == {
        "analysis.md": ("mistral-large", "glm", "accept"), "writeup.md": ("sonnet", "mistral-large", "accept")}


def test_close_out_keeps_to_its_bound(tmp_path):
    d, rt, c = _bounty(tmp_path / "bound", deliverable_script(verdicts_on)[0], _pod_of(*_BOUNTY_SET), "critical", "high")
    tuned("coordinator.closeout.DOCUMENTS_MAX", 2)
    assert run_coordinator(c) == "done" and rt.max_concurrent == 2
    assert _rounds(d) == {n: [(1, "accept")] for n in _BOUNTY_SET}
