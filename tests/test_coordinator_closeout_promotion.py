"""Close-out promotion: what it refuses (an internal name, a number the ledger now gives otherwise, a secret), the
banner of an unreviewed document and a code audit's numbered report."""
from base64 import b64encode
from urllib.parse import quote

import pytest
from fixtures.closeout_docs import (
    _AWS_KEY,
    _BOUNTY_SET,
    _CLIENT_SET,
    _KEYED,
    _accepted,
    _banner,
    _bounty,
    _client,
    _NoWriteAt,
    _pod_of,
    _report_text,
    _rounds,
    _SetRuntime,
    _told,
)
from fixtures.commands import operator_ctx
from fixtures.coordinator import (
    DELIV,
    SI,
    FakeRuntime,
    calls_of,
    code_audit,
    coordinator,
    deliverable_script,
    handback,
    lab,
    named_documents,
    reviewed,
    run_coordinator,
    run_to_end,
    use_pod,
    verdicts,
    verdicts_on,
)
from fixtures.coordlog import log_texts
from fixtures.engyaml import scaffolded, with_provided
from fixtures.ledger_seed import journal_of, on_a_line
from fixtures.pod import FakeExec

from magi.commands import execute
from magi.coordinator import closeout as CO
from magi.coordinator.commands import append_command
from magi.exec.service import ExecError
from magi.state import DB_NAME, EventStore

# how a paragraph of the reporter's brief opens
THIRD, NUMBERING = "Read by a third party", "Report numbering"

_EARLIER = "the report an earlier close-out promoted\n"


def test_a_client_view_the_review_accepted_and_the_render_refuses_at_promotion_is_not_promoted(tmp_path):
    """A finding reaches the ledger while the review runs: the accepted report is not promoted, the earlier copy
    stays, and the journal and debrief say what it would hold."""
    from magi.engagement.render import Selection, render

    def review(call):
        if call["objective"].endswith("/report.md"):
            _accepted(c, "the same flaw as F-001 on the export page", "low", "evidence/f2.txt")
        return verdicts_on(call)
    script, reviews = deliverable_script(review, reporter=lambda call: handback("ok", emit=_report_text("F-001")))
    d, _rt, c, _pod = _client(tmp_path, script, "medium")
    (d / "report.md").write_text(_EARLIER)
    assert run_coordinator(c) == "done"
    assert sorted(reviewed(reviews)) == sorted(_CLIENT_SET)
    st = EventStore(d, readonly=True)
    assert _rounds(d) == {n: [(1, "accept")] for n in _CLIENT_SET}
    report = render(st, Selection())[1]
    assert report.refused and (d / "report.md").read_text() == _EARLIER
    [told] = _told(d, "report.md")
    assert "not promoted" in told and report.why in told
    assert f"report.md refused ({report.why})" in (d / "debrief.md").read_text()


def test_a_client_view_refused_in_its_round_is_not_promoted_though_the_render_at_promotion_refuses_it_no_more(tmp_path):
    """No review judged it, so a later verdict that makes the render clean does not promote it."""
    from magi.engagement.render import Selection, render

    def review(call):
        if call["objective"].endswith("/executive-summary.md"):
            c.store.apply({"kind": "finding.review", "id": "F-002", "verdict": "reject"})
        return verdicts_on(call)
    script, reviews = deliverable_script(review, reporter=lambda call: handback("ok", emit=_report_text("F-001", "F-002")))
    d, _rt, c, _pod = _client(tmp_path, script, "medium")
    _accepted(c, "the same flaw as F-001 on the export page", "low", "evidence/f2.txt")
    (d / "report.md").write_text(_EARLIER)
    assert run_coordinator(c) == "done"
    assert sorted(reviewed(reviews)) == ["analysis.md", "executive-summary.md"]
    assert not render(EventStore(d, readonly=True), Selection())[1].refused
    assert (d / "report.md").read_text() == _EARLIER
    [told] = _told(d, "report.md")
    assert "not promoted" in told and "refused" in told


def test_an_accepted_view_reopened_and_refused_in_its_round_is_not_promoted_though_the_render_at_promotion_is_clean(
        tmp_path):
    """Neither the once-accepted text nor the new render ships: the last round refused it and no review judged
    it again."""
    from magi.engagement.render import Selection, render
    again = {**_report_text("F-001", summary=False)[0],
             "remediation_high": "Refuse the page to any caller the access check does not name."}

    def reporter(call):
        if call["objective"].startswith("Revise the report text"):
            _accepted(c, "the same flaw as F-001 on the export page", "low", "evidence/f2.txt")
            return handback("ok", emit=[again, *_report_text("F-002", summary=False)])
        return handback("ok", emit=_report_text("F-001") if "report text" in call["objective"] else None)

    def second(call):
        if call["objective"].endswith("/executive-summary.md"):
            c.store.apply({"kind": "finding.review", "id": "F-002", "verdict": "reject"})
        return verdicts_on(call)
    script, _reviews = deliverable_script(
        lambda call: verdicts_on(call, {"executive-summary.md": ("revise", "no data named")}), second,
        reporter=reporter)
    d, _rt, c, _pod = _client(tmp_path, script, "medium")
    (d / "report.md").write_text(_EARLIER)
    assert run_coordinator(c) == "done"
    assert _rounds(d) == {"analysis.md": [(1, "accept")], "executive-summary.md": [(1, "revise"), (2, "accept")],
                          "report.md": [(1, "accept")]}
    report = render(EventStore(d, readonly=True), Selection())[1]
    assert not report.refused and again["remediation_high"] in report.text
    assert (d / "report.md").read_text() == _EARLIER
    [told] = _told(d, "report.md")
    assert "not promoted" in told and "refused" in told
    [outcomes] = [x for x in (d / "debrief.md").read_text().splitlines() if x.startswith("Deliverable review: ")]
    assert f"report.md {CO.REFUSED} (" in outcomes and f"report.md {CO.STALE}" not in outcomes
    assert "report.md UNREVIEWED" not in outcomes


@pytest.mark.parametrize("keyed", ["render", "pod"])
def test_the_promotion_audit_reads_a_client_view_as_rendered_never_the_pods_copy_at_its_name(tmp_path, keyed):
    """The pod takes no write at the view's name after its rounds, so its copy differs from the render."""
    from fixtures.ledger_seed import finding_event

    from magi.engagement.render import Selection, render
    from magi.exec.service import JOBS_DIR
    job = "20261101-000001-abc001"
    ran = "curl -s https://10.0.0.5/api/orders/1 -H 'X-Role: admin'" + (
        f" -H 'X-Key: {_AWS_KEY}'" if keyed == "render" else "")

    def review(call):
        if call["objective"].endswith("/report.md"):
            exe.path = "/workspace/report.md"
            pod[exe.path] = left
        return verdicts_on(call)
    script, _reviews = deliverable_script(review, reporter=lambda call: handback("ok", emit=_report_text("F-001")))
    d, _rt, c, pod = _client(tmp_path, script)
    left = "# Technical report\n" + (_KEYED if keyed == "pod" else "")
    pod |= {"/workspace/findings/10.0.0.5-orders.md": "# orders\n", "/workspace/report.md": left}
    exe = use_pod(c, _NoWriteAt(pod, ""))
    proof = {"kind": "exec_marker", "ref": job, "marker": "order-owner", "shows": "effect",
             "observed": "the order of another customer was read"}
    add = finding_event("10.0.0.5", "orders", "orders-acl", "medium", proof=proof)
    c.store.apply(add)
    c.store.apply({"kind": "finding.proof", "draft": add["draft"], "proof": proof, "state": "checked",
                   "digest": "ab" * 32, "grade": "effect", "stream": "out"})
    c.store.apply({"kind": "finding.review", "id": "F-001", "verdict": "accept"})
    c.store.runs.record_transcript(ts=1.0e9, worker_id="w1", tool="job_start", summary=ran, path=f"{JOBS_DIR}/{job}",
                                   exit_code=None, duration_ms=1, command=ran)
    assert run_coordinator(c) == ("stopped" if keyed == "render" else "done")
    report = render(EventStore(d, readonly=True), Selection())[1].text
    assert ran in report
    if keyed == "render":
        [told] = _told(d, "report.md")
        assert "not promoted" in told and not (d / "report.md").exists()
    else:
        assert (d / "report.md").is_file() and (d / "report.md").read_text() == report and not _told(d, "report.md")


def _closing(tmp_path, type_, script, files, *severities):
    """An engagement of `type_` with an accepted finding per severity (F-001 …) and `files` in its pod; returns
    (engagement directory, runtime, coordinator)."""
    d = code_audit(tmp_path) if type_ == "codeaudit" else lab(tmp_path, type_=type_, mode="auto")
    rt = _SetRuntime(script)
    c = coordinator(d, rt, files)
    for n, sev in enumerate(severities, 1):
        _accepted(c, f"{sev} flaw", sev, f"evidence/f{n}.txt")
    return d, rt, c


def test_a_code_audits_report_is_numbered_as_the_ledger_document_that_is_promoted_as_its_key(tmp_path):
    """The report holds no ledger id; every session is given each accepted finding's number, and `ledger.md`, which no
    session writes, ships beside it as the operator's key."""
    from magi.engagement.render import Selection, render
    script, reviews = deliverable_script(verdicts_on)
    files = {"/workspace/analysis.md": "F-001 and F-002: see evidence/f1.txt\n",
             "/workspace/report.md": "# Report\nV-01, then V-02\n"}
    d, rt, c = _closing(tmp_path, "codeaudit", script, files, "medium", "critical")
    assert run_coordinator(c) == "done"
    for call in (*calls_of(rt, "reporter"), *reviews):
        extra = call["extra"]
        assert NUMBERING in extra and "- V-01 is F-002\n- V-02 is F-001\n" in extra
        assert on_a_line(extra, THIRD, ": report.md") is call["objective"].split(" for ")[0].endswith("/report.md")
    assert sorted(rt.writable) == [["analysis.md"], ["report.md"]]
    assert sorted(reviewed(reviews)) == ["analysis.md", "report.md"]
    st = EventStore(d, readonly=True)
    [ledger] = render(st, Selection(audience="internal"))
    assert (d / "ledger.md").read_text() == ledger.text and "| F-002 |" in ledger.text
    assert {rid: lid for rid, lid in ledger.ids.items() if "." not in rid} == {"V-01": "F-002", "V-02": "F-001"}
    assert (d / "report.md").read_text() == "# Report\nV-01, then V-02\n"
    [outcomes] = [x for x in (d / "debrief.md").read_text().splitlines() if x.startswith("Deliverable review: ")]
    assert "report.md accepted" in outcomes and "ledger.md rendered" in outcomes


def test_a_round_names_the_documents_a_third_party_reads_and_numbers_only_a_set_with_its_key(tmp_path):
    """A bug bounty's set holds no ledger document, so it gets no numbering."""
    script, reviews = deliverable_script(verdicts_on)
    _d, rt, c = _bounty(tmp_path / "bounty", script, _pod_of(*_BOUNTY_SET), "critical", "high")
    assert run_coordinator(c) == "done"
    for call in (*calls_of(rt, "reporter"), *reviews):
        [name] = [n for n in _BOUNTY_SET if f"/workspace/{n}" in call["objective"]]
        assert on_a_line(call["extra"], THIRD, name) is ("/F-00" in name)
        assert "Report numbering" not in call["extra"]
    script, reviews = deliverable_script(verdicts_on)
    rt = FakeRuntime(script)
    assert run_to_end(lab(tmp_path / "lab"), rt) == "done"
    for extra in (*calls_of(rt, "reporter", "extra"), *(r["extra"] for r in reviews)):
        assert THIRD not in extra and NUMBERING not in extra


@pytest.mark.parametrize("finishes", [True, False])
@pytest.mark.parametrize(("type_", "name", "others"), [
    ("codeaudit", "report.md", ["analysis.md"]),
    ("bugbounty", "deliverables/F-001.md", ["analysis.md", "deliverables/index.md"]),
    ("osint", "dossier.md", ["analysis.md"])])
def test_a_written_document_for_a_client_that_holds_an_internal_name_is_never_promoted(tmp_path, type_, name, others,
                                                                                      finishes):
    """Accepted or unfinished, it is refused and the earlier copy stays; the operator's documents ship with ids."""
    reporter = (lambda call: handback("ok")) if finishes else (lambda call: {"status": "no_handback"})
    script, reviews = deliverable_script(verdicts_on, reporter=reporter)
    files = {f"/workspace/{n}": f"# {n}\nF-001: see evidence/f1.txt\n" for n in others}
    files |= {f"/workspace/{name}": "# Report\n\n## Findings\nF-001 is shown by evidence/poc.txt\n",
              "/workspace/evidence/f1.txt": "PROOF", "/workspace/evidence/poc.txt": "POC"}
    d, _rt, c = _closing(tmp_path, type_, script, files, "high")
    (d / name).parent.mkdir(exist_ok=True)
    (d / name).write_text("the document an earlier close-out promoted\n")
    assert run_coordinator(c) == "done"
    assert sorted(reviewed(reviews)) == (sorted([*others, name]) if finishes else [])
    assert (d / name).read_text() == "the document an earlier close-out promoted\n"
    for other in others:
        assert (d / other).read_text().endswith(f"# {other}\nF-001: see evidence/f1.txt\n")
    assert not (d / "evidence" / "poc.txt").exists() and not (d / "attachments").exists()
    assert (d / "evidence" / "f1.txt").is_file() is (type_ == "codeaudit")       # the analysis cites it, on a type that ships
    hit = "the document: finding id F-001 (findings); the document: evidence path evidence/poc.txt (findings)"
    debrief = (d / "debrief.md").read_text()
    [outcomes] = [x for x in debrief.splitlines() if x.startswith("Deliverable review: ")]
    assert f"{name} refused ({hit})" in outcomes
    assert f"- {name}: the document, findings: finding id F-001" in debrief
    assert any(f"{name} refused, not promoted: {hit}" in x for x in log_texts(d))
    assert any(e["text"].startswith(f"{name} is not promoted: ") and str(hit) in e["text"] for e in journal_of(d, "operator"))


def test_a_run_stopped_before_a_documents_revision_ends_stopped_though_that_document_is_refused(tmp_path):
    def sent_back(call):
        if named_documents(call) == ["/workspace/report.md"]:
            append_command(d, {"cmd": "stop"})
        return verdicts_on(call, {"report.md": ("revise", "no scope section")})
    script, reviews = deliverable_script(sent_back)
    files = {"/workspace/analysis.md": "# analysis\n", "/workspace/report.md": "# Report\n\n## Findings\nF-001\n"}
    d, _rt, c = _closing(tmp_path, "codeaudit", script, files, "high")
    assert run_coordinator(c) == "stopped"
    assert sorted(reviewed(reviews)) == ["analysis.md", "report.md"]
    assert _rounds(d) == {"analysis.md": [(1, "accept")], "report.md": [(1, "revise")]}
    assert not (d / "report.md").exists() and "report.md refused (" in (d / "debrief.md").read_text()


# A driver's session error naming a pod path and a finding, ending on a string that reads as a secret.
_ERROR = "read /workspace/evidence/poc.txt of F-001 failed: 5f4dcc3b5aa765d61d8327deb882cf99"


@pytest.mark.parametrize(("type_", "unfinished", "reason"), [
    ("bugbounty", "reporter", "the reporter did not finish"),
    ("bugbounty", "reviewer", "the review did not conclude"),
    ("client", "reviewer", "the review did not conclude")])
def test_an_unreviewed_document_states_a_fixed_reason_and_is_judged_and_audited_with_its_banner(tmp_path, type_,
                                                                                               unfinished, reason):
    """The session's error names a pod path, a finding and a secret-like string; none of it reaches the document."""
    from magi.engagement.deliverables import held
    from magi.redaction import looks_like_secret
    failed = {"status": "error", "error": _ERROR}
    reporter = (lambda call: failed) if unfinished == "reporter" else (
        lambda call: handback("ok", emit=_report_text("F-001") if type_ == "client" else None))
    script, _reviews = deliverable_script(verdicts_on if unfinished == "reporter" else failed, reporter=reporter)
    if type_ == "client":
        d, _rt, c, _pod = _client(tmp_path, script, "medium")
        names = _CLIENT_SET
    else:
        d, _rt, c = _bounty(tmp_path, script, _pod_of(*_BOUNTY_SET), "critical", "high")
        names = _BOUNTY_SET
    assert run_coordinator(c) == "done"
    for name in names:
        text = (d / name).read_text()
        assert text.startswith(_banner(reason)), (name, text[:200])
        assert not any(part in text for part in ("evidence/poc.txt", "F-001", _ERROR[-32:])), name
        assert held("client", text, "acme-portal") == () or name in ("analysis.md", "deliverables/index.md"), name
        assert looks_like_secret(text) is None, name
    rows = EventStore(d).state["deliverable_reviews"]
    assert sorted((x["verdict"], x["artifact"].removeprefix("/workspace/")) for x in rows) == sorted(
        ("unreviewed", n) for n in names)
    said = [e["text"] for e in journal_of(d, "session") if "read /workspace/evidence/poc.txt of F-001 failed" in e["text"]]
    assert said and not any(_ERROR[-32:] in x for x in said)
    assert not any("ledger REFUSED" in x for x in log_texts(d))


def _numbered_audit(tmp_path, during):
    """A code audit with F-001, F-001.1 and F-002 accepted and F-003 pending; `during(store)` runs while the report is
    reviewed. Returns (engagement directory, coordinator)."""
    box: list = []

    def review(call):
        during(box[0].store)
        return verdicts_on(call)
    script, _reviews = deliverable_script(review)
    files = {"/workspace/analysis.md": "F-001 and F-002\n", "/workspace/report.md": "# Report\nV-01, then V-02\n"}
    d = code_audit(tmp_path)
    c = coordinator(d, _SetRuntime(script), files)
    box.append(c)
    si = "https://git.example/app"
    for name, cause, severity in (("a", "idor-export", "medium"), ("b", "sqli-search", "critical"),
                                  ("c", "idor-export", "low"), ("d", "xss-profile", "high")):
        c.store.apply({"kind": "finding.add", "title": f"{name} flaw", "severity": severity, "scope_item": si,
                       "artifact": f"findings/app-{name}.md", "draft": f"findings/app-{name}.md", "root_cause": cause})
    for fid in ("F-001", "F-002", "F-001.1"):
        c.store.apply({"kind": "finding.review", "id": fid, "verdict": "accept"})
    return d, c


@pytest.mark.security
@pytest.mark.parametrize(("change", "moved"), [
    ({"kind": "finding.review", "id": "F-003", "verdict": "accept"}, ("V-02", "F-001", "F-003")),
    ({"kind": "finding.review", "id": "F-002", "verdict": "accept", "duplicate_of": "F-001"}, ("V-01", "F-002", "F-001")),
    ({"kind": "finding.review", "id": "F-001.1", "verdict": "detach"}, ("V-02.2", "F-001.1"))],
    ids=["accepted", "merged", "detached"])
def test_a_report_is_not_promoted_once_the_ledger_numbers_its_findings_otherwise(tmp_path, change, moved):
    """The ledger document ships as renumbered, the report does not ship beside it, and the run ends `stopped` so the
    next closes out again. The debrief, the log and the operator's journal name the numbers that changed."""
    from magi.engagement.render import Selection, render
    d, c = _numbered_audit(tmp_path / "moved", lambda store: store.apply(change))
    (d / "report.md").write_text("the report an earlier close-out promoted\n")
    status = run_coordinator(c)
    st = EventStore(d, readonly=True)
    assert (d / "ledger.md").read_text() == render(st, Selection(audience="internal"))[0].text
    assert (d / "report.md").read_text() == "the report an earlier close-out promoted\n"
    analysis = (d / "analysis.md").read_text()
    assert analysis.startswith("> ") and analysis.endswith("\n\nF-001 and F-002\n") and status == "stopped"
    assert on_a_line((d / "debrief.md").read_text(), f"report.md {CO.Kind.RENUMBERED.value}", f"analysis.md {CO.Kind.ACCEPTED.value}", *moved)
    for told in (log_texts(d), [e["text"] for e in journal_of(d, "operator")]):
        assert any(all(x in text for x in ("report.md", *moved)) for text in told)
    same, c = _numbered_audit(tmp_path / "same", lambda store: None)
    assert run_coordinator(c) == "done" and (same / "report.md").read_text() == "# Report\nV-01, then V-02\n"


def test_a_report_is_not_promoted_when_a_hundredth_entry_widens_every_number(tmp_path):
    """A number is as wide as the count of entries needs: V-07 becomes V-007."""
    box: list = []

    def review(call):
        box[0].store.apply({"kind": "finding.review", "id": "F-100", "verdict": "accept"})
        return verdicts_on(call)
    script, _reviews = deliverable_script(review)
    files = {"/workspace/analysis.md": "a\n", "/workspace/report.md": "# Report\nV-07 is the seventh\n"}
    d, rt, c = _closing(tmp_path, "codeaudit", script, files, *["low"] * 99)
    box.append(c)
    c.store.apply({"kind": "finding.add", "title": "one more", "severity": "low", "artifact": "evidence/f100.txt"})
    status = run_coordinator(c)
    assert "- V-07 is F-007\n" in calls_of(rt, "reporter", "extra")[0]
    assert "| [V-007](#v-007) | F-007 |" in (d / "ledger.md").read_text()
    assert not (d / "report.md").exists() and status == "stopped"
    [outcomes] = [x for x in (d / "debrief.md").read_text().splitlines() if x.startswith("Deliverable review: ")]
    assert "report.md renumbered (V-01 was F-001" in outcomes


@pytest.mark.parametrize(("type_", "marked"), [
    ("bugbounty", {"analysis.md", "deliverables/index.md", "deliverables/F-001.md"}), ("client", {"analysis.md"})])
def test_a_rating_given_while_the_reporters_write_marks_what_was_written_before_it_and_may_report_its_finding(
        tmp_path, type_, marked):
    """The report of another finding says nothing of the one rated, and a view is rendered after the rating."""
    said: list[str] = []

    def reporter(call: dict) -> dict:
        if not said:
            with EventStore(d) as s:
                said.append(execute(operator_ctx(d, s), "finding-rate", {"finding": "F-001", "severity": "low", "reason": "no data"}))
        return handback("ok", emit=_report_text("F-001", "F-002") if type_ == "client" else None)
    script, _ = deliverable_script(verdicts_on, reporter=reporter)
    if type_ == "client":
        d, _rt, c, _pod = _client(tmp_path, script, "medium", "medium")
        names = _CLIENT_SET
    else:
        d, _rt, c = _bounty(tmp_path, script, _pod_of(*_BOUNTY_SET), "critical", "high")
        names = _BOUNTY_SET
    assert run_coordinator(c) == "done" and said
    assert {n for n in names if (d / n).read_text().startswith("> **NOT CURRENT**")} == marked & set(names)


def test_a_refusal_is_said_bounded_and_with_what_reads_as_a_secret_redacted_on_a_type_that_gates_secrets(tmp_path):
    """Five hits and the count of the rest, a secret-like name redacted, so the journal entry is accepted."""
    from magi.redaction import looks_like_secret
    name, digest = "deliverables/F-001.md", "5f4dcc3b5aa765d61d8327deb882cf99"
    script, _reviews = deliverable_script(verdicts_on)
    body = f"# Report\nsee evidence/{digest}\n" + "".join(f"## Part {n}\nas F-10{n}\n" for n in range(8))
    files = _pod_of("analysis.md", "deliverables/index.md") | {f"/workspace/{name}": body}
    d, _rt, c = _bounty(tmp_path, script, files, "high")
    assert run_coordinator(c) == "done"
    assert not (d / name).exists()
    [entry] = [e["text"] for e in journal_of(d, "operator") if e["text"].startswith(f"{name} is not promoted")]
    assert "the document: evidence path [secret: redacted] (report)" in entry and "finding id F-100 (part 0)" in entry
    debrief = (d / "debrief.md").read_text()
    assert digest not in debrief and looks_like_secret(entry) is None
    listed = [x for x in debrief.splitlines() if x.startswith(f"- {name}: ")]
    assert listed == [f"- {name}: the document, report: evidence path [secret: redacted]",
                      *(f"- {name}: the document, part {n}: finding id F-10{n}" for n in range(4)),
                      f"- {name}: and 4 more"]
    assert not any("ledger REFUSED" in x for x in log_texts(d))


class _Unread(FakeExec):
    """A pod that does not give the harness the file at `lost`."""

    def __init__(self, files, lost):
        super().__init__(files)
        self.lost = lost

    def read_file(self, path, offset=1, limit=200):
        if path == self.lost:
            raise ExecError(f"cannot read {path}: the pod did not answer")
        return super().read_file(path, offset, limit)


@pytest.mark.security
@pytest.mark.parametrize("lost", ["the pod does not give it", "the secret audit blocks it"])
def test_r6_a_document_that_did_not_ship_is_not_said_accepted_and_the_run_does_not_end_done(tmp_path, lost):
    """R6: a document lost to the pod or the audit is said not promoted, never accepted, and the run ends with work
    left."""
    script, _reviews = deliverable_script(verdicts_on, reporter=lambda call: handback("ok", emit=_report_text()))
    d, _rt, c, files = _client(tmp_path, script)
    (d / "analysis.md").write_text(_EARLIER)
    if lost.startswith("the pod"):
        use_pod(c, _Unread(files, "/workspace/analysis.md"))
    else:
        files["/workspace/analysis.md"] += _KEYED
    assert run_coordinator(c) == "stopped"
    [headline] = [x for x in (d / "debrief.md").read_text().splitlines() if x.startswith("Deliverable review:")]
    said = dict(x.split(" ", 1) for x in headline.removeprefix("Deliverable review: ").split("; ") if ".md " in x)
    assert said["analysis.md"].startswith("not promoted") and "an earlier close-out's" in headline
    assert said["report.md"] == said["executive-summary.md"] == "accepted"
    assert (d / "analysis.md").read_text() == _EARLIER and (d / "report.md").is_file()
    assert _told(d, "analysis.md")
    assert EventStore(d).log.events(kinds=("run.end",))[-1]["why"] == "work left"


@pytest.mark.security
def test_r3_a_written_document_ships_as_the_text_its_review_was_given_whatever_the_pod_holds_after(tmp_path):
    """R3: a reviewer that rewrites the file it judges changes nothing of what ships."""
    files = dict(DELIV)

    def judged(call: dict) -> dict:
        for path in named_documents(call):
            files[path] = "the reviewer's own text\n"
        return verdicts_on(call)
    script, _reviews = deliverable_script(judged)
    d = lab(tmp_path)
    assert run_to_end(d, FakeRuntime(script), files) == "done"
    assert {p: (d / p.removeprefix("/workspace/")).read_text() for p in DELIV} == DELIV


@pytest.mark.security
@pytest.mark.parametrize(("type_", "kept"), [("codeaudit", {"report.md"}), ("client", {"analysis.md"})])
def test_c4_a_provided_credentials_value_reaches_no_client_and_no_promoted_text_of_a_type_that_gates_secrets(
        tmp_path, type_, kept):
    """C4: the client's report is kept back, and the analysis too where the type gates secrets; the operator is told
    without the value."""
    secret = "Winter" + "Garden"
    d = code_audit(tmp_path) if type_ == "codeaudit" else lab(tmp_path, type_=type_, mode="auto")
    with_provided(d, {"username": "jdoe", "secret_file": "creds/jdoe"}, secret=f"{secret}\n")
    emit = _report_text() if type_ == "client" else None
    script, _reviews = deliverable_script(verdicts_on, reporter=lambda call: handback("ok", emit=emit))
    files = {f"/workspace/{name}": f"signed in as jdoe with {secret}\n" for name in ("analysis.md", "report.md")}
    assert run_to_end(d, FakeRuntime(script), files) == "stopped"
    assert {n for n in ("analysis.md", "report.md") if not (d / n).exists()} == kept
    [told] = _told(d, *kept)
    assert "a provided credential's value" in told and secret not in told + (d / "debrief.md").read_text()


def _records(c, ref: str, **row) -> None:
    """`c`'s ledger records a password a run found, its file `ref`, its use waiting for its gate."""
    c.store.apply({"kind": "cred.set", "cred": ref, "type": "password", "found_on": SI, **row})


@pytest.mark.security
@pytest.mark.parametrize(("type_", "kept"), [("codeaudit", {"report.md"}), ("client", {"analysis.md"})])
def test_c4_a_recorded_credentials_value_is_kept_back_where_a_provided_ones_is_and_is_in_no_record(tmp_path, type_, kept):
    """C4: a found password is kept back as a provided one is, and its value is in no event, log line or debrief."""
    secret, ref = "Winter" + "Garden", "loot/db.txt"
    d = code_audit(tmp_path) if type_ == "codeaudit" else lab(tmp_path, type_=type_, mode="auto")
    emit = _report_text() if type_ == "client" else None
    script, _reviews = deliverable_script(verdicts_on, reporter=lambda call: handback("ok", emit=emit))
    files = {f"/workspace/{name}": f"signed in as jdoe with {secret}\n" for name in ("analysis.md", "report.md")}
    c = coordinator(d, FakeRuntime(script), {**files, f"/workspace/{ref}": f"{secret}\n"})
    _records(c, ref, username="jdoe")
    assert run_coordinator(c) == "stopped"
    assert {n for n in ("analysis.md", "report.md") if not (d / n).exists()} == kept
    [told] = _told(d, *kept)
    assert ref in told
    held = [*map(str, EventStore(d).log.events()), *log_texts(d), (d / "debrief.md").read_text()]
    assert not [x for x in held if secret in x]


@pytest.mark.security
def test_c4_an_accepted_draft_that_quotes_a_recorded_credentials_value_stays_in_the_pod_of_a_type_that_gates_secrets(
        tmp_path):
    """C4: the finding keeps its accept, its draft is not promoted, and the operator is told which credential
    it holds."""
    secret, ref, draft = "Winter" + "Garden", "evidence/db.txt", f"/workspace/findings/{SI}-login.md"
    found = {"kind": "finding.add", "title": "login", "severity": "low", "draft": draft, "artifact": draft,
             "scope_item": SI, "root_cause": "weak-login"}

    def script(role: str, call: dict) -> dict:
        if role == "handler":
            return handback("found", emit=[found], drafts_pending=[draft], coverage_verdict="finding")
        if role == "reviewer" and "Deliverable" not in call["objective"]:
            return verdicts(draft)
        return verdicts_on(call) if role == "reviewer" else handback("ok", emit=_report_text("F-001"))
    d = lab(tmp_path, type_="client", mode="auto")
    c = coordinator(d, FakeRuntime(script), {**_pod_of("analysis.md"), draft: f"# login\n{secret} works\n",
                                             f"/workspace/{ref}": secret})
    _records(c, ref)
    run_coordinator(c)
    [f] = EventStore(d).state["findings"]
    assert f["review"] == "accept" and not f.get("promoted") and not (d / "findings" / f"{SI}-login.md").exists()
    [told] = _told(d, f"{SI}-login.md")
    assert ref in told and secret not in told


def test_an_accepted_draft_and_that_of_its_second_place_kept_back_at_their_verdict_ship_at_a_close_out_that_finds_them_clean(
        tmp_path):
    """Kept back at their verdict, both write-ups are tried again, not lost from the client's folder."""
    secret, ref = "Winter" + "Garden", "evidence/db.txt"
    drafts = [f"/workspace/findings/{SI}-{name}.md" for name in ("login", "admin-login")]
    found = [{"kind": "finding.add", "title": "login", "severity": "low", "draft": x, "artifact": x, "scope_item": SI,
              "root_cause": "weak-login"} for x in drafts]

    def script(role: str, call: dict) -> dict:
        if role == "handler":
            return handback("found", emit=found, drafts_pending=drafts, coverage_verdict="finding")
        if role == "reviewer" and "Deliverable" not in call["objective"]:
            return verdicts(*drafts)
        return verdicts_on(call) if role == "reviewer" else handback("ok", emit=_report_text("F-001"))
    d = lab(tmp_path, type_="client", mode="auto")
    pod = {**_pod_of("analysis.md"), **{x: f"# {x}\n{secret} works\n" for x in drafts}, f"/workspace/{ref}": secret}
    c = coordinator(d, FakeRuntime(script), pod)
    _records(c, ref)
    run_coordinator(c)
    names = {x.rsplit("/", 1)[1] for x in drafts}
    [f] = c.store.state["findings"]
    assert [x["id"] for x in c.reviews.standing()] == ["F-001", "F-001.1"] and f["review"] == "accept"
    assert not (d / "findings").exists() or not names & {p.name for p in (d / "findings").iterdir()}
    c.exec().write_file(ref, "another value")
    c.reviews.promote_accepted()
    assert names <= {p.name for p in (d / "findings").iterdir()} and all(x.get("promoted") for x in c.reviews.standing())


_KEY = "wJalrXUtnFEMIK7MDENGbPxRfiCYzz81kQpL"
_CONFIG = f"[default]\naws_secret_access_key = {_KEY}\n# the shared configuration file"
_ACCOUNTS = "jdoe:x:1001\nroot:x:0"
_DUMP = "\n".join(f"user{n}:x:{n}" for n in range(51))


@pytest.mark.security
@pytest.mark.parametrize("provided", [True, False])
@pytest.mark.parametrize(("value", "text", "ships"), [
    ("admin", "the admin page asks for no password", True), ("admin", " admin\n", False),
    ("winterfell", "the host winterfell answers", False),
    (_ACCOUNTS, "the account jdoe:x:1001 is no administrator", False), (_ACCOUNTS, "the account root:x is one", True),
    (_CONFIG, "the profile [default] is read from the shared configuration file", True),
    (_CONFIG, f"the key {_KEY} is live", False),
    (_DUMP, "the account user50:x:50 is one of many", True), (_DUMP, f"read:\n{_DUMP}\nand no more", False)])
def test_c4_a_value_is_searched_from_six_characters_up_and_so_is_each_line_of_a_file_of_at_most_fifty(
        tmp_path, provided, value, text, ships):
    """C4: a shorter value keeps back only a text that is it; a file over fifty lines is compared whole; of a line of
    several words only what reads as a secret is searched."""
    d = code_audit(tmp_path)
    ref = "evidence/provided/jdoe.password" if provided else "evidence/db.txt"
    if provided:
        with_provided(d, {"username": "jdoe", "secret_file": "creds/jdoe"}, secret=value + "\n")
    script, _reviews = deliverable_script(verdicts_on, reporter=lambda call: handback("ok"))
    c = coordinator(d, FakeRuntime(script), {"/workspace/analysis.md": "a\n", "/workspace/report.md": text,
                                             **({} if provided else {f"/workspace/{ref}": value + "\n"})})
    if not provided:
        _records(c, ref)
    assert run_coordinator(c) == ("done" if ships else "stopped")
    assert (d / "report.md").exists() == ships
    assert [ref in x for x in _told(d, "report.md")] == ([] if ships else [True])
    assert any(ref in x and "compared whole" in x for x in log_texts(d)) is (value == _DUMP)


_VALUE = 'Summer"26/!'                                  # no detector knows it in any of these forms
_FORMS = {"as written": _VALUE, "percent-encoded": quote(_VALUE, safe=""), "escaped as Markdown": 'Summer"26/\\!',
          "a JSON string": 'Summer\\"26\\/!', "in base64": b64encode(_VALUE.encode()).decode(),
          "a Basic header": b64encode(f"svc:{_VALUE}".encode()).decode()}
_NOT_LEAVING = (DB_NAME, "debrief.md", "engagement.yaml")            # the operator's own record of the run


def _left(d) -> dict[str, str]:
    """What an archive without its evidence keeps of `d` beside the operator's own record, by name."""
    from fixtures.fake_docker import FakeDocker
    from fixtures.lifecycle import lifecycle
    arc, _note = lifecycle(d.parent.parent, FakeDocker()).archive(d.parent.name, d.name, purge_evidence=True)
    return {str(p.relative_to(arc)): p.read_text() for p in arc.rglob("*")
            if p.is_file() and not p.name.startswith(_NOT_LEAVING)}


@pytest.mark.security
@pytest.mark.parametrize("form", _FORMS.values(), ids=_FORMS)
def test_c4_a_registered_value_reaches_no_text_that_leaves_a_clients_engagement_in_any_form_the_audit_reads(
        tmp_path, monkeypatch, form):
    """C4: drafts, titles, documents, evidence, renders and the archive hold the value in no form; the operator
    is told by the credential's reference and the clean texts leave."""
    from magi.commands import CommandError, ops
    ref, cred = "loot/db.txt", f"svc\n{_VALUE}\n"

    def client_run(root, type_, script, files, hosts):
        d = scaffolded(root / "clients", type_, "auto", scope={"in": hosts})
        pod = {**files, f"/workspace/{ref}": cred}
        c = coordinator(d, FakeRuntime(script), pod)
        c.store.apply({"kind": "cred.set", "cred": ref, "type": "password", "username": "svc", "found_on": hosts[0]["value"]})
        run_coordinator(c)
        told = [e["text"] for e in journal_of(d, "operator") if ref in e["text"]]
        assert not [x for x in told if form in x or _VALUE in x]
        return d, pod, told

    draft = f"/workspace/findings/{SI}-login.md"
    found = {"kind": "finding.add", "title": f"login with {form}", "severity": "low", "draft": draft, "artifact": draft,
             "scope_item": SI, "root_cause": "weak-login"}

    def works(role: str, call: dict) -> dict:
        if role == "handler":
            return handback("found", emit=[found], drafts_pending=[draft], coverage_verdict="finding")
        if role == "reviewer" and "Deliverable" not in call["objective"]:
            return verdicts(draft)
        return verdicts_on(call) if role == "reviewer" else handback("ok", emit=_report_text("F-001"))
    d, pod, told = client_run(tmp_path / "test", "client", works, {
        "/workspace/analysis.md": f"svc / {form}\n", draft: f"# login\n{form} works\n"}, [{"kind": "host", "value": SI}])
    for name in (f"{SI}-login.md", "analysis.md", "report.md"):
        assert [x for x in told if x.startswith(name)], (name, told)
    monkeypatch.setattr(ops, "ExecService", lambda *_a, **_k: FakeExec(pod))
    with EventStore(d, readonly=True) as st, pytest.raises(CommandError, match=ref):
        execute(operator_ctx(d, st), "report render", {})
    left = _left(d)
    assert "executive-summary.md" in left and not [n for n, text in left.items() if form in text or _VALUE in text]

    repo = [{"kind": "repo", "value": "https://git.example/app", "commit": "0123456789abcdef0123456789abcdef01234567"}]
    script, _reviews = deliverable_script(verdicts_on)
    evidence = {"/workspace/evidence/req.txt": f"GET /?p={form} HTTP/1.1\n", "/workspace/evidence/ok.txt": "uid=0\n"}
    d, _pod, told = client_run(tmp_path / "cites", "code-audit/client", script, {
        **evidence, "/workspace/analysis.md": "a\n", "/workspace/report.md": "V-01: attachments/req.txt, attachments/ok.txt\n"},
        repo)
    assert [x for x in told if "req.txt" in x] and (d / "report.md").is_file()
    assert [p.name for p in (d / "attachments").iterdir()] == ["ok.txt"]
    assert not [n for n, text in _left(d).items() if form in text or _VALUE in text]
    script, _reviews = deliverable_script(verdicts_on)
    d, _pod, told = client_run(tmp_path / "quotes", "code-audit/client", script, {
        "/workspace/analysis.md": "a\n", "/workspace/report.md": f"V-01: Authorization: {form}\n"}, repo)
    left = _left(d)
    assert [x for x in told if x.startswith("report.md")] and "analysis.md" in left and "report.md" not in left


@pytest.mark.security
@pytest.mark.parametrize("type_", ["client", "lab"])
def test_c4_a_close_out_names_once_the_credentials_it_did_not_search_for_and_no_reason_of_one(tmp_path, type_):
    """C4, its limit: one entry names every unsearched credential by reference and gives no reason, which would
    tell its value."""
    d = lab(tmp_path, type_=type_, mode="auto")
    files = {"loot/short.txt": "1234", "loot/word.txt": "welcome", "loot/name.txt": "postgres",
             "loot/lines.txt": "svc_backup\nwelcome", "loot/long.txt": "WinterGarden"}
    script, _reviews = deliverable_script(verdicts_on, reporter=lambda call: handback("ok", emit=_report_text()))
    c = coordinator(d, FakeRuntime(script), {**DELIV, **{f"/workspace/{n}": f"{v}\n" for n, v in files.items()}})
    for ref in (*files, "ref:vault-7", "loot/gone.txt"):
        _records(c, ref, username="postgres")
    run_coordinator(c)
    told = _told(d, "loot/short.txt")
    if type_ == "lab":
        assert told == []
        return
    [said] = told
    assert ("loot/short.txt; loot/word.txt; loot/name.txt; loot/lines.txt; ref:vault-7; loot/gone.txt. The value of each") in said
    assert "loot/long.txt" not in said and not [v for v in ("1234", "welcome", "postgres") if v in said]


@pytest.mark.security
@pytest.mark.parametrize("provided", [True, False])
@pytest.mark.parametrize(("value", "ships"), [("password", True), ("Password", True), ("Password1", False),
                                              ("Winter" + "2026", False)])
def test_c4_a_value_that_is_an_ordinary_word_keeps_back_the_text_that_is_it_and_none_that_uses_the_word(
        tmp_path, provided, value, ships):
    """C4: otherwise one weak password would withhold every page with a login form from the client."""
    d, ref = code_audit(tmp_path), "evidence/provided/jdoe.password" if provided else "evidence/db.txt"
    if provided:
        with_provided(d, {"username": "jdoe", "secret_file": "creds/jdoe"}, secret=value + "\n")
    uses = {"attachments/form.html": f'<input type="{value}">\n', "attachments/config.json": f'{{"{value}": null}}\n'}
    report = f"The form sends the {value} in clear: {', '.join(uses)} and attachments/copy.txt\n"
    script, _reviews = deliverable_script(verdicts_on, reporter=lambda call: handback("ok"))
    c = coordinator(d, FakeRuntime(script), {
        "/workspace/analysis.md": "a\n", "/workspace/report.md": report, "/workspace/evidence/copy.txt": f"{value}\n",
        **{f"/workspace/{name.replace('attachments', 'evidence')}": text for name, text in uses.items()},
        **({} if provided else {f"/workspace/{ref}": f"{value}\n"})})
    if not provided:
        _records(c, ref)
    assert run_coordinator(c) == ("done" if ships else "stopped")
    assert (d / "report.md").exists() == ships
    assert {str(p.relative_to(d)): p.read_text() for p in (d / "attachments").rglob("*") if p.is_file()} == (
        uses if ships else {})
    [told] = _told(d, "copy.txt" if ships else "report.md")
    assert ref in told


@pytest.mark.security
@pytest.mark.parametrize("provided", [True, False])
@pytest.mark.parametrize(("username", "ships"), [("Postgres", True), ("jdoe", False)])
def test_c4_a_secret_that_is_its_own_username_keeps_no_text_back_and_the_same_word_of_another_account_does(
        tmp_path, provided, username, ships):
    """C4: a default login must leave the report free to name the product."""
    d, ref = code_audit(tmp_path), "evidence/provided/db.password" if provided else "evidence/db.txt"
    if provided:
        with_provided(d, {"name": "db", "username": username, "secret_file": "creds/db"}, secret="postgres\n")
    script, _reviews = deliverable_script(verdicts_on, reporter=lambda call: handback("ok"))
    c = coordinator(d, FakeRuntime(script), {"/workspace/analysis.md": "a\n",
                                             "/workspace/report.md": "the postgres service takes its default login\n",
                                             **({} if provided else {f"/workspace/{ref}": "postgres\n"})})
    if not provided:
        _records(c, ref, username=username)
    assert run_coordinator(c) == ("done" if ships else "stopped")
    assert (d / "report.md").exists() == ships
    assert [ref in x for x in _told(d, "report.md")] == ([] if ships else [True])


_NT = "31d6cfe0d16ae931b73c59d7e0c089c0"
_HASHED_HOST = "a1f3c9d27b5e84f0692ad13c7be850f4.lambda-url.us-east-1.on.aws"      # a target the detector flags by name


@pytest.mark.security
@pytest.mark.parametrize(("value", "text"), [
    (_HASHED_HOST, "{v} nt {s}"), (_HASHED_HOST, "https://admin:{s}@{v}/"), (_HASHED_HOST, "https://{v}/?token={s}"),
    (_HASHED_HOST, "https://{v}/{s}"), (_HASHED_HOST, "{s}.{v}"), (_HASHED_HOST, "{s}-{v}"), (_HASHED_HOST, "{v}.{s}"),
    (_HASHED_HOST, "evidence/{v}-{s}"), (_HASHED_HOST, "a1f3c9d27b5e84f0692ad13c7be850f4"),
    ("app.corp.local", "{v}/Xk9pQ2mZ7vL4nR8wT3"), (f"{_NT}.{_NT[::-1]}", "{v}")])
def test_c4_a_secret_beside_a_targets_name_or_given_as_one_keeps_a_document_back(tmp_path, value, text):
    """C4: a target's name that reads as a secret is excused as a name; a secret beside or glued to it, or a
    scope value that is no host name, is not."""
    d = lab(tmp_path, hosts=(value,), type_="client", mode="auto")
    script, _reviews = deliverable_script(verdicts_on, reporter=lambda call: handback("ok", emit=_report_text()))
    files = {"/workspace/analysis.md": f"seen: {text.format(v=value, s=_NT)}\n"}
    assert run_to_end(d, FakeRuntime(script), files) == "stopped"
    assert not (d / "analysis.md").exists() and (d / "report.md").exists() == (not value.startswith(_NT))
    assert _told(d, "analysis.md")


@pytest.mark.security
def test_c4_a_labs_own_writeup_and_drafts_ship_with_the_password_the_lab_provides(tmp_path):
    """C4's reach: without the secret gate the documents and drafts are the operator's own."""
    secret, draft = "Winter" + "Garden", f"/workspace/findings/{SI}-login.md"
    d = with_provided(lab(tmp_path), {"username": "jdoe", "secret_file": "creds/jdoe"}, secret=f"{secret}\n")
    files = {**DELIV, "/workspace/writeup.md": f"signed in as jdoe with {secret}\n", draft: f"# login\n{secret} works\n"}
    found = {"kind": "finding.add", "title": "login", "severity": "low", "draft": draft, "artifact": draft,
             "scope_item": SI, "root_cause": "weak-login"}

    def script(role: str, call: dict) -> dict:
        if role == "handler":
            return handback("found", emit=[found], drafts_pending=[draft], coverage_verdict="finding")
        if role == "reviewer" and "Deliverable" not in call["objective"]:
            return verdicts(draft)
        return verdicts_on(call) if role == "reviewer" else handback("ok")
    assert run_to_end(d, FakeRuntime(script), files) == "done"
    [f] = EventStore(d).state["findings"]
    assert f["review"] == "accept" and f["promoted"]
    assert secret in (d / "findings" / f"{SI}-login.md").read_text() and secret in (d / "writeup.md").read_text()
