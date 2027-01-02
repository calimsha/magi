"""Deliverables as views over the ledger: the reporter's report text (`record_report`, `record_summary`) and
`engagement.render.render`, the three cuts of one ledger, their numbering, cross-references and reproductions."""
import re
from typing import get_args

import pytest
from fixtures import ways
from fixtures.content import own_tables
from fixtures.ledger_seed import (
    attempt,
    came_of,
    cleaned,
    finding_event,
    mk,
    on_a_line,
    proof_checked,
    refused,
    seed,
    spawn,
)
from fixtures.worker import caller, helper_ctx, mcp_over, refused_text, tool_text

from magi.engagement import render as RD
from magi.engagement.profile import Audience, View
from magi.engagement.render import AUDIENCE, Selection, render
from magi.engagement.render.scrub import NOT_PRINTED
from magi.state import internal_names as IN
from magi.state import paths as P
from magi.state import report as RP
from magi.state.fold.findings import draft_record
from magi.state.rows import pod_key
from magi.state.runs import SUMMARY_MAX
from magi.state.views import viewed

A, B = "10.0.0.5", "10.0.0.6"
TEXT = {
    "description": "The search endpoint builds its query from the request parameter without binding it.",
    "business_risk": "Anyone who can reach the search page can read every customer record the application stores.",
    "remediation_high": "Bind the search parameter instead of concatenating it.",
    "remediation_technical": "In the query function pass the term as a bound parameter to the driver's execute call.",
}
SUMMARY = ("The assessment showed that an outside user can read customer records through the public search page and "
           "that one administrative account is reachable from the internet. Both rest on input the application "
           "trusts, and neither needs an account of the organisation.")


def _text(n: int) -> dict[str, str]:
    """Report text that names its finding by `n`, so a document shows whose it printed."""
    return {k: f"{v} (text {n})" for k, v in TEXT.items()}


# ---------------------------------------------------------------- 5.1: the reporter's report text


def test_a_finding_sent_back_or_rejected_and_an_entry_point_take_no_report_text(tmp_path):
    """Report text names an accepted finding by its own id: `record_report` on a finding its review sent back or
    rejected is refused, and so is the id of an accepted finding's entry point. Nothing is recorded."""
    ctx = helper_ctx(tmp_path, "reporter", "h1")
    st = ctx.store
    for name, cause, site in (("a", "rc-a", "app/search.py:query"), ("a2", "rc-a2", "app/search.py:query"),
                              ("b", "rc-b", "app/admin.py:rows"), ("c", "rc-c", "app/export.py:run")):
        st.apply(finding_event("h1", name, cause, "high", fix_site=site))       # F-001, F-001.e1, F-002, F-003
    for fid, verdict in (("F-001", "accept"), ("F-002", "revise"), ("F-003", "reject")):
        st.apply({"kind": "finding.review", "id": fid, "verdict": verdict})
    assert [e["id"] for e in st.state["findings"][0]["entry_points"]] == ["F-001.e1"]
    call = caller(mcp_over(ctx))
    seq = st.state["last_seq"]
    for fid, why in (("F-002", "revise: only an accepted finding"), ("F-003", "reject: only an accepted finding"),
                     ("F-001.e1", "by its own id")):
        assert why in refused_text(call("record_report", id=fid, **TEXT)), fid
    assert st.state["last_seq"] == seq and RP.owed(st.state) == ["F-001"]


def test_report_text_passes_the_secret_gate_of_a_type_that_gates_secrets(tmp_path):
    """On an engagement that gates secrets `record_report` and `record_summary` refuse a text holding a literal secret
    and record nothing; a type that does not gate secrets records the same texts."""
    ctx = helper_ctx(tmp_path, "reporter", "h1", type_="client", mode="supervised")
    ctx.store.apply(finding_event("h1", "a", "rc-a", "low"))
    ctx.store.apply({"kind": "finding.review", "id": "F-001", "verdict": "accept"})
    key = "-----BEGIN OPENSSH PRIVATE KEY-----"
    call = caller(mcp_over(ctx))
    refused_text(call("record_report", id="F-001", **{**TEXT, "remediation_technical": f"Rotate {key} and the rest."}))
    refused_text(call("record_summary", summary=f"{SUMMARY} {key}"))
    assert "report" not in ctx.store.state["findings"][0] and RP.summary(ctx.store.state) == ""
    lab = helper_ctx(tmp_path / "lab", "reporter", "h1")                     # a type that does not gate secrets
    lab.store.apply(finding_event("h1", "a", "rc-a", "low"))
    lab.store.apply({"kind": "finding.review", "id": "F-001", "verdict": "accept"})
    leaked = {**TEXT, "remediation_technical": f"Rotate {key} and the rest."}
    call = caller(mcp_over(lab))
    tool_text(call("record_report", id="F-001", **leaked))
    tool_text(call("record_summary", summary=f"{SUMMARY} {key}"))
    assert (RP.text_of(lab.store.state["findings"][0]), RP.summary(lab.store.state)) == (leaked, f"{SUMMARY} {key}")


# ---------------------------------------------------------------- 5.2: one ledger, three cuts

J = {name: f"20261101-0000{n:02d}-abc{n:03d}" for n, name in enumerate(
    ("before", "search", "export", "admin", "dump", "ping", "long", "orders", "saved", "written", "named", "read",
     "query", "sent", "body", "pattern", "glob", "directory"), 1)}
COMMANDS = {
    "before": "curl -s https://10.0.0.5/profile",
    "search": "curl -s 'https://10.0.0.5/search?q=%27%20UNION%20SELECT%20name%20FROM%20users--'",
    "export": "curl -s -X POST https://10.0.0.5/export -d 'q=1 OR 1=1'",
    "admin": "curl -s https://10.0.0.5/admin/list?sort=name;select+1",
    "dump": "sqlmap -u https://10.0.0.6/item?id=1 --dump -o evidence/f-002-dump.txt",
    "ping": "printf 'line one\\n```\\nline three\\n' | nc 10.0.0.6 7",
    "long": "python3 - <<'EOF'\n" + "\n".join(f"print('step {i}')" for i in range(40)) + "\nEOF",
    "saved": "curl -s https://10.0.0.6/item?id=1 | tee evidence/item/saved.txt | grep -c secret",
    "written": "curl -s https://10.0.0.6/item?id=2 -o evidence/body.txt > /workspace/evidence/written.txt 2>evidence/err.txt",
    "named": "curl -s https://10.0.0.6/item?id=3 | tee evidence/f-003-x.txt",
    "read": "curl -s https://10.0.0.6/item?id=4 | tee evidence/read.txt; cat jobs/20261101-000002-abc002.out",
    "query": "curl -s 'https://10.0.0.6/item?id=5&file=evidence/a.txt' | tee evidence/query.txt",
    "sent": "curl -s https://10.0.0.6/item?id=6 -d 'see evidence/a.txt'",
    "body": "curl -s https://10.0.0.6/item?id=7 -d @- <<EOF | tee evidence/body.txt\nsee evidence/a.txt\nEOF",
    "pattern": "grep -rn 'evidence/' src",
    "glob": "cat evidence/*.txt",
    "directory": "rm -rf evidence/",
    "orders": "for i in $(seq 1 40); do curl -s https://10.0.0.6/api/orders/$i -H 'X-Role: admin' -o /dev/null "
              "-w '%{http_code}\\n'; done | sort | uniq -c | tee /workspace/tmp/orders.txt | grep -c 200 && echo "
              "read-back-done && curl -s https://10.0.0.6/api/orders/1",
}
DIGEST = "ab" * 32


def _job(s, name: str) -> None:
    """Index the start of job `name` as the exec service does."""
    cmd = COMMANDS[name]
    s.runs.record_transcript(ts=1.0e9, worker_id="w1", tool="job_start", summary=cmd[:SUMMARY_MAX],
                             path=f"/workspace/jobs/{J[name]}", exit_code=None, duration_ms=1, command=cmd)


def _finding(s, si, name, cause, severity, *, job=None, grade="reached", before=None, proof=None, accept=True, **kw) -> str:
    """Record draft `name` on `si` (with a checked proof on job `job` graded `grade`, or the given `proof`), accept it
    unless told not to; the ledger id it was recorded under."""
    if job is not None:
        proof = {"kind": "exec_marker", "ref": J[job], "marker": f"marker of {name}", "shows": grade,
                 "observed": f"the {name} request was sent and its answer read",
                 **({"before": J[before]} if before else {})}
    ev = finding_event(si, name, cause, severity, **({"proof": proof} if proof else {}), **kw)
    s.apply(ev)
    if proof:
        proof_checked(s, ev["draft"], proof, digest=DIGEST, grade=grade,
                      **({"note": "effect not shown: it needs `before`"} if grade == "accepted" else {}))
    rid = str((draft_record(s.state, pod_key(ev["draft"]) or "", s.instances) or {})["id"])
    if accept:
        s.apply({"kind": "finding.review", "id": rid, "verdict": "accept"})
    return rid


@pytest.fixture
def ledger(tmp_path):
    """One ledger with accepted, `accepted`-graded, unproven and pending findings (F-001 to F-006, F-001 with an entry
    point and an instance), report text for three, the executive summary, a chain link, coverage and a loose end."""
    s = mk(tmp_path, slug="acme-app-v3")
    seed(s, A, B)
    for name in J:
        _job(s, name)
    site = "app/search.py:query"
    ids = [_finding(s, A, "search", "sqli-search", "high", job="search", grade="effect", before="before", fix_site=site,
                    affected=f"https://{A}/search", preconditions=["a session cookie"]),
           _finding(s, A, "export", "sqli-export", "high", job="export", grade="accepted", fix_site=site,
                    affected=f"https://{A}/export"),
           _finding(s, A, "admin", "sqli-search", "medium", job="admin", grade="reached", fix_site="app/admin.py:rows",
                    affected=f"https://{A}/admin/list")]
    s.runs.record_transcript(ts=1.0e9, worker_id="w1", tool="evidence_write", summary=J["dump"],
                             path="/workspace/evidence/dump.txt", exit_code=None, duration_ms=1, digest=DIGEST)
    ids += [_finding(s, B, "dump", "item-id-injection", "critical", grade="accepted", proof={
                "kind": "evidence_file", "ref": "evidence/dump.txt", "marker": "root:x:0:0", "shows": "accepted",
                "observed": "the dump of the users table was written"}),
            _finding(s, A, "banner", "version-disclosed", "medium"),
            _finding(s, B, "echo", "echo-open", "low", job="long", grade="effect", before="ping"),
            _finding(s, B, "note", "note-only", "info", accept=False),
            _finding(s, B, "orders", "orders-acl", "high", job="orders", grade="effect", before="before")]
    assert ids == ["F-001", "F-001.e1", "F-001.1", "F-002", "F-003", "F-004", "F-005", "F-006"]
    for n in (1, 2, 6):
        s.apply({"kind": "finding.report", "id": f"F-00{n}", **_text(n)})
    s.apply({"kind": "report.summary", "summary": SUMMARY})
    s.apply({"kind": "chainlink", "from": "internet", "to": B, "via": "item id injection", "finding": "F-002",
             "status": "confirmed"})
    s.apply({"kind": "chainlink", "from": B, "to": A, "via": "banner", "finding": "F-003", "status": "hypothesis"})
    cleaned(s, B, {"what": "test order 4711", "where": f"https://{B}/api/orders/4711", "cleanup_kind": "artifact"})
    s.apply({"kind": "coverage.close", "scope_item": A, "verdict": "finding"})
    s.apply({"kind": "coverage.close", "scope_item": B, "verdict": "finding"})
    assert s.verify()
    return s


def _inventory_part(s) -> dict[str, list[list[str]]]:
    """The inventory part of `s`'s ledger document: each `###` heading under it, "" for the hosts it opens with → the
    cells of its table's rows."""
    text = render(s, Selection(audience="internal"))[0].text
    if "\n## Inventory\n" not in text:
        return {}
    part = text.split("\n## Inventory\n", 1)[1].split("\n## ", 1)[0]
    return {head.split("\n", 1)[0].strip(): [[c.strip() for c in ln.strip("|").split(" | ")]
                                             for ln in head.splitlines()[3:] if ln.startswith("| ")]
            for head in f"\n{part}".split("\n### ")}


def test_the_ledger_document_holds_the_hosts_in_their_order_with_the_inventorys_records_and_what_the_order_leaves_out(
        tmp_path, monkeypatch):
    """No inventory part while it is empty. Then the hosts in the list's order, a map-only one too, the families
    placed nowhere and the register diff."""
    own_tables(monkeypatch, tmp_path / "content", "oddity")
    s = mk(tmp_path / "e")
    seed(s, A, B)
    assert _inventory_part(s) == {}
    s.apply_many([{"kind": "inventory.upsert", "asset": a, **f} for a, f in (
        ("cdn.acme.test", {"cls": "third-party", "evidence": "CNAME to a CDN"}),
        ("shop.acme.test", {"cls": "owned", "live": True, "services": ["web"], "bucket": "unmanaged",
                            "evidence": "registrant is Acme"}),
        (A, {"cls": "in", "live": True, "services": ["mgmt", "web"], "bucket": "managed", "evidence": "a scope entry"}),
        ("old.acme.test", {"cls": "in", "live": False, "bucket": "stale", "evidence": "a scope entry"}))])
    for host, port in (("shop.acme.test", "6379/tcp:redis"), (B, "8080/tcp:http")):
        s.apply({"kind": "map.upsert_host", "host": host, "ports": [port], "run": "ext-ports", "facts": [
            {"what": f"nuclei:odd http://{host}/m", "value": "severity info, name M, class http/oddity",
             "method": "nuclei"}]})
    state = next(r["state"] for r in s.state["coverage"] if r["scope_item"] == A)
    part, told = _inventory_part(s), {h.host: h.told for h in s.ranking().hosts}
    unseen = told["cdn.acme.test"]
    assert part.pop("") == [
        ["1", "shop.acme.test", told["shop.acme.test"], "-", "-", "owned", "registrant is Acme", "yes", "web", "unmanaged", "no"],
        ["2", B, told[B], "-", "-", "-", "-", "-", "-", "-", f"{B} ({state})"],
        ["3", A, unseen, "-", "-", "in", "a scope entry", "yes", "mgmt, web", "managed", f"{A} ({state})"],
        ["4", "cdn.acme.test", unseen, "-", "-", "third-party", "CNAME to a CDN", "not probed", "-", "-", "no"],
        ["5", "old.acme.test", unseen, "-", "-", "in", "a scope entry", "no", "-", "stale", "no"]]
    assert "a data service is reachable" in told["shop.acme.test"] and told[B] != unseen
    assert part == {
        "Families the order places nowhere": [[u.family, u.says, "2"] for u in s.ranking().unplaced],
        "Register diff": [["managed", "1", A], ["unmanaged", "1", "shop.acme.test"], ["stale", "1", "old.acme.test"]]}
    assert part["Families the order places nowhere"]


def test_every_view_a_type_may_name_is_rendered_for_one_audience():
    assert set(AUDIENCE) == set(get_args(View)) and set(AUDIENCE.values()) == {"client", "internal"}
    with pytest.raises(ValueError, match="min_grade"):
        Selection(min_grade="shown")
    with pytest.raises(ValueError, match="min_severity"):
        Selection(min_severity="urgent")


# ---------------------------------------------------------------- 5.3: the scrub

SLUG = "acme-app-v3"


def _clean(tmp_path, slug: str = SLUG):
    """A ledger whose one accepted finding (F-001, demonstrated on job `search`) and report text hold no internal
    name: its client documents render."""
    s = mk(tmp_path, slug=slug)
    seed(s, A, B)
    for name in ("before", "search", "export", "dump"):
        _job(s, name)
    _finding(s, A, "search", "sqli-search", "high", job="search", grade="effect", before="before",
             affected=f"https://{A}/search")
    s.apply({"kind": "finding.report", "id": "F-001", **_text(1)})
    s.apply({"kind": "report.summary", "summary": SUMMARY})
    return s


def _second(s, *, title: str = "export answers anyone", observed: str = "the export was sent and every row read back",
            **kw) -> None:
    """A second accepted finding (F-002, a medium on B whose checked proof is job `export`) with `title` and the
    `observed` sentence of its proof."""
    proof = {"kind": "exec_marker", "ref": J["export"], "marker": "rows exported", "shows": "accepted", "observed": observed}
    assert _finding(s, B, "export", "export-acl", "medium", proof=proof, grade="accepted", title=title, **kw) == "F-002"


# kind -> (what of F-002 holds the name, the name, the part of the entry the hit is in)
HELD = {
    "finding id": ({"title": "the same flaw as F-001 on the export page"}, "F-001", {"summary", "title"}),
    "job id": ({"observed": f"job {J['export']} sent the export and read every row back"}, J["export"], {"observed"}),
    "evidence path": ({"title": "users table written to evidence/users.txt"}, "evidence/users.txt", {"summary", "title"}),
    "engagement slug": ({"observed": "the export of the Acme-App-V3 tenant was sent and every row read back"},
                        "Acme-App-V3", {"observed"}),
}


@pytest.mark.parametrize("kind", sorted(HELD))
def test_a_client_document_that_holds_an_internal_name_is_refused_with_its_hits_and_has_no_text(tmp_path, kind):
    """The executive summary, which prints neither a title nor an observed sentence, and a cut that leaves the finding
    out still render, as does the internal ledger document."""
    fields, name, places = HELD[kind]
    s = _clean(tmp_path)
    assert [d.refused for d in render(s, Selection())] == [(), ()]
    _second(s, **fields)
    summary, report = render(s, Selection())
    assert summary.refused == () and "# Executive summary" in summary.text
    assert {(h.entry, h.kind, h.text) for h in report.refused} == {("V-02", kind, name)}
    assert {h.where for h in report.refused} == places and report.ids["V-02"] == "F-002"
    assert f"V-02: {kind} {name} ({', '.join(sorted(places))})" == report.why
    with pytest.raises(RD.RefusedDocument, match=re.escape(f"report.md is refused: V-02: {kind} {name}")):
        _ = report.text
    assert report.body == "" and name not in repr(report.withheld)
    [internal] = render(s, Selection(audience="internal"))
    assert internal.refused == () and name in internal.text and "| [V-02](#v-02) | F-002 |" in internal.text
    high = render(s, Selection(min_severity="high"))
    assert [d.refused for d in high] == [(), ()] and name not in high[1].text


def test_a_command_a_marker_and_a_secondary_fact_that_hold_an_internal_name_are_left_out_and_said_to_be(tmp_path):
    """The client's report still renders, says at each place what it left out and lists it in `withheld`.
    The internal ledger document prints everything as recorded."""
    s = _clean(tmp_path)
    marker = "canary-F-001-a"
    proof = {"kind": "exec_marker", "ref": J["dump"], "marker": marker, "shows": "reached",
             "observed": "the dump request was answered"}
    _finding(s, B, "dump", "item-id-injection", "low", proof=proof, grade="reached", affected=f"https://{B}/item",
             preconditions=["the session F-001 gives", "a browser"])
    s.apply({"kind": "chainlink", "from": "internet", "to": B, "via": "the read of F-001", "status": "confirmed"})
    cleaned(s, B, {"what": "test order 4711", "where": "/workspace/evidence/orders.txt", "cleanup_kind": "artifact"})
    _summary, report = render(s, Selection())
    assert report.refused == () and not IN.find(report.text, SLUG)
    text = report.text
    assert COMMANDS["dump"] not in text and marker not in text and COMMANDS["search"] in text
    assert on_a_line(text, "Step 1, ", NOT_PRINTED)
    assert on_a_line(text, "Expected: ", NOT_PRINTED)
    assert on_a_line(text, f"Preconditions: {NOT_PRINTED}", "; a browser.")
    assert f"| 1 | internet | 10.0.0.6 | {NOT_PRINTED}" in text and f"| test order 4711 | {NOT_PRINTED}" in text
    assert [str(h) for h in report.withheld] == [
        "V-02, preconditions: finding id F-001",
        "V-02.1, reproduction step 1: finding id F-002",
        "V-02.1, expected output: finding id F-001",
        "the document, attack chain link 1: finding id F-001",
        "the document, loose end 1: evidence path /workspace/evidence/orders.txt"]
    internal = render(s, Selection(audience="internal"))[0]
    assert internal.withheld == () and all(x in internal.text for x in (
        COMMANDS["dump"], marker, "the session F-001 gives", "the read of F-001", "/workspace/evidence/orders.txt"))


@pytest.mark.security
def test_r6_a_clients_command_names_an_evidence_file_by_its_file_name_and_is_withheld_for_any_other_internal_name(tmp_path):
    """R6: a file under `evidence/` named as a word of its own is printed without the directory. A command with any
    other internal name is withheld, never altered. The operator's document prints each as it ran."""
    s = _clean(tmp_path)
    names = ("saved", "written", "named", "read", "query", "sent", "body", "pattern", "glob", "directory")
    for name in names:
        _job(s, name)
        _finding(s, B, name, f"rc-{name}", "low", job=name)
    _summary, report = render(s, Selection())
    text = report.text
    assert "\ncurl -s https://10.0.0.6/item?id=1 | tee saved.txt | grep -c secret\n" in text
    assert "\ncurl -s https://10.0.0.6/item?id=2 -o body.txt > written.txt 2>err.txt\n" in text
    assert text.count("the command whose output shows it: _not printed") == 8
    assert not any(x in text for x in ("id=3", "id=4", "id=5", "id=6", "id=7", "grep -rn", "cat ", "rm -rf"))
    assert [(h.kind, h.text) for h in report.withheld] == [
        ("finding id", "F-003"), ("job id", J["search"]), *[("evidence path", "evidence/a.txt")] * 3,
        *[("evidence path", "evidence/")] * 3]
    assert not IN.find(text, SLUG)
    [internal] = render(s, Selection(audience="internal"))
    assert all(COMMANDS[name] in internal.text for name in names)


def test_a_client_document_never_prints_the_note_of_the_harness_proof_check(tmp_path):
    """The check's note is written for the worker and names jobs: a finding that is not demonstrated says what was
    shown and what was not in the client's report, and the internal ledger document keeps the note."""
    s = _clean(tmp_path)
    note = f"effect not shown: job {J['before']} ended unobserved: job_wait it"
    proof = {"kind": "exec_marker", "ref": J["export"], "marker": "rows exported", "shows": "effect", "before": J["before"],
             "observed": "the export was sent and every row read back"}
    ev = finding_event(B, "export", "export-acl", "medium", proof=proof)
    s.apply(ev)
    s.apply({"kind": "finding.proof", "draft": ev["draft"], "proof": proof, "state": "checked", "digest": DIGEST,
             "grade": "accepted", "note": note})
    s.apply({"kind": "finding.review", "id": "F-002", "verdict": "accept"})
    report = render(s, Selection())[1]
    assert report.refused == () and on_a_line(report.text, "accepted", "its effect")
    assert "job_wait" not in report.text and note in render(s, Selection(audience="internal"))[0].text


def test_the_summary_counts_and_rates_every_accepted_finding_and_says_where_its_priorities_stop(tmp_path):
    """A demonstrated low comes first in the report but leaves the rating alone.
    The priorities name five findings, the one the rating is of first, and say where the rest are."""
    s = mk(tmp_path)
    seed(s, A)
    for name in ("before", "search", "export"):
        _job(s, name)
    _finding(s, A, "banner", "version-disclosed", "medium")
    for n, severity in enumerate(("high", "critical", "high", "low")):
        _finding(s, A, f"read{n}", f"read-{n}", severity, job="export", grade="accepted")

    def summary() -> str:
        return render(s, Selection())[0].text
    text = summary()
    assert "| 1 | 2 | 1 | 1 | 0 |" in text and on_a_line(text, "every finding reported: 5", "0 demonstrated")
    assert on_a_line(text, "**Critical**: ", "None of them was demonstrated")
    assert len(re.findall(r"^\d\. \*\*V-", text, re.MULTILINE)) == 5 and "first 5 of" not in text
    _finding(s, A, "search", "sqli-search", "low", job="search", grade="effect", before="before")
    text = summary()
    assert "| 1 | 2 | 1 | 2 | 0 |" in text and on_a_line(text, "every finding reported: 6", "1 demonstrated")
    assert on_a_line(text, "**Critical**: ") and not on_a_line(text, "**Critical**: ", "None of them")
    assert re.findall(r"^\d\. \*\*V-\d+\*\* \((\w+)\)", text, re.MULTILINE) == ["critical", "high", "high", "medium", "low"]
    assert "5. **V-01** (low)" in text              # the demonstrated low, first in the report and first of the lows
    assert "first 5 of 6 findings" in text


def test_the_clients_count_of_covered_targets_leaves_out_the_deferred_and_the_not_reached(tmp_path):
    """Four targets, one closed clean, one deferred on its budget, one never reached and one in work: both documents
    count one covered, and the report's table still lists the four with their state."""
    s = mk(tmp_path, "client", "supervised")
    rows = [f"10.0.0.{n}" for n in (5, 6, 7, 8)]
    seed(s, *rows)
    s.apply({"kind": "coverage.close", "scope_item": rows[0], "verdict": "clean"})
    s.apply({"kind": "coverage.close", "scope_item": rows[1], "state": "deferred", "verdict": "exhausted_budget"})
    s.apply({"kind": "coverage.set", "scope_item": rows[3], "state": "in_progress"})
    summary, report = (r.text for r in render(s, Selection()))
    assert "Targets covered: 1 (1 clean)." in summary and "Targets covered: 1 (1 clean)." in report
    assert re.findall(r"^\| (10\.0\.0\.\d) \| (\w+) \| ([\w ]+) \|$", report, re.MULTILINE) == [
        (rows[0], "covered", "clean"), (rows[1], "deferred", "exhausted budget"), (rows[2], "untouched", "not reached"),
        (rows[3], "in_progress", "not reached")]


def test_what_counts_as_an_internal_name():
    """Ledger ids, a job id, a pod `evidence/` path and a hyphenated slug in any letter case. No look-alike, deeper
    `evidence` directory, host name that carries the slug or slug of one word."""
    slug = "acme-app-v2"
    text = ("F-001, F-001.2, F-001.e1 and F-001.2.e3; FT-31; DE-4; fx-2 and cl-7; canary-F-012-a; job 20261101-000001-abc001; see evidence/a.txt, "
            "./evidence/b.txt and /workspace/evidence/c; the ACME-App-V2 run in exegol-acme-app-v2.")
    assert [str(n) for n in IN.find(text, slug)] == [
        "finding id F-001", "finding id F-001.2", "finding id F-001.e1", "finding id F-001.2.e3", "facet id FT-31", "dead-end id DE-4",
        "cleanup id fx-2", "cleanup id cl-7", "finding id F-012", "job id 20261101-000001-abc001", "evidence path evidence/a.txt",
        "evidence path ./evidence/b.txt", "evidence path /workspace/evidence/c", "engagement slug ACME-App-V2",
        "engagement slug acme-app-v2"]
    clean = ("PDF-1.7, CVE-2024-1234, RF-12 and de-DE; https://10.0.0.5/evidence/list and src/evidence/handler.py; "
             "https://acme-app-v2.example/login, www.acme-app-v2.example and acme-app-v20; 20261101-000001; "
             "the F-16 of the fleet")
    assert [str(n) for n in IN.find(clean, slug)] == ["finding id F-16"]
    assert IN.find("the Acme application at acme.example", "acme") == [] and IN.find("acme-app-v2") == []


def test_a_ledger_id_is_read_in_any_letter_case_and_with_any_dash_and_named_as_the_ledger_writes_it():
    """A model's typography writes ids in any case and with Unicode dashes; a look-alike stays none.
    An HTML entity or emphasis inside an id is not read."""
    kinds = {"F-001": "finding id", "F-001.2": "finding id", "F-001.e1": "finding id", "F-001.2.e3": "finding id",
             "FT-31": "facet id", "DE-4": "dead-end id", "cl-7": "cleanup id", "fx-2": "cleanup id"}
    assert len(IN.DASHES) == 10
    for dash in ("-", *IN.DASHES):
        for name, kind in kinds.items():
            for written in {name.lower(), name.upper(), name.swapcase()}:
                text = f"as {written.replace('-', dash)} and canary-{written.replace('-', dash)}-a show"
                assert [str(n) for n in IN.find(text)] == [f"{kind} {name}"] * 2, (dash, written)
        for clean in ("PDF-1.7, CVE-2024-1234, RF-12 and de-DE; xfx-2, cl-0, F-12a and DE-4x; the F-16 of the fleet",
                      "pdf-1.7, cve-2024-1234, Rf-12 and DE-de; XFX-2, CL-0, f-12A and de-4X; the f-16 of the fleet"):
            assert [str(n) for n in IN.find(clean.replace("-", dash))] == ["finding id F-16"], (dash, clean)
    assert "F-001" in (IN.refusal("as f\u2011001 shows") or "")
    assert IN.find("F&#45;001, F&#8209;001, F-**001**, **F**-001 and F 001") == []


def test_a_slug_of_one_word_or_inside_a_host_name_refuses_nothing(tmp_path):
    """An engagement named after its client renders a report that names the client: a slug of one word is never
    counted, and a hyphenated one is not counted inside a host name; standing alone it is."""
    for n, (slug, title, held) in enumerate((("acme", "Acme portal answers anyone", False),
                                             ("acme-corp", "export of acme-corp.example answers anyone", False),
                                             ("acme-corp", "Acme-Corp portal answers anyone", True))):
        (tmp_path / str(n)).mkdir()
        s = _clean(tmp_path / str(n), slug)
        _second(s, title=title)
        report = render(s, Selection())[1]
        assert bool(report.refused) is held, (slug, title, report.refused)


def test_report_text_that_holds_an_internal_name_is_refused_at_record_and_told_how_to_refer_to_a_finding(tmp_path):
    """The record tools refuse ledger ids, job ids and `evidence/` paths,
    and the store refuses the engagement's slug too."""
    ctx = helper_ctx(tmp_path, "reporter", "h1")
    st = ctx.store
    st.apply(finding_event("h1", "a", "rc-a", "high"))
    st.apply({"kind": "finding.review", "id": "F-001", "verdict": "accept"})
    call = caller(mcp_over(ctx))
    seq = st.state["last_seq"]
    for held, said in (("the flaw of F-002", "finding id F-002"), ("dead end DE-3", "dead-end id DE-3"),
                       ("the fixture fx-2", "cleanup id fx-2"), (f"job {J['search']}", f"job id {J['search']}"),
                       ("the capture evidence/search.txt", "evidence path evidence/search.txt")):
        for field in ("description", "remediation_technical"):
            why = refused_text(call("record_report", id="F-001", **{**TEXT, field: f"{TEXT[field]} See {held}."}))
            assert f"{field}: it holds {said}" in why
        assert f"summary: it holds {said}" in refused_text(call("record_summary", summary=f"{SUMMARY} See {held}."))
    assert st.state["last_seq"] == seq and RP.owed(st.state) == ["F-001"]
    s = _clean(tmp_path / "named")
    refused(s, {"kind": "finding.report", "id": "F-001", **TEXT, "business_risk": f"{TEXT['business_risk']} (acme-app-v3)"},
            match="business_risk: it holds engagement slug acme-app-v3")
    refused(s, {"kind": "report.summary", "summary": f"{SUMMARY} This closes ACME-APP-V3."}, match="engagement slug ACME-APP-V3")


def _won(tmp_path):
    """A run with a goal met by commands that a cracked password gave, and an effect nobody knows the way to."""
    s = mk(tmp_path, slug="acme-app-v3")
    for host in (A, B):
        s.apply({"kind": "scope.add", "section": "in", "entry_kind": "host", "value": host, "source": "operator"})
    seed(s, A, B)
    spawn(s, A, worker_id="worker:w1")
    read = ways.finding(s, "customers", on=A, title="The customer table can be read without a login")
    ways.link(s, "a quote in the search field", {"finding": read}, "outside", finding=read)
    ways.secret(s, "evidence/customers.txt", "keller", A, type="hash")
    ways.secret(s, "loot/keller.txt", "keller", A, derived_from="evidence/customers.txt")
    s.apply(came_of("loot/keller.txt", B, answer="runs", accounts=["keller"]))
    other = ways.finding(s, "echo", on=B, title="The echo service runs commands")
    return s, read, other


def _goal_met(s, text: str, fid: str | None, *on: str) -> None:
    s.apply({"kind": "goal.set", "goal_kind": "result", "text": text}, actor="operator")
    goal, results = s.state["goals"][-1]["id"], []
    for host in on or (B,):
        lead = s.apply({"kind": "lead.add", "claim": text, "saw": "the host answered", "scope_item": host}, actor="operator").split()[1]
        attempt(s, host, lead, "achieved", actor=None, **({"finding": fid} if fid else {"not_a_finding": "a flag read, the lab's milestone"}))
        results.append({"row": host, "facet": lead})
    s.apply({"kind": "goal.met", "id": goal, "results": results}, actor="planner")


def _chain_of(s, audience: Audience = "client") -> str:
    [text] = [d.text for d in render(s, Selection(audience=audience)) if "## Attack chain" in d.text]
    return text.split("## Attack chain", 1)[1].split("\n## ", 1)[0]


def test_the_chain_tells_each_end_a_table_a_way_and_names_no_secret_to_a_client(tmp_path):
    s, read, other = _won(tmp_path)
    _goal_met(s, "Run commands on the second host", None)
    client, internal = _chain_of(s), _chain_of(s, "internal")
    goal, effect = client.split("### ")[1:]
    assert goal.startswith("Goal met: Run commands on the second host\n") and effect.startswith("Effect: The customer table can be read")
    rows = [line.split(" | ") for line in goal.splitlines() if line[:3] in ("| 1", "| 2", "| 3", "| 4")]
    assert [(r[1], r[2], r[3]) for r in rows] == [
        ("The customer table can be read without a login", A, "a quote in the search field"), ("hash of keller", A, "found with the step before"),
        ("password of keller", A, "derived from the secret before"), ("runs commands, as keller", f"{B} machine", "the secret before was used")]
    assert "loot/" not in client and "evidence/" not in client and client.count("No step before these effects is recorded: [V-0") == 1
    for text in (client, internal, viewed(s, "debrief")):                # no finding names what met the goal
        assert text.count("is worked out from the records") == 1
    assert "password of keller (loot/keller.txt)" in internal and f"{other} ([V-0" in internal and s.verify()
    assert f"effect {read}" in viewed(s, "debrief") and "1. The customer table can be read" in viewed(s, "debrief")
    # the effect is shown to be the step that met the goal: one end, and the effect before it keeps its own
    ways.link(s, "a login at the echo service", ways.at(B, "runs", account="keller"), {"credential": "loot/keller.txt"}, finding=other)
    for text, said in ((_chain_of(s), "Effect shown where it was met: high, [V-0"), (_chain_of(s, "internal"), f"Effect shown where it was met: high, {other} ([V-0")):
        goal, effect = text.split("### ")[1:]
        assert said in goal and "The customer table" in effect.splitlines()[0] and text.count("a login at the echo service") == 1
        assert "No step before" not in text and "not listed here" not in text
    told = viewed(s, "debrief")
    assert f"Run commands on the second host (high effect {other})" in told and f"effect {other}:" not in told and "WAYS to 2 ends" in told
    [apart] = [d.text for d in render(s, Selection(min_severity="critical")) if "## Attack chain" in d.text]
    assert "Effect shown where it was met: outside this selection." in apart


def test_a_goal_says_how_many_more_ways_to_it_found_no_room(tmp_path):
    """Two results, each at the end of a way that fills all there is to tell."""
    hosts = [f"10.0.1.{n + 1}" for n in range(2 * P.STEPS_MAX)]
    s = mk(tmp_path, slug="acme-app-v3")
    for h in hosts:
        s.apply({"kind": "scope.add", "section": "in", "entry_kind": "host", "value": h, "source": "operator"})
    seed(s, *hosts)
    spawn(s, hosts[0], worker_id="worker:w1")
    for n, h in enumerate(hosts):
        ways.link(s, f"step {n}", ways.at(h, "runs", account="svc"), "outside" if n % P.STEPS_MAX == 0 else ways.at(hosts[n - 1], "runs"))
    _goal_met(s, "Reach both", None, hosts[P.STEPS_MAX - 1], hosts[-1])
    for text in (_chain_of(s), _chain_of(s, "internal"), viewed(s, "debrief")):
        assert text.count("More ways to it, not listed here: 1.") == 1


def test_an_access_that_only_a_session_told_is_not_confirmed_by_its_loss(tmp_path):
    s, _read, _other = _won(tmp_path)
    ways.link(s, "a token of the console", ways.at(A, "administers", account="admin"), "outside", credential="loot/keller.txt")
    _goal_met(s, "Administer the first host", None, A)
    for lost in (False, True):
        if lost:
            s.apply({"kind": "account.set", "cred": "loot/keller.txt", "status": "denied"}, actor="operator")
        with s.borrowed() as (st, mp):
            [x] = [x for x in P.paths(st, mp).steps if x.step.at == (A, "", "administers")]
        assert (x.lost != "", x.claimed) == (lost, True) and "a token of the console" not in _chain_of(s) and P.UNSURE in _chain_of(s)


def test_a_step_that_awaits_its_review_is_told_by_that_alone(tmp_path):
    s, _read, _other = _won(tmp_path)
    fid = ways.finding(s, "sudo", on=B, verdict=None, severity="medium", title="A job the account may change")
    ways.link(s, "a job run as root", ways.at(B, "administers", account="root"), ways.at(B, "runs"), finding=fid)
    _goal_met(s, "Administer the second host", fid)
    for text in (_chain_of(s), _chain_of(s, "internal")):
        assert "a job run as root" not in text and text.count("a step that no review confirms") == 1 and "runs commands, as keller" in text
    s.apply(came_of("", B, answer="admin", accounts=["root"]))           # a tool shows the access; the words of the link still wait
    assert "a job run as root" not in _chain_of(s) and _chain_of(s).count("a step that no review confirms") == 1
    s.apply({"kind": "finding.review", "id": fid, "verdict": "accept"})
    assert "a job run as root" in _chain_of(s) and "no review confirms" not in _chain_of(s)


def test_a_run_that_reached_no_end_says_so(tmp_path):
    s = mk(tmp_path, slug="acme-app-v3")
    seed(s, A)
    _finding(s, A, "banner", "version-disclosed", "low")
    assert "no chain leads to one" in _chain_of(s) and "No end was reached and no link is recorded." in _chain_of(s, "internal")


def test_a_waiting_hop_enters_both_reports_only_on_acceptance_and_leaves_on_rejection(tmp_path):
    s = _clean(tmp_path)
    fid = _finding(s, B, "waiting-key", "leaked-deployment-key", "low", accept=False)
    s.apply({"kind": "chainlink", "from": "outside", "to": "deployment account", "via": "a deployment key",
             "finding": fid, "status": "confirmed"})

    def documents():
        return [r.text for choice in (Selection(), Selection(audience="internal")) for r in render(s, choice)]
    assert all("deployment account" not in text for text in documents())
    s.apply({"kind": "finding.review", "id": fid, "verdict": "accept"})
    assert sum("deployment account" in text for text in documents()) == 2
    s.apply({"kind": "finding.review", "id": fid, "verdict": "reject"})
    assert all("deployment account" not in text for text in documents()) and s.verify()
