"""Leads: `findings import` brings the accepted findings of another engagement into this one as rows in review state
`lead`, with nothing of the other run's work; a lead is in no count until a handler's record proves it in this run."""
import json
import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from fixtures.audit import audit_lines
from fixtures.engyaml import new_engagement, set_scope
from fixtures.frozen import frozen_cfg
from fixtures.ledger_seed import (
    finding_event,
    host_lead,
    knobs,
    last_seq,
    lead_rows,
    mk,
    proof_checked,
    seed,
    spawn,
)
from fixtures.pod import local_pod as _local_pod
from fixtures.profiles import profiles, shipped
from fixtures.web import signed_in
from fixtures.worker import caller, context_of, finding_draft, mcp_over, refused_text, tool_text

from magi.commands import lifecycle as L
from magi.engagement.deliverables import candidates
from magi.engagement.loader import validate_engagement
from magi.mcp.worker import make_exec
from magi.state import EventStore
from magi.state import facets as FC
from magi.state import findings as F
from magi.state import leads as LD
from magi.state.metrics import metrics
from magi.state.views import viewed

W = "worker:w1"
HOST, ELSEWHERE = "10.0.0.5", "10.0.0.9"
JOB = "20261001-000000-abcdef"                     # a job of the other run
MARKER = "uid=0(root)"
NOTE = "the union select returns the admin row"   # the other review's note
AWS_KEY = "AKIA" + "IOSFODNN7" + "EXAMPLE"         # the shape of an AWS access key id, spelled in parts
SQLI = {"severity": "high", "fix_site": "app/search.py:run", "affected": "http://10.0.0.5:8080/search",
        "preconditions": ["a logged-in user"], "proof": {"kind": "exec_marker", "ref": JOB, "marker": MARKER}}
DRAFT = "findings/10.0.0.5-sqli-again.md"


def engagement(root: Path, slug: str, *hosts: str) -> Path:
    """Lab engagement `labs/<slug>` under `root`, scaffolded as `magi new` does, `hosts` its scope and coverage rows."""
    d = new_engagement(root / "labs" / slug, slug, "lab")
    set_scope(d, *hosts)
    with EventStore(d) as s:
        seed(s, *hosts)
    return d


def reviewed(s: EventStore, event: dict, verdict: str | None, **review) -> str:
    """`event` (a `finding.add`) recorded in `s` and, with `verdict`, reviewed so; its id."""
    recorded = re.match(r"finding (\S+) ", s.apply(event))
    assert recorded is not None
    fid = recorded.group(1)
    if verdict:
        s.apply({"kind": "finding.review", "id": fid, "verdict": verdict, **review})
    return fid


def source(root: Path) -> tuple[Path, dict[str, str]]:
    """Engagement `labs/v1` with findings accepted, rejected and pending, some that an import must leave out, and each
    one's id by title."""
    d = engagement(root, "v1", HOST, ELSEWHERE)
    ids = {}
    with EventStore(d) as s:
        sqli = finding_event(HOST, "sqli", "sqli-search-param", **SQLI)
        ids["sqli"] = reviewed(s, sqli, None)
        proof_checked(s, sqli["draft"], SQLI["proof"], digest="ab" * 32)
        s.apply({"kind": "finding.review", "id": ids["sqli"], "verdict": "accept", "severity": "critical", "note": NOTE,
                 "reviewer": "opus", "claim": "supported"})
        ids["idor"] = reviewed(s, finding_event(HOST, "idor", "idor-orders"), "reject", note="not reproducible")
        ids["xss"] = reviewed(s, finding_event(HOST, "xss", "xss-comment-body"), None)
        ids["session"] = reviewed(s, finding_event(HOST, "session", "weak-session-secret"), "accept")
        ids["tls"] = reviewed(s, finding_event(ELSEWHERE, "tls", "weak-tls"), "accept")
        ids["key"] = reviewed(s, finding_event(HOST, "key", "aws-key-in-config", title=f"AWS key {AWS_KEY} in config"),
                              "accept")
        ids["loot"] = reviewed(s, finding_event(HOST, "loot", "shadow-readable",
                                                title="admin hash readable, see loot/shadow.txt"), "accept")
        ids["old"] = reviewed(s, {"kind": "finding.add", "title": "old", "artifact": "findings/10.0.0.5-old.md",
                                  "scope_item": HOST}, "accept")
    return d, ids


def run_import(c, name: str, slug: str = "retest", **extra) -> dict:
    """The command endpoint's JSON for `findings import <name>` on `labs/<slug>`, with its HTTP `status`."""
    r = c.post(f"/api/e/labs/{slug}/commands/findings-import", json={"engagement": name, **extra})
    return {**r.json(), "status": r.status_code}


def state_of(d: Path) -> dict:
    with EventStore(d, readonly=True) as s:
        return s.state


def files_of(d: Path) -> list[str]:
    """Every file and directory under engagement directory `d` but SQLite's own beside the ledger."""
    return sorted(str(p.relative_to(d)) for p in d.rglob("*") if not p.name.startswith("magi.db-"))


def imported(tmp_path) -> tuple[TestClient, Path, Path, dict[str, str], dict]:
    """(client, engagements root, the retest's directory, the source's ids, the import's answer): `labs/v1` imported
    into `labs/retest`, which holds HOST alone."""
    root = tmp_path / "engagements"
    _src, ids = source(root)
    d = engagement(root, "retest", HOST)
    c = signed_in(root)
    return c, root, d, ids, run_import(c, "labs/v1", confirm="yes")


def test_an_import_brings_only_the_accepted_findings_as_leads_with_nothing_of_the_other_runs_work(tmp_path):
    """No draft, evidence path, proof, job id, review note or reviewer of the other run comes with a lead, the other
    ledger is not written and no file is copied; each accepted finding left out is named with why."""
    root = tmp_path / "engagements"
    src, ids = source(root)
    d = engagement(root, "retest", HOST)
    c = signed_in(root)
    files, theirs = files_of(d), (files_of(src), last_seq(src))
    assert run_import(c, "labs/v1")["status"] == 428 and not state_of(d)["findings"]        # confirmed, or nothing
    out = run_import(c, "labs/v1", confirm="yes")
    assert out["ok"], out
    st = state_of(d)
    assert F.findings(st) == [] and st["findings"] == F.leads(st)
    assert st["findings"] == [
        {"id": "F-001", "title": "sqli", "severity": "critical", "review": "lead", "container_artifact": "",
         "promoted": False, "scope_item": HOST, "affected": SQLI["affected"], "status": "open",
         "root_cause": "sqli-search-param", "fix_site": SQLI["fix_site"], "preconditions": SQLI["preconditions"],
         "lead_from": f"labs/v1 {ids['sqli']}"},
        {"id": "F-002", "title": "session", "severity": "medium", "review": "lead", "container_artifact": "",
         "promoted": False, "scope_item": HOST, "affected": HOST, "status": "open",
         "root_cause": "weak-session-secret", "lead_from": f"labs/v1 {ids['session']}"}]
    with EventStore(d, readonly=True) as s:
        recorded = json.dumps([e for e in s.log.events() if e["kind"] == "finding.lead"]) + json.dumps(st["findings"])
        assert s.verify()
    for of_the_other_run in ("evidence/", "findings/", JOB, MARKER, NOTE, "opus", "ab" * 32, "proof", "draft"):
        assert of_the_other_run not in recorded, of_the_other_run
    assert (files_of(src), last_seq(src)) == theirs and files_of(d) == files
    said = out["message"]
    assert f"imported 2 lead(s) from labs/v1: F-001 ({ids['sqli']} there) on {HOST}" in said
    for left, why in (("tls", f"no row of this engagement goes by {ELSEWHERE}"), ("key", "its title reads as a secret: "),
                      ("loot", "its title names an evidence file or a credential reference"),
                      ("old", "it declares neither a root cause nor a fix site")):
        assert f"{ids[left]} ({why}" in said, (left, said)
    for unaccepted in (ids["idor"], ids["xss"]):                         # neither imported nor named as left out
        assert f"({unaccepted} there)" not in said and unaccepted not in said.partition("not imported:")[2]
    trail = audit_lines(root, "cmd.findings-import")
    assert [a["outcome"] for a in trail] == ["refused", "ok"] and "/findings import labs/v1" in trail[-1]["detail"]


def test_a_lead_is_in_no_count_and_no_deliverable_until_a_record_proves_it(tmp_path):
    """No tally, metric, deliverable candidate, brief or debrief count or Findings row holds a lead; the lenses and
    the view list leads apart."""
    c, _root, d, _ids, _out = imported(tmp_path)
    st = state_of(d)
    assert len(F.leads(st)) == 2
    assert F.ranked_findings(st) == [] and F.tally(st) == {} and F.proof_tiers(st) == ([], [])
    assert F.severity_tally(F.findings(st)) == {}
    eng, work, *_ = validate_engagement(d, frozen_cfg())
    assert candidates(work, eng.deliverable, st) == ([], [])
    with EventStore(d, readonly=True) as s:
        m = metrics(s)
        brief, debrief, planner = viewed(s, "brief"), viewed(s, "debrief"), viewed(s, "planner-chain")
    assert (m["findings_total"], m["findings_accepted"]) == (0, 0)
    assert "FINDINGS 0: -  promoted=0" in brief and "LEADS 2: " in brief
    assert "FINDINGS 0: accepted=0" in debrief and "LEADS 2: " in debrief
    assert "F-001 [critical there]" in debrief and "from labs/v1 F-001" in debrief
    leads_at = planner.index("-- leads")
    assert "none" in planner[planner.index("-- findings"):leads_at] and "F-001 [critical/open]" in planner[leads_at:]
    assert "sqli" not in planner                                        # the planner reads no title
    tab = c.get("/api/e/labs/retest/tabs/findings", params={"sub": "findings"}).json()
    assert tab["groups"] == [] and tab["tally"] == {}
    counts = c.get("/api/e/labs/retest/frags/counts").json()
    assert (counts["findings"], counts["leads"], counts["dead-ends"]) == ({}, {"owed": 2}, {})
    [owed] = c.get("/api/e/labs/retest/tabs/findings", params={"sub": "leads"}).json()["groups"]
    assert (owed["key"], [f["id"] for f in owed["rows"]]) == ("owed", ["F-001", "F-002"])


def local_pod(monkeypatch, tmp_path):
    """A pod whose evidence directory holds the file each finding recorded here names."""
    pod = _local_pod(monkeypatch, tmp_path)
    (Path(pod.workspace) / "evidence").mkdir()
    for name in ("sqli-again", "union-select", "forged-cookie", "export"):
        (Path(pod.workspace) / "evidence" / f"{name}.txt").write_text("what the target answered\n")
    return pod


def test_a_lead_is_no_finding_until_a_proof_of_this_run_checks(tmp_path, monkeypatch):
    """R2: a lead's flaw is refused without a proof or with one that does not check, on a type with no proof floor
    too; with a checked one the lead becomes a pending finding under its id."""
    _c, _root, d, _ids, _out = imported(tmp_path)
    (tmp_path / "pod").mkdir()
    pod = local_pod(monkeypatch, tmp_path / "pod")
    (Path(pod.workspace) / "findings").mkdir()
    (Path(pod.workspace) / DRAFT).write_text(finding_draft("sqli again", profiles("lab").work.finding_sections))
    with EventStore(d) as store:
        spawn(store, HOST, worker_id=W)
        ctx = context_of(d, "handler", store=store, scope_item=HOST)
        raw = caller(mcp_over(ctx, pod.adopt(make_exec(store, "local-pod"))))

        def record(**proof):
            return raw("record_finding", title="SQL injection in search", severity="medium", draft=DRAFT,
                       artifact="evidence/sqli-again.txt", root_cause="sqli-search-param", **proof)

        def proved_by(command: str) -> dict:
            started = re.match(r"\[job (\S+) ", tool_text(raw("exec", command=command, cwd=pod.workspace)))
            assert started is not None
            return {"proof": {"kind": "exec_marker", "marker": MARKER, "ref": started.group(1)}}
        for lacking in ({}, proved_by("echo banner")):
            assert "REFUSED" in refused_text(record(**lacking))
        assert [f["id"] for f in F.leads(store.state)] == ["F-001", "F-002"] and F.findings(store.state) == []
        assert "F-001" in tool_text(record(**proved_by(f"echo '{MARKER} gid=0(root)'")))
        assert [(f["id"], f["review"], f["proof_state"]) for f in F.findings(store.state)] == [("F-001", "pending", "checked")]
        assert [f["id"] for f in F.leads(store.state)] == ["F-002"]


@pytest.mark.security
def test_r2_a_finding_of_another_id_proves_a_lead_only_by_the_checked_proof_of_the_record_that_names_it(tmp_path, monkeypatch):
    """R2: a record with an id of its own names its lead by `facet` or achieved attempt and closes it, but the lead
    reads as proven only once that record's own proof is checked; detaching or rejecting the record undoes it."""
    c, _root, d, _ids, _out = imported(tmp_path)
    (tmp_path / "pod").mkdir()
    pod = local_pod(monkeypatch, tmp_path / "pod")
    (Path(pod.workspace) / "findings").mkdir()

    def page() -> tuple[dict, list[str], int]:
        tab, leads = ({g["key"]: g for g in c.get("/api/e/labs/retest/tabs/findings", params={"sub": sub}).json()["groups"]}
                      for sub in ("findings", "leads"))
        rows = {f["id"]: list(c.get(f"/api/e/labs/retest/findings/{f['id']}").json()["proves"]) for s in tab.values() for f in s["rows"]}
        return rows, [f["id"] for f in leads.get("owed", {"rows": []})["rows"]], leads.get("closed", {"total": 0})["total"]

    with EventStore(d) as store:
        knobs(store, max_handlers_per_host=3, max_concurrent_handlers=3)
        rows = lead_rows(store, HOST, "F-001", "F-002", host_lead(store, HOST, "/export"))

        def session(row: str, worker: str):
            spawn(store, row, worker_id=worker)
            return caller(mcp_over(context_of(d, "handler", store=store, scope_item=row, worker_id=worker.partition(":")[2]),
                                   pod.adopt(make_exec(store, "local-pod"))))

        def record(raw, name: str, flaw: str, proven: bool = False, **kw) -> str:
            draft = f"findings/{HOST}-{name}.md"
            (Path(pod.workspace) / draft).write_text(finding_draft(name, profiles("lab").work.finding_sections))
            if proven:
                job = re.match(r"\[job (\S+) ", tool_text(raw("exec", command=f"echo '{MARKER}'", cwd=pod.workspace)))
                assert job is not None
                kw["proof"] = {"kind": "exec_marker", "marker": MARKER, "ref": job.group(1)}
            return tool_text(raw("record_finding", title=name, severity="medium", draft=draft,
                                 artifact=f"evidence/{name}.txt", root_cause=flaw, **kw))

        def untested() -> str:
            said = viewed(store, "debrief")
            return said[said.index("-- Not tested --"):]
        one, two, three = (session(row, f"worker:w{n}") for n, row in enumerate(rows, 1))
        assert "F-004" in record(one, "union-select", "union-select", facet="F-001")
        assert "F-005" in record(two, "forged-cookie", "forged-cookie", proven=True)
        assert page() == ({"F-004": [], "F-005": []}, ["F-002", "F-003"], 1)
        assert "a lead, closed without a proof" in untested() and f"[F-001; on {rows[0]}; F-004]" in untested()
        record(one, "union-select", "union-select", proven=True)
        assert page() == ({"F-004": ["F-001"], "F-005": []}, ["F-002", "F-003"], 0) and "[F-001;" not in untested()
        again = one("record_lead", claim="the search takes a quote into its query", saw="a stack trace", topic="query",
                    site=SQLI["fix_site"])
        assert "F-001 already records that flaw" in refused_text(again)

        said = tool_text(two("handback", summary="the cookie is forged", coverage_verdict="clean"))
        assert "not carried" in said and "F-002" in said
        assert [FC.keeps(store.state, si).ids for si in rows[:2]] == [[], ["F-002"]]
        tool_text(two("record_attempt", facet="F-002", outcome="achieved", finding="F-005"))
        assert page() == ({"F-004": ["F-001"], "F-005": ["F-002"]}, ["F-003"], 0)
        assert [FC.keeps(store.state, si).ids for si in rows[:2]] == [[], []]

        assert "F-004.1" in record(three, "export", "union-select", facet="F-003")
        assert page() == ({"F-004": ["F-001"], "F-005": ["F-002"]}, [], 1) and f"[F-003; on {rows[2]}; F-004]" in untested()
        record(three, "export", "union-select", proven=True)
        assert page() == ({"F-004": ["F-001", "F-003"], "F-005": ["F-002"]}, [], 0)
        planner, debrief, brief = (viewed(store, v) for v in ("planner-chain", "debrief", "brief"))
        assert "-- leads" not in planner and any("F-005 [" in x and x.endswith("proves=F-002") for x in planner.splitlines())
        assert "LEADS" not in brief + debrief and "proves lead F-001, F-003" in debrief and "a lead, " not in untested()
        store.apply({"kind": "finding.review", "id": "F-005", "verdict": "accept", "duplicate_of": "F-004"})
        assert page() == ({"F-004": ["F-001", "F-002", "F-003"]}, [], 0)        # by the record it was folded in as
        store.apply({"kind": "finding.review", "id": "F-004.1", "verdict": "detach"})
        assert page() == ({"F-004": ["F-001", "F-002"]}, [], 1) and f"[F-003; on {rows[2]}; F-004]" in untested()
        store.apply({"kind": "finding.review", "id": "F-004", "verdict": "reject"})
        assert page() == ({"F-004": []}, ["F-001", "F-003"], 1) and store.verify()    # a rejected finding closes no lead
        assert f"does not stand [F-002; on {rows[1]}; F-005]" in untested()


def test_a_finding_whose_carried_text_reads_as_a_secret_or_names_a_reference_is_not_imported(tmp_path):
    """On every type, whether or not it gates secrets: title, affected and preconditions are checked, a fix site is a
    repository path and passes."""
    src = mk(tmp_path / "src")
    seed(src, HOST)
    kept = reviewed(src, finding_event(HOST, "upload", "unrestricted-upload", fix_site="evidence/store.py:save"), "accept")
    left = {
        reviewed(src, finding_event(HOST, "a", "jwt-none-alg", title=f"token {'eyJhbGciOiJub25lIn0'}.{'eyJzdWIiOiJhZG1pbiJ9'}.sig1234"),
                 "accept"): 'its title reads as a secret: JWT, 48 characters at line 1, character 7, after "token"',
        reviewed(src, finding_event(HOST, "b", "default-admin", affected="http://10.0.0.5/?k=5f4dcc3b5aa765d61d8327deb882cf99"),
                 "accept"): "its affected reads as a secret: high-entropy token, 34 characters at line 1, character 18",
        reviewed(src, finding_event(HOST, "c", "smb-null-session", preconditions=["the hash in ref:ntlm-admin"]),
                 "accept"): "its preconditions names an evidence file or a credential reference",
        reviewed(src, finding_event(HOST, "d", "backup-readable", title="dump saved as evidence/backup.sql"),
                 "accept"): "its title names an evidence file or a credential reference",
    }
    for type_ in shipped():                              # a pair of each kind that gates secrets or not
        dst = mk(tmp_path / type_, type_=type_, mode="supervised")
        seed(dst, HOST)
        plan = LD.plan(src.state, *dst.snapshot(), "labs/src")
        assert dict(plan.left) == left and plan.known == [] and plan.accepted == 5
        assert [e["lead_from"] for e in plan.events] == [f"labs/src {kept}"]
        dst.apply_many(plan.events, actor="operator")
        assert [f["fix_site"] for f in F.leads(dst.state)] == ["evidence/store.py:save"] and dst.verify()


def test_an_archived_engagement_is_imported_by_its_archive_name_and_any_other_name_is_refused(tmp_path, monkeypatch):
    """The name is `TYPE/SLUG` or an archive name; a path out of the engagements root and this engagement itself are
    refused."""
    monkeypatch.setattr(L, "prune_owned", lambda *_a, **_k: "")
    root = tmp_path / "engagements"
    source(root)
    d = engagement(root, "retest", HOST)
    c = signed_in(root)
    for name, status in (("labs/nope", 404), ("../../etc", 404), ("labs/_archive", 404), ("labs", 404), ("labs/retest", 400)):
        assert run_import(c, name, confirm="yes")["status"] == status, name
    assert not state_of(d)["findings"]
    dst, _note = L.archive(root, "labs", "v1", cfg={}, docker_client=lambda: None)
    assert run_import(c, "labs/v1", confirm="yes")["status"] == 404
    out = run_import(c, f"labs/{dst.name}", confirm="yes")
    assert out["ok"]
    assert [f["lead_from"] for f in state_of(d)["findings"]] == [f"labs/{dst.name} F-001", f"labs/{dst.name} F-004"]
