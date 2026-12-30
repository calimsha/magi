"""The registry's `report render`: each cut of a closed ledger is written under `renders`, a refused client
document and a secret-looking value are handled by the type, and no cut is written through a symlink."""
import re
from pathlib import Path

import pytest
from fixtures import commands as FX
from fixtures.audit import audit_lines
from fixtures.commands import _cmd, _live
from fixtures.engyaml import new_engagement, scoped, with_provided
from fixtures.ledger_seed import finding_event, last_seq, seed
from fixtures.pod import FakeExec
from fixtures.web import actions as _actions
from fixtures.web import seeded_client, signed_in
from typer.testing import CliRunner

from magi.cli.main import app as cli
from magi.commands import CommandError, execute
from magi.commands import lifecycle as L
from magi.state import EventStore
from magi.state.fold.findings import draft_record

fakes = FX.fakes  # the shared fixture of fixtures.commands, named here for pytest


# ---------------------------------------------------------------- report render: another cut of the ledger
_JOBS = {"before": ("20261101-000001-abc001", "curl -s https://10.0.0.5/profile"),
         "search": ("20261101-000002-abc002", "curl -s 'https://10.0.0.5/search?q=1%20OR%201=1'"),
         "export": ("20261101-000003-abc003", "curl -s -X POST https://10.0.0.5/export -d 'q=1 OR 1=1'")}


def _proven(s: EventStore, name: str, cause: str, severity: str, job: str | None = None, grade: str | None = None,
            **kw) -> None:
    """Records draft `name` on 10.0.0.5 and accepts it; with `job`, under a checked proof on it graded `grade`."""
    proof = None
    if job is not None:
        proof = {"kind": "exec_marker", "ref": _JOBS[job][0], "marker": "rows: 3", "shows": grade,
                 "observed": f"the {name} request was sent and three rows were read back",
                 **({"before": _JOBS["before"][0]} if grade == "effect" else {})}
    ev = finding_event("10.0.0.5", name, cause, severity, **({"proof": proof} if proof else {}), **kw)
    s.apply(ev)
    if proof:
        s.apply({"kind": "finding.proof", "draft": ev["draft"], "proof": proof, "state": "checked", "digest": "ab" * 32,
                 "grade": grade})
    s.apply({"kind": "finding.review", "id": (draft_record(s.state, ev["draft"], s.instances) or {})["id"], "verdict": "accept"})


def _closed(d: Path) -> None:
    """An engagement's ledger with F-001 high and demonstrated, F-002 critical with a proof graded `accepted`,
    F-003 medium without a proof."""
    with EventStore(d) as s:
        for jid, cmd in _JOBS.values():
            s.runs.record_transcript(ts=1.0e9, worker_id="w1", tool="job_start", summary=cmd[:200],
                                     path=f"/workspace/jobs/{jid}", exit_code=None, duration_ms=1, command=cmd)
        _proven(s, "search", "sqli-search", "high", "search", "effect")
        _proven(s, "export", "sqli-export", "critical", "export", "accepted")
        _proven(s, "banner", "version-disclosed", "medium")
        assert [f["id"] for f in s.state["findings"]] == ["F1", "F-001", "F-002", "F-003"]


def _renders(d: Path) -> dict[str, str]:
    """The cuts under `d`'s renders/, by file name."""
    return {p.name: p.read_text() for p in sorted((d / "renders").iterdir())} if (d / "renders").is_dir() else {}


def test_report_render_writes_each_cut_of_a_closed_ledger_under_renders_and_changes_nothing_else(tmp_path, fakes):
    """Each cut is what the render gives; the ledger gains no event, the promoted report keeps its bytes, and a
    live coordinator changes nothing of it."""
    from magi.engagement.render import Selection, render
    c, root, d = seeded_client(tmp_path, browser=True)
    fakes.setenv("MAGI_ENGAGEMENTS_ROOT", str(root))
    _closed(d)
    (d / "report.md").write_text("the report close-out promoted\n")
    before = last_seq(d)
    r = _cmd(c, "report-render")
    assert r["ok"] and r["message"].startswith("rendered renders/executive-summary.md, renders/report.md: 3 findings ")
    assert "executive summary" in r["message"] and "F-002" in r["message"]
    assert "2 findings (" in _cmd(c, "report-render", min_severity="high")["message"]
    assert "1 finding (" in _cmd(c, "report-render", min_grade="effect")["message"]
    _live(d)                                                 # a running coordinator: the render reads, it never waits
    assert _actions(c)["report-render"]["available"] is True
    res = CliRunner().invoke(cli, ["report", "render", "--min-grade", "effect", "--min-severity", "high", "-d", str(d)])
    assert res.exit_code == 0 and "renders/report-high-effect.md: 1 finding" in res.stdout, res.output
    assert _cmd(c, "report-render", audience="internal", group="instance")["ok"]
    with EventStore(d, readonly=True) as st:
        want = {"executive-summary.md": (Selection(), 0), "report.md": (Selection(), 1),
                "executive-summary-high.md": (Selection(min_severity="high"), 0),
                "report-high.md": (Selection(min_severity="high"), 1),
                "executive-summary-effect.md": (Selection(min_grade="effect"), 0),
                "report-effect.md": (Selection(min_grade="effect"), 1),
                "executive-summary-high-effect.md": (Selection("high", "effect"), 0),
                "report-high-effect.md": (Selection("high", "effect"), 1),
                "ledger-by-instance.md": (Selection(group="instance", audience="internal"), 0)}
        assert _renders(d) == {name: render(st, sel)[n].text for name, (sel, n) in want.items()}
    heads = {name: re.findall(r"^### (V-\d+): (\w+)", text, re.MULTILINE) for name, text in _renders(d).items()}
    assert heads["report.md"] == [("V-01", "search"), ("V-02", "export"), ("V-03", "banner")]
    assert heads["report-high.md"] == [("V-01", "search"), ("V-02", "export")]
    assert heads["report-effect.md"] == heads["report-high-effect.md"] == [("V-01", "search")]
    assert last_seq(d) == before and (d / "report.md").read_text() == "the report close-out promoted\n"
    assert not (d / "executive-summary.md").exists() and not (d / "ledger.md").exists()
    assert [a["outcome"] for a in audit_lines(root, "cmd.report-render")] == ["ok"] * 5


def test_report_render_fails_with_the_hits_of_a_refused_client_document_and_writes_nothing(tmp_path, fakes):
    """The internal document and a cut that leaves the finding out still render; an archived engagement renders
    nothing."""
    c, root, d = seeded_client(tmp_path, browser=True)
    fakes.setenv("MAGI_ENGAGEMENTS_ROOT", str(root))
    _closed(d)
    assert _cmd(c, "report-render")["ok"]
    held = _renders(d)
    with EventStore(d) as s:
        _proven(s, "admin", "admin-open", "low", title="the same flaw as F-001 on the admin page")
    r = _cmd(c, "report-render")
    assert r["status"] == 409 and not r["ok"]
    assert "nothing written: report.md" in r["error"] and "V-04: finding id F-001 (summary, title)" in r["error"]
    res = CliRunner().invoke(cli, ["report", "render", "--group", "instance", "-d", str(d)])
    assert res.exit_code == 2 and "REFUSED: nothing written: report-by-instance.md" in res.output
    assert _renders(d) == held
    assert _cmd(c, "report-render", min_severity="medium")["ok"] and _cmd(c, "report-render", audience="internal")["ok"]
    assert set(_renders(d)) == {*held, "executive-summary-medium.md", "report-medium.md", "ledger.md"}
    assert "the same flaw as F-001" in _renders(d)["ledger.md"]
    assert [a["outcome"] for a in audit_lines(root, "cmd.report-render")] == ["ok", "refused", "refused", "ok", "ok"]
    held = _renders(d)
    dst, _note = L.archive(root, "labs", "box1", cfg={}, docker_client=lambda: None)
    res = CliRunner().invoke(cli, ["report", "render", "--audience", "internal", "--min-severity", "high", "-d", str(dst)])
    assert res.exit_code == 2 and "archived" in res.output
    assert _renders(dst) == held


def test_report_render_writes_through_no_symlink(tmp_path, fakes):
    """A cut's name or renders/ itself being a symlink refuses the whole cut."""
    c, root, d = seeded_client(tmp_path, browser=True)
    fakes.setenv("MAGI_ENGAGEMENTS_ROOT", str(root))
    _closed(d)
    (d / "report.md").write_text("the report close-out promoted\n")
    (d / "renders").mkdir()
    (d / "renders" / "report.md").symlink_to(d / "report.md")
    r = _cmd(c, "report-render")
    assert r["status"] == 409 and "nothing written: renders/report.md" in r["error"]
    assert (d / "report.md").read_text() == "the report close-out promoted\n"
    assert sorted(p.name for p in (d / "renders").iterdir()) == ["report.md"]
    (d / "renders" / "report.md").unlink()
    (d / "renders").rmdir()
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (elsewhere / "report.md").write_text("another place\n")
    (d / "renders").symlink_to(elsewhere)
    res = CliRunner().invoke(cli, ["report", "render", "-d", str(d)])
    assert res.exit_code == 2 and "REFUSED: nothing written: renders/ " in res.output
    assert {p.name: p.read_text() for p in elsewhere.iterdir()} == {"report.md": "another place\n"}
    (d / "renders").unlink()
    assert _cmd(c, "report-render")["ok"]
    assert set(_renders(d)) == {"executive-summary.md", "report.md"} and not (d / "renders" / "report.md").is_symlink()
    assert (d / "report.md").read_text() == "the report close-out promoted\n"


def test_report_render_refuses_the_whole_cut_when_a_cut_name_is_a_directory(tmp_path, fakes):
    c, root, d = seeded_client(tmp_path, browser=True)
    fakes.setenv("MAGI_ENGAGEMENTS_ROOT", str(root))
    _closed(d)
    (d / "renders" / "report.md").mkdir(parents=True)
    r = _cmd(c, "report-render")
    assert r["status"] == 409 and "nothing written: renders/report.md" in r["error"]
    assert [p.name for p in (d / "renders").iterdir()] == ["report.md"]
    assert (d / "renders" / "report.md").is_dir() and not any((d / "renders" / "report.md").iterdir())


def test_report_render_replaces_a_cut_at_its_name_and_never_writes_into_the_file_there(tmp_path, fakes):
    """A hard link to the promoted report is a regular file: the cut replaces it and the report keeps its bytes."""
    c, root, d = seeded_client(tmp_path, browser=True)
    fakes.setenv("MAGI_ENGAGEMENTS_ROOT", str(root))
    _closed(d)
    (d / "report.md").write_text("the report close-out promoted\n")
    (d / "renders").mkdir()
    (d / "renders" / "report.md").hardlink_to(d / "report.md")
    assert _cmd(c, "report-render")["ok"]
    assert (d / "report.md").read_text() == "the report close-out promoted\n"
    cut = d / "renders" / "report.md"
    assert cut.stat().st_ino != (d / "report.md").stat().st_ino and "### V-01: search" in cut.read_text()


_KEY = "-----BEGIN OPENSSH PRIVATE KEY-----"


def _keyed(d: Path, etype: str) -> Path:
    """Engagement `d` of type `etype` whose one finding (low, 10.0.0.5) has a reproduction printing `_KEY`."""
    new_engagement(d, d.name, etype)
    with EventStore(d) as s:
        seed(s, "10.0.0.5")
        jid, cmd = _JOBS["search"][0], f"curl -s https://10.0.0.5/search -H 'X-Key: {_KEY}'"
        s.runs.record_transcript(ts=1.0e9, worker_id="w1", tool="job_start", summary=cmd[:200],
                                 path=f"/workspace/jobs/{jid}", exit_code=None, duration_ms=1, command=cmd)
        _proven(s, "search", "sqli-search", "low", "search", "reached")
    return d


def test_report_render_writes_no_document_that_holds_a_secret_looking_value_on_a_type_that_gates_secrets(tmp_path, fakes):
    """The same ledger's cut without that finding is written."""
    key = "-----BEGIN OPENSSH PRIVATE KEY-----"
    root = tmp_path / "engagements"
    d = new_engagement(root / "clients" / "acme", "acme", "client")
    with EventStore(d) as s:
        seed(s, "10.0.0.5")
        jid, cmd = _JOBS["search"][0], f"curl -s https://10.0.0.5/search -H 'X-Key: {key}'"
        s.runs.record_transcript(ts=1.0e9, worker_id="w1", tool="job_start", summary=cmd[:200],
                                 path=f"/workspace/jobs/{jid}", exit_code=None, duration_ms=1, command=cmd)
        _proven(s, "search", "sqli-search", "low", "search", "reached")
    c = signed_in(root)
    r = c.post("/api/e/clients/acme/commands/report-render", json={})
    assert r.status_code == 409 and "nothing written: " in r.json()["error"] and "report.md" in r.json()["error"]
    assert key not in r.json()["error"] and _renders(d) == {}
    assert c.post("/api/e/clients/acme/commands/report-render", json={"min_severity": "high"}).json()["ok"]
    assert set(_renders(d)) == {"executive-summary-high.md", "report-high.md"}


def test_report_render_writes_a_client_cut_that_names_a_host_whose_name_reads_as_a_secret(tmp_path, fakes):
    """The cloud host's name holds a 32-hex run and is printed in the report's coverage."""
    host = "a1f3c9d27b5e84f0692ad13c7be850f4.lambda-url.us-east-1.on.aws"
    root = tmp_path / "engagements"
    d = new_engagement(root / "clients" / "acme", "acme", "client")
    with EventStore(d) as s:
        seed(s, host)
    r = signed_in(root).post("/api/e/clients/acme/commands/report-render", json={})
    assert r.status_code == 200 and r.json()["ok"], r.text
    assert host in _renders(d)["report.md"]


def test_report_render_writes_a_secret_looking_value_on_a_type_that_does_not_gate_secrets(tmp_path):
    root = tmp_path / "engagements"
    d = _keyed(root / "labs" / "box1", "lab")
    r = signed_in(root).post("/api/e/labs/box1/commands/report-render", json={})
    assert r.status_code == 200 and r.json()["ok"], r.text
    assert set(_renders(d)) == {"executive-summary.md", "report.md"} and _KEY in _renders(d)["report.md"]


# ---------------------------------------------------------------- C4: no cut holds the value of a registered credential

def _quoting(root: Path, type_: str, title: str, *, provided: str = "", found: str = "") -> Path:
    """An engagement whose one accepted finding is titled `title`, with password `provided` given for jdoe and a
    credential `loot/db.txt` found under account `found`."""
    d = scoped(root, [("host", "10.0.0.5")], type_=type_)
    if provided:
        with_provided(d, {"username": "jdoe", "secret_file": "creds/jdoe"}, secret=f"{provided}\n")
    with EventStore(d) as s:
        seed(s, "10.0.0.5")
        if found:
            s.apply({"kind": "cred.set", "cred": "loot/db.txt", "type": "password", "found_on": "10.0.0.5", "username": found})
        _proven(s, "login", "weak-login", "medium", title=title)
    return d


def _rendered(d: Path, monkeypatch, files: dict[str, str] | None, **args) -> tuple[bool, str]:
    """`report render` as typed, its pod holding `files` (None: no pod answers): (done, what it says)."""
    from magi.commands import ops
    if files is not None:
        monkeypatch.setattr(ops, "ExecService", lambda *_a, **_k: FakeExec(files))
    with EventStore(d, readonly=True) as s:
        try:
            return True, execute(FX.operator_ctx(d, s), "report render", args)
        except CommandError as e:
            return False, str(e)


@pytest.mark.security
@pytest.mark.parametrize("type_", ["lab", "client"])
@pytest.mark.parametrize("provided", [True, False])
def test_c4_a_render_for_a_client_that_quotes_a_registered_credentials_value_is_refused_and_names_the_credential(
        tmp_path, monkeypatch, type_, provided):
    """C4: the client's cut is refused whole on every type, naming the credential and not its value; the internal
    cut is written on a type without the secret gate."""
    secret = "Winter" + "Garden"
    d = _quoting(tmp_path, type_, f"signed in with {secret}", **({"provided": secret} if provided else {"found": "jdoe"}))
    files = {} if provided else {"/workspace/loot/db.txt": f"{secret}\n"}
    ok, said = _rendered(d, monkeypatch, files)
    assert not ok and "nothing written" in said and secret not in said
    assert ("evidence/provided/jdoe.password" if provided else "loot/db.txt") in said
    assert _renders(d) == {}
    ok, _said = _rendered(d, monkeypatch, files, audience="internal")
    assert ok is (type_ == "lab") and [secret in text for text in _renders(d).values()] == ([True] if ok else [])


@pytest.mark.security
def test_c4_a_render_without_its_pod_compares_the_provided_values_and_names_the_credentials_it_did_not(tmp_path, monkeypatch):
    """C4: with no pod to read, a quoted provided password still refuses the cut, and a written one says what was
    not compared."""
    secret = "Winter" + "Garden"
    ok, said = _rendered(_quoting(tmp_path / "a", "lab", f"signed in with {secret}", provided=secret, found="svc"),
                         monkeypatch, None)
    assert not ok and "evidence/provided/jdoe.password" in said
    d = _quoting(tmp_path / "b", "lab", "signed in", provided=secret, found="svc")
    ok, said = _rendered(d, monkeypatch, None)
    assert ok and "not compared with the value of loot/db.txt" in said and "jdoe" not in said
    assert set(_renders(d)) == {"executive-summary.md", "report.md"}
