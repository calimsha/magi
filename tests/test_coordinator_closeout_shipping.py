"""Close-out: the evidence files and attachments a code audit ships from the pod, and the documents the secret audit
blocks."""
import asyncio
import os

import pytest
from fixtures.closeout_docs import _KEYED, _client, _report_text, _told
from fixtures.coordinator import (
    FakeRuntime,
    _clean_handler,
    code_audit,
    coordinator,
    deliverable_script,
    handback,
    run_coordinator,
    verdicts_on,
)
from fixtures.coordlog import log_texts
from fixtures.ledger_seed import each_line, journal_of
from fixtures.pod import FakeExec, host_exec, write_tree
from fixtures.profiles import vary

from magi.coordinator.closeout import closeout


class _LinkedPod(FakeExec):
    """`links` are symbolic links of the pod, path to target. As in the exec service, a read refuses one leaving
    the workspace, and none counts as a regular file of the evidence directory."""

    def __init__(self, files, links):
        super().__init__(files)
        self.links = links

    def read_file(self, path, offset=1, limit=200):
        target = self.links.get(path, path)
        if not target.startswith("/workspace/"):
            raise PermissionError(f"path {path!r} resolves outside /workspace")
        return super().read_file(target, offset, limit)

    def evidence_files(self):
        return [p for p in super().evidence_files() if p not in self.links]

    def evidence_bytes(self, path, *, max_bytes, exclude=()):
        return (None if f"/workspace/{path}" in self.links
                else super().evidence_bytes(path, max_bytes=max_bytes, exclude=exclude))


def test_a_code_audit_ships_only_a_regular_file_of_the_pods_evidence_directory(tmp_path):
    """The links lead to a loot file of the workspace and to a file outside it."""
    files = {"/workspace/analysis.md": "F-001: evidence/real.txt, evidence/link.txt and evidence/out.txt\n",
             "/workspace/report.md": "V-01: attachments/real.txt, attachments/link.txt and attachments/out.txt\n",
             "/workspace/evidence/real.txt": "REAL", "/workspace/loot/secret.txt": "LOOT"}
    links = {"/workspace/evidence/link.txt": "/workspace/loot/secret.txt", "/workspace/evidence/out.txt": "/etc/hostname"}
    d = code_audit(tmp_path)
    c = coordinator(d, FakeRuntime(_clean_handler), pod=_LinkedPod(files, links))
    assert run_coordinator(c) == "done"
    assert {str(p.relative_to(d)): p.read_text() for top in ("evidence", "attachments") for p in (d / top).rglob("*")
            if p.is_file()} == {"evidence/real.txt": "REAL", "attachments/real.txt": "REAL"}
    assert any("2 of 6 cited" in x for x in log_texts(d))
    assert any("attachments/link.txt not shipped: " in x for x in log_texts(d))


def test_a_code_audit_ships_an_attachment_for_the_clients_report_and_evidence_for_the_operators_documents(tmp_path):
    """The analysis spelling a path the report's way ships nothing under `attachments/`."""
    files = {"/workspace/analysis.md": "F-001: evidence/a.txt, and attachments/b.txt as the report has it\n",
             "/workspace/report.md": "V-01: attachments/c.txt\n",
             **{f"/workspace/evidence/{n}.txt": n.upper() for n in "abc"}}
    d = code_audit(tmp_path)
    assert run_coordinator(coordinator(d, FakeRuntime(_clean_handler), files)) == "done"
    assert {str(p.relative_to(d)) for top in ("evidence", "attachments") for p in (d / top).rglob("*") if p.is_file()} == {
        "evidence/a.txt", "attachments/c.txt"}


def test_a_code_audit_ships_a_cited_file_however_many_the_evidence_directory_holds(tmp_path):
    """The pod's listing stops at 2000 files: a cited path is asked of the pod by itself, not looked up there."""
    class Capped(FakeExec):
        def evidence_files(self):
            return sorted(super().evidence_files())[:2000]
    files = {"/workspace/analysis.md": "F-001: evidence/many-2008.txt\n",
             "/workspace/report.md": "V-01: attachments/many-2009.txt\n",
             **{f"/workspace/evidence/many-{n:04d}.txt": str(n) for n in range(2010)}}
    d = code_audit(tmp_path)
    assert run_coordinator(coordinator(d, FakeRuntime(_clean_handler), pod=Capped(files))) == "done"
    assert {str(p.relative_to(d)): p.read_text() for top in ("evidence", "attachments") for p in (d / top).rglob("*")
            if p.is_file()} == {"evidence/many-2008.txt": "2008", "attachments/many-2009.txt": "2009"}


def test_a_cited_attachment_that_is_not_shipped_is_told_to_the_operator_once_and_stands_in_the_debrief(tmp_path):
    """Some names are files the citation cuts short, at a space and at a final dot. The analysis's own missing file is
    only logged."""
    script, _reviews = deliverable_script(verdicts_on)
    files = {"/workspace/analysis.md": "F-001: evidence/real.txt and evidence/gone.txt\n",
             "/workspace/report.md": ("V-01: attachments/real.txt, attachments/missing.txt, attachments/link.txt, "
                                      "attachments/name space.txt and attachments/trail. Then attachments/m1.txt, "
                                      "attachments/m2.txt, attachments/m3.txt and attachments/m4.txt\n"),
             "/workspace/evidence/real.txt": "REAL", "/workspace/evidence/name space.txt": "SPACE",
             "/workspace/evidence/trail.": "DOT", "/workspace/loot/secret.txt": "LOOT"}
    d = code_audit(tmp_path)
    c = coordinator(d, FakeRuntime(script), pod=_LinkedPod(files, {"/workspace/evidence/link.txt": "/workspace/loot/secret.txt"}))
    assert run_coordinator(c) == "done"
    assert {str(p.relative_to(d)) for top in ("evidence", "attachments") for p in (d / top).rglob("*") if p.is_file()} == {
        "evidence/real.txt", "attachments/real.txt"}
    named = ("attachments/missing.txt; attachments/link.txt; attachments/name; attachments/trail; attachments/m1.txt; "
             "and 3 more")
    assert each_line([e["text"] for e in journal_of(d, "operator") if "not shipped" in e["text"]], ("report.md", "8 file(s)", named))
    [outcomes] = [x for x in (d / "debrief.md").read_text().splitlines() if x.startswith("Deliverable review: ")]
    assert all(x in outcomes for x in ("analysis.md accepted", "report.md accepted", "8 cited file(s)", named, "ledger.md rendered"))
    assert any("evidence/gone.txt not shipped" in x for x in log_texts(d))


@pytest.mark.security
def test_a_code_audit_never_ships_a_provided_credentials_file_under_another_name(tmp_path):
    """A link to the file and a path through a linked directory both lead to the provided credential."""
    tree = tmp_path / "pod"
    write_tree(tree, {"evidence/provided/cred.txt": "SECRET\n", "evidence/provided-notes.txt": "NOTES\n"})
    (tree / "evidence" / "safe.txt").symlink_to(tree / "evidence" / "provided" / "cred.txt")
    (tree / "evidence" / "d").symlink_to(tree / "evidence" / "provided")
    svc = host_exec(tree)

    class Tree(FakeExec):
        def evidence_bytes(self, path, *, max_bytes, exclude=()):
            return svc.evidence_bytes(path, max_bytes=max_bytes, exclude=exclude)
    script, _reviews = deliverable_script(verdicts_on)
    files = {"/workspace/analysis.md": "a\n", "/workspace/report.md": (
        "V-01: attachments/safe.txt, attachments/d/cred.txt and attachments/provided-notes.txt\n")}
    d = code_audit(tmp_path / "eng")
    assert run_coordinator(coordinator(d, FakeRuntime(script), pod=Tree(files))) == "done"
    assert {str(p.relative_to(d)): p.read_text() for top in ("evidence", "attachments") for p in (d / top).rglob("*")
            if p.is_file()} == {"attachments/provided-notes.txt": "NOTES\n"}
    assert [e["text"] for e in journal_of(d, "operator") if "not shipped" in e["text"]] == [
        ("report.md cites 2 file(s) not shipped with it (attachments/safe.txt; attachments/d/cred.txt): the pod gives "
         "no regular file of its evidence directory at those names that is UTF-8 text of at most 16 MiB, and the "
         "client's copy of the document names a file it does not get")]


@pytest.mark.security
def test_r6_evidence_ships_as_the_pod_holds_it_or_is_told_as_not_shipped(tmp_path):
    """R6: a cited capture ships whole and byte for byte; one that is not UTF-8 text is not shipped in another
    form, and the operator and the debrief are told."""
    tree = tmp_path / "pod"
    long = "GET / HTTP/1.1\r\n" + "x\n" * 200_001 + "the marker"
    write_tree(tree, {"evidence/long.txt": long})
    (tree / "evidence" / "raw.txt").write_bytes(b"caf\xe9 the marker\n")
    svc = host_exec(tree)

    class Tree(FakeExec):
        def evidence_bytes(self, path, *, max_bytes, exclude=()):
            return svc.evidence_bytes(path, max_bytes=max_bytes, exclude=exclude)
    script, _reviews = deliverable_script(verdicts_on)
    files = {"/workspace/analysis.md": "a\n", "/workspace/report.md": "V-01: attachments/long.txt and attachments/raw.txt\n"}
    d = code_audit(tmp_path / "eng")
    assert run_coordinator(coordinator(d, FakeRuntime(script), pod=Tree(files))) == "done"
    assert {str(p.relative_to(d)): p.read_bytes() for p in (d / "attachments").rglob("*") if p.is_file()} == {
        "attachments/long.txt": long.encode()}
    [told] = [e["text"] for e in journal_of(d, "operator") if "not shipped" in e["text"]]
    assert "report.md cites 1 file(s) not shipped with it (attachments/raw.txt)" in told
    assert "1 cited file(s) not shipped (attachments/raw.txt)" in (d / "debrief.md").read_text()


def test_a_code_audit_ships_no_link_and_a_name_ending_in_a_newline_is_its_own_file(tmp_path):
    """No link is followed, even one that stays inside. A name ending in a newline gives its own file's text,
    never that of the link named without it."""
    tree, ev = tmp_path / "pod", tmp_path / "pod" / "evidence"
    write_tree(tree, {"evidence/provided/cred.txt": "SECRET\n", "evidence/out.txt\n": "ONE\n",
                      "evidence/cred.txt\n": "TWO\n"})
    (tmp_path / "outside.txt").write_text("OUTSIDE\n")
    (ev / "out.txt").symlink_to(tmp_path / "outside.txt")
    (ev / "cred.txt").symlink_to(ev / "provided" / "cred.txt")
    (ev / "one.txt").symlink_to("out.txt\n")
    (ev / "two.txt").symlink_to("cred.txt\n")
    svc = host_exec(tree)

    class Tree(FakeExec):
        def evidence_bytes(self, path, *, max_bytes, exclude=()):
            return svc.evidence_bytes(path, max_bytes=max_bytes, exclude=exclude)
    script, _reviews = deliverable_script(verdicts_on)
    files = {"/workspace/analysis.md": "a\n", "/workspace/report.md": "V-01: attachments/one.txt and attachments/two.txt\n"}
    d = code_audit(tmp_path / "eng")
    assert run_coordinator(coordinator(d, FakeRuntime(script), pod=Tree(files))) == "done"
    assert not any(p.is_file() for top in ("evidence", "attachments") for p in (d / top).rglob("*"))
    assert [svc.evidence_bytes(f"evidence/{name}\n", max_bytes=100) for name in ("out.txt", "cred.txt")] == [
        b"ONE\n", b"TWO\n"]
    assert [svc.evidence_bytes(f"evidence/{name}", max_bytes=100) for name in ("out.txt", "cred.txt")] == [
        None, None]


@pytest.mark.security
def test_a_code_audit_never_ships_an_evidence_file_that_holds_a_provided_credentials_value(tmp_path):
    """A whole-file copy is refused whatever the value's length; inside a longer text a value is searched only from
    `MIN_LITERAL_SECRET` (6) characters, so the file quoting the 5-character key ships."""
    from magi.engagement.loader import ProvidedSecret, read_doc, save_provided_creds, write_engagement
    token, short = "Pr0v1ded" + "T0ken42", "ab" + "c12"
    d = code_audit(tmp_path)
    doc = read_doc(d)
    save_provided_creds(d, doc, [ProvidedSecret("token", "api-prod", token + "\n"),
                                 ProvidedSecret("api-key", "short", short)])
    write_engagement(d, doc)
    script, _reviews = deliverable_script(verdicts_on)
    files = {"/workspace/analysis.md": "F-001: evidence/req.txt\n",
             "/workspace/report.md": ("V-01: attachments/copy.token, attachments/short.key, attachments/req.txt and "
                                      "attachments/clean.txt\n"),
             "/workspace/evidence/copy.token": token + "\n",
             "/workspace/evidence/short.key": f"\n{short}\n",
             "/workspace/evidence/req.txt": f"GET /api HTTP/1.1\nAuthorization: Bearer {token}; x=1\n",
             "/workspace/evidence/clean.txt": f"uid=0 ran {short}\n"}
    assert run_coordinator(coordinator(d, FakeRuntime(script), files)) == "done"
    assert {str(p.relative_to(d)): p.read_text() for top in ("evidence", "attachments") for p in (d / top).rglob("*")
            if p.is_file()} == {"attachments/clean.txt": f"uid=0 ran {short}\n"}
    logs = log_texts(d)
    assert all(any(f"/workspace/evidence/{name}: a provided credential's value in content" in x for x in logs)
               for name in ("copy.token", "short.key", "req.txt"))
    assert any("evidence shipped: 1 of 5 cited file(s)" in x for x in logs) and not any(token in x for x in logs)
    told = [e["text"] for e in journal_of(d, "operator") if "not shipped" in e["text"]]
    assert sorted(x.partition(" is not shipped (a provided credential's value")[0].rpartition("/")[2] for x in told) == [
        "copy.token", "req.txt", "short.key"] and not any(token in x for x in told)


@pytest.mark.security
def test_c4_a_recorded_credential_whose_file_gives_no_value_is_logged_and_the_others_still_keep_their_copies_back(tmp_path):
    """C4: a deleted, linked or fileless credential is logged once and the one whose file stands keeps its
    copies back. A deleted loot file must not withhold all evidence."""
    from magi.coordinator.closeout import _ship_evidence
    secret, outside = "Winter" + "Garden", "Out" + "sideValue"
    d, tree = code_audit(tmp_path / "eng"), tmp_path / "pod"
    write_tree(tree, {"loot/db.txt": f"{secret}\n", "evidence/copy.txt": secret, "evidence/a.txt": "A\n",
                      "evidence/req.txt": f"POST /login\n\nuser=jdoe&pass={secret}\n", "evidence/b.txt": f"{outside}\n"})
    (tmp_path / "outside.txt").write_text(outside)
    (tree / "loot" / "link.txt").symlink_to(tmp_path / "outside.txt")
    svc = host_exec(tree)

    class Tree(FakeExec):
        def evidence_bytes(self, path, *, max_bytes, exclude=()):
            return svc.evidence_bytes(path, max_bytes=max_bytes, exclude=exclude)

        def read_each(self, paths, *, limit):
            return svc.read_each(paths, limit=limit)
    c = coordinator(d, FakeRuntime(_clean_handler), pod=Tree({}))
    for ref in ("loot/gone.txt", "loot/link.txt", "ref:vault-7", "loot/db.txt"):
        c.store.apply({"kind": "cred.set", "cred": ref, "type": "password", "found_on": "app"})
    cited = " ".join(f"attachments/{n}.txt" for n in ("copy", "req", "a", "b"))
    assert _ship_evidence(c, _citing(d, "nothing\n", f"V-01: {cited}\n")) == {
        "report.md": "2 cited file(s) not shipped (attachments/copy.txt; attachments/req.txt)"}
    assert _shipped(d) == {"attachments/a.txt": "A\n", "attachments/b.txt": f"{outside}\n"}
    told = [e["text"] for e in journal_of(d, "operator") if "not shipped" in e["text"]]
    assert len(told) == 2 and all("loot/db.txt" in x and secret not in x for x in told)
    [unread] = [x for x in log_texts(d) if "loot/gone.txt" in x]
    assert "loot/link.txt" in unread and "ref:vault-7" in unread and "loot/db.txt" not in unread


def _token_audit(tmp_path, **tokens):
    """A code audit with a provided token per name of `tokens`, each value in `creds/<name>.token`."""
    from magi.engagement.loader import ProvidedSecret, read_doc, save_provided_creds, write_engagement
    d = code_audit(tmp_path)
    doc = read_doc(d)
    save_provided_creds(d, doc, [ProvidedSecret("token", name, value) for name, value in tokens.items()])
    write_engagement(d, doc)
    return d


def _citing(d, analysis, report):
    """The analysis and the report promoted in `d` with these texts, as the documents `_ship_evidence` is given."""
    from magi.engagement.deliverables import Doc
    (d / "analysis.md").write_text(analysis)
    (d / "report.md").write_text(report)
    return [Doc("analysis.md", None, audience="internal"), Doc("report.md", None, audience="client")]


def _shipped(d):
    return {str(p.relative_to(d)): p.read_text() for top in ("evidence", "attachments") for p in (d / top).rglob("*")
            if p.is_file()}


def test_a_rotated_secret_is_the_value_shipping_refuses_and_the_log_still_scrubs_the_old_one(tmp_path):
    """The operator replaces the secret file after the log read the old value: close-out reads it fresh."""
    from magi.coordinator.closeout import _ship_evidence
    from magi.engagement.loader import read_doc, write_engagement
    old, new = "0ld" + "T0kenValue", "N3w" + "T0kenValue2"
    d = _token_audit(tmp_path, prod=old)
    c = coordinator(d, FakeRuntime(_clean_handler), {"/workspace/evidence/a.txt": "A",
                                                     "/workspace/evidence/copy.token": new + "\n"})
    c.log(f"seen {old}")
    (d / "creds" / "prod.token").write_text(new)
    write_engagement(d, read_doc(d))
    docs = _citing(d, "F-001: evidence/a.txt\n", "V-01: attachments/copy.token\n")
    assert _ship_evidence(c, docs) == {"report.md": "1 cited file(s) not shipped (attachments/copy.token)"}
    assert _shipped(d) == {"evidence/a.txt": "A"}
    c.log(f"seen {old} and {new}")
    assert not any(old in x or new in x for x in log_texts(d))


@pytest.mark.security
def test_a_hard_link_to_a_provided_credentials_file_never_ships_whatever_its_text(tmp_path):
    """The pod's copy no longer holds the current secret: it is left out by device and inode."""
    from magi.coordinator.closeout import _ship_evidence
    old, new = "0ld" + "T0kenValue", "N3w" + "T0kenValue2"
    d = _token_audit(tmp_path / "eng", prod=new)
    tree = tmp_path / "pod"
    write_tree(tree, {"evidence/provided/prod.token": old + "\n", "evidence/a.txt": "A\n"})
    (tree / "evidence" / "copy.token").hardlink_to(tree / "evidence" / "provided" / "prod.token")
    svc = host_exec(tree)

    class Tree(FakeExec):
        def evidence_bytes(self, path, *, max_bytes, exclude=()):
            return svc.evidence_bytes(path, max_bytes=max_bytes, exclude=exclude)
    c = coordinator(d, FakeRuntime(_clean_handler), pod=Tree({}))
    docs = _citing(d, "F-001: evidence/a.txt\n", "V-01: attachments/copy.token\n")
    assert _ship_evidence(c, docs) == {"report.md": "1 cited file(s) not shipped (attachments/copy.token)"}
    assert _shipped(d) == {"evidence/a.txt": "A\n"}


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads a file of mode 000")
def test_while_a_provided_secret_file_cannot_be_read_no_cited_file_is_shipped_and_the_debrief_says_why(tmp_path):
    from magi.coordinator.closeout import _ship_evidence
    token = "Pr0v1ded" + "T0ken42"
    d = _token_audit(tmp_path, prod=token)
    files = {"/workspace/evidence/a.txt": "A", "/workspace/evidence/b.txt": "B", "/workspace/evidence/copy.token": token}
    c = coordinator(d, FakeRuntime(_clean_handler), files)
    docs = _citing(d, "F-001: evidence/a.txt\n", "V-01: attachments/b.txt and attachments/copy.token\n")
    secret = d / "creds" / "prod.token"
    secret.chmod(0)
    why = "the provided credential file(s) creds/prod.token could not be read"
    try:
        assert _ship_evidence(c, docs) == {"analysis.md": f"1 cited file(s) not shipped: {why}",
                                           "report.md": f"2 cited file(s) not shipped: {why}"}
    finally:
        secret.chmod(0o600)
    assert _shipped(d) == {}
    assert any("0 of 3 cited" in x and why in x for x in log_texts(d))
    assert _ship_evidence(c, docs) == {"report.md": "1 cited file(s) not shipped (attachments/copy.token)"}
    assert _shipped(d) == {"evidence/a.txt": "A", "attachments/b.txt": "B"}


def _summarised_client(tmp_path):
    """`_client` with no finding: the reporter records the executive summary, every review accepts."""
    script, _reviews = deliverable_script(verdicts_on, reporter=lambda call: handback("ok", emit=_report_text()))
    return _client(tmp_path, script)


def test_a_deliverable_the_secret_audit_blocks_stays_in_the_pod_and_is_journaled_once_per_content_in_a_run(tmp_path):
    """On an engagement that gates secrets; the rest of the set is promoted."""
    d, _rt, c, pod = _summarised_client(tmp_path)
    pod["/workspace/analysis.md"] = "# analysis.md\n" + _KEYED
    assert run_coordinator(c) == "stopped"
    asyncio.run(closeout(c))
    [told] = _told(d, "analysis.md")
    assert "not promoted" in told and "accepted finding" not in told
    assert not (d / "analysis.md").exists() and (d / "report.md").is_file()
    pod["/workspace/analysis.md"] = "# analysis.md, rewritten\n" + _KEYED
    for _ in range(2):
        asyncio.run(closeout(c))
    told_again = _told(d, "analysis.md")
    assert len(told_again) == 2 and "not promoted" in told_again[1] and not (d / "analysis.md").exists()


@pytest.mark.security
def test_an_evidence_file_the_secret_audit_blocks_is_not_shipped_and_the_document_citing_it_is_promoted(tmp_path):
    """No shipped profile both gates secrets and ships evidence, so the client's is given `ship_evidence`."""
    d, _rt, c, pod = _summarised_client(tmp_path)
    vary(c, ship_evidence=True)
    pod |= {"/workspace/analysis.md": "# analysis.md\nsee evidence/aws.txt and evidence/scan.txt\n",
            "/workspace/evidence/aws.txt": _KEYED, "/workspace/evidence/scan.txt": "22/tcp open ssh\n"}
    assert run_coordinator(c) == "done"
    asyncio.run(closeout(c))
    assert (d / "analysis.md").read_text() == pod["/workspace/analysis.md"]
    assert (d / "evidence" / "scan.txt").read_text() == "22/tcp open ssh\n" and not (d / "evidence" / "aws.txt").exists()
    [told] = _told(d, "evidence/aws.txt")
    assert "not shipped" in told and "accepted finding" not in told
