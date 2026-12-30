"""The pod files the exec tools read: file slices, digests, evidence files and the paths confined to them."""
import hashlib
import os
import shutil
from pathlib import Path

import pytest
from fixtures.pod import host_exec, local_pod, needs, scripted_exec
from fixtures.tools_exec import on_local_pod as _on_local_pod
from fixtures.worker import refused_text, tool_text

from magi.exec import service as S
from magi.exec.service import ExecError, ExecService


@pytest.mark.skipif(not all(shutil.which(t) for t in ("tmux", "sha256sum", "realpath")),
                    reason="needs tmux, sha256sum and realpath")
def test_digests_hash_each_workspace_file_as_it_stands_and_give_none_for_what_is_no_file_of_the_workspace(
        monkeypatch, tmp_path):
    """On a real shell: a file's digest is the sha256 of its content now; a missing file, a directory and a link that
    leaves the workspace have none; an answer the pod did not give whole is an error, never read as "no file"."""
    pod = local_pod(monkeypatch, tmp_path)
    svc, notes = pod.exec(), Path(pod.workspace) / "handlers"
    notes.mkdir()
    (notes / "a-notes.md").write_text("tried the login\n")
    (tmp_path / "outside.md").write_text("not the pod's\n")
    (notes / "link-notes.md").symlink_to(tmp_path / "outside.md")
    was = hashlib.sha256(b"tried the login\n").hexdigest()
    try:
        assert svc.digests(["handlers/a-notes.md", "handlers/none-notes.md", "handlers", "handlers/link-notes.md"]) == [
            was, None, None, None]
        (notes / "a-notes.md").write_text("tried the login\nand the upload\n")
        assert svc.digests(["handlers/a-notes.md"]) == [hashlib.sha256(b"tried the login\nand the upload\n").hexdigest()]
        (notes / "a-notes.md\n").write_text("not the notes\n")              # a name's trailing newline is its own
        assert svc.digests(["handlers/a-notes.md\n", "handlers/a-notes.md\n\n"]) == [
            hashlib.sha256(b"not the notes\n").hexdigest(), None]
    finally:
        pod.close()
    with pytest.raises(S.ExecError):
        scripted_exec(lambda script, **kw: (0, "", "")).digests(["handlers/a-notes.md"])


@needs("tmux", "realpath")
def test_read_files_reads_each_slice_as_read_file_does_and_refuses_in_its_part_alone_what_read_file_refuses(
        monkeypatch, tmp_path):
    """Each part is the `read_file` of its path, offset and limit, under a line naming it. A refused path is refused
    in its own part only, and a call with every part refused is refused."""
    pod, _, call = _on_local_pod(monkeypatch, tmp_path)
    ws = Path(pod.workspace)
    (ws / "a.txt").write_text("".join(f"a{i}\n" for i in range(1, 301)))
    (ws / "b.txt").write_text("b1\nb2\n")
    (ws / "out").symlink_to("/etc")
    try:
        a, outside, b = tool_text(call("read_files", files=[{"path": "a.txt", "offset": 3, "limit": 2},
                                                            {"path": "/etc/hostname"}, {"path": "b.txt"}])).split("\n\n")
        assert a == "[1/3] a.txt from line 3\n" + tool_text(call("read_file", path="a.txt", offset=3, limit=2)).rstrip()
        assert outside == "[2/3] /etc/hostname\n" + refused_text(call("read_file", path="/etc/hostname"))
        assert b == "[3/3] b.txt\nb1\nb2"
        whole = refused_text(call("read_files", files=[{"path": "out/passwd"}, {"path": "../x"}]))
        assert whole.startswith("REFUSED: every part") and "a link" in whole
        assert "Extra inputs" in refused_text(call("read_files", files=[{"path": "a.txt", "lines": "1-5"}]))
    finally:
        pod.close()


@pytest.mark.skipif(not shutil.which("realpath"), reason="needs realpath")
def test_the_evidence_files_of_a_pod_are_the_regular_files_under_its_own_evidence_directory(tmp_path):
    """On a real shell: no symbolic link is listed, wherever it points, nor a file reached through a linked directory,
    and a workspace whose `evidence` is itself a link lists nothing."""
    from fixtures.pod import run_sh, write_tree
    ws = tmp_path / "workspace"
    write_tree(ws, {"evidence/poc/run1.log": "RUN", "evidence/a.txt": "A", "loot/secret.txt": "LOOT",
                    "loot/more/b.txt": "B"})
    (ws / "evidence" / "link.txt").symlink_to(ws / "loot" / "secret.txt")
    (ws / "evidence" / "out.txt").symlink_to("/etc/hostname")
    (ws / "evidence" / "linked").symlink_to(ws / "loot" / "more")
    svc = scripted_exec(lambda script, *, args=(), stdin=None: run_sh(["sh", "-c", script, "sh", *args], stdin=stdin))
    svc.workspace = str(ws)
    assert sorted(svc.evidence_files()) == [f"{ws}/evidence/a.txt", f"{ws}/evidence/poc/run1.log"]
    other = tmp_path / "other"
    write_tree(other, {"loot/c.txt": "C"})
    (other / "evidence").symlink_to(other / "loot")
    svc.workspace = str(other)
    assert svc.evidence_files() == []


def test_the_text_of_an_evidence_file_is_given_only_for_a_regular_file_under_the_pods_own_evidence_directory(tmp_path):
    """A link, a directory, a FIFO, a missing or oversized file and a path outside `evidence/` give no bytes. A file
    the listing leaves out, past its first 2,000, is still read."""
    from fixtures.pod import write_tree
    ws, calls = tmp_path / "workspace", []
    write_tree(ws, {"evidence/poc/run1.log": "one\ntwo\nthree\n", "loot/secret.txt": "LOOT", "loot/more/b.txt": "B",
                    **{f"evidence/many-{n:04d}.txt": f"{n}\n" for n in range(2010)}})
    (ws / "evidence" / "link.txt").symlink_to(ws / "loot" / "secret.txt")
    (ws / "evidence" / "out.txt").symlink_to("/etc/hostname")
    (ws / "evidence" / "linked").symlink_to(ws / "loot" / "more")
    (ws / "evidence" / "inside.txt").symlink_to(ws / "evidence" / "poc" / "run1.log")
    os.mkfifo(ws / "evidence" / "pipe")
    svc = host_exec(ws, stream=calls.append)
    assert svc.evidence_bytes("evidence/poc/run1.log", max_bytes=14) == b"one\ntwo\nthree\n"
    assert svc.evidence_bytes("evidence/poc/run1.log", max_bytes=13) is None
    assert svc.evidence_bytes(f"{ws}/evidence/many-2009.txt", max_bytes=100) == b"2009\n"
    for path in ("evidence/link.txt", "evidence/out.txt", "evidence/linked/b.txt", "evidence/inside.txt",
                 "evidence/poc", "evidence/pipe", "evidence/missing.txt", "evidence/../loot/secret.txt",
                 "loot/secret.txt", "/etc/hostname"):
        assert svc.evidence_bytes(path, max_bytes=100) is None, path
    assert len(calls) == 10 and len(svc.evidence_files()) == 2000            # the last three are refused unasked
    other = tmp_path / "other"
    write_tree(other, {"loot/c.txt": "C"})
    (other / "evidence").symlink_to(other / "loot")
    assert host_exec(other).evidence_bytes("evidence/c.txt", max_bytes=100) is None


@pytest.mark.parametrize("path", ["evidence/provided/cred.txt", "evidence/safe.txt", "evidence/rel.txt",
                                  "evidence/d/cred.txt"], ids=["its own name", "a link", "a relative link", "a linked directory"])
def test_the_text_of_a_provided_credentials_file_is_never_given_however_a_path_reaches_it(tmp_path, path):
    """`evidence/provided/` holds the operator's credentials. A file whose name only begins like that directory is
    given as any other."""
    from fixtures.pod import write_tree
    ws = tmp_path / "workspace"
    write_tree(ws, {"evidence/provided/cred.txt": "SECRET\n", "evidence/provided-notes.txt": "NOTES\n"})
    (ws / "evidence" / "safe.txt").symlink_to(ws / "evidence" / "provided" / "cred.txt")
    (ws / "evidence" / "rel.txt").symlink_to("../evidence/provided/cred.txt")
    (ws / "evidence" / "d").symlink_to(ws / "evidence" / "provided")
    svc = host_exec(ws)
    assert svc.evidence_bytes("evidence/provided-notes.txt", max_bytes=100) == b"NOTES\n"
    assert svc.evidence_bytes(path, max_bytes=100) is None


@pytest.mark.parametrize("reply", [(1, "", "realpath: not found"), (0, "", ""), (0, "  \n", "")],
                         ids=["realpath-fails", "realpath-empty", "realpath-blank"])
def test_a_path_the_pod_cannot_resolve_is_never_searched_or_listed_as_if_it_were_confined(reply):
    """`_confine` takes a path inside /workspace only once the pod has resolved it: a `realpath` that fails or prints
    nothing is no resolution, so the search and the listing are refused and no script that opens the path is sent."""
    sent: list[str] = []

    def pod(script, **kw):
        sent.append(script)
        if script.startswith("realpath -m "):
            return reply
        return 0, "SECRET\n", ""
    svc = ExecService("c")
    svc.sh = pod                                      # type: ignore[method-assign]
    for refused in (lambda: svc.grep("x", "loot/link"), lambda: svc.list_dir("loot/link")):
        with pytest.raises(ExecError, match="resolved"):
            refused()
    assert [s for s in sent if not s.startswith("realpath -m ")] == []


@needs("tmux", "realpath")
def test_a_directory_is_absent_by_what_lies_above_it_and_one_that_does_not_list_is_a_failure(monkeypatch, tmp_path):
    """The pod's `ls` may write its errors in another language, so absence is read from the parent's listing, never
    from the message."""
    pod = local_pod(monkeypatch, tmp_path)
    svc, shut = pod.exec(), Path(pod.workspace) / "shut"
    sh = svc.sh

    def french(script, **kw):
        code, out, err = sh(script, **kw)
        return code, out, err and "ls: impossible d'accéder: Aucun fichier ou dossier de ce type"
    svc.sh = french                                   # type: ignore[method-assign]
    shut.mkdir()
    shut.chmod(0)
    try:
        for gone in ("findings", "handlers/deep/er"):
            with pytest.raises(S.PathAbsent, match="cannot list"):
                svc.list_dir(gone)
        for held in ("shut", "shut/findings"):
            with pytest.raises(ExecError) as e:
                svc.list_dir(held)
            assert not isinstance(e.value, S.PathAbsent)
    finally:
        shut.chmod(0o700)
        pod.close()


@needs("tmux", "realpath")
@pytest.mark.parametrize("end", ["\n", " "], ids=["newline", "space"])
def test_a_link_to_the_workspaces_name_with_whitespace_after_it_leads_outside_the_workspace(monkeypatch, tmp_path, end):
    """A path named as the workspace plus whitespace is outside it: resolved names are read to their last
    byte. `read_file` follows no link, one to a file inside included."""
    pod = local_pod(monkeypatch, tmp_path)
    svc, ws = pod.exec(), Path(pod.workspace)
    (tmp_path / f"workspace{end}").write_text("OUTSIDE\n")
    (tmp_path / f"workspace{end}{end}").mkdir()
    (ws / "out").symlink_to(tmp_path / f"workspace{end}")
    (ws / "away").symlink_to(tmp_path / f"workspace{end}{end}")
    (ws / "notes").mkdir()
    (ws / "notes" / "real.md").write_text("IN\n")
    (ws / "alias.md").symlink_to(ws / "notes" / "real.md")
    for refused in (lambda: svc.grep("OUTSIDE", "out"), lambda: svc.list_dir("away")):
        with pytest.raises(S.ExecRefused, match="resolves outside"):
            refused()
    for path in ("out", "alias.md"):
        with pytest.raises(S.Linked):
            svc.read_file(path)
    assert svc.read_file("notes/real.md") == "IN\n"


def test_a_path_the_pod_resolves_inside_the_workspace_is_read():
    def pod(script, **kw):
        if script.startswith("realpath -m "):
            return 0, "/workspace/loot/f\n", ""
        return 0, "", ""
    svc = ExecService("c")
    svc.sh = pod                                      # type: ignore[method-assign]
    assert svc._confine("loot/f") == "/workspace/loot/f"
