"""The pod-side confined writer (`exec.service.WRITE_PROGRAM` and what calls it), run as a real process on a
`local_pod`."""
import os
import stat
import subprocess
import threading
from pathlib import Path

import pytest
from fixtures.pod import LocalPod, local_pod

from magi.exec import service as S
from magi.exec.service import ExecError, ExecRefused


@pytest.fixture
def pod(monkeypatch, tmp_path):
    p = local_pod(monkeypatch, tmp_path)
    try:
        yield p
    finally:
        p.close()


def program(root: str, rel: str, data: bytes, *, size: int | None = None, make: bool = True) -> tuple[int, str]:
    r = subprocess.run(["python3", "-c", S.WRITE_PROGRAM, root, rel, "1" if make else "0",
                        str(len(data) if size is None else size)], input=data, capture_output=True, check=False)
    return r.returncode, r.stderr.decode()


@pytest.mark.security
def test_a_link_at_the_target_or_on_the_way_is_refused_and_nothing_is_written_outside(pod: LocalPod, tmp_path):
    ws, svc = Path(pod.workspace), pod.exec()
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "victim.txt").write_text("keep")
    (ws / "recon").mkdir()
    os.symlink(outside / "victim.txt", ws / "recon" / "link.txt")           # a link at the final component
    os.symlink(outside / "nowhere.txt", ws / "recon" / "dangling.txt")      # a dangling one
    os.symlink(outside, ws / "recon" / "dir")                               # a link as a parent directory
    (ws / "real.txt").write_text("inside")
    os.symlink("real.txt", ws / "recon" / "inside.txt")                     # even a link that stays inside
    for path in ("recon/link.txt", "recon/dangling.txt", "recon/dir/victim.txt", "recon/dir/new/deep.txt",
                 "recon/inside.txt"):
        with pytest.raises(ExecRefused, match="regular file" if path.count("/") == 1 else "link"):
            svc.write_file(path, "pwned")
    assert (outside / "victim.txt").read_text() == "keep" and sorted(os.listdir(outside)) == ["victim.txt"]
    assert (ws / "real.txt").read_text() == "inside"
    assert not (outside / "nowhere.txt").exists()
    assert not [n for n in os.listdir(ws / "recon") if n.startswith(".magi-write-")]


def test_a_directory_or_a_special_file_at_the_target_is_refused(pod: LocalPod):
    ws, svc = Path(pod.workspace), pod.exec()
    (ws / "evidence").mkdir()
    (ws / "evidence" / "keep.txt").write_text("kept")
    os.mkfifo(ws / "pipe")
    for path in ("evidence", "pipe"):
        with pytest.raises(ExecRefused, match="not a regular file"):
            svc.write_file(path, "x")
    assert (ws / "evidence" / "keep.txt").read_text() == "kept" and stat.S_ISFIFO(os.lstat(ws / "pipe").st_mode)
    assert not [n for n in os.listdir(ws) if n.startswith(".magi-write-")]


def test_the_writer_refuses_a_path_that_is_not_plain_and_one_outside_the_workspace(pod: LocalPod, tmp_path):
    svc = pod.exec()
    for bad in ("a/../b", "../b", "/etc/passwd", "a//b", "./a", "", "a/.", ".."):
        assert program(pod.workspace, bad, b"x")[0] == 3, bad
    for outside in ("../outside.txt", "recon/../../outside.txt", "/etc/cron.d/x"):
        with pytest.raises(ExecRefused, match="outside"):
            svc.write_file(outside, "x")
    with pytest.raises(ExecRefused, match="outside"):
        svc.write_file(pod.workspace, "x")
    assert not (tmp_path / "outside.txt").exists()


def test_missing_directories_are_made_as_directories_when_the_call_makes_them(pod: LocalPod):
    ws, svc = Path(pod.workspace), pod.exec()
    assert svc.write_file("a/b/c.txt", "text\n") == f"{pod.workspace}/a/b/c.txt"
    assert (ws / "a" / "b" / "c.txt").read_text() == "text\n"
    assert (ws / "a").is_dir() and not (ws / "a").is_symlink() and (ws / "a" / "b").is_dir()
    assert stat.S_IMODE(os.stat(ws / "a" / "b" / "c.txt").st_mode) == 0o644
    with pytest.raises(ExecError, match="a directory on its way|link"):
        svc.put_file("x/y/z.txt", b"1", parents=False)
    with pytest.raises(ExecRefused):
        svc.put_file("a/b/c.txt/under.txt", b"1")                            # a file where a directory is needed
    assert not (ws / "x").exists() and (ws / "a" / "b" / "c.txt").read_text() == "text\n"
    svc.put_file("a/b/d.txt", b"2", parents=False)                          # an existing parent needs none made
    assert (ws / "a" / "b" / "d.txt").read_bytes() == b"2"


def test_an_existing_file_is_replaced_whole_with_any_bytes_and_no_temporary_is_left(pod: LocalPod):
    ws, svc = Path(pod.workspace), pod.exec()
    (ws / "f.bin").write_bytes(b"old" * 1000)
    blob = bytes(range(256)) * 5000
    svc.put_file("f.bin", blob)
    assert (ws / "f.bin").read_bytes() == blob
    svc.put_file("f.bin", b"")
    assert (ws / "f.bin").read_bytes() == b""
    assert svc.write_file("u.txt", "héllo ✓\n") and (ws / "u.txt").read_text() == "héllo ✓\n"
    assert not [n for n in os.listdir(ws) if n.startswith(".magi-write-")]


def test_a_write_is_atomic_a_reader_sees_the_old_file_or_the_whole_new_one(pod: LocalPod):
    ws, svc = Path(pod.workspace), pod.exec()
    old, new = b"A" * 4_000_000, b"B" * 4_000_000
    (ws / "f.bin").write_bytes(old)
    stop, seen = threading.Event(), set()

    def reader() -> None:
        while not stop.is_set():
            seen.add((ws / "f.bin").read_bytes())
    t = threading.Thread(target=reader)
    t.start()
    try:
        for data in (new, old, new, old, new):
            svc.put_file("f.bin", data)
    finally:
        stop.set()
        t.join()
    assert seen <= {old, new} and seen, [len(x) for x in seen]


def test_a_failed_write_leaves_the_old_file_intact_and_no_temporary_behind(pod: LocalPod):
    ws = Path(pod.workspace)
    (ws / "f.txt").write_text("old")
    code, err = program(pod.workspace, "f.txt", b"short", size=100)          # stdin ends before the announced bytes
    assert code == 7 and "5 of the 100" in err
    code, _err = program(pod.workspace, "f.txt", b"x" * 1000, size=10)       # stdin carries more than the cap
    assert code == 6
    code, _err = program(pod.workspace, "g.txt", b"x" * 1000, size=10)       # ... for a file that is not there yet
    assert code == 6 and not (ws / "g.txt").exists()
    (ws / "ro").mkdir()
    (ws / "ro").chmod(0o500)                                                 # a directory the temporary cannot be made in
    try:
        if os.access(ws / "ro", os.W_OK):
            pytest.skip("this user writes in a 0500 directory")
        code, err = program(pod.workspace, "ro/f.txt", b"x")
        assert code == 8 and "ermission" in err
    finally:
        (ws / "ro").chmod(0o700)
    assert (ws / "f.txt").read_text() == "old"
    assert not [p for p in ws.rglob(".magi-write-*")]


def test_a_file_over_the_cap_is_refused_before_a_byte_is_sent_and_nothing_is_written(pod: LocalPod, monkeypatch):
    ws, svc = Path(pod.workspace), pod.exec()
    (ws / "f.txt").write_text("old")
    monkeypatch.setattr(S, "WRITE_CAP", 10)
    with pytest.raises(ExecRefused, match="more than the 10"):
        svc.put_file("f.txt", b"x" * 11)
    with pytest.raises(ExecRefused):
        svc.put_file("new.txt", b"x" * 11)
    assert svc.put_file("f.txt", b"x" * 10) and (ws / "f.txt").read_bytes() == b"x" * 10      # the cap itself is kept
    assert not (ws / "new.txt").exists()


def test_write_file_records_the_digest_and_edit_file_refuses_a_link(pod: LocalPod, tmp_path):
    ws = Path(pod.workspace)
    rows: list[tuple] = []
    svc = pod.exec(on_record=lambda *a, **k: rows.append((a, k)))
    svc.write_file("n/a.txt", "one two\n", worker_id="w1")
    import hashlib
    rec = rows[-1][0][0]
    assert rec.tool == "write_file" and rec.extra["digest"] == hashlib.sha256(b"one two\n").hexdigest()
    svc.edit_file("n/a.txt", "two", "2", worker_id="w1")
    assert (ws / "n" / "a.txt").read_text() == "one 2\n"
    os.symlink(ws / "n" / "a.txt", ws / "n" / "l.txt")                      # a link to a file of the workspace
    with pytest.raises(S.Linked, match="without following a link"):
        svc.edit_file("n/l.txt", "one", "1", worker_id="w1")
    assert (ws / "n" / "a.txt").read_text() == "one 2\n" and (ws / "n" / "l.txt").is_symlink()


def test_a_program_that_refuses_before_reading_a_large_stdin_is_its_refusal_not_a_failed_send(pod: LocalPod):
    svc = pod.exec()
    os.mkdir(Path(pod.workspace) / "d")
    with pytest.raises(ExecRefused, match="not a regular file"):
        svc.put_file("d", b"x" * 5_000_000)                                  # refused before stdin is read at all
