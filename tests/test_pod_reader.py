"""The pod-side confined reader (`exec.service.STREAM_PROGRAM` and what calls it), run as a real process on a
`local_pod`."""
import os
import subprocess
from pathlib import Path

import pytest
from fixtures.pod import LocalPod, local_pod, write_tree

from magi.exec import service as S
from magi.exec.service import ExecError, ExecRefused
from magi.mcp import codecheck as CC
from magi.mcp import proofcheck as PC


@pytest.fixture
def pod(monkeypatch, tmp_path):
    p = local_pod(monkeypatch, tmp_path)
    try:
        yield p
    finally:
        p.close()


def program(root: str, *rels: str, cap: int = 100) -> list[int]:
    """The end code `STREAM_PROGRAM` gives each of `rels` under `root`."""
    r = subprocess.run(["python3", "-c", S.STREAM_PROGRAM, root, str(cap), "0", "0", "0", *rels], capture_output=True,
                       check=True)
    return [int(line[1:2]) for line in r.stdout.split(b"\n") if line.startswith(b"E")]


@pytest.mark.security
def test_a_link_at_the_file_or_on_its_way_is_refused_even_one_that_stays_inside(pod: LocalPod, tmp_path):
    ws, svc = Path(pod.workspace), pod.exec()
    outside = tmp_path / "outside"
    write_tree(outside, {"secret.txt": "not for the harness"})
    write_tree(ws, {"recon/ok.txt": "fine"})
    os.symlink(outside / "secret.txt", ws / "recon" / "link.txt")            # a link at the file
    os.symlink(outside / "gone.txt", ws / "recon" / "dangling.txt")          # a dangling one
    os.symlink(outside, ws / "recon" / "dir")                                # a link as a directory on the way
    os.symlink("ok.txt", ws / "recon" / "inside.txt")                        # a link that stays inside
    os.symlink(ws / "recon", ws / "alias")                                   # a directory link that stays inside
    for path, at in (("recon/link.txt", "recon/link.txt"), ("recon/dangling.txt", "recon/dangling.txt"),
                     ("recon/dir/secret.txt", "recon/dir"), ("recon/inside.txt", "recon/inside.txt"),
                     ("alias/ok.txt", "alias")):
        with pytest.raises(S.Linked, match="without following a link") as e:
            svc.read_bytes(path, limit=100)
        assert e.value.at == f"{ws}/{at}", path
    assert svc.read_bytes("recon/ok.txt", limit=100) == b"fine"
    assert program(pod.workspace, "recon/dir/secret.txt", "recon/inside.txt") == [4, 4]


def test_a_refused_link_sends_no_byte_of_the_file_it_names(pod: LocalPod, tmp_path):
    """The stream of a refused path holds its end line alone."""
    ws, svc = Path(pod.workspace), pod.exec()
    write_tree(tmp_path / "outside", {"secret.txt": "not for the harness"})
    write_tree(ws, {"recon/ok.txt": "fine"})
    for link, target in (("recon/link.txt", tmp_path / "outside" / "secret.txt"), ("recon/dir", tmp_path / "outside"),
                         ("recon/inside.txt", "ok.txt")):
        os.symlink(target, ws / link)
    counts = received(svc)
    for path, at in (("recon/link.txt", "recon/link.txt"), ("recon/dir/secret.txt", "recon/dir"),
                     ("recon/inside.txt", "recon/inside.txt")):
        with pytest.raises(S.Linked):
            svc.read_bytes(path, limit=100)
        assert counts[-1] == len(f"E4 0 {at.count('/')} 0 \n"), path


def test_a_path_that_is_not_plain_or_leaves_the_workspace_is_refused(pod: LocalPod, tmp_path):
    svc = pod.exec()
    (tmp_path / "outside.txt").write_text("outside")
    for bad in ("a/../b", "../b", "/etc/passwd", "a//b", "./a", "", "a/.", ".."):
        assert program(pod.workspace, bad) == [3], bad
    for outside in ("../outside.txt", "recon/../../outside.txt", str(tmp_path / "outside.txt"), "/etc/passwd"):
        with pytest.raises(ExecRefused, match="outside"):
            svc.read_bytes(outside, limit=100)


def test_nothing_there_is_told_apart_from_a_file_that_is_no_regular_one(pod: LocalPod):
    ws, svc = Path(pod.workspace), pod.exec()
    write_tree(ws, {"recon/f.txt": "f"})
    os.mkfifo(ws / "recon" / "pipe")
    for path, at in (("recon/missing.txt", "recon/missing.txt"), ("nowhere/f.txt", "nowhere"),
                     ("recon/f.txt/under", "recon/f.txt")):
        with pytest.raises(S.NoFile) as e:
            svc.read_bytes(path, limit=100)
        assert e.value.at == f"{ws}/{at}", path
    for path in ("recon", "recon/pipe", pod.workspace):
        with pytest.raises(S.NotRegular, match="not a regular file"):
            svc.read_bytes(path, limit=100)
    assert program("/dev", "null") == [5]                                    # a character device


def test_the_cap_holds_and_a_file_at_it_is_read_whole(pod: LocalPod):
    ws, svc = Path(pod.workspace), pod.exec()
    data = os.urandom(3_000_000)
    (ws / "big.bin").write_bytes(data)
    assert svc.read_bytes("big.bin", limit=len(data)) == data
    with pytest.raises(S.OverCap) as e:
        svc.read_bytes("big.bin", limit=len(data) - 1)
    assert e.value.seen == len(data)
    seen = b"".join(svc.stream_file("big.bin", limit=1000))
    assert seen == data[:1001]                                               # the program stops at the cap + 1


def test_the_bytes_read_are_the_files_own_trailing_newlines_included(pod: LocalPod):
    ws, svc = Path(pod.workspace), pod.exec()
    files = {"nl.txt": b"one\n\n\n", "none.txt": b"no newline", "empty.txt": b"", "bin.dat": b"\x00\xff\xfe\n\r\n",
             "name\n": b"the file whose name ends in a newline\n", "name": b"its sibling\n"}
    write_tree(ws, files)
    for name, data in files.items():
        assert svc.read_bytes(name, limit=100) == data, name
    assert svc.read_file("nl.txt") == "one\n\n\n" and svc.read_file("nl.txt").total_lines == 3
    assert svc.read_file("none.txt").total_lines == 1 and svc.read_file("empty.txt").total_lines == 0


def test_read_file_pages_a_file_of_many_chunks_by_whole_lines(pod: LocalPod):
    ws, svc = Path(pod.workspace), pod.exec()
    lines = [f"line {n} " + "x" * (n % 97) + "\n" for n in range(1, 60_001)]
    (ws / "long.txt").write_text("".join(lines) + "tail")                    # over 3 MiB: several frames
    for first, count in ((1, 3), (19_999, 5), (59_998, 10), (60_001, 1), (70_000, 5)):
        page = svc.read_file("long.txt", offset=first, limit=count)
        assert page == "".join([*lines, "tail"][first - 1:first - 1 + count]), first
        assert page.total_lines == 60_001


def received(svc) -> list[int]:
    """The bytes of stdout each streamed exec of `svc` sends it from now on, one count per exec."""
    counts: list[int] = []
    stream = svc._exec_stream

    def measured(cmd):
        frames, exit_code = stream(cmd)

        def counted():
            counts.append(0)
            for out, err in frames:
                counts[-1] += len(out or b"")
                yield out, err
        return counted(), exit_code
    svc._exec_stream = measured                                              # type: ignore[method-assign]
    return counts


def test_a_page_of_a_large_file_leaves_the_pod_alone_and_the_slice_mode_refuses_what_the_reader_refuses(
        pod: LocalPod):
    """The pod reads and counts the 50 MB; what reaches the harness is about the page and its frames."""
    ws, svc = Path(pod.workspace), pod.exec()
    lines = [f"{n:08d} " + "x" * 91 + "\n" for n in range(500_000)]             # 100 bytes a line: 50 MB
    (ws / "scan.log").write_text("".join(lines))
    counts = received(svc)
    for first, count in ((1, 200), (250_001, 200), (499_901, 200), (500_000, 5)):
        page = svc.read_file("scan.log", offset=first, limit=count)
        want = "".join(lines[first - 1:first - 1 + count])
        assert page == want and page.total_lines == 500_000, first
        assert len(want) <= counts[-1] <= len(want) + 64, (first, counts[-1])
    os.symlink("scan.log", ws / "link.log")
    os.mkfifo(ws / "pipe")
    os.link(ws / "scan.log", ws / "hard.log")
    with pytest.raises(S.Linked):
        svc.read_file("link.log")
    with pytest.raises(S.NotRegular):
        svc.read_file("pipe")
    with pytest.raises(S.Withheld):
        svc.read_file("hard.log", exclude=["scan.log"])
    assert counts[-3:] == [len("E4 0 0 0 \n"), len("E5 0 0 0 \n"), len("E7 0 0 0 \n")]


def test_a_withheld_file_is_never_read_by_any_of_its_names(pod: LocalPod):
    ws, svc = Path(pod.workspace), pod.exec()
    write_tree(ws, {"evidence/provided/cred.txt": "SECRET\n", "evidence/notes.txt": "N\n"})
    os.link(ws / "evidence" / "provided" / "cred.txt", ws / "evidence" / "hard.txt")
    for path in ("evidence/provided/cred.txt", "evidence/hard.txt"):
        with pytest.raises(S.Withheld):
            svc.read_bytes(path, limit=100, exclude=["evidence/provided/cred.txt"])
        with pytest.raises(S.Withheld):
            svc.read_file(path, exclude=["evidence/provided/cred.txt"])
    assert svc.read_bytes("evidence/notes.txt", limit=100, exclude=["evidence/provided/cred.txt"]) == b"N\n"


def test_read_each_reads_every_path_in_order_in_one_pod_call(pod: LocalPod):
    ws, svc = Path(pod.workspace), pod.exec()
    write_tree(ws, {"a.txt": "A\n", "b.txt": "B" * 50})
    os.symlink("a.txt", ws / "l.txt")
    calls: list[list[str]] = []
    stream = svc._exec_stream
    svc._exec_stream = lambda cmd: calls.append(cmd) or stream(cmd)          # type: ignore[method-assign]
    got = svc.read_each(["a.txt", "l.txt", "missing", "b.txt", "../x", "a.txt"], limit=10)
    assert len(calls) == 1
    assert got[0] == b"A\n" and got[5] == b"A\n"
    assert [type(g) for g in got[1:5]] == [S.Linked, S.NoFile, S.OverCap, ExecRefused]


@pytest.mark.parametrize("sent", [b"D5\nabcdeE0 5 0 0 \n", b"D3\nabcE0 9 0 0 \n", b"X\n", b"D2\nab"],
                         ids=["more-than-the-cap", "a-count-not-what-arrived", "an-unknown-frame", "cut-short"])
def test_a_pod_that_sends_what_the_program_does_not_is_never_read_as_a_file(sent):
    svc = S.ExecService("no-such-container")
    svc._exec_stream = lambda cmd: (iter([(sent, None)]), lambda: 0)         # type: ignore[method-assign]
    with pytest.raises(ExecError):
        svc.read_bytes("f.txt", limit=3)


def test_every_reader_of_a_pod_file_refuses_the_same_links_and_reads_the_same_file(pod: LocalPod, tmp_path):
    """No reader gets the bytes of a link, out or inside, or under a linked root."""
    ws, svc = Path(pod.workspace), pod.exec()
    outside = tmp_path / "outside"
    write_tree(outside, {"real.txt": "OUTSIDE marker\n"})
    write_tree(ws, {"evidence/real.txt": "the marker\n"})
    os.symlink(outside / "real.txt", ws / "evidence" / "out.txt")
    os.symlink("real.txt", ws / "evidence" / "in.txt")
    os.symlink(ws / "evidence", ws / "evidence" / "dir")
    os.symlink(ws / "evidence", ws / "alias")
    linked = ["evidence/out.txt", "evidence/in.txt", "evidence/dir/real.txt", "alias/real.txt"]
    for path in linked:
        with pytest.raises(S.Linked):
            svc.read_file(path)
        with pytest.raises(S.Linked):
            svc.edit_file(path, "marker", "edited")
        assert svc.evidence_bytes(path, max_bytes=100) is None, path
        assert PC._scan(svc, f"{ws}/{path}", "marker").state == "!", path
    files = CC.read_files(svc, f"{ws}/evidence", ["out.txt", "in.txt", "dir/real.txt", "real.txt"]) or {}
    assert [files[p].state for p in ("out.txt", "in.txt", "dir/real.txt")] == [CC.LINKED] * 3
    assert CC.read_files(svc, f"{ws}/alias", ["real.txt"]) is None
    assert files["real.txt"] == CC.File(CC.HELD, "the marker\n")
    assert svc.read_file("evidence/real.txt") == "the marker\n"
    assert svc.evidence_bytes("evidence/real.txt", max_bytes=100) == b"the marker\n"
    assert PC._scan(svc, f"{ws}/evidence/real.txt", "marker").hit
    assert (outside / "real.txt").read_text() == "OUTSIDE marker\n" and (ws / "evidence" / "real.txt").read_text() == (
        "the marker\n")
