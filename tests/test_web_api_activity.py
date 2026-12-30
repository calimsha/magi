"""The client's Activity API (`web/api/reads.py`): the pod file reader's path rules, the window it shows
and what a credential's file never shows."""
import re
from collections import defaultdict
from types import SimpleNamespace

import pytest
from fixtures.engyaml import new_engagement, with_provided_credential
from fixtures.pod import host_exec, write_tree
from fixtures.web import ENG, GATED, evidence_client, gated_client, pod_status_is, seeded_client

from magi.exec.service import FileSlice
from magi.state import EventStore
from magi.web.tabs.activity import FILE_LINES


def test_the_api_shows_a_pod_file_a_command_file_and_a_jobs_label_as_the_pod_holds_them(tmp_path, monkeypatch):
    """On a secret-gated engagement too the operator reads these unredacted."""
    body = "password: Hunter2!\nuid=0(root)\n"
    c, _root = gated_client(tmp_path, monkeypatch, defaultdict(lambda: body), tail=SimpleNamespace(text=body, first=1, last=2, total=2),
                            jobs=[{"job_id": "j1", "status": "done", "exit_code": 0, "label": "sshpass -p hunter2 ssh root@10.0.0.5 id"}])
    for path in ("/workspace/jobs/j1.out", "/workspace/jobs/j1.sh"):
        for tail in (0, 1):
            got = c.get(f"{GATED}/file", params={"path": path, "tail": tail}).json()
            assert (got["text"], got["error"]) == (body, None)
    assert c.get(f"{GATED}/frags/jobs").json()["rows"][0]["label"] == "sshpass -p hunter2 ssh root@10.0.0.5 id"


def test_the_file_reader_refuses_a_path_that_leaves_the_workspace_or_goes_through_a_link(tmp_path, monkeypatch):
    """A path outside the workspace is refused before the pod is asked; a link out of it is refused by the pod."""
    c, _root, _d = seeded_client(tmp_path, browser=True)
    tree, streamed = tmp_path / "pod", []
    write_tree(tree, {"jobs/j1.out": "one\ntwo\nthree\n"})
    write_tree(tmp_path, {"shadow": "root:$6$hash\n"})
    (tree / "link").symlink_to(tmp_path / "shadow")
    svc = host_exec(tree, stream=streamed.append)
    monkeypatch.setattr("magi.web.pods._reader", lambda container, cfg, docker: svc)
    pod_status_is(monkeypatch, {"status": "running"})
    inside = c.get(f"{ENG}/file", params={"path": "jobs/j1.out"}).json()
    assert inside["error"] is None and inside["text"] == "one\ntwo\nthree\n"
    assert (inside["first"], inside["last"], inside["total"]) == (1, 3, 3)
    streamed.clear()
    for path in ("/etc/passwd", "../../etc/passwd", f"{tree}/../shadow", "link"):
        for tail in (0, 1):
            got = c.get(f"{ENG}/file", params={"path": path, "tail": tail}).json()
            assert got["text"] is None and re.search(r"is outside|without following a link", got["error"]), (path, got)
            assert "$6$" not in str(got)
    assert [cmd[-1] for cmd in streamed] == ["link", "link"]                # only the link reached the pod


def test_the_file_reader_reads_in_the_engagements_own_pod(tmp_path, monkeypatch):
    c, root, _d = seeded_client(tmp_path, browser=True)
    new_engagement(root / "labs" / "box2", "box2", "lab")
    read: list[str] = []

    class Reader:
        def __init__(self, container: str):
            self.container = container

        def read_file(self, path, *, offset=1, limit=200):
            read.append(self.container)
            return FileSlice(f"in {self.container}\n", 1)

    monkeypatch.setattr("magi.web.pods._reader", lambda container, cfg, docker: Reader(container))
    for eng, pod in ((ENG, "exegol-box1"), ("/api/e/labs/box2", "exegol-box2")):
        for tail in (0, 1):
            read.clear()
            got = c.get(f"{eng}/file", params={"path": "jobs/j1.out", "tail": tail}).json()
            assert (got["text"], set(read)) == (f"in {pod}\n", {pod}), (eng, tail, got)


def test_on_a_secret_gated_type_the_file_reader_never_shows_the_file_of_a_recorded_credential_under_any_name(
        tmp_path, monkeypatch):
    """The credential's file holds a short password that no prose redaction finds, so it is withheld as a file, under
    every name. A lab shows it."""
    c, root, tree = evidence_client(tmp_path, monkeypatch, {"evidence/creds/pw.txt": "hunter2\n",
                                                            "evidence/notes.txt": "N\n"})
    (tree / "evidence" / "pw-link.txt").symlink_to(tree / "evidence" / "creds" / "pw.txt")
    (tree / "evidence" / "pw-hard.txt").hardlink_to(tree / "evidence" / "creds" / "pw.txt")
    (tree / "evidence" / "c2").symlink_to(tree / "evidence" / "creds")
    for eng in ("client/acme", "labs/box1"):
        with EventStore(root / eng) as s:
            s.apply({"kind": "cred.set", "cred": "evidence/creds/pw.txt", "type": "password", "username": "svc",
                     "found_on": "10.0.0.5"})
    for path in ("evidence/creds/pw.txt", "evidence/./creds/pw.txt", "evidence/pw-link.txt", "evidence/pw-hard.txt",
                 "evidence/c2/pw.txt"):
        for tail in (0, 1):
            r = c.get(f"{GATED}/file", params={"path": path, "tail": tail})
            got = r.json()
            assert got["text"] is None and "hunter2" not in r.text, (path, tail)
            assert got["error"] == "unavailable" or "without following a link" in got["error"], (path, tail)
    assert c.get(f"{GATED}/file", params={"path": "evidence/notes.txt"}).json()["text"] == "N\n"
    assert c.get(f"{ENG}/file", params={"path": "evidence/pw-hard.txt"}).json()["text"] == "hunter2\n"


@pytest.mark.security
def test_on_no_type_does_the_file_reader_open_a_provided_credentials_file(tmp_path, monkeypatch):
    """The copy the pod keeps of a credential `engagement.yaml` no longer names is unavailable too."""
    c, root, tree = evidence_client(tmp_path, monkeypatch, {"evidence/provided/jdoe.password": "pw1\n",
                                                            "evidence/provided/left.password": "pw1\n",
                                                            "evidence/notes.txt": "N\n"})
    (tree / "copy.txt").hardlink_to(tree / "evidence" / "provided" / "jdoe.password")
    for eng in ("client/acme", "labs/box1"):
        with_provided_credential(root / eng)
    for url in (f"{GATED}/file", f"{ENG}/file"):
        for path in ("evidence/provided/jdoe.password", "/workspace/evidence/./provided/jdoe.password", "copy.txt",
                     "evidence/provided/left.password"):
            for tail in (0, 1):
                r = c.get(url, params={"path": path, "tail": tail})
                assert (r.json()["text"], r.json()["error"]) == (None, "unavailable"), (url, path, tail)
        assert c.get(url, params={"path": "evidence/notes.txt"}).json()["text"] == "N\n"


def test_a_file_the_pod_cannot_serve_says_why_and_offers_pod_up_only_while_the_pod_is_not_running(tmp_path, monkeypatch):
    c, _root, _d = seeded_client(tmp_path, browser=True)

    def unreadable(*_a, **_k):
        raise RuntimeError("cannot read /workspace/jobs/x.out: not a file")
    for fn in ("pod_read", "pod_tail"):
        monkeypatch.setattr(f"magi.web.tabs.activity.{fn}", unreadable)
    pod_status_is(monkeypatch, {"status": "exited"})
    down = c.get(f"{ENG}/file", params={"path": "/workspace/jobs/x.out", "tail": 1}).json()
    assert down["text"] is None and down["pod_down"] == "pod exited"
    assert down["error"]
    assert list(down["a"]) == ["pod-up"] and down["a"]["pod-up"]["slug"] == "pod-up"
    pod_status_is(monkeypatch, {"status": "running"})
    failed = c.get(f"{ENG}/file", params={"path": "/workspace/jobs/x.out"}).json()
    assert failed["text"] is None and failed["pod_down"] is None and "not a file" in failed["error"]


def test_the_file_reader_names_the_window_it_shows(tmp_path, monkeypatch):
    lines = [f"L{i:04d}" for i in range(1, 1001)]

    class Reader:
        def read_file(self, path, *, offset=1, limit=200):
            return FileSlice("\n".join(lines[offset - 1: offset - 1 + limit]) + "\n", len(lines))

    monkeypatch.setattr("magi.web.pods._reader", lambda container, cfg, docker: Reader())
    c, _root, _d = seeded_client(tmp_path, browser=True)
    head = c.get(f"{ENG}/file", params={"path": "/workspace/jobs/x.out"}).json()
    assert (head["tail"], head["first"], head["last"], head["total"]) == (False, 1, FILE_LINES, 1000)
    assert head["text"].splitlines()[0] == "L0001" and head["text"].splitlines()[-1] == f"L{FILE_LINES:04d}"
    end = c.get(f"{ENG}/file", params={"path": "/workspace/jobs/x.out", "tail": 1}).json()
    start = 1000 - FILE_LINES + 1
    assert (end["tail"], end["first"], end["last"], end["total"]) == (True, start, 1000, 1000)
    assert end["text"].splitlines()[0] == f"L{start:04d}" and end["text"].splitlines()[-1] == "L1000"
