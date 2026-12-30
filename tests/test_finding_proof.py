"""A finding's proof: the pointer a worker cites, the harness's check of it over a real shell (`mcp.proofcheck`),
the severity floor of `roe.proof_floor`, and what the ledger records (`finding.add` pointer, coordinator-only
`finding.proof`)."""
import hashlib
import os
import re
import threading
import time
from pathlib import Path

import pytest
from fixtures.gateway_record import exchange
from fixtures.pod import local_pod
from fixtures.scope import scope_check
from fixtures.wait import until
from fixtures.worker import caller, finding_draft, mcp_over, refused_text, tool_text, tools_of, worker_ctx

from magi.engagement.render import Selection, render
from magi.exec import service as S
from magi.exec.service import JOB_ID_RE, ExecError
from magi.mcp import proofcheck as PC
from magi.mcp.worker import make_exec
from magi.state import findings as F
from magi.state import internal_names as IN
from magi.state.fold.findings import proof_binding, proof_pointer
from magi.state.runs import MARKER_ISSUED

DRAFT = "findings/h1-rce.md"


def over(tmp_path, monkeypatch, *, type_="client", floor="high"):
    """A handler's tools on a real shell, DRAFT written in its workspace, and the evidence `record` names once it records:
    its exec calls are indexed in the ledger as the harness indexes them."""
    (tmp_path / "pod").mkdir()
    pod = local_pod(monkeypatch, tmp_path / "pod")
    (Path(pod.workspace) / "findings").mkdir()
    (Path(pod.workspace) / DRAFT).write_text(finding_draft("rce"))
    ctx = worker_ctx(tmp_path / "eng", "handler", type_=type_, mode="supervised")
    ctx.proof_floor = floor
    ex = pod.adopt(make_exec(ctx.store, "local-pod"))
    raw = caller(mcp_over(ctx, ex))

    def call(tool, /, **arguments):
        if tool in ("exec", "job_start"):
            arguments.setdefault("cwd", pod.workspace)
        elif tool == "record_finding" and not (shown := Path(pod.workspace) / "evidence" / "rce.txt").exists():
            shown.parent.mkdir(exist_ok=True)
            shown.write_text("what the target answered\n")
        return raw(tool, **arguments)
    return ctx, call, pod


def job_of(text: str) -> str:
    m = re.match(r"\[job (\S+) ", tool_text(text) if not isinstance(text, str) else text)
    assert m, text
    return m.group(1)


def record(call, severity="high", **proof):
    args = {"title": "rce", "severity": severity, "draft": DRAFT, "artifact": "evidence/rce.txt",
            "root_cause": "rce-upload"}
    return call("record_finding", **args, **({"proof": proof} if proof else {}))


def finding(ctx):
    rows = ctx.store.state["findings"]
    assert rows, "no finding recorded"
    return rows[0]


def nothing_recorded(ctx):
    return not ctx.store.state["findings"]


def test_a_checked_proof_is_recorded_with_the_digest_of_the_output_that_held_the_marker(tmp_path, monkeypatch):
    """The exec's own wait saw the job end and the harness indexed its output's sha256 then; the marker is in that
    output, so the proof is checked."""
    ctx, call, pod = over(tmp_path, monkeypatch)
    jid = job_of(tool_text(call("exec", command="echo 'uid=0(root) gid=0(root)'")))
    out_sha, err_sha = (hashlib.sha256((pod.jobs / f"{jid}.{x}").read_bytes()).hexdigest() for x in ("out", "err"))
    assert ctx.store.runs.digest_of(str(pod.jobs / jid)) == f"{out_sha} {err_sha}"
    out = tool_text(record(call, kind="exec_marker", ref=jid, marker="uid=0(root)"))
    assert "proof: checked" in out
    f = finding(ctx)
    assert f["proof_state"] == "checked" and f["proof"]["ref"] == jid
    assert f["proof"]["digest"] == out_sha


def test_a_job_output_rewritten_after_its_end_was_seen_is_only_claimed_and_a_later_wait_never_clears_it(
        tmp_path, monkeypatch):
    ctx, call, pod = over(tmp_path, monkeypatch, floor="off")
    jid = job_of(tool_text(call("exec", command="echo banner")))
    (pod.jobs / f"{jid}.out").write_text("uid=0(root) gid=0(root)\n")
    changed = f"proof: claimed — {jid}.out changed after job {jid} ended"
    assert changed in tool_text(record(call, kind="exec_marker", ref=jid, marker="uid=0(root)"))
    assert tool_text(call("job_wait", job_id=jid, max_seconds=5)).startswith(f"[job {jid} done exit=0]")
    assert changed in tool_text(record(call, kind="exec_marker", ref=jid, marker="uid=0(root)"))
    assert finding(ctx)["proof_state"] == "claimed"


def test_a_job_whose_end_no_wait_saw_is_only_claimed_until_a_wait_sees_it(tmp_path, monkeypatch):
    ctx, call, pod = over(tmp_path, monkeypatch, floor="off")
    jid = tool_text(call("job_start", command="echo 'uid=0(root)'")).strip().splitlines()[-1]
    assert until(lambda: (pod.jobs / f"{jid}.exit").exists())
    assert (f"proof: claimed — job {jid} "
            in tool_text(record(call, kind="exec_marker", ref=jid, marker="uid=0(root)")))
    assert tool_text(call("job_wait", job_id=jid, max_seconds=5)).startswith(f"[job {jid} done exit=0]")
    assert "proof: checked" in tool_text(record(call, kind="exec_marker", ref=jid, marker="uid=0(root)"))
    assert finding(ctx)["proof_state"] == "checked"


def test_the_floor_refuses_a_finding_without_a_checked_proof_and_records_nothing(tmp_path, monkeypatch):
    ctx, call, _pod = over(tmp_path, monkeypatch)
    assert "cites no proof" in refused_text(record(call))
    jid = job_of(tool_text(call("exec", command="echo banner")))
    assert "not in" in refused_text(record(call, kind="exec_marker", ref=jid, marker="uid=0(root)"))
    assert "not a job id" in refused_text(record(call, kind="exec_marker", ref="banner", marker="uid=0(root)"))
    assert "20260101-000000-abcdef" in refused_text(
        record(call, kind="exec_marker", ref="20260101-000000-abcdef", marker="uid=0(root)"))
    assert nothing_recorded(ctx)


def test_the_floor_covers_its_severity_and_everything_above_it_only(tmp_path, monkeypatch):
    ctx, call, _pod = over(tmp_path, monkeypatch, floor="medium")
    for severity in ("critical", "high", "medium"):
        assert "cites no proof" in refused_text(record(call, severity))
    assert nothing_recorded(ctx)
    assert "proof" not in tool_text(record(call, "low")).lower() and finding(ctx)["severity"] == "low"
    assert "proof_state" not in finding(ctx)


def test_a_type_without_a_floor_records_the_finding_and_marks_an_unmatched_proof_claimed(tmp_path, monkeypatch):
    ctx, call, _pod = over(tmp_path, monkeypatch, type_="lab", floor="off")
    assert "proof" not in tool_text(record(call)).lower()
    assert "proof_state" not in finding(ctx)
    jid = job_of(tool_text(call("exec", command="echo banner")))
    out = tool_text(record(call, kind="exec_marker", ref=jid, marker="uid=0(root)"))
    assert "proof: claimed" in out and finding(ctx)["proof_state"] == "claimed"
    assert "not in" in finding(ctx)["proof"]["note"]


def test_a_findings_artifact_is_a_file_of_the_evidence_directory(tmp_path, monkeypatch):
    """A text, a file that is missing or empty, and one of another directory or of the provided credentials are no
    evidence: the record is refused, saying what to do, and nothing of it is kept. However its path is spelled, a file is
    one."""
    ctx, call, pod = over(tmp_path, monkeypatch, floor="off")
    ws = Path(pod.workspace)
    (ws / "evidence" / "provided").mkdir(parents=True)
    (ws / "evidence" / "provided" / "vpn.key").write_text("k\n")
    (ws / "evidence" / "empty.txt").write_text("")
    args = {"title": "rce", "severity": "low", "draft": DRAFT, "root_cause": "rce-upload"}
    for artifact in ("the login as admin with Summer2026! answered 200", "evidence/gone.txt", "evidence/empty.txt",
                     "evidence", DRAFT, f"evidence/../{DRAFT}", "evidence/provided/vpn.key", "/etc/passwd"):
        said = refused_text(call("record_finding", **args, artifact=artifact))
        assert (f"artifact {artifact} is no non-empty file of your pod's evidence directory: save what shows the finding there "
                "and name that file") in said, artifact
    assert nothing_recorded(ctx)
    for artifact in ("evidence/rce.txt", f"{ws}/evidence/rce.txt"):
        assert "F-001" in tool_text(call("record_finding", **args, artifact=artifact))
        assert ctx.store.log.events(kinds=("finding.add",))[-1]["artifact"] == artifact


def test_an_evidence_file_proof_is_checked_and_a_path_outside_evidence_is_not_read(tmp_path, monkeypatch):
    ctx, call, pod = over(tmp_path, monkeypatch)
    (Path(pod.workspace) / "evidence").mkdir()
    call("exec", command="echo 'uid=0(root) gid=0(root)' > evidence/rce.txt")
    (Path(pod.workspace) / "secret.txt").write_text("uid=0(root)\n")
    for ref in ("../secret.txt", "evidence/../secret.txt", "secret.txt", "/etc/passwd"):
        assert "not an evidence/<file> path" in refused_text(record(call, kind="evidence_file", ref=ref, marker="uid=0(root)")), ref
    assert nothing_recorded(ctx)
    assert "proof: checked" in tool_text(record(call, kind="evidence_file", ref="evidence/rce.txt", marker="uid=0(root)"))
    assert finding(ctx)["proof"]["digest"] == hashlib.sha256(b"uid=0(root) gid=0(root)\n").hexdigest()


def test_an_evidence_file_is_a_proof_only_as_a_job_of_this_engagement_left_it(tmp_path, monkeypatch):
    """One that no command wrote, one the worker wrote with write_file (also while a job ran) and one edited after its
    job ended all hold the marker and are only claimed, each note saying which."""
    _ctx, call, pod = over(tmp_path, monkeypatch, floor="off")
    ev = Path(pod.workspace) / "evidence"
    ev.mkdir()

    def proof_of(name):
        out = tool_text(record(call, kind="evidence_file", ref=f"evidence/{name}", marker="uid=0(root)"))
        return out.split("proof: ", 1)[1]

    (ev / "dropped.txt").write_text("uid=0(root)\n")                       # appeared with no job behind it
    assert proof_of("dropped.txt").startswith("claimed") and "no command of this engagement wrote" in proof_of("dropped.txt")

    call("write_file", path="evidence/authored.txt", content="uid=0(root) (by hand)\n")
    assert proof_of("authored.txt").startswith("claimed") and "write_file" in proof_of("authored.txt")

    jid = tool_text(call("job_start", command="sleep 0.4; echo done")).split()[0]
    call("write_file", path="evidence/during.txt", content="uid=0(root) (by hand, as a job ran)\n")
    call("job_wait", job_id=jid)
    assert proof_of("during.txt").startswith("claimed") and "write_file" in proof_of("during.txt")

    call("exec", command="echo 'uid=0(root)' > evidence/captured.txt")
    assert proof_of("captured.txt") == "checked (reached)"
    with (ev / "captured.txt").open("a") as fh:
        fh.write("and a line added by hand\n")
    assert proof_of("captured.txt").startswith("claimed") and "changed after" in proof_of("captured.txt")


def test_a_hand_written_evidence_file_stays_claimed_whatever_a_job_does_to_its_script_or_to_the_files_dates(
        tmp_path, monkeypatch):
    """A job back-dating its own `jobs/<id>.sh` or moving the hand-written file's dates does not make the file the
    job's: what a job wrote is read against the start instant the harness recorded."""
    ctx, call, pod = over(tmp_path, monkeypatch)                         # a client engagement: proof floor high
    ev = Path(pod.workspace) / "evidence"
    ev.mkdir()
    hand = ev / "hand.txt"
    call("write_file", path="evidence/hand.txt", content="uid=0(root) FABRICATED\n")
    then = time.time() - 120
    os.utime(hand, (then, then))                                         # written two minutes before the jobs below

    def writes():
        return [r["tool"] for r in ctx.store.runs.writes_of(str(hand))]

    for redate, indexed in ((f"touch -d 2001-01-01 $(ls -t {pod.jobs}/*.sh | head -1)", ["write_file"]),
                            ("touch evidence/hand.txt", ["write_file", "evidence_write"]),
                            ("touch -d 2001-01-01 evidence/hand.txt", ["write_file", "evidence_write"])):
        call("exec", command=redate)
        why = refused_text(record(call, kind="evidence_file", ref="evidence/hand.txt", marker="uid=0(root)"))
        assert "claimed (hand.txt " in why, (redate, why)
        assert writes() == indexed and nothing_recorded(ctx), redate


@pytest.mark.security
@pytest.mark.parametrize(("link", "written", "job", "cited"), [
    ("ln -s evidence alias", "evidence/hand.txt", "touch alias/hand.txt", "evidence/hand.txt"),
    (None, "evidence/hand.txt", "cp evidence/hand.txt evidence/h2.txt", "evidence/h2.txt"),
    (None, "evidence/hand.txt", "mv evidence/hand.txt evidence/h2.txt", "evidence/h2.txt"),
    (None, "evidence/hand.txt", "cat evidence/hand.txt > evidence/out.txt", "evidence/out.txt"),
    (None, "evidence/hand.txt", "ln evidence/hand.txt evidence/h3.txt; touch evidence/h3.txt", "evidence/h3.txt"),
    (None, "notes/x.txt", "cp notes/x.txt evidence/x.txt", "evidence/x.txt"),
], ids=["touched-through-a-link", "copied", "moved", "piped", "hard-linked-then-touched",
        "copied-in-from-outside-evidence"])
def test_bytes_a_write_file_wrote_stay_the_workers_wherever_a_job_moves_copies_or_re_dates_them(
        tmp_path, monkeypatch, link, written, job, cited):
    """A file whose content is what any `write_file` of the engagement wrote, at any path, is only claimed, though the
    job's end lists it as touched."""
    ctx, call, pod = over(tmp_path, monkeypatch)                         # a client engagement: proof floor high
    ws = Path(pod.workspace)
    (ws / "evidence").mkdir()
    if link:
        call("exec", command=link)
    call("write_file", path=written, content="uid=0(root) FABRICATED\n")
    os.utime(ws / written, None)                                         # written just before the job starts
    call("exec", command=job)
    assert [r["tool"] for r in ctx.store.runs.writes_of(str(ws / cited))][-1:] == ["evidence_write"]
    why = refused_text(record(call, kind="evidence_file", ref=cited, marker="uid=0(root)"))
    assert f"its proof is only claimed ({Path(cited).name} holds what a write_file wrote" in why, why
    assert nothing_recorded(ctx)


@pytest.mark.parametrize("job", ["echo more >> evidence/hand.txt", "echo 'uid=0(root) gid=0(root)' > evidence/hand.txt"],
                         ids=["appended-to", "overwritten"])
def test_a_job_that_changes_the_bytes_of_a_hand_written_evidence_file_leaves_a_checked_proof(tmp_path, monkeypatch, job):
    """A job that really changes the bytes of a file the worker wrote with `write_file` left it: the proof is checked
    against what the job's end recorded and clears the floor."""
    ctx, call, pod = over(tmp_path, monkeypatch)
    (Path(pod.workspace) / "evidence").mkdir()
    call("write_file", path="evidence/hand.txt", content="uid=0(root) FABRICATED\n")
    call("exec", command=job)
    held = (Path(pod.workspace) / "evidence" / "hand.txt").read_bytes()
    assert "proof: checked (reached)" in tool_text(record(call, kind="evidence_file", ref="evidence/hand.txt",
                                                          marker="uid=0(root)"))
    assert finding(ctx)["proof_state"] == "checked" and finding(ctx)["proof"]["digest"] == hashlib.sha256(held).hexdigest()


def test_a_file_written_at_a_jobs_own_path_is_no_digest_of_the_jobs_output(tmp_path, monkeypatch):
    """A `write_file` at `jobs/<id>` is no wait's record of that job, and a hand-written `.out` that the first wait
    then records is still no output of the job. A write through a link to the jobs directory is refused."""
    ctx, call, pod = over(tmp_path, monkeypatch, floor="off")
    call("exec", command="ln -s jobs joblink")
    assert "link" in refused_text(call("write_file", path="joblink/j1.out", content="x"))
    assert not (pod.jobs / "j1.out").exists()
    fake = "uid=0(root) FAKE\n"
    jid = tool_text(call("job_start", command="echo banner")).strip().splitlines()[-1]
    assert until(lambda done=pod.jobs / f"{jid}.exit": done.exists())
    for path in (f"jobs/{jid}", f"jobs/{jid}.out"):
        call("write_file", path=path, content=fake)
    written = [r["digest"] for r in ctx.store.runs.writes_of(str(Path(pod.workspace) / "jobs" / jid))]
    assert written == [hashlib.sha256(fake.encode()).hexdigest()]
    assert ctx.store.runs.digest_of(str(pod.jobs / jid)) is None
    assert (f"proof: claimed — job {jid} ended unobserved"
            in tool_text(record(call, kind="exec_marker", ref=jid, marker="uid=0(root)")))
    assert tool_text(call("job_wait", job_id=jid, max_seconds=5)).startswith(f"[job {jid} done exit=0]")
    assert (f"proof: claimed — {jid}.out "
            in tool_text(record(call, kind="exec_marker", ref=jid, marker="uid=0(root)")))
    assert finding(ctx)["proof_state"] == "claimed"


@pytest.mark.parametrize(("printed", "why"), [
    ("99999999999.000000000", "read "), ("0.000000000", "read "), ("a minute ago", "read "),
    ("a minute ahead", "read "), ("not a time", "gave no instant"), ("1" * 5000 + ".000000000", "gave no instant"),
], ids=["huge", "zero", "a-minute-in-the-past", "a-minute-in-the-future", "garbage", "too-long"])
def test_a_start_instant_the_harness_clock_does_not_bear_out_gives_the_job_no_start_and_no_file_of_its_own(
        tmp_path, monkeypatch, printed, why):
    """The worker can shadow the pod's `date`. An instant further than `START_SKEW_NS` from the harness's clock gives
    the job no start: nothing it writes counts as its own, and the session's first such result says so."""
    ctx, call, pod = over(tmp_path, monkeypatch)
    (Path(pod.workspace) / "evidence").mkdir()
    shift = {"a minute ago": -60, "a minute ahead": 60}.get(printed)
    answer = printed if shift is None else S.find_time(time.time_ns() + shift * 1_000_000_000)[1:]
    fake = pod.tmux_bin.parent / "date"                                 # earlier on the pod's PATH than the real one
    fake.write_text(f"#!/bin/sh\necho '{answer}'\n")
    fake.chmod(0o755)
    command = "echo 'uid=0(root)' > evidence/run.txt"
    first = tool_text(call("exec", command=command))
    jid = job_of(first)
    runs, job = ctx.store.runs, str(pod.jobs / jid)
    assert runs.command_of(jid) == command and runs.started_of(job) is None and runs.digest_of(job)
    runs.record_transcript(ts=0.0, worker_id="w", tool="job_start", summary="", path="/jobs/bare", exit_code=None, duration_ms=0)
    assert runs.command_of("bare") is None
    assert f"the pod's clock {why}" in first and jid in first
    refusal = refused_text(record(call, kind="evidence_file", ref="evidence/run.txt", marker="uid=0(root)"))
    assert nothing_recorded(ctx), refusal
    assert "holds no start" not in tool_text(call("exec", command="echo again"))


def test_a_proof_through_a_link_is_not_read(tmp_path, monkeypatch):
    """A link in evidence/ or in place of a job's output is no proof, even one that stays inside; the file itself is
    one."""
    ctx, call, pod = over(tmp_path, monkeypatch, floor="off")
    ws = Path(pod.workspace)
    (ws / "evidence").mkdir()
    (ws / "outside").mkdir()
    (ws / "outside" / "secret.txt").write_text("uid=0(root)\n")
    call("exec", command="echo 'uid=0(root)' > evidence/real.txt")
    (ws / "evidence" / "file-link.txt").symlink_to(ws / "outside" / "secret.txt")
    (ws / "evidence" / "dir-link").symlink_to(ws / "outside")
    (ws / "evidence" / "inner-link.txt").symlink_to(ws / "evidence" / "real.txt")
    for ref in ("evidence/file-link.txt", "evidence/dir-link/secret.txt", "evidence/inner-link.txt"):
        out = tool_text(record(call, kind="evidence_file", ref=ref, marker="uid=0(root)"))
        assert "proof: claimed" in out and finding(ctx)["proof_state"] == "claimed", ref
    assert "proof: checked" in tool_text(record(call, kind="evidence_file", ref="evidence/real.txt", marker="uid=0(root)"))
    jid = job_of(tool_text(call("exec", command="echo banner")))
    (pod.jobs / f"{jid}.out").unlink()
    (pod.jobs / f"{jid}.out").symlink_to(ws / "outside" / "secret.txt")
    assert "proof: claimed" in tool_text(record(call, kind="exec_marker", ref=jid, marker="uid=0(root)"))


def test_a_proof_directory_that_is_itself_a_symlink_is_no_root(tmp_path, monkeypatch):
    """evidence/ or the jobs directory replaced by a symlink makes everything under it resolve elsewhere, outside the
    workspace or inside it: the allowed root is the workspace's `evidence`/`jobs`, never wherever they point."""
    ctx, call, pod = over(tmp_path, monkeypatch)
    ws, etc = Path(pod.workspace), tmp_path / "etc"
    etc.mkdir()
    (etc / "passwd").write_text("root:x:0:0:root\n")
    (ws / "evidence").symlink_to(etc)                          # evidence/ -> a directory outside the workspace
    unread = "reached with no symbolic link"
    assert unread in refused_text(record(call, kind="evidence_file", ref="evidence/passwd", marker="root:x:0:0"))
    (ws / "evidence").unlink()
    (ws / "evidence-real").mkdir()
    (ws / "evidence-real" / "rce.txt").write_text("uid=0(root)\n")
    (ws / "evidence").symlink_to(ws / "evidence-real")         # ... or to another directory inside it
    assert unread in refused_text(record(call, kind="evidence_file", ref="evidence/rce.txt", marker="uid=0(root)"))
    jid = job_of(tool_text(call("exec", command="echo 'root:x:0:0'")))
    moved = tmp_path / "moved-jobs"
    pod.jobs.rename(moved)
    pod.jobs.symlink_to(moved)                                 # jobs/ -> a directory outside the workspace
    assert (pod.jobs / f"{jid}.out").read_text() == "root:x:0:0\n"
    assert unread in refused_text(record(call, kind="exec_marker", ref=jid, marker="root:x:0:0")) and nothing_recorded(ctx)


def test_a_marker_is_a_literal_string_matched_in_the_bytes_read(tmp_path, monkeypatch):
    """Shell text and pattern characters in a marker match literally, and a marker that spans lines is only claimed:
    one line of it that the output holds is no match of the whole."""
    ctx, call, _pod = over(tmp_path, monkeypatch, floor="off")
    jid = job_of(tool_text(call("exec", command="echo 'a.*b $(id) `x` \"q\"'")))
    assert "proof: checked" in tool_text(record(call, kind="exec_marker", ref=jid, marker="a.*b $(id) `x` \"q\""))
    assert "proof: claimed" in tool_text(record(call, kind="exec_marker", ref=jid, marker="a.*b $(id) `x` NOPE"))
    assert "not in" in finding(ctx)["proof"]["note"]
    spans = tool_text(record(call, kind="exec_marker", ref=jid, marker="a.*b $(id) `x` \"q\"\nzzzzzz"))
    assert "proof: claimed — the marker" in spans and finding(ctx)["proof_state"] == "claimed"


def test_a_finding_keeps_the_proof_and_its_grade_when_it_is_recorded_again_without_one(tmp_path, monkeypatch):
    ctx, call, _pod = over(tmp_path, monkeypatch)
    before = job_of(tool_text(call("exec", command="echo 'uid=1000(user)'")))
    jid = job_of(tool_text(call("exec", command="echo 'uid=0(root)'")))
    record(call, kind="exec_marker", ref=jid, marker="uid=0(root)", shows="effect", before=before,
           observed="the id read changed from a user to root")
    assert "REFUSED" not in tool_text(record(call, "critical"))          # the proof it holds still clears the floor
    f = finding(ctx)
    assert (f["proof_state"], f["proof"]["grade"], f["proof"]["observed"]) == (
        "checked", "effect", "the id read changed from a user to root")
    assert len(ctx.store.state["findings"]) == 1


def _grade(ctx):
    return finding(ctx)["proof"].get("grade")


def test_a_checked_proof_is_graded_by_what_its_worker_says_it_shows_reached_unless_said(tmp_path, monkeypatch):
    """`reached` is the default, since a marker in an answer shows no more than that the endpoint answered. A claimed
    proof has no grade."""
    ctx, call, _pod = over(tmp_path, monkeypatch, floor="off")
    jid = job_of(tool_text(call("exec", command="echo 'HTTP=200 code=10 unknown object'")))
    assert "proof: checked (reached)" in tool_text(record(call, kind="exec_marker", ref=jid, marker="code=10 unknown"))
    assert _grade(ctx) == "reached"
    out = tool_text(record(call, kind="exec_marker", ref=jid, marker="HTTP=200", shows="accepted",
                           observed="an anonymous save answered code 0"))
    assert "proof: checked (accepted)" in out
    f = finding(ctx)
    assert (f["proof"]["grade"], f["proof"]["observed"]) == ("accepted", "an anonymous save answered code 0")
    assert "proof: claimed" in tool_text(record(call, kind="exec_marker", ref=jid, marker="not in the output", shows="accepted"))
    assert finding(ctx)["proof_state"] == "claimed" and _grade(ctx) is None


def test_an_effect_is_graded_only_with_an_earlier_read_that_does_not_hold_the_marker(tmp_path, monkeypatch):
    """`effect` needs a `before` job, ended before the proof's command started, whose output lacks the marker;
    otherwise the proof stays checked, graded `accepted`, and the reply says what is missing."""
    ctx, call, _pod = over(tmp_path, monkeypatch, floor="off")
    before = job_of(tool_text(call("exec", command="echo 'description=\"old value\"'")))
    after = job_of(tool_text(call("exec", command="echo 'description=\"MARK-7f3a\"'")))
    late = job_of(tool_text(call("exec", command="echo 'description=\"old value\"'")))

    def shown(**kw):
        out = tool_text(record(call, kind="exec_marker", ref=after, marker="MARK-7f3a", shows="effect", **kw))
        return out.split("proof: ", 1)[1]

    assert shown(before=before) == "checked (effect)" and _grade(ctx) == "effect"
    assert finding(ctx)["proof"]["before"] == before
    for kw, why in (({}, "needs `before`"), ({"before": after}, "before"), ({"before": late}, "ended before"),
                    ({"before": "20260101-000000-abcdef"}, "no exec or job_start")):
        text = shown(**kw)
        assert text.startswith("checked (accepted") and why in text, (kw, text)
        assert _grade(ctx) == "accepted" and finding(ctx)["proof_state"] == "checked"


def test_what_a_flaw_lets_a_session_read_is_an_effect_only_against_a_control_that_does_not_show_it(tmp_path, monkeypatch):
    """The accepted finding counts as demonstrated only when graded `effect`; it counts as accepted either way."""
    ctx, call, _pod = over(tmp_path, monkeypatch, floor="off")
    refused = job_of(tool_text(call("exec", command="echo 'GET /invoices/7 as nobody: 403'")))
    served = job_of(tool_text(call("exec", command="echo 'GET /invoices/7 as its owner: total 1200.50'")))
    proof = job_of(tool_text(call("exec", command="echo 'GET /invoices/7 as another customer: total 1200.50'")))
    for control, grade, why in (({"before": refused}, "effect", ""), ({"before": served}, "accepted", "already in the output"),
                                ({}, "accepted", "needs `before`")):
        out = tool_text(record(call, kind="exec_marker", ref=proof, marker="total 1200.50", shows="effect", **control))
        assert f"proof: checked ({grade}" in out and why in out and _grade(ctx) == grade, (control, out)
        ctx.store.apply({"kind": "finding.review", "id": "F-001", "verdict": "accept"})
        assert F.tally(ctx.store.state) == {"high": {"accepted": 1, "demonstrated": int(grade == "effect")}}


def test_an_effect_read_back_into_an_evidence_file_is_ordered_by_the_job_that_wrote_the_file(tmp_path, monkeypatch):
    ctx, call, pod = over(tmp_path, monkeypatch, floor="off")
    (Path(pod.workspace) / "evidence").mkdir()
    before = job_of(tool_text(call("exec", command="echo 'stock=10'")))
    call("exec", command="echo 'stock=4999 capacity raised' > evidence/stock-after.txt")
    out = tool_text(record(call, kind="evidence_file", ref="evidence/stock-after.txt", marker="stock=4999",
                           shows="effect", before=before))
    assert "proof: checked (effect)" in out and _grade(ctx) == "effect"


def test_a_pod_that_does_not_answer_records_nothing_and_says_to_call_again(tmp_path, monkeypatch):
    ctx, call, _pod = over(tmp_path, monkeypatch)
    jid = job_of(tool_text(call("exec", command="echo 'uid=0(root)'")))

    def down(*_a, **_k):
        raise ExecError("docker exec failed: connection reset")
    ctx.exec.sh = ctx.exec._exec_stream = down                 # type: ignore[method-assign]
    assert "nothing was recorded" in refused_text(record(call, kind="exec_marker", ref=jid, marker="uid=0(root)"))
    assert nothing_recorded(ctx)


@pytest.mark.security
def test_a_checked_proof_is_held_to_its_digest_while_the_pod_holds_its_file(tmp_path, monkeypatch):
    """A job's output or evidence file written over after its check reads as changed, the marker still in it. A file
    the pod no longer holds is not compared."""
    ctx, call, pod = over(tmp_path, monkeypatch)
    ex = pod.adopt(make_exec(ctx.store, "local-pod"))
    (Path(pod.workspace) / "evidence").mkdir()
    jid = job_of(tool_text(call("exec", command="echo 'uid=0(root)' | tee evidence/id.txt")))
    cited = (({"kind": "exec_marker", "ref": jid}, [pod.jobs / f"{jid}.out", pod.jobs / f"{jid}.err"]),
             ({"kind": "evidence_file", "ref": "evidence/id.txt"}, [Path(pod.workspace) / "evidence/id.txt"]))
    for proof, files in cited:
        assert "proof: checked" in tool_text(record(call, marker="uid=0(root)", **proof))
        held = finding(ctx)["proof"]
        assert PC.changed(held, ex, ctx.store.dir) is None
        files[0].write_text("uid=0(root)\nand a line nobody checked\n")
        assert "changed after the proof was checked" in (PC.changed(held, ex, ctx.store.dir) or "")
        for path in files:
            path.unlink()
        assert PC.changed(held, ex, ctx.store.dir) is None


def test_a_job_output_proof_is_held_to_the_file_that_held_its_marker_read_inside_its_directory(tmp_path, monkeypatch):
    """The proof is held to the stream that had the marker (`.err` here), whatever happens to `.out`. A link out of
    jobs/ or evidence/ in its place reads as changed, a missing file is not compared and an unreadable one raises."""
    ctx, call, pod = over(tmp_path, monkeypatch)
    ex = pod.adopt(make_exec(ctx.store, "local-pod"))
    jid = job_of(tool_text(call("exec", command="echo 'uid=0(root)' >&2; echo progress")))
    assert "proof: checked" in tool_text(record(call, kind="exec_marker", ref=jid, marker="uid=0(root)"))
    held = finding(ctx)["proof"]
    out, err = pod.jobs / f"{jid}.out", pod.jobs / f"{jid}.err"
    shown = err.read_bytes()
    assert (held["stream"], held["digest"], PC.held_in(held)) == (
        "err", hashlib.sha256(shown).hexdigest(), f"{pod.jobs}/{jid}.err")
    out.write_text("progress, and then some\n")
    assert PC.changed(held, ex, ctx.store.dir) is None
    out.unlink()
    assert PC.changed(held, ex, ctx.store.dir) is None
    out.write_bytes(shown)
    err.write_text("uid=0(root)\nand a line nobody checked\n")
    assert f"the .err of job {jid} changed" in (PC.changed(held, ex, ctx.store.dir) or "")
    copy = Path(pod.workspace) / "copy.txt"
    copy.write_bytes(shown)
    err.unlink()
    err.symlink_to(copy)
    assert all(x in (PC.changed(held, ex, ctx.store.dir) or "") for x in (f"the .err of job {jid}", "no regular file", "jobs/"))
    err.unlink()
    assert PC.changed(held, ex, ctx.store.dir) is None
    err.write_bytes(shown)
    assert PC.changed(held, ex, ctx.store.dir) is None
    if os.geteuid() != 0:                                  # root reads it anyway
        err.chmod(0)
        with pytest.raises(ExecError, match=f"cannot read .*{jid}.err"):
            PC.changed(held, ex, ctx.store.dir)

    (Path(pod.workspace) / "evidence").mkdir(exist_ok=True)
    call("exec", command="echo 'uid=0(root)' > evidence/id.txt")
    assert "proof: checked" in tool_text(record(call, kind="evidence_file", ref="evidence/id.txt", marker="uid=0(root)"))
    held = finding(ctx)["proof"]
    evidence = Path(pod.workspace) / "evidence/id.txt"
    copy.write_bytes(evidence.read_bytes())
    evidence.unlink()
    evidence.symlink_to(copy)
    assert "stream" not in held and PC.held_in(held) is None
    assert all(x in (PC.changed(held, ex, ctx.store.dir) or "") for x in ("evidence/id.txt changed", "no regular file"))


def test_a_job_whose_streams_are_alike_is_held_to_the_one_its_marker_was_found_in(tmp_path, monkeypatch):
    ctx, call, pod = over(tmp_path, monkeypatch)
    ex = pod.adopt(make_exec(ctx.store, "local-pod"))
    jid = job_of(tool_text(call("exec", command="echo 'uid=0(root)'; echo 'uid=0(root)' >&2")))
    (pod.jobs / f"{jid}.out").unlink()
    assert "proof: checked" in tool_text(record(call, kind="exec_marker", ref=jid, marker="uid=0(root)"))
    held = finding(ctx)["proof"]
    assert (held["stream"], PC.changed(held, ex, ctx.store.dir)) == ("err", None)
    (pod.jobs / f"{jid}.err").write_text("uid=0(root), and then some\n")
    assert f"the .err of job {jid} changed" in (PC.changed(held, ex, ctx.store.dir) or "")


def test_a_record_without_a_proof_never_restores_a_checked_proof_a_claimed_landed_over_meanwhile(tmp_path, monkeypatch):
    """The coordinator's `claimed` lands between the handler's read and its record: the record, carrying the old
    proof, is refused whole and the proof stays claimed."""
    ctx, call, _pod = over(tmp_path, monkeypatch)
    jid = job_of(tool_text(call("exec", command="echo 'uid=0(root)'")))
    assert "proof: checked" in tool_text(record(call, kind="exec_marker", ref=jid, marker="uid=0(root)"))
    read, real = finding(ctx), ctx.store.apply_many

    def meanwhile(events, **kw):
        monkeypatch.setattr(ctx.store, "apply_many", real)
        real([{"kind": "finding.proof", "draft": DRAFT, "proof": proof_pointer(read["proof"]), "state": "claimed",
               "note": f"the .out of job {jid} changed after the proof was checked", "proof_sha": proof_binding(read)}])
        return real(events, **kw)
    monkeypatch.setattr(ctx.store, "apply_many", meanwhile)
    assert "changed since" in refused_text(record(call))
    assert finding(ctx)["proof_state"] == "claimed"
    assert "checked proof" in refused_text(record(call))
    assert "REFUSED" not in tool_text(record(call, severity="medium"))
    assert finding(ctx)["proof_state"] == "claimed" and ctx.store.verify()


def test_a_proof_check_overtaken_by_another_record_of_the_finding_never_marks_the_other_pointer_checked(tmp_path, monkeypatch):
    """A's check is done and its record waits while B records the same draft. Each `finding.proof` directly follows
    the `finding.add` citing its pointer, so the last pointer is the checked one."""
    ctx, call, pod = over(tmp_path, monkeypatch)
    ja, jb = (job_of(tool_text(call("exec", command=f"echo 'marker-from-{n}'"))) for n in "AB")
    checked, go, results, batches = threading.Event(), threading.Event(), [], []
    real = ctx.store.apply_many

    def paused(events, **kw):
        events = list(events)
        batches.append([e["kind"] for e in events])
        if events and (events[0].get("proof") or {}).get("marker") == "marker-from-A":
            checked.set()
            assert go.wait(20), "the other record never finished"
        return real(events, **kw)
    monkeypatch.setattr(ctx.store, "apply_many", paused)
    a = threading.Thread(target=lambda: results.append(
        tool_text(record(call, kind="exec_marker", ref=ja, marker="marker-from-A"))))
    a.start()
    assert checked.wait(20)
    assert "proof: checked" in tool_text(record(call, kind="exec_marker", ref=jb, marker="marker-from-B"))
    go.set()
    a.join(20)
    assert results and "proof: checked" in results[0]
    assert finding(ctx)["proof"]["ref"] == ja and finding(ctx)["proof_state"] == "checked"
    assert finding(ctx)["proof"]["digest"] == hashlib.sha256((pod.jobs / f"{ja}.out").read_bytes()).hexdigest()
    assert batches == [["finding.add", "finding.proof"]] * 2          # a finding and its check commit together or not at all
    log = [e for e in ctx.store.log.events() if e["kind"] in ("finding.add", "finding.proof")]
    assert [e["kind"] for e in log] == ["finding.add", "finding.proof"] * 2
    assert all(add["proof"] == proof["proof"] for add, proof in zip(log[::2], log[1::2], strict=True))
    assert ctx.store.verify()


def test_a_check_of_another_pointer_refuses_the_finding_recorded_with_it(tmp_path, monkeypatch):
    ctx, call, _pod = over(tmp_path, monkeypatch)
    jid = job_of(tool_text(call("exec", command="echo 'uid=0(root)'")))
    real = ctx.store.apply_many

    def strayed(events, **kw):
        add, check = events
        return real([add, {**check, "proof": {**check["proof"], "marker": "uid=0(daemon)"}}], **kw)
    monkeypatch.setattr(ctx.store, "apply_many", strayed)
    assert "no longer cites" in refused_text(record(call, kind="exec_marker", ref=jid, marker="uid=0(root)"))
    assert nothing_recorded(ctx) and ctx.store.verify()


# ---------------------------------------------------------------- what a client's report prints of a proof

def test_the_harness_issues_a_marker_that_holds_no_internal_name_and_the_report_prints_the_one_a_proof_cites(
        tmp_path, monkeypatch):
    """`proof_marker` gives a handler a fresh neutral string; a proof citing it is checked like any other. The
    client's report prints it and the internal ledger document marks it as issued."""
    ctx, call, _pod = over(tmp_path, monkeypatch)
    first, second = (tool_text(call("proof_marker")).split(" ", 1)[0] for _ in range(2))
    assert first != second and all(re.fullmatch(r"mk-[0-9a-f]{10}", m) for m in (first, second))
    assert IN.find(f"{first} {second}", ctx.slug) == []
    assert ctx.store.runs.marker_issued(first) and not ctx.store.runs.marker_issued("uid=0(root)")
    before = job_of(tool_text(call("exec", command="echo 'name: none'")))
    jid = job_of(tool_text(call("exec", command=f"echo 'name: {first}'")))
    assert JOB_ID_RE.pattern == IN.JOB_ID and [str(n) for n in IN.find(f"job {jid}")] == [f"job id {jid}"]
    out = tool_text(record(call, kind="exec_marker", ref=jid, marker=first, shows="effect", before=before,
                           observed="an anonymous save renamed a test object; a second anonymous read returned the name"))
    assert "proof: checked (effect)" in out and finding(ctx)["proof"]["marker"] == first
    ctx.store.apply({"kind": "finding.review", "id": "F-001", "verdict": "accept"})
    report = render(ctx.store, Selection())[1]
    assert report.refused == () and report.withheld == ()
    assert f"Expected: the output of the last command holds `{first}`." in report.text and second not in report.text
    assert f"| {first} (issued) |" in render(ctx.store, Selection(audience="internal"))[0].text
    assert "proof_marker" not in tools_of(mcp_over(worker_ctx(tmp_path / "other", "reviewer")))


def test_issuing_a_marker_indexes_the_session_that_took_it_records_no_event_and_checks_no_proof(tmp_path, monkeypatch):
    """It grants nothing: a proof that cites it where the output does not hold it is only claimed."""
    ctx, call, _pod = over(tmp_path, monkeypatch, floor="off")
    seq = ctx.store.state["last_seq"]
    first, second = (tool_text(call("proof_marker")).split(" ", 1)[0] for _ in range(2))
    assert ctx.store.log.events(seq) == []
    issued = [(r["worker_id"], r["summary"]) for r in ctx.store.runs.transcripts() if r["tool"] == MARKER_ISSUED]
    assert issued == [(ctx.worker_id, first), (ctx.worker_id, second)]
    jid = job_of(tool_text(call("exec", command="echo 'name: none'")))
    assert "proof: claimed — the marker" in tool_text(record(call, kind="exec_marker", ref=jid, marker=first))
    assert finding(ctx)["proof_state"] == "claimed"


def test_a_session_on_no_row_is_refused_a_marker_and_none_is_issued(tmp_path):
    ctx = worker_ctx(tmp_path, "handler")
    ctx.scope_item = None
    seq = ctx.store.state["last_seq"]
    assert "holds no target" in refused_text(caller(mcp_over(ctx))("proof_marker"))
    assert ctx.store.runs.transcripts() == [] and ctx.store.log.events(seq) == []


def test_a_title_a_marker_or_an_observed_sentence_that_holds_an_internal_name_is_refused_at_record(tmp_path, monkeypatch):
    """A client's report prints all three as recorded, so a ledger id, job id or `evidence/` path in one is refused
    before the pod is read."""
    ctx, call, _pod = over(tmp_path, monkeypatch, floor="off")
    jid = job_of(tool_text(call("exec", command="echo 'canary-F-001 was saved'")))
    args = {"severity": "low", "draft": DRAFT, "artifact": "evidence/rce.txt", "root_cause": "rce-upload"}
    proof = {"kind": "exec_marker", "ref": jid, "marker": "was saved"}
    pod_calls: list[str] = []
    sh = ctx.exec.sh

    def counted(script, **kw):
        pod_calls.append(script)
        return sh(script, **kw)
    ctx.exec.sh = counted                                      # type: ignore[method-assign]
    stream = ctx.exec._exec_stream

    def streamed(cmd):
        pod_calls.append(" ".join(cmd[:2]))
        return stream(cmd)
    ctx.exec._exec_stream = streamed                           # type: ignore[method-assign]
    for fields, why in (
            ({"title": "same flaw as F-001.2"}, "title: it holds finding id F-001.2"),
            ({"title": "the dump in evidence/rce.txt"}, "title: it holds evidence path evidence/rce.txt"),
            ({"title": "rce", "proof": {**proof, "marker": "canary-F-001"}}, "proof.marker: it holds finding id F-001"),
            ({"title": "rce", "proof": {**proof, "observed": f"job {jid} printed the canary it was sent"}},
             f"proof.observed: it holds job id {jid}")):
        said = refused_text(call("record_finding", **args, **fields))
        assert why in said and "nothing was recorded" in said and "proof_marker" in said, fields
    assert nothing_recorded(ctx)
    assert pod_calls == []                       # refused before the draft or the job's output was read
    assert "proof: checked (reached)" in tool_text(call("record_finding", **args, title="rce", proof=proof))
    assert pod_calls                             # the clean record reads both
    assert not ctx.store.runs.marker_issued("was saved")


def test_a_proof_that_names_its_own_state_or_digest_is_refused_and_the_recorded_state_is_the_checks(
        tmp_path, monkeypatch):
    ctx, call, _pod = over(tmp_path, monkeypatch, floor="off")
    jid = job_of(tool_text(call("exec", command="echo banner")))
    pointer = {"kind": "exec_marker", "ref": jid, "marker": "uid=0(root)"}
    said = refused_text(record(call, **pointer, state="checked", digest="0" * 64))
    assert "proof.state" in said and "proof.digest" in said and nothing_recorded(ctx)
    assert "proof: claimed" in tool_text(record(call, **pointer))
    assert finding(ctx)["proof_state"] == "claimed" and "digest" not in finding(ctx)["proof"]


# ---------------------------------------------------------------- an exchange of the web history

JSON = "Content-Type: application/json"
READ, FREE = b'{"order_id":1041,"email":"x"}', b'{"error":"sign in"}'


def history(tmp_path, monkeypatch, **kw):
    """`over` with a scope that holds shop.acme.test, exchange 17-5 that reads an order and 17-3, asked before, that
    does not."""
    ctx, call, _pod = over(tmp_path, monkeypatch, **kw)
    ctx.scope = scope_check("domain acme.test", rules=ctx.store)
    exchange(ctx.store.dir, "17-3", 10, (JSON, FREE), status="401 Unauthorized")
    return ctx, call, exchange(ctx.store.dir, "17-5", 20, (JSON, READ))


@pytest.mark.security
def test_r2_a_proof_by_exchange_is_held_to_a_copy_that_outlives_what_the_gateway_keeps(tmp_path, monkeypatch):
    ctx, call, file = history(tmp_path, monkeypatch)
    out = tool_text(record(call, kind="exchange", ref="17-5", marker='"order_id":1041', shows="effect", before="17-3"))
    assert "proof: checked (effect)" in out
    proof, kept = finding(ctx)["proof"], ctx.store.dir / "gateway" / "kept"
    assert proof["digest"] == hashlib.sha256(file.read_bytes()).hexdigest()
    assert (PC.held_in(proof), PC.control_in(proof)) == ('web_history(id="17-5")', 'web_history(id="17-3")')
    for f in file.parent.iterdir():
        f.unlink()
    assert '"order_id":1041' in tool_text(call("web_history", id="17-5")) and "sign in" in tool_text(call("web_history", id="17-3"))
    assert PC.changed(proof, ctx.exec, ctx.store.dir) is None
    assert {p.name: p.stat().st_mode & 0o777 for p in kept.iterdir()} == {"17-3": 0o600, "17-5": 0o600}
    (kept / "17-5").write_text("{}")
    assert "exchange 17-5 changed after the proof was checked" in (PC.changed(proof, ctx.exec, ctx.store.dir) or "")


@pytest.mark.security
@pytest.mark.parametrize(("ref", "marker", "why"), [
    ("17-5", "not in there", "the marker is not in the answer of exchange 17-5"),
    ("17-5", "/orders/1041", "the marker is not in the answer of exchange 17-5"),               # the request alone holds it
    ("17-6", '"order_id":1041', "exchange 17-6 is on a host outside your scope"),
    ("17-7", '"order_id":1041', "(of the 9 bytes of its body none is kept)"),
    ("17-8", '"order_id":1041', "(no answer is kept)"),
    ("17-9", '"order_id":1041', "no line of the history your scope holds has the id '17-9'"),
    ("../17-5", '"order_id":1041', "no line of the history")])
def test_r2_an_exchange_that_does_not_show_the_marker_to_this_session_leaves_a_claim(tmp_path, monkeypatch, ref, marker, why):
    ctx, call, _file = history(tmp_path, monkeypatch, floor="off")
    exchange(ctx.store.dir, "17-6", 20, (JSON, READ), ask="GET https://other.example.org/ HTTP/1.1")
    exchange(ctx.store.dir, "17-7", 20, ("Content-Type: image/png", b"order.png"))
    exchange(ctx.store.dir, "17-8", 20, None)
    said = tool_text(record(call, kind="exchange", ref=ref, marker=marker))
    assert "proof: claimed" in said and why in said
    assert finding(ctx)["proof_state"] == "claimed" and not (ctx.store.dir / "gateway/kept").exists()


@pytest.mark.parametrize(("before", "why"), [
    (None, "it needs `before`"), ("17-6", "had not ended before the proof's was sent"), ("17-2", "the marker is already in the answer of 17-2"),
    ("17-1", "was not read whole"), ("17-9", "no line of the history")])
def test_an_effect_by_exchange_needs_a_control_asked_before_whose_whole_answer_lacks_the_marker(tmp_path, monkeypatch, before, why):
    ctx, call, _file = history(tmp_path, monkeypatch)
    exchange(ctx.store.dir, "17-6", 19.5, (JSON, FREE))
    exchange(ctx.store.dir, "17-2", 5, (JSON, READ))
    exchange(ctx.store.dir, "17-1", 5, ("Content-Type: image/png", b"order.png"))
    out = tool_text(record(call, kind="exchange", ref="17-5", marker='"order_id":1041', shows="effect", **({"before": before} if before else {})))
    assert "proof: checked (accepted" in out and why in out
