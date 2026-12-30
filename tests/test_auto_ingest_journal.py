"""Auto-ingest's journal (`mcp.autoingest`): what it holds on a secret-gated type, how a failed read or parse of a
job is journaled without failing the call, and which files a job's end reads."""
import asyncio
import logging
import os
import sqlite3
import threading
from collections.abc import Callable

import docker.errors
import pytest
import requests
from fixtures.autoingest import (
    DOMAIN,
    LDAP,
    ROW,
    Worker,
    last_line,
    ldapsearch,
    nmap_xml,
    receipt,
    received,
)
from fixtures.ingest_secret import HASH
from fixtures.wait import until

from magi.exec.service import ExecError
from magi.mcp.autoingest import READS
from magi.state import rows as RW


def _failing(w: Worker, monkeypatch, fails: Callable[[list[str]], bool],
             error: BaseException = ExecError("the pod went away")) -> list[list[str]]:
    """Have the pod raise `error` at each read whose arguments `fails` takes; the arguments of every read it
    failed."""
    sh, failed = w.ctx.exec.sh, []

    def pod_sh(script: str, *, args=(), stdin=None):
        args = list(args)
        if fails(args):
            failed.append(args)
            raise error
        return sh(script, args=args, stdin=stdin)
    monkeypatch.setattr(w.ctx.exec, "sh", pod_sh)
    return failed


def _marker(args: list[str]) -> bool:
    return any(a.endswith(".owner") for a in args)


def _answering(w: Worker, monkeypatch, takes: Callable[[list[str]], bool], result: tuple[int, str, str]) -> None:
    """Have the pod answer `result` to each read whose arguments `takes` takes."""
    sh = w.ctx.exec.sh

    def pod_sh(script: str, *, args=(), stdin=None):
        return result if takes(list(args)) else sh(script, args=args, stdin=stdin)
    monkeypatch.setattr(w.ctx.exec, "sh", pod_sh)


def _cut_survey_stderr(w: Worker, monkeypatch) -> str:
    _answering(w, monkeypatch, lambda args: str(w.ws / "recon") in args, (1, "", f"{HASH} {'e' * 190}"))
    return "echo listed"


def _cut_nxc_stderr(w: Worker, monkeypatch) -> str:
    from magi.ingest.nxc import NXC_QUERY
    w.tool("nxc", "echo ok\n")
    _answering(w, monkeypatch, lambda args: args == [NXC_QUERY], (1, "", f"{HASH} {'e' * 190}"))
    return f"nxc smb {ROW}"


def _cut_failure(w: Worker, monkeypatch) -> str:
    _failing(w, monkeypatch, lambda args: str(w.ws / "recon") in args, RuntimeError(f"{'x' * 267} {HASH}"))
    return "echo listed"


def _cut_journal(w: Worker, monkeypatch) -> str:
    lead = len(f"auto-ingest of job {'0' * 22} ({w.ctx.actor}): the pod could not be read: ")
    _failing(w, monkeypatch, lambda args: str(w.ws / "recon") in args, ExecError(f"{'x' * (1488 - lead)} {HASH}"))
    return "echo listed"


@pytest.mark.parametrize("cut", [_cut_survey_stderr, _cut_nxc_stderr, _cut_failure, _cut_journal],
                         ids=["survey-stderr", "nxc-stderr", "failure", "journal"])
@pytest.mark.parametrize(("type_", "kept"), [("client", False), ("lab", True)])
def test_the_journal_of_an_auto_ingest_holds_no_part_of_a_secret_a_cut_of_its_text_falls_in_on_a_secret_gated_type(
        tmp_path, monkeypatch, cut, type_, kept):
    """Cuts: the last 200 characters of a survey or nxc query error, a failure's first 300, the entry's first 1500."""
    w = Worker(tmp_path, monkeypatch, type_=type_, mode="supervised")
    w.call("exec", command=cut(w, monkeypatch))
    (entry,) = [t for t in w.journal() if t.startswith("auto-ingest of job ")]
    assert HASH not in entry
    assert (HASH[:9] in entry or HASH[-9:] in entry) is kept, entry


def test_a_survey_that_fails_at_a_jobs_end_fails_nothing_and_is_journaled(tmp_path, monkeypatch):
    w = Worker(tmp_path, monkeypatch)
    ldapsearch(w)
    _failing(w, monkeypatch, lambda args: str(w.ws / "recon") in args)
    out = w.call("exec", command=f"{LDAP}; echo listed")
    jid = out.split()[1]
    assert out.startswith(f"[job {jid} done exit=0 ") and "listed" in out and "ingested" not in out, out
    (entry,) = w.journal()
    assert entry.startswith(f"auto-ingest of job {jid} ") and "the pod could not be read: the pod went away" in entry
    assert not w.st.state.get("directory")


def test_an_auto_ingest_journal_entry_is_the_sessions_own_record(tmp_path, monkeypatch):
    """A tool thread records nothing as the coordinator."""
    w = Worker(tmp_path, monkeypatch)
    ldapsearch(w)
    _failing(w, monkeypatch, lambda args: str(w.ws / "recon") in args)
    w.call("exec", command=f"{LDAP}; echo listed")
    assert [e["actor"] for e in w.st.log.events(kinds=("journal",))] == [w.ctx.actor]
    assert w.ctx.actor.startswith("worker:")


@pytest.mark.parametrize("error", [
    ExecError("the pod went away"),
    requests.exceptions.ConnectionError("the pod went away"),       # the Docker API unreachable
    requests.exceptions.ReadTimeout("the pod went away"),           # the Docker API silent past its timeout
    docker.errors.DockerException("the pod went away"),
], ids=["exec-error", "connection", "timeout", "docker"])
def test_a_failed_read_of_a_jobs_owner_marker_is_made_again_at_its_next_wait_and_given_up_journaled_at_the_bound(
        tmp_path, monkeypatch, error):
    """A failed read leaves the job unseen, whether the pod or Docker failed; the bound is `READS` waits."""
    w = Worker(tmp_path, monkeypatch)
    ldapsearch(w)
    down = [True]
    failed = _failing(w, monkeypatch, lambda args: down[0] and _marker(args), error)
    out = w.call("exec", command=f"{LDAP}; echo listed")
    jid = out.split()[1]
    assert out.startswith(f"[job {jid} done exit=0 ") and "listed" in out and "ingested" not in out, out
    assert len(failed) == 1 and w.journal() == [] and not w.st.state.get("directory")
    down[0] = False
    assert received(last_line(w.call("job_wait", job_id=jid, max_seconds=30)), "ldif", DOMAIN, user=2)
    down[0], entries = True, len(w.journal())
    out = w.call("exec", command="echo again")
    jid = out.split()[1]
    for _ in range(READS - 1):
        assert "ingested" not in w.call("job_wait", job_id=jid, max_seconds=30)
    assert len(failed) == 1 + READS
    (entry,) = w.journal()[entries:]
    assert entry.startswith(f"auto-ingest of job {jid} ") and "the pod could not be read: the pod went away" in entry
    w.call("job_wait", job_id=jid, max_seconds=30)
    assert len(failed) == 1 + READS and len(w.journal()) == entries + 1


def test_a_job_whose_owner_marker_is_absent_is_not_read_and_journaled_once(tmp_path, monkeypatch):
    w = Worker(tmp_path, monkeypatch)
    ldapsearch(w)
    jid = w.call("job_start", command=f"for i in $(seq 300); do [ -e go ] && break; sleep 0.1; done; {LDAP}").strip()
    (w.pod.jobs / f"{jid}.owner").unlink()
    (w.ws / "go").touch()
    out = w.call("job_wait", job_id=jid, max_seconds=30)
    assert out.startswith(f"[job {jid} done exit=0]") and "ingested" not in out, out
    (entry,) = w.journal()
    assert entry.startswith(f"auto-ingest of job {jid} ") and "its owner marker is absent or unreadable" in entry
    w.call("job_wait", job_id=jid, max_seconds=30)
    assert len(w.journal()) == 1 and not w.st.state.get("directory")


@pytest.mark.parametrize("marker", ["failing", "absent"])
def test_overlapping_waits_of_an_ended_job_read_its_owner_marker_one_at_a_time_and_journal_it_once(tmp_path,
                                                                                                  monkeypatch, marker):
    """A wait that overlaps one reading the marker reads nothing and says nothing."""
    w = Worker(tmp_path, monkeypatch)
    jid = w.ctx.exec.job_start("true", cwd=w.pod.workspace, worker_id=w.ctx.worker_id)
    if marker == "absent":
        (w.pod.jobs / f"{jid}.owner").unlink()
    sh, inside, go, reads = w.ctx.exec.sh, threading.Event(), threading.Event(), []

    def pod_sh(script: str, *, args=(), stdin=None):
        args = list(args)
        if _marker(args):
            reads.append(args)
            inside.set()
            assert go.wait(30)
            if marker == "failing":
                raise ExecError("the pod went away")
        return sh(script, args=args, stdin=stdin)
    monkeypatch.setattr(w.ctx.exec, "sh", pod_sh)
    rounds = READS if marker == "failing" else 1
    for n in range(1, rounds + 1):
        inside.clear()
        go.clear()
        held = threading.Thread(target=w.ctx.exec.job_wait, args=(jid, 30))
        held.start()
        assert inside.wait(30)                                     # one wait is reading the marker
        for _ in range(3):
            assert "ingested" not in w.ctx.exec.job_wait(jid, 30).note
        assert len(reads) == n
        go.set()
        held.join(30)
        assert not held.is_alive()
    said = {"failing": "the pod could not be read: the pod went away", "absent": "its owner marker is absent"}[marker]
    (entry,) = w.journal()
    assert entry.startswith(f"auto-ingest of job {jid} ") and said in entry
    w.ctx.exec.job_wait(jid, 30)
    assert len(reads) == rounds and len(w.journal()) == 1


def test_a_cancelled_read_of_a_jobs_owner_marker_is_not_caught_and_leaves_the_job_to_its_next_wait(tmp_path,
                                                                                                   monkeypatch):
    w = Worker(tmp_path, monkeypatch)
    ldapsearch(w)
    jid = w.ctx.exec.job_start(LDAP, cwd=w.pod.workspace, worker_id=w.ctx.worker_id)
    down = [True]
    failed = _failing(w, monkeypatch, lambda args: down[0] and _marker(args), asyncio.CancelledError())
    with pytest.raises(asyncio.CancelledError):
        w.ctx.exec.job_wait(jid, 30)
    down[0] = False
    assert len(failed) == 1 and w.journal() == []
    assert received(last_line(w.ctx.exec.job_wait(jid, 30).note), "ldif", DOMAIN, user=2)


def test_a_journal_entry_the_ledger_cannot_write_is_logged_and_the_call_keeps_its_line_and_records(tmp_path, monkeypatch,
                                                                                                 caplog):
    w = Worker(tmp_path, monkeypatch)
    ldapsearch(w)
    apply = w.st.apply

    def locked(event, **kw):
        if (event["kind"] if isinstance(event, dict) else event.kind) == "journal":
            raise sqlite3.OperationalError("database is locked")
        return apply(event, **kw)
    monkeypatch.setattr(w.st, "apply", locked)
    with caplog.at_level(logging.ERROR, logger="magi.mcp.recording"):
        out = w.call("exec", command=LDAP)
    assert received(last_line(out), "ldif", DOMAIN, user=2), out
    assert w.st.state["directory"][0]["domain"] == DOMAIN and w.journal() == []
    assert [r.exc_info and r.exc_info[0] for r in caplog.records if r.name == "magi.mcp.recording"] == [
        sqlite3.OperationalError]


def test_a_file_older_than_the_job_is_not_read_again(tmp_path, monkeypatch):
    w = Worker(tmp_path, monkeypatch)
    (w.ws / "recon" / "old.xml").write_text(nmap_xml(ROW))
    assert "ingested" not in w.call("exec", command="echo later")
    assert RW.hosts(w.st.map) == []


def awaited(path: object, test: str = "-e") -> str:
    """Shell that waits up to 30 s for `[ <test> path ]` (`-e`: it exists) and else ends its job with exit 9."""
    return f"for i in $(seq 300); do [ {test} {path} ] && break; sleep 0.1; done; [ {test} {path} ] || exit 9"


def test_a_file_another_running_job_holds_open_is_not_read_at_a_jobs_end_and_is_read_whole_at_its_writers(tmp_path,
                                                                                                          monkeypatch):
    """Job A starts after B and has written the start of its XML inside B's window when B ends."""
    w = Worker(tmp_path, monkeypatch)
    xml = nmap_xml(ROW)
    cut = xml.index("<host>")
    head, rest = w.fixture("head.xml", xml[:cut]), w.fixture("rest.xml", xml[cut:])
    x = w.ws / "recon" / "x.xml"
    b = w.call("job_start", command=awaited("written")).strip()
    a = w.call("job_start", command=f"exec 3> recon/x.xml; cat {head} >&3; touch written; {awaited('go')}; "
                                     f"cat {rest} >&3").strip()
    b_exit = w.pod.jobs / f"{b}.exit"
    assert until(lambda: b_exit.exists() and b_exit.stat().st_size > 0, 30)
    started = w.st.runs.started_of(f"{w.pod.jobs}/{b}")
    assert x.stat().st_size > 0 and started is not None
    assert started < x.stat().st_mtime_ns <= b_exit.stat().st_mtime_ns
    out = w.call("job_wait", job_id=b, max_seconds=30)
    assert out.startswith(f"[job {b} done exit=0]") and "ingested" not in out, out
    assert not any("x.xml" in t for t in w.journal())
    assert not (w.pod.jobs / f"{a}.exit").exists()          # A held x.xml open through B's wait
    (w.ws / "go").touch()
    out = w.call("job_wait", job_id=a, max_seconds=30)
    assert out.startswith(f"[job {a} done exit=0]") and receipt(last_line(out)) == ("nmap-xml", {"host": 1, "port": 2}), out


def test_a_file_another_job_wrote_after_a_jobs_end_is_not_read_by_it(tmp_path, monkeypatch):
    w = Worker(tmp_path, monkeypatch)
    full = w.fixture("full.xml", nmap_xml(ROW))
    x = w.ws / "recon" / "x.xml"
    b = w.call("job_start", command=awaited("up")).strip()
    b_exit = w.pod.jobs / f"{b}.exit"
    a = w.call("job_start", command=f"touch up; {awaited(b_exit, '-s')}; cp {full} recon/x.xml; touch copied; "
                                     f"{awaited('go')}").strip()
    assert until((w.ws / "copied").exists, 30)
    assert until(lambda: b_exit.stat().st_size > 0, 30)
    after = b_exit.stat().st_mtime_ns + 1_000_000
    os.utime(x, ns=(after, after))
    assert x.stat().st_mtime_ns > b_exit.stat().st_mtime_ns
    out = w.call("job_wait", job_id=b, max_seconds=30)
    assert out.startswith(f"[job {b} done exit=0]") and "ingested" not in out, out
    (w.ws / "go").touch()
    out = w.call("job_wait", job_id=a, max_seconds=30)
    assert out.startswith(f"[job {a} done exit=0]") and receipt(last_line(out)) == ("nmap-xml", {"host": 1, "port": 2}), out


def test_the_command_and_the_files_of_a_job_are_what_the_harness_recorded_at_its_start_never_its_script_file(
        tmp_path, monkeypatch):
    """A job that rewrites or back-dates its `jobs/<id>.sh` changes neither the command taken nor the files read. A
    job with no recorded start has no recon file read."""
    w = Worker(tmp_path, monkeypatch)
    script = f"$(ls -t {w.pod.jobs}/*.sh | head -1)"
    (w.ws / "recon" / "old.xml").write_text(nmap_xml(ROW))
    assert "ingested" not in w.call("exec", command=f"touch -d 2001-01-01 {script}; echo later")
    assert RW.hosts(w.st.map) == []
    ldapsearch(w)
    out = w.call("exec", command=f"printf 'echo nothing' > {script}; {LDAP}")
    assert (w.pod.jobs / f"{out.split()[1]}.sh").read_text() == "echo nothing"
    assert received(last_line(out), "ldif", DOMAIN, user=2), out
    assert w.st.state["directory"][0]["hosts"] == [ROW]
    jid = w.pod.exec().job_start(LDAP, cwd=w.pod.workspace, worker_id=w.ctx.worker_id)
    assert "ingested" not in w.call("job_wait", job_id=jid, max_seconds=30)
