"""Pod-side sessions (no Docker): tmux sessions and the line read from a pane, jobs and pod work taken over or reaped,
the tmux version check, the pod-side lock and the pod's display."""
import contextlib
from collections.abc import Iterator
from types import SimpleNamespace
from typing import Any

import pytest
from fixtures.fake_docker import no_client
from fixtures.pod import GuiPod as _GuiPod
from fixtures.pod import gui_over as _gui
from fixtures.pod import local_docker_service as _local_docker_service
from fixtures.pod import local_pod, needs, pane_snapshot, scripted_exec, stub_programs, x_server
from fixtures.wait import until

from magi.exec import gui as G
from magi.exec import service as S


# ---------------------------------------------------------------- ExecService sessions on a real tmux, a row's work taken over
@contextlib.contextmanager
def bash_pane(pod, cols: int) -> Iterator[None]:
    """A tmux session `magi-t` of `cols` x 10 running bash with the prompt `$ `; `pod`'s server is killed at the end."""
    pod.tmux("-f", "/dev/null", "new-session", "-d", "-s", "magi-t", "-x", str(cols), "-y", "10",
             "env PS1='$ ' bash --norc --noprofile")
    try:
        yield
    finally:
        pod.tmux("kill-server", check=False)


@pytest.fixture
def tmux_pod(monkeypatch, tmp_path) -> tuple:
    """(a `local_pod`, its exec service, its tmux)."""
    pod = local_pod(monkeypatch, tmp_path)
    return pod, pod.exec(), pod.tmux


@needs("tmux")
def test_the_real_tmux_tests_never_reach_the_callers_tmux_server(monkeypatch, tmp_path):
    """Run from inside a tmux pane ($TMUX set), the tests start and kill a tmux server of their own."""
    import os
    import shutil
    import subprocess

    outer = str(tmp_path / "outer.sock")
    real = str(shutil.which("tmux"))
    quiet = {k: v for k, v in os.environ.items() if k not in ("TMUX", "TMUX_TMPDIR")} | {"SHELL": "/bin/sh"}
    subprocess.run([real, "-S", outer, "-f", "/dev/null", "new-session", "-d", "-s", "keep", "sh"], check=True,
                   env=quiet)
    try:
        monkeypatch.setenv("TMUX", f"{outer},1,0")
        monkeypatch.setenv("TMUX_TMPDIR", str(tmp_path))
        monkeypatch.setenv("SHELL", "/usr/bin/zsh")
        pod = local_pod(monkeypatch, tmp_path)
        svc, tmux = pod.exec(), pod.tmux
        tmux("-f", "/dev/null", "new-session", "-d", "-s", "magi-t", "sh")
        assert until(lambda: svc.session_command("t") == "sh")          # the pane of this test's own server
        tmux("kill-server", check=False)
        listed = subprocess.run([real, "-S", outer, "list-sessions", "-F", "#S"], capture_output=True, text=True,
                                check=False)
        assert listed.stdout.split() == ["keep"]
    finally:
        subprocess.run([real, "-S", outer, "kill-server"], capture_output=True, check=False)


@needs("tmux")
def test_session_line_reads_the_cursor_line_with_wraps_joined(tmux_pod):
    pod, svc, tmux = tmux_pod
    with bash_pane(pod, 40):
        assert until(lambda: svc.session_line("t") == "$")             # bash has printed its prompt
        long = "echo " + "a" * 50 + " jump.evil.top ccc"
        tmux("send-keys", "-t", "magi-t", "-l", "echo one\n")             # a trailing newline is Enter
        assert until(lambda: "one" in svc.session_read("t").splitlines() and svc.session_line("t") == "$")
        tmux("send-keys", "-t", "magi-t", "-l", long + "\x1b[D" * 30)     # the caret moves
        assert svc.session_line("t") == "$ " + long                 # the whole wrapped line, caret mid-way
        tmux("send-keys", "-t", "magi-t", "C-c")
        assert svc.session_line("t") == "$"


@pytest.mark.skipif(not all(__import__("shutil").which(t) for t in ("tmux", "zsh")), reason="needs tmux and zsh")
def test_session_line_refuses_a_zsh_line_longer_than_the_pane_read_at_its_last_row(monkeypatch, tmp_path):
    """zsh marks none of the rows it wraps, so a line read at its last row is refused (PartialLine), never read as its
    tail; read from its first row it runs on to the rows below. zsh's blank end-of-line row begins no line."""
    import shutil

    from magi.exec.service import ExecError
    zsh = shutil.which("zsh")                                   # local_pod's PATH makes `zsh` a plain sh
    ghost = "-suggested-" + "g" * 40
    zdot = tmp_path / "zdot"
    zdot.mkdir()
    (zdot / ".zshrc").write_text(f"PS1='$ '\nbindkey -e\nsuggest() {{\n  [[ $BUFFER == 'echo s' ]] && "
                                 f"POSTDISPLAY='{ghost}' || POSTDISPLAY=\n}}\nzle -N zle-line-pre-redraw suggest\n")
    pod = local_pod(monkeypatch, tmp_path)
    svc, tmux = pod.exec(), pod.tmux

    def read() -> str:
        try:
            return svc.session_line("t")
        except ExecError as e:
            return f"{type(e).__name__}: {e}"

    tmux("-f", "/dev/null", "new-session", "-d", "-s", "magi-t", "-x", "40", "-y", "10",
         f"env ZDOTDIR={zdot} {zsh} --no-globalrcs -i")
    try:
        assert until(lambda: read() == "$"), read()
        long = "echo 10.0.0.9 " + "a" * 40                     # 56 columns with its prompt: two rows of 40
        svc.session_send("t", long, enter=False)
        assert until(lambda: read().startswith("PartialLine: ")), read()          # never its tail, `aaaaaaaaaaaaaaaa`
        svc.session_send("t", "\x01", enter=False)                                 # the caret to its first row
        assert until(lambda: read() == "$ " + long), read()
        svc.session_send("t", "\x03", enter=False)
        assert until(lambda: read() == "$"), read()
        svc.session_send("t", "echo s", enter=False)
        assert until(lambda: read() == "$ echo s" + ghost), read()
        svc.session_send("t", "\x03", enter=False)
        assert until(lambda: read() == "$"), read()
        svc.session_send("t", "clear")
        assert until(lambda: read() == "$"), read()
        svc.session_send("t", "printf '=%.0s' {1..40}; echo")
        assert until(lambda: read().startswith("PartialLine: ")), read()
    finally:
        tmux("kill-server", check=False)


@pytest.mark.skipif(not __import__("shutil").which("tmux"), reason="needs tmux")
def test_session_send_types_text_tmux_would_read_as_its_own_arguments_byte_for_byte(monkeypatch, tmp_path):
    """Text tmux would take for a flag (a leading `-`) or a command separator (a trailing `;` or `\\;`) reaches the
    pane as typed keys."""
    pod = local_pod(monkeypatch, tmp_path)
    svc, tmux = pod.exec(), pod.tmux
    tmux("-f", "/dev/null", "new-session", "-d", "-s", "magi-t", "-x", "80", "-y", "10",
         "env PS1='$ ' bash --norc --noprofile")
    try:
        assert until(lambda: svc.session_line("t") == "$")
        sends = ["echo ", "--", "-l", "-R", "-t:", "-N3", "a;", "b\\;", "c"]
        for text in sends:
            svc.session_send("t", text, enter=False)
        assert until(lambda: svc.session_line("t") == "$ " + "".join(sends)), svc.session_line("t")
    finally:
        tmux("kill-server", check=False)


@pytest.mark.skipif(not all(__import__("shutil").which(t) for t in ("tmux", "flock")), reason="needs tmux and flock")
def test_a_session_call_reaches_the_session_it_names_and_never_one_that_name_prefixes(monkeypatch, tmp_path):
    """A session name never matches a longer one: worker B's calls on `a` reach nothing of worker A's `ab`, nor do the
    read, take-over and reap of B's pod work once B's `a` is gone."""
    from magi.exec.service import ExecError
    pod = local_pod(monkeypatch, tmp_path)
    svc, a, b = pod.exec(), "handler-a", "handler-b"

    def screen() -> str:
        return svc.session_read("ab")
    try:
        svc.session_open("ab", cwd=pod.workspace, worker_id=a)
        with pytest.raises(ExecError, match="can't find session"):
            svc.session_send("a", "echo stray", worker_id=b)
        with pytest.raises(ExecError, match="session_read failed"):
            svc.session_read("a")
        with pytest.raises(ExecError, match="session_line failed"):
            svc.session_line("a")
        svc.session_close("a", worker_id=b)
        assert pod.has_session("ab") and not pod.has_session("a")
        svc.session_send("ab", "echo own-line", worker_id=a)
        assert until(lambda: screen().count("own-line") == 2), screen()
        assert "stray" not in screen()
        svc.session_send("ab", "echo typed-ab", enter=False, worker_id=a)
        assert until(lambda: svc.session_line("ab").endswith("echo typed-ab")), svc.session_line("ab")
        svc.session_send("ab", "\x03", enter=False, worker_id=a)

        svc.session_open("a", cwd=pod.workspace, worker_id=b)               # beside `ab`: a session of its own
        assert pod.has_session("a") and pod.owner(pod.transcripts / "a.owner") == b
        svc.session_send("a", "echo bs-line", worker_id=b)
        assert until(lambda: svc.session_read("a").count("bs-line") == 2), svc.session_read("a")
        assert "bs-line" not in screen()

        pod.tmux("kill-session", "-t", "=magi-a")                            # B's `a` gone, its marker left
        assert svc.work_of(b) == [] and svc.reap_owner(b) == []
        assert svc.take_over([b], "handler-c") == []
        assert pod.has_session("ab") and pod.owner(pod.transcripts / "ab.owner") == a
        assert svc.reap_owner("handler-c") == [] and pod.has_session("ab")

        svc.session_close("ab", worker_id=a)
        assert not pod.has_session("ab")
    finally:
        pod.close()


@needs("tmux", "nc")
def test_session_command_names_the_panes_foreground_client_and_remote_pane_follows_it(tmux_pod, tmp_path):
    """A line that runs a file the pod lacks passes while a client is in front of a real tmux pane, since the file is the other
    machine's, and is refused with the shell back in front."""
    from fixtures.worker import refusal, scope_ctx

    from magi.exec.extract.walk import walk
    from magi.exec.service import ExecError
    from magi.mcp.linecheck import TYPED, check_in_terminal, session_shell
    pod, svc, tmux = tmux_pod
    ctx, line = scope_ctx(tmp_path / "ctx"), walk(f"python3 {tmp_path / 'no' / 'x.py'}")

    def remote_pane(name: str) -> bool:
        said = refusal(check_in_terminal, ctx, TYPED, line, session_shell(svc, name, "nc"))
        assert said is None or "readable file" in said, said
        return said is None

    def front(want):
        return until(lambda: svc.session_command("t") == want)
    with bash_pane(pod, 40):
        assert front("bash") and not remote_pane("t")
        tmux("send-keys", "-t", "magi-t", "-l", "nc -l 127.0.0.1 0\n")
        assert front("nc") and remote_pane("t")
        tmux("send-keys", "-t", "magi-t", "C-c")
        assert front("bash") and not remote_pane("t")
        with pytest.raises(ExecError, match="session_command failed"):
            svc.session_command("nope")
        assert not remote_pane("nope")                      # an unreadable pane: the pod's files are checked


@pytest.mark.security
@needs("tmux", "stty", "bash")
def test_g1_a_panes_own_shell_is_given_a_line_only_while_it_waits_at_its_prompt(tmux_pod):
    """G1: a line typed to a program in front, to another shell, to a loop of the shell's own that reads what is typed or to what took
    the shell's place is not the pod's."""
    from magi.exec.service import ExecError
    from magi.mcp.linecheck import session_shell
    _pod, svc, tmux = tmux_pod

    def own(want: bool) -> bool:
        return until(lambda: session_shell(svc, "t", "").own() is want)

    def typed(line: str) -> None:
        tmux("send-keys", "-t", "magi-t", "-l", f"{line}\n")
    try:
        tmux("-f", "/dev/null", "new-session", "-d", "-s", "magi-t", "-x", "80", "-y", "10", "bash", "--norc", "--noprofile")
        assert own(True)
        for line, ends in (("cat", "\x04"), ("while read c; do test \"$c\" != stop || break; done", "stop"), ("bash --norc --noprofile", "exit")):
            typed(line)
            assert own(False), line
            typed(ends)
            assert own(True), line
        typed("exec cat")
        assert own(False)
        with pytest.raises(ExecError, match="session_shell failed"):
            svc.session_shell("nope")
        assert not session_shell(svc, "nope", "").own()          # an unreadable pane proves nothing
    finally:
        tmux("kill-server", check=False)


@pytest.mark.skipif(not all(__import__("shutil").which(t) for t in ("tmux", "flock", "setsid", "pkill")),
                    reason="needs tmux, flock, setsid and pkill")
def test_take_over_gives_a_rows_successor_its_predecessors_shell_and_job_and_moves_nothing_else(monkeypatch, tmp_path):
    """A take-over moves the predecessors' unfinished jobs and session names, and nothing else, to the successor, who
    alone may then drive and reap them. It waits for the owners lock a reap holds; the operator's work never moves."""
    import fcntl
    import os
    import threading
    import time

    from magi.exec import service as S

    pod = local_pod(monkeypatch, tmp_path)
    records: list = []
    svc, ws = pod.exec(on_record=records.append), pod.workspace
    p1, p2, s, x = "handler-p1", "handler-p2", "handler-s", "handler-x"       # x: another row's handler
    try:
        svc.session_open("revshell", cwd=ws, worker_id=p1)
        svc.session_open("other", cwd=ws, worker_id=x)
        svc.session_open("ops", cwd=ws, worker_id="operator")
        (pod.transcripts / "gone.owner").write_text(p2 + "\n")             # a session name whose pane is gone
        job = svc.job_start("sleep 300", cwd=ws, worker_id=p2)
        finished = svc.job_start("true", cwd=ws, worker_id=p1)
        xjob = svc.job_start("sleep 300", cwd=ws, worker_id=x)
        assert until(lambda: (pod.jobs / f"{finished}.exit").exists())
        assert pod.has_session("revshell") and pod.job_running(job) and pod.job_running(xjob)

        lock = os.open(pod.jobs / S.OWNERS_LOCK, os.O_CREAT | os.O_WRONLY, 0o600)   # held as a reap holds it
        fcntl.flock(lock, fcntl.LOCK_EX)
        moved: list = []
        taking = threading.Thread(target=lambda: moved.extend(svc.take_over([p1, p2, "", s], s)))
        taking.start()
        time.sleep(0.5)
        assert taking.is_alive() and pod.owner(pod.transcripts / "revshell.owner") == p1   # it waits for the lock
        fcntl.flock(lock, fcntl.LOCK_UN)
        os.close(lock)
        taking.join(30)
        assert sorted(moved) == [(f"job {job}", p2), ("session revshell", p1)]
        assert [r.tool for r in records if r.worker_id == s] == ["take_over"]
        assert {n: pod.owner(pod.transcripts / f"{n}.owner") for n in ("revshell", "gone", "other", "ops")} == \
            {"revshell": s, "gone": s, "other": x, "ops": "operator"}
        assert [pod.owner(pod.jobs / f"{j}.owner") for j in (job, finished, xjob)] == [s, p1, x]

        assert svc.reap_owner(p1, p2) == []                                # the delayed reap of the predecessors
        assert pod.has_session("revshell") and pod.job_running(job)
        svc.session_send("revshell", "echo successor", worker_id=s)        # the successor's own now
        svc.session_open("gone", cwd=ws, worker_id=s)                      # and its row's session names
        for who in (p1, p2, x):
            with pytest.raises(S.ExecRefused, match=f"owned by '{s}'"):
                svc.session_send("revshell", "id", worker_id=who)
            with pytest.raises(S.ExecRefused, match=f"owned by '{s}'"):
                svc.job_kill(job, worker_id=who)
        with pytest.raises(S.ExecRefused, match=f"owned by '{x}'"):
            svc.session_send("other", "id", worker_id=s)
        with pytest.raises(S.ExecRefused, match=f"owned by '{x}'"):
            svc.job_kill(xjob, worker_id=s)
        with pytest.raises(S.ExecRefused, match="owned by 'operator'"):
            svc.session_send("ops", "id", worker_id=s)
        svc.session_send("revshell", "echo operator", worker_id="operator")
        for froms, to in (([p1], "operator"), (["operator"], s)):
            with pytest.raises(S.ExecRefused, match="never handed over"):
                svc.take_over(froms, to)
        assert svc.take_over([], s) == [] and svc.take_over([s], s) == []

        assert sorted(svc.reap_owner(s)) == [f"job {job}", "session gone", "session revshell"]
        assert not pod.has_session("revshell") and not pod.job_running(job)
        assert (pod.jobs / f"{job}.exit").read_text().strip() == "137"
        assert pod.has_session("other") and pod.has_session("ops") and pod.job_running(xjob)
    finally:
        pod.close()


@pytest.mark.skipif(not all(__import__("shutil").which(t) for t in ("tmux", "flock", "setsid", "pkill")),
                    reason="needs tmux, flock, setsid and pkill")
def test_take_over_and_reap_are_refused_on_a_pod_without_flock_and_move_or_kill_nothing(monkeypatch, tmp_path):
    """Only the owners lock keeps a reap from killing what a take-over has just moved, so a pod with no flock refuses
    both (ExecError) and moves and ends nothing."""
    import os
    import shutil

    from magi.exec import service as S

    pod = local_pod(monkeypatch, tmp_path)
    svc, ws, p = pod.exec(), pod.workspace, "handler-p"
    try:
        svc.session_open("revshell", cwd=ws, worker_id=p)
        job = svc.job_start("sleep 300", cwd=ws, worker_id=p)
        assert pod.has_session("revshell") and pod.job_running(job)
        bare = tmp_path / "noflock"                                     # what the owners scripts run, and no flock
        bare.mkdir()
        for tool in ("sh", "mkdir", "cat", "mv", "pkill", "sleep"):
            found = shutil.which(tool)
            assert found, tool
            (bare / tool).symlink_to(found)
        monkeypatch.setenv("PATH", f"{pod.tmux_bin.parent}{os.pathsep}{bare}")
        assert shutil.which("flock") is None
        for call in (lambda: svc.take_over([p], "handler-s"), lambda: svc.reap_owner(p), svc.reap_workers):
            with pytest.raises(S.ExecError, match="no flock"):
                call()
        assert [pod.owner(pod.transcripts / "revshell.owner"), pod.owner(pod.jobs / f"{job}.owner")] == [p, p]
        assert pod.has_session("revshell") and pod.job_running(job)
    finally:
        pod.close()


@needs("tmux", "flock", "setsid", "pkill")
def test_a_reap_waits_for_the_pods_owners_lock_and_a_reap_or_take_over_not_given_it_in_time_ends_and_moves_nothing(
        monkeypatch, tmp_path):
    """A reap waits for the pod's owners lock and ends nothing meanwhile. A reap or take-over not given the lock within
    `OWNERS_WAIT_S` is refused (ExecError) and changes nothing."""
    import fcntl
    import os
    import threading
    import time

    from magi.exec import service as S

    pod = local_pod(monkeypatch, tmp_path)
    svc, ws, p = pod.exec(), pod.workspace, "handler-p"

    @contextlib.contextmanager
    def owners_lock_held() -> Iterator[None]:
        lock = os.open(pod.jobs / S.OWNERS_LOCK, os.O_CREAT | os.O_WRONLY, 0o600)   # held as a take-over holds it
        fcntl.flock(lock, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(lock, fcntl.LOCK_UN)
            os.close(lock)

    try:
        for n, reap in enumerate((lambda: svc.reap_owner(p), svc.reap_workers)):
            name = f"revshell{n}"
            svc.session_open(name, cwd=ws, worker_id=p)
            job = svc.job_start("sleep 300", cwd=ws, worker_id=p)
            ended: list = []
            with owners_lock_held():
                reaping = threading.Thread(target=lambda r=reap, out=ended: out.extend(r()))
                reaping.start()
                time.sleep(0.5)
                assert reaping.is_alive()                                  # it waits for the lock
                assert pod.has_session(name) and pod.job_running(job)      # and has ended nothing yet
            reaping.join(30)
            assert sorted(ended) == [f"job {job}", f"session {name}"]
            assert not pod.has_session(name) and not pod.job_running(job)

        monkeypatch.setattr(S, "OWNERS_WAIT_S", 1)
        svc.session_open("revshell", cwd=ws, worker_id=p)
        job = svc.job_start("sleep 300", cwd=ws, worker_id=p)
        with owners_lock_held():
            for call in (lambda: svc.reap_owner(p), svc.reap_workers, lambda: svc.take_over([p], "handler-s")):
                with pytest.raises(S.ExecError, match="owners lock"):
                    call()
            assert [pod.owner(pod.transcripts / "revshell.owner"), pod.owner(pod.jobs / f"{job}.owner")] == [p, p]
            assert pod.has_session("revshell") and pod.job_running(job)
    finally:
        pod.close()


def _sid(pod, jid: str) -> str:
    """The session id of job `jid`: the pid its pid file held when it started."""
    return (pod.jobs / f"{jid}.pid").read_text().strip()


def _groups(pod, sid: str) -> set[str]:
    """The process groups of the live processes of session `sid`."""
    import subprocess
    ps = subprocess.run(["ps", "-o", "pgid=,stat=", "-s", sid], capture_output=True, text=True, check=False)
    return {g for g, st in (ln.split() for ln in ps.stdout.splitlines()) if not st.startswith("Z")}


def _end_sessions(sids: list[str]) -> None:
    import subprocess
    for sid in sids:
        subprocess.run(["pkill", "-KILL", "-s", sid], check=False)


@needs("tmux", "setsid", "pkill", "ps")
def test_a_kill_that_leaves_a_process_of_the_jobs_session_alive_writes_no_marker_and_the_job_reads_ended_once_it_dies(
        monkeypatch, tmp_path):
    """S5. A process in a group of its own outlives `job_kill`: the job reads running and keeps its rate share until
    that process dies, then reads ended with no exit code."""
    from magi.exec.ratebucket import PROBE_S, RateBucket
    from magi.mcp.tools_pipelines import job_running

    pod = local_pod(monkeypatch, tmp_path)
    svc, p, now, sids = pod.exec(), "handler-p", [0.0], []
    try:
        jid = svc.job_start("set -m; sleep 300 & wait", cwd=pod.workspace, worker_id=p)
        sids.append(sid := _sid(pod, jid))
        assert until(lambda: len(_groups(pod, sid)) == 2)                  # the job's shell and its sleep's own group
        bucket = RateBucket(4, clock=lambda: now[0])
        part = bucket.hold()
        assert part is not None
        bucket.bind(part, jid, lambda: job_running(svc, jid))
        assert svc.job_kill(jid, worker_id=p) is False
        assert not (pod.jobs / f"{jid}.exit").exists() and len(_groups(pod, sid)) == 1     # the shell is gone
        assert svc.job_status(jid) == ("running", None) and bucket.hold() is None
        _end_sessions(sids)                                                 # the last process dies after the kill
        assert until(lambda: svc.job_status(jid) == ("done", None))
        now[0] = PROBE_S
        assert bucket.hold() is not None
    finally:
        _end_sessions(sids)
        pod.close()


@needs("tmux", "flock", "setsid", "pkill", "ps")
def test_a_reap_ends_every_process_of_a_jobs_session_and_lists_a_job_it_cannot_confirm_ended(monkeypatch, tmp_path):
    """S5. A reap ends every process of a job's session, exit marker written or not. A job whose pid file holds no
    number is signalled by no pid, reads running and is listed as left (`REAP_LEFT`)."""
    from magi.exec.service import REAP_LEFT

    pod = local_pod(monkeypatch, tmp_path)
    svc, ws, p, sids = pod.exec(), pod.workspace, "handler-p", []
    try:
        grouped = svc.job_start("set -m; sleep 300 & wait", cwd=ws, worker_id=p)
        orphans = svc.job_start("sleep 300 & exit 0", cwd=ws, worker_id=p)
        forged = svc.job_start("sleep 300", cwd=ws, worker_id=p)
        sids += [_sid(pod, j) for j in (grouped, orphans, forged)]
        assert until(lambda: len(_groups(pod, sids[0])) == 2 and svc.job_status(orphans) == ("done", 0))
        (pod.jobs / f"{forged}.pid").write_text("not-a-pid\n")
        assert svc.job_kill(forged, worker_id=p) is False and svc.job_status(forged) == ("running", None)
        assert sorted(svc.reap_workers()) == sorted([f"job {grouped}", f"job {orphans}", f"{REAP_LEFT}job {forged}"])
        assert not _groups(pod, sids[0]) and not _groups(pod, sids[1])
        assert [svc.job_status(j) for j in (grouped, orphans, forged)] == [("done", 137), ("done", 0), ("running", None)]
        assert not (pod.jobs / f"{forged}.exit").exists()
    finally:
        _end_sessions(sids)
        pod.close()


@needs("tmux", "setsid", "pkill", "ps")
def test_a_ps_that_fails_on_the_sessions_read_leaves_a_live_job_running_and_unkilled(monkeypatch, tmp_path):
    """S5. When `ps` fails on a job's session the job reads running and a kill signals nothing: no end is read from a
    failed reading."""
    import shutil

    from magi.mcp.tools_pipelines import job_running

    pod = local_pod(monkeypatch, tmp_path)
    svc, p, sids = pod.exec(), "handler-p", []
    real = shutil.which("ps")
    try:
        jid = svc.job_start("sleep 300", cwd=pod.workspace, worker_id=p)
        sids.append(_sid(pod, jid))
        failing = tmp_path / "bin" / "ps"
        failing.write_text(f'#!/bin/sh\ncase " $* " in *" -s "*) exit 1 ;; esac\nexec {real} "$@"\n')
        failing.chmod(0o700)
        assert svc.job_status(jid) == ("running", None) and job_running(svc, jid)
        assert svc.job_kill(jid, worker_id=p) is False
        assert pod.job_running(jid)                                         # its group lives, no exit marker written
    finally:
        _end_sessions(sids)
        pod.close()


@needs("tmux", "setsid", "pkill", "ps")
def test_a_kill_of_a_workers_own_job_whose_pid_file_names_another_job_signals_nothing(monkeypatch, tmp_path):
    """I4. `job_kill` signals only a leader whose command line names the job's pid file, so another job's pid written
    there kills nothing; a pid that is no number leaves the kill unconfirmed."""
    pod = local_pod(monkeypatch, tmp_path)
    svc, ws, sids = pod.exec(), pod.workspace, []
    try:
        victim = svc.job_start("sleep 300", cwd=ws, worker_id="scout-p")
        own = svc.job_start("sleep 300", cwd=ws, worker_id="handler-w")
        sids += [_sid(pod, victim), _sid(pod, own)]
        (pod.jobs / f"{own}.pid").write_text(sids[0] + "\n")
        svc.job_kill(own, worker_id="handler-w")
        assert _groups(pod, sids[0]) and svc.job_status(victim) == ("running", None)
        (pod.jobs / f"{own}.pid").write_text("not-a-pid\n")
        assert svc.job_kill(own, worker_id="handler-w") is False
        assert _groups(pod, sids[0]) and svc.job_status(victim) == ("running", None)
    finally:
        _end_sessions(sids)
        pod.close()


@pytest.mark.parametrize(("listing", "read"), [
    ("$$ 1 S sh", "dead"),                                       # the reading shell's line first, its pid full width
    ("$$ 1 S sh\n4242 4242 Ss sh -c echo $$ > /workspace/jobs/J.pid", "alive"),
    ("4242 4242 Ss sh -c echo $$ > /workspace/jobs/J.pid", "alive"),          # no line of the reading shell: ps failed
    ("$$ 1 S sh\n4242 4242 Ss nginx", "dead"),                   # the pid reused by another session's leader
    ("$$ 1 S sh\n4243 4242 Z [sh] <defunct>", "dead"),
], ids=["shell-first", "leader", "no-answer", "reused", "zombie"])
def test_a_jobs_liveness_is_read_from_its_listing_wherever_the_reading_shells_line_falls(listing, read):
    """S5. A job is alive while its session has a live process and its pid was not reused. A listing without the reading
    shell's own line, at any place, is no answer and reads alive."""
    import subprocess

    from magi.exec.service import _LIVES, _ps_scan

    script = (f"pid=4242; _ps=$(printf '%s\\n' \"{listing}\"); {_ps_scan('J')}; "
              f"if {_LIVES}; then echo alive; else echo dead; fi")
    assert subprocess.run(["sh", "-c", script], capture_output=True, text=True, check=True).stdout.strip() == read


def test_session_line_errors_when_the_pane_is_unreadable_or_unsettled():
    from magi.exec.service import ExecError
    settled = pane_snapshot(["$ ls", "$ nc 10.0.0.1 80  ", "", ""], 1, 40)
    resized = settled.replace("\n1 40 4 0\n", "\n1 40 5 0\n", 1)                   # taken for another height
    unsplit = settled.replace("10.0.0.1", "10.0.0.9", 1)                           # rows the joined capture lacks
    for result in ((4, "", ""), (3, "", "can't find pane: magi-s"), (0, "garbage", ""),
                   (0, "1\0a\nb\n\0a\nc\n", ""), (0, resized, ""), (0, unsplit, "")):
        def answer(script: str, r: tuple[int, str, str] = result, **kw) -> tuple[int, str, str]:
            return r
        with pytest.raises(ExecError):
            scripted_exec(answer, container="c").session_line("s")
    assert scripted_exec(lambda script, **kw: (0, settled, ""), container="c").session_line("s") == "$ nc 10.0.0.1 80"


def _pane_line(rows: list[str], cursor: int, **kw: Any) -> str:
    """`ExecService.session_line` over a pane 20 columns wide holding `rows` (`kw`: `pane_snapshot`'s)."""
    snapshot = pane_snapshot(rows, cursor, 20, **kw)
    return scripted_exec(lambda script, **_: (0, snapshot, ""), container="c").session_line("s")


def test_session_line_joins_marked_rows_and_the_rows_a_full_row_runs_on_to():
    """The line at the cursor is its run of marked wraps, then each row after one that fills the pane. zsh marks no
    wrap; its blank full row above a prompt, in the history or not, begins no line."""
    head, tail = "$ echo 10.0.0.9 aaaa", "aaaa -v"               # a 27-column line: its head fills a row
    pane = ["$ ls", head, tail, "", "", ""]
    assert _pane_line(pane, 2, marked=[1]) == _pane_line(pane, 1, marked=[1]) == head + tail
    assert _pane_line(pane, 1) == head + tail
    assert _pane_line(["$ ls", "$ echo s" + "g" * 12, "g" * 9, "", ""], 1) == "$ echo s" + "g" * 21
    assert _pane_line([" " * 20, "$ ls -d /tmp/", "", ""], 0, history=1) == "$ ls -d /tmp/"
    assert _pane_line(["$ clear", " " * 20, "$ ls", "", ""], 0, history=2) == "$ ls"


def test_session_line_refuses_a_line_that_may_begin_on_an_unmarked_full_row():
    """A line that may begin or end outside what was read is refused (PartialLine): under a full non-blank unmarked row,
    with trailing blanks and two columns per non-ASCII character counted, or full to the pane's last row."""
    from magi.exec.service import PartialLine
    for rows, cursor, kw in ((["$ ls", "$ echo 10.0.0.9 aaaa", "aaaa -v", "", ""], 2, {}),
                             (["=" * 20, "$ ls", "", ""], 1, {}),
                             (["$ curl evil.top" + " " * 5, "-o x", "", ""], 1, {}),
                             (["$ " + "中" * 9, "-v", "", ""], 1, {}),
                             ([" " * 20] * 5 + ["$ ls", "", ""], 0, {"history": 5}),
                             (["$ ls", "", "", "$ echo " + "b" * 13], 3, {})):
        with pytest.raises(PartialLine):
            _pane_line(rows, cursor, **kw)


def test_session_send_hands_tmux_every_byte_as_a_hex_key_trailing_newlines_included():
    """Each byte is one `-H` key argument, so no text reaches tmux's argument parser and a trailing newline is kept."""
    from magi.exec.service import RESOLVERS_SH, ExecService
    svc = ExecService("c")
    calls: list[tuple[str, list[str]]] = []
    svc.sh = lambda script, args=(), **kw: (calls.append((script.removeprefix(RESOLVERS_SH), list(args))), (0, "tmux 3.2a\n", ""))[1]
    for text in ("ls\n", "--", "-l", "-t:", "a;", "b\\;", "é\x03"):
        svc.session_send("s", text, enter=False)
        script, args = calls[-1]
        assert script == 'tmux send-keys -t =magi-s: -H "$@"' and bytes.fromhex("".join(args)) == text.encode(), text
    svc.session_send("s", "id")
    assert calls[-1][0] == 'tmux send-keys -t =magi-s: -H "$@" && tmux send-keys -t =magi-s: Enter'


def _tmux_pod(version_out: str, *, code: int = 0) -> tuple[Any, list[str]]:
    """An ExecService whose pod prints `version_out` for `tmux -V` (exit `code`), and the scripts it was sent."""
    scripts: list[str] = []

    def answer(script: str, **kw: Any) -> tuple[int, str, str]:
        scripts.append(script)
        return (code, version_out, "") if script == "tmux -V" else (0, "", "")
    return scripted_exec(answer, container="c"), scripts


def test_sessions_need_tmux_3_and_refuse_an_older_or_unreadable_one_before_any_tmux_call():
    """On a tmux older than 3.0 or of unreadable version, session_open and session_send are refused, naming what
    `tmux -V` printed, before any other tmux command. `next-` and `master` builds are new enough."""
    from magi.exec.service import ExecRefused
    for out in ("tmux 3.0\n", "tmux 3.2a\n", "tmux next-3.4\n", "tmux master\n"):
        svc, scripts = _tmux_pod(out)
        svc.session_open("s")
        svc.session_send("s", "id")
        assert any("new-session" in s for s in scripts) and any("send-keys" in s for s in scripts), out
    for out, code in (("tmux 2.9\n", 0), ("tmux 2.9a\n", 0), ("tmux 1.8\n", 0), ("garbage\n", 0), ("", 0),
                      ("tmux next\n", 0), ("sh: 1: tmux: not found\n", 127)):
        for call in (lambda svc: svc.session_open("s"), lambda svc: svc.session_send("s", "id")):
            svc, scripts = _tmux_pod(out, code=code)
            with pytest.raises(ExecRefused, match="tmux 3.0") as ei:
                call(svc)
            assert repr(out.strip()) in str(ei.value), out
            assert scripts == ["tmux -V"], scripts


def test_tmux_version_is_read_once_per_pod_and_again_for_a_recreated_pod():
    """`tmux -V` is read once per container id; a refused version is never kept."""
    from magi.exec.service import ExecRefused
    svc, scripts = _tmux_pod("tmux 3.2a\n")
    svc._c = type("C", (), {"id": "c-one"})()
    svc.session_open("s")
    for text in ("id", "ls", "whoami"):
        svc.session_send("s", text)
    assert scripts.count("tmux -V") == 1
    svc._c = type("C", (), {"id": "c-two"})()                         # the pod recreated: a new container
    svc.session_send("s", "id")
    svc.session_send("s", "ls")
    assert scripts.count("tmux -V") == 2
    old, scripts = _tmux_pod("tmux 2.9\n")
    for _ in range(2):
        with pytest.raises(ExecRefused):
            old.session_send("s", "id")
    assert scripts == ["tmux -V", "tmux -V"]
    other, other_scripts = _tmux_pod("tmux 3.2a\n")                   # another pod's service reads its own
    other.session_send("s", "id")
    assert other_scripts.count("tmux -V") == 1


def test_a_job_that_cannot_start_names_its_exit_status():
    from magi.exec.service import ExecError, ExecService

    class Killed(ExecService):
        def shell_env_prelude(self) -> str:
            return ""

        def sh(self, script, **kw):
            if script.startswith("realpath -m "):        # the workspace resolves; only the start shell dies
                return 0, "/workspace\n", ""
            return 143, "", ""                       # the start shell killed by SIGTERM, nothing on stderr

    with pytest.raises(ExecError, match=r"exit 143 \(SIGTERM\)"):
        Killed("c", client=no_client()).job_start("pkill -f 'http.server 8000'")


# ---------------------------------------------------------------- the pod-side GUI lock
def _hold_pod_lock_and_die(tmp: str, held) -> None:
    import os
    with _local_docker_service(tmp).pod_lock("gui"):
        held.set()
        os._exit(0)                                   # the holder's process dies inside the lock


@pytest.mark.skipif(not __import__("shutil").which("flock"), reason="needs flock")
def test_pod_lock_is_one_pod_side_flock_for_every_process_and_dies_with_its_holder(tmp_path):
    """`pod_lock` is a flock in the pod per name: another service waits for it, and it is released when its holder's
    process dies."""
    import multiprocessing

    from magi.exec.service import ExecError
    a, b = _local_docker_service(str(tmp_path)), _local_docker_service(str(tmp_path))
    with a.pod_lock("gui"):
        with pytest.raises(ExecError, match="not acquired within 1s"), b.pod_lock("gui", wait=1):
            pass
        with b.pod_lock("other", wait=1):
            pass
    with b.pod_lock("gui", wait=1):                    # released when the block ends
        pass
    assert (tmp_path / ".magi-gui.lock").exists()

    mp = multiprocessing.get_context("spawn")
    held = mp.Event()
    p = mp.Process(target=_hold_pod_lock_and_die, args=(str(tmp_path), held))
    p.start()
    assert held.wait(30)
    p.join(30)
    with b.pod_lock("gui", wait=5):                    # the dead holder's lock is gone with it
        pass


def _gui_process(tmp: str, name: str) -> None:
    import json
    import pathlib
    pod = _GuiPod(delay=0.02, tmp=tmp)
    g = _gui(pod)
    for _ in range(3):
        g.screenshot(800, save=f"evidence/{name}.jpg")
        g.type("hello")
    (pathlib.Path(tmp) / f"{name}.json").write_text(json.dumps(pod.stamps))


@pytest.mark.skipif(not __import__("shutil").which("flock"), reason="needs flock")
def test_gui_calls_from_separate_processes_on_one_pod_are_serialised(tmp_path):
    """GUI calls from several processes queue on the pod's lock: a screenshot's execs never interleave with another's."""
    import json
    import multiprocessing
    mp = multiprocessing.get_context("spawn")
    ps = [mp.Process(target=_gui_process, args=(str(tmp_path), n)) for n in ("wa", "wb")]
    for p in ps:
        p.start()
    for p in ps:
        p.join(120)
    assert [p.exitcode for p in ps] == [0, 0]
    calls = sorted((t, n, s) for n in ("wa", "wb") for t, s in json.loads((tmp_path / f"{n}.json").read_text()))
    who, scripts = [n for _t, n, _s in calls], [s for _t, _n, s in calls]
    starts = [k for k, s in enumerate(scripts) if "getdisplaygeometry" in s]
    assert len(starts) == 6 and set(who) == {"wa", "wb"}
    assert all(who[k] == who[k + 1] == who[k + 2] for k in starts), who
    assert all("import -window root" in scripts[k + 1] and scripts[k + 2].startswith("put_file ") for k in starts)
    assert len(calls) == 2 * 3 * 4


# ---------------------------------------------------------------- the pod's own display, and the bound of its scripts
def _shared_sockets(tmp, *displays: int):
    """`tmp` as a pod's /tmp, `displays` in the X socket directory it shares with the host and other pods."""
    (tmp / ".X11-unix").mkdir(parents=True)
    for n in displays:
        (tmp / ".X11-unix" / f"X{n}").touch()
    return tmp


def test_the_display_is_one_whose_x_server_runs_in_the_pod(monkeypatch, tmp_path):
    """A shared socket, a dead server's lock and a lock whose pid is another program's are no display of the pod's."""
    import os
    import subprocess
    pod = _local_docker_service(str(_shared_sockets(tmp_path, 0, 1, 5)))
    dead = subprocess.Popen(["true"])
    dead.wait()
    (tmp_path / ".X7-lock").write_text(f"{dead.pid:10d}\n")
    (tmp_path / ".X8-lock").write_text(f"{os.getpid():10d}\n")
    with x_server(monkeypatch, tmp_path, "Xtigervnc"):
        assert pod.sh("Xtigervnc :2 >/dev/null 2>&1 &")[0] == 0
        assert until(lambda: (lock := tmp_path / ".X2-lock").exists() and lock.read_text().endswith("\n"))
        assert G.GuiService(pod, "w1").display() == ":2"


def test_a_pod_with_no_x_server_starts_its_own_or_has_no_display(monkeypatch, tmp_path):
    """Foreign sockets never stand in for a server of the pod's: Xvfb is started, and it not staying up is an error."""
    up = _shared_sockets(tmp_path / "up", 0, 1)
    with x_server(monkeypatch, up, "Xvfb"):
        assert G.GuiService(_local_docker_service(str(up)), "w1").display() == ":99"
    down = _shared_sockets(tmp_path / "down", 0, 1)
    stub_programs(monkeypatch, down, {"Xvfb": "exit 1"})
    g = G.GuiService(_local_docker_service(str(down)), "w1")
    with pytest.raises(G.GuiError, match="X server"):
        g.display()
    assert g._display is None


@needs("flock")
def test_a_display_script_that_hangs_is_stopped_in_the_pod_and_frees_the_display(monkeypatch, tmp_path):
    """A capture past its bound is an error, ends its processes and frees the lock; typing gets the time its length
    takes on top of the bound."""
    import os
    monkeypatch.setattr(G, "ANSWER_S", 2)
    pids = tmp_path / "pids"
    stub_programs(monkeypatch, tmp_path, {
        "import": f"sleep 600 & echo $$ $! > '{pids}'; wait",
        "xdotool": 'case $1 in getdisplaygeometry) echo 1600 1000 ;; type) sleep 3 ;; esac'})
    g = _gui(_local_docker_service(str(tmp_path)))
    with pytest.raises(G.GuiError, match=r"display :2 .*within 2s.*stopped in the pod"):
        g.screenshot()
    stub, child = pids.read_text().split()
    assert until(lambda: not any(os.path.exists(f"/proc/{pid}") for pid in (stub, child)), timeout=5)
    with _local_docker_service(str(tmp_path)).pod_lock("gui", wait=2):
        pass
    assert g.type("x" * 40) == "typed 40 chars"


def test_a_job_the_pod_holds_no_file_of_reads_the_same_in_every_accessor_and_is_listed_by_none(monkeypatch, tmp_path):
    """A job with no pid file is the same `ExecError: no job <id>` to every accessor, a kill recording nothing; it is
    not listed and has no owner."""
    pod = local_pod(monkeypatch, tmp_path)
    svc, records = pod.exec(), []
    svc.on_record = records.append
    jid = "20260101-010101-abcdef"
    try:
        for read in (lambda: svc.job_status(jid), lambda: svc.job_wait(jid, 0.0), lambda: svc.job_clock(jid),
                     lambda: svc.job_tail(jid), lambda: svc.job_kill(jid, worker_id="w1")):
            with pytest.raises(S.ExecError, match=f"^no job {jid}$"):
                read()
        assert svc.job_list() == [] and svc.job_owner(jid) == "" and records == []
        started = svc.job_start("sleep 30", worker_id="w1")
        assert [j["job_id"] for j in svc.job_list()] == [started]
        for read in (lambda: svc.job_status(started), lambda: svc.job_clock(started), lambda: svc.job_tail(started)):
            read()                                                  # a job that exists is read by all of them
    finally:
        pod.close()


def test_a_worker_acts_on_a_job_only_when_it_owns_it_or_nobody_does_and_every_worker_may_read_it(monkeypatch, tmp_path):
    """Another worker's kill is refused before it reaches the job; the job's owner, the operator, or anyone for an
    unowned job may kill it. Every read is open to every worker."""
    from magi.mcp.autoingest import _owner
    pod = local_pod(monkeypatch, tmp_path)
    svc = pod.exec()
    try:
        mine, unowned, theirs = (svc.job_start("sleep 30", worker_id=w) for w in ("w1", "w1", "w2"))
        (pod.jobs / f"{unowned}.owner").unlink()
        assert [svc.job_owner(j) for j in (mine, unowned, theirs)] == ["w1", "", "w2"]
        assert [_owner(SimpleNamespace(exec=svc), j) for j in (mine, unowned, theirs)] == ["w1", "", "w2"]
        with pytest.raises(S.ExecRefused, match="job .* is owned by 'w1', not 'w2'"):
            svc.job_kill(mine, worker_id="w2")
        assert pod.job_running(mine)                                # refused before anything reached the job
        assert svc.job_tail(mine) == "" and svc.job_status(mine) == ("running", None)
        assert svc.job_wait(mine, 0.0, worker_id="w2").status == "running" and svc.job_clock(mine) is not None
        assert {j["job_id"]: j["status"] for j in svc.job_list()} == dict.fromkeys((mine, unowned, theirs), "running")
        assert svc.job_kill(unowned, worker_id="w2") and not pod.job_running(unowned)     # nobody's: any worker's
        assert svc.job_kill(mine, worker_id="operator") and not pod.job_running(mine)     # the operator's
        assert svc.job_kill(theirs, worker_id="w2") and svc.job_status(theirs) == ("done", 137)
        assert {j["job_id"]: (j["status"], j["exit_code"]) for j in svc.job_list()} == dict.fromkeys(
            (mine, unowned, theirs), ("done", 137))
    finally:
        pod.close()
