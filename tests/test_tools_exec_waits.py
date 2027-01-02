"""Waits of the exec tools: bounded by the turn, on a job's lines, a pane's screen or a listener."""
import contextlib
import ipaddress
import os
import shlex
import shutil
import signal
import socket
import subprocess
import sys
from types import SimpleNamespace
from typing import cast

import pytest
from fixtures.clock import Clock
from fixtures.pod import needs, run_sh, scripted_exec
from fixtures.tools_exec import on_local_pod as _on_local_pod
from fixtures.wait import until
from fixtures.worker import caller, mcp_over, refused_text, text_caller, tool_text, worker_ctx

from magi.exec import service as S
from magi.exec.service import ExecService
from magi.mcp import tools_ledger, worker
from magi.mcp.worker import WAIT_MARGIN_S


def _clocked(monkeypatch) -> Clock:
    """The clock of the waits and of the turn they are cut to, which a wait moves by what it sleeps."""
    clock = Clock()
    for module in (S, worker, tools_ledger):
        monkeypatch.setattr(module, "time", clock)
    return clock


def _waiting_exec() -> ExecService:
    """A real ExecService whose job never finishes: its job_wait loop polls a stubbed status and a pod that
    cannot say when the job started (job_clock's stat comes back empty)."""
    svc = scripted_exec(poll=0.02, soft_limit=45)
    svc.job_start = lambda cmd, **kw: "20260101-000000-abcdef"                 # type: ignore[method-assign]
    svc.job_status = lambda jid: ("running", None)                            # type: ignore[method-assign]
    svc.job_clock = lambda jid: None                                         # type: ignore[method-assign]
    svc._capture = lambda jid: ("partial output\n", "", False)                # type: ignore[method-assign]
    return svc


def test_job_wait_and_exec_never_sleep_past_the_turn_deadline(tmp_path, monkeypatch):
    clock, ctx = _clocked(monkeypatch), worker_ctx(tmp_path, "handler")
    ctx.exec = _waiting_exec()
    call = text_caller(mcp_over(ctx))

    for tool, args in (("job_wait", {"job_id": "20260101-000000-abcdef", "max_seconds": 600}),
                       ("exec", {"command": "sleep 900"}),                         # the 45s soft wait
                       ("exec", {"command": "sleep 900", "timeout_seconds": 600})):
        t0, ctx.turn_deadline = clock.now, clock.now + WAIT_MARGIN_S + 1.5
        text = call(tool, **args)
        assert clock.now - t0 < 1.5 + 1, tool                               # returned before the turn ends
        assert text.startswith("[job 20260101-000000-abcdef running") and "partial output" in text
    ctx.turn_deadline = None                                                # no deadline: the wait is as asked
    t0 = clock.now
    text = call("job_wait", job_id="20260101-000000-abcdef", max_seconds=60)
    assert clock.now - t0 >= 60 and text.startswith("[job 20260101-000000-abcdef running")


def test_helper_wait_never_sleeps_past_the_turn_deadline(tmp_path, monkeypatch):
    clock, ctx = _clocked(monkeypatch), worker_ctx(tmp_path, "handler")

    async def sleep(seconds: float) -> None:
        clock.sleep(seconds)
    monkeypatch.setattr(tools_ledger, "asyncio", SimpleNamespace(sleep=sleep))
    ctx.no_helper = lambda role: None
    call = text_caller(mcp_over(ctx))
    hid = call("spawn_helper", role="scout", task="sweep")
    ctx.turn_deadline = clock.now + WAIT_MARGIN_S + 0.2
    assert "still running" in call("helper_wait", helper_id=hid, max_seconds=300)
    assert clock.now == pytest.approx(0.2)


@needs("tmux", "setsid")
def test_wait_for_a_job_returns_at_its_first_matching_line_or_its_end_and_never_past_the_turn(monkeypatch, tmp_path):
    """Both stdout and stderr are matched, past the output's head and past the bytes an earlier look searched. A
    pattern grep cannot read is refused."""
    pod, ctx, call = _on_local_pod(monkeypatch, tmp_path)
    svc = cast(ExecService, ctx.exec)
    try:
        jid = svc.job_start("echo starting; sleep 0.3; echo 'listening on 8080' >&2; sleep 30", cwd=pod.workspace)
        out = tool_text(call("wait_for", kind="job", target=jid, pattern="listening on [0-9]+", seconds=20))
        assert out.startswith(f"[job {jid} running") and "\n[matched: listening on 8080]\n" in out
        long = svc.job_start("head -c 70000 /dev/zero | tr '\\0' x; echo; sleep 0.3; echo 'port open'; sleep 30",
                             cwd=pod.workspace)
        assert "\n[matched: port open]\n" in tool_text(call("wait_for", kind="job", target=long, pattern="^port open$",
                                                            seconds=20))
        quick = svc.job_start("echo done", cwd=pod.workspace)
        assert tool_text(call("wait_for", kind="job", target=quick, seconds=20)).startswith(
            f"[job {quick} done exit=0]\ndone")
        with monkeypatch.context() as m:
            clock = _clocked(m)
            out = tool_text(call("wait_for", kind="job", target=jid, pattern="never printed", seconds=0.5))
            assert 0.5 <= clock.now < 1 and "[matched:" not in out
        assert "no extended regular expression" in refused_text(call("wait_for", kind="job", target=jid, pattern="("))
        with monkeypatch.context() as m:
            clock = _clocked(m)
            ctx.turn_deadline = clock.now + WAIT_MARGIN_S + 0.5
            assert "[wait cut to" in tool_text(call("wait_for", kind="job", target=jid, pattern="never", seconds=600))
            assert clock.now < 1
    finally:
        pod.close()


@needs("tmux", "setsid", "timeout")
def test_a_wait_on_a_jobs_lines_searches_each_stream_and_each_whole_line_once(monkeypatch, tmp_path):
    """Only finished lines are searched: empty output holds no blank line, and a line still being written is not
    matched by its start."""
    pod, ctx, call = _on_local_pod(monkeypatch, tmp_path)
    svc = cast(ExecService, ctx.exec)
    try:
        silent = svc.job_start("sleep 30", cwd=pod.workspace)
        assert "[matched:" not in tool_text(call("wait_for", kind="job", target=silent, pattern="^$", seconds=0.5))
        partial = svc.job_start("printf 'port open'; sleep 0.6; printf 'ing\\n'; sleep 30", cwd=pod.workspace)
        assert "[matched:" not in tool_text(call("wait_for", kind="job", target=partial, pattern="^port open$",
                                                 seconds=1.5))
        long = svc.job_start("printf PORT-; head -c 70000 /dev/zero | tr '\\0' x; sleep 0.5; echo -READY; sleep 30",
                             cwd=pod.workspace)
        out = tool_text(call("wait_for", kind="job", target=long, pattern="^PORT-x+-READY$", seconds=20))
        assert "\n[matched: PORT-xxx" in out
    finally:
        pod.close()


@needs("tmux", "setsid", "timeout")
def test_a_look_of_a_wait_on_a_pattern_ends_with_the_wait_and_none_starts_once_nothing_is_left(monkeypatch, tmp_path):
    """Each look of a wait on a pattern is held to what is left of the wait: a search still running when the wait runs
    out ends with it, and a wait with no time left reads the job's state alone and searches nothing."""
    pod, ctx, call = _on_local_pod(monkeypatch, tmp_path)
    svc = cast(ExecService, ctx.exec)
    ran, grep = tmp_path / "searched", shutil.which("grep")
    try:
        jid = svc.job_start("echo starting; sleep 30", cwd=pod.workspace)
        slow = tmp_path / "bin" / "grep"                             # the pod's grep, five seconds a search
        slow.write_text(f"#!/bin/sh\necho >> {ran}\nsleep 5\nexec {grep} \"$@\"\n")
        slow.chmod(0o700)
        out = tool_text(call("wait_for", kind="job", target=jid, pattern="starting", seconds=0.5))
        assert out.startswith(f"[job {jid} running") and "[matched:" not in out        # a search let run on would match
        assert ran.exists()
        ran.unlink()
        out = tool_text(call("wait_for", kind="job", target=jid, pattern="starting", seconds=0))
        assert out.startswith(f"[job {jid} running") and not ran.exists()
    finally:
        pod.close()


def test_a_wait_on_a_pattern_is_refused_on_a_pod_with_no_timeout_and_one_on_the_jobs_end_is_not(monkeypatch, tmp_path):
    """A pod whose shell finds no `timeout` cannot hold a search to the wait's time: a wait on a pattern is refused
    there, and a wait on the job's end still reads it."""
    tools = tmp_path / "bin"
    tools.mkdir()
    for tool in ("sh", "cat", "head", "tail", "wc", "grep"):
        (tools / tool).symlink_to(cast(str, shutil.which(tool)))
    jobs, jid = tmp_path / "jobs", "20260101-000000-abcdef"
    jobs.mkdir()
    (jobs / f"{jid}.pid").write_text("1\n")
    (jobs / f"{jid}.out").write_text("ready\n")
    monkeypatch.setattr(S, "JOBS_DIR", str(jobs))
    svc = scripted_exec(lambda script, *, args=(), stdin=None: run_sh(["sh", "-c", script, "sh", *args],
                                                                       env={"PATH": str(tools)}), poll=0.05)
    with pytest.raises(S.ExecRefused, match="no `timeout`"):
        svc.job_wait(jid, 5, until="ready")
    assert (svc.job_wait(jid, 0).status, svc.job_wait(jid, 0).stdout) == ("running", "ready\n")


@needs("tmux")
def test_wait_for_a_pane_returns_at_a_line_of_its_screen_that_matches_and_never_past_the_turn(monkeypatch, tmp_path):
    """wait_for on a pane returns once a line of the session's screen matches its pattern, with that line; a pattern
    no line matches waits out its seconds, cut to the turn. A pane's wait takes a pattern."""
    pod, ctx, call = _on_local_pod(monkeypatch, tmp_path)
    svc = cast(ExecService, ctx.exec)
    try:
        svc.session_open("s", cwd=pod.workspace, worker_id="w1")
        svc.session_send("s", "sleep 0.3; echo READY-$((40 + 2))", worker_id="w1")
        ctx.waiting_on = "job j1 running, started 9s ago"
        out = tool_text(call("wait_for", kind="pane", target="s", pattern="^READY-[0-9]+$", seconds=20))
        assert ctx.waiting_on is None                          # the job is no longer what the session waits for
        assert out.startswith("[pane s: matched after ") and out.endswith("]\nREADY-42")
        with monkeypatch.context() as m:
            clock = _clocked(m)
            ctx.turn_deadline = clock.now + WAIT_MARGIN_S + 0.5
            out = tool_text(call("wait_for", kind="pane", target="s", pattern="^NEVER$", seconds=600))
            assert out.startswith("[pane s: no line matched in ") and "[wait cut to" in out and clock.now < 1
        ctx.turn_deadline = None
        assert "takes the pattern" in refused_text(call("wait_for", kind="pane", target="s"))
    finally:
        pod.close()


@needs("tmux")
def test_a_wait_on_a_pane_reads_the_session_it_names_and_never_one_whose_name_begins_with_it(monkeypatch, tmp_path):
    """A wait on pane `a` reads session `a`'s pane alone: with no session `a` the pane cannot be read, though a
    session `ab` shows a line the pattern matches."""
    pod, ctx, call = _on_local_pod(monkeypatch, tmp_path)
    svc = cast(ExecService, ctx.exec)
    try:
        svc.session_open("ab", cwd=pod.workspace, worker_id="w1")
        svc.session_send("ab", "echo READY-$((40 + 2))", worker_id="w1")
        assert tool_text(call("wait_for", kind="pane", target="ab", pattern="^READY-42$", seconds=20)).endswith(
            "]\nREADY-42")
        out = tool_text(call("wait_for", kind="pane", target="a", pattern="^READY-42$", seconds=20))
        assert out.startswith("ERROR: session_wait failed") and "READY" not in out
    finally:
        pod.close()


@needs("tmux")
def test_wait_for_a_listener_returns_once_a_connection_is_open_and_says_when_nothing_listens(monkeypatch, tmp_path):
    """The target is a port number, and a listener wait takes no pattern."""
    pod, ctx, call = _on_local_pod(monkeypatch, tmp_path)
    try:
        with socket.create_server(("127.0.0.1", 0)) as server:
            port = server.getsockname()[1]
            out = tool_text(call("wait_for", kind="listener", target=str(port), seconds=0.3))
            assert out.startswith(f"[listener {port}: no connection in ") and "nothing listens" not in out
            assert port in ctx.exec.look().listening
            with socket.create_connection(("127.0.0.1", port)) as client:
                out = tool_text(call("wait_for", kind="listener", target=str(port), seconds=20))
                assert out.startswith(f"[listener {port}: connected after ")
                assert out.endswith(f"s]\n127.0.0.1:{client.getsockname()[1]} (established)")
        assert port not in ctx.exec.look().listening
        with monkeypatch.context() as m:
            clock = _clocked(m)
            ctx.turn_deadline = clock.now + WAIT_MARGIN_S + 0.3
            out = tool_text(call("wait_for", kind="listener", target=str(port), seconds=600))
            assert "nothing listens on the port" in out and "[wait cut to" in out and clock.now < 1
        ctx.turn_deadline = None
        assert "takes its port" in refused_text(call("wait_for", kind="listener", target="http"))
        assert "takes the pattern" in refused_text(call("wait_for", kind="listener", target=str(port), pattern="x"))
    finally:
        pod.close()


@needs("tmux")
def test_a_connection_out_of_a_port_is_no_connection_to_a_listener_on_it(monkeypatch, tmp_path):
    """A connection the pod opened from a port, its source port, is not one to that port: a wait on it with nothing
    listening there names no peer and says that nothing listens on the port."""
    pod, _, call = _on_local_pod(monkeypatch, tmp_path)
    try:
        with socket.create_server(("127.0.0.1", 0)) as server, socket.socket() as client:
            client.bind(("127.0.0.1", 0))
            source = client.getsockname()[1]
            client.connect(server.getsockname())
            out = tool_text(call("wait_for", kind="listener", target=str(source), seconds=0.3))
            assert out.startswith(f"[listener {source}: no connection in ") and "nothing listens on the port" in out
    finally:
        pod.close()


def test_a_port_is_the_pods_to_report_while_a_socket_the_pod_holds_listens_on_it_or_did_earlier_in_the_wait():
    """With no socket of the pod's listening, a connection is outbound or cannot be told from another namespace's (a
    host-network pod). One held by the pod on an address listened on at an earlier look is still the listener's."""
    conn, taken = "0500000A:1F90 0900000A:D431 01 0", "0500000A:1F90 0900000A:D431 01 1"   # 10.0.0.5:8080 <- .9:54321
    listening = {"any": "00000000:1F90 00000000:0000 0A 1", "loopback": "0100007F:1F90 00000000:0000 0A 1",
                 "foreign": "00000000:1F90 00000000:0000 0A 0"}
    every, loopback, peer = ipaddress.ip_address("0.0.0.0"), ipaddress.ip_address("127.0.0.1"), "10.0.0.9:54321"
    assert S.tcp_peers(conn) == ([], "none", set())
    assert S.tcp_peers(f"{listening['foreign']}\n{conn}") == ([], "other", set())
    assert S.tcp_peers(f"{listening['any']}\n{conn}") == ([f"{peer} (established)"], "pod", {every})
    assert S.tcp_peers(f"{listening['loopback']}\n{conn}") == ([], "pod", {loopback})
    assert S.tcp_peers(taken) == ([], "none", set())
    assert S.tcp_peers(taken, {every}) == ([f"{peer} (established)"], "pod", set())
    assert S.tcp_peers(conn, {every}) == ([], "pod", set()) and S.tcp_peers(taken, {loopback}) == ([], "pod", set())


def test_a_wait_on_a_listener_that_closes_as_it_accepts_reports_the_connection_it_took(tmp_path):
    """A listener like nc without -k leaves only the connection it took: a wait that saw it listen at an
    earlier look reports that connection."""
    looks = iter(["00000000:115C 00000000:0000 0A 1", "0500000A:115C 0900000A:D431 01 1"])    # port 4444
    ex = scripted_exec(lambda script, *, args=(), stdin=None: (0, next(looks, ""), ""), poll=0.01)
    out = tool_text(caller(mcp_over(worker_ctx(tmp_path, "handler"), ex))("wait_for", kind="listener", target="4444",
                                                                          seconds=5))
    assert out == "[listener 4444: connected after 0s]\n10.0.0.9:54321 (established)"


@needs("tmux")
def test_a_socket_that_starts_listening_while_a_look_reads_the_port_is_never_taken_for_another_namespaces(
        monkeypatch, tmp_path):
    pod, _, call = _on_local_pod(monkeypatch, tmp_path)
    ready, pid, cat = tmp_path / "listening", tmp_path / "listener.pid", shutil.which("cat")
    with socket.socket() as free:
        free.bind(("127.0.0.1", 0))
        port = free.getsockname()[1]
    listener = (f"import os, socket, time; s = socket.create_server(('127.0.0.1', {port})); "
                f"open({str(pid)!r}, 'w').write(str(os.getpid())); open({str(ready)!r}, 'w').close(); time.sleep(30)")
    shim = tmp_path / "bin" / "cat"                 # the pod's cat: about to read the socket tables, it opens a listener
    shim.write_text(f'#!/bin/sh\ncase "$*" in *proc/net/tcp*) [ -e {ready} ] || {{ {sys.executable} -c '
                    f"{shlex.quote(listener)} </dev/null >/dev/null 2>&1 & while [ ! -e {ready} ]; do sleep 0.01; done; "
                    f'}};; esac\nexec {cat} "$@"\n')
    shim.chmod(0o700)
    try:
        out = tool_text(call("wait_for", kind="listener", target=str(port), seconds=0.3))
        assert out.startswith(f"[listener {port}: no connection in ") and "nothing listens" not in out, out
    finally:
        with contextlib.suppress(OSError, ValueError):
            os.kill(int(pid.read_text()), signal.SIGKILL)
        pod.close()


@needs("tmux")
def test_a_listener_that_closes_while_a_look_reads_the_port_is_never_taken_for_another_namespaces(monkeypatch, tmp_path):
    """The listener closes after the socket tables are read and before the pod's sockets are listed: the wait reads
    that nothing listens and goes on."""
    pod, _, call = _on_local_pod(monkeypatch, tmp_path)
    ready, closed, ls = tmp_path / "listening", tmp_path / "closed", shutil.which("ls")
    with socket.socket() as free:
        free.bind(("127.0.0.1", 0))
        port = free.getsockname()[1]
    code = (f"import socket, time; s = socket.create_server(('127.0.0.1', {port})); open({str(ready)!r}, 'w').close(); "
            "time.sleep(30)")
    listener = subprocess.Popen([sys.executable, "-c", code])
    shim = tmp_path / "bin" / "ls"                 # the pod's ls: about to list the sockets, it closes the listener first
    shim.write_text(f'#!/bin/sh\ncase "$*" in */fd/*) [ -e {closed} ] || {{ kill -9 {listener.pid}; while grep -q '
                    f"' 0100007F:{port:04X} 00000000:0000 0A ' /proc/net/tcp; do sleep 0.01; done; : > {closed}; }};; "
                    f'esac\nexec {ls} "$@"\n')
    shim.chmod(0o700)
    try:
        assert until(ready.exists)
        out = tool_text(call("wait_for", kind="listener", target=str(port), seconds=0.3))
        assert out.startswith(f"[listener {port}: no connection in ") and "cannot tell" not in out, out
        assert closed.exists()
    finally:
        listener.kill()
        listener.wait()
        pod.close()


def test_a_wait_on_a_port_the_row_holds_that_nothing_listens_on_says_its_listener_may_have_closed_before(tmp_path):
    """A wait sees only what listens or is connected while it looks, so a listener that closed before it began is
    invisible."""
    ctx = worker_ctx(tmp_path, "handler")
    ctx.store.apply({"kind": "listener.alloc", "port": 8443, "handler": "h1", "purpose": "shell"})
    call = caller(mcp_over(ctx, scripted_exec(lambda script, *, args=(), stdin=None: (0, "", ""), poll=0.01)))
    held, other = (tool_text(call("wait_for", kind="listener", target=port, seconds=0.05)) for port in ("8443", "8444"))
    assert held.startswith("[listener 8443: no connection in ") and "closed before" in held
    assert other.startswith("[listener 8444: no connection in ") and "nothing listens" in other
    assert "closed before" not in other
