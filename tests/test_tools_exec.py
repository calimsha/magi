"""The exec, job and gui tools over the exec service (`exec/service.py`, `exec/gui.py`): job and session scripts,
ownership, the display's client jobs, reaping a worker's work, the exec stdin socket and the rules-of-engagement
window."""
import asyncio
import base64
import contextlib
import hashlib
import os
import re
import shutil
import signal
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, cast

import pytest
from fixtures.engyaml import amend_engagement
from fixtures.pod import (
    OWNER_PROBE,
    DirPod,
    GuiPod,
    display_script,
    gui_over,
    local_pod,
    pod_named,
    scripted_exec,
)
from fixtures.wait import until
from fixtures.worker import (
    caller,
    content_of,
    context_of,
    mcp_over,
    refused_text,
    scaffolded,
    scope_ctx,
    tool_text,
    worker_ctx,
)
from mcp.types import ImageContent

from magi.engagement.models import Roe, Window
from magi.exec import service as S
from magi.exec.gui import OWN_DISPLAYS, GuiError, GuiService
from magi.exec.service import ExecError
from magi.mcp.worker import build_worker_mcp


def test_jobs_inherit_the_container_shell_environment(monkeypatch):
    svc = pod_named("exegol-t")
    S._ENV_CACHE.clear()
    dump = "banner noise\0__MAGI_ENV__\0PATH=/opt/tools/bin:/usr/bin\0GOPATH=/root/go\0_=/usr/bin/env\0WEIRD KEY=x\0PS1=%\0"
    monkeypatch.setattr(svc, "_raw", lambda argv, **kw: (0, dump, "") if argv[0] == "zsh" else (1, "", ""))
    pre = svc.shell_env_prelude()
    assert pre == "export PATH=/opt/tools/bin:/usr/bin\nexport GOPATH=/root/go\n"
    monkeypatch.setattr(svc, "_raw", lambda argv, **kw: (1, "", "no zsh"))
    assert svc.shell_env_prelude() == pre                      # cached per container
    S._ENV_CACHE.clear()
    plain = pod_named("plain")
    monkeypatch.setattr(plain, "_raw", lambda argv, **kw: (1, "", "no zsh"))
    assert plain.shell_env_prelude() == ""                     # no zsh: nothing to add


def test_a_shell_environment_probe_the_pod_could_not_be_asked_is_kept_for_no_job(monkeypatch):
    """An answered probe, a failing zsh included, is cached for the container; a transport failure is not."""
    S._ENV_CACHE.clear()
    flaky = pod_named("exegol-flaky")
    answers: list[Any] = [ExecError("pod container exegol-flaky: 500 Server Error"), ConnectionResetError("hung up"),
                          (0, "\0__MAGI_ENV__\0PATH=/opt/tools/bin:/usr/bin\0", "")]

    def probe(argv: list[str], **kw: Any) -> tuple[int, str, str]:
        if isinstance(answer := answers.pop(0), Exception):
            raise answer
        return answer
    monkeypatch.setattr(flaky, "_raw", probe)
    assert flaky.shell_env_prelude() == "" and flaky.shell_env_prelude() == ""
    assert flaky.shell_env_prelude() == "export PATH=/opt/tools/bin:/usr/bin\n" and answers == []   # asked again
    no_zsh, probes = pod_named("exegol-no-zsh"), cast(list[list[str]], [])
    monkeypatch.setattr(no_zsh, "_raw", lambda argv, **kw: probes.append(argv) or (127, "", "zsh: not found"))
    assert no_zsh.shell_env_prelude() == no_zsh.shell_env_prelude() == "" and len(probes) == 1        # an answer is kept
    stopped = pod_named("exegol-stopped")

    def stop(argv: list[str], **kw: Any) -> tuple[int, str, str]:
        raise S.CallStopped("stopped")
    monkeypatch.setattr(stopped, "_raw", stop)
    with pytest.raises(S.CallStopped):
        stopped.shell_env_prelude()


def test_gui_service_drives_the_desktop_display_in_screenshot_coordinates():
    pod = GuiPod()                                                 # a 1600x1000 desktop :2
    g = GuiService(pod, "w1")
    assert g.display() == ":2"                                  # the Exegol desktop
    data, meta = g.screenshot(max_width=800)
    assert data.startswith(b"\xff\xd8") and meta["display"] == ":2" and abs(meta["scale"] - 0.5) < 1e-6 and meta["shown"] == (800, 500)
    scripts = [s for _, s in pod.stamps]
    assert any("command -v xdotool" in s for s in scripts) and any("getdisplaygeometry" in s for s in scripts)
    assert "200,100" in g.click(100, 50)                         # screenshot coords → display coords
    assert all(t in g.click(10, 10, "right", double=True) for t in ("double", "right", "20,20"))
    assert all(t in g.scroll(5, 5, -2) for t in ("up", "2", "10,10"))
    assert "11" in g.type("hello world") and not any("hello" in s for _, s in pod.stamps)   # text never in a command line
    assert "ctrl+l" in g.key("ctrl+l")
    with pytest.raises(GuiError):
        g.key("rm -rf /; Return")
    assert g.windows() == "Remote Desktop\nTerminal"
    assert "job j1" in g.rdp("10.0.0.9", "bob", password_ref="evidence/rdp.pw", width=1024, height=768)
    rdp_cmd, rdp_label, rdp_worker = pod.jobs[0]
    assert "DISPLAY=:2" in rdp_cmd and "10.0.0.9" in rdp_cmd and "bob" in rdp_cmd and "1024x768" in rdp_cmd
    assert "/workspace/evidence/rdp.pw" in rdp_cmd and (rdp_label, rdp_worker) == ("rdp 10.0.0.9", "w1")   # the password is read from its file
    assert "job j1" in g.vnc("10.0.0.9", 5901, password_ref="evidence/vnc.pw")
    vnc_cmd, vnc_label, vnc_worker = pod.jobs[1]
    assert "DISPLAY=:2" in vnc_cmd and "10.0.0.9" in vnc_cmd and "5901" in vnc_cmd and "/workspace/evidence/vnc.pw" in vnc_cmd
    assert (vnc_label, vnc_worker) == ("vnc 10.0.0.9", "w1")
    assert "rm -f" in vnc_cmd                                    # the converted password file does not outlive the client
    with pytest.raises(GuiError, match="no VNC client in pod"):
        GuiService(GuiPod(viewer=""), "w1").vnc("10.0.0.9")


def test_gui_evidence_refs_are_validated_and_normalized():
    """`gui_rdp` and `gui_vnc` take a password only as a file under evidence/ or loot/, refused before any command
    is built."""
    pod = GuiPod()
    g = gui_over(pod)
    # traversal and non-evidence paths are refused for both tools
    for bad in ("evidence/../../etc/shadow", "/etc/shadow", "ref:abc", "handlers/state.md"):
        with pytest.raises(GuiError, match="evidence-file path"):
            g.rdp("10.0.0.9", "bob", password_ref=bad)
        with pytest.raises(GuiError, match="evidence-file path"):
            g.vnc("10.0.0.9", 5900, password_ref=bad)
    assert pod.jobs == []                                          # nothing started on a refused ref
    # evidence paths are accepted, normalized absolute, for both tools
    g.rdp("10.0.0.9", "bob", password_ref="evidence/sub/../rdp.pw")
    assert '/p:"$(cat /workspace/evidence/rdp.pw)"' in pod.jobs[-1][0]
    g.vnc("10.0.0.9", 5900, password_ref="loot/vnc.pw")
    assert "vncpasswd -f < /workspace/loot/vnc.pw" in pod.jobs[-1][0]


def test_screenshot_save_is_confined_to_evidence_and_loot(monkeypatch):
    """gui_screenshot(save=…) goes through gui.evidence_path: a path outside evidence/ and loot/ is refused and
    nothing is written to the pod."""
    wrote: list[tuple[list[str], bytes | None]] = []

    def sh(script, **kw):
        if "getdisplaygeometry" in display_script(script, kw.get("args", ())):
            return 0, "800 600\n", ""
        return 0, base64.b64encode(b"\xff\xd8jpeg").decode(), ""

    def raw(cmd, *, stdin=None, user=None):
        wrote.append((cmd, stdin))
        return 0, "", ""

    ex = scripted_exec(sh)
    monkeypatch.setattr(ex, "_raw", raw)
    monkeypatch.setattr(ex, "pod_lock", lambda *a, **k: contextlib.nullcontext())
    g = gui_over(ex)
    g._size = (800, 600)
    for bad in ("evidence/../../../etc/cron.d/pwn", "/etc/cron.d/pwn"):
        with pytest.raises(GuiError):
            g.screenshot(1280, save=bad)
    assert wrote == []
    _data, meta = g.screenshot(1280, save="evidence/shots/../desktop.jpg")
    assert meta["saved"] == "/workspace/evidence/desktop.jpg"      # normalized, inside the workspace
    (cmd, stdin), = wrote                                          # the confined writer, the image on its stdin
    assert cmd[:2] == ["python3", "-c"] and cmd[3:] == ["/workspace", "evidence/desktop.jpg", "1", "6"]
    assert stdin == b"\xff\xd8jpeg"
    _data, meta = g.screenshot(1280, save="loot/screen.jpg")
    assert meta["saved"] == "/workspace/loot/screen.jpg"


def test_job_list_survives_multiline_labels_with_pipes():
    svc = scripted_exec(lambda script, **kw: (0, "j1\tRUNNING\tnmap -sV host\nj2\t0\tgrep foo | wc -l   second line\nj3\t\t\nj4\tMISSING\tgone\n*\tRUNNING\t\n", ""))
    jobs = svc.job_list()
    assert [(j["job_id"], j["status"], j["exit_code"]) for j in jobs] == [("j1", "running", None), ("j2", "done", 0), ("j3", "done", None)]
    assert jobs[1]["label"].startswith("grep foo | wc -l")


def test_job_ids_are_validated_before_reaching_a_shell():
    """A job id outside the `YYYYmmdd-HHMMSS-hex6` shape is refused before `sh` is called."""
    scripts: list[str] = []
    svc = scripted_exec(lambda script, **kw: (scripts.append(script), (0, "0", ""))[1])
    for fn, args in (("job_status", ("20260101-010101-abcdef",)),
                     ("job_tail", ("20260101-010101-abcdef", 10)),
                     ("job_kill", ("20260101-010101-abcdef",)),
                     ("_capture", ("20260101-010101-abcdef",))):
        getattr(svc, fn)(*args)
    assert len(scripts) == 5                                    # job_status, job_tail, job_kill, _capture (out+err)
    for bad in ("x; touch /tmp/pwn", "../../etc/passwd", "20260101-010101-abcdef; id", "j42", ""):
        with pytest.raises(S.ExecError):
            svc.job_status(bad)
        with pytest.raises(S.ExecError):
            svc.job_tail(bad, 10)
        with pytest.raises(S.ExecError):
            svc.job_kill(bad)
    assert len(scripts) == 5                                    # nothing further reached the shell


def test_session_open_runs_the_pods_login_shell_only():
    """The session's shell argument is never caller-controlled: session_open takes no shell and starts zsh, or bash
    when the pod has no zsh."""
    scripts: list[str] = []

    def sh(script, **kw):
        scripts.append(script)
        return (0, "tmux 3.2a\n" if script == "tmux -V" else "", "")

    svc = scripted_exec(sh)
    svc.session_open("t1")
    with pytest.raises(TypeError):
        cast(Any, svc.session_open)("t3", shell="sh")               # no caller-chosen shell
    new = [s for s in scripts if "tmux new-session" in s]
    assert "command -v zsh >/dev/null" in scripts                  # the shell is probed, not assumed
    assert new and "-x 200 -y 50 zsh" in new[0]
    assert re.fullmatch(r"zsh|bash", new[0].split("-x 200 -y 50 ")[1].split()[0])   # a bare word, no shell syntax
    assert "50 zsh -o interactivecomments && " in new[0]           # a typed `#` is what the line checks read it as

    svc2 = scripted_exec(lambda script, **kw: (scripts.append(script), (1 if "command -v zsh" in script else 0,
                                                                        "tmux 3.2a\n" if script == "tmux -V" else "", ""))[1])
    svc2.session_open("t2")
    new2 = [s for s in scripts if "tmux new-session" in s and "-x 200 -y 50 bash" in s]
    assert new2                                                   # falls back to bash


@pytest.mark.security
def test_jobs_and_sessions_are_owned_by_their_worker(monkeypatch):
    """Mutating calls are the owner's or the operator's, reads are open to all, and one with no owner marker is
    anyone's."""

    files: dict[str, str] = {}                                   # pod-side state: the owner markers
    write_re = re.compile(r"printf '%s\\n' '?(\w+)'? > (\S+)$")  # the owner-marker write

    def sh(script, **kw):
        for stmt in re.split(r"\n|'; |; \(?|&& ", script):
            m = write_re.match(stmt.strip().rstrip(")"))
            if m:
                files[m.group(2)] = m.group(1)
        if script == OWNER_PROBE:                                  # the owner-marker probe
            return (0, files.get(kw["args"][0], ""), "")
        return (0, "tmux 3.2a\n" if script == "tmux -V" else "", "")

    svc = scripted_exec(sh)
    svc.shell_env_prelude = lambda: ""
    monkeypatch.setattr(svc, "_confine", lambda p: "/workspace")
    jid = svc.job_start("sleep 1", worker_id="w1")
    assert files[f"/workspace/jobs/{jid}.owner"] == "w1"
    svc.job_kill(jid, worker_id="w1")                            # the owner may kill
    with pytest.raises(S.ExecError):
        svc.job_kill(jid, worker_id="w2")                        # another worker may not
    svc.job_kill(jid, worker_id="operator")                      # the operator may
    svc.job_tail(jid, 5)                                         # reads stay open to everyone
    svc.job_wait(jid, 0.0, worker_id="w2")

    svc.session_open("shell1", worker_id="w1")
    assert files["/workspace/transcripts/shell1.owner"] == "w1"
    with pytest.raises(S.ExecError):
        svc.session_send("shell1", "id", worker_id="w2")          # keystrokes are owner-only
    svc.session_send("shell1", "id", worker_id="w1")
    with pytest.raises(S.ExecError):
        svc.session_close("shell1", worker_id="w2")
    svc.session_read("shell1", 10)                                # reads stay open
    svc.session_open("shell1", worker_id="operator")              # the operator may reuse
    svc.session_send("legacy", "id", worker_id="w3")              # an unowned session (no marker) is open to anyone
    svc.session_close("legacy", worker_id="w3")


def test_a_job_command_over_the_byte_limit_is_refused_before_the_pod_sees_it():
    """A command over `MAX_JOB_COMMAND` bytes (bytes, not characters) is refused before the pod sees anything; one at the
    limit starts."""
    scripts: list[str] = []
    svc = scripted_exec(lambda script, **kw: (scripts.append(script), (0, "", ""))[1])
    svc.shell_env_prelude = lambda: ""
    for over in ("x" * (S.MAX_JOB_COMMAND + 1), "é" * (S.MAX_JOB_COMMAND // 2 + 1)):
        with pytest.raises(S.ExecRefused):
            svc.job_start(over, worker_id="w1")
    assert not scripts
    svc.job_start("é" * (S.MAX_JOB_COMMAND // 2), worker_id="w1")
    assert sum("setsid" in s for s in scripts) == 1


@pytest.mark.parametrize(("type_", "mode"), [("lab", "ctf"), ("client", "supervised")])
def test_a_jobs_start_is_indexed_with_its_whole_command_and_on_a_gated_engagement_without_credential_values(
        tmp_path, type_, mode):
    """`Runs.command_of` serves the whole command, redacted as the summary is; a wait's record carries none."""
    from fixtures.ledger_seed import mk

    from magi.mcp.worker import make_exec
    from magi.redaction import redact_command
    from magi.state.runs import SUMMARY_MAX
    store = mk(tmp_path, type_=type_, mode=mode)
    indexing = make_exec(store, "no-such-container")
    records: list[S.Record] = []

    def keep(r: S.Record) -> None:
        records.append(r)
        assert indexing.on_record is not None
        indexing.on_record(r)
    svc = scripted_exec(lambda script, **kw: (0, "", ""), on_record=keep, redact_secrets=indexing.redact_secrets)
    svc.shell_env_prelude = lambda: ""
    cmd = "sshpass -p hunter2hunter2 ssh root@10.0.0.6 'id; " + "true; " * 40 + "id'"
    jid = svc.job_start(cmd, worker_id="w1")
    svc.job_wait(jid, 0.0, worker_id="w1")
    gated = type_ == "client"
    shown = redact_command(cmd) if gated else cmd
    start, wait = records
    assert (start.tool, start.summary, start.extra) == ("job_start", shown[:SUMMARY_MAX], {"command": shown})
    assert wait.tool == "job_wait" and "command" not in wait.extra
    assert ("hunter2" in shown) is not gated and indexing.redact_secrets is gated and len(shown) > SUMMARY_MAX
    assert store.runs.command_of(jid) == shown and store.runs.command_of("20260101-000000-abcdef") is None


@pytest.mark.skipif(not all(shutil.which(t) for t in ("tmux", "setsid", "bash")), reason="needs tmux, setsid and bash")
def test_a_job_runs_the_command_it_started_with_though_its_script_file_is_rewritten_while_it_runs(
        monkeypatch, tmp_path):
    """The job carries no `MAGI_JOB` in its environment, and a command starting with `-` is never read as shell
    options."""
    pod = local_pod(monkeypatch, tmp_path)
    svc = pod.exec()
    cmd = "sleep 1\necho \"it's $((6 * 7))\" 'a  b'\nprintenv MAGI_JOB || echo no MAGI_JOB"
    try:
        jid = svc.job_start(cmd, cwd=pod.workspace)
        script = pod.jobs / f"{jid}.sh"
        assert script.read_text() == cmd
        script.write_text("sleep 1\necho rewritten\n")
        r = svc.job_wait(jid, 15)
        assert (r.status, r.exit_code, r.stdout, r.stderr) == ("done", 0, "it's 42 a  b\nno MAGI_JOB\n", "")
        dashed = svc.run("-x foo", cwd=pod.workspace, timeout=15)
        assert (dashed.exit_code, dashed.stdout) == (127, "") and "-x: command not found" in dashed.stderr
    finally:
        pod.close()


@pytest.mark.skipif(not all(shutil.which(t) for t in ("tmux", "setsid", "sha256sum")),
                    reason="needs tmux, setsid and sha256sum")
def test_a_recorded_wait_that_sees_a_job_ended_carries_the_sha256_of_its_output_and_one_that_does_not_carries_none(
        monkeypatch, tmp_path):
    """The digest is `<sha256 of .out> <sha256 of .err>` as a `job_wait` read them when it saw the job ended, the
    foreground exec's wait included; a wait that leaves the job running records none."""
    pod = local_pod(monkeypatch, tmp_path)
    records: list[S.Record] = []
    svc = pod.exec(on_record=records.append)

    def shas(jid: str) -> str:
        return " ".join(hashlib.sha256((pod.jobs / f"{jid}.{x}").read_bytes()).hexdigest() for x in ("out", "err"))
    try:
        jid = svc.job_start("sleep 0.5; echo late; echo oops >&2", cwd=pod.workspace)
        assert svc.job_wait(jid, 0).status == "running"
        assert records[-1].extra["status"] == "running" and records[-1].extra.get("digest") is None
        assert svc.job_wait(jid, 15).status == "done"
        assert (records[-1].tool, records[-1].extra["digest"]) == ("job_wait", shas(jid))
        r = svc.run("echo now", cwd=pod.workspace)
        assert r.status == "done" and records[-1].extra["digest"] == shas(r.job_id)
    finally:
        pod.close()


@pytest.mark.skipif(not all(shutil.which(t) for t in ("tmux", "setsid", "sha256sum")),
                    reason="needs tmux, setsid and sha256sum")
def test_a_jobs_evidence_writes_are_the_files_modified_since_its_recorded_start_less_a_second(monkeypatch, tmp_path):
    """The start is the one the index holds, whatever the date of `jobs/<id>.sh`; a job with none lists no file."""
    pod = local_pod(monkeypatch, tmp_path)
    records: list[S.Record] = []
    starts: dict[str, int] = {}

    def keep(r: S.Record) -> None:
        records.append(r)
        if r.tool == "job_start" and "started" in r.extra:
            starts[r.path] = r.extra["started"]
    svc = pod.exec(on_record=keep, started_of=starts.get)
    ev = Path(pod.workspace) / "evidence"
    ev.mkdir()

    def listed(jid: str) -> list[str]:
        return sorted(Path(r.path).name for r in records if r.tool == S.EVIDENCE_WRITE and r.summary == jid)
    try:
        before = time.time_ns()
        jid = svc.job_start("sleep 0.3; echo done > evidence/late.txt", cwd=pod.workspace)
        at = starts[f"{S.JOBS_DIR}/{jid}"]
        assert before <= at <= time.time_ns()
        for name, ago in (("near.txt", 0.5), ("far.txt", 2.0)):
            (ev / name).write_text(name)
            then = at - int(ago * 1e9)
            os.utime(ev / name, ns=(then, then))
        os.utime(pod.jobs / f"{jid}.sh", (0, 0))                       # the job's script dated 1970
        assert svc.job_wait(jid, 15).status == "done"
        assert listed(jid) == ["late.txt", "near.txt"]
        unheld = pod.exec(on_record=records.append).job_start("echo x > evidence/unheld.txt", cwd=pod.workspace)
        assert pod.exec(on_record=records.append).job_wait(unheld, 15).status == "done" and listed(unheld) == []
    finally:
        pod.close()


def test_a_jobs_start_keeps_the_pods_instant_only_within_two_seconds_of_the_harness_clock_and_says_once_when_not():
    """Kept within `START_SKEW_NS` of the harness's clock; a line that is no instant is none, and only the first
    wait says so."""
    records: list[S.Record] = []
    shift: list[float | str] = [0.0]

    def sh(script: str, **kw: Any) -> tuple[int, str, str]:
        if "setsid" in script:
            s = shift[0]
            return 0, f"started {s if isinstance(s, str) else S.find_time(time.time_ns() + int(s * 1e9))[1:]}\n", ""
        return 0, "done\n" if ".exit" in script else "", ""
    svc = scripted_exec(sh, on_record=records.append)
    svc.shell_env_prelude = lambda: ""
    notes = []
    for off, kept in ((-1.5, True), (1.5, True), (-2.5, False), (2.5, False), ("1794481340", False),
                      ("1" * 13 + ".000000000", False)):
        shift[0] = off
        jid = svc.job_start("true", worker_id="w1")
        start = records[-1]
        assert start.tool == "job_start" and start.path.endswith(jid) and ("started" in start.extra) is kept, off
        notes.append(svc.job_wait(jid, 0, worker_id="w1").note)
    assert [bool(n) for n in notes] == [False, False, True, False, False, False], notes
    assert notes[2].startswith("the pod's clock read -2.5s off")


def test_gui_rdp_and_vnc_jobs_belong_to_the_worker_that_started_them(tmp_path, monkeypatch):
    """The RDP/VNC client job is the calling worker's: its pod owner marker names the worker (so its session-end reap
    ends it), the worker may kill it and another worker may not."""
    import re

    from magi.engagement.models import ScopeEntry
    from magi.exec import service as S
    from magi.exec.scope import ScopeCheck

    ctx = worker_ctx(tmp_path, "screen", worker_id="w1")
    ctx.scope = ScopeCheck.from_entries([ScopeEntry(kind="host", value="10.0.0.1")])
    ctx.scope_unknown = "refuse"
    owners: dict[str, str] = {}                                    # pod-side owner markers
    marker = re.compile(r"printf '%s\\n' '?([\w-]+)'? > (\S+\.owner)$", re.MULTILINE)

    def sh(script, **kw):
        for who, path in marker.findall(script):
            owners[path] = who
        return (0, owners.get(kw["args"][0], "") if script == OWNER_PROBE else "", "")

    ex = ctx.exec

    def pod_sh(script, **kw):                     # the display's probes, else the owner markers' shell
        ran = display_script(script, kw.get("args", ()))
        if ran == OWN_DISPLAYS:
            return 0, "2\n", ""
        if ran.startswith(("export DISPLAY=", "command -v vncviewer")):
            return 0, "/usr/bin/vncviewer\n", ""
        return sh(script, **kw)

    monkeypatch.setattr(ex, "sh", pod_sh)
    monkeypatch.setattr(ex, "shell_env_prelude", lambda: "")
    monkeypatch.setattr(ex, "_confine", lambda p: "/workspace")
    monkeypatch.setattr(ex, "pod_lock", lambda *a, **k: contextlib.nullcontext())
    mcp = build_worker_mcp(ctx)

    for tool, args in (("gui_rdp", {"host": "10.0.0.1", "username": "bob"}), ("gui_vnc", {"host": "10.0.0.1"})):
        text = tool_text(asyncio.run(mcp.call_tool(tool, args)))
        jid = re.search(r"started as job (\S+);", text)
        assert jid, text
        assert owners[f"{S.JOBS_DIR}/{jid.group(1)}.owner"] == "w1", tool
        with pytest.raises(S.ExecError, match="owned by 'w1'"):
            ex.job_kill(jid.group(1), worker_id="w2")
        ex.job_kill(jid.group(1), worker_id="w1")


@pytest.mark.skipif(not all(shutil.which(t) for t in ("tmux", "flock", "setsid")), reason="needs tmux, flock and setsid")
def test_reap_owner_ends_only_that_workers_running_jobs_and_sessions(monkeypatch, tmp_path):
    pod = local_pod(monkeypatch, tmp_path)
    svc, ws = pod.exec(), pod.workspace
    try:
        svc.session_open("shell-a", cwd=ws, worker_id="w1")
        svc.session_open("shell-b", cwd=ws, worker_id="w2")
        mine, theirs = (svc.job_start("sleep 300", cwd=ws, worker_id=w) for w in ("w1", "w2"))
        finished = svc.job_start("true", cwd=ws, worker_id="w1")
        assert until(lambda: (pod.jobs / f"{finished}.exit").exists())
        assert pod.job_running(mine) and pod.job_running(theirs) and pod.has_session("shell-a")

        assert sorted(svc.reap_owner("w1")) == sorted([f"job {mine}", "session shell-a"])
        assert not pod.job_running(mine) and (pod.jobs / f"{mine}.exit").read_text().strip() == "137"
        assert not pod.has_session("shell-a")
        assert pod.job_running(theirs) and pod.has_session("shell-b")            # another worker's work runs on
        assert (pod.jobs / f"{finished}.exit").read_text().strip() == "0"        # a finished job is left as it ended
        assert svc.reap_owner("w1") == []                                        # idempotent
        assert sorted(svc.reap_workers()) == sorted([f"job {theirs}", "session shell-b"])
        assert not pod.job_running(theirs) and not pod.has_session("shell-b")
    finally:
        pod.close()


@pytest.mark.skipif(not all(shutil.which(t) for t in ("tmux", "setsid", "ps")), reason="needs tmux, setsid and ps")
def test_the_pod_work_of_given_workers_is_their_running_jobs_and_live_sessions_and_reading_it_ends_nothing(
        monkeypatch, tmp_path):
    """A job whose process died without writing its exit file is not listed either."""
    pod = local_pod(monkeypatch, tmp_path)
    svc, ws = pod.exec(), pod.workspace
    try:
        for name, w in (("shell-a", "w1"), ("shell-gone", "w1"), ("shell-b", "w2")):
            svc.session_open(name, cwd=ws, worker_id=w)
        mine, theirs, killed, crashed = (svc.job_start("sleep 300", cwd=ws, worker_id=w)
                                         for w in ("w1", "w2", "w1", "w1"))
        finished = svc.job_start("true", cwd=ws, worker_id="w1")
        assert until(lambda: (pod.jobs / f"{finished}.exit").exists())
        svc.job_kill(killed, worker_id="w1")
        svc.session_close("shell-gone", worker_id="w1")
        os.killpg(int((pod.jobs / f"{crashed}.pid").read_text().strip()), signal.SIGKILL)   # no exit file is written

        assert until(lambda: sorted(svc.work_of("w1")) == [(f"job {mine}", "w1"), ("session shell-a", "w1")])
        assert sorted(svc.work_of("w2", "w1")) == sorted([(f"job {mine}", "w1"), ("session shell-a", "w1"),
                                                          (f"job {theirs}", "w2"), ("session shell-b", "w2")])
        assert svc.work_of() == [] and svc.work_of("w3") == []
        assert pod.job_running(mine) and pod.job_running(theirs) and pod.has_session("shell-a")   # nothing ended
        assert [pod.owner(pod.jobs / f"{j}.owner") for j in (mine, theirs)] == ["w1", "w2"]       # nor moved
        assert not (pod.jobs / f"{crashed}.exit").exists()
    finally:
        pod.close()


def test_exec_stdin_socket_is_closed_on_every_path():
    """The stdin exec path closes the hijacked connection itself — the real socket, docker-py's SocketIO wrapper and
    the HTTP response it pins — whether the exchange completes or fails."""
    closed: list[str] = []

    class Raw:
        def __init__(self, fail: bool):
            self.fail, self.chunks = fail, [b"\x01\x00\x00\x00\x00\x00\x00\x02hi"]

        def settimeout(self, timeout):
            pass

        def sendall(self, data):
            if self.fail:
                raise OSError("connection reset")

        def shutdown(self, how):
            pass

        def recv(self, n):
            return self.chunks.pop(0) if self.chunks else b""

        def close(self):
            closed.append("socket")

    class SockIO:
        def __init__(self, fail: bool):
            self._sock = Raw(fail)
            self._response = type("Resp", (), {"close": lambda s: closed.append("response")})()

        def close(self):
            closed.append("socketio")

    def client(fail: bool):
        api = type("Api", (), {"exec_create": lambda s, *a, **k: {"Id": "x"},
                               "exec_start": lambda s, *a, **k: SockIO(fail),
                               "exec_inspect": lambda s, i: {"ExitCode": 0}})()
        c = type("Ct", (), {"id": "cid"})()
        return type("Cl", (), {"api": api, "containers": type("Cs", (), {"get": lambda s, n: c})()})()

    svc = scripted_exec(container="pod", client=cast(Any, client(False)))
    assert svc._raw(["cat"], stdin=b"data") == (0, "hi", "")
    assert sorted(closed) == ["response", "socket", "socketio"]
    closed.clear()
    with pytest.raises(OSError):
        scripted_exec(container="pod", client=cast(Any, client(True)))._raw(["cat"], stdin=b"data")
    assert sorted(closed) == ["response", "socket", "socketio"]


@pytest.mark.security
def test_outside_the_roe_window_no_worker_tool_reaches_the_pod(tmp_path):
    """Keys that complete no line (Ctrl-C) still reach the pane outside the window."""
    ctx, screen = scope_ctx(tmp_path), scope_ctx(tmp_path / "screen", role="screen")
    screen.gui = gui_over(display := GuiPod())
    pod = DirPod(tmp_path)
    call, gui_call = caller(mcp_over(ctx, pod)), caller(mcp_over(screen))
    now = datetime.now(UTC)
    calls = ((call, "exec", {"command": "id"}), (call, "job_start", {"command": "id"}),
             (call, "session_send", {"name": "s", "text": "id"}), (gui_call, "gui_type", {"text": "x"}),
             (gui_call, "gui_key", {"keys": "Return"}), (gui_call, "gui_click", {"x": 1, "y": 1}),
             (gui_call, "gui_move", {"x": 1, "y": 1}), (gui_call, "gui_scroll", {"x": 1, "y": 1}),
             (gui_call, "gui_rdp", {"host": "10.0.0.1", "username": "u"}), (gui_call, "gui_vnc", {"host": "10.0.0.1"}))
    ctx.roe = screen.roe = Roe(window=Window(start=datetime(2026, 1, 1, tzinfo=UTC),
                                             end=datetime(2026, 1, 2, tzinfo=UTC)))
    closed = "the RoE testing window closed at 2026-01-02T00:00Z"
    for on, tool, args in calls:
        assert closed in refused_text(on(tool, **args)), tool
    ctx.roe = screen.roe = Roe(blackout=[Window(start=now - timedelta(hours=1), end=now + timedelta(hours=1))])
    for on, tool, args in calls:
        assert "not run: RoE blackout" in refused_text(on(tool, **args)), tool
    assert pod.ran == [] and pod.sent == [] and display.calls == [] and display.jobs == []
    assert tool_text(call("session_send", name="s", text="\x03", enter=False)) == "sent"
    ctx.roe = Roe(window=Window(start=now - timedelta(hours=1)))
    tool_text(call("exec", command="id"))
    assert pod.ran == ["id"] and pod.sent == [("s", "\x03", False)]


def test_a_passive_types_workers_are_held_by_the_roe_window_as_a_checked_session_is(tmp_path):
    """An osint session has no scope check, yet the window holds it; the screenshot and the window list still
    answer."""
    subject = "acme.test"
    d = amend_engagement(scaffolded(tmp_path / "eng", type_="osint", seed=subject),
                         roe={"window": {"start": "2026-01-01T00:00:00Z", "end": "2026-01-02T00:00:00Z"}})
    ctx = context_of(d, "handler", scope_item=subject)
    screen = context_of(d, "screen", "screen-1", store=ctx.store, scope_item=subject)
    assert ctx.scope is None and not ctx.scope_checked and screen.scope is None
    screen.gui = gui_over(display := GuiPod())
    pod, reached = DirPod(tmp_path), []
    sh = pod.sh

    def spy(script, **kw):
        reached.append(script)
        return sh(script, **kw)
    pod.sh = spy                                                                # type: ignore[method-assign]
    call, gui_call = caller(mcp_over(ctx, pod)), caller(mcp_over(screen))
    calls = ((call, "exec", {"command": "id"}), (call, "job_start", {"command": "id"}),
             (call, "session_send", {"name": "s", "text": "id"}), (call, "gate_census", {"repo": "/workspace/app"}),
             (gui_call, "gui_type", {"text": "x"}), (gui_call, "gui_key", {"keys": "Return"}),
             (gui_call, "gui_click", {"x": 1, "y": 1}), (gui_call, "gui_move", {"x": 1, "y": 1}),
             (gui_call, "gui_scroll", {"x": 1, "y": 1}), (gui_call, "gui_rdp", {"host": "10.0.0.1", "username": "u"}),
             (gui_call, "gui_vnc", {"host": "10.0.0.1"}))
    now = datetime.now(UTC)
    holds = (("the RoE testing window closed at 2026-01-02T00:00Z", ctx.roe),       # engagement.yaml's window
             ("before the RoE testing window (opens", Roe(window=Window(start=now + timedelta(hours=1)))),
             ("RoE blackout", Roe(blackout=[Window(start=now - timedelta(hours=1), end=now + timedelta(hours=1))])))
    for why, roe in holds:
        ctx.roe = screen.roe = roe
        for on, tool, args in calls:
            assert f"not run: {why}" in refused_text(on(tool, **args)), (why, tool)
    assert pod.ran == [] and pod.sent == [] and reached == [] and display.calls == [] and display.jobs == []
    assert any(isinstance(c, ImageContent) for c in content_of(gui_call("gui_screenshot")))
    assert "Remote Desktop" in tool_text(gui_call("gui_windows"))
    ctx.roe = Roe(window=Window(start=now - timedelta(hours=1)))
    tool_text(call("exec", command="id"))
    tool_text(call("job_start", command="id"))
    assert pod.ran == ["id", "id"]
