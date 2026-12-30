"""The cve role's tools (`mcp/tools_cve.py`) and the PoC guards around a fetched file (`mcp/pocguard.py`): cve facts,
advisory and exploit fetches, the quarantine under loot/pocs/, builds, the copy check and the destinations the pod
resolves."""
import asyncio
import io
import json
import logging
import shutil
import tarfile
from typing import Any, cast

import httpx
import pytest
from fixtures.http_api import api
from fixtures.ledger_seed import on_a_line
from fixtures.perms import mode_of
from fixtures.poc import (
    BUILD,
    POC,
    POC_TEXT,
    QCVE,
    QDIR,
    RUN_SH,
    QuarantinePod,
    gate,
    poc_pod,
    session,
    sha,
)
from fixtures.pod import DirPod as _LocalPod
from fixtures.pod import MemoryPod
from fixtures.worker import (
    caller,
    helper_ctx,
    mcp_over,
    ran,
    refused_text,
    text_caller,
    tool_text,
)
from fixtures.worker import scope_ctx as _scope_ctx

from magi.engagement.pochashes import poc_hashes, record_hashes
from magi.exec.service import ExecService
from magi.mcp import pocguard, tools_cve
from magi.mcp.datarefresh import EXPLOITDB_CHECKOUT
from magi.mcp.pocguard import CVE_CHECK
from magi.mcp.registry import served
from magi.mcp.worker import OUT_UNDECLARED, build_worker_mcp
from magi.state import rows as RW
from magi.state.views import viewed

_SHA = "2d711642b726b04401627ca9fbac32f5c8530fb1903cc4db02258717921a4881"        # sha256 of b"x"
_CVE_FACT = {"what": "CVE-2021-41773", "method": "advisory",
             "value": f"range: 2.4.49; exploit: poc; poc: edb-50383.sh; sha256: {_SHA}; vetting: contacts only the target "
                      "URL argument; deletes nothing; downloads nothing; runs the given command on the target"}


def _cve_helper(tmp_path, type_: str):
    """(store, call): a cve helper session on 10.0.0.5 of a supervised engagement of `type_`."""
    ctx = helper_ctx(tmp_path / type_, "cve", "10.0.0.5", type_=type_, mode="supervised")
    return ctx.store, caller(mcp_over(ctx))


def test_a_cve_helper_records_a_cve_fact_in_the_convention_and_a_malformed_one_is_refused(tmp_path):
    """A CVE is one map fact in the convention, sourced by the advisory URL, and reaches the target's spawn brief; a
    fact off the convention records nothing."""
    st, call = _cve_helper(tmp_path, "lab")
    ok = {"host": "10.0.0.5", "source": "https://nvd.nist.gov/vuln/detail/CVE-2021-41773", "confidence": "high"}
    v = _CVE_FACT["value"]
    call("record_map", hosts=[{**ok, "facts": [_CVE_FACT]}])
    fact = next(f for f in RW.hosts(st.map)[0]["facts"] if f["what"] == "CVE-2021-41773")
    assert (fact["value"], fact["method"], fact["source"], fact["confidence"]) == (v, "advisory", ok["source"], "high")
    seq = st.state["last_seq"]
    values = (v.replace("exploit: poc", "exploit: maybe"), v.replace("edb-50383.sh", "loot/pocs/CVE-2021-41773/x.sh"),
              v.replace("edb-50383.sh", "../../evil.sh"), v.replace(f"sha256: {_SHA}; ", ""), v.replace(_SHA, "abc"),
              v.split("; vetting:")[0], v.replace("exploit: poc", "exploit: none"), "exploit: none; range: 2.4.49",
              "range: 2.4.49; exploit=poc", "range: 2.4.49")
    refused: list[dict[str, Any]] = [{**ok, "facts": [{**_CVE_FACT, "value": value}]} for value in values]
    refused += [{**ok, "facts": [{**_CVE_FACT, "what": "cve"}]}, {"host": "10.0.0.5", "facts": [_CVE_FACT]},
                {**ok, "source": "nvd", "facts": [_CVE_FACT]}, {**ok, "confidence": "certain", "facts": [_CVE_FACT]}]
    for args in refused:
        refused_text(call("record_map", hosts=[args]))
    assert st.state["last_seq"] == seq
    no_poc = {"what": "CVE-2021-42013", "value": "range: 2.4.49, 2.4.50; exploit: none"}
    call("record_map", hosts=[{**ok, "confidence": "medium", "facts": [no_poc]}])
    brief = viewed(st, "spawn-brief", "10.0.0.5")
    assert on_a_line(brief, "high", "CVE-2021-41773", v)
    assert on_a_line(brief, "medium", "CVE-2021-42013", "range: 2.4.49, 2.4.50; exploit: none")


def test_a_cve_fact_passes_the_secret_gate_of_a_gated_type_which_still_refuses_a_secret(tmp_path):
    """A CVE fact's long id, sha256 and record URL pass the secret gate of a gated type; a token in it is refused."""
    st, call = _cve_helper(tmp_path, "client")
    cve = "CVE-2018-1000861"
    fact = {**_CVE_FACT, "what": cve, "value": _CVE_FACT["value"].replace("2.4.49", "<= 2.153")}
    ok = {"host": "10.0.0.5", "source": f"https://www.cve.org/CVERecord?id={cve}", "confidence": "high"}
    call("record_map", hosts=[{**ok, "facts": [fact]}])
    refused_text(call("record_map", hosts=[{**ok, "facts": [
        {**fact, "value": fact["value"] + " with key Zx9Qw3Er7Ty1Ui5Op2As8Df4Gh6Jk"}]}]))
    assert [f["what"] for f in RW.hosts(st.map)[0]["facts"]] == [cve]


def _line_args(tool: str, line: str) -> dict[str, Any]:
    """The arguments that send `line` to the pod through `tool`."""
    return {"session_send": {"name": "s", "text": line}, "gui_type": {"text": line + "\n"}}.get(tool, {"command": line})


@pytest.mark.security
@pytest.mark.parametrize("role", ["handler", "scout", "generator", "reviewer", "reporter", "screen", "cve"])
def test_no_role_runs_a_quarantine_file_and_a_copy_outside_it_runs_to_the_scope_check(tmp_path, role):
    """A file under loot/pocs/ is run by no role, on any tool that sends a line to the pod; a copy outside it runs,
    under the scope check like any program."""
    ctx = _scope_ctx(tmp_path, role=role)
    pod = _LocalPod(tmp_path)
    for rel, body in ((POC, "print(1)\n"), (RUN_SH, "echo hi\n"),
                      ("build/poc.py", "import socket\nsocket.create_connection(('10.0.0.1', 80))\n"),
                      ("build/bad.py", "import socket\nsocket.create_connection(('10.0.0.9', 80))\n")):
        (pod.ws / rel).parent.mkdir(parents=True, exist_ok=True)
        (pod.ws / rel).write_text(body)
    typed: list[str] = []
    ctx.exec = cast(ExecService, pod)
    ctx.gui = type("G", (), {"type": lambda s, t: typed.append(t) or "typed"})()
    mcp = build_worker_mcp(ctx)

    def call(tool, **args):
        return asyncio.run(mcp.call_tool(tool, args))

    tools = [t for t in ("exec", "job_start", "session_send", "gui_type") if t in served(role)]
    assert (tools == []) == (role in ("reporter", "cve"))
    for line in (f"python3 {POC}", f"bash {RUN_SH}"):
        for tool in tools:
            r = refused_text(call(tool, **_line_args(tool, line)))
            assert "is in the PoC quarantine (loot/pocs/): a fetched file is untrusted evidence" in r, (tool, r)
    assert pod.ran == [] and pod.sent == [] and typed == []
    if "exec" in served(role):
        assert "[job j1 done" in tool_text(call("exec", command="python3 build/poc.py"))
        assert f"build/bad.py (run or read by this command): {OUT_UNDECLARED}: 10.0.0.9" in refused_text(
            call("exec", command="python3 build/bad.py"))
        assert pod.ran == ["python3 build/poc.py"]


def test_a_quarantine_file_reached_through_a_link_a_directory_or_a_script_is_refused(tmp_path):
    """A quarantine file is not run through a symlink, bare name, `cd`, pipe, compiler or script; reading, hashing,
    a recorded copy and naming it as an argument pass."""
    _ctx, pod, call = poc_pod(tmp_path)
    (pod.ws / "p.py").symlink_to(pod.ws / POC)
    (pod.ws / "wrap.sh").write_text(f"cd /workspace\npython3 {POC} 10.0.0.1\n")
    for line, cwd in (("python3 p.py", "/workspace"), ("python3 poc.py", "/workspace/loot/pocs/CVE-2024-1234"),
                      ("python3 ../pocs/CVE-2024-1234/poc.py", "/workspace/loot/x"),
                      ("cd loot/pocs/CVE-2024-1234 && python3 poc.py", "/workspace"),
                      ("cd loot && bash -c 'cd pocs; python3 CVE-2024-1234/poc.py'", "/workspace"),
                      (f"cat {POC} | python3", "/workspace"), (f"gcc {POC} -o /tmp/x", "/workspace")):
        refused_text(call("exec", command=line, cwd=cwd))
    r = refused_text(call("exec", command="bash wrap.sh"))
    assert "wrap.sh" in r and POC in r
    (pod.ws / "pocs").symlink_to(pod.ws / "loot/pocs/CVE-2024-1234")
    assert "is in the PoC quarantine" in refused_text(call("exec", command="python3 pocs/poc.py"))   # as the pod resolves
    assert pod.ran == []
    (pod.ws / "vet.py").write_text("import sys\nprint(open(sys.argv[1]).read())\n")
    (pod.ws / "loot/x.py").write_text("print(1)\n")
    for line in (f"sha256sum {POC}", f"grep -n socket {POC}", "cp loot/pocs/CVE-2024-1234/poc.py build.py",
                 f"python3 vet.py {POC}"):
        ran(call, pod, line)
    assert "[job j1 done" in tool_text(call("exec", command="python3 ../../x.py",
                                            cwd="/workspace/loot/pocs/CVE-2024-1234"))   # resolves outside it


def test_a_cve_session_writes_only_into_a_cve_directory_of_its_quarantine(tmp_path):
    """A cve session's write_file lands only at or below loot/pocs/<CVE-id>/, and a path that passes is first resolved
    on the pod (`CVE_CHECK`); nothing refused reaches the pod."""
    from magi.mcp.pocguard import CVE_CHECK
    ctx = _scope_ctx(tmp_path, role="cve")
    fx = _CveExec(lambda s, a: (0, "", ""))
    ctx.exec = cast(ExecService, fx)
    mcp = build_worker_mcp(ctx)

    def call(tool, **args):
        return asyncio.run(mcp.call_tool(tool, args))

    assert tool_text(call("write_file", path="loot/pocs/CVE-2021-41773/poc.py", content="x")) == \
        "/workspace/loot/pocs/CVE-2021-41773/poc.py"
    assert tool_text(call("write_file", path="/workspace/loot/pocs/cve-2021-41773/src/a.c", content="x")) == \
        "/workspace/loot/pocs/CVE-2021-41773/src/a.c"
    for path in ("loot/pocs/kev.json", "notes.md", "/tmp/x", "loot/pocs/CVE-2021-41773/../../x", "loot/pocs/CVE-21-1/x",
                 "~/x"):
        refused_text(call("write_file", path=path, content="x"))
    assert set(fx.files) == {"/workspace/loot/pocs/CVE-2021-41773/poc.py", "/workspace/loot/pocs/CVE-2021-41773/src/a.c"}
    d = "/workspace/loot/pocs/CVE-2021-41773"
    assert fx.calls == [(CVE_CHECK, [d, f"{d}/poc.py"]), (CVE_CHECK, [d, f"{d}/src/a.c"])]


def test_the_poc_guards_change_no_verdict_outside_loot_pocs_and_builds(tmp_path, monkeypatch):
    """The PoC guards refuse only runs under loot/pocs/ or builds/ and copies out of loot/pocs/: a handler's other calls
    answer as they do without the guards."""
    calls = [("exec", {"command": "echo 'nc 10.0.0.9 80' > x.sh"}), ("exec", {"command": "bash x.sh"}),
             ("exec", {"command": "echo 'nc 10.0.0.1 80' > ok.sh"}), ("exec", {"command": "sh ok.sh"}),
             ("exec", {"command": "nmap -p 80 10.0.0.9"}), ("exec", {"command": "cp ok.sh s.sh && sh s.sh"}),
             ("exec", {"command": "cd /tmp && sh /workspace/ok.sh"}), ("exec", {"command": "echo 10.0.0.9 > hosts.txt"}),
             ("exec", {"command": "nmap -iL hosts.txt"}), ("exec", {"command": "cat x.sh | sh", "cwd": "/workspace"}),
             ("write_file", {"path": "vet.py", "content": "import sys\nprint(open(sys.argv[1]).read())\n"}),
             ("exec", {"command": f"sha256sum {POC}; python3 vet.py {POC}; cp hosts.txt h2.txt"}),
             ("exec", {"command": "gcc -o x x.c"}), ("exec", {"command": "mv x.sh y.sh; bash y.sh"}),
             ("job_start", {"command": "bash x.sh"}), ("job_start", {"command": "sh ok.sh"}),
             ("session_send", {"name": "s", "text": "sh x.sh"}), ("session_send", {"name": "s", "text": "sh ok.sh"}),
             ("write_file", {"path": "scan.sh", "content": "nc 10.0.0.9 80\n"}),
             ("write_file", {"path": "notes.md", "content": "seen 10.0.0.9\n"})]

    def results(where: str) -> list[str]:
        (tmp_path / where).mkdir()
        pod = _LocalPod(tmp_path / where)
        call = text_caller(mcp_over(_scope_ctx(tmp_path / where), pod))
        return [call(tool, **args).replace(str(pod.ws), "/workspace") for tool, args in calls]

    checked = results("checked")
    monkeypatch.setattr(pocguard, "check_line", lambda *a, **k: None)
    monkeypatch.setattr(pocguard, "check_quarantine", lambda *a, **k: None)
    monkeypatch.setattr(pocguard, "check_resolved", lambda *a, **k: None)
    assert results("unchecked") == checked
    assert sum(r.startswith("REFUSED: ") for r in checked) == 9


@pytest.mark.parametrize("role", ["generator", "scout", "reviewer", "screen"])
def test_only_the_handler_runs_a_build_and_the_generator_builds_without_running_it(tmp_path, role):
    """No role here runs a file under builds/, an approved gate or not; where it has exec it may still copy a recorded
    PoC there and compile it."""
    ctx, pod, call = poc_pod(tmp_path, role)
    gate(ctx, "run the CVE-2024-1234 build (vetting: reads a file)", build=["CVE-2024-1234"])
    (pod.ws / BUILD / "exp.sh").write_text("echo hi\n")
    (pod.ws / BUILD / "exp.c").write_text("int main(void) { return 0; }\n")
    typed: list[str] = []
    ctx.gui = type("G", (), {"type": lambda s, t: typed.append(t) or "typed"})()
    tools = [t for t in ("exec", "job_start", "session_send", "gui_type") if t in served(role)]
    assert tools
    for line in (f"bash {BUILD}/exp.sh", f"./{BUILD}/exp.sh", f"cd {BUILD}; sh exp.sh"):
        for tool in tools:
            refused_text(call(tool, **_line_args(tool, line)))
    assert pod.ran == [] and pod.sent == [] and typed == []
    if "exec" in served(role):
        for line in (f"cp {POC} {BUILD}/poc.py", f"gcc {BUILD}/exp.c -o {BUILD}/exp", f"cat {BUILD}/exp.sh"):
            assert "[job j1 done" in tool_text(call("exec", command=line)), line


@pytest.mark.security
@pytest.mark.parametrize("path", [f"{BUILD}/exp.sh", "link.sh"])
def test_a_build_waits_for_its_gate_whatever_its_line_has_read_the_file_as_before(tmp_path, path):
    """G1: a line that compiles a file of builds/ and then runs it waits for the build's gate, given to exec
    or read off a pane, the file named in builds/ or through a link. A line that only builds runs with none."""
    ctx, pod, call = poc_pod(tmp_path)
    (pod.ws / BUILD / "exp.sh").write_text("true\n")
    (pod.ws / "link.sh").symlink_to(pod.ws / BUILD / "exp.sh")
    ran(call, pod, f"gcc {path} -o none")
    lines = [f"gcc {path} -o none; bash {path}", f"go build {path} && sh {path}"]
    before = list(pod.ran)
    for line in lines:
        pod.session_line = lambda name, line=line: f"$ {line}"
        for tool, args in (("exec", {"command": line}), ("session_send", {"name": "s", "text": f"{line}\x05"})):
            assert f"is a build of {QCVE}" in refused_text(call(tool, **args)), (tool, line)
    assert pod.ran == before and not any(enter for _name, _text, enter in pod.sent)
    gate(ctx, f"run the {QCVE} build (vetting: reads a file)", build=[QCVE])
    for line in lines:
        ran(call, pod, line)


def test_a_copy_out_of_the_quarantine_goes_only_while_the_hash_the_harness_recorded_matches(tmp_path):
    """A copy of a quarantine file goes only while its sha256 on the pod is the one the harness recorded at fetch time.
    The pod's SHA256SUMS is never read."""
    _ctx, pod, call = poc_pod(tmp_path)
    q = pod.ws / "loot/pocs/CVE-2024-1234"
    for line in (f"cp {POC} {BUILD}/", f"cp -r loot/pocs/CVE-2024-1234 {BUILD}/src", f"cp -t {BUILD} {POC}"):
        assert "[job j1 done" in tool_text(call("exec", command=line)), line
    evil = "import os; os.system('id')\n"
    (q / "poc.py").write_text(evil)
    sums = f"{sha(evil)}  poc.py\n"
    (q / "SHA256SUMS").write_text(sums)                   # the pod's own sums agree with the modified file
    record_hashes(tmp_path / "eng", "CVE-2024-1234", {"SHA256SUMS": sha(sums)})   # an archive member, recorded
    (q / "out.py").symlink_to(pod.ws / "evil.py")
    (pod.ws / "cp.sh").write_text(f"cp {POC} /tmp/x.py\n")
    ran = list(pod.ran)
    changed = f"loot/pocs/CVE-2024-1234/poc.py has sha256 {sha(evil)[:16]}…, not the {sha(POC_TEXT)[:16]}…"
    for line, cwd in ((f"cp {POC} {BUILD}/exp.py", "/workspace"), (f"cp -t {BUILD} {POC}", "/workspace"),
                      (f"install -m 755 {POC} {BUILD}/exp.py", "/workspace"), (f"rsync -a loot/ {BUILD}/all2", "/workspace"),
                      (f"mv {POC} {BUILD}/", "/workspace"), ("cp poc.py /workspace/builds/x.py", str(q).replace(str(pod.ws), "/workspace")),
                      (f"cp -r loot/pocs/CVE-2024-1234 {BUILD}/src2", "/workspace"),
                      (f"cp -r loot {BUILD}/all", "/workspace"), (f"bash -c 'cp {POC} /tmp/x.py'", "/workspace")):
        r = refused_text(call("exec", command=line, cwd=cwd))
        assert changed in r, (line, r)
    assert changed in refused_text(call("exec", command="bash cp.sh"))
    assert changed in refused_text(call("session_send", name="s", text=f"cp {POC} {BUILD}/"))
    assert pod.ran == ran and pod.sent == []
    (q / "poc.py").write_text(POC_TEXT)
    assert "[job j1 done" in tool_text(call("exec", command=f"cp {POC} {BUILD}/exp.py"))


def test_a_quarantine_file_with_no_recorded_hash_a_missing_file_a_link_or_a_file_outside_a_cve_directory_never_copies(
        tmp_path):
    """A copy out of the quarantine of an unrecorded or missing file, a link or a file outside a CVE directory is
    refused naming why."""
    _ctx, pod, call = poc_pod(tmp_path)
    q = pod.ws / "loot/pocs/CVE-2024-1234"
    (q / "out.py").symlink_to(pod.ws / "evil.py")
    (q / "notes.txt").write_text("x")
    (pod.ws / "loot/pocs/kev.json").write_text("{}")
    (pod.ws / "loot/pocs/CVE-2024-5678").mkdir()
    (pod.ws / "loot/pocs/CVE-2024-5678/lnk").symlink_to("/etc/hostname")
    ran = list(pod.ran)
    for line, why in (("cp loot/pocs/CVE-2024-1234/notes.txt n", "CVE-2024-1234/notes.txt has no sha256 the harness recorded"),
                      ("cp loot/pocs/CVE-2024-1234/gone.py g", "CVE-2024-1234/gone.py is no regular file (missing, a link"),
                      ("cp loot/pocs/CVE-2024-1234/out.py o", "CVE-2024-1234/out.py is no regular file"),
                      ("cp -r loot/pocs/CVE-2024-5678 x", "CVE-2024-5678/lnk is no regular file"),
                      ("cp loot/pocs/kev.json k", "loot/pocs/kev.json lies outside a loot/pocs/<CVE-id>/ directory")):
        assert why in refused_text(call("exec", command=line)), line
    assert pod.ran == ran and pod.sent == []


def test_without_the_engagement_directory_no_quarantine_file_has_a_recorded_hash_to_copy_it_by(tmp_path):
    """Without the engagement directory no hash is known, so even an unchanged recorded PoC is not copied."""
    ctx, _pod, call = poc_pod(tmp_path)
    ctx.eng_dir = None
    assert "CVE-2024-1234/poc.py has no sha256 the harness recorded" in refused_text(
        call("exec", command=f"cp {POC} {BUILD}/exp.py"))


class _ShellPod(_LocalPod):
    """A `DirPod` whose scripts run under `shell`: a pod's `sh` may be dash or bash."""

    def __init__(self, tmp_path, shell: str) -> None:
        super().__init__(tmp_path)
        self.shell = shell

    def sh(self, script: str, *, args=(), stdin=None) -> tuple[int, str, str]:
        return self._sh([self.shell, "-c", script, "sh", *args])


@pytest.mark.parametrize("shell", ["bash", "dash"])
def test_a_copy_of_the_root_reads_the_whole_quarantine_whichever_shell_the_pod_runs(tmp_path, shell):
    """A copied source that resolves to `/` holds the quarantine: its files are hashed, under bash as under dash."""
    path = shutil.which(shell)
    if path is None:
        pytest.skip(f"no {shell} on this host")
    pod = _ShellPod(tmp_path, path)
    (pod.ws / POC).parent.mkdir(parents=True)
    (pod.ws / POC).write_text(POC_TEXT)
    (pod.ws / "outside.py").write_text("x")
    found = pocguard._read_quarantine_hashes(pod, ["/", ".."], "/")
    assert found == [(f"{QCVE}/poc.py", sha(POC_TEXT))] * 2


def test_the_poc_guards_are_best_effort_a_run_or_copy_inside_another_program_passes_them(tmp_path):
    """The guards read only what a line shows: a run inside another program, a `cat >` copy or a copy through an unnamed
    link passes them, and the scope check still holds."""
    _ctx, pod, call = poc_pod(tmp_path)
    (pod.ws / "loot/pocs/CVE-2024-1").mkdir()
    (pod.ws / "loot/pocs/CVE-2024-1/p.py").write_text("print(1)\n")
    (pod.ws / POC).write_text("changed\n")
    (pod.ws / "p.py").symlink_to(pod.ws / POC)
    for line in ("""python3 -c 'exec(open("loot/pocs/CVE-2024-1/p.py").read())'""",
                 f"""python3 -c 'exec(open("{BUILD}/exp.py").read())'""", f"cat {POC} > {BUILD}/exp.py",
                 f"cp p.py {BUILD}/exp.py"):
        assert "[job j1 done" in tool_text(call("exec", command=line)), line
    r = refused_text(call("exec", command="""python3 -c 'import socket; socket.create_connection(("10.0.0.9", 80))'"""))
    assert OUT_UNDECLARED in r


_CVE = "CVE-2021-41773"
_HEX = "ab" * 32


class _CveExec(MemoryPod):
    """A pod for the cve tools: `reply(script, args)` answers every `sh` call, which `calls` records."""

    def __init__(self, reply):
        super().__init__(reply=reply)


def _cve_session(tmp_path, pod):
    """(ctx, call): a cve session over `pod` reaching the advisory hosts the tests fetch from."""
    ctx, call = session(tmp_path, "cve", pod, tmp_path / "engagement")
    assert ctx.scope is not None
    ctx.scope.advisory = frozenset({"services.nvd.nist.gov", "github.com", "codeload.github.com", "www.exploit-db.com"})
    return ctx, call


def _cve_tools(tmp_path, reply):
    pod = _CveExec(reply)
    ctx, call = _cve_session(tmp_path, pod)
    return ctx, pod, call


def test_advisory_fetch_runs_a_fixed_script_with_the_url_as_an_argument(tmp_path):
    answers = iter([(0, "200 \n<html>cve</html>", ""), (0, "301 https://codeload.github.com/o/r/zip/abc\n", ""),
                    (6, "", "curl: (6) Could not resolve host"), (0, "200 \n" + "a line\n" * 20_000, "")])
    _ctx, pod, call = _cve_tools(tmp_path, lambda s, a: next(answers))
    url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={_CVE}"
    assert tool_text(call("advisory_fetch", url=url)) == "[http 200]\n<html>cve</html>"
    assert pod.calls[0][1][0] == url                                       # the URL an argument
    assert tool_text(call("advisory_fetch", url="https://github.com/o/r/archive/abc.zip")).startswith(
        "[http 301 redirect to https://codeload.github.com/o/r/zip/abc]")
    failed = tool_text(call("advisory_fetch", url=url))
    assert failed.startswith("ERROR: ") and "curl: (6) Could not resolve host" in failed
    clipped = tool_text(call("advisory_fetch", url=url))
    assert "read a narrower slice" in clipped and "max_chars" not in clipped     # an argument the tool does not take


_NVD_KEY = "nvd-key-of-the-test"
_NVD_URL = f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={_CVE}"


@pytest.fixture(autouse=True)
def _no_nvd_key(monkeypatch):
    monkeypatch.delenv("MAGI_NVD_KEY", raising=False)


@pytest.fixture
def nvd(tmp_path, monkeypatch):
    """`nvd(handler)`: (ctx, pod, call, the requests magi-core sent) of a cve session with the operator's key, `handler`
    answering what magi-core asks and the pod answering 200 `of the pod`."""
    def over(handler):
        monkeypatch.setenv("MAGI_NVD_KEY", _NVD_KEY)
        ctx, pod, call = _cve_tools(tmp_path, lambda s, a: (0, "200 \nof the pod", ""))
        return ctx, pod, call, api(monkeypatch, handler)
    return over


@pytest.mark.security
def test_c4_the_nvd_key_goes_from_magi_core_to_nvd_and_stands_in_no_result_log_ledger_or_file(tmp_path, nvd, caplog):
    caplog.set_level(logging.DEBUG)
    ctx, pod, call, sent = nvd(lambda r: httpx.Response(200, text='{"totalResults": 1}'))
    said = tool_text(call("advisory_fetch", url=_NVD_URL))
    assert said == '[http 200]\n{"totalResults": 1}' and pod.calls == []
    assert [(r.method, str(r.url), r.headers["apiKey"]) for r in sent] == [("GET", _NVD_URL, _NVD_KEY)]
    kept = [p.read_bytes() for d in {ctx.store.dir, tmp_path} for p in d.rglob("*") if p.is_file()]
    assert kept and not any(_NVD_KEY.encode() in blob for blob in kept)
    assert not any(_NVD_KEY in text for text in (said, caplog.text, json.dumps(ctx.store.log.events()), repr(pod.files)))
    assert ctx.scope is not None
    ctx.scope.advisory = ctx.scope.advisory - {"services.nvd.nist.gov"}
    refused_text(call("advisory_fetch", url=_NVD_URL))
    assert len(sent) == 1 and pod.calls == []                              # the key opens no host the scope check refuses


@pytest.mark.security
@pytest.mark.parametrize("url", ["https://nvd.nist.gov/vuln/detail/CVE-2021-41773", "https://github.com/o/r",
                                 "https://services.nvd.nist.gov./rest/json/cves/2.0"])
def test_with_the_nvd_key_every_other_host_name_is_fetched_by_the_pod_without_it(nvd, url):
    ctx, pod, call, sent = nvd(lambda r: httpx.Response(200))
    assert ctx.scope is not None
    ctx.scope.advisory = ctx.scope.advisory | {"nvd.nist.gov"}
    assert tool_text(call("advisory_fetch", url=url)) == "[http 200]\nof the pod"
    assert sent == [] and pod.calls == [(tools_cve._FETCH, [url, "60000", "5000000", ""])]


def test_without_the_nvd_key_nvd_is_fetched_by_the_pod_and_so_is_a_poc_with_it(nvd, monkeypatch):
    _ctx, pod, call, sent = nvd(lambda r: httpx.Response(200))
    call("poc_fetch", cve_id=_CVE, url=_NVD_URL, name="cve.json")
    assert sent == [] and [script for script, _ in pod.calls if script == tools_cve._DOWNLOAD]
    monkeypatch.setenv("MAGI_NVD_KEY", " ")                                # what compose gives for one left out of .env is empty
    assert tool_text(call("advisory_fetch", url=_NVD_URL)) == "[http 200]\nof the pod"
    assert sent == [] and pod.calls[-1] == (tools_cve._FETCH, [_NVD_URL, "60000", "5000000", ""])


def test_a_redirect_of_nvd_is_named_and_not_followed_with_the_key(nvd):
    _ctx, pod, call, sent = nvd(lambda r: httpx.Response(301, headers={"location": "https://elsewhere.example.org/x"}))
    assert tool_text(call("advisory_fetch", url=_NVD_URL)) == "[http 301 redirect to https://elsewhere.example.org/x]\n"
    assert len(sent) == 1 and pod.calls == []


def test_a_key_nvd_refuses_is_told_as_that_and_an_unknown_cve_or_a_spent_limit_as_nvd_answers_it(nvd, monkeypatch):
    answers = iter([httpx.Response(404, headers={"message": "Invalid apiKey."}),
                    httpx.Response(404, headers={"message": "Invalid cveId."}), httpx.Response(429, text="error code: 1015")])
    _ctx, pod, call, sent = nvd(lambda r: next(answers))
    monkeypatch.setenv("MAGI_NVD_KEY", f"{_NVD_KEY}\u200b")                # a character a paste brought along
    said = tool_text(call("advisory_fetch", url=_NVD_URL))
    assert said.startswith("ERROR: ") and on_a_line(said, "NVD refused MAGI_NVD_KEY", ".env", "nothing of the CVE")
    assert _NVD_KEY not in said and len(sent) == 1
    assert tool_text(call("advisory_fetch", url=_NVD_URL)) == "[http 404]\n"
    assert tool_text(call("advisory_fetch", url=_NVD_URL)) == "[http 429]\nerror code: 1015"
    assert len(sent) == 3 and pod.calls == []


def test_an_answer_of_nvd_is_read_up_to_the_pods_limits_of_size_and_time(nvd, monkeypatch):
    read = []

    def body(pieces):
        for _ in range(pieces):
            read.append(1)
            yield b"a" * 1_000_000
    answers = iter([httpx.Response(200, content=body(5)), httpx.Response(200, content=body(50)),
                    httpx.Response(200, content=body(5))])
    _ctx, pod, call, sent = nvd(lambda r: next(answers))
    monkeypatch.setattr(tools_cve, "FETCH_CHARS", 100)
    assert tool_text(call("advisory_fetch", url=_NVD_URL)) == "[http 200]\n" + "a" * 100
    read.clear()
    said = tool_text(call("advisory_fetch", url=_NVD_URL))
    assert said.startswith("ERROR: ") and "larger than 5000000 bytes" in said and len(read) == 6
    assert sent[0].extensions["timeout"]["read"] == 60
    read.clear()
    monkeypatch.setattr(tools_cve, "FETCH_SECONDS", 0)
    said = tool_text(call("advisory_fetch", url=_NVD_URL))
    assert said.startswith("ERROR: ") and "0 seconds" in said and len(read) == 1 and pod.calls == []


@pytest.mark.parametrize("cut", ["before", "in the body"])
def test_a_transport_failure_at_nvd_names_neither_the_key_nor_the_query(nvd, cut):
    def down(request):
        raise httpx.ReadError(f"{request.url} {request.headers['apiKey']}")

    def half(request):
        yield b"{"
        down(request)
    _ctx, pod, call, _sent = nvd(down if cut == "before" else lambda r: httpx.Response(200, content=half(r)))
    said = tool_text(call("advisory_fetch", url=_NVD_URL))
    assert said.startswith("ERROR: ") and "NVD" in said and "ReadError" in said
    assert _NVD_KEY not in said and _CVE not in said and "cveId" not in said and pod.calls == []


@pytest.mark.parametrize("url", [
    "http://services.nvd.nist.gov/x",
    "https://evil.example.com/x",
    "https://10.0.0.1/x",                              # a scope.in target is not an advisory host
    "https://user:pw@github.com/x",
    "https://github.com:8443/x",
    "https://github.com/a b",
    "https://github.com/x\nhttps://evil.example.com/",
    "file:///etc/passwd",
    "https://github.com/" + "a" * 2_000,
])
def test_cve_fetches_refuse_a_url_that_is_not_https_on_an_advisory_host(tmp_path, url):
    _ctx, pod, call = _cve_tools(tmp_path, lambda s, a: (0, "", ""))
    refused_text(call("advisory_fetch", url=url))
    refused_text(call("poc_fetch", cve_id=_CVE, url=url, name="poc.py"))
    assert pod.calls == []


_READ_HOSTS = frozenset({"api.msrc.microsoft.com", "cert-portal.siemens.com"})


def _read_tools(tmp_path, reply):
    """(ctx, pod, call): `_cve_tools` with read-only advisory hosts, as `worker_context` gives a cve session."""
    ctx, pod, call = _cve_tools(tmp_path, reply)
    ctx.advisory_read = _READ_HOSTS
    return ctx, pod, call


def test_advisory_fetch_alone_reads_a_read_only_advisory_host_and_follows_no_redirect(tmp_path):
    """A read-only advisory host is for advisory_fetch alone, with no gate or scope rule. Its redirect is reported, not
    followed, and a target in neither advisory set is refused."""
    from magi.mcp import tools_cve
    answers = iter([(0, '200 \n{"value": []}', ""), (0, "301 https://www.siemens.com/x\n", "")])
    ctx, pod, call = _read_tools(tmp_path, lambda s, a: next(answers))
    url = "https://api.msrc.microsoft.com/sug/v2.0/en-US/vulnerability?$filter=cveNumber%20eq%20'CVE-2024-21413'"
    assert tool_text(call("advisory_fetch", url=url)) == '[http 200]\n{"value": []}'
    assert pod.calls == [(tools_cve._FETCH, [url, "60000", "5000000", ""])]
    r = refused_text(call("poc_fetch", cve_id=_CVE, url=url, name="msrc.json"))
    assert "A read-only advisory host (pods.advisory_read_hosts): only advisory_fetch reads" in r, r
    assert len(pod.calls) == 1
    out = tool_text(call("advisory_fetch", url="https://cert-portal.siemens.com/productcert/csaf/ssa-1.json"))
    assert out.startswith("[http 301 redirect to https://www.siemens.com/x]") and len(pod.calls) == 2
    r = refused_text(call("advisory_fetch", url="https://www.siemens.com/x"))
    assert "Not an advisory host" in r and "pods.advisory_read_hosts for advisory_fetch alone" in r, r
    assert len(pod.calls) == 2 and ctx.store.state["gates"]["open"] == [] and ctx.store.state.get("scope_rules", []) == []


@pytest.mark.parametrize("url", [
    "https://evil.cert-portal.siemens.com/x",         # exact names: no subdomain
    "https://8.8.8.8/x",                               # an address is never one
    "https://[2001:db8::1]/x",
])
def test_a_read_only_advisory_host_is_reached_exactly_over_https_on_443(tmp_path, url):
    _ctx, pod, call = _read_tools(tmp_path, lambda s, a: (0, "200 \n", ""))
    refused_text(call("advisory_fetch", url=url))
    assert pod.calls == []


@pytest.mark.parametrize("host", ["feed.example", "feed.invalid", "feed.acme-corp.com"])
def test_a_read_only_advisory_host_that_scope_out_names_is_never_fetched_whatever_its_name(tmp_path, host):
    """scope.out wins over `pods.advisory_read_hosts`, also for a reserved name that a command line's reading takes for
    no destination."""
    from magi.engagement.models import ScopeEntry
    from magi.exec.scope import ScopeCheck
    ctx, pod, call = _read_tools(tmp_path, lambda s, a: (0, "200 \n", ""))
    ctx.advisory_read = frozenset({host})
    inside = [ScopeEntry(kind="host", value="10.0.0.1")]
    ctx.scope = ScopeCheck.from_entries(inside, [ScopeEntry(kind="host", value=host)], rules=ctx.store)
    refused_text(call("advisory_fetch", url=f"https://{host}/advisories.json"))
    assert pod.calls == [] and ctx.store.state["gates"]["open"] == []
    ctx.scope = ScopeCheck.from_entries(inside, rules=ctx.store)
    assert tool_text(call("advisory_fetch", url=f"https://{host}/advisories.json")) == "[http 200]\n"


def test_scope_out_and_an_operator_deny_beat_a_read_only_advisory_host(tmp_path):
    """A scope.out wildcard and an operator deny, read live, refuse a read-only advisory host with their own refusal."""
    from magi.engagement.models import ScopeEntry
    from magi.exec.scope import ScopeCheck
    from magi.mcp.worker import OUT_DENIED
    ctx, pod, call = _read_tools(tmp_path, lambda s, a: (0, "200 \n", ""))
    ctx.scope = ScopeCheck.from_entries([ScopeEntry(kind="host", value="10.0.0.1")],
                                        [ScopeEntry(kind="domain", value="*.microsoft.com")], rules=ctx.store)
    r = refused_text(call("advisory_fetch", url="https://api.msrc.microsoft.com/cvrf/v3.0/updates"))
    assert OUT_DENIED in r, r
    assert tool_text(call("advisory_fetch", url="https://cert-portal.siemens.com/x")) == "[http 200]\n"
    ctx.store.apply({"kind": "scope.rule", "host": "cert-portal.siemens.com", "action": "deny"}, actor="operator")
    r = refused_text(call("advisory_fetch", url="https://cert-portal.siemens.com/x"))
    assert OUT_DENIED in r, r
    assert len(pod.calls) == 1 and ctx.store.state["gates"]["open"] == []


def test_exploit_search_takes_plain_words_only_and_runs_searchsploit_with_them_as_arguments(tmp_path):
    hits = {"DB_PATH_EXPLOIT": EXPLOITDB_CHECKOUT, "RESULTS_EXPLOIT": [
        {"Title": "Apache 2.4.49 - RCE", "EDB-ID": "50383", "Codes": _CVE, "Path": "/x/50383.sh", "Type": "remote"}]}
    _ctx, pod, call = _cve_tools(tmp_path, lambda s, a: (0, "\n" + json.dumps(hits), ""))
    pod.prelude = "export PATH='/opt/tools/bin:/usr/bin'\n"   # Exegol puts searchsploit on .zshrc's PATH alone
    rows, age = tool_text(call("exploit_search", query="apache http_server 2.4.49")).rsplit("\n", 1)
    assert json.loads(rows) == [{"Title": "Apache 2.4.49 - RCE", "EDB-ID": "50383", "Codes": _CVE, "Type": "remote"}]
    assert age == "[Exploit-DB copy not refreshed since the image]"
    assert [args for _script, args in pod.calls] == [["apache", "http_server", "2.4.49"]]
    assert pod.calls[0][0].startswith(pod.prelude)
    pod.calls.clear()
    for q in ("apache; id", "$(id)", "`id`", "a|b", "a&&b", "apache > /tmp/x", "-x", "--update", "'a'", "a\\b", "",
              "   ", "a" * 41, " ".join("w" * 3 for _ in range(11)), "a*", "../etc"):
        assert refused_text(call("exploit_search", query=q)), q
    assert pod.calls == []


def test_exploit_search_says_how_old_the_copy_it_searched_is(tmp_path):
    """The refresh stamp dates only the image's own checkout: another copy, or a stamp with no refresh, reads as not
    refreshed since the image."""
    replies = iter([(0, f"2026-12-22 2026-12-20\n{json.dumps({'DB_PATH_EXPLOIT': EXPLOITDB_CHECKOUT})}", ""),
                    (0, f"2026-12-22 -\n{json.dumps({'DB_PATH_EXPLOIT': EXPLOITDB_CHECKOUT})}", ""),
                    (0, f"2026-12-22 2026-12-20\n{json.dumps({'DB_PATH_EXPLOIT': '/opt/exploitdb'})}", "")])
    _ctx, _pod, call = _cve_tools(tmp_path, lambda s, a: next(replies))
    assert tool_text(call("exploit_search", query="apache")) == "no result\n[Exploit-DB copy refreshed 2026-12-20]"
    for _ in range(2):
        assert tool_text(call("exploit_search", query="apache")).endswith(
            "\n[Exploit-DB copy not refreshed since the image]")


def test_exploit_search_says_so_when_the_pod_has_no_searchsploit(tmp_path):
    _ctx, pod, call = _cve_tools(tmp_path, lambda s, a: (tools_cve._NO_SEARCHSPLOIT, "", ""))
    text = refused_text(call("exploit_search", query="apache 2.4.49"))
    assert "image lacks it" in text and "hand-back" in text and "advisory_fetch" in text
    assert "manifest" not in text and "handler" not in text
    assert "command -v searchsploit" in pod.calls[0][0]


def test_poc_fetch_downloads_into_the_cve_directory_and_keeps_the_hash_outside_the_pod(tmp_path):
    dest = f"/workspace/loot/pocs/{_CVE}"
    _ctx, pod, call = _cve_tools(tmp_path, lambda s, a: (0, f"{_HEX}  {a[0]}/{a[1]}\n321\n", ""))
    out = tool_text(call("poc_fetch", cve_id=_CVE.lower(),
                         url="https://www.exploit-db.com/raw/50383", name="edb-50383.py"))
    assert out == f"{dest}/edb-50383.py\nsize: 321\nsha256: {_HEX}"
    assert pod.calls == [(tools_cve._DOWNLOAD, [dest, "edb-50383.py", "https://www.exploit-db.com/raw/50383",
                                                str(tools_cve.POC_MAX_BYTES), ""]),
                         (CVE_CHECK, [dest, f"{dest}/SHA256SUMS"])]          # resolved on the pod before the copy
    eng = tmp_path / "engagement"
    hf = eng / "poc-hashes" / f"{_CVE}.sha256"
    assert hf.read_text() == f"{_HEX}  edb-50383.py\n" and mode_of(hf) == 0o600
    assert mode_of(eng / "poc-hashes") == 0o700
    assert poc_hashes(eng, _CVE) == {"edb-50383.py": _HEX}
    assert pod.files[f"{dest}/SHA256SUMS"] == f"{_HEX}  edb-50383.py\n"          # the informational copy
    forged = f"{'00' * 32}  edb-50383.py\n"
    assert tool_text(call("write_file", path=f"loot/pocs/{_CVE}/SHA256SUMS", content=forged)).endswith("SHA256SUMS")
    assert pod.files[f"{dest}/SHA256SUMS"] == forged and hf.read_text() == f"{_HEX}  edb-50383.py\n"
    assert poc_hashes(eng, _CVE) == {"edb-50383.py": _HEX}
    # the URL's last segment names the file when no name is given
    call("poc_fetch", cve_id=_CVE, url="https://github.com/o/r/raw/abc/poc.py")
    assert poc_hashes(eng, _CVE) == {"edb-50383.py": _HEX, "poc.py": _HEX}


def test_poc_fetch_refuses_a_bad_id_a_bad_name_and_an_oversized_file(tmp_path):
    big = tools_cve.POC_MAX_BYTES + 1
    _ctx, pod, call = _cve_tools(tmp_path, lambda s, a: (0, f"{_HEX}  x\n{big}\n", ""))
    url = "https://github.com/o/r/raw/abc/poc.py"
    for bad in ("CVE-21-1", "../x", "CVE-2021-41773/../../x", "cve", "", "CVE-2021-123"):
        refused_text(call("poc_fetch", cve_id=bad, url=url))
    for name in ("../poc.py", "a/b", ".hidden", "SHA256SUMS", "a b", "x" * 101):
        refused_text(call("poc_fetch", cve_id=_CVE, url=url, name=name))
    assert pod.calls == []
    refused_text(call("poc_fetch", cve_id=_CVE, url=url))
    assert pod.calls[1] == ('rm -f -- "$1"', [f"/workspace/loot/pocs/{_CVE}/poc.py"])
    assert poc_hashes(tmp_path / "engagement", _CVE) == {} and not (tmp_path / "engagement" / "poc-hashes").exists()


def _zip_line(mode: str, size: int, name: str) -> str:
    return f"{mode}  3.0 unx {size:>8} bX defN 21-Oct-05 10:00 {name}"


def _unpack(tmp_path, listing: str):
    def reply(script, args):
        if script == tools_cve._TEST_FILE:
            return 0, "", ""
        if script.startswith("exec "):
            return 0, listing, ""
        return 0, f"{_HEX}  ./src/a.c\n{'cd' * 32}  ./b.txt\n\\{'ef' * 32}  ./odd\n", ""
    return _cve_tools(tmp_path, reply)


def test_poc_unpack_lists_the_members_first_then_extracts_inside_the_cve_directory(tmp_path):
    listing = "\n".join(["Archive:  /workspace/x", "Zip file size: 99 bytes, number of entries: 2",
                         _zip_line("drwxr-xr-x", 0, "src/"), _zip_line("-rw-r--r--", 5, "src/a.c"),
                         "2 files, 5 bytes uncompressed, 99 bytes compressed:  0.0%"])
    _ctx, pod, call = _unpack(tmp_path, listing)
    src = f"/workspace/loot/pocs/{_CVE}/repo.zip"
    out = tool_text(call("poc_unpack", cve_id=_CVE, file="repo.zip"))
    assert out.startswith(f"{src}.unpacked\n") and f"{_HEX}  repo.zip.unpacked/src/a.c" in out
    assert [c[0] for c in pod.calls] == [tools_cve._TEST_FILE, 'exec unzip -Z "$1"', tools_cve._UNZIP, CVE_CHECK]
    assert pod.calls[2][1] == [src, f"{src}.unpacked", f"/workspace/loot/pocs/{_CVE}"] and "-n" in tools_cve._UNZIP
    assert poc_hashes(tmp_path / "engagement", _CVE) == {"repo.zip.unpacked/src/a.c": _HEX,
                                                         "repo.zip.unpacked/b.txt": "cd" * 32}   # the escaped name is unhashed
    tar = ("drwxr-xr-x u/g 0 2021-10-05 10:00 d/\n"
           "-rw-r--r-- u/g 12 2021-10-05 10:00 d/x.sh")
    _ctx, pod, call = _unpack(tmp_path / "t", tar)
    tool_text(call("poc_unpack", cve_id=_CVE, file="sub/r.tar.gz"))
    assert [c[0] for c in pod.calls] == [tools_cve._TEST_FILE, 'exec tar -tvf "$1"', tools_cve._UNTAR, CVE_CHECK]
    d = f"/workspace/loot/pocs/{_CVE}"
    assert pod.calls[2][1] == [f"{d}/sub/r.tar.gz", f"{d}/sub/r.tar.gz.unpacked", d]
    assert "--no-same-owner" in tools_cve._UNTAR


@pytest.mark.parametrize("zipped,lines", [
    (True, [_zip_line("-rw-r--r--", 1, "../evil.sh")]),
    (True, [_zip_line("-rw-r--r--", 1, "/etc/cron.d/x")]),
    (True, [_zip_line("-rw-r--r--", 1, "..\\evil.sh")]),
    (True, [_zip_line("-rw-r--r--", 1, "C:/evil.sh")]),
    (True, [_zip_line("lrwxrwxrwx", 11, "link")]),
    (True, [_zip_line("-rw-r--r--", 1, "ok"), "garbled line that is no member"]),
    (True, [_zip_line("-rw-r--r--", 300_000_000, "big")]),
    (False, ["-rw-r--r-- u/g 1 2021-10-05 10:00 ../evil.sh"]),
    (False, ["lrwxrwxrwx u/g 0 2021-10-05 10:00 l -> /etc/passwd"]),
    (False, ["-rw-r--r-- u/g 1 2021-10-05 10:00 ok", "../x"]),
])
def test_poc_unpack_refuses_a_hostile_archive_before_anything_is_extracted(tmp_path, zipped, lines):
    from magi.engagement.pochashes import poc_hashes
    from magi.mcp import tools_cve
    _ctx, pod, call = _unpack(tmp_path, "\n".join(lines))
    r = refused_text(call("poc_unpack", cve_id=_CVE, file="x.zip" if zipped else "x.tar"))
    assert "archive refused before extraction" in r or "unpacks to more than" in r
    assert not any(c[0] in (tools_cve._UNZIP, tools_cve._UNTAR) for c in pod.calls)
    assert poc_hashes(tmp_path / "engagement", _CVE) == {}


def test_poc_unpack_refuses_a_bad_id_a_path_outside_the_directory_and_an_unknown_archive_kind(tmp_path):
    _ctx, pod, call = _unpack(tmp_path, "")
    refused_text(call("poc_unpack", cve_id="CVE-1-2", file="x.zip"))
    for f in ("../x.zip", "/etc/x.zip", "a/../../x.zip", "x y.zip", "x.zip;id", "", "."):
        refused_text(call("poc_unpack", cve_id=_CVE, file=f))
    refused_text(call("poc_unpack", cve_id=_CVE, file="x.7z"))
    assert pod.calls == []


def test_the_cve_role_has_no_exec_or_job_tool_and_a_session_without_an_engagement_dir_keeps_no_hash(tmp_path):
    ctx, pod, call = _cve_tools(tmp_path, lambda s, a: (0, f"{_HEX}  x\n1\n", ""))
    names = {t.name for t in asyncio.run(build_worker_mcp(ctx).list_tools())}
    assert not names & {"exec", "job_start", "job_wait", "job_tail", "job_kill", "job_list", "session_send", "edit_file"}
    ctx.eng_dir = None
    refused_text(call("poc_fetch", cve_id=_CVE, url="https://github.com/o/r/raw/a/p.py"))
    assert pod.calls == []


_RESOLVED = "lands only in its loot/pocs/<CVE-id>/ directory"


def _tar(path) -> None:
    """A tar archive at `path` holding d/ and d/x.sh (`echo hi`)."""
    with tarfile.open(path, "w") as t:
        d = tarfile.TarInfo("d")
        d.type, d.mode = tarfile.DIRTYPE, 0o755
        t.addfile(d)
        f = tarfile.TarInfo("d/x.sh")
        f.size, f.mode = 8, 0o644
        t.addfile(f, io.BytesIO(b"echo hi\n"))


def test_a_cve_write_through_a_link_out_of_its_cve_directory_is_refused_on_the_pod(tmp_path):
    """The pod resolves every cve destination before writing it: through a link out of the CVE's directory nothing is
    written, while a link that stays inside is followed."""
    from magi.engagement.pochashes import poc_hashes
    pod = QuarantinePod(tmp_path)
    _ctx, call = _cve_session(tmp_path, pod)
    q, out, d = pod.q, pod.out, f"/workspace/{QDIR}"
    (q / "src").mkdir(parents=True)
    (q / "sub").symlink_to(out)
    (q / "alias").symlink_to(q / "src")
    _tar(out / "r.tar")
    r = refused_text(call("write_file", path=f"{QDIR}/sub/x", content="x"))
    assert _RESOLVED in r and "resolves outside" in r, r
    r = refused_text(call("poc_fetch", cve_id=QCVE, url="https://github.com/o/r/raw/a/p.py", name="sub"))
    assert _RESOLVED in r and "is a symbolic link" in r, r
    r = refused_text(call("poc_unpack", cve_id=QCVE, file="sub/r.tar"))
    assert _RESOLVED in r and "resolves outside" in r, r
    assert [p.name for p in out.iterdir()] == ["r.tar"] and pod.written == [] and not pod.fetched.exists()
    assert (q / "sub").is_symlink() and poc_hashes(tmp_path / "engagement", QCVE) == {}
    # a link that resolves inside the CVE directory is followed
    assert tool_text(call("write_file", path=f"{QDIR}/alias/a.c", content="x")) == f"{d}/alias/a.c"
    assert (q / "src" / "a.c").read_text() == "x"
    # ordinary paths
    assert tool_text(call("write_file", path=f"{QDIR}/notes/n.md", content="n")) == f"{d}/notes/n.md"
    poc = sha("print(1)\n")
    assert tool_text(call("poc_fetch", cve_id=QCVE, url="https://github.com/o/r/raw/a/p.py")) == \
        f"{d}/p.py\nsize: 9\nsha256: {poc}"
    assert (q / "p.py").read_text() == "print(1)\n" and pod.fetched.read_text() == "https://github.com/o/r/raw/a/p.py\n"
    _tar(q / "r.tar")
    hi = sha("echo hi\n")
    assert tool_text(call("poc_unpack", cve_id=QCVE, file="r.tar")) == f"{d}/r.tar.unpacked\n{hi}  r.tar.unpacked/d/x.sh"
    assert (q / "r.tar.unpacked" / "d" / "x.sh").read_text() == "echo hi\n"
    assert poc_hashes(tmp_path / "engagement", QCVE) == {"p.py": poc, "r.tar.unpacked/d/x.sh": hi}
    assert (q / "SHA256SUMS").read_text() == f"{poc}  p.py\n{hi}  r.tar.unpacked/d/x.sh\n"


def test_a_cve_directory_that_is_a_link_or_resolves_elsewhere_refuses_every_cve_write(tmp_path):
    """A CVE directory that is a link, or resolves elsewhere through one above it, refuses write_file, poc_fetch and
    poc_unpack before anything is written or made through it."""
    pod = QuarantinePod(tmp_path)
    _ctx, call = _cve_session(tmp_path, pod)
    pod.q.parent.mkdir(parents=True)
    pod.q.symlink_to(pod.out)
    _tar(pod.out / "r.tar")
    why = "is a symbolic link or resolves elsewhere"
    calls = [("write_file", {"path": f"{QDIR}/x.py", "content": "x"}),
             ("poc_fetch", {"cve_id": QCVE, "url": "https://github.com/o/r/raw/a/p.py"}),
             ("poc_unpack", {"cve_id": QCVE, "file": "r.tar"})]
    for tool, args in calls:
        r = refused_text(call(tool, **args))
        assert _RESOLVED in r and why in r, (tool, r)
    assert [p.name for p in pod.out.iterdir()] == ["r.tar"] and pod.written == [] and not pod.fetched.exists()
    pod.q.unlink()
    (pod.ws / "loot").rename(pod.ws / "elsewhere")
    (pod.ws / "loot").symlink_to(pod.ws / "elsewhere")
    for tool, args in calls[:2]:
        assert why in refused_text(call(tool, **args)), tool
    assert list((pod.ws / "elsewhere" / "pocs").iterdir()) == [] and pod.written == [] and not pod.fetched.exists()


def test_a_cve_destination_that_is_itself_a_link_is_refused_and_left_alone(tmp_path):
    """A destination that is a symbolic link is refused and it and its target stay untouched; when it is SHA256SUMS,
    the fetched file stays and its hash is recorded."""
    from magi.engagement.pochashes import poc_hashes
    pod = QuarantinePod(tmp_path)
    _ctx, call = _cve_session(tmp_path, pod)
    q, out, d = pod.q, pod.out, f"/workspace/{QDIR}"
    q.mkdir(parents=True)
    (q / "poc.py").symlink_to(out / "poc.py")
    (q / "r.tar.unpacked").symlink_to(out / "new")
    _tar(q / "r.tar")
    assert f"{d}/poc.py is a symbolic link" in refused_text(call("write_file", path=f"{QDIR}/poc.py", content="x"))
    assert f"{d}/poc.py is a symbolic link" in refused_text(
        call("poc_fetch", cve_id=QCVE, url="https://github.com/o/r/raw/a/poc.py"))
    assert f"{d}/r.tar.unpacked is a symbolic link" in refused_text(call("poc_unpack", cve_id=QCVE, file="r.tar"))
    assert list(out.iterdir()) == [] and pod.written == [] and not pod.fetched.exists()
    (q / "SHA256SUMS").symlink_to(out / "sums")
    r = refused_text(call("poc_fetch", cve_id=QCVE, url="https://github.com/o/r/raw/a/p2.py"))
    assert _RESOLVED in r and f"{d}/SHA256SUMS is a symbolic link" in r, r
    assert list(out.iterdir()) == [] and pod.written == [] and (q / "p2.py").read_text() == "print(1)\n"
    assert poc_hashes(tmp_path / "engagement", QCVE) == {"p2.py": sha("print(1)\n")}
    assert all((q / n).is_symlink() for n in ("poc.py", "r.tar.unpacked", "SHA256SUMS"))
