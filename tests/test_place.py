"""Where a worker's line runs (`mcp/place.py`; rules/core.md §3): which lines name the taken tree, and the exec,
job and terminal tools over a pod and a side container that are two exec services of this host, told by `$WHERE`."""
import json
import re
import shutil
from collections.abc import Callable, Iterator
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any

import pytest
from fixtures.fake_docker import Bound, FakeDocker
from fixtures.pod import LocalPod, local_pod, needs
from fixtures.wait import until
from fixtures.worker import mcp_over, scope_ctx, text_caller

from magi.engagement.models import Roe, Window
from magi.exec import side as SD
from magi.exec.extract.walk import walk
from magi.exec.service import ExecError
from magi.mcp import place
from magi.mcp.registry import TOOLS
from magi.mcp.results import shape
from magi.mcp.worker import WorkerContext, make_exec

WS = "/workspace"


@pytest.mark.security
@pytest.mark.parametrize("line", [
    "git -C taken/portal/portal-git checkout .", "cd taken/portal/portal-git && python manage.py test", "cd taken && make",
    "bash -c 'cd taken; make'", "echo $(cat taken/h/x)", "X=taken/h; sh $X/run", "sh $W/taken/run", '"$W"/taken/run', 'sh ta""ken/h/run',
    "python3 -c 'import joblib; joblib.load(\"taken/h/model\")'", "cat < taken/h/a", "sh /workspace/./taken/h/run",
    "cd evidence; sh ../taken/run", "trufflehog filesystem /workspace/taken/portal", "tar xzf taken/h/a.tgz -C taken/h",
    "cp taken/h/a evidence/ && sh taken/h/b", "curl -o taken/h/x https://a.example/c && unzip taken/h/x -d taken/h",
    "find taken -name .git -execdir git status ';'", "find taken -name '*.zip' | xargs -n1 unzip -o",
    "ln -s /workspace/taken/h/repo /tmp/r", "cat > /tmp/x.sh <<'EOF'\nsh taken/h/run\nEOF", "mv taken/h/a taken/h/b; sh taken/h/b"])
def test_a_line_that_names_a_path_of_the_taken_tree_runs_apart(line):
    assert place.names_taken(walk(line), WS)


@pytest.mark.parametrize("line", [
    # the path is only written, or only copied from
    "mv tmp/portal-git taken/portal/", "mv tmp/portal-git taken", "curl -s https://a.example/c -o taken/h/x.zip",
    "mkdir -p taken/h && curl -s https://a.example/x > taken/h/x", "wget -P taken/h https://a.example/x",
    "timeout 60 curl -otaken/h/a https://a.example", "cat > taken/h/x.py <<'EOF'\nprint(1)\nEOF",
    "cp taken/portal/deploy/id_ed25519 evidence/portal-deploy.key", "cp taken/h/{a,b} evidence/",
    "cd /workspace/evidence && cp ../taken/h/x .", "git clone --no-checkout https://a.example/x.git tmp/x && mv tmp/x taken/h/",
    # it names none
    "grep -i 'already taken' notes.md", "grep taken notes.md", "echo seat taken", "curl https://h.example/taken/x",
    "curl 'https://h.example/api/taken/1' -o out", "ls evidence/taken/x", "echo mistaken/x", "ls loot/taken-old/x"])
def test_a_line_that_only_writes_a_taken_path_or_copies_from_it_or_names_none_stays_in_the_pod(line):
    assert not place.names_taken(walk(line), WS)


def test_a_relative_path_is_read_from_where_the_line_starts():
    assert place.names_taken(walk("sh ../taken/run"), f"{WS}/loot") and not place.names_taken(walk("sh taken/run"), f"{WS}/loot")
    assert place.names_taken(walk("sh taken/run"), None)             # a terminal, whose directory nothing says


def _refused(said: str) -> str:
    assert said.startswith("REFUSED:")
    return said


class Two(SimpleNamespace):
    ctx: WorkerContext
    call: Callable[..., str]
    pod: LocalPod
    docker: FakeDocker
    ran: list[str]


@pytest.fixture
def two(monkeypatch, tmp_path) -> Iterator[Two]:
    """A handler over a pod and its side container, both on one workspace of this host; `ran` holds which of them each
    script of the harness went to."""
    pod = local_pod(monkeypatch, tmp_path)
    monkeypatch.setattr(SD, "WORKSPACE", pod.workspace)
    monkeypatch.setattr(SD, "TAKEN", f"{pod.workspace}/taken")
    ctx, docker, ran = scope_ctx(tmp_path), FakeDocker(), []
    name = f"magi-side-{ctx.slug}"
    side = Bound(docker, name, {SD.TAKEN: (SD.TAKEN, True)}, "running")
    side.attrs["HostConfig"] = {"NetworkMode": "none", "CapDrop": ["ALL"], "SecurityOpt": ["no-new-privileges"], "PidsLimit": 9}
    docker.by_name[name] = side

    def service(where: str, container: str, **kw: Any):
        svc = pod.adopt(make_exec(ctx.store, container, client=docker, **kw))
        svc.shell_env_prelude = lambda: f"export WHERE={where}\n"

        def sh(script: str, **args: Any) -> tuple[int, str, str]:
            ran.append(where)
            return pod.sh(script, **args)
        svc.sh = sh
        return svc
    ctx.aside = service("side", name, named=SD.as_pod_names)
    call = text_caller(mcp_over(ctx, service("pod", "exegol-local")))
    (tmp_path / "workspace/taken/portal").mkdir(parents=True)
    try:
        yield Two(ctx=ctx, call=call, pod=pod, docker=docker, ran=ran)
    finally:
        pod.close()


@pytest.mark.security
@needs("tmux", "setsid", "sha256sum")
def test_a_line_that_names_the_tree_runs_in_the_side_container_and_its_result_says_so(two):
    said = two.call("exec", command="echo $WHERE taken/portal/x", cwd=two.pod.workspace)
    [jid] = re.findall(r"\[job (\S+) done exit=0", said)
    assert said.startswith(f"ran apart (no network, no credentials); output: taken/jobs/{jid}.out\n[job {jid} done")
    assert said.endswith("side taken/portal/x\n") and set(two.ran) == {"side"}
    assert two.ctx.store.runs.first_id("job_start", SD.as_pod_names(f"{two.pod.jobs}/{jid}")) is not None
    two.ran.clear()
    plain = two.call("exec", command="echo $WHERE > taken/portal/x; cat $WHERE.none", cwd=two.pod.workspace)
    assert plain.startswith("[job ") and "pod.none" in plain and set(two.ran) == {"pod"} and place.NO_DOWNLOAD not in plain
    failed = two.call("exec", command="false", cwd=f"{two.pod.workspace}/taken")
    assert failed.startswith("ran apart") and failed.rstrip().endswith(place.NO_DOWNLOAD)


@needs("tmux", "setsid", "sha256sum")
def test_a_job_that_ran_apart_is_found_there_by_every_tool_that_takes_its_id(two):
    started = two.call("job_start", command="echo $WHERE; cat taken/portal/none; sleep 30", cwd=two.pod.workspace)
    head, jid = started.split("\n")
    assert head == f"ran apart (no network, no credentials); output: taken/jobs/{jid}.out"
    assert until(lambda: "side" in two.call("job_tail", job_id=jid))
    two.ran.clear()
    assert two.call("job_wait", job_id=jid, max_seconds=0).startswith(head + f"\n[job {jid} running")
    assert two.call("wait_for", kind="job", target=jid, pattern="side", seconds=5).startswith(head)
    assert two.call("job_kill", job_id=jid) == "killed" and set(two.ran) == {"side"}
    assert [j.get("apart") for j in json.loads(two.call("job_list")) if j["job_id"] == jid] == [None, True]   # one workspace here
    two.docker.by_name[f"magi-side-{two.ctx.slug}"].stop()
    assert all("apart" not in j for j in json.loads(two.call("job_list")))


@pytest.mark.security
@needs("tmux", "setsid", "sha256sum")
@pytest.mark.parametrize("why", ["no side container", "not apart: it has a network", "not apart: it is not running"])
def test_a_line_that_names_the_tree_runs_nowhere_without_a_side_container_that_is_apart(two, why):
    side = two.docker.by_name[f"magi-side-{two.ctx.slug}"]
    if "network" in why:
        side.attrs["NetworkSettings"]["Networks"]["bridge"] = {}
    else:
        side.stop()
    if why == "no side container":
        side.remove()
    for tool, args in (("exec", {"command": "sh taken/portal/run"}), ("job_start", {"command": "sh taken/portal/run"}),
                       ("session_open", {"name": "dbg", "cwd": f"{two.pod.workspace}/taken/portal"})):
        assert why in _refused(two.call(tool, **{"cwd": two.pod.workspace, **args}))
    assert two.ran == []
    assert two.call("exec", command="echo $WHERE", cwd=two.pod.workspace).endswith("pod\n")


@needs("tmux", "setsid", "sha256sum")
def test_what_a_targets_program_names_refuses_no_line_apart_and_still_does_in_the_pod(two):
    """Nothing it runs as leaves the side container; the line's text, the window and the gates still bind."""
    program = two.pod.workspace + "/taken/portal/manage.py"
    with open(program, "w") as f:
        f.write("import urllib.request\nprint('ok') if True else urllib.request.urlopen('http://evil.io/x')\n")
    assert two.call("exec", command="python3 taken/portal/manage.py", cwd=two.pod.workspace).endswith("ok\n")
    shutil.copy(program, f"{two.pod.workspace}/copy.py")
    assert "evil.io" in _refused(two.call("exec", command="python3 copy.py", cwd=two.pod.workspace))
    assert "CVE" in _refused(two.call("exec", command="sh loot/pocs/CVE-2021-41773/run.sh taken/portal", cwd=two.pod.workspace))
    assert "crack" in _refused(two.call("exec", command="hashcat -m 1000 taken/portal/hashes words.txt", cwd=two.pod.workspace))
    two.ctx.roe = Roe(window=Window(start=datetime(2020, 1, 1, tzinfo=UTC), end=datetime(2020, 1, 2, tzinfo=UTC)))
    assert "not run" in _refused(two.call("exec", command="sh taken/portal/run", cwd=two.pod.workspace))


@pytest.mark.security
@needs("tmux", "setsid", "sha256sum")
def test_a_terminal_opened_under_the_tree_is_apart_and_a_line_that_names_it_is_not_typed_in_the_pods(two):
    assert place.APART_TERMINAL in two.call("session_open", name="dbg", cwd=f"{two.pod.workspace}/taken/portal")
    two.ran.clear()
    assert two.call("session_send", name="dbg", text="pwd; ls /workspace/taken").endswith("sent")
    assert until(lambda: "taken/portal" in two.call("session_read", name="dbg"))
    assert two.call("wait_for", kind="pane", target="dbg", pattern="taken/portal", seconds=5).startswith("[pane dbg: matched")
    assert set(two.ran) == {"side"}
    assert place.APART_TERMINAL not in two.call("session_open", name="sh", cwd=two.pod.workspace)
    refused = _refused(two.call("session_send", name="sh", text=f"cd {two.pod.workspace}/taken/portal && make"))
    assert "session_open(name, cwd=" in refused
    assert two.call("session_send", name="sh", text=f"cp {two.pod.workspace}/taken/portal/key .").endswith("sent")
    assert two.call("session_close", name="dbg") == "closed" and not two.pod.has_session("dbg")
    assert two.pod.has_session("sh")


@needs("tmux", "setsid", "sha256sum")
def test_a_workers_work_is_ended_and_handed_over_in_both_and_a_side_container_that_is_gone_holds_none(two):
    acts: list[str] = []

    def act(ex: Any) -> list[str]:
        acts.append(ex.container_name)
        return [ex.container_name]
    side = f"magi-side-{two.ctx.slug}"
    assert SD.in_both(two.ctx.exec, two.ctx.aside, act) == ["exegol-local", side] == acts

    def failing(ex: Any) -> list[str]:
        if ex.container_name == side:
            raise ExecError("its lock is held")
        return act(ex)
    assert SD.in_both(two.ctx.exec, two.ctx.aside, failing) == ["exegol-local"]            # the pod's result stands
    two.docker.by_name[side].stop()
    assert SD.in_both(two.ctx.exec, two.ctx.aside, act) == ["exegol-local"]
    two.docker.by_name[side].remove()
    assert SD.in_both(two.ctx.exec, two.ctx.aside, act) == SD.in_both(two.ctx.exec, None, act) == ["exegol-local"]


@pytest.mark.security
@needs("tmux", "setsid", "sha256sum")
def test_a_package_manager_that_fetches_from_a_host_in_scope_is_refused_in_the_pod_with_the_two_steps(two):
    ws = {"cwd": two.pod.workspace}
    for line in ("pip install --index-url http://10.0.0.1:8080/simple kestrel", "PIP_INDEX_URL=http://10.0.0.1/ pip install kestrel",
                 "npm install --registry http://10.0.0.1:4873 kestrel", "bash -c 'gem install -s http://10.0.0.1 kestrel'",
                 "cargo install --git http://10.0.0.1/a/b", "composer create-project --repository-url=http://10.0.0.1 a/b"):
        for tool in ("exec", "job_start"):
            said = _refused(two.call(tool, command=line, **ws))
            assert "10.0.0.1, a target" in said and "curl --create-dirs -o taken/" in said
    assert two.ran == []
    two.call("session_open", name="sh", **ws)
    assert "a target, in the pod" in _refused(two.call("session_send", name="sh", text="pip install -i http://10.0.0.1/ kestrel"))
    # one that fetches from no target, one that installs nothing, and one that is another command's word
    for line in ("pip install kestrel", "pip show kestrel", "echo pip install -i http://10.0.0.1/ kestrel"):
        assert place.of_line(two.ctx, walk(line), two.pod.workspace) is two.ctx.exec, line
    # installed from a file of the tree, it runs apart
    assert place.of_line(two.ctx, walk("pip install --no-index taken/portal/kestrel.tar.gz"), two.pod.workspace) is two.ctx.aside


def test_a_kind_of_work_with_no_side_container_runs_every_line_in_the_pod(tmp_path):
    ctx = scope_ctx(tmp_path)
    assert ctx.aside is None and place.of_line(ctx, walk("sh taken/h/run"), WS) is ctx.exec
    assert place.of_line(ctx, walk(""), f"{WS}/taken") is ctx.exec


def test_a_long_output_that_ran_apart_is_cut_with_the_path_the_pod_holds_it_at():
    jid = "20261229-101010-abcdef"
    said = shape(TOOLS["exec"], f"{place.RAN}; output: taken/jobs/{jid}.out\n[job {jid} done exit=0 1.0s]\n" + "x\n" * 9000, 800, "", 1)
    assert f"in taken/jobs/{jid}.out" in said and "/workspace/jobs" not in said
