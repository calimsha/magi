"""A real pod with its side container (docs/architecture/pods.md, "The side container"): Docker and the Exegol
wrapper; run by hand. Each test is a fact about Docker or the image that the unit suite's stand-ins take for
granted."""
import shutil
import subprocess
from collections.abc import Iterator
from pathlib import Path
from typing import NamedTuple

import pytest
from fixtures.engyaml import amend_engagement, new_engagement
from fixtures.wait import until

from magi.commands.pods import HostPods
from magi.config.paths import harness_cfg
from magi.engagement.models import pod_container, side_container
from magi.exec import side as SD
from magi.exec.service import ExecService

SLUG = "side-itest"
POD, SIDE = pod_container(SLUG), side_container(SLUG)


class Made(NamedTuple):
    pods: HostPods
    said: str                   # what the first `pod up` printed
    pod: ExecService
    side: ExecService
    workspace: Path


@pytest.fixture(scope="module")
def made(tmp_path_factory, exegol_image) -> Iterator[Made]:
    if shutil.which("exegol") is None:
        pytest.skip("the Exegol wrapper is not installed")
    d = new_engagement(tmp_path_factory.mktemp("engagements") / "labs" / SLUG, SLUG, "lab", scope=[{"kind": "host", "value": "192.0.2.7"}])
    amend_engagement(d, pod={"image": exegol_image.rpartition(":")[2]})
    pods = HostPods(d, harness_cfg)
    try:
        said = pods.up(no_wait=False)
        yield Made(pods, said, ExecService(POD), ExecService(SIDE), Path(pods.status()["workspace"]))
    finally:
        pods.remove(reason="the test is over")
        left = subprocess.run(["docker", "ps", "-aq", "--filter", f"name={SIDE}"], capture_output=True, text=True, check=True)
        assert left.stdout == ""


def ran(ex: ExecService, command: str, cwd: str = "/workspace") -> tuple[int | None, str]:
    r = ex.run(command, cwd=cwd, timeout=120)
    return r.exit_code, r.text()


def test_pod_up_says_it_is_apart_and_the_inspect_reads_as_the_code_takes_it(made):
    assert "side container: apart" in made.said
    assert made.pods.status()["side_container"] == SD.APART


def test_it_is_made_of_the_pods_own_image(made):
    images = subprocess.run(["docker", "inspect", "-f", "{{.Image}}", POD, SIDE], capture_output=True, text=True, check=True)
    assert len(set(images.stdout.split())) == 1


def test_what_runs_there_reaches_nothing_and_finds_no_file_of_the_engagement(made):
    made.pod.write_file("evidence/provided/x.password", "kestrel")
    assert ran(made.side, "ls /workspace/evidence /workspace/loot")[0] != 0
    assert ran(made.side, "ls /sys/class/net")[1].split() == ["lo"]
    assert ran(made.side, "getent hosts example.com || curl -s -m 5 https://192.0.2.7/")[0] != 0
    assert "CapEff:\t0000000000000000" in ran(made.side, "grep CapEff /proc/self/status")[1]
    assert "NoNewPrivs:\t1" in ran(made.side, "grep NoNewPrivs /proc/self/status")[1]
    assert ran(made.side, "ls -A /tmp/.X11-unix; echo \"[$DISPLAY]\"; env | grep -i -E 'pass|secret|token'; true")[1].count("X0") == 0


def test_each_reads_and_writes_the_others_files_under_the_tree_and_its_jobs_lie_there(made):
    assert ran(made.pod, "mkdir -p taken/h && echo pod > taken/h/a")[0] == 0
    assert ran(made.side, "cat taken/h/a && echo side >> taken/h/a && mkdir taken/h/new && echo x > taken/h/new/f") == (0, "pod\n")
    assert ran(made.pod, "cat taken/h/a taken/h/new/f && rm -r taken/h/new") == (0, "pod\nside\nx\n")
    r = made.side.run("echo kept", timeout=60)
    assert made.pod.read_file(f"taken/jobs/{r.job_id}.out") == "kept\n"


def test_an_archive_of_another_owner_unpacks_and_git_reads_a_dumped_repository(made):
    assert ran(made.pod, "mkdir -p tmp/r && cd tmp/r && git init -q . && echo x > a && git add a && git -c user.name=x -c user.email=x@x "
                         "commit -qm x && chown -R 1234:1234 . && tar czf /workspace/taken/r.tgz . && chown -R root:root . "
                         "&& git config core.fsmonitor 'touch /workspace/taken/fired; false' && mv /workspace/tmp/r /workspace/taken/r")[0] == 0
    assert ran(made.side, "mkdir taken/u && tar xzf taken/r.tgz -C taken/u && cat taken/u/a") == (0, "x\n")
    assert ran(made.side, "git -C taken/r checkout . && git -C taken/r log --oneline | wc -l")[0] == 0
    assert (made.workspace / "taken/fired").exists()            # it ran, there


def test_a_program_is_started_under_a_debugger_and_a_terminal_works(made):
    code, out = ran(made.side, "printf 'int main(){return 7;}' > taken/m.c && gcc -g -o taken/m taken/m.c && "
                               "gdb -q -batch -ex run -ex 'print 6*7' taken/m; strace -o taken/m.trace taken/m; tail -1 taken/m.trace")
    assert code == 0 and "$1 = 42" in out and "exited with 7" in out
    made.side.session_open("dbg", cwd="/workspace/taken")
    made.side.session_send("dbg", "echo $((6*7)) at $PWD")
    assert until(lambda: "42 at /workspace/taken" in made.side.session_read("dbg"), timeout=20)
    assert "42 at" in str(made.pod.read_file("taken/transcripts/session-dbg.log"))
    made.side.session_close("dbg")


def test_a_link_at_the_tree_gives_it_no_directory_of_the_host_and_a_stopped_one_is_made_anew(made, tmp_path):
    (tmp_path / "secret").write_text("host\n")
    subprocess.run(["docker", "stop", "-t", "1", SIDE], check=True, capture_output=True)
    assert made.pods.status()["side_container"] == "not apart: it is not running"
    assert ran(made.pod, f"mv taken aside && ln -s {tmp_path} taken")[0] == 0
    assert "side container: not made" in made.pods.up(no_wait=True)
    assert subprocess.run(["docker", "inspect", SIDE], capture_output=True, check=False).returncode != 0
    assert ran(made.pod, "rm taken && mv aside taken")[0] == 0
    assert "side container: apart" in made.pods.up(no_wait=True)
    assert ran(ExecService(SIDE), "cat taken/h/a")[0] == 0


def test_the_wrapper_still_lists_its_own_containers_and_images(made):
    listed = subprocess.run(["exegol", "info"], capture_output=True, text=True, timeout=120, check=False)
    assert listed.returncode == 0 and SIDE not in listed.stdout
