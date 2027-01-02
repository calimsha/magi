"""The host agent's tool installs (`magi.agent`): on the host from the manifest, into a pod (Debian packages,
apt entries, a project venv from PyPI), the install token and the agent client."""
from collections.abc import Callable

import pytest
from fastapi.testclient import TestClient
from fixtures.agent import tool_repo as _tool_repo
from fixtures.audit import audit_lines
from fixtures.engyaml import new_engagement
from fixtures.host_agent import _SPAWNED, _NoJob


# ---------------------------------------------------------------- /tool/install: a manifest id, the operator's script, an argv list, bounded, audited
@pytest.mark.security
def test_host_agent_tool_install_takes_only_a_manifest_id_in_a_well_formed_body(tmp_path):
    from magi.agent import create_app
    repo = _tool_repo(tmp_path)
    c = TestClient(create_app(token="t0k", repo=repo))
    h = {"X-Magi-Token": "t0k"}
    for bad in ("nikto", "../../bin/sh", "/usr/bin/id", "https://evil.example/x.sh", "grpcurl --force", "grpcurl\n",
                "-rf", "GRPCURL", ""):
        r = c.post("/tool/install", json={"tool": bad}, headers=h)
        assert r.status_code == 400 and "not in content/tools.yaml" in r.json()["detail"], bad
    for body in ({}, {"tool": 5}, {"tool": ["grpcurl"]}, {"tool": "grpcurl", "force": True}, ["grpcurl"]):
        assert c.post("/tool/install", json=body, headers=h).status_code == 422, body
    assert c.post("/tool/install", content=b"tool=grpcurl", headers={**h, "content-type": "application/json"}).status_code == 422
    assert not (repo / "scripts" / "ran").exists()
    assert {(a["action"], a["outcome"], a["status"]) for a in audit_lines(repo / "engagements")} == {("agent.tool.install", "refused", 400)}


def test_host_agent_tool_install_runs_the_script_for_the_id_from_an_exact_argv(tmp_path, monkeypatch):
    import subprocess

    import magi.agent as A
    repo = _tool_repo(tmp_path, body='echo "installing $*"; exit 3')
    monkeypatch.setenv("MAGI_AGENT_TOKEN", "t0k")
    seen: list[tuple[list[str], dict]] = []
    real = subprocess.Popen

    def popen(argv, **kw):
        seen.append((argv, kw))
        return real(argv, **kw)
    monkeypatch.setattr(A.subprocess, "Popen", popen)
    c = TestClient(A.create_app(token="t0k", repo=repo))
    r = c.post("/tool/install", json={"tool": "grpcurl"}, headers={"X-Magi-Token": "t0k"})
    assert r.status_code == 200
    out = r.json()
    assert (out["tool"], out["code"], out["timed_out"], out["tail"]) == (
        "grpcurl", 3, False, "installing --only grpcurl --apply --image free\n")         # the host's pod image
    [(argv, kw)] = seen
    assert argv == [str(repo / "scripts" / "provision-tools.sh"), "--only", "grpcurl", "--apply", "--image", "free"]
    assert not kw.get("shell") and kw["cwd"] == repo and kw["stdin"] == subprocess.DEVNULL and kw["start_new_session"]
    assert "MAGI_AGENT_TOKEN" not in kw["env"] and "MAGI_WEB_TOKEN" not in kw["env"]
    [line] = audit_lines(repo / "engagements")
    assert (line["action"], line["outcome"], line["tool"], line["code"], line["timed_out"]) == (
        "agent.tool.install", "error", "grpcurl", 3, False)
    assert line["detail"].startswith("grpcurl: exit 3 in ") and "t0k" not in str(line)


def test_host_agent_tool_install_times_out_and_ends_the_scripts_process_group(tmp_path, monkeypatch):
    import os
    import time

    import magi.agent as A
    from magi.pods import provisioning as PV
    repo = _tool_repo(tmp_path, body='echo started; sleep 60 & echo $! > "$(dirname "$0")/child"; wait')
    monkeypatch.setattr(PV, "INSTALL_TIMEOUT", 0.5)
    monkeypatch.setattr(PV, "INSTALL_KILL_GRACE", 2.0)
    c = TestClient(A.create_app(token="t0k", repo=repo))
    r = c.post("/tool/install", json={"tool": "codeql"}, headers={"X-Magi-Token": "t0k"}).json()
    assert (r["code"], r["timed_out"], r["tail"]) == (None, True, "started\n") and r["seconds"] < 10
    child = int((repo / "scripts" / "child").read_text())
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        try:
            os.kill(child, 0)
        except ProcessLookupError:
            break
        time.sleep(0.05)
    else:
        raise AssertionError("the script's child outlived the timeout")
    assert audit_lines(repo / "engagements")[-1]["detail"].startswith("codeql: timed out in ")


def test_host_agent_tool_install_refuses_without_its_script_or_manifest(tmp_path):
    from magi.agent import create_app
    repo = _tool_repo(tmp_path)
    h = {"X-Magi-Token": "t0k"}
    (repo / "scripts" / "provision-tools.sh").chmod(0o644)
    c = TestClient(create_app(token="t0k", repo=repo))
    r = c.post("/tool/install", json={"tool": "grpcurl"}, headers=h)
    assert r.status_code == 503 and "missing or not executable" in r.json()["detail"]
    (repo / "scripts" / "provision-tools.sh").unlink()
    assert c.post("/tool/install", json={"tool": "grpcurl"}, headers=h).status_code == 503
    (repo / "content" / "tools.yaml").unlink()
    r = c.post("/tool/install", json={"tool": "grpcurl"}, headers=h)
    assert r.status_code == 503 and "tool manifest cannot be read" in r.json()["detail"]
    assert [a["outcome"] for a in audit_lines(repo / "engagements")] == ["error", "error", "error"]


def test_host_agent_tool_install_refuses_while_another_install_holds_the_host(tmp_path, monkeypatch):
    """One install at a time: every install takes one flock; one that cannot within INSTALL_TIMEOUT is refused 409,
    never started."""
    import fcntl
    import os

    import magi.agent as A
    from magi.pods import provisioning as PV
    repo = _tool_repo(tmp_path)
    monkeypatch.setattr(PV, "INSTALL_TIMEOUT", 0.3)
    c = TestClient(A.create_app(token="t0k", repo=repo))
    h = {"X-Magi-Token": "t0k"}
    (repo / ".magi").mkdir()
    holder = os.open(repo / ".magi" / "install.lock", os.O_RDWR | os.O_CREAT)
    try:
        fcntl.flock(holder, fcntl.LOCK_EX)
        r = c.post("/tool/install", json={"tool": "grpcurl"}, headers=h)
        assert r.status_code == 409 and "another install is still running" in r.json()["detail"]
        assert not (repo / "scripts" / "ran").exists()
    finally:
        os.close(holder)
    assert c.post("/tool/install", json={"tool": "grpcurl"}, headers=h).status_code == 200
    assert [(a["outcome"], a["status"]) for a in audit_lines(repo / "engagements")] == [("refused", 409), ("ok", 200)]


def _recording_audit() -> tuple[list[tuple[str, str, int, dict]], Callable[..., None]]:
    """An `Audit` that records its lines as (outcome, detail, status, fields)."""
    lines: list[tuple[str, str, int, dict]] = []

    def audit(outcome: str, detail: str, status: int, **extra) -> None:
        lines.append((outcome, detail, status, extra))
    return lines, audit


def test_tool_ids_install_in_one_call_with_one_audit_line(tmp_path):
    """`install_tools`, which `/tool/install` runs for one id and Pod up for the tools a type declares: ids of the
    manifest only, one argv list for all of them, one audit line naming them."""
    from magi.pods import provisioning as PV
    repo = _tool_repo(tmp_path, body='echo "installing $*"')
    lines, audit = _recording_audit()
    r = PV.install_tools(repo, ["trivy", "codeql"], audit)
    assert (r["code"], r["tail"]) == (0, "installing --only trivy,codeql --apply --image free\n")
    [(outcome, detail, status, fields)] = lines
    assert (outcome, status, fields["tool"], fields["code"]) == ("ok", 200, "trivy,codeql", 0)
    assert detail.startswith("trivy,codeql: exit 0 in ")
    lines.clear()
    (repo / "scripts" / "ran").unlink()
    with pytest.raises(PV.InstallRefused, match="unknown tool id 'nikto'") as e:
        PV.install_tools(repo, ["codeql", "nikto"], audit)          # one unknown id refuses the whole call
    assert e.value.status == 400 and [x[0] for x in lines] == ["refused"] and not (repo / "scripts" / "ran").exists()


def test_an_install_runs_its_commands_in_order_under_one_bound_and_stops_at_the_first_failure(tmp_path, monkeypatch):
    """A sequence is one install, under one lock, one bound and one audit line."""
    from magi.pods import provisioning as PV
    monkeypatch.setattr(PV, "INSTALL_KILL_GRACE", 2.0)
    lines, audit = _recording_audit()

    def sh(body: str) -> list[str]:
        return ["sh", "-c", body]
    r = PV.install(tmp_path, [sh("echo one"), sh("echo two; exit 3"), sh("echo never")], audit, subject="x", pods=1)
    assert (r["code"], r["tail"], r["timed_out"]) == (3, "one\ntwo\n", False)
    [(outcome, detail, status, fields)] = lines
    assert (outcome, status, fields["pods"], fields["code"]) == ("error", 200, 1, 3) and detail.startswith("x: exit 3 in ")
    lines.clear()
    r = PV.install(tmp_path, [sh("echo a"), sh("sleep 30"), sh("echo never")], audit, subject="x", timeout=0.5)
    assert (r["code"], r["tail"], r["timed_out"]) == (None, "a\n", True) and r["seconds"] < 10
    assert [(x[0], x[2]) for x in lines] == [("error", 200)] and lines[0][1].startswith("x: timed out in ")
    lines.clear()
    with pytest.raises(PV.InstallRefused) as e:
        PV.install(tmp_path, [["/nonexistent/tool"]], audit, subject="x")
    assert e.value.status == 503 and [(x[0], x[2]) for x in lines] == [("error", 503)]


def _pod_agent(tmp_path, monkeypatch, *, status: str | None = "running", docker=None,
               answer: Callable[[list[str]], str] = lambda argv: "true"):
    """(client, repo, box1, My-Resources, ran, fake Docker); tokens `t0k` shared, `i0k` install. `status` None: no
    pod. A host command is recorded in `ran` and runs the shell body `answer(argv)` instead."""
    import subprocess

    from fixtures.fake_docker import FakeDocker

    import magi.agent as A
    from magi.pods import provisioning as PV
    repo = _tool_repo(tmp_path)
    box = new_engagement(repo / "engagements" / "labs" / "box1", "box1", "lab")
    mine = tmp_path / "my-resources"
    mine.mkdir()
    monkeypatch.setenv("MAGI_EXEGOL_MY_RESOURCES", str(mine))
    monkeypatch.setenv("MAGI_AGENT_TOKEN", "t0k")
    monkeypatch.setenv("MAGI_AGENT_INSTALL_TOKEN", "i0k")
    dk = FakeDocker()
    if status:
        dk.add("exegol-box1", status)
    ran: list[tuple[list[str], dict]] = []
    real = subprocess.Popen

    def popen(argv, **kw):
        ran.append((argv, kw))
        return real(["sh", "-c", answer(argv)], **kw)
    monkeypatch.setattr(PV.subprocess, "Popen", popen)
    c = TestClient(A.create_app(token="t0k", install_token="i0k", repo=repo, docker=docker or (lambda: dk)))
    return c, repo, box, mine, ran, dk


# ---------------------------------------------------------------- /pod/install: Debian names, the running pod, argv lists, bounded, audited
def test_host_agent_tool_install_into_a_pod_takes_only_debian_package_names(tmp_path, monkeypatch):
    """An option, a path, a URL or shell text is refused by name; a refusal runs and queues nothing and is audited."""
    from magi.pods.provisioning import PACKAGES_MAX
    c, repo, box, mine, ran, _dk = _pod_agent(tmp_path, monkeypatch)
    h = {"X-Magi-Token": "t0k"}

    def post(*packages: str):
        return c.post("/pod/install", json={"dir": str(box), "packages": list(packages)}, headers=h)
    for bad in ("-o", "--allow-unauthenticated", "-oDpkg::Pre-Invoke::=id", "/tmp/evil.deb", "../x.deb", "./x.deb",
                "flex;id", "flex|id", "flex&&id", "$(id)", "`id`", "flex gperf", "flex\nid", "FLEX", "x",
                "https://deb.example/x.deb", "flex=2.6.4", "flex/sid", "*"):
        r = post("gperf", bad)
        assert r.status_code == 400 and repr(bad) in r.json()["detail"], bad
    assert post(*(f"lib{i}" for i in range(PACKAGES_MAX + 1))).status_code == 400
    assert post().status_code == 400
    for body in ({"dir": str(box)}, {"dir": str(box), "packages": ["flex"], "tool": "toolchain-c"},
                 {"dir": str(box), "tool": "codeql"}, {"dir": str(box), "tool": "no-such-entry"}):
        assert c.post("/pod/install", json=body, headers=h).status_code == 400, body
    for body in ({"dir": str(box), "packages": "flex"}, {"dir": str(box), "packages": ["flex"], "force": True},
                 ["flex"]):
        assert c.post("/pod/install", json=body, headers=h).status_code == 422, body
    assert ran == [] and list(mine.iterdir()) == []
    assert {(a["action"], a["path"], a["outcome"], a["status"]) for a in audit_lines(repo / "engagements")} == {
        ("agent.tool.install", "/pod/install", "refused", 400)}


def test_host_agent_tool_install_into_a_pod_installs_an_apt_entry_s_whole_list_by_its_id(tmp_path, monkeypatch):
    """`tool: <id>` installs the manifest entry's package list, read by the agent: a list longer than a request's
    PACKAGES_MAX, in one apt-get, queued in My-Resources, the audit line naming the id."""
    from magi.pods.provisioning import PACKAGES_MAX, manifest
    spec = manifest()["toolchain-c"]
    assert len(spec.packages) > PACKAGES_MAX
    c, repo, box, mine, ran, _dk = _pod_agent(tmp_path, monkeypatch)
    r = c.post("/pod/install", json={"dir": str(box), "tool": "toolchain-c"}, headers={"X-Magi-Token": "t0k"})
    assert r.status_code == 200 and r.json()["packages"] == list(spec.packages)
    assert ran[1][0][-len(spec.packages):] == list(spec.packages) and len(ran) == 2
    assert (mine / "setup" / "apt" / "packages.list").read_text() == "".join(f"{p}\n" for p in spec.packages)
    assert [(a["outcome"], a["packages"]) for a in audit_lines(repo / "engagements")] == [("ok", list(spec.packages))]


def test_host_agent_tool_install_into_a_pod_runs_apt_get_from_argv_lists_in_its_running_pod_only(
        tmp_path, monkeypatch):
    """No shell, non-interactive, bounded inside the pod too, the agent's tokens left out; the names are queued in
    My-Resources once each, for new pods."""
    import subprocess
    c, repo, box, mine, ran, dk = _pod_agent(tmp_path, monkeypatch, status="exited")
    h = {"X-Magi-Token": "t0k"}
    body = {"dir": str(box), "packages": ["flex", "gperf", "flex"]}
    r = c.post("/pod/install", json=body, headers=h)
    assert r.status_code == 409 and "exited" in r.json()["detail"]
    for raw, code in ((str(tmp_path), 403), ("engagements/labs/box1", 400), (str(box.parent / "nope"), 404)):
        assert c.post("/pod/install", json={**body, "dir": raw}, headers=h).status_code == code, raw
    dk.by_name.pop("exegol-box1")
    assert c.post("/pod/install", json=body, headers=h).status_code == 409
    assert ran == []
    dk.add("exegol-box1", "running")
    r = c.post("/pod/install", json=body, headers=h)
    assert r.status_code == 200, r.json()
    out = r.json()
    assert (out["packages"], out["code"], out["timed_out"], out["unqueued"]) == (["flex", "gperf"], 0, False, "")
    pod = ["docker", "exec", "--env", "DEBIAN_FRONTEND=noninteractive", "exegol-box1", "timeout", "--kill-after", "10",
           "600", "apt-get", "-o", "Dir::Etc::sourcelist=/etc/apt/sources.list.d/debian.sources",
           "-o", "Dir::Etc::sourceparts=-"]
    assert [argv for argv, _ in ran] == [pod + ["update"], pod + ["install", "-y", "--no-install-recommends", "--",
                                                                  "flex", "gperf"]]
    for _argv, kw in ran:
        assert not kw.get("shell") and kw["stdin"] == subprocess.DEVNULL and kw["start_new_session"]
        assert not {"MAGI_AGENT_TOKEN", "MAGI_AGENT_INSTALL_TOKEN", "MAGI_WEB_TOKEN"} & set(kw["env"])
    line = audit_lines(repo / "engagements")[-1]
    assert (line["action"], line["path"], line["engagement"], line["outcome"], line["packages"], line["code"]) == (
        "agent.tool.install", "/pod/install", "labs/box1", "ok", ["flex", "gperf"], 0)
    assert [(a["outcome"], a["status"]) for a in audit_lines(repo / "engagements")] == [("refused", 409), ("refused", 403),
                                                                   ("refused", 400), ("refused", 404),
                                                                   ("refused", 409), ("ok", 200)]
    listed = mine / "setup" / "apt" / "packages.list"
    assert listed.read_text() == "flex\ngperf\n"
    assert c.post("/pod/install", json={**body, "packages": ["gperf", "bison"]}, headers=h).status_code == 200
    assert listed.read_text() == "flex\ngperf\nbison\n"


def test_host_agent_tool_install_into_a_pod_reports_apt_s_error_and_queues_nothing(tmp_path, monkeypatch):
    def apt(argv: list[str]) -> str:
        return "echo 'E: Unable to locate package gperff'; exit 100" if "install" in argv else "echo 'Hit:1 deb'"
    c, repo, box, mine, ran, _dk = _pod_agent(tmp_path, monkeypatch, answer=apt)
    r = c.post("/pod/install", json={"dir": str(box), "packages": ["gperff"]}, headers={"X-Magi-Token": "t0k"})
    out = r.json()
    assert r.status_code == 200 and (out["code"], out["tail"]) == (100, "Hit:1 deb\nE: Unable to locate package gperff\n")
    assert out["unqueued"] and list(mine.iterdir()) == [] and len(ran) == 2
    assert [(a["outcome"], a["code"]) for a in audit_lines(repo / "engagements")] == [("error", 100)]


def test_host_agent_tool_install_into_a_pod_refuses_when_docker_cannot_say_the_pod_runs(tmp_path, monkeypatch):
    from fixtures.fake_docker import Unreachable
    c, repo, box, _mine, ran, _dk = _pod_agent(tmp_path, monkeypatch, docker=Unreachable)
    r = c.post("/pod/install", json={"dir": str(box), "packages": ["flex"]}, headers={"X-Magi-Token": "t0k"})
    assert r.status_code == 503 and ran == [] and [a["outcome"] for a in audit_lines(repo / "engagements")] == ["error"]


def test_host_agent_tool_install_into_a_pod_never_follows_a_link_out_of_my_resources(tmp_path, monkeypatch):
    """A container that mounts My-Resources writable may write there as root, so the queue follows no link and
    opens no FIFO; the install is still reported, `unqueued` saying why."""
    import os
    c, _repo, box, mine, _ran, _dk = _pod_agent(tmp_path, monkeypatch)
    h = {"X-Magi-Token": "t0k"}
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (mine / "setup").symlink_to(elsewhere, target_is_directory=True)
    out = c.post("/pod/install", json={"dir": str(box), "packages": ["flex"]}, headers=h).json()
    assert out["code"] == 0 and "link" in out["unqueued"] and list(elsewhere.iterdir()) == []
    (mine / "setup").unlink()
    (mine / "setup" / "apt").mkdir(parents=True)
    victim = tmp_path / "bashrc"
    victim.write_text("# the operator's\n")
    (mine / "setup" / "apt" / "packages.list").symlink_to(victim)
    out = c.post("/pod/install", json={"dir": str(box), "packages": ["flex"]}, headers=h).json()
    assert out["code"] == 0 and "link" in out["unqueued"] and victim.read_text() == "# the operator's\n"
    (mine / "setup" / "apt" / "packages.list").unlink()
    os.mkfifo(mine / "setup" / "apt" / "packages.list")                   # a pod's FIFO (or device) is never opened
    out = c.post("/pod/install", json={"dir": str(box), "packages": ["flex"]}, headers=h).json()
    assert out["code"] == 0 and "not a regular file" in out["unqueued"]


_PROJECT_BODY = {"project": "/workspace/app/requirements.txt",
                 "requirements": ["flask==3.0.0", 'requests[socks]>=2.31; python_version >= "3.8"']}


def test_host_agent_tool_install_into_a_pod_installs_a_project_venv_by_pip_from_pypi_only(tmp_path, monkeypatch):
    """A code audit's project venv, with either token: pip reads no configuration file, and nothing is queued in
    My-Resources."""
    import subprocess
    c, repo, box, mine, ran, _dk = _pod_agent(tmp_path, monkeypatch)
    r = c.post("/pod/install", json={"dir": str(box), **_PROJECT_BODY}, headers={"X-Magi-Token": "i0k"})
    assert r.status_code == 200, r.json()
    out = r.json()
    reqs = _PROJECT_BODY["requirements"]
    assert (out["project"], out["venv"], out["requirements"], out["code"], out["timed_out"]) == (
        "/workspace/app/requirements.txt", "/workspace/venv-app", reqs, 0, False)
    pod = ["docker", "exec", "--env", "PIP_CONFIG_FILE=/dev/null", "--workdir", "/", "exegol-box1", "timeout",
           "--kill-after", "10", "1200"]
    assert [argv for argv, _ in ran] == [
        pod + ["python3", "-m", "venv", "/workspace/venv-app"],
        pod + ["/workspace/venv-app/bin/python", "-m", "pip", "install", "--isolated", "--no-input",
               "--disable-pip-version-check", "--index-url", "https://pypi.org/simple/", "--", *reqs]]
    for _argv, kw in ran:
        assert not kw.get("shell") and kw["stdin"] == subprocess.DEVNULL and kw["start_new_session"]
        assert not {"MAGI_AGENT_TOKEN", "MAGI_AGENT_INSTALL_TOKEN", "MAGI_WEB_TOKEN"} & set(kw["env"])
    [line] = audit_lines(repo / "engagements")
    assert (line["action"], line["path"], line["engagement"], line["outcome"], line["project"], line["requirements"],
            line["code"]) == ("agent.tool.install", "/pod/install", "labs/box1", "ok", "/workspace/app/requirements.txt",
                              reqs, 0)
    assert "i0k" not in str(line) and "t0k" not in str(line) and list(mine.iterdir()) == []


def test_host_agent_tool_install_into_a_pod_refuses_a_project_venv_of_anything_but_pypi_requirements_by_name(
        tmp_path, monkeypatch):
    """The agent checks the project form itself, whoever sends it (`requirements.project_venv`)."""
    from magi.pods.requirements import REQUIREMENTS_MAX
    c, repo, box, _mine, ran, _dk = _pod_agent(tmp_path, monkeypatch)
    h = {"X-Magi-Token": "i0k"}

    def post(project: str = "/workspace/app/requirements.txt", *reqs: str, **more):
        return c.post("/pod/install", json={"dir": str(box), "project": project, "requirements": list(reqs), **more},
                      headers=h)
    for bad in ("--extra-index-url=https://evil.example/simple", "-i", "--index-url", "https://evil.example/x.whl",
                "git+https://github.com/evil/pkg", "pkg @ https://evil.example/pkg.tar.gz", "../lib", "/opt/lib",
                "./x", "x.tar.gz", "pkg==1.0+local", "pkg; os.system('id')", "${URL}", "Flask==3.0.0",
                "flask == 3.0.0", "flask\n", ""):
        r = post("/workspace/app/requirements.txt", "flask==3.0.0", bad)
        assert r.status_code == 400 and repr(bad) in r.json()["detail"], bad
    for project in ("/opt/app/requirements.txt", "/workspace/requirements.txt", "/workspace/app/../x/requirements.txt",
                    "/workspace/app/setup.py", "workspace/app/requirements.txt", "/workspace//app/requirements.txt",
                    "/workspace/app/req uirements.txt"):
        r = post(project, "flask==3.0.0")
        assert r.status_code == 400 and "name the requirements file" in r.json()["detail"], project
    assert post("/workspace/app/requirements.txt", *(f"lib{i}" for i in range(REQUIREMENTS_MAX + 1))).status_code == 400
    assert post().status_code == 400
    for body in ({**_PROJECT_BODY, "packages": ["flex"]}, {**_PROJECT_BODY, "tool": "toolchain-python"},
                 {"requirements": ["flask==3.0.0"]}, {"project": "/workspace/app/requirements.txt"}):
        assert c.post("/pod/install", json={"dir": str(box), **body}, headers=h).status_code == 400, body
    assert c.post("/pod/install", json={"dir": str(box), **_PROJECT_BODY, "index": "x"}, headers=h).status_code == 422
    assert ran == []
    assert {(a["outcome"], a["status"]) for a in audit_lines(repo / "engagements")} == {("refused", 400)}


def test_host_agent_install_token_reaches_the_pod_install_only(tmp_path, monkeypatch, caplog):
    """A refused install token counts as no failed guess; it may not equal the shared one, and no log line holds
    either token."""
    import logging
    from typing import cast

    from fastapi import FastAPI
    from fastapi.routing import APIRoute

    import magi.agent as A
    caplog.set_level(logging.DEBUG)
    c, repo, box, _mine, ran, _dk = _pod_agent(tmp_path, monkeypatch)
    app = cast(FastAPI, c.app)
    monkeypatch.setattr(A, "Job", _NoJob)
    _SPAWNED.clear()
    routes = [(m, r.path) for r in app.routes if isinstance(r, APIRoute) for m in sorted(r.methods or ())]
    assert ("POST", "/pod/install") in routes and len({path for _, path in routes} - set(A.INSTALL_ONLY)) > 1
    for method, path in routes:
        if path in A.INSTALL_ONLY:
            continue
        r = c.request(method, path, json={"dir": str(box), "tool": "grpcurl"}, headers={"X-Magi-Token": "i0k"})
        assert r.status_code == 403 and r.json()["detail"] == A.INSTALL_ONLY_TEXT, (method, path, r.status_code)
    assert _SPAWNED == [] and ran == [] and not (repo / "scripts" / "ran").exists()
    assert audit_lines(repo / "engagements") == [] and not app.state.auth_throttle._fails
    r = c.post("/pod/install", json={"dir": str(box), "packages": ["flex"]}, headers={"X-Magi-Token": "i0k"})
    assert r.status_code == 200 and r.json()["code"] == 0 and len(ran) == 2
    assert c.post("/pod/install", json={"dir": str(box), "packages": ["flex"]},
                  headers={"X-Magi-Token": "guess"}).status_code == 401
    assert c.post("/tool/install", json={"tool": "grpcurl"}, headers={"X-Magi-Token": "t0k"}).status_code == 200
    assert c.post("/pod/install", json={"dir": str(box), "packages": ["flex"]},
                  headers={"X-Magi-Token": "t0k"}).status_code == 200
    for grant, token in ((lambda source: None, "t0k"), (lambda source: "install", "i0k")):
        assert TestClient(A.SourceGate(app, grant)).get("/jobs", headers={"X-Magi-Token": token}).status_code == 403
    for same in ("t0k", ""):
        with pytest.raises(ValueError, match="MAGI_AGENT_INSTALL_TOKEN"):
            A.create_app(token="t0k", install_token=same, repo=tmp_path)
    started: list[str] = []
    monkeypatch.setenv("MAGI_AGENT_INSTALL_TOKEN", "t0k")
    monkeypatch.setattr("docker.from_env", lambda *a, **k: started.append("docker"))
    monkeypatch.setattr(A, "unix_listener", lambda *a, **k: started.append("socket"))
    with pytest.raises(SystemExit, match="MAGI_AGENT_INSTALL_TOKEN equals MAGI_AGENT_TOKEN"):
        A.run(token="t0k")
    assert started == []
    logged = caplog.text
    assert all(line in logged for line in ("bad token from", "refused request from", "pod install flex",
                                           "tool install grpcurl")), logged
    assert "t0k" not in logged and "i0k" not in logged                   # neither token reaches a log line


def test_host_agent_client_asks_for_a_pod_install_with_the_directory_and_the_names_or_the_id(tmp_path, monkeypatch):
    """Each request the client sends, by names, entry id or project, is one the agent takes."""
    import magi.agent as A
    client = A.AgentClient(url="unix:/nonexistent.sock", token="t")
    seen: list[tuple] = []
    monkeypatch.setattr(client, "_req", lambda method, path, json=None, *, timeout=15:
                        seen.append((method, path, json, timeout)) or {"code": 0})
    assert client.install_packages("/srv/engagements/labs/box1", ["flex"]) == {"code": 0}
    assert client.install_packages("/srv/engagements/labs/box1", tool="toolchain-c") == {"code": 0}
    assert client.install_project("/srv/engagements/labs/box1", **_PROJECT_BODY) == {"code": 0}
    assert seen == [("POST", "/pod/install", {"dir": "/srv/engagements/labs/box1", "packages": ["flex"]},
                     A.INSTALL_WAIT),
                    ("POST", "/pod/install", {"dir": "/srv/engagements/labs/box1", "tool": "toolchain-c"},
                     A.INSTALL_WAIT),
                    ("POST", "/pod/install", {"dir": "/srv/engagements/labs/box1", **_PROJECT_BODY}, A.INSTALL_WAIT)]
    c, _repo, box, _mine, ran, _dk = _pod_agent(tmp_path, monkeypatch)
    for method, path, body, _wait in seen:
        r = c.request(method, path, json={**body, "dir": str(box)}, headers={"X-Magi-Token": "t0k"})
        assert r.status_code == 200 and r.json()["code"] == 0, (body, r.text)
    assert len(ran) == 2 * len(seen)                                      # each form's two commands ran in the pod


def test_an_agent_that_does_not_answer_reads_as_unavailable_and_blocks_the_pod_jobs(tmp_path):
    """Nothing listens at the client's address: its error says so, and Pod up stays unavailable with that reason."""
    from magi.agent import AgentClient
    from magi.runtime.maintenance import AgentError
    from magi.web.pods import AgentPods, agent_call

    def agent() -> AgentClient:
        return AgentClient(token="t")
    with pytest.raises(AgentError, match="^host agent unavailable: ") as gone:
        agent_call(agent, lambda a: a.pod_up("/srv/engagements/labs/box1"))
    assert gone.value.answered is None and agent().health()["ok"] is False
    assert AgentPods(tmp_path, dict, lambda: None, agent).blocked("up", "absent") == str(gone.value)


def test_host_agent_client_with_the_install_token_asks_for_pod_installs_only(monkeypatch):
    """A client whose environment holds MAGI_AGENT_INSTALL_TOKEN alone (magi-core's) sends it for a pod install and
    refuses a script install before anything is sent, naming why; with MAGI_AGENT_TOKEN set it sends that one."""
    import magi.agent as A
    monkeypatch.delenv("MAGI_AGENT_TOKEN", raising=False)
    monkeypatch.setenv("MAGI_AGENT_INSTALL_TOKEN", "i0k")
    client = A.AgentClient(url="unix:/nonexistent.sock")
    assert (client.token, client.grant) == ("i0k", "install")
    seen: list[str] = []
    monkeypatch.setattr(client, "_req", lambda method, path, json=None, *, timeout=15: seen.append(path) or {"code": 0})
    assert client.install_packages("/srv/engagements/labs/box1", ["flex"]) == {"code": 0}
    assert client.install_project("/srv/engagements/labs/box1", **_PROJECT_BODY) == {"code": 0}
    with pytest.raises(RuntimeError, match="MAGI_AGENT_INSTALL_TOKEN reaches /pod/install only"):
        client.install_tool("grpcurl")
    assert seen == ["/pod/install", "/pod/install"]
    monkeypatch.setenv("MAGI_AGENT_TOKEN", "t0k")
    shared = A.AgentClient(url="unix:/nonexistent.sock")
    assert (shared.token, shared.grant) == ("t0k", "agent")


def test_host_agent_client_installs_over_the_unix_socket_and_never_calls_without_a_token(tmp_path, monkeypatch):
    import threading
    import time

    import uvicorn

    import magi.agent as A
    repo = _tool_repo(tmp_path, body='echo "ok $*"')
    monkeypatch.delenv("MAGI_AGENT_TOKEN", raising=False)
    path = A.socket_path(tmp_path)
    sock = A.unix_listener(path)
    app = A.create_app(token="t0k", repo=repo)
    server = uvicorn.Server(uvicorn.Config(app, log_level="warning", proxy_headers=False))
    t = threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
    t.start()
    try:
        deadline = time.monotonic() + 10
        while not server.started and time.monotonic() < deadline:
            time.sleep(0.02)
        out = A.AgentClient(url=f"unix:{path}", token="t0k").install_tool("grpcurl")
        assert (out["tool"], out["code"], out["tail"]) == ("grpcurl", 0, "ok --only grpcurl --apply --image free\n")
        with pytest.raises(RuntimeError, match=r"host agent refused: unknown tool id 'nikto'"):
            A.AgentClient(url=f"unix:{path}", token="t0k").install_tool("nikto")
        with pytest.raises(RuntimeError, match="MAGI_AGENT_TOKEN is not set"):
            A.AgentClient(url=f"unix:{path}").install_tool("grpcurl")
        assert app.state.auth_throttle.retry_after("unix socket") == 0 and not app.state.auth_throttle._fails
    finally:
        server.should_exit = True
        t.join(10)
        sock.close()
