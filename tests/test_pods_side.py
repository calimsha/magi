"""The side container of a pod (docs/architecture/pods.md, "The side container"): what `pod up` makes it from, when
it is made anew and how it is removed, over a host whose docker and wrapper are stand-ins."""
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Literal, cast

import pytest
from fixtures.agent import FakeAgent
from fixtures.engyaml import new_engagement
from fixtures.fake_docker import options
from fixtures.frozen import frozen_cfg
from fixtures.pod_host import Host, pod_up_host
from typer.testing import CliRunner

from magi.cli.main import app
from magi.commands import REGISTRY
from magi.commands.pods import HostPods
from magi.coordinator import preflight as PF
from magi.exec import side as SD
from magi.exec.service import ExecService
from magi.web.pods import AgentPods

CFG = frozen_cfg()


@pytest.fixture
def host(tmp_path, monkeypatch) -> Host:
    return pod_up_host(tmp_path, monkeypatch)


@pytest.fixture
def box(tmp_path, host) -> HostPods:
    d = new_engagement(tmp_path / "engagements/labs/box", "box", "lab", scope=[{"kind": "host", "value": "portal.kestrel.example"}])
    return HostPods(d, lambda: CFG)


def made(host: Host) -> list[list[str]]:
    """The `docker create` lines of the side container."""
    return [list(e) for e in host.docker.log if e[:2] == ("docker", "create") and "magi-side-box" in e]


def attrs(host: Host) -> dict[str, Any]:
    return host.docker.by_name["magi-side-box"].attrs


@pytest.mark.security
def test_pod_up_makes_the_side_container_of_the_pods_exegol_image_and_gives_it_the_taken_tree_alone(host, box):
    said = box.up(no_wait=True)
    assert "\n  side container: apart" in said and box.status()["side_container"] == "apart"
    [line] = made(host)
    assert options(line, "--network") == ["none"] and options(line, "--cap-drop") == ["ALL"] and "--cap-add" not in line
    assert options(line, "--security-opt") == ["no-new-privileges"] and "--restart" not in line and "--privileged" not in line
    assert options(line, "-v") == [f"{host.workspace}/taken:/workspace/taken", f"{host.my_resources}:/opt/my-resources:ro",
                                   f"{host.resources}:/opt/resources:ro"]
    # never of the pod, which holds credentials once it was worked in
    assert line[-2:] == ["sha256:exegol", "infinity"] and not any(e[:2] == ("docker", "commit") for e in host.docker.log)


def test_pod_up_is_offered_for_a_running_pod_whose_side_container_is_missing_and_refused_once_nothing_is(host, box):
    def pod_up() -> tuple[int, str]:
        said = CliRunner().invoke(app, ["pod", "up", "-d", str(box.d), "--no-wait"])
        return said.exit_code, said.output
    box.up(no_wait=True)
    pod, refused = host.docker.by_name["exegol-box"], pod_up()
    assert refused[0] != 0 and "the pod is running" in refused[1]
    for lose in (lambda side: side.stop(), lambda side: side.remove(), lambda side: side.attrs["HostConfig"].update(CapDrop=[])):
        lose(host.docker.by_name["magi-side-box"])
        code, said = pod_up()
        assert code == 0 and "side container: apart" in said and pod_up()[0] != 0, said
    assert host.docker.by_name["exegol-box"] is pod and pod.status == "running" and len(made(host)) == 4


def test_the_web_offers_no_pod_up_for_a_side_container_it_cannot_see_and_has_the_host_start_a_stopped_pod_with_one(tmp_path, host, box):
    """A running pod is refused with its side container or without. A stopped one goes to the host agent, which makes the
    container as well, and through docker where the kind of work has none."""
    quiet = new_engagement(tmp_path / "engagements/osints/quiet", "quiet", "osint")
    HostPods(quiet, lambda: CFG).up(no_wait=True)
    box.up(no_wait=True)
    agent = FakeAgent()

    def web(d: Path) -> AgentPods:
        return AgentPods(d, lambda: CFG, lambda: host.docker, agent)

    def offered(d: Path) -> tuple[bool, str]:
        return REGISTRY["pod-up"].requires(cast(Any, SimpleNamespace(d=d, pods=web(d), pod=web(d).status())))
    host.docker.by_name["magi-side-box"].remove()
    assert offered(box.d) == offered(quiet) == (False, "the pod is running")
    for d in (box.d, quiet):
        web(d).stop()
        assert offered(d)[0]
    assert "j-up" in web(box.d).up(no_wait=True) and host.docker.by_name["exegol-box"].status == "exited"
    assert [c[0] for c in agent.calls] == ["up"]
    agent.token = ""
    assert "MAGI_AGENT_TOKEN" in offered(box.d)[1] and offered(quiet)[0]
    web(quiet).up(no_wait=True)
    assert host.docker.by_name["exegol-quiet"].status == "running"


def test_a_second_pod_up_leaves_it_and_one_that_stopped_is_made_anew_of_the_same_image(host, box):
    box.up(no_wait=True)
    box.up(no_wait=True)
    assert len(made(host)) == 1
    host.docker.by_name["magi-side-box"].stop()
    assert box.status()["side_container"] == "not apart: it is not running"
    assert "side container: apart" in box.up(no_wait=True)
    assert [line[-2] for line in made(host)] == ["sha256:exegol"] * 2


@pytest.mark.security
def test_a_link_at_the_taken_tree_gives_the_container_no_other_directory_of_the_host(tmp_path, host, box, monkeypatch):
    (tmp_path / "secrets").mkdir()
    workspace = cast(Path, host.workspace)
    (workspace / "taken").symlink_to(tmp_path / "secrets")
    said = box.up(no_wait=True)
    assert "side container: not made" in said and "is refused" in said and made(host) == []
    # swapped after the look at it, as docker starts the container
    (workspace / "taken").unlink()
    carry_out = host.docker._carry_out

    def swapped(argv: list[str]) -> None:
        if argv[0] == "create":
            (workspace / "taken").rename(workspace / "aside")
            (workspace / "taken").symlink_to(tmp_path / "secrets")
        carry_out(argv)
    monkeypatch.setattr(host.docker, "_carry_out", swapped)
    assert "was replaced" in box.up(no_wait=True)
    assert "magi-side-box" not in host.docker.by_name


@pytest.mark.security
@pytest.mark.parametrize(("change", "why"), [
    ({"HostConfig": {"NetworkMode": "bridge"}}, "it has a network"),
    ({"NetworkSettings": {"Networks": {"none": {}, "magi-out": {}}}}, "it has a network"),
    ({"HostConfig": {"CapAdd": ["SYS_PTRACE"]}}, "it has a capability"),
    ({"HostConfig": {"CapDrop": []}}, "it has a capability"),
    ({"HostConfig": {"Privileged": True}}, "it has a capability"),
    ({"HostConfig": {"SecurityOpt": []}}, "it may gain privileges"),
    ({"HostConfig": {"PidMode": "host"}}, "it shares"),
    ({"HostConfig": {"PidsLimit": 0}}, "it has no process limit"),
    ({"Mounts": [{"Destination": "/workspace", "RW": True}]}, "it mounts /workspace"),
    ({"Mounts": [{"Destination": "/opt/my-resources", "RW": True}]}, "it mounts /opt/my-resources"),
    ({"Mounts": []}, "it does not mount the pod's taken tree"),
    ({"Mounts": [{"Destination": "/workspace/taken", "Source": "/etc", "RW": True}]}, "it does not mount the pod's taken tree")])
def test_a_container_with_anything_beyond_the_taken_tree_is_not_apart_and_pod_up_makes_it_anew(host, box, change, why):
    box.up(no_wait=True)
    for part, was in change.items():
        attrs(host)[part] = {**attrs(host)[part], **was} if isinstance(was, dict) else was
    assert box.status()["side_container"].startswith(f"not apart: {why}")
    assert "side container: apart" in box.up(no_wait=True) and len(made(host)) == 2


def test_a_kind_of_work_that_contacts_no_target_has_none(tmp_path, host):
    pods = HostPods(new_engagement(tmp_path / "engagements/osints/quiet", "quiet", "osint"), lambda: CFG)
    assert "side container" not in pods.up(no_wait=True) and pods.status()["side_container"] is None
    assert set(host.docker.by_name) == {"exegol-quiet"}
    assert [SD.stands(c) for c in ("remote", "local", "none")] == [True, False, False]


def test_pod_remove_takes_it_before_the_workspace_goes_and_a_new_pod_has_its_own(host, box):
    box.up(no_wait=True)
    box.remove(reason="done")
    assert host.docker.by_name == {}
    gone = [e for e in host.docker.log if e == ("docker", "rm", "-f", "magi-side-box") or e[0] == "wrapper"]
    assert [e[0] for e in gone] == ["docker", "wrapper"]
    box.up(no_wait=True)
    del host.docker.by_name["exegol-box"]                      # removed past magi: the side container is left on its tree
    assert "side container: apart" in box.up(no_wait=True) and len(made(host)) == 3


@pytest.mark.security
def test_a_run_start_names_a_side_container_that_is_gone_or_not_apart_with_what_mends_it(host, box):
    def seen(contact: Literal["remote", "local", "none"] = "remote") -> list[str]:
        side = ExecService("magi-side-box", client=cast(Any, host.docker)) if SD.stands(contact) else None
        c = SimpleNamespace(aside=lambda: side, eng=SimpleNamespace(slug="box"))
        return [f"{f.why} ({f.remedy})" for f in PF._side(cast(Any, c))]
    assert seen("local") == [] and seen() == ["no side container: a line that names taken/ is refused (magi pod up)"]
    box.up(no_wait=True)
    assert seen() == []
    attrs(host)["HostConfig"]["NetworkMode"] = "bridge"
    assert seen() == ["not apart: it has a network: a line that names taken/ is refused (magi pod up)"]
