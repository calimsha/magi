"""Pod plumbing (no Docker): the pod's mode, names and wrapper command, the wrapper's path, the directories pods
share, a new pod's setup, removal, a recreated pod's exec service, the GUI and published ports."""
import json
import subprocess
from typing import Any, cast

import pytest
from docker.errors import APIError
from fixtures.agent import FakeAgent
from fixtures.engyaml import acme_engagement, amend_engagement, dump_yaml, engagement_doc, new_engagement
from fixtures.fake_docker import FakeDocker, docker_from_env, no_client
from fixtures.frozen import frozen_cfg
from fixtures.pod import GuiPod as _GuiPod
from fixtures.pod import gui_over as _gui
from fixtures.pod_host import Host, host_at
from typer.testing import CliRunner

from magi.config.schema import UNREAD
from magi.engagement import browsers
from magi.exec.service import HOME_FILES_SH
from magi.pods.manager import PodManager

CFG = frozen_cfg()


def test_pod_names():
    e = acme_engagement()
    assert PodManager.container_for(e) == "exegol-acme" and PodManager.wrapper_tag(e) == "acme"


@pytest.mark.security
def test_pod_mode_takes_wrapper_alone_and_no_file_names_another_container(tmp_path):
    from magi.engagement.loader import EngagementError, load_engagement
    assert acme_engagement() == acme_engagement(mode="wrapper")
    for mode in ("adopt", "managed"):
        dump_yaml(tmp_path / "engagement.yaml", engagement_doc("client", "acme", pod={"mode": mode}))
        with pytest.raises(EngagementError) as ei:
            load_engagement(tmp_path)
        assert "pod.mode" in str(ei.value) and "wrapper" in str(ei.value), mode
    for name in ("exegol-home", "magi-runner-pi"):
        dump_yaml(tmp_path / "engagement.yaml", engagement_doc("client", "acme", pod={"mode": "wrapper", "container": name}))
        with pytest.raises(EngagementError, match=rf"pod\.container: {UNREAD}"):
            load_engagement(tmp_path)


def test_wrapper_command(tmp_path, monkeypatch):
    (tmp_path / "vpn").mkdir()
    (tmp_path / "vpn" / "lab.ovpn").write_text("client\n")
    pm = PodManager({**CFG["pods"], "wrapper_default_args": ["--cap", "NET_ADMIN"]},
                    client=no_client())                          # wrapper_command never reaches Docker
    e = acme_engagement(network="host", caps=["SYS_PTRACE"], ports=["4444:4444", "8080-8090:8080-8090"], vpn="vpn/lab.ovpn",
            workspace="~/work/acme", wrapper_args=["-P", "redteam"])
    cmd = pm.wrapper_command(e, tmp_path, {})
    assert cmd[:6] == ["exegol", "exec", "--accept-eula", "-b", "--network", "host"]
    assert cmd[-2:] == ["acme", "true"]
    assert "--cap" in cmd and "SYS_PTRACE" in cmd and "NET_ADMIN" in cmd
    assert cmd[cmd.index("-p") + 1] == "4444:4444" and cmd.count("-p") == 2
    assert cmd[cmd.index("--vpn") + 1] == str((tmp_path / "vpn" / "lab.ovpn").resolve())
    assert cmd[cmd.index("-w") + 1].endswith("/work/acme") and "-P" in cmd and "redteam" in cmd
    for wrapper, shell in (("/opt/exegol", ["exegol", "start", "acme"]),
                           (None, ["docker", "exec", "-it", "exegol-acme", "/.exegol/spawn.sh"])):
        monkeypatch.setattr(PodManager, "wrapper_available", lambda self, w=wrapper: w)
        assert pm.shell_command(acme_engagement()) == shell


def test_wrapper_command_refuses_default_args_that_reach_the_host(tmp_path):
    """`pods.wrapper_default_args` of harness.yaml skip the engagement's own check, as does a hand-edited file that
    never went through `config.schema`: the command checks them itself."""
    from magi.pods.manager import PodError
    for bad in (["--privileged"], ["-V", "/:/host"], ["--device", "/dev/sda"], ["--cap", "SYS_ADMIN"],
                ["--network", "host"], ["-p", "127.0.0.1:80:80"]):
        pm = PodManager({**CFG["pods"], "wrapper_default_args": bad}, client=no_client())
        with pytest.raises(PodError) as ei:
            pm.wrapper_command(acme_engagement(), tmp_path, {})
        assert str(ei.value) == f"pods.wrapper_default_args: not allowed: {bad}", bad
    ok = ["--cap", "net_raw", "--cap=NET_ADMIN", "-e", "FOO=1", "--no-gui", "-p", "8443:8443"]
    cmd = PodManager({**CFG["pods"], "wrapper_default_args": ok}, client=no_client()).wrapper_command(acme_engagement(), tmp_path, {})
    assert cmd[-2 - len(ok):-2] == ok


def test_wrapper_command_takes_a_vpn_file_only_under_the_engagements_vpn_directory(tmp_path, monkeypatch):
    """`pod.vpn` and `pod.vpn_auth` must be regular files under `<engagement>/vpn/`, symlinks followed; a refused
    config is never rewritten with the wrapper's DNS hooks."""
    from magi.pods.manager import PodError
    d = tmp_path / "eng"
    (d / "vpn" / "dir.ovpn").mkdir(parents=True)
    (d / "vpn" / "lab.ovpn").write_text("client\n")
    (d / "vpn" / "auth.txt").write_text("user\npass\n")
    outside = tmp_path / "outside.ovpn"
    outside.write_text("client\n")
    (d / "vpn" / "link.ovpn").symlink_to(outside)
    pm = PodManager(CFG["pods"], client=no_client())
    cmd = pm.wrapper_command(acme_engagement(vpn="vpn/lab.ovpn", vpn_auth="vpn/auth.txt"), d, {})
    assert cmd[cmd.index("--vpn-auth") + 1] == str((d / "vpn" / "auth.txt").resolve())
    for pod, said in (({"vpn": "../outside.ovpn"}, "pod.vpn: must be a file under <engagement>/vpn/"),
                      ({"vpn": str(d / "vpn" / "lab.ovpn")}, "pod.vpn: must be a file under <engagement>/vpn/"),
                      ({"vpn": "vpn/link.ovpn"}, "pod.vpn: must be a file under <engagement>/vpn/"),
                      ({"vpn": "vpn"}, "pod.vpn: must be a file under <engagement>/vpn/"),
                      ({"vpn": "vpn/dir.ovpn"}, "vpn config not found: "),
                      ({"vpn": "vpn/none.ovpn"}, "vpn config not found: "),
                      ({"vpn": "vpn/lab.ovpn", "vpn_auth": "../outside.ovpn"},
                       "pod.vpn_auth: must be a file under <engagement>/vpn/"),
                      ({"vpn": "vpn/lab.ovpn", "vpn_auth": "vpn/none.txt"}, "vpn auth file not found: ")):
        with pytest.raises(PodError) as ei:
            pm.wrapper_command(acme_engagement(**pod), d, {})
        assert str(ei.value).startswith(said), (pod, str(ei.value))
    monkeypatch.setattr(PodManager, "wrapper_available", lambda self: "/opt/exegol")
    with pytest.raises(PodError, match="must be a file under"):
        PodManager(CFG["pods"], client=cast(Any, FakeDocker())).create(acme_engagement(vpn="vpn/link.ovpn"), d)
    assert outside.read_text() == "client\n"                             # no DNS hook lines were added outside vpn/


def test_a_pods_image_is_its_own_else_the_hosts(monkeypatch):
    pm = PodManager({}, client=no_client())
    assert [pm.image(acme_engagement()), pm.image(acme_engagement(image="nightly"))] == ["free", "nightly"]
    monkeypatch.setenv("MAGI_EXEGOL_IMAGE", "full")
    assert [pm.image(acme_engagement()), pm.image(acme_engagement(image="nightly"))] == ["full", "nightly"]


def test_openvpn_configs_get_the_wrapper_dns_hooks_once(tmp_path):
    ovpn = tmp_path / "lab.ovpn"
    ovpn.write_text("client\ndev tun\nremote vpn.lab.example 1337\n# script-security 2 (commented, does not count)\n")
    assert PodManager.normalize_ovpn(ovpn)
    text = ovpn.read_text()
    assert text.count("script-security 2") == 2 and "up /etc/openvpn/update-resolv-conf" in text and text.startswith("client\n")
    assert not PodManager.normalize_ovpn(ovpn)                       # idempotent
    wg = tmp_path / "wg0.conf"
    wg.write_text("[Interface]\nPrivateKey = x\n")
    assert not PodManager.normalize_ovpn(wg) and wg.read_text() == "[Interface]\nPrivateKey = x\n"


def test_desktop_pods_get_the_wrapper_flag_and_a_url_from_the_label(tmp_path):
    pm = PodManager(CFG["pods"], client=None)
    e = acme_engagement()
    e.pod.desktop = True
    cmd = pm.wrapper_command(e, tmp_path, {})
    assert cmd[cmd.index("--desktop") + 1] == "--desktop-config" and cmd[cmd.index("--desktop") + 2] == "http:127.0.0.1"
    assert PodManager.desktop_url_from({"org.exegol.feature.desktop": "http:127.0.0.1:6336"}) == "http://127.0.0.1:6336"
    assert PodManager.desktop_url_from({"org.exegol.feature.desktop": "vnc:127.0.0.1:5900"}) == "vnc://127.0.0.1:5900"
    assert PodManager.desktop_url_from({"org.exegol.tag": "full"}) is None
    e.pod.desktop = False
    assert "--desktop" not in pm.wrapper_command(e, tmp_path, {})


# -------------------------------------------------------- the Exegol wrapper (env / derived, never harness.yaml)
def _fake_wrapper_install(tmp_path, monkeypatch):
    """A pipx-style wrapper install under a fake HOME: ~/.local/bin/exegol → venv/bin/exegol, nothing on PATH."""
    from magi.config import exegol
    home = tmp_path / "home"
    venv = home / ".local/share/pipx/venvs/exegol"
    (venv / "bin").mkdir(parents=True)
    script = venv / "bin/exegol"
    script.write_text(f"#!{venv / 'bin/python'} -E\nimport exegol\n")
    script.chmod(0o755)
    (home / ".local/bin").mkdir(parents=True)
    (home / ".local/bin/exegol").symlink_to(script)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("PATH", str(tmp_path / "empty-path"))              # a systemd user unit: ~/.local/bin not on PATH
    monkeypatch.setattr(exegol, "repo_root", lambda: tmp_path / "checkout")  # no .env unless a test writes one
    monkeypatch.delenv(exegol.ENV_WRAPPER, raising=False)
    monkeypatch.delenv(exegol.ENV_IMAGE, raising=False)
    return home


def test_exegol_paths_derive_from_the_wrapper_install(tmp_path, monkeypatch):
    from magi.config import exegol
    home = _fake_wrapper_install(tmp_path, monkeypatch)
    assert exegol.wrapper_bin() == str(home / ".local/bin/exegol")
    assert PodManager({}, client=no_client()).wrapper_bin == str(home / ".local/bin/exegol")
    (home / ".local/bin/exegol").unlink()
    assert exegol.wrapper_bin() == "exegol"                                 # none found: the bare name


def test_exegol_overrides_come_from_env_then_the_checkout_env_file(tmp_path, monkeypatch):
    from magi.config import exegol
    _fake_wrapper_install(tmp_path, monkeypatch)
    assert exegol.default_image() == "free"                                # no override anywhere: Exegol Community
    (tmp_path / "checkout").mkdir()
    (tmp_path / "checkout/.env").write_text("MAGI_WEB_TOKEN=x\nMAGI_EXEGOL_WRAPPER='/srv/exegol'\nMAGI_EXEGOL_IMAGE=full\n")
    assert (exegol.wrapper_bin(), exegol.default_image()) == ("/srv/exegol", "full")
    monkeypatch.setenv(exegol.ENV_WRAPPER, "/opt/bin/exegol")
    monkeypatch.setenv(exegol.ENV_IMAGE, "light")
    assert (exegol.wrapper_bin(), exegol.default_image()) == ("/opt/bin/exegol", "light")


def test_my_resources_is_found_as_the_provisioning_script_finds_it(tmp_path, monkeypatch):
    """The override (environment, else `.env`), else `my_resources_path` of ~/.exegol/config.yml, else
    ~/.exegol/my-resources: Pod up reads records where the script writes them."""
    from magi.config import exegol
    home = _fake_wrapper_install(tmp_path, monkeypatch)
    monkeypatch.delenv(exegol.ENV_MY_RESOURCES, raising=False)
    assert exegol.my_resources() == home / ".exegol/my-resources"
    (home / ".exegol").mkdir()
    (home / ".exegol/config.yml").write_text("config:\n  my_resources_path: '/srv/mr'\n  other: 1\n")
    assert str(exegol.my_resources()) == "/srv/mr"
    (tmp_path / "checkout").mkdir()
    (tmp_path / "checkout/.env").write_text("MAGI_EXEGOL_MY_RESOURCES=/data/mr\n")
    assert str(exegol.my_resources()) == "/data/mr"
    monkeypatch.setenv(exegol.ENV_MY_RESOURCES, "/env/mr")
    assert str(exegol.my_resources()) == "/env/mr"


# ---------------------------------------------------------------- the directories pods share, the setup of a new pod
@pytest.fixture
def host(tmp_path, monkeypatch) -> Host:
    return host_at(tmp_path, monkeypatch)


def _volumes(cmd: list[str]) -> list[str]:
    return [cmd[i + 1] for i, a in enumerate(cmd) if a in ("-V", "--volume")]


def test_a_created_pod_mounts_each_shared_directory_the_operator_and_the_host_leave_it(tmp_path, host):
    """An opt-out in the wrapper arguments, a directory the host lacks or resources disabled in the wrapper's
    configuration each leave out that directory alone."""
    mine, resources = f"{host.my_resources}:/opt/my-resources:ro", f"{host.resources}:/opt/resources:ro"
    assert _volumes(host.created(tmp_path)) == [mine, resources]
    assert _volumes(host.created(tmp_path, wrapper_args=["--no-my-resources"])) == [resources]
    assert _volumes(host.created(tmp_path, wrapper_args=["--no-exegol-resources"])) == [mine]
    assert _volumes(host.created(tmp_path, "--no-my-resources")) == [resources]
    assert _volumes(host.created(tmp_path, "--no-exegol-resources", wrapper_args=["--no-my-resources"])) == []

    config = host.home / ".exegol/config.yml"
    config.write_text("config:\n    enable_exegol_resources: False  # not here\n")
    assert _volumes(host.created(tmp_path)) == [mine]
    host.resources.rename(host.home / "tools")
    config.write_text("volumes:\n    exegol_resources_path: ~/tools\nconfig:\n    enable_exegol_resources: True\n")
    assert _volumes(host.created(tmp_path)) == [mine, f"{host.home}/tools:/opt/resources:ro"]
    config.unlink()
    host.my_resources.rmdir()
    assert _volumes(host.created(tmp_path)) == []


@pytest.mark.security
def test_no_volume_of_a_created_pod_but_its_own_workspace_is_writable(tmp_path, host):
    """The wrapper is told to leave out its own writable mounts of the shared directories, and every volume MAGI
    names is read-only."""
    (tmp_path / "vpn").mkdir()
    (tmp_path / "vpn/lab.ovpn").write_text("client\n")
    for default, pod in (((), {}), ((), {"workspace": "workspace"}), ((), {"vpn": "vpn/lab.ovpn", "network": "host"}),
                         (("--no-gui",), {"desktop": True, "caps": ["NET_ADMIN"]}),
                         (("--no-my-resources",), {}), ((), {"wrapper_args": ["--no-exegol-resources"]})):
        cmd = host.created(tmp_path, *default, **pod)
        assert {"--no-my-resources", "--no-exegol-resources"} <= set(cmd), cmd
        assert not {"--my-resources", "--exegol-resources"} & set(cmd), cmd
        assert all(v.endswith(":ro") for v in _volumes(cmd)), cmd
        assert [cmd[i + 1] for i, a in enumerate(cmd) if a in ("-w", "--workspace")] == (
            [str(tmp_path.resolve() / "workspace")] if "workspace" in pod else []), cmd


def test_a_new_pod_is_set_up_from_my_resources_once_before_it_is_reported_ready(tmp_path, monkeypatch, host):
    """The setup runs in a container Pod up created, before the wait for READY; an existing container and a pod
    without My-Resources are never set up."""
    from magi.commands.pods import HostPods
    docker_from_env(monkeypatch, host.docker)
    d = new_engagement(tmp_path / "engagements/osints/box", "box", "osint", scope=[{"kind": "host", "value": "10.0.0.5"}])
    pods = HostPods(d, lambda: CFG)
    host.setup = (0, b"[EXEGOL] Installing apt packages\nReading package lists\n")
    out = pods.up(no_wait=False)
    assert "My-Resources setup: done\n    Installing apt packages\n" in out and "Reading package lists" not in out
    [(_exec, name, argv)] = host.setups()
    assert name == "exegol-box" and argv[-1] == "/.exegol/load_supported_setups.sh"
    assert [e[0] for e in host.docker.log] == ["exec", "logs", "exec"]
    assert host.names() == [browsers.home_files(browsers.pick("box"))] and browsers.pick("box") in out

    assert "setup" not in pods.up(no_wait=False)
    host.docker.by_name["exegol-box"].status = "exited"
    assert "setup" not in pods.up(no_wait=True)
    assert len(host.setups()) == 1 and len(host.commands) == 1

    host.docker.by_name.clear()
    assert "My-Resources setup: done" in pods.up(no_wait=True)              # it leaves out the wait for READY alone
    assert len(host.setups()) == 2
    host.created(tmp_path, wrapper_args=["--no-my-resources"])
    assert len(host.setups()) == 2


def test_the_setup_follows_the_mounts_the_pod_was_made_with(tmp_path, host):
    """A My-Resources that appears or goes while the wrapper runs changes neither the pod's mounts nor its setup."""
    host.meanwhile = host.my_resources.rmdir
    assert f"{host.my_resources}:/opt/my-resources:ro" in _volumes(host.created(tmp_path))
    assert len(host.setups()) == 1
    host.meanwhile = host.my_resources.mkdir
    assert not any("/opt/my-resources" in v for v in _volumes(host.created(tmp_path)))
    assert len(host.setups()) == 1


@pytest.mark.security
def test_o7_pod_shell_enters_an_existing_pod_and_creates_none_and_each_opening_is_audited(tmp_path, monkeypatch, host):
    """O7: `magi pod shell` creates no pod (`exegol start` would, with the wrapper's own mounts), and each attempt
    leaves the audit line the web's terminal does."""
    from magi.cli.main import app
    docker_from_env(monkeypatch, host.docker)
    d = new_engagement(tmp_path / "engagements/labs/box", "box", "lab", scope=[{"kind": "host", "value": "10.0.0.5"}])
    entered: list[list[str]] = []
    monkeypatch.setattr(subprocess, "call", lambda cmd: entered.append(cmd) or 0)
    shell = ["pod", "shell", "-d", str(d)]
    missing = CliRunner().invoke(app, shell)
    assert missing.exit_code == 2 and "exegol-box" in missing.output and "magi pod up" in missing.output
    assert entered == [] and host.docker.by_name == {}
    pod = host.docker.add("exegol-box", "exited")
    assert CliRunner().invoke(app, shell).exit_code == 0
    assert pod.status == "running" and [cmd[1:] for cmd in entered] == [["start", "box"]]
    trail = [json.loads(line) for line in (tmp_path / "engagements" / ".audit.jsonl").read_text().splitlines()]
    assert [(x["action"], x["detail"], x["engagement"], x["outcome"]) for x in trail] == [
        ("terminal.open", "exegol-box", "labs/box", said) for said in ("refused", "ok")]


@pytest.mark.parametrize(("setup", "said"), [
    ((1, b"[EXEGOL] Installing apt packages\nE: Unable to locate package nope\n"), ("failed (exit 1)", "Unable to locate package nope")),
    ((127, b"timeout: failed to run command: No such file or directory\n"), ("failed (exit 127)", "No such file or directory")),
    ((124, b"[EXEGOL] Installing apt packages\n"), ("timed out after 600s", "Installing apt packages")),
    (APIError("the daemon went away"), ("not seen to its end", "the daemon went away"))])
def test_a_setup_that_fails_is_reported_and_leaves_the_pod(tmp_path, host, setup, said):
    host.setup = setup
    info = PodManager(CFG["pods"], client=cast(Any, host.docker)).create(acme_engagement(), tmp_path)
    assert info.status == "running" and info.container in host.docker.by_name
    assert info.setup and all(s in info.setup for s in said)


def test_pod_up_holds_a_pod_to_the_memory_the_setting_names_and_asks_docker_nothing_without_one(tmp_path, monkeypatch, host):
    """A running pod takes a change up too, and a stopped one from the web goes to the host agent for it, since the web's
    proxy changes no container. Docker reads 0 as no change, so a limit is taken away by one no machine reaches."""
    from types import SimpleNamespace

    from magi.commands import REGISTRY
    from magi.commands.pods import HostPods
    from magi.web.pods import AgentPods
    docker_from_env(monkeypatch, host.docker)
    d = new_engagement(tmp_path / "engagements/osints/box", "box", "osint")
    agent = FakeAgent()
    pods, web = HostPods(d, lambda: CFG), AgentPods(d, lambda: CFG, lambda: host.docker, agent)

    def asked() -> list[tuple[int, int]]:
        return [(int(e[3]), int(e[5])) for e in host.docker.log if e[:2] == ("docker", "update")]

    def offered(of: Any) -> bool:
        return REGISTRY["pod-up"].requires(cast(Any, SimpleNamespace(d=d, pods=of, pod=of.status())))[0]

    def shown() -> tuple[str | None, str | None]:
        st = web.status()
        return st["memory"], st["memory_due"]
    assert "memory" not in pods.up(no_wait=True) and shown() == (None, None) and asked() == []
    pod, gib = host.docker.by_name["exegol-box"], 1 << 30
    for size, held in (("16g", 16 * gib), ("512M", gib // 2), ("1.5 GiB", 3 * gib // 2)):
        assert not offered(pods) and not offered(web)
        amend_engagement(d, pod={"memory": size})
        assert shown()[1] == size and offered(pods) and offered(web)
        assert f"\n  memory: {size} at most" in pods.up(no_wait=True) and shown() == (size, None)
        assert asked()[-1] == (held, held)                              # as much with swap as without: none
    assert len(asked()) == 3

    pod.stop()
    web.up(no_wait=True)
    assert pod.status == "running" and agent.calls == []                # as the setting says: Docker starts it
    amend_engagement(d, pod={})
    pod.stop()
    assert shown() == ("1.5g", "no limit")
    web.up(no_wait=True)
    assert pod.status == "exited" and [c[0] for c in agent.calls] == ["up"]
    assert "memory" not in pods.up(no_wait=True) and pod.status == "running" and shown() == (None, None)
    most, with_swap = asked()[-1]
    assert most > 1 << 60 and with_swap - most > 1 << 60
    pod.stop()
    pods.up(no_wait=True)
    assert len(asked()) == 4 and len(host.commands) == 1


# -------------------------------------------------------- pod start and removal, exec re-resolution, GUI display
@pytest.fixture
def acme() -> tuple:
    """(a fake Docker, a pod manager over it, the engagement `acme`)."""
    dk = FakeDocker()
    return dk, PodManager(CFG["pods"], client=cast(Any, dk)), acme_engagement()


def test_an_existing_pod_starts_through_docker_on_every_path(tmp_path, acme):
    """Start (CLI, the web's Start button) and `pod up` on an existing stopped container start it through Docker; a
    running one is left as it is."""
    from magi.commands.pods import pod_action
    dk, pm, e = acme
    box = dk.add("exegol-acme", "exited")
    pm.start(e, tmp_path)
    pm.start(e, tmp_path)                                                             # already running: nothing to do
    assert dk.log == [("start", "exegol-acme")]
    box.status = "exited"
    assert "exegol-acme" in pod_action(e, tmp_path, {"pods": CFG["pods"]}, lambda: dk, "start")
    box.status = "exited"
    pm.create(e, tmp_path, wait_ready=False)
    assert dk.log == [("start", "exegol-acme")] * 3 and box.status == "running"


def test_wrapper_pod_remove_reports_a_failed_exegol_remove_and_never_falls_back_to_docker_rm(tmp_path, monkeypatch, acme):
    """Removal is `exegol remove -F` only. The questions `-F` does not skip are answered `y` on stdin, or the wrapper
    stops at end of input and the pod stays."""
    import subprocess

    from magi.pods import manager as M
    dk, pm, e = acme
    box = dk.add("exegol-acme", "running")
    calls: list[list[str]] = []
    inputs: list[str | None] = []

    def wrapper(code: int, gone: bool):
        def run(cmd, **kw):
            calls.append(cmd)
            inputs.append(kw.get("input"))
            if gone and (kw.get("input") or "").startswith("y\n"):    # the workspace question answered yes
                box.remove(force=True)
            return subprocess.CompletedProcess(cmd, code, "", "[!] container is locked by another process\n")
        return run
    monkeypatch.setattr(M.subprocess, "run", wrapper(1, gone=False))
    monkeypatch.setattr(pm, "wrapper_available", lambda: None)
    with pytest.raises(M.PodError):                              # no wrapper here: nothing ran
        pm.remove(e, tmp_path)
    monkeypatch.setattr(pm, "wrapper_available", lambda: "/opt/exegol")
    with pytest.raises(M.PodError, match=r"exegol-acme.*\(exit 1\).*locked by another process"):
        pm.remove(e, tmp_path)
    assert calls == [[pm.wrapper_bin, "remove", "-F", "acme"]]
    assert inputs == ["y\ny\n"]                                    # a Sentinel-history answer and a workspace answer
    assert dk.by_name["exegol-acme"] is box and ("remove", "exegol-acme") not in dk.log      # no docker rm behind it
    monkeypatch.setattr(M.subprocess, "run", wrapper(0, gone=True))
    pm.remove(e, tmp_path)
    assert "exegol-acme" not in dk.by_name and len(calls) == 2
    pm.remove(e, tmp_path)                                                            # nothing left: nothing to run
    assert len(calls) == 2


def test_exec_service_follows_a_recreated_pod():
    """The service names its pod, so it reaches the recreated container and takes its new id and shell environment;
    a pod that is gone is an ExecError."""
    from magi.engagement.models import ScanPolicy
    from magi.exec.service import ExecError, ExecService
    dk = FakeDocker()
    old = dk.add("exegol-acme", "running", zsh_path="/old/bin")
    svc = ExecService("exegol-acme", client=cast(Any, dk), scan=lambda: ScanPolicy(user_agent="One/1.0"))
    assert svc._raw(["true"])[0] == 0 and svc.container.id == old.id
    assert svc.show_browser() == svc.show_browser() == "UA=One/1.0"
    assert "PATH=/old/bin" in svc.shell_env_prelude()
    old.remove()
    new = dk.add("exegol-acme", "running", zsh_path="/new/bin")
    assert svc._raw(["true"])[0] == 0 and svc.container.id == new.id
    assert "PATH=/new/bin" in svc.shell_env_prelude()                     # not the old image's cached prelude
    assert svc.show_browser() == "UA=One/1.0"
    assert sum(HOME_FILES_SH in e[2] for e in dk.log if e[0] == "exec") == 2     # the new pod's home as the old one's
    held = svc.container
    new.remove()
    with pytest.raises(ExecError):
        svc._raw(["true"])
    again = dk.add("exegol-acme", "running", zsh_path="/again/bin")
    svc._c = held                                                           # stale handle held across the recreate
    assert svc._on_container(lambda c: c.put_archive("/workspace", b"")) and svc.container is held
    assert svc._raw(["true"])[0] == 0 and svc.container.id == again.id
    assert "PATH=/again/bin" in svc.shell_env_prelude()


def test_gui_evidence_is_saved_through_the_confined_writer_not_argv():
    """A desktop JPEG in base64 is beyond one argv string (MAX_ARG_STRLEN, 128 KiB): it goes to the pod's confined
    writer as bytes."""
    import os

    from magi.exec.gui import GuiError
    from magi.exec.service import ExecError, ExecRefused
    big = b"\xff\xd8" + os.urandom(200_000)
    pod = _GuiPod(image=big)
    _data, meta = _gui(pod).screenshot(1280, save="evidence/shots/../desk.jpg")
    _who, argv, stdin = pod.calls[-1]
    assert argv == ["put_file", "/workspace/evidence/desk.jpg"] and stdin == big
    assert pod.saved == {"/workspace/evidence/desk.jpg": big} and meta["saved"] == "/workspace/evidence/desk.jpg"
    assert max(len(a) for _w, args, _s in pod.calls for a in args) < 1024    # no argument carries the image

    for failure in (ExecError("write failed: No space left on device"), ExecRefused("is not a regular file")):
        class Full(_GuiPod):
            def put_file(self, path, data, *, parents=True, failure=failure):
                raise failure
        with pytest.raises(GuiError, match=f"not saved.*{str(failure)[-12:]}"):
            _gui(Full()).screenshot(1280, save="evidence/desk.jpg")


def test_gui_scale_survives_a_resumed_session():
    """The scale of the last screenshot is kept in the pod, so a fresh GuiService maps coordinates the same way."""
    pod = _GuiPod()
    first = _gui(pod)
    assert first.screenshot(800)[1]["scale"] == 0.5
    assert first.click(100, 50) == "left click at 200,100"
    resumed = _gui(pod)
    assert resumed.click(100, 50) == "left click at 200,100"
    assert _gui(_GuiPod()).click(100, 50) == "left click at 100,50"           # never screenshotted: unscaled


def test_nat_pod_published_ports_bound_listener_allocation_and_publishing_stays_operator_declared():
    """A nat pod without its own VPN books listeners only on ports it publishes host==container, and no pool port is
    published for it."""
    from magi.state import listeners as L
    specs = ["7000", "127.0.0.1:8000:8443", "9000-9002:9000-9002:tcp", "5353:5353:udp", "8443:8443", "7100:tcp",
             "2083-2084", "9000-9002/tcp", "junk"]
    want = [7000, 9000, 9001, 9002, 8443, 7100, 2083, 2084]   # Exegol `-p` syntax; a renumbered port is no listener
    assert L.published_ports(specs) == want
    assert L.restricted_to(acme_engagement(ports=specs).pod) == want and L.restricted_to(acme_engagement().pod) == []
    assert L.restricted_to(acme_engagement(network="nat", ports=specs).pod) == want                   # nat (Exegol Pro) publishes alike
    for other in (acme_engagement(network="host", ports=specs), acme_engagement(vpn="lab.ovpn", ports=specs)):
        assert L.restricted_to(other.pod) is None
    pools = CFG["coordinator"]["listener_ports"]
    published = L.restricted_to(acme_engagement(ports=specs).pod)
    assert published is not None
    assert L.next_port(pools, "shell", set(), published) == 8443                      # the pool's published entry first
    assert L.next_port(pools, "shell", {8443}, published) == 7000                     # then declaration order
    assert L.next_port(pools, "c2", {8443}, published) == 2083                        # the purpose's own pool before others
    assert L.next_port(pools, "c2", {8443, 2083, 7000, 9000, 9002}, published) == 9001  # a published 9001 is the operator's call
    assert L.next_port(pools, "c2", set(want), published) is None
    text = L.exhausted_text(pools, "c2", published)
    assert all(str(p) in text for p in published) and "443" in text            # what it publishes, the pool port to add
    assert all(str(p) in L.exhausted_text(pools, "shell", []) for p in (443, 8443, 9443, 2087))   # the pool ports to publish
    assert "444" in L.exhausted_text(pools, "c2", [443, 8443, 2083])           # past the pool


def test_a_wrapper_pod_publishes_exactly_the_declared_ports_on_the_edition_independent_network(tmp_path):
    pm = PodManager(CFG["pods"], client=no_client())
    cmd = pm.wrapper_command(acme_engagement(ports=["7000:7000"]), tmp_path, {})
    assert cmd[cmd.index("--network") + 1] == "docker"                                  # the edition-independent default
    assert [cmd[i + 1] for i, a in enumerate(cmd) if a == "-p"] == ["7000:7000"]
    assert [a for a in pm.wrapper_command(acme_engagement(), tmp_path, {}) if a == "-p"] == []


def test_closing_an_attached_exec_whose_response_file_is_already_closed_masks_nothing():
    """Over a unix socket docker-py's response holds a file the wrapper's close has closed: closing it raises
    ValueError, which is no outcome of the exec."""
    from magi.exec.dockerapi import AttachedExec

    class Closed:
        def close(self) -> None:
            raise ValueError("I/O operation on closed file.")

        def settimeout(self, _timeout) -> None:
            pass

    class Wrapped:
        _sock = Closed()
        _response = Closed()

        def close(self) -> None:
            pass
    AttachedExec(cast(Any, None), "exec", Wrapped(), 5).close()
