"""Runner updates (`runtime/updates.py`): versions, update recipes, image pins, the conform record after an update and
the `magi runtime` commands that show them."""
import re
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest
from docker.errors import DockerException
from fixtures.agent import agent_repo
from fixtures.engyaml import load_yaml
from fixtures.fake_docker import Client, MemoryRunner, docker_from_env, stack
from fixtures.frozen import frozen_cfg, frozen_harness_in
from fixtures.runner import installs, maintenance_stack, npm_runner, ticking_clock
from typer.testing import CliRunner

from magi.cli.main import app
from magi.config.edit import HarnessEditor
from magi.config.schema import HarnessConfigError
from magi.runtime import health as H
from magi.runtime import maintenance as M
from magi.runtime import updates as U


def _pi_cfg(*, bindings: dict | None = None, **runner) -> dict:
    """A harness config of one pi runner, `pi` (container magi-runner-pi, cli_version 1.1.0; `runner` adds or replaces its
    keys), with `bindings` when given."""
    cfg = {"runtime": {"runners": {"pi": {"container": "magi-runner-pi", "driver": "pi", "cli_version": "1.1.0", **runner}}}}
    return cfg | {"bindings": bindings} if bindings else cfg


def test_updates_helpers():
    assert U.version_of("1.1.0 (pi)") == "1.1.0" and U.version_of("v1.18.35") == "1.18.35"
    assert U.version_of("pi 1.1.0") == "1.1.0" and U.version_of(" ok\n") == "ok" and U.version_of(None) is None
    runner = npm_runner()
    cfg0 = _pi_cfg()
    assert U.update(stack(runner), cfg0, "pi", "1.1.1")[0]
    assert "pi-coding-agent@1.1.1" in installs(runner)[-1]                  # the exact release, installed as root
    assert [user for cmd, user in runner.execs if cmd[0] == "sh"] == ["root"]


def test_a_pi_runner_keyed_any_name_gets_the_pi_components_and_update_recipes():
    """Updates dispatch on the runner's driver, not its key."""
    def answer(cmd, user):
        if cmd[0] == "sh":
            return 0, b"ok\n"
        if cmd[0] != "cat":                                           # `pi --version` and the extension's probe differ
            return 0, b"1.1.0\n" if cmd[0] == "pi" else b"3.4.2\n"
    runner = MemoryRunner(answer)
    client = Client({"magi-runner-my": runner})
    cfg = {"runtime": {"runners": {"myrunner": {"container": "magi-runner-my", "driver": "pi", "cli_version": "1.0.9",
                                                "extension_version": "3.4.1"}}}}
    rows = U.versions(client, cfg, check_latest=False)
    assert [(r.runner, r.component, r.title, r.installed, r.pinned) for r in rows] == [
        ("myrunner", None, "CLI", "1.1.0", "1.0.9"), ("myrunner", "pi-auth", "Anthropic auth extension", "3.4.2", "3.4.1")]
    rows[0].latest = "1.2.0"
    assert rows[0].outdated is True and rows[1].outdated is None                  # only the pinned CLI has a newer release
    assert U.update(client, cfg, "myrunner", "1.2.0")[0] and "pi-coding-agent@1.2.0" in installs(runner)[-1]
    assert U.update(client, cfg, "pi-auth", "3.5.0")[0] and "pi-anthropic-auth@3.5.0" in installs(runner)[-1]


def test_update_refuses_a_version_that_is_not_a_semver(monkeypatch):
    from magi.runtime import updates as U

    touched, execs = [], []

    class Container:
        status = "running"

        def exec_run(self, cmd, **kw):
            execs.append(cmd)
            return 0, b"2.0.0"

        def put_archive(self, d, data):
            return True

    def served(name):
        touched.append(name)
        return Container()

    cfg = {"runtime": {"runners": {"pi": {"container": "magi-runner-pi", "driver": "pi", "cli_version": "1.0.0"}}}}

    for target in ("pi", "pi-auth"):              # the extension path goes through the same guard
        touched.clear()
        execs.clear()
        ok, msg, inst = U.update(Client(served), cfg, target, "1.2.3; id")
        assert ok is False and inst is None and "refusing version" in msg and not touched and not execs   # nothing hit Docker
        ok, msg, inst = U.update(Client(served), cfg, target, "1.2.3\n")   # `$` alone would let a trailing newline through
        assert ok is False and inst is None and "refusing version" in msg and not touched and not execs
    ok, _msg, inst = U.update(Client(served), cfg, "pi", "1.2.3")
    assert ok is True and inst == "2.0.0" and execs and execs[0][0] == "sh"
    assert "@earendil-works/pi-coding-agent@1.2.3" in execs[0][2]                  # the exact npm release
    ok, _msg, inst = U.update(Client(served), cfg, "pi-auth", "1.2.3")
    assert ok is True and inst == "2.0.0"
    assert any(cmd[0] == "sh" and "@gotgenes/pi-anthropic-auth@1.2.3" in cmd[2] for cmd in execs)   # TARGET_RE-checked


def test_an_update_of_the_outdated_takes_each_component_by_its_own_recipe_and_a_failure_does_not_block_the_rest(
        tmp_path, monkeypatch):
    monkeypatch.setattr(U, "latest_version", lambda name, **kw: "1.1.0")

    def answer(cmd, user):
        if user == "root" and "pi-anthropic-auth" in str(cmd[2] if len(cmd) > 2 else ""):   # the extension update fails
            return 1, b"boom"
        return 0, b"ok"
    cfg = {"runtime": {"runners": {"pi": {"container": "magi-runner-pi", "driver": "pi", "cli_version": "1.0",
                                          "extension_version": "0.1"},
                                   "pi2": {"container": "magi-runner-pi2", "driver": "pi", "cli_version": "1.0"}}}}
    on = maintenance_stack(tmp_path, MemoryRunner(answer))
    done = on.update_outdated(cfg, force=True)
    comps = [(u.runner, u.component) for u in done]
    assert comps == [("pi", "pi"), ("pi", "pi-auth"), ("pi2", "pi"), ("pi2", "pi-auth")]   # every component, own recipe
    assert [u.ok for u in done] == [True, False, True, False]   # an extension failure did not stop anything

    def cut(cmd, user):
        if user == "root" and "pi-coding-agent" in str(cmd):
            raise DockerException("the daemon went away")
        return 0, b"ok"
    done = maintenance_stack(tmp_path, MemoryRunner(cut)).update_outdated(cfg, force=True)
    assert [(u.component, u.ok) for u in done] == [("pi", False), ("pi-auth", True), ("pi", False), ("pi-auth", True)]
    assert "the daemon went away" in done[0].output                       # what is installed is told beside what is not
    monkeypatch.setattr(U, "latest_version", lambda name, **kw: "ok")        # what every component reports: current
    assert on.update_outdated(cfg, force=True) == []


def test_an_update_pins_its_version_into_harness_yaml_and_the_dockerfile_and_says_what_the_pin_left_undone(tmp_path):
    """No Dockerfile beside the yaml is a host-only pin, a missing harness.yaml is written from the default,
    one that does not load is reported, and a failed install pins nothing."""
    cfg = frozen_cfg()
    (tmp_path / "repo").mkdir()
    repo = agent_repo(tmp_path / "repo")
    on = maintenance_stack(tmp_path, npm_runner(version=b"1.2.0\n"))
    done = on.update(cfg, "pi", "1.2.0", force=True, pin_to=repo / "harness.yaml")
    assert (done.ok, done.after, done.pinned, done.pin_note) == (True, "1.2.0", "synced", "")
    assert load_yaml(repo / "harness.yaml")["runtime"]["runners"]["pi"]["cli_version"] == "1.2.0"
    assert "ARG PI_VERSION=1.2.0" in (repo / "docker/runner-pi/Dockerfile").read_text()

    bare = tmp_path / "bare"                                   # no docker/ next to harness.yaml
    bare.mkdir()
    done = on.update(cfg, "pi", "1.2.0", force=True, pin_to=frozen_harness_in(bare))
    assert (done.pinned, done.pin_note) == ("host-only", M.HOST_PIN_NOTE)
    assert load_yaml(bare / "harness.yaml")["runtime"]["runners"]["pi"]["cli_version"] == "1.2.0"   # the yaml still takes it
    assert on.update(cfg, "pi", "1.2.0", force=True).pinned is None                  # no pin_to: nothing recorded

    (tmp_path / "live").mkdir()
    done = on.update(cfg, "pi", "1.2.0", force=True, pin_to=(missing := tmp_path / "live" / "harness.yaml"))
    assert done.pinned == "host-only" and load_yaml(missing)["runtime"]["runners"]["pi"]["cli_version"] == "1.2.0"
    assert load_yaml(missing)["bindings"] == {}                                         # the default's, with the pin
    (broken := tmp_path / "broken.yaml").write_text("roles: 3\n")
    done = on.update(cfg, "pi", "1.2.0", force=True, pin_to=broken)
    assert done.ok and done.pinned is None and done.pin_error and done.pin_error in done.pin_note
    failed = maintenance_stack(tmp_path, npm_runner(install_code=1)).update(
        cfg, "pi", "1.2.0", force=True, pin_to=repo / "harness.yaml")
    assert not failed.ok and failed.pinned is None and "npm ERR!" in failed.output     # a failed install pins nothing
    with pytest.raises(M.Unknown):
        on.update(cfg, "nothing", force=True)


def _synced_repo(tmp_path) -> tuple[Path, Path]:
    """`fixtures.agent.agent_repo` with its image pins synced to its harness.yaml, whose CLI pin starts out of step:
    (the repository, its harness.yaml)."""
    repo = agent_repo(tmp_path)
    hy = repo / "harness.yaml"
    U.sync_arg_pins(hy)
    return repo, hy


def test_an_extension_pin_is_recorded_and_drift_between_yaml_and_image_is_reported_and_synced(tmp_path):
    repo, hy = _synced_repo(tmp_path)
    assert U.record_pin(hy, "pi-auth", "3.5.0") == "synced"
    assert load_yaml(hy)["runtime"]["runners"]["pi"]["extension_version"] == "3.5.0"
    assert "ARG PI_AUTH_VERSION=3.5.0" in (repo / "docker/runner-pi/Dockerfile").read_text()
    assert [ok for line, ok in U.pin_report(hy) if line.split()[0] in ("pi", "pi-auth")] == [True, True]
    HarnessEditor(hy).set_runner("pi", extension_version="3.6.0")       # a yaml-only pin drifts ahead of the image
    assert ("pi-auth", False) in [(line.split()[0], ok) for line, ok in U.pin_report(hy)]
    U.sync_arg_pins(hy)
    assert "ARG PI_AUTH_VERSION=3.6.0" in (repo / "docker/runner-pi/Dockerfile").read_text()


def test_latest_is_never_written_as_a_pin(tmp_path):
    with pytest.raises(ValueError, match="refusing to pin"):
        U.record_pin(agent_repo(tmp_path) / "harness.yaml", "pi", "latest")


def test_pi_components_update_in_place_through_npm():
    runner = npm_runner(version=b"3.5.0\n")
    client = stack(runner)
    cfg = _pi_cfg(extension_version="3.4.2")
    ok, _out, inst = U.update(client, cfg, "pi-auth", "3.5.0")
    assert ok and inst == "3.5.0"
    ok, _out, _inst = U.update(client, cfg, "pi", "1.2.0")
    ran = installs(runner)
    assert len(ran) == 2
    # the auth extension: exact version, no copies of its pi peers, entry list regenerated for the harness command
    assert "@gotgenes/pi-anthropic-auth@3.5.0" in ran[0] and "--legacy-peer-deps" in ran[0]
    assert "> /opt/pi-ext/auth-entries.txt" in ran[0]
    assert "@earendil-works/pi-coding-agent@1.2.0" in ran[1] and "--ignore-scripts" in ran[1]


BUILD_FLAG = "MAGI_PI_AUTH_EXTENSION=1"                  # the build switch every not-installed answer names


def _without_extension() -> MemoryRunner:
    """A pi runner on an image built without the auth extension: the extension's probe answers that its package
    directory is absent, pi reports 1.1.0, an install succeeds and a `sh -c` script with arguments runs for real."""
    def answer(cmd, user):
        if cmd[0] == "node":
            return 0, U.NOT_INSTALLED.encode() + b"\n"
        if cmd[0] == "pi":
            return 0, b"1.1.0\n"
        if cmd[0] == "sh" and len(cmd) > 3:
            r = subprocess.run(cmd, capture_output=True, check=False)
            return r.returncode, r.stdout + r.stderr
        if cmd[0] == "sh":
            return 0, b"installed"
    return MemoryRunner(answer)


def test_a_component_the_image_does_not_hold_is_listed_as_not_installed_and_never_outdated(tmp_path, monkeypatch):
    """Its row has no version, latest release or error and says how to build it in;
    no update of the outdated components touches it."""
    monkeypatch.setattr(U, "latest_version", lambda name, **kw: "9.9.9")
    runner = _without_extension()
    cfg = _pi_cfg(extension_version="3.6.0")
    cli, ext = U.versions(stack(runner), cfg)
    assert (cli.installed, cli.latest, cli.outdated, cli.missing) == ("1.1.0", "9.9.9", True, None)
    assert (ext.component, ext.installed, ext.pinned, ext.latest, ext.error, ext.outdated) == (
        "pi-auth", None, "3.6.0", None, None, None)
    assert ext.missing is not None and BUILD_FLAG in ext.missing
    done = maintenance_stack(tmp_path, runner).update_outdated(cfg, force=True)
    assert [(u.component, u.ok) for u in done] == [("pi", True)] and len(installs(runner)) == 1


def test_an_update_of_a_component_the_image_does_not_hold_installs_nothing_and_says_how_to_build_it(tmp_path):
    runner = _without_extension()
    cfg = _pi_cfg()
    with pytest.raises(U.NotHeld, match=f"pi-auth.*{BUILD_FLAG}"):
        U.update(stack(runner), cfg, "pi-auth", "3.5.0")
    assert installs(runner) == []
    with pytest.raises(U.NotHeld):
        maintenance_stack(tmp_path, runner).update(cfg, "pi-auth", "3.5.0", force=True)
    assert installs(runner) == []


# ---------------------------------------------------------------- image pins


def test_write_arg_pin_refuses_a_missing_or_duplicated_arg_line(tmp_path):
    d = tmp_path / "docker"
    d.mkdir()
    (d / "Dockerfile").write_text("FROM x\nARG OTHER=1\n")
    with pytest.raises(ValueError, match="exactly one"):
        U.write_arg_pin("docker/Dockerfile", "PI_VERSION", "2.0.0", tmp_path / "harness.yaml")
    (d / "Dockerfile").write_text("FROM x\nARG PI_VERSION=1\nARG PI_VERSION=2\n")
    with pytest.raises(ValueError, match="exactly one"):
        U.write_arg_pin("docker/Dockerfile", "PI_VERSION", "2.0.0", tmp_path / "harness.yaml")
    (d / "Dockerfile").write_text("FROM x\nARG PI_VERSION=1\n")
    U.write_arg_pin("docker/Dockerfile", "PI_VERSION", "1.1.294", tmp_path / "harness.yaml")
    assert "ARG PI_VERSION=1.1.294" in (d / "Dockerfile").read_text()


def test_pins_sync_writes_only_drifted_args_and_keeps_base_digests(tmp_path):
    repo = agent_repo(tmp_path)
    hy = repo / "harness.yaml"
    before = U.base_images(hy)
    assert before and all(pinned for _rel, _ref, pinned in before)
    U.sync_arg_pins(hy)
    assert U.sync_arg_pins(hy) == []                                     # pins match: a second sync writes nothing
    HarnessEditor(hy).set_runner("pi", cli_version="1.2.0")
    assert U.sync_arg_pins(hy) == ["pi: PI_VERSION=1.2.0"]
    assert U.base_images(hy) == before                                   # FROM lines (digests) are never rewritten
    assert "ARG PI_VERSION=1.2.0" in (repo / "docker/runner-pi/Dockerfile").read_text()
    assert all(ok for _line, ok in U.pin_report(hy))

    core = repo / "docker/magi-core/Dockerfile"
    core.write_text(re.sub(r"@sha256:[0-9a-f]+", "", core.read_text()))   # every FROM by tag only
    unpinned = [line for line, ok in U.pin_report(hy) if not ok and "FROM" in line]
    assert len(unpinned) == core.read_text().count("\nFROM ") and all("docker/magi-core" in x for x in unpinned)


def test_a_third_party_compose_image_without_a_digest_fails_the_pins(tmp_path, monkeypatch):
    """compose.yaml's images no service of the file builds must carry a digest; the stack's own builds (`build:` with
    its `image:`, or `<project>-<service>`) carry none and pass."""
    repo, hy = _synced_repo(tmp_path)
    compose = repo / "compose.yaml"
    compose.write_text(f"""name: magi
services:
  proxy:
    image: vendor/proxy:0.3@sha256:{"0" * 64}
  magi-core:
    build: .
  magi-web:
    image: magi-magi-core
  runner:
    build: ./runner
    image: magi-runner:dev
  cache:
    image: vendor/cache:7
""")
    monkeypatch.setenv("MAGI_HARNESS_YAML", str(hy))
    assert {line.split()[1]: ok for line, ok in U.pin_report(hy) if line.startswith("compose.yaml")} == {
        "proxy": True, "cache": False}
    res = CliRunner().invoke(app, ["runtime", "pins"])
    assert res.exit_code == 1 and any("vendor/cache:7" in ln and "DRIFT" in ln for ln in res.output.splitlines())
    compose.write_text(compose.read_text().replace("vendor/cache:7", f"vendor/cache:7@sha256:{'1' * 64}"))
    assert CliRunner().invoke(app, ["runtime", "pins"]).exit_code == 0


def test_the_pins_read_harness_yaml_through_the_validated_loader(tmp_path, monkeypatch):
    """The pin reads take harness.yaml as every other reader does (`schema.load_harness`): a file the schema refuses
    is never read raw, and `magi runtime pins`, with or without --sync, names its problem and exits 1."""
    hy = agent_repo(tmp_path) / "harness.yaml"
    hy.write_text(hy.read_text().replace("cli_version:", "cli_versoin:", 1))
    for read in (U.pin_report, U.sync_arg_pins, lambda h: U.record_pin(h, "pi", "1.2.0")):
        with pytest.raises(HarnessConfigError, match="cli_versoin"):
            read(hy)
    monkeypatch.setenv("MAGI_HARNESS_YAML", str(hy))
    for args in (["runtime", "pins"], ["runtime", "pins", "--sync"]):
        res = CliRunner().invoke(app, args)
        assert res.exit_code == 1 and "cli_versoin" in res.output, args


# ---------------------------------------------------------------- the update record, conform after an update


def test_update_marks_conform_stale_until_every_binding_is_conformed_again(monkeypatch):
    ticking_clock(monkeypatch)
    runner = npm_runner()
    client = stack(runner)
    cfg = _pi_cfg(bindings={"opus": {"runner": "pi"}, "glm": {"runner": "pi"}})

    def conform_column():
        return {r.conform for r in U.versions(client, cfg, check_latest=False)}

    def conformed(**ok):
        assert H.record_conform(client, cfg, [SimpleNamespace(binding=b, ok=v) for b, v in ok.items()]) == []

    assert conform_column() == {"not run"}
    conformed(opus=True, glm=True)
    assert conform_column() == {"ok"}
    ok, _out, inst = U.update(client, cfg, "pi", "1.1.1")
    assert ok and inst == "1.1.1"
    assert conform_column() == {"not run since update"}
    conformed(opus=True)
    assert conform_column() == {"not run since update"}                            # glm still predates the update
    conformed(glm=False)
    assert conform_column() == {"failed: glm"}
    conformed(glm=True)
    assert conform_column() == {"ok"}


def test_a_failed_install_is_a_failure_and_leaves_the_conform_record(monkeypatch):
    ticking_clock(monkeypatch)
    runner = npm_runner(install_code=1)
    client = stack(runner)
    cfg = _pi_cfg(bindings={"opus": {"runner": "pi"}})
    H.record_conform(client, cfg, [SimpleNamespace(binding="opus", ok=True)])
    ok, out, _inst = U.update(client, cfg, "pi", "1.1.1")
    assert not ok and "npm ERR!" in out                                          # the install's own output travels with it
    assert U.versions(client, cfg, check_latest=False)[0].conform == "ok"


# ---------------------------------------------------------------- the commands


def test_the_runtime_commands_say_the_image_was_built_without_the_extension(tmp_path, monkeypatch):
    """`versions`, `update!` and `check` each say so, and `update! --all` updates pi alone."""
    frozen_harness_in(tmp_path)
    monkeypatch.setenv("MAGI_HARNESS_YAML", str(tmp_path / "harness.yaml"))
    monkeypatch.setattr(U, "latest_version", lambda name, **kw: "1.2.0")
    runner = docker_from_env(monkeypatch, stack(_without_extension())).get("magi-runner-pi")
    res = CliRunner().invoke(app, ["runtime", "versions", "--no-latest"])
    line = res.output.splitlines()[1]
    assert res.exit_code == 0 and "installed=-" in line and "err=" not in line
    assert line.endswith(f"  Anthropic auth extension not installed: {U.not_held('pi-auth')}")
    update = ["runtime", "update!", "--reason", "it lists no processes", "--no-pin", "--yes", "--root", str(tmp_path)]
    res = CliRunner().invoke(app, [*update, "pi-auth"])
    assert res.exit_code == 2 and installs(runner) == []
    assert "pi-auth" in res.output and BUILD_FLAG in res.output
    res = CliRunner().invoke(app, [*update, "--all"])
    assert res.exit_code == 0 and "pi/CLI 1.1.0 → 1.1.0" in res.output and "extension" not in res.output
    assert len(installs(runner)) == 1 and "@earendil-works/pi-coding-agent@1.2.0" in installs(runner)[0]
    res = CliRunner().invoke(app, ["runtime", "check"])
    assert res.exit_code == 0 and U.PI_AUTH_DIR + "/src/index.ts" in res.output and BUILD_FLAG in res.output


def test_absent_paths_names_the_command_files_the_running_image_does_not_hold(tmp_path):
    held = tmp_path / "callsource.ts"
    held.write_text("")
    gone = U.PI_AUTH_DIR + "/src/index.ts"
    rcfg = {"container": "magi-runner-pi", "command": ["pi", "--mode", "rpc", "-ne", "-e", gone, "-e", str(held),
                                                       "-e", "npm:some-extension", "--extension", "/nowhere/x.ts"]}
    absent = U.absent_paths(stack(_without_extension()), rcfg)
    assert [path for path, _why in absent] == [gone, "/nowhere/x.ts"]
    assert BUILD_FLAG in (absent[0][1] or "") and absent[1][1] is None
    assert U.absent_paths(stack(MemoryRunner(status="exited")), rcfg) == []
    assert U.absent_paths(stack(MemoryRunner()), {"container": "magi-runner-pi", "command": ["pi", "-ne"]}) == []
