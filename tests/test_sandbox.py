"""`scripts/sandbox.sh --rw` keeps writable only a directory under /tmp or /var/tmp apart from the checkout and home;
the suite's guards (`fixtures.sandbox`) refuse to run where either could be written."""
import os
import pwd
import shutil
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest
from fixtures import sandbox
from fixtures.fake_docker import FakeDocker, LocalDockerApi
from fixtures.frozen import REPO
from fixtures.pod import DirPod, LocalPod

SANDBOX = REPO / "scripts" / "sandbox.sh"
HOME = Path(pwd.getpwuid(os.getuid()).pw_dir)


def _refused(script: Path, directory: Path | str, tmp_path: Path) -> str:
    """The refusal of `script` asked to keep `directory` writable around a command that would leave a marker."""
    ran = tmp_path / "ran"
    r = subprocess.run(["bash", str(script), "--rw", str(directory), "touch", str(ran)], capture_output=True, text=True,
                       timeout=30, check=False)
    assert r.returncode == 2 and not ran.exists(), (directory, r.returncode, r.stderr)
    return r.stderr


@pytest.mark.parametrize("directory", ["/", "/tmp", "/var/tmp", "/tmp/../etc", HOME, HOME.parent, REPO, REPO / "tests",
                                       REPO / "scripts" / ".."])
def test_a_host_directory_outside_tmp_never_stays_writable(tmp_path, directory):
    assert "/var/tmp" in _refused(SANDBOX, directory, tmp_path)


def test_a_link_under_tmp_is_judged_by_where_it_leads(tmp_path):
    for target in (HOME, REPO, Path("/")):
        link = tmp_path / f"to-{target.name or 'root'}"
        link.symlink_to(target)
        assert "/var/tmp" in _refused(SANDBOX, link, tmp_path)
    assert "no such directory" in _refused(SANDBOX, tmp_path / "absent", tmp_path)


def test_a_checkout_under_tmp_is_never_writable_in_whole_or_in_part(tmp_path):
    """The masks (engagements/, the host agent's socket) are the checkout's, so under /tmp too no writable directory
    may hold it or lie in it."""
    checkout = tmp_path / "checkout"
    (checkout / "scripts").mkdir(parents=True)
    (checkout / "engagements").mkdir()
    script = Path(shutil.copy(SANDBOX, checkout / "scripts" / "sandbox.sh"))
    for directory in (checkout, checkout / "engagements", checkout / "scripts", tmp_path):
        assert f"it holds or lies in {checkout.resolve()}" in _refused(script, directory, tmp_path)


def test_a_worktrees_script_keeps_the_main_checkout_read_only_too(tmp_path):
    """Run from a git worktree, the script protects the main checkout as its own: the live engagements/ and the host
    agent's socket are the main checkout's."""
    main, tree = tmp_path / "main", tmp_path / "tree"
    git = ["git", "-c", "user.email=t@t", "-c", "user.name=t", "-C", str(main)]
    subprocess.run(["git", "init", "-q", str(main)], check=True)
    (main / "engagements").mkdir()
    subprocess.run([*git, "commit", "-q", "--allow-empty", "-m", "x"], check=True)
    subprocess.run([*git, "worktree", "add", "-q", "--detach", str(tree)], check=True)
    (tree / "scripts").mkdir()
    script = Path(shutil.copy(SANDBOX, tree / "scripts" / "sandbox.sh"))
    for directory in (main, main / "engagements"):
        assert f"it holds or lies in {main.resolve()}" in _refused(script, directory, tmp_path)


def _guard(request):
    """The suite's `pytest_configure`, the one of `tests/conftest.py` this run loaded."""
    conftest = REPO / "tests" / "conftest.py"
    return next(p.pytest_configure for p in request.config.pluginmanager.get_plugins()
                if getattr(p, "__file__", None) and Path(p.__file__).resolve() == conftest)


def _config(*args: Path, **attrs) -> SimpleNamespace:
    """A stand-in pytest config for a run of `args`: no --help, no --version; `attrs` such as an xdist `workerinput`."""
    return SimpleNamespace(args=[str(a) for a in args], option=SimpleNamespace(help=False, version=False), **attrs)


def test_the_unit_suite_refuses_to_start_where_home_or_the_checkout_is_writable(request, monkeypatch):
    guard = _guard(request)
    monkeypatch.delenv("MAGI_INTEGRATION", raising=False)
    monkeypatch.setattr(os, "access", lambda path, mode: False)
    assert guard(_config(REPO / "tests")) is None
    monkeypatch.setattr(os, "access", lambda path, mode: True)
    with pytest.raises(pytest.UsageError, match="the unit suite runs only where it cannot write") as refused:
        guard(_config(REPO / "tests"))
    assert str(HOME) in str(refused.value) and str(REPO) in str(refused.value)


def test_an_xdist_worker_runs_where_its_controller_does(request, monkeypatch):
    monkeypatch.setattr(os, "access", lambda path, mode: True)
    assert _guard(request)(_config(REPO / "tests", workerinput={"workerid": "gw0"})) is None


def test_only_an_integration_run_under_magi_integration_stays_on_the_host(request, monkeypatch):
    guard, integration = _guard(request), REPO / "tests" / "integration"
    monkeypatch.setattr(os, "access", lambda path, mode: True)
    monkeypatch.setenv("MAGI_INTEGRATION", "1")
    assert guard(_config(integration, Path(f"{integration}/test_x.py::test_y"))) is None
    for unit_too in ((integration, REPO / "tests" / "test_sandbox.py"), (REPO / "tests",), ()):
        with pytest.raises(pytest.UsageError):
            guard(_config(*unit_too))
    monkeypatch.delenv("MAGI_INTEGRATION")
    monkeypatch.setenv("MAGI_SCALE", "1")
    for alone in (integration, REPO / "tests" / "scale"):
        with pytest.raises(pytest.UsageError):
            guard(_config(alone))


_STAND_INS = [
    pytest.param(lambda tmp: LocalPod(str(tmp), tmp / "jobs", tmp / "transcripts", tmp / "tmux", tmp / "etc"), id="LocalPod"),
    pytest.param(DirPod, id="DirPod"),
    pytest.param(lambda tmp: LocalDockerApi(str(tmp)), id="LocalDockerApi"),
    pytest.param(lambda tmp: FakeDocker().runner(), id="HostRunner"),
]


@pytest.mark.parametrize("build", _STAND_INS)
def test_a_stand_in_that_runs_command_lines_on_this_host_is_built_only_where_the_sandbox_holds(tmp_path, monkeypatch,
                                                                                                build):
    """`fixtures.sandbox.require`: a stand-in that runs a command line in this host's shell is refused, naming the
    sandbox, in a process that can write the home directory or the checkout, as a throwaway script outside it is."""
    monkeypatch.setattr(sandbox, "writable", lambda: [str(HOME)])
    with pytest.raises(RuntimeError, match="scripts/sandbox.sh"):
        build(tmp_path)
    monkeypatch.setattr(sandbox, "writable", list)
    build(tmp_path)
