"""Suite-wide setup.

The unit suite starts only where it can write neither the invoking user's home directory nor this checkout, which is
what `scripts/sandbox.sh` gives: the stand-ins of `fixtures.pod` run command lines in this machine's shell.
`tests/integration` under MAGI_INTEGRATION, selected alone, runs on the host. It and `tests/scale` under MAGI_SCALE run
serially.

No unit test reads the operator's `harness.yaml` or reaches his Docker daemon, host agent or Exegol install. A test
that needs the configuration's values takes them from `fixtures.frozen`. A test's own code writes the ledger as the
holder of the coordinator's lock, while the code under test carries its own grant or none."""
import os
import sys
import weakref
from pathlib import Path
from unittest import mock

import pytest
from docker.errors import DockerException
from fixtures.frozen import EXEGOL_ENV, REPO, frozen_harness_in
from fixtures.sandbox import writable

import docker

sys.path.insert(0, str(REPO / "src"))
sys.path.insert(0, str(REPO / "scripts" / "bench"))       # `magibench`, the host-side bench package (scripts/bench)
sys.path.insert(0, str(REPO / "scripts" / "mutation"))    # `magimut`, the host-side mutation runner (scripts/mutation)
sys.path.insert(0, str(REPO / "scripts" / "plannercheck"))   # `plannercheck`, the planner's replay check
sys.path.insert(0, str(REPO / "scripts" / "skillmeasure"))  # `skillmeasure`, the skill-attachment measurement (scripts/skillmeasure)

INTEGRATION = REPO / "tests" / "integration"


def pytest_configure(config):
    """Refuse a unit run that could write the user's home directory or this checkout. An xdist worker runs where its
    controller does."""
    if hasattr(config, "workerinput") or config.option.help or config.option.version:
        return
    targets = [Path(str(arg).split("::", 1)[0]).resolve() for arg in config.args]
    on_host = bool(targets and os.environ.get("MAGI_INTEGRATION")) and all(
        INTEGRATION in (target, *target.parents) for target in targets)
    if not on_host and (found := writable()):
        raise pytest.UsageError(f"the unit suite runs only where it cannot write {' or '.join(found)}: run it as "
                                "`scripts/sandbox.sh .venv/bin/pytest ...` or through `scripts/check.sh`")


@pytest.hookimpl(tryfirst=True)
def pytest_cmdline_main(config):
    if (config.pluginmanager.hasplugin("xdist") and config.option.numprocesses is None
            and not hasattr(config, "workerinput") and not os.environ.get("MAGI_INTEGRATION")
            and not os.environ.get("MAGI_SCALE")):
        config.option.numprocesses = "auto"


def _unreachable_docker(*_args, **_kwargs):
    raise DockerException("Error while fetching server API version: no Docker daemon in the unit suite")


@pytest.fixture(autouse=True)
def harness_yaml(request, tmp_path_factory, monkeypatch) -> Path:
    """A copy of the frozen configuration for the test to change, exported as MAGI_HARNESS_YAML. Outside
    `tests/integration` no Exegol wrapper, Docker daemon or host agent of this machine is reached."""
    path = frozen_harness_in(tmp_path_factory.mktemp("harness"))
    monkeypatch.setenv("MAGI_HARNESS_YAML", str(path))
    if INTEGRATION not in Path(request.path).parents:
        for var, value in EXEGOL_ENV.items():
            monkeypatch.setenv(var, value)
        monkeypatch.setenv("DOCKER_HOST", "unix:///nonexistent-magi-unit-tests.sock")
        monkeypatch.setattr(docker, "from_env", _unreachable_docker)      # docker-py leaks a failed connect's socket
        # a TCP port nothing listens on: httpcore leaks the socket of a failed unix connect
        monkeypatch.setenv("MAGI_AGENT_URL", "http://127.0.0.1:9")
    return path


@pytest.fixture(autouse=True)
def constants(monkeypatch):
    """A call that opens a gate returns parked at once and a row wakes as soon as a decision is ready. A test of
    either wait sets its own with `fixtures.tuned`, which this puts back as the test ends."""
    from fixtures import tuned
    tuned.PATCH.append(monkeypatch)
    tuned.tuned("coordinator.gates.ANSWER_S", -1)
    tuned.tuned("coordinator.stages.GATE_WAKE_S", 0)
    yield
    tuned.PATCH.pop()


_UMASK = os.umask(0)
os.umask(_UMASK)


@pytest.fixture(autouse=True)
def umask():
    """Each test starts and ends with the suite's umask, whatever a CLI command in it set."""
    os.umask(_UMASK)
    yield
    os.umask(_UMASK)


@pytest.fixture(scope="session", autouse=True)
def grant_to_tests():
    """A write a test's own code makes carries the ledger's grant, as the writer of its kind (`fixtures.writers`)."""
    from fixtures.writers import granted
    with granted():
        yield


@pytest.fixture(autouse=True)
def holder_admits(monkeypatch):
    """What a command asks while a test's coordinator holds the engagement's lock is admitted as the command returns:
    in a live run the next pass admits it."""
    from magi.coordinator import commands as CM
    admit = CM.admit

    def admitted(eng_dir, store):
        admit(eng_dir, store)
        from fixtures.coordinator import admitted_by_holder
        admitted_by_holder(eng_dir)
    monkeypatch.setattr(CM, "admit", admitted)


@pytest.fixture(autouse=True)
def first_look(monkeypatch):
    """The pipeline runs a host's row owes before its first session end at once with an empty table, so a test reaches
    the session. A test that gives its workers' pods a stand-in (`mcp.worker.make_exec`) runs them there."""
    from fixtures.pipelines import settled_look

    from magi.coordinator import driver as DV
    from magi.mcp import worker as W
    start, made = DV.start, W.make_exec

    def started(tools, p, subject="", account="", among=1, since=0):
        if p.stage == "row" and W.make_exec is made:
            return settled_look(tools, p, subject, account)
        return start(tools, p, subject, account, among, since)
    monkeypatch.setattr(DV, "start", started)


@pytest.fixture(autouse=True)
def no_tool_breaks(request, caplog):
    """A worker tool that fails by a bug answers `ERROR:` as one does whose pod is gone, and a test that asks only whether a call
    was refused would take it for let through. The test that called it fails, unless it is marked `tool_bug`."""
    yield
    bugs = [r.getMessage() for r in caplog.get_records("call") if r.name == "magi.mcp.worker" and r.exc_info]
    assert not bugs or request.node.get_closest_marker("tool_bug"), bugs


@pytest.fixture(autouse=True)
def grants_dropped():
    """The grants a test took are dropped as it ends."""
    from magi.state import store as S
    yield
    S._GRANTS.clear()


@pytest.fixture(autouse=True)
def stores_closed():
    """Every ledger a test opened is closed as it ends. One left open is collected late, since a store holds a cycle,
    and its files stay open until then."""
    from magi.state import EventStore
    opened: weakref.WeakSet[EventStore] = weakref.WeakSet()
    init = EventStore.__init__

    def opening(self, *args, **kw):
        init(self, *args, **kw)
        opened.add(self)
    with mock.patch.object(EventStore, "__init__", opening):
        yield
    for store in list(opened):
        store.close()
