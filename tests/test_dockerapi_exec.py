"""An exec in a container has one home, `exec.dockerapi.NamedContainer` (`exec_run`, `exec_attach`, `exec_stream`,
`exec_detach`): what each does with a reply out of shape, a name docker no longer finds, the stdin it closes and the
timeout of its socket. And the clients a front-end makes (`EnvClient`): bounded, and closed after use."""
import socket
import threading
from collections.abc import Callable
from types import SimpleNamespace
from typing import Any, cast

import pytest
from docker.errors import NotFound
from fixtures.fake_docker import Client, FakeDocker
from typer.testing import CliRunner

import docker
from magi.cli.main import app
from magi.exec import dockerapi
from magi.exec.dockerapi import MalformedReply, by_name
from magi.exec.service import ExecError, ExecService


class _Api:
    """docker's low-level exec API for the one container `c1`: each call answers what its attribute holds (an
    exception is raised), and the calls it received are in `calls`."""

    def __init__(self) -> None:
        self.create: Any = {"Id": "e1"}
        self.start: Any = b""
        self.inspect: Any = {"ExitCode": 0, "Running": False}
        self.calls: list[tuple[str, tuple, dict]] = []

    def _answer(self, op: str, answer: Any, args: tuple, kw: dict) -> Any:
        self.calls.append((op, args, kw))
        if isinstance(answer, Callable):
            answer = answer()
        if isinstance(answer, Exception):
            raise answer
        return answer

    def exec_create(self, container, cmd, **kw):
        return self._answer("exec_create", self.create, (container, cmd), kw)

    def exec_start(self, exec_id, **kw):
        return self._answer("exec_start", self.start, (exec_id,), kw)

    def exec_inspect(self, exec_id):
        return self._answer("exec_inspect", self.inspect, (exec_id,), {})


def _container(api: _Api) -> tuple[dockerapi.NamedContainer, list[str]]:
    """The container `c1` over `api`, and the lookups of its name (the first is `by_name`'s own)."""
    looked: list[str] = []

    def get(name: str) -> Any:
        looked.append(name)
        return SimpleNamespace(id="id1", status="running", attrs={})
    return by_name(cast(Any, Client(get, api=api)), "c1"), looked


def _attach(c: dockerapi.NamedContainer) -> Any:
    return c.exec_attach(["true"], timeout=1).exit_code()


def _run(c: dockerapi.NamedContainer) -> Any:
    return c.exec_run(["true"])


def _stream(c: dockerapi.NamedContainer) -> Any:
    return c.exec_stream(["true"]).exit_code()


def _detach(c: dockerapi.NamedContainer) -> Any:
    return c.exec_detach(["true"]).wait(0)


ENTRIES = pytest.mark.parametrize("entry", [_attach, _run, _stream, _detach], ids=["attach", "run", "stream", "detach"])


@ENTRIES
def test_every_exec_entry_reads_a_reply_out_of_shape_as_malformed_not_as_a_crash_or_a_code(entry):
    """A create that names no exec id, an inspect that is no object, or an exit code that is no integer is
    `MalformedReply` through every way of starting an exec, never a KeyError, an AttributeError or a made-up code."""
    for create, said in (({}, "holds no Id"), (["e1"], "answered list"), ({"Id": 7}, "Id of type int")):
        api = _Api()
        api.create = create
        api.start = SimpleNamespace(settimeout=lambda _t: None, close=lambda: None)   # an attach's socket
        with pytest.raises(MalformedReply, match=said):
            entry(_container(api)[0])
    for inspect, said in ((None, "NoneType"), ({"Running": False}, "holds no ExitCode"), ({"ExitCode": "0"}, "ExitCode of type str"),
                          ({"ExitCode": True}, "ExitCode of type bool")):
        api = _Api()
        api.inspect = inspect
        api.start = SimpleNamespace(settimeout=lambda _t: None, close=lambda: None)
        with pytest.raises(MalformedReply, match=said):
            entry(_container(api)[0])


@ENTRIES
def test_every_exec_entry_looks_a_stale_name_up_once_and_gives_up_when_it_is_still_gone(entry):
    """A name docker no longer finds at the exec's create is looked up again once and the exec runs on what that
    finds. Still gone, docker's NotFound comes out."""
    api = _Api()
    api.start = SimpleNamespace(settimeout=lambda _t: None, close=lambda: None)
    c, looked = _container(api)
    refusals = [NotFound("No such container: c1")]
    api.create = lambda: refusals.pop() if refusals else {"Id": "e1"}
    entry(c)
    assert looked == ["c1", "c1"] and [op for op, *_ in api.calls].count("exec_create") == 2    # the lookup, one reload
    gone, looked = _container(api)
    api.create = NotFound("No such container: c1")
    api.calls.clear()
    with pytest.raises(NotFound):
        entry(gone)
    assert looked == ["c1", "c1"] and [op for op, *_ in api.calls].count("exec_create") == 2


def test_an_exec_the_name_ran_in_another_container_takes_that_container_s_id():
    """An exec's inspect names the container it ran in: when that is not the one looked up (the name came to name a
    container recreated under it) the container is looked up again, whichever way the exec was started."""
    for entry in (_run, _attach, _stream, _detach):
        api = _Api()
        api.start = SimpleNamespace(settimeout=lambda _t: None, close=lambda: None)
        api.inspect = {"ExitCode": 0, "Running": False, "ContainerID": "id2"}
        looked: list[str] = []
        ids = iter(["id1", *["id2"] * 9])

        def get(name: str, looked=looked, ids=ids) -> Any:
            looked.append(name)
            return SimpleNamespace(id=next(ids), status="running", attrs={})
        entry(by_name(cast(Any, Client(get, api=api)), "c1"))
        assert looked == ["c1", "c1"], entry.__name__


def test_an_attached_exec_gets_its_stdin_closed_once_it_is_sent_and_its_output_read_to_the_end():
    """`communicate` sends the stdin whole, then ends it (the exec reads EOF) and reads the output until the exec ends
    it: the program on the other end of the socket sees every byte and then EOF before it answers."""
    ours, theirs = socket.socketpair()
    seen: list[bytes] = []

    def program() -> None:
        got = b""
        while chunk := theirs.recv(4096):
            got += chunk
        seen.append(got)                              # EOF: the exec's stdin is closed
        theirs.sendall(b"answer:" + got)
        theirs.close()
    threading.Thread(target=program, daemon=True).start()
    api = _Api()
    api.start = ours
    c, _ = _container(api)
    with c.exec_attach(["cat"], user="runner") as attached:
        assert attached.communicate(b"x" * 300_000) == b"answer:" + b"x" * 300_000
    assert seen == [b"x" * 300_000] and attached.exit_code() == 0
    (_op, _args, kw) = api.calls[0]
    assert kw == {"stdin": True, "stdout": True, "stderr": True, "user": "runner"}
    assert api.calls[1][2] == {"socket": True}
    assert ours.fileno() == -1                        # closed with the block


def test_an_attached_exec_waits_no_longer_than_its_timeout_and_a_terminal_waits_without_one():
    """The socket's timeout is set at the attach: a silent exec is `TimeoutError` after `timeout` seconds (and the
    socket is closed with the block); `timeout=None` is a blocking socket, a terminal's."""
    ours, theirs = socket.socketpair()
    api = _Api()
    api.start = ours
    c, _ = _container(api)
    with pytest.raises(TimeoutError), c.exec_attach(["sleep", "9"], timeout=0.2) as attached:
        assert attached.raw.gettimeout() == 0.2
        attached.communicate(b"")
    assert ours.fileno() == -1
    other, theirs2 = socket.socketpair()
    api.start = other
    with c.exec_attach(["bash"], tty=True, timeout=None) as terminal:
        assert terminal.raw.gettimeout() is None
    third, theirs3 = socket.socketpair()
    api.start = third
    with c.exec_attach(["id"]) as bounded:                 # the default is the client's own bound
        assert bounded.raw.gettimeout() == dockerapi.CALL_TIMEOUT == 60
    for end in (theirs, theirs2, theirs3):
        end.close()


def test_a_pod_call_that_attaches_stdin_reads_the_same_malformed_reply_as_an_exec_error():
    """`ExecService` has no handling of its own: a create or an inspect out of shape in its stdin path and its
    streaming path alike is the one `MalformedReply`, an ExecError naming the pod."""
    api = _Api()
    api.start = SimpleNamespace(sendall=lambda data: None, shutdown=lambda how: None, recv=lambda n: b"",
                                close=lambda: None, settimeout=lambda timeout: None)
    svc = ExecService("c1", client=cast(Any, Client(lambda _n: SimpleNamespace(id="id1", status="running", attrs={}),
                                                     api=api)))
    api.create = {}
    with pytest.raises(ExecError, match="exec create .*Id"):
        svc._raw(["cat"], stdin=b"x")
    with pytest.raises(ExecError, match="exec create .*Id"):
        svc._exec_stream(["cat"])
    api.create = {"Id": "e1"}
    api.inspect = {"Running": False}
    with pytest.raises(ExecError, match="holds no ExitCode"):
        svc._raw(["cat"], stdin=b"x")
    frames, exit_code = svc._exec_stream(["cat"])
    with pytest.raises(MalformedReply, match="holds no ExitCode"):
        exit_code()

    def broken():
        raise ValueError("not a valid stream")
        yield                                                            # a stream docker-py refuses as it is read
    api.start = broken
    frames, _exit_code = svc._exec_stream(["cat"])
    with pytest.raises(MalformedReply, match="frame of no known stream"):
        next(iter(frames))


# ---------------------------------------------------------------- the clients a front-end makes


class _Made(FakeDocker):
    """A client `docker.from_env` made: the `timeout` it was asked for and how often it was closed."""

    def __init__(self, timeout: float | None) -> None:
        super().__init__()
        self.timeout, self.closed = timeout, 0

    def close(self) -> None:
        self.closed += 1


def _made(monkeypatch) -> list[_Made]:
    made: list[_Made] = []

    def from_env(*, timeout=None, **_kw) -> _Made:
        made.append(_Made(timeout))
        return made[-1]
    monkeypatch.setattr(docker, "from_env", from_env)
    return made


def test_a_client_made_here_is_bounded_and_closed_when_its_holder_is_done_a_given_one_never(monkeypatch):
    made = _made(monkeypatch)
    with dockerapi.EnvClient() as clients:
        assert clients() is clients() and clients.long() is clients.long() and clients() is not clients.long()
    assert sorted(cast(float, m.timeout) for m in made) == [dockerapi.CALL_TIMEOUT, dockerapi.LONG_CALL_TIMEOUT]
    assert [m.closed for m in made] == [1, 1]
    given = _Made(None)
    with dockerapi.EnvClient(cast(Any, given)) as clients:
        assert clients() is given and clients.long() is given
    assert given.closed == 0 and len(made) == 2


def test_the_services_that_made_their_own_client_close_it_and_the_ones_given_one_do_not(monkeypatch, harness_yaml):
    """`ExecService`, `PodManager` and the runtime hold their client as an `EnvClient` (no copy of its making): made
    at first use under `CALL_TIMEOUT`, closed by `close`, a given one left to its giver."""
    from magi.pods.manager import PodManager
    from magi.runtime.plumbing import RuntimeBase
    made = _made(monkeypatch)
    svc = ExecService("c1")
    assert made == []                                               # an object that never reaches a container makes none
    assert svc.client is made[0] and made[0].timeout == dockerapi.CALL_TIMEOUT
    svc.close()
    with PodManager({}) as pm:
        assert pm.client is not None
    assert [m.closed for m in made] == [1, 1] and made[1].timeout == dockerapi.CALL_TIMEOUT
    runtime = RuntimeBase(harness_yaml)
    assert runtime.client is made[2] and made[2].timeout == dockerapi.CALL_TIMEOUT
    runtime.close()
    assert [m.closed for m in made] == [1, 1, 1]
    given = _Made(None)
    ExecService("c1", client=cast(Any, given)).close()
    PodManager({}, client=cast(Any, given)).close()
    RuntimeBase(harness_yaml, client=cast(Any, given)).close()
    assert given.closed == 0 and len(made) == 3


@pytest.mark.parametrize("argv", [
    ["runtime", "conform", "--ack", "-b", "mythos"], ["runtime", "versions"], ["runtime", "live"], ["runtime", "cooldowns"],
    ["runtime", "prune-plan"], ["runtime", "update", "--all", "--yes"]], ids=lambda a: a[1] + (" ack" if "--ack" in a else ""))
def test_every_runtime_command_closes_the_docker_client_it_made_and_bounds_it(monkeypatch, tmp_path, argv):
    """The runtime commands that reach Docker each make one `EnvClient`'s client (bounded by `CALL_TIMEOUT`,
    `update`'s long one by `LONG_CALL_TIMEOUT`) and close it when they are done, however they end."""
    from magi.runtime import health as H
    from magi.runtime import maintenance as M
    from magi.runtime import prune as P
    from magi.runtime import updates as U
    made = _made(monkeypatch)
    root = tmp_path / "engagements"
    root.mkdir()
    monkeypatch.setenv("MAGI_ENGAGEMENTS_ROOT", str(root))
    monkeypatch.setattr(H, "ack_conform", lambda client, cfg, names: (["mythos"], []))
    monkeypatch.setattr(U, "versions", lambda client, cfg, check_latest: [])
    monkeypatch.setattr(M.Stack, "live", lambda self: [self.docker(), []][1])
    monkeypatch.setattr(H, "read_runners", lambda client, cfg: SimpleNamespace(active=lambda now: []))
    monkeypatch.setattr(P, "plan", lambda client, cfg, root, only=None, container=None: SimpleNamespace(
        summary=lambda: "plan"))
    monkeypatch.setattr(M.Stack, "update_outdated", lambda self, cfg, **kw: [self._long(), []][1])
    res = CliRunner().invoke(app, argv)
    assert res.exit_code in (0, 1) and made, (res.output, res.exception)
    for m in made:
        assert m.closed == 1 and m.timeout in (dockerapi.CALL_TIMEOUT, dockerapi.LONG_CALL_TIMEOUT)
