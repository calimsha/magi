"""Session sends that wait for their screen and the exec batch call (`exec/service.py`)."""
import time
from typing import Any

from fixtures.clock import Clock
from fixtures.pod import OWNER_PROBE, DirPod, Sessions, scripted_exec
from fixtures.worker import caller, mcp_over, refused_text, scope_ctx, tool_text, worker_ctx

from magi.config import defaults as D
from magi.exec import service as S
from magi.mcp import tools_exec
from magi.mcp.worker import WAIT_MARGIN_S, WorkerContext


class _Shell(Sessions):
    """A shell's pane: a sent line and `output` show `delay` seconds later on `clock`, never with `delay` None. The
    next `unreadable` reads of the screen fail, and a send takes `send_takes` seconds."""

    def __init__(self, name: str, clock: Clock, delay: float | None, output: tuple[str, ...]) -> None:
        super().__init__(name)
        self.clock, self.delay, self.output = clock, delay, output
        self.rows = [f"earlier output {i}" for i in range(80)] + ["$"]
        self.due: tuple[float, list[str]] | None = None          # (when, the rows the last send leaves)
        self.reads = self.unreadable = 0
        self.send_takes = 0.0

    def session_send(self, name: str, text: str, *, enter: bool = True, worker_id: str = "operator") -> None:
        super().session_send(name, text, enter=enter, worker_id=worker_id)
        self.clock.now += self.send_takes
        if self.delay is not None:
            self.due = self.clock.now + self.delay, [*self.rows[:-1], f"$ {text}", *self.output, "$"]

    def session_read(self, name: str, lines: int = 100) -> str:
        self.reads += 1
        if self.unreadable:
            self.unreadable -= 1
            raise S.ExecError(f"session_read failed: can't find pane: magi-{name}")
        if self.due is not None and self.clock.now >= self.due[0]:
            self.rows, self.due = self.due[1], None
        return "\n".join(self.rows[-(lines + 10):])


def _shell(tmp_path, monkeypatch, delay: float | None,
           output: tuple[str, ...] = ()) -> tuple[WorkerContext, Any, _Shell, Clock]:
    """(ctx, call, pane, clock): a handler whose scope declares 10.0.0.1 alone, `call(tool, **arguments)` of its tools
    over a `_Shell` pane, and the clock of the pane and of `tools_exec`."""
    clock = Clock()
    monkeypatch.setattr(tools_exec, "time", clock)
    ctx, pane = scope_ctx(tmp_path), _Shell(f"pod-{tmp_path.name}", clock, delay, output)
    return ctx, caller(mcp_over(ctx, pane)), pane, clock


def test_a_session_send_that_waits_ends_with_what_the_send_brought_to_the_screen_once_it_settled(tmp_path,
                                                                                                monkeypatch):
    """The result holds the line typed, its output and the new prompt, and none of the earlier screen, though the
    output scrolled it."""
    _, call, _, clock = _shell(tmp_path, monkeypatch, delay=1.0, output=("uid=0(root) gid=0(root)",))
    out = tool_text(call("session_send", name="s", text="id", wait=10))
    assert out.startswith("sent\n") and out.endswith("\n$ id\nuid=0(root) gid=0(root)\n$"), out
    assert "earlier output" not in out
    assert 1.0 + tools_exec.PANE_SETTLE_S <= clock.now < 10           # once it held still, before the wait ran out


def test_a_session_send_whose_screen_never_changes_waits_out_its_wait_capped_and_never_past_the_turn(tmp_path,
                                                                                                   monkeypatch):
    """A screen the send leaves unchanged (a prompt that echoes nothing) adds nothing to the result. The cap is
    `SESSION_SEND_MAX_WAIT_S`."""
    ctx, call, _, clock = _shell(tmp_path, monkeypatch, delay=None)
    out = tool_text(call("session_send", name="s", text="y", wait=3))
    assert clock.now == 3 and out.startswith("sent\n")
    assert not any(line.startswith(("earlier output", "$")) for line in out.splitlines()), out
    tool_text(call("session_send", name="s", text="y", wait=1000))
    assert clock.now == 3 + D.SESSION_SEND_MAX_WAIT_S
    t0, ctx.turn_deadline = clock.now, time.monotonic() + WAIT_MARGIN_S + 2
    tool_text(call("session_send", name="s", text="y", wait=10))
    assert clock.now - t0 <= 2


def test_a_session_send_without_a_wait_reads_nothing_and_answers_as_it_always_has(tmp_path, monkeypatch):
    _, call, pane, clock = _shell(tmp_path, monkeypatch, delay=0.5)
    for wait in ({}, {"wait": 0}):
        assert tool_text(call("session_send", name="s", text="id", **wait)) == "sent"
    assert pane.reads == 0 and clock.now == 0 and [t for _, t, _ in pane.sent] == ["id", "id"]


def test_a_session_send_that_waits_is_checked_as_any_and_a_refused_one_waits_for_nothing(tmp_path, monkeypatch):
    """`wait` changes only what a send returns: a line out of scope is refused with it as without it, no key reaches
    the pane and the call does not wait."""
    _, call, pane, clock = _shell(tmp_path, monkeypatch, delay=0.5)
    assert "out of scope" in refused_text(call("session_send", name="s", text="nc 10.0.0.9 80", wait=10))
    assert pane.sent == [] and clock.now == 0


def test_a_waiting_send_whose_screen_cannot_be_read_first_is_still_checked_and_sent(tmp_path, monkeypatch):
    """The screen is read before a waiting send to tell its output apart. When that read fails, the result holds the
    settled screen whole and says so."""
    _, call, pane, _ = _shell(tmp_path, monkeypatch, delay=1.0, output=("uid=0(root) gid=0(root)",))
    pane.unreadable = 1
    assert "out of scope" in refused_text(call("session_send", name="s", text="nc 10.0.0.9 80", wait=10))
    pane.unreadable = 1
    out = tool_text(call("session_send", name="s", text="id", wait=10))
    assert out.startswith("sent\n") and "could not be read" in out
    assert out.endswith("\n$ id\nuid=0(root) gid=0(root)\n$") and [t for _, t, _ in pane.sent] == ["id"]


def test_a_waiting_send_waits_only_what_the_turn_leaves_once_the_send_is_made(tmp_path, monkeypatch):
    """What a send's checks and keys take of the turn is not waited again: the wait after a send that took two of the
    turn's three spare seconds is cut to the one left."""
    ctx, call, pane, clock = _shell(tmp_path, monkeypatch, delay=None)
    monkeypatch.setattr("magi.mcp.worker.time", clock)              # the turn's clock is the pane's
    pane.send_takes, ctx.turn_deadline = 2.0, clock.now + WAIT_MARGIN_S + 3
    out = tool_text(call("session_send", name="s", text="y", wait=10))
    assert clock.now == 3 and "[wait cut to 1s of the 10s asked" in out


def test_a_send_of_nothing_still_meets_the_owner_of_its_session(tmp_path):
    """A send of no text and no Enter types nothing and is still refused on a session another worker owns, with a wait
    or without, before any wait; on the worker's own session it is sent."""
    owners = {"theirs": "w2", "mine": "w1"}

    def sh(script: str, *, args=(), stdin=None) -> tuple[int, str, str]:
        if script == OWNER_PROBE:
            return 0, owners[args[0].rsplit("/", 1)[1].removesuffix(".owner")], ""
        return 0, "tmux 3.2a\n" if script == "tmux -V" else "", ""
    call = caller(mcp_over(scope_ctx(tmp_path), scripted_exec(sh, container=f"pod-{tmp_path.name}")))
    for wait in (0, 30):
        assert "is owned by 'w2'" in refused_text(call("session_send", name="theirs", text="", enter=False, wait=wait))
    assert tool_text(call("session_send", name="mine", text="", enter=False)) == "sent"


def test_an_exec_batch_runs_each_command_as_exec_does_and_a_refused_command_refuses_only_itself(tmp_path):
    """Each command reads as its own `exec` call under a line naming it. A batch whose every command is refused is
    refused."""
    pod = DirPod(tmp_path)
    call = caller(mcp_over(scope_ctx(tmp_path), pod))
    one, refused, two = tool_text(call("exec_batch", commands=["echo one", "nc 10.0.0.9 80", "echo two"])).split("\n\n")
    assert pod.ran == ["echo one", "echo two"]
    assert (one, two) == ("[1/3] echo one\n[job j1 done exit=0 0.0s]\none", "[3/3] echo two\n[job j1 done exit=0 0.0s]\ntwo")
    assert refused == "[2/3] nc 10.0.0.9 80\n" + refused_text(call("exec", command="nc 10.0.0.9 80"))
    whole = refused_text(call("exec_batch", commands=["nc 10.0.0.9 80", "curl http://10.0.0.8/"]))
    assert whole.startswith("REFUSED: every part") and whole.count("REFUSED: out of scope") == 2
    assert pod.ran == ["echo one", "echo two"]


def test_a_batch_whose_session_ends_while_it_runs_starts_no_further_command(tmp_path):
    """A session that ends while a batch runs stops the batch before its next command starts, its checks included: the
    call reads the stop, and nothing after the command that was running reaches the pod."""
    ctx, pod = worker_ctx(tmp_path, "handler"), DirPod(tmp_path)
    run = pod.run

    def run_then_end(command: str, **kw: Any) -> S.ExecResult:
        ctx.stop()
        return run(command, **kw)
    pod.run = run_then_end                                          # type: ignore[method-assign]
    out = tool_text(caller(mcp_over(ctx, pod))("exec_batch", commands=["echo one", "echo two"]))
    assert out.startswith("REFUSED: stopped") and pod.ran == ["echo one"]


def test_a_batch_shows_no_password_its_commands_give_in_its_result_its_journal_or_the_refusal_the_log_reads(tmp_path):
    """The line naming each command redacts a password in it, also in a whole-batch refusal, which reaches the
    coordinator log."""
    ctx, pod, secret = scope_ctx(tmp_path), DirPod(tmp_path), "Hunter2-Sup3r"
    heard: list[str] = []
    ctx.on_refusal = heard.append
    call = caller(mcp_over(ctx, pod))
    out = tool_text(call("exec_batch", commands=[f"sshpass -p {secret} ssh root@10.0.0.1 id", "echo two"]))
    assert out.startswith("[1/2] sshpass -p *** ssh root@10.0.0.1 id\n") and len(pod.ran) == 2
    refused = refused_text(call("exec_batch", commands=[f"sshpass -p {secret} ssh root@10.0.0.9 id", "nc 10.0.0.9 80"]))
    assert "\n[1/2] sshpass -p *** ssh root@10.0.0.9 id\n" in refused and heard
    assert [text for text in (out, refused, *heard, *ctx.journal) if secret in text] == []


def test_a_batch_is_one_call_and_a_work_call_only_when_a_command_it_ran_is_work(tmp_path):
    """A refused command ran nothing and a command that only waits is no work."""
    ctx, pod = scope_ctx(tmp_path), DirPod(tmp_path)
    call = caller(mcp_over(ctx, pod))
    tool_text(call("exec_batch", commands=["sleep 0", "nc 10.0.0.9 80"]))
    assert (ctx.budget.calls, ctx.budget.work_calls, pod.ran) == (1, 0, ["sleep 0"])
    tool_text(call("exec_batch", commands=["sleep 0", "echo one"]))
    assert (ctx.budget.calls, ctx.budget.work_calls) == (2, 1)
