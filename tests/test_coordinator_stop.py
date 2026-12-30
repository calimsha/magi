"""How a run ends when it did not finish: the pause when a runner is down past the threshold, and a run killed after
its stop."""
import subprocess
import sys

from fixtures.coordinator import (
    DELIV,
    FakeRuntime,
    _clean_handler,
    coordinator,
    handler_script,
    idle_runtime,
    lab,
    ran_closeout,
    release_row,
    run_coordinator,
    run_to_end,
    runner_down,
    submit_live,
)
from fixtures.frozen import REPO
from fixtures.ledger_seed import journal_of, seed
from fixtures.pod import FakePod
from fixtures.tuned import tuned

from magi.coordinator import policy as P
from magi.engagement.layout import read_heartbeat
from magi.state import EventStore


def _stoppable(d, rt, files=DELIV):
    pod = FakePod(dict(files))
    return coordinator(d, rt, pod=pod), pod


def test_a_down_runner_is_listed_in_the_heartbeat_and_pauses_the_run_past_the_threshold(tmp_path):
    d = lab(tmp_path)
    seen: list = []

    def unavailable(call):
        seen.append(read_heartbeat(d).get("runners_down"))
        release_row(d)
        raise runner_down()

    script, _ = handler_script(unavailable)
    rt = FakeRuntime(script)
    c, _fx = _stoppable(d, rt)
    tuned("coordinator.capacity.RUNNER_COOLDOWN_S", 0.01)
    tuned("coordinator.loop.RUNNER_DOWN_PAUSE_S", 0.05)
    assert run_coordinator(c) == "paused"
    assert len(seen) >= 2 and any(seen[1:])                 # listed while the run waits for the runner
    hb = read_heartbeat(d)
    assert hb["status"] == "paused"
    [down] = hb["runners_down"]
    assert down["runner"] == "pi" and {"glm", "mistral-large"} <= set(down["bindings"])
    assert down["since"] and "magi-runner-pi" in down["error"]
    paused = [e["text"] for e in journal_of(d, "run") if e["text"].startswith("paused: runner down")]
    assert len(paused) == 1 and "magi-runner-pi" in paused[0]
    assert not ran_closeout(rt)
    assert run_to_end(d, _clean_handler) == "done"     # the runner is back
    assert read_heartbeat(d)["runners_down"] == []


_KILLED_AFTER_STOP = '''
import os
import signal
import sys
from pathlib import Path

sys.path.insert(0, sys.argv[2])
from fixtures.coordinator import coordinator, idle_runtime

from magi.coordinator.commands import append_command

d = Path(sys.argv[1])
c = coordinator(d, idle_runtime())
append_command(d, {"cmd": "stop"})
c.poll_commands()
os.kill(os.getpid(), signal.SIGKILL)
'''


def test_a_run_killed_after_its_stop_is_ended_by_the_next_run_though_a_command_took_the_lock_alone_between(tmp_path):
    """The next run records the killed run's `run.end` `interrupted`, and its sessions are told no stop."""
    d = lab(tmp_path)
    seed(d, "10.0.0.5").close()
    script = tmp_path / "killed_after_stop.py"
    script.write_text(_KILLED_AFTER_STOP)
    r = subprocess.run([sys.executable, str(script), str(d), str(REPO / "tests")], capture_output=True, text=True,
                       timeout=60, check=False)
    assert r.returncode == -9, r.stderr[-2000:]
    with EventStore(d, readonly=True) as s:
        assert s.log.events(kinds=("run.stop",)) and not s.log.events(kinds=("run.end",))
    assert submit_live(d, {"cmd": "hold", "target": "10.0.0.5"}).endswith("/hold 10.0.0.5: applied")
    with EventStore(d, readonly=True) as s:
        assert s.log.events(kinds=("receipt",))[-1]["outcome"] == "applied"
    c = coordinator(d, idle_runtime())
    try:
        assert [(e["status"], e["why"]) for e in c.store.log.events(kinds=("run.end",))] == [
            ("interrupted", "interrupted")]
        assert P.stop_wrap_up() not in c.inbox.brief("10.0.0.5", "worker:next").text
    finally:
        c.close()
