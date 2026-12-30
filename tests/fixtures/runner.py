"""Runner containers for the update and maintenance tests, a clock that ticks, and where a maintenance job runs."""
import threading
from pathlib import Path

from fixtures.fake_docker import MemoryRunner, ProcessRunner, stack

from magi.commands.runs import MagiProc
from magi.runtime import health as H
from magi.runtime import maintenance as M


def npm_runner(version: bytes = b"1.1.1", install_code: int = 0) -> MemoryRunner:
    """A runner whose `sh -c` (the npm install) exits `install_code` and whose other commands (the version probes)
    print `version`. It keeps the update record in its files."""
    def answer(cmd, user):
        if cmd[0] in ("cat", "flock"):
            return None
        if cmd[0] == "sh":
            return install_code, b"installed" if install_code == 0 else b"npm ERR! 404"
        return 0, version
    return MemoryRunner(answer)


def installs(runner: MemoryRunner) -> list[str]:
    """The scripts of the `sh -c` installs the runner ran."""
    return [cmd[2] for cmd, _user in runner.execs if cmd[0] == "sh"]


def ticking_clock(monkeypatch) -> None:
    """Every `health.utc_precise` call returns a later timestamp than the one before, 3600 of them."""
    ticks = iter(f"2026-10-09T00:{i // 60:02d}:{i % 60:02d}.000000+00:00" for i in range(3600))
    monkeypatch.setattr(H, "utc_precise", lambda: next(ticks))


def maintenance_stack(tmp_path: Path, runner=None) -> M.Stack:
    """A `Stack` rooted at `tmp_path` whose every container but magi-core is `runner`; magi-core is absent."""
    runner = runner or ProcessRunner()
    return M.Stack(lambda: stack(runner), tmp_path)


class Launcher:
    """Where `magi` subcommands run: a job ends with exit code 0 once `done` is set, or after 10 seconds."""
    where = "the test"

    def __init__(self):
        self.done, self.runs = threading.Event(), []

    def run_magi(self, args, log, *, head):
        self.runs.append(args)
        log.write_text(f"{head}\nopus: open ok\n")
        return MagiProc(None, lambda: (self.done.wait(10), 0)[1])

    def call_magi(self, args, *, timeout):
        return 0, f"{args[-1]}:  failed conform\nacknowledged"
