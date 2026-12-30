"""Where the web under test starts the `magi turns` that answers the operator while no run is live: `create_app(…,
runs=Core(rt))`. Here it is a thread of the test's process; `fixtures/magi_turns.py` is a real process."""
import threading
from collections.abc import Callable
from concurrent.futures import Future
from pathlib import Path
from typing import Any

from fixtures.assistant import ScriptedRt
from fixtures.tuned import tuned

from magi.cli.run_cmd import answer_messages
from magi.commands.runs import MagiProc, RunManager
from magi.config.paths import harness_path
from magi.runtime.updates import TURNS


class Core(RunManager):
    """A RunManager whose `magi turns` is a thread that runs the command's own body over the runtime `rt`, or over
    what `rt()` makes, and writes to the log as the process does. `started` holds the engagement of each."""

    def __init__(self, rt: ScriptedRt | Callable[[], ScriptedRt]):
        super().__init__(container=None)
        self.started: list[Path] = []

        def runtime() -> ScriptedRt:
            made = rt() if callable(rt) else rt
            made.follow(harness_path())
            return made
        tuned("runtime.worker_run.default_runtime", runtime)

    def run_magi(self, args: list[str], log: Path, *, head: str) -> MagiProc:
        if args[0] != TURNS:
            return super().run_magi(args, log, head=head)
        code: Future[int] = Future()
        self.started.append(Path(args[2]))

        def say(line: Any) -> None:
            with log.open("a") as fh:
                fh.write(f"{line}\n")

        def process() -> None:
            say(head)
            code.set_result(answer_messages(Path(args[2]), say))
        threading.Thread(target=process, daemon=True).start()
        return MagiProc(None, code.result)
