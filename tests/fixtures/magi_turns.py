"""The `magi` CLI as a process of its own whose model is a script: its sessions propose holding 10.0.0.5, then answer.
Run it as `magi_argv()` is run: `python tests/fixtures/magi_turns.py turns -d DIR`."""
import sys
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from fixtures.assistant import ScriptedRt, propose
from fixtures.hub import FakeHub

from magi.cli.main import app
from magi.config.paths import harness_path
from magi.runtime import worker_run

if __name__ == "__main__":
    def scripted() -> ScriptedRt:
        return ScriptedRt({"opus": propose("/hold 10.0.0.5", answer="Held, once you approve.")}, harness=harness_path())
    with mock.patch.multiple(worker_run, WorkerHub=FakeHub, default_runtime=scripted):
        app()
