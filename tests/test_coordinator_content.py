"""A fault in the content a system prompt is built from (`prompt.ContentFault`: a marker of rules/core.md or of a role
prompt that does not read) is the content's: a run does not start on it, and one that appears while a run is going
stops the run and is charged to no row, binding or review."""
from pathlib import Path

import pytest
from fixtures.commands import launches
from fixtures.content import own_content, run_content
from fixtures.coordinator import (
    FakeRuntime,
    _closing,
    coordinator,
    lab,
)
from typer.testing import CliRunner

from magi.cli.main import app
from magi.runtime import worker_run
from magi.runtime.prompt import ContentFault
from magi.state import EventStore


def _runtime(tmp_path, script=_closing) -> FakeRuntime:
    """A runtime whose rules and role prompts are a copy the test may edit."""
    rt = FakeRuntime(script)
    rt.content_dir = run_content(tmp_path / "content")
    return rt


def _break(content: Path, role: str) -> str:
    """Adds to `role`'s prompt a part whose marker names no engagement type; returns where, as a fault names it."""
    path = content / "roles" / f"{role}.md"
    text = path.read_text()
    path.write_text(text + "<!-- type: clients -->\nrule\n<!-- /type -->\n")
    return f"roles/{role}.md: line {len(text.splitlines()) + 1}: "


def test_a_run_does_not_start_on_content_that_does_not_read_and_says_where(tmp_path, monkeypatch):
    """The broken prompt is of a role started only at close-out. `magi run` and `magi start` exit 2 with the same
    line, and the engagement is left unlocked."""
    d, rt = lab(tmp_path / "e"), _runtime(tmp_path)
    where = _break(rt.content_dir, "reporter")
    with pytest.raises(ContentFault, match="content invalid: .*" + where.replace(".", r"\.")):
        coordinator(d, rt)
    monkeypatch.setattr(worker_run, "default_runtime", lambda: rt)
    res = CliRunner().invoke(app, ["run", "-d", str(d), "--no-planner"])
    assert res.exit_code == 2 and "magi: content invalid: " in res.output and where in res.output
    own_content(monkeypatch, rt.content_dir)
    started = launches(monkeypatch)
    res = CliRunner().invoke(app, ["start", "-d", str(d)])
    assert res.exit_code == 2 and "magi: REFUSED: content invalid: " in res.output and where in res.output
    assert started == []
    assert rt.calls == [] and EventStore(d).state["coverage"] == []
    good = _runtime(tmp_path / "good")
    coordinator(d, good).close()                         # the refused starts left the engagement unlocked
