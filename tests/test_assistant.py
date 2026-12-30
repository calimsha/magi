"""The planner's read-only file lookups stay confined, and the coordinator log tail it reads. Its threads, turns and
cards are tested on the API (`test_web_api_console.py`, `test_planner_messages.py`)."""
import asyncio
import os

import pytest
from fixtures.runtime import fake_hub  # noqa: F401  (autouse: an in-memory hub serves the tools)

from magi.coordinator.telemetry import Telemetry
from magi.mcp import tools_console as TC
from magi.mcp.refusal import ToolRefused
from magi.runtime.base import SessionEvent

# ---------------------------------------------------------------- tools: confined


def test_a_file_opened_through_a_linked_directory_is_refused_when_the_descriptor_is_not_the_checked_path(tmp_path):
    real, via = tmp_path / "real", tmp_path / "via"
    real.mkdir()
    (real / "f.txt").write_text("data")
    via.symlink_to(real)
    fd = TC._open(real / "f.txt", directory=False)
    os.close(fd)
    with pytest.raises(ToolRefused):
        TC._open(via / "f.txt", directory=False)


# ---------------------------------------------------------------- the log tail

def test_the_coordinator_log_tail_spans_both_generations(tmp_path, monkeypatch):
    from magi.coordinator import telemetry as T
    from magi.engagement.layout import LOG_FILE, rotated
    monkeypatch.setattr(T, "LOG_MAX_BYTES", 400)
    tel = T.Telemetry(tmp_path, lambda msg: None)
    for i in range(30):
        tel.write_log({"kind": "log", "text": f"line {i:02d}"})
    assert rotated(tmp_path / LOG_FILE).exists()
    assert [ln.rsplit(" ", 1)[-1] for ln in TC.log_tail(tmp_path, 8)] == [f"{i:02d}" for i in range(22, 30)]


def test_the_coordinator_log_tail_reads_a_message_streamed_in_fragments_as_one_whole_line(tmp_path):
    said = "Anonymous LDAP yields only referrals; zone transfer refused. Let me mine the static page for names. " * 6

    async def stream() -> None:
        sink = Telemetry(tmp_path, lambda msg: None).sink("handler:10.0.0.5")
        for i in range(0, len(said), 7):
            sink(SessionEvent("text", said[i:i + 7]))
        sink(SessionEvent("tool_call", "mcp__magi__exec", {"input": {"command": "id"}}))
    asyncio.run(stream())
    assert [ln.split(" ", 1)[1] for ln in TC.log_tail(tmp_path, 2)] == [
        f"[handler:10.0.0.5] text: {said}", "[handler:10.0.0.5] tool_call: ⚙ mcp__magi__exec {'command': 'id'}"]
