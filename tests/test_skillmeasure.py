"""The skill-attachment measurement (scripts/skillmeasure, `skillmeasure`): the delivery lines of
`coordinator.log` joined with a worker's Pi transcript — was the material seen opened or quoted, and what came
next. The transcripts here are the Pi session file's own records
(`{"type": "message", "timestamp": ISO, "message": {...}}`)."""
import json
from datetime import datetime
from pathlib import Path

from fixtures.content import CONTENT
from skillmeasure import parse_deliveries
from skillmeasure.__main__ import main
from skillmeasure.measure import measure

from magi.coordinator.telemetry import Telemetry

SID = "123e4567-e89b-12d3-a456-426614174000"
SID2 = "223e4567-e89b-12d3-a456-426614174000"
DAY = "2026-12-03"
HEADING = "# Linux host discovery"
ROW = "10.0.0.5"
STEER_CALL = "skill_ref('linux-host-methodology', 'linux-discovery')"


def _at(clock: str) -> str:
    return f"{DAY}T{clock}Z"


def _record(clock: str, role: str, content, **extra) -> dict:
    """One line of a Pi session file: the record's ISO stamp, the message's epoch-ms one inside it."""
    ms = int(datetime.fromisoformat(f"{DAY}T{clock}+00:00").timestamp() * 1000)
    return {"type": "message", "id": f"m{clock}", "parentId": None, "timestamp": f"{DAY}T{clock}.000Z",
            "message": {"role": role, "content": content, "timestamp": ms, **extra}}


def _call(tool: str, call_id: str, /, **arguments) -> dict:
    return {"type": "toolCall", "id": call_id, "name": f"mcp__magi__{tool}", "arguments": arguments}


def _text(text: str) -> dict:
    return {"type": "text", "text": text}


def _eng_dir(tmp_path: Path) -> Path:
    """An engagement directory holding an empty `transcripts/`."""
    eng = tmp_path / "eng"
    (eng / "transcripts").mkdir(parents=True)
    return eng


def _transcript(eng: Path, worker: str, *records: dict, sid: str = SID) -> None:
    lines = [{"type": "session", "version": 3, "id": sid, "timestamp": _at("09:00:00")}, *records]
    (eng / "transcripts" / f"{worker}-{sid}.jsonl").write_text("".join(json.dumps(r) + "\n" for r in lines))


def _content(tmp_path: Path) -> Path:
    """A tiny content root: `content/skills/<skill>/…`."""
    skills = tmp_path / "content" / "skills" / "linux-host-methodology"
    (skills / "references").mkdir(parents=True)
    (skills / "SKILL.md").write_text("---\nname: linux-host-methodology\ndescription: d\n---\n# Linux host methodology\n")
    (skills / "references" / "linux-discovery.md").write_text(f"{HEADING}\n\nEnumerate the host.\n")
    return tmp_path / "content"


def _eng(tmp_path: Path, *, said: str = f"Following the checklist: {HEADING}") -> tuple[Path, Path]:
    """(engagement, content root): `STEER_CALL` delivered at 10:00:00, then a transcript with a call before it, one
    message that opens the material and runs `exec`, the echoing tool result, and a later message saying `said`."""
    content = _content(tmp_path)
    eng = _eng_dir(tmp_path)
    tel = Telemetry(eng, lambda m: None)
    tel.write_log({"kind": "log", "ts": _at("10:00:00"),
                   "text": f"  skill attachment delivered: worker:handler-abcdef on {ROW}: {STEER_CALL} "
                           f"(trigger identity=bob) at {_at('10:00:00')}"})
    _transcript(eng, "handler-abcdef",
                _record("09:59:00", "user", "the brief"),
                _record("09:59:30", "assistant", [_call("exec", "c0", command="before the delivery")]),
                _record("10:00:10", "assistant", [_text("opening the checklist"),
                                                  _call("skill_ref", "c1", skill="linux-host-methodology",
                                                        name="linux-discovery"),
                                                  _call("exec", "c2", command="cat /etc/passwd")]),
                _record("10:00:11", "toolResult", [_text(f"{HEADING}\n\nEnumerate the host.\n")],
                        toolCallId="c1", toolName="mcp__magi__skill_ref"),
                _record("10:00:20", "assistant", [{"type": "thinking", "thinking": "hm"}, _text(said),
                                                  _call("record_map", "c3", hosts=[{"host": ROW}])]))
    return eng, content


def test_deliveries_name_the_receiving_worker_row_material_trigger_and_time(tmp_path):
    eng, _content_root = _eng(tmp_path)
    (steer,) = parse_deliveries(eng / "coordinator.log")
    assert steer.worker == "worker:handler-abcdef" and steer.row == ROW
    assert steer.trigger == "identity=bob" and steer.material[0].call == STEER_CALL
    assert steer.ts == datetime.fromisoformat(f"{DAY}T10:00:00+00:00").timestamp()


def test_the_join_reads_pi_records_for_the_open_the_quoted_heading_and_the_calls_after_the_open(tmp_path):
    eng, content = _eng(tmp_path)
    (steer,) = measure(eng, content, next_n=2)
    assert steer.opened == [STEER_CALL]
    assert steer.cited == [HEADING]
    # `exec` shares the opening message with the `skill_ref`; the call before the delivery is not counted
    assert steer.next_calls == ["mcp__magi__exec", "mcp__magi__record_map"]
    assert f"handler-abcdef-{SID}.jsonl" in (steer.transcript or "")


def test_a_tool_result_echoing_the_file_and_thinking_are_no_citation(tmp_path):
    eng, content = _eng(tmp_path, said="no checklist quoted here")
    (steer,) = measure(eng, content)
    assert steer.opened == [STEER_CALL] and steer.cited == []


def test_the_command_reads_the_default_content_root_and_reports_observed_opens_and_citations(tmp_path, capsys):
    """No `--content`: the repository's `content/` holds the material under `skills/<skill>/…`."""
    eng = _eng_dir(tmp_path)
    Telemetry(eng, lambda m: None).write_log(
        {"kind": "log", "ts": _at("10:00:00"),
         "text": f"  skill attachment delivered: worker:handler-abcdef on {ROW}: "
                 f"skill_ref('web-recon', 'discovery-fingerprinting') (trigger steer) at {_at('10:00:00')}"})
    real = CONTENT / "skills" / "web-recon" / "references" / "discovery-fingerprinting.md"
    heading = next(ln for ln in real.read_text().splitlines() if ln.startswith("# "))
    _transcript(eng, "handler-abcdef",
                _record("10:00:10", "assistant", [_call("skill_ref", "c1", skill="web-recon",
                                                        name="discovery-fingerprinting")]),
                _record("10:00:20", "assistant", [_text(f"Next, per {heading}")]))
    assert main([str(eng), "--next", "2"]) == 0
    out = capsys.readouterr().out
    assert "observed open: skill_ref('web-recon', 'discovery-fingerprinting')" in out
    assert f"observed citation (headings in its own text): {heading}" in out
    assert "1 deliveries, 1 with an observed open, 1 with an observed citation" in out


def test_the_command_refuses_a_directory_without_a_log(tmp_path):
    eng, content = _eng(tmp_path)
    assert main([str(eng), "--content", str(content)]) == 0
    assert main([str(tmp_path), "--content", str(content)]) == 2          # no coordinator.log there


def test_the_command_counts_skill_list_and_skill_search_calls_per_session_and_in_total(tmp_path, capsys):
    eng = _eng_dir(tmp_path)
    _transcript(eng, "handler-abcdef",
                _record("10:00:05", "assistant", [_call("skill_list", "c1")]),
                _record("10:00:10", "assistant", [_call("skill_search", "c2", query="ntlm relay", limit=3),
                                                  _call("exec", "c3", command="id")]),
                _record("10:00:11", "toolResult", [_text("matches")], toolCallId="c2", toolName="mcp__magi__skill_search"),
                _record("10:05:00", "assistant", [_call("skill_search", "c4", query="kerberoast")]))
    _transcript(eng, "handler-123456", _record("11:00:00", "assistant", [_call("skill_list", "d1")]), sid=SID2)
    _transcript(eng, "scout-aaaaaa", _record("11:00:00", "assistant", [_call("exec", "e1", command="id")]),
                sid="323e4567-e89b-12d3-a456-426614174000")
    Telemetry(eng, lambda m: None).write_log({"kind": "log", "ts": _at("10:00:00"), "text": "nothing"})
    assert main([str(eng)]) == 0
    out = capsys.readouterr().out
    assert "handler-abcdef" in out and "skill_list x1 at 10:00:05, skill_search x2" in out
    assert "10:00:10 skill_search 'ntlm relay'" in out and "10:05:00 skill_search 'kerberoast'" in out
    assert "scout-aaaaaa" not in out
    assert "catalogue use: 2 skill_list and 2 skill_search calls in 2 sessions" in out
    assert main([str(eng), "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["totals"] == {"skill_list": 2, "skill_search": 2, "sessions": 2}
    first = next(s for s in data["sessions"] if s["worker"] == "handler-abcdef")
    assert [q["query"] for q in first["skill_search"]] == ["ntlm relay", "kerberoast"]
