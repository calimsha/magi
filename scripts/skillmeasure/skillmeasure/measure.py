"""The measurement itself: the delivery lines of an engagement's `coordinator.log`, joined with the transcripts of the
workers they name. It observes opens and quotations; a transcript does not show whether the material was applied.

A transcript line is one JSON record of the Pi session file. A message is `{"type": "message", "timestamp": <ISO stamp>,
"message": {"role", "content": [blocks], "timestamp": <epoch ms>}}`; records of the session itself carry none. The blocks
of an assistant message are `text`, `thinking` and `toolCall` (`name`, `arguments`)."""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

LOG_FILE = "coordinator.log"
TRANSCRIPTS_DIR = "transcripts"
SKILLS_DIR = "skills"                  # under the content root: `content/skills/<skill>/SKILL.md`, `references/<ref>.md`
_SESSION = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
TRANSCRIPT_NAME = re.compile(rf"^(?P<worker>.+)-(?P<sid>{_SESSION.pattern})\.jsonl$")

# the delivery line coordinator/inbox.py writes into coordinator.log
STEER_LINE = re.compile(r"skill attachment delivered: (?P<worker>\S+) on (?P<row>\S+): (?P<calls>.*?) "
                        r"\(trigger (?P<trigger>.*?)\) at (?P<at>\S+)")
_CALL = re.compile(r"skill_ref\('(?P<skill>[^']+)', '(?P<ref>[^']+)'\)|skill_load\('(?P<load>[^']+)'\)")
_HEADING = re.compile(r"^#{1,6}\s+\S.*$", re.MULTILINE)


@dataclass(frozen=True)
class Material:
    """One piece of delivered material: a skill's SKILL.md (`ref` None) or one of its references."""
    skill: str
    ref: str | None

    @property
    def call(self) -> str:
        return f"skill_ref('{self.skill}', '{self.ref}')" if self.ref else f"skill_load('{self.skill}')"


def _worker_key(worker: str) -> str:
    """A worker as the transcripts name it, without the `worker:` prefix a ledger actor carries."""
    return worker.removeprefix("worker:")


@dataclass
class Delivery:
    """One delivery line of `coordinator.log`."""
    ts: float                       # the delivery's epoch seconds (from the line's stamp, else the record's)
    worker: str                     # the session's worker id (the transcripts' name for it), `worker:` prefix or not
    row: str
    material: tuple[Material, ...]
    trigger: str


@dataclass
class Report:
    """What one delivery's worker was seen to do with it later."""
    delivery: Delivery
    opened: list[str] = field(default_factory=list)       # the calls of the material the session made
    cited: list[str] = field(default_factory=list)        # the material's headings the session's text quoted later
    next_calls: list[str] = field(default_factory=list)   # the next tool calls after the first open, else the delivery
    transcript: str | None = None                         # the worker's transcript file(s) read, joined


@dataclass
class SessionUse:
    """What one worker session (one transcript file) asked of the skill catalogue. Times are epoch seconds, None when
    unstamped; a search is `(time, query)`."""
    worker: str
    transcript: str
    lists: list[float | None] = field(default_factory=list)
    searches: list[tuple[float | None, str]] = field(default_factory=list)


@dataclass(frozen=True)
class Message:
    """One message of a session: its time in epoch seconds (None when unstamped), its tool calls as `(name, arguments)`
    and the text the assistant wrote, its thinking and the tools' results left out."""
    ts: float | None
    role: str
    calls: tuple[tuple[str, dict], ...] = ()
    said: tuple[str, ...] = ()


def _epoch(ts: Any) -> float | None:
    """A stamp as epoch seconds: a number (milliseconds when it is large) or an ISO stamp."""
    if isinstance(ts, (int, float)) and not isinstance(ts, bool):
        v = float(ts)
        return v / 1000 if v > 1e12 else v
    if isinstance(ts, str):
        try:
            return datetime.fromisoformat(ts).timestamp()
        except ValueError:
            return None
    return None


def _calls(text: str) -> tuple[Material, ...]:
    return tuple(Material(m["skill"] or m["load"], m["ref"] or None) for m in _CALL.finditer(text))


def parse_deliveries(log_path: Path) -> list[Delivery]:
    """Every delivery line of `coordinator.log` (the rotated `.1` before it when present), oldest first."""
    out: list[Delivery] = []
    paths = [p for p in (log_path.with_suffix(log_path.suffix + ".1"), log_path) if p.exists()]
    for path in paths:
        for line in path.read_text(errors="replace").splitlines():
            try:
                rec = json.loads(line)
            except ValueError:
                continue
            text = rec.get("text") or ""
            if m := STEER_LINE.search(text):
                out.append(Delivery(_epoch(m["at"]) or _epoch(rec.get("ts")) or 0.0, m["worker"], m["row"],
                                    _calls(m["calls"]), m["trigger"]))
    return out


def _message(rec: dict) -> Message | None:
    """The message a transcript record wraps, stamped with the record's time, else its own; None for a record of the
    session itself."""
    msg = rec.get("message")
    if not isinstance(msg, dict):
        return None
    ts = _epoch(rec.get("timestamp"))
    if ts is None:
        ts = _epoch(msg.get("timestamp"))
    role = str(msg.get("role") or "")
    content = msg.get("content")
    blocks = [b for b in content if isinstance(b, dict)] if isinstance(content, list) else []
    if role != "assistant":
        return Message(ts, role)
    calls = tuple((str(b.get("name") or ""), b["arguments"] if isinstance(b.get("arguments"), dict) else {})
                  for b in blocks if b.get("type") == "toolCall")
    said = tuple(str(b.get("text") or "") for b in blocks if b.get("type") == "text")
    return Message(ts, role, calls, said)


def read_transcripts(eng_dir: Path) -> dict[str, list[tuple[Path, Message]]]:
    """The engagement's transcript messages by worker, each with its file, in file name and line order."""
    out: dict[str, list[tuple[Path, Message]]] = {}
    tdir = eng_dir / TRANSCRIPTS_DIR
    if not tdir.is_dir():
        return out
    for path in sorted(tdir.glob("*.jsonl")):
        if not (m := TRANSCRIPT_NAME.fullmatch(path.name)):
            continue
        rows: list[tuple[Path, Message]] = []
        for line in path.read_text(errors="replace").splitlines():
            try:
                rec = json.loads(line)
            except ValueError:
                continue
            if isinstance(rec, dict) and (msg := _message(rec)) is not None:
                rows.append((path, msg))
        out.setdefault(_worker_key(m["worker"]), []).extend(rows)
    return out


def _opens(call: tuple[str, dict], material: Material) -> bool:
    """Whether a tool call opens `material`. A reference may be named with its `.md`."""
    name, args = call
    base = name.rsplit("__", 1)[-1]           # the tools are served as `mcp__magi__skill_ref` and the like
    if base == "skill_ref":
        return args.get("skill") == material.skill and str(args.get("name") or "").removesuffix(".md") == material.ref
    if base == "skill_load":
        return material.ref is None and args.get("name") == material.skill
    return False


def headings(content_dir: Path, material: Material) -> list[str]:
    """The heading lines of the material's file under the content root; [] when the file is not there."""
    skill_dir = content_dir / SKILLS_DIR / material.skill
    path = skill_dir / "SKILL.md" if material.ref is None else skill_dir / "references" / f"{material.ref}.md"
    if not path.is_file():
        return []
    return [m.group(0) for m in _HEADING.finditer(path.read_text(errors="replace"))]


def measure(eng_dir: Path, content_dir: Path, *, next_n: int = 5, log_path: Path | None = None) -> list[Report]:
    """Per delivery of the engagement's log, what its worker was seen to do with the material later. A message with no
    timestamp counts as later."""
    eng_dir = Path(eng_dir)
    deliveries = parse_deliveries(log_path or eng_dir / LOG_FILE)
    transcripts = read_transcripts(eng_dir)
    all_headings = {m: headings(content_dir, m) for d in deliveries for m in d.material}
    out: list[Report] = []
    for d in deliveries:
        records = transcripts.get(_worker_key(d.worker), [])
        messages = [m for _p, m in records]
        later = [m for m in messages if m.ts is None or m.ts >= d.ts] if any(m.ts is not None for m in messages) \
            else messages
        stream = [call for m in later for call in m.calls]
        first = next((i for i, call in enumerate(stream) if any(_opens(call, mat) for mat in d.material)), None)
        start = 0 if first is None else first + 1
        opened = [mat.call for mat in d.material if any(_opens(call, mat) for call in stream)]
        cited = {h for m in later for text in m.said for mat in d.material for h in all_headings.get(mat, ())
                 if h in text}
        files = sorted({str(p) for p, _m in records})
        out.append(Report(d, opened, sorted(cited), [name for name, _args in stream[start:start + next_n]],
                          "; ".join(files) or None))
    return out


def session_use(eng_dir: Path) -> list[SessionUse]:
    """Per transcript file, its `skill_list` and `skill_search` calls; a session that made neither is left out."""
    by_file: dict[Path, SessionUse] = {}
    for worker, rows in read_transcripts(eng_dir).items():
        for path, msg in rows:
            for name, args in msg.calls:
                base = name.rsplit("__", 1)[-1]
                if base not in ("skill_list", "skill_search"):
                    continue
                use = by_file.setdefault(path, SessionUse(worker, path.name))
                if base == "skill_list":
                    use.lists.append(msg.ts)
                else:
                    use.searches.append((msg.ts, str(args.get("query") or "")))
    return sorted(by_file.values(), key=lambda u: u.transcript)
