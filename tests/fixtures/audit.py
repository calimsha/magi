"""The operator's audit trail of an engagements root, read back for assertions or written long enough for several
pages."""
import json
from pathlib import Path

from magi.commands import audit as AU


def audit_lines(root, action: str | None = None) -> list[dict]:
    """The lines of the trail, those of `action` when given (`cmd.approve`), oldest first; none when nothing was
    audited."""
    trail = Path(root) / ".audit.jsonl"
    lines = [json.loads(x) for x in trail.read_text().splitlines()] if trail.exists() else []
    return [a for a in lines if action is None or a["action"] == action]


def trail_action(i: int) -> str:
    """The action of line `i` of `long_trail`."""
    return f"cmd.steer; probe{i}" if i % 2 else f"login{i}"


def long_trail(root) -> Path:
    """A trail of 120 lines about two engagements or none, every fifth refused, then a torn line, which a reader has
    to pass over."""
    for i in range(120):
        eng = "labs/box1" if i % 2 else ("labs/other" if i % 3 else None)
        AU.write(root, {"ts": f"2026-10-09T00:{i // 60:02d}:{i % 60:02d}Z", "action": trail_action(i),
                        "detail": f"d{i}", "engagement": eng, "outcome": "refused" if i % 5 == 0 else "ok", "client": "127.0.0.1"})
    with (root / AU.AUDIT_FILE).open("a") as fh:
        fh.write("{not json\n")
    return root / AU.AUDIT_FILE
