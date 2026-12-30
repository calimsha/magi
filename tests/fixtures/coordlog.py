"""The coordinator's log of an engagement directory, read back for assertions, oldest record first."""
import json
from pathlib import Path

from magi.engagement.layout import LOG_FILE


def log_records(d) -> list[dict]:
    return [json.loads(ln) for ln in (Path(d) / LOG_FILE).read_text().splitlines()]


def log_texts(d) -> list[str]:
    return [r["text"] for r in log_records(d)]
