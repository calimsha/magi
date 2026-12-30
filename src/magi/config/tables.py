"""A table of `content/` as data: one YAML file, a list of rows of one model, each named by its key."""
from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ValidationError

from magi import yamlio

from .paths import content_dir


def load[R: BaseModel](path: Path, row: type[R], key: str) -> dict[str, R]:
    """The rows of the file at `path` by their field `key`, in file order. ValueError names the file and the line of the
    row that is wrong or repeats a key."""
    try:
        text = path.read_text(encoding="utf-8")
        held = yamlio.load_unique(text)
    except (OSError, ValueError, yaml.YAMLError) as e:
        raise ValueError(f"{path}: {e}") from None
    if not isinstance(held, list):
        raise ValueError(f"{path}: a table is a list of rows")  # noqa: TRY004 - a content fault is a ValueError
    out: dict[str, R] = {}
    for n, raw in enumerate(held):
        try:
            r = row.model_validate(raw)
            if out.setdefault(getattr(r, key), r) is not r:
                raise ValueError(f"{key} {getattr(r, key)} names an earlier row too")
        except ValueError as e:
            why = "; ".join(f"{'.'.join(map(str, x['loc'])) or 'the row'}: {x['msg']}" for x in e.errors()) \
                if isinstance(e, ValidationError) else e
            nodes: Any = yaml.compose(text, Loader=yaml.SafeLoader)
            raise ValueError(f"{path}: line {nodes.value[n].start_mark.line + 1}: {why}") from None
    return out


class Table[T]:
    """`content/<name>`, read again when the file changes. A file that stops reading while a process runs leaves the last
    good reading in force."""

    def __init__(self, name: str, read: Callable[[Path], T]) -> None:
        self._name, self._load = name, read
        self._held: tuple[tuple[Path, int, int], T] | None = None

    def read(self) -> T:
        """The table in force; ValueError when no reading of it ever succeeded."""
        p = content_dir() / self._name
        held = self._held
        try:
            s = p.stat()
            at = (p, s.st_mtime_ns, s.st_size)
            if held is None or held[0] != at:
                self._held = held = at, self._load(p.parent)
        except (OSError, ValueError) as e:
            if held is None or held[0][0] != p:
                raise ValueError(str(e)) from None
        return held[1]
