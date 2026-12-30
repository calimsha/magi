"""What a host of the list is, as data: `content/labels.yaml`, one row a label. A label tells what a host is and filters
the list, and changes no host's place in it (`rank.py`)."""
from __future__ import annotations

import re
from collections.abc import Collection, Mapping
from pathlib import Path
from typing import Annotated, Final, Literal, NamedTuple, Self, get_args

from pydantic import Field, model_validator

from magi.config import tables

from . import families as FAM

FILE = "labels.yaml"            # under content/
KEYS: Final = "keys"            # the label of the key stores, of which no file is asked (`rank.Host.fileless`)
Group = Literal["environment", "kind", "software"]
GROUPS: tuple[Group, ...] = get_args(Group)


class Row(FAM.Patterns):
    """A label with what shows it: the host's name, a signal of the list or a scan's record."""
    id: str = Field(pattern=r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
    group: Group
    says: str = Field(min_length=1)
    words: tuple[Annotated[str, Field(pattern=r"^[a-z]+(?:-[a-z]+)*$")], ...] = ()
    names: tuple[Annotated[str, Field(pattern=r"^[a-z0-9*.-]+$")], ...] = ()
    signals: frozenset[str] = frozenset()
    reads: Literal["version"] | None = None

    @model_validator(mode="after")
    def _shown(self) -> Self:
        if not any((self.words, self.names, self.signals, self.facts, self.replied, self.ports, self.reads)):
            raise ValueError(f"nothing can show {self.id}")
        return self


class Label(NamedTuple):
    id: str
    group: Group
    says: str


class File(NamedTuple):
    """The file as read. A label's place in `labels` is what `of_word`, `names` and `named` give."""
    labels: tuple[tuple[Label, Row], ...]
    words: re.Pattern[str]
    of_word: Mapping[str, int]
    names: tuple[tuple[int, re.Pattern[str]], ...]

    def named(self, host: str) -> set[int]:
        """The places of the labels the name `host` shows, none by a word of its top-level domain (`.dev`)."""
        return {self.of_word[re.sub(r"[^a-z]+", "-", m[0])] for m in self.words.finditer(host.rpartition(".")[0] or host)} | {
            n for n, reads in self.names if reads.match(host)}


def load(content: Path, signals: Collection[str]) -> File:
    """The labels of the content directory `content`. `signals` are the ids of the list's signals, which a row may name.
    A ValueError names the file and the row that is wrong."""
    rows = [*tables.load(content / FILE, Row, "id").values()]
    of_word: dict[str, int] = {}
    for n, r in enumerate(rows):
        if unknown := r.signals - set(signals):
            raise ValueError(f"{content / FILE}: {r.id} names {min(unknown)}, which is no signal of the list")
        for w in r.words:
            if of_word.setdefault(w, n) != n:
                raise ValueError(f"{content / FILE}: {r.id} names the word {w}, which {rows[of_word[w]].id} names already")
    # the longest first, so that a label of two words is not read as one of the first alone
    either = "|".join(w.replace("-", "[^a-z]+") for w in sorted(of_word, key=len, reverse=True)) or r"(?!)"
    return File(tuple((Label(r.id, r.group, r.says), r) for r in rows), re.compile(rf"(?<![a-z])(?:{either})(?![a-z])"), of_word,
                tuple((n, FAM.either(r.names)) for n, r in enumerate(rows) if r.names))
