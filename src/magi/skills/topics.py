"""What a lead may be about: `content/leads.yaml`, one row for each topic, with the question it asks and the skill pages
that the first stage of the lead's row is given. An edit takes effect in a running process."""
from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field

from magi.config import tables
from magi.state.models import MEMORY_LIST_MAX

FILE = "leads.yaml"             # under content/
OTHER = "other"
SLOT = "{topics}"               # where a tool's description lists them


class Topic(BaseModel):
    model_config = ConfigDict(extra="forbid")
    topic: str = Field(pattern=r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
    asks: str = Field(min_length=1)
    pages: list[str]            # each a skill, or `<skill>/<reference>`


def load(content: Path) -> dict[str, Topic]:
    """The topics of the content directory `content`, by name in file order. ValueError when the file does not read or
    lacks `other`."""
    held = tables.load(p := content / FILE, Topic, "topic")
    if OTHER not in held:
        raise ValueError(f"{p}: no topic `{OTHER}`")
    return held


_TABLE = tables.Table(FILE, load)


def table() -> Mapping[str, Topic]:
    """The topics in force, by name in file order. ValueError when the file never read in this process."""
    return _TABLE.read()


def read(topic: str | None) -> Topic:
    """The topic a lead is read under: `other` for one without a topic, or of one the table no longer holds."""
    held = table()
    return held.get(topic or OTHER) or held[OTHER]


def joined(groups: Iterable[Sequence[str]]) -> tuple[str | None, list[str]]:
    """The skill and the references of a stage worked from `groups` of pages. The skill is the first page's; each group
    adds the skill of its own first page and its pages, up to as many as a stage holds."""
    held = list(dict.fromkeys(x for pages in groups if pages for x in (pages[0].partition("/")[0], *pages)))
    return next(iter(held), None), held[1:MEMORY_LIST_MAX + 1]


def material(names: Iterable[str | None]) -> tuple[str | None, list[str]]:
    """The skill and the references of a stage worked from the topics `names` (`joined`)."""
    return joined(read(n).pages for n in names)


def refusal(topic: str | None, on_host: bool) -> str | None:
    """Why a lead may not be recorded with `topic`, None when it may."""
    if not on_host:
        return None if topic is None else "a repository's lead takes no topic: its surface has its class"
    if topic in (held := table()):
        return None
    return f"{'a lead on a host names its topic' if topic is None else f'{topic} is no topic'}: one of {', '.join(held)}"


def listed(text: str) -> str:
    """Tool description `text` with the topics and what each asks in place of `SLOT`."""
    return text.replace(SLOT, "\n".join(f"{t.topic}: {t.asks}" for t in table().values())) if SLOT in text else text
