"""What a scan's record is about, as data: `content/families.yaml`, one row a family, the first row that holds
a record naming it. A record keeps the tool's own class and never a family, so a changed row reads the old
records anew. No severity decides a family, and a record no row holds has none."""
from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from fnmatch import translate
from functools import cached_property
from pathlib import Path
from typing import Annotated, Literal, NamedTuple

from pydantic import AfterValidator, BaseModel, ConfigDict, Field

from magi.config import tables

from . import replies as RP
from . import scanned as SC

FILE = "families.yaml"          # under content/
_METHOD, TEMPLATE = "nuclei", "nuclei:"        # the method of the fact of a template's match, and how it opens (`ingest/nuclei.py`)

Glob = Annotated[str, Field(pattern=r"^[a-z0-9*][a-z0-9*./_-]*$")]
Tag = Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9_.-]*$")]


def _shape(pattern: str) -> str:
    """`pattern`, a regular expression of the engine that runs it in the pod too (`ext-js`), which holds no empty reply."""
    try:
        empty = re.compile(pattern).search("")
    except re.error as e:
        raise ValueError(f"is no regular expression: {e}") from None
    if empty:
        raise ValueError("matches an empty reply, so it would match every one")
    return pattern


class _Row(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class Patterns(_Row):
    """What of a scan's records shows a row of another table on a host (`rank.yaml`, `labels.yaml`)."""
    facts: tuple[str, ...] = ()         # as a family's
    replied: tuple[str, ...] = ()       # the same, held only where a reply at the URL that names the record is its own page
    ports: tuple[int, ...] = ()         # one of them is open


class Templates(_Row):
    """The nuclei templates of a family: any one of the three holds."""
    classes: tuple[Glob, ...] = ()      # a directory, and all beneath it
    tags: frozenset[Tag] = frozenset()
    ids: tuple[Glob, ...] = ()

    @cached_property
    def _named(self) -> tuple[re.Pattern[str], re.Pattern[str]]:
        return either(x for c in self.classes for x in (c, f"{c}/*")), either(self.ids)

    def hold(self, cls: str, tags: frozenset[str], template: str) -> bool:
        classes, ids = self._named
        return not self.tags.isdisjoint(tags) or classes.match(cls) is not None or ids.match(template) is not None


class Family(_Row):
    id: str = Field(pattern=r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
    says: str = Field(min_length=1)                     # the sentence the operator and the client read
    heading: Literal["wrong", "posture", "seen"]        # what looks wrong, what stands after it, the host's entry alone
    nuclei: Templates = Templates()
    facts: tuple[Annotated[str, Field(min_length=1)], ...] = ()     # how a fact's name opens, or `name=how its value opens`
    reply: tuple[Annotated[str, AfterValidator(_shape)], ...] = ()      # the shapes of a stored reply that is of it

    @cached_property
    def records(self) -> Openings:
        """Whether a fact of a parser is of this family by `facts`."""
        return Openings(self.facts)


class Openings:
    """Whether a fact is one of `named`: each says how its name opens, or `name=how its value opens`, `*` for any text."""
    __slots__ = ("_names", "_valued")

    def __init__(self, named: Iterable[str]) -> None:
        parts = [n.partition("=") for n in named]
        self._names = either(f"{what}*" for what, eq, _ in parts if not eq)
        valued: dict[str, list[str]] = {}
        for what, eq, value in parts:
            if eq:
                valued.setdefault(what, []).append(f"{value}*")
        self._valued = [(either((what,)), either(values)) for what, values in valued.items()]

    def __call__(self, what: str, value: str) -> bool:
        return self._names.match(what) is not None or any(w.match(what) and v.match(value) for w, v in self._valued)


def either(globs: Iterable[str]) -> re.Pattern[str]:
    """What matches a text one of `globs` matches whole; with none, nothing."""
    return re.compile("|".join(map(translate, globs)) or r"(?!)")


def load(content: Path) -> dict[str, Family]:
    """The families of the content directory `content`, by id in file order. ValueError naming the file, and the line of
    a row that is wrong, when it does not read."""
    return tables.load(content / FILE, Family, "id")


_TABLE = tables.Table(FILE, load)


def table() -> Mapping[str, Family]:
    """The families by id, in file order. ValueError when the first read of a process fails (`load`)."""
    return _TABLE.read()


def of(fact: Mapping) -> Family | None:
    """The family of a map fact (its `what` and `value`), None for one nobody classed."""
    return holding(table(), fact["what"], fact["value"])


def holding(families: Mapping[str, Family], what: str, value: str) -> Family | None:
    """`of` the fact named `what`, in `families`: the table as a reader of many facts read it once."""
    if not what.startswith(TEMPLATE):
        return next((f for f in families.values() if f.records(what, value)), None)
    parts = RP.fact_parts(_METHOD, value)
    cls, tags = parts.get("class", ""), frozenset(parts.get("tags", "").split(";"))
    template = what.removeprefix(TEMPLATE).partition(" ")[0].lower()
    return next((f for f in families.values() if f.nuclei.hold(cls, tags, template)), None)


def opening(what: str) -> str:
    """How a fact's name opens: what its parser calls the kind of record it is."""
    return what.partition(" ")[0].partition(":")[0]


def tool_class(what: str, value: str) -> str:
    """What the tool itself calls the kind of match `what=value` is: its template's class, else how its name opens."""
    return RP.fact_parts(_METHOD, value).get("class") or opening(what)


class Unclassed(NamedTuple):
    """The detections of one class of the tool's that no family holds: on how many hosts, and the id of one template."""
    cls: str
    hosts: int
    example: str

    def line(self) -> str:
        return f"{self.cls}: {self.hosts} host(s), {self.example} for one"


def unclassed(mp: Mapping) -> list[Unclassed]:
    """The detections the scans recorded that no family holds, by the tool's class, the one on most hosts first."""
    classed: dict[tuple[str, str], bool] = {}           # a template's id and what it says -> whether a family holds it
    hosts: dict[str, set[str]] = {}
    example: dict[str, str] = {}
    for host, facts in SC.facts(mp, methods=(_METHOD,)).items():
        for template, value in ((f["what"].partition(" ")[0], f["value"]) for f in facts if f["what"].startswith(TEMPLATE)):
            if (template, value) not in classed:
                classed[template, value] = of({"what": template, "value": value}) is not None
            if not classed[template, value]:
                cls = tool_class(template, value)
                hosts.setdefault(cls, set()).add(host)
                example.setdefault(cls, template.removeprefix(TEMPLATE))
    return sorted((Unclassed(cls, len(on), example[cls]) for cls, on in hosts.items()), key=lambda u: (-u.hosts, u.cls))
