"""The artifact kinds (ADR-0033): bulk tool output that the harness keeps whole (`engagement/artifacts.py`) and of which
it records only what the rules of its kind select. A kind is a module of this package that defines `KIND`, and `kinds`
lists them.

`sniff(head)` tells a file's kind by its first bytes. `select(artifact, ctx)` is a pure function of the stored file and
the `Context`: it returns observations only, with pointers to where in the file they stand, and says what it left out.
The version of its rules (`rules`) is stamped on the `artifact.recorded` event. `query(artifact, q)` reads the rest a
page at a time and withholds the entries of the hosts `Query.allowed` refuses."""
from __future__ import annotations

import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from functools import cache

from magi.engagement.artifacts import Artifact
from magi.state import kinds as K
from magi.state import models as M

from .web import TEXT_CAP

PAGE_SIZE = 50                 # the entries a query returns at most
TEXT_MAX = TEXT_CAP            # the characters of a query's substring or pattern
ENTRY_CHARS = TEXT_CAP         # the characters of an entry's text a reader is shown
LINE_CHARS = 1000              # the characters of a line a pattern is run over
_NESTED_REPEAT = re.compile(r"\([^()]*[+*][^()]*\)\s*(?:[+*]|\{\d*,\d*\})")


@dataclass(frozen=True)
class Context:
    """What a selection may know beyond the file."""
    artifact: str                                       # its hash, which the pointers name
    source: str                                         # the records' source
    in_scope: Callable[[str], bool]                     # the session's scope check of a host
    known_names: Callable[[Iterable[str]], set[str]]    # those of some names that the inventory holds
    cover_of: Callable[[str], str]                      # the scope entry a host lies under, else the host
    gated: bool = False                                 # whether the target's owner gates secrets
    domain_sid: Callable[[str], str | None] = lambda _domain: None      # the SID the ledger records of a domain
    # why the ledger takes no directory of a domain, None when it takes it
    domain_refusal: Callable[[str], str | None] = lambda _domain: "the ledger was not asked"


@dataclass
class Selection:
    """What a kind's rules selected of an artifact, and what they left out."""
    events: list[dict] = field(default_factory=list)
    count: int = 0                                                      # the items the artifact holds; of a table, those in scope
    counts: dict[str, int] = field(default_factory=dict)                # of them, those of each state the kind counts
    covers: list[str] = field(default_factory=list)                     # the scope entries its hosts lie under
    dropped: list[tuple[str, str, int]] = field(default_factory=list)   # (why, a few of its subjects, how many)


@dataclass(frozen=True)
class Query:
    """Which entries of an artifact to read: `limit` of them from the `offset`th match."""
    allowed: Callable[[str], bool]      # whether the entries of a host may be shown
    host: str | None = None             # a name, which holds the names under it, or a network
    text: str | None = None             # a substring, or a pattern with `regex`
    regex: bool = False                 # the operator's alone (`matcher`)
    offset: int = 0
    limit: int = PAGE_SIZE


@dataclass(frozen=True)
class Entry:
    host: str
    at: str                    # the pointer's locator of the entry
    text: str


def shown(e: Entry, *, chars: int = ENTRY_CHARS) -> Entry:
    """`e` with its text cut to `chars`. Its pointer stays whole, since a part of one names no place."""
    return Entry(e.host, e.at, e.text if len(e.text) <= chars else f"{e.text[:chars]}…")


@dataclass(frozen=True)
class Page:
    """A query's answer. Its two counts are of the part of the artifact it read, which is all of it unless `more`."""
    entries: list[Entry]
    more: bool                 # whether a further match lies beyond them
    withheld: int              # the matches of hosts that are not allowed
    matched: int               # the matches of allowed hosts, those before `offset` included


@dataclass(frozen=True)
class Kind:
    """An artifact kind: its name, its rules and the functions that read a file of it."""
    name: str
    rules: int                 # the version of its selection rules
    description: str
    sniff: Callable[[bytes], bool]
    select: Callable[[Artifact, Context], Selection]
    query: Callable[[Artifact, Query], Page]
    chars: int = ENTRY_CHARS   # how much of an entry's text a reader is shown


class QueryError(ValueError):
    """A query a kind does not take. Its text is the reason, as a worker reads it."""


@cache
def kinds() -> dict[str, Kind]:
    """Every kind, by name. They are imported when first asked for, since each imports this module."""
    from .bloodhound import KIND as BLOODHOUND
    from .githubcode import KIND as GITHUB_CODE
    from .spiderplus import KIND as SPIDER_PLUS
    from .table import KIND as TABLE
    from .trufflehog import KIND as TRUFFLEHOG
    from .urllist import KIND as URL_LIST
    return {k.name: k for k in (URL_LIST, TRUFFLEHOG, GITHUB_CODE, SPIDER_PLUS, BLOODHOUND, TABLE)}


def sniff(head: bytes) -> str | None:
    """The name of the first kind that claims a file's first bytes `head`, None when none does."""
    return next((k.name for k in kinds().values() if k.sniff(head)), None)


def unobserved(events: Iterable[dict]) -> list[str]:
    """What of `events` no parse may bring, by name: a kind that is no observation, and a login that bears a session's mark or
    the login check's."""
    named = {str(e.get("kind")) for e in events if e.get("kind") not in K.tagged(K.OBSERVATION)}
    return sorted(named | {f"login.seen of basis {e['basis']}" for e in events
                           if e.get("kind") == "login.seen" and e.get("basis", "stdout") not in M.READ_BASES})


def selected(kind: Kind, artifact: Artifact, ctx: Context) -> Selection:
    """`kind`'s selection over `artifact`; ValueError, before any is recorded, when an event is no observation."""
    out = kind.select(artifact, ctx)
    if other := unobserved(out.events):
        raise ValueError(f"{kind.name} selected {', '.join(other)}: a selection yields observations only")
    return out


def matcher(text: str | None, *, regex: bool) -> Callable[[str], bool]:
    """The test of a line against a query's text, case-insensitive. Only the operator may use `regex`: a pattern such as
    `(a|a)*$` passes the check below and can run without a bound in the process that asks."""
    if not text:
        return lambda _line: True
    if len(text) > TEXT_MAX:
        raise QueryError(f"a query's text is at most {TEXT_MAX} characters")
    if not regex:
        needle = text.lower()
        return lambda line: needle in line.lower()
    if _NESTED_REPEAT.search(text):
        raise QueryError("a pattern may not repeat a repeated group (`(a+)+`): give a simpler one, or a substring")
    try:
        rx = re.compile(text, re.IGNORECASE)
    except re.error as e:
        raise QueryError(f"the pattern does not compile: {e}") from None
    return lambda line: rx.search(line[:LINE_CHARS]) is not None
