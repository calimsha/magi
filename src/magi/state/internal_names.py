"""Internal names: those that mean something only inside an engagement, which no document for a client may hold. `find`
decides what counts as one:

- a ledger id, alone or as a part of a longer name (`canary-F-012`): a finding's or a lead's (`F-n`, an instance's
  `F-n.k`, an entry point's `F-n.e<i>` or `F-n.k.e<i>`), a facet's (`FT-n`), a dead end's (`DE-n`), a cleanup item's
  (`cl-N`) and a fixture's (`fx-N`);
- a job id;
- a path of the pod that begins with `evidence/` or `/workspace/evidence/`;
- the engagement's slug where it stands as a name of its own.

An HTML entity (`F&#45;001`) or emphasis (`F-**001**`) inside an id hides it from this reading."""
from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass

JOB_ID = r"\d{8}-\d{6}-[0-9a-f]{6}"          # a job's id: its start time and six hex digits
DASHES = "\u2010\u2011\u2012\u2013\u2014\u2015\u2212\ufe58\ufe63\uff0d"   # what typography puts for a ledger id's `-`
FINDING, FACET, DEAD_END, CLEANUP, JOB, EVIDENCE, SLUG = ("finding id", "facet id", "dead-end id", "cleanup id", "job id",
                                                          "evidence path", "engagement slug")
_DASH = rf"[\-{DASHES}]"
# a ledger id counts in any letter case and with any dash of DASHES, the forms a reporter's typography gives it
_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    (FINDING, re.compile(rf"(?<!\w)F{_DASH}\d+(?:\.\d+)?(?:\.e\d+)?(?!\w)", re.IGNORECASE)),
    (FACET, re.compile(rf"(?<!\w)FT{_DASH}\d+(?!\w)", re.IGNORECASE)),
    (DEAD_END, re.compile(rf"(?<!\w)DE{_DASH}\d+(?!\w)", re.IGNORECASE)),
    (CLEANUP, re.compile(rf"(?<!\w)(?:cl|fx){_DASH}[1-9]\d*(?!\w)", re.IGNORECASE)),
    (JOB, re.compile(rf"(?<![0-9A-Za-z]){JOB_ID}(?![0-9A-Za-z])")),
    # an `evidence` directory further down a path is the target's own
    (EVIDENCE, re.compile(r"(?:(?<![\w.-])/workspace/|(?<![\w./-])(?:\./)?)evidence/(?:[\w.@%+=:,/-]*[\w/])?")),
)
_TO_HYPHEN = str.maketrans(dict.fromkeys(DASHES, "-"))
_CAPITALS = {FINDING: 1, FACET: 2, DEAD_END: 2, CLEANUP: 0}     # how many capitals the ledger begins an id with


@dataclass(frozen=True)
class Name:
    """An internal name in a text, a ledger id as the ledger writes it and any other as the text holds it, and where it
    starts."""
    kind: str
    text: str
    start: int

    def __str__(self) -> str:
        return f"{self.kind} {self.text}"


def _slug(slug: str) -> re.Pattern[str] | None:
    """The pattern of `slug`, not as a label of a host name, which often carries the client's name. None for a slug of
    one word, which cannot be told from the word."""
    if "-" not in slug:
        return None
    return re.compile(rf"(?<![0-9A-Za-z.]){re.escape(slug)}(?![0-9A-Za-z])(?!\.[0-9A-Za-z])", re.IGNORECASE)


def _named(kind: str, written: str) -> str:
    """The name `written`, a ledger id with the dash and the letter case the ledger writes."""
    if (capitals := _CAPITALS.get(kind)) is None:
        return written
    folded = written.translate(_TO_HYPHEN).lower()
    return folded[:capitals].upper() + folded[capitals:]


def find(text: str, slug: str = "") -> list[Name]:
    """Every internal name in `text`, in its order. `slug` is the engagement's; "" looks for none."""
    rules = [*_RULES, *([(SLUG, rule)] if (rule := _slug(slug)) is not None else [])]
    found = [Name(kind, _named(kind, m.group(0)), m.start()) for kind, rule in rules for m in rule.finditer(text)]
    return sorted(found, key=lambda n: n.start)


def listed(names: Sequence[Name], limit: int = 3) -> str:
    """The first `limit` of `names`, once each, and how many more there are."""
    said = list(dict.fromkeys(str(n) for n in names))
    return ", ".join(said[:limit]) + (f" and {len(said) - limit} more" if len(said) > limit else "")


def refusal(text: str, slug: str = "") -> str | None:
    """Why `text` may not be recorded where a client's document prints it, None when it may."""
    names = find(text, slug)
    return f"it holds {listed(names)}, which mean nothing outside this engagement" if names else None
