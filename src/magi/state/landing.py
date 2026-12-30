"""A repository's landing, and what the tracks of a row leave open.

The landing is the coordinator's record that a repository's scout is over (`coverage.scouted`), with what the gate
census counted then: the surfaces of the sink classes (`proposed`), the business modules with no surface yet
(`modules`), whether no authorization idiom was counted in any file (`unmodelled`), and the facets a module's surface
opens with (`facets`). It names a module by the slug of its surface, never by its name, and a sink surface's counts
hold no path. Its fold changes no row, so the snapshot holds none of it: it is read from the event log."""
from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from typing import TYPE_CHECKING, Any

from . import dead_ends as DE
from . import facets as FC
from . import findings as F
from . import tracks as TR

if TYPE_CHECKING:
    from .store import EventStore

KIND = "coverage.scouted"
MODULES_SHOWN = 16                  # the business modules one line lists
PRECONDITION_SEVERITIES = ("critical", "high")     # the parents whose preconditions earn an audit surface
MODULES_HEAD = ("business modules by its gate census (surface slug: entry-point files, authorization idioms, write "
                "sinks, files that write with no idiom)")
UNMODELLED = ("no authorization idiom was counted in any file: the counts do not know this project's checks, so no "
              "file reads as ungated")


def scouted(store: EventStore, si: str) -> dict[str, Any] | None:
    """Repository row `si`'s newest landing as recorded, None when it has none."""
    return store.log.scoped(si, (KIND,))


def landings(store: EventStore) -> dict[str, dict[str, Any]]:
    """The newest landing of every repository that has one, by its row."""
    return {e["scope_item"]: e for e in store.log.tail(0, (KIND,))}


def module_line(slug: str, counts: Mapping[str, int]) -> str:
    """One business module as a line shows it, its counts in the order MODULES_HEAD names them."""
    return f"{slug}: {counts['files']}, {counts['gates']}, {counts['writes']}, {counts['ungated']}"


def modules_line(modules: Mapping[str, Mapping[str, int]], have: Iterable[str] = ()) -> str:
    """The first `MODULES_SHOWN` of a landing's `modules` whose surface is not among `have`, and how many more there
    are; "" for none."""
    held = set(have)
    rows = [module_line(slug, counts) for slug, counts in modules.items() if slug not in held]
    more = len(rows) - MODULES_SHOWN
    return "; ".join(rows[:MODULES_SHOWN]) + (f" (+{more} more)" if more > 0 else "")


def sinks_line(proposed: Mapping[str, str], have: Iterable[str] = ()) -> str:
    """A landing's `proposed` sink surfaces not among `have`, each by its counts; "" for none."""
    held = set(have)
    return "; ".join(counts for slug, counts in proposed.items() if slug not in held)


def modules_text(landing: Mapping[str, Any], have: Iterable[str] = ()) -> str:
    """The business modules of `landing` whose surface is not among `have`, under their heading; "" for none."""
    if not (line := modules_line(landing.get("modules") or {}, have)):
        return ""
    return MODULES_HEAD + (f" ({UNMODELLED})" if landing.get("unmodelled") else "") + f": {line}"


def precondition_slug(text: str) -> str:
    """The audit surface slug of precondition `text`: `precondition-` and as many of its first words as fit."""
    slug = TR.PRECONDITION
    for word in re.findall(r"[a-z0-9]+", text.lower()):
        if len(slug) + 1 + len(word) > TR.SLUG_MAX:
            break
        slug += f"-{word}"
    return slug


def open_preconditions(st: dict, si: str) -> dict[str, tuple[str, str]]:
    """The preconditions of repository row `si`'s severe accepted findings and conditional dead ends that no surface of
    it covers, highest severity first: surface slug -> (the first finding or dead end that lists it, the text)."""
    have = {t["track"] for t in TR.track_rows(st, si)}
    out: dict[str, tuple[str, str]] = {}
    parents = [(f.get("severity"), f["id"], f.get("preconditions") or ()) for f in F.repo_findings(st, si) if F.accepted(f)]
    parents += [(d.get("severity"), d["id"], d["unless"]) for d in st["dead_ends"] if DE.conditional(d) and DE.of_host(d, si)]
    for _, parent, texts in sorted((p for p in parents if p[0] in PRECONDITION_SEVERITIES), key=lambda p: F.severity_rank(p[0])):
        for text in texts:
            if (slug := precondition_slug(text)) not in have:
                out.setdefault(slug, (parent, text))
    return out


def uncovered_leads(st: dict, si: str) -> dict[str, str]:
    """The classes that unanswered handed leads name on host `si` and that no track of it holds: track slug -> the first
    lead that names it."""
    have = {t["track"] for t in TR.track_rows(st, si)}
    found = ((slug, f["id"]) for f in FC.unanswered(st) if F.handed(f)
             for host, slug in [TR.split(f.get("scope_item") or "")] if host == si and slug)
    out: dict[str, str] = {}
    for slug, fid in found:
        if slug not in have:
            out.setdefault(slug, fid)
    return out
