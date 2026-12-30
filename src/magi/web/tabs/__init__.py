"""The tabs of an engagement, and what a read of one is built from (`docs/architecture/web.md`, Versions and tags).

A tab's module holds `build`, which fills the tab's model, `reads`, which declares what that model reads, and
`FRAGMENTS`, its parts that are read on their own. The Settings tab has no `build`: it is read through a resource of its
own.

A model that declares what it reads has a version, and a request that already holds that version gets no body. So a
builder that reads something new has to declare it, or the page shows it stale; `tests/test_view_reads.py` holds the
declarations to the builders. A model that reads what has no version, such as the pod, declares nothing and is built on
every read."""
from __future__ import annotations

import hashlib
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from functools import cached_property
from pathlib import Path
from typing import Any

from magi.commands import REGISTRY
from magi.commands.core import offered_at
from magi.config import tables
from magi.config.paths import harness_source
from magi.engagement.layout import ENGAGEMENT_FILE, RunRead
from magi.engagement.settings import GROUPS
from magi.state import EventStore, db
from magi.state import changes as CH
from magi.state import families as FAM
from magi.state import labels as LB
from magi.state import rank as RK
from magi.state.lines import LINES
from magi.state.queries import NOTES

TABS = ["console", "targets", "findings", "activity", "intel", "settings"]
# tab → its sub-tabs (`?sub=` key → label); the first is the default
SUBTABS = {"targets": {"hosts": "The list"},
           "activity": {"live": "Live", "files": "Jobs & files", "web": "Web", "events": "Events"},
           "findings": {"findings": "Findings", "leads": "Leads", "dead-ends": "Dead ends", "deliverables": "Deliverables", "debrief": "Debrief"},
           "intel": {"chain": "Chain", "creds": "Credentials", "access": "Access", "artifacts": "Artifacts", "ops": "Operations",
                     "notes": "Notes", "components": "Components"},
           "settings": {**GROUPS, "files": "Files", "danger": "Danger zone"}}
# what an archived engagement shows (tab → sub-tabs): its ledger and promoted files, never a run, a pod or settings
ARCHIVED = {"targets": SUBTABS["targets"], "findings": SUBTABS["findings"], "activity": {"events": SUBTABS["activity"]["events"]},
            "intel": SUBTABS["intel"]}


def layout(archived: bool) -> tuple[list[str], dict[str, dict[str, str]]]:
    """(the tabs in order, tab → its sub-tabs) of a live engagement, or of an archived one."""
    return (list(ARCHIVED), ARCHIVED) if archived else (TABS, SUBTABS)


def sub_of(tab: str, sub: str | None, subtabs: dict[str, dict[str, str]] = SUBTABS) -> str | None:
    """The sub-tab of `tab` that `sub` names, else its first; None for a tab without sub-tabs."""
    subs = subtabs.get(tab)
    if not subs:
        return None
    return sub if sub in subs else next(iter(subs))


def stamp(*paths: Path) -> str:
    """The modification time and size of each file, `-` for an absent one: a version names it, so that an edit moves
    it."""
    out = []
    for p in paths:
        try:
            st = p.stat()
            out.append(f"{st.st_mtime_ns}.{st.st_size}")
        except OSError:
            out.append("-")
    return ":".join(out)


def settings_stamp(ctx, d: Path) -> str:
    """The stamp of the two files that the settings in force of the engagement at `d` are read from."""
    return stamp(d / ENGAGEMENT_FILE, harness_source(ctx.hpath))


@dataclass
class TabView:
    """One request for a tab or a fragment."""
    ctx: Any
    t: str
    s: str
    d: Path
    st: EventStore                                      # pinned to one version of the ledger
    sub: str | None = None
    q: dict[str, str] = field(default_factory=dict)     # the request's query

    @cached_property
    def state(self) -> dict[str, Any]:
        return self.st.state

    @cached_property
    def run(self) -> RunRead:
        """The one read of the run, so that `co` and the availability this view lists agree."""
        return self.ctx.runs.read(self.d)

    @cached_property
    def co(self) -> dict[str, Any]:
        return self.ctx.runs.status(self.d, self.run)

    @cached_property
    def settings(self) -> str:
        return settings_stamp(self.ctx, self.d)

    @cached_property
    def tables(self) -> str:
        """The stamp of the content files the list of hosts is read with, which an edit puts in force at once."""
        return stamp(*(tables.content_dir() / name for name in (RK.FILE, FAM.FILE, LB.FILE)))

    def actions(self, *, slugs=None, pod=True, target=None):
        """`WebContext.actions` through this view's own store, state and run, so that the availability agrees with the
        rest of the model. An archived engagement lists none."""
        run = None if self.ctx.archived(self.s) else self.run
        return self.ctx.actions(self.t, self.s, slugs=slugs, pod=pod, target=target, store=self.st, state=self.state,
                                run=run)

    def actions_on(self, thing: str, value: str, why: str) -> dict[str, dict[str, Any]]:
        """The commands a page offers at `thing` for the one it shows, `value`, which their listings do not name. `why`
        none of them takes it now, "" when each does."""
        a, _pod = self.actions(slugs=offered_at(thing), pod=False)
        for slug, rec in a.items():
            rec["why_not"], rec["choices"][REGISTRY[slug].at[thing]] = why, [] if why else [value]
        return a


# every section of the snapshot but the observed ones (`db.OBSERVED`), which a model that reads them names itself
STATE = frozenset({*db.SECTIONS, db.GATES, "engagement", "control"}) - db.OBSERVED
# The projections that only gain rows, each with the position of its last: an event of a kind that moves one may add none.
HISTORIES: Mapping[str, Callable[[EventStore], object]] = {
    LINES: lambda st: tuple(st.projected(LINES).window(1)),
    NOTES: lambda st: next((n.seq for n in st.projected(NOTES).page(1)), None)}


# What an engagement's change stream names beside the parts of its ledger: the ledger itself, when all of it changed,
# the run as its heartbeat shows it, and a beat for what has no name on the stream.
LEDGER, RUN, TICK = "ledger", "run", "tick"


@dataclass(frozen=True)
class Reads:
    """What a model is built from."""
    parts: frozenset[str]                       # names of the change feed (`changes.names`)
    histories: frozenset[str] = frozenset()     # keys of HISTORIES
    # by name, what gives the version of an input that is no ledger; the run's heartbeat is RUN
    inputs: Mapping[str, Callable[[TabView], object]] = field(default_factory=dict)
    # what it reads of the request
    asked: Mapping[str, Callable[[TabView], object]] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if unknown := sorted(self.parts - CH.names()) + sorted(self.histories - HISTORIES.keys()):
            raise ValueError(f"{unknown} name nothing the ledger says moved")

    @property
    def sources(self) -> list[str]:
        """What the change stream names when the model may have changed, LEDGER aside: the client then reads it
        again."""
        return sorted({*self.parts, *self.histories, *(RUN if name == RUN else TICK for name in self.inputs)})

    def version(self, v: TabView) -> str:
        """The model's version: it moves only when something declared did, or with the ledger's file or generation."""
        at = v.st.head()
        named = (at[0], at.file, at[2], sorted(v.st.positions(self.parts).items()),
                 [(name, HISTORIES[name](v.st)) for name in sorted(self.histories)],
                 [(name, of(v)) for name, of in (*self.inputs.items(), *self.asked.items())])
        return hashlib.blake2s(repr(named).encode(), digest_size=12).hexdigest()


@dataclass(frozen=True)
class Fragment:
    """A part of a tab that is read on its own. A request that sends the version it shows as `v` gets a 204 while it
    stands."""
    build: Callable[[TabView, dict[str, Any]], None]
    reads: Reads | None = None      # None: it reads something with no version

    @property
    def sources(self) -> list[str] | None:
        return None if self.reads is None else self.reads.sources

    def version(self, v: TabView) -> str | None:
        return None if self.reads is None else self.reads.version(v)
