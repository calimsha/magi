"""What a tagged view of the web reads (`web/tabs`: `Reads`), recorded as its builder reads it: the sections,
projections and event kinds of the ledger, and beside it the run's tables and status, the files, the clock, the pod
and the host agent."""
import builtins
import gc
import hashlib
import io
import os
import sys
from collections.abc import Callable, Collection, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, cast

import pytest
from fixtures.declared import _CLOCKS, CLOCK, _by_kinds, _Log, _St, _Store

from magi.config import paths
from magi.state import EventStore
from magi.state import leases as LS
from magi.state import rank as RK
from magi.state.fold import projection as PR
from magi.web import pods
from magi.web.api import reads as R
from magi.web.context import WebContext
from magi.web.tabs import SUBTABS, Fragment, TabView

POD, AGENT = "the pod", "the host agent"
URLS = "https://www.acme.test/a\nhttps://other.example/b\n"         # what the artifact the views name holds
_TABLES = {"session_for_worker": "sessions", "cost_usd": "usage"}


@dataclass(frozen=True)
class View:
    """A view as a request asks it: its tab with the sub-tab, or its fragment, and the query."""
    tab: str | None = None
    sub: str | None = None
    fragment: Fragment | None = None
    q: Mapping[str, str] = field(default_factory=dict)

    def of(self, ctx: WebContext, d: Path, st: Any) -> TabView:
        return TabView(ctx, d.parent.name, d.name, d, st, self.sub, dict(self.q))

    def reads(self, v: TabView) -> Any:
        return R.READS[self.tab](v) if self.tab else self.fragment and self.fragment.reads

    def version(self, v: TabView) -> str | None:
        reads = self.reads(v)
        return reads and reads.version(v)

    def build(self, v: TabView) -> dict[str, Any]:
        out: dict[str, Any] = {"counts": {}}
        (R.BUILDERS[self.tab] if self.tab else cast(Fragment, self.fragment).build)(v, out)
        return {k: x for k, x in out.items() if k not in ("version", "versions")}


def _tagged(tab: str, sub: str | None) -> bool:
    return R.READS[tab](TabView(None, "", "", Path(), cast(Any, None), sub)) is not None


# every view that is tagged, by its declaration alone, and some of them under a request that has them read more
VIEWS: dict[str, View] = {
    **{f"{tab} {sub or ''}".strip(): View(tab, sub) for tab in R.READS for sub in SUBTABS.get(tab, {None: ""}) if _tagged(tab, sub)},
    **{f"fragment {name}": View(fragment=f) for name, f in R.FRAGMENTS.items() if f.reads is not None},
    "a lead": View(fragment=R.FRAGMENTS["lead"], q={"id": "F-001"}), "a lead nobody picked": View(fragment=R.FRAGMENTS["lead"], q={"id": "F-011"}),
    "a dead end": View(fragment=R.FRAGMENTS["dead_end"], q={"id": "DE-1"}),
    "inbox": View(fragment=R.NEEDS_YOU),
    "an artifact": View("intel", "artifacts", q={"artifact": hashlib.sha256(URLS.encode()).hexdigest()}),
    "findings filtered": View("findings", "findings", q={"q": "CVE-2021-41773"}),
    "findings of a network": View("findings", "findings", q={"q": "10.0.0.0/24"}),
    "a host": View(fragment=R.FRAGMENTS["host"], q={"host": "10.0.0.5"}),
    "hosts filtered": View("targets", "hosts", q={"port": "80", "q": "10."}),
    "chain with leaves": View(fragment=R.FRAGMENTS["chain"], q={"findings": "critical,high,medium,low,info"}),
    "chain nodes found": View(fragment=R.FRAGMENTS["chain_nodes"], q={"find": "10."})}


@dataclass
class Touched:
    parts: set[str] = field(default_factory=set)
    others: set[str] = field(default_factory=set)


class _Snapshot(_St):
    """A copy of the snapshot reads its sections and not the head it carries (`last_seq`), which only a reader that
    asks for it reads."""

    def __iter__(self) -> Iterator[str]:
        for name in dict.__iter__(self):
            if name != "last_seq":
                self.note(name)
                yield name

    def keys(self) -> Any:
        return dict.fromkeys(iter(self)).keys()


class _Rows(_Log):
    """The log. A position names an event of a projection that was asked, and an event never changes, so neither is
    noted."""

    def __getattr__(self, name: str) -> Any:
        return getattr(self._log, name) if name in ("recorded_at", "events_at") else super().__getattr__(name)


class _Runs:
    def __init__(self, runs: Any, note: Callable[[str], None]) -> None:
        self._runs, self._note = runs, note

    def __getattr__(self, name: str) -> Any:
        self._note(f"table {_TABLES.get(name, name)}")
        return getattr(self._runs, name)


class _Ledger(_Store):
    """The store of a view's request; a reading no part names is refused by name (`_Store`)."""

    def __init__(self, store: EventStore, to: Touched) -> None:
        super().__init__(store, to.parts.add)
        self._to, self.log = to, _Rows(store.log, to.parts.add)

    def snapshot(self) -> Any:
        return _Snapshot(self._store.state, self._note), super().snapshot()[1]

    @property
    def state(self) -> Any:
        return self.snapshot()[0]

    @property
    def runs(self) -> _Runs:
        return _Runs(self._store.runs, self._to.others.add)

    def _noting(self, *parts: str) -> Any:
        for p in parts:
            self._note(p)
        return self._store

    @property
    def inventory(self) -> Any:
        return self._noting("inventory").inventory

    @property
    def instances(self) -> Any:
        return self._noting("findings").instances

    @property
    def pair(self) -> Any:
        return self._noting("engagement").pair

    def secret_gated(self) -> bool:
        return self._noting("engagement").secret_gated()

    def ranking(self) -> RK.Ranking:
        return self._noting(*RK.SECTIONS).ranking()

    def leased(self) -> Any:
        held = self._noting(*PR.PROJECTIONS[LS.INDEX].reads).leased()
        return held._replace(st=self.state)

    def memo(self, name: str, build: Callable[..., Any], *, sections: Collection[str] | None = None) -> Any:
        """A kept structure moves with its key alone, the versions of `sections` or the head, whether this reader
        builds it or finds it built. So the key is noted, not what `build` asks of this store."""
        before = {*self._to.parts}
        made = self._store.memo(name, build, sections=sections)
        self._to.parts.intersection_update(before)
        self._noting(*("last_seq",) if sections is None else sections)
        return made

    def __getattr__(self, name: str) -> Any:
        return getattr(self._store, name) if name in ("ledger_id", "positions", "terms") else super().__getattr__(name)


class _Status(dict):
    """The run's status as a view reads it, each field noted."""

    def __init__(self, co: Mapping[str, Any], note: Callable[[str], None]) -> None:
        super().__init__(co)
        self._noted = note

    def __getitem__(self, key: str) -> Any:
        self._noted(f"run {key}")
        return super().__getitem__(key)

    def get(self, key: str, default: Any = None) -> Any:
        self._noted(f"run {key}")
        return super().get(key, default)


@contextmanager
def _watched(to: Touched, d: Path) -> Iterator[None]:
    """The files, the clock, the pod and the host agent asked in the block. The ledger's own file is left out, and so
    is the content, which is read once a process."""
    skipped = (str(paths.content_dir()), str(d / "magi.db"), *filter(None, sys.path))

    def noting(real: Any) -> Any:
        def ask(path: Any, *a: Any, **kw: Any) -> Any:
            if isinstance(path, (str, os.PathLike)) and not str(path).startswith(skipped) and Path(path) not in (d, *d.parents):
                to.others.add(f"file {path}")
            return real(path, *a, **kw)
        return ask

    def called(_frame: Any, event: str, fn: Any) -> None:
        if event == "c_call":
            owner = getattr(fn, "__module__", None) or getattr(getattr(fn, "__self__", None), "__name__", "")
            if (owner, fn.__name__) in _CLOCKS:
                to.others.add(CLOCK)
    with pytest.MonkeyPatch.context() as mp:
        for owner, name in ((os, "stat"), (os, "lstat"), (os, "scandir"), (os, "listdir"), (os, "open"), (io, "open"), (builtins, "open")):
            mp.setattr(owner, name, noting(getattr(owner, name)))
        down = pods.agent_down
        mp.setattr(pods, "agent_down", lambda agent: (to.others.add(AGENT), down(agent))[1])
        mp.setattr(WebContext, "eng_dir", lambda *_a, **_k: d)              # the request's, found before its view reads
        mp.setattr("magi.commands.pods.pod_status", lambda *_a, **_k: (to.others.add(POD), {"status": "running"})[1])
        before = sys.getprofile()
        gc.disable()                # a collection removes what an earlier test left, files no view reads
        sys.setprofile(called)
        try:
            yield
        finally:
            sys.setprofile(before)
            gc.enable()


def _run(ctx: WebContext, d: Path, to: Touched) -> Any:
    """The run on `d` as `WebContext.runs` reads it, the fields asked of it noted."""
    real = ctx.runs.read(d)

    class Read:
        heartbeat = _Status(real.heartbeat, to.others.add)

        @property
        def status(self) -> Any:
            return _Status(real.status, to.others.add)

        @property
        def live(self) -> Any:
            to.others.add("run alive")
            return real.live
    return Read()


def recorded(ctx: WebContext, d: Path, view: View) -> tuple[set[str], set[str]]:
    """(the parts of the ledger `view` read that it does not declare, what else it read that its version does not
    follow)."""
    with EventStore(d, readonly=True) as st, st.pinned():
        seen = [Touched(), Touched()]
        for to, ask in zip(seen, (view.version, view.build), strict=True):
            v = view.of(ctx, d, _Ledger(st, to))
            v.__dict__["run"] = _run(ctx, d, to)
            with _watched(to, d):
                ask(v)
        versioned, built = seen
        reads = view.reads(view.of(ctx, d, st))
    held = reads.parts | reads.histories
    return ({p for p in built.parts if p not in held and not _by_kinds(p, held)}, built.others - versioned.others)

