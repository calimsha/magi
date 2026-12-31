"""What a declared step of the coordinator's pass reads, recorded as it reads it, so that a test can hold the step's
declaration (`coordinator/passes.py`) to it: parts of the ledger, the clock, files, and attributes of the coordinator.

The recording wraps the store a step is lent and sets a profiler for calls of the clock and of the file system. A read
of the store that no part of the change feed names raises."""
import asyncio
import sys
from collections.abc import Callable, Collection, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any, cast

from magi.coordinator import accounts as AC
from magi.coordinator import checklists as CHK
from magi.coordinator import driver as DV
from magi.coordinator import endpoints as EP
from magi.coordinator import helpers as H
from magi.coordinator import loop as LP
from magi.coordinator import passes as PS
from magi.coordinator import seeding as SD
from magi.coordinator import skill_triggers as SKT
from magi.coordinator import stages as ST
from magi.coordinator import targets as T
from magi.state import db
from magi.state import kinds as K
from magi.state import rows as RW
from magi.state import wakes as W
from magi.state.fold import projection as PR


def _ranked(c: Any) -> None:
    """Both rankings of the state read last, made as allocation asks for them."""
    with c.steps.reading() as read:
        ST.leased_state(c)
        seen = c.seen.of(ST.RANKING, read)
        c.ranking.kept.clear()
        c.ranking.read = seen
        for queue in (True, False):
            c.ranking.of(seen.st, queue=queue)


# each declared step by its name, with how the pass asks it
STEPS: dict[str, tuple[PS.Declared, Callable[[Any], object]]] = {
    "placement": (T.PLACEMENT, T.place_mapped),
    "ranking": (ST.RANKING, _ranked),
    "skill scan": (SKT.SCAN, SKT.scan),
    "checklist scan": (CHK.SCAN, CHK.scan),
    "stalls": (LP.STALLS, LP.Coordinator.stalls),
    "quiet wake": (LP.QUIET, lambda c: LP.Coordinator._quiet(c, c.store, c.store.log.last(W.TURN))),
    "research": (H.RESEARCH, H.book_research),
    "row pipelines": (DV.RUNS, DV.step),
    "known endpoints": (EP.ROUTES, EP.step),
    "meetings": (LP.MEETINGS, LP.Coordinator.react),
    "reactions": (LP.REACTIONS, LP.Coordinator.react),
    "lead rows": (SD.LEAD_ROWS, SD.lead_rows),
    "closed aside": (SD.CLOSED_ASIDE, SD._close_aside),
    "accounts given": (AC.GIVEN, lambda c: asyncio.run(AC.given(c))),
    "accounts asked": (AC.ASKED, AC.ask),
}
CLOCK, FILES = "the clock", "files"
KEPT = frozenset({"ranking", "checklist_scan", "target_state"})     # what a step keeps between its own runs
_CLOCKS = {("time", "time"), ("time", "time_ns"), ("time", "monotonic"), ("datetime", "now"), ("datetime", "utcnow")}
_FILES = {("posix", "stat"), ("posix", "lstat"), ("posix", "scandir"), ("posix", "listdir"), ("_io", "open")}


@dataclass
class Touched:
    """What was read: `parts` of the ledger by name, the event kinds the log was asked for among them, and in `others`
    the clock, files and attributes of the coordinator."""
    parts: set[str] = field(default_factory=set)
    others: set[str] = field(default_factory=set)


class _St(dict):
    def __init__(self, st: Mapping[str, Any], note: Callable[[str], None]) -> None:
        super().__init__(st)
        self.note = note

    def __getitem__(self, name: str) -> Any:
        self.note(name)
        return super().__getitem__(name)

    def get(self, name: str, default: Any = None) -> Any:
        self.note(name)
        return super().get(name, default)

    def __contains__(self, name: object) -> bool:
        self.note(str(name))
        return super().__contains__(name)

    def __iter__(self) -> Iterator[str]:
        for name in super().__iter__():
            self.note(name)
            yield name

    def keys(self) -> Any:
        return {**self}.keys()

    def items(self) -> Any:
        return {name: self[name] for name in self}.items()

    def values(self) -> Any:
        return dict(self.items()).values()


_PARTS = {"access": ("access",), "derived": ("cred_derived",), "counts": ("hosts", "components")}       # else by the name


class _Tables:
    def __init__(self, tables: Any, note: Callable[[str], None]) -> None:
        self._tables, self._note = tables, note

    def __getattr__(self, name: str) -> Any:
        for part in _PARTS.get(name) or (("components",) if "component" in name else ("hosts",)):
            self._note(part)
        return getattr(self._tables, name)


class _Log:
    def __init__(self, log: Any, note: Callable[[str], None]) -> None:
        self._log, self._note = log, note

    def __getattr__(self, name: str) -> Any:
        def ask(*a: Any, **kw: Any) -> Any:
            asked = next((x for x in (*a, *kw.values()) if isinstance(x, str) and x in K.KINDS
                          or isinstance(x, Collection) and not isinstance(x, str) and {*x} <= {*K.KINDS}), None)
            for kind in K.KINDS if asked is None else (asked,) if isinstance(asked, str) else asked:
                self._note(kind)
            return getattr(self._log, name)(*a, **kw)
        return ask


class _Store:
    def __init__(self, store: Any, note: Callable[[str], None]) -> None:
        self._store, self._note = store, note
        self.log = _Log(store.log, note)

    @property
    def state(self) -> _St:
        return _St(self._store.state, self._note)

    @property
    def map(self) -> RW.MapView:
        return self.snapshot()[1]

    def snapshot(self) -> tuple[_St, RW.MapView]:
        st, mp = self._store.snapshot()
        return _St(st, self._note), RW.MapView(cast(Any, _St(mp._sections, self._note)), cast(Any, _Tables(mp.tables, self._note)))

    @contextmanager
    def borrowed(self) -> Iterator[tuple[_St, RW.MapView]]:
        with self._store.pinned():
            yield self.snapshot()

    def read(self, fn: Callable[[Any, Any], Any]) -> Any:
        with self.borrowed() as (st, mp):
            return fn(st, mp)

    def projected(self, name: str) -> Any:
        self._note(name)
        return self._store.projected(name)

    def __getattr__(self, name: str) -> Any:
        if name in ("pinned", "head", "dir", "changes"):        # the feed names parts and tells none of what they hold
            return getattr(self._store, name)
        raise AssertionError(f"a declared step reads store.{name}, which no part of the change feed names")


class _Seen(PS.Steps):
    """The pass's steps with what each read (`touched`) kept apart from what its `inputs` read, which the step
    declares."""

    def __init__(self, c: "_Coord") -> None:
        super().__init__(cast(Any, c))
        self._coord = c
        self.touched: dict[PS.Declared, Touched] = {}
        self.inputs: dict[PS.Declared, Touched] = {}

    def of(self, step: PS.Declared, read: PS.Read) -> PS.Read:
        t = self.touched.setdefault(step, Touched())
        store = _Store(read.store, t.parts.add)
        st, mp = store.snapshot()
        return _Clocked(cast(Any, store), read.at, st, mp, read.ix, read.now, t.others.add)

    def run(self, step: PS.Declared, read: Any, act: Any = lambda _value: True) -> Any:
        inputs = self.inputs.setdefault(step, Touched())
        with self._coord.recording(inputs):
            step.inputs(self._c)
        self.whole(step)

        def seen(lent: PS.Read, moved: Any) -> Any:
            lent = self.of(step, lent)
            with self._coord.recording(self.touched[step]):
                return read(lent, moved)
        return super().run(step, seen, act)


class _Clocked(PS.Read):
    def __init__(self, store: Any, at: Any, st: Any, mp: Any, ix: Any, now: Any, note: Callable[[str], None]) -> None:
        for name, value in (("store", store), ("at", at), ("st", st), ("mp", mp), ("ix", ix), ("now", now), ("_note", note)):
            object.__setattr__(self, name, value)

    def __getattribute__(self, name: str) -> Any:
        if name == "now":
            object.__getattribute__(self, "_note")(CLOCK)
        return object.__getattribute__(self, name)


class _Coord:
    """A coordinator whose steps are recorded. While one reads, what it asks of the coordinator is noted, and the
    store it reaches that way notes its parts."""

    def __init__(self, c: Any) -> None:
        self._c, self._to = c, cast("Touched | None", None)
        self.steps = self.seen = _Seen(self)

    @contextmanager
    def recording(self, to: Touched) -> Iterator[None]:
        def called(_frame: Any, event: str, fn: Any) -> None:
            if event == "c_call":
                owner = getattr(fn, "__module__", None) or getattr(getattr(fn, "__self__", None), "__name__", "")
                if (owner, fn.__name__) in _CLOCKS:
                    to.others.add(CLOCK)
                elif (owner, fn.__name__) in _FILES:
                    to.others.add(FILES)
        was, self._to = self._to, to
        before = sys.getprofile()
        sys.setprofile(called)
        try:
            yield
        finally:
            sys.setprofile(before)
            self._to = was

    @property
    def store(self) -> Any:
        return self._c.store if self._to is None else _Store(self._c.store, self._to.parts.add)

    def __getattr__(self, name: str) -> Any:
        if self._to is not None:
            self._to.others.add(name)
        return getattr(self._c, name)


def recorded(c: LP.Coordinator, name: str) -> tuple[set[str], set[str], set[str]]:
    """What step `name` read on `c`'s ledger, its action taken as the pass takes it: the parts of the ledger, those of
    them it does not declare, and the other things it read that its `inputs` does not."""
    step, ask = STEPS[name]
    seen = _Coord(c)
    ask(seen)
    touched, inputs = seen.steps.touched[step], seen.steps.inputs[step]
    held = step.reads | step.aside.keys()
    left = {part for part in touched.parts if part not in held and not _by_kinds(part, held)}
    timed = {CLOCK} if step.due is not PS.Declared.__dataclass_fields__["due"].default else set[str]()
    return touched.parts, left, touched.others - inputs.others - KEPT - timed


def _by_kinds(part: str, held: Collection[str]) -> bool:
    """Whether `held` names every event kind that moves `part`, or every kind there is when `part` is a section."""
    kinds = {k for k in K.KINDS if any(p.name == part for p in PR.moving(k))} if part in PR.PROJECTIONS else set()
    return bool(kinds) and kinds <= {*held} or K.KINDS.keys() <= {*held} and part in {*db.SECTIONS, *db.SCALARS, db.GATES}
