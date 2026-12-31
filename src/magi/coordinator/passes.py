"""The read a pass of the coordinator decides from, and the rule of which of its steps run (ADR-0034).

A pass takes a read of the ledger at its top, and a step that asks once the ledger moved gets a new one at that head.
What moved in between is owed to every declared step (`Declared`) until the step acted on it, so a pass that ended early
or a step whose write was refused loses none of it.

A declared step runs when a part it reads or one of its inputs moved, or its due time came. A step with no declaration
is a plain call, made at every pass that reaches it. One is declared only when all it reads is known and it costs enough
for a quiet pass to be spared it. `tests/test_declared_steps.py` holds each declaration to what its step reads."""
from __future__ import annotations

from collections.abc import Callable, Collection, Hashable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, field, replace
from datetime import datetime
from typing import TYPE_CHECKING

from magi.state import EventStore
from magi.state import changes as CH
from magi.state import leases as LS
from magi.state import rows as RW

if TYPE_CHECKING:
    from .loop import Coordinator


@dataclass(frozen=True)
class Read:
    """The ledger at head `at`: its snapshot, map and lease index, with the pass's clock (`now`). The map and the log
    answer only inside the pin that lends the read."""
    store: EventStore
    at: CH.Cursor
    st: dict
    mp: RW.MapView
    ix: LS.Index
    now: datetime

    def log(self, after: int, kinds: Collection[str]) -> list[dict]:
        """The events of `kinds` recorded after position `after`, oldest first."""
        log = self.store.log
        return list(log.tail(after, kinds)) if log.last_position(kinds) > after else []


@dataclass(frozen=True, eq=False)
class Declared:
    """What a step of the pass reads, which decides when it runs."""
    reads: frozenset[str]                       # parts of the change feed: snapshot sections, projections, event kinds
    # the stamp of what it reads outside the ledger: once it moved the step reads the ledger whole
    inputs: Callable[[Coordinator], Hashable] = lambda _c: None
    due: Callable[[Read], datetime | None] = lambda _read: None     # when it must run again though nothing moved
    aside: Mapping[str, str] = field(default_factory=dict)          # parts whose move alone does not run it, with why


class Steps:
    """The read lent last and, by declared step, what is owed to it."""

    def __init__(self, c: Coordinator) -> None:
        self._c = c
        self._lent: Read | None = None
        self._owed: dict[Declared, CH.Changes] = {}         # a step it does not hold reads the whole ledger
        self._ran: dict[Declared, tuple[Hashable, datetime | None]] = {}     # the inputs it last ran on, its due time

    def begin(self) -> None:
        """The top of a pass: its clock and its first read."""
        with self.reading() as read:
            self._lent = replace(read, now=self._c.now())

    @contextmanager
    def reading(self) -> Iterator[Read]:
        """The read at the ledger's head, for a block that reads in one pin and writes nothing."""
        store, held = self._c.store, self._lent
        with store.pinned() as at:
            if held is None or not self._stands(at):
                span, (st, mp) = store.changes(None if held is None else held.at), store.snapshot()
                self._owed = {step: owed.then(span) for step, owed in self._owed.items()}
                held = self._lent = Read(store, at, st, mp, store.leased().ix,
                                         self._c.now() if held is None else held.now)
            yield held

    def still(self, *steps: Declared) -> bool:
        """Whether none of `steps` has to run. It asks for the ledger's head alone, and opens no pin."""
        lent = self._lent
        return lent is not None and self._stands(self._c.store.head()) and not [step for step in steps if self._to_run(step, lent)]

    def run[T](self, step: Declared, read: Callable[[Read, CH.Changes], T],
               act: Callable[[T], bool] = lambda _value: True) -> T | None:
        """Run `step` if it has to: `read` decides in one pin, given what moved, then `act` writes outside it. Unless
        `act` returns True the step is owed the same again. Returns what `read` gave, None when the step did not run."""
        if self.still(step):
            return None
        with self.reading() as lent:
            if not self._to_run(step, lent):
                return None
            inputs, moved = self._moved(step, lent)
            value, due = read(lent, moved), step.due(lent)
        self._owed[step] = CH.Changes(lent.at)              # what the action records is owed to it anew
        done = False
        try:
            done = act(value)
        finally:
            if done:
                self._ran[step] = inputs, due
            else:
                self._owed[step] = moved.then(self._owed[step])
        return value

    def _stands(self, at: CH.Cursor) -> bool:
        """Whether the read lent last is of head `at`, in the same file."""
        return self._lent is not None and at == self._lent.at and at.file == self._lent.at.file

    def _to_run(self, step: Declared, lent: Read) -> bool:
        """Whether `step` runs on `lent`. When it does not, what it was owed is dropped."""
        due = self._ran[step][1] if step in self._ran else None
        if self._moved(step, lent)[1].touches(step.reads) or (due is not None and lent.now >= due):
            return True
        self._owed[step] = CH.Changes(lent.at)
        return False

    def _moved(self, step: Declared, lent: Read) -> tuple[Hashable, CH.Changes]:
        """`step`'s inputs as they stand and what moved for it since it last ran."""
        inputs, owed = step.inputs(self._c), self._owed.get(step)
        if owed is None or (step in self._ran and self._ran[step][0] != inputs):
            return inputs, CH.Changes(lent.at, whole=True)
        return inputs, owed

    def quiet(self, step: Declared) -> bool:
        """Whether nothing in the snapshot, nothing `step` reads and none of its inputs moved since it last ran."""
        with self.reading() as lent:
            moved = self._moved(step, lent)[1]
        return not moved.whole and not moved.parts and not moved.touches(step.reads)

    def whole(self, *steps: Declared, but: Collection[Declared] = ()) -> None:
        """Each of `steps`, every one when none is named, reads the whole ledger the next time it is asked, those of `but`
        left out."""
        self._owed = {step: owed for step, owed in self._owed.items() if step in but or steps and step not in steps}

    def again(self, step: Declared, rows: Collection[str]) -> None:
        """`step` is owed the coverage rows `rows` as if each had moved, beside what it is owed."""
        with self.reading() as lent:
            if (owed := self._owed.get(step)) is not None:
                seq = int(lent.at[1])
                self._owed[step] = owed.then(CH.Changes(lent.at, parts={"coverage": dict.fromkeys(rows, seq)}, after=seq))
