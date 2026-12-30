"""The reference model of the ledger: how events are written, what a session reads and when a row starts. It is
written from the design and never from the code, so tests can hold the code to it. It keeps O1 (a hold refuses the
starts `REFUSES` lists) and I3 (a session is told only what is addressed to it, and an error leaves its stage in
course).

`Log` is one sequence of events. An event's position is its index plus one, and 0 names nothing. `Head` is the log
folded up to one position.

A record names things: a stage, a gate's opening, a session, a run. A thing comes back under the same name, so what a
record names is the incarnation that stood at a position. The record stands until an event ends that incarnation."""
from __future__ import annotations

import copy
from collections import defaultdict
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from typing import Any

Event = dict[str, Any]
Thing = tuple[Any, ...]
Address = tuple[str, str]
GATES = ("gate.open", "gate.decide", "gate.close")
LAPSING = ("planner", "harness")             # the authors whose steer lives for its row's stage in course
ENDS_STAGE = ("handback",)                   # the returns that end the stage in course: an error leaves it (I3)
HOLDS = ("stop", "finish", "goals", "window", "spend")
LIMIT = 2                                    # the stages a row begins before its brake asks
ASKERS = frozenset({"stage", "settling", "helper", "research", "review", "closeout", "turn", "message", "scout",
                    "rescout"})
REFUSES = {"stop": ASKERS, "finish": ASKERS - {"message", "closeout"},
           "goals": frozenset({"stage", "research", "scout", "rescout"}),
           "window": ASKERS - {"message"}, "spend": ASKERS - {"message", "closeout", "scout"}}
# who may record a kind; CONTROL is written by the pass alone, under its grant, and its actor is who asked for it
FACT = {"fact": {"worker", "planner", "operator"}, "gate.open": {"worker"}, "read": {"worker"},
        "steer": {"operator", "planner", "harness"}, "request": {"operator", "planner"},
        "spawn": {"coordinator"}, "return": {"coordinator"}, "run.begin": {"coordinator"}, "run.stop": {"coordinator"},
        "feedback": {"coordinator"}, "notice": {"coordinator"}, "intel": {"worker", "operator"},
        "directs": {"coordinator"},
        "hold": {"coordinator"}, "release": {"coordinator"}, "queue": {"planner"}}
CONTROL = {"gate.open": {"operator", "coordinator"}, "gate.decide": {"operator", "coordinator"},
           "gate.close": {"operator", "coordinator"},
           "coverage.set": {"operator", "planner", "coordinator"}, "receipt": {"coordinator"}, "track": {"planner"}}


class Refused(Exception):
    """The admission's sentence."""


@dataclass
class Rec:
    """A record of the stream: its position, kind, address, what it lives for, author, and whether it is urgent."""
    at: int
    kind: str
    to: Address
    of: tuple[Thing, ...]
    by: str | None
    urgent: bool = False


@dataclass
class Gate:
    status: str                  # pending, decided, lapsed (its decision told to nobody), ended
    opening: int
    to: Address                  # ("own", row): the row's own stage; ("session", worker): the asker's, run aside
    decided: int = 0             # its present decision's position
    stage: int = 0               # the stage it lapses with (0: none)
    holds: str = ""              # it holds its row: `operator`, `brake`


@dataclass
class Row:
    parent: str | None = None    # the row it was made from
    stage: int = 0               # the marker of the stage of its own last begun (0: none)
    course: bool = False         # whether that stage is in course
    floor: int = 0               # the row's mark when that stage began
    queued: bool = False         # a stage is queued
    unfinished: bool = False     # its last session of its own returned and left the stage unfinished
    worker: str | None = None    # its last session of its own
    aside: int = 0               # the marker of the stage its last session runs aside (0: its last session is its own)
    aside_worker: str | None = None   # the worker that began that stage aside
    shut: str = ""               # `aside` or `closed`: no stage of it starts
    tried: int = 0               # the stages begun since its brake last let it go on


@dataclass
class Head:
    at: int = 0
    rows: defaultdict[str, Row] = field(default_factory=lambda: defaultdict(Row))
    gates: dict[tuple[str, str], Gate] = field(default_factory=dict)
    live: dict[int, tuple[str, str, bool]] = field(default_factory=dict)   # a session in course: row, worker, aside
    workers: dict[str, str] = field(default_factory=dict)                  # a worker: the row its spawn named
    cursor: dict[tuple[str, str], int] = field(default_factory=dict)       # (row, worker): folded to its maximum
    stream: dict[int, Rec] = field(default_factory=dict)
    lives: dict[Thing, list[list[Any]]] = field(default_factory=dict)      # each incarnation: [began, ended or None]
    holds: dict[str, int] = field(default_factory=dict)                    # a hold in force: its record
    open: dict[int, Event] = field(default_factory=dict)                   # the requests recorded and not settled
    run: int | None = None                                                 # the run live: its `run.begin`

    def mark(self, row: str) -> int:
        return max((u for (r, _), u in self.cursor.items() if r == row), default=0)

    def _begin(self, t: Thing, at: int) -> None:
        self.lives.setdefault(t, []).append([at, None])

    def _end(self, t: Thing, at: int) -> None:
        if (lives := self.lives.get(t)) and lives[-1][1] is None:
            lives[-1][1] = at

    def _left(self, row: str, at: int) -> None:
        lives = self.lives.setdefault(("left", row), [[0, None]])
        lives[-1][1] = at
        lives.append([at, None])

    def _end_gate(self, key: tuple[str, str], at: int) -> None:
        g = self.gates[key]
        if g.status == "pending":
            self._end(("gate", *key), at)
        g.status = "ended"

    def _end_stage(self, row: str, at: int) -> None:
        r = self.rows[row]
        if r.course:
            self._end(("stage", row, r.stage), at)
            r.course = False
            self._lapse(row, r.stage, at)

    def _lapse(self, row: str, stage: int, at: int) -> None:
        """The gates of `row` that lapse with its stage `stage`, ended where it ends but for a decision told to nobody."""
        for key, g in self.gates.items():
            if key[0] == row and g.stage == stage:
                self._lapse_gate(key, at)

    def _lapse_gate(self, key: tuple[str, str], at: int) -> None:
        if self.gates[key].status == "decided":
            self.gates[key].status = "lapsed"
        elif self.gates[key].status == "pending":
            self._end_gate(key, at)

    def fold(self, e: Event) -> None:
        self.at += 1
        k, at, row = e["kind"], self.at, e.get("row", "")
        r, by = self.rows[row], e.get("by", e.get("actor"))
        if k in GATES:
            key = (row, e["step"])
            if k == "gate.open":
                if key in self.gates:
                    self._end_gate(key, at)
                aside = any(w == by and rw == row and a for rw, w, a in self.live.values())
                self.gates[key] = Gate("pending", at, ("session", str(by)) if aside else ("own", row),
                                       stage=(r.aside or (r.stage if r.course else 0)) if e.get("lapses") else 0,
                                       holds=e.get("holds", ""))
                self._begin(("gate", *key), at)
            elif key not in self.gates:
                return
            elif k == "gate.decide" and self.gates[key].holds:
                self._end_gate(key, at)
                if e.get("choice") == "aside":
                    r.shut = "aside"
                elif self.gates[key].holds == "brake":
                    r.tried = 0
            elif k == "gate.decide":
                self._end(("gate", *key), at)
                self.gates[key].status, self.gates[key].decided = "decided", at
            else:
                self._end_gate(key, at)
        elif k == "spawn":
            worker, aside = e.get("worker") or str(at), bool(e.get("aside"))
            self.live[at], self.workers[worker] = (row, worker, aside), row
            self._begin(("session", at), at)
            goes_on = aside and bool(r.aside) and worker == r.aside_worker
            if r.aside and not goes_on:
                self._lapse(row, r.aside, at)
            if aside and not goes_on:
                r.aside, r.aside_worker = at, worker
            if not aside:
                r.aside, r.aside_worker = 0, None
                if e.get("begins"):
                    self._end_stage(row, at)
                    r.stage, r.course, r.floor, r.queued = at, True, self.mark(row), False
                    r.tried += 1
                    self._begin(("stage", row, at), at)
                r.worker, r.unfinished = worker, False
        elif k == "return":
            ending = e.get("ending") or "handback"
            ends = [s for s, (rw, _, _) in self.live.items() if rw == row]
            aside = any(self.live[s][2] for s in ends)
            for s in ends:
                self._end(("session", s), at)
                del self.live[s]
            if aside and r.aside and ending in ENDS_STAGE:
                self._lapse(row, r.aside, at)
            if not aside:
                if ending in ENDS_STAGE:
                    self._end_stage(row, at)
                if ending != "parked":
                    self._left(row, at)
                r.unfinished = ending not in ("handback", "parked")
        elif k == "read":
            worker, key = e["worker"], (row, e["worker"])
            self.cursor[key] = max(self.cursor.get(key, 0), e["upto"])
            told = set(e.get("told") or ())
            for gkey, g in self.gates.items():
                if (gkey[0] == row and g.status in ("decided", "lapsed") and g.decided in told
                        and g.to in addressees(self, row, worker)):
                    self._end_gate(gkey, at)
        elif k == "steer" and e.get("spawn"):
            spawn = e["spawn"]
            worker = self.live[spawn][1] if spawn in self.live else str(spawn)
            self.stream[at] = Rec(at, k, ("session", worker), (("session", spawn), *_directed(by)), by, urgent=True)
        elif k == "steer":
            staged = by in LAPSING and row != "*" and r.course
            self.stream[at] = Rec(at, k, ("row", row) if staged else ("under", row),
                                  ((("stage", row, r.stage),) if staged else ()) + _directed(by), by)
        elif k == "feedback":
            self.stream[at] = Rec(at, k, ("session", e["worker"]) if e.get("worker") else ("row", row), (), by)
            if not e.get("worker"):
                self._left(row, at)
        elif k == "notice":
            self.stream[at] = Rec(at, k, ("under", "*"), (("hold", e["hold"]),), by)
            if e.get("own"):
                self.holds[e["hold"]] = at
        elif k == "intel":
            if e.get("on"):          # a change on a target, by the target's name
                self.stream[at] = Rec(at, k, ("target", e["on"]), (), by)
                return
            origin = e.get("stamp") or row
            to = row if e.get("lead") else self.rows[origin].parent
            if to:
                self.stream[at] = Rec(at, k, ("under", to), (), by)
        elif k == "hold":
            self.holds[e["name"]] = at
        elif k == "release":
            self.holds.pop(e["name"], None)
        elif k == "queue":
            r.queued = True
        elif k == "coverage.set" and e.get("state"):
            r.shut = "" if e["state"] == "open" else e["state"]
            for key, g in self.gates.items() if r.shut else ():
                if key[0] == row and (g.holds or r.shut == "closed"):
                    self._lapse_gate(key, at)
        elif k == "track":
            r.parent = e["parent"]
        elif k == "request":
            self.open[at] = {**e, "at": at}
        elif k == "directs":
            self.lives.setdefault(("directs",), [[0, None]])
            self._end(("directs",), at)
            if e["on"]:
                self._begin(("directs",), at)
        elif k == "receipt" and e["of"] in self.open:
            del self.open[e["of"]]
        elif k == "run.begin":
            self.run = at
            self._begin(("run", at), at)
        elif k == "run.stop" and self.run is not None:
            self._end(("run", self.run), at)
            self.run = None


def _directed(by: str | None) -> tuple[Thing, ...]:
    """What the word of `by` lives for as its author's: the planner's, while a planner directs."""
    return (("directs",),) if by == "planner" else ()


def ended(head: Head, thing: Thing, since: int) -> int | None:
    """The position of the record that ended the incarnation of `thing` standing at `since`; `since` when none stood
    there; None: it stands. A hold stands by its name alone."""
    if thing[0] == "hold":
        return None if thing[1] in held(head) else since
    for began, end in head.lives.get(thing) or ([[0, None]] if thing[0] in ("left", "directs") else ()):
        if began <= since and (end is None or since < end):
            return end
    return since


def names(r: Event) -> Iterator[Thing]:
    """What request `r` names. A gate that an earlier event of it opens is left out, since it begins in the same
    write: the operator's withdrawal of a standing approval opens, denies and closes a gate of its own."""
    opened: set[tuple[str, str]] = set()
    for e in r["events"]:
        if e["kind"] in ("gate.decide", "gate.close"):
            if (e["row"], e["step"]) not in opened:
                yield ("gate", e["row"], e["step"])
        elif r.get("on") is not None:
            yield ("left", e["row"])
        if e["kind"] == "gate.open":
            opened.add((e["row"], e["step"]))
    if r.get("spawn"):
        yield ("session", r["spawn"])
    if r.get("run"):
        yield ("run", r["run"])


def stands(head: Head, x: Event | Rec) -> bool:
    """Whether nothing `x` names has ended. A record's things are read as of its position, a request's as of its `on`,
    and that a planner directs as of the position of either."""
    if isinstance(x, Rec):
        return all(ended(head, t, x.at) is None for t in x.of)
    since = head.at if x.get("on") is None else x["on"]
    return (all(ended(head, t, since) is None for t in names(x))
            and all(ended(head, t, x["at"]) is None for t in _directed(x["actor"])))


def touched(e: Event) -> set[str]:
    """The rows `e` writes; a request's, the rows its events name."""
    return {x["row"] for x in e["events"]} if e["kind"] == "request" else {e["row"]} if "row" in e else set()


def admit(head: Head, e: Event, granted: bool = False) -> None:
    """The admission of `e` at `head`, by its `actor`; `granted`: the pass writes it."""
    kind, actor, row = e["kind"], e["actor"], e.get("row", "")
    if not (actor in FACT.get(kind, ()) or granted and actor in CONTROL.get(kind, ())):
        raise Refused(f"{actor} may not record {kind}")
    status = g.status if (g := head.gates.get((row, e.get("step", "")))) else ""
    sessions = {(rw, w) for rw, w, _ in head.live.values()}
    why = {"gate.open": status == "pending" and "the gate is pending already" or e.get("holds") and (
               holding(head, row) and "the row is held already" or head.rows[row].shut and "the row is shut"),
           "gate.decide": status != "pending" and "the gate is not pending",
           "gate.close": status in ("", "ended") and "the gate is not open",
           "spawn": any(rw == row for rw, _ in sessions) and "the row has a session in course"
           or holding(head, row) and "the row is held",
           "return": all(rw != row for rw, _ in sessions) and "the row has no session in course",
           "read": ((row, e.get("worker")) not in sessions or e.get("upto", 0) > head.at) and "no such session reads there",
           "request": (not e.get("events") or any(actor not in CONTROL.get(x["kind"], ()) for x in e["events"]))
           and f"{actor} may not ask that",
           "receipt": e.get("of") not in head.open and "no such request is open",
           "release": e.get("name") not in head.holds and "no such hold stands",
           "track": (t := head.rows.get(row)) is not None and t.parent is not None and "the track exists",
           "run.begin": head.run is not None and "a run is live", "run.stop": head.run is None and "no run is live"}
    if reason := why.get(kind):
        raise Refused(reason)


# ------------------------------------------------------------------------------------------------ what a session reads


def own(head: Head, row: str, worker: str | None) -> bool:
    """Whether session `worker` of `row` runs the row's own stage: every session but one in course aside."""
    return not any(rw == row and w == worker and aside for rw, w, aside in head.live.values())


def addressees(head: Head, row: str, worker: str | None) -> set[Address]:
    """The gates' addresses session `worker` of `row` reads: its own, and the row's own stage when it runs it."""
    return {("session", str(worker))} | ({("own", row)} if own(head, row, worker) else set())


def addressed(head: Head, m: Rec, row: str, worker: str | None) -> bool:
    kind, to = m.to
    if kind == "target":
        return to == (head.rows[row].parent or row)
    return to == worker if kind == "session" else to == row if kind == "row" else to in ("*", row, head.rows[row].parent)


def stream(head: Head, row: str, worker: str | None) -> list[Rec]:
    """The records session `worker` of `row` reads: addressed to it, past the higher of its cursor and its stage's
    floor, standing, and not its own."""
    after = max(head.cursor.get((row, str(worker)), 0), head.rows[row].floor)
    return [m for at, m in sorted(head.stream.items()) if at > after and addressed(head, m, row, worker)
            and stands(head, m) and m.by != worker]


def held(head: Head) -> frozenset[str]:
    """The holds in force. The goals met is no hold of its own once the finish stands."""
    return frozenset(head.holds) - ({"goals"} if "finish" in head.holds else set())


def gates(head: Head, row: str, worker: str | None) -> list[tuple[str, str]]:
    """The `decisions` whose gate is still decided."""
    return [k for k in decisions(head, row, worker) if head.gates[k].status == "decided"]


def decisions(head: Head, row: str, worker: str | None) -> list[tuple[str, str]]:
    """The gates of `row` whose decision session `worker` has still to be told. None is told while a hold in force
    refuses a settling stage, as all but the goals met do."""
    if refuses(held(head), "settling"):
        return []
    to = addressees(head, row, worker)
    return [k for k, g in sorted(head.gates.items()) if k[0] == row and g.status in ("decided", "lapsed") and g.to in to]


def read(head: Head, row: str, worker: str | None, begins: bool | None = None) -> tuple[list[Rec], list[tuple]]:
    """What session `worker` of `row` reads. With `begins` set it is the first prompt of the session a start would
    run, read on the head with that start folded in."""
    if begins is not None:
        head = copy.deepcopy(head)
        head.fold({"kind": "spawn", "row": row, "worker": worker, "begins": begins})
    return stream(head, row, worker), decisions(head, row, worker)


def sent(head: Head, row: str, worker: str, r: tuple[list[Rec], list[tuple]]) -> Event:
    """The cursor write of read `r` once its text reached the session: the newest record it carried, and the
    decisions it told."""
    return {"kind": "read", "row": row, "worker": worker, "upto": max((m.at for m in r[0]), default=0),
            "told": [head.gates[k].decided for k in r[1]]}


def told(head: Head, m: Rec, row: str) -> bool:
    """Whether `m` reached `row`'s sessions. A record addressed to no one session did once any session's cursor passed
    it."""
    return (head.cursor.get((row, m.to[1]), 0) if m.to[0] == "session" else head.mark(row)) >= m.at


# ------------------------------------------------------------------------------------------------ the start


def refuses(holds: frozenset[str], asker: str) -> bool:
    """Whether a hold in force refuses a start `asker` asks for (O1)."""
    return any(asker in REFUSES[h] for h in holds)


def due(head: Head, row: str) -> bool:
    """A stage of `row` is queued, or its stage in course has no session and was left unfinished or has something new
    to read. A lapsed gate's decision and a change on its target are read but wake nobody."""
    r = head.rows[row]
    if any(rw == row for rw, _, _ in head.live.values()):
        return False
    if r.queued or not r.course or r.unfinished:
        return r.queued or r.course
    head = copy.deepcopy(head)
    head.fold({"kind": "spawn", "row": row, "worker": r.worker, "begins": False})
    return bool([m for m in stream(head, row, r.worker) if m.to[0] != "target"] or gates(head, row, r.worker))


def holding(head: Head, row: str) -> tuple[str, str] | None:
    """The pending gate of `row` that holds it."""
    return next((k for k, g in head.gates.items() if k[0] == row and g.holds and g.status == "pending"), None)


def start(head: Head, row: str, worker: str, asker: str = "stage") -> Event | None:
    """What the pass records for `row`: the spawn, or the brake's ask in its place once the row is at its limit. None
    while the row is not due, is shut or held, or a hold of the run refuses the start."""
    r = head.rows[row]
    if not due(head, row) or r.shut or holding(head, row) or refuses(held(head), asker):
        return None
    if r.queued and r.tried >= LIMIT:
        return {"kind": "gate.open", "row": row, "step": "brake", "holds": "brake"}
    return {"kind": "spawn", "row": row, "worker": worker, "begins": r.queued}


# ------------------------------------------------------------------------------------------------ the write


@dataclass
class Log:
    events: list[Event] = field(default_factory=list)
    head: Head = field(default_factory=Head)

    def _write(self, events: list[Event], granted: bool = False) -> list[int]:
        """One transaction: each event admitted at the head the ones before it left, then folded; all or none."""
        head = copy.deepcopy(self.head)
        for e in events:
            admit(head, e, granted)
            head.fold(e)
        self.events += events
        self.head = head
        return list(range(head.at - len(events) + 1, head.at + 1))

    def record(self, actor: str, events: list[Event]) -> list[int]:
        return self._write([{**e, "actor": actor} for e in events])

    def settle(self) -> str | None:
        """One step of the pass: the oldest open request judged and settled in one write; its state, None: none."""
        if not self.head.open:
            return None
        at = min(self.head.open)
        r = self.head.open[at]
        events = [{**e, "actor": r["actor"]} for e in r["events"]] if stands(self.head, r) else []
        state, why = ("applied", None) if events else ("lapsed", "superseded")
        try:
            self._write([*events, receipt(at, state, why)], granted=True)
        except Refused as no:
            state, why = "refused", str(no)
            self._write([receipt(at, state, why)], granted=True)
        return state

    def decide(self, events: list[Event], at: int) -> list[Event]:
        """The pass's decisions on the head at `at`. Those whose rows a record touched since are returned and the
        others written, in one transaction."""
        moved = set().union(*(touched(e) for e in self.events[at:]))
        stale = [e for e in events if touched(e) & moved]
        self._write([{**e, "actor": "coordinator"} for e in events if e not in stale], granted=True)
        return stale

    def pass_(self, decides: Callable[[Head], list[Event]]) -> list[Event]:
        """Every open request settled, oldest first; then `decides` on one pin, written by `decide`."""
        while self.settle():
            pass
        at = self.head.at
        return self.decide(decides(self.head), at)


def receipt(of: int, state: str, why: str | None = None) -> Event:
    return {"kind": "receipt", "of": of, "state": state, "why": why, "actor": "coordinator"}
