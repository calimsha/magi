"""The ledger's reference model (`fixtures.ledger_model`) keeps its own properties over seeded random runs of
every actor (`Run`): on the write (basis, order, one admission) and on the flow (what a session is read, and
when a row starts). Each property is a function read off the log, never off the model's state, and each
mutant of the model (`MUTANTS`) breaks at least one. The model is not compared with the code here;
`test_requests.py` and `test_inbox_model.py` drive the code beside it."""
from __future__ import annotations

import copy
import random
from collections.abc import Callable
from itertools import count
from typing import Any, ClassVar

import pytest
from fixtures import ledger_model as LM
from fixtures.ledger_model import Event

ROWS, STEPS, SEEDS = ("a", "b", "a#t"), 150, range(1, 61)
HELD_BY = ("hold", "brake")                   # the steps of the gates that hold a row: the operator's word, the pass's ask
ADMITS: list[tuple[int, Event]] = []          # every admission of the run in course: the head it ran at, the event


@pytest.fixture(autouse=True)
def _admissions(monkeypatch: pytest.MonkeyPatch) -> None:
    real = LM.admit

    def spy(head: LM.Head, e: Event, granted: bool = False) -> None:
        ADMITS.append((head.at, e))
        real(head, e, granted)
    monkeypatch.setattr(LM, "admit", spy)


class Run:
    """The model over a host `a`, its track `a#t` and a host `b`, driven at random by the acts of `ACTS`. Every
    session is fresh, so no resumed session's urgent standing is read."""
    ACTS: ClassVar[dict[str, int]] = {"open": 4, "start": 8, "queue": 4, "aside": 1, "return": 3, "fact": 2,
                                      "steer": 3, "urgent": 2, "read": 5, "feedback": 2, "notice": 1, "directs": 1,
                                      "intel": 2, "hold": 2, "ask": 6, "settle": 5, "pin": 2, "decide": 2, "run": 1,
                                      "pass": 1, "word": 1}

    def __init__(self, seed: int) -> None:
        ADMITS.clear()
        self.rng, self.log, self.n, self.w = random.Random(seed), LM.Log(), count(1), count(1)
        self.spawns: dict[str, list[int]] = {row: [] for row in ROWS}
        self.runs: list[int] = []
        self.pinned: tuple[int, list[Event]] | None = None
        self.decided: list[tuple[int, int, list[Event], list[Event]]] = []      # pin, head, decisions, returned
        self.reads: list[tuple[int, str, str, bool, list[int], list[tuple[tuple[str, str], int]]]] = []
        self.starts: list[tuple[int, str, str]] = []
        self.runs += self.record("coordinator", [self.ev("run.begin")])
        self.record("planner", [self.ev("request", events=[self.track()], on=None, run=self.runs[-1])])
        self.log.settle()
        for _ in range(STEPS):
            self.step()
        self.admits = list(ADMITS)

    def ev(self, kind: str, **kw: Any) -> Event:
        return {"kind": kind, "n": next(self.n), **kw}

    def track(self) -> Event:
        return self.ev("track", row="a#t", parent="a")

    def record(self, actor: str, events: list[Event], granted: bool = False) -> list[int]:
        n = len(self.log.events)
        try:
            return self.log._write([{**e, "actor": actor} for e in events], granted)
        except LM.Refused:
            assert len(self.log.events) == self.log.head.at == n, "a refused record wrote"
            return []

    def live(self, row: str) -> tuple[int, str, bool] | None:
        return next(((s, w, a) for s, (r, w, a) in self.log.head.live.items() if r == row), None)

    def read(self, row: str) -> None:
        """Session in course on `row` reads; its text reaches it, and its cursor write names what it told."""
        if (session := self.live(row)) is None:
            return
        head, worker = self.log.head, session[1]
        r = LM.read(head, row, worker)
        self.reads.append((head.at, row, worker, session[2], [m.at for m in r[0]],
                           [(k, head.gates[k].decided) for k in r[1]]))
        if any(r):
            self.record("worker", [{**LM.sent(head, row, worker, r), "n": next(self.n)}])

    def step(self) -> None:
        rng, head, ev = self.rng, self.log.head, self.ev
        row, step = rng.choice(ROWS), rng.choice(("s1", "s2"))
        act = rng.choices(list(self.ACTS), list(self.ACTS.values()))[0]
        spawns, live = self.spawns[row], self.live(row)
        session = (spawns[-1] if rng.random() < 0.7 else rng.choice(spawns)) if spawns else None
        worker = live[1] if live else None
        if act == "open":
            ask = ev("gate.open", row=row, step=step, by=worker, lapses=rng.random() < 0.8)
            self.record("worker", [ev("fact", row=row)] * (rng.random() < 0.4) + [ask])
        elif act == "start":
            new = LM.start(head, row, f"w{next(self.w)}")
            self.starts.append((head.at, row, new["kind"] if new else ""))
            if new is not None:
                made = self.record("coordinator", [{**new, "n": next(self.n)}], granted=True)
                assert made, "a start the pass decided is refused at the head it was decided on"
                if new["kind"] == "spawn":
                    spawns += made
                    self.read(row)
        elif act == "queue":
            self.record("planner", [ev("queue", row=row)])
        elif act == "aside":
            spawns += self.record("coordinator", [ev("spawn", row=row, worker=f"w{next(self.w)}", aside=True)])
        elif act == "return":
            self.record("coordinator", [ev("return", row=row, ending=rng.choice(("handback", "parked", "error")))])
        elif act == "fact":
            self.record(rng.choice(("worker", "planner", "operator")), [ev("fact", row=row)])
        elif act == "steer":
            actor = rng.choice(("operator", "planner", "harness"))
            self.record(actor, [ev("steer", row="*" if actor == "operator" and rng.random() < 0.2 else row)])
        elif act == "urgent" and session:
            self.record(rng.choice(("operator", "planner")), [ev("steer", row=row, spawn=session)])
        elif act == "read":
            self.read(row)
        elif act == "feedback":
            told = {"worker": self.log.events[rng.choice(spawns) - 1]["worker"]} if spawns and rng.random() < 0.7 \
                else {}
            self.record("coordinator", [ev("feedback", row=row, **told)])
        elif act == "notice":
            self.record("coordinator", [ev("notice", hold=rng.choice(LM.HOLDS))])
        elif act == "directs" and rng.random() < 0.4:
            self.record("coordinator", [ev("directs", on=not _directs(self.log.events, head.at))])
        elif act == "intel" and worker:
            self.record("worker", [ev("intel", row=row, by=worker, stamp=row, lead=rng.random() < 0.3)])
        elif act == "intel":
            self.record("operator", [ev("intel", row=row, lead=True)])
        elif act == "hold" and head.holds:
            self.record("coordinator", [ev("release", name=rng.choice(sorted(head.holds)))])
        elif act == "hold" and rng.random() < 0.4:
            self.record("coordinator", [ev("hold", name=rng.choice((*LM.HOLDS, "goals", "goals")))])
        elif act == "word":
            self.word(row)
        elif act == "ask":
            self.ask(row, session)
        elif act == "settle":
            self.log.settle()
        elif act == "pin" and self.pinned is None:
            self.pin(head)
        elif act == "decide" and self.pinned:
            at, decisions = self.pinned
            self.decided.append((at, head.at, decisions, self.written(lambda: self.log.decide(decisions, at))))
            self.pinned = None
        elif act == "pass" and self.pinned is None:
            stale = self.written(lambda: self.log.pass_(self.pin))
            at, decisions = self.pinned or (0, [])
            self.decided.append((at, at, decisions, stale))
            self.pinned = None
        elif act == "run" and head.run:
            self.record("coordinator", [ev("run.stop")])
        elif act == "run":
            self.runs += self.record("coordinator", [ev("run.begin")])

    def word(self, row: str) -> None:
        rng, head = self.rng, self.log.head
        states = ["open", "open", "aside", "closed"] if head.rows[row].shut else ["aside", "closed"]
        said = self.ev("gate.open", row=row, step="hold", holds="operator")
        if (key := LM.holding(head, row)) and rng.random() < 0.8:
            said = self.ev("gate.decide", row=row, step=key[1], choice=rng.choice(("on", "on", "aside")))
        elif rng.random() < (0.9 if head.rows[row].shut else 0.3):
            said = self.ev("coverage.set", row=row, state=rng.choice(states))
        self.record("operator", [self.ev("request", events=[said], on=None)])

    def ask(self, row: str, session: int | None) -> None:
        rng, head = self.rng, self.log.head
        if rng.random() < 0.15:          # the planner's track, asked at no position and bound to its turn's run
            if head.run is not None:
                self.record("planner", [self.ev("request", events=[self.track()], on=None, run=head.run)])
            return
        if rng.random() < 0.1:           # the operator's withdrawal: a gate of the request's own
            step = rng.choice(("s1", "s2"))
            events, asker = [self.ev(k, row=row, step=step) for k in LM.GATES], "operator"
        else:
            kinds = rng.choices(("gate.decide", "gate.close", "coverage.set"), (3, 1, 2), k=rng.choice((1, 2)))
            events = [self.ev(k, row=rng.choice(ROWS) if i else row, step=rng.choice(("s1", "s2")))
                      for i, k in enumerate(kinds)]
            asker = "operator" if rng.random() < 0.75 else "planner"
        on = None if rng.random() < 0.2 else max(0, head.at - rng.choice((0, 0, 1, 2, 4)))
        b = rng.random()
        binding = {"spawn": session} if b < 0.3 and session else \
            {"run": self.runs[-1] if rng.random() < 0.7 else rng.choice(self.runs)} if b < 0.6 and self.runs else {}
        self.record(asker, [self.ev("request", events=events, on=on, **binding)])

    def decisions(self, head: LM.Head) -> list[Event]:
        out: list[Event] = []
        for row in ROWS:
            pending = [s for (r, s), g in head.gates.items() if r == row and g.status == "pending"]
            if pending and self.rng.random() < 0.7:
                out.append(self.ev("gate.decide", row=row, step=self.rng.choice(pending)))
            elif self.rng.random() < 0.5:
                out.append(self.ev("coverage.set", row=row))
        return out

    def pin(self, head: LM.Head) -> list[Event]:
        self.pinned = (head.at, self.decisions(head))
        return self.pinned[1]

    @staticmethod
    def written(write: Callable[[], list[Event]]) -> list[Event]:
        """`write`'s decisions returned; a refusal of one is the model's fault: each was admissible at its pin."""
        try:
            return write()
        except LM.Refused as no:
            raise AssertionError(f"the pass's decision was refused: {no}") from no


# ---------------------------------------------------------------- the log read directly: the properties' oracles


def _on(ev: list[Event], h: int) -> list[tuple[int, Event]]:
    return list(enumerate(ev[:h], 1))


def _live(ev: list[Event], h: int, row: str) -> int | None:
    """The spawn of `row`'s session in course after the first `h` events."""
    s = max((q for q, e in _on(ev, h) if e["kind"] == "spawn" and e["row"] == row), default=0)
    return s if s and not any(e["kind"] == "return" and e["row"] == row for e in ev[s:h]) else None


def _aside(ev: list[Event], h: int, row: str, worker: str | None) -> bool:
    s = _live(ev, h, row)
    return bool(s and ev[s - 1]["worker"] == worker and ev[s - 1].get("aside"))


def _stage_ends(ev: list[Event], h: int, row: str) -> list[int]:
    """The records that ended a stage of `row` among the first `h`: a start that begins one, its own hand-back."""
    out, last = [], 0
    for q, e in _on(ev, h):
        if e.get("row") != row:
            continue
        if e["kind"] == "spawn":
            last = q
            if e.get("begins") and not e.get("aside"):
                out.append(q)
        elif e["kind"] == "return" and e["ending"] == "handback" and last and not ev[last - 1].get("aside"):
            out.append(q)
    return out


def _set_aside(ev: list[Event], h: int, row: str) -> int:
    """The start that began the stage `row` runs aside after the first `h` events (a later session of the same
    worker aside goes on with it); 0 when its last session is its own."""
    begun, worker = 0, None
    for q, e in _on(ev, h):
        if e["kind"] != "spawn" or e["row"] != row:
            continue
        if not e.get("aside"):
            begun, worker = 0, None
        elif not (begun and e["worker"] == worker):
            begun, worker = q, e["worker"]
    return begun


def _aside_ends(ev: list[Event], h: int, row: str) -> list[int]:
    """The records that ended an aside stage of `row` among the first `h`: any start but a later session of its
    worker aside, or its aside session's hand-back."""
    out = []
    for q, e in _on(ev, h):
        if e.get("row") != row or not (begun := _set_aside(ev, q - 1, row)):
            continue
        live = _live(ev, q - 1, row)
        if (e["kind"] == "spawn" and _set_aside(ev, q, row) != begun) or (
                e["kind"] == "return" and e["ending"] == "handback" and live and ev[live - 1].get("aside")):
            out.append(q)
    return out


def _course(ev: list[Event], h: int, row: str) -> int:
    """The start that began the stage of `row` in course after the first `h` events; 0: none."""
    begins = [q for q, e in _on(ev, h) if e["kind"] == "spawn" and e["row"] == row and e.get("begins")
              and not e.get("aside")]
    return begins[-1] if begins and not any(x > begins[-1] for x in _stage_ends(ev, h, row)) else 0


def _parent(ev: list[Event], row: str) -> str | None:
    return next((e["parent"] for e in ev if e["kind"] == "track" and e["row"] == row), None)


def _directs(ev: list[Event], h: int) -> bool:
    """Whether a planner directs after the first `h` events."""
    return next((e["on"] for e in reversed(ev[:h]) if e["kind"] == "directs"), True)


def _undirected(ev: list[Event], h: int, q: int) -> bool:
    """Whether the record at `q` is the planner's word and no planner directs since before it, by head `h`."""
    return ev[q - 1]["actor"] == "planner" and not (_directs(ev, q) and not any(e["kind"] == "directs" for e in ev[q:h]))


def _stream(ev: list[Event], h: int, row: str, worker: str) -> list[int]:
    log = ev[:h]
    cursor = max((e["upto"] for e in log if e["kind"] == "read" and e["row"] == row and e["worker"] == worker),
                 default=0)
    begun = _course(ev, h, row) or max((q for q, e in _on(ev, h) if e["kind"] == "spawn" and e["row"] == row
                                        and e.get("begins") and not e.get("aside")), default=0)
    floor = max((e["upto"] for e in log[:begun - 1] if e["kind"] == "read" and e["row"] == row), default=0) \
        if begun else 0
    under = ("*", row, _parent(ev, row))
    out = []
    for q, e in _on(ev, h):
        if q <= max(cursor, floor) or e.get("by", e.get("actor")) == worker:
            continue
        lapsed = _undirected(ev, h, q)
        k = e["kind"]
        if k == "steer" and e.get("spawn"):
            s = ev[e["spawn"] - 1]
            ok = not lapsed and s["worker"] == worker and not any(x["kind"] == "return" and x["row"] == s["row"]
                                                                  for x in log[e["spawn"]:])
        elif k == "steer":
            b = _course(ev, q - 1, e["row"]) if e["actor"] in LM.LAPSING and e["row"] != "*" else 0
            ok = not lapsed and (e["row"] == row and not any(x > b for x in _stage_ends(ev, h, row)) if b
                                 else e["row"] in under)
        elif k == "feedback":
            ok = e["worker"] == worker if e.get("worker") else e["row"] == row
        elif k == "notice":
            ok = e["hold"] in _held(ev, h)
        elif k == "intel":
            to = e["row"] if e.get("lead") else _parent(ev, e.get("stamp") or e["row"])
            ok = to is not None and to in under
        else:
            ok = False
        if ok:
            out.append(q)
    return out


def _addressees(row: str, worker: str, aside: bool) -> set[tuple[str, str]]:
    return {("session", worker)} | (set() if aside else {("own", row)})


def _gate(ev: list[Event], h: int, key: tuple[str, str]) -> list[Any] | None:
    """Gate `key` after the first `h` events: its status, its decision's position, its address, the stage it lapses
    with."""
    row, st = key[0], None
    own, aside = _stage_ends(ev, h, row), _aside_ends(ev, h, row)
    for q, e in _on(ev, h):
        k = e["kind"]
        if k in LM.GATES and (e["row"], e["step"]) == key:
            if k == "gate.open":
                by = e.get("by")
                to = ("session", by) if _aside(ev, q - 1, row, by) else ("own", row)
                st = ["pending", 0, to, (_set_aside(ev, q - 1, row) or _course(ev, q - 1, row)) if e.get("lapses")
                      else 0]
            elif st is None:
                continue
            elif k == "gate.decide" and key[1] not in HELD_BY:
                st[:2] = ["decided", q]
            else:
                st[0] = "ended"
        elif st is None or st[0] == "ended" or e.get("row") != row:
            continue
        elif (k == "read" and st[0] in ("decided", "lapsed") and st[1] in (e.get("told") or ())
              and st[2] in _addressees(row, e["worker"], _aside(ev, q - 1, row, e["worker"]))):
            st[0] = "ended"            # the read that told it
        elif (k == "coverage.set" and e.get("state") in (("aside", "closed") if key[1] in HELD_BY else ("closed",))
              or (st[3] and q > st[3] and q in (aside if ev[st[3] - 1].get("aside") else own))):
            st[0] = "ended" if st[0] == "pending" else "lapsed"      # the end of its row, or of the stage it lapses with
    return st


def _held(ev: list[Event], h: int) -> set[str]:
    now: set[str] = set()
    for e in ev[:h]:
        if e["kind"] in ("hold", "release"):
            (now.add if e["kind"] == "hold" else now.discard)(e["name"])
    return now - {"goals"} if "finish" in now else now


def _gates(ev: list[Event], h: int, row: str, worker: str, aside: bool, *also: str) -> list[tuple[str, str]]:
    """The gates `decided`, or of a status in `also`, addressed to session `worker` of `row`."""
    if _held(ev, h) - {"goals"}:                # the goals met alone tell a settling stage its decisions
        return []
    to = _addressees(row, worker, aside)
    keys = sorted({(e["row"], e["step"]) for e in ev[:h] if e["kind"] in LM.GATES and e["row"] == row})
    return [k for k in keys if (g := _gate(ev, h, k)) and g[0] in ("decided", *also) and g[2] in to]


def _due(ev: list[Event], h: int, row: str) -> bool:
    if _live(ev, h, row):
        return False
    own = [q for q, e in _on(ev, h) if e["kind"] == "spawn" and e["row"] == row and not e.get("aside")]
    begun = max((q for q in own if ev[q - 1].get("begins")), default=0)
    if any(e["kind"] == "queue" and e["row"] == row and q > begun for q, e in _on(ev, h)):
        return True
    if not _course(ev, h, row):
        return False
    worker = ev[own[-1] - 1]["worker"]
    ret = next((e for e in ev[own[-1]:h] if e["kind"] == "return" and e["row"] == row), None)
    unfinished = ret is not None and ret["ending"] not in ("handback", "parked")
    return unfinished or bool(_stream(ev, h, row, worker)) or bool(_gates(ev, h, row, worker, False))


# ---------------------------------------------------------------- the properties


def _settled(run: Run) -> list[tuple[int, int, Event, Event]]:
    """Each receipt of a request: its position, the head its write began at, its request, itself."""
    ev = run.log.events
    return [(p, p - 1 - (len(ev[e["of"] - 1]["events"]) if e["state"] == "applied" else 0), ev[e["of"] - 1], e)
            for p, e in enumerate(ev, 1) if e["kind"] == "receipt" and ev[e["of"] - 1]["kind"] == "request"]


def _moved(ev: list[Event], r: Event, h: int) -> bool:
    """Whether a record by head `h` moved request `r`'s basis, read off the log: a gate, a left row, a session,
    a run, or the planner's direction."""
    if _undirected(ev, h, ev.index(r) + 1):
        return True
    on = r["on"]
    ref = h if on is None else on
    opened: set[tuple[str, str]] = set()
    for x in r["events"]:
        if x["kind"] in ("gate.decide", "gate.close"):
            key = (x["row"], x["step"])
            then, now = _gate(ev, ref, key), _gate(ev, h, key)
            if key not in opened and (not then or then[0] != "pending" or not now or now[0] != "pending" or any(
                    e["kind"] in LM.GATES and (e["row"], e["step"]) == key for e in ev[ref:h])):
                return True
        elif on is not None and any(_leaves(ev, q, e, x["row"]) for q, e in _on(ev, h)[on:]):
            return True
        if x["kind"] == "gate.open":
            opened.add((x["row"], x["step"]))
    if (s := r.get("spawn")) and ((on is not None and s > on) or any(
            e["kind"] == "return" and e["row"] == ev[s - 1]["row"] for e in ev[s:h])):
        return True
    runs = [q for q, e in enumerate(ev[:h], 1) if e["kind"] in ("run.begin", "run.stop")]
    return bool((run := r.get("run")) and (not runs or runs[-1] != run or (on is not None and run > on)))


def _leaves(ev: list[Event], q: int, e: Event, row: str) -> bool:
    """Whether record `e` at `q` left `row` with nothing in course: its own session's return that is not a park,
    or a rejected carried verdict."""
    if e.get("row") != row:
        return False
    if e["kind"] == "return":
        s = _live(ev, q - 1, row)
        return e["ending"] != "parked" and not (s and ev[s - 1].get("aside"))
    return e["kind"] == "feedback" and not e.get("worker")


def basis_kept(run: Run) -> None:
    ev = run.log.events
    for p, h, r, rc in _settled(run):
        assert (rc["state"] == "lapsed") == _moved(ev, r, h), (rc, r)
        if rc["state"] == "applied":
            assert ev[h:p - 1] == [{**x, "actor": r["actor"]} for x in r["events"]]
        assert rc["state"] != "refused" or rc["why"]


def oldest_first(run: Run) -> None:
    ev = run.log.events
    for _, h, _, rc in _settled(run):
        settled = {e["of"] for e in ev[:h] if e["kind"] == "receipt"}
        assert rc["of"] == min(q for q, e in enumerate(ev[:h], 1) if e["kind"] == "request" and q not in settled)


def admitted_once(run: Run) -> None:
    for p, e in enumerate(run.log.events, 1):
        assert sum(at == p - 1 and x == e for at, x in run.admits) == 1, e


def urgent_read(run: Run) -> None:
    ev, head = run.log.events, run.log.head
    want: dict[int, str] = {}
    for a, e in enumerate(ev, 1):
        if e["kind"] == "steer" and (s := e.get("spawn")):
            spawn = ev[s - 1]
            read = next((p for p, x in enumerate(ev, 1) if x["kind"] == "read" and x["worker"] == spawn["worker"]
                         and x["upto"] >= a), None)
            end = next((p for p, x in enumerate(ev[s:], s + 1) if x["kind"] == "return" and x["row"] == spawn["row"]),
                       None)
            want[a] = ("delivered" if read and (end is None or read < end)
                       else "lapsed" if end or _undirected(ev, len(ev), a) else "recorded")
            m = head.stream[a]
            got = "delivered" if LM.told(head, m, spawn["row"]) else "recorded" if LM.stands(head, m) else "lapsed"
            assert got == want[a], (a, e)
    for row, spawns in run.spawns.items():
        for s in spawns:
            worker = ev[s - 1]["worker"]
            unread = [m.at for m in LM.stream(head, row, worker) if m.urgent]
            assert unread == [a for a, w in want.items() if w == "recorded" and ev[a - 1]["spawn"] == s]


def decided_exactly(run: Run) -> None:
    ev = run.log.events
    for at, h, decisions, stale in run.decided:
        moved = [d for d in decisions if any(d["row"] in ([x["row"] for x in e["events"]] if e["kind"] == "request"
                                                          else [e.get("row")]) for e in ev[at:h])]
        assert stale == moved
        kept = [{**d, "actor": "coordinator"} for d in decisions if d not in moved]
        assert ev[h:h + len(kept)] == kept


def stream_read(run: Run) -> None:
    for h, row, worker, _, shown, _ in run.reads:
        assert shown == _stream(run.log.events, h, row, worker), (h, row, worker)


def gates_read(run: Run) -> None:
    for h, row, worker, aside, _, told in run.reads:
        assert [k for k, _ in told] == _gates(run.log.events, h, row, worker, aside, "lapsed"), (h, row, worker)


def once(run: Run) -> None:
    seen: dict[str, set[Any]] = {}
    for _, _, worker, _, shown, told in run.reads:
        mine = seen.setdefault(worker, set())
        now = {*shown, *((k, d) for k, d in told)}
        assert not mine & now, (worker, mine & now)
        mine |= now


def _row(ev: list[Event], h: int, row: str) -> tuple[str, str, int]:
    """The step of the gate that holds `row` after the first `h` events, how it is shut, and the stages it began since
    its brake last let it go on."""
    held, shut, tried = "", "", 0
    for _, e in _on(ev, h):
        k = e["kind"]
        if e.get("row") != row:
            continue
        if k == "gate.open" and e["step"] in HELD_BY:
            held = e["step"]
        elif k in ("gate.decide", "gate.close") and e["step"] == held:
            shut = "aside" if e.get("choice") == "aside" else shut
            tried = 0 if (k, held, e.get("choice")) in (("gate.decide", "brake", "on"), ("gate.decide", "brake", None)) \
                else tried
            held = ""
        elif k == "coverage.set" and e.get("state"):
            shut = "" if e["state"] == "open" else e["state"]
            held = "" if shut else held
        elif k == "spawn" and e.get("begins"):
            tried += 1
    return held, shut, tried


def starts(run: Run) -> None:
    ev = run.log.events
    for h, row, started in run.starts:
        holds = _held(ev, h)
        refused = any("stage" in LM.REFUSES[x] for x in holds)
        held, shut, tried = _row(ev, h, row)
        begun = max((q for q, e in _on(ev, h) if e["kind"] == "spawn" and e["row"] == row and e.get("begins")), default=0)
        queued = any(e["kind"] == "queue" and e["row"] == row for e in ev[begun:h])
        want = "" if refused or held or shut or not _due(ev, h, row) else \
            "gate.open" if queued and tried >= LM.LIMIT else "spawn"
        assert started == want, (h, row, holds, held, shut)


def one_hold_a_row(run: Run) -> None:
    """Never two gates hold a row, none opens on a shut one, and no session starts while one holds."""
    ev = run.log.events
    for p, e in enumerate(ev, 1):
        if e["kind"] == "gate.open" and e.get("holds"):
            assert _row(ev, p - 1, e["row"])[:2] == ("", ""), (p, e)
        elif e["kind"] == "spawn":
            assert not _row(ev, p - 1, e["row"])[0], (p, e)


def a_hold_keeps_what_is_due(run: Run) -> None:
    """The operator's hold and its release leave the row due by exactly what it was due by."""
    head = LM.Head()
    for p, e in enumerate(run.log.events, 1):
        head.fold(e)
        if p % 25 or (row := ROWS[p // 25 % 3]) not in head.rows or LM.holding(head, row) or head.rows[row].shut:
            continue
        after = copy.deepcopy(head)
        for x in ({"kind": "gate.open", "row": row, "step": "hold", "holds": "operator", "actor": "operator"},
                  {"kind": "gate.decide", "row": row, "step": "hold", "choice": "on", "actor": "operator"}):
            LM.admit(after, x, True)
            after.fold(x)
        assert (LM.due(after, row), after.rows[row]) == (LM.due(head, row), head.rows[row]), (p, row)


PROPERTIES = (basis_kept, oldest_first, admitted_once, urgent_read, decided_exactly, stream_read, gates_read, once,
              starts, one_hold_a_row, a_hold_keeps_what_is_due)


@pytest.mark.parametrize("prop", PROPERTIES, ids=[p.__name__ for p in PROPERTIES])
def test_the_model_keeps_its_property(prop):
    for s in SEEDS:
        prop(Run(s))


def test_the_runs_reach_every_case_the_properties_judge():
    """Without this a property could pass because no seeded run reached its case."""
    shown, told, held, started, tracked, withdrawn = set(), 0, 0, set(), set(), set()
    for s in SEEDS:
        run = Run(s)
        ev = run.log.events
        settled = [(ev[e["of"] - 1]["events"][0]["kind"], e["state"]) for e in ev
                   if e["kind"] == "receipt" and ev[e["of"] - 1]["kind"] == "request"]
        tracked |= {state for kind, state in settled if kind == "track"}
        withdrawn |= {state for kind, state in settled if kind == "gate.open"}
        shown |= {ev[q - 1]["kind"] for *_, positions, _ in run.reads for q in positions}
        told += sum(bool(t) for *_, t in run.reads)
        held += sum(bool(_held(ev, h)) and any(e["kind"] == "gate.decide" and e["row"] == row for e in ev[:h])
                    for h, row, *_ in run.reads)
        started |= {(x, bool(_held(ev, h))) for h, _, x in run.starts}
    assert shown >= {"steer", "feedback", "notice", "intel"} and told and held
    assert started >= {("spawn", False), ("gate.open", False), ("", True), ("", False)}
    assert tracked == {"applied", "refused", "lapsed"}
    assert withdrawn >= {"applied", "refused"}


_ended, _names, _stands, _addressed, _decide, _write, _settle = (LM.ended, LM.names, LM.stands, LM.addressed,
                                                                 LM.Log.decide, LM.Log._write, LM.Log.settle)


def _tried_out(self: LM.Log) -> str | None:
    if self.head.open:
        r, head = self.head.open[min(self.head.open)], copy.deepcopy(self.head)
        try:
            for x in r["events"]:
                LM.admit(head, {**x, "actor": r["actor"]}, True)
                head.fold({**x, "actor": r["actor"]})
        except LM.Refused:
            pass
    return _settle(self)


def _ignoring(kind: str) -> Callable[[LM.Head, Any], bool]:
    """`stands` with a record's things of `kind` left out."""
    return lambda head, x: all(_ended(head, t, x.at) is None for t in x.of if t[0] != kind) \
        if isinstance(x, LM.Rec) else _stands(head, x)


def _stream_with(after: Callable[[LM.Head, str, str], int], author: bool = True):
    return lambda head, row, worker: [m for at, m in sorted(head.stream.items()) if at > after(head, row, worker)
                                      and LM.addressed(head, m, row, worker) and LM.stands(head, m)
                                      and (not author or m.by != worker)]


MUTANTS: dict[str, tuple[Any, str, Any]] = {
    "no basis": (LM, "stands", lambda head, x: True),
    "a basis begun at on lapses": (LM, "stands", lambda head, x: _stands(head, x) if isinstance(x, LM.Rec) else all(
        _ended(head, t, x["on"] - 1 if x.get("on") else head.at) is None for t in LM.names(x))),
    "no row left named": (LM, "names", lambda r: (t for t in _names(r) if t[0] != "left")),
    "no session named": (LM, "names", lambda r: (t for t in _names(r) if t[0] != "session")),
    "no run named": (LM, "names", lambda r: (t for t in _names(r) if t[0] != "run")),
    "a request names a gate it opens itself": (LM, "names", lambda r: (*_names(r), *(
        ("gate", x["row"], x["step"]) for x in r["events"] if x["kind"] == "gate.open"))),
    "a gate stands for a request once opened, pending or not": (LM, "ended", lambda head, t, since: None if t[0] ==
        "gate" and any(b <= since for b, _ in head.lives.get(t, ())) else _ended(head, t, since)),
    "newest first": (LM, "min", max),
    "a try-out before the write": (LM.Log, "settle", _tried_out),
    "decide writes what moved": (LM.Log, "decide", lambda self, events, at: _decide(self, events, self.head.at)),
    "decide misses the record just after its pin": (LM.Log, "decide", lambda self, events, at: _decide(
        self, events, at + 1)),
    "a write commits event by event": (LM.Log, "_write", lambda self, events, granted=False: [
        p for e in events for p in _write(self, [e], granted)]),
    "an urgent record outlives its session": (LM, "stands", _ignoring("session")),
    "a lapsing steer outlives its stage": (LM, "stands", _ignoring("stage")),
    "a planner's word outlives its session": (LM, "stands", _ignoring("directs")),
    "a notice outlives its hold": (LM, "stands", _ignoring("hold")),
    "the goals met withhold the decisions": (LM, "REFUSES", {**LM.REFUSES, "goals": LM.ASKERS}),
    "an error return ends the stage": (LM, "ENDS_STAGE", ("handback", "error")),
    "no floor": (LM, "stream", _stream_with(lambda head, row, worker: head.cursor.get((row, worker), 0))),
    "a session reads its own records": (LM, "stream", _stream_with(
        lambda head, row, worker: max(head.cursor.get((row, worker), 0), head.rows[row].floor), author=False)),
    "a row's record reaches the rows made from it": (LM, "addressed", lambda head, m, row, worker: _addressed(
        head, m, row, worker) or m.to == ("row", head.rows[row].parent)),
    "a hold leaves the decisions in": (LM, "held", lambda head: frozenset()),
    "a read tells no decision": (LM, "sent", lambda head, row, worker, r: {
        "kind": "read", "row": row, "worker": worker, "upto": max((m.at for m in r[0]), default=0), "told": []}),
    "an ended decision is read": (LM, "decisions", lambda head, row, worker: [] if LM.held(head) - {"goals"} else [
        k for k, g in sorted(head.gates.items()) if k[0] == row and g.decided and g.to in LM.addressees(
            head, row, worker)]),
    "an aside session reads the own stage's decisions": (LM, "own", lambda head, row, worker: True),
    "a lapsing gate outlives its stage": (LM.Head, "_lapse", lambda self, row, stage, at: None),
    "a start under a hold": (LM, "refuses", lambda holds, asker: False),
    "a hold no gate is": (LM, "holding", lambda head, row: None),
    "a start whatever is due": (LM, "due", lambda head, row: not any(rw == row for rw, _, _ in head.live.values())),
}


@pytest.mark.parametrize("mutant", MUTANTS.values(), ids=list(MUTANTS))
def test_every_mutant_of_the_model_breaks_one_of_its_properties(monkeypatch, mutant):
    monkeypatch.setattr(*mutant, raising=False)
    with pytest.raises(AssertionError):
        for s in SEEDS:
            run = Run(s)
            for prop in PROPERTIES:
                prop(run)
