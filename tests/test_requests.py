"""Requests the pass admits (`state/requests.py`), written from the reference
model (`tests/fixtures/ledger_model.py`): a `request` record is a row of its table (`p_requests`) until its one
receipt settles it; the pass (`Commands.poll`) admits the open ones oldest first, each judged by `stands` inside the
write that applies its events with its `applied` receipt; one whose basis moved is receipted `lapsed`, one whose
events the store refuses `refused` with the store's sentence. Random runs through the code agree with the model."""
from __future__ import annotations

import copy
import random
import threading
from typing import Any

import pytest
from fixtures import ledger_model as LM
from fixtures.ledger_seed import gate_decide, gate_open, mk, ret, row, seed, spawn

from magi.coordinator import gate_kinds as GK
from magi.coordinator.commands import Commands
from magi.state import Refused
from magi.state import requests as RQ
from magi.state import steers as SR
from magi.state import tracks as TR
from magi.state.fold import projection as PR
from magi.state.store import EventStore, Head

STEP = "run the exploit"


@pytest.fixture
def store(tmp_path):
    s = seed(mk(tmp_path), "h1", "h2")
    yield s
    s.close()


def ask(store: EventStore, events: list[dict], on: int | None = None, **binding: Any) -> int:
    """The operator's request for `events`, decided at `on`, bound by `binding` (`run`, `spawn`); its position."""
    [at] = store.apply_many([RQ.request(events, on, **binding)], actor="operator").positions
    return at


def poll(store: EventStore, run: str = "r1", granted: bool = True, decision=None) -> None:
    """The pass's admit step, with the grant of the coordinator's lock unless not `granted`, each decision written by
    `decision` (None: as asked, a kind whose decision writes nothing else)."""
    Commands(store.dir, store, lambda line: None).poll(
        run=run, execute=_no_live, grant=store.grant() if granted else None,
        decision=decision or (lambda g, ev: GK.Decision([dict(ev)], 0, None)))


def _effect(g: dict, ev: dict) -> GK.Decision:
    """A decision whose kind's effect is one record of the ledger: a journal entry naming the gate's step."""
    done = {"kind": "journal", "category": "target", "scope_item": g["handler"], "text": f"did {g['next_step']}"}
    return GK.Decision([dict(ev), done], 1, None)


def _no_live(cmd: dict) -> Any:
    raise AssertionError(f"a request went to the live commands: {cmd}")


def settled(store: EventStore, at: int) -> tuple[str, str | None]:
    r = store.projected(RQ.REQUESTS).get(at)
    assert r is not None
    return r.state, r.why


def last(store: EventStore) -> int:
    return store.state["last_seq"]


def hold(si: str) -> dict:
    return {"kind": "coverage.set", "scope_item": si, "prioritised": True}


def decision(si: str = "h1", step: str = STEP) -> dict:
    return {"kind": "gate.decide", "scope_item": si, "next_step": step, "status": "approved"}


def close(si: str = "h1", step: str = STEP) -> dict:
    return {"kind": "gate.close", "scope_item": si, "next_step": step}


def stage(si: str = "h1") -> dict:
    return {"kind": "coverage.stage", "scope_item": si, "how": "replace", "objective": "read the backup share",
            "stop_condition": "the share is read"}


# ---------------------------------------------------------------- the record and its table


def test_a_request_is_a_row_of_its_table_until_its_one_receipt_settles_it_and_is_applied_in_one_write(store):
    at = ask(store, [hold("h1")], word="/hold")
    [r] = store.projected(RQ.REQUESTS).open()
    assert (r.at, r.actor, r.events, r.word, r.state) == (at, "operator", [hold("h1")], "/hold", "recorded")
    poll(store)
    assert [(e["kind"], e.get("act")) for e in store.log.events(at)] == [("coverage.set", None), ("receipt", at)]
    assert settled(store, at) == ("applied", None) and row(store, "h1").get("prioritised")
    assert store.projected(RQ.REQUESTS).open() == [] and store.verify()


def test_a_request_is_refused_at_its_record_for_what_it_asks_and_no_receipt_settles_it_twice(store):
    with pytest.raises(Refused, match="its author's"):
        ask(store, [{**hold("h2"), "actor": "coordinator"}])
    with pytest.raises(Refused, match="head"):
        ask(store, [hold("h2")], last(store) + 5)
    with pytest.raises(Refused, match="the events themselves"):
        ask(store, [RQ.request([hold("h2")])])
    with pytest.raises(Refused, match="run or to a session"):
        ask(store, [hold("h2")], run="r1", spawn=1)
    with pytest.raises(Refused, match="live command"):
        ask(store, [])
    with pytest.raises(Refused, match="live command"):
        store.apply({**RQ.request([hold("h2")]), "cmd": "budget", "target": "h2"}, actor="operator")
    at = ask(store, [hold("h1")])
    poll(store)
    with pytest.raises(Refused, match="it is applied"):
        store.apply({"kind": "receipt", "act": at, "of": "request", "outcome": "lapsed",
                     "reason": "superseded"})


# ---------------------------------------------------------------- each line of `stands`


@pytest.mark.parametrize("since", [None, "returned", "successor"])
@pytest.mark.parametrize("event", [
    {"kind": "steer", "scope_item": "h1", "text": "read the scan's output", "interrupt": True},
    {"kind": "handler.end", "scope_item": "h1", "how": "retire", "reason": "it repeats one request"},
    {"kind": "handler.end", "scope_item": "h1", "how": "wrap_up", "reason": "the stop condition is met"}],
    ids=["steer", "retire", "wrap_up"])
def test_a_session_commands_request_is_the_operators_and_stands_only_while_its_session_runs(store, event, since):
    """`/steer!`, `/retire` and `/handback` are requests bound to the row's session: once it returned or a successor
    began they lapse with nothing written, so no later session reads them."""
    spawn(store, "h1")
    at = ask(store, [event], spawn=last(store))
    if since:
        ret(store, "h1")
    if since == "successor":
        spawn(store, "h1")
    poll(store)
    written = store.log.events(at, (event["kind"],))
    if since is None:
        assert settled(store, at) == ("applied", None) and [e["actor"] for e in written] == ["operator"]
    else:
        assert settled(store, at) == ("lapsed", "superseded") and written == []


def test_a_session_line_names_a_spawn_and_one_at_a_position_that_is_none_never_stands(store):
    at = ask(store, [hold("h1")], spawn=1)
    poll(store)
    assert settled(store, at) == ("lapsed", "superseded")


# ---------------------------------------------------------------- what the pass keeps


def test_a_request_the_store_refuses_is_receipted_refused_with_the_sentence_and_applies_none_of_its_events(store):
    gate_open(store, "h1", STEP)
    at = ask(store, [hold("h1"), close(), decision()])               # the gate is closed before it is decided
    poll(store)
    r = store.projected(RQ.REQUESTS).get(at)
    assert r is not None and (r.state, r.why) == ("refused", "row-refuses") and r.refusal
    [receipt] = store.log.events(at, ("receipt",))
    assert receipt["refusal"] == r.refusal and not row(store, "h1").get("prioritised")


def test_requests_and_live_commands_are_taken_oldest_first_each_on_what_the_ones_before_it_wrote(store):
    """The second request amends the stage the first writes; the third was decided on the gate's opening, which the
    first closes; the stop between them is a request too, for the run's `run.stop`."""
    gate_open(store, "h1", STEP)
    opening = last(store)
    first = ask(store, [stage(), close()])
    ask(store, [{"kind": "run.stop"}])
    stop = last(store)
    second = ask(store, [{"kind": "coverage.stage", "scope_item": "h1", "how": "amend",
                          "stop_condition": "the backup is copied"}])
    third = ask(store, [decision()], opening)
    poll(store)
    order = [e["act"] for e in store.log.events(third, ("receipt",))]
    assert order == [first, stop, second, third]
    assert [settled(store, a) for a in (first, second, third)] == [
        ("applied", None), ("applied", None), ("lapsed", "superseded")]
    assert store.state["stages"][0]["stop_condition"] == "the backup is copied"


@pytest.mark.parametrize("first", ["decision", "close"])
def test_requests_holding_a_decision_settle_oldest_first_as_the_model_does(store, first):
    """The operator decides a pending gate and asks to close it, in either order: the pass settles the older first, as
    the model does, so the younger names a gate that is no longer pending and lapses."""
    asked = [decision(), close()] if first == "decision" else [close(), decision()]
    model = LM.Log()
    model.record("worker", [{"kind": "gate.open", "row": "h1", "step": STEP}])
    for e in asked:
        model.record("operator", [{"kind": "request", "events": [Drive.asked(e)]}])
    expected = [model.settle() for _ in asked]
    gate_open(store, "h1", STEP)
    ats = [ask(store, [e]) for e in asked]
    poll(store, decision=_effect)
    assert [settled(store, at)[0] for at in ats] == expected == ["applied", "lapsed"]


def test_a_requests_events_are_recorded_as_its_authors(store):
    at = ask(store, [hold("h1")])
    poll(store)
    [held] = store.log.events(at, ("coverage.set",))
    assert held["actor"] == "operator"


def test_a_request_asking_for_a_control_kind_is_applied_only_with_the_pass_grant(store):
    """A control kind and the receipt that settles its request are written with the pass's grant alone: an admit step
    that holds none is a programming fault and writes nothing, and the request stays recorded for the holder's."""
    gate_open(store, "h1", STEP)
    opening = last(store)
    asked = ask(store, [decision()], opening)
    before = last(store)
    with pytest.raises(RuntimeError, match="with no grant"):
        poll(store, granted=False)
    assert settled(store, asked) == ("recorded", None) and last(store) == before
    poll(store)
    assert settled(store, asked) == ("applied", None)
    granted = asked
    [decided] = store.log.events(granted, ("gate.decide",))
    assert decided["actor"] == "operator"


# ---------------------------------------------------------------- the basis judged in the write


def _meanwhile(store: EventStore, monkeypatch, mover) -> None:
    """`mover(store)` commits once the pass read the open requests and before its write that carries a basis."""
    real, moved = store.apply_many, []

    def write(events, **kw):
        if kw.get("basis") is not None and not moved:
            moved.append(True)
            mover(store)
        return real(events, **kw)
    monkeypatch.setattr(store, "apply_many", write)


_MOVERS = {
    "gate decided": (lambda s: gate_decide(s, "h1", "denied", STEP), ["gate.decide"]),
    "gate opened again": (lambda s: s.apply_many([close(), {"kind": "gate.open", "scope_item": "h1",
                                                            "gate_kind": "state-change", "next_step": STEP}]),
                          ["gate.close", "gate.open"]),
    "stage ended": (lambda s: ret(s, "h1"), ["handler.return"]),
    "session parked": (lambda s: ret(s, "h1", ending="parked"), ["handler.return"]),
}


@pytest.mark.parametrize("line", sorted(_MOVERS))
def test_a_request_whose_basis_moved_between_the_decision_and_the_write_is_superseded_and_never_applied(
        store, monkeypatch, line):
    """G3, O3: the write judges a request's basis at its own head. One case for each line of the basis the ledger
    holds; the run's line is the pass's own."""
    if line.startswith("gate"):
        gate_open(store, "h1", STEP)
        at = ask(store, [decision()], last(store))
    else:
        spawn(store, "h1")
        begun = last(store)
        at = ask(store, [hold("h1")], begun) if line == "stage ended" else ask(store, [hold("h1")], spawn=begun)
    mover, kinds = _MOVERS[line]
    _meanwhile(store, monkeypatch, mover)
    poll(store)
    after = store.log.events(at)
    assert [e["kind"] for e in after] == [*kinds, "receipt"]
    assert (after[-1]["act"], after[-1]["of"], after[-1]["outcome"], after[-1]["reason"]) == (
        at, "request", "lapsed", "superseded")
    assert not row(store, "h1").get("prioritised")


@pytest.mark.parametrize("when", ["meanwhile", "at on"])
@pytest.mark.parametrize("record", ["hand-back", "spawn", "gate opened"])
def test_a_record_on_a_row_or_gate_the_request_does_not_name_never_supersedes_it(store, monkeypatch, record, when):
    """The same interleaving with a record of another row, and with that record at `on` itself."""
    if record == "hand-back":
        spawn(store, "h2")
    mover = {"hand-back": lambda s: ret(s, "h2"), "spawn": lambda s: spawn(s, "h2"),
             "gate opened": lambda s: gate_open(s, "h2", STEP)}[record]
    if when == "at on":
        mover(store)
    at = ask(store, [hold("h1")], last(store))
    if when == "meanwhile":
        _meanwhile(store, monkeypatch, mover)
    poll(store)
    assert settled(store, at) == ("applied", None) and row(store, "h1").get("prioritised")


# ---------------------------------------------------------------- the code against the model


ROWS, STEPS = ("h1", "h2"), ("s1", "s2")
GATES = ("gate.open", "gate.decide", "gate.close")
REPO, SURFACES = "/workspace/app", ("auth-bypass", "upload-path")     # the repository row and the planner's slugs


class Drive:
    """A two-row ledger driven at random, mirrored into the reference model's log; runs are the model's records alone.
    A request bound to the live run is decided after it began: the code's run line compares no position."""

    def __init__(self, tmp_path, seed_: int, mp: pytest.MonkeyPatch) -> None:
        self.mp = mp
        self.rng = random.Random(seed_)
        self.st = seed(mk(tmp_path), *ROWS)
        self.st.apply({"kind": "scope.add", "section": "in", "entry_kind": "repo", "value": REPO,
                       "source": "engagement.yaml"})
        seed(self.st, REPO)
        self.model = LM.Log()
        self.pos: dict[int, int] = {}            # a ledger position -> the model's
        self.spawns: list[int] = []
        self.runs: list[str] = ["r-1"]           # r-1 never ran
        self.run: str | None = None
        self.since = 0                           # the ledger's head when the run live began
        self.fell: set[int] = set()              # requests whose basis stopped standing
        self.mirror()

    def mirror(self) -> list[dict]:
        new = self.st.log.events(max(self.pos, default=0))
        for e in new:
            self._fold(self._model(e))
            self.pos[e["seq"]] = self.model.head.at
        return new

    def _fold(self, m: dict) -> None:
        self.model.events.append(m)
        self.model.head.fold(m)

    def _model(self, e: dict) -> dict:
        k = e["kind"]
        if k == "handler.spawn":
            return {"kind": "spawn", "row": e["scope_item"], "worker": e.get("worker_id")}
        if k == "handler.return":
            return {"kind": "return", "row": e["scope_item"], "ending": e.get("ending") or "handback"}
        if k in GATES:
            return {"kind": k, "row": e["scope_item"], "step": e["next_step"]}
        if k == "request":
            return {"kind": "request", "actor": e["actor"], "events": [self.asked(x) for x in e["events"]],
                    "on": self.pos[e["on"]] if e.get("on") else None,
                    "spawn": self.pos[e["spawn"]] if e.get("spawn") else None,
                    "run": int(e["run"][1:]) if e.get("run") else None}
        if k == "receipt" and e["of"] == "request":
            return LM.receipt(self.pos[e["act"]], e["outcome"], e.get("reason"))
        if k == "coverage.tracks":
            return {**self.asked(e), "actor": e["actor"]}
        if k == "setting.set":
            return {"kind": "directs", "on": e["value"] == "direct"}
        return {"kind": "fact", **({"row": e["scope_item"]} if e.get("scope_item") else {})}

    @staticmethod
    def asked(x: dict) -> dict:
        if x["kind"] in GATES:
            return {"kind": x["kind"], "row": x["scope_item"], "step": x["next_step"]}
        if x["kind"] == "coverage.tracks":
            return {"kind": "track", "row": f"{x['scope_item']}#{x['tracks'][0]}", "parent": x["scope_item"]}
        return {"kind": "coverage.set", "row": x["scope_item"]}

    def gate(self, row: str, step: str) -> str:
        return g.status if (g := self.model.head.gates.get((row, step))) else ""

    def step(self) -> None:
        rng, st, head = self.rng, self.st, self.model.head
        row, step = rng.choice(ROWS), rng.choice(STEPS)
        act = rng.choices(("session", "gate", "fact", "run", "request", "pass", "directs"), (4, 5, 1, 1, 6, 3, 1))[0]
        try:
            if act == "session" and all(r != row for r, _, _ in head.live.values()):
                spawn(st, row)
                self.spawns.append(last(st))
            elif act == "session":
                ret(st, row, ending=rng.choice(("handback", "error", "parked")))
            elif act == "gate" and self.gate(row, step) in ("", "ended"):
                gate_open(st, row, step)
            elif act == "gate":
                gate_decide(st, row, rng.choice(("approved", "denied")), step) if self.gate(row, step) == "pending" \
                    else st.apply(close(row, step))
            elif act == "fact":
                st.apply({"kind": "journal", "category": "target", "scope_item": row, "text": "n"})
            elif act == "run":
                self._fold({"kind": "run.stop" if self.run else "run.begin"})
                self.run, self.since = (None, 0) if self.run else (f"r{self.model.head.at}", last(st))
                if self.run:
                    self.runs.append(self.run)
            elif act == "request":
                self.request(row, step)
            elif act == "pass":
                self.pass_()
            elif act == "directs":
                st.apply({"kind": "setting.set", "key": SR.PLANNER_SESSION, "origin": "harness",
                          "value": "direct" if SR.since(st.state) == 0 else "off"})
        except Refused:
            pass
        self.mirror()
        self.check()

    def request(self, row: str, step: str) -> None:
        rng, head = self.rng, last(self.st)
        if rng.random() < 0.2:
            if self.run is not None:
                run = self.run if rng.random() < 0.7 else rng.choice(self.runs)
                surface = TR.surface_event(REPO, rng.choice(SURFACES), "the map calls for it")
                self.st.apply_many([RQ.request([surface], run=run)], actor="planner")
            return
        made = [hold(row), decision(row, step), close(row, step)]
        events = list({(e["kind"], e["scope_item"]): e for e in rng.sample(made, rng.randint(1, 2))}.values())
        live = [s for s in self.spawns if self.pos[s] in self.model.head.live]
        spawns = [*live, *live, *self.spawns]
        runs = [*([self.run] * 2 if self.run else ()), *self.runs]
        binding: dict[str, Any] = rng.choice(({}, {}, {"spawn": rng.choice(spawns)} if spawns else {},
                                              {"run": rng.choice(runs)}))
        low = self.since + 1 if self.run is not None and binding.get("run") == self.run else 1
        on = rng.choice((None, head, rng.randint(low, head))) if head >= low else None
        ask(self.st, events, on, **binding)

    def pass_(self) -> None:
        """The pass, against the model's settlement of the same requests. Each decision lands with its effect,
        right after its `gate.decide`, in the write of its request's receipt."""
        model = copy.deepcopy(self.model)
        expected = []
        while model.head.open:
            at = min(model.head.open)
            expected.append((at, model.settle()))
        writes: list[list[str]] = []
        real = self.st.apply_many

        def recording(events, **kw):
            events = list(events)
            done = real(events, **kw)
            writes.append([e["kind"] for e in events])
            return done
        with self.mp.context() as m:
            m.setattr(self.st, "apply_many", recording)
            poll(self.st, run=self.run or "-", decision=_effect)
        got = [(self.pos[e["act"]], e["outcome"]) for e in self.mirror()
               if e["kind"] == "receipt" and e["of"] == "request"]
        assert got == expected
        for kinds in writes:
            decided = [i for i, k in enumerate(kinds) if k == "gate.decide"]
            assert [kinds[i + 1] for i in decided] == ["journal"] * len(decided), kinds
            assert kinds.count("journal") == len(decided) and (not decided or kinds[-1] == "receipt"), kinds

    def check(self) -> None:
        """The table's open rows are the model's open requests and its rows its reference's; the basis of a request
        decided at a position, once it stopped standing, never stands again."""
        st, p = self.st, PR.PROJECTIONS[RQ.REQUESTS]
        assert isinstance(p, PR.Table)
        with st.pinned():
            rows = st.projected(RQ.REQUESTS).open()
            now = {r.at: RQ.stands(Head(st.log, st.projected), r, self.run) for r in rows if r.on is not None}
        assert {self.pos[r.at] for r in rows} == set(self.model.head.open)
        assert not any(now[at] for at in self.fell & now.keys())
        self.fell |= {at for at, stood in now.items() if not stood}
        stored, built = st._reading(lambda conn: (PR.contents(conn, p),
                                                  PR.reference(conn, p).ask(lambda m: PR.contents(m, p))))
        assert stored == built


def test_the_runs_settle_the_planners_surface_each_way(tmp_path, monkeypatch):
    """Across the seeds the planner's surface is applied, refused (it exists) and lapsed (its run ended first), as
    the model settles it."""
    got: set[str] = set()
    for seed_ in range(1, 25):
        run = Drive(tmp_path / str(seed_), seed_, monkeypatch)
        for _ in range(80):
            run.step()
        run.pass_()
        log = run.st.log.events(0, ["request", "receipt"])
        asked = {e["seq"] for e in log if e["kind"] == "request" and e["actor"] == "planner"}
        got |= {e["outcome"] for e in log if e["kind"] == "receipt" and e["act"] in asked}
        run.st.close()
    assert got == {"applied", "refused", "lapsed"}


@pytest.mark.security
@pytest.mark.parametrize("seed_", range(1, 25))
def test_the_pass_settles_each_request_as_the_model_does_and_its_table_is_the_models(tmp_path, monkeypatch, seed_):
    """The open requests and the table equal the model's and the log's after each step,
    and each pass's receipts are the model's."""
    run = Drive(tmp_path, seed_, monkeypatch)
    for _ in range(80):
        run.step()
    run.pass_()
    assert run.st.verify()
    run.st.close()


def test_a_pass_reads_the_open_requests_whole_while_a_session_of_the_run_records(store, monkeypatch):
    """A view lent at one head and asked at a later one must not raise out of the pass, which would end the run."""
    at, lent = ask(store, [{"kind": "coverage.close", "scope_item": "h2", "verdict": "clean"}]), store.projected

    def beside(name: str) -> Any:
        view = lent(name)
        with EventStore(store.dir) as other:
            recorded = threading.Thread(target=lambda: other.apply(
                {"kind": "journal", "category": "session", "scope_item": "h1", "text": "a line"}))
            recorded.start()
            recorded.join()
        return view
    monkeypatch.setattr(store, "projected", beside)
    assert [r.at for r in RQ.waiting(store)] == [at]
