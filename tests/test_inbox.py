"""A session's inbox (`state/inbox.py`, read by `coordinator/inbox.py`): which sessions read a gate's decision and
when that read ends the gate. `Run` is the random drive `test_inbox_model.py` compares with the reference model."""
from __future__ import annotations

import random
import sqlite3
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from itertools import count
from typing import Any, NamedTuple

import pytest
from fixtures.coordinator import (
    coordinator,
    decided,
    idle_runtime,
    lab,
    open_gate,
    open_gates,
    result_reads,
)
from fixtures.engyaml import scoped
from fixtures.ledger_seed import REPO, audited, ret, seed, spawn

from magi.coordinator.inbox import SessionInbox
from magi.coordinator.loop import Coordinator
from magi.state import EventStore, Refused
from magi.state import gates as GT
from magi.state import inbox as IB
from magi.state import steers as SR
from magi.state import tracks as TR
from magi.state.models import Stamp
from magi.state.rows import find

SI, S2 = "10.0.0.5", REPO
TRACK = f"{S2}#auth-session"
PAST = "2026-01-01T00:00:00Z"                      # when the holds of the window began
CAUSES = ("stop", "settling", "finish", "window closed", "blackout", "spend")     # what sets a hold (`Run._cause`)
ACTORS = ("operator", "planner", "harness", "coordinator")


class Step(NamedTuple):
    """One step of a `Run`: `at` is the ledger's head before it, `wrote` the events it recorded, oldest first, and
    `info` what the act did beside them."""
    act: str
    row: str
    at: int
    wrote: list[dict]
    info: dict[str, Any]


class Run:
    """A coordinator over a host and a repository, driven at random; cursor writes fail at a share `fails`. A run with
    passes sets no window, blackout or spend hold: a ledger cut from it keeps no engagement.yaml or usage."""

    def __init__(self, tmp_path, seed_: int, tick: Callable[[Coordinator], Any] | None = None,
                 fails: float = 0.2) -> None:
        self.rng = random.Random(seed_)
        self.dir = scoped(tmp_path, (("host", SI), ("repo", S2)), mode="ctf")
        self.st = seed(self.dir, SI)
        audited(self.st, S2)
        for row, name in ((SI, "host"), (S2, "repo")):
            self.st.apply({"kind": "finding.add", "title": f"x on {row}", "severity": "low", "root_cause": "rc",
                           "scope_item": row, "draft": f"findings/{name}-x.md", "artifact": f"findings/{name}-x.md"})
        self.c = coordinator(self.dir, idle_runtime())
        self.tick, self.fails = tick, fails
        self.failing = False
        c = self.c

        def apply(ev, **kw):
            if self.failing and ev["kind"] == "session.read":
                raise sqlite3.OperationalError("database is locked")
            return c.apply(ev, **kw)
        c.inbox = SessionInbox(self.st, apply, lambda _: None, c.rt.skills, c.now)
        self.st.runs.record_usage(worker_id="handler-0", role="handler", binding="opus", input_tokens=10,
                                  output_tokens=1, cost_usd=10.0)
        [goal] = self.st.state["goals"]
        self.st.apply({"kind": "goal.set", "id": goal["id"], "status": "withdrawn", "reason": "not this run"},
                      actor="operator")
        self.st.apply({"kind": "goal.set", "goal_kind": "result", "text": "the root flag of the box is read"},
                      actor="operator")
        self.goal = self.st.state["goals"][-1]["id"]
        self._directs("direct")
        self.rows = [SI, S2]
        self.causes: set[str] = set()          # the holds set now, by what sets each (`_cause`)
        self.workers = count(1)
        self.steps = count(1)
        self.acts = {"steer": 6, "spawn": 4, "return": 3, "read": 4, "brief": 2, "interrupt": 2, "lapse": 1,
                     "track": 2, "gate": 3, "decide": 3, "close": 1, "review": 4, "notice": 2, "intel": 4,
                     **({"tick": 3} if tick else {})}

    def _directs(self, value: str) -> None:
        """The planner's session turned to `value`, as the run records it."""
        self.st.apply({"kind": "setting.set", "key": SR.PLANNER_SESSION, "value": value, "origin": "harness"})

    @contextmanager
    def _writes(self, ok: bool) -> Iterator[None]:
        """The block's cursor writes go through (`ok`), or raise as a locked ledger does, the error swallowed."""
        self.failing = not ok
        try:
            yield
        except sqlite3.OperationalError:
            if ok:
                raise
        finally:
            self.failing = False

    def step(self) -> Step:
        rng, st, c, row = self.rng, self.st, self.c, self.rng.choice(self.rows)
        act = rng.choices(list(self.acts), list(self.acts.values()))[0]
        at, ok, info = st.state["last_seq"], rng.random() >= self.fails, {}
        gates = GT.of(st.state, row)
        try:
            if act == "steer":
                actor = rng.choice(ACTORS)
                target = "*" if actor == "operator" and rng.random() < 0.2 else row
                st.apply({"kind": "steer", "scope_item": target, "text": f"s{rng.random():.6f}"}, actor=actor)
            elif act == "spawn":
                aside = rng.random() < 0.2
                # a start of the row's own with no stage in course begins one: no other is made (`start`)
                again = rng.random() < 0.6
                info: dict[str, Any] = {"begins": not aside and (again or not SR.in_course(st.state, row)), "aside": aside}
                stored = (find(st.state.get("handlers") or [], "scope_item", row) or {}).get("session_id")
                resumed = {"resume": True, "session_id": stored} if stored and rng.random() < 0.6 else {}
                worker = _worker(st, row) if resumed else f"worker:w{next(self.workers)}"
                stage = "aside" if aside else "unwritten" if info["begins"] else None
                spawn(st, row, worker_id=worker, **resumed, **({"stage": stage} if stage else {}))
            # a return is the end of a session at work: the coordinator records none for a row without one (`stages.settle`,
            # `stages.compare`), and the model refuses one (`ledger_model.admit`)
            elif act == "return" and SR.handler(st.state, row).get("status") == "active":
                ending = rng.choices(("handback", "error", "parked"), (3, 1, 1))[0]
                carries = {"coverage_verdict": "clean", "work_calls": 1} if ending == "handback" and \
                    rng.random() < 0.3 else {}
                ret(st, row, ending=ending, summary="done", session_id=f"sess-{_worker(st, row)}", **carries)
            elif act == "review":
                if (find(st.state["coverage"], "scope_item", row) or {}).get("carried_verdict") and rng.random() < 0.5:
                    st.apply({"kind": "coverage.review", "scope_item": row, "verdict": "reject", "note": "no proof"})
                else:
                    f = next(f for f in st.state["findings"] if f.get("scope_item") == TR.host_of(row))
                    told = {"scope_item": row, "worker_id": w} if (w := _worker(st, row)) and rng.random() < 0.7 \
                        else {}
                    st.apply({"kind": "finding.review", "id": f["id"], "verdict": rng.choice(("revise", "reject")),
                              "note": "gap", "draft": f["draft"], **told})
            elif act == "notice":
                cause = rng.choice(CAUSES[:3] if self.tick else CAUSES)
                self._cause(cause, cause not in self.causes)
                self.causes ^= {cause}
                c.notify()
            elif act == "intel":
                by = _worker(st, row) if rng.random() < 0.7 else None
                record = rng.choice((
                    {"kind": "map.upsert_host", "host": TR.host_of(row), "ports": [rng.choice(("80/tcp", "22"))],
                     "facts": ["server=nginx"]},
                    {"kind": "cred.set", "cred": f"ref:c{rng.randrange(3)}", "type": "password", "found_on": row},
                    {"kind": "map.upsert_component", "component": "app", "facts": ["x=y"]},
                    {"kind": "lead.add", "claim": "a claim long enough", "site": "/a/b.php",
                     "saw": "the page answered 500"},
                    *([{"kind": "cleanup.add", "what": "a setting switched", "cleanup_kind": "state-change",
                        **rng.choice(({}, {"host": SI}, {"host": S2}))}] if by else ())))
                if record["kind"] == "lead.add" and by is None:
                    record, by = {**record, "scope_item": row}, "operator"
                stamped = Stamp(session=by, role="handler", row=row) if by and by.startswith("worker:") else None
                st.apply(record, actor=by, stamp=stamped)                 # the hub stamps a session's record
            elif act == "read":
                info = {"worker": _worker(st, row), "ok": ok}
                with self._writes(ok):
                    result_reads(c, row)()
            elif act == "brief":
                resumed, begins = rng.random() < 0.5, rng.random() < 0.5
                begins = begins or not SR.in_course(st.state, row)
                worker = _worker(st, row) if resumed else f"worker:w{next(self.workers)}"
                info = {"begins": begins, "reader": worker if resumed else None, "worker": worker, "ok": ok}
                if not resumed:         # a fresh session's start is recorded before its brief is made
                    spawn(st, row, worker_id=worker, **({"stage": "unwritten"} if begins else {}))
                if worker:
                    brief = c.inbox.brief(row, worker)
                    with self._writes(ok):
                        c.inbox.brief_sent(row, worker.removeprefix("worker:"), True, brief)
            elif act == "interrupt" and _worker(st, row):
                # the operator's interrupting steer, which the beat reads to the row's running session (`urgent`)
                st.apply({"kind": "steer", "scope_item": row, "text": "stop and look", "interrupt": True},
                         actor="operator")
                info = {"worker": _worker(st, row), "ok": ok}
                if (urgent := c.inbox.urgent(row)) is not None:
                    with self._writes(ok):
                        urgent.settle(True)
            elif act == "lapse":
                self._directs("direct" if SR.since(st.state) == 0 else "off")
            elif act == "gate":
                open_gate(st, row, "state-change", f"step {next(self.steps)}", actor=_worker(st, row))
            elif act == "decide" and gates:
                decided(st, row, rng.choice(("approved", "denied")), rng.choice(gates)["next_step"],
                        **rng.choice(({}, {"outcome": "what it came to"})))
            elif act == "close" and gates:
                st.apply({"kind": "gate.close", "scope_item": row, "next_step": rng.choice(gates)["next_step"]})
            elif act == "tick" and self.tick is not None:
                info = {"directs": "off" if SR.since(st.state) == 0 else "direct", "said": self.tick(c)}
            elif act in ("gate", "decide", "close"):
                pass
            elif act == "track" and TRACK not in self.rows:
                st.apply({"kind": "coverage.tracks", "scope_item": S2, "tracks": ["auth-session"]})
                self.rows.append(TRACK)
        except Refused:
            pass
        return Step(act, row, at, st.log.events(at), {**info, "causes": frozenset(self.causes)})

    def _cause(self, cause: str, on: bool) -> None:
        """The record that sets the hold `cause` names (`on`), or lifts it."""
        end = self.rng.choice((("stopped", "stop"), ("interrupted", "interrupted")))
        ev, by = {
            "stop": ({"kind": "run.stop"} if on else
                     {"kind": "run.end", "status": end[0], "cause": "operator", "why": end[1]}, None),
            "finish": ({"kind": "finish"} if on else {"kind": "finish.withdraw", "reason": "go on"}, "operator"),
            "settling": ({"kind": "goal.met", "id": self.goal, "note": "read"} if on else
                         {"kind": "goal.set", "id": self.goal, "status": "open", "reason": "read it again"}, "operator"),
            "window closed": ({"kind": "setting.set", "key": "roe.window", "value": {"end": PAST} if on else None}, None),
            "blackout": ({"kind": "setting.set", "key": "roe.blackout", "value": [{"start": PAST}] if on else []}, None),
            "spend": ({"kind": "setting.set", "key": "budgets.max_cost_usd", "value": 5.0 if on else 0.0}, None),
        }[cause]
        self.st.apply(ev, actor=by)

    def close(self) -> None:
        self.c.close()


def _worker(st: EventStore, row: str) -> str | None:
    """The worker `row`'s handler row names (the running or stored session's)."""
    return (find(st.state.get("handlers") or [], "scope_item", row) or {}).get("worker_id")


@pytest.fixture
def row(tmp_path):
    """A coordinator over SI, whose session `w1` runs the row's first stage: (store, coordinator)."""
    d = lab(tmp_path)
    st = seed(d, SI)
    c = coordinator(d, idle_runtime())
    spawn(st, SI, worker_id="worker:w1", stage="unwritten")
    yield st, c
    c.close()


def test_feedback_that_a_session_aside_left_unread_starts_no_session_of_the_rows_parked_stage(row):
    """A `revise` told to a session that ran a stage aside, and handed back before it read it, is nothing that the row's own
    stage, parked at its gate, would read. A steer of the row is."""
    st, _c = row
    open_gate(st, SI, "state-change", "restart it", actor="worker:w1")
    ret(st, SI, ending="parked")
    spawn(st, SI, worker_id="worker:w2", stage="aside")
    st.apply({"kind": "finding.add", "title": "x", "severity": "low", "root_cause": "rc", "scope_item": SI,
              "draft": "findings/x.md", "artifact": "findings/x.md"})
    st.apply({"kind": "finding.review", "id": "F-001", "verdict": "revise", "note": "gap", "draft": "findings/x.md",
              "scope_item": SI, "worker_id": "worker:w2"})
    ret(st, SI, ending="handback", summary="done")

    def due() -> bool:
        with st.pinned():
            return IB.due(st.state, st, SI, ())
    assert not due()
    st.apply({"kind": "steer", "scope_item": SI, "text": "look at the backups"}, actor="operator")
    assert due()


def test_a_read_reaches_a_position_the_ledger_holds(row):
    """`session.read` is refused past the ledger's head."""
    st, _ = row
    with pytest.raises(Refused):
        st.apply({"kind": "session.read", "scope_item": SI, "worker_id": "worker:w1",
                  "upto": st.state["last_seq"] + 1})


def test_an_interrupt_carries_the_answers_of_the_hosts_own_logins_that_waited_before_it(row):
    """An answer a login gave on a web application interrupts nothing. The interrupt that comes after it passes the
    session's cursor over it, so its text tells it."""
    st, c = row
    st.apply({"kind": "map.upsert_host", "host": SI, "hostnames": ["shop.example.com"], "ports": ["443/tcp:https"]})
    st.apply({"kind": "login.seen", "realm": "shop.example.com", "service": "https",
              "answers": {"opened": {SI: ["editor"]}}})
    assert c.inbox.urgent(SI) is None
    st.apply({"kind": "steer", "scope_item": SI, "text": "stop and look", "interrupt": True}, actor="operator")
    urgent = c.inbox.urgent(SI)
    assert urgent is not None and "stop and look" in urgent.text and "logins in shop.example.com" in urgent.text
    urgent.settle(True)
    assert result_reads(c, SI)() is None


MARKER, OTHER = "write a marker file on the target", "restart the service"


def test_a_fresh_session_of_the_stage_reads_a_decision_no_session_read_and_its_first_prompt_ends_it(row):
    """w1 parks with a gate it asked decided and untold: the stage's next fresh session reads the decision in its
    brief, and the taking of its first prompt ends the gate."""
    st, c = row
    open_gate(st, SI, "state-change", MARKER, actor="worker:w1")
    decided(st, SI, "approved", MARKER)
    ret(st, SI, ending="parked")
    spawn(st, SI, worker_id="worker:w2")
    brief = c.inbox.brief(SI, "worker:w2")
    assert "APPROVED" in brief.decisions and [step for step, *_ in brief.told] == [MARKER]
    c.inbox.brief_sent(SI, "w2", True, brief)
    assert open_gates(st, None) == [] and st.verify()


def test_g4_a_decision_reaches_the_stage_it_is_for_and_no_session_running_aside(row):
    """G4: a decided gate of the row's own stage is read by no session aside, and a gate asked aside is read by that
    session alone, on its resume too."""
    st, c = row
    open_gate(st, SI, "state-change", MARKER, actor="worker:w1")
    decided(st, SI, "approved", MARKER)
    ret(st, SI, ending="parked")
    spawn(st, SI, worker_id="worker:w3", stage="aside")             # the records' session, aside
    open_gate(st, SI, "state-change", OTHER, actor="worker:w3")
    decided(st, SI, "approved", OTHER)
    assert [step for step, *_ in c.inbox.brief(SI, "worker:w3", aside=True).told] == [OTHER]
    assert [step for step, *_ in c.inbox.brief(SI, "worker:w1").told] == [MARKER]
    assert [step for step, *_ in c.inbox.brief(SI, "worker:w4", aside=True).told] == []
    ret(st, SI, ending="parked")                                     # w3's session ends; its gate stays its own
    assert [step for step, *_ in c.inbox.brief(SI, "worker:w4").told] == [MARKER]
    resumed = c.inbox.brief(SI, "worker:w3", aside=True)
    assert [step for step, *_ in resumed.told] == [OTHER]
    c.inbox.brief_sent(SI, "w3", True, resumed)
    assert [g["next_step"] for g in open_gates(st, None)] == [MARKER] and st.verify()


@pytest.mark.security
def test_g4_of_two_gates_one_decision_settled_each_is_told_whichever_a_read_told_first(row):
    """G4: one record approved both steps of a stage whose hand-back lapsed them. The read that tells one leaves the other to
    the row's next session, which reads it as it stands, once."""
    st, c = row
    for step in (MARKER, OTHER):
        open_gate(st, SI, "state-change", step, actor="worker:w1")
    decided(st, SI, "approved")
    at = st.state["last_seq"]
    ret(st, SI, ending="handback")
    assert open_gates(st, None) == []
    spawn(st, SI, worker_id="worker:w2")
    st.apply({"kind": "session.read", "scope_item": SI, "worker_id": "worker:w2", "upto": at, "told": {MARKER: at}}, actor="coordinator")
    brief = c.inbox.brief(SI, "worker:w2")
    assert [step for step, *_ in brief.told] == [OTHER] and "LAPSED" in brief.decisions and "APPROVED" not in brief.decisions
    c.inbox.brief_sent(SI, "w2", True, brief)
    assert c.inbox.brief(SI, "worker:w2").told == () and st.verify()
