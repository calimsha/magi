"""The inbox against the ledger's reference model (`fixtures.ledger_model`) over random runs (`test_inbox.Run`).
After each step the ledger's records are folded into the model, and the two are compared on what the projection
holds, the gates, what each session can read, the verdicts its cursor passed, which rows are due and the holds."""
from __future__ import annotations

import copy
from collections.abc import Iterator

import pytest
from fixtures import ledger_model as LM
from test_inbox import S2, SI, TRACK, Run, Step

from magi.state import gates as GT
from magi.state import holds as HD
from magi.state import inbox as IB
from magi.state import kinds as K
from magi.state import tracks as TR
from magi.state.fold import projection as PR
from magi.state.intel import CHANGES
from magi.state.steers import PLANNER_SESSION

SEEDS, STEPS = range(1, 13), 80
ON: frozenset[str] = frozenset({"F1", "F2", "R5", "15", "20"})    # the tags whose comparisons are asserted
HOLDS: dict[str, str] = {HD.STOP: "stop", HD.FINISH: "finish", HD.GOALS: "goals", HD.WINDOW: "window",
                         HD.SPEND: "spend"}                       # each hold of the code by its name in the model


def _window(s: Step, e: dict) -> bool:
    """Whether setting `e` of step `s` leaves the testing window held: it closes it, or the other cause still does."""
    other = {"roe.window": "blackout", "roe.blackout": "window closed"}[e["key"]]
    return bool(e["value"]) or other in s.info["causes"]


def _mirror(s: Step) -> list[LM.Event]:
    """Step `s`'s records as the model's events, one for each so that the positions agree."""
    out: list[LM.Event] = []
    for e in s.wrote:
        kind, row = e["kind"], e.get("scope_item")
        if kind == "steer":
            out.append({"kind": "steer", "row": row, "actor": e["actor"]})
        elif kind == "handler.spawn":
            out.append({"kind": "spawn", "row": row, "worker": e["worker_id"], "begins": s.info["begins"],
                        "aside": e.get("stage") == "aside"})
        elif kind == "handler.return":
            out.append({"kind": "return", "row": row, "ending": e.get("ending") or "handback"})
        elif kind == "gate.close" and e.get("reason"):    # the end of the stage or the row, which the model derives
            out.append({"kind": "fact"})
        elif kind in LM.GATES:          # an opening the store stamped with its stage's marker lapses with that stage
            out.append({"kind": kind, "row": row, "step": e["next_step"], "by": e["actor"],
                        **({"lapses": True} if kind == "gate.open" and e.get("stage") is not None else {})})
        elif kind == "finding.review" and e.get("worker_id"):
            out.append({"kind": "feedback", "row": row, "worker": e["worker_id"]})
        elif kind == "coverage.review" and e["verdict"] == "reject":
            out.append({"kind": "feedback", "row": row})
        elif kind == "notice":
            out.append({"kind": "notice", "actor": e["actor"], "hold": HOLDS[e["about"]]})
        elif kind in ("run.stop", "finish"):              # a stop's and a finish's record is its notice and its hold
            out.append({"kind": "notice", "actor": e["actor"], "own": True, "hold": HOLDS[kind]})
        elif kind in ("run.end", "finish.withdraw"):
            out.append({"kind": "release", "name": "stop" if kind == "run.end" else "finish"})
        elif kind in ("goal.met", "goal.set"):
            out.append({"kind": "hold" if kind == "goal.met" else "release", "name": "goals"})
        elif kind == "setting.set" and e["key"].startswith("roe."):
            out.append({"kind": "hold" if _window(s, e) else "release", "name": "window"})
        elif kind == "setting.set" and e["key"] == "budgets.max_cost_usd":
            out.append({"kind": "hold" if e["value"] else "release", "name": "spend"})
        elif kind == "setting.set" and e["key"] == PLANNER_SESSION:
            out.append({"kind": "directs", "on": e["value"] == "direct"})
        elif kind in CHANGES:
            out.append({"kind": "intel", "by": e["actor"], "on": e.get("host") or TR.host_of(row or "")})
        elif kind in K.tagged(K.INTEL):
            at = row or e.get("found_on")
            out.append({"kind": "intel", "by": e["actor"], "lead": kind == "lead.add", **({"row": at} if at else {}),
                        **({"stamp": e["stamp"]["row"]} if e.get("stamp") else {})})
        elif kind == "session.read":
            out.append({"kind": "read", "row": row, "worker": e["worker_id"], "upto": e["upto"],
                        "told": list((e.get("told") or {}).values())})
        elif kind == "coverage.tracks":
            out.append({"kind": "track", "row": TRACK, "parent": S2})
        else:
            out.append({"kind": "fact"})
        out[-1].setdefault("actor", e.get("actor"))
    return out


class Tagged:
    """The comparisons of one step: an untagged one, or one whose tag is on, is asserted; else its tag is kept in
    `off`."""

    def __init__(self, on: frozenset[str]) -> None:
        self.on, self.off = on, set()

    def check(self, tag: str | None, ok: bool, *why: object) -> None:
        if tag is None or tag in self.on:
            assert ok, why
        elif not ok:
            self.off.add(tag)


def _agree(m: LM.Head, run: Run, s: Step, t: Tagged) -> None:
    st, c = run.st, run.c
    p = PR.PROJECTIONS[IB.INBOX]
    assert isinstance(p, PR.Table)
    stored = st._reading(lambda conn: PR.contents(conn, p))
    items = [IB.Item(seq, kind, (to, name), *rest) for seq, kind, to, name, *rest in stored["p_inbox"]]
    code = {it.seq: ("notice" if it.kind in IB.NOTICES else it.kind, it.to, it.actor, it.stage) for it in items}
    model = {at: (r.kind, r.to, r.by, next((x[2] for x in r.of if x[0] == "stage"), None))
             for at, r in m.stream.items()}
    t.check("R5", code == model, s, {(k, v) for k, v in code.items() ^ model.items()})
    held = HD.held(st, c.now())
    t.check("20", {HOLDS[h] for h in held} == LM.held(m), s, held)
    t.check("20", {a: HD.refuses(held, a) is not None for a in HD.Asker}
            == {a: LM.refuses(LM.held(m), a.name.lower()) for a in HD.Asker}, s, held)
    assert {GT.identity(g): g["status"] in GT.DECIDED for g in GT.of(st.state)} == \
        {k: g.status == "decided" for k, g in m.gates.items() if g.status not in ("lapsed", "ended")}, s
    for row in (SI, S2, *((TRACK,) if TRACK in m.rows else ())):
        if not TR.track_rows(st.state, row):
            h = next((x for x in st.state.get("handlers") or () if x["scope_item"] == row), None)
            with st.pinned():
                due = IB.due(st.state, st, row, held) or IB.unfinished(h)
            t.check("15", HD.withholds(held) or due == LM.due(m, row), s, row)     # under a hold no start asks it
        worker = (m.rows[row].worker if row in m.rows else None)
        sessions = {None, worker, *(r.to[1] for r in m.stream.values() if r.kind == IB.FEEDBACK and r.to[0] == "session"
                                    and m.workers.get(r.to[1]) == row),
                    *(g.to[1] for k, g in m.gates.items() if k[0] == row and g.to[0] == "session")}
        for w in sessions - {None}:
            with st.pinned():
                passed = IB.read_by(st.state, st.projected(IB.INBOX), row, w, IB.FEEDBACK)
            want = {at for at, r in m.stream.items() if r.kind == IB.FEEDBACK and r.to == ("session", w)
                    and LM.told(m, r, row)}
            t.check(None, {it.seq for it in passed} == want, s, row, w)
        for w in sessions:
            for aside, (stream, gates) in _starts(m, row, w):
                brief = c.inbox.brief(row, w, aside=aside)
                shown = [it.seq for it in brief.read.items]
                read = [r.at for r in stream]
                why = (s, row, w, aside)
                t.check("R5", shown == read, *why)
                t.check("F1", sorted((row, step) for step, *_ in brief.told) == gates, *why)


def _starts(m: LM.Head, row: str, w: str | None) -> Iterator[tuple[bool, tuple[list, list]]]:
    """The starts session `w` of `row` can go on with, each as (runs aside, what the model reads for it); a stage's
    start is recorded before its session reads, so it is already the one in course."""
    r = m.rows[row]
    if r.aside and w == r.aside_worker:
        head = copy.deepcopy(m)
        head.fold({"kind": "spawn", "row": row, "worker": w, "aside": True})
        yield True, LM.read(head, row, w)
    elif r.course:
        yield False, LM.read(m, row, w, False)


def _drive(tmp_path, seed_: int, on: frozenset[str]) -> set[str]:
    """One random run with the comparisons of `on` asserted; the tags whose comparisons failed."""
    run, m, t = Run(tmp_path, seed_), LM.Head(), Tagged(on)
    m.at = run.st.state["last_seq"]
    for _ in range(STEPS):
        s = run.step()
        for e in _mirror(s):
            m.fold(e)
        assert m.at == run.st.state["last_seq"], s
        _agree(m, run, s, t)
    assert run.st.verify()
    run.close()
    return t.off


@pytest.mark.security
@pytest.mark.parametrize("seed_", SEEDS)
def test_the_inbox_reads_what_its_model_reads(tmp_path, seed_):
    """I3: over a random run each session reads the records addressed to it, to its row or to the rows above it, while
    what each lives for stands, and none it wrote: the ones its model reads."""
    _drive(tmp_path, seed_, ON)
