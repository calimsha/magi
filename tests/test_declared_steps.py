"""The declarations of the pass's steps (`coordinator/passes.py`), held to what each step reads: a part of the ledger, a
file, a setting or the clock it reads and does not declare is a pass that skips it on an old answer. And the research
booking, which the declaration keeps from every quiet pass, books at the pass one that is asked each time books at."""
import random
import shutil
from pathlib import Path

import pytest
from fixtures import ledger_random as LR
from fixtures.coordinator import code_audit, coordinator, idle_runtime, lab
from fixtures.declared import CLOCK, FILES, STEPS, recorded
from fixtures.ledger_seed import (
    REPO,
    audited,
    cve_fact,
    host_lead,
    looked,
    product_facet,
    ret,
    session_says,
    spawn,
    stamp_of,
)
from fixtures.ledger_seed import seed as seed_rows
from fixtures.owed_ledgers import in_phase, random_ledger, scale_ledger
from fixtures.runtime import fake_hub  # noqa: F401  (autouse: an in-memory hub serves the tools)
from fixtures.tuned import tuned

from magi.coordinator import admission as AD
from magi.coordinator import driver as DV
from magi.coordinator import helpers as H
from magi.coordinator import passes as PS
from magi.state import EventStore, Refused
from magi.state import facets as FC
from magi.state import gates as GT
from magi.state import goals as GL
from magi.state import helpers as HS

PHASES = (GL.WORKING, GL.SETTLING, GL.FINISHING)


def _worked(d: Path) -> Path:
    """Engagement `d` with a row whose stage named a facet of each closer and left them with no record on them, a cve
    booking among them that came back with nothing researched, a product looked up, a lead that has no row yet, and an account
    that a link of the chain gave."""
    si = "10.7.0.1"
    with EventStore(d) as s:
        seed_rows(s, si)
        for n, closes in enumerate(({"closes": {"fact": "check-0", "shape": "text"}, "subject": {"per": "row"}}, {},
                                    {"closes": {"record": "research"}})):
            s.apply({"kind": "facet.open", "scope_item": si, "declared": f"lab-methodology/check-{n}",
                     "subject": {"per": "product", "key": f"p{n}", "label": f"p{n}"}, **closes,
                     "title": f"check {n}", "phase": "recon", "do": f"settle check {n}", "skill": "lab-methodology",
                     "digest": "a" * 8})
        for run in ("int-ports", "int-detect"):
            s.apply({"kind": "facet.open", "scope_item": si, "declared": f"lab-methodology/of-{run}",
                     "subject": {"per": "row"}, "closes": {"record": "ports-versioned"}, "run": run, "title": run,
                     "phase": "recon", "do": "read the run", "skill": "lab-methodology", "digest": "c" * 8},
                    actor="coordinator")
        s.apply({"kind": "pipeline.run", "scope_item": si, "pipeline": "int-detect", "seed": f"{si}/32",
                 "status": "refused", "reason": "refused by a policy since changed"}, actor="coordinator")
        s.apply({"kind": "pipeline.run", "scope_item": si, "pipeline": "int-ports", "seed": f"{si}/32", "status": "ended",
                 "exit": 0, "unreached": ["web.archive.org"]}, actor="coordinator")
        facets = [f["id"] for f in FC.of(FC.row_of(s.state, si))]
        spawn(s, si, worker_id="worker:left", stage="unwritten", facets=facets)
        s.apply({"kind": "scope.add", "section": "in", "entry_kind": "host", "value": si, "source": "operator"})
        link = {"kind": "chainlink", "from": "outside", "to": si, "via": "a flaw", "status": "confirmed"}
        s.apply_many([link, {**session_says("runs", si, accounts=["svc"]), "link": ("outside", si, "a flaw")}], actor="worker:left",
                     stamp=stamp_of(s, "worker:left"))
        ret(s, si, ending="handback")
        s.apply({"kind": "helper.spawn", "role": "cve", "scope_item": si,
                 "asked": {"task": "look it up", "facets": HS.listed(FC.open_research(s.state, si))}}, actor="coordinator")
        s.apply({"kind": "helper.return", "id": f"{si}|cve-1", "scope_item": si, "ending": "handback", "cause": "work",
                 "summary": "nothing"}, actor="coordinator")
        looked(s, si, [product_facet(s, si, "nginx 1.26.2")], cve_fact(si, "CVE-2026-1000"))
        host_lead(s, si, "/login?user")
    return d


def _landed(root: Path) -> Path:
    """A code audit whose repository's scout landed."""
    d = code_audit(root)
    with EventStore(d) as s:
        audited(s, REPO)
        s.apply({"kind": "coverage.scouted", "scope_item": REPO, "proposed": {"path-handling": "path sinks: 2"}},
                actor="coordinator")
    return d


@pytest.fixture(scope="module")
def ledgers(tmp_path_factory) -> list[Path]:
    """The scale tests' engagement, a random one of a client's and of a lab's, and a code audit, each in every phase
    of a run."""
    root = tmp_path_factory.mktemp("declared")
    built = [*map(_worked, (scale_ledger(root), random_ledger(root / "client", 1),
                            random_ledger(root / "lab", 2, type_="lab"))), _landed(root / "audit")]
    return [in_phase(d, root / f"{n}-{phase}", phase) for n, d in enumerate(built) for phase in PHASES]


def _copy(d: Path, to: Path) -> Path:
    return shutil.copytree(d, to / d.name)


@pytest.mark.parametrize("name", STEPS)
def test_a_step_declares_everything_it_reads(ledgers, tmp_path, monkeypatch, name):
    """A part it names as read `aside` is one it does read: none is left there that no ledger shows."""
    monkeypatch.setattr(H, "start_booked", lambda c, st: None)
    monkeypatch.setattr(DV, "driven", lambda c, key, si, a: None)
    read: set[str] = set()
    for d in ledgers:
        c = coordinator(_copy(d, tmp_path), idle_runtime())
        tuned("coordinator.stages.STALL_STAGES", 1)               # a stage that named a facet and left it is a stall
        parts, undeclared, others = recorded(c, name)
        c.effects.works.clear()
        c.close()
        read |= parts
        assert (undeclared, others) == (set(), set()), d.name
    assert STEPS[name][0].aside.keys() <= read


def test_the_recorder_sees_a_part_a_setting_a_file_and_the_clock_a_step_leaves_out(ledgers, tmp_path, monkeypatch):
    """Caught otherwise: a test of the declarations that passes on a step it does not see read."""
    c = coordinator(_copy(ledgers[0], tmp_path), idle_runtime())
    bare = PS.Declared(frozenset({"coverage"}))

    def ask(seen) -> None:
        def read(lent, _moved) -> None:
            _ = lent.st["helpers"], lent.mp.tables.hosts(), lent.store.projected(GT.HISTORY), lent.now
            _ = lent.store.log.last("handler.spawn"), seen.cfg, Path(__file__).stat()
        seen.steps.run(bare, read)
    monkeypatch.setitem(STEPS, "bare", (bare, ask))
    _, undeclared, others = recorded(c, "bare")
    c.close()
    assert undeclared == {"helpers", "hosts", GT.HISTORY, "handler.spawn"} and others == {"cfg", CLOCK, FILES}


def _applied(s: EventStore, rnd: random.Random, i: int) -> None:
    """One random record of a row's products, bookings, holds or close, as its writer makes it; one the store refuses
    is none."""
    si, pick = rnd.choice(LR.ROWS), rnd.random()
    gates = [g["handler"] for g in s.state["gates"]["open"]]
    if pick < 0.35:
        p = f"p{rnd.randrange(40)}"                              # a product several rows come to name
        ev, actor = {"kind": "facet.open", "scope_item": si, "declared": "cve-research/advisory-lookup",
                     "subject": {"per": "product", "key": p, "label": p}, "closes": {"record": "research"},
                     "title": "advisories", "phase": "recon", "do": "look it up", "skill": "cve-research",
                     "digest": "b" * 8}, "coordinator"
    elif pick < 0.45:
        ev, actor = {"kind": "gate.open", "scope_item": si, "gate_kind": "operator", "next_step": f"hold {i}"}, None
    elif pick < 0.55 and gates:
        ev, actor = {"kind": "gate.close", "scope_item": rnd.choice(gates)}, None
    elif pick < 0.6:
        ev, actor = {"kind": "coverage.set", "scope_item": si, "state": "deferred", "note": "later"}, "operator"
    elif pick < 0.7:
        ev, actor = {"kind": "coverage.set", "scope_item": si, "state": "untouched", "note": "now"}, "operator"
    else:
        ev, actor = LR._helper(s, rnd, i)
    try:
        s.apply(ev, actor=actor, stamp=stamp_of(s, actor))
    except Refused:
        pass


@pytest.mark.parametrize("seed", range(4))
def test_the_research_is_booked_at_the_pass_one_asked_every_time_books_it(tmp_path, monkeypatch, seed):
    """Two coordinators take the same random records: one goes by the declaration, the other reads the whole ledger at
    every pass. A hold, a chain with no binding and the retry count change with nothing recorded."""
    monkeypatch.setattr(H, "start_booked", lambda c, st: None)
    monkeypatch.setattr(DV, "driven", lambda c, key, si, a: None)
    held, chainless = False, False
    monkeypatch.setattr(AD, "refusal", lambda c, start: AD.Refusal(None, "held") if held else None)
    monkeypatch.setattr(H, "_chainless", lambda c, si, role: "no binding" if chainless else None)
    d = lab(tmp_path / "base", hosts=LR.ROWS)
    seed_rows(d, *LR.ROWS)
    runs = [coordinator(_copy(d, tmp_path / name), idle_runtime()) for name in ("declared", "asked")]
    rnd = random.Random(f"passes {seed}")
    read, booked = 0, [list[tuple[int, str]]() for _ in runs]
    real = H._research_owed

    def owed(c, st):
        nonlocal read
        read += c is runs[0]
        return real(c, st)
    monkeypatch.setattr(H, "_research_owed", owed)
    for n in range(150):
        held, chainless = n % 7 in (1, 2), n % 11 in (3, 4)
        retries, moves, draw = rnd.choice((0, 1, 2)) if n % 25 == 24 else None, rnd.random() < 0.6, rnd.random()
        for c, books in zip(runs, booked, strict=True):
            if retries is not None:
                tuned("coordinator.policy.RETRIES", retries)
            if moves:
                _applied(c.store, random.Random(f"{seed} {n} {draw}"), n)
            if c is runs[1]:
                c.steps.whole()
            at = c.store.head()[1]
            c.steps.begin()
            H.book_research(c)
            books += [(n, e["scope_item"]) for e in c.store.log.events(at, ("helper.spawn",))]
    owes = [sum(map(len, (FC.open_research(c.store.state, si) for si in LR.ROWS))) for c in runs]
    for c in runs:
        c.close()
    assert booked[0] == booked[1] and len(booked[0]) >= 3 and owes[0] == owes[1]
    assert read < 120                                           # the quiet passes read nothing
