"""Cut-and-tick for audit surfaces, placement and the pipeline driver: a coordinator restarted on the ledger cut
where the live one took a pass does the same, so nothing it decides by is kept beside the ledger."""
import asyncio
import random
from unittest.mock import patch

import pytest
from fixtures.coordinator import (
    coordinator,
    cut_coordinator,
    decide,
    idle_runtime,
    lab,
    open_gate,
    run_coordinator,
    tick_at,
    use_pod,
    written,
)
from fixtures.frozen import frozen_cfg
from fixtures.ledger_seed import as_worker, seed
from fixtures.pod import FakePod
from fixtures.tuned import tuned

from magi.coordinator import driver as DV
from magi.coordinator import seeding as SD
from magi.coordinator import tracking as TK
from magi.coordinator.loop import Coordinator
from magi.engagement.loader import add_scope_entry, edit_engagement, scope_entry_for
from magi.mcp.worker import DRIVER
from magi.state import EventStore


def _decided(evs: list[dict]) -> list[dict]:
    """The records `evs` without the journal's, which says some things once a run (`TargetState.told`)."""
    return [e for e in evs if e["kind"] != "journal"]


def _place(c: Coordinator) -> None:
    use_pod(c, FakePod(own=["10.0.1.9"]))
    tuned("coordinator.targets.PASS_MAX", 2)
    c.place_tick()


def _filed(c: Coordinator) -> None:
    """A record to cut at after an edit of engagement.yaml: a cut at the edit's own events can be refused
    (`plannercheck.replay.history_check`)."""
    c.store.apply({"kind": "journal", "category": "operator", "text": "edited"}, actor="operator")


def _compared(c: Coordinator, dest, take, **kw) -> list[dict]:
    """What `take` records on live coordinator `c`, held equal to what it records on one restarted on the cut
    there."""
    at = c.store.state["last_seq"]
    take(c)
    wrote = _decided(written(c.store.log.events(at), at))
    assert _decided(tick_at(c.eng_dir, dest, at, take, **kw).wrote) == wrote, at
    return wrote


def _rows(c: Coordinator) -> set[str]:
    return {r["scope_item"] for r in c.store.state["coverage"]}


def test_a_placement_pass_at_a_cut_places_what_the_live_one_places(tmp_path):
    """More new targets than a pass has room for: what one pass leaves over must not be lost to a restart."""
    placed = 0
    for n in range(3):
        rnd = random.Random(n)
        d = lab(tmp_path / f"live{n}")
        c = coordinator(d, idle_runtime())
        seed(c.store, "10.0.0.5")
        c.store.apply({"kind": "scope.rule", "host": "10.0.1.0/24", "action": "allow"}, actor="operator")
        for step in range(8):
            for _ in range(rnd.randrange(5)):
                host = rnd.choice(["10.0.0.5", *(f"10.0.1.{i}" for i in range(1, 14)), *(f"n{i}.lab" for i in range(3))])
                facts = [f"interface eth1=10.0.1.{rnd.randrange(1, 14)}/24|ip a"] if rnd.random() < 0.3 else []
                names = [f"n{rnd.randrange(3)}.lab"] if rnd.random() < 0.4 else []
                c.store.apply({"kind": "map.upsert_host", "host": host, "hostnames": names, "facts": facts},
                              actor="coordinator")
            placed += len(_compared(c, tmp_path / f"cut{n}-{step}", _place))
        assert "10.0.1.9" not in _rows(c)
        for _ in range(9):
            _place(c)
        before = c.store.state["last_seq"]
        c.reconcile()
        assert _decided(c.store.log.events(before)) == []          # nothing was left for the whole pass
        c.close()
    assert placed > 10


def test_a_placement_pass_decides_by_the_scope_its_ledger_records(tmp_path):
    """A host another process excluded after the coordinator last read engagement.yaml is no target of its next
    pass."""
    d = lab(tmp_path / "live")
    c = coordinator(d, idle_runtime())
    seed(c.store, "10.0.0.5")
    c.store.apply({"kind": "scope.rule", "host": "10.0.1.0/24", "action": "allow"}, actor="operator")
    _place(c)
    for host in ("10.0.1.4", "10.0.1.5"):
        c.store.apply({"kind": "map.upsert_host", "host": host}, actor="coordinator")
    with edit_engagement(d, c.store, cfg=frozen_cfg(), source="operator") as ed:
        add_scope_entry(ed.doc, scope_entry_for("10.0.1.5", "client's"), "out", work=ed.work)
    _filed(c)
    _compared(c, tmp_path / "cut", _place)
    assert _rows(c) == {"10.0.0.5", "10.0.1.4"}
    c.close()


@pytest.mark.parametrize("by", ["an edit of the file", "an approved gate"])
def test_a_network_that_joins_during_a_run_is_marked_for_its_scout_in_the_write_that_makes_it_a_row(tmp_path, by):
    """A process that died between the two would leave a network no scout maps."""
    d = lab(tmp_path / "live")
    c = coordinator(d, idle_runtime())
    seed(c.store, "10.0.0.5")
    _place(c)
    if by == "an approved gate":
        decide(c.store, "10.0.0.5", "approved", open_gate(c.store, "10.0.0.5", "new-host", "found it", host="10.0.8.0/24"))
    else:
        with edit_engagement(d, c.store, cfg=frozen_cfg(), source="operator") as ed:
            add_scope_entry(ed.doc, scope_entry_for("10.0.8.0/24", "late"), "in", work=ed.work)
    at = c.store.state["last_seq"]
    writes: list[int] = []                                    # the head after each write: where a process can end
    whole = EventStore._write

    def write(self, *a, **kw):
        done = whole(self, *a, **kw)
        writes.append(self.state["last_seq"])
        return done
    with patch.object(EventStore, "_write", write):
        run_coordinator(c, once=True)
    made = c.store.log.events(at, ("coverage.seed",))[0]["seq"]
    cut = cut_coordinator(d, tmp_path / "cut", next(at for at in writes if at >= made))      # the first head that holds the row
    assert cut.memory.m("10.0.8.0/24").kept.rescout
    cut.close()
    c.close()


def test_a_row_no_scout_binding_serves_waits_for_none_from_the_pass_that_finds_it_so(tmp_path, monkeypatch):
    c = coordinator(lab(tmp_path, hosts=("*.corp.lab",)), idle_runtime())
    SD.seed(c)
    assert TK.pending(c) == {"*.corp.lab": "scout"}
    monkeypatch.setattr(c.capacity, "pick", lambda role, **_k: None)
    assert asyncio.run(SD.track_stage(c)) is False
    assert TK.pending(c) == {}
    c.close()


def test_a_run_its_session_left_is_followed_at_the_next_pass_as_after_a_restart_and_none_once_it_ended(tmp_path):
    """While the session works the run is its own."""
    c = coordinator(lab(tmp_path / "live"), idle_runtime())
    seed(c.store, "10.0.0.5")

    async def followed(c: Coordinator) -> list[str]:
        DV.sweep(c)
        tasks = {k: t for k, t in c.workers.items() if k.startswith(DV.KEY)}
        for t in tasks.values():
            t.cancel()
        await asyncio.gather(*tasks.values(), return_exceptions=True)
        return sorted(tasks)

    run = {"kind": "pipeline.run", "scope_item": "10.0.0.5", "pipeline": "int-sweep", "seed": "10.0.0.0/24",
           "job": "j1"}

    def session(status: str) -> None:
        c.store.runs.upsert_session(worker_id="scout-1", role="scout", binding="b", session_id="x", status=status,
                                    scope_item="10.0.0.5")

    def at_cut(name: str) -> list[str]:
        cut = cut_coordinator(c.eng_dir, tmp_path / name, c.store.state["last_seq"])
        try:
            return asyncio.run(followed(cut))
        finally:
            cut.close()

    assert asyncio.run(followed(c)) == []
    session("working")
    as_worker(c.store, run | {"status": "started"}, "worker:scout-1")
    assert asyncio.run(followed(c)) == [] and not DV.driving(c)
    session("handback")
    assert at_cut("cut1") == [DV.KEY + "j1"]
    assert asyncio.run(followed(c)) == [DV.KEY + "j1"]
    c.store.apply(run | {"status": "ended", "exit": 0}, actor=DRIVER)
    c.effects.tried.clear()
    assert asyncio.run(followed(c)) == at_cut("cut2") == []
    c.close()
