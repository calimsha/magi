"""The pass (`Coordinator.tick`) over seeded ledgers, with sessions that start nothing. Asserted (`docs/security.md`
I2, R1): no step of a tick fails, every control record carries the holder's grant, a tick is a function of the
ledger (a coordinator restarted on the ledger cut where it began takes the same one), a tick with nothing new
writes nothing, the records are admitted by the kinds table and the ledger replays to its snapshot."""
from __future__ import annotations

import asyncio
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from fixtures.coordinator import (
    capture_log,
    coordinator,
    decide,
    idle_runtime,
    lab,
    submit_live,
    tick_at,
    ticked,
    written,
)
from fixtures.engyaml import edit_doc
from fixtures.ledger_seed import seed
from fixtures.paths import R5, R6, R7, head, recorded, replays, seeded_root, unadmitted

from magi.coordinator.loop import Coordinator
from magi.state import kinds as K
from magi.state import store as S
from magi.state.gates import hold_gate

TICKS = 2            # the first decides what the ledger asks; the second, with nothing new, writes nothing


def _empty(tmp_path: Path) -> Path:
    """An engagement scoping two hosts, its ledger holding nothing but its start."""
    return lab(tmp_path, hosts=(R5, R6))


def _gates(tmp_path: Path) -> Path:
    """Three rows: R5 asks a state-change gate, R6 a noise gate the operator approved, R7 an operator question."""
    d = lab(tmp_path, hosts=(R5, R6, R7))
    with seed(d, R5, R6, R7) as s:
        s.apply({"kind": "gate.open", "scope_item": R5, "gate_kind": "state-change", "next_step": "write marker"})
        s.apply({"kind": "gate.open", "scope_item": R6, "gate_kind": "noise", "next_step": "a request loop",
                 "facts": {"burst": ["/login"]}})
        s.apply({"kind": "gate.open", "scope_item": R7, "gate_kind": "operator", "next_step": "which profile?"})
    decide(d, R6, "approved", "a request loop")
    return d


def _requests(tmp_path: Path) -> Path:
    """Two rows and the operator's asks recorded while no run admitted them: a gate's decision, a deferral, a hold."""
    d = lab(tmp_path, hosts=(R5, R6))
    with seed(d, R5, R6) as s:
        s.apply({"kind": "gate.open", "scope_item": R5, "gate_kind": "state-change", "next_step": "write marker"})
        s.apply({"kind": "request", "events": [{"kind": "coverage.set", "scope_item": R6, "state": "deferred"}],
                 "word": f"/defer {R6}"}, actor="operator")
        s.apply({"kind": "request", "events": [hold_gate(R5)], "word": f"/hold {R5}"}, actor="operator")
    decide(d, R5, "denied", "write marker")
    return d


def _held(tmp_path: Path) -> Path:
    """Two rows, R5 held by the operator's `/hold` with no run live (admitted by the command itself)."""
    d = lab(tmp_path, hosts=(R5, R6))
    seed(d, R5, R6).close()
    submit_live(d, {"cmd": "hold", "target": R5})
    return d


def _seeded(tmp_path: Path) -> Path:
    """The engagement every registry command is checked on (`fixtures.paths.seeded_root`), but its provided
    credential, whose file a cut of the ledger does not carry."""
    d = seeded_root(tmp_path / "engagements")
    with edit_doc(d) as doc:
        doc["roe"]["provided_credentials"] = []
    return d


SHAPES: dict[str, Callable[[Path], Path]] = {"empty": _empty, "gates": _gates, "requests": _requests,
                                             "held": _held, "seeded": _seeded}


def _tick(c: Coordinator) -> str:
    """What a pass of `c` says, the next one's where it took a look at the pod, as a coordinator's first does."""
    at = c.looked
    said = asyncio.run(ticked(c))
    return said if c.looked == at else asyncio.run(ticked(c))


class _Writes:
    """Each write the store is asked for while installed: its control kinds and whether it carried the grant in force
    on its ledger."""

    def __init__(self, monkeypatch) -> None:
        self.ungranted: list[list[str]] = []
        write = S.EventStore._write

        def watched(store, events, actor, wait, at, grant, *args, **kw):
            events = list(events)
            control = sorted({str(getattr(e, "kind", None) or e.get("kind")) for e in events} & K.granted())
            if control and (grant is None or grant is not S._GRANTS.get(store._file)):
                self.ungranted.append(control)
            return write(store, events, actor, wait, at, grant, *args, **kw)
        monkeypatch.setattr(S.EventStore, "_write", watched)


@pytest.mark.parametrize("shape", sorted(SHAPES))
def test_each_tick_completes_under_the_grant_as_a_function_of_the_ledger_and_settles(tmp_path, monkeypatch, shape):
    async def in_turn(f, *args, **kw):          # the rows' runs go at the same time: on threads, in no fixed order
        return f(*args, **kw)
    monkeypatch.setattr(asyncio, "to_thread", in_turn)
    d = SHAPES[shape](tmp_path / "live")
    writes = _Writes(monkeypatch)
    c = coordinator(d, idle_runtime(), max_spawns=0)
    log = capture_log(c)
    took: list[tuple[int, list[dict], Any]] = []
    first = head(d)
    try:
        for _ in range(TICKS):
            at = c.store.state["last_seq"]
            said = _tick(c)
            took.append((at, written(c.store.log.events(at), at), said))
    finally:
        c.close()
    assert [line for line in log if "the next pass retries" in line] == []
    assert writes.ungranted == []
    assert [wrote for _, wrote, _ in took[1:]] == [[]] * (TICKS - 1), "a tick with nothing new wrote"
    assert unadmitted(recorded(d, first)) == []
    for n, (at, wrote, said) in enumerate(took):
        cut = tick_at(d, tmp_path / f"cut{n}", at, _tick, max_spawns=0)
        assert (cut.wrote, cut.said) == (wrote, said), (n, at)
    assert writes.ungranted == []
    assert replays(d.parent) == []
