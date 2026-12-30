"""A turn of the planner's session and a heal probe return what they came to and the pass records it: a run killed at
any point of a turn answers each message of the operator once and reads each waking record, and the work itself
writes no control. Real one-shot turns on a scripted backend, the real ledger, no model."""
from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

import pytest
from fixtures.assistant import ScriptedRt, called
from fixtures.coordinator import (
    CLEAN,
    SI,
    FakeRuntime,
    coordinator,
    handler_script,
    hold_role,
    idle_runtime,
    lab,
    run_until,
    shadow_coordinator,
    turn_settled,
)
from fixtures.kill import kills
from fixtures.ledger_seed import seed
from fixtures.runtime import fake_hub  # noqa: F401  (autouse: an in-memory hub serves the tools)

from magi.coordinator import turns as TU
from magi.coordinator.loop import Coordinator
from magi.coordinator.planner import LlmPlanner
from magi.engagement import threads as TH
from magi.runtime.base import DriverError
from magi.state import EventStore
from magi.state import kinds as K
from magi.state import wakes as W

ASKED = "what should run next?"


def _log(d: Path, *kinds: str) -> list[dict]:
    with EventStore(d, readonly=True) as st:
        return st.log.events(0, list(kinds))


def _answers(d: Path, mid: str) -> list[dict]:
    """The turns of the planner's thread that answered message `mid`."""
    return [r for r in TH.records(d, TH.PLANNER) if r["role"] == "planner" and r["state"] == "done"
            and mid in (r.get("said") or ())]


def _run(d: Path, planner_rt: ScriptedRt, read_to: int) -> str:
    """A run over `d` with the planner's session in shadow whose handler hands back once no message waits, no turn
    runs and a recorded one read the ledger up to `read_to`."""
    rt = FakeRuntime(handler_script(CLEAN)[0])
    held = hold_role(rt, "handler")

    def read() -> bool:
        recs = TH.records(d, TH.PLANNER)
        return (not TH.waiting(recs) and not any(r.get("state") == "pending" for r in recs)
                and any(t["read_to"] >= read_to for t in _log(d, W.TURN)))

    async def go() -> str:
        run = await run_until(shadow_coordinator(d, LlmPlanner(planner_rt, d), rt), read)
        held.set()
        return await asyncio.wait_for(run, 20)
    return asyncio.run(go())


def _asked(tmp_path: Path) -> tuple[Path, str, int]:
    """(A lab with a waking record and a message of the operator's no turn took; the message's id; the head)."""
    d = lab(tmp_path / "live")
    with seed(d, SI) as st:
        mid = (TU.take(d, ASKED) or {})["id"]
        return d, mid, st.state["last_seq"]


def test_a_run_killed_at_any_point_of_a_turn_answers_the_message_once_and_its_reading_is_lost_or_whole(tmp_path):
    """The first binding fails and the next answers. The hop and the turn's record are one write, so no kill leaves
    one without the other or leaves the message taken and never answered."""
    d, mid, head = _asked(tmp_path)

    def replies() -> ScriptedRt:
        return ScriptedRt({"opus": DriverError("the backend went away")})
    live = kills(d, tmp_path, lambda: _run(d, replies(), head))
    after = [k.after for k in live]
    [turned] = [i for i, name in enumerate(after) if W.TURN in name]
    assert after[turned] == f"hop+{W.TURN}" and {"usage", "turn ended"} <= set(after[:turned])
    assert len(_answers(d, mid)) == 1
    for k in live[:turned + 1]:
        assert _run(k.dir, replies(), head) == "done", k.after
        assert len(_answers(k.dir, mid)) == 1, k.after
        turns = _log(k.dir, W.TURN)
        assert len([m for t in turns for m in t["messages"]]) <= 1, k.after
        assert max(t["read_to"] for t in turns) >= head, k.after
        assert {t["seq"] - 1 for t in turns} <= {h["seq"] for h in _log(k.dir, "hop")}, k.after


def test_a_wake_killed_before_its_turn_is_recorded_opens_that_turn_again_once(tmp_path):
    """The run's own records wake the planner. Killed as the turn ended, before the pass recorded it, the ledger owes
    the wake still: the next run reads the same records again from the same position, once."""
    d = lab(tmp_path / "live")
    with seed(d, SI) as st:
        head = st.state["last_seq"]
    live = kills(d, tmp_path, lambda: _run(d, ScriptedRt(), head))
    ended = next(k for k in live if k.after == "turn ended")
    assert _log(ended.dir, W.TURN) == []
    rt = ScriptedRt()
    assert _run(ended.dir, rt, head) == "done"
    assert [f"\n#{head} " in text for text in rt.texts if "THE LEDGER SINCE YOU LAST READ" in text].count(True) == 1
    assert next(t for t in _log(ended.dir, W.TURN))["read_to"] >= head


@pytest.mark.parametrize("message", [True, False])
def test_the_work_of_a_turn_records_no_control(tmp_path, monkeypatch, message):
    """A turn whose first binding fails and whose next reads a tool and answers: its task writes only what the
    planner's own tools record; the hop and the turn's record are written by the pass that settled it."""
    d = lab(tmp_path)
    seed(d, SI).close()
    if message:
        TU.take(d, ASKED)
    wrote: dict[str, set[str]] = {}
    apply = EventStore._apply_locked

    def noted(self: EventStore, evs: list[Any], *a: Any, **kw: Any) -> Any:
        name = t.get_name() if (t := asyncio.current_task()) else ""
        wrote.setdefault(name, set()).update(ev.kind for ev in evs)
        return apply(self, evs, *a, **kw)

    seen: list[str] = []
    step = called(("ledger_view", {"lens": "brief"}), seen=seen, answer="Answered.")
    c = shadow_coordinator(d, LlmPlanner(ScriptedRt({"opus": DriverError("gone"), "mistral-large": step}), d))
    monkeypatch.setattr(EventStore, "_apply_locked", noted)

    async def go() -> None:
        c.wake_planner()
        await turn_settled(c)
    try:
        asyncio.run(go())
    finally:
        c.close()
    assert len(seen) == 1 and not seen[0].startswith(("REFUSED", "ERROR")), seen
    assert not [k for k in wrote.get("planner", ()) if K.KINDS[k].cls == K.CONTROL], wrote
    assert {"hop", W.TURN} <= set().union(*(kinds for name, kinds in wrote.items() if name != "planner"))
    assert [(h["from_binding"], h["binding"]) for h in _log(d, "hop")] == [("opus", "mistral-large")]


def test_no_turn_starts_while_the_last_one_waits_for_its_record(tmp_path):
    """A turn ended and the pass has not settled it: neither the beat nor a pass's planner step starts another on the
    position that turn already read."""
    d, _mid, _head = _asked(tmp_path)
    rt = ScriptedRt()
    c = shadow_coordinator(d, LlmPlanner(rt, d))

    async def go() -> None:
        c.wake_planner()
        await asyncio.wait({c.effects.works["planner"].task})
        TU.take(d, "and then?")
        c.poll_commands()
        c.wake_planner()
        assert len(rt.calls) == 1 and not _log(d, W.TURN)
        await turn_settled(c)
        c.poll_commands()
        await turn_settled(c)
    try:
        asyncio.run(go())
    finally:
        c.close()
    assert len(rt.calls) == 2 and rt.calls[1] == ("opus", "sess-1") and len(_log(d, W.TURN)) == 2


def _probed(c: Coordinator) -> None:
    c.capacity._failed = {"opus": ("2020-01-01T00:00:00Z", 1)}
    c.capacity._wanted = {"opus"}
    c._heal()


def test_a_heal_probe_that_ended_is_not_started_again_before_the_pass_took_its_outcome(tmp_path):
    """Until the pass settles an ended probe the binding counts as probing. A cancelled probe leaves the
    binding to be probed again."""
    probes: list[str] = []

    async def passes(binding: str) -> bool:
        probes.append(binding)
        return True
    c = coordinator(lab(tmp_path), idle_runtime(), heal_probe=passes)

    async def go() -> None:
        _probed(c)
        await asyncio.wait({c.effects.works["heal:opus"].task})
        _probed(c)
        assert probes == ["opus"] and "opus" in c.capacity.probing
        await c.effects.drain(0)
        assert not c.capacity.probing and c.capacity.conform["opus"] == "ok" and not c.capacity.inflight
        _probed(c)
        c.effects.works["heal:opus"].task.cancel()
        await asyncio.wait({c.effects.works["heal:opus"].task})
        await c.effects.drain(0)
        assert not c.capacity.probing and not c.capacity.inflight
        _probed(c)
        await asyncio.wait({c.effects.works["heal:opus"].task})
        assert probes == ["opus", "opus"]
    try:
        asyncio.run(go())
    finally:
        c.close()
