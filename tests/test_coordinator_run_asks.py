"""The run's asks on its goals (`coordinator/gate_kinds.py`: STANDSTILL, GOALS): a run that cannot go on puts its
standstill to the operator, and unconfirmed goals are put at one ask before the seed."""
import asyncio

from fixtures.commands import operator_ctx
from fixtures.coordinator import (
    CLEAN,
    DELIV,
    FakeRuntime,
    coordinator,
    handler_script,
    lab,
    roles_of,
)
from fixtures.engyaml import amend_engagement

from magi.commands import execute
from magi.coordinator import gate_kinds as GK
from magi.state import EventStore
from magi.state import gates as GT

SI = "10.0.0.5"


def _asks(d, kind: GK.Kind, status: str | None = None) -> list[dict]:
    with EventStore(d) as s:
        return [g for g in GT.of(s.state, "coordinator", status=status) if kind.of(g)]


def _openings(d, kind: GK.Kind) -> list[dict]:
    with EventStore(d) as s:
        return [e for e in s.log.events(kinds=["gate.open"]) if e.get("ask") == kind.name]


def _answer(d, option: str, note: str = "", *, confirm: str | None = None, slug: str = "answer") -> str:
    with EventStore(d) as s:
        raw = {"target": "coordinator", "note": note} | ({"option": option} if slug == "answer" else {})
        return execute(operator_ctx(d, s), slug, raw, confirm=confirm)


def _ends(d) -> list[tuple[str, str]]:
    with EventStore(d) as s:
        return [(e["status"], e["why"]) for e in s.log.events(kinds=["run.end"])]


def test_a_denied_goals_ask_stops_one_run_and_the_next_asks_again(tmp_path):
    """`deny` picks `stop`; a ctf lab, whose goals are confirmed as recorded, asks nothing."""
    d = lab(tmp_path, mode="supervised")
    rt = FakeRuntime(handler_script(CLEAN)[0])
    assert asyncio.run(coordinator(d, rt, DELIV, type_goals=True, wait_for_operator=False).run()) == "paused"
    _answer(d, "", slug="deny")
    assert asyncio.run(coordinator(d, rt, DELIV, type_goals=True, wait_for_operator=False).run()) == "stopped"
    assert asyncio.run(coordinator(d, rt, DELIV, type_goals=True, wait_for_operator=False).run()) == "paused"
    assert _ends(d) == [("paused", "ask"), ("stopped", "ask"), ("paused", "ask")] and rt.calls == []
    assert len(_openings(d, GK.GOALS)) == 2
    ctf = lab(tmp_path / "ctf")
    asyncio.run(coordinator(ctf, FakeRuntime(handler_script(CLEAN)[0]), DELIV, type_goals=True,
                            wait_for_operator=False).run())
    assert not _openings(ctf, GK.GOALS)


def test_the_goals_ask_names_each_target_the_scope_order_holds_back(tmp_path):
    def asked(name: str, **live: list[str]) -> str:
        d = lab(tmp_path / name, mode="supervised")
        amend_engagement(d, scope={"in": [{"kind": "host", "value": SI}, {"kind": "host", "value": "10.0.0.6", **live}]})
        run = coordinator(d, FakeRuntime(handler_script(CLEAN)[0]), DELIV, type_goals=True, wait_for_operator=False)
        assert asyncio.run(run.run()) == "paused"
        (g,) = _asks(d, GK.GOALS, "pending")
        return g["next_step"]

    assert f"10.0.0.6 waits for {SI}" in asked("held", after=[SI])
    assert "10.0.0.6" not in asked("free")


def test_a_goal_confirmed_by_hand_withdraws_the_pending_goals_ask_and_the_run_goes_on(tmp_path):
    """`goal confirm` instead of an answer: the next run closes the ask undecided."""
    d = lab(tmp_path, mode="supervised")
    rt = FakeRuntime(handler_script(CLEAN)[0])
    assert asyncio.run(coordinator(d, rt, DELIV, type_goals=True, wait_for_operator=False).run()) == "paused"
    with EventStore(d) as s:
        execute(operator_ctx(d, s), "goal confirm", {})
    assert asyncio.run(coordinator(d, rt, DELIV, type_goals=True, wait_for_operator=False).run()) == "paused"
    assert "handler" in roles_of(rt) and not _asks(d, GK.GOALS) and _ends(d)[-1] == ("paused", "standstill")
    with EventStore(d) as s:
        assert not [e for e in s.log.events(kinds=["gate.decide"]) if e["scope_item"] == "coordinator"]
