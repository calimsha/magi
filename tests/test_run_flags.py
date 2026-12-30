"""The run's flags are read from the ledger: a coordinator restarted between two passes takes the pass the one it
replaced would have taken, since what the run decided of itself is recorded."""
from __future__ import annotations

import json
import shutil

from fixtures.content import CONTENT, run_content
from fixtures.coordinator import (
    FakeRuntime,
    _closing,
    coordinator,
    cut_coordinator,
    decide,
    lab,
    read_stop,
    run_coordinator,
    run_to_end,
)
from fixtures.coordinator_gates import _spend
from fixtures.ledger_seed import seed

from magi.coordinator import policy as P
from magi.state import EventStore

SI = "10.0.0.5"


def _log(d, *kinds: str) -> list[dict]:
    with EventStore(d, readonly=True) as s:
        return s.log.events(kinds=kinds or None)


def _ends(d) -> list[tuple[str, str]]:
    return [(e["status"], e["why"]) for e in _log(d, "run.end")]


def _denied_spend(tmp_path):
    """A lab whose spend reached its ceiling, its run ended `stopped` by the operator's denial of the cost gate."""
    d = lab(tmp_path / "live", mode="supervised", budgets={"max_cost_usd": 10})
    seed(d, SI).close()
    _spend(d, 10.0)
    assert run_to_end(d, FakeRuntime(_closing), wait_for_operator=False) == "paused"
    decide(d, "coordinator", "denied")
    assert run_to_end(d, FakeRuntime(_closing), wait_for_operator=False) == "stopped"
    return d


def test_a_denied_run_ask_stops_a_coordinator_restarted_right_after_the_decision(tmp_path):
    """The denial of the cost gate and the run's stop are one write: a coordinator restarted there starts nothing, and a
    session in flight reads the stop's notice."""
    d = _denied_spend(tmp_path)
    [stop] = _log(d, "run.stop")
    [denied] = [e for e in _log(d, "gate.decide") if e["status"] == "denied"]
    assert stop["why"] == "ask" and _ends(d)[-1] == ("stopped", "ask")
    rt = FakeRuntime(_closing)
    c = cut_coordinator(d, tmp_path / "cut", stop["seq"], rt, wait_for_operator=False)
    assert c.store.log.events(denied["seq"] - 1)[0]["kind"] == "gate.decide"
    assert P.stop_wrap_up() in c.inbox.brief(SI, "worker:next").text
    assert run_coordinator(c) == "stopped"
    assert rt.calls == [] and _ends(tmp_path / "cut")[-1] == ("stopped", "ask")
    assert len(_log(tmp_path / "cut", "gate.open")) == len(_log(d, "gate.open"))


def test_a_stop_ends_with_its_run(tmp_path):
    """The operator's stop ends the run it was asked of, and the next run of the same coordinator works."""
    d = lab(tmp_path)
    rt = FakeRuntime(_closing)
    c = coordinator(d, rt)
    read_stop(c)
    assert run_coordinator(c) == "stopped" and rt.calls == []
    assert run_coordinator(c) == "done" and rt.calls
    assert _ends(d) == [("stopped", "stop"), ("done", "goals met")]


def test_content_that_stops_reading_mid_run_is_the_run_s_stop_and_the_next_run_goes_on(tmp_path):
    """A role prompt broken while a session runs stops the run once, recorded as a stop for `content`."""
    d = lab(tmp_path / "e")
    broken = {"now": True}

    def script(role: str, call: dict) -> dict:
        path = rt.content_dir / "roles" / "reporter.md"
        if broken["now"] and role == "handler":
            path.write_text(path.read_text() + "<!-- type: clients -->\nrule\n<!-- /type -->\n")
        return _closing(role, call)

    rt = FakeRuntime(script)
    rt.content_dir = run_content(tmp_path / "content")
    assert run_to_end(d, rt) == "stopped"
    assert [e["why"] for e in _log(d, "run.stop")] == ["content"] and _ends(d) == [("stopped", "content")]
    broken["now"] = False
    shutil.copytree(CONTENT / "roles", rt.content_dir / "roles", dirs_exist_ok=True)
    assert run_to_end(d, rt) == "done"


def test_content_whose_fault_quotes_a_secret_stops_the_run_of_a_type_that_gates_secrets(tmp_path):
    """O1: the secret gate refuses the journal line that quotes the key,
    which must not refuse the run's stop with it."""
    d, key = lab(tmp_path / "e", mode="auto", type_="client"), "AKIA" + "IOSFODNN7EXAMPLE"

    def script(role: str, call: dict) -> dict:
        path = rt.content_dir / "roles" / "reporter.md"
        if role == "handler" and key not in path.read_text():
            path.write_text(path.read_text() + f"<!-- type: {key} -->\nrule\n<!-- /type -->\n")
        return _closing(role, call)
    rt = FakeRuntime(script)
    rt.content_dir = run_content(tmp_path / "content")
    assert run_to_end(d, rt) == "stopped"
    assert [e["why"] for e in _log(d, "run.stop")] == ["content"] and _ends(d) == [("stopped", "content")]
    assert key not in json.dumps(_log(d))
