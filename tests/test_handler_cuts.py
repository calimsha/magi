"""The end of a row's handler session is the pass's record (`stages.settle`): a run is taken whole through the
coordinator and killed after each of its writes (`fixtures.kill`), and each kill is run again to the end. The
sessions answer by the endings the ledger holds of the row, not by how often they were called, so a session a kill
lost answers again as it did."""
import asyncio
import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from fixtures.coordinator import (
    DELIV,
    SI,
    FakeRuntime,
    _closing,
    calls_of,
    coordinator,
    handback,
    hold_handlers,
    lab,
    run_to_end,
    run_until,
)
from fixtures.kill import Kill, kills
from fixtures.ledger_seed import attempt_event, private

from magi.runtime.ending import Ending

NEXT, LAST = "Test the mail configuration", "Test the admin panel"
CLEAN = handback("done", coverage_verdict="clean")
# new evidence, so that the row does not look stuck, whichever of the two a kill parts from its session
WEB, MAIL = ({"kind": "map.upsert_host", "host": SI, "ports": [p]} for p in ("80/tcp:http", "25/tcp:smtp"))
PROGRESS = ("fresh_no_progress", "no_progress", "stall_stages", "stall_objectives", "stuck")
# what tells one write of a record from another of the same: its position, its time, and what the ledger counts by them
PLACED = ("seq", "ts", "next_after", "ends", "session_id")


def _log(d: Path, *kinds: str) -> list[dict]:
    with private(d) as s:
        return s.log.events(kinds=kinds or None)


def _endings(d: Path) -> list[dict]:
    """The row's endings a session made: the return of one a kill cut is none."""
    return [e for e in _log(d, "handler.return") if e["ending"] != Ending.CANCELLED]


def _script(d: Path, answers: list[dict]) -> Callable[[str, dict], dict]:
    def script(role: str, call: dict) -> dict:
        return answers[min(len(_endings(d)), len(answers) - 1)] if role == "handler" else _closing(role, call)
    return script


def _came_to(d: Path) -> dict[str, Any]:
    """What the row's sessions came to: each ending whole, with the binding it ran on, what the ledger charges the row
    for them, and the row's end."""
    with private(d) as s:
        assert s.verify()
        st, ran, binding = s.state, [], None
        for e in s.log.events(kinds=("handler.spawn", "handler.return")):
            if e["kind"] == "handler.spawn":
                binding = e["binding"]
            elif e["ending"] != Ending.CANCELLED:
                ran.append((binding, {k: v for k, v in e.items() if k not in PLACED}))
        [memory] = [dict(m) for m in st.get("target_memory") or () if m["scope_item"] == SI] or [{}]
        return {"ran": ran, "row": [(r["state"], r["verdict"]) for r in st["coverage"]], "memory": memory,
                "refused": [g["model"] for g in st.get("guardrail_blocks") or ()],
                "retired": sum(e["hop"] == "retired" for e in s.log.events(kinds=("hop",)))}


def _live(tmp_path: Path, answers: list[dict]) -> tuple[Path, list[Kill]]:
    d = lab(tmp_path / "live")
    return d, kills(d, tmp_path, lambda: run_to_end(d, FakeRuntime(_script(d, answers))))


@pytest.mark.parametrize("answers", [
    pytest.param([
        handback("mapped", next_objective=NEXT, emit=[attempt_event(SI, "smtp", "failed"), WEB]),
        {"status": "empty_turn", "journal": ["exec(cmd=nmap -p- 10.0.0.5) → 3 ports"]},
        {"status": "error", "error": "the session broke", "cause": "work"},
        handback("tested", next_objective=LAST, emit=[MAIL]), CLEAN], id="a binding's fault, an error and a stage"),
    pytest.param([{"status": "retired", "emit": [WEB]}, handback("no conclusion yet", emit=[MAIL]),
                  handback("still none")],
                 id="endings that leave no plan"),
    pytest.param([*[{"status": "error", "error": "stream ended"}] * 3, CLEAN], id="a provider's errors past the retries"),
    pytest.param([handback("mapped", next_objective=NEXT), {"status": "refusal", "error": "blocked by the safeguard"},
                  CLEAN], id="a refusal"),
    pytest.param([handback("the model declined", guardrail_blocked=True, next_objective=LAST), CLEAN],
                 id="a hand-back that reports a refusal"),
])
def test_a_run_killed_after_any_write_of_its_handler_sessions_comes_to_what_the_live_one_did(tmp_path, answers):
    """Each ending is charged once. After a kill that cut a session the progress counts are left out (`PROGRESS`):
    what that session had found is no news to the one that goes on for it."""
    d, live = _live(tmp_path, answers)
    whole, wrong = _came_to(d), {}
    assert len(whole["ran"]) == len(answers) or answers[-1] is not CLEAN
    for n, k in enumerate(live):
        run_to_end(k.dir, FakeRuntime(_script(k.dir, answers)))
        got, live_ = _came_to(k.dir), {**whole, "memory": dict(whole["memory"])}
        if len(_endings(k.dir)) < len(_log(k.dir, "handler.return")):
            for x in (got, live_):
                x["memory"] = {name: v for name, v in x["memory"].items() if name not in PROGRESS}
        if got != live_:
            wrong[n, k.after] = {name: (got[name], live_[name]) for name in got if got[name] != live_[name]}
    assert wrong == {}


@pytest.mark.security
def test_a_session_that_ended_as_the_run_died_is_returned_as_it_ended_and_never_run_again(tmp_path):
    """The run dies between the session's row closing and its return being recorded."""
    answers = [handback("mapped", next_objective=NEXT, notes="the banner names the build"), CLEAN]
    d, live = _live(tmp_path, answers)
    returns = _endings(d)
    ended = [k for k in live if k.after == "handler done"]
    assert len(ended) == len(answers)
    for n, k in enumerate(ended):
        assert len(_endings(k.dir)) == n
        rt = FakeRuntime(_script(k.dir, answers))
        assert run_to_end(k.dir, rt) == "done"
        assert [{x: v for x, v in e.items() if x not in PLACED} for e in _endings(k.dir)] \
            == [{x: v for x, v in e.items() if x not in PLACED} for e in returns]
        assert [c["objective"] for c in calls_of(rt, "handler")] == [NEXT][n:]


def test_a_hand_back_the_ledger_refuses_ends_as_an_error_of_the_harness_once_whatever_write_a_kill_follows(tmp_path):
    """The first hand-back names a facet no row holds. Were the refused settlement not replaced by the error, the row
    would stay active and be tried again at every pass."""
    lost = handback("mapped", next_objective=NEXT, next_facets=["no-such-facet"])
    d, live = _live(tmp_path, [lost, CLEAN])
    assert [(e["ending"], e["cause"], e.get("next_objective")) for e in _endings(d)] == [
        ("error", "harness", None), ("handback", "work", None)]
    whole = _came_to(d)
    for k in live:
        run_to_end(k.dir, FakeRuntime(_script(k.dir, [lost, CLEAN])))
        assert _came_to(k.dir) == whole, k.after


def test_an_interrupted_run_leaves_no_row_active_and_the_next_goes_on_in_the_session_it_cut(tmp_path):
    """The operator interrupts the run while a session works. The session's end is recorded before the run is gone, and
    the next run resumes it."""
    d = lab(tmp_path)
    rt = FakeRuntime(_script(d, [CLEAN]))
    hold_handlers(rt)

    async def go() -> None:
        c = coordinator(d, rt, DELIV)
        run = await run_until(c, lambda: rt.concurrent)
        run.cancel()
        await asyncio.gather(run, return_exceptions=True)
    asyncio.run(go())
    with private(d) as s:
        assert [h["status"] for h in s.state["handlers"]] == ["idle"]
    assert [(e["ending"], e["cause"]) for e in _log(d, "handler.return")] == [("cancelled", "harness")]
    again = FakeRuntime(_script(d, [CLEAN]))
    assert run_to_end(d, again) == "done"
    assert [bool(c["resume"]) for c in calls_of(again, "handler")] == [True]


def test_a_listing_of_the_sessions_leaves_out_what_each_came_to(tmp_path):
    """The sessions are listed often, so a session's outcome is read for that one alone."""
    d = lab(tmp_path)
    assert run_to_end(d, FakeRuntime(_script(d, [CLEAN]))) == "done"
    with private(d) as s:
        [row] = [r for r in s.runs.sessions() if r["role"] == "handler"]
        assert "outcome" not in row and row["status"] == "done"
        assert json.loads((s.runs.session_for_worker(row["worker_id"]) or {})["outcome"])["handback"]["summary"] == "done"
