"""The run reads its goals (`state/goals.py`): once met it starts only settling work and closes out, and a type's
loose ends are settled as the type says."""
import asyncio

from fixtures.coordinator import (
    CLEAN,
    DELIV,
    SI,
    FakeRuntime,
    _closing,
    _cve_fact,
    coordinator,
    decide,
    handback,
    handler_script,
    lab,
    open_gate,
    roles_of,
)
from fixtures.ledger_seed import on_a_line, row_of

from magi.coordinator.policy import RETRIES
from magi.engagement.layout import DEBRIEF_FILE
from magi.state import EventStore
from magi.state import gates as GT
from magi.state import goals as GL
from magi.state import lifecycle as LC
from magi.state import staged as SG
from magi.state.views import viewed

CVE = "CVE-2021-41773"
_FLAGS_MET = {"kind": "goal.met", "id": "G-1", "note": "both flags read and submitted"}
_SHELL = {"kind": "cleanup.add", "what": "kiosk reverse shell, pid 3416", "where": SI, "cleanup_kind": "c2-session",
          "removal": "kill -9 3416"}                                              # cl-1


def test_once_the_flags_are_met_a_hand_back_queues_no_cve_stage_a_decided_gate_starts_no_session_and_the_run_closes_out(
        tmp_path):
    """The goal is met while a handler works; its approved gate stays decided, told to no session."""
    d = lab(tmp_path)

    def flags_read(call):
        s = EventStore(d)
        s.apply(_FLAGS_MET, actor="operator")
        open_gate(s, SI, "operator", "stop the CVE stage", actor=f"worker:{call['worker_id']}")
        decide(s, SI, "approved")
        return handback("both flags read", emit=[_cve_fact(CVE)])
    script, calls = handler_script(flags_read, CLEAN)
    rt = FakeRuntime(script)
    c = coordinator(d, rt, DELIV, type_goals=True)
    assert asyncio.run(c.run()) == "done"
    assert len(calls) == 1 and "reporter" in roles_of(rt)
    with EventStore(d) as s:
        assert GL.closes_out(s.state) and not GL.unmet(s.state)
        assert [g["status"] for g in GT.of(s.state)] == ["approved"] and SG.entry(s.state, SI) is None


def test_the_debrief_of_a_lab_cut_with_its_flags_unmet_reads_otherwise_than_one_whose_flags_were_met(tmp_path):
    """The unmet one says it is not closed and which row is held; the met one says by whom and on what."""
    cut = lab(tmp_path / "cut")
    rt = FakeRuntime(lambda role, call: {"status": "no_handback"} if role == "handler" else _closing(role, call))
    assert asyncio.run(coordinator(cut, rt, DELIV, type_goals=True, wait_for_operator=False).run()) == "paused"
    met = lab(tmp_path / "met")

    def flags_read(call):
        EventStore(met).apply(_FLAGS_MET, actor="operator")
        return CLEAN
    assert asyncio.run(coordinator(met, FakeRuntime(handler_script(flags_read)[0]), DELIV, type_goals=True).run()) \
        == "done"
    with EventStore(cut) as s:
        unmet = viewed(s, "debrief")
    with EventStore(met) as s:
        closed = viewed(s, "debrief")
    flags = "G-1 result, the kind of work's: the flags: each flag the brief asks for is read"
    assert on_a_line(unmet, flags, "— UNMET") and on_a_line(unmet, "NOT CLOSED goals unmet: G-1")
    held = LC.WORDS["operator"]["held"].upper()
    assert on_a_line(unmet, f"{held}: {SI}", "the work's cause", "failed 2 times in a row", "no_handback")
    assert "never tested" not in unmet
    assert "CLOSED goals met" not in unmet
    assert on_a_line(closed, flags, "— MET by the operator at", ": both flags read and submitted")
    assert on_a_line(closed, "CLOSED goals met") and "NOT CLOSED" not in closed
    written = (met / DEBRIEF_FILE).read_text()
    assert "CLOSED goals met" in written


def _owes(type_: str, tmp_path, left: dict = _SHELL) -> tuple[str, list[dict], str]:
    """A `type_` run whose handler covers its row and leaves `left` owed, a second session removing it; returns
    (status, handler calls, debrief)."""
    owed = "fx-1" if left["kind"] == "fixture.add" else "cl-1"
    d = lab(tmp_path / type_, type_=type_, mode="ctf" if type_ == "lab" else "auto")
    script, calls = handler_script(handback("covered", coverage_verdict="clean", emit=[left]),
                                   handback("removed", emit=[{"kind": "cleanup.set", "id": owed,
                                                              "status": "resolved"}]))
    status = asyncio.run(coordinator(d, FakeRuntime(script), DELIV).run())
    row = row_of(d)
    assert (row["state"], row["verdict"]) == ("covered", "clean")       # the cleanup reopens nothing
    with EventStore(d) as s:
        return status, calls, viewed(s, "debrief")


def test_a_lab_lists_the_cleanup_it_owes_once_its_goals_are_met_and_removes_nothing(tmp_path):
    status, calls, debrief = _owes("lab", tmp_path)
    assert status == "done" and len(calls) == 1
    assert on_a_line(debrief, "cl-1", "kiosk reverse shell")


def test_a_client_run_removes_the_cleanup_it_owes_once_its_goals_are_met_and_the_row_stays_covered(tmp_path):
    status, calls, _ = _owes("client", tmp_path)
    assert status == "done" and len(calls) == 2
    stage = calls[1]
    assert stage["set_aside"] == "cleanup" and "cl-1" in stage["objective"] and "kill -9 3416" in stage["objective"]


def test_a_client_run_starts_no_cleanup_stage_for_an_object_its_author_cannot_remove_and_lists_it(tmp_path):
    left = {"kind": "fixture.add", "what": "message to support", "where": "/contact", "removal": "nobody removes it",
            "removable": False, "type": "message"}
    status, calls, debrief = _owes("client", tmp_path, left)
    assert status == "done" and len(calls) == 1
    assert on_a_line(debrief, "fx-1", "message to support", "owner=target")


def test_a_cleanup_stage_its_sessions_end_for_the_harness_past_its_retries_on_a_finished_row_starts_no_more(tmp_path):
    """The run closes out, the row keeps its verdict and cl-1 stays owed in the debrief."""
    d = lab(tmp_path, type_="client", mode="auto")
    n = RETRIES + 1
    script, calls = handler_script(handback("covered", coverage_verdict="clean", emit=[_SHELL]),
                                   {"status": "error", "error": "turn timeout", "limiter": "turn_timeout", "retired": True})
    assert asyncio.run(asyncio.wait_for(coordinator(d, FakeRuntime(script), DELIV).run(), timeout=20)) == "done"
    assert len(calls) == 1 + n and all(x["set_aside"] == "cleanup" for x in calls[1:])
    row = row_of(d)
    assert (row["state"], row["verdict"]) == ("covered", "clean") and not row.get("held")
    with EventStore(d) as s:
        assert on_a_line(viewed(s, "debrief"), "cl-1", "kiosk reverse shell")
