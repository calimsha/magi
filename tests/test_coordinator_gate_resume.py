"""What a decided gate's session reads and when: after a reopen, for a stage that replaced the asking one, and when
the decision's stage found its runner down."""

from fixtures.coordinator import (
    CLEAN,
    DELIV,
    RECORDS_FIRST,
    SI,
    FakeRuntime,
    coordinator,
    decide,
    handback,
    handler_script,
    lab,
    on_row,
    open_gates,
    run_coordinator,
    run_to_end,
    runner_down,
    steer,
)
from fixtures.coordinator_gates import _parked
from fixtures.ledger_seed import attempt_event, planned
from fixtures.tuned import tuned

from magi.state import EventStore
from magi.state import gates as GT


def _told(call: dict, words: str) -> int:
    """How many times the session of `call` was told `words`, in its objective or its brief."""
    return call["objective"].count(words) + call["extra"].count(words)


def _reopened_past_an_approval(tmp_path) -> tuple:
    """A lab's only row parks on a gate, is held, approved and steered; a run ends paused. After a reopen the next run
    ends done. Returns (engagement, handler calls)."""
    d = lab(tmp_path, mode="supervised")
    rt, seen = _parked(d)
    [asked] = open_gates(d, None)
    on_row(d, "hold")
    decide(d, SI, "approved", asked["next_step"])
    steer(d, SI, "write it under /tmp")
    assert run_to_end(d, rt, wait_for_operator=False) == "paused" and len(seen) == 1
    assert {g["next_step"]: g["status"] for g in open_gates(d, None) if g.get("ask") != GT.HOLD} == {
        asked["next_step"]: "approved"}
    on_row(d, "reopen")
    assert run_to_end(d, rt, wait_for_operator=False) == "done"
    return d, seen


def test_a_gate_its_rows_hold_held_back_is_told_in_the_same_run_once_a_reopen_releases_the_row(tmp_path):
    """A steer releases nothing; a decided gate holds no row, so the row's next session reads it and ends it."""
    d, seen = _reopened_past_an_approval(tmp_path)
    assert _told(seen[1], "APPROVED") == 1 and open_gates(d, None) == []
    assert _told(seen[1], "write it under /tmp") == 1


def test_the_session_a_reopen_releases_goes_on_with_the_rows_stage_and_no_other_session_follows_it(tmp_path):
    """The release resumes the session that parked."""
    d, seen = _reopened_past_an_approval(tmp_path)
    assert len(seen) == 2
    s = EventStore(d)
    first, second = s.log.events(kinds=["handler.spawn"])
    parked = (s.runs.session_for_worker(first["worker_id"].removeprefix("worker:")) or {})["session_id"]
    assert (second["resume"], second["session_id"], bool(second.get("begins"))) == (True, parked, False)


def test_a_stage_that_replaces_the_one_that_asked_is_told_the_approval_its_own_start_lapses_as_lapsed(tmp_path):
    step = "write a marker file on the target"
    d = lab(tmp_path, mode="supervised")
    script, calls = handler_script({"status": "retired", "gate": ("state-change", step)}, CLEAN, CLEAN)
    rt = FakeRuntime(script)
    assert run_to_end(d, rt, wait_for_operator=False) == "paused"
    decide(d, SI, "approved", note="only under /tmp")
    with EventStore(d) as store:
        planned(store, SI, objective="Fingerprint the admin panel", stop_condition="its framework known")
    assert run_to_end(d, rt, wait_for_operator=False) == "done"
    replacement = calls[1]
    assert replacement["resume"] is None and replacement["objective"].startswith("Fingerprint the admin panel")
    assert _told(replacement, "No longer needed: the stage that asked ended") == _told(replacement, step) == 1
    assert open_gates(d, None) == []


_PLANNED = "Test the authenticated mail configuration"
_ASKED = "write marker one"
# no hand-back lapses the approval of a scope gate for a destination of the lab's own network
# (`state.gates.lapses_with_stage`), so a session asks one, a destination per step
_HOST = {_ASKED: "10.10.14.21", "write marker two": "10.10.14.22", "write marker three": "10.10.14.23"}


def _scope(step: str) -> tuple[str, str, str]:
    """The scope gate a session's answer asks for `step`."""
    return "scope", step, _HOST[step]


_PROVEN = attempt_event(SI, "CVE-2026-24423", "achieved")
_SETTLED = {**_PROVEN, "not_a_finding": "a lab milestone; the flaw is documented already"}
# a session's answer: it proves a facet its row must record, asks a state-change gate for `_ASKED` and retires, its
# hand-back planning the row's next stage
_PLANNED_WITH_A_GATE = {**handback("proven", next_objective=_PLANNED), "emit": [_PROVEN],
                        "gate": _scope(_ASKED), "retired": True}


class _RunnerGone(FakeRuntime):
    """A `FakeRuntime` whose first handler start of an objective beginning `starts`, after `skip` of them, finds its
    runner gone, recording `meanwhile` as it does."""

    def __init__(self, script, starts: str, meanwhile: dict | None = None, *, skip: int = 0):
        super().__init__(script)
        self.starts, self.meanwhile, self.skip, self.lost = starts, meanwhile, skip, list[str]()

    async def run_worker(self, eng_dir, request, binding, **hooks):
        if not self.lost and request.role == "handler" and request.objective.startswith(self.starts):
            if self.skip:
                self.skip -= 1
                return await super().run_worker(eng_dir, request, binding, **hooks)
            self.lost.append(request.objective)
            if self.meanwhile is not None:
                with EventStore(eng_dir) as store:
                    store.apply(self.meanwhile)
            raise runner_down()
        return await super().run_worker(eng_dir, request, binding, **hooks)


_OWED = "Settle owed records"
_SETTLES = handback("settled", emit=[_SETTLED])


def test_a_decision_whose_owed_records_first_start_found_no_runner_is_no_word_to_the_sessions_that_settle_them(
        tmp_path):
    """A session settling owed records reads its own gates' decisions alone; the planned stage's session carries this
    one, once."""
    d = lab(tmp_path, mode="supervised", type_=RECORDS_FIRST)
    rt = _RunnerGone(handler_script(_PLANNED_WITH_A_GATE, _SETTLES, CLEAN)[0], _OWED)
    assert run_to_end(d, rt, wait_for_operator=False) == "paused"
    decide(d, SI, "approved", _ASKED)
    c = coordinator(d, rt, DELIV, wait_for_operator=False)
    tuned("coordinator.capacity.RUNNER_COOLDOWN_S", 0.05)
    assert run_coordinator(c) == "done"
    calls = [call for call in rt.calls if call["role"] == "handler"]
    assert rt.lost and calls[1:-1] and all(call["objective"].startswith(_OWED) for call in calls[1:-1])
    assert [_told(call, _ASKED) for call in calls] == [0] * (len(calls) - 1) + [1]
    assert calls[-1]["objective"].startswith(_PLANNED)
    with EventStore(d) as store:
        spawned = {e["worker_id"]: e["seq"] for e in store.log.events(kinds=("handler.spawn",))}
        [closed] = [e["seq"] for e in store.log.events(kinds=("gate.close",))]
    assert max(spawned.values()) == spawned[f"worker:{calls[-1]['worker_id']}"] < closed
    assert open_gates(d, None) == [] and EventStore(d).verify()
