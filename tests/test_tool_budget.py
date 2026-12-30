"""A worker session's tool-call budget, the stall check and the poll timeout: charging, notes, extensions, refusals,
the operator's raise, the wrap-up turn and `WorkerControl.status()`."""
import asyncio
import re
from typing import Any, cast

import pytest
from fixtures.frozen import frozen_cfg
from fixtures.pod import Sessions
from fixtures.runtime import ScriptedSession, attached, default_limits, drive_session, end
from fixtures.tuned import tuned
from fixtures.worker import (
    async_text_caller,
    context_of,
    mcp_over,
    scaffolded,
    text_caller,
    worker_ctx,
)

from magi.exec.service import ExecResult
from magi.mcp import registry
from magi.mcp.budget import REPEATED, WRAPUP_CALLS, StallWatch, ToolBudget
from magi.mcp.refusal import REFUSED, ToolRefused
from magi.mcp.worker import _wrap, build_worker_mcp
from magi.runtime.control import WorkerControl
from magi.runtime.ending import Limiter
from magi.runtime.prompt import wrap_up as wrapped
from magi.runtime.turnloop import (
    GUARD_WRAPUP_PROMPT,
    OPERATOR_HANDBACK_PROMPT,
    STALL_WRAPUP_PROMPT,
    _TurnGuard,
)
from magi.state import EventStore


def _is_refusal(text: str, cap: int) -> bool:
    """The refusal past a cap of `cap` calls: the exhaustion reason, and the hand-back it points the model to."""
    return text.startswith(REFUSED) and "budget" in text and f"{cap} calls" in text and "handback" in text


def _left(note: str) -> int | None:
    """The number of calls left a note announces (None: it announces none)."""
    m = re.search(r"(\d+) calls? left", note)
    return int(m.group(1)) if m else None


def _is_reminder(note: str, left: int) -> bool:
    """The note of the last calls: how many are left, and the hand-back to make before they run out."""
    return _left(note) == left and "handback" in note


# ---------------------------------------------------------------- seams: the budget's state

def _ctx(tmp_path, cap, *, extend_calls=None, window=20, ceiling=2):
    """A handler context (fresh ledger, no Docker) whose tool budget is `cap` with its extension policy; the
    extension notes it reports are collected."""
    ctx = worker_ctx(tmp_path, "handler")
    notes: list[str] = []
    ctx.budget = ToolBudget(cap, extend_calls=extend_calls, on_extension=notes.append)
    tuned("mcp.budget.EXTEND_WINDOW", window)
    tuned("mcp.budget.EXTEND_CEILING", ceiling)
    return ctx, notes


def _charge(ctx, name: str = "exec") -> bool:
    return ctx.budget.charge(registry.TOOLS[name])


def _note(ctx, name: str = "exec") -> str:
    return ctx.budget.note(registry.TOOLS[name])


def _progress(ctx) -> None:
    ctx.budget.mark_progress()


def _state(ctx) -> tuple[int, int | None, bool]:
    """(calls counted, cap, exhausted)."""
    return ctx.budget.calls, ctx.budget.cap, ctx.budget.exhausted


def _extensions(ctx) -> list[str]:
    return list(ctx.budget.extensions)


def _calls(ctx, n: int, name: str = "exec") -> list[bool]:
    return [_charge(ctx, name) for _ in range(n)]


# ---------------------------------------------------------------- charging, the note, the refusal

def test_no_cap_never_refuses_or_notes_and_a_zero_cap_refuses_the_first_counted_call(tmp_path):
    ctx, _ = _ctx(tmp_path / "none", None)
    assert all(_calls(ctx, 200)) and _note(ctx) == "" and _state(ctx) == (200, None, False)
    zero, _ = _ctx(tmp_path / "zero", 0)
    assert _charge(zero, "skill_list") and not _charge(zero) and _note(zero) == "" and _state(zero) == (1, 0, True)


def test_the_note_of_calls_left_starts_at_80_percent_of_the_cap_and_the_last_five_carry_the_hand_back_reminder(tmp_path):
    ctx, _ = _ctx(tmp_path, 30)
    notes = []
    for _ in range(30):
        assert _charge(ctx)
        notes.append(_note(ctx))
    assert [_left(n) for n in notes] == [None] * 23 + list(range(6, -1, -1))        # from 80% (24 of 30) on
    assert not any("handback" in n for n in notes[:24]) and all("handback" in n for n in notes[24:])


def test_a_refused_call_reads_the_budget_refusal_and_a_budget_free_tool_still_runs(tmp_path):
    ctx, _ = _ctx(tmp_path, 1)
    call = text_caller(build_worker_mcp(ctx))
    assert _is_reminder(call("skill_load", name="web-recon").splitlines()[-1], 0)
    refused = call("skill_load", name="web-recon")
    assert _is_refusal(refused, 1) and "\n" not in refused           # past the cap no note is added to it
    listed = call("skill_list")
    assert not listed.startswith("REFUSED") and _left(listed) is None
    assert _state(ctx) == (2, 1, True) and ctx.turn.refusal_streak == 0 and ctx.turn.last_result == "ok"
    control = WorkerControl()
    control.attach(ctx)
    st = control.status()                                             # the worker's status reads the same call state
    assert (st["running"], st["tool_calls"], st["last_result"]) == (True, 2, "ok") and st["last_magi_call_age_s"] is not None


# ---------------------------------------------------------------- the budget extension

def test_progress_in_the_window_extends_the_cap_once_and_the_note_says_so(tmp_path):
    ctx, notes = _ctx(tmp_path, 4, extend_calls=3, window=2, ceiling=2)
    assert all(_calls(ctx, 3))
    _progress(ctx)                                                   # call 3 recorded progress
    assert _charge(ctx) and _left(_note(ctx)) == 0 and "extend" in _note(ctx)     # at the cap: an extension is announced
    assert _charge(ctx) and _left(_note(ctx)) == 2 and "extended" in _note(ctx)    # then the calls left of the new cap
    assert _note(ctx, "handback") == ""
    assert notes == _extensions(ctx) and len(notes) == 1 and _state(ctx) == (5, 7, False)
    assert _charge(ctx) and _is_reminder(_note(ctx), 1)              # no progress since: no extension coming
    assert _charge(ctx) and not _charge(ctx) and _state(ctx) == (8, 7, True) and len(notes) == 1


def test_progress_at_the_window_edge_is_outside_it(tmp_path):
    edge, edge_notes = _ctx(tmp_path / "edge", 6, extend_calls=3, window=4, ceiling=3)
    assert all(_calls(edge, 2))
    _progress(edge)                                                  # call 2 = cap - window: outside
    assert all(_calls(edge, 4)) and _is_reminder(_note(edge), 0)
    assert not _charge(edge) and _state(edge) == (7, 6, True) and edge_notes == []
    inside, notes = _ctx(tmp_path / "inside", 6, extend_calls=3, window=4, ceiling=3)
    assert all(_calls(inside, 3))
    _progress(inside)                                                # call 3: inside
    assert all(_calls(inside, 4)) and _state(inside) == (7, 9, False) and len(notes) == 1


def test_extensions_stop_at_the_ceiling_and_an_operator_raise_past_it_leaves_no_room(tmp_path):
    ctx, notes = _ctx(tmp_path, 4, extend_calls=3, window=2, ceiling=2)
    control = WorkerControl()
    control.attach(ctx)
    assert all(_calls(ctx, 4))
    _progress(ctx)
    assert _charge(ctx) and _state(ctx) == (5, 7, False)             # 4 → 7
    assert all(_calls(ctx, 2))
    _progress(ctx)
    assert _charge(ctx) and _state(ctx) == (8, 8, False)             # 7 → 8: cut to the ceiling
    _progress(ctx)
    assert not _charge(ctx) and _state(ctx) == (9, 8, True)          # at the ceiling progress grants nothing
    assert len(notes) == 2
    assert control.extend_budget(5) == 13 and _state(ctx) == (9, 13, False)
    assert all(_calls(ctx, 4))
    _progress(ctx)
    assert not _charge(ctx) and _state(ctx) == (14, 13, True) and len(notes) == 2


# ---------------------------------------------------------------- the operator's raise

def test_an_operator_raise_queues_before_attach_clears_the_flag_only_with_calls_left_and_writes_no_note(tmp_path):
    ctx, notes = _ctx(tmp_path, 2, extend_calls=3, window=2, ceiling=2)
    control = WorkerControl()
    assert control.extend_budget(1) is None and control.extend_budget(2) is None   # queued: they add up
    control.attach(ctx)
    assert _state(ctx) == (0, 5, False)
    assert all(_calls(ctx, 5)) and not _charge(ctx) and not _charge(ctx) and _state(ctx) == (7, 5, True)
    assert control.extend_budget(1) == 6 and _state(ctx) == (7, 6, True)            # still no call left
    assert control.extend_budget(2) == 8 and _state(ctx) == (7, 8, False)
    assert notes == [] and _extensions(ctx) == [] and "budget_extensions" not in control.status()
    with pytest.raises(ValueError):
        control.extend_budget(0)
    control.detach()
    assert control.extend_budget(5) is None and _state(ctx) == (7, 8, False)


def test_an_operator_raise_on_a_session_without_a_budget_changes_nothing(tmp_path):
    ctx, _ = _ctx(tmp_path, None)
    control = WorkerControl()
    assert control.extend_budget(3) is None
    control.attach(ctx)
    assert control.extend_budget(4) is None and _state(ctx) == (0, None, False)


# ---------------------------------------------------------------- the turn loop's wrap-up turn

def test_a_budget_trip_cancels_the_turn_and_its_wrap_up_turn_gets_a_few_calls_then_the_session_retires(tmp_path):
    ctx, notes = _ctx(tmp_path, 3, extend_calls=5, window=3, ceiling=3)
    why = ctx.budget.exhaustion                                       # the reason at the trip: the cap then
    control, call, seen = attached(ctx)

    async def past_the_cap(session, text):
        for _ in range(4):
            await call()
        return await session.until_cancel()

    async def wrap_up(session, text):
        _progress(ctx)
        for _ in range(WRAPUP_CALLS + 1):
            await call()
        return end("state written")

    s = ScriptedSession(past_the_cap, wrap_up)
    out, status, _ = drive_session(ctx, s, control=control)
    assert _is_refusal(seen[3], 3) and s.cancels == 1 and s.prompts[1] == wrapped(GUARD_WRAPUP_PROMPT, "handler", why=why)
    assert [t.startswith("REFUSED") for t in seen[4:]] == [False, False, False, True]
    assert _is_refusal(seen[7], 4 + WRAPUP_CALLS) and notes == []            # the wrap-up turn never extends
    assert _state(ctx) == (8, 4 + WRAPUP_CALLS, True) and control.status()["max_tool_calls"] == 4 + WRAPUP_CALLS
    assert out.status == "retired" and out.retire_why == why and out.turns == 2
    assert out.usage.input_tokens == 7                                      # the cancelled turn's partial usage is kept
    assert any(why in line for line in status)


def test_a_wrap_up_turn_never_gets_a_budget_extension(tmp_path):
    ctx, notes = _ctx(tmp_path, 3, extend_calls=5, window=3, ceiling=3)
    control, call, seen = attached(ctx)
    assert control.interrupt("wrap up", "handback")                  # the first check makes the first turn a wrap-up

    async def wrap_up(session, text):
        for _ in range(2):
            await call()
        _progress(ctx)                                               # progress inside the window
        for _ in range(2):
            await call()
        return end("state written")

    s = ScriptedSession(wrap_up)
    out, _, _ = drive_session(ctx, s, control=control)
    assert s.prompts == [wrapped(OPERATOR_HANDBACK_PROMPT, "handler") + "\n\nOperator note: wrap up"]
    assert _is_refusal(seen[3], 3) and notes == [] and _state(ctx) == (4, 3, True)
    assert out.status == "retired" and out.turns == 1
    outside, _ = _ctx(tmp_path / "outside", 3, extend_calls=5, window=3, ceiling=3)
    assert all(_calls(outside, 2))
    _progress(outside)
    assert all(_calls(outside, 2)) and _state(outside) == (4, 8, False)   # the same calls outside a wrap-up turn


def test_only_a_budget_trip_reopens_the_cap_for_the_wrap_up_turn(tmp_path):
    ctx, _ = _ctx(tmp_path, 1)
    control, call, seen = attached(ctx)
    assert _charge(ctx) and not _charge(ctx)                         # exhausted before the turn
    assert control.interrupt("", "handback")                         # an operator interrupt is checked first

    async def wrap_up(session, text):
        await call()
        return end("state written")

    s = ScriptedSession(wrap_up)
    out, _, _ = drive_session(ctx, s, control=control)
    assert s.prompts == [wrapped(OPERATOR_HANDBACK_PROMPT, "handler")] and s.cancels == 0
    assert len(seen) == 1 and _is_refusal(seen[0], 1) and _state(ctx) == (3, 1, True) and out.status == "retired"


# ---------------------------------------------------------------- the worker's status

_KEYS = ["running", "tool_calls", "max_tool_calls", "refusal_streak", "last_result", "last_magi_call_age_s",
         "turn_age_s", "turn_no"]


def test_status_reports_the_budget_and_lists_only_the_progress_extensions(tmp_path):
    control = WorkerControl()
    idle = control.status()
    assert idle == {"running": False, "tool_calls": 0, "max_tool_calls": None, "refusal_streak": 0, "last_result": None,
                    "last_magi_call_age_s": None, "turn_age_s": None, "turn_no": 0} and list(idle) == _KEYS
    ctx, notes = _ctx(tmp_path, 2, extend_calls=3, window=2, ceiling=3)
    control.attach(ctx)
    assert control.status() == {**idle, "running": True, "max_tool_calls": 2}
    assert _charge(ctx)
    _progress(ctx)
    assert _charge(ctx) and _charge(ctx)                             # call 3: 2 → 5
    st = control.status()
    assert list(st) == [*_KEYS, "budget_extensions"] and (st["tool_calls"], st["max_tool_calls"]) == (3, 5)
    assert st["budget_extensions"] == notes and len(notes) == 1
    control.detach("boom")
    st = control.status()
    assert not st["running"] and st["tool_calls"] == 3 and list(st) == [*_KEYS, "budget_extensions", "error"]
    assert list(WorkerControl("why here").status()) == [*_KEYS, "note"]


# ---------------------------------------------------------------- the budget a worker context starts with

def test_a_worker_context_takes_its_cap_and_its_extension_from_its_role(tmp_path):
    cfg = frozen_cfg()
    cfg["roles"]["generator"]["extend_calls"] = 100
    d = scaffolded(tmp_path / "e", mode="ctf")
    store = EventStore(d)
    notes: list[str] = []

    def made(role: str):
        return context_of(d, role, store=store, cfg=cfg, scope_item=None, on_extension=notes.append)

    def at_cap(ctx, progress_at: int) -> tuple[int, int | None, bool]:
        """Calls up to the cap with progress at call `progress_at`, then one more: the state after it."""
        cap = cast(int, _state(ctx)[1])
        assert all(_calls(ctx, progress_at))
        _progress(ctx)
        assert all(_calls(ctx, cap - progress_at))
        _charge(ctx)
        return _state(ctx)

    assert _state(made("handler")) == (0, 150, False)
    assert at_cap(made("handler"), 130) == (151, 150, True)            # 150 - 20: outside the window
    assert at_cap(made("handler"), 131) == (151, 200, False)
    assert at_cap(made("generator"), 41) == (61, 120, False)           # +100 held to 2 × 60
    assert at_cap(made("reviewer"), 60) == (61, 60, True)              # no extend_calls: never
    assert len(notes) == 2


# ---------------------------------------------------------------- the stall check and the poll-aware turn timeout

def _stall_ctx(tmp_path, window=5):
    ctx = worker_ctx(tmp_path, "handler")
    ctx.budget = ToolBudget(None, stall_window=window)
    return ctx


def _stalling(tmp_path, window=5):
    """(ctx, call): a `_stall_ctx` and `await call(tool, **arguments)`, the text of a call on its MCP app."""
    ctx = _stall_ctx(tmp_path, window)
    return ctx, async_text_caller(build_worker_mcp(ctx))


def test_a_window_of_polling_calls_with_no_progress_is_a_stall(tmp_path):
    ctx, call = _stalling(tmp_path)

    async def poll() -> None:
        for i in range(4):
            await call("job_tail", job_id=f"j{i}")
        assert ctx.budget.stall.stalled is None                       # the window is not full yet
        await call("job_wait", job_id="j9", max_seconds=0.1)
    asyncio.run(poll())
    assert ctx.budget.stall.stalled                                   # the window is full of polls


def test_a_sleeping_exec_is_polling_and_a_working_exec_is_not():
    poll = StallWatch._poll_call
    assert poll("exec", {"command": "sleep 30"}) and poll("exec", {"command": "while ! test -f /tmp/done; do sleep 5; done"})
    assert poll("session_read", {"name": "s"}) and poll("job_tail", {"job_id": "j"})
    assert not poll("exec", {"command": "sleep 5 && nmap -sV 10.0.0.5"}) and not poll("exec", {"command": "nmap 10.0.0.5"})
    assert not poll("record_map", {})
    assert poll("exec", {"command": "tail -f /tmp/scan.log"}) and poll("exec", {"command": "watch -n 5 ls /tmp/out"})
    assert poll("exec", {"command": "until grep -q done /tmp/log 2>&1; do sleep 2; done"})
    assert not poll("exec", {"command": "tail -n 20 /tmp/scan.log"})


def test_a_loop_that_acts_on_a_target_between_sleeps_is_work_not_polling():
    poll = StallWatch._poll_call
    for command in (
        'for h in 10.0.0.5 10.0.0.6; do curl "http://$h/"; sleep 1; done',
        "while true; do nmap -p80 10.0.0.5; sleep 30; done",
        "until nc -z 10.0.0.5 22; do sleep 2; done",
        "for i in 1 2 3; do hydra -l a -P p ssh://10.0.0.5; sleep 5; done",
        "while ! test -f /tmp/x; do curl -s http://10.0.0.5/ping | tee /tmp/p; sleep 5; done",
        "watch -n 5 curl http://10.0.0.5/",
        "while [ \"$(curl -s http://10.0.0.5/)\" = x ]; do sleep 1; done",
    ):
        assert not poll("exec", {"command": command}), command


def test_a_batch_of_commands_that_only_wait_polls_and_one_that_acts_does_not():
    """A wait_for always polls."""
    poll, waits, acts = StallWatch._poll_call, ["sleep 30", "tail -f /tmp/scan.log"], ["sleep 30", "nmap 10.0.0.5"]
    assert poll("exec_batch", {"commands": waits}) and not poll("exec_batch", {"commands": acts})
    assert poll("wait_for", {"kind": "job", "target": _JOB})


def test_exact_repeats_in_a_window_without_progress_are_a_stall_and_distinct_work_is_not(tmp_path):
    ctx, call = _stalling(tmp_path)

    async def repeat() -> None:
        for _ in range(5):
            await call("skill_load", name="web-recon")                # 1 first call + 4 repeats: 4 idle of 5
    asyncio.run(repeat())
    assert ctx.budget.stall.stalled                                   # a repeat is idle like a poll

    other, call = _stalling(tmp_path / "o")

    async def distinct() -> None:
        for n in ("web-recon", "web-exploit", "cve-research", "linux-privesc", "ad-attack"):
            await call("skill_load", name=n)
    asyncio.run(distinct())
    assert other.budget.stall.stalled is None


def _answering(ctx, name: str, *answers: str | Exception):
    """A `name` tool of `ctx` through the call pipeline whose body answers the next of `answers` whatever its
    arguments (an exception is raised)."""
    left = iter(answers)

    def body(**_: Any) -> str:
        answer = next(left)
        if isinstance(answer, Exception):
            raise answer
        return answer
    body.__name__ = name
    return _wrap(ctx, body)


def _repeated(n: int) -> str:
    return "\n" + REPEATED.format(n=n)


def test_the_third_call_in_a_row_with_the_same_arguments_and_result_says_so_and_any_difference_starts_again(tmp_path):
    ctx = _stall_ctx(tmp_path)
    exec_ = _answering(ctx, "exec", *"aaaabbb", *"aaaa")
    tail = _answering(ctx, "job_tail", *"1234")
    refused = _answering(ctx, "exec", *[ToolRefused("out of scope")] * 3)

    async def calls() -> list[str]:
        same = [await exec_(command="x") for _ in range(4)]              # a a a a
        new = [await exec_(command="x"), await exec_(command="x")]       # b b: another result, a new run
        new.append(await exec_(command="y"))                             # b, other arguments: a new run
        back = [await exec_(command="x"), await exec_(command="x"), await exec_(command="y"), await exec_(command="x")]
        return [*same, *new, *back, *[await tail(job_id="j") for _ in range(4)],
                *[await refused(command="x") for _ in range(3)]]
    out = asyncio.run(calls())
    assert out[:4] == ["a", "a", "a" + _repeated(3), "a" + _repeated(4)]          # the call ran, its result whole
    assert out[4:15] == ["b", "b", "b", "a", "a", "a", "a", "1", "2", "3", "4"]
    assert [r.startswith(REFUSED) for r in out[15:]] == [True] * 3
    assert out[15] == out[16] and out[17] == out[15] + _repeated(3)


def test_a_session_whose_stall_window_is_0_gets_no_repeat_line(tmp_path):
    ctx = worker_ctx(tmp_path, "handler")
    ctx.budget = ToolBudget(50, stall_window=0)
    exec_ = _answering(ctx, "exec", *"aaaa")

    async def calls() -> list[str]:
        return [await exec_(command="x") for _ in range(4)]
    assert asyncio.run(calls()) == ["a"] * 4


def test_two_runs_of_one_command_repeat_whatever_their_job_ids_and_seconds_and_not_across_an_exit_code(tmp_path):
    ctx = _stall_ctx(tmp_path)
    runs = ["[job 20261112-164105-e95242 done exit=0 1.2s]\nout\n", "[job 20261112-164109-0a1b2c done exit=0 0.9s]\nout\n",
            "[job 20261112-164113-ffee00 done exit=0 12.4s]\nout\n", "[job 20261112-164130-123abc done exit=1 1.0s]\nout\n"]
    exec_ = _answering(ctx, "exec", *runs)

    async def calls() -> list[str]:
        return [await exec_(command="x") for _ in runs]
    out = asyncio.run(calls())
    assert [r.startswith(run.rstrip()) for r, run in zip(out, runs, strict=True)] == [True] * 4   # each head as it ran
    assert [REPEATED.format(n=3) in r for r in out] == [False, False, True, False]


def test_a_call_refused_past_the_budget_counts_among_the_calls_in_a_row_and_breaks_another_calls_run(tmp_path):
    ctx = worker_ctx(tmp_path, "handler")
    ctx.budget = ToolBudget(1, stall_window=5)
    exec_ = _answering(ctx, "exec", "a")
    cred = _answering(ctx, "record_cred", *"rrr")

    async def calls() -> tuple[list[str], list[str]]:
        ran = await exec_(command="x")                                  # the one counted call the cap allows
        mixed = [await cred(), await cred(), await exec_(command="x"), await cred()]      # r r refused r
        return [ran, *mixed], [await exec_(command="x"), await exec_(command="x"), await exec_(command="x")]
    mixed, refused = asyncio.run(calls())
    assert mixed[0].startswith("a") and mixed[1:3] == ["r", "r"] and mixed[3].startswith(REFUSED) and mixed[4] == "r"
    assert [REPEATED.format(n=3) in r for r in refused] == [False, False, True]
    assert all(r.startswith(REFUSED) for r in refused)


def test_repeats_count_in_the_order_calls_end_and_a_stall_exempt_call_neither_counts_nor_breaks_a_run(tmp_path):
    ctx = _stall_ctx(tmp_path)
    exec_ = _answering(ctx, "exec", *"aaaaa")
    skills = _answering(ctx, "skill_list", *"sss")

    async def calls() -> tuple[list[str], list[str], list[str]]:
        together = await asyncio.gather(*(exec_(command="x") for _ in range(3)))   # one message: concurrent calls
        exempt = [await skills(), await skills(), await skills()]
        return list(together), exempt, [await exec_(command="x"), await exec_(command="x")]
    together, exempt, after = asyncio.run(calls())
    assert sorted(together) == ["a", "a", "a" + _repeated(3)]
    assert exempt == ["s", "s", "s"] and after == ["a" + _repeated(4), "a" + _repeated(5)]


class _ReadPod(Sessions):
    """A pod whose reads answer from `pane`, the screen of a session (a long history above its prompt), and `out`, the
    output so far of a running job. A line sent to the pane shows there with its output only while the pane is `live`."""

    def __init__(self, name: str, *, live: bool = True) -> None:
        super().__init__(name)
        self.live = live
        self.pane = [f"earlier output {i}" for i in range(100)] + ["$ "]
        self.out: list[str] = []

    def session_send(self, name: str, text: str, *, enter: bool = True, worker_id: str = "operator") -> None:
        super().session_send(name, text, enter=enter, worker_id=worker_id)
        if self.live:
            self.pane[-1:] = [f"$ {text}", f"{text}: done", "$ "]

    def session_read(self, name: str, lines: int = 100) -> str:
        return "".join(line + "\n" for line in self.pane[-lines:])

    def job_tail(self, jid: str, lines: int = 50) -> str:
        return "".join(line + "\n" for line in self.out[-lines:])

    def job_wait(self, jid: str, max_seconds: float | None = None, *, worker_id: str = "operator",
                 until: str | None = None) -> ExecResult:
        return ExecResult(jid, "running", None, "".join(line + "\n" for line in self.out), "", 1.0)


# a handler reading its shell's pane asks for a different number of lines nearly every time
_READ_LINES = (40, 20, 60, 70, 45, 10, 8, 15, 12, 16, 18, 26, 22)
_JOB = "20261030-015844-ff22d3"


def test_a_shell_worked_by_send_and_read_is_no_stall_and_one_whose_reads_bring_back_nothing_new_is(tmp_path):
    """A pane whose bottom lines do not change is polled, whatever number of lines each read asks for."""
    def worked(live: bool) -> str | None:
        ctx = _stall_ctx(tmp_path / f"live-{live}", window=25)
        call = async_text_caller(mcp_over(ctx, _ReadPod(f"pod-{tmp_path.name}-{live}", live=live)))

        async def shell() -> None:
            await call("session_read", name="s", lines=_READ_LINES[0])
            for i, lines in enumerate(_READ_LINES[1:], 1):
                assert await call("session_send", name="s", text=f"echo step {i}") == "sent"
                await call("session_read", name="s", lines=lines)
        asyncio.run(shell())
        return ctx.budget.stall.stalled

    assert worked(live=True) is None                                  # only the first read polls: nothing to compare
    assert set(re.findall(r"\d+", worked(live=False) or "")) == {"25", "13"}     # the window and its idle calls


def test_a_job_read_that_brings_back_new_output_is_not_idle_and_one_that_brings_back_the_same_polls(tmp_path):
    """`job_tail` and `job_wait` are judged like `session_read`: output whose end the previous read of the job by the
    same tool did not show is something new; a tool's first read of a job, and the same output again, poll."""
    def waited(writes: bool) -> str | None:
        ctx = _stall_ctx(tmp_path / f"writes-{writes}", window=6)
        pod = _ReadPod(f"pod-{tmp_path.name}-job-{writes}")
        call = async_text_caller(mcp_over(ctx, pod))

        async def wait() -> None:
            reads = [("job_tail", {"lines": 5 + i}) for i in range(3)] + [("job_wait", {"max_seconds": 1})] * 3
            for i, (tool, args) in enumerate(reads):
                if writes:
                    pod.out.append(f"progress {i}")
                await call(tool, job_id=_JOB, **args)
        asyncio.run(wait())
        return ctx.budget.stall.stalled

    assert waited(writes=True) is None                                # the two first reads of 6 poll
    assert waited(writes=False) is not None                           # 6 polls


def test_a_window_with_recorded_progress_is_never_a_stall(tmp_path):
    ctx, call = _stalling(tmp_path)

    async def work() -> None:
        await call("record_map", hosts=[{"host": "h1", "ports": ["80/tcp:http"]}])    # a new port: progress
        for _ in range(4):
            await call("job_tail", job_id="j")
        assert ctx.budget.stall.stalled is None                       # progress is inside the window
        await call("job_tail", job_id="j")                            # the progress call left the window: now it spins
    asyncio.run(work())
    assert ctx.budget.stall.stalled is not None


def test_a_stall_window_of_zero_never_trips(tmp_path):
    ctx, call = _stalling(tmp_path, window=0)

    async def poll() -> None:
        for _ in range(40):
            await call("job_tail", job_id="j")
    asyncio.run(poll())
    assert ctx.budget.stall.stalled is None


def test_a_stalled_turn_is_cancelled_and_gets_one_stall_wrap_up_turn_then_the_session_retires(tmp_path):
    ctx, call = _stalling(tmp_path)
    control = WorkerControl()
    control.attach(ctx)

    async def spin(session, text):
        for _ in range(5):
            await call("job_tail", job_id="j")
        return await session.until_cancel()

    async def wrap_up(session, text):
        for _ in range(10):                                           # the disarmed wrap-up turn is not re-tripped
            await call("job_tail", job_id="j")
        return end("state written")

    s = ScriptedSession(spin, wrap_up)
    out, status, _ = drive_session(ctx, s, control=control)
    why = ctx.budget.stall.stalled
    assert why and s.cancels == 1 and s.prompts[1] == wrapped(STALL_WRAPUP_PROMPT, "handler", why=why)
    assert out.status == "retired" and out.retire_why == why and out.turns == 2
    assert any(why in line for line in status)


def test_a_turn_that_only_polled_for_the_poll_timeout_is_cut_and_one_that_worked_is_not(tmp_path):
    now = [0.0]
    ctx = _stall_ctx(tmp_path, window=0)
    ctx.budget.stall = StallWatch(0, clock=lambda: now[0])
    lim = default_limits(refusal_streak=0, idle_s=0, poll_timeout=600)
    guard = _TurnGuard(ctx, None, lim, armed=True)
    guard.started = 0.0

    def tripped() -> bool:
        t = guard.check()
        assert t is None or (t.kind, t.limiter) == ("stall", Limiter.POLL_TIMEOUT)
        return t is not None

    st = ctx.budget.stall
    for at in (10, 300, 590):
        now[0] = at
        st.end("job_wait", {}, st.begin("job_wait", {}))
    assert not tripped()                                               # polling, but not for 600 s yet
    now[0] = 650
    st.end("exec", {"command": "nmap x"}, st.begin("exec", {"command": "nmap x"}))   # work at 650
    now[0] = 700
    st.end("job_wait", {}, st.begin("job_wait", {}))
    now[0] = 1249
    assert not tripped()                                               # 599 s since the last work
    now[0] = 1250
    assert tripped()
    ctx.waiting_on = "job j1 stalled, started 900s ago, no output for 800s"          # what the last job_wait saw
    assert "job j1 stalled, started 900s ago, no output for 800s" in cast(Any, guard.check()).why
    ctl = WorkerControl()
    ctl.attach(ctx)
    assert ctl.waits_on(300) is None                                   # no turn runs
    ctl._turn_at = 0.0
    assert ctl.waits_on(600) == (ctx.worker_id, "j1") and ctl.waits_on(601) is None
    ctx.waiting_on = None
    assert ctl.waits_on(600) is None
    guard.armed = False
    assert guard.check() is None                                       # a wrap-up turn is not cut again
    guard2 = _TurnGuard(ctx, None, default_limits(refusal_streak=0, idle_s=0, poll_timeout=0), armed=True)
    assert guard2.check() is None                                      # poll_timeout 0: off


def test_a_window_of_idle_calls_does_not_hide_a_changed_screenshot():
    w = StallWatch(2)
    for _ in range(2):
        w.end("gui_screenshot", {}, w.begin("gui_screenshot", {}))
    assert w.stalled is not None                                       # unchanged screenshots poll
    w = StallWatch(2)
    for _ in range(2):
        call = w.begin("gui_screenshot", {})
        w.progress()                                                   # the screenshot changed (budget.mark_progress)
        w.end("gui_screenshot", {}, call)
    assert w.stalled is None


def test_a_read_that_brings_back_what_it_brought_back_before_repeats_it():
    """A pane that flips between two screens brings back nothing it had not: past the first flip each read is an exact
    repeat of an earlier one (the same arguments, the same output), idle like any repeat."""
    w = StallWatch(4)
    for screen in ("a\n", "b\n", "a\n", "b\n"):
        call = w.begin("session_read", {"name": "s"})
        w.read_back("s", screen)
        w.end("session_read", {"name": "s"}, call)
    assert w.stalled is not None                                       # the first polls, the last two repeat: 3 of 4


def test_overlapping_calls_keep_their_own_progress():
    w = StallWatch(2)

    async def call(name, kw, *, start, progress_at, end_at):
        await asyncio.sleep(start)
        c = w.begin(name, kw)
        if progress_at is not None:
            await asyncio.sleep(progress_at)
            w.progress()
        await asyncio.sleep(end_at)
        w.end(name, kw, c)

    async def main():
        # A records progress, then B begins and ends without any: B's begin must not erase A's progress, and A's
        # end must not hand it to B.
        await asyncio.gather(
            call("gui_screenshot", {"n": "A"}, start=0.0, progress_at=0.01, end_at=0.08),
            call("gui_screenshot", {"n": "B"}, start=0.03, progress_at=None, end_at=0.01),
        )

    asyncio.run(main())
    by_key = {k: (poll, prog) for k, poll, prog in w._calls}
    assert by_key['gui_screenshot{"n": "A"}'] == (False, True)
    assert by_key['gui_screenshot{"n": "B"}'] == (True, False)
    assert w.stalled is None
