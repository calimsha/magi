"""The planner's picture and orders: what a turn records, what a fresh session reads, and the rebuild at the retire
line and after a reset. Real one-shot turns on a scripted backend (`fixtures.assistant.ScriptedRt`), the real ledger
and the real hub app; no model, no Docker."""
import asyncio

import pytest
from fixtures import planner_session as PS
from fixtures.assistant import ScriptedRt, called
from fixtures.coordinator import SI, shadow_coordinator, woken
from fixtures.planner_session import _digest, _seq, _turn, _turns
from fixtures.runtime import fake_hub  # noqa: F401  (autouse: an in-memory hub serves the tools)

from magi.coordinator import turns as TU
from magi.coordinator.planner import LlmPlanner
from magi.engagement import threads as TH
from magi.runtime.base import ModelCall, PromptResult, Usage
from magi.state import EventStore
from magi.state import models as M
from magi.state import wakes as W

seeded = PS.seeded  # the shared fixture of fixtures.planner_session, named here for pytest

ORDER = "work the admin API before the public one"
PICTURE = "the goal is the backup host's signing key; the admin API's upload is the way in"


def _ordered(st, text: str = ORDER) -> int:
    """`text` recorded as the operator's standing order; its ledger position."""
    st.apply({"kind": "order.add", "text": text}, actor="operator")
    return st.state["last_seq"]


def _reset(d) -> int:
    """The operator's reset of the picture, recorded through a ledger of its own; its ledger position."""
    with EventStore(d) as other:
        other.apply({"kind": "picture.reset"}, actor="operator")
        return other.state["last_seq"]


def _gate(st, step: str = "write marker") -> int:
    return _seq(st, {"kind": "gate.open", "scope_item": SI, "gate_kind": "state-change", "next_step": step})


def test_a_refusal_moves_the_turn_to_a_fresh_session_that_reads_the_very_text_the_refused_one_read(seeded):
    """The text is the frame, the standing orders, the picture and the digest."""
    d, st = seeded
    _ordered(st)
    _turn(ScriptedRt({"opus": called(("picture", {"text": PICTURE}))}), d, st)
    gate = _gate(st)
    rt = ScriptedRt({"opus": PromptResult("refusal", "", Usage(), [])})
    rt.lost.add("sess-1")
    _turn(rt, d, st)
    assert rt.calls == [("opus", "sess-1"), ("opus", None), ("mistral-large", None)]
    refused, answered = rt.texts
    assert refused == answered and ORDER in answered and PICTURE in answered and _digest(answered) == [(gate, "gate")]


def test_a_picture_past_its_bound_is_refused_to_the_model_and_one_at_it_is_kept(seeded):
    d, st = seeded
    seen: list[str] = []
    at_bound = "y" * M.PICTURE_MAX
    rt = ScriptedRt({"opus": called(("picture", {"text": "x" * (M.PICTURE_MAX + 1)}), seen=seen)})
    _turn(rt, d, st)
    assert seen[0].startswith("REFUSED:") and _turns(st)[0].get("picture") is None and "picture" not in st.state
    _gate(st)
    rt.replies["opus"] = called(("picture", {"text": at_bound}), seen=seen)
    _turn(rt, d, st)
    assert not seen[1].startswith("REFUSED:") and st.state["picture"][0]["text"] == at_bound


def test_a_turn_cut_short_after_it_rewrote_the_picture_says_so_in_its_thread_record(seeded):
    d, st = seeded

    async def cut(ctx, text, emit):
        await called(("picture", {"text": PICTURE}))(ctx, text, emit)
        raise asyncio.CancelledError
    with pytest.raises(asyncio.CancelledError):
        _turn(ScriptedRt({"opus": cut}), d, st)
    [turn] = TH.records(d, TH.PLANNER)
    assert (turn["state"], turn["picture"]) == ("error", True) and st.state["picture"][0]["text"] == PICTURE


def test_a_reset_empties_the_picture_and_closes_the_session_between_turns_and_while_one_runs(seeded):
    """A reset wakes no turn. One recorded while a turn runs stands: that turn records no session and no picture."""
    d, st = seeded
    rt = ScriptedRt({"opus": called(("picture", {"text": PICTURE}))})
    _turn(rt, d, st)
    reset = _reset(d)
    assert "picture" not in st.state and TU.pending(st) is None
    gate = _gate(st, "write marker after the reset")
    del rt.replies["opus"]
    _turn(rt, d, st)
    assert rt.calls[-1] == ("opus", None) and "YOUR PICTURE" not in rt.texts[-1]
    assert _digest(rt.texts[-1]) == [(reset, "reset"), (gate, "gate")] and _turns(st)[-1]["session_id"] == "sess-2"

    async def resetting(ctx, text, emit):
        write = called(("picture", {"text": "written as the operator resets"}))
        await write(ctx, text, emit)
        _reset(d)
        await write(ctx, text, emit)            # and once more after the reset
        return "Done."
    rt.replies["opus"] = resetting
    _gate(st)
    _turn(rt, d, st)
    ran = _turns(st)[-1]
    assert rt.calls[-1] == ("opus", "sess-2") and (ran["answered"], ran["session_id"], ran.get("picture")) == (
        True, None, None)
    assert "picture" not in st.state and TU.pending(st) is None
    _gate(st, "write marker once more")
    del rt.replies["opus"]
    _turn(rt, d, st)
    assert rt.calls[-1] == ("opus", None)


def test_the_retire_line_closes_the_session_and_the_next_turn_starts_fresh_with_the_picture(seeded):
    """The line is `roles.planner.context_retire_tokens`; below it the session is resumed."""
    d, st = seeded

    def ending_at(used: int):
        async def step(ctx, text, emit):
            await called(("picture", {"text": PICTURE}))(ctx, text, emit)
            return PromptResult("end_turn", "Done.", Usage(context_used=used, context_size=200_000), [])
        return step
    rt = ScriptedRt({"opus": ending_at(999)})
    rt.cfg["roles"]["planner"]["context_retire_tokens"] = 1000
    _turn(rt, d, st)
    assert _turns(st)[-1]["session_id"] == "sess-1"
    _gate(st)
    rt.replies["opus"] = ending_at(1000)
    _turn(rt, d, st)
    assert rt.calls[-1] == ("opus", "sess-1") and _turns(st)[-1]["session_id"] is None
    _gate(st, "write marker again")
    _turn(rt, d, st)
    assert rt.calls[-1] == ("opus", None) and PICTURE in rt.texts[-1] and "## SNAPSHOT" in rt.texts[-1]


def test_the_retire_line_is_held_against_what_the_session_holds_beside_its_fixed_prompt(seeded):
    """The first turn measures the fixed prompt (role prompt, tool definitions) and the session's records keep it."""
    d, st = seeded
    used = 10_000

    def step(_ctx, _text, _emit):
        usage = Usage(context_used=used, context_size=1_000_000)
        return PromptResult("end_turn", "Done.", usage, [], model_calls=[ModelCall(usage)])
    rt = ScriptedRt({"opus": step})
    rt.cfg["roles"]["planner"]["context_retire_tokens"] = 6_000
    _turn(rt, d, st)
    [first] = _turns(st)
    fixed = first["fixed_prompt"]
    assert 4_000 < fixed < 10_000 and first["session_id"] == "sess-1"
    for used, kept in ((fixed + 5_999, "sess-1"), (fixed + 6_000, None)):
        _gate(st, f"write marker at {used}")
        _turn(rt, d, st)
        assert rt.calls[-1] == ("opus", "sess-1")
        assert (_turns(st)[-1]["session_id"], _turns(st)[-1]["fixed_prompt"]) == (kept, fixed)


def test_an_order_its_withdrawal_and_a_reset_wake_no_turn_and_the_next_turns_digest_names_each_an_order_whole(
        seeded):
    """An order's line holds its whole text, past the bound on any other field's value."""
    d, st = seeded
    rt = ScriptedRt()
    _turn(rt, d, st)
    long = " ".join(f"step {i}: keep the admin API passive until the operator says otherwise;" for i in range(10))
    assert W.VALUE_MAX < len(long) <= M.ORDER_MAX
    order = _ordered(st, long)
    st.apply({"kind": "order.withdraw", "id": "O-1"}, actor="operator")
    withdrawn = st.state["last_seq"]
    reset = _reset(d)
    assert TU.pending(st) is None
    gate = _gate(st)
    assert TU.pending(st) == TU.Wake("gate")
    _turn(rt, d, st)
    assert _digest(rt.texts[-1]) == [(order, "order"), (withdrawn, "withdrawal"), (reset, "reset"), (gate, "gate")]
    assert "O-1" in rt.texts[-1] and long in rt.texts[-1]


def test_a_restart_between_a_picture_and_the_next_turn_finds_the_picture_in_the_ledger(seeded):
    """The next coordinator's session cannot be resumed, so it reads the picture as a fresh one does."""
    d, st = seeded
    first = shadow_coordinator(d, LlmPlanner(ScriptedRt({"opus": called(("picture", {"text": PICTURE}))}), d))
    asyncio.run(woken(first))
    first.close()
    _gate(st)
    with EventStore(d, readonly=True) as reopened:
        assert reopened.state["picture"][0]["text"] == PICTURE
    rt = ScriptedRt()
    rt.lost.add("sess-1")
    second = shadow_coordinator(d, LlmPlanner(rt, d))
    asyncio.run(woken(second))
    second.close()
    assert rt.calls == [("opus", "sess-1"), ("opus", None)] and PICTURE in rt.texts[0]
