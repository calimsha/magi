"""The planner's session over a chain of bindings (one budget and deadline a wake, a full provider) and the redaction of
a directive's journal entry."""
import asyncio

from fixtures import planner_session as PS
from fixtures.assistant import ScriptedRt, called
from fixtures.coordinator import SI, lab
from fixtures.ledger_seed import seed, turned
from fixtures.planner_session import _planner, _shadowed, _turn, _turns
from fixtures.runtime import fake_hub  # noqa: F401  (autouse: an in-memory hub serves the tools)
from fixtures.tuned import tuned

from magi.coordinator import turns as TU
from magi.runtime.base import PromptResult, Usage

seeded = PS.seeded  # the shared fixture of fixtures.planner_session, named here for pytest


def test_a_wake_has_one_tool_call_budget_and_one_deadline_for_all_its_sessions(seeded, monkeypatch):
    """Calls of a refused session count against its successor; past the deadline the turn is recorded unanswered."""
    d, st = seeded
    seen: list[str] = []
    look = ("ledger_view", {"lens": "brief"})

    async def refuses(ctx, text, emit):
        await called(look, look, seen=seen)(ctx, text, emit)
        return PromptResult("refusal", "", Usage(), [])
    rt = ScriptedRt({"opus": refuses, "mistral-large": called(look, seen=seen)})
    rt.cfg["roles"]["planner"]["max_tool_calls"] = 2
    _turn(rt, d, st)
    assert [got.startswith("REFUSED:") for got in seen] == [False, False, True]
    assert (_turns(st)[0]["answered"], _turns(st)[0]["tool_calls"], _turns(st)[0]["tool_refusals"]) == (True, 3, 1)

    # the refused session is short and the one after it would end inside a deadline of its own: only a deadline the
    # two share cuts it. Each session moves the event loop's clock by hours: the machine's own seconds decide nothing
    ahead, real = [0.0], asyncio.BaseEventLoop.time
    monkeypatch.setattr(asyncio.BaseEventLoop, "time", lambda loop: real(loop) + ahead[0])

    def slow(seconds: float, answer: str | PromptResult = "Read."):
        async def run(_ctx, _text, _emit):
            ended = asyncio.Event()
            asyncio.get_running_loop().call_later(seconds, ended.set)
            ahead[0] += seconds
            await ended.wait()
            return answer
        return run
    st.apply({"kind": "gate.open", "scope_item": SI, "gate_kind": "state-change", "next_step": "write marker"})
    late = ScriptedRt({"opus": slow(10_000, PromptResult("refusal", "", Usage(), [])), "mistral-large": slow(55_000)})
    tuned("runtime.worker_run.PLANNER_TURN_S", 60_000)
    _turn(late, d, st)
    assert [b for b, _ in late.calls] == ["opus", "mistral-large"] and _turns(st)[-1]["answered"] is False


def test_the_planners_conversation_stays_on_its_binding_though_that_is_full_and_a_fresh_session_takes_the_next(seeded):
    """A turn counts as a session of its binding while it runs."""
    d, st = seeded
    counted: list[dict[str, int]] = []

    def answer(_ctx, _text, _emit) -> str:
        counted.append(dict(planner.capacity.inflight))
        return "Read."
    rt = ScriptedRt({"opus": answer, "mistral-large": answer})
    rt.cfg["runtime"]["providers"] = {"anthropic": {"max_sessions": 1}}
    planner = _planner(rt, d)

    def wakes(step: str) -> None:
        st.apply({"kind": "gate.open", "scope_item": SI, "gate_kind": "state-change", "next_step": step})
        wake = TU.pending(st)
        assert wake is not None
        turned(planner, st, wake)
    wakes("write marker")
    planner.capacity.reserve("sonnet")                  # another session on its provider
    wakes("write another")
    st.apply({"kind": "picture.reset"}, actor="operator")
    wakes("write a third")
    assert rt.calls == [("opus", None), ("opus", "sess-1"), ("mistral-large", None)]
    assert counted == [{"opus": 1}, {"sonnet": 1, "opus": 1}, {"sonnet": 1, "mistral-large": 1}]
    assert planner.capacity.inflight == {"sonnet": 1}


def test_on_a_secret_gated_type_a_directives_journal_entry_is_redacted_before_it_is_cut_and_the_digest_shows_the_record(tmp_path):
    """The secret straddles the cut. The digest shows a ledger record as it was recorded."""
    d = lab(tmp_path, hosts=(SI,), type_="client", mode="supervised")
    st = seed(d, SI)
    value = "Passwordzzzzzzzzzzzz9x"
    st.apply({"kind": "gate.open", "scope_item": SI, "gate_kind": "state-change", "next_step": f"log in as admin / {value}"})
    rt = ScriptedRt({"opus": called(("steer", {"row": SI, "text": "z" * 935 + f" admin / {value}"}))})
    _turn(rt, d, st)
    assert value in rt.texts[0].split("THE LEDGER SINCE YOU LAST READ", 1)[1]
    (entry,) = _shadowed(st)
    assert entry.startswith("shadow steer") and "Passw" not in entry
