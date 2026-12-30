"""The operator's message as the planner reads it: recorded in the ledger before the thread holds it, its length and
never its text, then listed by the turn that answers it with the kind the planner gave it."""
import asyncio
import re

from fixtures.assistant import ScriptedRt, called
from fixtures.coordinator import SI
from fixtures.planner_session import _turns
from fixtures.runtime import fake_hub  # noqa: F401  (autouse: an in-memory hub serves the tools)
from fixtures.web import in_shadow, planner_lab

from magi.coordinator import turns as TU
from magi.coordinator.planner import Outside
from magi.engagement import threads as TH
from magi.runtime.base import DriverError, PromptResult, Usage
from magi.state import EventStore
from magi.state.metrics import metrics


def _classifying(seen: list):
    """A turn's step that classifies the first message listed, also names an id not listed, and answers."""
    async def step(ctx, text, emit):
        ids = re.findall(r"^\[message (\w+)\]$", text, re.MULTILINE)
        seen.append(ids)
        return await called(("classify", {"message": ids[0], "kind": "question"}),
                            ("classify", {"message": "feedc0de", "kind": "other"}), seen=seen)(ctx, text, emit)
    return step


def test_a_message_is_the_operators_record_before_the_thread_and_the_next_turn_lists_it_with_its_kind(
        tmp_path, harness_yaml):
    """The answering turn reads a ledger opened again; an unclassified message is listed as `unclassified`."""
    _root, d, st = planner_lab(tmp_path, SI)
    texts = ["what runs on the host?", "and why did the scan stop?"]
    taken = [m for t in texts if (m := TU.take(d, t)) is not None]
    records = st.log.events(0, [TU.MESSAGE])
    assert [(e["actor"], e["thread"], e["id"], e["chars"]) for e in records] == [
        ("operator", TH.PLANNER, m["id"], len(t)) for m, t in zip(taken, texts, strict=True)]
    assert not [e for e in records if set(e) & {"text", "body"} or any(t in str(e) for t in texts)]
    st.close()
    seen: list = []
    in_shadow(harness_yaml)
    asyncio.run(Outside(ScriptedRt({"opus": _classifying(seen)}, harness=harness_yaml), d).answer(lambda _rec: None))
    ids, classified, refused = seen
    assert ids == [m["id"] for m in taken] and classified == f"message {ids[0]} classified question"
    assert refused.startswith("REFUSED:") and "feedc0de is no message" in refused
    with EventStore(d) as again:
        (turn,) = _turns(again)
        assert turn["messages"] == [{"at": records[0]["seq"], "kind": "question"},
                                    {"at": records[1]["seq"], "kind": "unclassified"}]
        assert metrics(again)["operator_messages"] == {"taken": 2, "by_kind": {"question": 1, "unclassified": 1}}


def test_a_turn_no_binding_answers_lists_none_of_the_messages_it_took(tmp_path, harness_yaml):
    """The run metrics count the message as taken and answered by none."""
    _root, d, st = planner_lab(tmp_path, SI)
    assert TU.take(d, "what runs on the host?") is not None
    st.close()
    in_shadow(harness_yaml)
    rt = ScriptedRt({"opus": PromptResult("refusal", "", Usage(), []), "mistral-large": DriverError("backend down")},
                    harness=harness_yaml)
    asyncio.run(Outside(rt, d).answer(lambda _rec: None))
    with EventStore(d) as again:
        (turn,) = _turns(again)
        assert (turn["answered"], turn["messages"]) == (False, [])
        assert metrics(again)["operator_messages"] == {"taken": 1, "by_kind": {}}
