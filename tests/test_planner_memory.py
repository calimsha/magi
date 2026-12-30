"""The operator's standing orders and picture commands (`state/standing.py`) over the real ledger and registry: who
may record them, the console's spellings, the bound and the redaction."""
import json
import re

import pytest
from fixtures.coordinator import SI, lab
from fixtures.ledger_seed import seed

from magi.commands import REGISTRY, CommandError, Ctx, execute
from magi.commands import cards as CA
from magi.commands import console as CON
from magi.commands.runs import RunManager
from magi.mcp.refusal import ToolRefused
from magi.state import Refused
from magi.state import models as M
from magi.state import standing as SD

FIRST = "keep every stage of the admin API passive"
SECRET = "password: Summer2026!"


def _operator(d, s) -> Ctx:
    """The operator's command context on ledger `s` of engagement `d`, no run live."""
    return Ctx(root=d.parent, eng_dir=d, source="cli", runs=RunManager(), cfg=dict, docker=lambda: None, _store=s)


def _run(d, s, slug: str, **raw) -> str:
    return execute(_operator(d, s), slug, raw)


@pytest.fixture
def seeded(tmp_path) -> tuple:
    """(engagement dir, its ledger): a lab with SI seeded."""
    d = lab(tmp_path)
    return d, seed(d, SI)


def test_an_order_is_recorded_listed_and_withdrawn_and_one_past_thirty_active_waits_for_a_withdrawal(seeded):
    d, s = seeded
    _run(d, s, "order", text=FIRST)
    assert SD.active(s.state) == [{"id": "O-1", "text": FIRST, "status": SD.ACTIVE, "ts": s.state["orders"][0]["ts"]}]
    assert REGISTRY["order-withdraw"].choices(_operator(d, s)) == {"order": ["O-1"]}
    _run(d, s, "order-withdraw", order="O-1")
    assert SD.active(s.state) == [] and s.state["orders"][0]["status"] == SD.WITHDRAWN
    assert REGISTRY["order-withdraw"].available(_operator(d, s))[0] is False
    for i in range(SD.ORDERS_MAX):
        _run(d, s, "order", text=f"order {i}")
    before = s.state["last_seq"]
    with pytest.raises(CommandError, match="30 standing orders"):
        _run(d, s, "order", text="one too many")
    assert s.state["last_seq"] == before
    _run(d, s, "order-withdraw", order="O-2")
    _run(d, s, "order", text="one too many")
    assert len(SD.active(s.state)) == SD.ORDERS_MAX
    with pytest.raises(CommandError) as over:
        _run(d, s, "order", text="x" * (M.ORDER_MAX + 1))
    assert over.value.status == 400 and s.state["orders"][-1]["id"] == "O-32" and s.verify()


def test_no_worker_and_no_coordinator_records_an_order_a_withdrawal_or_a_reset(seeded):
    """An order naming its own id is refused too."""
    _d, s = seeded
    s.apply({"kind": "order.add", "text": FIRST}, actor="operator")
    for event in ({"kind": "order.add", "text": "another"}, {"kind": "order.withdraw", "id": "O-1"},
                  {"kind": "picture.reset"}):
        for actor in ("worker:w1", "coordinator"):
            with pytest.raises(Refused):
                s.apply(event, actor=actor)
    with pytest.raises(Refused, match="stamped by the store"):
        s.apply({"kind": "order.add", "id": "O-9", "text": "another"}, actor="operator")
    assert [o["id"] for o in s.state["orders"]] == ["O-1"] and SD.active(s.state)[0]["id"] == "O-1"


def test_a_withdrawal_of_an_unknown_or_withdrawn_order_or_of_no_id_is_refused_and_the_active_order_stays(
        seeded):
    """The words of an order text that the console reads as a withdrawal are no id."""
    d, s = seeded
    _run(d, s, "order", text=FIRST)
    _run(d, s, "order", text="then the backups")
    _run(d, s, "order-withdraw", order="O-2")
    slug, raw, _ = CON.parse("/order withdraw the scanners from the DMZ")
    for asked in ({"order": "O-9"}, {"order": "O-2"}, raw):
        with pytest.raises(CommandError) as refused:
            execute(_operator(d, s), slug, asked)
        assert refused.value.status in (400, 409), asked
    assert SD.active(s.state) == [s.state["orders"][0]] and s.state["orders"][0]["id"] == "O-1"


def test_the_bound_of_an_order_is_counted_on_the_text_it_is_recorded_with(tmp_path):
    """The redacted text is measured, by the command and by the proposal check alike."""
    d = lab(tmp_path, type_="client", mode="supervised")
    s = seed(d, SI)
    shortened = "keep the admin API first. " * 37 + "api_key=" + "Zq8" * 20
    lengthened = "keep the admin API first. " * 38 + "pass=x1"
    assert len(lengthened) <= M.ORDER_MAX < len(shortened)
    _run(d, s, "order", text=shortened)
    assert len(SD.active(s.state)[0]["text"]) <= M.ORDER_MAX
    with pytest.raises(CommandError) as refused:
        _run(d, s, "order", text=lengthened)
    assert re.search(r"\b1\d{3}\b", str(refused.value)) and len(s.state["orders"]) == 1
    assert CA.check_proposal(_operator(d, s), f"/order {shortened}")["args"]["text"] == SD.active(s.state)[0]["text"]
    with pytest.raises(ToolRefused, match=r"\b1\d{3} characters\b"):
        CA.check_proposal(_operator(d, s), f"/order {lengthened}")


def test_order_ids_are_the_same_after_a_rebuild_and_the_next_order_takes_the_next_one(seeded):
    d, s = seeded
    for text in (FIRST, "then the backups"):
        _run(d, s, "order", text=text)
    _run(d, s, "order-withdraw", order="O-1")
    _run(d, s, "order", text="then the mail server")
    before = s.state["orders"]
    s.rebuild()
    assert s.state["orders"] == before and s.verify()
    _run(d, s, "order", text="then the printers")
    assert [o["id"] for o in s.state["orders"]] == ["O-1", "O-2", "O-3", "O-4"]


def test_the_console_takes_the_spellings_the_operator_approved():
    """An order's text runs to the end of its line."""
    assert CON.parse(f"/order {FIRST}") == ("order", {"text": FIRST}, None)
    assert CON.parse("/order withdraw O-3") == ("order-withdraw", {"order": "O-3"}, None)
    assert CON.parse("/picture reset") == ("picture-reset", {}, None)
    assert CON.parse("/picture render") == ("picture-render", {}, None)


def test_on_a_secret_gated_type_an_order_is_recorded_redacted_and_the_command_says_one_value_was(tmp_path):
    d = lab(tmp_path / "client", type_="client", mode="supervised")
    s = seed(d, SI)
    said = _run(d, s, "order", text=f"log in to the admin API with {SECRET}")
    assert "1 value(s)" in said and SD.active(s.state)[0]["text"] == (
        "log in to the admin API with password: [secret: redacted]")
    assert "Summer2026" not in json.dumps(s.log.events(0))
    d = lab(tmp_path / "lab")
    s = seed(d, SI)
    assert "redacted" not in _run(d, s, "order", text=f"log in to the admin API with {SECRET}")
    assert SD.active(s.state)[0]["text"] == f"log in to the admin API with {SECRET}"
