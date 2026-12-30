"""The ledger floors (`models.EVENT_FLOOR`, `db.SCHEMA_FLOOR`): a ledger holding an event or a schema below its
floor is refused at open, read-only or not, saying what it holds and where this MAGI starts, and its file is left as
it was. Replay folds what was recorded without the apply-time checks, so a rule added at apply time never fails a
ledger recorded before it."""
import re

import pytest
from fixtures.ledger_seed import (
    gate_open,
    ledger_digest,
    mk,
    refused,
    seed,
)
from fixtures.raw_ledger import below_the_floor, recorded

from magi.state import EventStore, db
from magi.state import rows as RW


@pytest.mark.parametrize("schema", [False, True], ids=["event", "schema"])
def test_a_ledger_one_version_below_a_floor_is_refused_at_open_with_its_sentence_and_left_as_it_was(tmp_path, schema):
    """Opened, such a ledger would hold snapshot fields its writer never filled, the testing window
    (`engagement.roe`) among them, and a run would test outside it."""
    seed(mk(tmp_path), "h1").close()
    said = below_the_floor(tmp_path, schema=schema)
    was = ledger_digest(tmp_path)
    for readonly in (True, False):
        with pytest.raises(db.LedgerTooOld, match=f"^{re.escape(said)}$"):
            EventStore(tmp_path, readonly=readonly)
        assert ledger_digest(tmp_path) == was


def test_replay_folds_recorded_events_without_apply_time_checks(tmp_path):
    """Who may record a kind and the form of a port are checked as an event is applied: a recorded event a later check
    would refuse still folds, so `verify` and `rebuild` never fail on a ledger recorded before that check."""
    s = seed(mk(tmp_path), "h1")
    gate_open(s, "h1", "sweep")
    decided = {"scope_item": "h1", "next_step": "sweep", "status": "approved"}
    ports = {"host": "h1", "ports": ["22/tcp:ssh", "nope"]}
    refused(s, {"kind": "gate.decide", "actor": "worker:w1", **decided})
    refused(s, {"kind": "map.upsert_host", **ports}, match="bad port")
    recorded(s, "gate.decide", decided, actor="worker:w1")
    recorded(s, "map.upsert_host", ports, ts="2026-10-09T00:00:01Z")
    s.rebuild()
    assert [g["status"] for g in s.state["gates"]["open"]] == ["approved"]
    [host] = RW.hosts(s.map)
    assert [p["port"] for p in host["ports"]] == [22] and s.verify()
