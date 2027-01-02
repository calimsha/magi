"""The ledger floors (`models.EVENT_FLOOR`, `db.SCHEMA_FLOOR`): a ledger holding an event or a schema below its
floor is refused at open, read-only or not, saying what it holds and where this MAGI starts, and its file is left as
it was. Replay folds what was recorded without the apply-time checks, so a rule added at apply time never fails a
ledger recorded before it."""
import re
from datetime import UTC, datetime

import pytest
from fixtures.changes import observed
from fixtures.ledger_seed import (
    as_worker,
    attempt,
    deadend,
    gate_open,
    ledger_digest,
    mk,
    refused,
    reopened,
    seed,
)
from fixtures.raw_ledger import below_the_floor, of_the_floor, recorded

from magi.clock import utc_stamp
from magi.state import EventStore, db
from magi.state import access as AC
from magi.state import chain_links as CL
from magi.state import fixtures as FX
from magi.state import footholds as FH
from magi.state import intel as IT
from magi.state import models as M
from magi.state import placement as PL
from magi.state import rows as RW
from magi.state import runs as RN
from magi.state import standing as SD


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


def test_a_ledger_as_the_floor_made_it_opens_in_both_modes_with_every_section_and_is_written_to(tmp_path):
    """A table that exists keeps its shape until the floor rises. What this code adds to a row of such a ledger is kept
    beside it, and reads back."""
    of_the_floor(tmp_path)
    was, held = ledger_digest(tmp_path), []
    for readonly in (True, False):
        with EventStore(tmp_path, readonly=readonly) as s:
            st, mp = observed(s)
            assert [n for n, x in db.SECTIONS.items() if not (mp if x.in_map else st).get(n)] == [
                CL.REACHES, CL.ENDS, "supports", "planner_status", PL.ADDRESSES] and st["gates"]["open"]
            assert [j.id for j in s.runs.jobs()] == ["j1"] and s.runs.cracks() == {} and s.verify()
            with s.borrowed() as (now, hosts):
                assert {h.at.host for h in FH.held(now, hosts)} == {r.host for r in AC.held(now, hosts)}
            held.append((st, mp))
        assert not readonly or ledger_digest(tmp_path) == was
    assert held[0] == held[1]
    s, si, worker = EventStore(tmp_path), "10.0.0.5", "worker:w1"
    hop = s.state["attack_chain"][0]
    as_worker(s, {"kind": "chainlink", "from": hop["from"], "to": hop["to"], "via": hop["via"], "reaches": ["*.lab"]}, worker)
    as_worker(s, {"kind": "chainlink", "from": "outside", "to": f"{si} 80/tcp (reads data)", "via": "a query", "start": "outside",
                  "end": {"host": si, "service": "80/tcp", "level": "reads"}}, worker)
    change = {"kind": "cleanup.add", "what": "sign-up switched off", "cleanup_kind": "state-change", "host": "shop.lab"}
    as_worker(s, change, worker)
    record = {"kind": "fixture.add", "what": "a DNS record", "where": "the zone", "removal": "delete it", "removable": True}
    as_worker(s, {**record, "name": "cb1.lab.test", "address": "10.10.14.9"}, worker)
    attempt(s, si, "root flag", "achieved", not_a_finding="a flag read, the lab's milestone")
    s.apply({"kind": "goal.met", "id": "G-2", "results": [{"row": si, "facet": "root flag"}]}, actor="planner")
    s.runs.record_transcript(ts=1790000100.0, worker_id="w1", tool=RN.CRACK_ENDED, summary="none found",
                             path="/workspace/jobs/j1", exit_code=0, duration_ms=0)
    s.apply({"kind": "handler.return", "scope_item": si, "status": "idle", "waiting_for": "port",
             "waiting_on": {"port": ["445"]}})
    status = {"where": "2 of 5 accounts of the shop are ours", "next": "The order export, as a plain customer"}
    s.apply({"kind": "picture.set", "text": "the shop first", "status": status, "started_at": s.state["last_seq"]}, actor="planner")
    s.apply({"kind": "login.seen", "service": "ssh", "answers": {"refused": {si: ["root"]}}})
    s.apply({"kind": "login.try", "realm": si, "accounts": {"root": 2}, "at": utc_stamp()})
    waits = {"kind": "port", "host": si, "port": 8443, "proto": "tcp"}
    as_worker(s, deadend(si, unless=["the console answers"], awaits=[waits], facet="the console", severity="low"), worker)
    as_worker(s, {"kind": "map.upsert_host", "host": si, "addresses": ["10.0.9.5/24"]}, worker)
    assert s.verify()
    s = reopened(s, tmp_path)
    assert AC.counted(s.projected(AC.ACCESS), (si,), ("root",), M.TryLimit(tries=9, minutes=9), datetime.now(UTC))["root"][0] == 3
    assert [IT.changed_on(x) for x in s.state["cleanup"]] == [si, si, "https://shop.lab", si]
    assert FX.names(s.state) == [("cb1.lab.test", "10.10.14.9")]
    assert s.state["goals_met"][-1]["results"] and CL.reaching(s.state, hop) and s.runs.cracks()["j1"].whole
    assert (SD.status(s.state) or {})["next"] == status["next"]
    assert [d.get("awaits") for d in s.state["dead_ends"]] == [None, [{"condition": 1, **waits}]]
    assert s.state[PL.ADDRESSES] == [{"host": si, "address": "10.0.9.5", "by": worker}]
    s.rebuild()                                                  # each table written whole
    assert reopened(s, tmp_path).verify()
