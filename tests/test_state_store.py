"""Store and db: one transaction per `apply_many`, a refused event leaves nothing, read-only open, usage tables, the
snapshots a store keeps and pinned reads."""
from collections import OrderedDict

import pytest
from fixtures.ledger_seed import (
    gate_open,
    ledger_digest,
    mk,
    notes,
    on_a_line,
    refused,
    seed,
    spawn,
)
from fixtures.raw_ledger import tamper

import magi.state.store as store_mod
from magi.state import EventStore, Refused
from magi.state import gates as GT
from magi.state import rows as RW
from magi.state.fold.handlers import SESSIONS
from magi.state.metrics import metrics


def test_invalid_map_rejected(tmp_path):
    s = mk(tmp_path)
    s.apply({"kind": "map.upsert_host", "host": "m1", "ports": ["22/tcp:ssh"], "source": "s"})
    s.close()
    tamper(s.path, "UPDATE ports SET proto='bogus'")
    s = EventStore(tmp_path)                             # reads the tampered tables; the touched host is validated
    refused(s, {"kind": "map.upsert_host", "host": "m1", "note": "t"}, match="map hosts.ports.proto: Input should be 'tcp', 'udp' or 'sctp'")
    assert not s.verify()


def test_usage_split_between_invoiced_and_api_equivalent(tmp_path):
    s = mk(tmp_path)
    s.runs.record_usage(worker_id="w1", role="handler", binding="glm", input_tokens=10, output_tokens=1, cost_usd=0.5, cost_source="reported")
    s.runs.record_usage(worker_id="w2", role="planner", binding="opus", input_tokens=10, output_tokens=1, cost_usd=0.25, cost_source="equivalent")
    rows = {r["binding"]: r for r in s.runs.usage_by_binding()}
    assert rows["glm"]["cost_equivalent"] == 0 and rows["opus"]["cost_equivalent"] == 0.25


def test_usage_views_decompose_fresh_cache_read_cache_write_output_thought(tmp_path):
    s = mk(tmp_path)
    s.runs.record_usage(worker_id="w1", role="handler", binding="gpt", input_tokens=1000, output_tokens=40, cache_read_tokens=600,
                        cache_write_tokens=100, thought_tokens=7)
    s.runs.record_usage(worker_id="w2", role="planner", binding="gpt", input_tokens=50, output_tokens=5)
    (row,) = s.runs.usage_by_binding()
    assert (row["input_tokens"], row["fresh_input_tokens"], row["cache_read_tokens"], row["cache_write_tokens"],
            row["output_tokens"], row["thought_tokens"]) == (1050, 350, 600, 100, 45, 7)
    by_role = {r["role"]: r for r in s.runs.usage_summary()}
    assert by_role["handler"]["fresh_input_tokens"] == 300 and by_role["planner"]["cache_write_tokens"] == 0
    m = metrics(s)
    assert (m["tokens_fresh"], m["tokens_cache_read"], m["tokens_cache_write"], m["tokens_thought"]) == (350, 600, 100, 7)


def test_usage_views_total_a_ledger_holding_turn_rows_and_request_rows_alike(tmp_path):
    """A session whose driver reports a turn's total alone is one `turn` row, one whose driver reports its calls a
    `request` row per model call. Both total the same tokens and cost."""
    s = mk(tmp_path)
    figures = [(500, 15, 5, 0, 400, 0.01), (410, 30, 0, 400, 0, 0.02), (460, 6, 2, 440, 15, 0.03)]
    s.runs.record_usage(worker_id="total", role="handler", binding="glm", input_tokens=1370, output_tokens=51,
                        thought_tokens=7, cache_read_tokens=840, cache_write_tokens=415, cost_usd=0.06,
                        cost_source="reported", tokens_scope="turn", session_id="s-total")
    for inp, out, thought, cread, cwrite, cost in figures:
        s.runs.record_usage(worker_id="calls", role="handler", binding="glm", input_tokens=inp, output_tokens=out,
                            thought_tokens=thought, cache_read_tokens=cread, cache_write_tokens=cwrite, cost_usd=cost,
                            cost_source="reported", tokens_scope="request", session_id="s-calls")
    per_session = {sid: tuple(r) for sid, *r in s._conn.execute(
        "SELECT session_id, SUM(input_tokens), SUM(output_tokens), SUM(thought_tokens), SUM(cache_read_tokens), "
        "SUM(cache_write_tokens), ROUND(SUM(cost_usd), 6) FROM usage GROUP BY session_id")}
    assert per_session["s-total"] == per_session["s-calls"] == (1370, 51, 7, 840, 415, 0.06)
    (row,) = s.runs.usage_by_binding()
    assert (row["calls"], row["input_tokens"], row["output_tokens"], row["thought_tokens"]) == (4, 2740, 102, 14)
    assert (row["cache_read_tokens"], row["cache_write_tokens"]) == (1680, 830)
    assert round(row["cost_usd"], 6) == 0.12 and s.runs.cost_usd() == 0.12
    (by_role,) = s.runs.usage_summary()
    assert by_role["input_tokens"] == 2740


def test_engagement_init_records_its_directory_and_a_copied_ledger_replays_to_it(tmp_path):
    import shutil
    mk(tmp_path / "a").close()
    assert EventStore(tmp_path / "a").log.events()[0]["dir"] == str((tmp_path / "a").resolve())
    (tmp_path / "b").mkdir()
    shutil.copy(tmp_path / "a" / "magi.db", tmp_path / "b" / "magi.db")
    b = EventStore(tmp_path / "b", readonly=True)
    assert b.replay()[0]["engagement"]["dir"] == str((tmp_path / "a").resolve()) and b.verify()


def test_apply_many_is_one_transaction_and_all_or_nothing(tmp_path):
    s = mk(tmp_path)
    seed(s, "h1")
    stmts: list[str] = []
    s._conn.set_trace_callback(stmts.append)
    hosts = [{"kind": "map.upsert_host", "host": f"10.0.1.{i}", "ports": ["22/tcp:ssh"], "facts": ["os=linux"]}
             for i in range(20)]
    deltas = s.apply_many(hosts).deltas
    s._conn.set_trace_callback(None)
    assert [x for x in stmts if x in ("BEGIN IMMEDIATE", "COMMIT", "ROLLBACK")] == ["BEGIN IMMEDIATE", "COMMIT"]
    assert len(deltas) == 20 and len(RW.hosts(s.map)) == 20 and s.verify()
    before, n = s.snapshot(), len(s.log.events())
    with pytest.raises(Refused, match="bad port"):        # the third event is refused: none of them is recorded
        s.apply_many([{"kind": "map.upsert_host", "host": "10.0.2.1"}, {"kind": "journal", "category": "run", "text": "x"},
                      {"kind": "map.upsert_host", "host": "10.0.2.2", "ports": ["nope"]}])
    assert s.snapshot() == before and len(s.log.events()) == n and s.verify()
    s2 = mk(tmp_path / "seq")                             # one transaction folds exactly like one apply() each
    seed(s2, "h1")
    assert [s2.apply(h) for h in hosts] == deltas


def test_a_refused_event_leaves_db_and_cache_unchanged(tmp_path):
    s = mk(tmp_path)
    seed(s, "h1", "h2")
    spawn(s, "h1")
    spawn(s, "h2")
    before, n = s.snapshot(), len(s.log.events())
    refused(s, {"kind": "coverage.close", "scope_item": "nope"}, match="not found")                 # refused by admission
    refused(s, {"kind": "setting.set", "key": "budgets.max_concurrent_handlers", "value": 1},
            match="max_concurrent_handlers")                                                        # after the fold
    assert s.snapshot() == before
    assert len(s.log.events()) == n and s.verify()
    s.apply({"kind": "journal", "category": "operator", "text": "still writable"})
    assert s.verify()


def test_a_read_of_one_scope_items_events_holds_its_events_alone_and_a_read_naming_none_every_one(tmp_path):
    s = mk(tmp_path)
    seed(s, "h1", "h2")
    for n, si in enumerate(("h1", "h2", "h1")):
        gate_open(s, si, f"step {n}")
    every = s.log.events(kinds=GT.EVENTS)
    assert [e["next_step"] for e in s.log.events(kinds=GT.EVENTS, scope_item="h1")] == ["step 0", "step 2"]
    assert s.log.events(kinds=GT.EVENTS, scope_item="h1") == [e for e in every if e["scope_item"] == "h1"]
    assert len(every) == 3 and s.log.events(scope_item="h3") == []


def test_readonly_open_never_writes_and_verify_leaves_the_bytes_unchanged(tmp_path):
    """A read-only open of a ledger refuses every write and changes no byte of the file, `magi state verify` included;
    the reader sees the events of a writer opened beside it."""
    from typer.testing import CliRunner

    from magi.cli.main import app
    s = mk(tmp_path)
    seed(s, "h1")
    spawn(s, "h1")
    s.close()
    digest = ledger_digest(tmp_path)
    s = EventStore(tmp_path, readonly=True)
    assert s.verify() and s.projected(SESSIONS).totals()[:2] == (1, 0)
    for write in (lambda: s.apply({"kind": "journal", "category": "operator", "text": "x"}), s.rebuild,
                  lambda: s.runs.record_usage(worker_id="w", role="r", binding="b", input_tokens=1, output_tokens=1)):
        with pytest.raises(Refused, match="read-only"):
            write()
    s.close()
    r = CliRunner().invoke(app, ["state", "verify", "-d", str(tmp_path)])
    assert r.exit_code == 0
    assert ledger_digest(tmp_path) == digest
    w = EventStore(tmp_path)                                  # a writer next to the reader: the reader sees its events
    ro = EventStore(tmp_path, readonly=True)
    w.apply({"kind": "journal", "category": "operator", "text": "live"})
    assert notes(ro) == notes(w) and "live" in notes(ro) and ro.verify()


def test_a_journal_entry_folds_to_nothing_and_its_line_is_read_from_the_log(tmp_path):
    s = mk(tmp_path)
    seed(s, "h1")
    before = s.state
    s.apply({"kind": "journal", "category": "run", "scope_item": "h1", "text": "stopped with work left — h1 held"})
    assert s.state == {**before, "last_seq": before["last_seq"] + 1} and s.verify()
    assert on_a_line(notes(s).splitlines()[-1], "run", "stopped with work left — h1 held")


# ---------------------------------------------------------------- the snapshot a store keeps and pins


def test_the_snapshots_kept_hold_no_more_than_their_bound_and_the_ledger_opened_last_is_kept(tmp_path, monkeypatch):
    """`keep` leaves the ledgers it was opened on, the oldest opened dropped first: small ledgers up to KEPT_LEDGERS of
    them, else as many as KEPT_BYTES of their files hold, and the one opened last at any size."""
    paths = []
    for i in range(4):
        with mk(tmp_path / f"e{i}") as s:
            paths.append(s.path)
    weight = max(p.stat().st_size for p in paths)
    kept: OrderedDict = OrderedDict()
    monkeypatch.setattr(store_mod, "_KEPT", kept)

    def open_all(order) -> list[list]:
        held = []
        for p in order:
            EventStore(p.parent, readonly=True, keep=True).close()
            assert list(kept)[-1] == p
            assert len(kept) == 1 or sum(n for _c, n in kept.values()) <= store_mod.KEPT_BYTES
            held.append(list(kept))
        return held
    assert open_all(paths)[-1] == paths
    monkeypatch.setattr(store_mod, "KEPT_BYTES", 2 * weight + weight // 2)
    assert open_all(paths)[-1] == paths[2:]
    monkeypatch.setattr(store_mod, "KEPT_BYTES", weight // 2)
    assert open_all(paths[:1]) == [paths[:1]]


def test_a_pinned_store_reads_one_version_of_the_ledger_whatever_is_written_meanwhile(tmp_path):
    s = mk(tmp_path)
    seed(s, "h1")
    ro = EventStore(tmp_path, readonly=True)
    with ro.pinned() as head:
        events, state = ro.log.events(), ro.state
        s.apply({"kind": "journal", "category": "operator", "text": "meanwhile"})
        assert ro.head() == head and ro.log.events() == events and ro.state == state      # the write is not seen
        assert s.state["last_seq"] == head[1] + 1                                       # the snapshot other stores share is
    assert ro.head()[1] == head[1] + 1 and ro.state["last_seq"] == head[1] + 1         # unpinned, the store sees it
    with s.pinned() as mine:                                                            # a store that writes pins too
        assert mine == s.head()
