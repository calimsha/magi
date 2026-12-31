"""Each hook sees the work of a path known to do it, so a count that stays zero because its hook no longer
reaches the code (a renamed function, one bound by name before the patch) is caught."""
import pytest
import scale_paths as SP

CASES = [
    ("sql", SP.apply_journal),
    ("decoded", SP.apply_cred_set_new),
    ("json", SP.apply_cred_set_new),
    ("instance_rows", SP.apply_finding_add_instance),
    ("detached", SP.apply_gate_decide),
    ("frozen", SP.apply_journal),
    ("hosts_visited", SP.lens("planner-chain")),
    ("creds_scanned", SP.creds_of_a_row),
    ("gates_scanned", SP.apply_gate_decide),
    ("names_indexed", SP.coordinator_tick_after_map_write),
    ("facts_scanned", SP.apply_map_upsert_host_existing),
    ("line_steps", SP.check_scope_plain),
]
NAMED = [("memo_builds", SP.ranking_after_map_write), ("loop_steps", SP.waiting), ("members_read", SP.recon)]


@pytest.mark.parametrize(("metric", "builder"), CASES, ids=[f"{m}-{b.__name__}" for m, b in CASES])
def test_each_hook_counts_the_work_it_names(metric, builder, counted):
    assert counted(builder, 1)[metric] > 0


@pytest.mark.parametrize(("metric", "builder"), NAMED, ids=[m for m, _ in NAMED])
def test_each_hook_of_the_named_hosts_counts_the_work_it_names(metric, builder, counted):
    assert counted(builder, 1, named=True)[metric] > 0


def test_the_copies_hook_counts_the_plain_copies_a_reader_makes():
    """No path of the gate copies a snapshot, so the hook is held to a copy made directly (`frozen.thaw`)."""
    from scale_work import Work

    from magi.state.frozen import thaw
    with Work() as counts:
        thaw({"a": [1]})
    assert counts["copies"] == 1


def test_the_regex_hook_counts_the_patterns_the_account_guard_compiles():
    """No path of the gate compiles a pattern at each call, so the hook is held to one compiled through the guard's
    module."""
    from scale_work import Work

    from magi.mcp import accountguard
    with Work() as counts:
        accountguard.re.compile("svc")
    assert counts["regex_compiled"] == 1


def test_the_paged_hook_counts_the_rows_each_bounded_read_returns(ledgers):
    """No path of the gate reads a page of the log, so the hook is held to the three bounded reads made directly."""
    from scale_seed import ENGAGEMENT
    from scale_work import Work

    from magi.state import EventStore
    with EventStore(ledgers(1) / ENGAGEMENT, readonly=True) as s, Work() as counts:
        page = s.log.events_after(0, None, limit=3)
        s.log.newest(None, limit=2)
        s.log.recorded_at([e["seq"] for e in page])
    assert counts["paged"] == 8 and counts["events"] == 0


def test_the_rows_asked_hook_counts_each_row_a_reader_asks_once(ledgers):
    """The hook is held to one walk of every row for whether it takes work, and to the first reading of the coverage
    section the reactions make, which asks no hold."""
    from scale_seed import ENGAGEMENT, UNIT
    from scale_work import Work

    from magi.state import EventStore
    from magi.state import lifecycle as LC
    from magi.state import reactions as RX
    from magi.state.fold.map import CVES
    with EventStore(ledgers(1) / ENGAGEMENT, readonly=True) as s:
        with Work() as walked:
            for r in s.state["coverage"]:
                LC.takes_work(s.state, r)
        with Work() as indexed:
            RX.due(s.state, s.map, s.projected(CVES))
    assert walked["rows_asked"] == indexed["rows_asked"] == UNIT["rows"]


def test_the_findings_scanned_hook_counts_the_findings_a_first_reading_of_the_leads_walks(ledgers):
    """No steady path of the gate walks the findings (leads are kept per findings section), so a first reading is
    made directly."""
    from scale_seed import ENGAGEMENT
    from scale_work import Work

    from magi.state import EventStore
    from magi.state import facets as FC
    with EventStore(ledgers(1) / ENGAGEMENT, readonly=True) as s, Work() as counts:
        found = len(s.state["findings"])
        FC.leads_by_row(s.state)
        FC.leads_of(s.state, "h1")
    assert counts["findings_scanned"] == found > 0


def test_the_events_hook_counts_the_rows_a_whole_reading_of_the_log_returns(ledgers):
    """No path of the gate reads the log whole, so the hook is held to a whole reading made directly."""
    from scale_seed import ENGAGEMENT
    from scale_work import Work

    from magi.state import EventStore
    with EventStore(ledgers(1) / ENGAGEMENT, readonly=True) as s, Work() as counts:
        read = s.log.events(kinds=("gate.open",))
    assert counts["events"] == len(read) > 0 and counts["paged"] == 0
