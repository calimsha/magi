"""The planner's queue (`coverage.queue`, `state/fold/queue.py`): who records one and which rows it may name, how it
orders the rows inside the classes `allocation.rank` gives and never across them, when it lapses, the slots it fills
(`metrics.planner_queue`), the views that show it, a pass that cannot start a row it names, and the order a store
reopened on its ledger ranks in."""

from fixtures.ledger_seed import (
    REPO,
    audited,
    knobs,
    mk,
    on_a_line,
    ret,
    seed,
    spawn,
    surfaces,
)
from fixtures.web import ENG, seeded_client

from magi.state import EventStore
from magi.state.allocation import queued, rank
from magi.state.metrics import metrics
from magi.state.views import viewed

# REPO's audit surfaces, in the order the planner proposed them
SLUGS = ("auth-session", "privilege-escalation", "module-framework-classes", "sql-injection-sinks",
         "dynamic-resource-action-dispatch", "unrestricted-file-upload", "file-acl", "path-handling", "module-app",
         "ssrf-redirect", "config-disclosure")


def _queue(s, *rows, spawns=8, actor="planner") -> str:
    """The planner's queue of `rows` with the `spawns` the coordinator stamps, recorded as `actor`: the store's
    delta."""
    return s.apply({"kind": "coverage.queue", "rows": list(rows), "reason": "the records point there first",
                    "spawns": spawns}, actor=actor)


def _order(s) -> list[str]:
    return [c["scope_item"] for c in rank(s.state, {}, {})[0]]


def _repo(tmp_path):
    """A code audit of REPO whose audit surfaces are SLUGS, four handlers at once in all: the store, and each
    surface's row by its slug."""
    s = mk(tmp_path, type_="codeaudit", mode="supervised")
    audited(s)
    knobs(s, max_concurrent_handlers=4)
    return s, dict(zip(SLUGS, surfaces(s, REPO, *SLUGS), strict=True))


def _worked(s, *rows: str) -> None:
    """Each of `rows` had a session and is idle in progress."""
    for si in rows:
        spawn(s, si)
        ret(s, si)


def test_the_queue_orders_the_untouched_surfaces_and_the_resumes_each_inside_its_class(tmp_path):
    """Five surfaces are idle in progress and six untouched: a queued untouched row goes before the other untouched
    ones, and a queued resume first among the resumes, after every untouched row."""
    s, r = _repo(tmp_path)
    worked = [r[x] for x in SLUGS[:5]]
    _worked(s, *worked)
    assert _order(s)[:4] == [r["unrestricted-file-upload"], r["file-acl"], r["path-handling"], r["module-app"]]
    _queue(s, r["path-handling"], r["config-disclosure"], r["dynamic-resource-action-dispatch"])
    cands = rank(s.state, {}, {})[0]
    assert [c["scope_item"] for c in cands] == [
        r["path-handling"], r["config-disclosure"], r["unrestricted-file-upload"], r["file-acl"], r["module-app"],
        r["ssrf-redirect"], r["dynamic-resource-action-dispatch"], *worked[:4]]
    assert [c["why"] for c in cands[:3]] == ["first/cold/queued#1", "first/cold/queued#2", "first/cold"]
    assert cands[6]["why"] == "first/resume/cold/queued#3" and s.verify()


def test_a_row_that_starts_leaves_the_queue_and_its_spawn_names_the_queue_it_came_from(tmp_path):
    """A spawn of a queued row, a resume too, is stamped with the sequence number the queue was recorded after;
    a spawn of any other row is stamped None and leaves the queue as it is."""
    s = mk(tmp_path)
    seed(s, "10.0.0.5", "10.0.0.6", "10.0.0.7")
    _worked(s, "10.0.0.7")
    at = s.state["last_seq"]
    _queue(s, "10.0.0.6", "10.0.0.7")
    spawn(s, "10.0.0.7", resume=True)                   # the second row starts first: the first keeps its place
    assert queued(s.state) == ("10.0.0.6",)
    ret(s, "10.0.0.7")
    spawn(s, "10.0.0.5")
    assert queued(s.state) == ("10.0.0.6",)
    spawn(s, "10.0.0.6")
    assert queued(s.state) == () and "queue" not in s.state and s.verify()
    assert [(e["scope_item"], e["from_queue"]) for e in s.log.events(at, ("handler.spawn",))] == [
        ("10.0.0.7", at), ("10.0.0.5", None), ("10.0.0.6", at)]


def test_the_queue_lapses_after_the_fresh_spawns_it_stands_for_whatever_rows_they_start(tmp_path):
    """A queue standing for two spawns lapses at the second fresh spawn since it was recorded, of a row it names or
    not; a resume is no spawn."""
    s = mk(tmp_path)
    seed(s, "10.0.0.5", "10.0.0.6", "10.0.0.7", "10.0.0.8")
    _queue(s, "10.0.0.7", "10.0.0.8", spawns=2)
    _worked(s, "10.0.0.5")
    spawn(s, "10.0.0.5", resume=True)
    assert queued(s.state) == ("10.0.0.7", "10.0.0.8")
    spawn(s, "10.0.0.6")
    assert queued(s.state) == () and s.verify()


def test_the_run_metrics_count_the_queues_their_fills_and_the_fills_after_the_hand_back_that_freed_the_slot(tmp_path):
    """`planner_queue` counts the queues recorded, the fresh spawns that took a queued row and, of those, the ones
    whose queue was recorded after the newest hand-back before the spawn; a resume of a queued row is no fill."""
    s = mk(tmp_path)
    seed(s, "10.0.0.5", "10.0.0.6", "10.0.0.7")
    spawn(s, "10.0.0.5")
    _queue(s, "10.0.0.6", "10.0.0.7")
    ret(s, "10.0.0.5")
    spawn(s, "10.0.0.6")                                # from a queue written before the hand-back that freed its slot
    _queue(s, "10.0.0.7")
    spawn(s, "10.0.0.7")                                # from a queue written after it
    ret(s, "10.0.0.6")
    _queue(s, "10.0.0.5")
    spawn(s, "10.0.0.5", resume=True)
    assert metrics(s)["planner_queue"] == {"queues": 3, "fills": 2, "fresh_fills": 1}


def test_the_next_lens_and_the_targets_view_mark_a_queued_candidate_with_its_place(tmp_path):
    """Both say a queued candidate's place in the queue in force, which counts a row that is no candidate now (the
    running 10.0.0.5), and say nothing of the queue for a row it does not name."""
    c, _root, d = seeded_client(tmp_path, browser=True)
    with EventStore(d) as s:
        seed(s, "10.0.0.6", "10.0.0.7")
        _queue(s, "10.0.0.5", "10.0.0.7")
        lens = viewed(s, "next")
    assert on_a_line(lens, "10.0.0.7", "cold/queued#2") and not on_a_line(lens, "10.0.0.6", "queued")
    assert c.get(f"{ENG}/targets/10.0.0.7").json()["x"]["rank_why"] == "first/cold/queued#2"
    assert c.get(f"{ENG}/targets/10.0.0.6").json()["x"]["rank_why"] == "first/cold"
