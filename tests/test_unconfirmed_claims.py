"""A claim a fresh session ended without confirming (`state/dead_ends.py`): it is unconfirmed whatever row that session
ran on, read from its recorder's handler row, and no later brief lists it (`content/rules/core.md`, the dead-end rule;
GLOSSARY "Dead end"). Records go in with the stamp a session's tools put on them (`ledger_seed.as_worker`)."""
from fixtures.ledger_seed import as_worker, deadend, mk, ret, seed, spawn

from magi.state import dead_ends as DE
from magi.state.views.spawn import spawn_brief


def test_a_claim_another_rows_session_lapsed_is_offered_to_no_later_session_of_any_row(tmp_path):
    """A claim another row's fresh session was offered and did not confirm is unconfirmed: no later session of any row is
    offered it or finds it among its brief's claims."""
    s = mk(tmp_path)
    seed(s, "h1", "h2", "h3")
    spawn(s, "h1", worker_id="worker:w1")
    as_worker(s, deadend(objective="crack the admin hash", generalizes=True), "worker:w1")       # DE-1
    ret(s, "h1", ending="handback")
    spawn(s, "h2", worker_id="worker:w2")
    assert next(h for h in s.state["handlers"] if h["scope_item"] == "h2")["offered_claims"] == ["DE-1"]
    assert "unconfirmed=DE-1" in ret(s, "h2", ending="handback")
    assert DE.unconfirmed(s.state) == {"DE-1"} and DE.status_of(s.state["dead_ends"][0], DE.unconfirmed(s.state)) \
        == DE.UNCONFIRMED
    for si, worker in (("h3", "worker:w3"), ("h1", "worker:w4")):
        spawn(s, si, worker_id=worker)
        assert "offered_claims" not in next(h for h in s.state["handlers"] if h["scope_item"] == si)
        assert DE.shown(s.state, si, DE.CLAIMED) == []
        assert "DE-1" not in spawn_brief(s.state, s.map, si)
    assert s.verify() and s.replay()[0]["handlers"] == s.state["handlers"]


def test_a_claim_past_those_a_brief_shows_is_not_lapsed_by_the_session_and_is_offered_to_the_next(tmp_path):
    """A session that confirms none lapses only the claims its brief showed; those past them are offered to the next."""
    s = mk(tmp_path)
    seed(s, "h1", "h2")
    spawn(s, "h1", worker_id="worker:w1")
    made = [f"DE-{n}" for n in range(1, DE.SHOWN_MAX + 3)]
    for n in range(len(made)):
        as_worker(s, deadend(objective=f"crack hash {n}", generalizes=True), "worker:w1")
    ret(s, "h1", ending="handback")

    def shown() -> list[str]:
        return [i for i in made if f"  - {i} " in spawn_brief(s.state, s.map, "h2")]
    spawn(s, "h2", worker_id="worker:w2")
    assert shown() == made[2:]
    ret(s, "h2", ending="handback")
    assert DE.unconfirmed(s.state) == set(made[2:])
    spawn(s, "h2", worker_id="worker:w3")
    assert shown() == made[:2] and s.verify()
