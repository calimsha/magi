"""A note recorded over several lines stays on its facet's line of the brief."""

from fixtures.ledger_seed import attempt, mk, on_a_line, seed, spawn

from magi.state.views import viewed


def test_a_note_recorded_over_several_lines_stays_on_its_facets_line_of_the_brief(tmp_path):
    s = mk(tmp_path)
    seed(s, "h1")
    spawn(s, "h1", worker_id="worker:w1")
    attempt(s, "h1", "get execution", note="upload filter\n  blocks .php\n\n(tried .phtml)")
    assert on_a_line(viewed(s, "spawn-brief", "h1"), "get execution 1/5", "upload filter blocks .php (tried .phtml)")
