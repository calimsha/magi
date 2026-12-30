"""The change feed (`state/changes.py`, ADR-0034): a cursor is answered for its own ledger file alone, and the answers
of two spans joined are the answer of both."""
import shutil

import pytest
from fixtures.ledger_random import random_run
from fixtures.ledger_seed import mk

from magi.state import EventStore
from magi.state.changes import Changes

JOURNAL = {"kind": "journal", "category": "run", "text": "x"}


@pytest.mark.parametrize("readonly", (False, True))
def test_a_pins_cursor_on_another_file_with_the_same_key_answers_whole(tmp_path, readonly):
    a, b = tmp_path / "a", tmp_path / "b"
    with mk(a) as s:
        s.apply(JOURNAL)
    shutil.copytree(a, b)

    with EventStore(a, readonly=readonly) as first, EventStore(b) as second:
        with first.pinned() as cursor:
            assert first.changes(cursor) == Changes(cursor)
        assert second.head() == cursor
        assert second.changes(cursor).whole
        assert second.changes(tuple(cursor)) == Changes(cursor)


@pytest.mark.parametrize("seed", range(3))
def test_the_answers_of_two_spans_joined_are_the_answer_of_both(tmp_path, seed):
    s = mk(tmp_path)
    heads, spans = [s.head()], []

    def each(*_a) -> None:
        spans.append(s.changes(heads[-1]))
        heads.append(s.head())
    random_run(s, seed, 60, each)
    whole = Changes(heads[0], whole=True)
    for first in range(len(spans)):
        joined = Changes(heads[first])
        for span in spans[first:]:
            joined = joined.then(span)
        assert joined == s.changes(heads[first])
        assert joined.then(Changes(s.head())) == joined and whole.then(joined).whole and joined.then(whole).whole
