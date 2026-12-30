"""`owed.GatedRows`: the rows the open gates hold."""

from fixtures.ledger_random import ROWS
from fixtures.ledger_seed import (
    gate_open,
    mk,
    seed,
)

from magi.coordinator import owed as OW
from magi.state import gates as GT


def test_an_open_gate_holds_its_row_unless_it_is_a_review_outside_the_authors_family(tmp_path):
    s = seed(mk(tmp_path), *ROWS)
    gate_open(s, ROWS[0], "write a marker")
    gate_open(s, ROWS[1], "review outside the author's family", "operator", ask=GT.REVIEW_FAMILY)
    gated = OW.GatedRows(s.state)
    assert [si in gated for si in (*ROWS, "none")] == [True, False, False, False, False]
    assert gated.rows == {ROWS[0]}
