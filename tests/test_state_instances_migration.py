"""A finding's instances are kept in a table of their own, and the snapshot's row keeps the summary of them."""
import pytest

from magi.state import findings as F


def test_a_row_whose_instances_were_not_loaded_raises_rather_than_reading_none():
    """A row whose summary says it has instances and that carries none was not loaded: no check may pass on an
    empty list."""
    loaded = {"id": "F-1", "instances": [{"id": "I-1"}], "instance_summary": {"held": 1}}
    assert F.instance_records(loaded) == [{"id": "I-1"}]
    with pytest.raises(LookupError, match="F-1"):
        F.instance_records({"id": "F-1", "instance_summary": {"held": 1}})
    assert F.instance_records({"id": "F-2"}) == []
