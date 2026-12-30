"""`magi.clock`: the stamp a record carries, the compact stamp of an archive's name, and their readers, with one rule
for text that is no stamp."""
from datetime import UTC, datetime, timedelta, timezone

import pytest

from magi import clock as CK

AT = datetime(2026, 10, 9, 14, 57, 49, tzinfo=UTC)


def test_the_compact_stamp_reads_back_as_the_time_it_was_written_from():
    assert CK.utc_compact(AT) == "20261009T145749Z" and CK.parse_compact(CK.utc_compact(AT)) == AT
    zoned = AT.astimezone(timezone(timedelta(hours=2)))
    assert CK.utc_compact(zoned) == "20261009T145749Z" and CK.utc_compact(AT.timestamp()) == "20261009T145749Z"
    now = CK.parse_compact(CK.utc_compact())
    assert now is not None and abs((datetime.now(UTC) - now).total_seconds()) < 5


@pytest.mark.parametrize("text", ["", "2026-10-09T14:57:49Z", "20261009T145749", "20261009T145749Zz", "20261309T145749Z",
                                  None, 20261009, b"20261009T145749Z"])
def test_a_text_that_is_not_exactly_a_compact_stamp_reads_as_none(text):
    assert CK.parse_compact(text) is None


@pytest.mark.parametrize("text", ["", "not a stamp", "2026-13-40T00:00:00Z", None, 1796000000, b"2026-10-09T14:57:49Z"])
def test_a_malformed_stamp_has_no_time_and_no_age_whatever_the_caller(text):
    """Both readers answer None, never zero and never an error."""
    assert CK.parse_stamp(text) is None and CK.seconds_since(text) is None


def test_every_stamp_the_clock_writes_reads_back_and_a_zoneless_one_is_utc():
    assert CK.parse_stamp(CK.utc_stamp(AT)) == AT and CK.parse_stamp(CK.utc_precise(AT)) == AT
    assert CK.parse_stamp("2026-10-09T14:57:49") == AT and CK.parse_stamp("2026-10-09T16:57:49+02:00") == AT


def test_the_age_of_a_stamp_counts_from_now_or_from_the_time_given_and_is_negative_in_the_future():
    assert CK.seconds_since("2026-10-09T14:57:49Z", AT + timedelta(seconds=90)) == 90
    assert CK.seconds_since("2026-10-09T14:57:49", AT + timedelta(seconds=90)) == 90
    assert CK.seconds_since(CK.utc_stamp(AT), AT - timedelta(seconds=5)) == -5
    age = CK.seconds_since(CK.utc_stamp())
    assert age is not None and 0 <= age < 5
