"""The UTC timestamps of records and file names, in three formats, and their readers. A reader answers None for text
that is no stamp, and never raises."""
from __future__ import annotations

from datetime import UTC, datetime

STAMP = "%Y-%m-%dT%H:%M:%SZ"
COMPACT = "%Y%m%dT%H%M%SZ"


def _utc(at: datetime | float | None) -> datetime:
    """`at`, an aware datetime or seconds since the epoch, in UTC; now when None."""
    if at is None:
        return datetime.now(UTC)
    if isinstance(at, datetime):
        return at.astimezone(UTC)
    return datetime.fromtimestamp(at, UTC)


def utc_stamp(at: datetime | float | None = None) -> str:
    """The stamp a record carries, in whole seconds: `2000-01-01T08:30:00Z`."""
    return _utc(at).strftime(STAMP)


def utc_compact(at: datetime | float | None = None) -> str:
    """The stamp of a file or directory name, in whole seconds: `20000101T083000Z`."""
    return _utc(at).strftime(COMPACT)


def utc_precise(at: datetime | float | None = None) -> str:
    """A stamp with microseconds and a fixed width (`2000-01-01T08:30:00.123456+00:00`), so that string order is time
    order. Never compare it as text with `utc_stamp`'s, which has another format."""
    return _utc(at).isoformat(timespec="microseconds")


def parse_stamp(text: object) -> datetime | None:
    """The time an ISO 8601 stamp names, read as UTC when it names no zone."""
    if not isinstance(text, str) or not text:
        return None
    try:
        at = datetime.fromisoformat(text)
    except ValueError:
        return None
    return at if at.tzinfo is not None else at.replace(tzinfo=UTC)


def parse_compact(text: object) -> datetime | None:
    """The time a `utc_compact` stamp names."""
    if not isinstance(text, str):
        return None
    try:
        return datetime.strptime(text, COMPACT).replace(tzinfo=UTC)
    except ValueError:
        return None


def seconds_since(stamp: object, now: datetime | None = None) -> float | None:
    """The age in seconds of the ISO stamp `stamp` at `now`, negative for a stamp in the future."""
    at = parse_stamp(stamp)
    return None if at is None else ((now or datetime.now(UTC)) - at).total_seconds()
