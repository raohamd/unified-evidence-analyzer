"""Timestamp converters shared by all parsers (owner: Hamd).

Every function returns a timezone-aware UTC datetime, ready for ``Artifact.timestamp``,
or None when the stored value is empty (0 / None) or out of range.

    from_unix(1763762400)                 seconds since 1970 (Linux, Android contacts)
    from_unix_ms(1763762400000)           milliseconds (Android SMS and call log)
    from_webkit(13408235400000000)        microseconds since 1601 (Chrome, Edge)
    from_prtime(1763762400000000)         microseconds since 1970 (Firefox)
    from_filetime(134082354000000000)     100 ns ticks since 1601 (registry, LNK, prefetch)
    from_cocoa(785455200)                 seconds since 2001 (macOS, Safari)
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

EPOCH_1601 = datetime(1601, 1, 1, tzinfo=timezone.utc)
EPOCH_1970 = datetime(1970, 1, 1, tzinfo=timezone.utc)
EPOCH_2001 = datetime(2001, 1, 1, tzinfo=timezone.utc)


def _from(epoch: datetime, value, **unit) -> datetime | None:
    if not value:
        return None
    try:
        (name, scale), = unit.items()
        return epoch + timedelta(**{name: value * scale})
    except (OverflowError, ValueError):
        return None


def from_unix(seconds: float | None) -> datetime | None:
    return _from(EPOCH_1970, seconds, seconds=1)


def from_unix_ms(ms: int | None) -> datetime | None:
    return _from(EPOCH_1970, ms, milliseconds=1)


def from_prtime(us: int | None) -> datetime | None:
    return _from(EPOCH_1970, us, microseconds=1)


def from_webkit(us: int | None) -> datetime | None:
    return _from(EPOCH_1601, us, microseconds=1)


def from_filetime(ticks: int | None) -> datetime | None:
    # Whole microseconds, so large tick counts do not lose precision as floats.
    return _from(EPOCH_1601, ticks // 10 if ticks else None, microseconds=1)


def from_cocoa(seconds: float | None) -> datetime | None:
    return _from(EPOCH_2001, seconds, seconds=1)
