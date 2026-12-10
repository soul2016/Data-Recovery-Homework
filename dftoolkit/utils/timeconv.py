"""Timestamp conversion helpers: FILETIME (NTFS), FAT dates, Unix time."""

import datetime

_EPOCH_1601 = datetime.datetime(1601, 1, 1, tzinfo=datetime.timezone.utc)
_EPOCH_1970 = datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc)


def filetime_to_dt(ft):
    """FILETIME (100-ns units since 1601-01-01, 8 bytes or int) -> datetime UTC."""
    if isinstance(ft, (bytes, bytearray)):
        if len(ft) != 8:
            raise ValueError("FILETIME must be 8 bytes")
        ft = int.from_bytes(ft, "little")
    if ft == 0:
        return None
    return _EPOCH_1601 + datetime.timedelta(microseconds=ft // 10)


def unix_to_dt(ts):
    if ts in (0, None):
        return None
    return _EPOCH_1970 + datetime.timedelta(seconds=ts)


def dt_to_filetime(dt):
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=datetime.timezone.utc)
    delta = dt - _EPOCH_1601
    return int(delta.total_seconds() * 10_000_000)


def fat_datetime_to_dt(date_word, time_word):
    """FAT packed 16-bit date/time words -> datetime (naive, local)."""
    year = 1980 + ((date_word >> 9) & 0x7F)
    month = (date_word >> 5) & 0x0F
    day = date_word & 0x1F
    hour = (time_word >> 11) & 0x1F
    minute = (time_word >> 5) & 0x3F
    sec2 = time_word & 0x1F
    try:
        return datetime.datetime(year, month, day, hour, minute, sec2 * 2)
    except ValueError:
        return None


def dt_to_fat_datetime(dt):
    """datetime -> (date_word, time_word). Two-second granularity."""
    date_word = ((max(dt.year, 1980) - 1980) << 9) | (dt.month << 5) | dt.day
    time_word = (dt.hour << 11) | (dt.minute << 5) | (dt.second // 2)
    return date_word, time_word
