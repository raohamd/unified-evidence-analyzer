"""Tests for browser cookies and photo EXIF/GPS parsers (synthetic data only)."""

import json
import sqlite3
import struct
from datetime import datetime, timezone

from uea.core.artifact import ArtifactType, SourcePlatform
from uea.parsers.browser_android_macos import cookies, photo_exif

UTC = timezone.utc
T1 = datetime(2024, 6, 1, 10, 0, 0, tzinfo=UTC)
T2 = datetime(2024, 6, 2, 12, 30, 0, tzinfo=UTC)
T3 = datetime(2025, 6, 1, 0, 0, 0, tzinfo=UTC)


def webkit(dt):
    return int((dt.timestamp() + 11_644_473_600) * 1_000_000)


def cocoa(dt):
    return dt.timestamp() - 978_307_200


# --------------------------------------------------------------------------- cookies


def test_chromium_cookies(tmp_path):
    db = tmp_path / "Users/ali/AppData/Local/Google/Chrome/User Data/Default/Network/Cookies"
    db.parent.mkdir(parents=True)
    con = sqlite3.connect(db)
    con.execute("""CREATE TABLE cookies (creation_utc INTEGER, host_key TEXT, name TEXT,
        value TEXT, encrypted_value BLOB, path TEXT, expires_utc INTEGER, is_secure INTEGER,
        is_httponly INTEGER, last_access_utc INTEGER, has_expires INTEGER,
        is_persistent INTEGER, priority INTEGER, samesite INTEGER, last_update_utc INTEGER)""")
    con.execute("INSERT INTO cookies VALUES (?,'.github.com','_gh_sess','',X'763130aabb','/',"
                "?,1,1,?,1,1,1,1,?)", (webkit(T1), webkit(T3), webkit(T2), webkit(T1)))
    con.commit()
    con.close()

    arts = cookies.parse(tmp_path, "EV300")
    assert len(arts) == 1
    c = arts[0]
    assert c.timestamp == T1 and c.artifact_type is ArtifactType.BROWSER_COOKIE
    assert c.description == "Chrome cookie set by .github.com: _gh_sess"
    assert c.extra["profile"] == "Default"  # not "Network"
    assert c.extra["value_encrypted"] is True and c.extra["value"] is None
    assert c.extra["last_accessed"] == T2.isoformat()
    assert c.extra["expires"] == T3.isoformat()
    assert c.extra["same_site"] == "lax" and c.user == "ali"


def test_firefox_cookies(tmp_path):
    db = tmp_path / "cookies.sqlite"
    con = sqlite3.connect(db)
    con.execute("""CREATE TABLE moz_cookies (id INTEGER PRIMARY KEY, originAttributes TEXT,
        name TEXT, value TEXT, host TEXT, path TEXT, expiry INTEGER, lastAccessed INTEGER,
        creationTime INTEGER, isSecure INTEGER, isHttpOnly INTEGER, sameSite INTEGER)""")
    us = lambda dt: int(dt.timestamp() * 1_000_000)  # noqa: E731
    con.execute("INSERT INTO moz_cookies VALUES (1,'','sid','abc','.example.org','/',?,?,?,1,0,"
                "0)", (int(T3.timestamp()), us(T2), us(T1)))  # expiry in seconds
    con.execute("INSERT INTO moz_cookies VALUES (2,'','pref','x','news.test','/',?,?,?,0,0,0)",
                (int(T3.timestamp() * 1000), us(T2), us(T2)))  # newer: milliseconds
    con.commit()
    con.close()

    arts = cookies.parse(db, "EV301")
    assert [a.timestamp for a in arts] == [T1, T2]
    assert arts[0].extra["value"] == "abc" and arts[0].extra["secure"] is True
    assert arts[0].extra["expires"] == T3.isoformat()
    assert arts[1].extra["expires"] == T3.isoformat()


def build_binarycookies(items):
    """Write Apple's binarycookies format (see cookies.read_binarycookies docstring)."""
    records = []
    for host, name, path, value, flags, expiry, created in items:
        strings = b""
        offs = []
        for s in (host, name, path, value):
            offs.append(56 + len(strings))
            strings += s.encode() + b"\x00"
        rec = struct.pack("<8I", 56 + len(strings), 0, flags, 0, *offs)
        rec += b"\x00" * 8 + struct.pack("<2d", cocoa(expiry), cocoa(created)) + strings
        records.append(rec)
    header_len = 4 + 4 + 4 * len(records) + 4
    page = b"\x00\x00\x01\x00" + struct.pack("<I", len(records))
    pos = header_len
    for rec in records:
        page += struct.pack("<I", pos)
        pos += len(rec)
    page += b"\x00\x00\x00\x00" + b"".join(records)
    return b"cook" + struct.pack(">I", 1) + struct.pack(">I", len(page)) + page + b"\x00" * 8


def test_safari_binarycookies(tmp_path):
    f = tmp_path / "Users/hafsah/Library/Cookies/Cookies.binarycookies"
    f.parent.mkdir(parents=True)
    f.write_bytes(build_binarycookies([
        (".apple.com", "dslang", "/", "US-EN", 1, T3, T2),
        ("bank.test", "session", "/login", "s3cr3t", 5, T3, T1),
    ]))
    arts = cookies.parse(tmp_path, "EV302")
    assert [a.extra["name"] for a in arts] == ["session", "dslang"]
    s = arts[0]
    assert s.timestamp == T1 and s.extra["secure"] and s.extra["http_only"]
    assert s.extra["path"] == "/login" and s.extra["value"] == "s3cr3t"
    assert s.description == "Safari cookie set by bank.test: session"
    assert arts[1].extra["http_only"] is False and arts[1].user == "hafsah"
    for a in arts:
        json.dumps(a.extra)


# --------------------------------------------------------------------------- EXIF


def build_jpeg(ifd0, exif=None, gps=None, big_endian=False):
    """Minimal JPEG: SOI + APP1(Exif TIFF) + EOI. Entries: tag -> (type, value)."""
    bo = ">" if big_endian else "<"

    def encode(typ, val):
        if typ == 2:
            return val.encode() + b"\x00", len(val) + 1
        if typ == 3:
            return struct.pack(bo + "H", val), 1
        if typ == 4:
            return struct.pack(bo + "I", val), 1
        if typ == 1:
            return bytes(val), len(val)
        if typ == 5:
            vals = val if isinstance(val, tuple) else (val,)
            out = b""
            for v in vals:
                out += struct.pack(bo + "II", round(v * 10000), 10000)
            return out, len(vals)
        raise ValueError(typ)

    def ifd_bytes(entries, start):
        n = len(entries)
        data_start = start + 2 + 12 * n + 4
        body, data = struct.pack(bo + "H", n), b""
        for tag in sorted(entries):
            typ, val = entries[tag]
            raw, count = encode(typ, val)
            if len(raw) <= 4:
                body += struct.pack(bo + "HHI", tag, typ, count) + raw.ljust(4, b"\x00")
            else:
                body += struct.pack(bo + "HHII", tag, typ, count, data_start + len(data))
                data += raw + (b"\x00" if len(raw) % 2 else b"")
        return body + b"\x00\x00\x00\x00" + data

    ifd0 = dict(ifd0)
    if exif:
        ifd0[0x8769] = (4, 0)
    if gps:
        ifd0[0x8825] = (4, 0)
    size0 = len(ifd_bytes(ifd0, 8))
    exif_off = 8 + size0
    exif_b = ifd_bytes(exif, exif_off) if exif else b""
    gps_off = exif_off + len(exif_b)
    if exif:
        ifd0[0x8769] = (4, exif_off)
    if gps:
        ifd0[0x8825] = (4, gps_off)
    gps_b = ifd_bytes(gps, gps_off) if gps else b""
    head = (b"MM\x00*" if big_endian else b"II*\x00") + struct.pack(bo + "I", 8)
    tiff = head + ifd_bytes(ifd0, 8) + exif_b + gps_b
    app1 = b"Exif\x00\x00" + tiff
    return b"\xff\xd8\xff\xe1" + struct.pack(">H", len(app1) + 2) + app1 + b"\xff\xd9"


def test_exif_with_offset_and_gps(tmp_path):
    photo = tmp_path / "sdcard/DCIM/Camera/IMG_20240601_150000.jpg"
    photo.parent.mkdir(parents=True)
    photo.write_bytes(build_jpeg(
        {0x010F: (2, "samsung"), 0x0110: (2, "SM-A515F")},
        {0x9003: (2, "2024:06:01 15:00:00"), 0x9011: (2, "+05:00")},
        {1: (2, "N"), 2: (5, (24.0, 51.0, 36.0)), 3: (2, "E"), 4: (5, (67.0, 0.0, 36.0)),
         5: (1, [0]), 6: (5, 10.5)},
    ))
    (tmp_path / "sdcard/DCIM/Camera/no_exif.jpg").write_bytes(b"\xff\xd8\xff\xd9")
    (tmp_path / "sdcard/notes.txt").write_text("x")

    arts = photo_exif.parse(tmp_path, "EV310")
    assert len(arts) == 1
    a = arts[0]
    assert a.timestamp == T1  # 15:00 +05:00 = 10:00 UTC
    assert a.source is SourcePlatform.ANDROID
    assert a.artifact_type is ArtifactType.PHOTO_EXIF
    assert a.extra["latitude"] == 24.86 and a.extra["longitude"] == 67.01
    assert a.extra["altitude_m"] == 10.5
    assert a.extra["timezone_assumed"] is None
    assert a.description == ("Photo taken: IMG_20240601_150000.jpg (samsung SM-A515F) "
                             "at 24.86000, 67.01000")
    assert a.extra["map_url"] == "https://www.google.com/maps?q=24.86,67.01"
    json.dumps(a.extra)


def test_exif_gps_time_used_when_no_offset(tmp_path):
    photo = tmp_path / "IMG_0001.JPG"
    photo.write_bytes(build_jpeg(
        {0x010F: (2, "Apple"), 0x0110: (2, "iPhone 12")},
        {0x9003: (2, "2024:06:02 17:30:00")},  # local time, unknown zone
        {1: (2, "S"), 2: (5, (33.0, 52.0, 0.0)), 3: (2, "W"), 4: (5, (151.0, 12.0, 0.0)),
         7: (5, (12.0, 30.0, 0.0)), 29: (2, "2024:06:02")},
    ), )
    a = photo_exif.parse_photo(photo, "EV311")
    assert a.timestamp == T2  # from GPS (UTC), not the camera clock
    assert a.extra["latitude"] < 0 and a.extra["longitude"] < 0
    assert a.extra["gps_time_utc"] == T2.isoformat()


def test_exif_without_zone_is_flagged(tmp_path):
    photo = tmp_path / "scan.jpg"
    photo.write_bytes(build_jpeg({0x0132: (2, "2024:06:01 10:00:00")}, big_endian=True))
    a = photo_exif.parse_photo(photo, "EV312")
    assert a.timestamp == T1
    assert "unknown" in a.extra["timezone_assumed"]
    assert a.extra["latitude"] is None and "unknown camera" in a.description


def test_exif_reader_matches_pillow_if_installed(tmp_path):
    """Cross-check against Pillow when it happens to be installed (skipped otherwise)."""
    import pytest

    image = pytest.importorskip("PIL.Image")
    exif = image.Exif()
    exif[0x0110] = "TestCam"
    exif.get_ifd(0x8769)[0x9003] = "2024:06:01 10:00:00"
    exif.get_ifd(0x8825).update({1: "N", 2: (24.0, 51.0, 36.0), 3: "E", 4: (67.0, 0.0, 36.0)})
    f = tmp_path / "pillow.jpg"
    image.new("RGB", (8, 8)).save(f, exif=exif)  # a real JPEG written by Pillow

    a = photo_exif.parse_photo(f, "EV313")
    assert a.extra["model"] == "TestCam"
    assert a.extra["exif_datetime_original"] == "2024:06:01 10:00:00"
    assert (a.extra["latitude"], a.extra["longitude"]) == (24.86, 67.01)
