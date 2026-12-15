"""Browser cookies: Chrome/Edge (Chromium), Firefox, Safari (owner: Hafsah).

Source files:
    Chromium  <Profile>/Network/Cookies   (older versions: <Profile>/Cookies)    SQLite
    Firefox   <profile>/cookies.sqlite                                          SQLite
    Safari    ~/Library/Cookies/Cookies.binarycookies
              ~/Library/Containers/com.apple.Safari/Data/Library/Cookies/Cookies.binarycookies

One artifact per cookie, timestamped when the cookie was created ("Cookie Created"); last
access and expiry are in ``extra``. Chromium cookie *values* are encrypted (DPAPI /
Keychain), so only metadata is recorded for them. That is what matters for a timeline:
which sites set cookies, and when.
"""

from __future__ import annotations

import logging
import struct
from pathlib import Path, PurePosixPath

from uea.core.artifact import Artifact, ArtifactType, SourcePlatform
from uea.parsers.browser_android_macos._common import (
    cocoa_to_utc,
    has_tables,
    is_sqlite,
    iter_evidence_files,
    open_sqlite_copy,
    prtime_to_utc,
    sha256_file,
    table_columns,
    unix_ms_to_utc,
    unix_s_to_utc,
    user_from_path,
    webkit_to_utc,
)
from uea.parsers.browser_android_macos.chrome import detect_browser

log = logging.getLogger(__name__)

_NAMES = {"Cookies": "chromium", "cookies.sqlite": "firefox",
          "Cookies.binarycookies": "safari"}
_SAMESITE = {-1: "unspecified", 0: "none", 1: "lax", 2: "strict"}


def parse(evidence, evidence_id: str) -> list[Artifact]:
    """Find every browser cookie store in the evidence and return its cookies."""
    out: list[Artifact] = []
    for ev_path, local in iter_evidence_files(
        evidence, lambda p: PurePosixPath(p).name in _NAMES
    ):
        kind = _NAMES[PurePosixPath(ev_path).name]
        try:
            if kind == "chromium":
                out.extend(parse_chromium_cookies(local, evidence_id, source_path=ev_path))
            elif kind == "firefox":
                out.extend(parse_firefox_cookies(local, evidence_id, source_path=ev_path))
            else:
                out.extend(parse_safari_binarycookies(local, evidence_id, source_path=ev_path))
        except Exception as exc:
            log.warning("Cookie parser: could not read %s: %s", ev_path, exc)
    return out


def _base(path: Path, evidence_id: str, source_path: str) -> dict:
    return dict(
        source=SourcePlatform.BROWSER,
        artifact_type=ArtifactType.BROWSER_COOKIE,
        evidence_id=evidence_id,
        source_path=source_path,
        source_hash=sha256_file(path),
        parser=__name__,
        user=user_from_path(source_path),
    )


def _iso(dt):
    return dt.isoformat() if dt else None


# --------------------------------------------------------------------------- Chromium


def parse_chromium_cookies(path: str | Path, evidence_id: str,
                           source_path: str | None = None) -> list[Artifact]:
    path = Path(path)
    if not is_sqlite(path):
        return []
    source_path = source_path or str(path)
    parent = PurePosixPath(source_path.replace("\\", "/")).parent
    profile = parent.parent.name if parent.name == "Network" else parent.name
    browser = detect_browser(source_path)
    base = _base(path, evidence_id, source_path)
    with open_sqlite_copy(path) as conn:
        if not has_tables(conn, ["cookies"]):
            return []
        cols = table_columns(conn, "cookies")
        wanted = ["creation_utc", "host_key", "name", "value", "encrypted_value", "path",
                  "expires_utc", "is_secure", "is_httponly", "last_access_utc",
                  "is_persistent", "samesite", "last_update_utc"]
        select = ", ".join(c if c in cols else f"NULL AS {c}" for c in wanted)
        rows = conn.execute(f"SELECT {select} FROM cookies ORDER BY creation_utc").fetchall()
    out = []
    for r in rows:
        ts = webkit_to_utc(r["creation_utc"])
        if ts is None:
            continue
        encrypted = bool(r["encrypted_value"]) and not r["value"]
        out.append(Artifact(
            timestamp=ts,
            description=f"{browser} cookie set by {r['host_key']}: {r['name']}",
            timestamp_desc="Cookie Created",
            extra={
                "browser": browser,
                "profile": profile,
                "host": r["host_key"],
                "name": r["name"],
                "path": r["path"],
                "value": None if encrypted else r["value"],
                "value_encrypted": encrypted,
                "last_accessed": _iso(webkit_to_utc(r["last_access_utc"])),
                "expires": _iso(webkit_to_utc(r["expires_utc"])),
                "secure": bool(r["is_secure"]),
                "http_only": bool(r["is_httponly"]),
                "persistent": None if r["is_persistent"] is None else bool(r["is_persistent"]),
                "same_site": _SAMESITE.get(r["samesite"], r["samesite"]),
            },
            **base,
        ))
    return out


# --------------------------------------------------------------------------- Firefox


def _firefox_expiry(value):
    """moz_cookies.expiry was Unix seconds; newer Firefox versions store milliseconds."""
    if not value:
        return None
    return unix_ms_to_utc(value) if value > 100_000_000_000 else unix_s_to_utc(value)


def parse_firefox_cookies(path: str | Path, evidence_id: str,
                          source_path: str | None = None) -> list[Artifact]:
    path = Path(path)
    if not is_sqlite(path):
        return []
    source_path = source_path or str(path)
    base = _base(path, evidence_id, source_path)
    with open_sqlite_copy(path) as conn:
        if not has_tables(conn, ["moz_cookies"]):
            return []
        cols = table_columns(conn, "moz_cookies")
        wanted = ["name", "value", "host", "path", "expiry", "lastAccessed", "creationTime",
                  "isSecure", "isHttpOnly", "sameSite", "originAttributes"]
        select = ", ".join(c if c in cols else f"NULL AS {c}" for c in wanted)
        rows = conn.execute(
            f"SELECT {select} FROM moz_cookies ORDER BY creationTime").fetchall()
    out = []
    for r in rows:
        ts = prtime_to_utc(r["creationTime"])
        if ts is None:
            continue
        out.append(Artifact(
            timestamp=ts,
            description=f"Firefox cookie set by {r['host']}: {r['name']}",
            timestamp_desc="Cookie Created",
            extra={
                "browser": "Firefox",
                "profile": PurePosixPath(source_path.replace("\\", "/")).parent.name,
                "host": r["host"],
                "name": r["name"],
                "path": r["path"],
                "value": r["value"],
                "value_encrypted": False,
                "last_accessed": _iso(prtime_to_utc(r["lastAccessed"])),
                "expires": _iso(_firefox_expiry(r["expiry"])),
                "secure": bool(r["isSecure"]),
                "http_only": bool(r["isHttpOnly"]),
                "same_site": {0: "none", 1: "lax", 2: "strict"}.get(r["sameSite"],
                                                                  r["sameSite"]),
                "container": r["originAttributes"] or None,
            },
            **base,
        ))
    return out


# --------------------------------------------------------------------------- Safari


def read_binarycookies(data: bytes) -> list[dict]:
    """Decode Apple's ``Cookies.binarycookies`` format.

    File:   b"cook" | page count (u32 BE) | page sizes (u32 BE each) | pages | checksum
    Page:   0x00000100 | cookie count (u32 LE) | cookie offsets (u32 LE) | ... cookies
    Cookie: size, unknown, flags, unknown, url/name/path/value offsets (u32 LE each),
            8-byte end marker, expiry + creation (float64 LE, Cocoa seconds),
            then the four NUL-terminated strings.
    """
    if data[:4] != b"cook":
        raise ValueError("not a binarycookies file")
    (n_pages,) = struct.unpack_from(">I", data, 4)
    sizes = struct.unpack_from(f">{n_pages}I", data, 8)
    pos = 8 + 4 * n_pages
    cookies = []
    for size in sizes:
        page = data[pos:pos + size]
        pos += size
        (n_cookies,) = struct.unpack_from("<I", page, 4)
        offsets = struct.unpack_from(f"<{n_cookies}I", page, 8)
        for off in offsets:
            (_size, _u1, flags, _u2, url_o, name_o, path_o, value_o) = struct.unpack_from(
                "<8I", page, off)
            expiry, created = struct.unpack_from("<2d", page, off + 40)

            def cstr(rel, _off=off, _page=page):
                start = _off + rel
                end = _page.index(b"\x00", start)
                return _page[start:end].decode("utf-8", "replace")

            cookies.append({
                "host": cstr(url_o), "name": cstr(name_o), "path": cstr(path_o),
                "value": cstr(value_o), "flags": flags,
                "expires": cocoa_to_utc(expiry), "created": cocoa_to_utc(created),
            })
    return cookies


def parse_safari_binarycookies(path: str | Path, evidence_id: str,
                               source_path: str | None = None) -> list[Artifact]:
    path = Path(path)
    source_path = source_path or str(path)
    cookies = read_binarycookies(path.read_bytes())
    base = _base(path, evidence_id, source_path)
    out = []
    for c in cookies:
        if c["created"] is None:
            continue
        out.append(Artifact(
            timestamp=c["created"],
            description=f"Safari cookie set by {c['host']}: {c['name']}",
            timestamp_desc="Cookie Created",
            extra={
                "browser": "Safari",
                "host": c["host"],
                "name": c["name"],
                "path": c["path"],
                "value": c["value"],
                "value_encrypted": False,
                "expires": _iso(c["expires"]),
                "secure": bool(c["flags"] & 1),
                "http_only": bool(c["flags"] & 4),
            },
            **base,
        ))
    out.sort(key=lambda a: a.timestamp)
    return out
