"""Photo EXIF metadata and GPS location (owner: Hafsah).

Reads JPEG (and TIFF) photos anywhere in the evidence and reports when and where each
was taken, and with which camera/phone. The EXIF reader is pure Python (no Pillow), so
it needs no extra install and runs in CI.

Only photos with a capture date or GPS position are reported; images without EXIF
(icons, web cache, screenshots) are skipped.

Timestamp choice, best first:
    1. DateTimeOriginal + OffsetTimeOriginal      exact local time + UTC offset
    2. GPSDateStamp + GPSTimeStamp                 already UTC (from satellites)
    3. DateTimeOriginal alone                      camera clock, time zone unknown:
                                                   stored as if UTC and flagged in
                                                   extra["timezone_assumed"]
HEIC/HEIF (newer iPhones) is not read yet.

Artifacts have the type ``ArtifactType.PHOTO_EXIF``. ``extra["kind"] == "photo_exif"`` is
kept as well, so filters written for the earlier OTHER type still work.
"""

from __future__ import annotations

import logging
import struct
from datetime import datetime, timedelta, timezone
from pathlib import Path, PurePosixPath

from uea.core.artifact import Artifact, ArtifactType, SourcePlatform
from uea.parsers.browser_android_macos._common import (
    UTC,
    iter_evidence_files,
    sha256_file,
    user_from_path,
)

log = logging.getLogger(__name__)

_EXTS = {".jpg", ".jpeg", ".jpe", ".tif", ".tiff"}
_READ_LIMIT = 256 * 1024  # EXIF lives in the first 64 KB of a JPEG

# TIFF tags
_MAKE, _MODEL, _SOFTWARE, _DATETIME = 0x010F, 0x0110, 0x0131, 0x0132
_EXIF_IFD, _GPS_IFD = 0x8769, 0x8825
_DT_ORIGINAL, _DT_DIGITIZED = 0x9003, 0x9004
_OFFSET_ORIGINAL, _SUBSEC_ORIGINAL = 0x9011, 0x9291
_GPS_LAT_REF, _GPS_LAT, _GPS_LON_REF, _GPS_LON = 1, 2, 3, 4
_GPS_ALT_REF, _GPS_ALT, _GPS_TIME, _GPS_DATE = 5, 6, 7, 29
_TYPE_SIZES = {1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 7: 1, 9: 4, 10: 8}


# --------------------------------------------------------------------------- EXIF reader


def _tiff_from_jpeg(data: bytes) -> bytes | None:
    if data[:2] != b"\xff\xd8":
        return None
    pos = 2
    while pos + 4 <= len(data):
        if data[pos] != 0xFF:
            return None
        marker = data[pos + 1]
        if marker in (0xD9, 0xDA):  # end of image / start of scan: no EXIF after this
            return None
        (length,) = struct.unpack_from(">H", data, pos + 2)
        seg = data[pos + 4:pos + 2 + length]
        if marker == 0xE1 and seg[:6] == b"Exif\x00\x00":
            return seg[6:]
        pos += 2 + length
    return None


def _read_ifd(tiff: bytes, offset: int, bo: str) -> dict[int, object]:
    tags: dict[int, object] = {}
    if offset + 2 > len(tiff):
        return tags
    (count,) = struct.unpack_from(bo + "H", tiff, offset)
    for i in range(count):
        e = offset + 2 + i * 12
        if e + 12 > len(tiff):
            break
        tag, typ, n = struct.unpack_from(bo + "HHI", tiff, e)
        size = _TYPE_SIZES.get(typ)
        if size is None:
            continue
        nbytes = size * n
        if nbytes <= 4:
            raw = tiff[e + 8:e + 8 + nbytes]
        else:
            (ptr,) = struct.unpack_from(bo + "I", tiff, e + 8)
            raw = tiff[ptr:ptr + nbytes]
            if len(raw) < nbytes:
                continue
        tags[tag] = _decode(typ, n, raw, bo)
    return tags


def _decode(typ: int, n: int, raw: bytes, bo: str):
    if typ == 2:
        return raw.split(b"\x00", 1)[0].decode("utf-8", "replace").strip()
    if typ in (1, 7):
        return raw
    if typ == 3:
        vals = struct.unpack(bo + f"{n}H", raw)
    elif typ in (4, 9):
        vals = struct.unpack(bo + f"{n}{'I' if typ == 4 else 'i'}", raw)
    else:  # rational / signed rational
        nums = struct.unpack(bo + f"{2 * n}{'I' if typ == 5 else 'i'}", raw)
        vals = tuple(nums[i] / nums[i + 1] if nums[i + 1] else 0.0
                     for i in range(0, len(nums), 2))
    return vals[0] if n == 1 else vals


def read_exif(data: bytes) -> dict | None:
    """Return ``{"ifd0": {...}, "exif": {...}, "gps": {...}}`` or None if no EXIF."""
    tiff = data if data[:4] in (b"II*\x00", b"MM\x00*") else _tiff_from_jpeg(data)
    if not tiff or tiff[:2] not in (b"II", b"MM"):
        return None
    bo = "<" if tiff[:2] == b"II" else ">"
    (ifd0_off,) = struct.unpack_from(bo + "I", tiff, 4)
    ifd0 = _read_ifd(tiff, ifd0_off, bo)
    exif = _read_ifd(tiff, ifd0[_EXIF_IFD], bo) if isinstance(ifd0.get(_EXIF_IFD), int) else {}
    gps = _read_ifd(tiff, ifd0[_GPS_IFD], bo) if isinstance(ifd0.get(_GPS_IFD), int) else {}
    return {"ifd0": ifd0, "exif": exif, "gps": gps}


# --------------------------------------------------------------------------- interpretation


def _exif_dt(value) -> datetime | None:
    try:
        return datetime.strptime(str(value), "%Y:%m:%d %H:%M:%S")
    except ValueError:
        return None


def _offset(value) -> timezone | None:
    try:
        sign = -1 if str(value)[0] == "-" else 1
        hh, mm = str(value)[1:].split(":")
        return timezone(sign * timedelta(hours=int(hh), minutes=int(mm)))
    except (ValueError, IndexError):
        return None


def _dms(value, ref) -> float | None:
    if not isinstance(value, tuple) or len(value) != 3:
        return None
    deg = value[0] + value[1] / 60 + value[2] / 3600
    return round(-deg if str(ref).upper() in ("S", "W") else deg, 6)


def _gps_time(gps: dict) -> datetime | None:
    date, t = gps.get(_GPS_DATE), gps.get(_GPS_TIME)
    if not date or not isinstance(t, tuple) or len(t) != 3:
        return None
    try:
        d = datetime.strptime(date, "%Y:%m:%d").replace(tzinfo=UTC)
    except ValueError:
        return None
    return d + timedelta(hours=t[0], minutes=t[1], seconds=t[2])


def _source_for(path: str) -> SourcePlatform:
    low = path.lower()
    if "/dcim/" in low or "/sdcard/" in low or "/data/media/" in low or "/storage/" in low:
        return SourcePlatform.ANDROID
    if "/users/" in low and "/library/" in low:
        return SourcePlatform.MACOS
    return SourcePlatform.UNKNOWN


def parse(evidence, evidence_id: str) -> list[Artifact]:
    """Find JPEG/TIFF photos in the evidence and return their EXIF capture events."""
    out: list[Artifact] = []
    for ev_path, local in iter_evidence_files(
        evidence, lambda p: PurePosixPath(p).suffix.lower() in _EXTS
    ):
        try:
            art = parse_photo(local, evidence_id, source_path=ev_path)
        except Exception as exc:
            log.warning("EXIF parser: could not read %s: %s", ev_path, exc)
            continue
        if art:
            out.append(art)
    out.sort(key=lambda a: a.timestamp)
    return out


def parse_photo(path: str | Path, evidence_id: str,
                source_path: str | None = None) -> Artifact | None:
    path = Path(path)
    source_path = source_path or str(path)
    with open(path, "rb") as fh:
        exif = read_exif(fh.read(_READ_LIMIT))
    if not exif:
        return None
    ifd0, ex, gps = exif["ifd0"], exif["exif"], exif["gps"]

    local_dt = _exif_dt(ex.get(_DT_ORIGINAL) or ex.get(_DT_DIGITIZED) or ifd0.get(_DATETIME))
    if local_dt and isinstance(ex.get(_SUBSEC_ORIGINAL), str) and ex[_SUBSEC_ORIGINAL].isdigit():
        local_dt += timedelta(seconds=float("0." + ex[_SUBSEC_ORIGINAL]))
    tz = _offset(ex.get(_OFFSET_ORIGINAL)) if ex.get(_OFFSET_ORIGINAL) else None
    gps_dt = _gps_time(gps)
    lat = _dms(gps.get(_GPS_LAT), gps.get(_GPS_LAT_REF))
    lon = _dms(gps.get(_GPS_LON), gps.get(_GPS_LON_REF))

    assumed = None
    if local_dt and tz:
        ts = local_dt.replace(tzinfo=tz)
    elif gps_dt:
        ts = gps_dt
    elif local_dt:
        ts = local_dt.replace(tzinfo=UTC)
        assumed = "UTC (camera local time, real offset unknown)"
    else:
        return None

    alt = gps.get(_GPS_ALT)
    if isinstance(alt, float) and gps.get(_GPS_ALT_REF) in (b"\x01", 1):
        alt = -alt
    make, model = ifd0.get(_MAKE) or "", ifd0.get(_MODEL) or ""
    camera = model if make and model.lower().startswith(make.lower()) else f"{make} {model}"
    camera = camera.strip() or "unknown camera"
    name = PurePosixPath(source_path.replace("\\", "/")).name
    where = f" at {lat:.5f}, {lon:.5f}" if lat is not None and lon is not None else ""

    return Artifact(
        timestamp=ts,
        source=_source_for(source_path),
        artifact_type=ArtifactType.PHOTO_EXIF,
        description=f"Photo taken: {name} ({camera}){where}",
        evidence_id=evidence_id,
        source_path=source_path,
        source_hash=sha256_file(path),
        parser=__name__,
        timestamp_desc="Photo Taken",
        user=user_from_path(source_path),
        extra={
            "kind": "photo_exif",
            "file_name": name,
            "make": make or None,
            "model": model or None,
            "software": ifd0.get(_SOFTWARE),
            "exif_datetime_original": str(ex.get(_DT_ORIGINAL)) if ex.get(_DT_ORIGINAL)
            else None,
            "utc_offset": str(ex.get(_OFFSET_ORIGINAL)) if tz else None,
            "gps_time_utc": gps_dt.isoformat() if gps_dt else None,
            "timezone_assumed": assumed,
            "latitude": lat,
            "longitude": lon,
            "altitude_m": round(alt, 1) if isinstance(alt, float) else None,
            "map_url": f"https://www.google.com/maps?q={lat},{lon}"
            if lat is not None and lon is not None else None,
        },
    )
