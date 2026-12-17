"""SRUM (System Resource Usage Monitor) parser, Windows 8 and later.

``C:\\Windows\\System32\\sru\\SRUDB.dat`` is an ESE database in which Windows writes, about
once an hour, how much each program used the network and the disk, per user. It shows
which programs ran, when, and how much data they sent or received, even after the program
was deleted. Read here:

  * Network usage ``{973F5D5C-...}``: bytes sent and received per program, user and hour.
  * Application resource usage ``{D10CA2FE-...}``: foreground / background disk bytes read
    and written per program, user and hour.
  * Network connections ``{DD6636C4-...}``: how long the computer stayed connected to
    a network, and when that connection started.

Program and user names are stored once in ``SruDbIdMapTable`` and referred to by number.
The ESE database is read with ``dissect.esedb`` (pure Python; ``pip install dissect.esedb``).

The ESE reading is kept apart from ``artifacts_from_tables``, which takes plain rows
(dicts), so the conversion can be tested without a real SRUDB.dat.
"""

from __future__ import annotations

import io
import logging
import struct
from datetime import datetime, timedelta, timezone

from uea.core.artifact import Artifact, ArtifactType, SourcePlatform
from uea.core.evidence import Evidence
from uea.core.hashing import hash_bytes
from uea.core.timeutil import from_filetime

NAME = "Windows SRUM (resource usage)"
log = logging.getLogger(__name__)

NETWORK_USAGE = "{973F5D5C-1D90-4944-BE8E-24B94231A174}"
APP_USAGE = "{D10CA2FE-6FCF-4F6D-848E-B2E99266FA89}"
NETWORK_CONNECTIONS = "{DD6636C4-8929-4683-974E-22C046A43763}"
ID_MAP = "SruDbIdMapTable"
TABLES = (ID_MAP, NETWORK_USAGE, APP_USAGE, NETWORK_CONNECTIONS)

WELL_KNOWN_SIDS = {"S-1-5-18": "SYSTEM", "S-1-5-19": "LOCAL SERVICE",
                   "S-1-5-20": "NETWORK SERVICE"}
_OLE_EPOCH = datetime(1899, 12, 30, tzinfo=timezone.utc)


def sid_to_str(blob: bytes) -> str | None:
    """Binary SID -> ``S-1-5-21-...``."""
    if not isinstance(blob, bytes) or len(blob) < 8:
        return None
    rev, count = blob[0], blob[1]
    if len(blob) < 8 + 4 * count:
        return None
    authority = int.from_bytes(blob[2:8], "big")
    subs = struct.unpack_from(f"<{count}I", blob, 8)
    return "-".join(["S", str(rev), str(authority), *map(str, subs)])


def to_datetime(value) -> datetime | None:
    """SRUM times: OLE automation dates (a double, maybe as its raw int64 bits) or FILETIME."""
    if value is None or value == 0:
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if isinstance(value, float):
        days = value
    elif isinstance(value, int):
        days = struct.unpack("<d", struct.pack("<q", value))[0]
        if not 20000 < days < 80000:  # not a plausible OLE date (1954-2119): FILETIME
            return from_filetime(value)
    else:
        return None
    try:
        return _OLE_EPOCH + timedelta(days=days)
    except (OverflowError, ValueError):
        return None


def id_map(rows: list[dict]) -> dict[int, str]:
    """``IdIndex`` -> program path / service name / user SID."""
    out = {}
    for r in rows:
        blob, kind, idx = r.get("IdBlob"), r.get("IdType"), r.get("IdIndex")
        if idx is None or blob is None:
            continue
        if kind == 3:
            text = sid_to_str(blob)
        elif isinstance(blob, bytes):
            text = blob.decode("utf-16-le", errors="replace").rstrip("\0")
        else:
            text = str(blob)
        if text:
            out[int(idx)] = text
    return out


def _mb(n) -> str:
    n = int(n or 0)
    if n < 1024 * 1024:
        return f"{n / 1024:.1f} KB"
    return f"{n / (1024 * 1024):.1f} MB"


def _app_name(path: str) -> str:
    return path.replace("/", "\\").rsplit("\\", 1)[-1] or path


def artifacts_from_tables(tables: dict[str, list[dict]], evidence_id: str,
                          source_path: str | None = None,
                          source_hash: str | None = None) -> list[Artifact]:
    ids = id_map(tables.get(ID_MAP, []))
    out: list[Artifact] = []

    def who(r):
        sid = ids.get(r.get("UserId"))
        return sid, WELL_KNOWN_SIDS.get(sid or "", sid)

    def add(ts, desc, how, user, extra):
        out.append(Artifact(timestamp=ts, source=SourcePlatform.WINDOWS,
                            artifact_type=ArtifactType.SRUM, description=desc,
                            evidence_id=evidence_id, source_path=source_path,
                            source_hash=source_hash, timestamp_desc=how, user=user,
                            extra=extra))

    for r in tables.get(NETWORK_USAGE, []):
        ts = to_datetime(r.get("TimeStamp"))
        if ts is None:
            continue
        app = ids.get(r.get("AppId"), f"app #{r.get('AppId')}")
        sid, user = who(r)
        sent, recv = int(r.get("BytesSent") or 0), int(r.get("BytesRecvd") or 0)
        add(ts, f"SRUM network use: {_app_name(app)} sent {_mb(sent)}, received {_mb(recv)}",
            "SRUM Hourly Record", user,
            {"table": "Network Usage", "app": app, "sid": sid, "bytes_sent": sent,
             "bytes_received": recv, "interface_luid": r.get("InterfaceLuid"),
             "profile_id": r.get("L2ProfileId")})
    for r in tables.get(APP_USAGE, []):
        ts = to_datetime(r.get("TimeStamp"))
        if ts is None:
            continue
        app = ids.get(r.get("AppId"), f"app #{r.get('AppId')}")
        sid, user = who(r)
        fields = ("ForegroundBytesRead", "ForegroundBytesWritten", "BackgroundBytesRead",
                  "BackgroundBytesWritten", "ForegroundCycleTime", "BackgroundCycleTime",
                  "FaceTime")
        extra = {"table": "Application Resource Usage", "app": app, "sid": sid,
                 **{f: r.get(f) for f in fields if r.get(f) is not None}}
        read = int(r.get("ForegroundBytesRead") or 0) + int(r.get("BackgroundBytesRead") or 0)
        wrote = int(r.get("ForegroundBytesWritten") or 0) + \
            int(r.get("BackgroundBytesWritten") or 0)
        add(ts, f"SRUM program activity: {_app_name(app)} read {_mb(read)}, "
            f"wrote {_mb(wrote)} on disk", "SRUM Hourly Record", user, extra)
    for r in tables.get(NETWORK_CONNECTIONS, []):
        start = to_datetime(r.get("ConnectStartTime"))
        ts = start or to_datetime(r.get("TimeStamp"))
        if ts is None:
            continue
        secs = int(r.get("ConnectedTime") or 0)
        add(ts, f"SRUM network connection: connected for {secs // 3600}h "
            f"{secs % 3600 // 60}m (profile {r.get('L2ProfileId')})",
            "Connection Started" if start else "SRUM Hourly Record", None,
            {"table": "Network Connections", "connected_seconds": secs,
             "interface_luid": r.get("InterfaceLuid"), "profile_id": r.get("L2ProfileId")})
    return out


def read_tables(data: bytes) -> dict[str, list[dict]]:
    """Rows of the SRUM tables we use, read with dissect.esedb."""
    try:
        from dissect.esedb import EseDB
    except ImportError as e:  # pragma: no cover - depends on install
        raise RuntimeError("dissect.esedb is not installed: pip install dissect.esedb") from e
    db = EseDB(io.BytesIO(data))
    names = {t.name: t for t in db.tables()}
    out: dict[str, list[dict]] = {}
    for name in TABLES:
        table = names.get(name)
        if table is None:
            continue
        rows = []
        for rec in table.records():
            try:
                rows.append(rec.as_dict())
            except Exception as exc:  # noqa: BLE001 - one damaged record must not stop the rest
                log.warning("SRUM parser: unreadable record in %s: %s", name, exc)
        out[name] = rows
    return out


def parse(evidence: Evidence, evidence_id: str) -> list[Artifact]:
    artifacts: list[Artifact] = []
    for entry in evidence.find("*/sru/srudb.dat"):
        if entry.is_dir or entry.deleted:
            continue
        try:
            data = evidence.read_file(entry.path)
            tables = read_tables(data)
            artifacts.extend(artifacts_from_tables(tables, evidence_id, entry.path,
                                                   hash_bytes(data)))
        except RuntimeError:
            raise
        except Exception as exc:  # noqa: BLE001 - a dirty or damaged database: report it
            log.warning("SRUM parser: could not read %s: %s", entry.path, exc)
    artifacts.sort(key=lambda a: a.timestamp)
    return artifacts
