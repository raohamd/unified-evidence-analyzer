"""macOS unified logs (owner: Hafsah).

The raw unified log store (``/private/var/db/diagnostics/*.tracev3``) is a compressed
binary format that only Apple's ``log`` tool reads reliably. So the investigator exports
it on a Mac first, and this parser reads the export:

    log show --style ndjson --last 7d > unified_log.ndjson
    log show /path/to/system_logs.logarchive --style ndjson > unified_log.ndjson
    (``--style json`` also works: one JSON array)

Files picked up: any ``*.ndjson`` file, or a ``.json`` file whose name contains
``unified`` or ``log_show``.

Each entry's ``timestamp`` looks like ``2024-03-02 14:05:30.123456+0500``; it is converted
to UTC.
"""

from __future__ import annotations

import json
import logging
from datetime import datetime
from pathlib import Path, PurePosixPath

from uea.core.artifact import Artifact, ArtifactType, SourcePlatform
from uea.parsers.browser_android_macos._common import (
    UTC,
    iter_evidence_files,
    sha256_file,
    shorten,
)

log = logging.getLogger(__name__)


def _is_export(path: str) -> bool:
    name = PurePosixPath(path).name.lower()
    if name.endswith(".ndjson"):
        return True
    return name.endswith(".json") and ("unified" in name or "log_show" in name)


def parse(evidence, evidence_id: str) -> list[Artifact]:
    out: list[Artifact] = []
    for ev_path, local in iter_evidence_files(evidence, _is_export):
        try:
            out.extend(parse_export(local, evidence_id, source_path=ev_path))
        except Exception as exc:
            log.warning("Unified log parser: could not read %s: %s", ev_path, exc)
    return out


def _parse_ts(value: str) -> datetime | None:
    for fmt in ("%Y-%m-%d %H:%M:%S.%f%z", "%Y-%m-%d %H:%M:%S%z"):
        try:
            return datetime.strptime(value, fmt).astimezone(UTC)
        except (TypeError, ValueError):
            continue
    return None


def _entries(path: Path):
    with open(path, encoding="utf-8", errors="replace") as fh:
        first = fh.read(1)
        while first and first.isspace():
            first = fh.read(1)
        fh.seek(0)
        if first == "[":
            yield from json.load(fh)
        else:
            for line in fh:
                line = line.strip()
                if line.startswith("{"):
                    try:
                        yield json.loads(line)
                    except json.JSONDecodeError:
                        continue


def parse_export(path: str | Path, evidence_id: str,
                 source_path: str | None = None) -> list[Artifact]:
    path = Path(path)
    base = dict(
        source=SourcePlatform.MACOS,
        artifact_type=ArtifactType.UNIFIED_LOG,
        evidence_id=evidence_id,
        source_path=source_path or str(path),
        source_hash=sha256_file(path),
        parser=__name__,
    )
    out = []
    for e in _entries(path):
        if not isinstance(e, dict) or "timestamp" not in e:
            continue  # e.g. the trailing {"count": ...} summary line
        ts = _parse_ts(e["timestamp"])
        if ts is None:
            continue
        process = PurePosixPath(e.get("processImagePath") or "unknown").name
        level = e.get("messageType") or e.get("eventType") or ""
        msg = e.get("eventMessage") or ""
        out.append(Artifact(
            timestamp=ts,
            description=f"[{level}] {process}: {shorten(msg, 100)}" if level
            else f"{process}: {shorten(msg, 100)}",
            timestamp_desc="Logged",
            extra={
                "message": msg,
                "process": process,
                "process_path": e.get("processImagePath"),
                "pid": e.get("processID"),
                "sender": e.get("senderImagePath"),
                "subsystem": e.get("subsystem"),
                "category": e.get("category"),
                "level": level,
                "event_type": e.get("eventType"),
                "user_id": e.get("userID"),
                "activity_id": e.get("activityIdentifier"),
            },
            **base,
        ))
    out.sort(key=lambda a: a.timestamp)
    return out
