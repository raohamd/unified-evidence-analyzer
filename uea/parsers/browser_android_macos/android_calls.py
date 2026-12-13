"""Android call log (owner: Hafsah).

Source file (table ``calls``):
    Android 7+     /data/data/com.android.providers.contacts/databases/calllog.db
    older Android  /data/data/com.android.providers.contacts/databases/contacts2.db

``calls.date`` is Unix milliseconds (call start), converted to UTC.
``calls.duration`` is in seconds.
"""

from __future__ import annotations

import logging
from datetime import timedelta
from pathlib import Path

from uea.core.artifact import Artifact, ArtifactType, SourcePlatform
from uea.parsers.browser_android_macos._common import (
    has_tables,
    is_sqlite,
    open_sqlite_copy,
    parse_named_sqlite,
    sha256_file,
    table_columns,
    unix_ms_to_utc,
)

log = logging.getLogger(__name__)

FILENAMES = ["calllog.db", "contacts2.db"]

_CALL_TYPES = {
    1: "incoming",
    2: "outgoing",
    3: "missed",
    4: "voicemail",
    5: "rejected",
    6: "blocked",
    7: "answered_externally",
}
# calls.presentation: how the number was shown
_PRESENTATION = {1: "allowed", 2: "restricted", 3: "unknown", 4: "payphone"}


def parse(evidence, evidence_id: str) -> list[Artifact]:
    """Find every call-log database in the evidence and return its calls."""
    return parse_named_sqlite(evidence, evidence_id, FILENAMES, parse_calllog_db, log)


def parse_calllog_db(path: str | Path, evidence_id: str,
                     source_path: str | None = None) -> list[Artifact]:
    path = Path(path)
    if not is_sqlite(path):
        return []
    with open_sqlite_copy(path) as conn:
        if not has_tables(conn, ["calls"]):
            return []
        cols = table_columns(conn, "calls")
        wanted = ["_id", "number", "date", "duration", "type", "name", "numbertype",
                  "countryiso", "geocoded_location", "presentation", "is_read", "new",
                  "subscription_id", "features"]
        select = ", ".join(c if c in cols else f"NULL AS {c}" for c in wanted)
        rows = conn.execute(f"SELECT {select} FROM calls ORDER BY date").fetchall()

    base = dict(
        source=SourcePlatform.ANDROID,
        artifact_type=ArtifactType.CALL_LOG,
        evidence_id=evidence_id,
        source_path=source_path or str(path),
        source_hash=sha256_file(path),
        parser=__name__,
    )
    out = []
    for r in rows:
        ts = unix_ms_to_utc(r["date"])
        if ts is None:
            continue
        call_type = _CALL_TYPES.get(r["type"], str(r["type"]))
        number = r["number"] or _PRESENTATION.get(r["presentation"], "unknown")
        who = f"{r['name']} ({number})" if r["name"] else number
        duration = r["duration"] or 0
        dur_txt = f", {timedelta(seconds=duration)}" if duration else ""
        end = ts + timedelta(seconds=duration)
        out.append(Artifact(
            timestamp=ts,
            description=f"Call {call_type}: {who}{dur_txt}",
            timestamp_desc="Call Started",
            extra={
                "call_id": r["_id"],
                "number": r["number"],
                "name": r["name"],
                "call_type": call_type,
                "duration_s": duration,
                "end_time": end.isoformat(),
                "country_iso": r["countryiso"],
                "location": r["geocoded_location"],
                "presentation": _PRESENTATION.get(r["presentation"], r["presentation"]),
                "video_call": bool((r["features"] or 0) & 1),
                "sim_id": r["subscription_id"],
                "read": None if r["is_read"] is None else bool(r["is_read"]),
            },
            **base,
        ))
    return out
