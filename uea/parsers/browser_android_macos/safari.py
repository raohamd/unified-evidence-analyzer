"""Safari history and downloads (owner: Hafsah).

Source files (macOS; iOS uses the same History.db layout):
    /Users/<u>/Library/Safari/History.db       history_items + history_visits
    /Users/<u>/Library/Safari/Downloads.plist  DownloadHistory list

History timestamps are Cocoa time (seconds since 2001-01-01 UTC). Plist dates are
already UTC. Everything is converted to tz-aware UTC.
"""

from __future__ import annotations

import logging
import plistlib
from pathlib import Path, PurePosixPath

from uea.core.artifact import Artifact, ArtifactType, SourcePlatform
from uea.parsers.browser_android_macos._common import (
    cocoa_to_utc,
    has_tables,
    is_sqlite,
    iter_evidence_files,
    open_sqlite_copy,
    plist_date,
    sha256_file,
    shorten,
    user_from_path,
)

log = logging.getLogger(__name__)


def _is_safari_file(path: str) -> bool:
    p = PurePosixPath(path)
    return p.parent.name == "Safari" and p.name in {"History.db", "Downloads.plist"}


def parse(evidence, evidence_id: str) -> list[Artifact]:
    """Find Safari ``History.db`` and ``Downloads.plist`` files and return their artifacts."""
    out: list[Artifact] = []
    for ev_path, local in iter_evidence_files(evidence, _is_safari_file):
        try:
            if ev_path.endswith(".db"):
                out.extend(parse_history_db(local, evidence_id, source_path=ev_path))
            else:
                out.extend(parse_downloads_plist(local, evidence_id, source_path=ev_path))
        except Exception as exc:
            log.warning("Safari parser: could not read %s: %s", ev_path, exc)
    return out


def _base(path: Path, evidence_id: str, source_path: str) -> dict:
    return dict(
        source=SourcePlatform.BROWSER,
        evidence_id=evidence_id,
        source_path=source_path,
        source_hash=sha256_file(path),
        parser=__name__,
        user=user_from_path(source_path),
    )


def parse_history_db(path: str | Path, evidence_id: str,
                     source_path: str | None = None) -> list[Artifact]:
    path = Path(path)
    if not is_sqlite(path):
        return []
    base = _base(path, evidence_id, source_path or str(path))
    with open_sqlite_copy(path) as conn:
        if not has_tables(conn, ["history_items", "history_visits"]):
            return []
        rows = conn.execute(
            """
            SELECT v.id AS visit_id, v.visit_time, v.title, v.load_successful,
                   v.redirect_source, v.redirect_destination,
                   i.url, i.domain_expansion, i.visit_count
            FROM history_visits v JOIN history_items i ON v.history_item = i.id
            ORDER BY v.visit_time
            """
        ).fetchall()
    out = []
    for r in rows:
        ts = cocoa_to_utc(r["visit_time"])
        if ts is None:
            continue
        title = r["title"] or ""
        out.append(Artifact(
            timestamp=ts,
            artifact_type=ArtifactType.BROWSER_HISTORY,
            description=f"Safari visit: {shorten(title) if title else shorten(r['url'])}",
            timestamp_desc="Visited",
            extra={
                "browser": "Safari",
                "url": r["url"],
                "title": title,
                "domain": r["domain_expansion"],
                "visit_count": r["visit_count"],
                "load_successful": bool(r["load_successful"]),
                "redirected": r["redirect_destination"] is not None,
                "visit_id": r["visit_id"],
            },
            **base,
        ))
    return out


def parse_downloads_plist(path: str | Path, evidence_id: str,
                          source_path: str | None = None) -> list[Artifact]:
    path = Path(path)
    with open(path, "rb") as fh:
        data = plistlib.load(fh)
    base = _base(path, evidence_id, source_path or str(path))
    out = []
    for entry in data.get("DownloadHistory", []):
        ts = plist_date(entry.get("DownloadEntryDateAddedKey"))
        if ts is None:
            continue
        dest = entry.get("DownloadEntryPath", "")
        finished = plist_date(entry.get("DownloadEntryDateFinishedKey"))
        total = entry.get("DownloadEntryProgressTotalToLoad")
        loaded = entry.get("DownloadEntryProgressBytesSoFar")
        state = "complete" if finished else "incomplete"
        out.append(Artifact(
            timestamp=ts,
            artifact_type=ArtifactType.BROWSER_DOWNLOAD,
            description=f"Safari download: {shorten(PurePosixPath(dest).name, 80)} ({state})",
            timestamp_desc="Download Started",
            extra={
                "browser": "Safari",
                "url": entry.get("DownloadEntryURL"),
                "target_path": dest,
                "end_time": finished.isoformat() if finished else None,
                "total_bytes": total,
                "received_bytes": loaded,
                "state": state,
                "removed_when_done": entry.get("DownloadEntryRemoveWhenDoneKey"),
            },
            **base,
        ))
    out.sort(key=lambda a: a.timestamp)
    return out
