"""Firefox history and downloads (owner: Hafsah).

Source file: ``places.sqlite`` in each Firefox profile, e.g.

    Windows  C:/Users/<u>/AppData/Roaming/Mozilla/Firefox/Profiles/<xxxx.default>/places.sqlite
    macOS    /Users/<u>/Library/Application Support/Firefox/Profiles/<xxxx>/places.sqlite
    Linux    /home/<u>/.mozilla/firefox/<xxxx.default>/places.sqlite

Tables used:
    moz_historyvisits + moz_places      one artifact per visit       ("Visited")
    moz_annos (downloads/* annotations) one artifact per download    ("Download Started")

Timestamps are PRTime (microseconds since 1970-01-01 UTC), converted to UTC.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path, PurePosixPath
from urllib.parse import unquote, urlparse

from uea.core.artifact import Artifact, ArtifactType, SourcePlatform
from uea.parsers.browser_android_macos._common import (
    has_tables,
    iter_evidence_files,
    open_sqlite_copy,
    prtime_to_utc,
    sha256_file,
    shorten,
    unix_ms_to_utc,
    user_from_path,
)

log = logging.getLogger(__name__)

_SQLITE_MAGIC = b"SQLite format 3\x00"

# moz_historyvisits.visit_type
_VISIT_TYPES = {
    1: "link",
    2: "typed",
    3: "bookmark",
    4: "embed",
    5: "redirect_permanent",
    6: "redirect_temporary",
    7: "download",
    8: "framed_link",
    9: "reload",
}

# Firefox download "state" in the downloads/metaData annotation
_DOWNLOAD_STATES = {0: "in_progress", 1: "complete", 2: "failed", 3: "cancelled",
                    4: "paused"}


def _is_places_file(path: str) -> bool:
    return PurePosixPath(path).name == "places.sqlite"


def parse(evidence, evidence_id: str) -> list[Artifact]:
    """Find every Firefox ``places.sqlite`` in the evidence and return its artifacts."""
    artifacts: list[Artifact] = []
    for ev_path, local in iter_evidence_files(evidence, _is_places_file):
        try:
            artifacts.extend(parse_places_db(local, evidence_id, source_path=ev_path))
        except Exception as exc:
            log.warning("Firefox parser: could not read %s: %s", ev_path, exc)
    return artifacts


def parse_places_db(path: str | Path, evidence_id: str,
                    source_path: str | None = None) -> list[Artifact]:
    """Parse one Firefox ``places.sqlite`` file."""
    path = Path(path)
    with open(path, "rb") as fh:
        if fh.read(16) != _SQLITE_MAGIC:
            return []
    source_path = source_path or str(path)
    ctx = {
        "evidence_id": evidence_id,
        "source_path": source_path,
        "source_hash": sha256_file(path),
        "profile": PurePosixPath(source_path.replace("\\", "/")).parent.name,
        "user": user_from_path(source_path),
    }
    out: list[Artifact] = []
    with open_sqlite_copy(path) as conn:
        if has_tables(conn, ["moz_historyvisits", "moz_places"]):
            out.extend(_visits(conn, ctx))
        if has_tables(conn, ["moz_annos", "moz_anno_attributes", "moz_places"]):
            out.extend(_downloads(conn, ctx))
    return out


def _base(ctx: dict) -> dict:
    return dict(
        source=SourcePlatform.BROWSER,
        evidence_id=ctx["evidence_id"],
        source_path=ctx["source_path"],
        source_hash=ctx["source_hash"],
        parser=__name__,
        user=ctx["user"],
    )


def _visits(conn, ctx: dict) -> list[Artifact]:
    rows = conn.execute(
        """
        SELECT v.id AS visit_id, v.visit_date, v.visit_type, v.from_visit,
               p.url, p.title, p.visit_count, p.typed
        FROM moz_historyvisits v JOIN moz_places p ON v.place_id = p.id
        ORDER BY v.visit_date
        """
    )
    out = []
    for r in rows:
        ts = prtime_to_utc(r["visit_date"])
        if ts is None:
            continue
        title = r["title"] or ""
        label = shorten(title) if title else shorten(r["url"])
        out.append(Artifact(
            timestamp=ts,
            artifact_type=ArtifactType.BROWSER_HISTORY,
            description=f"Firefox visit: {label}",
            timestamp_desc="Visited",
            extra={
                "browser": "Firefox",
                "profile": ctx["profile"],
                "url": r["url"],
                "title": title,
                "transition": _VISIT_TYPES.get(r["visit_type"], str(r["visit_type"])),
                "visit_count": r["visit_count"],
                "typed": bool(r["typed"]),
                "from_visit": r["from_visit"],
                "visit_id": r["visit_id"],
            },
            **_base(ctx),
        ))
    return out


def _downloads(conn, ctx: dict) -> list[Artifact]:
    """Firefox 26+ stores downloads as annotations on the download URL's moz_places row."""
    rows = conn.execute(
        """
        SELECT a.place_id, a.dateAdded, a.content, n.name, p.url
        FROM moz_annos a
        JOIN moz_anno_attributes n ON a.anno_attribute_id = n.id
        JOIN moz_places p ON a.place_id = p.id
        WHERE n.name IN ('downloads/destinationFileURI', 'downloads/metaData')
        """
    )
    by_place: dict[int, dict] = {}
    for r in rows:
        d = by_place.setdefault(r["place_id"], {"url": r["url"]})
        if r["name"] == "downloads/destinationFileURI":
            d["dest_uri"] = r["content"]
            d["added"] = r["dateAdded"]
        else:
            try:
                d["meta"] = json.loads(r["content"] or "{}")
            except json.JSONDecodeError:
                d["meta"] = {}

    out = []
    for d in by_place.values():
        ts = prtime_to_utc(d.get("added"))
        if ts is None:
            continue
        dest_uri = d.get("dest_uri") or ""
        dest_path = unquote(urlparse(dest_uri).path) if dest_uri.startswith("file:") else dest_uri
        meta = d.get("meta", {})
        state = _DOWNLOAD_STATES.get(meta.get("state"), meta.get("state"))
        end = unix_ms_to_utc(meta.get("endTime"))
        name = PurePosixPath(dest_path).name or "(unknown file)"
        out.append(Artifact(
            timestamp=ts,
            artifact_type=ArtifactType.BROWSER_DOWNLOAD,
            description=f"Firefox download: {shorten(name, 80)}"
                        + (f" ({state})" if state is not None else ""),
            timestamp_desc="Download Started",
            extra={
                "browser": "Firefox",
                "profile": ctx["profile"],
                "url": d["url"],
                "target_path": dest_path,
                "end_time": end.isoformat() if end else None,
                "total_bytes": meta.get("fileSize"),
                "state": state,
                "deleted": meta.get("deleted"),
            },
            **_base(ctx),
        ))
    out.sort(key=lambda a: a.timestamp)
    return out
