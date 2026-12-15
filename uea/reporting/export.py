"""Export the timeline as CSV (Excel, Timesketch) or JSON."""

from __future__ import annotations

import csv
import hashlib
import json
from pathlib import Path

from uea.core.artifact import Artifact
from uea.reporting.analysis import categories, classify
from uea.reporting.integrity import write_sidecar
from uea.reporting.intel import WorkHours, detect_anomalies

FIELDS = ["timestamp_utc", "platform", "artifact_type", "description", "user",
          "timestamp_meaning", "evidence_id", "source_path", "source_hash", "parser",
          "flags", "attack_techniques", "anomalies", "bookmarked", "bookmark_note",
          "artifact_id", "extra"]


def to_rows(artifacts: list[Artifact], bookmarks: dict | None = None,
            work_hours: WorkHours | None = None) -> list[dict]:
    bookmarks = bookmarks or {}
    anomalies = detect_anomalies(artifacts, work_hours)
    rows = []
    for a in artifacts:
        found = classify(a)
        bm = bookmarks.get(a.artifact_id)
        rows.append({
            "timestamp_utc": a.timestamp.isoformat(),
            "platform": a.source.value,
            "artifact_type": a.artifact_type.value,
            "description": a.description,
            "user": a.user or "",
            "timestamp_meaning": a.timestamp_desc or "",
            "evidence_id": a.evidence_id,
            "source_path": a.source_path or "",
            "source_hash": a.source_hash or "",
            "parser": a.parser or "",
            "flags": "; ".join(categories(found)),
            "attack_techniques": "; ".join(f.technique for f in found if f.technique),
            "anomalies": "; ".join(anomalies.get(a.artifact_id, [])),
            "bookmarked": "yes" if bm else "",
            "bookmark_note": bm["note"] if bm else "",
            "artifact_id": a.artifact_id,
            "extra": json.dumps(a.extra, default=str, ensure_ascii=False),
        })
    return rows


def write_csv(artifacts: list[Artifact], path: str | Path, bookmarks: dict | None = None) -> str:
    """Write CSV (UTF-8 BOM so Excel opens it) and ``<file>.sha256``; returns SHA-256."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8-sig") as f:
        w = csv.DictWriter(f, fieldnames=FIELDS)
        w.writeheader()
        w.writerows(to_rows(artifacts, bookmarks))
    sha = hashlib.sha256(path.read_bytes()).hexdigest()
    write_sidecar(path, sha)
    return sha


def write_json(artifacts: list[Artifact], path: str | Path, bookmarks: dict | None = None) -> str:
    """Write JSON (a list of objects) and ``<file>.sha256``; returns SHA-256."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    rows = to_rows(artifacts, bookmarks)
    for r in rows:
        r["extra"] = json.loads(r["extra"])
    path.write_text(json.dumps(rows, indent=2, ensure_ascii=False), encoding="utf-8")
    sha = hashlib.sha256(path.read_bytes()).hexdigest()
    write_sidecar(path, sha)
    return sha
