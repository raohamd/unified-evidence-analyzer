"""Add an imported timeline to a case database as its own evidence item.

The CSV file itself is registered in the evidence table (with its hashes), every row
becomes an artifact under that evidence ID, and the import is written to the
chain-of-custody log. Used by the GUI (File > Import timeline) and the command line.
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

from uea.core.hashing import hash_file
from uea.importers.timeline_csv import ImportResult


def next_evidence_id(db) -> str:
    used = {r[0] for r in db.conn.execute("SELECT evidence_id FROM evidence")}
    n = len(used) + 1
    while f"EV{n:03d}" in used:
        n += 1
    return f"EV{n:03d}"


def register_import(db, csv_path: str | Path, result: ImportResult,
                    evidence_id: str | None = None, examiner: str | None = None) -> str:
    """Store ``result`` in ``db``; returns the evidence ID used."""
    csv_path = Path(csv_path)
    ev_id = evidence_id or next_evidence_id(db)
    for a in result.artifacts:
        a.evidence_id = ev_id
    hashes = hash_file(csv_path, ("md5", "sha1", "sha256"))
    db.conn.execute(
        "INSERT OR REPLACE INTO evidence VALUES (?,?,?,?,?,?,?)",
        (ev_id, str(csv_path), f"timeline CSV ({result.label})", hashes["md5"],
         hashes["sha1"], hashes["sha256"], datetime.now(timezone.utc).isoformat()))
    db.conn.commit()
    db.add_artifacts(result.artifacts)
    db.log_custody("Timeline imported", evidence_id=ev_id, examiner=examiner,
                   notes=f"{csv_path.name}: {result.summary()} sha256={hashes['sha256']}")
    return ev_id