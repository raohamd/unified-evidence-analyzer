"""SQLite case database (owner: Hamd).

Stores evidence items, chain-of-custody entries and artifacts for one case.
"""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

from uea.core.artifact import Artifact

SCHEMA = """
CREATE TABLE IF NOT EXISTS evidence (
    evidence_id TEXT PRIMARY KEY,
    path        TEXT NOT NULL,
    kind        TEXT NOT NULL,
    md5         TEXT,
    sha1        TEXT,
    sha256      TEXT,
    added_at    TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS custody_log (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    evidence_id TEXT,
    action      TEXT NOT NULL,
    examiner    TEXT,
    at          TEXT NOT NULL,
    notes       TEXT
);
CREATE TABLE IF NOT EXISTS artifacts (
    artifact_id    TEXT PRIMARY KEY,
    evidence_id    TEXT NOT NULL REFERENCES evidence(evidence_id),
    timestamp      TEXT NOT NULL,
    source         TEXT NOT NULL,
    artifact_type  TEXT NOT NULL,
    description    TEXT NOT NULL,
    source_path    TEXT,
    source_hash    TEXT,
    parser         TEXT,
    timestamp_desc TEXT,
    user           TEXT,
    extra          TEXT
);
CREATE INDEX IF NOT EXISTS idx_artifacts_ts ON artifacts(timestamp);
"""


class CaseDB:
    def __init__(self, path: str | Path):
        self.conn = sqlite3.connect(str(path))
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(SCHEMA)

    def log_custody(self, action: str, evidence_id: str | None = None,
                    examiner: str | None = None, notes: str | None = None) -> None:
        self.conn.execute(
            "INSERT INTO custody_log (evidence_id, action, examiner, at, notes) VALUES (?,?,?,?,?)",
            (evidence_id, action, examiner, datetime.now(timezone.utc).isoformat(), notes),
        )
        self.conn.commit()

    def add_artifacts(self, artifacts: Iterable[Artifact]) -> int:
        rows = [
            (a.artifact_id, a.evidence_id, a.timestamp.isoformat(), a.source.value,
             a.artifact_type.value, a.description, a.source_path, a.source_hash,
             a.parser, a.timestamp_desc, a.user, json.dumps(a.extra, default=str))
            for a in artifacts
        ]
        self.conn.executemany(
            "INSERT OR REPLACE INTO artifacts VALUES (?,?,?,?,?,?,?,?,?,?,?,?)", rows
        )
        self.conn.commit()
        return len(rows)

    def timeline(self) -> list[Artifact]:
        out = []
        for r in self.conn.execute("SELECT * FROM artifacts ORDER BY timestamp"):
            d = dict(r)
            d["extra"] = json.loads(d["extra"] or "{}")
            out.append(Artifact.from_dict(d))
        return out

    def close(self) -> None:
        self.conn.close()
