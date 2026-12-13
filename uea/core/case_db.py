"""SQLite case database (owner: Hamd).

One file per case (``<case folder>/case.db``) holding:

    case_info    name, examiner, created time, tool version
    evidence     every evidence item with its MD5 / SHA-1 / SHA-256 at acquisition
    custody_log  chain of custody: who did what to which evidence, and when (UTC)
    parser_runs  which parser ran on which evidence, result and artifact count
    artifacts    every Artifact from every parser (the unified timeline)
"""

from __future__ import annotations

import csv
import json
import sqlite3
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from uea.core.artifact import Artifact

SCHEMA_VERSION = 1

SCHEMA = """
CREATE TABLE IF NOT EXISTS case_info (
    key   TEXT PRIMARY KEY,
    value TEXT
);
CREATE TABLE IF NOT EXISTS evidence (
    evidence_id TEXT PRIMARY KEY,
    path        TEXT NOT NULL,
    kind        TEXT NOT NULL,
    md5         TEXT,
    sha1        TEXT,
    sha256      TEXT,
    added_at    TEXT NOT NULL,
    label       TEXT,
    size_bytes  INTEGER,
    examiner    TEXT
);
CREATE TABLE IF NOT EXISTS custody_log (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    evidence_id TEXT,
    action      TEXT NOT NULL,
    examiner    TEXT,
    at          TEXT NOT NULL,
    notes       TEXT
);
CREATE TABLE IF NOT EXISTS parser_runs (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    evidence_id    TEXT NOT NULL REFERENCES evidence(evidence_id),
    parser         TEXT NOT NULL,
    started_at     TEXT NOT NULL,
    finished_at    TEXT,
    status         TEXT NOT NULL,
    artifact_count INTEGER DEFAULT 0,
    error          TEXT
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
CREATE INDEX IF NOT EXISTS idx_artifacts_ts     ON artifacts(timestamp);
CREATE INDEX IF NOT EXISTS idx_artifacts_source ON artifacts(source);
CREATE INDEX IF NOT EXISTS idx_artifacts_type   ON artifacts(artifact_type);
CREATE INDEX IF NOT EXISTS idx_artifacts_ev     ON artifacts(evidence_id);
"""

ARTIFACT_COLUMNS = ("artifact_id", "evidence_id", "timestamp", "source", "artifact_type",
                    "description", "source_path", "source_hash", "parser", "timestamp_desc",
                    "user", "extra")


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@dataclass
class EvidenceRecord:
    evidence_id: str
    path: str
    kind: str
    md5: str | None
    sha1: str | None
    sha256: str | None
    added_at: str
    label: str | None = None
    size_bytes: int | None = None
    examiner: str | None = None

    @property
    def hashes(self) -> dict[str, str | None]:
        return {"md5": self.md5, "sha1": self.sha1, "sha256": self.sha256}


class CaseDB:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.conn = sqlite3.connect(str(path))
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA foreign_keys = ON")
        self.conn.executescript(SCHEMA)
        self.conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")

    # ------------------------------------------------------------------ case info
    def set_info(self, key: str, value: str) -> None:
        self.conn.execute("INSERT OR REPLACE INTO case_info VALUES (?, ?)", (key, value))
        self.conn.commit()

    def get_info(self) -> dict[str, str]:
        return {r["key"]: r["value"] for r in self.conn.execute("SELECT * FROM case_info")}

    # ------------------------------------------------------------------ evidence
    def next_evidence_id(self) -> str:
        n = self.conn.execute("SELECT COUNT(*) FROM evidence").fetchone()[0]
        return f"EV{n + 1:03d}"

    def add_evidence(self, rec: EvidenceRecord) -> None:
        self.conn.execute(
            "INSERT INTO evidence (evidence_id, path, kind, md5, sha1, sha256, added_at, label,"
            " size_bytes, examiner) VALUES (?,?,?,?,?,?,?,?,?,?)",
            (rec.evidence_id, rec.path, rec.kind, rec.md5, rec.sha1, rec.sha256, rec.added_at,
             rec.label, rec.size_bytes, rec.examiner),
        )
        self.conn.commit()

    def get_evidence(self, evidence_id: str) -> EvidenceRecord:
        r = self.conn.execute("SELECT * FROM evidence WHERE evidence_id = ?",
                              (evidence_id,)).fetchone()
        if r is None:
            raise KeyError(f"No evidence with id {evidence_id}")
        return EvidenceRecord(**dict(r))

    def list_evidence(self) -> list[EvidenceRecord]:
        return [EvidenceRecord(**dict(r))
                for r in self.conn.execute("SELECT * FROM evidence ORDER BY evidence_id")]

    # ------------------------------------------------------------------ chain of custody
    def log_custody(self, action: str, evidence_id: str | None = None,
                    examiner: str | None = None, notes: str | None = None) -> None:
        self.conn.execute(
            "INSERT INTO custody_log (evidence_id, action, examiner, at, notes) VALUES (?,?,?,?,?)",
            (evidence_id, action, examiner, utcnow(), notes),
        )
        self.conn.commit()

    def custody(self, evidence_id: str | None = None) -> list[dict]:
        if evidence_id:
            rows = self.conn.execute("SELECT * FROM custody_log WHERE evidence_id = ? ORDER BY id",
                                     (evidence_id,))
        else:
            rows = self.conn.execute("SELECT * FROM custody_log ORDER BY id")
        return [dict(r) for r in rows]

    # ------------------------------------------------------------------ parser runs
    def start_parser_run(self, evidence_id: str, parser: str) -> int:
        cur = self.conn.execute(
            "INSERT INTO parser_runs (evidence_id, parser, started_at, status) VALUES (?,?,?,?)",
            (evidence_id, parser, utcnow(), "running"),
        )
        self.conn.commit()
        return cur.lastrowid

    def finish_parser_run(self, run_id: int, status: str, count: int = 0,
                          error: str | None = None) -> None:
        self.conn.execute(
            "UPDATE parser_runs SET finished_at=?, status=?, artifact_count=?, error=? WHERE id=?",
            (utcnow(), status, count, error, run_id),
        )
        self.conn.commit()

    def parser_runs(self) -> list[dict]:
        return [dict(r) for r in self.conn.execute("SELECT * FROM parser_runs ORDER BY id")]

    # ------------------------------------------------------------------ artifacts
    def add_artifacts(self, artifacts: Iterable[Artifact]) -> int:
        rows = [
            (a.artifact_id, a.evidence_id, a.timestamp.isoformat(), a.source.value,
             a.artifact_type.value, a.description, a.source_path, a.source_hash,
             a.parser, a.timestamp_desc, a.user, json.dumps(a.extra, default=str))
            for a in artifacts
        ]
        self.conn.executemany(
            f"INSERT OR REPLACE INTO artifacts ({', '.join(ARTIFACT_COLUMNS)}) "
            f"VALUES ({', '.join('?' * len(ARTIFACT_COLUMNS))})", rows
        )
        self.conn.commit()
        return len(rows)

    def timeline(self, source: str | None = None, artifact_type: str | None = None,
                 evidence_id: str | None = None, start: datetime | None = None,
                 end: datetime | None = None, search: str | None = None,
                 limit: int | None = None) -> list[Artifact]:
        """Artifacts sorted by time, optionally filtered (used by the GUI and reports)."""
        where, args = [], []
        if source:
            where.append("source = ?")
            args.append(source)
        if artifact_type:
            where.append("artifact_type = ?")
            args.append(artifact_type)
        if evidence_id:
            where.append("evidence_id = ?")
            args.append(evidence_id)
        if start:
            where.append("timestamp >= ?")
            args.append(start.astimezone(timezone.utc).isoformat())
        if end:
            where.append("timestamp <= ?")
            args.append(end.astimezone(timezone.utc).isoformat())
        if search:
            where.append("(description LIKE ? OR source_path LIKE ? OR user LIKE ?)")
            args += [f"%{search}%"] * 3
        sql = f"SELECT {', '.join(ARTIFACT_COLUMNS)} FROM artifacts"
        if where:
            sql += " WHERE " + " AND ".join(where)
        sql += " ORDER BY timestamp, artifact_id"
        if limit:
            sql += f" LIMIT {int(limit)}"
        out = []
        for r in self.conn.execute(sql, args):
            d = dict(r)
            d["extra"] = json.loads(d["extra"] or "{}")
            out.append(Artifact.from_dict(d))
        return out

    def count_artifacts(self) -> int:
        return self.conn.execute("SELECT COUNT(*) FROM artifacts").fetchone()[0]

    def stats(self) -> list[dict]:
        """Artifact counts per evidence, platform and type."""
        sql = ("SELECT evidence_id, source, artifact_type, COUNT(*) AS n, MIN(timestamp) AS first,"
               " MAX(timestamp) AS last FROM artifacts GROUP BY evidence_id, source, artifact_type"
               " ORDER BY evidence_id, source, artifact_type")
        return [dict(r) for r in self.conn.execute(sql)]

    # ------------------------------------------------------------------ export
    def export_csv(self, path: str | Path, artifacts: Iterable[Artifact] | None = None) -> int:
        items = list(artifacts if artifacts is not None else self.timeline())
        with open(path, "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerow(ARTIFACT_COLUMNS)
            for a in items:
                d = a.to_dict()
                d["extra"] = json.dumps(d["extra"], default=str)
                w.writerow([d[c] for c in ARTIFACT_COLUMNS])
        return len(items)

    def export_json(self, path: str | Path, artifacts: Iterable[Artifact] | None = None) -> int:
        items = list(artifacts if artifacts is not None else self.timeline())
        doc = {
            "case": self.get_info(),
            "evidence": [e.__dict__ for e in self.list_evidence()],
            "custody_log": self.custody(),
            "artifacts": [a.to_dict() for a in items],
        }
        Path(path).write_text(json.dumps(doc, indent=2, default=str), encoding="utf-8")
        return len(items)

    def close(self) -> None:
        self.conn.close()
