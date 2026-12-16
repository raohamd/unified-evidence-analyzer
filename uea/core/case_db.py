"""SQLite case database (owner: Hamd).

One file per case (``<case folder>/case.db``) holding:

    case_info    name, examiner, created time, tool version
    evidence     every evidence item with its MD5 / SHA-1 / SHA-256 at acquisition
    custody_log  chain of custody: who did what to which evidence, and when (UTC)
    parser_runs  which parser ran on which evidence, result, artifact count and warnings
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

SCHEMA_VERSION = 2  # 2: parser_runs.warnings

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
    error          TEXT,
    warnings       TEXT  -- JSON list of warnings the parser logged (damaged files, ...)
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

BUCKETS = {"year": 4, "month": 7, "day": 10, "hour": 13, "minute": 16}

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
        self._migrate()
        self.conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")

    def _migrate(self) -> None:
        """Bring a case made by an older version up to date (adds columns, keeps data)."""
        cols = {r["name"] for r in self.conn.execute("PRAGMA table_info(parser_runs)")}
        if "warnings" not in cols:
            self.conn.execute("ALTER TABLE parser_runs ADD COLUMN warnings TEXT")
            self.conn.commit()

    # ------------------------------------------------------------------ case info
    def set_info(self, key: str, value: str) -> None:
        self.conn.execute("INSERT OR REPLACE INTO case_info VALUES (?, ?)", (key, value))
        self.conn.commit()

    def get_info(self) -> dict[str, str]:
        return {r["key"]: r["value"] for r in self.conn.execute("SELECT * FROM case_info")}

    # ------------------------------------------------------------------ evidence
    def next_evidence_id(self) -> str:
        used = {r[0] for r in self.conn.execute("SELECT evidence_id FROM evidence")}
        n = len(used) + 1
        while f"EV{n:03d}" in used:  # skip IDs taken by imports or scans
            n += 1
        return f"EV{n:03d}"

    def add_evidence(self, rec: EvidenceRecord, replace: bool = False) -> None:
        """Store one evidence record. ``replace=True`` updates an existing ID in place
        (custody entries and artifacts that point at it are kept)."""
        upsert = (" ON CONFLICT(evidence_id) DO UPDATE SET path=excluded.path,"
                  " kind=excluded.kind, md5=excluded.md5, sha1=excluded.sha1,"
                  " sha256=excluded.sha256, added_at=excluded.added_at, label=excluded.label,"
                  " size_bytes=excluded.size_bytes, examiner=excluded.examiner") if replace else ""
        self.conn.execute(
            "INSERT INTO evidence (evidence_id, path, kind, md5, sha1, sha256, added_at, label,"
            " size_bytes, examiner) VALUES (?,?,?,?,?,?,?,?,?,?)" + upsert,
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

    def find_by_sha256(self, sha256: str | None) -> list[EvidenceRecord]:
        """Evidence already in the case with this SHA-256 (used to catch duplicates)."""
        if not sha256:
            return []
        return [EvidenceRecord(**dict(r)) for r in self.conn.execute(
            "SELECT * FROM evidence WHERE lower(sha256) = ? ORDER BY evidence_id",
            (sha256.lower(),))]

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

    def mark_interrupted_runs(self, evidence_id: str) -> int:
        """Runs still "running" from an earlier session were stopped (Ctrl+C, closed window)."""
        cur = self.conn.execute(
            "UPDATE parser_runs SET status='interrupted', finished_at=?,"
            " error='stopped before it finished' WHERE evidence_id=? AND status='running'",
            (utcnow(), evidence_id),
        )
        self.conn.commit()
        return cur.rowcount

    def finish_parser_run(self, run_id: int, status: str, count: int = 0,
                          error: str | None = None, warnings: list[str] | None = None) -> None:
        self.conn.execute(
            "UPDATE parser_runs SET finished_at=?, status=?, artifact_count=?, error=?,"
            " warnings=? WHERE id=?",
            (utcnow(), status, count, error, json.dumps(warnings) if warnings else None, run_id),
        )
        self.conn.commit()

    def parser_runs(self) -> list[dict]:
        out = []
        for r in self.conn.execute("SELECT * FROM parser_runs ORDER BY id"):
            d = dict(r)
            d["warnings"] = json.loads(d["warnings"]) if d.get("warnings") else []
            out.append(d)
        return out

    def parser_issues(self) -> list[dict]:
        """The latest run of each parser on each evidence item, where it failed, was
        stopped before it finished, or warned."""
        latest: dict[tuple[str, str], dict] = {}
        for r in self.parser_runs():
            latest[(r["evidence_id"], r["parser"])] = r
        bad = ("error", "interrupted")
        return [r for r in latest.values() if r["status"] in bad or r["warnings"]]

    # ------------------------------------------------------------------ artifacts
    def add_artifacts(self, artifacts: Iterable[Artifact]) -> int:
        with self.conn:
            return self._insert_artifacts(artifacts)

    def replace_artifacts(self, evidence_id: str, parser: str,
                          artifacts: Iterable[Artifact]) -> int:
        """Swap one parser's artifacts for one evidence item, in a single transaction."""
        with self.conn:
            self.conn.execute("DELETE FROM artifacts WHERE evidence_id = ? AND parser = ?",
                              (evidence_id, parser))
            return self._insert_artifacts(artifacts)

    def _insert_artifacts(self, artifacts: Iterable[Artifact]) -> int:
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
        return len(rows)

    @staticmethod
    def _where(source=None, artifact_type=None, evidence_id=None, start=None, end=None,
               search=None, user=None, parser=None) -> tuple[str, list]:
        where, args = [], []
        for column, value in (("source", source), ("artifact_type", artifact_type),
                              ("evidence_id", evidence_id), ("user", user), ("parser", parser)):
            if value is None or value == "":
                continue
            values = [value] if isinstance(value, str) else list(value)
            where.append(f"{column} IN ({', '.join('?' * len(values))})")
            args += [getattr(v, "value", v) for v in values]
        if start:
            where.append("timestamp >= ?")
            args.append(start.astimezone(timezone.utc).isoformat())
        if end:
            where.append("timestamp <= ?")
            args.append(end.astimezone(timezone.utc).isoformat())
        if search:
            text = search.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            where.append("(description LIKE ? ESCAPE '\\' OR source_path LIKE ? ESCAPE '\\'"
                         " OR user LIKE ? ESCAPE '\\')")
            args += [f"%{text}%"] * 3
        return (" WHERE " + " AND ".join(where) if where else ""), args

    @staticmethod
    def _artifact(row: sqlite3.Row) -> Artifact:
        d = dict(row)
        d["extra"] = json.loads(d["extra"] or "{}")
        return Artifact.from_dict(d)

    def timeline(self, source: str | Iterable[str] | None = None,
                 artifact_type: str | Iterable[str] | None = None,
                 evidence_id: str | Iterable[str] | None = None, start: datetime | None = None,
                 end: datetime | None = None, search: str | None = None,
                 limit: int | None = None, offset: int = 0,
                 user: str | Iterable[str] | None = None,
                 parser: str | Iterable[str] | None = None,
                 newest_first: bool = False) -> list[Artifact]:
        """Artifacts sorted by time, optionally filtered (used by the GUI and reports).

        ``source``, ``artifact_type``, ``evidence_id``, ``user`` and ``parser`` take one value
        or a list (any of them matches). ``limit`` and ``offset`` give one page of results.
        """
        where, args = self._where(source, artifact_type, evidence_id, start, end, search, user,
                                  parser)
        direction = "DESC" if newest_first else "ASC"
        sql = (f"SELECT {', '.join(ARTIFACT_COLUMNS)} FROM artifacts{where}"
               f" ORDER BY timestamp {direction}, artifact_id LIMIT ? OFFSET ?")
        rows = self.conn.execute(sql, [*args, int(limit) if limit else -1, int(offset)])
        return [self._artifact(r) for r in rows]

    def count_artifacts(self, **filters) -> int:
        """Number of artifacts matching the same filters as ``timeline``."""
        where, args = self._where(**filters)
        return self.conn.execute(f"SELECT COUNT(*) FROM artifacts{where}", args).fetchone()[0]

    def get_artifact(self, artifact_id: str) -> Artifact:
        r = self.conn.execute(
            f"SELECT {', '.join(ARTIFACT_COLUMNS)} FROM artifacts WHERE artifact_id = ?",
            (artifact_id,)).fetchone()
        if r is None:
            raise KeyError(f"No artifact with id {artifact_id}")
        return self._artifact(r)

    def filter_values(self) -> dict[str, list[str]]:
        """Values present in this case, for filling filter drop-downs."""
        return {column: [r[0] for r in self.conn.execute(
                    f"SELECT DISTINCT {column} FROM artifacts"
                    f" WHERE {column} IS NOT NULL ORDER BY {column}")]
                for column in ("source", "artifact_type", "evidence_id", "user", "parser")}

    def histogram(self, bucket: str = "day", **filters) -> list[tuple[str, int]]:
        """Events per year/month/day/hour/minute (UTC), for an activity chart.

        Returns ``[("2026-11-21", 14), ...]``. Periods without events are left out.
        """
        if bucket not in BUCKETS:
            raise ValueError(f"bucket must be one of {', '.join(BUCKETS)}")
        where, args = self._where(**filters)
        rows = self.conn.execute(
            f"SELECT substr(timestamp, 1, {BUCKETS[bucket]}) AS t, COUNT(*) FROM artifacts{where}"
            " GROUP BY t ORDER BY t", args)
        return [(r[0], r[1]) for r in rows]

    def stats(self) -> list[dict]:
        """Artifact counts per evidence, platform and type."""
        sql = ("SELECT evidence_id, source, artifact_type, COUNT(*) AS n, MIN(timestamp) AS first,"
               " MAX(timestamp) AS last FROM artifacts GROUP BY evidence_id, source, artifact_type"
               " ORDER BY evidence_id, source, artifact_type")
        return [dict(r) for r in self.conn.execute(sql)]

    # ------------------------------------------------------------------ export
    def report_data(self, **filters) -> dict:
        """Everything a report needs. ``filters`` (as in ``timeline``) pick the artifacts."""
        return {
            "case": self.get_info(),
            "evidence": self.list_evidence(),
            "custody_log": self.custody(),
            "parser_runs": self.parser_runs(),
            "stats": self.stats(),
            "artifacts": self.timeline(**filters),
        }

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
