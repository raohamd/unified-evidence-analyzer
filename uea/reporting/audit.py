"""Examiner activity log: every important action taken in the app, stored in the case DB.

Uses its own ``audit_log`` table, created on first use, so the core schema is untouched.
"""

from __future__ import annotations

from datetime import datetime, timezone

SCHEMA = """
CREATE TABLE IF NOT EXISTS audit_log (
    id       INTEGER PRIMARY KEY AUTOINCREMENT,
    at       TEXT NOT NULL,
    examiner TEXT,
    action   TEXT NOT NULL,
    details  TEXT
)
"""


class AuditLog:
    def __init__(self, db):
        self.conn = db.conn
        self.conn.execute(SCHEMA)
        self.conn.commit()

    def log(self, action: str, details: str = "", examiner: str | None = None) -> None:
        self.conn.execute(
            "INSERT INTO audit_log (at, examiner, action, details) VALUES (?,?,?,?)",
            (datetime.now(timezone.utc).isoformat(), examiner, action, details))
        self.conn.commit()

    def entries(self) -> list[dict]:
        rows = self.conn.execute(
            "SELECT at, examiner, action, details FROM audit_log ORDER BY id").fetchall()
        return [{"at": r[0], "examiner": r[1], "action": r[2], "details": r[3]} for r in rows]
