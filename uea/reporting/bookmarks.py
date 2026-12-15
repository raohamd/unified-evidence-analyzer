"""Examiner bookmarks and notes, stored in the case database.

Uses its own ``bookmarks`` table, created on first use, so the core schema is untouched.
"""

from __future__ import annotations

from datetime import datetime, timezone

SCHEMA = """
CREATE TABLE IF NOT EXISTS bookmarks (
    artifact_id TEXT PRIMARY KEY,
    note        TEXT NOT NULL DEFAULT '',
    examiner    TEXT,
    created_at  TEXT NOT NULL
)
"""


class BookmarkStore:
    def __init__(self, db):
        self.conn = db.conn
        self.conn.execute(SCHEMA)
        self.conn.commit()

    def all(self) -> dict[str, dict]:
        """artifact_id -> {"note", "examiner", "created_at"}"""
        rows = self.conn.execute(
            "SELECT artifact_id, note, examiner, created_at FROM bookmarks").fetchall()
        return {r[0]: {"note": r[1], "examiner": r[2], "created_at": r[3]} for r in rows}

    def set(self, artifact_id: str, note: str = "", examiner: str | None = None) -> None:
        self.conn.execute(
            "INSERT INTO bookmarks VALUES (?,?,?,?) ON CONFLICT(artifact_id) DO UPDATE "
            "SET note=excluded.note, examiner=excluded.examiner",
            (artifact_id, note, examiner, datetime.now(timezone.utc).isoformat()))
        self.conn.commit()

    def remove(self, artifact_id: str) -> None:
        self.conn.execute("DELETE FROM bookmarks WHERE artifact_id = ?", (artifact_id,))
        self.conn.commit()


DEMO_BOOKMARKS = [
    ("USB device connected", "SanDisk USB first connected minutes before the copy and "
                             "deletion of Q1-finance.zip. Request the physical device."),
    ("Security log cleared", "Log cleared 6 minutes after the file deletion: likely an "
                             "attempt to hide activity."),
    ("got them, delete everything", "Message from the external contact confirms receipt "
                                    "and instructs deletion. Identify the number's owner."),
]


def add_demo_bookmarks(store: BookmarkStore, artifacts, examiner: str = "Ali") -> None:
    """Bookmark a few sample artifacts so the demo shows the feature."""
    for text, note in DEMO_BOOKMARKS:
        for a in artifacts:
            if text in a.description:
                store.set(a.artifact_id, note, examiner)
                break
