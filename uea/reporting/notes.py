"""Examiner conclusions, stored in the case database (table ``case_notes``).

The examiner writes these in the GUI's "Conclusions" tab; the report prints them in the
"Examiner's conclusions" section. The core schema is not changed.
"""

from __future__ import annotations

from datetime import datetime, timezone

# (key, heading shown in the GUI and the report, hint shown in the empty box)
SECTIONS: list[tuple[str, str, str]] = [
    ("summary", "Summary of findings",
     "What happened, in plain language, based on the evidence."),
    ("conclusions", "Conclusions",
     "Your opinion on the questions asked, and how strongly the evidence supports it."),
    ("limitations", "Limitations and assumptions",
     "Evidence not examined, encrypted data, clock problems, tools that could not parse..."),
    ("recommendations", "Recommendations",
     "Further work, e.g. obtain the physical device, request ISP or cloud records."),
]

SCHEMA = """
CREATE TABLE IF NOT EXISTS case_notes (
    section     TEXT PRIMARY KEY,
    text        TEXT NOT NULL,
    examiner    TEXT,
    updated_at  TEXT NOT NULL
);
"""


class CaseNotes:
    def __init__(self, db):
        self.conn = db.conn if hasattr(db, "conn") else db
        self.conn.executescript(SCHEMA)

    def set(self, section: str, text: str, examiner: str | None = None) -> None:
        if section not in {k for k, _h, _t in SECTIONS}:
            raise ValueError(f"unknown section {section!r}")
        text = text.strip()
        if text:
            self.conn.execute(
                "INSERT OR REPLACE INTO case_notes VALUES (?,?,?,?)",
                (section, text, examiner, datetime.now(timezone.utc).isoformat()))
        else:
            self.conn.execute("DELETE FROM case_notes WHERE section = ?", (section,))
        self.conn.commit()

    def get(self, section: str) -> str:
        row = self.conn.execute("SELECT text FROM case_notes WHERE section = ?",
                                (section,)).fetchone()
        return row[0] if row else ""

    def all(self) -> dict[str, dict]:
        """section -> {"text", "examiner", "updated_at"}"""
        return {r[0]: {"text": r[1], "examiner": r[2], "updated_at": r[3]}
                for r in self.conn.execute("SELECT * FROM case_notes")}

    def for_report(self) -> list[tuple[str, str]]:
        """(heading, text) for every section that has text, in the fixed order."""
        notes = self.all()
        return [(heading, notes[key]["text"]) for key, heading, _hint in SECTIONS
                if key in notes]


DEMO_NOTES = {
    "summary": "Data from the finance share was archived on the file server, copied to "
               "the suspect's MacBook over SSH and to a USB drive, and uploaded to a file "
               "sharing site. Logs and command history were then cleared.",
    "conclusions": "The evidence is consistent with deliberate removal of the Q1 finance "
                   "reports by the account jdoe, followed by attempts to hide it. "
                   "(Synthetic sample case.)",
    "limitations": "Sample data only. The USB drive (serial 4C530001230517) was not "
                   "available for examination.",
    "recommendations": "Obtain the USB drive and the phone number's subscriber records.",
}


def add_demo_notes(notes: CaseNotes) -> None:
    for key, text in DEMO_NOTES.items():
        notes.set(key, text, "Ali")
