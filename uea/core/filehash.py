"""Hash every file inside a piece of evidence and look the hashes up (owner: Hamd).

    hashed = hash_evidence_files(evidence, "EV001", max_size=64 * 2**20)
    store_file_hashes(db, "EV001", hashed)          # table file_hashes in the case DB
    apply_to_timeline(db, "EV001")                  # copy hashes onto file system events
    matches = lookup_file_hashes(db)                # hits in the loaded hash sets

The hashes go into their own ``file_hashes`` table and are also copied into ``extra`` of the
file system timeline events of the same file (``md5``, ``sha1``, ``sha256``). The hash set
code (``uea.reporting.hashsets``) already looks there, so the report, the GUI's "hide
known-good" filter and the findings pick the matches up without any further change.

Only the evidence is read, never written. Files larger than ``max_size`` are skipped and
counted, so a 20 GB pagefile does not stall a triage.
"""

from __future__ import annotations

import hashlib
import logging
from collections.abc import Callable, Iterator
from dataclasses import dataclass

from uea.core.evidence import Evidence, FileEntry

log = logging.getLogger(__name__)

DEFAULT_MAX_SIZE = 64 * 1024 * 1024
FS_PARSER = "uea.parsers.filesystem_timeline"

SCHEMA = """
CREATE TABLE IF NOT EXISTS file_hashes (
    evidence_id TEXT NOT NULL,
    path        TEXT NOT NULL,
    size        INTEGER,
    md5         TEXT,
    sha1        TEXT,
    sha256      TEXT,
    deleted     INTEGER,
    PRIMARY KEY (evidence_id, path)
);
CREATE INDEX IF NOT EXISTS idx_file_hashes_md5    ON file_hashes(md5);
CREATE INDEX IF NOT EXISTS idx_file_hashes_sha1   ON file_hashes(sha1);
CREATE INDEX IF NOT EXISTS idx_file_hashes_sha256 ON file_hashes(sha256);
"""


@dataclass
class FileHash:
    path: str
    size: int
    md5: str
    sha1: str
    sha256: str
    deleted: bool = False


@dataclass
class HashRun:
    hashed: list[FileHash]
    skipped_large: int = 0
    unreadable: int = 0


def content_files(evidence: Evidence, max_size: int | None = DEFAULT_MAX_SIZE,
                  include_deleted: bool = True,
                  counts: dict | None = None) -> Iterator[tuple[FileEntry, bytes]]:
    """``(entry, contents)`` for every file small enough to read; shared with keyword search.

    ``counts`` (optional) receives ``skipped_large`` and ``unreadable`` totals.
    """
    counts = counts if counts is not None else {}
    counts.setdefault("skipped_large", 0)
    counts.setdefault("unreadable", 0)
    for entry in evidence.walk():
        if entry.is_dir or (entry.deleted and not include_deleted):
            continue
        if max_size and entry.size and entry.size > max_size:
            counts["skipped_large"] += 1
            continue
        try:
            data = evidence.read_entry(entry)
        except Exception as exc:  # noqa: BLE001 - damaged or unallocated file: count it
            counts["unreadable"] += 1
            log.debug("cannot read %s: %s", entry.path, exc)
            continue
        yield entry, data


def hash_evidence_files(evidence: Evidence, max_size: int | None = DEFAULT_MAX_SIZE,
                        progress: Callable[[int], None] | None = None) -> HashRun:
    counts: dict = {}
    out = []
    for entry, data in content_files(evidence, max_size, counts=counts):
        out.append(FileHash(entry.path, len(data), hashlib.md5(data).hexdigest(),
                            hashlib.sha1(data).hexdigest(), hashlib.sha256(data).hexdigest(),
                            entry.deleted))
        if progress:
            progress(len(out))
    return HashRun(out, counts["skipped_large"], counts["unreadable"])


def _conn(db):
    conn = db.conn if hasattr(db, "conn") else db
    conn.executescript(SCHEMA)
    return conn


def store_file_hashes(db, evidence_id: str, hashes: list[FileHash]) -> int:
    """Replace the stored hashes of one evidence item."""
    conn = _conn(db)
    with conn:
        conn.execute("DELETE FROM file_hashes WHERE evidence_id = ?", (evidence_id,))
        conn.executemany("INSERT INTO file_hashes VALUES (?,?,?,?,?,?,?)",
                         [(evidence_id, h.path, h.size, h.md5, h.sha1, h.sha256, int(h.deleted))
                          for h in hashes])
    return len(hashes)


def count_file_hashes(db, evidence_id: str | None = None) -> int:
    conn = _conn(db)
    if evidence_id:
        return conn.execute("SELECT COUNT(*) FROM file_hashes WHERE evidence_id = ?",
                            (evidence_id,)).fetchone()[0]
    return conn.execute("SELECT COUNT(*) FROM file_hashes").fetchone()[0]


def apply_to_timeline(db, evidence_id: str) -> int:
    """Copy stored hashes onto the file system events of the same files. Returns rows changed."""
    conn = _conn(db)
    with conn:
        cur = conn.execute(
            """
            UPDATE artifacts SET extra = (
                SELECT json_set(COALESCE(artifacts.extra, '{}'),
                                '$.md5', h.md5, '$.sha1', h.sha1, '$.sha256', h.sha256)
                FROM file_hashes AS h
                WHERE h.evidence_id = artifacts.evidence_id AND h.path = artifacts.source_path)
            WHERE evidence_id = ? AND parser = ? AND EXISTS (
                SELECT 1 FROM file_hashes AS h
                WHERE h.evidence_id = artifacts.evidence_id AND h.path = artifacts.source_path)
            """, (evidence_id, FS_PARSER))
    return cur.rowcount


def lookup_file_hashes(db, evidence_id: str | None = None) -> list[dict]:
    """Hashed files that are in a loaded hash set (known-bad first)."""
    conn = _conn(db)
    from uea.reporting.hashsets import HashSetStore

    HashSetStore(conn)  # makes sure the hash_sets table exists
    where, args = ("WHERE f.evidence_id = ?", [evidence_id]) if evidence_id else ("", [])
    rows = conn.execute(
        f"""
        SELECT f.evidence_id, f.path, f.size, f.md5, f.sha1, f.sha256, f.deleted,
               s.kind, s.set_name, s.hash AS matched
        FROM file_hashes AS f
        JOIN hash_sets AS s ON s.hash IN (f.md5, f.sha1, f.sha256)
        {where}
        ORDER BY CASE s.kind WHEN 'known-bad' THEN 0 ELSE 1 END, f.evidence_id, f.path
        """, args).fetchall()
    out, seen = [], set()
    for r in rows:
        key = (r[0], r[1])
        if key in seen:  # one line per file; known-bad wins (sorted first)
            continue
        seen.add(key)
        out.append({"evidence_id": r[0], "path": r[1], "size": r[2], "md5": r[3], "sha1": r[4],
                    "sha256": r[5], "deleted": bool(r[6]), "kind": r[7], "set_name": r[8],
                    "matched": r[9]})
    return out
