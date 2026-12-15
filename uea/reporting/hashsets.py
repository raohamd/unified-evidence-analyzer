"""Known-good / known-bad hash sets (NSRL, malware lists, your own lists).

Hash sets are stored in the case database in their own table (``hash_sets``), so the
core schema does not change. Loading a set and then calling ``tag()`` marks matching
artifacts in memory:

    extra["hashset"] = "known-bad: <set name>"    -> flagged as a finding
    extra["hashset"] = "known-good: <set name>"   -> can be hidden from the timeline

Files that can be loaded:
    - one hash per line (MD5, SHA-1 or SHA-256), optionally followed by a file name,
      like the output of md5sum / sha256sum / Get-FileHash
    - NSRL RDS "NSRLFile.txt" style CSV (columns "SHA-1", "MD5", ...)
    - any CSV with a column called md5, sha1, sha-1, sha256 or sha-256
"""

from __future__ import annotations

import csv
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

from uea.core.artifact import Artifact

KNOWN_GOOD = "known-good"
KNOWN_BAD = "known-bad"

SCHEMA = """
CREATE TABLE IF NOT EXISTS hash_sets (
    hash      TEXT NOT NULL,
    kind      TEXT NOT NULL,
    set_name  TEXT NOT NULL,
    added_at  TEXT NOT NULL,
    PRIMARY KEY (hash, set_name)
);
CREATE INDEX IF NOT EXISTS idx_hash_sets_hash ON hash_sets(hash);
"""

_HEX = re.compile(r"^[0-9a-fA-F]{32}$|^[0-9a-fA-F]{40}$|^[0-9a-fA-F]{64}$")
_HASH_COLUMNS = {"md5", "sha1", "sha-1", "sha256", "sha-256", "hash"}
# Keys in Artifact.extra that may hold the hash of the file the event is about.
_EXTRA_KEYS = {"sha256", "sha-256", "sha1", "sha-1", "md5", "hash", "file_hash",
               "sha256_hash", "sha1_hash", "md5_hash"}


def is_hash(value: str) -> bool:
    return bool(_HEX.match(value.strip()))


def read_hash_file(path: str | Path) -> list[str]:
    """Return every valid hash in the file (lower-case, duplicates removed)."""
    path = Path(path)
    found: dict[str, None] = {}
    with open(path, encoding="utf-8-sig", errors="replace", newline="") as fh:
        first = fh.readline()
        fh.seek(0)
        header = [c.strip().strip('"').lower() for c in first.split(",")]
        if len(header) > 1 and _HASH_COLUMNS & set(header):
            for row in csv.DictReader(fh):
                for k, v in row.items():
                    if k and k.strip().lower() in _HASH_COLUMNS and v and is_hash(v.strip('"')):
                        found[v.strip('"').lower()] = None
        else:
            for line in fh:
                for token in re.split(r"[\s,;*]+", line.strip()):
                    if is_hash(token):
                        found[token.lower()] = None
                        break
    return list(found)


def artifact_hashes(a: Artifact) -> list[str]:
    out = [v.lower() for k, v in a.extra.items()
           if k.lower() in _EXTRA_KEYS and isinstance(v, str) and is_hash(v)]
    if a.source_hash and is_hash(a.source_hash):
        out.append(a.source_hash.lower())
    return out


class HashSetStore:
    def __init__(self, db):
        self.conn = db.conn if hasattr(db, "conn") else db
        self.conn.executescript(SCHEMA)

    def add(self, hashes: Iterable[str], kind: str, set_name: str) -> int:
        if kind not in (KNOWN_GOOD, KNOWN_BAD):
            raise ValueError("kind must be 'known-good' or 'known-bad'")
        now = datetime.now(timezone.utc).isoformat()
        rows = [(h.lower(), kind, set_name, now) for h in hashes if is_hash(h)]
        self.conn.executemany("INSERT OR REPLACE INTO hash_sets VALUES (?,?,?,?)", rows)
        self.conn.commit()
        return len(rows)

    def load_file(self, path: str | Path, kind: str, set_name: str | None = None) -> int:
        return self.add(read_hash_file(path), kind, set_name or Path(path).stem)

    def remove_set(self, set_name: str) -> None:
        self.conn.execute("DELETE FROM hash_sets WHERE set_name = ?", (set_name,))
        self.conn.commit()

    def sets(self) -> list[tuple[str, str, int]]:
        """(set name, kind, number of hashes) for every loaded set."""
        return [(r[0], r[1], r[2]) for r in self.conn.execute(
            "SELECT set_name, kind, COUNT(*) FROM hash_sets GROUP BY set_name, kind "
            "ORDER BY kind, set_name")]

    def lookup(self, hashes: Iterable[str]) -> tuple[str, str] | None:
        """(kind, set name) of the first match. Known-bad wins over known-good."""
        hashes = list(hashes)
        if not hashes:
            return None
        marks = ",".join("?" * len(hashes))
        rows = self.conn.execute(
            f"SELECT kind, set_name FROM hash_sets WHERE hash IN ({marks}) "
            "ORDER BY CASE kind WHEN 'known-bad' THEN 0 ELSE 1 END LIMIT 1", hashes).fetchall()
        return (rows[0][0], rows[0][1]) if rows else None

    def tag(self, artifacts: Iterable[Artifact]) -> tuple[int, int]:
        """Set extra["hashset"] on matching artifacts. Returns (known-bad, known-good)."""
        if not self.conn.execute("SELECT 1 FROM hash_sets LIMIT 1").fetchone():
            return 0, 0
        bad = good = 0
        for a in artifacts:
            a.extra.pop("hashset", None)
            hit = self.lookup(artifact_hashes(a))
            if hit is None:
                continue
            a.extra["hashset"] = f"{hit[0]}: {hit[1]}"
            if hit[0] == KNOWN_BAD:
                bad += 1
            else:
                good += 1
        return bad, good


def is_known_good(a: Artifact) -> bool:
    return str(a.extra.get("hashset", "")).startswith(KNOWN_GOOD)


def is_known_bad(a: Artifact) -> bool:
    return str(a.extra.get("hashset", "")).startswith(KNOWN_BAD)
