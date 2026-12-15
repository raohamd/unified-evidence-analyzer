"""Template for a SQLite-based parser (Hafsah): copy this file and rename it.

Files named ``example*`` are never run by the tool. Once the copy has another name, such as
``chrome.py``, it is found automatically. See docs/parser-guide.md.

This example reads one row per URL from a Chrome ``History`` database. A real parser would
also read the ``visits`` and ``downloads`` tables.
"""

from __future__ import annotations

from uea.core.artifact import Artifact, ArtifactType, SourcePlatform
from uea.core.evidence import Evidence
from uea.core.timeutil import from_webkit

NAME = "Chrome history (example)"


def parse(evidence: Evidence, evidence_id: str) -> list[Artifact]:
    artifacts = []
    for entry in evidence.find("*/Google/Chrome/User Data/*/History"):
        with evidence.open_sqlite(entry.path) as db:  # works on a temporary copy
            rows = db.execute(
                "SELECT url, title, visit_count, last_visit_time FROM urls").fetchall()
        for row in rows:
            when = from_webkit(row["last_visit_time"])
            if when is None:
                continue
            artifacts.append(Artifact(
                timestamp=when,
                source=SourcePlatform.BROWSER,
                artifact_type=ArtifactType.BROWSER_HISTORY,
                description=f"Visited {row['title'] or row['url']}",
                evidence_id=evidence_id,
                source_path=entry.path,
                timestamp_desc="Last Visited",
                extra={"url": row["url"], "visit_count": row["visit_count"], "browser": "Chrome"},
            ))
    return artifacts
