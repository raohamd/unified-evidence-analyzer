"""Template for a file-based parser (Ahmed): copy this file and rename it.

Files named ``example*`` are never run by the tool. Once the copy has another name, such as
``prefetch.py``, it is found automatically. See docs/parser-guide.md.

This example lists prefetch files and uses each file's modified time as the last run. A real
prefetch parser would read the run count and run times from inside the file.
"""

from __future__ import annotations

from uea.core.artifact import Artifact, ArtifactType, SourcePlatform
from uea.core.evidence import Evidence
from uea.core.hashing import hash_bytes

NAME = "Prefetch (example)"
# SUPPORTED_KINDS = ("raw", "e01", "folder")   # optional: leave out to accept every kind


def parse(evidence: Evidence, evidence_id: str) -> list[Artifact]:
    artifacts = []
    for entry in evidence.find("*/Windows/Prefetch/*.pf"):  # case-insensitive
        if entry.mtime is None:
            continue
        data = evidence.read_file(entry.path)
        program = entry.name.rsplit("-", 1)[0]
        artifacts.append(Artifact(
            timestamp=entry.mtime,
            source=SourcePlatform.WINDOWS,
            artifact_type=ArtifactType.PREFETCH,
            description=f"{program} executed",
            evidence_id=evidence_id,
            source_path=entry.path,
            source_hash=hash_bytes(data),
            timestamp_desc="Last Run",
            extra={"size": len(data)},
        ))
    return artifacts
