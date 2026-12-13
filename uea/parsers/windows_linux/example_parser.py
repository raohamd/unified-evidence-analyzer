"""Template parser: copy this file to start a new parser."""

from __future__ import annotations

from datetime import datetime, timezone

from uea.core.artifact import Artifact, ArtifactType, SourcePlatform


def parse(evidence, evidence_id: str) -> list[Artifact]:
    # Replace with real parsing. Example of the record every parser returns:
    return [
        Artifact(
            timestamp=datetime(2024, 1, 1, 12, 0, tzinfo=timezone.utc),
            source=SourcePlatform.WINDOWS,
            artifact_type=ArtifactType.OTHER,
            description="Example artifact",
            evidence_id=evidence_id,
            parser=__name__,
        )
    ]
