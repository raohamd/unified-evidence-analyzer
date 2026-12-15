"""Artifact parsers.

Every parser module exposes:

    def parse(evidence, evidence_id: str) -> list[Artifact]

where ``evidence`` is the object from ``uea.core.evidence`` that lets you read
files from the image. Never modify evidence; read only. See docs/parser-guide.md.
"""
