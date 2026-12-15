"""Report integrity helpers.

- ``data_fingerprint()``: SHA-256 over the evidence hashes and every artifact in a report.
  Two reports built from the same data have the same fingerprint, so a reader can check
  that nothing was added, removed or edited.
- ``write_sidecar()``: writes ``<file>.sha256`` next to an exported file (the standard
  ``sha256sum`` format: anyone can verify it with ``sha256sum -c`` or ``Get-FileHash``).
- ``qr_svg()``: QR code (inline SVG) with the report ID and fingerprint, if the optional
  ``segno`` package is installed.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from uea.core.artifact import Artifact


def data_fingerprint(artifacts: list[Artifact], evidence: list[dict]) -> str:
    rows = {
        "evidence": sorted([e.get("evidence_id"), (e.get("sha256") or "").lower()]
                           for e in evidence),
        "artifacts": sorted([a.artifact_id, a.timestamp.isoformat(), a.evidence_id,
                             a.source.value, a.artifact_type.value, a.description,
                             a.source_hash or ""] for a in artifacts),
    }
    blob = json.dumps(rows, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(blob).hexdigest()


def write_sidecar(path: str | Path, sha256: str) -> Path:
    path = Path(path)
    side = path.with_name(path.name + ".sha256")
    side.write_text(f"{sha256}  {path.name}\n", encoding="utf-8")
    return side


def qr_svg(text: str) -> str:
    """Inline SVG QR code, or "" if ``segno`` is not installed (pip install segno)."""
    try:
        import segno
    except ImportError:
        return ""
    return segno.make(text, error="m").svg_inline(scale=3, dark="#0f2a44")
    