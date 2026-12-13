"""Evidence loading (owner: Hamd).

TODO:
- Open raw (.dd/.img) images with pytsk3.Img_Info
- Open E01 images with pyewf + a pytsk3.Img_Info subclass
- Enumerate partitions (pytsk3.Volume_Info) and file systems (pytsk3.FS_Info)
- Provide a simple API for parsers: open_file(path) -> bytes / file-like, walk(path)
- Support logical inputs too: a folder or an Android backup / zip
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path


@dataclass
class EvidenceItem:
    evidence_id: str
    path: Path
    kind: str  # "raw", "e01", "folder", "android_backup"
    sha256: str | None = None


def detect_kind(path: str | Path) -> str:
    p = Path(path)
    if p.is_dir():
        return "folder"
    suffix = p.suffix.lower()
    if suffix in {".e01", ".ex01"}:
        return "e01"
    if suffix in {".ab", ".tar", ".zip"}:
        return "android_backup"
    return "raw"
