"""YARA scanning of exported files or a mounted evidence folder.

Every file that matches at least one rule becomes an Artifact (type file_system) with:

    extra["yara"]         list of matching rule names
    extra["yara_attack"]  ATT&CK IDs from the rules' "attack" meta field (if any)
    extra["sha256"]       SHA-256 of the scanned file (so hash sets can match it too)

The timestamp is the file's last-modified time in UTC. Needs ``pip install yara-python``;
``available()`` returns False without it and the GUI explains what to install.
"""

from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from uea.core.artifact import Artifact, ArtifactType, SourcePlatform

BUNDLED_DIR = Path(__file__).resolve().parent.parent / "rules" / "yara"
MAX_FILE_SIZE = 200 * 1024 * 1024  # skip files larger than 200 MB


def available() -> bool:
    try:
        import yara  # noqa: F401
    except ImportError:
        return False
    return True


def compile_rules(path: str | Path | None = None):
    """Compile one .yar file, or every .yar/.yara file in a folder (default: bundled)."""
    import yara

    path = Path(path) if path else BUNDLED_DIR
    if path.is_file():
        return yara.compile(filepath=str(path))
    files = {f"r{i}": str(p) for i, p in enumerate(
        sorted([*path.rglob("*.yar"), *path.rglob("*.yara")]))}
    if not files:
        raise FileNotFoundError(f"No .yar files in {path}")
    return yara.compile(filepaths=files)


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def scan_folder(folder: str | Path, evidence_id: str, rules_path: str | Path | None = None,
                progress: Callable[[int, int, str], None] | None = None,
                cancelled: Callable[[], bool] | None = None) -> list[Artifact]:
    """Scan every file under ``folder`` and return one Artifact per matching file.

    progress(done, total, current file) is called for each file.
    cancelled() is checked between files; return True to stop early.
    """
    rules = compile_rules(rules_path)
    folder = Path(folder)
    files = [p for p in folder.rglob("*") if p.is_file()]
    out: list[Artifact] = []
    for i, p in enumerate(files, 1):
        if cancelled and cancelled():
            break
        if progress:
            progress(i, len(files), p.name)
        try:
            if p.stat().st_size > MAX_FILE_SIZE:
                continue
            matches = rules.match(str(p), timeout=60)
        except Exception:  # unreadable / locked file: skip it
            continue
        if not matches:
            continue
        names = [m.rule for m in matches]
        attack = sorted({str(m.meta.get("attack")) for m in matches if m.meta.get("attack")})
        notes = [str(m.meta.get("description")) for m in matches if m.meta.get("description")]
        mtime = datetime.fromtimestamp(p.stat().st_mtime, tz=timezone.utc)
        rel = str(p.relative_to(folder))
        out.append(Artifact(
            timestamp=mtime, source=SourcePlatform.UNKNOWN,
            artifact_type=ArtifactType.FILE_SYSTEM,
            description=f"YARA match {', '.join(names)}: {rel}",
            evidence_id=evidence_id, source_path=rel, parser="yara_scan",
            timestamp_desc="File modified (scan folder)",
            extra={"yara": names, "yara_attack": attack, "yara_notes": notes,
                   "sha256": _sha256(p), "size": p.stat().st_size},
        ))
    return out
