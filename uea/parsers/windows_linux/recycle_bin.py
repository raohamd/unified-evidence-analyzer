"""Windows Recycle Bin parser.

Shows which files a user deleted, from where, how big they were and when.

  * Windows Vista and later: ``$Recycle.Bin/<SID>/$I<id>.<ext>`` holds the original path,
    size and deletion time of the file that was moved to ``$R<id>.<ext>`` in the same folder.
    Version 1 (Vista to 8.1) has a fixed 520-byte path; version 2 (Windows 10 and 11) stores
    the path length first.
  * Windows XP and 2000: ``RECYCLER/<SID>/INFO2`` holds one 800-byte record per deleted file
    (280 bytes on Windows 98/ME), and the file itself is ``Dc<index>.<ext>``.

``extra["still_in_bin"]`` says whether the deleted file's content is still in the Recycle Bin
(``$R`` or ``Dc`` file present). An INFO2 record whose first path byte is zero was removed
from the bin (restored or emptied); it is kept, with ``extra["removed_from_bin"] = True``.
"""

from __future__ import annotations

import logging
import re
import struct

from uea.core.artifact import Artifact, ArtifactType, SourcePlatform
from uea.core.evidence import Evidence
from uea.core.hashing import hash_bytes
from uea.core.timeutil import from_filetime

NAME = "Windows Recycle Bin"
log = logging.getLogger(__name__)

_SID = re.compile(r"S-1-\d+(?:-\d+)+", re.IGNORECASE)


class RecycleError(ValueError):
    """The file is not a Recycle Bin record."""


def parse_i_file(data: bytes) -> dict:
    """Version, size, deletion time and original path from a ``$I`` file."""
    if len(data) < 28:
        raise RecycleError("too short for a $I file")
    version, size, ft = struct.unpack_from("<QQQ", data, 0)
    if version == 1:
        raw = data[24:24 + 520]
    elif version == 2:
        (chars,) = struct.unpack_from("<I", data, 24)
        if chars == 0 or chars > 32768:
            raise RecycleError("bad path length")
        raw = data[28:28 + chars * 2]
    else:
        raise RecycleError(f"unknown $I version {version}")
    path = raw.decode("utf-16-le", errors="replace").split("\0", 1)[0]
    deleted = from_filetime(ft)
    if not path or deleted is None:
        raise RecycleError("empty path or time")
    return {"version": version, "size": size, "deleted": deleted, "original_path": path}


def parse_info2(data: bytes) -> list[dict]:
    """Records from an XP/2000 ``INFO2`` file."""
    if len(data) < 20:
        raise RecycleError("too short for INFO2")
    (rec_size,) = struct.unpack_from("<I", data, 12)
    if rec_size not in (280, 800):
        raise RecycleError(f"unexpected INFO2 record size {rec_size}")
    out = []
    for off in range(20, len(data) - rec_size + 1, rec_size):
        rec = data[off:off + rec_size]
        ansi = rec[:260].split(b"\0", 1)[0].decode("cp1252", errors="replace")
        index, drive, ft, size = struct.unpack_from("<IIQI", rec, 260)
        path = ansi
        if rec_size == 800:
            uni = rec[280:800].decode("utf-16-le", errors="replace").split("\0", 1)[0]
            path = uni or ansi
        deleted = from_filetime(ft)
        if not path or deleted is None:
            continue
        out.append({"version": "INFO2", "index": index, "drive": drive, "size": size,
                    "deleted": deleted, "original_path": path,
                    "removed_from_bin": rec[0] == 0})
    return out


def _sid(path: str) -> str | None:
    m = _SID.search(path)
    return m.group(0) if m else None


def _artifact(rec: dict, evidence_id: str, path: str, data: bytes, still: bool) -> Artifact:
    name = rec["original_path"].replace("/", "\\").rsplit("\\", 1)[-1]
    state = "still in Recycle Bin" if still else "no longer in Recycle Bin"
    sid = _sid(path)
    return Artifact(
        timestamp=rec["deleted"],
        source=SourcePlatform.WINDOWS,
        artifact_type=ArtifactType.RECYCLE_BIN,
        description=f"File deleted to Recycle Bin: {rec['original_path']} "
                    f"({rec['size']:,} bytes, {state})",
        evidence_id=evidence_id,
        source_path=path,
        source_hash=hash_bytes(data),
        timestamp_desc="Deleted",
        user=sid,
        extra={"original_path": rec["original_path"], "file_name": name, "size": rec["size"],
               "format": rec["version"], "sid": sid, "still_in_bin": still,
               **({"index": rec["index"], "drive": rec["drive"],
                   "removed_from_bin": rec["removed_from_bin"]} if "index" in rec else {})},
    )


def parse(evidence: Evidence, evidence_id: str) -> list[Artifact]:
    entries = [e for e in evidence.walk() if not e.is_dir]
    names = {e.path.lower() for e in entries if not e.deleted}
    artifacts: list[Artifact] = []
    for entry in entries:
        low = entry.path.lower()
        folder, _, fname = low.rpartition("/")
        if "/$recycle.bin/" in low + "/" and fname.startswith("$i"):
            try:
                data = evidence.read_file(entry.path)
                rec = parse_i_file(data)
            except Exception as exc:  # noqa: BLE001 - damaged record: skip it, keep the rest
                log.warning("Recycle Bin parser: could not read %s: %s", entry.path, exc)
                continue
            still = f"{folder}/$r{fname[2:]}" in names
            artifacts.append(_artifact(rec, evidence_id, entry.path, data, still))
        elif fname == "info2" and ("/recycler/" in low or "/recycled/" in low):
            try:
                data = evidence.read_file(entry.path)
                recs = parse_info2(data)
            except Exception as exc:  # noqa: BLE001
                log.warning("Recycle Bin parser: could not read %s: %s", entry.path, exc)
                continue
            for rec in recs:
                ext = rec["original_path"].rsplit(".", 1)[-1].lower() \
                    if "." in rec["original_path"].rsplit("\\", 1)[-1] else ""
                drive = chr(ord("a") + rec["drive"]) if rec["drive"] < 26 else "?"
                stored = f"{folder}/d{drive}{rec['index']}" + (f".{ext}" if ext else "")
                still = not rec["removed_from_bin"] and stored in names
                artifacts.append(_artifact(rec, evidence_id, entry.path, data, still))
    artifacts.sort(key=lambda a: a.timestamp)
    return artifacts
