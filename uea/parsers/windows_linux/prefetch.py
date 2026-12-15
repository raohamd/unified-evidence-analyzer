"""Windows Prefetch parser (owner: Ahmed).

Prefetch files (``C:\\Windows\\Prefetch\\NAME.EXE-HASH.pf``) record that a program ran, how
many times, and up to eight last run times (Windows 8 and later; one on XP and 7). Windows 10
and 11 compress them with Xpress Huffman (``MAM\\x04`` header), which is handled here in pure
Python so the parser also works on Linux.

One artifact is created per stored run time: the newest is "Last Run", the others
"Previous Run". Files that are damaged or are not real prefetch files are skipped.
"""

from __future__ import annotations

import logging
import struct

from uea.core.artifact import Artifact, ArtifactType, SourcePlatform
from uea.core.evidence import Evidence
from uea.core.hashing import hash_bytes
from uea.core.timeutil import from_filetime
from uea.parsers.windows_linux._xpress import XpressError, decompress

NAME = "Windows Prefetch"

# version -> (offset of last run times, number of run times, offset of run count)
_LAYOUT = {
    17: (0x78, 1, 0x90),   # Windows XP / 2003
    23: (0x80, 1, 0x98),   # Vista / 7
    26: (0x80, 8, 0xD0),   # 8 / 8.1
    30: (0x80, 8, 0xD0),   # 10 / 11
    31: (0x80, 8, 0xD0),   # 11 24H2
}
log = logging.getLogger(__name__)
MAX_FILES = 200  # referenced file names kept in extra


class PrefetchError(ValueError):
    pass


def _u32(b: bytes, off: int) -> int:
    return struct.unpack_from("<I", b, off)[0]


def _u64(b: bytes, off: int) -> int:
    return struct.unpack_from("<Q", b, off)[0]


def _utf16(b: bytes) -> str:
    return b.decode("utf-16-le", errors="replace").split("\x00", 1)[0]


def unpack(data: bytes) -> bytes:
    """The plain SCCA bytes of a prefetch file, decompressing ``MAM`` files."""
    if data[:3] == b"MAM":
        if len(data) < 8 or data[3] != 0x04:
            raise PrefetchError("unsupported MAM compression")
        size = _u32(data, 4)
        if not 0 < size < 64 * 1024 * 1024:
            raise PrefetchError("bad decompressed size")
        try:
            return decompress(data[8:], size)
        except (XpressError, IndexError, struct.error) as e:
            raise PrefetchError(f"cannot decompress: {e}") from e
    return data


def parse_prefetch(data: bytes) -> dict:
    """Decode one prefetch file into a dict (raises PrefetchError if it is not valid)."""
    raw = unpack(data)
    if len(raw) < 0x100 or raw[4:8] != b"SCCA":
        raise PrefetchError("no SCCA signature")
    version = _u32(raw, 0)
    if version not in _LAYOUT:
        raise PrefetchError(f"unknown prefetch version {version}")
    times_off, n_times, count_off = _LAYOUT[version]
    if version >= 30 and _u32(raw, 0xCC) != 0:
        count_off = 0xC8  # newer Windows 10/11 builds moved the counter back 8 bytes

    run_times = []
    for i in range(n_times):
        ts = from_filetime(_u64(raw, times_off + 8 * i))
        if ts is not None and ts.year > 1980:
            run_times.append(ts)
    run_count = _u32(raw, count_off)

    files: list[str] = []
    fn_off, fn_size = _u32(raw, 0x64), _u32(raw, 0x68)
    if 0 < fn_off < len(raw) and fn_size:
        block = raw[fn_off:fn_off + fn_size].decode("utf-16-le", errors="replace")
        files = [f for f in block.split("\x00") if f]

    volumes = []
    vol_off, vol_count = _u32(raw, 0x6C), _u32(raw, 0x70)
    entry_size = 40 if version == 17 else (96 if version >= 30 else 104)
    for i in range(min(vol_count, 16)):
        base = vol_off + i * entry_size
        if base + 20 > len(raw):
            break
        path_off, path_len = _u32(raw, base), _u32(raw, base + 4)
        start = vol_off + path_off
        device = raw[start:start + path_len * 2].decode("utf-16-le", errors="replace")
        created = from_filetime(_u64(raw, base + 8))
        volumes.append({"device": device, "serial": f"{_u32(raw, base + 16):08X}",
                        "created": created.isoformat() if created else None})

    return {
        "version": version,
        "executable": _utf16(raw[0x10:0x10 + 60]),
        "hash": f"{_u32(raw, 0x4C):08X}",
        "run_count": run_count if run_count < 10_000_000 else None,
        "run_times": run_times,
        "files": files,
        "volumes": volumes,
        "compressed": data[:3] == b"MAM",
    }


def _full_path(executable: str, files: list[str]) -> str | None:
    want = "\\" + executable.upper()
    for f in files:
        if f.upper().endswith(want):
            return f
    return None


def parse(evidence: Evidence, evidence_id: str) -> list[Artifact]:
    artifacts: list[Artifact] = []
    for entry in evidence.find("*/Windows/Prefetch/*.pf"):
        try:
            data = evidence.read_file(entry.path)
            pf = parse_prefetch(data)
        except (PrefetchError, struct.error, OSError, IndexError) as exc:
            log.warning("Prefetch parser: could not read %s: %s", entry.path, exc)
            continue
        exe = pf["executable"] or entry.name.rsplit("-", 1)[0]
        full = _full_path(exe, pf["files"])
        extra = {
            "executable": exe,
            "path": full,
            "run_count": pf["run_count"],
            "prefetch_hash": pf["hash"],
            "version": pf["version"],
            "compressed": pf["compressed"],
            "volumes": pf["volumes"],
            "files_loaded": len(pf["files"]),
            "files": pf["files"][:MAX_FILES],
        }
        count = f" (run {pf['run_count']} times)" if pf["run_count"] else ""
        digest = hash_bytes(data)
        for i, ts in enumerate(sorted(pf["run_times"], reverse=True)):
            artifacts.append(Artifact(
                timestamp=ts,
                source=SourcePlatform.WINDOWS,
                artifact_type=ArtifactType.PREFETCH,
                description=f"{exe} executed{count}" if i == 0 else f"{exe} executed",
                evidence_id=evidence_id,
                source_path=entry.path,
                source_hash=digest,
                timestamp_desc="Last Run" if i == 0 else "Previous Run",
                extra={**extra, "run_index": i},
            ))
    artifacts.sort(key=lambda a: a.timestamp)
    return artifacts
