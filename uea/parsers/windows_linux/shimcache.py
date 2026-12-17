"""Shimcache (AppCompatCache) parser.

Windows keeps the Application Compatibility Cache in the SYSTEM hive, under
``ControlSet00x\\Control\\Session Manager\\AppCompatCache`` (``...\\AppCompatibility`` on
Windows XP). It lists executables that Windows looked at, newest first, with the file's own
last-modified time. It survives the deletion of the program, so it can show that a tool
existed on the computer even after it was removed.

What the times mean, so the timeline does not overclaim:

  * The main time is the **file's last-modified time** as recorded in the cache, not the
    time the program was run.
  * Windows XP also records when the cache entry was last updated, which is close to the
    last run; it is added as a second event.
  * On Windows 7 and 8 an "executed" flag is kept and copied into ``extra["executed"]``.
    Windows 10/11 do not record it.

Formats read: Windows XP (0xDEADBEEF), Vista/2003 (0xBADC0FFE), 7/2008 R2 (0xBADC0FEE),
8/8.1 ("00ts"/"10ts" with a 0x80 header) and 10/11 ("10ts" with a 0x30/0x34 header).
"""

from __future__ import annotations

import io
import logging
import struct

from uea.core.artifact import Artifact, ArtifactType, SourcePlatform
from uea.core.evidence import Evidence
from uea.core.hashing import hash_bytes
from uea.core.timeutil import from_filetime
from uea.parsers.windows_linux.registry import _subkey, _utc

NAME = "Windows Shimcache (AppCompatCache)"
log = logging.getLogger(__name__)

XP_MAGIC = 0xDEADBEEF
VISTA_MAGIC = 0xBADC0FFE
WIN7_MAGIC = 0xBADC0FEE
CACHE_KEYS = ("Control\\Session Manager\\AppCompatCache",
              "Control\\Session Manager\\AppCompatibility")


class ShimcacheError(ValueError):
    pass


def _path(raw: bytes) -> str:
    text = raw.decode("utf-16-le", errors="replace").split("\0", 1)[0]
    return text[4:] if text.startswith("\\??\\") else text


def _entry(pos, path, mtime_ft, **more) -> dict:
    return {"position": pos, "path": _path(path) if isinstance(path, bytes) else path,
            "modified": from_filetime(mtime_ft), **more}


def _xp(data: bytes) -> list[dict]:
    count = struct.unpack_from("<I", data, 4)[0]
    out = []
    for i in range(min(count, 96)):
        off = 0x190 + i * 0x228
        if off + 0x228 > len(data):
            break
        # WCHAR path[264], then last modified, file size and last update
        mtime, size, updated = struct.unpack_from("<QQQ", data, off + 0x210)
        out.append(_entry(i, data[off:off + 0x210], mtime, size=size,
                          last_update=from_filetime(updated)))
    return out


def _vista_win7(data: bytes, magic: int) -> list[dict]:
    count = struct.unpack_from("<I", data, 4)[0]
    first = 8 if magic == VISTA_MAGIC else 128
    # 64-bit entries have 4 bytes of padding after the two length fields (always 0).
    x64 = struct.unpack_from("<I", data, first + 4)[0] == 0
    if magic == WIN7_MAGIC:
        size, fmt = (48, "<HHIQQIIQQ") if x64 else (32, "<HHIQIIII")
    else:
        size, fmt = (32, "<HHIQQQ") if x64 else (24, "<HHIQII")
    out = []
    for i in range(count):
        off = first + i * size
        if off + size > len(data):
            break
        f = struct.unpack_from(fmt, data, off)
        length = f[0]
        if x64:
            p_off, mtime, flags = f[3], f[4], f[5]
        else:
            p_off, mtime, flags = f[2], f[3], f[4]
        path = data[p_off:p_off + length]
        more = {}
        if magic == WIN7_MAGIC or not x64:
            more["executed"] = bool(flags & 2)
        out.append(_entry(i, path, mtime, **more))
    return out


def _ts_entries(data: bytes, start: int, win8: bool) -> list[dict]:
    out, off, i = [], start, 0
    while off + 12 <= len(data) and data[off:off + 4] in (b"00ts", b"10ts"):
        ce_size = struct.unpack_from("<I", data, off + 8)[0]
        p = off + 12
        plen = struct.unpack_from("<H", data, p)[0]
        path = data[p + 2:p + 2 + plen]
        p += 2 + plen
        more = {}
        if win8:
            pkg_len = struct.unpack_from("<H", data, p)[0]
            p += 2 + pkg_len
            flags = struct.unpack_from("<I", data, p)[0]
            more["executed"] = bool(flags & 2)
            p += 8
        mtime = struct.unpack_from("<Q", data, p)[0]
        out.append(_entry(i, path, mtime, **more))
        off += 12 + ce_size
        i += 1
    return out


def parse_cache(data: bytes) -> tuple[str, list[dict]]:
    """``(windows version, entries)`` from the raw AppCompatCache value. Entry 0 is newest."""
    if len(data) < 8:
        raise ShimcacheError("AppCompatCache value is too short")
    head = struct.unpack_from("<I", data, 0)[0]
    if head == XP_MAGIC:
        return "Windows XP", _xp(data)
    if head == VISTA_MAGIC:
        return "Windows Vista / Server 2003", _vista_win7(data, head)
    if head == WIN7_MAGIC:
        return "Windows 7 / Server 2008 R2", _vista_win7(data, head)
    if head == 0x80 and data[128:132] in (b"00ts", b"10ts"):
        return "Windows 8 / 8.1", _ts_entries(data, 128, win8=True)
    if head in (0x30, 0x34) and data[head:head + 4] == b"10ts":
        return "Windows 10 / 11", _ts_entries(data, head, win8=False)
    raise ShimcacheError(f"unknown AppCompatCache format (header 0x{head:x})")


def _value(key, name: str):
    for v in key.values():
        if v.name().lower() == name.lower():
            return v.value()
    return None


def control_sets(system_root) -> list[str]:
    """The control set in use first (from ``Select\\Current``), then any others."""
    names = [k.name() for k in system_root.subkeys() if k.name().lower().startswith("controlset")]
    select = _subkey(system_root, "Select")
    current = _value(select, "Current") if select is not None else None
    if isinstance(current, int):
        name = f"ControlSet{current:03d}"
        names.sort(key=lambda n: n.lower() != name.lower())
    return names


def caches(system_root) -> list[tuple[str, bytes, object]]:
    """``(control set, raw value, key)`` for the AppCompatCache value of each control set."""
    out = []
    for cs in control_sets(system_root):
        for path in CACHE_KEYS:
            key = _subkey(system_root, f"{cs}\\{path}")
            if key is None:
                continue
            raw = _value(key, "AppCompatCache")
            if isinstance(raw, bytes):
                out.append((cs, raw, key))
                break
    return out


def artifacts_from_hive(system_root, evidence_id: str, source_path: str | None = None,
                        source_hash: str | None = None) -> list[Artifact]:
    arts: list[Artifact] = []
    seen: set[tuple[str, object]] = set()
    for cs, raw, key in caches(system_root):
        try:
            version, entries = parse_cache(raw)
        except (ShimcacheError, struct.error) as exc:
            log.warning("Shimcache parser: %s in %s: %s", cs, source_path, exc)
            continue
        written = _utc(key.timestamp())
        for e in entries:
            if not e["path"] or (e["path"].lower(), e["modified"]) in seen:
                continue  # the same entry in a second control set adds nothing
            seen.add((e["path"].lower(), e["modified"]))
            extra = {"key": "Shimcache", "control_set": cs, "windows": version,
                     "position": e["position"], "path": e["path"]}
            for k in ("executed", "size"):
                if k in e:
                    extra[k] = e[k]
            ran = " (marked as executed)" if e.get("executed") else ""
            desc = f"Shimcache #{e['position'] + 1}: {e['path']}{ran}"
            ts, how = e["modified"], "File Last Modified (Shimcache)"
            if ts is None:
                ts, how = written, "Shimcache Key Last Written (entry has no time)"
            if ts is not None:
                arts.append(_art(ts, desc, how, evidence_id, source_path, source_hash, extra))
            if e.get("last_update"):
                arts.append(_art(e["last_update"], f"Shimcache entry updated (near last run): "
                                 f"{e['path']}", "Shimcache Last Update", evidence_id,
                                 source_path, source_hash, extra))
    return arts


def _art(ts, desc, how, evidence_id, source_path, source_hash, extra) -> Artifact:
    return Artifact(timestamp=ts, source=SourcePlatform.WINDOWS,
                    artifact_type=ArtifactType.SHIMCACHE, description=desc,
                    evidence_id=evidence_id, source_path=source_path, source_hash=source_hash,
                    timestamp_desc=how, extra=dict(extra))


def parse(evidence: Evidence, evidence_id: str) -> list[Artifact]:
    try:
        from Registry import Registry
    except ImportError as e:  # pragma: no cover - depends on install
        raise RuntimeError("python-registry is not installed: pip install python-registry") from e

    artifacts: list[Artifact] = []
    for entry in evidence.find("*/config/system"):
        if entry.is_dir or entry.deleted:
            continue
        try:
            data = evidence.read_file(entry.path)
            if data[:4] != b"regf":
                continue
            hive = Registry.Registry(io.BytesIO(data))
            artifacts.extend(artifacts_from_hive(hive.root(), evidence_id, entry.path,
                                                 hash_bytes(data)))
        except Exception as exc:  # noqa: BLE001 - damaged hive: skip it, keep the others
            log.warning("Shimcache parser: could not read %s: %s", entry.path, exc)
    artifacts.sort(key=lambda a: a.timestamp)
    return artifacts
