"""Amcache.hve parser (Windows 8 and later; Windows 7 with the compatibility update).

``C:\\Windows\\AppCompat\\Programs\\Amcache.hve`` is a registry hive in which Windows keeps
an inventory of programs that were present or run on the computer. For each program file it
records the full path, the SHA-1 of the file, its size, version, publisher and the
compile (link) date. The SHA-1 is what makes Amcache valuable: it is stored in
``extra["sha1"]``, so known-good / known-bad hash sets match it automatically.

Formats read:

  * Windows 10/11: ``Root\\InventoryApplicationFile`` (program files) and
    ``Root\\InventoryApplication`` (installed programs).
  * Windows 7/8: ``Root\\File\\{volume}\\{file id}`` (program files, numbered values) and
    ``Root\\Programs`` (installed programs).

Amcache does not record every execution. The key's last written time is when Windows
added or updated the entry, which is usually close to the first run or the install, and
``timestamp_desc`` says exactly that.
"""

from __future__ import annotations

import io
import logging
from datetime import datetime, timezone

from uea.core.artifact import Artifact, ArtifactType, SourcePlatform
from uea.core.evidence import Evidence
from uea.core.hashing import hash_bytes
from uea.core.timeutil import from_filetime
from uea.parsers.windows_linux.registry import _subkey, _utc

NAME = "Windows Amcache"
log = logging.getLogger(__name__)

KEY_WRITTEN = "Amcache Entry Written (near first run / install)"


def values(key) -> dict:
    """``{lower-case value name: value}`` of a registry key; unreadable values are skipped."""
    out = {}
    for v in key.values():
        try:
            out[v.name().lower()] = v.value()
        except Exception:  # noqa: BLE001 - one damaged value must not lose the rest
            continue
    return out


def _sha1(file_id) -> str | None:
    """Amcache stores the SHA-1 as ``0000`` + 40 hex digits."""
    if not isinstance(file_id, str):
        return None
    h = file_id.strip().lower()
    if len(h) == 44 and h.startswith("0000"):
        h = h[4:]
    return h if len(h) == 40 and all(c in "0123456789abcdef" for c in h) else None


def _date(text) -> datetime | None:
    """``"03/15/2021 10:20:30"`` or ``"2021/03/15 ..."`` (UTC) -> datetime."""
    if not isinstance(text, str) or not text.strip():
        return None
    for fmt in ("%m/%d/%Y %H:%M:%S", "%Y/%m/%d %H:%M:%S", "%m/%d/%Y", "%Y%m%d"):
        try:
            return datetime.strptime(text.strip(), fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def _int(v) -> int | None:
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def _root(hive_root):
    """The ``Root`` key; python-registry may return it or its unnamed parent."""
    if hive_root.name().lower() == "root":
        return hive_root
    return _subkey(hive_root, "Root") or hive_root


def program_files(hive_root) -> list[dict]:
    """Program files from either the Windows 10 or the Windows 7/8 layout."""
    root = _root(hive_root)
    out = []
    inv = _subkey(root, "InventoryApplicationFile")
    for key in inv.subkeys() if inv is not None else []:
        v = values(key)
        path = v.get("lowercaselongpath") or v.get("name") or key.name()
        out.append({
            "path": path, "name": v.get("name") or path.rsplit("\\", 1)[-1],
            "sha1": _sha1(v.get("fileid")), "size": _int(v.get("size")),
            "publisher": v.get("publisher") or None, "version": v.get("version") or None,
            "product": v.get("productname") or None, "link_date": _date(v.get("linkdate")),
            "program_id": v.get("programid") or None,
            "os_component": bool(_int(v.get("isoscomponent"))),
            "written": _utc(key.timestamp()), "layout": "InventoryApplicationFile",
        })
    files = _subkey(root, "File")
    for volume in files.subkeys() if files is not None else []:
        for key in volume.subkeys():
            v = values(key)
            path = v.get("15")
            if not path:
                continue
            out.append({
                "path": path, "name": path.rsplit("\\", 1)[-1], "sha1": _sha1(v.get("101")),
                "size": _int(v.get("6")), "publisher": v.get("1") or None,
                "version": v.get("5") or None, "product": v.get("0") or None,
                "link_date": None, "program_id": v.get("100") or None, "os_component": False,
                "modified": from_filetime(_int(v.get("11")) or _int(v.get("17"))),
                "created": from_filetime(_int(v.get("12"))),
                "written": _utc(key.timestamp()), "layout": "File",
            })
    return out


def installed_programs(hive_root) -> list[dict]:
    root = _root(hive_root)
    out = []
    inv = _subkey(root, "InventoryApplication")
    for key in inv.subkeys() if inv is not None else []:
        v = values(key)
        name = v.get("name")
        if not name:
            continue
        out.append({"name": name, "version": v.get("version") or None,
                    "publisher": v.get("publisher") or None,
                    "install_date": _date(v.get("installdate")),
                    "location": v.get("rootdirpath") or None, "source": v.get("source") or None,
                    "written": _utc(key.timestamp())})
    progs = _subkey(root, "Programs")
    for key in progs.subkeys() if progs is not None else []:
        v = values(key)
        name = v.get("0")
        if not name:
            continue
        installed = _int(v.get("a"))
        out.append({"name": name, "version": v.get("1") or None,
                    "publisher": v.get("2") or None,
                    "install_date": datetime.fromtimestamp(installed, timezone.utc)
                    if installed else None,
                    "location": None, "source": None, "written": _utc(key.timestamp())})
    return out


def artifacts_from_hive(hive_root, evidence_id: str, source_path: str | None = None,
                        source_hash: str | None = None) -> list[Artifact]:
    arts: list[Artifact] = []

    def add(ts, desc, ts_desc, extra):
        if ts is None:
            return
        arts.append(Artifact(timestamp=ts, source=SourcePlatform.WINDOWS,
                             artifact_type=ArtifactType.AMCACHE, description=desc,
                             evidence_id=evidence_id, source_path=source_path,
                             source_hash=source_hash, timestamp_desc=ts_desc, extra=extra))

    for f in program_files(hive_root):
        extra = {k: (v.isoformat() if isinstance(v, datetime) else v)
                 for k, v in f.items() if k != "written" and v is not None}
        extra["key"] = "Amcache"
        sha = f" (SHA-1 {f['sha1']})" if f["sha1"] else ""
        add(f["written"], f"Amcache: program file {f['path']}{sha}", KEY_WRITTEN, extra)
        if f.get("link_date"):
            add(f["link_date"], f"Amcache: {f['name']} was compiled (PE link date)",
                "PE Compile Time (from the file header)", {**extra, "key": "Amcache"})
    for p in installed_programs(hive_root):
        extra = {k: (v.isoformat() if isinstance(v, datetime) else v)
                 for k, v in p.items() if k != "written" and v is not None}
        extra["key"] = "Amcache"
        ver = f" {p['version']}" if p["version"] else ""
        pub = f" ({p['publisher']})" if p["publisher"] else ""
        ts, how = (p["install_date"], "Install Date") if p["install_date"] \
            else (p["written"], KEY_WRITTEN)
        add(ts, f"Program installed (Amcache): {p['name']}{ver}{pub}", how, extra)
    return arts


def parse(evidence: Evidence, evidence_id: str) -> list[Artifact]:
    try:
        from Registry import Registry
    except ImportError as e:  # pragma: no cover - depends on install
        raise RuntimeError("python-registry is not installed: pip install python-registry") from e

    artifacts: list[Artifact] = []
    for entry in evidence.find("*/amcache.hve"):
        if entry.is_dir or entry.deleted:
            continue
        try:
            data = evidence.read_file(entry.path)
            if data[:4] != b"regf":
                log.warning("Amcache parser: %s is not a registry hive", entry.path)
                continue
            hive = Registry.Registry(io.BytesIO(data))
            artifacts.extend(artifacts_from_hive(hive.root(), evidence_id, entry.path,
                                                 hash_bytes(data)))
        except Exception as exc:  # noqa: BLE001 - damaged hive: skip it, keep the others
            log.warning("Amcache parser: could not read %s: %s", entry.path, exc)
    artifacts.sort(key=lambda a: a.timestamp)
    return artifacts
