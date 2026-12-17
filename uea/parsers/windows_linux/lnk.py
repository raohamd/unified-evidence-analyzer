"""Windows shortcut (LNK) and Jump List parser (owner: Ahmed).

Covers:
  * ``Recent\\*.lnk``: Windows creates one when a user opens a file or folder. The LNK file's
    own created time is roughly the first time the target was opened, its modified time the
    last time.
  * ``AutomaticDestinations\\*.automaticDestinations-ms``: OLE compound files holding one LNK
    stream per item and a ``DestList`` stream with the last access time and access count.
  * ``CustomDestinations\\*.customDestinations-ms``: LNK records written one after another.

The target's own created/modified/accessed times, size, drive serial number and the
NetBIOS name of the machine it was on are kept in ``extra``.
"""

from __future__ import annotations

import logging
import re
import struct
from datetime import datetime

from uea.core.artifact import Artifact, ArtifactType, SourcePlatform
from uea.core.evidence import Evidence
from uea.core.hashing import hash_bytes
from uea.core.timeutil import from_filetime
from uea.parsers.windows_linux._common import user_from_path

NAME = "Windows LNK and Jump Lists"
log = logging.getLogger(__name__)

LNK_HEADER = b"\x4c\x00\x00\x00\x01\x14\x02\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00\x46"
CFB_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
DRIVE_TYPES = {0: "unknown", 1: "no root dir", 2: "removable", 3: "fixed", 4: "network",
               5: "cd-rom", 6: "ram disk"}


class LnkError(ValueError):
    pass


def _iso(ts: datetime | None) -> str | None:
    return ts.isoformat() if ts else None


def _cstr(b: bytes, off: int, unicode: bool = False) -> str:
    if unicode:
        end = off
        while end + 1 < len(b) and b[end:end + 2] != b"\0\0":
            end += 2
        return b[off:end].decode("utf-16-le", errors="replace")
    end = b.find(b"\0", off)
    return b[off:end if end >= 0 else len(b)].decode("cp1252", errors="replace")


def parse_lnk(data: bytes) -> dict:
    """Decode a Shell Link (MS-SHLLINK) into a dict; raises LnkError if it is not one."""
    if len(data) < 76 or data[:20] != LNK_HEADER:
        raise LnkError("not a shell link")
    flags, attrs = struct.unpack_from("<II", data, 20)
    ctime, atime, mtime = struct.unpack_from("<QQQ", data, 28)
    size = struct.unpack_from("<I", data, 52)[0]
    info: dict = {
        "target_created": _iso(from_filetime(ctime)),
        "target_modified": _iso(from_filetime(mtime)),
        "target_accessed": _iso(from_filetime(atime)),
        "target_size": size,
        "target_attributes": attrs,
    }
    pos = 76
    if flags & 0x01:  # HasLinkTargetIDList
        pos += 2 + struct.unpack_from("<H", data, pos)[0]
    if flags & 0x02:  # HasLinkInfo
        li_size, li_hdr, li_flags, vol_off, base_off, net_off, suffix_off = \
            struct.unpack_from("<7I", data, pos)
        li = data[pos:pos + li_size]
        if li_flags & 0x01 and vol_off:
            drive_type, serial, label_off = struct.unpack_from("<III", li, vol_off + 4)
            info["drive_type"] = DRIVE_TYPES.get(drive_type, str(drive_type))
            info["drive_serial"] = f"{serial:08X}"
            if label_off == 0x14:
                info["volume_label"] = _cstr(li, vol_off + struct.unpack_from(
                    "<I", li, vol_off + 16)[0], unicode=True)
            else:
                info["volume_label"] = _cstr(li, vol_off + label_off)
            if li_hdr >= 0x24:
                ubase = struct.unpack_from("<I", li, 28)[0]
                base = _cstr(li, ubase, unicode=True) if ubase else _cstr(li, base_off)
            else:
                base = _cstr(li, base_off)
            info["local_path"] = base + _cstr(li, suffix_off)
        if li_flags & 0x02 and net_off:
            name_off = struct.unpack_from("<I", li, net_off + 8)[0]
            info["network_path"] = _cstr(li, net_off + name_off) + "\\" + _cstr(li, suffix_off)
        pos += li_size
    unicode = bool(flags & 0x80)
    for flag, key in ((0x04, "name"), (0x08, "relative_path"), (0x10, "working_dir"),
                      (0x20, "arguments"), (0x40, "icon_location")):
        if flags & flag:
            count = struct.unpack_from("<H", data, pos)[0]
            pos += 2
            nbytes = count * 2 if unicode else count
            raw = data[pos:pos + nbytes]
            info[key] = raw.decode("utf-16-le" if unicode else "cp1252", errors="replace")
            pos += nbytes
    # Extra data blocks: only the tracker block (machine name) is used.
    while pos + 8 <= len(data):
        block_size, sig = struct.unpack_from("<II", data, pos)
        if block_size < 4:
            break
        if sig == 0xA0000003 and block_size >= 0x60:
            info["machine_id"] = _cstr(data[pos + 16:pos + 32], 0)
        pos += block_size
    info["target"] = (info.get("local_path") or info.get("network_path")
                      or info.get("relative_path") or info.get("name") or "")
    info["link_end"] = pos + 4  # including the terminal block
    return info


# --------------------------------------------------------------------------- OLE (CFB)

def read_cfb(data: bytes) -> dict[str, bytes]:
    """Minimal compound file reader: {stream name: contents} for the root storage."""
    if data[:8] != CFB_MAGIC:
        raise LnkError("not a compound file")
    sec_size = 1 << struct.unpack_from("<H", data, 30)[0]
    mini_size = 1 << struct.unpack_from("<H", data, 32)[0]
    first_dir, = struct.unpack_from("<I", data, 48)
    cutoff, first_minifat, n_minifat, first_difat, n_difat = \
        struct.unpack_from("<IIIII", data, 56)

    def sector(n: int) -> bytes:
        off = (n + 1) * sec_size
        return data[off:off + sec_size]

    difat = [x for x in struct.unpack_from("<109I", data, 76) if x < 0xFFFFFFFA]
    nxt = first_difat
    for _ in range(n_difat):
        if nxt >= 0xFFFFFFFA:
            break
        vals = struct.unpack(f"<{sec_size // 4}I", sector(nxt))
        difat += [x for x in vals[:-1] if x < 0xFFFFFFFA]
        nxt = vals[-1]
    fat: list[int] = []
    for s in difat:
        fat += struct.unpack(f"<{sec_size // 4}I", sector(s))

    def chain(start: int, table: list[int]) -> list[int]:
        out, seen = [], set()
        while start < 0xFFFFFFFA and start < len(table) and start not in seen:
            seen.add(start)
            out.append(start)
            start = table[start]
        return out

    def read_chain(start: int) -> bytes:
        return b"".join(sector(s) for s in chain(start, fat))

    dir_data = read_chain(first_dir)
    entries = []
    for off in range(0, len(dir_data) - 127, 128):
        name_len = struct.unpack_from("<H", dir_data, off + 64)[0]
        name = dir_data[off:off + max(name_len - 2, 0)].decode("utf-16-le", errors="replace")
        etype = dir_data[off + 66]
        start, size = struct.unpack_from("<IQ", dir_data, off + 116)
        entries.append((name, etype, start, size))
    if not entries or entries[0][1] != 5:
        raise LnkError("no root entry")
    mini_stream = read_chain(entries[0][2])
    minifat: list[int] = []
    for s in chain(first_minifat, fat)[:n_minifat or None]:
        minifat += struct.unpack(f"<{sec_size // 4}I", sector(s))

    streams = {}
    for name, etype, start, size in entries[1:]:
        if etype != 2:
            continue
        if size < cutoff:
            blob = b"".join(mini_stream[s * mini_size:(s + 1) * mini_size]
                            for s in chain(start, minifat))
        else:
            blob = read_chain(start)
        streams[name] = blob[:size]
    return streams


def parse_destlist(data: bytes) -> list[dict]:
    """Entries of an automaticDestinations ``DestList`` stream."""
    if len(data) < 32:
        return []
    version, count = struct.unpack_from("<II", data, 0)
    out, pos = [], 32
    for _ in range(count):
        if version >= 3:
            fixed, len_off = 130, 128
        else:
            fixed, len_off = 114, 112
        if pos + fixed > len(data):
            break
        path_len = struct.unpack_from("<H", data, pos + len_off)[0]
        path = data[pos + fixed:pos + fixed + path_len * 2].decode("utf-16-le", errors="replace")
        entry = {
            "hostname": _cstr(data[pos + 72:pos + 88], 0),
            "entry_number": struct.unpack_from("<I", data, pos + 88)[0],
            "last_access": from_filetime(struct.unpack_from("<Q", data, pos + 100)[0]),
            "pinned": struct.unpack_from("<i", data, pos + 108)[0] != -1,
            "path": path,
        }
        if version >= 3:
            entry["access_count"] = struct.unpack_from("<I", data, pos + 116)[0]
        out.append(entry)
        pos += fixed + path_len * 2 + (4 if version >= 3 else 0)
    return out


# --------------------------------------------------------------------------- artifacts

def _artifact(ts, desc, ts_desc, evidence_id, path, digest, extra) -> Artifact:
    return Artifact(timestamp=ts, source=SourcePlatform.WINDOWS, artifact_type=ArtifactType.LNK,
                    description=desc, evidence_id=evidence_id, source_path=path,
                    source_hash=digest, timestamp_desc=ts_desc, user=user_from_path(path),
                    extra=extra)


def _lnk_extra(info: dict) -> dict:
    return {k: v for k, v in info.items() if k != "link_end" and v not in (None, "")}


def _recent_lnk(evidence, entry, evidence_id) -> list[Artifact]:
    data = evidence.read_file(entry.path)
    info = parse_lnk(data)
    target = info["target"] or entry.name[:-4]
    digest = hash_bytes(data)
    extra = _lnk_extra(info)
    out = []
    if entry.mtime:
        out.append(_artifact(entry.mtime, f"Opened {target}", "Last Opened (LNK modified)",
                             evidence_id, entry.path, digest, extra))
    first = entry.crtime
    if first and (not entry.mtime or abs((entry.mtime - first).total_seconds()) > 1):
        out.append(_artifact(first, f"First opened {target}", "First Opened (LNK created)",
                             evidence_id, entry.path, digest, extra))
    if not out:  # no file system times: fall back to the target's own times
        ts = from_filetime(struct.unpack_from("<Q", data, 44)[0])
        if ts:
            out.append(_artifact(ts, f"Shortcut to {target}", "Target Modified",
                                 evidence_id, entry.path, digest, extra))
    return out


# Jump List AppIDs of common programs (from public AppID lists). Only well-established IDs
# are listed: a wrong name would mislead, an unknown one just shows the ID.
KNOWN_APP_IDS = {
    "1b4dd67f29cb1962": "Windows Explorer",
    "f01b4d95cf55d32a": "Windows Explorer",
    "5f7b5f1e01b83767": "Windows Explorer (Quick Access)",
    "7e4dca80246863e3": "Control Panel",
    "9b9cdc69c1c24e2b": "Notepad (64-bit)",
    "918e0ecb43d17e23": "Notepad (32-bit)",
    "12dc1ea8e34b5a6": "Microsoft Paint",
    "1bc392b8e104a00e": "Remote Desktop Connection",
    "5d696d521de238c3": "Google Chrome",
    "28c8b86deab549a1": "Internet Explorer",
    "a7bd71699cd38d1c": "Microsoft Word 2010",
    "9839aec31243a928": "Microsoft Excel 2010",
}


def _app_id(name: str) -> str:
    return name.split(".", 1)[0]


def app_name(app_id: str) -> str | None:
    return KNOWN_APP_IDS.get(app_id.lower())


def _automatic(evidence, entry, evidence_id) -> list[Artifact]:
    data = evidence.read_file(entry.path)
    streams = read_cfb(data)
    digest = hash_bytes(data)
    app = _app_id(entry.name)
    out = []
    for item in parse_destlist(streams.get("DestList", b"")):
        if item["last_access"] is None:
            continue
        info = {}
        stream = streams.get(f"{item['entry_number']:x}")
        if stream:
            try:
                info = _lnk_extra(parse_lnk(stream))
            except (LnkError, struct.error):
                info = {}
        target = item["path"] or info.get("target", "?")
        extra = {**info, "app_id": app, "jump_list": "automatic",
                 "entry_number": item["entry_number"], "hostname": item["hostname"],
                 "pinned": item["pinned"]}
        if app_name(app):
            extra["app_name"] = app_name(app)
        if "access_count" in item:
            extra["access_count"] = item["access_count"]
        via = f" with {app_name(app)}" if app_name(app) else ""
        out.append(_artifact(item["last_access"], f"Jump list: opened {target}{via}",
                             "Last Accessed",
                             evidence_id, entry.path, digest, extra))
    return out


def _custom(evidence, entry, evidence_id) -> list[Artifact]:
    data = evidence.read_file(entry.path)
    digest = hash_bytes(data)
    out = []
    for m in re.finditer(re.escape(LNK_HEADER), data):
        try:
            info = parse_lnk(data[m.start():])
        except (LnkError, struct.error):
            continue
        ts = entry.mtime or from_filetime(struct.unpack_from("<Q", data, m.start() + 44)[0])
        if ts is None:
            continue
        app = _app_id(entry.name)
        extra = {**_lnk_extra(info), "app_id": app, "jump_list": "custom"}
        if app_name(app):
            extra["app_name"] = app_name(app)
        via = f" ({app_name(app)})" if app_name(app) else ""
        out.append(_artifact(ts, f"Jump list item{via}: "
                             f"{info['target'] or info.get('arguments', '')}",
                             "Jump List Modified", evidence_id, entry.path, digest, extra))
    return out


def parse(evidence: Evidence, evidence_id: str) -> list[Artifact]:
    artifacts: list[Artifact] = []
    handlers = (
        ("*/recent/*.lnk", _recent_lnk),
        ("*/automaticdestinations/*.automaticdestinations-ms", _automatic),
        ("*/customdestinations/*.customdestinations-ms", _custom),
    )
    for pattern, handler in handlers:
        for entry in evidence.find(pattern):
            if handler is _recent_lnk and "destinations" in entry.path.lower():
                continue
            try:
                artifacts.extend(handler(evidence, entry, evidence_id))
            except (LnkError, struct.error, OSError, IndexError, ValueError) as exc:
                log.warning("LNK parser: could not read %s: %s", entry.path, exc)
                continue
    artifacts.sort(key=lambda a: a.timestamp)
    return artifacts
