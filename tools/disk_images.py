"""Write small disk images in pure Python, so they can be built on any OS.

    build_usb_image(files)      raw image: MBR partition table + one FAT16 partition
    write_e01(path, media)      EnCase E01 file with the MD5 and SHA-1 of the contents

Only for synthetic test evidence. Real images come from an acquisition tool.
"""

from __future__ import annotations

import hashlib
import struct
import zlib
from datetime import datetime
from pathlib import Path

SECTOR = 512

# ------------------------------------------------------------------ FAT16

PART_START = 2048          # first partition at 1 MiB, like real installers
PART_SECTORS = 20480       # 10 MiB
CLUSTER_SECTORS = 4
FAT_SECTORS = 20
ROOT_ENTRIES = 512
ROOT_SECTORS = ROOT_ENTRIES * 32 // SECTOR
DATA_START = 1 + 2 * FAT_SECTORS + ROOT_SECTORS


def _short_name(name: str) -> bytes:
    stem, _, ext = name.upper().partition(".")
    if not 0 < len(stem) <= 8 or len(ext) > 3:
        raise ValueError(f"not an 8.3 file name: {name}")
    return stem.ljust(8).encode() + ext.ljust(3).encode()


def _dos_time(when: datetime) -> tuple[int, int]:
    return ((when.year - 1980) << 9 | when.month << 5 | when.day,
            when.hour << 11 | when.minute << 5 | when.second // 2)


def _dir_entry(name: bytes, attr: int, cluster: int, size: int, when: datetime) -> bytes:
    date, time = _dos_time(when)
    return struct.pack("<11sBBBHHHHHHHI", name, attr, 0, 0, time, date, date, 0, time, date,
                       cluster, size)


def build_usb_image(files: list[tuple[str, bytes, datetime, bool]]) -> bytes:
    """Return a raw disk image. ``files`` holds (path, data, modified, deleted) tuples.

    Paths have at most one folder and 8.3 names, e.g. "BACKUP/LIST.TXT". FAT stores times
    without a time zone, so ``modified`` is written exactly as given.
    """
    cluster_size = CLUSTER_SECTORS * SECTOR
    fat = [0xFFF8, 0xFFFF] + [0] * (FAT_SECTORS * SECTOR // 2 - 2)
    data = bytearray((PART_SECTORS - DATA_START) * SECTOR)
    next_cluster = 2

    def store(content: bytes, deleted: bool = False) -> int:
        nonlocal next_cluster
        count = max(1, -(-len(content) // cluster_size))
        first = next_cluster
        next_cluster += count
        start = (first - 2) * cluster_size
        data[start:start + len(content)] = content
        if not deleted:
            for i in range(first, first + count):
                fat[i] = i + 1 if i < first + count - 1 else 0xFFFF
        return first

    folders: dict[str, list[tuple]] = {"": []}
    for path, content, when, deleted in files:
        folder, _, name = path.rpartition("/")
        folders.setdefault(folder, []).append((name, content, when, deleted))

    def entries(items) -> bytes:
        out = b""
        for name, content, when, deleted in items:
            raw = _short_name(name)
            if deleted:  # what Windows does: mark the name, free the clusters, keep the data
                raw = b"\xe5" + raw[1:]
            out += _dir_entry(raw, 0x20, store(content, deleted), len(content), when)
        return out

    root = entries(folders.pop(""))
    for folder, items in folders.items():
        when = max(i[2] for i in items)
        first = store(b"\0" * cluster_size)
        body = (_dir_entry(b".".ljust(11), 0x10, first, 0, when)
                + _dir_entry(b"..".ljust(11), 0x10, 0, 0, when) + entries(items))
        if len(body) > cluster_size:
            raise ValueError("too many files in one folder")
        start = (first - 2) * cluster_size
        data[start:start + len(body)] = body
        root += _dir_entry(_short_name(folder), 0x10, first, 0, when)

    boot = bytearray(SECTOR)
    struct.pack_into("<3s8sHBHBHHBHHHII", boot, 0, b"\xeb\x3c\x90", b"MSDOS5.0", SECTOR,
                     CLUSTER_SECTORS, 1, 2, ROOT_ENTRIES, PART_SECTORS, 0xF8, FAT_SECTORS,
                     63, 255, PART_START, 0)
    struct.pack_into("<BBBI11s8s", boot, 36, 0x80, 0, 0x29, 0x20261121, b"USB STICK  ",
                     b"FAT16   ")
    boot[510:512] = b"\x55\xaa"

    mbr = bytearray(SECTOR)
    mbr[440:444] = b"UEA2"
    struct.pack_into("<B3sB3sII", mbr, 446, 0x80, b"\0\0\0", 0x06, b"\0\0\0", PART_START,
                     PART_SECTORS)
    mbr[510:512] = b"\x55\xaa"

    fat_bytes = struct.pack(f"<{len(fat)}H", *fat)
    return (bytes(mbr) + b"\0" * (PART_START - 1) * SECTOR + bytes(boot) + fat_bytes * 2
            + root.ljust(ROOT_SECTORS * SECTOR, b"\0") + bytes(data))


# ------------------------------------------------------------------ E01

CHUNK_SECTORS = 64
CHUNK = CHUNK_SECTORS * SECTOR


def _adler(data: bytes) -> bytes:
    return struct.pack("<I", zlib.adler32(data) & 0xFFFFFFFF)


def write_e01(path: str | Path, media: bytes, case_number: str = "", evidence_number: str = "",
              examiner: str = "", description: str = "") -> dict[str, str]:
    """Write ``media`` as a single-segment, compressed E01. Returns the stored hashes."""
    if len(media) % SECTOR:
        raise ValueError("media size must be a multiple of 512")
    out = bytearray(b"EVF\x09\x0d\x0a\xff\x00" + struct.pack("<BHH", 1, 1, 0))

    def section(kind: bytes, body: bytes, last: bool = False) -> None:
        start = len(out)
        following = start if last else start + 76 + len(body)
        desc = struct.pack("<16sQQ40x", kind, following, 76 + len(body))
        out.extend(desc + _adler(desc) + body)

    header = ("1\r\nmain\r\nc\tn\ta\te\tt\tav\tov\tm\tu\tp\r\n"
              f"{case_number}\t{evidence_number}\t{description}\t{examiner}\t\t\t\t"
              "2026 11 22 9 0 0\t2026 11 22 9 0 0\t0\r\n\r\n")
    section(b"header", zlib.compress(header.encode("ascii")))

    chunks = [media[i:i + CHUNK] for i in range(0, len(media), CHUNK)]
    volume = struct.pack("<B3xIIIQIIIB3xIIIB3xI4x16s963x5x", 1, len(chunks), CHUNK_SECTORS,
                         SECTOR, len(media) // SECTOR, 0, 0, 0, 1, 0, 0, 0, 1, CHUNK_SECTORS,
                         hashlib.md5(media).digest())
    section(b"volume", volume + _adler(volume))

    offsets, body, base = [], bytearray(), len(out) + 76
    for chunk in chunks:
        packed = zlib.compress(chunk)
        if len(packed) < len(chunk):
            offsets.append((base + len(body)) | 0x80000000)  # top bit marks compression
            body += packed
        else:
            offsets.append(base + len(body))
            body += chunk + _adler(chunk)
    section(b"sectors", bytes(body))

    head = struct.pack("<I4xQ4x", len(offsets), 0)
    table = struct.pack(f"<{len(offsets)}I", *offsets)
    for kind in (b"table", b"table2"):
        section(kind, head + _adler(head) + table + _adler(table))

    md5, sha1 = hashlib.md5(media), hashlib.sha1(media)
    digest = md5.digest() + sha1.digest() + b"\0" * 40
    section(b"digest", digest + _adler(digest))
    stored = md5.digest() + b"\0" * 16
    section(b"hash", stored + _adler(stored))
    section(b"done", b"", last=True)
    Path(path).write_bytes(out)
    return {"md5": md5.hexdigest(), "sha1": sha1.hexdigest()}
