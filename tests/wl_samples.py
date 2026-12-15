"""Builders for small synthetic Windows/Linux artifacts used by the parser tests.

Everything is generated in code, so no binary evidence is committed to the repository.
"""

from __future__ import annotations

import struct
from datetime import datetime, timezone

UTC = timezone.utc
EPOCH_1601 = datetime(1601, 1, 1, tzinfo=UTC)


def filetime(dt: datetime) -> int:
    delta = dt - EPOCH_1601
    return (delta.days * 86400 + delta.seconds) * 10_000_000 + delta.microseconds * 10


# --------------------------------------------------------------------------- prefetch

def prefetch_v30(exe: str, run_times: list[datetime], run_count: int,
                 files: list[str], device: str = "\\VOLUME{01d2a3b4c5d6e7f8-1234ABCD}",
                 serial: int = 0x1234ABCD) -> bytes:
    """An uncompressed version 30 (Windows 10/11) prefetch file."""
    header = bytearray(0x130)
    struct.pack_into("<I4s", header, 0, 30, b"SCCA")
    name = exe.encode("utf-16-le")[:58]
    header[0x10:0x10 + len(name)] = name
    struct.pack_into("<I", header, 0x4C, 0xDEADBEEF)
    for i, ts in enumerate(run_times[:8]):
        struct.pack_into("<Q", header, 0x80 + 8 * i, filetime(ts))
    struct.pack_into("<I", header, 0xD0, run_count)

    names = b"".join(f.encode("utf-16-le") + b"\0\0" for f in files)
    fn_off = len(header)
    vol_off = fn_off + len(names)
    dev = device.encode("utf-16-le") + b"\0\0"
    vol = bytearray(96)
    struct.pack_into("<IIQI", vol, 0, 96, len(device), filetime(run_times[-1]), serial)
    body = bytes(header) + names + bytes(vol) + dev
    raw = bytearray(body)
    struct.pack_into("<I", raw, 8 + 4, len(raw))
    struct.pack_into("<II", raw, 0x64, fn_off, len(names))
    struct.pack_into("<III", raw, 0x6C, vol_off, 1, len(vol) + len(dev))
    return bytes(raw)


def xpress_huffman_literals(data: bytes) -> bytes:
    """Compress with Xpress Huffman using only literals (every symbol 9 bits).

    Enough to exercise the decompressor; real files also contain matches.
    """
    assert len(data) <= 65536
    table = bytes([0x99]) * 256  # 512 symbols x 4-bit length 9
    bits = "".join(format(b, "09b") for b in data)
    bits += "0" * (-len(bits) % 16) + "0" * 32
    words = [int(bits[i:i + 16], 2) for i in range(0, len(bits), 16)]
    return table + struct.pack(f"<{len(words)}H", *words)


def mam(raw: bytes) -> bytes:
    return b"MAM\x04" + struct.pack("<I", len(raw)) + xpress_huffman_literals(raw)


# --------------------------------------------------------------------------- EVTX XML

def event_xml(event_id: int, channel: str, when: str, data: dict[str, str],
              computer: str = "WS01", provider: str = "Microsoft-Windows-Security-Auditing",
              record: int = 1) -> str:
    items = "".join(f'<Data Name="{k}">{v}</Data>' for k, v in data.items())
    return (
        '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System>'
        f'<Provider Name="{provider}"/><EventID>{event_id}</EventID>'
        f'<TimeCreated SystemTime="{when}"/><EventRecordID>{record}</EventRecordID>'
        f"<Channel>{channel}</Channel><Computer>{computer}</Computer></System>"
        f"<EventData>{items}</EventData></Event>"
    )


# --------------------------------------------------------------------------- LNK / jump lists

def lnk(target: str, modified: datetime, serial: int = 0x1234ABCD, machine: str = "ws01",
        arguments: str | None = None) -> bytes:
    """A Shell Link with LinkInfo (local path + volume), optional arguments, tracker block."""
    flags = 0x02 | 0x80 | (0x20 if arguments else 0)  # HasLinkInfo, IsUnicode, HasArguments
    header = bytearray(76)
    header[:20] = (b"\x4c\x00\x00\x00\x01\x14\x02\x00\x00\x00\x00\x00\xc0\x00\x00\x00"
                   b"\x00\x00\x00\x46")
    ft = filetime(modified)
    struct.pack_into("<IIQQQI", header, 20, flags, 0x20, ft, ft, ft, 1234)
    label = b"DATA\0"
    volume = struct.pack("<IIII", 16 + len(label), 3, serial, 16) + label
    base = target.encode("cp1252") + b"\0"
    li_hdr = 28
    vol_off = li_hdr
    base_off = vol_off + len(volume)
    suffix_off = base_off + len(base)
    body = volume + base + b"\0"
    linkinfo = struct.pack("<7I", li_hdr + len(body), li_hdr, 1, vol_off, base_off, 0,
                           suffix_off) + body
    strings = b""
    if arguments:
        strings += struct.pack("<H", len(arguments)) + arguments.encode("utf-16-le")
    tracker = struct.pack("<IIII", 0x60, 0xA0000003, 0x58, 0) + \
        machine.encode().ljust(16, b"\0") + b"\0" * 64
    return bytes(header) + linkinfo + strings + tracker + b"\0\0\0\0"


def destlist_v4(entries: list[tuple[int, str, datetime, int]]) -> bytes:
    """DestList stream (Windows 10 layout): (entry number, path, last access, count)."""
    out = bytearray(struct.pack("<IIII", 4, len(entries), 0, 0) + b"\0" * 16)
    for number, path, when, count in entries:
        e = bytearray(130)
        e[72:72 + 6] = b"ws01\0\0"
        struct.pack_into("<I", e, 88, number)
        struct.pack_into("<Q", e, 100, filetime(when))
        struct.pack_into("<i", e, 108, -1)
        struct.pack_into("<I", e, 116, count)
        struct.pack_into("<H", e, 128, len(path))
        out += e + path.encode("utf-16-le") + b"\0\0\0\0"
    return bytes(out)


def cfb(streams: dict[str, bytes]) -> bytes:
    """A minimal OLE compound file (v3, 512-byte sectors). Small streams go in the mini stream."""
    sec, mini = 512, 64
    end, free, fat_sect = 0xFFFFFFFE, 0xFFFFFFFF, 0xFFFFFFFD
    ministream = bytearray()
    minifat: list[int] = []
    dir_entries = []
    for name, data in streams.items():
        start = len(ministream) // mini
        n = max(1, -(-len(data) // mini))
        minifat += [start + i + 1 for i in range(n - 1)] + [end]
        ministream += data.ljust(n * mini, b"\0")
        dir_entries.append((name, 2, start, len(data)))
    sectors: list[bytes] = []
    fat: list[int] = []

    def add_chain(blob: bytes) -> int:
        first = len(sectors)
        n = max(1, -(-len(blob) // sec))
        for i in range(n):
            sectors.append(blob[i * sec:(i + 1) * sec].ljust(sec, b"\0"))
            fat.append(first + i + 1 if i < n - 1 else end)
        return first

    ms_start = add_chain(bytes(ministream))
    mf_start = add_chain(struct.pack(f"<{len(minifat)}I", *minifat))

    def entry(name, etype, start, size, child=free, right=free):
        raw = name.encode("utf-16-le") + b"\0\0"
        e = bytearray(128)
        e[:len(raw)] = raw
        struct.pack_into("<HBB", e, 64, len(raw), etype, 1)
        struct.pack_into("<III", e, 68, free, right, child)
        struct.pack_into("<IQ", e, 116, start, size)
        return bytes(e)

    ents = [entry("Root Entry", 5, ms_start, len(ministream), child=1)]
    for i, (name, etype, start, size) in enumerate(dir_entries, 1):
        ents.append(entry(name, etype, start, size,
                          right=i + 1 if i < len(dir_entries) else free))
    dir_start = add_chain(b"".join(ents))
    fat_index = len(sectors)
    fat.append(fat_sect)
    fat_bytes = struct.pack(f"<{len(fat)}I", *fat).ljust(sec, b"\xff")
    sectors.append(fat_bytes)
    header = bytearray(512)
    header[:8] = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
    struct.pack_into("<HHHHH", header, 24, 0x3E, 3, 0xFFFE, 9, 6)
    struct.pack_into("<I", header, 44, 1)
    struct.pack_into("<I", header, 48, dir_start)
    struct.pack_into("<IIIII", header, 56, 4096, mf_start, 1, end, 0)
    difat = [fat_index] + [free] * 108
    struct.pack_into("<109I", header, 76, *difat)
    return bytes(header) + b"".join(sectors)


# --------------------------------------------------------------------------- utmp

def utmp(ut_type: int, user: str, line: str, host: str, when: datetime, pid: int = 100,
         addr: bytes = b"") -> bytes:
    return struct.pack("<hxxi32s4s32s256shhiii16s20x", ut_type, pid, line.encode(),
                       line[-4:].encode(), user.encode(), host.encode(), 0, 0, 0,
                       int(when.timestamp()), 0, addr.ljust(16, b"\0"))
