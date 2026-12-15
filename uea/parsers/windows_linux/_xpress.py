"""Xpress Huffman decompression ([MS-XCA] 2.2), used by Windows 8+ prefetch files.

Pure Python so it works on Linux and macOS as well. Prefetch files are small (well under
a megabyte once decompressed), so speed is not a concern.
"""

from __future__ import annotations

import struct

BLOCK = 65536


class XpressError(ValueError):
    pass


def _table(lengths: list[int]) -> list[tuple[int, int]]:
    """Canonical Huffman decode table indexed by the next 15 bits: (symbol, length)."""
    table: list[tuple[int, int]] = [(0, 0)] * (1 << 15)
    code = 0
    for length in range(1, 16):
        for symbol in range(512):
            if lengths[symbol] != length:
                continue
            span = 1 << (15 - length)
            start = code << (15 - length)
            if start + span > len(table):
                raise XpressError("bad Huffman table")
            table[start:start + span] = [(symbol, length)] * span
            code += 1
        code <<= 1
    return table


def decompress(data: bytes, size: int) -> bytes:
    """Decompress ``data`` to exactly ``size`` bytes."""
    out = bytearray()
    pos = 0
    n = len(data)

    def u16(p: int) -> int:
        return struct.unpack_from("<H", data, p)[0] if p + 2 <= n else 0

    while len(out) < size:
        if pos + 256 > n:
            raise XpressError("truncated input")
        lengths = []
        for b in data[pos:pos + 256]:
            lengths.append(b & 0x0F)
            lengths.append(b >> 4)
        table = _table(lengths)
        pos += 256
        bits = (u16(pos) << 16) | u16(pos + 2)
        pos += 4
        extra = 16
        block_end = min(len(out) + BLOCK, size)

        while len(out) < block_end:
            symbol, length = table[bits >> 17]
            if length == 0:
                raise XpressError("invalid Huffman code")
            bits = (bits << length) & 0xFFFFFFFF
            extra -= length
            if extra < 0:
                bits |= u16(pos) << (-extra)
                pos += 2
                extra += 16
            if symbol < 256:
                out.append(symbol)
                continue
            symbol -= 256
            match_len = symbol & 0x0F
            offset_bits = symbol >> 4
            if match_len == 15:
                if pos >= n:
                    raise XpressError("truncated input")
                match_len = data[pos]
                pos += 1
                if match_len == 255:
                    match_len = u16(pos)
                    pos += 2
                    if match_len == 0:
                        match_len = struct.unpack_from("<I", data, pos)[0]
                        pos += 4
                    if match_len < 15:
                        raise XpressError("bad match length")
                    match_len -= 15
                match_len += 15
            match_len += 3
            offset = ((bits >> 16) >> (16 - offset_bits) if offset_bits else 0) | (1 << offset_bits)
            if offset_bits:
                bits = (bits << offset_bits) & 0xFFFFFFFF
                extra -= offset_bits
                if extra < 0:
                    bits |= u16(pos) << (-extra)
                    pos += 2
                    extra += 16
            if offset > len(out):
                raise XpressError("match before start of output")
            start = len(out) - offset
            for i in range(match_len):
                out.append(out[start + i])
    return bytes(out[:size])
