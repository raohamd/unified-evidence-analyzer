"""Hashing helpers for evidence integrity (owner: Hamd)."""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import BinaryIO

CHUNK = 1024 * 1024


def hash_stream(stream: BinaryIO, algorithms: tuple[str, ...] = ("md5", "sha1", "sha256")) -> dict[str, str]:
    hashers = {a: hashlib.new(a) for a in algorithms}
    while chunk := stream.read(CHUNK):
        for h in hashers.values():
            h.update(chunk)
    return {a: h.hexdigest() for a, h in hashers.items()}


def hash_file(path: str | Path, algorithms: tuple[str, ...] = ("md5", "sha1", "sha256")) -> dict[str, str]:
    with open(path, "rb") as f:
        return hash_stream(f, algorithms)
