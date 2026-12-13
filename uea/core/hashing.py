"""Hashing helpers for evidence integrity (owner: Hamd).

Evidence is hashed with MD5, SHA-1 and SHA-256 when it is added to a case, and
re-hashed on demand to prove it has not changed (``verify``).
"""

from __future__ import annotations

import hashlib
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO

CHUNK = 1024 * 1024
DEFAULT_ALGORITHMS: tuple[str, ...] = ("md5", "sha1", "sha256")

ProgressFn = Callable[[int], None]


def hash_stream(stream: BinaryIO, algorithms: tuple[str, ...] = DEFAULT_ALGORITHMS,
                progress: ProgressFn | None = None) -> dict[str, str]:
    """Hash a binary stream in 1 MiB chunks with several algorithms in one pass."""
    hashers = {a: hashlib.new(a) for a in algorithms}
    done = 0
    while chunk := stream.read(CHUNK):
        for h in hashers.values():
            h.update(chunk)
        done += len(chunk)
        if progress:
            progress(done)
    return {a: h.hexdigest() for a, h in hashers.items()}


def hash_bytes(data: bytes, algorithm: str = "sha256") -> str:
    return hashlib.new(algorithm, data).hexdigest()


def hash_file(path: str | Path, algorithms: tuple[str, ...] = DEFAULT_ALGORITHMS,
              progress: ProgressFn | None = None) -> dict[str, str]:
    with open(path, "rb") as f:
        return hash_stream(f, algorithms, progress)


def hash_folder(path: str | Path,
                algorithms: tuple[str, ...] = DEFAULT_ALGORITHMS) -> dict[str, str]:
    """Hash a folder of logical evidence.

    Each file is SHA-256 hashed, then a manifest of ``relative/path<TAB>sha256`` lines
    (sorted, '/' separators) is hashed. The result is the same on Windows and Linux and
    changes if any file is added, removed, renamed or modified.
    """
    root = Path(path)
    lines = []
    for p in sorted(root.rglob("*"), key=lambda q: q.relative_to(root).as_posix()):
        if p.is_file():
            lines.append(f"{p.relative_to(root).as_posix()}\t{hash_file(p, ('sha256',))['sha256']}")
    manifest = ("\n".join(lines)).encode()
    return {a: hashlib.new(a, manifest).hexdigest() for a in algorithms}


def evidence_files(path: str | Path) -> list[Path]:
    """Every file that belongs to one evidence item.

    A split E01 image (disk.E01, disk.E02, ...) is one item made of several files.
    """
    p = Path(path)
    if p.is_dir():
        return [f for f in p.rglob("*") if f.is_file()]
    if p.suffix.lower() in {".e01", ".ex01"}:
        try:
            import pyewf
            return [Path(f) for f in pyewf.glob(str(p))] or [p]
        except (ImportError, OSError):
            return [p]
    return [p]


def hash_evidence(path: str | Path, algorithms: tuple[str, ...] = DEFAULT_ALGORITHMS,
                  progress: ProgressFn | None = None) -> dict[str, str]:
    """Hash any evidence source: a file (image/backup), a split E01 set or a folder.

    For a split E01 the segments are hashed in order as one continuous stream.
    """
    p = Path(path)
    if p.is_dir():
        return hash_folder(p, algorithms)
    segments = evidence_files(p)
    if len(segments) > 1:
        hashers = {a: hashlib.new(a) for a in algorithms}
        done = 0
        for seg in segments:
            with open(seg, "rb") as f:
                while chunk := f.read(CHUNK):
                    for h in hashers.values():
                        h.update(chunk)
                    done += len(chunk)
                    if progress:
                        progress(done)
        return {a: h.hexdigest() for a, h in hashers.items()}
    return hash_file(p, algorithms, progress)


@dataclass
class VerifyResult:
    expected: dict[str, str]
    actual: dict[str, str]

    @property
    def ok(self) -> bool:
        return all(self.actual.get(a) == h for a, h in self.expected.items() if h)

    @property
    def mismatched(self) -> list[str]:
        return [a for a, h in self.expected.items() if h and self.actual.get(a) != h]


def verify(path: str | Path, expected: dict[str, str]) -> VerifyResult:
    """Re-hash evidence and compare against the hashes recorded at acquisition."""
    algos = tuple(a for a, h in expected.items() if h)
    return VerifyResult(expected=expected, actual=hash_evidence(path, algos))
