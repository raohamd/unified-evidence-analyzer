"""Evidence loading (owner: Hamd).

One read-only API over every kind of evidence the tool accepts:

    raw / dd disk images        pytsk3 (The Sleuth Kit)
    E01 (EnCase) images         libewf (pyewf) feeding pytsk3
    folders (logical copies)    the operating system
    zip / tar archives          zipfile / tarfile
    Android backups (.ab)       header + zlib, then tar

Parsers never care which kind they got. They receive an ``Evidence`` object and use:

    ev.walk()                   every file and folder (FileEntry objects)
    ev.find("*/Prefetch/*.pf")  files whose path matches a glob (case-insensitive)
    ev.read_file(path)          the file's bytes
    ev.open_file(path)          a read-only file-like object
    ev.exists(path)
    ev.stat(path)               FileEntry with size and times, e.g. .mtime (last modified)
    ev.read_entry(entry)        contents of a FileEntry, including deleted files
    ev.temp_copy(path)          temporary real file, for libraries that need a path
    ev.open_sqlite(path)        query a SQLite database stored in the evidence

All paths inside evidence use '/' separators and start with '/'. Evidence is never
written to.
"""

from __future__ import annotations

import bisect
import fnmatch
import hashlib
import io
import os
import sqlite3
import stat as stat_mod
import tarfile
import tempfile
import zipfile
import zlib
from abc import ABC, abstractmethod
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path, PurePosixPath
from typing import BinaryIO

from uea.core.hashing import EWF_SIGNATURE, ewf_segments, split_raw_segments

AB_SIGNATURE = b"ANDROID BACKUP\n"
ZIP_SIGNATURE = b"PK\x03\x04"


class EvidenceError(Exception):
    """Evidence could not be opened or read."""


# --------------------------------------------------------------------------- records

@dataclass
class EvidenceItem:
    """An evidence item as registered in the case database."""

    evidence_id: str
    path: Path
    kind: str  # raw, e01, folder, zip, tar, android_backup
    sha256: str | None = None


@dataclass
class FileEntry:
    """One file or folder inside a piece of evidence. Times are UTC or None."""

    path: str
    size: int = 0
    is_dir: bool = False
    mtime: datetime | None = None   # content modified
    atime: datetime | None = None   # accessed
    ctime: datetime | None = None   # metadata changed (Linux) / created (Windows host stat)
    crtime: datetime | None = None  # created / born
    inode: int | None = None
    deleted: bool = False
    extra: dict = field(default_factory=dict)

    @property
    def name(self) -> str:
        return PurePosixPath(self.path).name

    @property
    def st_mtime(self) -> float | None:
        """``mtime`` as Unix seconds, the name and unit ``os.stat`` uses."""
        return self.mtime.timestamp() if self.mtime else None

    def __str__(self) -> str:
        """The path, so ``str(entry)`` can be passed to ``open_file``."""
        return self.path


def _ts(value: float | int | None, nano: int | None = 0) -> datetime | None:
    """Unix epoch seconds -> tz-aware UTC datetime (None for 0 / missing)."""
    if not value:
        return None
    try:
        return (datetime.fromtimestamp(value, tz=timezone.utc)
                + timedelta(microseconds=(nano or 0) // 1000))
    except (OverflowError, OSError, ValueError):
        return None


def _fat_ts(value: int | None, nano: int | None = 0) -> datetime | None:
    """FAT time -> the time as written on the disk, labelled UTC.

    FAT stores local time without a zone. The Sleuth Kit converts it with the time zone of
    the PC running the analysis, so the same image would give different times on different
    PCs. This undoes that conversion; entries are flagged with ``extra["local_time"]``.
    """
    ts = _ts(value, nano)
    return ts.astimezone().replace(tzinfo=timezone.utc) if ts else None


def _norm(path: str) -> str:
    p = "/" + path.replace("\\", "/").strip("/")
    return p if p != "/." else "/"


# --------------------------------------------------------------------------- detection

def detect_kind(path: str | Path) -> str:
    """Work out what kind of evidence ``path`` is, by signature first, then extension."""
    p = Path(path)
    if p.is_dir():
        return "folder"
    if not p.exists():
        raise EvidenceError(f"Evidence not found: {p}")
    with open(p, "rb") as f:
        head = f.read(16)
    if head.startswith(EWF_SIGNATURE):
        return "e01"
    if head.startswith(AB_SIGNATURE):
        return "android_backup"
    if head.startswith(ZIP_SIGNATURE):
        return "zip"
    # E01 is only ever decided by its signature: a raw image saved as disk.E01 (or an
    # E01 saved as disk.001) must still open with the right library.
    suffix = p.suffix.lower()
    if suffix == ".ab":
        return "android_backup"
    if suffix in {".tar", ".tgz", ".gz"} and tarfile.is_tarfile(p):
        return "tar"
    return "raw"


# --------------------------------------------------------------------------- base class

class Evidence(ABC):
    """Read-only view of one evidence item. Use ``open_evidence`` to create one."""

    kind = "unknown"

    def __init__(self, path: str | Path, evidence_id: str = ""):
        self.path = Path(path)
        self.evidence_id = evidence_id

    # Subclasses implement these four.
    @abstractmethod
    def walk(self, root: str = "/") -> Iterator[FileEntry]:
        """Yield every file and folder under ``root`` (recursively)."""

    @abstractmethod
    def read_file(self, path: str) -> bytes:
        """Return the full contents of the file at ``path``."""

    @abstractmethod
    def stat(self, path: str) -> FileEntry:
        """Return the FileEntry for ``path`` or raise FileNotFoundError."""

    def describe(self) -> dict:
        """Human-readable facts about the evidence (shown in the CLI / report)."""
        return {"kind": self.kind, "path": str(self.path)}

    # Shared helpers.
    def open_file(self, path: str) -> BinaryIO:
        return io.BytesIO(self.read_file(path))

    def read_entry(self, entry: FileEntry) -> bytes:
        """Contents of an entry from ``walk``/``find``.

        Use this for deleted files in disk images: it reads by inode, not by path. The
        space of a deleted file may have been reused, so treat the bytes as unverified.
        """
        return self.read_file(entry.path)

    @contextmanager
    def temp_copy(self, path: str) -> Iterator[Path]:
        """Copy one evidence file to a temporary folder and yield the real path.

        SQLite side files (-wal, -shm, -journal) are copied too when present. The copy is
        deleted afterwards and the evidence itself is never opened for writing.
        """
        with tempfile.TemporaryDirectory(prefix="uea_", ignore_cleanup_errors=True) as d:
            target = Path(d) / "evidence_file"
            target.write_bytes(self.read_file(path))
            for suffix in ("-wal", "-shm", "-journal"):
                if self.exists(path + suffix):
                    Path(str(target) + suffix).write_bytes(self.read_file(path + suffix))
            yield target

    @contextmanager
    def open_sqlite(self, path: str) -> Iterator[sqlite3.Connection]:
        """Open a SQLite database from the evidence (on a temporary copy)."""
        with self.temp_copy(path) as real:
            con = sqlite3.connect(real)
            con.row_factory = sqlite3.Row
            try:
                yield con
            finally:
                con.close()

    def exists(self, path: str) -> bool:
        try:
            self.stat(path)
            return True
        except FileNotFoundError:
            return False

    def listdir(self, path: str = "/") -> list[FileEntry]:
        base = _norm(path)
        depth = 0 if base == "/" else base.count("/")
        return [e for e in self.walk(base) if e.path.count("/") == depth + 1]

    def find(self, pattern: str) -> list[FileEntry]:
        """Files whose full path matches a glob, case-insensitively (``*`` spans '/')."""
        pat = pattern.lower()
        return [e for e in self.walk() if not e.is_dir and fnmatch.fnmatch(e.path.lower(), pat)]

    def close(self) -> None:  # noqa: B027 - optional hook, default does nothing
        pass

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def __repr__(self) -> str:
        return f"<{type(self).__name__} {self.evidence_id or ''} {self.path}>"


# --------------------------------------------------------------------------- folders

class FolderEvidence(Evidence):
    """A logical copy of files (e.g. a collected user profile or an extracted backup)."""

    kind = "folder"

    def _real(self, path: str) -> Path:
        rel = _norm(path).lstrip("/")
        real = (self.path / rel).resolve()
        root = self.path.resolve()
        if real != root and root not in real.parents:
            raise FileNotFoundError(path)
        return real

    @staticmethod
    def _entry(vpath: str, st: os.stat_result) -> FileEntry:
        return FileEntry(
            path=vpath, size=st.st_size, is_dir=stat_mod.S_ISDIR(st.st_mode),
            mtime=_ts(st.st_mtime), atime=_ts(st.st_atime), ctime=_ts(st.st_ctime),
            crtime=_ts(getattr(st, "st_birthtime", None)), inode=st.st_ino,
        )

    def walk(self, root: str = "/") -> Iterator[FileEntry]:
        base = self._real(root)
        found = []
        for dirpath, dirnames, filenames in os.walk(base):
            for name in dirnames + filenames:
                real = Path(dirpath) / name
                found.append(("/" + real.relative_to(self.path.resolve()).as_posix(), real))
        for vpath, real in sorted(found):
            yield self._entry(vpath, real.lstat())

    def stat(self, path: str) -> FileEntry:
        real = self._real(path)
        if not real.exists():
            raise FileNotFoundError(path)
        return self._entry(_norm(path), real.lstat())

    def read_file(self, path: str) -> bytes:
        return self._real(path).read_bytes()

    def open_file(self, path: str) -> BinaryIO:
        return open(self._real(path), "rb")

    def describe(self) -> dict:
        files = sum(1 for e in self.walk() if not e.is_dir)
        return {"kind": self.kind, "path": str(self.path), "files": files}


# --------------------------------------------------------------------------- archives

class _IndexedEvidence(Evidence):
    """Evidence whose entries are read once into an in-memory index (archives)."""

    def __init__(self, path, evidence_id=""):
        super().__init__(path, evidence_id)
        self._index: dict[str, FileEntry] = {}

    def _add(self, entry: FileEntry) -> None:
        self._index[entry.path] = entry
        parent = PurePosixPath(entry.path).parent
        while str(parent) != "/" and str(parent) not in self._index:
            self._index[str(parent)] = FileEntry(path=str(parent), is_dir=True)
            parent = parent.parent

    def walk(self, root: str = "/") -> Iterator[FileEntry]:
        base = _norm(root)
        prefix = "/" if base == "/" else base + "/"
        for p in sorted(self._index):
            if p.startswith(prefix):
                yield self._index[p]

    def stat(self, path: str) -> FileEntry:
        try:
            return self._index[_norm(path)]
        except KeyError:
            raise FileNotFoundError(path) from None

    def describe(self) -> dict:
        files = sum(1 for e in self._index.values() if not e.is_dir)
        return {"kind": self.kind, "path": str(self.path), "files": files}


class ZipEvidence(_IndexedEvidence):
    kind = "zip"

    def __init__(self, path, evidence_id=""):
        super().__init__(path, evidence_id)
        self._zip = zipfile.ZipFile(self.path)
        for info in self._zip.infolist():
            # ZIP stores local time without a zone; recorded as UTC and flagged.
            mtime = datetime(*info.date_time, tzinfo=timezone.utc)
            self._add(FileEntry(path=_norm(info.filename), size=info.file_size,
                                is_dir=info.is_dir(), mtime=mtime,
                                extra={"local_time": True, "member": info.filename}))

    def read_file(self, path: str) -> bytes:
        entry = self.stat(path)
        return self._zip.read(entry.extra["member"])

    def close(self) -> None:
        self._zip.close()


class TarEvidence(_IndexedEvidence):
    kind = "tar"

    def __init__(self, path, evidence_id="", fileobj: BinaryIO | None = None):
        super().__init__(path, evidence_id)
        self._tar = tarfile.open(fileobj=fileobj) if fileobj else tarfile.open(self.path)
        for m in self._tar.getmembers():
            if not (m.isfile() or m.isdir()):
                continue
            self._add(FileEntry(path=_norm(m.name), size=m.size, is_dir=m.isdir(),
                                mtime=_ts(m.mtime), extra={"member": m.name}))

    def read_file(self, path: str) -> bytes:
        f = self._tar.extractfile(self.stat(path).extra["member"])
        if f is None:
            raise IsADirectoryError(path)
        return f.read()

    def close(self) -> None:
        self._tar.close()


class AndroidBackupEvidence(TarEvidence):
    """``adb backup`` file: 4 text header lines, then (zlib-compressed) tar."""

    kind = "android_backup"

    def __init__(self, path, evidence_id=""):
        self.header = {}
        with open(path, "rb") as f:
            if f.readline() != AB_SIGNATURE:
                raise EvidenceError("Not an Android backup (bad magic)")
            self.header = {
                "version": f.readline().strip().decode(),
                "compressed": f.readline().strip() == b"1",
                "encryption": f.readline().strip().decode(),
            }
            if self.header["encryption"] != "none":
                raise EvidenceError("Encrypted Android backups are not supported yet")
            self._tmp = tempfile.SpooledTemporaryFile(max_size=64 * 1024 * 1024)
            d = zlib.decompressobj() if self.header["compressed"] else None
            while chunk := f.read(1024 * 1024):
                self._tmp.write(d.decompress(chunk) if d else chunk)
            if d:
                self._tmp.write(d.flush())
        self._tmp.seek(0)
        super().__init__(path, evidence_id, fileobj=self._tmp)

    def describe(self) -> dict:
        return {**super().describe(), "ab_version": self.header["version"],
                "compressed": self.header["compressed"]}

    def close(self) -> None:
        super().close()
        self._tmp.close()


# --------------------------------------------------------------------------- disk images

def _tsk():
    try:
        import pytsk3
    except ImportError as e:  # pragma: no cover - depends on install
        raise EvidenceError("pytsk3 is not installed: pip install pytsk3") from e
    return pytsk3


def _ewf_img_info(path: Path):
    """Wrap an E01 set (path.E01, .E02, ...; or one E01 file with any name) as a pytsk3 image."""
    pytsk3 = _tsk()
    try:
        import pyewf
    except ImportError as e:  # pragma: no cover
        raise EvidenceError("libewf-python is not installed: pip install libewf-python") from e

    class EWFImgInfo(pytsk3.Img_Info):
        def __init__(self, handle):
            self._h = handle
            # Hashes the acquisition tool stored inside the E01 (of the disk contents).
            self.stored_hashes = {}
            for name in ("MD5", "SHA1"):
                try:
                    value = handle.get_hash_value(name)
                except OSError:
                    value = None
                if value:
                    self.stored_hashes[name.lower()] = value.lower()
            super().__init__(url="", type=pytsk3.TSK_IMG_TYPE_EXTERNAL)

        def close(self):
            self._h.close()

        def read(self, offset, size):
            self._h.seek(offset)
            return self._h.read(size)

        def get_size(self):
            return self._h.get_media_size()

    handle = pyewf.handle()
    handle.open([str(s) for s in ewf_segments(path)])
    return EWFImgInfo(handle)


class SplitRawReader:
    """Reads a split raw image (disk.001, disk.002, ...) as one continuous disk."""

    def __init__(self, segments: list[Path]):
        self.segments = [Path(s) for s in segments]
        self._files = [open(s, "rb") for s in self.segments]  # noqa: SIM115 - closed in close()
        self._sizes = [s.stat().st_size for s in self.segments]
        self._starts = [sum(self._sizes[:i]) for i in range(len(self._sizes))]
        self.size = sum(self._sizes)

    def read(self, offset: int, size: int) -> bytes:
        out = bytearray()
        size = max(0, min(size, self.size - offset))
        i = max(bisect.bisect_right(self._starts, offset) - 1, 0)
        while size > 0 and i < len(self._files):
            inner = offset - self._starts[i]
            take = min(size, self._sizes[i] - inner)
            if take > 0:
                f = self._files[i]
                f.seek(inner)
                chunk = f.read(take)
                out += chunk
                offset += len(chunk)
                size -= len(chunk)
            i += 1
        return bytes(out)

    def close(self) -> None:
        for f in self._files:
            f.close()


def _split_raw_img_info(segments: list[Path]):
    """Wrap a split raw set as a pytsk3 image."""
    pytsk3 = _tsk()
    reader = SplitRawReader(segments)

    class SplitRawImgInfo(pytsk3.Img_Info):
        def __init__(self):
            super().__init__(url="", type=pytsk3.TSK_IMG_TYPE_EXTERNAL)

        def close(self):
            reader.close()

        def read(self, offset, size):
            return reader.read(offset, size)

        def get_size(self):
            return reader.size

    return SplitRawImgInfo()


def _enum_name(enum_cls, value, prefix: str) -> str:
    """Turn a pytsk3 enum number into a short name, e.g. 8192 -> 'EXT4'."""
    for attr in dir(enum_cls):
        if attr.startswith(prefix) and not attr.endswith("DETECT"):
            try:
                if int(getattr(enum_cls, attr)) == int(value):
                    return attr[len(prefix):]
            except (TypeError, ValueError):
                continue
    return str(value)


@dataclass
class Partition:
    index: int
    start_sector: int
    sectors: int
    description: str
    fs_type: str | None = None
    mount: str | None = None  # path prefix inside this Evidence, e.g. "/" or "/p2"


class DiskImageEvidence(Evidence):
    """Raw (dd) or E01 disk image, read through The Sleuth Kit."""

    def __init__(self, path, evidence_id="", kind: str = "raw"):
        super().__init__(path, evidence_id)
        pytsk3 = _tsk()
        self._pytsk3 = pytsk3
        self.kind = kind
        try:
            if kind == "e01":
                self.img = _ewf_img_info(self.path)
            else:
                segments = split_raw_segments(self.path)
                if len(segments) > 1:
                    self.img = _split_raw_img_info(segments)
                else:
                    self.img = pytsk3.Img_Info(str(self.path))
        except OSError as e:
            raise EvidenceError(f"Cannot open image {self.path}: {e}") from e
        self.partitions: list[Partition] = []
        self.sector_size = 512
        self._fs: dict[str, object] = {}  # mount prefix -> FS_Info
        self.partition_table = None
        # Every parser walks the whole image; on a large disk one walk takes about a
        # minute, so the first full walk is kept in memory and reused.
        self._walk_cache: list[FileEntry] | None = None
        self._load_filesystems()

    def _load_filesystems(self) -> None:
        pytsk3 = self._pytsk3
        found: list[tuple[Partition, object]] = []
        try:
            vs = pytsk3.Volume_Info(self.img)
            self.sector_size = vs.info.block_size
            self.partition_table = _enum_name(pytsk3.TSK_VS_TYPE_ENUM, vs.info.vstype,
                                              "TSK_VS_TYPE_")
            for part in vs:
                p = Partition(index=part.addr, start_sector=part.start, sectors=part.len,
                              description=part.desc.decode(errors="replace"))
                self.partitions.append(p)
                if part.flags != pytsk3.TSK_VS_PART_FLAG_ALLOC:
                    continue
                try:
                    fs = pytsk3.FS_Info(self.img, offset=part.start * self.sector_size)
                except OSError:
                    continue
                p.fs_type = _enum_name(pytsk3.TSK_FS_TYPE_ENUM, fs.info.ftype, "TSK_FS_TYPE_")
                found.append((p, fs))
        except OSError:
            # No partition table: the image is a single file system.
            try:
                fs = pytsk3.FS_Info(self.img)
            except OSError as e:
                raise EvidenceError("No partition table or file system recognised in image") from e
            size = self.img.get_size() // 512
            fs_type = _enum_name(pytsk3.TSK_FS_TYPE_ENUM, fs.info.ftype, "TSK_FS_TYPE_")
            p = Partition(index=0, start_sector=0, sectors=size, description="Whole image",
                          fs_type=fs_type)
            self.partitions.append(p)
            found.append((p, fs))
        if not found:
            raise EvidenceError("No readable file system found in image")
        for n, (p, fs) in enumerate(found, start=1):
            p.mount = "/" if len(found) == 1 else f"/p{n}"
            self._fs[p.mount] = fs

    def _locate(self, path: str) -> tuple[object, str]:
        path = _norm(path)
        if "/" in self._fs:
            return self._fs["/"], path
        for mount, fs in self._fs.items():
            if path == mount or path.startswith(mount + "/"):
                return fs, path[len(mount):] or "/"
        raise FileNotFoundError(path)

    def _entry(self, vpath: str, meta, name_flags=None, fat: bool = False) -> FileEntry:
        pytsk3 = self._pytsk3
        if meta is None:
            return FileEntry(path=vpath, deleted=True)
        deleted = bool(name_flags is not None and name_flags == pytsk3.TSK_FS_NAME_FLAG_UNALLOC)
        ts = _fat_ts if fat else _ts
        return FileEntry(
            path=vpath, size=meta.size, is_dir=meta.type == pytsk3.TSK_FS_META_TYPE_DIR,
            mtime=ts(meta.mtime, meta.mtime_nano), atime=ts(meta.atime, meta.atime_nano),
            ctime=ts(meta.ctime, meta.ctime_nano), crtime=ts(meta.crtime, meta.crtime_nano),
            inode=meta.addr, deleted=deleted, extra={"local_time": True} if fat else {},
        )

    def _is_fat(self, fs) -> bool:
        return any(fs is self._fs[p.mount] and "FAT" in p.fs_type
                   for p in self.partitions if p.mount)

    def _walk_dir(self, fs, inner: str, prefix: str, seen: set) -> Iterator[FileEntry]:
        try:
            directory = fs.open_dir(path=inner)
        except OSError:
            return
        children = []
        for f in directory:
            name = f.info.name.name.decode("utf-8", errors="replace")
            if name in (".", "..") or name.startswith("$OrphanFiles"):
                continue
            children.append((name, f))
        for name, f in sorted(children, key=lambda c: c[0]):
            child_inner = inner.rstrip("/") + "/" + name
            vpath = (prefix.rstrip("/") + child_inner) if prefix != "/" else child_inner
            entry = self._entry(vpath, f.info.meta, f.info.name.flags, self._is_fat(fs))
            yield entry
            if entry.is_dir and entry.inode not in seen:
                seen.add(entry.inode)
                yield from self._walk_dir(fs, child_inner, prefix, seen)

    def walk(self, root: str = "/") -> Iterator[FileEntry]:
        root = _norm(root)
        if self._walk_cache is None and root == "/":
            self._walk_cache = list(self._walk_uncached("/"))
        if self._walk_cache is not None:
            if root == "/":
                yield from self._walk_cache
            else:
                # NTFS and FAT look paths up without case, so the filter does too.
                prefix = root.rstrip("/").lower() + "/"
                yield from (e for e in self._walk_cache if e.path.lower().startswith(prefix))
            return
        yield from self._walk_uncached(root)

    def _walk_uncached(self, root: str) -> Iterator[FileEntry]:
        if root == "/" and "/" not in self._fs:
            for mount, fs in self._fs.items():
                yield FileEntry(path=mount, is_dir=True)
                yield from self._walk_dir(fs, "/", mount, set())
            return
        fs, inner = self._locate(root)
        mount = "/" if "/" in self._fs else root[: len(root) - len(inner)] or "/"
        yield from self._walk_dir(fs, inner, mount, set())

    def stat(self, path: str) -> FileEntry:
        fs, inner = self._locate(path)
        try:
            f = fs.open(inner)
        except OSError:
            raise FileNotFoundError(path) from None
        return self._entry(_norm(path), f.info.meta, fat=self._is_fat(fs))

    def read_file(self, path: str) -> bytes:
        fs, inner = self._locate(path)
        try:
            f = fs.open(inner)
        except OSError:
            raise FileNotFoundError(path) from None
        return self._read_tsk(f)

    def read_entry(self, entry: FileEntry) -> bytes:
        if entry.inode is None:
            return self.read_file(entry.path)
        fs, _ = self._locate(entry.path)
        try:
            return self._read_tsk(fs.open_meta(inode=entry.inode))
        except OSError:
            raise FileNotFoundError(entry.path) from None

    def media_hashes(self, progress=None) -> dict[str, str]:
        """MD5 and SHA-1 of the disk contents (for E01: the decompressed contents)."""
        md5, sha1 = hashlib.md5(), hashlib.sha1()
        size, offset = self.img.get_size(), 0
        while offset < size:
            chunk = self.img.read(offset, min(1024 * 1024, size - offset))
            if not chunk:
                break
            md5.update(chunk)
            sha1.update(chunk)
            offset += len(chunk)
            if progress:
                progress(offset)
        return {"md5": md5.hexdigest(), "sha1": sha1.hexdigest()}

    @property
    def stored_hashes(self) -> dict[str, str]:
        """Hashes stored inside an E01 when it was acquired ({} for raw images)."""
        return getattr(self.img, "stored_hashes", {})

    @staticmethod
    def _read_tsk(f) -> bytes:
        size = f.info.meta.size
        out = bytearray()
        offset = 0
        while offset < size:
            chunk = f.read_random(offset, min(1024 * 1024, size - offset))
            if not chunk:
                break
            out += chunk
            offset += len(chunk)
        return bytes(out)

    def describe(self) -> dict:
        return {
            "kind": self.kind, "path": str(self.path), "size_bytes": self.img.get_size(),
            **{f"stored_{k}": v for k, v in self.stored_hashes.items()},
            "partition_table": self.partition_table or "none",
            "partitions": [p.__dict__ for p in self.partitions],
        }

    def close(self) -> None:
        self.img.close()


# --------------------------------------------------------------------------- factory

def open_evidence(path: str | Path, evidence_id: str = "", kind: str | None = None) -> Evidence:
    """Open any supported evidence item and return the matching Evidence object."""
    kind = kind or detect_kind(path)
    if kind == "folder":
        return FolderEvidence(path, evidence_id)
    if kind == "zip":
        return ZipEvidence(path, evidence_id)
    if kind == "tar":
        return TarEvidence(path, evidence_id)
    if kind == "android_backup":
        return AndroidBackupEvidence(path, evidence_id)
    if kind in ("raw", "e01"):
        return DiskImageEvidence(path, evidence_id, kind=kind)
    raise EvidenceError(f"Unsupported evidence kind: {kind}")


def guess_platform(ev: Evidence) -> str:
    """Best guess of the operating system the evidence came from (SourcePlatform value).

    Looks for well-known folders; works whether a file system is mounted at '/' or '/p2'.
    """
    markers = [
        ("windows", ("/windows/system32",)),
        ("macos", ("/system/library/coreservices", "/library/preferences/systemconfiguration")),
        ("android", ("/data/data", "/data/system/packages.xml")),
        ("linux", ("/etc/os-release", "/etc/passwd", "/etc/crontab", "/var/log/syslog",
                   "/var/log/auth.log", "/var/log/messages", "/var/log/secure",
                   "/var/log/wtmp")),
    ]
    paths = [e.path.lower() for e in ev.walk()]
    for platform, needles in markers:
        if any(p.endswith(n) for p in paths for n in needles):
            return platform
    # An Android backup (.ab) holds apps/<package>/... at its top level. Only the top level
    # counts: Linux and macOS systems have many folders called "apps" deeper down.
    if any(p == "/apps" or p.startswith("/apps/") for p in paths):
        return "android"
    return "unknown"
