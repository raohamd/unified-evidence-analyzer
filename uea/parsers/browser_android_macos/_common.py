"""Shared helpers for the browser / Android / macOS parsers (owner: Hafsah).

Three jobs:

1. **Find files in the evidence.** ``iter_evidence_files`` accepts whatever the
   caller has: a plain path (file or folder), an ``EvidenceItem`` from
   ``uea.core.evidence``, or any future evidence object that offers
   ``walk()`` + ``open_file(path)``. So the parsers work today on extracted
   folders and will work on disk images once the core loader is finished.

2. **Open SQLite safely.** Forensic rule: never write to evidence. Opening a
   SQLite file normally can create journal files or replay a WAL into it, so we
   always copy the database (plus any ``-wal`` / ``-journal`` sidecars) to a
   temp folder and query the copy.

3. **Convert timestamps to UTC.** Every format used by the platforms we cover.
"""

from __future__ import annotations

import hashlib
import logging
import os
import re
import shutil
import sqlite3
import tempfile
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path, PurePosixPath

log = logging.getLogger(__name__)

UTC = timezone.utc

_WEBKIT_EPOCH = datetime(1601, 1, 1, tzinfo=UTC)  # Chrome / Edge / Windows FILETIME
_UNIX_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)  # Firefox PRTime, Android
_COCOA_EPOCH = datetime(2001, 1, 1, tzinfo=UTC)  # Safari, macOS, iOS

_SIDECARS = ("-wal", "-journal", "-shm")


# --------------------------------------------------------------------------- timestamps


def _safe_add(epoch: datetime, delta: timedelta) -> datetime | None:
    try:
        return epoch + delta
    except OverflowError:
        return None


def webkit_to_utc(value: int | float | None) -> datetime | None:
    """Chrome/Edge time: microseconds since 1601-01-01 UTC. 0 means 'not set'."""
    if not value:
        return None
    return _safe_add(_WEBKIT_EPOCH, timedelta(microseconds=int(value)))


def prtime_to_utc(value: int | float | None) -> datetime | None:
    """Firefox PRTime: microseconds since 1970-01-01 UTC."""
    if not value:
        return None
    return _safe_add(_UNIX_EPOCH, timedelta(microseconds=int(value)))


def unix_ms_to_utc(value: int | float | None) -> datetime | None:
    """Android / Java time: milliseconds since 1970-01-01 UTC."""
    if not value:
        return None
    return _safe_add(_UNIX_EPOCH, timedelta(milliseconds=int(value)))


def unix_s_to_utc(value: int | float | None) -> datetime | None:
    """Unix time in seconds."""
    if not value:
        return None
    return _safe_add(_UNIX_EPOCH, timedelta(seconds=float(value)))


def cocoa_to_utc(value: int | float | None) -> datetime | None:
    """Apple Cocoa / Core Data time: seconds since 2001-01-01 UTC."""
    if value is None:
        return None
    return _safe_add(_COCOA_EPOCH, timedelta(seconds=float(value)))


# --------------------------------------------------------------------------- evidence files


def _norm(path: str) -> str:
    """Forward slashes, so patterns work the same for Windows and image paths."""
    return path.replace("\\", "/")


def is_image_api(evidence) -> bool:
    """True for a core evidence object with ``walk()`` + ``open_file()`` (not a plain path,
    which on Python 3.12+ also has a ``walk`` method)."""
    return (not isinstance(evidence, (str, os.PathLike))
            and hasattr(evidence, "walk") and hasattr(evidence, "open_file"))


def iter_evidence_files(evidence, match) -> Iterator[tuple[str, Path]]:
    """Yield ``(path_in_evidence, local_path)`` for every file where ``match(path)`` is true.

    ``match`` receives the forward-slash path of the file inside the evidence.
    ``local_path`` is a real file on disk that parsers can read. For image-backed
    evidence it is a temporary copy that is deleted when the generator moves on.
    """
    # 1. Future core API: evidence.walk() -> paths, evidence.open_file(path) -> bytes/file
    if is_image_api(evidence):
        entries = [(_norm(str(e)), e) for e in evidence.walk()]
        # Sidecars are looked up in this set: asking a disk image for a missing file
        # scans its folder, which made the photo parser take minutes on big images.
        present = {ep for ep, _ in entries}
        for ep, entry in entries:
            if getattr(entry, "is_dir", False) or not match(ep):
                continue
            try:
                with _materialise(evidence, ep, entry, present) as local:
                    yield ep, local
            except OSError as exc:
                log.warning("could not read %s: %s", ep, exc)
        return

    # 2. EvidenceItem dataclass or a plain path
    root = Path(getattr(evidence, "path", evidence))
    if root.is_file():
        ep = _norm(str(root))
        if match(ep):
            yield ep, root
        return
    if root.is_dir():
        for dirpath, _dirs, files in os.walk(root):
            for name in files:
                local = Path(dirpath) / name
                ep = "/" + _norm(str(local.relative_to(root)))
                if match(ep):
                    yield ep, local


@contextmanager
def _materialise(evidence, ep: str, entry=None, present: set[str] | None = None
                 ) -> Iterator[Path]:
    """Write a file (and SQLite sidecars, if present) from an image into a temp folder."""
    tmp = Path(tempfile.mkdtemp(prefix="uea_"))
    try:
        local = tmp / PurePosixPath(ep).name
        if getattr(entry, "deleted", False) or (
                entry is not None and getattr(evidence, "kind", None) in ("raw", "e01")):
            # Disk images are read by inode: a path lookup scans every folder on the way,
            # which is slow on big images, and a deleted file can only be read this way.
            _write(evidence.read_entry(entry), local)
        else:
            _write(evidence.open_file(ep), local)
        for suffix in _SIDECARS:
            if present is not None and ep + suffix not in present:
                continue
            try:
                _write(evidence.open_file(ep + suffix), Path(str(local) + suffix))
            except Exception:  # sidecar missing: normal
                pass
        yield local
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _write(data, dest: Path) -> None:
    if isinstance(data, (bytes, bytearray)):
        dest.write_bytes(data)
    else:
        with open(dest, "wb") as fh:
            shutil.copyfileobj(data, fh)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


@contextmanager
def open_sqlite_copy(path: Path) -> Iterator[sqlite3.Connection]:
    """Copy a SQLite DB (and its WAL/journal) to a temp folder and open the copy.

    The original evidence file is never opened by SQLite, so it cannot be modified.
    Uncommitted WAL data is included because the WAL is copied alongside.
    """
    tmp = Path(tempfile.mkdtemp(prefix="uea_db_"))
    conn = None
    try:
        dest = tmp / path.name
        shutil.copy2(path, dest)
        for suffix in _SIDECARS:
            side = Path(str(path) + suffix)
            if side.exists():
                shutil.copy2(side, Path(str(dest) + suffix))
        conn = sqlite3.connect(str(dest))
        conn.row_factory = sqlite3.Row
        yield conn
    finally:
        if conn is not None:
            conn.close()
        shutil.rmtree(tmp, ignore_errors=True)


def table_columns(conn: sqlite3.Connection, table: str) -> set[str]:
    """Column names of ``table`` (empty set if the table does not exist).

    Browser schemas change between versions, so queries only ask for columns that exist.
    """
    return {row[1] for row in conn.execute(f"PRAGMA table_info('{table}')")}


def has_tables(conn: sqlite3.Connection, tables: Iterable[str]) -> bool:
    names = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    return all(t in names for t in tables)


# --------------------------------------------------------------------------- misc


_USER_RE = re.compile(r"/(?:Users|home|Documents and Settings)/([^/]+)/", re.IGNORECASE)


def user_from_path(path: str) -> str | None:
    """Best-effort account name from a profile path (``/Users/alice/...`` -> ``alice``)."""
    m = _USER_RE.search(_norm(path))
    if m and m.group(1).lower() not in {"public", "default", "all users", "shared"}:
        return m.group(1)
    return None


def shorten(text: str | None, limit: int = 120) -> str:
    text = (text or "").strip()
    return text if len(text) <= limit else text[: limit - 1] + "…"


def plist_date(value) -> datetime | None:
    """plistlib returns naive datetimes that are already UTC; make them tz-aware."""
    if not isinstance(value, datetime):
        return None
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


def evidence_mtime(evidence, ev_path: str, local: Path) -> datetime | None:
    """Last-modified time of a file *inside the evidence* (not of a temp copy).

    Uses ``evidence.stat(path)`` if the core loader provides it (object with ``st_mtime``
    or dict with ``"mtime"``); for folder evidence it stats the real file.
    """
    if not is_image_api(evidence):  # folder/file evidence: the local file is the real one
        return unix_s_to_utc(local.stat().st_mtime)
    if hasattr(evidence, "stat"):
        try:
            st = evidence.stat(ev_path)
        except Exception:
            return None
        mtime = st.get("mtime") if isinstance(st, dict) else getattr(st, "st_mtime", None)
        if isinstance(mtime, datetime):
            return mtime.astimezone(UTC) if mtime.tzinfo else mtime.replace(tzinfo=UTC)
        return unix_s_to_utc(mtime)
    return None  # image without stat(): the local file is only a temp copy


SQLITE_MAGIC = b"SQLite format 3\x00"


def is_sqlite(path: Path) -> bool:
    with open(path, "rb") as fh:
        return fh.read(16) == SQLITE_MAGIC


def parse_named_sqlite(evidence, evidence_id: str, filenames: Iterable[str], parse_db,
                       logger) -> list:
    """Run ``parse_db(local_path, evidence_id, source_path=...)`` on every file in the
    evidence whose name is in ``filenames``. One bad file is logged and skipped."""
    names = set(filenames)
    out: list = []
    for ev_path, local in iter_evidence_files(evidence,
                                              lambda p: PurePosixPath(p).name in names):
        try:
            out.extend(parse_db(local, evidence_id, source_path=ev_path))
        except Exception as exc:
            logger.warning("%s: could not read %s: %s", logger.name, ev_path, exc)
    return out
