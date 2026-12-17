"""Keyword search across the contents of every file in the evidence (owner: Hamd).

    hits = search_evidence(evidence, ["invoice", "m57"], max_size=32 * 2**20)

Each file is searched as it is stored, case-insensitively, as:

  * plain bytes (ASCII / UTF-8 / Windows-1252 text, logs, scripts, old Office files),
  * UTF-16LE (Windows text: registry hives, EVTX, LNK, many Office strings),
  * the text inside Office Open XML and OpenDocument files (.docx .xlsx .pptx .odt ...),
    which are ZIP archives, so their words are not visible in the raw bytes.

Deleted files that can still be read are searched too, and marked. A hit becomes one
``KEYWORD_HIT`` artifact per file and keyword, timed at the file's last-modified time, so it
sits on the timeline next to what else happened then. ``Case.keyword_search`` stores them
under the parser name ``uea.core.keyword_search``; a new search replaces the previous one.
"""

from __future__ import annotations

import io
import re
import zipfile
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field

from uea.core.artifact import Artifact, ArtifactType, SourcePlatform
from uea.core.evidence import Evidence, FileEntry, guess_platform
from uea.core.filehash import DEFAULT_MAX_SIZE, content_files

PARSER_NAME = "uea.core.keyword_search"
CONTEXT = 40  # characters of text shown either side of the first hit
_OFFICE_PARTS = re.compile(r"^(word/(document|header\d*|footer\d*|footnotes|comments)\.xml|"
                           r"xl/(sharedStrings|worksheets/sheet\d+)\.xml|"
                           r"ppt/slides/slide\d+\.xml|docProps/(core|app)\.xml|content\.xml)$")
_TAG = re.compile(rb"<[^>]+>")


@dataclass
class KeywordHit:
    path: str
    keyword: str
    count: int
    offset: int            # first hit: byte offset in the file, or -1 inside document text
    encoding: str          # "text", "utf-16le" or "document text"
    context: str
    entry: FileEntry = field(repr=False, default=None)


@dataclass
class SearchRun:
    hits: list[KeywordHit]
    files_searched: int = 0
    skipped_large: int = 0
    unreadable: int = 0


def _clean(text: str) -> str:
    return re.sub(r"\s+", " ", "".join(ch if ch.isprintable() else " " for ch in text)).strip()


def document_text(data: bytes) -> bytes | None:
    """Text of the XML parts of an Office Open XML / OpenDocument file, or None."""
    if data[:4] != b"PK\x03\x04":
        return None
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            parts = [n for n in z.namelist() if _OFFICE_PARTS.match(n)]
            if not parts:
                return None
            chunks = []
            for name in parts:
                info = z.getinfo(name)
                if info.file_size > 50 * 1024 * 1024:
                    continue
                chunks.append(_TAG.sub(b" ", z.read(name)))
            return b" ".join(chunks)
    except (zipfile.BadZipFile, OSError, RuntimeError, ValueError, KeyError):
        return None


def _patterns(keywords: Iterable[str], regex: bool) -> list[tuple[str, re.Pattern, re.Pattern]]:
    """(keyword, pattern for bytes, pattern for UTF-16LE bytes) per keyword."""
    out = []
    for kw in keywords:
        kw = kw.strip()
        if not kw:
            continue
        if regex:
            byte_pat = re.compile(kw.encode("utf-8"), re.IGNORECASE)
            wide_pat = None
        else:
            byte_pat = re.compile(re.escape(kw.encode("utf-8")), re.IGNORECASE)
            wide = b"".join(re.escape(ch.encode("utf-16-le")) for ch in kw)
            wide_pat = re.compile(wide, re.IGNORECASE)
        out.append((kw, byte_pat, wide_pat))
    return out


def _context(buf: bytes, m: re.Match, wide: bool) -> str:
    if wide:
        start = max(m.start() - 2 * CONTEXT, 0)
        start += (m.start() - start) % 2  # stay on a character boundary
        return buf[start:m.end() + 2 * CONTEXT].decode("utf-16-le", errors="replace")
    return buf[max(m.start() - CONTEXT, 0):m.end() + CONTEXT].decode("utf-8", errors="replace")


def search_bytes(data: bytes, patterns, path: str = "") -> list[KeywordHit]:
    hits = []
    doc = document_text(data)
    for kw, byte_pat, wide_pat in patterns:
        tries = [(data, byte_pat, "text"), (data, wide_pat, "utf-16le"),
                 (doc, byte_pat, "document text")]
        for buf, pat, encoding in tries:
            if buf is None or pat is None:
                continue
            found = list(pat.finditer(buf))
            if found:
                first = found[0]
                hits.append(KeywordHit(
                    path, kw, len(found), -1 if encoding == "document text" else first.start(),
                    encoding, _clean(_context(buf, first, encoding == "utf-16le"))))
                break
    return hits


def search_evidence(evidence: Evidence, keywords: Iterable[str], regex: bool = False,
                    max_size: int | None = DEFAULT_MAX_SIZE,
                    progress: Callable[[int], None] | None = None) -> SearchRun:
    patterns = _patterns(keywords, regex)
    if not patterns:
        raise ValueError("no keywords given")
    counts: dict = {}
    run = SearchRun([])
    for entry, data in content_files(evidence, max_size, counts=counts):
        run.files_searched += 1
        for hit in search_bytes(data, patterns, entry.path):
            hit.entry = entry
            run.hits.append(hit)
        if progress:
            progress(run.files_searched)
    run.skipped_large, run.unreadable = counts["skipped_large"], counts["unreadable"]
    return run


def hits_to_artifacts(hits: list[KeywordHit], evidence_id: str,
                      platform: str = "unknown") -> list[Artifact]:
    out = []
    for h in hits:
        e = h.entry
        ts = e and (e.mtime or e.crtime or e.ctime)
        if ts is None:
            continue
        deleted = bool(e.deleted)
        out.append(Artifact(
            timestamp=ts, source=SourcePlatform(platform),
            artifact_type=ArtifactType.KEYWORD_HIT,
            description=f'Keyword "{h.keyword}" found {h.count}x in {h.path}'
                        + (" (deleted)" if deleted else ""),
            evidence_id=evidence_id, source_path=h.path, parser=PARSER_NAME,
            timestamp_desc="File Modified (keyword hit)",
            extra={"keyword": h.keyword, "hits": h.count, "first_offset": h.offset,
                   "encoding": h.encoding, "context": h.context, "deleted": deleted,
                   "size": e.size}))
    return out


def platform_of(evidence: Evidence) -> str:
    try:
        return guess_platform(evidence)
    except Exception:  # noqa: BLE001 - only used as a label
        return "unknown"
