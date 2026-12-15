"""Import CSV timelines from other forensic tools into list[Artifact].

Supported formats (detected automatically from the header row):

    plaso_l2tcsv   psort.py -o l2tcsv
    plaso_dynamic  psort.py -o dynamic   (the default psort CSV)
    evtxecmd       EvtxECmd (KAPE / EZ Tools) event-log CSV
    mftecmd        MFTECmd $MFT CSV
    pecmd          PECmd prefetch CSV (main file or the _Timeline file)
    generic        any CSV with a timestamp column and a description column

All timestamps are converted to timezone-aware UTC, as the team rules require.
Rows whose timestamp can't be read are skipped and counted in ImportResult.skipped.

    from uea.importers import import_timeline_csv
    result = import_timeline_csv("plaso.csv", evidence_id="EV005")
    db.add_artifacts(result.artifacts)
"""

from __future__ import annotations

import csv
import hashlib
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Iterable

from uea.core.artifact import Artifact, ArtifactType, SourcePlatform

csv.field_size_limit(10_000_000)  # Plaso "extra" columns can be very long

FORMATS = {
    "plaso_l2tcsv": "Plaso l2tcsv",
    "plaso_dynamic": "Plaso dynamic CSV",
    "evtxecmd": "EvtxECmd (event logs)",
    "mftecmd": "MFTECmd ($MFT)",
    "pecmd": "PECmd (prefetch)",
    "generic": "Generic CSV",
}


@dataclass
class ImportResult:
    format: str
    artifacts: list[Artifact] = field(default_factory=list)
    rows: int = 0
    skipped: int = 0
    errors: list[str] = field(default_factory=list)

    @property
    def label(self) -> str:
        return FORMATS.get(self.format, self.format)

    def summary(self) -> str:
        return (f"{self.label}: {len(self.artifacts)} artifacts imported from "
                f"{self.rows} rows ({self.skipped} skipped)")


# ---------------------------------------------------------------- timestamps

_FRACTION = re.compile(r"(\.\d{1,6})\d*")


def parse_time(value: str | None, tz_name: str | None = None) -> datetime | None:
    """Parse the timestamp styles used by Plaso and EZ Tools. Returns UTC or None.

    Raises ValueError when ``tz_name`` is given but is not a known IANA time zone."""
    if not value:
        return None
    s = value.strip()
    if not s or s.startswith("0000") or s.lower() in {"n/a", "-", "none", "null"}:
        return None
    s = s.replace("Z", "+00:00")
    s = _FRACTION.sub(r"\1", s)  # EZ Tools print 7-digit fractions; Python takes 6
    dt = None
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        for fmt in ("%m/%d/%Y %H:%M:%S", "%m/%d/%Y %H:%M:%S.%f", "%m/%d/%Y %I:%M:%S %p",
                    "%d/%m/%Y %H:%M:%S", "%Y/%m/%d %H:%M:%S"):
            try:
                dt = datetime.strptime(s, fmt)
                break
            except ValueError:
                continue
    if dt is None:
        return None
    if dt.year < 1980:  # empty FILETIME / epoch-zero placeholders
        return None
    if dt.tzinfo is None:
        if tz_name and tz_name.upper() not in {"UTC", "GMT", "Z"}:
            from zoneinfo import ZoneInfo, ZoneInfoNotFoundError
            try:
                dt = dt.replace(tzinfo=ZoneInfo(tz_name.strip()))
            except (ZoneInfoNotFoundError, ValueError):
                # Guessing UTC would put the event hours away from where it happened.
                # Raise instead: the importer skips the row and lists it in result.errors.
                raise ValueError(f"unknown time zone {tz_name!r}") from None
        else:
            dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


# ------------------------------------------------------------------ mapping

_PLASO_SOURCE = {
    "EVT": ArtifactType.EVENT_LOG, "EVTX": ArtifactType.EVENT_LOG,
    "REG": ArtifactType.REGISTRY, "LNK": ArtifactType.LNK,
    "PE": ArtifactType.PREFETCH, "WEBHIST": ArtifactType.BROWSER_HISTORY,
    "FILE": ArtifactType.FILE_SYSTEM, "RECBIN": ArtifactType.FILE_SYSTEM,
    "LOG": ArtifactType.SYSLOG, "PLIST": ArtifactType.PLIST,
}


def _plaso_type(source: str, sourcetype: str, parser: str) -> ArtifactType:
    text = f"{source} {sourcetype} {parser}".lower()
    if "prefetch" in text:
        return ArtifactType.PREFETCH
    if "download" in text:
        return ArtifactType.BROWSER_DOWNLOAD
    if "cookie" in text:
        return ArtifactType.BROWSER_COOKIE
    if any(k in text for k in ("chrome", "firefox", "safari", "edge", "webhist", "msiecf")):
        return ArtifactType.BROWSER_HISTORY
    if "bash" in text or "zsh" in text or "shell" in text:
        return ArtifactType.SHELL_HISTORY
    if "auth" in text or "sshd" in text or "utmp" in text:
        return ArtifactType.AUTH_LOG
    if "syslog" in text:
        return ArtifactType.SYSLOG
    if "unified" in text or "aul" in text:
        return ArtifactType.UNIFIED_LOG
    if "sms" in text:
        return ArtifactType.SMS
    if "call" in text and "android" in text:
        return ArtifactType.CALL_LOG
    return _PLASO_SOURCE.get((source or "").upper(), ArtifactType.OTHER)


def _platform(atype: ArtifactType, hint: str = "") -> SourcePlatform:
    h = hint.lower()
    if "android" in h:
        return SourcePlatform.ANDROID
    if any(k in h for k in ("macos", "mac_", "plist", "fseventsd", "unified")):
        return SourcePlatform.MACOS
    if atype in (ArtifactType.BROWSER_HISTORY, ArtifactType.BROWSER_DOWNLOAD,
                 ArtifactType.BROWSER_COOKIE):
        return SourcePlatform.BROWSER
    if atype in (ArtifactType.REGISTRY, ArtifactType.EVENT_LOG, ArtifactType.PREFETCH,
                 ArtifactType.LNK):
        return SourcePlatform.WINDOWS
    if atype in (ArtifactType.SYSLOG, ArtifactType.AUTH_LOG, ArtifactType.SHELL_HISTORY):
        return SourcePlatform.LINUX
    if atype in (ArtifactType.SMS, ArtifactType.CALL_LOG, ArtifactType.CONTACT):
        return SourcePlatform.ANDROID
    if atype in (ArtifactType.PLIST, ArtifactType.UNIFIED_LOG):
        return SourcePlatform.MACOS
    return SourcePlatform.UNKNOWN


def _clean(value: str | None) -> str | None:
    if value is None:
        return None
    v = value.strip()
    return v if v and v not in {"-", "N/A", "n/a"} else None


def _extra(row: dict, keep: Iterable[str]) -> dict:
    return {k: row[k].strip() for k in keep if k in row and _clean(row[k])}


# ------------------------------------------------------------- row handlers
# Each handler turns one CSV row into an Artifact (or None to skip it).

Row = dict[str, str]


def _row_l2tcsv(row: Row, ev: str, name: str) -> Artifact | None:
    ts = parse_time(f"{row.get('date', '')} {row.get('time', '')}", row.get("timezone"))
    if ts is None:
        return None
    atype = _plaso_type(row.get("source", ""), row.get("sourcetype", ""),
                        row.get("format", ""))
    desc = _clean(row.get("desc")) or _clean(row.get("short")) or "(no description)"
    return Artifact(
        timestamp=ts, source=_platform(atype, row.get("format", "")), artifact_type=atype,
        description=desc[:500], evidence_id=ev,
        source_path=_clean(row.get("filename")), parser=f"plaso:{row.get('format', '')}",
        timestamp_desc=_clean(row.get("type")), user=_clean(row.get("user")),
        extra={"imported_from": name, "format": "plaso_l2tcsv",
               **_extra(row, ("MACB", "host", "sourcetype", "inode", "notes"))},
    )


def _row_dynamic(row: Row, ev: str, name: str) -> Artifact | None:
    ts = parse_time(row.get("datetime"))
    if ts is None:
        return None
    parser = row.get("parser", "")
    atype = _plaso_type(row.get("source", ""), row.get("source_long", ""), parser)
    desc = _clean(row.get("message")) or "(no description)"
    path = _clean(row.get("display_name"))
    if path and ":" in path and not path[1:3] == ":\\":
        path = path.split(":", 1)[1]  # "OS:/home/x" -> "/home/x"
    return Artifact(
        timestamp=ts, source=_platform(atype, parser), artifact_type=atype,
        description=desc[:500], evidence_id=ev, source_path=path,
        parser=f"plaso:{parser}", timestamp_desc=_clean(row.get("timestamp_desc")),
        extra={"imported_from": name, "format": "plaso_dynamic",
               **_extra(row, ("source_long", "tag"))},
    )


def _row_evtx(row: Row, ev: str, name: str) -> Artifact | None:
    ts = parse_time(row.get("TimeCreated"))
    if ts is None:
        return None
    eid = _clean(row.get("EventId")) or "?"
    channel = _clean(row.get("Channel")) or "event log"
    what = _clean(row.get("MapDescription")) or _clean(row.get("Provider")) or "event"
    details = "; ".join(v for v in (_clean(row.get(f"PayloadData{i}")) for i in range(1, 4)) if v)
    desc = f"Event {eid} ({channel}): {what}" + (f" | {details}" if details else "")
    return Artifact(
        timestamp=ts, source=SourcePlatform.WINDOWS, artifact_type=ArtifactType.EVENT_LOG,
        description=desc[:500], evidence_id=ev, source_path=_clean(row.get("SourceFile")),
        parser="kape:evtxecmd", timestamp_desc="Event recorded",
        user=_clean(row.get("UserName")),
        extra={"imported_from": name, "format": "evtxecmd", "event_id": eid,
               **_extra(row, ("Channel", "Provider", "Computer", "ExecutableInfo",
                              "RemoteHost", "RecordNumber"))},
    )


def _row_mft(row: Row, ev: str, name: str) -> Artifact | None:
    found = next(
        ((t, m) for t, m in (
            (parse_time(row.get("Created0x10")), "Created ($SI)"),
            (parse_time(row.get("LastModified0x10")), "Modified ($SI)"),
            (parse_time(row.get("LastRecordChange0x10")), "MFT record changed ($SI)"),
        ) if t is not None),
        None,
    )
    if found is None:
        return None
    ts, meaning = found
    parent = (_clean(row.get("ParentPath")) or "").rstrip("\\")
    fname = _clean(row.get("FileName")) or "(unnamed)"
    full = f"{parent}\\{fname}" if parent else fname
    size = _clean(row.get("FileSize"))
    desc = f"File {meaning.split(' ')[0].lower()}: {full}" + (f" ({size} bytes)" if size else "")
    flags = {}
    if (row.get("InUse") or "").lower() == "false":
        flags["deleted"] = True
    if (row.get("Copied") or "").lower() == "true":
        flags["copied"] = True
    if (row.get("Timestomped") or row.get("SI<FN") or "").lower() == "true":
        flags["timestomped"] = True
    return Artifact(
        timestamp=ts, source=SourcePlatform.WINDOWS, artifact_type=ArtifactType.FILE_SYSTEM,
        description=desc[:500], evidence_id=ev, source_path=full, parser="kape:mftecmd",
        timestamp_desc=meaning,
        extra={"imported_from": name, "format": "mftecmd", **flags,
               **_extra(row, ("EntryNumber", "Extension", "FileSize", "Created0x30"))},
    )


def _row_pecmd(row: Row, ev: str, name: str) -> Artifact | None:
    ts = parse_time(row.get("LastRun") or row.get("RunTime"))
    if ts is None:
        return None
    exe = _clean(row.get("ExecutableName")) or "(unknown program)"
    runs = _clean(row.get("RunCount"))
    desc = f"Program executed: {exe}" + (f" (run {runs} times)" if runs else "")
    return Artifact(
        timestamp=ts, source=SourcePlatform.WINDOWS, artifact_type=ArtifactType.PREFETCH,
        description=desc, evidence_id=ev,
        source_path=_clean(row.get("SourceFilename")) or exe,
        parser="kape:pecmd", timestamp_desc="Last run",
        extra={"imported_from": name, "format": "pecmd",
               **_extra(row, ("RunCount", "Hash", "Volume0Name"))},
    )


_TS_COLS = ("timestamp", "datetime", "date_time", "time", "date", "timecreated")
_DESC_COLS = ("description", "message", "desc", "summary", "event", "details")


def _pick(row: Row, names: Iterable[str]) -> str | None:
    lower = {k.lower().strip(): k for k in row}
    for n in names:
        if n in lower:
            return row[lower[n]]
    return None


def _row_generic(row: Row, ev: str, name: str) -> Artifact | None:
    ts = parse_time(_pick(row, _TS_COLS))
    if ts is None:
        return None
    desc = _clean(_pick(row, _DESC_COLS)) or " | ".join(
        f"{k}={v}" for k, v in row.items() if v and k)[:300]
    return Artifact(
        timestamp=ts, source=SourcePlatform.UNKNOWN, artifact_type=ArtifactType.OTHER,
        description=desc[:500], evidence_id=ev, parser="import:generic",
        user=_clean(_pick(row, ("user", "username", "account"))),
        source_path=_clean(_pick(row, ("path", "source_path", "filename", "file"))),
        extra={"imported_from": name, "format": "generic"},
    )


_HANDLERS: dict[str, Callable[[Row, str, str], Artifact | None]] = {
    "plaso_l2tcsv": _row_l2tcsv,
    "plaso_dynamic": _row_dynamic,
    "evtxecmd": _row_evtx,
    "mftecmd": _row_mft,
    "pecmd": _row_pecmd,
    "generic": _row_generic,
}


# ---------------------------------------------------------------- detection

def detect_format(header: Iterable[str]) -> str | None:
    cols = {c.strip().lower() for c in header if c}
    if {"date", "time", "timezone", "macb", "sourcetype"} <= cols:
        return "plaso_l2tcsv"
    if {"datetime", "timestamp_desc", "message"} <= cols:
        return "plaso_dynamic"
    if {"timecreated", "eventid", "channel"} <= cols:
        return "evtxecmd"
    if {"entrynumber", "parentpath", "filename"} <= cols and "created0x10" in cols:
        return "mftecmd"
    if "executablename" in cols and ({"lastrun", "runcount"} <= cols or "runtime" in cols):
        return "pecmd"
    if cols & set(_TS_COLS) and cols & set(_DESC_COLS):
        return "generic"
    return None


def import_timeline_csv(path: str | Path, evidence_id: str,
                        fmt: str | None = None,
                        progress: Callable[[int], None] | None = None) -> ImportResult:
    """Read a tool-generated CSV and return its rows as Artifacts.

    fmt       force a format name from FORMATS (default: detect from the header)
    progress  optional callback, called every 1000 rows with the row count
    """
    path = Path(path)
    with open(path, encoding="utf-8-sig", errors="replace", newline="") as fh:
        reader = csv.DictReader(fh)
        header = reader.fieldnames or []
        fmt = fmt or detect_format(header)
        if fmt not in _HANDLERS:
            raise ValueError(
                f"Can't tell what tool made {path.name}. Header was: {', '.join(header[:8])}")
        handler = _HANDLERS[fmt]
        result = ImportResult(format=fmt)
        file_hash = _sha256(path)
        for row in reader:
            result.rows += 1
            try:
                art = handler(row, evidence_id, path.name)
            except Exception as exc:  # one bad row must not stop the import
                art = None
                if len(result.errors) < 20:
                    result.errors.append(f"row {result.rows}: {exc}")
            if art is None:
                result.skipped += 1
            else:
                art.source_hash = art.source_hash or file_hash
                result.artifacts.append(art)
            if progress and result.rows % 1000 == 0:
                progress(result.rows)
    result.artifacts.sort(key=lambda a: a.timestamp)
    return result


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()
