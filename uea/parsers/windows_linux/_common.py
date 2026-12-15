"""Helpers shared by the Windows and Linux parsers (owner: Ahmed).

The module name starts with ``_`` so the parser runner does not treat it as a parser.
"""

from __future__ import annotations

import gzip
import io
import logging
import re
import zoneinfo
from datetime import datetime, timedelta, timezone
from pathlib import PurePosixPath
from typing import NamedTuple

from uea.core.evidence import Evidence, FileEntry

UTC = timezone.utc
log = logging.getLogger(__name__)

_USER_DIR = re.compile(r"/(?:users|home|documents and settings)/([^/]+)/", re.IGNORECASE)


def user_from_path(path: str) -> str | None:
    """``/p1/Users/bob/NTUSER.DAT`` -> ``bob``; ``/root/.bash_history`` -> ``root``."""
    m = _USER_DIR.search(path)
    if m:
        return m.group(1)
    if re.search(r"(^|/)root/", path):
        return "root"
    return None


def read_log(evidence: Evidence, entry: FileEntry) -> bytes:
    """Contents of a log file, gunzipped when it is a rotated ``.gz`` file."""
    data = evidence.read_file(entry.path)
    if data[:2] == b"\x1f\x8b":
        try:
            return gzip.GzipFile(fileobj=io.BytesIO(data)).read()
        except (OSError, EOFError) as exc:
            log.warning("could not unpack %s: %s", entry.path, exc)
            return b""
    return data


def text_lines(data: bytes) -> list[str]:
    return data.decode("utf-8", errors="replace").splitlines()


def system_root(path: str, marker: str = "/var/log/") -> str:
    """The root of the file system a file came from, e.g. ``/p1`` for ``/p1/var/log/x``."""
    idx = path.lower().find(marker)
    return path[:idx] if idx > 0 else ""


def linux_timezone(evidence: Evidence, root: str) -> tuple[datetime.tzinfo | None, str | None]:
    """The time zone the Linux system was set to, from /etc/localtime or /etc/timezone.

    Returns ``(tzinfo, name)`` or ``(None, None)`` when it cannot be worked out.
    """
    for rel in ("/etc/localtime",):
        try:
            data = evidence.read_file(root + rel)
        except (FileNotFoundError, OSError, IsADirectoryError, KeyError):
            continue
        if data.startswith(b"TZif"):
            try:
                return zoneinfo.ZoneInfo.from_file(io.BytesIO(data), key="localtime"), \
                    "/etc/localtime"
            except (ValueError, OSError):
                pass
    try:
        name = evidence.read_file(root + "/etc/timezone").decode().strip()
    except (FileNotFoundError, OSError, IsADirectoryError, KeyError, UnicodeDecodeError):
        return None, None
    try:
        return zoneinfo.ZoneInfo(name), name
    except (zoneinfo.ZoneInfoNotFoundError, ValueError):
        return None, None


# --------------------------------------------------------------------------- syslog lines

_MONTHS = {m: i for i, m in enumerate(
    ("jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"), 1)}

# "Nov 21 22:10:04 host prog[123]: message"
_BSD = re.compile(
    r"^(?P<mon>[A-Za-z]{3})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})(?:\.\d+)?\s+"
    r"(?P<host>\S+)\s+(?P<rest>.*)$")
# "2026-11-21T22:10:04.123456+00:00 host prog[123]: message"
_ISO = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+"
    r"(?P<host>\S+)\s+(?P<rest>.*)$")
_PROG = re.compile(r"^(?P<prog>[^\s:\[]+)(?:\[(?P<pid>\d+)\])?:\s?(?P<msg>.*)$")


class SyslogLine(NamedTuple):
    timestamp: datetime
    host: str
    program: str
    pid: int | None
    message: str
    local_time: bool  # True when the time had no zone and none could be applied


class SyslogReader:
    """Parses the lines of one syslog-style file (auth.log, syslog, messages, cron).

    Classic syslog lines have no year and no time zone. The year comes from the file's
    modified time (a line that would be later than that belongs to the year before), and
    the system's own time zone is applied when it is known. Otherwise the time is labelled
    UTC and flagged with ``local_time``.
    """

    def __init__(self, mtime: datetime | None, tz=None):
        self.ref = mtime or datetime.now(UTC)
        self.tz = tz

    def _bsd_time(self, mon: str, day: str, clock: str) -> datetime | None:
        month = _MONTHS.get(mon.lower())
        if not month:
            return None
        h, m, s = (int(x) for x in clock.split(":"))
        year = self.ref.year
        for y in (year, year - 1):
            try:
                naive = datetime(y, month, int(day), h, m, s)
            except ValueError:
                return None
            ts = naive.replace(tzinfo=self.tz or UTC).astimezone(UTC)
            if ts <= self.ref + timedelta(days=1):
                return ts
        return ts

    def parse(self, line: str) -> SyslogLine | None:
        local = False
        m = _BSD.match(line)
        if m:
            ts = self._bsd_time(m["mon"], m["day"], m["time"])
            local = self.tz is None
        else:
            m = _ISO.match(line)
            if not m:
                return None
            try:
                ts = datetime.fromisoformat(m["ts"].replace("Z", "+00:00"))
            except ValueError:
                return None
            if ts.tzinfo is None:
                ts = ts.replace(tzinfo=self.tz or UTC)
                local = self.tz is None
            ts = ts.astimezone(UTC)
        if ts is None:
            return None
        p = _PROG.match(m["rest"])
        if p:
            prog, pid, msg = p["prog"], p["pid"], p["msg"]
        else:
            prog, pid, msg = "", None, m["rest"]
        return SyslogLine(ts, m["host"], prog, int(pid) if pid else None, msg, local)


def syslog_files(evidence: Evidence, *names: str) -> list[FileEntry]:
    """Current and rotated copies (``auth.log``, ``auth.log.1``, ``auth.log.2.gz``)."""
    found: dict[str, FileEntry] = {}
    for name in names:
        for entry in evidence.find(f"*/var/log/{name}*"):
            base = PurePosixPath(entry.path).name.lower()
            rest = base[len(name):]
            if rest and not re.fullmatch(r"(\.\d+|-\d{8})?(\.gz)?", rest):
                continue  # e.g. auth.log.bak.txt or syslog-ng.conf
            found[entry.path] = entry
    return [found[p] for p in sorted(found)]
