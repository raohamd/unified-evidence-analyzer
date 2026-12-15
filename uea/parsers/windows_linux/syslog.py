"""Linux system log parser: syslog (Debian/Ubuntu), messages (RHEL), kern.log (owner: Ahmed).

Every line becomes one artifact. Lines from cron are left to the cron parser, and auth.log
has its own parser. ``extra["category"]`` marks lines that are usually interesting (USB
devices, services, kernel, network, shutdown and boot) so they can be filtered on.
Rotated copies (``syslog.1``, ``syslog.2.gz``) are read as well.
"""

from __future__ import annotations

import logging
import re

from uea.core.artifact import Artifact, ArtifactType, SourcePlatform
from uea.core.evidence import Evidence
from uea.core.hashing import hash_bytes
from uea.parsers.windows_linux._common import (
    SyslogReader,
    linux_timezone,
    read_log,
    syslog_files,
    system_root,
    text_lines,
)

NAME = "Linux syslog / messages"
log = logging.getLogger(__name__)

MAX_LINES_PER_FILE = 200_000
CATEGORIES = (
    ("usb", re.compile(r"usb|usb-storage|removable disk|new .*device", re.I)),
    ("service", re.compile(r"^(Started|Stopped|Starting|Stopping|Failed to start) ", re.I)),
    ("power", re.compile(r"shutdown|reboot|power key|suspend|Linux version", re.I)),
    ("network", re.compile(r"\bDHCP|link (is )?(up|down)|NetworkManager|wlan|eth\d", re.I)),
    ("package", re.compile(r"\b(installed|upgraded|removed) \S+", re.I)),
)
SKIP_PROGRAMS = {"cron", "crond", "anacron"}


def category(program: str, message: str) -> str | None:
    if program.lower() in ("kernel",) and re.search(r"usb|sd[a-z]", message, re.I):
        return "usb"
    for name, pattern in CATEGORIES:
        if pattern.search(message):
            return name
    return "kernel" if program.lower() == "kernel" else None


def parse(evidence: Evidence, evidence_id: str) -> list[Artifact]:
    artifacts: list[Artifact] = []
    tz_cache: dict[str, tuple] = {}
    for entry in syslog_files(evidence, "syslog", "messages", "kern.log"):
        try:
            data = read_log(evidence, entry)
        except OSError as exc:
            log.warning("syslog parser: could not read %s: %s", entry.path, exc)
            continue
        root = system_root(entry.path)
        if root not in tz_cache:
            tz_cache[root] = linux_timezone(evidence, root)
        tz, tz_name = tz_cache[root]
        reader = SyslogReader(entry.mtime, tz)
        digest = hash_bytes(data)
        kept = 0
        for lineno, line in enumerate(text_lines(data), 1):
            rec = reader.parse(line)
            if rec is None or rec.program.lower() in SKIP_PROGRAMS:
                continue
            extra = {"host": rec.host, "program": rec.program, "pid": rec.pid, "line": lineno,
                     "category": category(rec.program, rec.message)}
            if rec.local_time:
                extra["local_time"] = True
            elif tz_name:
                extra["time_zone"] = tz_name
            label = f"{rec.program}: " if rec.program else ""
            artifacts.append(Artifact(
                timestamp=rec.timestamp,
                source=SourcePlatform.LINUX,
                artifact_type=ArtifactType.SYSLOG,
                description=f"{label}{rec.message}"[:1000],
                evidence_id=evidence_id,
                source_path=entry.path,
                source_hash=digest,
                timestamp_desc="Logged",
                extra=extra,
            ))
            kept += 1
            if kept >= MAX_LINES_PER_FILE:
                break
    artifacts.sort(key=lambda a: a.timestamp)
    return artifacts
