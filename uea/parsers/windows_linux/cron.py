"""Linux cron parser: scheduled jobs and the record of jobs that ran (owner: Ahmed).

  * Crontab files (``/etc/crontab``, ``/etc/cron.d/*``, ``/var/spool/cron/crontabs/<user>``,
    ``/var/spool/cron/<user>``): one artifact per job, at the file's modified time, since
    attackers often add a job for persistence.
  * Jobs that ran: ``CRON[pid]: (user) CMD (command)`` lines in syslog/messages and in
    RHEL's ``/var/log/cron``.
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

NAME = "Linux cron"
log = logging.getLogger(__name__)

_SCHEDULE = re.compile(r"^(@\w+|(?:\S+\s+){4}\S+)\s+(.*)$")
_ENV = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*\s*=")
_CMD = re.compile(r"^\((?P<user>[^)]+)\) CMD \((?P<command>.*)\)\s*$")


def crontab_jobs(text: str, system: bool) -> list[dict]:
    """Jobs in a crontab. System crontabs have a user column after the schedule."""
    jobs = []
    for no, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#") or _ENV.match(line):
            continue
        m = _SCHEDULE.match(line)
        if not m:
            continue
        schedule, rest = m.group(1), m.group(2)
        user = None
        if system:
            parts = rest.split(None, 1)
            if len(parts) < 2:
                continue
            user, rest = parts
        jobs.append({"schedule": schedule, "user": user, "command": rest, "line": no})
    return jobs


def _crontab_entries(evidence: Evidence):
    for entry in evidence.walk():
        if entry.is_dir or entry.deleted:
            continue
        p = entry.path.lower()
        if p.endswith("/etc/crontab") or "/etc/cron.d/" in p:
            yield entry, True, None
        elif "/var/spool/cron/" in p and not entry.name.startswith("."):
            yield entry, False, entry.name


def parse(evidence: Evidence, evidence_id: str) -> list[Artifact]:
    artifacts: list[Artifact] = []

    for entry, system, owner in _crontab_entries(evidence):
        if entry.mtime is None:
            continue
        try:
            data = evidence.read_file(entry.path)
        except OSError as exc:
            log.warning("cron parser: could not read %s: %s", entry.path, exc)
            continue
        digest = hash_bytes(data)
        for job in crontab_jobs(data.decode("utf-8", errors="replace"), system):
            user = job["user"] or owner
            artifacts.append(Artifact(
                timestamp=entry.mtime, source=SourcePlatform.LINUX,
                artifact_type=ArtifactType.SYSLOG,
                description=f"Cron job for {user}: {job['schedule']} {job['command']}",
                evidence_id=evidence_id, source_path=entry.path, source_hash=digest,
                timestamp_desc="Crontab Modified", user=user,
                extra={"kind": "cron_job", **job, "user": user},
            ))

    tz_cache: dict[str, tuple] = {}
    for entry in syslog_files(evidence, "syslog", "messages", "cron", "cron.log"):
        try:
            data = read_log(evidence, entry)
        except OSError as exc:
            log.warning("cron parser: could not read %s: %s", entry.path, exc)
            continue
        root = system_root(entry.path)
        if root not in tz_cache:
            tz_cache[root] = linux_timezone(evidence, root)
        tz, tz_name = tz_cache[root]
        reader = SyslogReader(entry.mtime, tz)
        digest = hash_bytes(data)
        for lineno, line in enumerate(text_lines(data), 1):
            rec = reader.parse(line)
            if rec is None or rec.program.lower() not in ("cron", "crond"):
                continue
            m = _CMD.match(rec.message)
            if not m:
                continue
            extra = {"kind": "cron_run", "host": rec.host, "pid": rec.pid, "line": lineno,
                     "command": m["command"]}
            if rec.local_time:
                extra["local_time"] = True
            elif tz_name:
                extra["time_zone"] = tz_name
            artifacts.append(Artifact(
                timestamp=rec.timestamp, source=SourcePlatform.LINUX,
                artifact_type=ArtifactType.SYSLOG,
                description=f"Cron ran for {m['user']}: {m['command']}"[:1000],
                evidence_id=evidence_id, source_path=entry.path, source_hash=digest,
                timestamp_desc="Job Run", user=m["user"], extra=extra,
            ))
    artifacts.sort(key=lambda a: a.timestamp)
    return artifacts
