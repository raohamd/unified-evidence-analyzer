"""Linux login records: wtmp (logins, logouts, boots) and btmp (failed logins) (owner: Ahmed).

These are binary files of fixed 384-byte ``utmp`` records (glibc on x86-64 and most other
64-bit Linux systems). The times are stored in UTC, so no time zone guessing is needed.
Rotated copies (``wtmp.1``, ``btmp.1``, ``wtmp.2.gz``) are read too.
"""

from __future__ import annotations

import ipaddress
import logging
import struct

from uea.core.artifact import Artifact, ArtifactType, SourcePlatform
from uea.core.evidence import Evidence
from uea.core.hashing import hash_bytes
from uea.core.timeutil import from_unix
from uea.parsers.windows_linux._common import read_log

NAME = "Linux wtmp / btmp"
log = logging.getLogger(__name__)

RECORD = struct.Struct("<hxxi32s4s32s256shhiii16s20x")
assert RECORD.size == 384

RUN_LVL, BOOT_TIME, NEW_TIME, OLD_TIME, INIT, LOGIN, USER_PROCESS, DEAD_PROCESS = range(1, 9)


def _s(b: bytes) -> str:
    return b.split(b"\0", 1)[0].decode("utf-8", errors="replace")


def _addr(raw: bytes) -> str | None:
    if not any(raw):
        return None
    if not any(raw[4:]):
        return str(ipaddress.IPv4Address(raw[:4]))
    return str(ipaddress.IPv6Address(raw))


def parse_utmp(data: bytes) -> list[dict]:
    out = []
    for off in range(0, len(data) - RECORD.size + 1, RECORD.size):
        (ut_type, pid, line, ut_id, user, host, _term, _exit, session, sec, usec,
         addr) = RECORD.unpack_from(data, off)
        if not 1 <= ut_type <= 8:
            continue
        ts = from_unix(sec + usec / 1_000_000) if sec > 0 else None
        if ts is None:
            continue
        out.append({"type": ut_type, "pid": pid, "line": _s(line), "id": _s(ut_id),
                    "user": _s(user), "host": _s(host), "session": session,
                    "timestamp": ts, "address": _addr(addr)})
    return out


def _describe(rec: dict, failed: bool) -> tuple[str, str] | None:
    user, line, host = rec["user"], rec["line"], rec["host"] or rec["address"]
    src = f" from {host}" if host else ""
    if failed:
        return f"Failed login for {user or '?'} on {line}{src}", "Failed Login"
    t = rec["type"]
    if t == USER_PROCESS:
        return f"Login by {user} on {line}{src}", "Login"
    if t == DEAD_PROCESS and line:
        return f"Logout on {line}", "Logout"
    if t == BOOT_TIME:
        return f"System boot ({host or 'kernel'})", "Boot"
    if t == RUN_LVL and user == "shutdown":
        return "System shutdown", "Shutdown"
    if t == RUN_LVL:
        return f"Run level change ({user})", "Run Level"
    return None


def parse(evidence: Evidence, evidence_id: str) -> list[Artifact]:
    artifacts: list[Artifact] = []
    for entry in evidence.walk():
        if entry.is_dir or entry.deleted:
            continue
        name = entry.name.lower()
        base = name.split(".", 1)[0]
        if base not in ("wtmp", "btmp") or "/var/log/" not in entry.path.lower():
            continue
        try:
            data = read_log(evidence, entry)  # also unpacks rotated .gz copies
        except OSError as exc:
            log.warning("wtmp parser: could not read %s: %s", entry.path, exc)
            continue
        if len(data) % RECORD.size:
            log.warning("wtmp parser: %s is not a whole number of %d-byte records",
                        entry.path, RECORD.size)
        failed = base == "btmp"
        digest = hash_bytes(data)
        for rec in parse_utmp(data):
            described = _describe(rec, failed)
            if described is None:
                continue
            desc, ts_desc = described
            extra = {k: v for k, v in rec.items() if k != "timestamp"}
            extra["log"] = base
            artifacts.append(Artifact(
                timestamp=rec["timestamp"],
                source=SourcePlatform.LINUX,
                artifact_type=ArtifactType.AUTH_LOG,
                description=desc,
                evidence_id=evidence_id,
                source_path=entry.path,
                source_hash=digest,
                timestamp_desc=ts_desc,
                user=rec["user"] or None if rec["type"] in (USER_PROCESS, LOGIN) or failed
                else None,
                extra=extra,
            ))
    artifacts.sort(key=lambda a: a.timestamp)
    return artifacts
