"""Linux authentication log parser: auth.log (Debian/Ubuntu) and secure (RHEL) (owner: Ahmed).

Keeps the security-relevant lines: SSH logins (accepted, failed, invalid user), sudo and su
use, new sessions, and account or group changes. Rotated copies (``auth.log.1``,
``auth.log.2.gz``) are read too. Times are converted from the system's own time zone when
/etc/localtime or /etc/timezone is in the evidence; otherwise they are flagged
``local_time`` (see ``SyslogReader``).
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

NAME = "Linux auth.log / secure"
log = logging.getLogger(__name__)

_IP = r"(?P<ip>[0-9a-fA-F:.]+)"
# (category, regex on the message, description template)
RULES: list[tuple[str, str, re.Pattern, str]] = [
    ("sshd", "ssh_login", re.compile(
        rf"^Accepted (?P<method>\S+) for (?P<user>\S+) from {_IP}(?: port (?P<port>\d+))?"),
     "SSH login by {user} from {ip} ({method})"),
    ("sshd", "ssh_failed", re.compile(
        rf"^Failed (?P<method>\S+) for (?:invalid user )?(?P<user>\S+) from {_IP}"
        r"(?: port (?P<port>\d+))?"),
     "Failed SSH login for {user} from {ip} ({method})"),
    ("sshd", "ssh_invalid_user", re.compile(rf"^Invalid user (?P<user>\S*) from {_IP}"),
     "SSH attempt with unknown user {user} from {ip}"),
    ("sshd", "ssh_disconnect", re.compile(
        rf"^Disconnected from (?:authenticating |invalid )?user (?P<user>\S+) {_IP}"),
     "SSH session of {user} from {ip} closed"),
    ("sudo", "sudo_command", re.compile(
        r"^\s*(?P<user>\S+) : (?:(?P<failure>[^=;]+?) ; )?(?:TTY=(?P<tty>\S+) ; )?"
        r"(?:PWD=(?P<pwd>\S+) ; )?(?:USER=(?P<target>\S+) ; )?.*?COMMAND=(?P<command>.*)$"),
     "sudo by {user}: {command}"),
    ("sudo", "sudo_failed", re.compile(
        r"pam_unix\(sudo:auth\): authentication failure;.*?(?:ruser|user)=(?P<user>\S+)"),
     "Failed sudo password for {user}"),
    ("su", "su_success", re.compile(r"^(?:\(to (?P<target>\S+)\) (?P<user>\S+) on (?P<tty>\S+)"
                                    r"|Successful su for (?P<target2>\S+) by (?P<user2>\S+))"),
     "su to {target} by {user}"),
    ("su", "su_failed", re.compile(r"^FAILED su for (?P<target>\S+) by (?P<user>\S+)"),
     "Failed su to {target} by {user}"),
    ("systemd-logind", "session_new", re.compile(
        r"^New session (?P<session>\S+) of user (?P<user>[^\s.]+)"),
     "New login session {session} for {user}"),
    ("login", "console_login", re.compile(r"^(?:pam_unix\(login:session\): session opened for "
                                          r"user (?P<user>\S+)|ROOT LOGIN\s+ON (?P<tty>\S+))"),
     "Console login by {user}"),
    ("login", "console_failed", re.compile(r"^FAILED LOGIN \(\d+\) on '?(?P<tty>[^' ]+)'? "
                                           r"FOR '?(?P<user>[^',]+)"),
     "Failed console login for {user} on {tty}"),
    ("useradd", "user_added", re.compile(r"^new user: name=(?P<user>[^,]+)"),
     "User account created: {user}"),
    ("userdel", "user_deleted", re.compile(r"^delete user '(?P<user>[^']+)'"),
     "User account deleted: {user}"),
    ("usermod", "group_added", re.compile(r"^add '(?P<user>[^']+)' to (?:shadow )?group "
                                          r"'(?P<group>[^']+)'"),
     "{user} added to group {group}"),
    ("groupadd", "group_created", re.compile(r"^new group: name=(?P<group>[^,]+)"),
     "Group created: {group}"),
    ("passwd", "password_changed", re.compile(
        r"pam_unix\(passwd:chauthtok\): password changed for (?P<user>\S+)"),
     "Password changed for {user}"),
    ("chpasswd", "password_changed", re.compile(
        r"pam_unix\(chpasswd:chauthtok\): password changed for (?P<user>\S+)"),
     "Password changed for {user}"),
]


def classify(program: str, message: str) -> tuple[str, str, dict] | None:
    """Return (event, description, fields) for a line we keep, else None."""
    prog = program.lower()
    for rule_prog, event, pattern, template in RULES:
        if prog != rule_prog and not prog.startswith(rule_prog):
            continue
        m = pattern.search(message)
        if not m:
            continue
        fields = {k: v for k, v in m.groupdict().items() if v is not None}
        for a, b in (("target2", "target"), ("user2", "user")):
            if a in fields:
                fields[b] = fields.pop(a)
        if event == "sudo_command" and fields.get("failure"):
            event = "sudo_denied"
            template = "sudo denied for {user} ({failure}): {command}"
        fields.setdefault("user", "?")
        fields.setdefault("target", "?")
        return event, template.format(**{k: fields.get(k, "?") for k in
                                         re.findall(r"{(\w+)}", template)}), fields
    return None


def parse(evidence: Evidence, evidence_id: str) -> list[Artifact]:
    artifacts: list[Artifact] = []
    tz_cache: dict[str, tuple] = {}
    for entry in syslog_files(evidence, "auth.log", "secure"):
        try:
            data = read_log(evidence, entry)
        except OSError as exc:
            log.warning("auth.log parser: could not read %s: %s", entry.path, exc)
            continue
        root = system_root(entry.path)
        if root not in tz_cache:
            tz_cache[root] = linux_timezone(evidence, root)
        tz, tz_name = tz_cache[root]
        reader = SyslogReader(entry.mtime, tz)
        digest = hash_bytes(data)
        for lineno, line in enumerate(text_lines(data), 1):
            rec = reader.parse(line)
            if rec is None:
                continue
            hit = classify(rec.program, rec.message)
            if hit is None:
                continue
            event, description, fields = hit
            extra = {"event": event, "host": rec.host, "program": rec.program, "pid": rec.pid,
                     "line": lineno, "message": rec.message[:1000], **fields}
            if rec.local_time:
                extra["local_time"] = True
            elif tz_name:
                extra["time_zone"] = tz_name
            user = fields.get("user")
            artifacts.append(Artifact(
                timestamp=rec.timestamp,
                source=SourcePlatform.LINUX,
                artifact_type=ArtifactType.AUTH_LOG,
                description=description,
                evidence_id=evidence_id,
                source_path=entry.path,
                source_hash=digest,
                timestamp_desc="Logged",
                user=user if user and user != "?" else None,
                extra=extra,
            ))
    artifacts.sort(key=lambda a: a.timestamp)
    return artifacts
