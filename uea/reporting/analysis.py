"""Analysis helpers shared by the GUI and the reports (no Qt here).

- ``classify()``: flags artifacts an investigator should look at first and maps them to
  MITRE ATT&CK techniques.
- ``activity_buckets()``: groups artifacts by time for the activity chart.
- ``GLOSSARY``: short explanations of forensic terms used in the report.
"""

from __future__ import annotations

import json
import math
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime, timedelta

from uea.core.artifact import Artifact


@dataclass(frozen=True)
class Finding:
    category: str
    technique: str | None = None        # MITRE ATT&CK ID, e.g. "T1070.001"
    technique_name: str | None = None

    @property
    def attack_url(self) -> str | None:
        if not self.technique:
            return None
        return "https://attack.mitre.org/techniques/" + self.technique.replace(".", "/") + "/"


# (category, ATT&CK technique, technique name, words to look for). Lower-case words.
RULES: list[tuple[str, str | None, str | None, tuple[str, ...]]] = [
    ("Anti-forensics", "T1070.001", "Clear Windows Event Logs", ("log cleared", "(1102)")),
    ("Anti-forensics", "T1070.002", "Clear Linux or Mac System Logs", ("vacuum",)),
    ("Anti-forensics", "T1070.003", "Clear Command History", ("history -c",)),
    ("Anti-forensics", "T1070.004", "File Deletion", ("sdelete", "file deleted", "rm /")),
    ("Removable media", "T1052.001", "Exfiltration over USB", ("usb device", "removable")),
    ("Data transfer", "T1560.001", "Archive via Utility", ("tar czf", "zip -r", "7z a")),
    ("Data transfer", "T1048", "Exfiltration Over Alternative Protocol", ("scp ", "scp-received")),
    ("Data transfer", "T1567", "Exfiltration Over Web Service", ("/upload", "filedrop")),
    ("Data transfer", "T1105", "Ingress Tool Transfer", ("downloaded ",)),
    ("Data transfer", "T1005", "Data from Local System", ("robocopy",)),
    ("Persistence", "T1543.003", "Windows Service", ("service installed", "(7045)")),
    ("Persistence", "T1547.015", "Login Items", ("login item",)),
    ("Authentication", "T1110", "Brute Force", ("logon failure", "(4625)")),
    ("Authentication", "T1021.004", "Remote Services: SSH",
     ("accepted password", "accepted publickey")),
    ("Authentication", "T1548.003", "Sudo and Sudo Caching", ("sudo:",)),
    ("Communication", None, None, ("sms ", "call to", "call from")),
    ("Suspicious file", "T1027", "Obfuscated Files or Information", ("high entropy",)),
]

CATEGORY_COLORS = {
    "Anti-forensics": "#9b1c1c", "Removable media": "#8a4b00", "Data transfer": "#6b2f8f",
    "Persistence": "#1e4f8c", "Authentication": "#2f5d3a", "Communication": "#4b5563",
    "Suspicious file": "#7a5c00",
}


def classify(a: Artifact) -> list[Finding]:
    """All findings for one artifact (empty list if nothing matched)."""
    text = " ".join([a.description, a.artifact_type.value,
                     json.dumps(a.extra, default=str)]).lower()
    out: list[Finding] = []
    for category, tid, tname, words in RULES:
        if any(w in text for w in words):
            f = Finding(category, tid, tname)
            if f not in out:
                out.append(f)
    return out


def categories(findings: Iterable[Finding]) -> list[str]:
    """Unique category names, in order."""
    seen: list[str] = []
    for f in findings:
        if f.category not in seen:
            seen.append(f.category)
    return seen


# ------------------------------------------------------------------ activity chart

@dataclass
class Bucket:
    start: datetime
    end: datetime
    total: int = 0
    flagged: int = 0


_STEPS = [(timedelta(hours=1), "1 hour"), (timedelta(hours=3), "3 hours"),
          (timedelta(hours=6), "6 hours"), (timedelta(hours=12), "12 hours"),
          (timedelta(days=1), "1 day"), (timedelta(days=7), "1 week"),
          (timedelta(days=30), "30 days")]


def activity_buckets(artifacts: list[Artifact], flagged_ids: Iterable[str] = (),
                     max_buckets: int = 48) -> tuple[list[Bucket], str]:
    """Split the time span into at most ``max_buckets`` equal buckets.

    Returns (buckets, bucket size label). Empty list if there are no artifacts.
    """
    if not artifacts:
        return [], ""
    flagged = set(flagged_ids)
    first = min(a.timestamp for a in artifacts)
    last = max(a.timestamp for a in artifacts)
    step, label = _STEPS[-1]
    for s, lab in _STEPS:
        start = _floor(first, s)
        if math.floor((last - start) / s) + 1 <= max_buckets:
            step, label = s, lab
            break
    start = _floor(first, step)
    n = math.floor((last - start) / step) + 1
    buckets = [Bucket(start + i * step, start + (i + 1) * step) for i in range(n)]
    for a in artifacts:
        b = buckets[min(n - 1, math.floor((a.timestamp - start) / step))]
        b.total += 1
        if a.artifact_id in flagged:
            b.flagged += 1
    return buckets, label


def _floor(dt: datetime, step: timedelta) -> datetime:
    if step >= timedelta(days=1):
        return dt.replace(hour=0, minute=0, second=0, microsecond=0)
    hours = int(step.total_seconds() // 3600)
    return dt.replace(hour=dt.hour - dt.hour % hours, minute=0, second=0, microsecond=0)


# ------------------------------------------------------------------ glossary

GLOSSARY: list[tuple[str, str]] = [
    ("Artifact", "A trace of activity recovered from evidence, e.g. a log entry, a registry "
                 "value or a browser history record."),
    ("Chain of custody", "The documented record of who handled the evidence, when, and what "
                         "was done to it."),
    ("Hash (MD5 / SHA-1 / SHA-256)", "A fingerprint of a file. If even one bit changes, the "
                                     "hash changes, so matching hashes show the evidence is "
                                     "unaltered."),
    ("E01 / raw (dd) image", "Bit-for-bit copies of a disk. E01 is the EnCase format with "
                             "built-in metadata; raw is a plain copy."),
    ("Event ID 4624 / 4625", "Windows Security log: successful logon / failed logon."),
    ("Event ID 1102", "Windows Security log: the audit log was cleared."),
    ("Event ID 7045", "Windows System log: a new service was installed."),
    ("Prefetch", "Windows files that record when a program was run and how many times."),
    ("LNK file", "A Windows shortcut. It records the target path and the drive it was on, "
                 "even after the target is deleted."),
    ("USBSTOR", "Registry key that lists USB storage devices connected to a Windows computer."),
    ("UserAssist / RecentDocs", "Registry keys that record programs a user ran and files "
                                "they opened."),
    ("$MFT", "The NTFS Master File Table: one record for every file on the volume."),
    ("bash_history / auth.log / syslog", "Linux shell command history, authentication log "
                                         "and general system log."),
    ("plist / Unified Log", "macOS settings files and the macOS system-wide log."),
    ("mmssms.db / calllog.db", "Android databases holding text messages and call history."),
    ("MITRE ATT&CK", "A public knowledge base of attacker techniques. IDs such as T1070 "
                     "identify a technique so findings can be compared across cases."),
    ("UTC", "Coordinated Universal Time. All times in this report are converted to UTC so "
            "events from different devices line up."),
]
