"""Investigation helpers (no Qt here):

- ``extract_iocs()``: indicators of compromise (IPs, domains, URLs, emails, phone numbers,
  hashes, USB serials, file names, accounts) found in the artifacts.
- ``correlate()``: the IOCs that appear on more than one device / platform.
- ``EntityIndex``: finds the events related to one event (they share an IOC).
- ``detect_anomalies()``: off-hours / weekend activity, first-seen USB devices, log clearing.
"""

from __future__ import annotations

import csv
import hashlib
import ipaddress
import re
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path

from uea.core.artifact import Artifact
from uea.reporting.integrity import write_sidecar

IOC_KINDS = {
    "ipv4": "IP address", "url": "URL", "domain": "Domain", "email": "Email",
    "phone": "Phone number", "md5": "MD5 hash", "sha1": "SHA-1 hash", "sha256": "SHA-256 hash",
    "usb_serial": "USB serial", "file": "File name", "account": "User account",
}

_TLDS = ("com|net|org|io|pk|edu|gov|info|biz|co|uk|de|ru|cn|in|us|xyz|me|app|dev|online|"
         "site|top|cloud|ae|sa")
_FILE_EXT = ("zip|tgz|tar|gz|7z|rar|pdf|docx?|xlsx?|pptx?|csv|txt|exe|dll|ps1|bat|sh|py|"
             "app|dmg|pkg|apk|jar|db|sqlite|lnk|bin|iso|jpg|jpeg|png")

_RE = {
    "url": re.compile(r"\bhttps?://[^\s\"'<>]+", re.I),
    "email": re.compile(r"\b[\w.+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.(?:" + _TLDS + r")\b",
                        re.I),
    "ipv4": re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"),
    "domain": re.compile(r"\b(?:[a-z0-9-]+\.)+(?:" + _TLDS + r")\b", re.I),
    "phone": re.compile(r"\+\d{1,3}[\s-]?\d{2,4}[\s-]?\d{3,4}[\s-]?\d{0,4}"),
    "sha256": re.compile(r"\b[a-f0-9]{64}\b", re.I),
    "sha1": re.compile(r"\b[a-f0-9]{40}\b", re.I),
    "md5": re.compile(r"\b[a-f0-9]{32}\b", re.I),
    "usb_serial": re.compile(r"\bserial[\s:=]+([A-Za-z0-9&_-]{8,})", re.I),
    "file": re.compile(r"(?<![\w.])\.?[\w-]+(?:\.[\w-]+)*\.(?:" + _FILE_EXT + r")\b", re.I),
}


@dataclass
class IOC:
    kind: str
    value: str                    # normalised (used for matching)
    display: str                  # as first seen
    artifact_ids: list[str] = field(default_factory=list)
    evidence_ids: set[str] = field(default_factory=set)
    platforms: set[str] = field(default_factory=set)
    first_seen: datetime | None = None
    last_seen: datetime | None = None

    @property
    def label(self) -> str:
        return IOC_KINDS.get(self.kind, self.kind)

    @property
    def count(self) -> int:
        return len(self.artifact_ids)


def _text(a: Artifact) -> str:
    """Description + extra values (not paths or our own provenance hashes)."""
    parts = [a.description]
    for k, v in (a.extra or {}).items():
        if isinstance(v, (str, int, float)) and k not in ("line", "count", "run_count"):
            parts.append(f"{k}={v}")
    return " ".join(str(p) for p in parts)


def _normalise(kind: str, value: str) -> str | None:
    value = value.strip().rstrip(".,;:)\"'")
    if kind == "ipv4":
        try:
            ipaddress.IPv4Address(value)
        except ValueError:
            return None
        return value
    if kind == "phone":
        digits = re.sub(r"\D", "", value)
        return "+" + digits if len(digits) >= 8 else None
    if kind in ("md5", "sha1", "sha256", "domain", "email", "file", "account"):
        return value.lower()
    return value


def entities(a: Artifact) -> list[tuple[str, str, str]]:
    """All (kind, normalised value, display value) found in one artifact."""
    text = _text(a)
    out: dict[tuple[str, str], str] = {}

    def add(kind: str, raw: str) -> None:
        norm = _normalise(kind, raw)
        if norm:
            out.setdefault((kind, norm), raw.strip().rstrip(".,;:)\"'"))

    urls = [m.group(0) for m in _RE["url"].finditer(text)]
    for u in urls:
        add("url", u)
    no_urls = _RE["url"].sub(" ", text)
    emails = [m.group(0) for m in _RE["email"].finditer(no_urls)]
    for e in emails:
        add("email", e)
    for m in _RE["ipv4"].finditer(text):
        add("ipv4", m.group(0))
    files = {m.group(0).lower() for m in _RE["file"].finditer(no_urls)}
    for m in _RE["domain"].finditer(text):
        d = m.group(0).lower()
        if d not in files and not any(d in e.lower() for e in emails):
            add("domain", m.group(0))
    for m in _RE["phone"].finditer(text):
        add("phone", m.group(0))
    for kind in ("sha256", "sha1", "md5"):
        for m in _RE[kind].finditer(text):
            add(kind, m.group(0))
    for m in _RE["usb_serial"].finditer(text):
        add("usb_serial", m.group(1))
    for f in _RE["file"].finditer(no_urls):
        add("file", f.group(0))
    if a.user:
        add("account", a.user)
    return [(k, v, d) for (k, v), d in out.items()]


def extract_iocs(artifacts: list[Artifact]) -> list[IOC]:
    """All IOCs, most frequent first within each kind (kinds in IOC_KINDS order)."""
    found: dict[tuple[str, str], IOC] = {}
    for a in sorted(artifacts, key=lambda x: x.timestamp):
        for kind, value, display in entities(a):
            ioc = found.get((kind, value))
            if ioc is None:
                ioc = found[(kind, value)] = IOC(kind, value, display, first_seen=a.timestamp)
            if a.artifact_id not in ioc.artifact_ids:
                ioc.artifact_ids.append(a.artifact_id)
            ioc.evidence_ids.add(a.evidence_id)
            ioc.platforms.add(a.source.value)
            ioc.last_seen = a.timestamp
    order = list(IOC_KINDS)
    return sorted(found.values(), key=lambda i: (order.index(i.kind), -i.count, i.value))


def correlate(artifacts: list[Artifact], iocs: list[IOC] | None = None) -> list[IOC]:
    """IOCs seen on two or more evidence items or platforms (cross-device links)."""
    iocs = extract_iocs(artifacts) if iocs is None else iocs
    linked = [i for i in iocs if len(i.evidence_ids) > 1 or len(i.platforms) > 1]
    return sorted(linked, key=lambda i: (-len(i.evidence_ids), -len(i.platforms), -i.count))


class EntityIndex:
    """Look up the events that share an IOC with a given event."""

    def __init__(self, artifacts: list[Artifact]):
        self.by_id = {a.artifact_id: a for a in artifacts}
        self.entities: dict[str, list[tuple[str, str, str]]] = {}
        self.members: dict[tuple[str, str], list[str]] = defaultdict(list)
        for a in artifacts:
            ents = entities(a)
            self.entities[a.artifact_id] = ents
            for kind, value, _ in ents:
                self.members[(kind, value)].append(a.artifact_id)

    def related(self, artifact_id: str) -> list[tuple[Artifact, list[str]]]:
        """Other events sharing at least one entity, with the shared values; by time."""
        shared: dict[str, list[str]] = defaultdict(list)
        for kind, value, display in self.entities.get(artifact_id, []):
            if kind == "account":   # a user name alone links almost everything
                continue
            for other in self.members[(kind, value)]:
                if other != artifact_id and display not in shared[other]:
                    shared[other].append(display)
        out = [(self.by_id[i], vals) for i, vals in shared.items()]
        return sorted(out, key=lambda x: x[0].timestamp)


def write_iocs_csv(iocs: list[IOC], path: str | Path) -> str:
    """CSV of IOCs for sharing with a SOC / threat-intel platform; returns SHA-256."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8-sig") as f:
        w = csv.writer(f)
        w.writerow(["type", "value", "occurrences", "evidence_ids", "platforms",
                    "first_seen_utc", "last_seen_utc"])
        for i in iocs:
            w.writerow([i.label, i.display, i.count, ";".join(sorted(i.evidence_ids)),
                        ";".join(sorted(i.platforms)),
                        i.first_seen.isoformat() if i.first_seen else "",
                        i.last_seen.isoformat() if i.last_seen else ""])
    sha = hashlib.sha256(path.read_bytes()).hexdigest()
    write_sidecar(path, sha)
    return sha


# ------------------------------------------------------------------ anomalies

@dataclass
class WorkHours:
    """Normal working time used for off-hours detection (local time of the organisation)."""
    utc_offset_hours: float = 5.0       # Pakistan Standard Time
    start_hour: int = 9
    end_hour: int = 18
    weekend: tuple[int, ...] = (5, 6)   # Monday=0 … Saturday=5, Sunday=6

    @property
    def tz(self) -> timezone:
        return timezone(timedelta(hours=self.utc_offset_hours))

    def describe(self) -> str:
        sign = "+" if self.utc_offset_hours >= 0 else "-"
        h = abs(self.utc_offset_hours)
        days = ", ".join(("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")[d] for d in self.weekend)
        return (f"{self.start_hour:02d}:00–{self.end_hour:02d}:00, UTC{sign}{int(h):02d}:"
                f"{int(round((h % 1) * 60)):02d}; weekend: {days}")


LOG_CLEAR_WORDS = ("log cleared", "(1102)", "history -c", "vacuum")


def short_label(anomaly: str) -> str:
    """Short tag for the GUI column, e.g. "Weekend" or "New USB"."""
    for start, label in (("Weekend", "Weekend"), ("Outside", "Off-hours"),
                         ("First use of USB", "New USB"), ("Log cleared", "Log gap")):
        if anomaly.startswith(start):
            return label
    return anomaly.split(" ", 1)[0]


def detect_anomalies(artifacts: list[Artifact],
                     hours: WorkHours | None = None) -> dict[str, list[str]]:
    """artifact_id -> anomaly descriptions."""
    hours = hours or WorkHours()
    out: dict[str, list[str]] = defaultdict(list)
    seen_usb: set[str] = set()
    for a in sorted(artifacts, key=lambda x: x.timestamp):
        local = a.timestamp.astimezone(hours.tz)
        if local.weekday() in hours.weekend:
            out[a.artifact_id].append(f"Weekend activity ({local:%A %H:%M} local)")
        elif not hours.start_hour <= local.hour < hours.end_hour:
            out[a.artifact_id].append(f"Outside working hours ({local:%H:%M} local)")
        for kind, value, display in entities(a):
            if kind == "usb_serial" and value not in seen_usb:
                seen_usb.add(value)
                out[a.artifact_id].append(f"First use of USB device {display}")
        text = a.description.lower()
        if any(w in text for w in LOG_CLEAR_WORDS):
            where = a.source_path or "this log"
            out[a.artifact_id].append(
                f"Log cleared: events before {a.timestamp:%Y-%m-%d %H:%M} UTC in {where} "
                f"may be missing")
    return dict(out)
