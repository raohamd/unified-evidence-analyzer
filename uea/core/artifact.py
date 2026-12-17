"""Shared artifact record format.

EVERY parser in the project must return a list of ``Artifact`` objects.
The timeline (GUI), the SQLite case database and the reports all consume
this single format, so do not add parser-specific fields here. Put extra
data in ``extra`` instead. Changes to this file need the team leader's review.
"""

from __future__ import annotations

import json
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any


class SourcePlatform(str, Enum):
    WINDOWS = "windows"
    LINUX = "linux"
    MACOS = "macos"
    ANDROID = "android"
    BROWSER = "browser"  # browser data, whatever OS it came from
    UNKNOWN = "unknown"


class ArtifactType(str, Enum):
    # Windows / Linux (Ahmed)
    REGISTRY = "registry"
    EVENT_LOG = "event_log"
    PREFETCH = "prefetch"
    LNK = "lnk"
    SYSLOG = "syslog"
    AUTH_LOG = "auth_log"
    SHELL_HISTORY = "shell_history"
    RECYCLE_BIN = "recycle_bin"
    USER_ACCOUNT = "user_account"
    AMCACHE = "amcache"        # Amcache.hve: programs present / run, with SHA-1
    SHIMCACHE = "shimcache"    # AppCompatCache in the SYSTEM hive
    SRUM = "srum"              # System Resource Usage Monitor (SRUDB.dat)
    # Browser / Android / macOS (Hafsah)
    BROWSER_HISTORY = "browser_history"
    BROWSER_DOWNLOAD = "browser_download"
    BROWSER_COOKIE = "browser_cookie"
    SMS = "sms"
    CALL_LOG = "call_log"
    CONTACT = "contact"
    INSTANT_MESSAGE = "instant_message"  # WhatsApp, Signal, Telegram, ...
    PLIST = "plist"
    UNIFIED_LOG = "unified_log"
    PHOTO_EXIF = "photo_exif"
    # Generic
    FILE_SYSTEM = "file_system"
    KEYWORD_HIT = "keyword_hit"  # a search term found in a file's contents
    OTHER = "other"


@dataclass
class Artifact:
    """One forensic event/record extracted from evidence.

    Required:
        timestamp      When the event happened, timezone-aware, stored in UTC.
        source         Platform the artifact came from.
        artifact_type  Kind of artifact (see ArtifactType).
        description    Short human-readable summary shown on the timeline.
        evidence_id    ID of the evidence item (disk image/backup) in the case DB.

    Optional:
        source_path    Path of the file inside the evidence it was parsed from.
        source_hash    SHA-256 of that source file (integrity / provenance).
        parser         Name of the parser module that produced it.
        timestamp_desc What the timestamp means, e.g. "Last Visited", "Created".
        user           Account/user associated with the event, if known.
        extra          Any parser-specific fields (must be JSON-serialisable).
        artifact_id    Auto-generated UUID.
    """

    timestamp: datetime
    source: SourcePlatform
    artifact_type: ArtifactType
    description: str
    evidence_id: str
    source_path: str | None = None
    source_hash: str | None = None
    parser: str | None = None
    timestamp_desc: str | None = None
    user: str | None = None
    extra: dict[str, Any] = field(default_factory=dict)
    artifact_id: str = field(default_factory=lambda: str(uuid.uuid4()))

    def __post_init__(self) -> None:
        if self.timestamp.tzinfo is None:
            raise ValueError(
                "Artifact.timestamp must be timezone-aware; "
                "use datetime(..., tzinfo=timezone.utc)"
            )
        self.timestamp = self.timestamp.astimezone(timezone.utc)
        self.source = SourcePlatform(self.source)
        self.artifact_type = ArtifactType(self.artifact_type)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["timestamp"] = self.timestamp.isoformat()
        d["source"] = self.source.value
        d["artifact_type"] = self.artifact_type.value
        return d

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), default=str)

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "Artifact":
        d = dict(d)
        d["timestamp"] = datetime.fromisoformat(d["timestamp"])
        return cls(**d)
