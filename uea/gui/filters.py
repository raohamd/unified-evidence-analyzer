"""Timeline filtering, independent of Qt so it can be unit-tested and reused by reports.

The GUI builds a ``TimelineFilter`` from the filter panel and the table proxy calls
``matches()`` for every row. The same object describes the filter in the report.
"""

from __future__ import annotations

import json
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime, timezone

from uea.core.artifact import Artifact, ArtifactType, SourcePlatform
from uea.reporting.analysis import classify


def search_text(a: Artifact) -> str:
    """Everything the search box looks through, lower-cased."""
    parts = [
        a.description, a.source.value, a.artifact_type.value, a.evidence_id,
        a.source_path or "", a.user or "", a.parser or "", a.timestamp_desc or "",
        a.timestamp.isoformat(), json.dumps(a.extra, default=str, ensure_ascii=False),
    ]
    return "\n".join(parts).lower()


@dataclass
class TimelineFilter:
    """Which artifacts to show.

    platforms / types: ``None`` means "no restriction"; an empty set matches nothing.
    start / end: inclusive bounds, timezone-aware (naive values are treated as UTC).
    text: space-separated terms, all must appear (case-insensitive). Wrap a phrase in
          double quotes to search for it as one term, e.g. ``"logon failure" admin``.
    evidence_ids: only these evidence items (``None`` = all).
    flagged_only: only artifacts matched by the analysis rules (see analysis.classify).
    anomalies_only: only artifacts with an anomaly (see intel.detect_anomalies).
    bookmarked_only: only artifacts the examiner bookmarked.
    hide_known_good: hide artifacts whose hash is in a known-good set (e.g. NSRL).
    """

    platforms: set[SourcePlatform] | None = None
    types: set[ArtifactType] | None = None
    start: datetime | None = None
    end: datetime | None = None
    text: str = ""
    evidence_ids: set[str] | None = None
    flagged_only: bool = False
    anomalies_only: bool = False
    bookmarked_only: bool = False
    hide_known_good: bool = False
    _terms: list[str] = field(default_factory=list, init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        self.start = _utc(self.start)
        self.end = _utc(self.end)
        self._terms = split_terms(self.text)

    @property
    def is_empty(self) -> bool:
        return (self.platforms is None and self.types is None and self.start is None
                and self.end is None and not self._terms and not self.flagged_only
                and not self.bookmarked_only and not self.anomalies_only
                and self.evidence_ids is None and not self.hide_known_good)

    def matches(self, a: Artifact, hay: str | None = None, flagged: bool | None = None,
                bookmarked: bool = False, anomalous: bool = False) -> bool:
        """``hay`` / ``flagged`` are optional pre-computed values (the GUI caches them)."""
        if self.bookmarked_only and not bookmarked:
            return False
        if self.hide_known_good and str(a.extra.get("hashset", "")).startswith("known-good"):
            return False
        if self.anomalies_only and not anomalous:
            return False
        if self.evidence_ids is not None and a.evidence_id not in self.evidence_ids:
            return False
        if self.flagged_only:
            if flagged is None:
                flagged = bool(classify(a))
            if not flagged:
                return False
        if self.platforms is not None and a.source not in self.platforms:
            return False
        if self.types is not None and a.artifact_type not in self.types:
            return False
        if self.start is not None and a.timestamp < self.start:
            return False
        if self.end is not None and a.timestamp > self.end:
            return False
        if self._terms:
            hay = hay if hay is not None else search_text(a)
            return all(t in hay for t in self._terms)
        return True

    def apply(self, artifacts: Iterable[Artifact], bookmarked_ids: Iterable[str] = (),
              anomalous_ids: Iterable[str] = ()) -> list[Artifact]:
        marked, odd = set(bookmarked_ids), set(anomalous_ids)
        return [a for a in artifacts if self.matches(a, bookmarked=a.artifact_id in marked,
                                                     anomalous=a.artifact_id in odd)]

    def describe(self) -> list[str]:
        """Human-readable lines for the report ("Filters applied")."""
        lines = []
        if self.platforms is not None:
            lines.append("Platforms: " + ", ".join(sorted(p.value for p in self.platforms)))
        if self.types is not None:
            lines.append("Artifact types: " + ", ".join(sorted(t.value for t in self.types)))
        if self.start is not None:
            lines.append("From: " + self.start.strftime("%Y-%m-%d %H:%M:%S UTC"))
        if self.end is not None:
            lines.append("To: " + self.end.strftime("%Y-%m-%d %H:%M:%S UTC"))
        if self._terms:
            lines.append("Search: " + self.text.strip())
        if self.evidence_ids is not None:
            lines.append("Evidence: " + ", ".join(sorted(self.evidence_ids)))
        if self.flagged_only:
            lines.append("Flagged findings only")
        if self.anomalies_only:
            lines.append("Anomalies only")
        if self.bookmarked_only:
            lines.append("Bookmarked only")
        if self.hide_known_good:
            lines.append("Known-good files (hash set) hidden")
        return lines


def split_terms(text: str) -> list[str]:
    terms, buf, quoted = [], [], False
    for ch in text.lower():
        if ch == '"':
            quoted = not quoted
            continue
        if ch.isspace() and not quoted:
            if buf:
                terms.append("".join(buf))
                buf = []
            continue
        buf.append(ch)
    if buf:
        terms.append("".join(buf))
    return [t for t in (t.strip() for t in terms) if t]


def _utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)
