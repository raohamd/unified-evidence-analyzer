"""HTML and PDF report generation (owner: Ali).

Typical use:

    from uea.reporting.report import CaseInfo, build_report, write_html, write_pdf
    data = build_report(case=CaseInfo(case_number="2024-01", examiner="Ali"),
                        artifacts=db.timeline(), db=db)
    sha = write_html(data, "reports_out/case.html")   # returns SHA-256 of the file
    sha = write_pdf(data, "reports_out/case.pdf")      # needs PySide6

HTML uses Jinja2 only. PDF is printed with Qt (QTextDocument + QPdfWriter), which is
already a project dependency, so no extra PDF library is needed.
"""

from __future__ import annotations

import hashlib
import json
import os
import platform
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from uea import __version__
from uea.core.artifact import Artifact

TEMPLATE_DIR = Path(__file__).parent / "templates"
TEMPLATE_NAME = "report.html.j2"


@dataclass
class CaseInfo:
    case_number: str = ""
    case_name: str = ""
    examiner: str = ""
    organisation: str = ""
    notes: str = ""


# Simple keyword rules that flag artifacts an investigator should look at first.
# (category, words to look for in the description / type / extra fields)
NOTABLE_RULES: list[tuple[str, tuple[str, ...]]] = [
    ("Anti-forensics", ("log cleared", "(1102)", "history -c", "sdelete", "vacuum",
                        "file deleted", "rm /")),
    ("Removable media", ("usb device", "removable")),
    ("Data transfer", ("scp ", "scp-received", "upload", "tar czf", "robocopy", "downloaded", "sent the files")),
    ("Persistence", ("service installed", "(7045)", "login item")),
    ("Authentication", ("logon failure", "(4625)", "accepted password", "sudo:")),
    ("Communication", ("sms ", "call to", "call from")),
    ("Suspicious file", ("high entropy",)),
]


def classify(a: Artifact) -> list[str]:
    """Return the notable categories this artifact falls into (empty if none)."""
    text = " ".join([a.description, a.artifact_type.value,
                     json.dumps(a.extra, default=str)]).lower()
    return [cat for cat, words in NOTABLE_RULES if any(w in text for w in words)]


@dataclass
class ReportData:
    case: CaseInfo
    artifacts: list[Artifact]
    evidence: list[dict[str, Any]] = field(default_factory=list)
    custody: list[dict[str, Any]] = field(default_factory=list)
    filters: list[str] = field(default_factory=list)
    total_artifacts: int | None = None  # before filtering; defaults to len(artifacts)
    generated_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    tool_version: str = __version__

    def __post_init__(self) -> None:
        if self.total_artifacts is None:
            self.total_artifacts = len(self.artifacts)

    @property
    def report_id(self) -> str:
        return f"UEA-RPT-{self.generated_at:%Y%m%d-%H%M%S}"

    @property
    def flags(self) -> dict[str, list[str]]:
        """artifact_id -> notable categories, for every flagged artifact."""
        out = {}
        for a in self.artifacts:
            cats = classify(a)
            if cats:
                out[a.artifact_id] = cats
        return out

    @property
    def stats(self) -> dict[str, Any]:
        arts = self.artifacts
        return {
            "by_platform": Counter(a.source.value for a in arts).most_common(),
            "by_type": Counter(a.artifact_type.value for a in arts).most_common(),
            "by_evidence": Counter(a.evidence_id for a in arts).most_common(),
            "users": sorted({a.user for a in arts if a.user}),
            "first": min((a.timestamp for a in arts), default=None),
            "last": max((a.timestamp for a in arts), default=None),
        }


def load_case_tables(db) -> tuple[list[dict], list[dict]]:
    """Read the evidence and chain-of-custody tables from a ``CaseDB``."""
    evidence = [dict(r) for r in db.conn.execute("SELECT * FROM evidence ORDER BY added_at")]
    custody = [dict(r) for r in db.conn.execute("SELECT * FROM custody_log ORDER BY at, id")]
    return evidence, custody


def build_report(case: CaseInfo, artifacts: list[Artifact], db=None,
                 filters: list[str] | None = None,
                 total_artifacts: int | None = None) -> ReportData:
    evidence, custody = load_case_tables(db) if db is not None else ([], [])
    return ReportData(case=case, artifacts=list(artifacts), evidence=evidence,
                      custody=custody, filters=list(filters or []),
                      total_artifacts=total_artifacts)


# --------------------------------------------------------------------------- HTML

def _fmt_ts(value: Any) -> str:
    if value is None or value == "":
        return ""
    if isinstance(value, str):
        try:
            value = datetime.fromisoformat(value)
        except ValueError:
            return value
    if value.tzinfo is not None:
        value = value.astimezone(timezone.utc)
    return value.strftime("%Y-%m-%d %H:%M:%S UTC")


def _fmt_extra(extra: dict[str, Any]) -> str:
    def val(v: Any) -> str:
        return v if isinstance(v, str) else json.dumps(v, default=str, ensure_ascii=False)
    return "; ".join(f"{k}={val(v)}" for k, v in (extra or {}).items())


def render_html(data: ReportData, pdf: bool = False) -> str:
    """Render the report. ``pdf=True`` produces simpler markup that Qt can print."""
    from jinja2 import Environment, FileSystemLoader, select_autoescape

    env = Environment(loader=FileSystemLoader(TEMPLATE_DIR),
                      autoescape=select_autoescape(["html", "j2"]),
                      trim_blocks=True, lstrip_blocks=True)
    env.filters["ts"] = _fmt_ts
    env.filters["extra"] = _fmt_extra
    flags = data.flags
    notable = [(a, flags[a.artifact_id]) for a in data.artifacts if a.artifact_id in flags]
    by_category = Counter(c for cats in flags.values() for c in cats).most_common()
    return env.get_template(TEMPLATE_NAME).render(
        d=data, case=data.case, stats=data.stats, pdf=pdf, flags=flags,
        notable=notable, by_category=by_category, host=platform.node(),
    )


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def write_html(data: ReportData, path: str | Path) -> str:
    """Write the HTML report; returns its SHA-256 (log it in the custody log)."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_html(data), encoding="utf-8")
    return _sha256(path)


# --------------------------------------------------------------------------- PDF

_qt_app = None  # keep a reference when we create a headless app ourselves


def _ensure_qt_app():
    global _qt_app
    from PySide6.QtGui import QGuiApplication

    app = QGuiApplication.instance()
    if app is None:
        if not os.environ.get("DISPLAY") and not os.environ.get("WAYLAND_DISPLAY") \
                and platform.system() == "Linux":
            os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        _qt_app = app = QGuiApplication([])
    return app


def write_pdf(data: ReportData, path: str | Path) -> str:
    """Print the report to PDF (A4 landscape) with Qt; returns the file's SHA-256."""
    _ensure_qt_app()
    from PySide6.QtCore import QMarginsF
    from PySide6.QtGui import QPageLayout, QPageSize, QPdfWriter, QTextDocument

    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)

    writer = QPdfWriter(str(path))
    writer.setTitle(f"Forensic report {data.case.case_number}".strip())
    writer.setCreator(f"Unified Evidence Analyzer {data.tool_version}")
    writer.setResolution(300)
    writer.setPageLayout(QPageLayout(
        QPageSize(QPageSize.PageSizeId.A4), QPageLayout.Orientation.Landscape,
        QMarginsF(12, 12, 12, 12), QPageLayout.Unit.Millimeter,
    ))

    doc = QTextDocument()
    doc.setDocumentMargin(0)
    doc.setHtml(render_html(data, pdf=True))
    doc.print_(writer)
    del writer  # flush and close the file
    return _sha256(path)