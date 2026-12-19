"""HTML and PDF report generation (owner: Ali).

Typical use:

    from uea.reporting.report import CaseInfo, build_report, write_html, write_pdf
    data = build_report(CaseInfo(case_number="2024-01", examiner="Ali"),
                        db.timeline(), db=db, verify_hashes=True)
    sha = write_html(data, "reports_out/case.html")   # returns SHA-256 of the file
    sha = write_pdf(data, "reports_out/case.pdf")      # needs PySide6
    sha = write_docx(data, "reports_out/case.docx")    # see docx_report.py

HTML uses Jinja2 only. PDF is printed with Qt (QTextDocument + QPdfWriter), which numbers
the pages automatically.
"""

from __future__ import annotations

import hashlib
import json
import os
import platform
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from uea import __version__
from uea.core.artifact import Artifact
from uea.core.hashing import hash_evidence
from uea.reporting import sigma
from uea.reporting.analysis import (
    CATEGORY_COLORS,
    GLOSSARY,
    TACTIC_ORDER,
    Bucket,
    Finding,
    activity_buckets,
    categories,
    classify,
    kill_chain,
)
from uea.reporting.audit import AuditLog
from uea.reporting.bookmarks import BookmarkStore
from uea.reporting.graph import build_graph, graph_svg
from uea.reporting.hashsets import HashSetStore
from uea.reporting.integrity import data_fingerprint, qr_svg, write_sidecar
from uea.reporting.intel import WorkHours, correlate, detect_anomalies, extract_iocs
from uea.reporting.narrative import CAVEAT, build_narrative
from uea.reporting.notes import CaseNotes

TEMPLATE_DIR = Path(__file__).parent / "templates"
TEMPLATE_NAME = "report.html.j2"


@dataclass
class CaseInfo:
    case_number: str = ""
    case_name: str = ""
    examiner: str = ""
    organisation: str = ""
    notes: str = ""


@dataclass
class ReportData:
    case: CaseInfo
    artifacts: list[Artifact]
    evidence: list[dict[str, Any]] = field(default_factory=list)
    custody: list[dict[str, Any]] = field(default_factory=list)
    parser_issues: list[dict[str, Any]] = field(default_factory=list)  # failed or warned runs
    bookmarks: dict[str, dict] = field(default_factory=dict)
    audit: list[dict] = field(default_factory=list)
    conclusions: list[tuple[str, str]] = field(default_factory=list)  # (heading, text)
    hash_sets: list[tuple[str, str, int]] = field(default_factory=list)  # (name, kind, n)
    work_hours: WorkHours = field(default_factory=WorkHours)
    filters: list[str] = field(default_factory=list)
    total_artifacts: int | None = None  # before filtering; defaults to len(artifacts)
    hashes_verified: bool = False
    generated_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    tool_version: str = __version__

    def __post_init__(self) -> None:
        if self.total_artifacts is None:
            self.total_artifacts = len(self.artifacts)

    @property
    def report_id(self) -> str:
        return f"UEA-RPT-{self.generated_at:%Y%m%d-%H%M%S}"

    @property
    def fingerprint(self) -> str:
        """SHA-256 over the evidence hashes and all artifacts in this report."""
        return data_fingerprint(self.artifacts, self.evidence)

    @property
    def flags(self) -> dict[str, list[Finding]]:
        """artifact_id -> findings, for every flagged artifact."""
        out = {}
        for a in self.artifacts:
            found = classify(a)
            if found:
                out[a.artifact_id] = found
        return out

    @property
    def detection_sources(self) -> list[str]:
        """What produced the flagged findings (printed in the methodology section)."""
        out = ["built-in keyword rules mapped to MITRE ATT&CK"]
        n = len(sigma.rules())
        if n:
            out.append(f"{n} Sigma rule(s)")
        if self.hash_sets:
            out.append("hash sets: " + ", ".join(f"{name} ({kind}, {count} hashes)"
                                                 for name, kind, count in self.hash_sets))
        if any(a.extra.get("yara") for a in self.artifacts):
            out.append("YARA scan results")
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


def verify_evidence(evidence: list[dict],
                    progress: Callable[[int, str], None] | None = None) -> None:
    """Re-hash each evidence item and store the result in e["verify"].

    Uses the same hashing as ``uea verify`` (``hash_evidence``), so folders, split E01 sets
    and single files are all checked. "verified": SHA-256 matches the intake hash;
    "mismatch": it does not; "missing": the evidence can't be found from this computer
    (or no intake hash was recorded, as for imported CSV timelines).
    """
    for n, e in enumerate(evidence):
        raw = e.get("path") or ""
        p = Path(raw)
        if not raw or not e.get("sha256") or not p.exists():
            e["verify"], e["verify_hash"] = "missing", None
            continue
        if progress:
            progress(int(100 * n / len(evidence)),
                     f"Re-hashing {e.get('evidence_id', '')} ({n + 1} of {len(evidence)}) "
                     "to check it is unchanged. Big disk images take a few minutes.")
        now = hash_evidence(p, ("sha256",))["sha256"]
        e["verify_hash"] = now
        e["verify"] = "verified" if now == (e.get("sha256") or "").lower() else "mismatch"


def build_report(case: CaseInfo, artifacts: list[Artifact], db=None,
                 filters: list[str] | None = None, total_artifacts: int | None = None,
                 verify_hashes: bool = False, bookmarks: dict | None = None,
                 work_hours: WorkHours | None = None,
                 progress: Callable[[int, str], None] | None = None) -> ReportData:
    evidence, custody = load_case_tables(db) if db is not None else ([], [])
    parser_issues = db.parser_issues() if db is not None and hasattr(db, "parser_issues") else []
    if bookmarks is None:
        bookmarks = BookmarkStore(db).all() if db is not None else {}
    audit = AuditLog(db).entries() if db is not None else []
    conclusions = CaseNotes(db).for_report() if db is not None else []
    hash_sets: list[tuple[str, str, int]] = []
    artifacts = list(artifacts)
    if db is not None:
        store = HashSetStore(db)
        hash_sets = store.sets()
        store.tag(artifacts)
    if verify_hashes:
        verify_evidence(evidence, progress)
    return ReportData(case=case, artifacts=artifacts, evidence=evidence,
                      custody=custody, parser_issues=parser_issues, bookmarks=bookmarks,
                      audit=audit,
                      conclusions=conclusions, hash_sets=hash_sets,
                      work_hours=work_hours or WorkHours(), filters=list(filters or []),
                      total_artifacts=total_artifacts, hashes_verified=verify_hashes)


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


def _nl2br(text: str):
    from markupsafe import Markup, escape

    return Markup("<br>").join(escape(line) for line in str(text or "").splitlines())


def activity_svg(buckets: list[Bucket], width: int = 1020, height: int = 150) -> str:
    """Bar chart of events per time bucket (flagged part in red) as inline SVG."""
    if not buckets:
        return ""
    top, bottom, left = 10, 30, 30
    ph, pw = height - top - bottom, width - left - 10
    peak = max(b.total for b in buckets) or 1
    bw = pw / len(buckets)
    out = [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" '
           f'width="100%" role="img" aria-label="Events over time" '
           f'font-family="Segoe UI, Arial, sans-serif" font-size="11">']
    for frac in (0.5, 1.0):
        y = top + ph - frac * ph
        out.append(f'<line x1="{left}" x2="{width - 10}" y1="{y:.1f}" y2="{y:.1f}" '
                   f'stroke="#e3e7ec"/><text x="{left - 6}" y="{y + 4:.1f}" '
                   f'text-anchor="end" fill="#5b6470">{peak * frac:g}</text>')
    last_day = None
    for i, b in enumerate(buckets):
        x = left + i * bw + 1
        w = max(bw - 2, 1)
        h_all = ph * b.total / peak
        h_flag = ph * b.flagged / peak
        tip = (f"{b.start:%Y-%m-%d %H:%M} to {b.end:%H:%M} UTC: {b.total} events, "
               f"{b.flagged} flagged")
        out.append(f'<g><title>{tip}</title>'
                   f'<rect x="{x:.1f}" y="{top + ph - h_all:.1f}" width="{w:.1f}" '
                   f'height="{h_all - h_flag:.1f}" fill="#0f2a44"/>'
                   f'<rect x="{x:.1f}" y="{top + ph - h_flag:.1f}" width="{w:.1f}" '
                   f'height="{h_flag:.1f}" fill="#9b1c1c"/></g>')
        if b.start.date() != last_day:
            last_day = b.start.date()
            out.append(f'<line x1="{x - 1:.1f}" x2="{x - 1:.1f}" y1="{top + ph}" '
                       f'y2="{top + ph + 6}" stroke="#5b6470"/>'
                       f'<text x="{x:.1f}" y="{height - 8}" fill="#5b6470">'
                       f'{b.start:%d %b %Y}</text>')
    out.append(f'<line x1="{left}" x2="{width - 10}" y1="{top + ph}" y2="{top + ph}" '
               f'stroke="#5b6470"/></svg>')
    return "".join(out)


def render_html(data: ReportData, pdf: bool = False) -> str:
    """Render the report. ``pdf=True`` produces simpler markup that Qt can print."""
    from jinja2 import Environment, FileSystemLoader, select_autoescape
    from markupsafe import Markup

    env = Environment(loader=FileSystemLoader(TEMPLATE_DIR),
                      autoescape=select_autoescape(["html", "j2"]),
                      trim_blocks=True, lstrip_blocks=True)
    env.filters["ts"] = _fmt_ts
    env.filters["extra"] = _fmt_extra
    env.filters["cats"] = categories
    env.filters["nl2br"] = _nl2br

    flags = data.flags
    notable = [(a, flags[a.artifact_id]) for a in data.artifacts if a.artifact_id in flags]
    by_category = Counter(c for found in flags.values() for c in categories(found)).most_common()
    techniques = Counter(f for found in flags.values() for f in found if f.technique)
    attack = sorted(techniques.items(), key=lambda kv: kv[0].technique)
    bookmarked = [(a, data.bookmarks[a.artifact_id]) for a in data.artifacts
                  if a.artifact_id in data.bookmarks]
    buckets, bucket_label = activity_buckets(data.artifacts, flags.keys())
    busiest = max(buckets, key=lambda b: b.total) if buckets else None

    by_id = {a.artifact_id: a for a in data.artifacts}
    chain = kill_chain(data.artifacts, flags)
    observed: dict[str, dict[str, tuple[str, int]]] = {t: {} for t in TACTIC_ORDER}
    for f, n in attack:
        if f.tactic in observed:
            observed[f.tactic][f.technique] = (f.technique_name, n)
    iocs = extract_iocs(data.artifacts)
    linked = [(i, [by_id[x] for x in i.artifact_ids]) for i in correlate(data.artifacts, iocs)
              if i.kind != "account"]
    accounts_linked = [i for i in correlate(data.artifacts, iocs) if i.kind == "account"]
    anomalies = detect_anomalies(data.artifacts, data.work_hours)
    anomaly_rows = [(by_id[k], v) for k, v in anomalies.items()]
    anomaly_rows.sort(key=lambda r: r[0].timestamp)
    graph = build_graph(data.artifacts, data.evidence, iocs)
    fingerprint = data.fingerprint
    qr = "" if pdf else qr_svg(f"UEA report {data.report_id}\nCase {data.case.case_number}\n"
                              f"Data SHA-256 {fingerprint}")

    return env.get_template(TEMPLATE_NAME).render(
        d=data, case=data.case, stats=data.stats, pdf=pdf, flags=flags, notable=notable,
        by_category=by_category, attack=attack, bookmarked=bookmarked,
        chart=Markup(activity_svg(buckets)), buckets=buckets, bucket_label=bucket_label,
        busiest=busiest, glossary=GLOSSARY, tagc=CATEGORY_COLORS, host=platform.node(),
        chain=chain, tactics=TACTIC_ORDER, observed=observed, iocs=iocs, linked=linked,
        accounts_linked=accounts_linked, anomalies=anomalies, anomaly_rows=anomaly_rows,
        fingerprint=fingerprint, qr=Markup(qr), graph=graph,
        graph_svg=Markup("" if pdf else graph_svg(graph)),
        story=build_narrative(data, flags), story_caveat=CAVEAT,
    )


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def write_html(data: ReportData, path: str | Path) -> str:
    """Write the HTML report and ``<file>.sha256``; returns the SHA-256."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_html(data), encoding="utf-8")
    sha = _sha256(path)
    write_sidecar(path, sha)
    return sha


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
    """Print the report to PDF (A4 landscape) and ``<file>.sha256``; returns the SHA-256.

    Qt adds a page number at the bottom of every page.
    """
    _ensure_qt_app()
    from PySide6.QtCore import QMarginsF
    from PySide6.QtGui import QPageLayout, QPageSize, QPdfWriter, QTextDocument

    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)

    writer = QPdfWriter(str(path))
    writer.setTitle(f"Forensic report {data.report_id}")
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
    sha = _sha256(path)
    write_sidecar(path, sha)
    return sha
