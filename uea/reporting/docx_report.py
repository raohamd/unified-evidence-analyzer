"""Word (.docx) version of the forensic report, for reviewers who want to edit or comment.

    from uea.reporting.docx_report import write_docx
    sha = write_docx(data, "reports_out/case.docx")   # data from report.build_report()

Needs ``pip install python-docx``. The content follows the HTML report: summary,
conclusions, scope, evidence, ATT&CK narrative, findings, IOCs, graph links, anomalies,
bookmarks, timeline (flagged and bookmarked events), custody, declaration, appendices.
"""

from __future__ import annotations

import hashlib
from collections import Counter
from pathlib import Path

from uea.reporting.analysis import GLOSSARY, categories, kill_chain
from uea.reporting.graph import build_graph
from uea.reporting.integrity import write_sidecar
from uea.reporting.intel import correlate, detect_anomalies, extract_iocs
from uea.reporting.narrative import CAVEAT, build_narrative
from uea.reporting.report import ReportData, _fmt_ts

NAVY = (0x0F, 0x2A, 0x44)
RED = (0x9B, 0x1C, 0x1C)
MAX_TIMELINE_ROWS = 2000  # Word gets very slow with huge tables


def _rgb(doc_color):
    from docx.shared import RGBColor

    return RGBColor(*doc_color)


def _table(doc, header: list[str], rows: list[list[str]], widths: list[float] | None = None):
    from docx.shared import Cm, Pt

    t = doc.add_table(rows=1, cols=len(header))
    t.style = "Light Grid Accent 1"
    for cell, text in zip(t.rows[0].cells, header, strict=True):
        cell.text = ""
        run = cell.paragraphs[0].add_run(text)
        run.bold = True
    for r in rows:
        cells = t.add_row().cells
        for cell, text in zip(cells, r, strict=False):
            cell.text = str(text if text is not None else "")
    for row in t.rows:
        for cell in row.cells:
            for par in cell.paragraphs:
                for run in par.runs:
                    run.font.size = Pt(8.5)
    if widths:  # Word uses the cell widths, LibreOffice the column widths: set both
        t.autofit = False
        for col, w in zip(t.columns, widths, strict=False):
            col.width = Cm(w)
        for row in t.rows:
            for cell, w in zip(row.cells, widths, strict=False):
                cell.width = Cm(w)
    return t


def _heading(doc, number: str, title: str) -> None:
    h = doc.add_heading(f"{number}  {title}", level=1)
    for run in h.runs:
        run.font.color.rgb = _rgb(NAVY)


def write_docx(data: ReportData, path: str | Path) -> str:
    """Write the report as .docx plus ``<file>.sha256``; returns the SHA-256."""
    from docx import Document
    from docx.enum.section import WD_ORIENT
    from docx.enum.text import WD_ALIGN_PARAGRAPH
    from docx.shared import Cm, Pt

    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    case, stats = data.case, data.stats
    flags = data.flags
    iocs = extract_iocs(data.artifacts)
    linked = correlate(data.artifacts, iocs)
    anomalies = detect_anomalies(data.artifacts, data.work_hours)
    chain = kill_chain(data.artifacts, flags)
    by_id = {a.artifact_id: a for a in data.artifacts}

    doc = Document()
    sec = doc.sections[0]
    sec.orientation = WD_ORIENT.LANDSCAPE
    sec.page_width, sec.page_height = Cm(29.7), Cm(21.0)
    for side in ("left_margin", "right_margin", "top_margin", "bottom_margin"):
        setattr(sec, side, Cm(1.6))
    normal = doc.styles["Normal"]
    normal.font.name = "Calibri"
    normal.font.size = Pt(10)

    banner = "CONFIDENTIAL – FOR AUTHORISED INVESTIGATIVE USE ONLY"
    for par in (sec.header.paragraphs[0], sec.footer.paragraphs[0]):
        par.text = f"{banner}   ·   {data.report_id}"
        par.alignment = WD_ALIGN_PARAGRAPH.CENTER
        for run in par.runs:
            run.font.size = Pt(8)
            run.font.color.rgb = _rgb(RED)

    # ---------------------------------------------------------------- title
    p = doc.add_paragraph(case.organisation or "Digital Forensics Unit")
    p.runs[0].font.color.rgb = _rgb((0x5B, 0x64, 0x70))
    title = doc.add_heading("Digital Forensic Examination Report", level=0)
    for run in title.runs:
        run.font.color.rgb = _rgb(NAVY)
    doc.add_paragraph(case.case_name or "Untitled case").runs[0].bold = True
    _table(doc, ["Report No.", "Case No.", "Examiner", "Date issued"],
           [[data.report_id, case.case_number or "-", case.examiner or "-",
             _fmt_ts(data.generated_at)]])

    if data.filters:
        p = doc.add_paragraph()
        r = p.add_run(f"Partial report: {len(data.artifacts)} of {data.total_artifacts} "
                      f"artifacts, filters applied: {'; '.join(data.filters)}.")
        r.bold = True
        r.font.color.rgb = _rgb(RED)

    # ---------------------------------------------------------------- 1 summary
    n = iter(range(1, 100))
    _heading(doc, f"{next(n)}.", "Executive summary")
    by_cat = Counter(c for found in flags.values() for c in categories(found)).most_common()
    techniques = {f.technique for found in flags.values() for f in found if f.technique}
    platforms = ", ".join(p for p, _ in stats["by_platform"]) or "no sources"
    doc.add_paragraph(
        f"This report sets out the results of the examination of {len(data.evidence)} "
        f"evidence item(s) in case {case.case_number or '-'}. Analysis recovered "
        f"{len(data.artifacts)} artifacts from {platforms}, dated between "
        f"{_fmt_ts(stats['first']) or '-'} and {_fmt_ts(stats['last']) or '-'}. "
        f"Account(s) observed: {', '.join(stats['users']) or 'none'}.")
    doc.add_paragraph(
        f"{len(flags)} artifact(s) were flagged for examiner attention"
        + (" (" + ", ".join(f"{c.lower()}: {k}" for c, k in by_cat) + ")" if by_cat else "")
        + f", mapping to {len(techniques)} MITRE ATT&CK technique(s) across {len(chain)} "
          f"tactic(s)"
        + (" (" + " → ".join(s.tactic for s in chain) + ")" if chain else "")
        + f". {len(iocs)} indicator(s) of compromise were extracted; "
          f"{len([i for i in linked if i.kind != 'account'])} of them appear on more "
          f"than one device. "
          f"{len(anomalies)} event(s) show anomalies. The examiner bookmarked "
          f"{len(data.bookmarks)} item(s).")

    # ---------------------------------------------------------------- plain English
    _heading(doc, f"{next(n)}.", "Case summary in plain English")
    for heading, text in build_narrative(data, flags):
        p = doc.add_paragraph()
        p.add_run(f"{heading}. ").bold = True
        p.add_run(text)
    doc.add_paragraph(CAVEAT).runs[0].italic = True

    # ---------------------------------------------------------------- 2 conclusions
    _heading(doc, f"{next(n)}.", "Examiner's conclusions")
    if data.conclusions:
        for heading, text in data.conclusions:
            doc.add_heading(heading, level=2)
            for line in text.splitlines():
                doc.add_paragraph(line)
    else:
        doc.add_paragraph("The examiner has not recorded conclusions for this case.")

    # ---------------------------------------------------------------- 3 scope
    _heading(doc, f"{next(n)}.", "Case details, scope and methodology")
    _table(doc, ["Item", "Value"], [
        ["Case number", case.case_number or "-"], ["Case title", case.case_name or "-"],
        ["Examiner", case.examiner or "-"], ["Organisation", case.organisation or "-"],
        ["Case notes", case.notes or "-"],
        ["Analysis tool", f"Unified Evidence Analyzer {data.tool_version}"],
    ], [5, 20])
    doc.add_paragraph(
        "Each evidence item was registered and hashed (MD5, SHA-1, SHA-256) on intake and "
        "processed read-only. All timestamps are normalised to UTC. Flagged findings come "
        f"from {'; '.join(data.detection_sources)}; they are leads for review, not "
        "conclusions.")

    # ---------------------------------------------------------------- 4 evidence
    _heading(doc, f"{next(n)}.", "Evidence items and integrity")
    if data.evidence:
        rows = []
        for e in data.evidence:
            status = {"verified": "Verified (SHA-256 matches)", "mismatch": "MISMATCH",
                      "missing": "Not available to re-verify"}.get(e.get("verify"),
                                                                   "Not re-verified")
            rows.append([e["evidence_id"], e.get("path") or "", e.get("kind") or "",
                         _fmt_ts(e.get("added_at")),
                         f"MD5 {e.get('md5') or '-'}\nSHA-1 {e.get('sha1') or '-'}\n"
                         f"SHA-256 {e.get('sha256') or '-'}", status])
        _table(doc, ["Exhibit", "Source", "Type", "Registered (UTC)", "Hashes", "Integrity"],
               rows, [1.8, 6, 2, 3.5, 9.5, 3.7])
    else:
        doc.add_paragraph("No evidence items recorded.")
    if data.parser_issues:
        doc.add_paragraph("Parser problems. Some evidence could not be read completely, so "
                          "events from the files below may be missing from this report.")
        _table(doc, ["Exhibit", "Parser", "Problem"],
               [[r["evidence_id"], r["parser"],
                 "\n".join(([f"Failed: {r['error']}"] if r["error"] else []) + r["warnings"])]
                for r in data.parser_issues], [1.8, 7, 17.7])

    # ---------------------------------------------------------------- 5 narrative
    _heading(doc, f"{next(n)}.", "Attack narrative (MITRE ATT&CK kill chain)")
    if chain:
        _table(doc, ["Tactic", "First seen (UTC)", "Last seen (UTC)", "Techniques", "Events"],
               [[s.tactic, _fmt_ts(s.first_seen), _fmt_ts(s.last_seen),
                 "\n".join(f"{t} {name or ''}" for t, name in s.techniques.items()),
                 str(len(s.artifacts))] for s in chain], [4, 4, 4, 11, 2])
    else:
        doc.add_paragraph("No ATT&CK techniques were mapped.")

    # ---------------------------------------------------------------- 6 findings
    _heading(doc, f"{next(n)}.", "Key findings")
    notable = [a for a in data.artifacts if a.artifact_id in flags]
    if notable:
        _table(doc, ["Time (UTC)", "Category", "ATT&CK", "Event", "Exhibit"],
               [[_fmt_ts(a.timestamp), ", ".join(categories(flags[a.artifact_id])),
                 "\n".join(f.technique for f in flags[a.artifact_id] if f.technique),
                 a.description + "".join(f"\n[{f.category}: {f.rule}]"
                                         for f in flags[a.artifact_id] if f.rule),
                 a.evidence_id] for a in notable], [3.6, 3.5, 2.4, 14, 1.8])
    else:
        doc.add_paragraph("No artifacts were flagged.")

    # ---------------------------------------------------------------- 7 IOCs
    _heading(doc, f"{next(n)}.", "Indicators of compromise (IOCs)")
    if iocs:
        _table(doc, ["Type", "Value", "Events", "Exhibits", "Platforms", "First seen (UTC)"],
               [[i.label, i.display, str(i.count), ", ".join(sorted(i.evidence_ids)),
                 ", ".join(sorted(i.platforms)), _fmt_ts(i.first_seen)] for i in iocs],
               [3.5, 8, 1.5, 3.5, 4, 4])
    else:
        doc.add_paragraph("No indicators found.")

    # ---------------------------------------------------------------- 8 correlation
    _heading(doc, f"{next(n)}.", "Cross-device correlation and relationship graph")
    graph = build_graph(data.artifacts, data.evidence, iocs)
    if linked:
        doc.add_paragraph("Values that appear on more than one device or platform:")
        _table(doc, ["Type", "Value", "Exhibits", "Events"],
               [[i.label, i.display, ", ".join(sorted(i.evidence_ids)), str(i.count)]
                for i in linked])
    if not graph.empty:
        doc.add_paragraph("Links between accounts, evidence items and indicators:")
        _table(doc, ["From", "To", "Events"],
               [[a, b, str(k)] for a, b, k in graph.rows()], [9, 12, 2])
    if not linked and graph.empty:
        doc.add_paragraph("No values were found on more than one device.")

    # ---------------------------------------------------------------- 9 anomalies
    _heading(doc, f"{next(n)}.", "Anomalies")
    doc.add_paragraph(f"Working hours assumed: {data.work_hours.describe()}.")
    if anomalies:
        rows = sorted(((by_id[k], v) for k, v in anomalies.items()),
                      key=lambda r: r[0].timestamp)
        _table(doc, ["Time (UTC)", "Event", "Anomaly", "Exhibit"],
               [[_fmt_ts(a.timestamp), a.description, "\n".join(v), a.evidence_id]
                for a, v in rows], [3.6, 12, 7, 1.8])
    else:
        doc.add_paragraph("No anomalies detected.")

    # ---------------------------------------------------------------- 10 bookmarks
    _heading(doc, f"{next(n)}.", "Examiner bookmarks and notes")
    marked = [(a, data.bookmarks[a.artifact_id]) for a in data.artifacts
              if a.artifact_id in data.bookmarks]
    if marked:
        _table(doc, ["Time (UTC)", "Event", "Note", "Exhibit"],
               [[_fmt_ts(a.timestamp), a.description, bm.get("note") or "(no note)",
                 a.evidence_id] for a, bm in marked], [3.6, 11, 9, 1.8])
    else:
        doc.add_paragraph("No artifacts were bookmarked.")

    # ---------------------------------------------------------------- 11 timeline
    _heading(doc, f"{next(n)}.", "Timeline of flagged and bookmarked events")
    rows = [a for a in data.artifacts
            if a.artifact_id in flags or a.artifact_id in data.bookmarks]
    doc.add_paragraph(f"{len(rows)} of {len(data.artifacts)} events are listed here; the "
                      "complete timeline is in the HTML/PDF report and the CSV export.")
    if rows:
        _table(doc, ["Time (UTC)", "Source", "Event", "User", "Exhibit"],
               [[_fmt_ts(a.timestamp), f"{a.source.value} · {a.artifact_type.value}",
                 a.description, a.user or "", a.evidence_id]
                for a in rows[:MAX_TIMELINE_ROWS]], [3.6, 4, 12.5, 2.5, 1.8])

    # ---------------------------------------------------------------- 12 custody
    _heading(doc, f"{next(n)}.", "Chain of custody")
    if data.custody:
        _table(doc, ["Date / time (UTC)", "Action", "Exhibit", "By", "Remarks"],
               [[_fmt_ts(c.get("at")), c.get("action") or "", c.get("evidence_id") or "-",
                 c.get("examiner") or "-", c.get("notes") or ""] for c in data.custody],
               [3.8, 5, 2, 2.5, 11.2])
    else:
        doc.add_paragraph("No custody entries recorded.")

    # ---------------------------------------------------------------- 13 declaration
    _heading(doc, f"{next(n)}.", "Examiner's declaration and report verification")
    doc.add_paragraph(
        "I declare that the examination described in this report was carried out by me or "
        "under my supervision, that the evidence was handled in line with the chain of "
        "custody above, and that the findings are a true and accurate record of the data "
        "recovered, to the best of my knowledge.")
    _table(doc, ["Examiner", "Reviewed by"],
           [[f"{case.examiner or ''}\n\nSignature: ____________________\nDate: __________",
             "\n\nSignature: ____________________\nDate: __________"]], [12.5, 12.5])
    p = doc.add_paragraph("Data fingerprint (SHA-256 of all evidence hashes and the "
                          f"{len(data.artifacts)} events in this report): ")
    p.add_run(data.fingerprint).font.name = "Consolas"

    # ---------------------------------------------------------------- appendices
    _heading(doc, "A.", "MITRE ATT&CK techniques observed")
    attack = Counter(f for found in flags.values() for f in found if f.technique)
    if attack:
        _table(doc, ["Technique", "Name", "Tactic", "Category", "Artifacts"],
               [[f.technique, f.technique_name or "", f.tactic or "-", f.category, str(k)]
                for f, k in sorted(attack.items(), key=lambda kv: kv[0].technique)])
    else:
        doc.add_paragraph("No techniques mapped.")
    _heading(doc, "B.", "Glossary")
    _table(doc, ["Term", "Meaning"], [[t, x] for t, x in GLOSSARY], [6, 19])
    _heading(doc, "C.", "Examiner activity log")
    if data.audit:
        _table(doc, ["Time (UTC)", "Examiner", "Action", "Details"],
               [[_fmt_ts(e.get("at")), e.get("examiner") or "-", e.get("action") or "",
                 e.get("details") or ""] for e in data.audit])
    else:
        doc.add_paragraph("No examiner actions recorded.")

    doc.core_properties.title = f"Forensic report {data.report_id}"
    doc.core_properties.author = case.examiner or "Unified Evidence Analyzer"
    doc.core_properties.subject = case.case_name or ""
    doc.save(str(path))
    sha = hashlib.sha256(path.read_bytes()).hexdigest()
    write_sidecar(path, sha)
    return sha
