"""Entry point: python -m uea

Two interfaces share this entry point:

    python -m uea <command> ...         core command line (uea/cli.py), for example
                                        new-case, add-evidence, parse, timeline, verify.
                                        python -m uea commands lists them all.

    python -m uea                       open the GUI
    python -m uea --sample              open the GUI with the fake sample case loaded
    python -m uea --case cases/x.db     open the GUI on a case database
    python -m uea --sample-report reports_out/sample.html   report without the GUI
                                        (also .pdf, .docx, .csv, .json, or a name ending iocs.csv)
    python -m uea --case cases/x.db --import plaso.csv [--evidence-id EV005]
                                        import a Plaso / KAPE CSV timeline into a case
"""

from __future__ import annotations

import argparse
import sys


def _sample_db():
    from uea.core.case_db import CaseDB
    from uea.gui.sample_data import populate_case_db
    from uea.reporting.audit import AuditLog
    from uea.reporting.bookmarks import BookmarkStore, add_demo_bookmarks
    from uea.reporting.notes import CaseNotes, add_demo_notes

    db = CaseDB(":memory:")
    populate_case_db(db)
    store = BookmarkStore(db)
    add_demo_bookmarks(store, db.timeline())
    add_demo_notes(CaseNotes(db))
    audit = AuditLog(db)
    audit.log("Sample case loaded", "29 synthetic events", "Ali")
    audit.log("Bookmark added", "3 demo bookmarks", "Ali")
    audit.log("Conclusions saved", "4 sections", "Ali")
    return db, store


def sample_report(out: str) -> str:
    from uea.gui.sample_data import SAMPLE_CASE
    from uea.reporting.export import write_csv, write_json
    from uea.reporting.intel import extract_iocs, write_iocs_csv
    from uea.reporting.report import CaseInfo, build_report, write_html, write_pdf

    db, store = _sample_db()
    ext = out.lower().rsplit(".", 1)[-1]
    if out.lower().endswith("iocs.csv"):
        return write_iocs_csv(extract_iocs(db.timeline()), out)
    if ext == "csv":
        return write_csv(db.timeline(), out, store.all())
    if ext == "json":
        return write_json(db.timeline(), out, store.all())
    data = build_report(CaseInfo(**SAMPLE_CASE), db.timeline(), db=db, verify_hashes=True)
    if ext == "pdf":
        return write_pdf(data, out)
    if ext == "docx":
        from uea.reporting.docx_report import write_docx
        return write_docx(data, out)
    return write_html(data, out)


def import_csv(case_path: str, csv_path: str, evidence_id: str | None) -> int:
    from uea.core.case_db import CaseDB
    from uea.importers.case_import import register_import
    from uea.importers.timeline_csv import import_timeline_csv

    db = CaseDB(case_path)
    result = import_timeline_csv(csv_path, evidence_id or "EV-TMP")
    ev_id = register_import(db, csv_path, result, evidence_id)
    print(f"{result.summary()}\nAdded to {case_path} as {ev_id}")
    for err in result.errors:
        print("  warning:", err)
    db.close()
    return 0


def _cli_commands() -> set[str]:
    from uea.cli import build_parser

    sub = next(a for a in build_parser()._actions if isinstance(a, argparse._SubParsersAction))
    return set(sub.choices)


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else list(argv)
    if argv and argv[0] == "commands":
        from uea.cli import main as cli_main
        return cli_main(["--help"])
    if argv and (argv[0] in _cli_commands() or argv[0] == "--version"):
        from uea.cli import main as cli_main
        return cli_main(argv)

    p = argparse.ArgumentParser(
        prog="uea", description="Unified Evidence Analyzer",
        epilog="Case commands (new-case, add-evidence, parse, timeline, verify, ...): "
               "run 'python -m uea commands' to list them.")
    p.add_argument("--case", help="open this case database")
    p.add_argument("--sample", action="store_true", help="load the fake sample case")
    p.add_argument("--sample-report", metavar="PATH",
                   help="write the sample report to PATH "
                        "(.html, .pdf, .docx, .csv, .json, *iocs.csv)")
    p.add_argument("--import", dest="import_csv", metavar="CSV",
                   help="import a Plaso / KAPE CSV timeline into --case")
    p.add_argument("--evidence-id", help="evidence ID for --import (default: next free)")
    args = p.parse_args(argv)

    if args.sample_report:
        sha = sample_report(args.sample_report)
        print(f"Wrote {args.sample_report}\nSHA-256 {sha}")
        return 0
    if args.import_csv:
        if not args.case:
            p.error("--import needs --case cases/<name>.db")
        return import_csv(args.case, args.import_csv, args.evidence_id)

    from uea.gui.app import run
    return run(case_path=args.case, sample=args.sample)


if __name__ == "__main__":
    sys.exit(main())
