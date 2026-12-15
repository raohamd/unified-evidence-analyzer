"""Entry point: python -m uea

    python -m uea                       open the GUI
    python -m uea --sample              open the GUI with the fake sample case loaded
    python -m uea --case cases/x.db     open the GUI on a case database
    python -m uea --sample-report reports_out/sample.html   report without the GUI
                                        (also .pdf, .csv, .json, or a name ending iocs.csv)
"""

from __future__ import annotations

import argparse
import sys


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="uea", description="Unified Evidence Analyzer")
    p.add_argument("--case", help="open this case database")
    p.add_argument("--sample", action="store_true", help="load the fake sample case")
    p.add_argument("--sample-report", metavar="PATH",
                   help="write the sample report to PATH (.html, .pdf, .csv, .json, *iocs.csv)")
    args = p.parse_args(argv)

    if args.sample_report:
        from uea.core.case_db import CaseDB
        from uea.gui.sample_data import SAMPLE_CASE, populate_case_db
        from uea.reporting.audit import AuditLog
        from uea.reporting.bookmarks import BookmarkStore, add_demo_bookmarks
        from uea.reporting.export import write_csv, write_json
        from uea.reporting.intel import extract_iocs, write_iocs_csv
        from uea.reporting.report import CaseInfo, build_report, write_html, write_pdf

        db = CaseDB(":memory:")
        populate_case_db(db)
        store = BookmarkStore(db)
        add_demo_bookmarks(store, db.timeline())
        audit = AuditLog(db)
        audit.log("Sample case loaded", "29 synthetic events", "Ali")
        audit.log("Bookmark added", "3 demo bookmarks", "Ali")
        out = args.sample_report
        ext = out.lower().rsplit(".", 1)[-1]
        if out.lower().endswith("iocs.csv"):
            sha = write_iocs_csv(extract_iocs(db.timeline()), out)
        elif ext == "csv":
            sha = write_csv(db.timeline(), out, store.all())
        elif ext == "json":
            sha = write_json(db.timeline(), out, store.all())
        else:
            data = build_report(CaseInfo(**SAMPLE_CASE), db.timeline(), db=db, verify_hashes=True)
            sha = write_pdf(data, out) if ext == "pdf" else write_html(data, out)
        print(f"Wrote {out}\nSHA-256 {sha}")
        return 0

    from uea.gui.app import run
    return run(case_path=args.case, sample=args.sample)


if __name__ == "__main__":
    sys.exit(main())