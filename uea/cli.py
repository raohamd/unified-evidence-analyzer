"""Command-line interface for the core engine (owner: Hamd).

    python -m uea new-case cases/CASE-001 --name "Laptop theft" --examiner Hamd
    python -m uea inspect evidence/laptop.dd
    python -m uea add-evidence cases/CASE-001 evidence/laptop.dd --label "Suspect laptop"
    python -m uea evidence cases/CASE-001
    python -m uea parsers
    python -m uea parse cases/CASE-001 --all
    python -m uea timeline cases/CASE-001 --source linux --limit 20
    python -m uea stats cases/CASE-001
    python -m uea verify cases/CASE-001
    python -m uea verify-image evidence/laptop.E01
    python -m uea custody cases/CASE-001
    python -m uea export cases/CASE-001 --format csv -o timeline.csv

The GUI (Ali) calls the same ``uea.core.case.Case`` API, so both behave identically.
"""

from __future__ import annotations

import argparse
import os
import re
import sys
from datetime import datetime, timezone

from uea import __version__
from uea.core.case import Case, CaseError
from uea.core.evidence import EvidenceError, open_evidence
from uea.core.runner import discover_parsers

# ---------------------------------------------------------------- output helpers

if os.name == "nt":  # enable ANSI colours in Windows consoles
    os.system("")
_COLOR = sys.stdout.isatty() or bool(os.environ.get("FORCE_COLOR"))


def c(text: str, code: str) -> str:
    return f"\x1b[{code}m{text}\x1b[0m" if _COLOR else text


def ok(t):
    return c(t, "32")


def bad(t):
    return c(t, "31")


def warn(t):
    return c(t, "33")


def dim(t):
    return c(t, "90")


def head(t):
    return c(t, "1;36")


_ANSI = re.compile(r"\x1b\[[0-9;]*m")


def vlen(s: str) -> int:
    return len(_ANSI.sub("", s))


def table(rows: list[list], headers: list[str], max_width: int = 60) -> None:
    def cut(v):
        s = "" if v is None else str(v)
        return s if vlen(s) <= max_width else s[: max_width - 3] + "..."

    cells = [[cut(v) for v in r] for r in rows]
    widths = [max([len(h)] + [vlen(r[i]) for r in cells]) for i, h in enumerate(headers)]
    print("  ".join(c(h, "1") + " " * (w - len(h))
                    for h, w in zip(headers, widths, strict=True)).rstrip())
    print("  ".join("-" * w for w in widths))
    for r in cells:
        print("  ".join(v + " " * (w - vlen(v)) for v, w in zip(r, widths, strict=True)).rstrip())


def human(n: int | None) -> str:
    if n is None:
        return "-"
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024:
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} PB"


def short_ts(iso: str) -> str:
    """'2026-11-21T22:12:00.123+00:00' -> '2026-11-21 22:12:00Z'"""
    return iso[:19].replace("T", " ") + "Z"


def parse_dt(s: str) -> datetime:
    d = datetime.fromisoformat(s)
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


# ---------------------------------------------------------------- commands

def cmd_new_case(a):
    case = Case.create(a.case, a.name, a.examiner, a.number, a.description)
    print(ok("Case created"), f"in {case.folder}")
    for k, v in case.info.items():
        print(f"  {k:<13} {v}")


def cmd_info(a):
    with Case.open(a.case) as case:
        print(head("Case information"))
        for k, v in case.info.items():
            print(f"  {k:<13} {v}")
        print(f"  {'evidence':<13} {len(case.db.list_evidence())} item(s)")
        print(f"  {'artifacts':<13} {case.db.count_artifacts()}")


def cmd_inspect(a):
    with open_evidence(a.path) as ev:
        info = ev.describe()
        print(head(f"Evidence: {a.path}"))
        for k, v in info.items():
            if k != "partitions":
                print(f"  {k:<16} {v}")
        if "partitions" in info:
            print(head("\nPartitions"))
            table([[p["index"], p["start_sector"], p["sectors"], p["description"],
                    p["fs_type"] or "-", p["mount"] or "-"] for p in info["partitions"]],
                  ["#", "start", "sectors", "description", "file system", "mounted at"])
        entries = list(ev.walk(a.dir))
        files = [e for e in entries if not e.is_dir]
        print(head(f"\nFiles under {a.dir}") + dim(f"  ({len(files)} files, "
                                                  f"{len(entries) - len(files)} folders)"))
        rows = [[e.path + ("/" if e.is_dir else "") + (bad(" (deleted)") if e.deleted else ""),
                 "" if e.is_dir else human(e.size),
                 short_ts(e.mtime.isoformat()) if e.mtime else "-", e.inode or "-"]
                for e in entries[: a.limit]]
        table(rows, ["path", "size", "modified (UTC)", "inode"], max_width=70)
        if len(entries) > a.limit:
            print(dim(f"... {len(entries) - a.limit} more (use --limit)"))


def cmd_add_evidence(a):
    with Case.open(a.case) as case:
        print(f"Adding {a.path} ...")
        rec = case.add_evidence(a.path, label=a.label, examiner=a.examiner)
        print(ok(f"Evidence {rec.evidence_id} added") + f"  ({rec.kind}, {human(rec.size_bytes)})")
        print(f"  MD5     {rec.md5}\n  SHA-1   {rec.sha1}\n  SHA-256 {rec.sha256}")


def cmd_evidence(a):
    with Case.open(a.case) as case:
        rows = [[e.evidence_id, e.kind, e.label or "", human(e.size_bytes),
                 short_ts(e.added_at), e.sha256[:16] + "..."] for e in case.db.list_evidence()]
        table(rows, ["id", "kind", "label", "size", "added (UTC)", "sha256"])
        if a.hashes:
            for e in case.db.list_evidence():
                print(f"\n{head(e.evidence_id)} {e.path}\n  MD5     {e.md5}\n"
                      f"  SHA-1   {e.sha1}\n  SHA-256 {e.sha256}")


def cmd_verify(a):
    failed = 0
    with Case.open(a.case) as case:
        ids = [a.evidence_id] if a.evidence_id else [e.evidence_id for e in case.db.list_evidence()]
        for eid in ids:
            res = case.verify_evidence(eid)
            if res.ok:
                print(ok(f"{eid}  PASSED") + f"  sha256 {res.actual['sha256']}")
            else:
                failed += 1
                print(bad(f"{eid}  FAILED") + f"  {', '.join(res.mismatched)} differ")
                for algo in res.mismatched:
                    print(f"    expected {algo} {res.expected[algo]}")
                    print(f"    actual   {algo} {res.actual[algo]}")
    return 1 if failed else 0


def cmd_verify_image(a):
    with open_evidence(a.path) as ev:
        if not getattr(ev, "stored_hashes", None):
            print(bad("No stored hash") + f" in {a.path} (only E01 images carry one)")
            return 1
        actual, failed = ev.media_hashes(), 0
        for algo, expected in ev.stored_hashes.items():
            same = actual[algo] == expected
            failed += not same
            print((ok("MATCH   ") if same else bad("MISMATCH")) + f" {algo:<5} {actual[algo]}"
                  + ("" if same else f"  (stored: {expected})"))
    return 1 if failed else 0


def cmd_parsers(a):
    rows = [[p.module, p.name, bad(p.load_error) if p.load_error else
             ", ".join(p.kinds) if p.kinds else "all"] for p in discover_parsers()]
    table(rows, ["module", "name", "evidence kinds"], max_width=70)


def cmd_parse(a):
    with Case.open(a.case) as case:
        ids = ([e.evidence_id for e in case.db.list_evidence()] if a.all or not a.evidence_id
               else [a.evidence_id])
        for eid in ids:
            rec = case.db.get_evidence(eid)
            print(head(f"{eid}") + f"  {rec.label or rec.path}")

            def show(r):
                status = {"ok": ok, "error": bad}.get(r.status, dim)(r.status.upper().ljust(7))
                print(f"  {status} {r.parser:<45} {len(r.artifacts):>6} artifacts  "
                      f"{r.seconds:6.2f}s" + (f"  {bad(r.error)}" if r.error else "")
                      + (f"  {warn(str(len(r.warnings)) + ' warning(s)')}" if r.warnings else ""))
                for w in r.warnings[:3]:
                    print(dim(f"            ! {w}"))
                if len(r.warnings) > 3:
                    print(dim(f"            ! ... see 'stats' for all {len(r.warnings)}"))

            results = case.run_parsers(eid, only=a.only, on_result=show)
            print(dim(f"  total {sum(len(r.artifacts) for r in results)} artifacts stored"))
        print(ok(f"\nCase now holds {case.db.count_artifacts()} artifacts"))


def _filtered(case, a):
    return case.db.timeline(source=a.source, artifact_type=a.type, evidence_id=a.evidence,
                            start=parse_dt(a.start) if a.start else None,
                            end=parse_dt(a.end) if a.end else None, search=a.search,
                            limit=getattr(a, "limit", None))


def cmd_timeline(a):
    with Case.open(a.case) as case:
        items = _filtered(case, a)
        rows = [[short_ts(x.timestamp.isoformat()), x.evidence_id, x.source.value,
                 x.artifact_type.value, x.timestamp_desc or "", x.description] for x in items]
        table(rows, ["timestamp (UTC)", "ev", "platform", "type", "meaning", "description"],
              max_width=48)
        print(dim(f"{len(items)} event(s) shown"))


def cmd_stats(a):
    with Case.open(a.case) as case:
        rows = [[s["evidence_id"], s["source"], s["artifact_type"], s["n"],
                 short_ts(s["first"]), short_ts(s["last"])] for s in case.db.stats()]
        table(rows, ["ev", "platform", "type", "count", "first (UTC)", "last (UTC)"])
        print(head("\nParser runs"))
        table([[r["id"], r["evidence_id"], r["parser"], r["status"], r["artifact_count"],
                len(r["warnings"]) or ""]
               for r in case.db.parser_runs()],
              ["run", "ev", "parser", "status", "artifacts", "warnings"])
        issues = case.db.parser_issues()
        if issues:
            print(head("\nParser problems (latest run)"))
            for r in issues:
                print(f"{r['evidence_id']}  {r['parser']}")
                if r["error"]:
                    print("  " + bad(f"error: {r['error']}"))
                for w in r["warnings"]:
                    print("  " + warn(f"! {w}"))


def cmd_custody(a):
    with Case.open(a.case) as case:
        rows = [[r["id"], short_ts(r["at"]), r["evidence_id"] or "-", r["examiner"] or "",
                 r["action"], r["notes"] or ""] for r in case.db.custody(a.evidence_id)]
        table(rows, ["#", "time (UTC)", "ev", "examiner", "action", "notes"], max_width=40)


def cmd_export(a):
    with Case.open(a.case) as case:
        items = _filtered(case, a)
        n = (case.db.export_csv if a.format == "csv" else case.db.export_json)(a.output, items)
        case.db.log_custody(f"Exported {a.format.upper()}", None, case.examiner,
                            f"{n} artifacts -> {a.output}")
        print(ok(f"Exported {n} artifacts") + f" to {a.output}")


# ---------------------------------------------------------------- argument parser

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="uea", description=f"Unified Evidence Analyzer {__version__}")
    p.add_argument("--version", action="version", version=f"uea {__version__}")
    sub = p.add_subparsers(dest="command", required=True, metavar="COMMAND")

    s = sub.add_parser("new-case", help="create a new case folder and database")
    s.add_argument("case")
    s.add_argument("--name", required=True)
    s.add_argument("--examiner", required=True)
    s.add_argument("--number", help="case / reference number")
    s.add_argument("--description")
    s.set_defaults(func=cmd_new_case)

    s = sub.add_parser("info", help="show case details")
    s.add_argument("case")
    s.set_defaults(func=cmd_info)

    s = sub.add_parser("inspect", help="look inside evidence without adding it to a case")
    s.add_argument("path")
    s.add_argument("--dir", default="/", help="folder inside the evidence to list")
    s.add_argument("--limit", type=int, default=40)
    s.set_defaults(func=cmd_inspect)

    s = sub.add_parser("add-evidence", help="hash and register evidence in a case")
    s.add_argument("case")
    s.add_argument("path")
    s.add_argument("--label")
    s.add_argument("--examiner")
    s.set_defaults(func=cmd_add_evidence)

    s = sub.add_parser("evidence", help="list evidence in a case")
    s.add_argument("case")
    s.add_argument("--hashes", action="store_true", help="print full MD5/SHA-1/SHA-256")
    s.set_defaults(func=cmd_evidence)

    s = sub.add_parser("verify", help="re-hash evidence and compare with acquisition hashes")
    s.add_argument("case")
    s.add_argument("evidence_id", nargs="?")
    s.set_defaults(func=cmd_verify)

    s = sub.add_parser("verify-image", help="check an E01 against the hash stored inside it")
    s.add_argument("path")
    s.set_defaults(func=cmd_verify_image)

    s = sub.add_parser("parsers", help="list available parsers")
    s.set_defaults(func=cmd_parsers)

    s = sub.add_parser("parse", help="run parsers and store artifacts")
    s.add_argument("case")
    s.add_argument("evidence_id", nargs="?")
    s.add_argument("--all", action="store_true", help="parse every evidence item")
    s.add_argument("--only", nargs="+", help="only these parser modules")
    s.set_defaults(func=cmd_parse)

    for name, func, helptext in (("timeline", cmd_timeline, "show the unified timeline"),
                                 ("export", cmd_export, "export the timeline to CSV/JSON")):
        s = sub.add_parser(name, help=helptext)
        s.add_argument("case")
        s.add_argument("--source", help="windows, linux, macos, android, browser, unknown")
        s.add_argument("--type", help="artifact type, e.g. file_system, prefetch")
        s.add_argument("--evidence", help="evidence id, e.g. EV001")
        s.add_argument("--from", dest="start", help="ISO date/time (UTC if no zone)")
        s.add_argument("--to", dest="end", help="ISO date/time (UTC if no zone)")
        s.add_argument("--search", help="text in description, path or user")
        if name == "timeline":
            s.add_argument("--limit", type=int, default=50)
        else:
            s.add_argument("--format", choices=["csv", "json"], default="csv")
            s.add_argument("-o", "--output", required=True)
        s.set_defaults(func=func)

    s = sub.add_parser("stats", help="artifact counts per evidence, platform and type")
    s.add_argument("case")
    s.set_defaults(func=cmd_stats)

    s = sub.add_parser("custody", help="show the chain-of-custody log")
    s.add_argument("case")
    s.add_argument("evidence_id", nargs="?")
    s.set_defaults(func=cmd_custody)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args) or 0
    except (CaseError, EvidenceError, KeyError, FileNotFoundError) as e:
        print(bad(f"error: {e}"), file=sys.stderr)
        return 2
