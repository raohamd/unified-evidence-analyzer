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
    python -m uea report cases/CASE-001 -o reports/case.html     (.html, .docx or .pdf)
    python -m uea summary cases/CASE-001                          plain-English case summary
    python -m uea hashset cases/CASE-001 add bad_hashes.txt --kind known-bad
    python -m uea hash-files cases/CASE-001                       hash files, flag matches
    python -m uea keyword-search cases/CASE-001 invoice "jean smith"
    python -m uea triage cases/CASE-002 evidence/laptop.E01 --examiner Hamd --keywords x y

The GUI (Ali) calls the same ``uea.core.case.Case`` API, so both behave identically.
"""

from __future__ import annotations

import argparse
import os
import re
import sys
from datetime import datetime, timezone

from uea import __version__
from uea.core.artifact import ArtifactType, SourcePlatform
from uea.core.case import Case, CaseError, DuplicateEvidenceError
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
    """argparse type for --from/--to: ISO date or date-time, UTC if no zone is given."""
    try:
        d = datetime.fromisoformat(s.strip())
    except ValueError:
        raise argparse.ArgumentTypeError(
            f"'{s}' is not a date/time; use ISO format, for example 2026-12-09, "
            "2026-12-09T21:00 or 2026-12-09T21:00+05:00") from None
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


SOURCES = [p.value for p in SourcePlatform]
TYPES = [t.value for t in ArtifactType]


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
        try:
            rec = case.add_evidence(a.path, label=a.label, examiner=a.examiner,
                                    allow_duplicate=a.allow_duplicate)
        except DuplicateEvidenceError as e:
            print(bad("Not added: duplicate evidence"), file=sys.stderr)
            print(f"  {e}", file=sys.stderr)
            return 2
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


def _filters(case, a) -> dict:
    """Timeline filters from the command line (shared by timeline, export and report)."""
    if a.evidence:
        known = [e.evidence_id for e in case.db.list_evidence()]
        if a.evidence not in known:
            raise CaseError(f"no evidence {a.evidence} in this case "
                            f"(have: {', '.join(known) or 'none'})")
    return dict(source=a.source, artifact_type=a.type, evidence_id=a.evidence,
                start=a.start, end=a.end, search=a.search)


def _describe_filters(a) -> list[str]:
    out = []
    for label, value in (("Platform", a.source), ("Type", a.type), ("Evidence", a.evidence),
                         ("From", a.start and a.start.isoformat()),
                         ("To", a.end and a.end.isoformat()), ("Search", a.search)):
        if value:
            out.append(f"{label}: {value}")
    return out


def _filtered(case, a):
    return case.db.timeline(**_filters(case, a), limit=getattr(a, "limit", None) or None)


def cmd_timeline(a):
    with Case.open(a.case) as case:
        items = _filtered(case, a)
        rows = [[short_ts(x.timestamp.isoformat()), x.evidence_id, x.source.value,
                 x.artifact_type.value, x.timestamp_desc or "", x.description] for x in items]
        table(rows, ["timestamp (UTC)", "ev", "platform", "type", "meaning", "description"],
              max_width=48)
        total = case.db.count_artifacts(**_filters(case, a))
        if len(items) < total:
            print(warn(f"{len(items)} of {total} event(s) shown (cut at --limit {a.limit}); "
                       "use --limit 0 to show all, or narrow with --from/--to"))
        else:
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


REPORT_FORMATS = (".html", ".htm", ".docx", ".pdf")


def cmd_report(a):
    from uea.reporting.report import CaseInfo, build_report, write_html, write_pdf

    ext = os.path.splitext(a.output)[1].lower()
    if ext not in REPORT_FORMATS:
        raise CaseError(f"report must end in .html, .docx or .pdf (got '{a.output}')")
    with Case.open(a.case) as case:
        info = case.info
        case_info = CaseInfo(case_number=info.get("case_number", ""),
                             case_name=info.get("name", ""),
                             examiner=a.examiner or info.get("examiner", ""),
                             organisation=a.organisation or "",
                             notes=info.get("description", ""))
        items = _filtered(case, a)
        filters = _describe_filters(a)
        print(f"Building report from {len(items)} artifact(s)"
              + (f" ({'; '.join(filters)})" if filters else "")
              + ("" if a.no_verify else ", re-hashing evidence") + " ...")
        data = build_report(case_info, items, db=case.db, filters=filters,
                            total_artifacts=case.db.count_artifacts(),
                            verify_hashes=not a.no_verify)
        if ext == ".pdf":
            sha = write_pdf(data, a.output)
        elif ext == ".docx":
            from uea.reporting.docx_report import write_docx
            sha = write_docx(data, a.output)
        else:
            sha = write_html(data, a.output)
        case.db.log_custody(f"Report written ({ext[1:].upper()})", None,
                            a.examiner or case.examiner,
                            f"{len(items)} artifacts -> {a.output} sha256={sha}")
        print(ok("Report written") + f" to {a.output}\n  SHA-256 {sha} "
              + dim(f"(also in {a.output}.sha256)"))
        failed = 0
        for e in data.evidence:
            state = e.get("verify")
            if state == "mismatch":
                failed += 1
                print(bad(f"  {e['evidence_id']}  hash MISMATCH"))
            elif state == "missing":
                print(warn(f"  {e['evidence_id']}  not re-verified (evidence not found)"))
        return 1 if failed else 0


# ---------------------------------------------------------------- automation

MB = 1024 * 1024


def _ids(case, evidence_id):
    recs = case.db.list_evidence()
    if evidence_id:
        case.db.get_evidence(evidence_id)  # KeyError when unknown
        return [evidence_id]
    from uea.core.runner import PARSABLE_KINDS
    return [r.evidence_id for r in recs if r.kind in PARSABLE_KINDS]


def _counter(label):
    """Progress printer for long loops over files (only on a terminal)."""
    if not sys.stdout.isatty():
        return None

    def show(n):
        if n % 500 == 0:
            print(f"\r  {label}: {n:,} files", end="", flush=True)
    return show


def _show_matches(matches, limit=50):
    bad_rows = [m for m in matches if m["kind"] == "known-bad"]
    good = len(matches) - len(bad_rows)
    if bad_rows:
        print(bad(f"{len(bad_rows)} file(s) match a KNOWN-BAD hash list"))
        table([[m["evidence_id"], m["set_name"], m["path"] + (" (deleted)" if m["deleted"]
                                                              else ""), m["sha256"][:16] + "..."]
               for m in bad_rows[:limit]], ["ev", "hash set", "file", "sha256"], max_width=70)
    else:
        print(ok("No file matches a known-bad hash list"))
    print(dim(f"{good} file(s) match a known-good list (hidden with the GUI's known-good filter)"))


def cmd_hashset(a):
    from uea.reporting.hashsets import HashSetStore
    with Case.open(a.case) as case:
        store = HashSetStore(case.db)
        if a.action == "add":
            if not a.file:
                raise CaseError("give the hash list file: uea hashset CASE add FILE --kind ...")
            n = store.load_file(a.file, a.kind, a.name)
            case.db.log_custody("Hash set loaded", None, case.examiner,
                                f"{a.kind}: {a.name or os.path.basename(a.file)} ({n} hashes)")
            print(ok(f"Loaded {n} {a.kind} hashes") + f" from {a.file}")
        elif a.action == "remove":
            if not a.name:
                raise CaseError("give the set to remove with --name")
            store.remove_set(a.name)
            print(ok(f"Removed hash set {a.name}"))
        rows = [[name, kind, n] for name, kind, n in store.sets()]
        if rows:
            table(rows, ["hash set", "kind", "hashes"])
        else:
            print(dim("No hash sets loaded. Add one: uea hashset CASE add FILE --kind known-bad"))


def cmd_hash_files(a):
    from uea.core.filehash import lookup_file_hashes
    with Case.open(a.case) as case:
        for eid in _ids(case, a.evidence_id):
            print(head(eid) + " hashing files (MD5, SHA-1, SHA-256) ...")
            run = case.hash_files(eid, a.max_size * MB if a.max_size else None,
                                  progress=_counter("hashed"))
            print(("\r" if sys.stdout.isatty() else "")
                  + f"  {len(run.hashed):,} files hashed"
                  + (f", {run.skipped_large} over {a.max_size} MB skipped" if run.skipped_large
                     else "") + (f", {run.unreadable} unreadable" if run.unreadable else ""))
        _show_matches(lookup_file_hashes(case.db, a.evidence_id))


def cmd_hash_lookup(a):
    from uea.core.filehash import count_file_hashes, lookup_file_hashes
    from uea.reporting.hashsets import HashSetStore
    with Case.open(a.case) as case:
        if not count_file_hashes(case.db):
            print(warn("No file hashes yet: run 'uea hash-files' first"))
        _show_matches(lookup_file_hashes(case.db))
        store = HashSetStore(case.db)
        arts = [x for x in case.db.timeline() if x.parser != "uea.parsers.filesystem_timeline"]
        bad_n, good_n = store.tag(arts)
        flagged = [x for x in arts if str(x.extra.get("hashset", "")).startswith("known-bad")]
        if flagged:
            print(bad(f"\n{bad_n} other event(s) carry a known-bad hash") + dim(
                " (e.g. Amcache SHA-1)"))
            table([[short_ts(x.timestamp.isoformat()), x.evidence_id, x.description]
                   for x in flagged[:50]], ["timestamp (UTC)", "ev", "description"],
                  max_width=90)


def cmd_keyword_search(a):
    words = list(a.keywords or [])
    if a.file:
        with open(a.file, encoding="utf-8-sig") as fh:
            words += [w.strip() for w in fh if w.strip() and not w.startswith("#")]
    if not words:
        raise CaseError("give keywords or --file with one keyword per line")
    with Case.open(a.case) as case:
        for eid in _ids(case, a.evidence):
            print(head(eid) + f" searching for {len(words)} keyword(s) ...")
            run = case.keyword_search(eid, words, a.regex,
                                      a.max_size * MB if a.max_size else None,
                                      progress=_counter("searched"))
            print(("\r" if sys.stdout.isatty() else "")
                  + f"  {run.files_searched:,} files searched, {len(run.hits)} hit(s)"
                  + (f", {run.skipped_large} over {a.max_size} MB skipped" if run.skipped_large
                     else ""))
            if run.hits:
                table([[h.keyword, h.count, h.encoding,
                        h.path + (" (deleted)" if h.entry and h.entry.deleted else ""),
                        h.context] for h in run.hits[: a.limit]],
                      ["keyword", "hits", "found as", "file", "context"], max_width=50)
                if len(run.hits) > a.limit:
                    print(dim(f"... {len(run.hits) - a.limit} more; all are on the timeline "
                              "as type keyword_hit"))


def cmd_summary(a):
    import shutil

    from uea.reporting.narrative import build_narrative, narrative_text
    from uea.reporting.report import CaseInfo, build_report
    with Case.open(a.case) as case:
        items = _filtered(case, a)
        data = build_report(CaseInfo(case_name=case.info.get("name", "")), items, db=case.db)
        width = min(shutil.get_terminal_size((100, 20)).columns, 110)
        print(head(f"Case summary: {case.info.get('name', '')}") + "\n")
        print(narrative_text(build_narrative(data), width))


def cmd_triage(a):
    from uea.core.triage import run_triage
    words = list(a.keywords or [])
    if a.keyword_file:
        with open(a.keyword_file, encoding="utf-8-sig") as fh:
            words += [w.strip() for w in fh if w.strip() and not w.startswith("#")]
    t0 = datetime.now(timezone.utc)
    print(head("Triage") + f" {a.case}")
    res = run_triage(a.case, a.evidence, name=a.name, examiner=a.examiner,
                     case_number=a.number, report=a.output, bad_hashes=a.bad_hashes or [],
                     good_hashes=a.good_hashes or [], keywords=words, regex=a.regex,
                     hash_files=a.hash_files, max_size=a.max_size * MB if a.max_size else None,
                     verify=not a.no_verify, organisation=a.organisation or "",
                     on_step=lambda m: print(dim("  > " + m)))
    print(head("\nEvidence"))
    for eid, path, new in res.evidence:
        state = res.verify.get(eid, "")
        colour = bad if state.startswith("FAILED") else ok if state.startswith("passed") else dim
        print(f"  {eid}  {'added' if new else 'already in case'}  {path}\n"
              f"         {colour(state)}")
    print(head("\nParsers"))
    for eid, results in res.parsed.items():
        oks = sum(r.status == "ok" for r in results)
        errs = [r for r in results if r.status == "error"]
        found = sum(len(r.artifacts) for r in results)
        print(f"  {eid}  {oks} ran, {found:,} events"
              + (bad(f", {len(errs)} failed: " + ", ".join(r.parser.rsplit('.', 1)[-1]
                                                          for r in errs)) if errs else ""))
    if res.files_hashed:
        print(head("\nHash lookup") + dim(f"  ({res.files_hashed:,} files hashed)"))
        _show_matches(res.hash_matches, limit=20)
    if words:
        print(head("\nKeyword search") + f"  {res.keyword_hits} hit(s) for "
              + ", ".join(f'"{w}"' for w in words))
    print(head("\nFlagged for review"))
    if res.flagged:
        for cat, n in res.flagged.most_common():
            print(f"  {n:>6}  {cat}")
    else:
        print(dim("  nothing flagged"))
    from uea.reporting.narrative import narrative_text
    print(head("\nCase summary") + "\n" + narrative_text(res.narrative, 100))
    secs = (datetime.now(timezone.utc) - t0).total_seconds()
    print(ok(f"\nTriage finished in {secs:.0f}s") + f": {res.artifacts:,} events, report "
          f"{res.report_path}\n  SHA-256 {res.report_sha256}")
    return 0 if res.ok else 1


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
    s.add_argument("--allow-duplicate", action="store_true",
                   help="add it even if the same evidence (same SHA-256) is already in the case")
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
                                 ("export", cmd_export, "export the timeline to CSV/JSON"),
                                 ("report", cmd_report,
                                  "write an HTML, Word or PDF report for the case")):
        s = sub.add_parser(name, help=helptext)
        s.add_argument("case")
        s.add_argument("--source", choices=SOURCES, metavar="PLATFORM",
                       help=", ".join(SOURCES))
        s.add_argument("--type", choices=TYPES, metavar="TYPE",
                       help="artifact type: " + ", ".join(TYPES))
        s.add_argument("--evidence", help="evidence id, e.g. EV001")
        s.add_argument("--from", dest="start", type=parse_dt,
                       help="ISO date/time (UTC if no zone)")
        s.add_argument("--to", dest="end", type=parse_dt, help="ISO date/time (UTC if no zone)")
        s.add_argument("--search", help="text in description, path or user")
        if name == "timeline":
            s.add_argument("--limit", type=int, default=50,
                           help="rows to show (default 50, 0 = all)")
        elif name == "export":
            s.add_argument("--format", choices=["csv", "json"], default="csv")
            s.add_argument("-o", "--output", required=True)
        else:
            s.add_argument("-o", "--output", required=True,
                           help="report file: .html, .docx or .pdf (a .sha256 file is "
                                "written next to it)")
            s.add_argument("--examiner", help="examiner name (default: the case examiner)")
            s.add_argument("--organisation", help="organisation shown on the report")
            s.add_argument("--no-verify", action="store_true",
                           help="do not re-hash the evidence for the report")
        s.set_defaults(func=func)

    s = sub.add_parser("stats", help="artifact counts per evidence, platform and type")
    s.add_argument("case")
    s.set_defaults(func=cmd_stats)

    s = sub.add_parser("custody", help="show the chain-of-custody log")
    s.add_argument("case")
    s.add_argument("evidence_id", nargs="?")
    s.set_defaults(func=cmd_custody)

    s = sub.add_parser("hashset", help="load, list or remove known-good / known-bad hash lists")
    s.add_argument("case")
    s.add_argument("action", nargs="?", choices=["list", "add", "remove"], default="list")
    s.add_argument("file", nargs="?", help="hash list: one hash per line, md5sum/sha256sum "
                   "output, NSRL CSV or any CSV with an md5/sha1/sha256 column")
    s.add_argument("--kind", choices=["known-bad", "known-good"], default="known-bad")
    s.add_argument("--name", help="name of the set (default: the file name)")
    s.set_defaults(func=cmd_hashset)

    s = sub.add_parser("hash-files", help="hash every file inside the evidence and flag "
                       "matches with the loaded hash lists")
    s.add_argument("case")
    s.add_argument("evidence_id", nargs="?")
    s.add_argument("--max-size", type=int, default=64, metavar="MB",
                   help="skip files bigger than this (default 64 MB, 0 = no limit)")
    s.set_defaults(func=cmd_hash_files)

    s = sub.add_parser("hash-lookup", help="show files and events that match the hash lists")
    s.add_argument("case")
    s.set_defaults(func=cmd_hash_lookup)

    s = sub.add_parser("keyword-search", help="search the contents of every file for keywords")
    s.add_argument("case")
    s.add_argument("keywords", nargs="*")
    s.add_argument("--file", help="text file with one keyword per line")
    s.add_argument("--evidence", help="only this evidence id")
    s.add_argument("--regex", action="store_true", help="keywords are regular expressions")
    s.add_argument("--max-size", type=int, default=64, metavar="MB",
                   help="skip files bigger than this (default 64 MB, 0 = no limit)")
    s.add_argument("--limit", type=int, default=40, help="hits to print (all are stored)")
    s.set_defaults(func=cmd_keyword_search)

    s = sub.add_parser("summary", help="plain-English summary of the case")
    s.add_argument("case")
    for flag in ("source", "type", "evidence", "search"):
        s.add_argument(f"--{flag}")
    s.add_argument("--from", dest="start", type=parse_dt)
    s.add_argument("--to", dest="end", type=parse_dt)
    s.set_defaults(func=cmd_summary)

    s = sub.add_parser("triage", help="one step: add, verify, parse, hash, search, analyse "
                       "and report")
    s.add_argument("case", help="case folder (created if it does not exist)")
    s.add_argument("evidence", nargs="*", help="evidence files (none: re-triage the case)")
    s.add_argument("--name", help="case name for a new case (default: the folder name)")
    s.add_argument("--examiner", help="examiner (needed for a new case)")
    s.add_argument("--number", help="case / reference number for a new case")
    s.add_argument("--organisation", help="organisation shown on the report")
    s.add_argument("--bad-hashes", nargs="+", metavar="FILE", help="known-bad hash lists")
    s.add_argument("--good-hashes", nargs="+", metavar="FILE",
                   help="known-good hash lists (e.g. NSRL)")
    s.add_argument("--hash-files", action="store_true",
                   help="hash every file even when no hash list is given")
    s.add_argument("--keywords", nargs="+", metavar="WORD", help="words to search for")
    s.add_argument("--keyword-file", help="text file with one keyword per line")
    s.add_argument("--regex", action="store_true", help="keywords are regular expressions")
    s.add_argument("--max-size", type=int, default=64, metavar="MB",
                   help="files bigger than this are not hashed or searched (default 64)")
    s.add_argument("--no-verify", action="store_true", help="skip the integrity check")
    s.add_argument("-o", "--output", help="report file .html/.docx/.pdf "
                   "(default: CASE/reports/triage-<time>.html)")
    s.set_defaults(func=cmd_triage)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args) or 0
    except (CaseError, EvidenceError, KeyError, FileNotFoundError, ValueError) as e:
        print(bad(f"error: {e}"), file=sys.stderr)
        return 2
