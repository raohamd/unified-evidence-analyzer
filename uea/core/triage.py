"""One-click triage (owner: Hamd): from evidence files to a finished report in one call.

    result = run_triage("cases/CASE-7", ["evidence/laptop.E01"], name="Laptop",
                        examiner="Hamd", keywords=["invoice"], bad_hashes=["bad.txt"])

Steps, each written to the chain-of-custody log by the ``Case`` methods it uses:

  1. open the case, or create it when the folder has none;
  2. add each evidence file (one already in the case, same SHA-256, is reused);
  3. verify: an E01 is checked against the hash stored inside it; evidence added earlier is
     re-hashed and compared with its intake hashes;
  4. load the known-good / known-bad hash lists given;
  5. run every parser on every evidence item;
  6. hash every file in the evidence and look the hashes up (when hash lists are loaded,
     or ``hash_files=True``);
  7. search file contents for the keywords given;
  8. analyse: flag events (keyword rules, Sigma, hash sets, YARA) and write the
     plain-English summary;
  9. write the report (HTML, Word or PDF) with its ``.sha256`` file.

``on_step`` (optional) is called with a short message before each step, for the CLI / GUI.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from uea.core.case import Case, CaseError, DuplicateEvidenceError
from uea.core.evidence import open_evidence
from uea.core.filehash import DEFAULT_MAX_SIZE, lookup_file_hashes
from uea.core.runner import ParserResult


@dataclass
class TriageResult:
    case_folder: Path
    evidence: list[tuple[str, str, bool]] = field(default_factory=list)  # (id, path, new)
    verify: dict[str, str] = field(default_factory=dict)  # id -> passed/FAILED/... text
    parsed: dict[str, list[ParserResult]] = field(default_factory=dict)
    hash_matches: list[dict] = field(default_factory=list)
    files_hashed: int = 0
    keyword_hits: int = 0
    artifacts: int = 0
    flagged: Counter = field(default_factory=Counter)
    narrative: list[tuple[str, str]] = field(default_factory=list)
    report_path: Path | None = None
    report_sha256: str | None = None

    @property
    def ok(self) -> bool:
        return not any(v.startswith("FAILED") for v in self.verify.values())


def _e01_check(path: str) -> str:
    """Compare an E01's media hash with the one stored in it (other kinds: nothing to do)."""
    with open_evidence(path) as ev:
        stored = getattr(ev, "stored_hashes", None)
        if not stored:
            return "hashes recorded at intake"
        actual = ev.media_hashes()
        bad = [a for a, h in stored.items() if actual.get(a) != h]
        return (f"FAILED: {', '.join(bad)} differ from the hash stored in the E01" if bad
                else "passed: matches the hash stored in the E01 (" + ", ".join(stored) + ")")


def run_triage(case_folder: str | Path, evidence_paths: list[str | Path], *,
               name: str | None = None, examiner: str | None = None,
               case_number: str | None = None, report: str | Path | None = None,
               bad_hashes: list[str | Path] = (), good_hashes: list[str | Path] = (),
               keywords: list[str] = (), regex: bool = False, hash_files: bool = False,
               max_size: int | None = DEFAULT_MAX_SIZE, verify: bool = True,
               organisation: str = "",
               on_step: Callable[[str], None] | None = None) -> TriageResult:
    from uea.reporting.analysis import categories
    from uea.reporting.hashsets import KNOWN_BAD, KNOWN_GOOD, HashSetStore
    from uea.reporting.narrative import build_narrative
    from uea.reporting.report import CaseInfo, build_report, write_html, write_pdf

    step = on_step or (lambda _msg: None)
    folder = Path(case_folder)
    result = TriageResult(folder)

    # 1. case
    if (folder / "case.db").exists():
        case = Case.open(folder)
        step(f"Opened case {folder}")
    else:
        if not examiner:
            raise CaseError("a new case needs an examiner name (--examiner)")
        case = Case.create(folder, name or folder.name, examiner, case_number)
        step(f"Created case {folder}")
    examiner = examiner or case.examiner

    with case:
        # 2. evidence
        for p in evidence_paths:
            step(f"Adding and hashing {p}")
            try:
                rec = case.add_evidence(p, examiner=examiner)
                result.evidence.append((rec.evidence_id, rec.path, True))
            except DuplicateEvidenceError as e:
                rec = e.existing
                result.evidence.append((rec.evidence_id, rec.path, False))
                step(f"  already in the case as {rec.evidence_id}")
        if not evidence_paths:  # re-triage everything already in the case
            result.evidence = [(r.evidence_id, r.path, False) for r in case.db.list_evidence()
                               if r.kind in ("raw", "e01", "folder", "zip", "tar",
                                             "android_backup")]
        if not result.evidence:
            raise CaseError("no evidence to triage: give at least one evidence file")
        ids = [eid for eid, _, _ in result.evidence]

        # 3. verify
        for eid, path, new in result.evidence:
            if not verify:
                result.verify[eid] = "skipped"
                continue
            step(f"Verifying {eid}")
            if new:
                result.verify[eid] = _e01_check(path)
                if result.verify[eid].startswith("passed"):
                    case.db.log_custody("Integrity check PASSED", eid, examiner,
                                        "media hash matches the hash stored in the E01")
                elif result.verify[eid].startswith("FAILED"):
                    case.db.log_custody("Integrity check FAILED", eid, examiner,
                                        result.verify[eid])
            else:
                res = case.verify_evidence(eid, examiner)
                result.verify[eid] = ("passed: matches the intake hashes" if res.ok else
                                      f"FAILED: {', '.join(res.mismatched)} differ from intake")

        # 4. hash lists
        store = HashSetStore(case.db)
        for kind, files in ((KNOWN_BAD, bad_hashes), (KNOWN_GOOD, good_hashes)):
            for f in files:
                n = store.load_file(f, kind)
                step(f"Loaded {n} {kind} hashes from {f}")
                case.db.log_custody("Hash set loaded", None, examiner,
                                    f"{kind}: {Path(f).name} ({n} hashes)")

        # 5. parse
        for eid in ids:
            step(f"Running all parsers on {eid}")
            result.parsed[eid] = case.run_parsers(eid, examiner=examiner)

        # 6. file hashes
        if hash_files or store.sets():
            for eid in ids:
                step(f"Hashing the files inside {eid}")
                run = case.hash_files(eid, max_size, examiner=examiner)
                result.files_hashed += len(run.hashed)
            result.hash_matches = lookup_file_hashes(case.db)

        # 7. keywords
        if keywords:
            for eid in ids:
                step(f"Searching {eid} for {len(keywords)} keyword(s)")
                run = case.keyword_search(eid, list(keywords), regex, max_size,
                                          examiner=examiner)
                result.keyword_hits += len(run.hits)

        # 8. analyse + 9. report
        step("Analysing the timeline and writing the report")
        info = case.info
        case_info = CaseInfo(case_number=info.get("case_number", ""),
                             case_name=info.get("name", ""), examiner=examiner,
                             organisation=organisation, notes=info.get("description", ""))
        items = case.db.timeline()
        data = build_report(case_info, items, db=case.db, total_artifacts=len(items))
        for e in data.evidence:  # carry the verification just done into the report
            state = result.verify.get(e["evidence_id"], "")
            if state.startswith("passed"):
                e["verify"], e["verify_hash"] = "verified", e.get("sha256")
            elif state.startswith("FAILED"):
                e["verify"] = "mismatch"
        data.hashes_verified = any(v.startswith(("passed", "FAILED"))
                                   for v in result.verify.values())
        flags = data.flags
        result.artifacts = len(items)
        result.flagged = Counter(c for found in flags.values() for c in categories(found))
        result.narrative = build_narrative(data, flags)

        stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
        out = Path(report) if report else folder / "reports" / f"triage-{stamp}.html"
        ext = out.suffix.lower()
        if ext == ".pdf":
            sha = write_pdf(data, out)
        elif ext == ".docx":
            from uea.reporting.docx_report import write_docx
            sha = write_docx(data, out)
        elif ext in (".html", ".htm"):
            sha = write_html(data, out)
        else:
            raise CaseError(f"report must end in .html, .docx or .pdf (got '{out}')")
        case.db.log_custody(f"Triage report written ({ext[1:].upper()})", None, examiner,
                            f"{len(items)} artifacts -> {out} sha256={sha}")
        result.report_path, result.report_sha256 = out, sha
    return result
