"""Case manager (owner: Hamd): the single entry point the CLI and GUI use.

    case = Case.create("cases/CASE-001", name="Laptop theft", examiner="Hamd")
    ev = case.add_evidence("evidence/laptop.dd", label="Suspect laptop")   # opens, hashes, logs
    case.run_parsers(ev.evidence_id)                                      # all parsers -> DB
    case.db.timeline()                                                    # unified timeline

Every step that touches evidence is written to the chain-of-custody log.
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

from uea import __version__
from uea.core.case_db import CaseDB, EvidenceRecord, utcnow
from uea.core.evidence import Evidence, EvidenceError, detect_kind, open_evidence
from uea.core.hashing import VerifyResult, evidence_files, hash_evidence, verify
from uea.core.runner import ParserInfo, ParserResult, discover_parsers, run_parser

DB_NAME = "case.db"


class CaseError(Exception):
    pass


class Case:
    def __init__(self, folder: Path, db: CaseDB):
        self.folder = folder
        self.db = db

    # ------------------------------------------------------------------ lifecycle
    @classmethod
    def create(cls, folder: str | Path, name: str, examiner: str,
               case_number: str | None = None, description: str | None = None) -> Case:
        folder = Path(folder)
        if (folder / DB_NAME).exists():
            raise CaseError(f"A case already exists in {folder}")
        folder.mkdir(parents=True, exist_ok=True)
        db = CaseDB(folder / DB_NAME)
        for key, value in {"name": name, "examiner": examiner, "case_number": case_number or "",
                           "description": description or "", "created_at": utcnow(),
                           "tool_version": __version__}.items():
            db.set_info(key, value)
        db.log_custody("Case created", examiner=examiner, notes=f"Case '{name}'")
        return cls(folder, db)

    @classmethod
    def open(cls, folder: str | Path) -> Case:
        folder = Path(folder)
        if not (folder / DB_NAME).exists():
            raise CaseError(f"No case found in {folder} (expected {DB_NAME})")
        return cls(folder, CaseDB(folder / DB_NAME))

    @property
    def info(self) -> dict[str, str]:
        return self.db.get_info()

    @property
    def examiner(self) -> str:
        return self.info.get("examiner", "")

    def close(self) -> None:
        self.db.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    # ------------------------------------------------------------------ evidence
    def add_evidence(self, path: str | Path, label: str | None = None,
                     examiner: str | None = None,
                     progress: Callable[[int], None] | None = None) -> EvidenceRecord:
        """Register evidence: detect its type, check it opens, hash it, log custody."""
        path = Path(path).resolve()
        examiner = examiner or self.examiner
        kind = detect_kind(path)
        with open_evidence(path, kind=kind):  # fail early if it cannot be read
            pass
        size = sum(p.stat().st_size for p in evidence_files(path))
        hashes = hash_evidence(path, progress=progress)
        rec = EvidenceRecord(
            evidence_id=self.db.next_evidence_id(), path=str(path), kind=kind,
            md5=hashes["md5"], sha1=hashes["sha1"], sha256=hashes["sha256"],
            added_at=utcnow(), label=label, size_bytes=size, examiner=examiner,
        )
        self.db.add_evidence(rec)
        self.db.log_custody("Evidence acquired", rec.evidence_id, examiner,
                            f"{kind} {path.name} ({size} bytes)")
        self.db.log_custody("Hashes recorded", rec.evidence_id, examiner,
                            f"SHA-256 {rec.sha256}")
        return rec

    def open_evidence(self, evidence_id: str) -> Evidence:
        rec = self.db.get_evidence(evidence_id)
        try:
            return open_evidence(rec.path, evidence_id, kind=rec.kind)
        except (EvidenceError, OSError) as e:
            raise CaseError(f"{evidence_id}: cannot open {rec.path}: {e}") from e

    def verify_evidence(self, evidence_id: str, examiner: str | None = None) -> VerifyResult:
        """Re-hash evidence and compare with acquisition hashes (logged either way)."""
        rec = self.db.get_evidence(evidence_id)
        result = verify(rec.path, rec.hashes)
        if result.ok:
            action, notes = "Integrity check PASSED", "all recorded hashes match"
        else:
            action = "Integrity check FAILED"
            notes = ", ".join(result.mismatched) + " differ; SHA-256 now " + result.actual["sha256"]
        self.db.log_custody(action, evidence_id, examiner or self.examiner, notes)
        return result

    # ------------------------------------------------------------------ parsing
    def parsers(self) -> list[ParserInfo]:
        return discover_parsers()

    def run_parsers(self, evidence_id: str, only: list[str] | None = None,
                    on_result: Callable[[ParserResult], None] | None = None,
                    examiner: str | None = None) -> list[ParserResult]:
        """Run every (or the selected) parser on one evidence item and store artifacts.

        Running a parser again replaces its earlier artifacts, so nothing is duplicated. If it
        fails, the earlier artifacts are kept.
        """
        examiner = examiner or self.examiner
        selected = [p for p in self.parsers()
                    if not only or p.module in only or p.module.rsplit(".", 1)[-1] in only]
        self.db.log_custody("Parsing started", evidence_id, examiner,
                            f"{len(selected)} parser(s), read-only access")
        results = []
        with self.open_evidence(evidence_id) as ev:
            for info in selected:
                run_id = self.db.start_parser_run(evidence_id, info.module)
                res = run_parser(info, ev, evidence_id)
                if res.status == "ok":
                    self.db.replace_artifacts(evidence_id, info.module, res.artifacts)
                self.db.finish_parser_run(run_id, res.status, len(res.artifacts), res.error,
                                          res.warnings)
                results.append(res)
                if on_result:
                    on_result(res)
        total = sum(len(r.artifacts) for r in results)
        errors = sum(r.status == "error" for r in results)
        warned = sum(bool(r.warnings) for r in results)
        self.db.log_custody("Parsing finished", evidence_id, examiner,
                            f"{total} artifacts, {errors} parser error(s)"
                            + (f", {warned} parser(s) with warnings" if warned else ""))
        return results
