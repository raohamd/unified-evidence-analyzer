"""Run slow jobs (loading a big case, importing, YARA, hash sets) off the GUI thread.

    worker = TaskWorker(job, parent)          # job(report) -> result
    worker.progress.connect(...)              # (percent or -1 for "busy", message)
    worker.done.connect(...)                  # result
    worker.failed.connect(...)                # error text
    worker.start()

``job`` receives a ``report(percent, message)`` function and should check
``worker.cancelled`` between steps. SQLite connections can't be shared between threads,
so a job that reads the case must open its own CaseDB (see ``load_case_job``).
"""

from __future__ import annotations

import traceback
from dataclasses import dataclass
from typing import Any, Callable

from PySide6.QtCore import QThread, Signal

from uea.core.artifact import Artifact
from uea.reporting.analysis import Finding, classify
from uea.reporting.intel import IOC, EntityIndex, extract_iocs


class TaskWorker(QThread):
    progress = Signal(int, str)
    done = Signal(object)
    failed = Signal(str)

    def __init__(self, job: Callable[[Callable[[int, str], None]], Any] | None = None,
                 parent=None):
        super().__init__(parent)
        self._job = job
        self.cancelled = False

    def set_job(self, job: Callable[[Callable[[int, str], None]], Any]) -> None:
        """Set the job after creating the worker (lets the job check ``cancelled``)."""
        self._job = job

    def cancel(self) -> None:
        self.cancelled = True

    def run(self) -> None:
        try:
            result = self._job(lambda pct, msg="": self.progress.emit(int(pct), msg))
        except (ValueError, OSError) as exc:  # expected problems: show the message only
            self.failed.emit(str(exc))
            return
        except Exception as exc:  # anything else: show where it happened too
            self.failed.emit(f"{exc}\n\n{traceback.format_exc(limit=3)}")
            return
        if not self.cancelled:
            self.done.emit(result)


@dataclass
class LoadedCase:
    artifacts: list[Artifact]
    findings: list[list[Finding]]
    iocs: list[IOC]
    index: EntityIndex
    known_bad: int = 0
    known_good: int = 0


def analyse(artifacts: list[Artifact], report: Callable[[int, str], None] | None = None,
            is_cancelled: Callable[[], bool] = lambda: False,
            hash_store=None) -> LoadedCase:
    """Tag hash sets, classify every artifact and build the IOC indexes."""
    report = report or (lambda _p, _m="": None)
    bad = good = 0
    if hash_store is not None:
        report(20, "Checking hash sets…")
        bad, good = hash_store.tag(artifacts)
    findings: list[list[Finding]] = []
    total = max(len(artifacts), 1)
    for i, a in enumerate(artifacts):
        findings.append(classify(a))
        if i % 2000 == 0:
            if is_cancelled():
                break
            report(25 + int(55 * i / total), f"Checking rules… {i:,} of {len(artifacts):,}")
    report(82, "Finding indicators and links between devices…")
    iocs = extract_iocs(artifacts)
    index = EntityIndex(artifacts)
    report(100, "Done")
    return LoadedCase(artifacts, findings, iocs, index, bad, good)


def load_case_job(case_path: str, worker: TaskWorker):
    """A job for TaskWorker that reads and analyses a case file in the background."""
    def job(report):
        from uea.core.case_db import CaseDB
        from uea.reporting.hashsets import HashSetStore

        report(-1, "Reading events from the case database…")
        db = CaseDB(case_path)  # own connection for this thread
        try:
            artifacts = db.timeline()
            report(15, f"Read {len(artifacts):,} events")
            return analyse(artifacts, report, lambda: worker.cancelled, HashSetStore(db))
        finally:
            db.close()
    return job
