"""Parser discovery and execution (owner: Hamd).

Any module inside ``uea.parsers`` (including sub-packages) that defines

    def parse(evidence, evidence_id: str) -> list[Artifact]

is a parser and is found automatically: teammates only add a file, no registration.
Optional module-level settings:

    NAME = "Prefetch"                    # shown in the CLI / GUI
    SUPPORTED_KINDS = ("raw", "e01")     # evidence kinds it understands (default: all)

Modules whose name starts with ``example`` or ``_`` are skipped.
"""

from __future__ import annotations

import importlib
import logging
import pkgutil
import time
import traceback
from collections.abc import Callable
from dataclasses import dataclass, field

from uea.core.artifact import Artifact
from uea.core.evidence import Evidence


@dataclass
class ParserInfo:
    module: str
    name: str
    func: Callable
    kinds: tuple[str, ...] | None = None
    load_error: str | None = None  # set when the module could not be imported

    def supports(self, kind: str) -> bool:
        return self.kinds is None or kind in self.kinds


@dataclass
class ParserResult:
    parser: str
    status: str  # ok, skipped, error
    artifacts: list[Artifact] = field(default_factory=list)
    seconds: float = 0.0
    error: str | None = None
    warnings: list[str] = field(default_factory=list)  # what the parser logged as warnings


MAX_WARNINGS = 200  # per parser run; a badly damaged image must not flood the case DB


class _WarningCollector(logging.Handler):
    """Collects WARNING and above from the ``uea.parsers`` loggers while one parser runs."""

    def __init__(self) -> None:
        super().__init__(logging.WARNING)
        self.messages: list[str] = []
        self.dropped = 0

    def emit(self, record: logging.LogRecord) -> None:
        if len(self.messages) < MAX_WARNINGS:
            try:
                self.messages.append(record.getMessage())
            except Exception:  # noqa: BLE001 - a bad log call must not break the parser run
                self.messages.append(str(record.msg))
        else:
            self.dropped += 1

    def result(self) -> list[str]:
        if self.dropped:
            return self.messages + [f"... and {self.dropped} more warning(s)"]
        return list(self.messages)


def discover_parsers(package: str = "uea.parsers") -> list[ParserInfo]:
    pkg = importlib.import_module(package)
    found = []
    for mod in pkgutil.walk_packages(pkg.__path__, prefix=package + "."):
        short = mod.name.rsplit(".", 1)[-1]
        if short.startswith(("example", "_")):
            continue
        try:
            module = importlib.import_module(mod.name)
        except Exception as e:  # noqa: BLE001 - one broken module must not stop the others
            found.append(ParserInfo(mod.name, short, None,
                                    load_error=f"cannot import: {type(e).__name__}: {e}"))
            continue
        func = getattr(module, "parse", None)
        if callable(func):
            found.append(ParserInfo(
                module=mod.name,
                name=getattr(module, "NAME", short),
                func=func,
                kinds=tuple(module.SUPPORTED_KINDS) if hasattr(module, "SUPPORTED_KINDS") else None,
            ))
    return sorted(found, key=lambda p: p.module)


def run_parser(info: ParserInfo, ev: Evidence, evidence_id: str) -> ParserResult:
    """Run one parser safely: a crash in one parser never stops the others."""
    if info.load_error:
        return ParserResult(info.module, "error", error=info.load_error)
    if not info.supports(ev.kind):
        return ParserResult(info.module, "skipped", error=f"does not support {ev.kind}")
    t0 = time.perf_counter()
    collector = _WarningCollector()
    plog = logging.getLogger("uea.parsers")
    plog.addHandler(collector)
    try:
        return _run(info, ev, evidence_id, t0, collector)
    finally:
        plog.removeHandler(collector)


def _run(info: ParserInfo, ev: Evidence, evidence_id: str, t0: float,
         collector: _WarningCollector) -> ParserResult:
    try:
        result = list(info.func(ev, evidence_id) or [])
        bad = [a for a in result if not isinstance(a, Artifact)]
        if bad:
            raise TypeError(f"parser returned {type(bad[0]).__name__}, expected Artifact")
        for a in result:
            if a.evidence_id != evidence_id:
                raise ValueError(f"artifact evidence_id {a.evidence_id!r} != {evidence_id!r}")
            a.parser = info.module  # re-running a parser replaces its rows by this name
        return ParserResult(info.module, "ok", result, time.perf_counter() - t0,
                            warnings=collector.result())
    except Exception as e:  # noqa: BLE001 - isolate parser failures
        tb = traceback.format_exception_only(type(e), e)[-1].strip()
        return ParserResult(info.module, "error", seconds=time.perf_counter() - t0, error=tb,
                            warnings=collector.result())


# Evidence kinds a parser can open. Items added by a CSV import or a YARA scan are
# records of results, not evidence to parse, and are left alone.
PARSABLE_KINDS = ("raw", "e01", "folder", "zip", "tar", "android_backup")


def run_all(db, examiner: str | None = None,
            progress: Callable[[int, str], None] | None = None,
            should_stop: Callable[[], bool] | None = None) -> list[tuple[str, ParserResult]]:
    """Run every parser on every parsable evidence item of an open ``CaseDB``.

    Used by the GUI, which works on the database directly. Returns (evidence_id, result)
    pairs; an evidence item that cannot be opened gives one "error" result.
    ``progress(percent, message)`` reports which parser is running; ``should_stop()`` is
    checked between parsers.
    """
    from uea.core.case import Case, CaseError  # here: case.py imports this module

    case = Case(db.path.parent, db)
    out: list[tuple[str, ParserResult]] = []
    items = [rec for rec in db.list_evidence() if rec.kind in PARSABLE_KINDS]
    for n, rec in enumerate(items):
        if should_stop and should_stop():
            break

        def started(info, i, count, n=n, rec=rec):
            if progress:
                pct = int(100 * (n + i / max(count, 1)) / len(items))
                progress(pct, f"{rec.evidence_id} ({n + 1} of {len(items)}): "
                              f"parser {i + 1} of {count}, {info.name}")
        try:
            for res in case.run_parsers(rec.evidence_id, examiner=examiner,
                                        on_start=started, should_stop=should_stop):
                out.append((rec.evidence_id, res))
        except CaseError as e:
            out.append((rec.evidence_id, ParserResult("(open evidence)", "error", error=str(e))))
    return out
