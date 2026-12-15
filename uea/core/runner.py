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
    try:
        result = list(info.func(ev, evidence_id) or [])
        bad = [a for a in result if not isinstance(a, Artifact)]
        if bad:
            raise TypeError(f"parser returned {type(bad[0]).__name__}, expected Artifact")
        for a in result:
            if a.evidence_id != evidence_id:
                raise ValueError(f"artifact evidence_id {a.evidence_id!r} != {evidence_id!r}")
            a.parser = info.module  # re-running a parser replaces its rows by this name
        return ParserResult(info.module, "ok", result, time.perf_counter() - t0)
    except Exception as e:  # noqa: BLE001 - isolate parser failures
        tb = traceback.format_exception_only(type(e), e)[-1].strip()
        return ParserResult(info.module, "error", seconds=time.perf_counter() - t0, error=tb)
