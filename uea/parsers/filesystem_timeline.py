"""File system timeline (core, owner: Hamd).

Turns the MACB times of every file in the evidence into timeline artifacts:
M = modified, A = accessed, C = metadata changed, B = born (created).
Times that are identical are merged into one event, e.g. "M.CB", as in
The Sleuth Kit's mactime / log2timeline body files.
"""

from __future__ import annotations

from uea.core.artifact import Artifact, ArtifactType, SourcePlatform
from uea.core.evidence import Evidence, guess_platform

NAME = "File system timeline (MACB)"


def parse(evidence: Evidence, evidence_id: str) -> list[Artifact]:
    platform = SourcePlatform(guess_platform(evidence))
    out: list[Artifact] = []
    for e in evidence.walk():
        if e.is_dir:
            continue
        times: dict = {}
        for flag, ts in (("M", e.mtime), ("A", e.atime), ("C", e.ctime), ("B", e.crtime)):
            if ts is not None:
                times.setdefault(ts, set()).add(flag)
        for ts, flags in sorted(times.items()):
            macb = "".join(f if f in flags else "." for f in "MACB")
            out.append(Artifact(
                timestamp=ts,
                source=platform,
                artifact_type=ArtifactType.FILE_SYSTEM,
                description=f"[{macb}] {e.path}" + (" (deleted)" if e.deleted else ""),
                evidence_id=evidence_id,
                source_path=e.path,
                parser=__name__,
                timestamp_desc=_desc(flags),
                extra={"macb": macb, "size": e.size, "inode": e.inode, "deleted": e.deleted,
                       # True for FAT and ZIP: stored without a time zone, not real UTC
                       "local_time": bool(e.extra.get("local_time"))},
            ))
    return out


def _desc(flags: set) -> str:
    names = {"M": "Modified", "A": "Accessed", "C": "Changed", "B": "Created"}
    return ", ".join(names[f] for f in "MACB" if f in flags)
