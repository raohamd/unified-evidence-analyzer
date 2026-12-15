"""Linux shell history parser: bash, zsh, sh/ash and fish (owner: Ahmed).

Command times are only stored when the shell was set up to keep them:

  * bash with HISTTIMEFORMAT writes ``#1763762400`` before each command,
  * zsh with EXTENDED_HISTORY writes ``: 1763762400:0;command``,
  * fish writes ``- cmd: ...`` followed by ``when: 1763762400``.

Without those, every command gets the history file's modified time (roughly when the
shell that wrote it exited) and ``timestamp_desc`` says so. The command's position in the
file is kept in ``extra["line"]`` so the order is not lost.
"""

from __future__ import annotations

import logging
import re

from uea.core.artifact import Artifact, ArtifactType, SourcePlatform
from uea.core.evidence import Evidence
from uea.core.hashing import hash_bytes
from uea.core.timeutil import from_unix
from uea.parsers.windows_linux._common import text_lines, user_from_path

NAME = "Linux shell history"
log = logging.getLogger(__name__)

HISTORY_FILES = (".bash_history", ".zsh_history", ".sh_history", ".ash_history",
                 ".histfile", "fish_history")
_BASH_TS = re.compile(r"^#(\d{9,11})\s*$")
_ZSH = re.compile(r"^: (\d{9,11}):\d+;(.*)$")
_FISH_CMD = re.compile(r"^- cmd: (.*)$")
_FISH_WHEN = re.compile(r"^\s+when: (\d{9,11})\s*$")
MAX_COMMAND = 2000


def parse_history(text_or_lines) -> list[tuple[int, str, int | None]]:
    """(line number, command, unix time or None) for every command in a history file."""
    lines = text_or_lines.splitlines() if isinstance(text_or_lines, str) else text_or_lines
    out: list[tuple[int, str, int | None]] = []
    pending_ts: int | None = None
    for no, line in enumerate(lines, 1):
        m = _BASH_TS.match(line)
        if m:
            pending_ts = int(m.group(1))
            continue
        m = _ZSH.match(line)
        if m:
            out.append((no, m.group(2), int(m.group(1))))
            continue
        m = _FISH_CMD.match(line)
        if m:
            out.append((no, m.group(1).replace("\\n", "\n").replace("\\\\", "\\"), None))
            continue
        m = _FISH_WHEN.match(line)
        if m and out and out[-1][2] is None:
            no0, cmd, _ = out[-1]
            out[-1] = (no0, cmd, int(m.group(1)))
            continue
        if line.startswith("  paths:") or line.startswith("    - "):
            continue  # fish metadata
        if line.strip():
            out.append((no, line, pending_ts))
        pending_ts = None
    return out


def parse(evidence: Evidence, evidence_id: str) -> list[Artifact]:
    artifacts: list[Artifact] = []
    for entry in evidence.walk():
        if entry.is_dir or entry.deleted or entry.name not in HISTORY_FILES:
            continue
        try:
            data = evidence.read_file(entry.path)
        except OSError as exc:
            log.warning("Shell history parser: could not read %s: %s", entry.path, exc)
            continue
        digest = hash_bytes(data)
        shell = entry.name.strip(".").split("_")[0]
        user = user_from_path(entry.path)
        for lineno, command, unix in parse_history(text_lines(data)):
            ts = from_unix(unix) if unix else None
            ts_desc = "Command Run"
            if ts is None:
                ts = entry.mtime
                ts_desc = "History File Modified (command time not recorded)"
            if ts is None:
                continue
            artifacts.append(Artifact(
                timestamp=ts,
                source=SourcePlatform.LINUX,
                artifact_type=ArtifactType.SHELL_HISTORY,
                description=f"{shell} command: {command[:MAX_COMMAND]}",
                evidence_id=evidence_id,
                source_path=entry.path,
                source_hash=digest,
                timestamp_desc=ts_desc,
                user=user,
                extra={"shell": shell, "command": command[:MAX_COMMAND], "line": lineno,
                       "time_recorded": unix is not None},
            ))
    artifacts.sort(key=lambda a: (a.timestamp, a.source_path or "", a.extra["line"]))
    return artifacts
