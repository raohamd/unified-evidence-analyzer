"""Chrome / Edge / other Chromium browsers: history and downloads (owner: Hafsah).

Source file: the SQLite database called ``History`` in each browser profile, e.g.

    Windows  C:/Users/<u>/AppData/Local/Google/Chrome/User Data/<Profile>/History
             C:/Users/<u>/AppData/Local/Microsoft/Edge/User Data/<Profile>/History
    macOS    /Users/<u>/Library/Application Support/Google/Chrome/<Profile>/History
    Linux    /home/<u>/.config/google-chrome/<Profile>/History

Tables used:
    urls + visits                 one artifact per visit       ("Visited")
    downloads (+ url_chains)      one artifact per download    ("Download Started")
    keyword_search_terms          one artifact per search      ("Search Results Last Visited")

Timestamps are WebKit time (microseconds since 1601-01-01 UTC), converted to UTC.
"""

from __future__ import annotations

import logging
from pathlib import Path, PurePosixPath

from uea.core.artifact import Artifact, ArtifactType, SourcePlatform
from uea.parsers.browser_android_macos._common import (
    has_tables,
    iter_evidence_files,
    open_sqlite_copy,
    sha256_file,
    shorten,
    table_columns,
    user_from_path,
    webkit_to_utc,
)

log = logging.getLogger(__name__)

_SQLITE_MAGIC = b"SQLite format 3\x00"

# Lower-case path fragment -> browser name (first match wins)
_BROWSERS = [
    ("microsoft/edge", "Edge"),
    ("bravesoftware", "Brave"),
    ("opera software", "Opera"),
    ("vivaldi", "Vivaldi"),
    ("chromium", "Chromium"),
    ("google/chrome", "Chrome"),
    ("google-chrome", "Chrome"),
]

# Core page-transition type = transition & 0xFF
_TRANSITIONS = {
    0: "link",
    1: "typed",
    2: "auto_bookmark",
    3: "auto_subframe",
    4: "manual_subframe",
    5: "generated",
    6: "auto_toplevel",
    7: "form_submit",
    8: "reload",
    9: "keyword",
    10: "keyword_generated",
}

_DOWNLOAD_STATES = {0: "in_progress", 1: "complete", 2: "cancelled", 3: "interrupted",
                    4: "interrupted"}


def detect_browser(path: str) -> str:
    low = path.lower()
    for fragment, name in _BROWSERS:
        if fragment in low:
            return name
    return "Chromium-based"


def _is_history_file(path: str) -> bool:
    return PurePosixPath(path).name == "History"


def parse(evidence, evidence_id: str) -> list[Artifact]:
    """Find every Chromium ``History`` DB in the evidence and return its artifacts."""
    artifacts: list[Artifact] = []
    for ev_path, local in iter_evidence_files(evidence, _is_history_file):
        try:
            artifacts.extend(parse_history_db(local, evidence_id, source_path=ev_path))
        except Exception as exc:  # a corrupt DB must not stop the whole run
            log.warning("Chrome parser: could not read %s: %s", ev_path, exc)
    return artifacts


def parse_history_db(path: str | Path, evidence_id: str,
                     source_path: str | None = None) -> list[Artifact]:
    """Parse one Chromium ``History`` SQLite file."""
    path = Path(path)
    with open(path, "rb") as fh:
        if fh.read(16) != _SQLITE_MAGIC:
            return []
    source_path = source_path or str(path)
    ctx = {
        "evidence_id": evidence_id,
        "source_path": source_path,
        "source_hash": sha256_file(path),
        "browser": detect_browser(source_path),
        "profile": PurePosixPath(source_path.replace("\\", "/")).parent.name,
        "user": user_from_path(source_path),
    }
    out: list[Artifact] = []
    with open_sqlite_copy(path) as conn:
        if has_tables(conn, ["urls", "visits"]):
            out.extend(_visits(conn, ctx))
        if has_tables(conn, ["downloads"]):
            out.extend(_downloads(conn, ctx))
        if has_tables(conn, ["keyword_search_terms", "urls"]):
            out.extend(_searches(conn, ctx))
    return out


def _searches(conn, ctx: dict) -> list[Artifact]:
    """Words typed into the address bar / search engine (``keyword_search_terms``).

    Chrome does not store when the search was typed; the time used is the last visit of the
    results page, and ``timestamp_desc`` says so.
    """
    rows = conn.execute(
        """
        SELECT k.term, k.url_id, urls.url, urls.last_visit_time
        FROM keyword_search_terms AS k JOIN urls ON k.url_id = urls.id
        ORDER BY urls.last_visit_time
        """
    )
    out = []
    for r in rows:
        ts = webkit_to_utc(r["last_visit_time"])
        if ts is None or not r["term"]:
            continue
        out.append(Artifact(
            timestamp=ts,
            artifact_type=ArtifactType.BROWSER_HISTORY,
            description=f"{ctx['browser']} search: \"{shorten(r['term'], 100)}\"",
            timestamp_desc="Search Results Last Visited",
            extra={"browser": ctx["browser"], "profile": ctx["profile"],
                   "search_term": r["term"], "url": r["url"]},
            **_base(ctx),
        ))
    return out


def _base(ctx: dict) -> dict:
    return dict(
        source=SourcePlatform.BROWSER,
        evidence_id=ctx["evidence_id"],
        source_path=ctx["source_path"],
        source_hash=ctx["source_hash"],
        parser=__name__,
        user=ctx["user"],
    )


def _visits(conn, ctx: dict) -> list[Artifact]:
    vcols = table_columns(conn, "visits")
    duration = "visits.visit_duration" if "visit_duration" in vcols else "NULL"
    rows = conn.execute(
        f"""
        SELECT visits.id AS visit_id, visits.visit_time, visits.transition,
               {duration} AS visit_duration, urls.url, urls.title,
               urls.visit_count, urls.typed_count
        FROM visits JOIN urls ON visits.url = urls.id
        ORDER BY visits.visit_time
        """
    )
    out = []
    for r in rows:
        ts = webkit_to_utc(r["visit_time"])
        if ts is None:
            continue
        transition = _TRANSITIONS.get((r["transition"] or 0) & 0xFF, "unknown")
        title = r["title"] or ""
        label = shorten(title) if title else shorten(r["url"])
        out.append(Artifact(
            timestamp=ts,
            artifact_type=ArtifactType.BROWSER_HISTORY,
            description=f"{ctx['browser']} visit: {label}",
            timestamp_desc="Visited",
            extra={
                "browser": ctx["browser"],
                "profile": ctx["profile"],
                "url": r["url"],
                "title": title,
                "transition": transition,
                "visit_count": r["visit_count"],
                "typed_count": r["typed_count"],
                "visit_duration_s": (r["visit_duration"] or 0) / 1_000_000,
                "visit_id": r["visit_id"],
            },
            **_base(ctx),
        ))
    return out


def _downloads(conn, ctx: dict) -> list[Artifact]:
    cols = table_columns(conn, "downloads")
    wanted = ["id", "target_path", "current_path", "start_time", "end_time", "received_bytes",
              "total_bytes", "state", "danger_type", "referrer", "tab_url", "mime_type",
              "opened", "url"]
    select = ", ".join(c if c in cols else f"NULL AS {c}" for c in wanted)
    chains: dict[int, list[str]] = {}
    if has_tables(conn, ["downloads_url_chains"]):
        for r in conn.execute(
            "SELECT id, url FROM downloads_url_chains ORDER BY id, chain_index"
        ):
            chains.setdefault(r["id"], []).append(r["url"])

    out = []
    for r in conn.execute(f"SELECT {select} FROM downloads ORDER BY start_time"):
        ts = webkit_to_utc(r["start_time"])
        if ts is None:
            continue
        chain = chains.get(r["id"]) or ([r["url"]] if r["url"] else [])
        file_path = r["target_path"] or r["current_path"] or ""
        file_name = PurePosixPath(file_path.replace("\\", "/")).name or "(unknown file)"
        state = _DOWNLOAD_STATES.get(r["state"], str(r["state"]))
        end = webkit_to_utc(r["end_time"])
        out.append(Artifact(
            timestamp=ts,
            artifact_type=ArtifactType.BROWSER_DOWNLOAD,
            description=f"{ctx['browser']} download: {shorten(file_name, 80)} ({state})",
            timestamp_desc="Download Started",
            extra={
                "browser": ctx["browser"],
                "profile": ctx["profile"],
                "url": chain[-1] if chain else None,
                "url_chain": chain,
                "target_path": file_path,
                "end_time": end.isoformat() if end else None,
                "received_bytes": r["received_bytes"],
                "total_bytes": r["total_bytes"],
                "state": state,
                "danger_type": r["danger_type"],
                "referrer": r["referrer"],
                "tab_url": r["tab_url"],
                "mime_type": r["mime_type"],
                "opened": bool(r["opened"]) if r["opened"] is not None else None,
            },
            **_base(ctx),
        ))
    return out
