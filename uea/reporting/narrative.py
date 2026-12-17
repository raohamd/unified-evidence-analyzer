"""Plain-English summary of a case, written automatically from the timeline.

    paragraphs = build_narrative(report_data)      # [(heading, text), ...]

Used by the report (section "Case summary in plain English"), ``uea summary`` and
``uea triage``. Every sentence is a count or a list taken from the artifacts, so the summary
can be checked against the timeline. It says what the records show, never who was at the
keyboard or why: that is the examiner's conclusion, not the tool's.
"""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from datetime import datetime
from urllib.parse import urlsplit

from uea.core.artifact import Artifact, ArtifactType

DOC_EXT = {"doc", "docx", "xls", "xlsx", "ppt", "pptx", "pdf", "txt", "rtf", "csv", "odt",
           "ods", "odp", "zip", "rar", "7z", "jpg", "jpeg", "png", "gif", "mp4", "avi", "mov",
           "pst", "msg", "eml", "kdbx", "sql", "db"}
_EXE = re.compile(r"([^\\/:*?\"<>|\s][^\\/:*?\"<>|]*\.exe)\b", re.IGNORECASE)
CAVEAT = ("This summary was generated automatically from the timeline. It reports what the "
          "records show, not who was at the keyboard or why. Check each point against the "
          "listed events before relying on it.")


def _when(dt: datetime | None) -> str:
    return dt.strftime("%d %b %Y, %H:%M UTC") if dt else "an unknown time"


def _day(dt: datetime) -> str:
    return dt.strftime("%d %b %Y")


def _plural(n: int, word: str, many: str | None = None) -> str:
    return f"{n:,} {word if n == 1 else (many or word + 's')}"


def _list(items: list[str], limit: int = 5) -> str:
    items = [i for i in items if i]
    if not items:
        return ""
    shown = items[:limit]
    if len(items) > limit:
        return ", ".join(shown) + f" and {len(items) - limit} more"
    if len(shown) == 1:
        return shown[0]
    return ", ".join(shown[:-1]) + " and " + shown[-1]


def _were(n: int) -> str:
    return "was" if n == 1 else "were"


def _are(n: int) -> str:
    return "is" if n == 1 else "are"


def _basename(path: str) -> str:
    return re.split(r"[\\/]", path.rstrip("\\/"))[-1] if path else ""


def _ext(name: str) -> str:
    return name.rsplit(".", 1)[-1].lower() if "." in name else ""


def _key(a: Artifact) -> str:
    return str(a.extra.get("key", ""))


# --------------------------------------------------------------------------- collectors

def programs_run(arts: list[Artifact]) -> Counter:
    """Executable name -> number of records that show it ran."""
    out: Counter = Counter()
    for a in arts:
        name = None
        if a.artifact_type == ArtifactType.PREFETCH:
            name = a.extra.get("executable") or (_EXE.search(a.description) or [None, None])[1]
        elif _key(a) == "UserAssist":
            name = _basename(str(a.extra.get("program", "")))
        elif a.artifact_type == ArtifactType.SHIMCACHE and a.extra.get("executed"):
            name = _basename(str(a.extra.get("path", "")))
        elif a.artifact_type == ArtifactType.SRUM and a.extra.get("app"):
            name = _basename(str(a.extra["app"]))
        if name and name.lower().endswith(".exe"):
            out[name.lower()] += 1
    return out


def installed(arts: list[Artifact]) -> list[tuple[datetime, str]]:
    seen: dict[str, datetime] = {}
    for a in arts:
        if a.description.startswith(("Program installed:", "Program installed (Amcache):")):
            name = str(a.extra.get("name") or a.description.split(":", 1)[1].strip())
            if name.lower() not in {n.lower() for n in seen}:
                seen[name] = a.timestamp
    return sorted(((t, n) for n, t in seen.items()), reverse=True)


def documents(arts: list[Artifact]) -> list[str]:
    """Names of documents the user opened (RecentDocs, shortcuts, jump lists, macOS recents)."""
    names: dict[str, datetime] = {}
    for a in arts:
        cand = None
        if _key(a) == "RecentDocs":
            cand = a.extra.get("name")
        elif a.artifact_type == ArtifactType.LNK:
            cand = a.extra.get("target") or a.extra.get("local_path")
        elif a.artifact_type == ArtifactType.PLIST and "recent item" in a.description:
            cand = a.description.rsplit(":", 1)[-1].strip()
        name = _basename(str(cand or ""))
        if name and _ext(name) in DOC_EXT:
            names[name] = max(names.get(name, a.timestamp), a.timestamp)
    return [n for n, _ in sorted(names.items(), key=lambda kv: kv[1], reverse=True)]


def usb_devices(arts: list[Artifact]) -> dict[str, dict]:
    out: dict[str, dict] = {}
    for a in arts:
        if not a.description.startswith("USB device"):
            continue
        serial = str(a.extra.get("serial") or a.extra.get("device") or a.description)
        name = a.extra.get("friendly_name") or " ".join(
            str(x) for x in (a.extra.get("vendor"), a.extra.get("product")) if x) or serial
        d = out.setdefault(serial, {"name": name, "first": a.timestamp, "last": a.timestamp})
        d["first"], d["last"] = min(d["first"], a.timestamp), max(d["last"], a.timestamp)
    return out


def web(arts: list[Artifact]) -> dict:
    visits = [a for a in arts if a.artifact_type == ArtifactType.BROWSER_HISTORY
              and "search_term" not in a.extra]
    domains: Counter = Counter()
    for a in visits:
        host = urlsplit(str(a.extra.get("url", ""))).hostname or ""
        if host:
            domains[host.removeprefix("www.")] += 1
    searches = [str(a.extra["search_term"]) for a in sorted(arts, key=lambda a: a.timestamp,
                                                             reverse=True)
                if a.artifact_type == ArtifactType.BROWSER_HISTORY and a.extra.get("search_term")]
    downloads = [a for a in arts if a.artifact_type == ArtifactType.BROWSER_DOWNLOAD]
    browsers = Counter(str(a.extra.get("browser") or "browser") for a in visits)
    return {"visits": visits, "domains": domains, "searches": list(dict.fromkeys(searches)),
            "downloads": downloads, "browsers": browsers}


def network_use(arts: list[Artifact]) -> list[tuple[str, int, int]]:
    """(program, bytes sent, bytes received) from SRUM, most data sent first."""
    sent: Counter = Counter()
    recv: Counter = Counter()
    for a in arts:
        if a.artifact_type == ArtifactType.SRUM and a.extra.get("table") == "Network Usage":
            name = _basename(str(a.extra.get("app", "")))
            sent[name] += int(a.extra.get("bytes_sent") or 0)
            recv[name] += int(a.extra.get("bytes_received") or 0)
    return sorted(((n, sent[n], recv[n]) for n in sent), key=lambda r: -(r[1] + r[2]))


def _size(n: int) -> str:
    for unit in ("bytes", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:,.0f} {unit}" if unit == "bytes" else f"{n:,.1f} {unit}"
        n /= 1024
    return str(n)


# --------------------------------------------------------------------------- narrative

def build_narrative(data, flags: dict | None = None) -> list[tuple[str, str]]:
    """Paragraphs ``(heading, text)`` describing the case in plain English.

    ``data`` is a ``uea.reporting.report.ReportData`` (only its artifacts, evidence,
    parser issues and flags are used). Pass ``flags`` when already computed.
    """
    arts: list[Artifact] = list(data.artifacts)
    out: list[tuple[str, str]] = []
    if not arts:
        return [("Overview", "No events have been extracted from the evidence yet. "
                 "Run the parsers (or 'uea triage') first.")]

    # Overview
    first, last = min(a.timestamp for a in arts), max(a.timestamp for a in arts)
    days = Counter(a.timestamp.date() for a in arts)
    busiest, n_busy = days.most_common(1)[0]
    ev = data.evidence
    ev_text = (f"{_plural(len(ev), 'evidence item')} ("
               + _list([f"{e.get('evidence_id')} {e.get('label') or _basename(e.get('path', ''))}"
                        f" [{e.get('kind')}]" for e in ev], 6) + ")") if ev else "the evidence"
    platforms = Counter(a.source.value for a in arts).most_common()
    span = (f"They cover {_when(first)} to {_when(last)}, spread over "
            f"{_plural(len(days), 'day')}; the busiest day was "
            f"{_day(datetime.combine(busiest, datetime.min.time()))} with "
            f"{_plural(n_busy, 'event')}." if len(days) > 1
            else f"They all fall on {_day(first)}, from {first:%H:%M} to {last:%H:%M} UTC.")
    out.append(("Overview",
                f"The tool extracted {_plural(len(arts), 'event')} from {ev_text}. {span} "
                "By source: " + _list([f"{p} {n:,}" for p, n in platforms], 6) + "."))

    # Integrity
    states = Counter(e.get("verify") for e in ev)
    if ev and data.hashes_verified:
        if states.get("mismatch"):
            bad = [e["evidence_id"] for e in ev if e.get("verify") == "mismatch"]
            text = (f"WARNING: {_list(bad)} no longer match their acquisition hash, so they "
                    "changed after they were added to the case. Findings from them need care.")
        else:
            ok = states.get("verified", 0)
            text = (f"{_plural(ok, 'evidence item')} {_were(ok)} re-hashed for this report "
                    "and match the SHA-256 recorded when they were added, so the evidence has not "
                    "changed since intake.")
            if states.get("missing"):
                text += f" {states['missing']} could not be re-checked from this computer."
        out.append(("Evidence integrity", text))

    # People
    users = Counter(a.user for a in arts if a.user)
    if users:
        top = users.most_common()
        out.append(("User accounts",
                    f"{_plural(len(top), 'user account')} appear in the records: "
                    + _list([f"{u} ({n:,} events)" for u, n in top], 6)
                    + f". The most active account is {top[0][0]}."))

    # Programs
    ran = programs_run(arts)
    inst = installed(arts)
    parts = []
    if ran:
        verb = "shows" if len(ran) == 1 else "show"
        parts.append(f"{_plural(len(ran), 'program')} {verb} signs of being run (Prefetch, "
                     "UserAssist, Shimcache or SRUM), most often "
                     + _list([f"{n} ({c})" for n, c in ran.most_common(6)], 6) + ".")
    if inst:
        parts.append(f"{_plural(len(inst), 'installed program')} {_are(len(inst))} recorded; "
                     "the most recent are " + _list([f"{n} ({_day(t)})" for t, n in inst], 5) + ".")
    amc = {a.extra.get("sha1") for a in arts if a.artifact_type == ArtifactType.AMCACHE
           and a.extra.get("sha1")}
    if amc:
        parts.append(f"Amcache holds the SHA-1 of {_plural(len(amc), 'program file')}, which "
                     "can be checked against hash sets.")
    if parts:
        out.append(("Programs", " ".join(parts)))

    # Documents
    docs = documents(arts)
    if docs:
        out.append(("Files and documents opened",
                    f"Shortcuts, jump lists and recent-document lists name "
                    f"{_plural(len(docs), 'file')} that were opened, most recently "
                    + _list(docs, 8) + "."))

    # Web
    w = web(arts)
    parts = []
    if w["visits"]:
        parts.append(f"There are {_plural(len(w['visits']), 'web page visit')} ("
                     + _list([f"{b} {n:,}" for b, n in w["browsers"].most_common()], 4)
                     + "). The most visited sites are "
                     + _list([f"{d} ({n})" for d, n in w["domains"].most_common(5)], 5) + ".")
    if w["searches"]:
        n = len(w["searches"])
        parts.append(f"{_plural(n, 'search', 'searches')} {_were(n)} typed, most recently "
                     + _list([f'"{s}"' for s in w["searches"]], 5) + ".")
    if w["downloads"]:
        names = [_basename(str(a.extra.get("target_path") or "")) or a.description
                 for a in sorted(w["downloads"], key=lambda a: a.timestamp, reverse=True)]
        n = len(w["downloads"])
        parts.append(f"{_plural(n, 'file')} {_were(n)} downloaded, including "
                     + _list(list(dict.fromkeys(names)), 5) + ".")
    net = network_use(arts)
    if net:
        parts.append("SRUM shows the programs that sent the most data were "
                     + _list([f"{n} ({_size(s)} sent, {_size(r)} received)"
                              for n, s, r in net], 3) + ".")
    if parts:
        out.append(("Internet activity", " ".join(parts)))

    # USB
    usb = usb_devices(arts)
    if usb:
        out.append(("Removable media",
                    f"{_plural(len(usb), 'USB storage device')} {_were(len(usb))} connected: "
                    + _list([f"{d['name']} (serial {s}, first seen {_day(d['first'])}, "
                             f"last seen {_day(d['last'])})" for s, d in usb.items()], 5)
                    + "."))

    # Phone / messages
    comms = Counter(a.artifact_type for a in arts if a.artifact_type in (
        ArtifactType.SMS, ArtifactType.CALL_LOG, ArtifactType.INSTANT_MESSAGE,
        ArtifactType.CONTACT))
    if comms:
        label = {ArtifactType.SMS: "text message", ArtifactType.CALL_LOG: "call",
                 ArtifactType.INSTANT_MESSAGE: "chat message", ArtifactType.CONTACT: "contact"}
        out.append(("Communication",
                    "The phone data holds " + _list([_plural(n, label[t]) for t, n in
                                                     comms.most_common()], 4) + "."))

    # Deleted
    binned = [a for a in arts if a.artifact_type == ArtifactType.RECYCLE_BIN]
    deleted = {a.source_path for a in arts if a.artifact_type == ArtifactType.FILE_SYSTEM
               and a.extra.get("deleted")}
    parts = []
    if binned:
        names = [_basename(str(a.extra.get("original_path") or "")) for a in
                 sorted(binned, key=lambda a: a.timestamp, reverse=True)]
        n = len(binned)
        parts.append(f"{_plural(n, 'file')} {_were(n)} sent to the Recycle Bin, including "
                     + _list(list(dict.fromkeys(names)), 5) + ".")
    if deleted:
        parts.append(f"The file system still lists {_plural(len(deleted), 'deleted file')} "
                     "whose entries can be recovered or examined.")
    if parts:
        out.append(("Deleted files", " ".join(parts)))

    # Hash sets and keywords
    bad = [a for a in arts if str(a.extra.get("hashset", "")).startswith("known-bad")]
    good = sum(1 for a in arts if str(a.extra.get("hashset", "")).startswith("known-good"))
    hits = [a for a in arts if a.artifact_type == ArtifactType.KEYWORD_HIT]
    parts = []
    if bad:
        files = list(dict.fromkeys(a.source_path or a.extra.get("path") or a.description
                                   for a in bad))
        parts.append(f"{_plural(len(files), 'file')} match a KNOWN-BAD hash list: "
                     + _list([str(f) for f in files], 5) + ".")
    if good:
        parts.append(f"{_plural(good, 'event')} concern files on a known-good list and can "
                     "usually be set aside.")
    if hits:
        per_kw: dict[str, set] = defaultdict(set)
        for a in hits:
            per_kw[str(a.extra.get("keyword"))].add(a.source_path)
        parts.append("The keyword search found " + _list(
            [f'"{k}" in {_plural(len(v), "file")}' for k, v in
             sorted(per_kw.items(), key=lambda kv: -len(kv[1]))], 6) + ".")
    if parts:
        out.append(("Hash and keyword matches", " ".join(parts)))

    # Findings
    flags = data.flags if flags is None else flags
    if flags:
        cats: Counter = Counter()
        techniques: Counter = Counter()
        for found in flags.values():
            for c in dict.fromkeys(f.category for f in found):
                cats[c] += 1
            for f in found:
                if f.technique:
                    techniques[f"{f.technique} {f.technique_name or ''}".strip()] += 1
        flagged = [a for a in arts if a.artifact_id in flags]
        text = (f"The automatic checks flagged {_plural(len(flagged), 'event')} for review, "
                f"between {_when(min(a.timestamp for a in flagged))} and "
                f"{_when(max(a.timestamp for a in flagged))}: "
                + _list([f"{c.lower()} ({n})" for c, n in cats.most_common()], 6) + ".")
        if techniques:
            text += (" The most common MITRE ATT&CK techniques are "
                     + _list([t for t, _ in techniques.most_common(3)], 3) + ".")
        text += " These are leads to check, not proof of wrongdoing."
        out.append(("Flagged events", text))

    # Gaps
    issues = list(getattr(data, "parser_issues", []) or [])
    if issues:
        out.append(("Gaps", f"{_plural(len(issues), 'parser run')} reported problems (failed "
                    "or damaged files), so some events may be missing; see the evidence "
                    "section for details."))
    return out


def narrative_text(paragraphs: list[tuple[str, str]], width: int | None = None) -> str:
    """Paragraphs as plain text (for the CLI)."""
    import textwrap

    lines = []
    for heading, text in paragraphs:
        lines.append(heading)
        lines.append(textwrap.fill(text, width) if width else text)
        lines.append("")
    lines.append(textwrap.fill(CAVEAT, width) if width else CAVEAT)
    return "\n".join(lines)
